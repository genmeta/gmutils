//! Bridge an HTTP/1.1 WebSocket Upgrade to an HTTP/3 extended CONNECT (RFC 9220).
use std::{pin::Pin, sync::Arc, task::Poll, time::Duration};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use futures::{FutureExt, StreamExt, TryStreamExt, future, stream};
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Version, header,
};
use http_body_util::{BodyExt, StreamBody};
use hyper::{
    body::{Body, Frame, Incoming},
    upgrade::{self, OnUpgrade, Upgraded},
};
use hyper_util::rt::TokioIo;
use sha1::{Digest, Sha1};
use snafu::{FromString, ResultExt};
use tokio::{
    io::{self, AsyncWriteExt},
    sync::{OwnedSemaphorePermit, oneshot},
    time::{Instant, timeout, timeout_at},
};
use tokio_util::io::ReaderStream;
use tracing::Instrument;

use crate::{BoxBody, Error, box_body, full_body, h3_forward};

mod extensions;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const CLOSE_GRACE: Duration = Duration::from_secs(5);

fn tokens(headers: &HeaderMap, name: HeaderName) -> impl Iterator<Item = &str> {
    headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
}

pub(super) fn is_upgrade_request<B>(req: &Request<B>) -> bool {
    req.method() == Method::GET
        && req.version() == Version::HTTP_11
        && tokens(req.headers(), header::CONNECTION).any(|v| v.eq_ignore_ascii_case("upgrade"))
        && tokens(req.headers(), header::UPGRADE).any(|v| v.eq_ignore_ascii_case("websocket"))
}

fn single(headers: &HeaderMap, name: HeaderName) -> Option<&HeaderValue> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

fn websocket_accept(headers: &HeaderMap) -> Option<HeaderValue> {
    let key = single(headers, header::SEC_WEBSOCKET_KEY)?.as_bytes();
    if key.len() != 24 || STANDARD.decode(key).ok()?.len() != 16 {
        return None;
    }
    let mut digest = Sha1::new();
    digest.update(key);
    digest.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    HeaderValue::from_str(&STANDARD.encode(digest.finalize())).ok()
}

struct Handshake {
    upgrade: OnUpgrade,
    reader: oneshot::Sender<io::ReadHalf<TokioIo<Upgraded>>>,
    accept: HeaderValue,
    protocols: Vec<String>,
    extensions: Vec<extensions::Extension>,
}

fn prepare<B>(mut req: Request<B>) -> Option<(Request<BoxBody>, Handshake)> {
    let headers = req.headers_mut();
    let accept = websocket_accept(headers)?;
    if headers.contains_key(header::TRANSFER_ENCODING)
        || headers
            .get(header::CONTENT_LENGTH)
            .is_some_and(|v| v != "0")
    {
        return None;
    }

    // The HTTP/1.1 challenge terminates here. H3 negotiates the protocol using
    // :protocol instead, and the CONNECT body stays open for WebSocket DATA.
    let nominated: Vec<_> = tokens(headers, header::CONNECTION)
        .filter_map(|name| HeaderName::from_bytes(name.as_bytes()).ok())
        .collect();
    for name in nominated {
        headers.remove(name);
    }
    if single(headers, header::SEC_WEBSOCKET_VERSION)? != "13" {
        return None;
    }
    for name in [
        header::SEC_WEBSOCKET_KEY,
        header::SEC_WEBSOCKET_ACCEPT,
        header::CONTENT_LENGTH,
        header::TRAILER,
        header::PROXY_AUTHORIZATION,
    ] {
        headers.remove(name);
    }
    let protocols = tokens(headers, header::SEC_WEBSOCKET_PROTOCOL)
        .map(str::to_owned)
        .collect();
    let extensions = extensions::offers(headers)?;
    let upgrade = upgrade::on(&mut req);
    *req.method_mut() = Method::CONNECT;
    // h3x serializes this extension as the :protocol pseudo-header.
    req.extensions_mut().insert(Arc::<str>::from("websocket"));
    // Only transfer the socket once, after 101. On rejection the sender drops
    // without a reader, so the CONNECT request ends with a clean EOF.
    let (reader, ready) = oneshot::channel();
    let data = stream::once(ready)
        .filter_map(|result| future::ready(result.ok().map(ReaderStream::new)))
        .flatten()
        .map_ok(Frame::data);
    Some((
        req.map(|_| box_body(StreamBody::new(data))),
        Handshake {
            upgrade,
            reader,
            accept,
            protocols,
            extensions,
        },
    ))
}

pub(super) async fn forward(
    req: Request<Incoming>,
    client: &Option<dhttp::Endpoint>,
    permit: Arc<OwnedSemaphorePermit>,
) -> Result<Response<BoxBody>, Error> {
    let Some((connect, handshake)) = prepare(req) else {
        return Ok(Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .header(header::SEC_WEBSOCKET_VERSION, "13")
            .body(full_body("Invalid WebSocket handshake"))
            .expect("static handshake error"));
    };
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let opening = async {
        let exchange = h3_forward::exchange(connect, client).await?;
        handshake.respond(exchange, permit, deadline).await
    };
    match timeout_at(deadline, opening).await {
        Ok(result) => result,
        Err(_) => Ok(Response::builder()
            .status(StatusCode::GATEWAY_TIMEOUT)
            .body(full_body("WebSocket handshake timed out"))
            .expect("static timeout response")),
    }
}

// STOP_SENDING with H3_NO_ERROR ends only the request stream. A connection
// failure, even one with the same code, still terminates the exchange.
fn upload_result(result: dhttp::Result<()>) -> Result<(), Error> {
    if let Err(dhttp::Error::Http3(error)) = &result
        && let h3x::Error::Stream(detail) = error.as_ref()
        && detail.code == dhttp::Http3ErrorCode::NoError
    {
        return Ok(());
    }
    result.whatever_context("WebSocket upload failed")
}

impl Handshake {
    async fn respond(
        self,
        (mut upload, mut response): h3_forward::Exchange,
        permit: Arc<OwnedSemaphorePermit>,
        deadline: Instant,
    ) -> Result<Response<BoxBody>, Error> {
        // Polling the upload sends the headers. Its body waits for the upgrade.
        let (response, mut upload) = tokio::select! {
            biased;
            reply = &mut response => (reply, Some(upload)),
            result = &mut upload => {
                upload_result(result)?;
                (response.await, None)
            }
        };
        let mut response =
            response.whatever_context::<_, Error>("failed to receive WebSocket response")?;
        if response.status().is_informational() {
            return Err(Error::without_source(
                "invalid HTTP/3 WebSocket response".into(),
            ));
        }
        if !response.status().is_success() {
            drop(self.reader);
            *response.version_mut() = Version::HTTP_11;
            if let Some(mut send) = upload {
                // Give the writer a chance to send FIN now. If it stalls,
                // drive it alongside the rejection without delaying the body.
                if futures::poll!(&mut send).is_pending() {
                    response = response.map(|body| rejection_body(body, send));
                }
            }
            return Ok(response);
        }

        let switching = self.switching(response.headers())?;
        // A ready response can win the select even when sending has failed.
        // Surface any already observable upload error before committing 101.
        if let Some(send) = &mut upload
            && let Poll::Ready(result) = futures::poll!(send)
        {
            upload_result(result)?;
            upload = None;
        }
        let relay = relay(
            self.upgrade,
            self.reader,
            upload,
            response.into_body(),
            deadline,
        );
        tokio::spawn(
            async move {
                let _permit = permit;
                if let Err(error) = relay.await {
                    tracing::debug!(%error, "WebSocket relay ended");
                }
            }
            .in_current_span(),
        );
        Ok(switching)
    }

    fn switching(&self, headers: &HeaderMap) -> Result<Response<BoxBody>, Error> {
        let mut switching = Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(header::CONNECTION, "Upgrade")
            .header(header::UPGRADE, "websocket")
            .header(header::SEC_WEBSOCKET_ACCEPT, self.accept.clone());
        if let Some(protocol) = headers.get(header::SEC_WEBSOCKET_PROTOCOL) {
            if single(headers, header::SEC_WEBSOCKET_PROTOCOL).is_none()
                || !self
                    .protocols
                    .iter()
                    .any(|offered| !offered.is_empty() && offered.as_bytes() == protocol.as_bytes())
            {
                return Err(Error::without_source(
                    "upstream selected an unoffered WebSocket protocol".into(),
                ));
            }
            switching = switching.header(header::SEC_WEBSOCKET_PROTOCOL, protocol);
        }
        if let Some(value) = extensions::selected(headers, &self.extensions)? {
            switching = switching.header(header::SEC_WEBSOCKET_EXTENSIONS, value);
        }
        for cookie in headers.get_all(header::SET_COOKIE) {
            switching = switching.header(header::SET_COOKIE, cookie);
        }
        Ok(switching
            .body(full_body(""))
            .expect("valid upgrade headers"))
    }
}

// The response owns any unfinished request stream. Dropping it cancels
// remaining work, and only errors from the response itself reach the client.
fn rejection_body(mut body: BoxBody, upload: dhttp::BoxFuture<()>) -> BoxBody {
    let mut upload = upload.fuse();
    let frames = stream::poll_fn(move |cx| {
        let _ = Pin::new(&mut upload).poll(cx);
        Pin::new(&mut body).poll_frame(cx)
    });
    StreamBody::new(frames).boxed_unsync()
}

async fn relay(
    upgrade: OnUpgrade,
    reader_tx: oneshot::Sender<io::ReadHalf<TokioIo<Upgraded>>>,
    upload: Option<dhttp::BoxFuture<()>>,
    mut body: BoxBody,
    deadline: Instant,
) -> Result<(), dhttp::BoxError> {
    let socket = timeout_at(deadline, upgrade).await??;
    let (reader, mut writer) = io::split(TokioIo::new(socket));
    // The peer may already have stopped accepting uploads.
    let _ = reader_tx.send(reader);
    let send = async move {
        if let Some(upload) = upload {
            upload_result(upload.await)?;
        }
        Ok::<_, dhttp::BoxError>(())
    };
    let receive = async move {
        while let Some(frame) = body.frame().await {
            let data = frame?
                .into_data()
                .map_err(|_| io::Error::other("unexpected WebSocket trailers"))?;
            writer.write_all(&data).await?;
            writer.flush().await?;
        }
        writer.shutdown().await?;
        Ok::<_, dhttp::BoxError>(())
    };

    // FIN closes one direction. Allow the other to send a final Close
    // frame, but never impose an idle timeout on a live duplex stream.
    tokio::pin!(send, receive);
    tokio::select! {
        result = &mut send => {
            result?;
            timeout(CLOSE_GRACE, receive).await?
        }
        result = &mut receive => {
            result?;
            timeout(CLOSE_GRACE, send).await?
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/websocket.rs"]
mod tests;
