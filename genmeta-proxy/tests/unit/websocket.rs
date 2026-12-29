use hyper::{server::conn::http1, service::service_fn};
use tokio::{
    io::{AsyncReadExt, DuplexStream},
    sync::{Semaphore, mpsc},
    time::advance,
};

use super::*;

fn request() -> Request<()> {
    Request::builder()
        .uri("http://alice.dhttp.net:65536/pty/test?directory=%2Ftmp")
        .header(header::CONNECTION, "keep-alive, x-remove")
        .header(header::CONNECTION, "UpGrAdE")
        .header("x-remove", "hop")
        .header(header::UPGRADE, "WebSocket")
        .header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .header(header::SEC_WEBSOCKET_PROTOCOL, "chat, terminal")
        .header(header::SEC_WEBSOCKET_EXTENSIONS, "permessage-deflate")
        .header(header::ORIGIN, "https://example.org")
        .header(header::AUTHORIZATION, "Bearer test")
        .header(header::PROXY_AUTHORIZATION, "proxy credentials")
        .header(header::CONTENT_LENGTH, "0")
        .body(())
        .unwrap()
}

#[test]
fn matches_only_http11_websocket_upgrade_tokens() {
    assert!(is_upgrade_request(&request()));
    let mut req = request();
    req.headers_mut()
        .insert(header::CONNECTION, "not-upgrade".parse().unwrap());
    assert!(!is_upgrade_request(&req));
    let mut req = request();
    req.headers_mut()
        .insert(header::UPGRADE, "h2c".parse().unwrap());
    assert!(!is_upgrade_request(&req));
    let mut req = request();
    *req.method_mut() = Method::POST;
    assert!(!is_upgrade_request(&req));
    let mut req = request();
    *req.version_mut() = Version::HTTP_10;
    assert!(!is_upgrade_request(&req));
    assert!(!is_upgrade_request(&Request::new(())));
}

#[test]
fn builds_extended_connect_and_terminates_http11_challenge() {
    let (connect, handshake) = prepare(request()).unwrap();
    assert_eq!(handshake.accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    assert_eq!(connect.method(), Method::CONNECT);
    assert_eq!(connect.uri(), request().uri());
    assert_eq!(
        connect.extensions().get::<Arc<str>>().unwrap().as_ref(),
        "websocket"
    );
    for field in [
        "sec-websocket-key",
        "content-length",
        "proxy-authorization",
        "x-remove",
    ] {
        assert!(!connect.headers().contains_key(field));
    }
    for field in [
        "origin",
        "authorization",
        "sec-websocket-version",
        "sec-websocket-protocol",
        "sec-websocket-extensions",
    ] {
        assert_eq!(connect.headers()[field], request().headers()[field]);
    }
}

#[test]
fn rejects_missing_duplicate_or_malformed_handshake_fields() {
    for (name, value) in [
        (header::SEC_WEBSOCKET_KEY, None),
        (header::SEC_WEBSOCKET_KEY, Some("aGVsbG8=")),
        (header::SEC_WEBSOCKET_KEY, Some("!!!!!!!!!!!!!!!!!!!!!!!!")),
        (header::SEC_WEBSOCKET_VERSION, None),
        (header::SEC_WEBSOCKET_VERSION, Some("12")),
        (header::CONTENT_LENGTH, Some("42")),
        (header::TRANSFER_ENCODING, Some("chunked")),
    ] {
        let mut req = request();
        req.headers_mut().remove(&name);
        if let Some(value) = value {
            req.headers_mut().insert(name, value.parse().unwrap());
        }
        assert!(prepare(req).is_none());
    }
    for name in [header::SEC_WEBSOCKET_KEY, header::SEC_WEBSOCKET_VERSION] {
        let mut req = request();
        let duplicate = req.headers()[&name].clone();
        req.headers_mut().append(name, duplicate);
        assert!(prepare(req).is_none());
    }
}

fn permit(slots: &Arc<Semaphore>) -> Arc<OwnedSemaphorePermit> {
    Arc::new(slots.clone().try_acquire_owned().unwrap())
}

#[tokio::test]
async fn rejection_finishes_request_and_preserves_the_http_error() {
    let (connect, handshake) = prepare(request()).unwrap();
    let slots = Arc::new(Semaphore::new(1));
    let mut body = connect.into_body();
    assert!(body.frame().now_or_never().is_none());
    let (done, finished) = oneshot::channel();
    let upload = async move {
        assert!(body.frame().await.is_none());
        done.send(()).unwrap();
        Ok(())
    };
    let response = Response::builder()
        .version(Version::HTTP_3)
        .status(StatusCode::UNAUTHORIZED)
        .header(header::WWW_AUTHENTICATE, "Bearer")
        .body(full_body("denied"))
        .unwrap();
    let local = handshake
        .respond(
            (upload.boxed(), future::ready(Ok(response)).boxed()),
            permit(&slots),
            Instant::now() + HANDSHAKE_TIMEOUT,
        )
        .await
        .unwrap();
    finished.await.unwrap();
    assert_eq!(slots.available_permits(), 1);
    assert_eq!(local.version(), Version::HTTP_11);
    assert_eq!(local.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(local.headers()[header::WWW_AUTHENTICATE], "Bearer");
    assert!(!local.headers().contains_key(header::UPGRADE));
    assert_eq!(
        local.into_body().collect().await.unwrap().to_bytes(),
        "denied"
    );
}

fn cancelled() -> dhttp::Error {
    dhttp::Http3ErrorCode::RequestCancelled
        .stream("upload reset")
        .into()
}

#[tokio::test]
async fn ready_upload_error_prevents_switching_protocols() {
    let (_connect, handshake) = prepare(request()).unwrap();
    let slots = Arc::new(Semaphore::new(1));
    let exchange = (
        future::ready(Err(cancelled())).boxed(),
        future::ready(Ok(Response::new(full_body("")))).boxed(),
    );
    let reply = handshake
        .respond(exchange, permit(&slots), Instant::now() + HANDSHAKE_TIMEOUT)
        .await;
    assert!(
        reply.is_err(),
        "an already failed upload cannot carry a WebSocket"
    );
    assert_eq!(slots.available_permits(), 1);
}

#[tokio::test(start_paused = true)]
async fn rejection_beats_both_failed_and_stalled_uploads() {
    for stalled in [false, true] {
        let (connect, handshake) = prepare(request()).unwrap();
        let slots = Arc::new(Semaphore::new(1));
        let (guard, dropped) = oneshot::channel::<()>();
        let upload = async move {
            let _guard = guard;
            if stalled {
                assert!(connect.into_body().frame().await.is_none());
                future::pending::<()>().await;
            }
            Err(cancelled())
        };
        let response = Response::builder()
            .status(403)
            .header("x-reason", "denied")
            .body(full_body("forbidden"))
            .unwrap();
        let exchange = (upload.boxed(), future::ready(Ok(response)).boxed());
        timeout(Duration::from_secs(1), async {
            let response = handshake
                .respond(exchange, permit(&slots), Instant::now() + HANDSHAKE_TIMEOUT)
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            assert_eq!(response.headers()["x-reason"], "denied");
            assert_eq!(
                response.into_body().collect().await.unwrap().to_bytes(),
                "forbidden"
            );
            assert!(dropped.await.is_err());
            assert_eq!(slots.available_permits(), 1);
        })
        .await
        .expect("the HTTP rejection must not wait for upload cleanup");
    }
}

#[test]
fn validates_extension_selection_before_101() {
    for selected in [
        &["not-offered"][..],
        &["permessage-deflate, not-offered"],
        &["permessage-deflate", "permessage-deflate"],
        &["permessage-deflate, permessage-deflate"],
        &["permessage-deflate; server_max_window_bits=16"],
        &["permessage-deflate; client_max_window_bits=10"],
        &["permessage-deflate; server_no_context_takeover; server_no_context_takeover"],
        &["permessage-deflate; server_no_context_takeover=1"],
        &["permessage-deflate; secret=1"],
        &["permessage-deflate;"],
        &[""],
    ] {
        let (_, handshake) = prepare(request()).unwrap();
        let mut headers = HeaderMap::new();
        for value in selected {
            headers.append(header::SEC_WEBSOCKET_EXTENSIONS, value.parse().unwrap());
        }
        assert!(handshake.switching(&headers).is_err(), "{selected:?}");
    }

    let mut req = request();
    req.headers_mut().remove(header::SEC_WEBSOCKET_EXTENSIONS);
    let (_, handshake) = prepare(req).unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::SEC_WEBSOCKET_EXTENSIONS,
        "permessage-deflate".parse().unwrap(),
    );
    assert!(handshake.switching(&headers).is_err());
}

#[test]
fn accepts_multiple_offers_but_preserves_one_negotiated_extension_header() {
    let mut req = request();
    req.headers_mut().insert(
        header::SEC_WEBSOCKET_EXTENSIONS,
        "x-test, permessage-deflate; server_max_window_bits=10"
            .parse()
            .unwrap(),
    );
    req.headers_mut().append(
        header::SEC_WEBSOCKET_EXTENSIONS,
        "permessage-deflate; client_max_window_bits; server_max_window_bits=12"
            .parse()
            .unwrap(),
    );
    let (_, handshake) = prepare(req).unwrap();
    let mut headers = HeaderMap::new();
    let selected = "x-test, permessage-deflate; server_max_window_bits=11; client_max_window_bits=10; server_no_context_takeover";
    headers.insert(header::SEC_WEBSOCKET_EXTENSIONS, selected.parse().unwrap());
    headers.append(header::SET_COOKIE, "a=1".parse().unwrap());
    headers.append(header::SET_COOKIE, "b=2".parse().unwrap());
    let reply = handshake.switching(&headers).unwrap();
    assert_eq!(
        single(reply.headers(), header::SEC_WEBSOCKET_EXTENSIONS).unwrap(),
        selected
    );
    assert_eq!(
        reply.headers().get_all(header::SET_COOKIE).iter().count(),
        2
    );
    headers.insert(
        header::SEC_WEBSOCKET_EXTENSIONS,
        "permessage-deflate; server_max_window_bits=13"
            .parse()
            .unwrap(),
    );
    assert!(handshake.switching(&headers).is_err());
}

#[test]
fn extension_parameters_follow_token_and_window_rules() {
    let mut req = request();
    req.headers_mut().insert(
        header::SEC_WEBSOCKET_EXTENSIONS,
        "permessage-deflate; server_no_context_takeover; server_max_window_bits=\"12\""
            .parse()
            .unwrap(),
    );
    let (_, handshake) = prepare(req).unwrap();
    let mut headers = HeaderMap::new();
    for (params, valid) in [
        ("server_max_window_bits=10", false),
        ("server_no_context_takeover", false),
        (
            "server_no_context_takeover; server_max_window_bits=\"10\"",
            true,
        ),
        (
            "server_no_context_takeover; server_max_window_bits=010",
            false,
        ),
        (
            "server_no_context_takeover; server_max_window_bits=\"10, x\"",
            false,
        ),
    ] {
        let field = format!("permessage-deflate; {params}");
        headers.insert(header::SEC_WEBSOCKET_EXTENSIONS, field.parse().unwrap());
        assert_eq!(handshake.switching(&headers).is_ok(), valid, "{field}");
    }
}

#[test]
fn rejects_unoffered_or_duplicate_subprotocols() {
    for selected in [&["Chat"][..], &["chat", "terminal"], &["terminal, chat"]] {
        let (_, handshake) = prepare(request()).unwrap();
        let mut headers = HeaderMap::new();
        for value in selected {
            headers.append(header::SEC_WEBSOCKET_PROTOCOL, value.parse().unwrap());
        }
        assert!(handshake.switching(&headers).is_err());
    }
}

#[test]
fn only_stream_no_error_is_a_clean_stop() {
    use dhttp::Http3ErrorCode::{NoError, RequestCancelled};
    assert!(upload_result(Err(NoError.stream("stop sending").into())).is_ok());
    assert!(upload_result(Err(NoError.connection("closed").into())).is_err());
    assert!(upload_result(Err(RequestCancelled.stream("cancelled").into())).is_err());
}

#[tokio::test(start_paused = true)]
async fn early_stop_before_headers_still_returns_rejection_body() {
    let (_, handshake) = prepare(request()).unwrap();
    let slots = Arc::new(Semaphore::new(1));
    let response = async {
        tokio::time::sleep(Duration::from_millis(10)).await;
        Ok(Response::builder()
            .status(403)
            .body(full_body("forbidden"))
            .unwrap())
    };
    let upload = future::ready(Err(dhttp::Http3ErrorCode::NoError.stream("stopped").into()));
    let reply = handshake
        .respond(
            (upload.boxed(), response.boxed()),
            permit(&slots),
            Instant::now() + HANDSHAKE_TIMEOUT,
        )
        .await
        .unwrap();
    assert_eq!(reply.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        reply.into_body().collect().await.unwrap().to_bytes(),
        "forbidden"
    );
}

const PING: &[u8] = b"\x89\x81\x01\x02\x03\x04\x40";
const PONG: &[u8] = b"\x8a\x01A";
const CLOSE: &[u8] = b"\x88\x00";
const MASKED_CLOSE: &[u8] = b"\x88\x80\x01\x02\x03\x04";

// Hyper performs a real HTTP/1.1 upgrade. The other duplex stream is the H3
// peer, with the upload and response driven independently as in exchange().
async fn pair() -> (DuplexStream, DuplexStream, Arc<Semaphore>) {
    let (mut client, server) = io::duplex(4096);
    let slots = Arc::new(Semaphore::new(1));
    let permit = permit(&slots);
    let (peers, mut accepted) = mpsc::channel(1);
    let service = service_fn(move |request: Request<Incoming>| {
        let permit = permit.clone();
        let peers = peers.clone();
        async move {
            assert!(is_upgrade_request(&request));
            let (connect, mut handshake) = prepare(request).unwrap();
            // Track the lifetime of the handshake header without extending it.
            let accept = Arc::<[u8]>::from(handshake.accept.as_bytes());
            let retained = Arc::downgrade(&accept);
            let tracked = bytes::Bytes::from_owner(accept);
            handshake.accept = HeaderValue::from_maybe_shared(tracked).unwrap();
            let (peer, local) = io::duplex(4096);
            let (reader, mut writer) = io::split(local);
            peers.send((peer, retained)).await.unwrap();
            let upload = async move {
                let mut body = connect.into_body();
                while let Some(frame) = body.frame().await {
                    writer.write_all(&frame?.into_data().unwrap()).await?;
                }
                writer.shutdown().await?;
                Ok(())
            };
            let download = StreamBody::new(ReaderStream::new(reader).map_ok(Frame::data));
            let response = Response::builder()
                .header(header::SEC_WEBSOCKET_PROTOCOL, "terminal")
                .header(header::SEC_WEBSOCKET_EXTENSIONS, "permessage-deflate")
                .body(box_body(download))
                .unwrap();
            handshake
                .respond(
                    (upload.boxed(), future::ready(Ok(response)).boxed()),
                    permit,
                    Instant::now() + HANDSHAKE_TIMEOUT,
                )
                .await
        }
    });
    let driver = tokio::spawn(
        http1::Builder::new()
            .serve_connection(TokioIo::new(server), service)
            .with_upgrades(),
    );
    client
        .write_all(
            concat!(
                "GET http://alice.dhttp.net/pty HTTP/1.1\r\n",
                "Host: alice.dhttp.net\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n",
                "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
                "Sec-WebSocket-Protocol: chat, terminal\r\n",
                "Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n",
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let (peer, retained) = accepted.recv().await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(client.read_u8().await.unwrap());
    }
    let head = String::from_utf8(head).unwrap();
    assert!(head.starts_with("HTTP/1.1 101 "));
    assert!(head.contains("sec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
    assert!(head.contains("sec-websocket-protocol: terminal"));
    assert!(head.contains("sec-websocket-extensions: permessage-deflate"));
    driver.await.unwrap().unwrap();
    assert_eq!(slots.available_permits(), 0);
    assert!(
        retained.upgrade().is_none(),
        "relay retained handshake metadata"
    );
    (client, peer, slots)
}

async fn expect_bytes(reader: &mut DuplexStream, expected: &[u8]) {
    let mut buf = vec![0; expected.len()];
    timeout(Duration::from_secs(1), reader.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(buf, expected);
}

async fn expect_eof(reader: &mut DuplexStream) {
    let mut rest = Vec::new();
    timeout(Duration::from_secs(1), reader.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert!(rest.is_empty());
}

#[tokio::test(start_paused = true)]
async fn idle_duplex_stays_open_and_client_fin_allows_a_final_reply() {
    let (mut client, mut peer, slots) = pair().await;
    advance(HANDSHAKE_TIMEOUT * 3).await;
    client.write_all(PING).await.unwrap();
    expect_bytes(&mut peer, PING).await;
    peer.write_all(PONG).await.unwrap();
    expect_bytes(&mut client, PONG).await;
    client.shutdown().await.unwrap();
    expect_eof(&mut peer).await;
    peer.write_all(CLOSE).await.unwrap();
    peer.shutdown().await.unwrap();
    expect_bytes(&mut client, CLOSE).await;
    expect_eof(&mut client).await;
    assert_eq!(slots.available_permits(), 1);
}

#[tokio::test(start_paused = true)]
async fn server_fin_allows_client_close_reply() {
    let (mut client, mut peer, slots) = pair().await;
    peer.write_all(CLOSE).await.unwrap();
    peer.shutdown().await.unwrap();
    expect_bytes(&mut client, CLOSE).await;
    expect_eof(&mut client).await;
    assert_eq!(slots.available_permits(), 0);
    client.write_all(MASKED_CLOSE).await.unwrap();
    client.shutdown().await.unwrap();
    expect_bytes(&mut peer, MASKED_CLOSE).await;
    expect_eof(&mut peer).await;
    assert_eq!(slots.available_permits(), 1);
}

#[tokio::test(start_paused = true)]
async fn half_close_in_either_direction_bounds_permit_lifetime() {
    for client_first in [true, false] {
        let (mut client, mut peer, slots) = pair().await;
        let (first, other) = if client_first {
            (&mut client, &mut peer)
        } else {
            (&mut peer, &mut client)
        };
        first.shutdown().await.unwrap();
        expect_eof(other).await;
        advance(CLOSE_GRACE / 2).await;
        assert_eq!(slots.available_permits(), 0);
        let _released = timeout(CLOSE_GRACE, slots.acquire())
            .await
            .unwrap()
            .unwrap();
    }
}
