use http::uri::{self, Uri};
use hyper::{Request, Response, body::Incoming, header};
use snafu::ResultExt;

use crate::Error;

/// Hop-by-hop headers that MUST NOT be forwarded to HTTP/3 (RFC 9110 §7.6.1,
/// RFC 9114 §4.2).
const HOP_BY_HOP_HEADERS: &[header::HeaderName] = &[
    header::CONNECTION,
    header::TRANSFER_ENCODING,
    header::TE,
    header::UPGRADE,
    header::HOST,
    // keep-alive and proxy-connection are not constants in http crate
];

/// Rewrite an HTTP/1.1 proxy request for forwarding over HTTP/3.
///
/// - Changes the URI scheme from `http` to `https` (HTTP/3 mandates TLS).
/// - Strips hop-by-hop headers that are illegal in HTTP/3.
fn rewrite_request_for_h3<B>(mut req: Request<B>) -> Request<B> {
    // Rewrite URI scheme: http → https
    let uri = req.uri().clone();
    let mut parts = uri.into_parts();
    parts.scheme = Some(uri::Scheme::HTTPS);
    if let Ok(new_uri) = Uri::from_parts(parts) {
        *req.uri_mut() = new_uri;
    }

    // Strip hop-by-hop headers
    let headers = req.headers_mut();
    for name in HOP_BY_HOP_HEADERS {
        headers.remove(name);
    }
    headers.remove("proxy-connection");
    headers.remove("keep-alive");

    *req.version_mut() = http::Version::HTTP_3;
    req
}

pub(super) type Exchange = (
    dhttp::BoxFuture<()>,
    dhttp::BoxFuture<Response<dhttp::Body>>,
);

/// Prepare both directions without coupling their lifetimes. HTTP and upgraded
/// WebSockets have different rules for when the upload may be cancelled.
pub(super) async fn exchange<B>(
    req: Request<B>,
    client: &Option<dhttp::Endpoint>,
) -> Result<Exchange, Error>
where
    B: hyper::body::Body<Data = bytes::Bytes> + Send + 'static,
    B::Error: Into<dhttp::BoxError>,
{
    let request = rewrite_request_for_h3(req);
    let endpoint = client.clone().unwrap_or_else(dhttp::Endpoint::anonymous);
    endpoint
        .exchange(request)
        .await
        .whatever_context("failed to open DHTTP request")
}

/// Forward a request while polling the upstream response concurrently with upload.
pub async fn forward_h3(
    req: Request<Incoming>,
    client: &Option<dhttp::Endpoint>,
) -> Result<Response<ForwardBody>, Error> {
    let (upload, response) = exchange(req, client).await?;
    let mut upload = tokio::spawn(async move {
        upload
            .await
            .whatever_context::<_, Error>("failed to upload DHTTP request body")
    });
    let mut response = std::pin::pin!(response);
    let (response_result, upload_pending) = tokio::select! {
        biased;
        response = &mut response => (response.whatever_context::<_, Error>("failed to receive DHTTP response"), true),
        uploaded = &mut upload => {
            let result = match uploaded {
                Ok(Ok(())) => response.await.whatever_context::<_, Error>("failed to receive DHTTP response"),
                Ok(Err(error)) => Err(error),
                Err(error) => Err(<Error as snafu::FromString>::without_source(format!("DHTTP upload task failed: {error}"))),
            };
            (result, false)
        }
    };
    let response = match response_result {
        Ok(response) => response,
        Err(error) => {
            upload.abort();
            return Err(error);
        }
    };
    let require_upload = response.status().is_success();
    let mut response = response.map(|body| ForwardBody {
        body,
        upload: upload_pending.then_some(upload),
        require_upload,
    });
    *response.version_mut() = http::Version::HTTP_11;
    Ok(response)
}

/// Keep uploading while hyper drains the response; dropping the response cancels upload.
pub struct ForwardBody {
    body: dhttp::Body,
    upload: Option<tokio::task::JoinHandle<Result<(), Error>>>,
    require_upload: bool,
}
impl Drop for ForwardBody {
    fn drop(&mut self) {
        if let Some(upload) = &self.upload {
            upload.abort();
        }
    }
}
impl hyper::body::Body for ForwardBody {
    type Data = bytes::Bytes;
    type Error = dhttp::BoxError;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        use std::{future::Future, task::Poll};
        if let Some(upload) = &mut self.upload
            && let Poll::Ready(result) = std::pin::Pin::new(upload).poll(cx)
        {
            self.upload = None;
            let failure = match result {
                Ok(Ok(())) => None,
                Ok(Err(error)) => Some(std::io::Error::other(error.to_string())),
                Err(error) => Some(std::io::Error::other(error)),
            };
            if let Some(error) = failure {
                if self.require_upload {
                    return Poll::Ready(Some(Err(Box::new(error))));
                }
                tracing::debug!(%error, "upstream rejected proxy upload");
            }
        }
        std::pin::Pin::new(&mut self.body).poll_frame(cx)
    }
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}

#[cfg(test)]
#[path = "../tests/unit/h3_forward.rs"]
mod tests;
