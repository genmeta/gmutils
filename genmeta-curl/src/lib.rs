use std::io::{self, IsTerminal};

use futures::{StreamExt, stream::FusedStream};
use http::StatusCode;
use snafu::ResultExt;

mod cli;
mod client;
mod error;
mod progress;
#[cfg(test)]
#[path = "../tests/unit/readiness.rs"]
mod readiness_tests;
mod redirect;
mod request;
mod response;
mod timing;
mod verbose;
mod write_out;

pub use cli::Options;
pub use curl_error::Error;
use error as curl_error;
use progress::{ProgressMode, init_console};
use request::RequestPlan;
use timing::Timing;
use verbose::{CurlVerbose, StreamId};

pub fn display_identity(name: &str) -> std::borrow::Cow<'_, str> {
    let mut rendered = String::new();
    let mut copied = 0;
    let lowercase = name.to_ascii_lowercase();
    for (start, _) in lowercase.match_indices("dhttp.net") {
        let end = start + "dhttp.net".len();
        if name
            .as_bytes()
            .get(end)
            .is_some_and(|next| next.is_ascii_alphanumeric() || matches!(next, b'.' | b'_' | b'-'))
        {
            continue;
        }
        let begin = match start.checked_sub(1).map(|index| name.as_bytes()[index]) {
            Some(b'.') => start - 1,
            Some(previous)
                if previous.is_ascii_alphanumeric() || matches!(previous, b'_' | b'-') =>
            {
                continue;
            }
            _ => start,
        };
        rendered.push_str(&name[copied..begin]);
        rendered.push('~');
        copied = end;
    }
    if copied == 0 {
        std::borrow::Cow::Borrowed(name)
    } else {
        rendered.push_str(&name[copied..]);
        std::borrow::Cow::Owned(rendered)
    }
}

pub async fn run(mut options: Options) -> Result<(), Error> {
    init_console(&options);
    let progress_mode = ProgressMode::from_flags(
        options.silent,
        options.verbose,
        std::io::stderr().is_terminal(),
    );
    let session = client::setup_client(&mut options).await?;
    let verbose = CurlVerbose::stderr(options.verbose);
    let mut plan = RequestPlan::initial(&options);
    let mut redirect_count = 0;

    loop {
        let mut timing = Timing::new();
        let (mut writer, reader) = tokio::io::duplex(64 * 1024);
        let body = tokio_util::io::ReaderStream::new(reader)
            .map(|result| result.map(http_body::Frame::data));
        let request = plan
            .request_builder()
            .body(http_body_util::StreamBody::new(body))
            .context(curl_error::BuildRequestSnafu)?;
        let (sending, response) = match tokio::time::timeout(session.connect_timeout, async {
            let resolver = qdns::NameService::get();
            let uri = dhttp::expand_uri(session.endpoint.name(), plan.uri.clone())?;
            let name = lookup_name(&uri)?;
            let records = resolver.lookup(&name, "", None).await?;
            wait_for_path(dhttp::AddressBook::global(), records).await?;
            session.endpoint.exchange(request).await
        })
        .await
        {
            Ok(result) => result.context(curl_error::ConnectSnafu)?,
            Err(_) => return curl_error::TimedoutSnafu.fail(),
        };
        timing.mark_connected();
        verbose
            .request(StreamId::UNAVAILABLE, &plan)
            .context(curl_error::WriteVerboseSnafu)?;
        let upload = async {
            let produce = request::send_request_body(&plan, &mut writer, &verbose, progress_mode);
            let send = async { sending.await.context(curl_error::InitialMessageStreamSnafu) };
            tokio::try_join!(produce, send)?;
            verbose
                .request_sent()
                .context(curl_error::WriteVerboseSnafu)
        };
        let receive = async {
            let response = response.await.context(curl_error::ConnectSnafu)?;
            timing.mark_first_byte();
            let (parts, body) = response.into_parts();
            verbose
                .response(parts.status, &parts.headers)
                .context(curl_error::WriteVerboseSnafu)?;
            if options.location
                && parts.status.is_redirection()
                && parts.status != StatusCode::NOT_MODIFIED
            {
                if redirect_count >= options.max_redirs {
                    return curl_error::TooManyRedirectsSnafu.fail();
                }
                if let Some(target) = redirect::resolve_redirect(
                    parts.status,
                    &parts.headers,
                    &plan.uri,
                    &plan.method,
                )? {
                    drop(body);
                    return Ok(Some(target));
                }
            }
            response::fail_on_http_error(&options, parts.status)?;
            response::process_final_response(
                body,
                response::ResponseContext {
                    options: &options,
                    status: parts.status,
                    http_version: parts.version,
                    current_uri: &plan.uri,
                    current_method: &plan.method,
                    timing: &timing,
                    response_headers: &parts.headers,
                    verbose: &verbose,
                    progress_mode,
                },
            )
            .await?;
            Ok(None)
        };
        let target = transfer(upload, receive).await?;
        // A server may finish its response before the upload; dropping the writer cancels it.
        drop(writer);
        let Some(target) = target else { break };
        verbose
            .redirect_to(&target.uri)
            .context(curl_error::WriteVerboseSnafu)?;
        if target.switched_to_get {
            verbose
                .switch_to_get()
                .context(curl_error::WriteVerboseSnafu)?;
        }
        plan = plan.for_redirect(target);
        redirect_count += 1;
    }
    Ok(())
}

// Derive the same DNS name as DHTTP routing: a DHTTP :sequence is not a port.
fn lookup_name(uri: &http::Uri) -> dhttp::Result<String> {
    if uri
        .scheme_str()
        .is_some_and(|scheme| !matches!(scheme, "http" | "https" | "dhttp" | "ws" | "wss"))
    {
        return Err(dhttp::Error::InvalidRequest(
            "unsupported URI scheme".into(),
        ));
    }
    let host = uri
        .host()
        .ok_or_else(|| dhttp::Error::InvalidRequest("URI has no remote authority".into()))?;
    if host.contains('_')
        || !matches!(
            qtls::ServerName::try_from(host),
            Ok(qtls::ServerName::DnsName(_))
        )
    {
        return Err(dhttp::Error::InvalidRequest(format!(
            "invalid host: {host}"
        )));
    }
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    if host.ends_with(genmeta_identity::home::DHTTP_SUFFIX) {
        return Ok(host);
    }
    let target = uri
        .authority()
        .expect("a host has an authority")
        .as_str()
        .rsplit('@')
        .next()
        .unwrap();
    match target.rsplit_once(':') {
        Some((_, port)) => {
            let port = port
                .parse::<u16>()
                .ok()
                .filter(|port| *port != 0)
                .ok_or_else(|| {
                    dhttp::Error::InvalidRequest("URI port must be between 1 and 65535".into())
                })?;
            Ok(format!("{host}:{port}"))
        }
        None => Ok(host),
    }
}

// Network initialization starts STUN asynchronously. A short-lived command must
// wait for a local path matching its resolved target before initiating QUIC.
// This preflight and connection establishment share the caller's timeout.
async fn wait_for_path(
    addresses: &dhttp::AddressBook,
    records: qdns::RecordStream,
) -> io::Result<()> {
    let updates = std::sync::Arc::new(PathUpdates::default());
    let observe = addresses
        .clone()
        .change_then_publish_with_scope(updates.clone(), dhttp::Scopes::ALL);
    tokio::pin!(observe);
    let mut records = records.fuse();
    let mut mediated = Vec::new();
    let ready = |source: &qdns::Source, peer| {
        let registered = |local| {
            let Some(socket) = qprotocol::QuicProtocol::global().find_socket(local) else {
                return false;
            };
            qprotocol::Dock::global()
                .find_socket(socket.address())
                .is_some_and(|registered| std::sync::Arc::ptr_eq(&registered, &socket))
        };
        if let qdns::Source::Mdns { nic_ip } = source {
            return addresses.mdns_query(*nic_ip).is_some_and(|bound| {
                let local = qdns::EndpointAddr::direct(bound);
                local.can_connect_to(peer) && registered(local)
            });
        }
        addresses.matches(peer).into_iter().any(registered)
    };
    while !records.is_terminated() || !mediated.is_empty() {
        tokio::select! {
            biased;
            () = &mut observe, if !mediated.is_empty() => break,
            () = updates.0.notified(), if !mediated.is_empty() => {
                if mediated.iter().any(|(source, peer)| ready(source, *peer)) {
                    return Ok(());
                }
            }
            record = records.next(), if !records.is_terminated() => {
                if let Some((source, peer)) = record {
                    if ready(&source, peer) {
                        return Ok(());
                    }
                    if matches!(peer, qdns::EndpointAddr::Mediate { .. })
                        && peer.is_usable()
                        && !mediated.contains(&(source.clone(), peer))
                    {
                        mediated.push((source, peer));
                    }
                }
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotConnected,
        "DNS lookup did not yield an available local path",
    ))
}

#[derive(Debug, Default)]
struct PathUpdates(tokio::sync::Notify);

impl std::fmt::Display for PathUpdates {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("curl local path updates")
    }
}

impl qdns::Publish for PathUpdates {
    fn publish<'a>(
        &'a self,
        _: &mut dyn Iterator<Item = qdns::EndpointAddr>,
    ) -> qdns::PublishFuture<'a> {
        self.0.notify_one();
        Box::pin(async { Ok(()) })
    }
}

/// Poll upload and response consumption together; a completed response ends uploading.
/// Receiving has priority so an early HTTP rejection remains visible to the caller.
async fn transfer<U, R, T, E>(upload: U, receive: R) -> Result<T, E>
where
    U: std::future::Future<Output = Result<(), E>>,
    R: std::future::Future<Output = Result<T, E>>,
{
    tokio::pin!(upload, receive);
    tokio::select! {
        biased;
        response = &mut receive => response,
        uploaded = &mut upload => { uploaded?; receive.await },
    }
}

#[cfg(test)]
#[path = "../tests/unit/lib.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/unit/lib_transfer.rs"]
mod transfer_tests;
