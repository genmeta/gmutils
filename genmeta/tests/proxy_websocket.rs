//! Exercise the proxy's HTTP/1.1 listener against a real, isolated DHTTP/3 endpoint.
use std::{fmt, net::SocketAddr, sync::Arc, time::Duration};

use bytes::Bytes;
use clap::Parser;
use dhttp::resolve::{self, EndpointAddr};
use futures::{FutureExt, StreamExt, stream};
use http::{Method, Request, Response, Version};
use http_body::Frame;
use http_body_util::{BodyExt, Full, StreamBody};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    time::{sleep, timeout},
};

#[path = "common/upload_credentials.rs"]
mod credentials;

#[derive(Debug)]
struct Loopback(EndpointAddr);

impl fmt::Display for Loopback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("proxy loopback fixture")
    }
}

impl resolve::Publish for Loopback {
    fn publish<'a>(
        &'a self,
        _: &mut dyn Iterator<Item = EndpointAddr>,
    ) -> resolve::PublishFuture<'a> {
        Box::pin(async { Ok(()) })
    }
}

impl resolve::Resolve for Loopback {
    fn lookup<'a>(
        &'a self,
        name: &'a str,
        _: &'a str,
        _: Option<resolve::Family>,
    ) -> resolve::ResolveFuture<'a> {
        async move {
            assert_eq!(name, "alice.dhttp.net");
            Ok(stream::iter([(resolve::Source::System, self.0)]).boxed())
        }
        .boxed()
    }
}

const PING: &[u8] = b"\x89\x81\x01\x02\x03\x04\x40";
const CLOSE: &[u8] = b"\x88\x00";
const MASKED_CLOSE: &[u8] = b"\x88\x80\x01\x02\x03\x04";

// A 256 KiB binary frame crosses both the socket and HTTP/3 buffer boundaries.
fn binary_frame(masked: bool) -> Vec<u8> {
    let size = 256 * 1024;
    let mut frame = vec![0x82, if masked { 0xff } else { 0x7f }];
    frame.extend_from_slice(&(size as u64).to_be_bytes());
    let mask = if masked { [1, 2, 3, 4] } else { [0; 4] };
    if masked {
        frame.extend_from_slice(&mask);
    }
    frame.extend((0..size).map(|i| i as u8 ^ mask[i % 4]));
    frame
}

fn full(data: &'static [u8]) -> dhttp::Body {
    Full::new(Bytes::from_static(data))
        .map_err(|never| match never {})
        .boxed_unsync()
}

async fn websocket(
    req: Request<dhttp::Body>,
    closing: mpsc::Sender<dhttp::Body>,
) -> Result<Response<dhttp::Body>, dhttp::BoxError> {
    assert_eq!(req.version(), Version::HTTP_3);
    assert_eq!(req.method(), Method::CONNECT);
    assert_eq!(req.uri().scheme_str(), Some("https"));
    assert_eq!(req.uri().host(), Some("alice.dhttp.net"));
    assert_eq!(req.uri().query(), Some("room=%2Ftest"));
    assert_eq!(
        req.extensions().get::<Arc<str>>().unwrap().as_ref(),
        "websocket"
    );
    assert_eq!(req.headers()["sec-websocket-version"], "13");
    assert_eq!(req.headers()["sec-websocket-protocol"], "chat");
    assert_eq!(req.headers()["authorization"], "Bearer test");
    for name in [
        "connection",
        "upgrade",
        "host",
        "sec-websocket-key",
        "x-hop",
    ] {
        assert!(!req.headers().contains_key(name));
    }

    let response = Response::builder().header("sec-websocket-protocol", "chat");
    match req.uri().path() {
        "/unoffered" => {
            assert!(!req.headers().contains_key("sec-websocket-extensions"));
            return Ok(response
                .header("sec-websocket-extensions", "permessage-deflate")
                .body(full(CLOSE))?);
        }
        "/denied" => {
            // Finish the request before the rejection headers arrive.
            drop(req);
            sleep(Duration::from_millis(50)).await;
            return Ok(Response::builder()
                .status(403)
                .header("content-length", "9")
                .body(full(b"forbidden"))?);
        }
        "/server-close" => {
            // End the response while the request is still accepting the client's reply.
            closing.send(req.into_body()).await.unwrap();
            return Ok(response.body(full(CLOSE))?);
        }
        "/stop" => {
            // Stop reading with H3_NO_ERROR, but keep the response open.
            drop(req);
            let last = stream::once(async {
                sleep(Duration::from_millis(250)).await;
                Ok::<_, dhttp::BoxError>(Frame::data(Bytes::from_static(CLOSE)))
            });
            return Ok(response.body(StreamBody::new(last).boxed_unsync())?);
        }
        "/binary" => {
            let reply = stream::once(async move {
                let input = req.into_body().collect().await?.to_bytes();
                assert!(input == binary_frame(true));
                Ok::<_, dhttp::BoxError>(Frame::data(Bytes::from(binary_frame(false))))
            });
            return Ok(response.body(StreamBody::new(reply).boxed_unsync())?);
        }
        "/chat" => {}
        other => panic!("unexpected WebSocket path {other}"),
    }

    // The response head must arrive before the client can send the first frame.
    let reply = stream::once(async move {
        let mut body = req.into_body();
        let mut ping = Vec::new();
        while ping.len() < PING.len() {
            let frame = body.frame().await.unwrap()?;
            ping.extend_from_slice(&frame.into_data().unwrap());
        }
        assert_eq!(ping, PING);
        Ok::<_, dhttp::BoxError>(Frame::data(Bytes::from_static(b"\x8a\x01A\x88\x00")))
    });
    Ok(response.body(StreamBody::new(reply).boxed_unsync())?)
}

async fn open(addr: SocketAddr, path: &str) -> TcpStream {
    let mut tcp = loop {
        match TcpStream::connect(addr).await {
            Ok(tcp) => break tcp,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                sleep(Duration::from_millis(10)).await;
            }
            Err(e) => panic!("proxy connection failed: {e}"),
        }
    };
    let request = format!(
        "GET http://alice~/{path}?room=%2Ftest HTTP/1.1\r\n\
         Host: alice~\r\nConnection: Upgrade, x-hop\r\nx-hop: drop\r\n\
         Upgrade: websocket\r\nAuthorization: Bearer test\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: chat\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    tcp.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(tcp.read_u8().await.unwrap());
    }
    let head = String::from_utf8(head).unwrap();
    if path == "unoffered" {
        assert!(head.starts_with("HTTP/1.1 502 "), "{head}");
        assert!(!head.to_ascii_lowercase().contains("sec-websocket-accept"));
    } else if path == "denied" {
        assert!(head.starts_with("HTTP/1.1 403 "), "{head}");
    } else {
        assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
        assert!(head.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
        assert!(
            head.to_ascii_lowercase()
                .contains("sec-websocket-protocol: chat")
        );
    }
    tcp
}

#[tokio::test]
#[ignore = "requires OpenSSL 3 and local TCP/UDP sockets; sets process-wide TLS roots and DNS"]
async fn http11_upgrade_roundtrips_over_dhttp3() {
    let home = tempfile::tempdir().unwrap();
    credentials::generate(
        home.path(),
        &[("alice", "alice.dhttp.net", &"a".repeat(64))],
    );
    let peer = qprotocol::Dock::global()
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    dhttp::init().await.unwrap();
    let ca = std::fs::read(home.path().join("ca.crt")).unwrap();
    qtls::RootCerts::set(
        rustls_pemfile::certs(&mut ca.as_slice())
            .collect::<Result<Vec<_>, _>>()
            .unwrap(),
    )
    .unwrap();
    resolve::NameService::add(Arc::new(Loopback(EndpointAddr::direct(
        peer.socket().address(),
    ))));
    let server = genmeta_identity::endpoint::load(&home.path().join("alice"))
        .await
        .unwrap();
    let (closing, mut replies) = mpsc::channel(1);
    let _listener = server
        .listen(
            dhttp::Scope::Loopback.into(),
            tower::service_fn(move |req| websocket(req, closing.clone())),
        )
        .unwrap();

    let addr = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let mut options = genmeta_proxy::Options::parse_from([
        "genmeta-proxy",
        "--anonymous",
        "--listen",
        &addr.to_string(),
    ]);
    options.dns.clear();
    let client = async {
        let mut tcp = open(addr, "chat").await;
        tcp.write_all(PING).await.unwrap();
        let mut reply = Vec::new();
        tcp.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"\x8a\x01A\x88\x00");
        drop(tcp);

        let mut tcp = open(addr, "server-close").await;
        let mut close = Vec::new();
        tcp.read_to_end(&mut close).await.unwrap();
        assert_eq!(close, CLOSE);
        tcp.write_all(MASKED_CLOSE).await.unwrap();
        tcp.shutdown().await.unwrap();
        let reply = replies
            .recv()
            .await
            .unwrap()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(reply, MASKED_CLOSE);

        let mut tcp = open(addr, "binary").await;
        tcp.write_all(&binary_frame(true)).await.unwrap();
        tcp.shutdown().await.unwrap();
        let mut reply = Vec::new();
        tcp.read_to_end(&mut reply).await.unwrap();
        assert!(reply == binary_frame(false));

        let mut tcp = open(addr, "stop").await;
        // Give the peer's STOP_SENDING time to arrive before the next upload.
        sleep(Duration::from_millis(70)).await;
        tcp.write_all(PING).await.unwrap();
        let mut last = Vec::new();
        tcp.read_to_end(&mut last).await.unwrap();
        assert_eq!(last, CLOSE);

        drop(open(addr, "unoffered").await);
        let mut tcp = open(addr, "denied").await;
        let mut error = [0; 9];
        tcp.read_exact(&mut error).await.unwrap();
        assert_eq!(&error, b"forbidden");
    };
    tokio::select! {
        result = genmeta_proxy::run(options) => panic!("proxy exited: {result:?}"),
        result = timeout(Duration::from_secs(15), client) => result.expect("WebSocket roundtrip stalled"),
    }
}
