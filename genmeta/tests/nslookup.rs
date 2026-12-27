use std::{
    fs,
    path::{Path, PathBuf},
    process::Output,
    time::{Duration, SystemTime},
};

use der::{
    Decode, Encode,
    asn1::{BitString, GeneralizedTime},
};
use qtls::{CertificateDer, PemObject, UnixTime};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    process::Command,
    time::timeout,
};
use x509_ocsp::{BasicOcspResponse, OcspGeneralizedTime, OcspResponse};

#[path = "common/upload_credentials.rs"]
mod credentials;

struct Cli {
    home: tempfile::TempDir,
    binary: PathBuf,
}

impl Cli {
    fn new(responder: Option<&TcpListener>) -> Self {
        let home = tempfile::tempdir().unwrap();
        let owner = "a".repeat(64);
        let names = [("alice", "alice.dhttp.net", owner.as_str())];
        if let Some(listener) = responder {
            let url = format!("http://{}/ocsp", listener.local_addr().unwrap());
            credentials::generate_with_responder(home.path(), &names, Some(&url));
        } else {
            credentials::generate(home.path(), &names);
        }
        fs::write(
            home.path().join("settings.toml"),
            "[default]\nname = \"alice.dhttp.net\"\n",
        )
        .unwrap();
        let binary = std::env::var_os("GMUTILS_PACKAGED_GENMETA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_genmeta")));
        assert!(binary.is_absolute() && binary.is_file(), "{binary:?}");
        Self { home, binary }
    }

    fn cache(&self) -> PathBuf {
        self.home.path().join("alice/ssl/stapling.ocsp")
    }

    // A new process per invocation is essential: TLS roots are process-wide.
    async fn run(&self, args: &[&str]) -> Output {
        let mut command = Command::new(&self.binary);
        command
            .current_dir(self.home.path())
            .env("DHTTP_HOME", self.home.path())
            .env("DHTTP_NIC_NAMES", "")
            .kill_on_drop(true)
            .args(args);
        timeout(Duration::from_secs(30), command.output())
            .await
            .unwrap_or_else(|_| panic!("CLI hung: {args:?}"))
            .unwrap()
    }

    async fn lookup(&self, flags: &[&str]) -> Output {
        self.run(&[&["nslookup", "127.0.0.1", "system"][..], flags].concat())
            .await
    }
}

fn resolved(output: Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.lines().any(|line| line == "127.0.0.1:443"),
        "{stdout}"
    );
}

fn rejected(output: Output, reason: &str) {
    assert!(!output.status.success(), "unexpected success for {reason}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(reason), "{stderr}");
    assert!(
        !stderr.contains("root certificates have not been configured"),
        "{stderr}"
    );
}

// Release jobs pass the absolute path extracted from the package to these same tests.
#[tokio::test]
async fn nslookup_initializes_multicast_dns_on_a_cold_start() {
    let cli = Cli::new(None);
    // Resolve a loopback literal without depending on a multicast peer.
    resolved(
        cli.run(&["nslookup", "127.0.0.1", "system,mdns", "--anonymous"])
            .await,
    );
}

#[tokio::test]
async fn nslookup_validates_cached_ocsp_on_a_cold_start() {
    let cli = Cli::new(None);
    let version = cli.run(&["--version"]).await;
    assert!(version.status.success());
    assert_eq!(
        String::from_utf8_lossy(&version.stdout).trim(),
        concat!("genmeta ", env!("CARGO_PKG_VERSION"))
    );
    let original = fs::read(cli.cache()).unwrap();
    // The fixture has a signed staple and no responder URI, so refresh cannot mask a failure.
    resolved(cli.lookup(&[]).await);
    resolved(cli.lookup(&["--id", "alice"]).await);
    rejected(
        cli.lookup(&["--id", "missing"]).await,
        "failed to load explicit identity",
    );
    assert_eq!(fs::read(cli.cache()).unwrap(), original);

    fs::write(cli.cache(), b"invalid").unwrap();
    for flags in [&[][..], &["--id", "alice"]] {
        rejected(cli.lookup(flags).await, "cannot refresh the OCSP staple");
    }
    resolved(cli.lookup(&["--anonymous"]).await);
    assert_eq!(fs::read(cli.cache()).unwrap(), b"invalid");
}

#[tokio::test]
async fn curl_and_proxy_validate_the_same_identity_before_connect_or_bind() {
    let cli = Cli::new(None);
    // Deliberately stop just after setup without connecting to a remote host or serving traffic.
    let commands: &[(&[&str], &str)] = &[
        (
            &["curl", "--dns", "system", "https://probe.dhttp.net/"],
            "DHTTP names require a DHTTP resolver",
        ),
        (
            &["proxy", "--dns", "system", "--listen", "invalid"],
            "invalid proxy listen address",
        ),
    ];
    for &(args, next_stage) in commands {
        rejected(cli.run(args).await, next_stage);
    }
    fs::write(cli.cache(), b"invalid").unwrap();
    for &(args, next_stage) in commands {
        rejected(cli.run(args).await, "cannot refresh the OCSP staple");
        rejected(
            cli.run(&[args, &["--anonymous"]].concat()).await,
            next_stage,
        );
    }
}

// Give a genuine signed response a short validity window. Verify its signature
// in that window before waiting for expiry, without changing the system clock.
async fn expired_staple(home: &Path, fresh: &[u8]) -> Vec<u8> {
    let bytes = OcspResponse::from_der(fresh)
        .unwrap()
        .response_bytes
        .unwrap();
    let mut response = BasicOcspResponse::from_der(bytes.response.as_bytes()).unwrap();
    let data = &mut response.tbs_response_data;
    let start = data.responses[0].this_update.0.to_unix_duration();
    let end = start + Duration::from_secs(1);
    data.responses[0].next_update = Some(OcspGeneralizedTime(
        GeneralizedTime::from_unix_duration(end).unwrap(),
    ));
    fs::write(home.join("response.der"), data.to_der().unwrap()).unwrap();
    credentials::openssl(
        home,
        &[
            "dgst",
            "-sha256",
            "-sign",
            "ca.key",
            "-out",
            "signature",
            "response.der",
        ],
    );
    response.signature = BitString::from_bytes(&fs::read(home.join("signature")).unwrap()).unwrap();
    let expired = OcspResponse::successful(response)
        .unwrap()
        .to_der()
        .unwrap();

    let chain = fs::read(home.join("alice/ssl/fullchain.crt")).unwrap();
    let certs = CertificateDer::pem_slice_iter(&chain)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    qtls::RootCerts::set([dhttp::DHTTP_ROOT_CA_DER.to_vec().into()]).unwrap();
    qtls::validate_ocsp(&expired, &certs, UnixTime::since_unix_epoch(start)).unwrap();
    if let Ok(wait) =
        (SystemTime::UNIX_EPOCH + end + Duration::from_secs(1)).duration_since(SystemTime::now())
    {
        tokio::time::sleep(wait).await;
    }
    let now = UnixTime::now();
    assert!(qtls::validate_ocsp(&expired, &certs, now).is_err());
    qtls::validate_ocsp(fresh, &certs, now).unwrap();
    expired
}

// Serve exactly one request. Without a reply, keep the socket open through
// DHTTP's own timeout; the outer process guard catches a missing timeout.
async fn refresh(cli: &Cli, listener: TcpListener, reply: Option<&[u8]>) -> Output {
    let lookup = cli.lookup(&[]);
    tokio::pin!(lookup);
    let request = async {
        let (socket, _) = listener.accept().await.unwrap();
        let reader = BufReader::new(socket);
        let mut lines = reader.lines();
        assert_eq!(
            lines.next_line().await.unwrap().unwrap(),
            "POST /ocsp HTTP/1.1"
        );
        let mut length = None;
        while let Some(line) = lines.next_line().await.unwrap() {
            if line.is_empty() {
                break;
            }
            if let Some((header, value)) = line.split_once(':')
                && header.eq_ignore_ascii_case("content-length")
            {
                length = Some(value.trim().parse::<usize>().unwrap());
            }
        }
        let mut reader = lines.into_inner();
        let mut body = vec![0; length.unwrap()];
        reader.read_exact(&mut body).await.unwrap();
        assert_eq!(
            x509_ocsp::OcspRequest::from_der(&body)
                .unwrap()
                .tbs_request
                .request_list
                .len(),
            1
        );
        reader.into_inner()
    };
    let mut socket = tokio::select! {
        socket = request => socket,
        output = &mut lookup => panic!("expected an OCSP request: {output:?}"),
    };
    drop(listener);
    if let Some(reply) = reply {
        let headers = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/ocsp-response\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            reply.len()
        );
        socket.write_all(headers.as_bytes()).await.unwrap();
        socket.write_all(reply).await.unwrap();
        socket.shutdown().await.unwrap();
    }
    lookup.await
}

#[tokio::test]
async fn expired_staple_is_refreshed_and_reused_after_restart() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cli = Cli::new(Some(&listener));
    let fresh = fs::read(cli.cache()).unwrap();
    let expired = expired_staple(cli.home.path(), &fresh).await;
    fs::write(cli.cache(), expired).unwrap();
    resolved(refresh(&cli, listener, Some(&fresh)).await);
    assert_eq!(fs::read(cli.cache()).unwrap(), fresh);
    // No responder is listening for the second process.
    resolved(cli.lookup(&["--id", "alice"]).await);
}

#[tokio::test]
async fn unreachable_responder_preserves_the_cache() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cli = Cli::new(Some(&listener));
    drop(listener);
    fs::write(cli.cache(), b"invalid").unwrap();
    rejected(cli.lookup(&[]).await, "cannot refresh the OCSP staple");
    assert_eq!(fs::read(cli.cache()).unwrap(), b"invalid");
}

#[tokio::test]
async fn invalid_responder_data_cannot_replace_the_cache() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cli = Cli::new(Some(&listener));
    fs::write(cli.cache(), b"invalid").unwrap();
    rejected(
        refresh(&cli, listener, Some(b"bad reply")).await,
        "cannot refresh the OCSP staple",
    );
    assert_eq!(fs::read(cli.cache()).unwrap(), b"invalid");
}

#[tokio::test]
async fn silent_responder_times_out_without_creating_a_cache() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cli = Cli::new(Some(&listener));
    fs::remove_file(cli.cache()).unwrap();
    rejected(
        refresh(&cli, listener, None).await,
        "OCSP responder timed out",
    );
    assert!(!cli.cache().exists());
}
