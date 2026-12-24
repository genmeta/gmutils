use std::{
    cell::RefCell,
    collections::BTreeSet,
    os::unix::fs::PermissionsExt,
    sync::{Arc, Mutex},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use genmeta_identity::home::IdentityProfile;
use http_body_util::{BodyExt, Full};
use qprotocol::Dock;
use sha2::{Digest, Sha256};

use super::*;
use crate::install::tests::HostResolver;

#[derive(Default)]
struct Host {
    requests: Vec<String>,
    nonces: BTreeSet<String>,
    stale: bool,
    missing_receipt: bool,
    pending: Option<Value>,
}

fn verify(parts: &http::request::Parts, body: &[u8]) -> String {
    let peer = parts
        .extensions
        .get::<dhttp::HandshakeSummary>()
        .unwrap()
        .remote
        .as_ref()
        .unwrap();
    assert_eq!(peer.name(), ALICE);
    let headers = &parts.headers;
    assert_eq!(parts.method, http::Method::POST);
    assert_eq!(headers["content-type"], "application/json");
    assert_eq!(headers["accept-version"], "=0.9.5");
    assert!(!headers.contains_key("pishoo-as") && !headers.contains_key("pishoo-sign-request"));
    assert_eq!(
        headers["content-digest"],
        format!("sha-256=:{}:", STANDARD.encode(Sha256::digest(body)))
    );
    let path = parts.uri.path_and_query().unwrap();
    let mut lines = vec![
        "\"@method\": POST".to_owned(),
        format!("\"@target-uri\": https://{ALICE}{path}"),
    ];
    let mut covered = vec!["@method", "@target-uri"];
    for key in [
        "content-type",
        "if-match",
        "accept-version",
        "content-digest",
    ] {
        if let Some(value) = headers.get(key) {
            covered.push(key);
            lines.push(format!("\"{key}\": {}", value.to_str().unwrap()));
        }
    }
    let params = headers["signature-input"]
        .to_str()
        .unwrap()
        .strip_prefix("op=")
        .unwrap();
    assert!(params.starts_with(&format!("(\"{}\");created=", covered.join("\" \""))));
    assert!(params.ends_with(&format!(";keyid=\"{}\";tag=\"pishoo.network.v1\"", owner())));
    let nonce = params
        .split_once(";nonce=\"")
        .unwrap()
        .1
        .split_once('"')
        .unwrap()
        .0;
    assert_eq!(nonce.len(), 32);
    lines.push(format!("\"@signature-params\": {params}"));
    let signature = STANDARD
        .decode(
            headers["signature"]
                .to_str()
                .unwrap()
                .strip_prefix("op=:")
                .unwrap()
                .strip_suffix(':')
                .unwrap(),
        )
        .unwrap();
    assert!(
        dhttp_identity::identity::verify_signature(
            peer.public_key().as_ref().into(),
            lines.join("\n").as_bytes(),
            &signature
        )
        .unwrap()
    );
    nonce.to_owned()
}

impl Host {
    fn handle(&mut self, parts: &http::request::Parts, body: &[u8], root: &Path) -> (u16, Value) {
        let path = parts.uri.path_and_query().unwrap().as_str();
        self.requests.push(path.into());
        if path == "/std/sys/pkg/list" {
            assert!(!parts.headers.contains_key("accept-version"));
            return (200, json!([row()]));
        }
        assert_eq!(parts.headers["accept-version"], "=0.9.5");
        if parts.method == http::Method::GET {
            assert!(!parts.headers.contains_key("signature"));
            let entry = match path {
                "/std/sys/pkg/agent?versions=all" => row(),
                "/std/sys/pkg/std/demo?versions=all" => {
                    json!({"id":"author.dhttp.net/std/demo","name":"std/demo","author":"author.dhttp.net","version":"1.2.3","network":{"version":0},"dependencies":[]})
                }
                _ => panic!("Unexpected request path"),
            };
            return (
                200,
                json!({"id":entry["id"],"default_version":entry["version"],"versions":[entry]}),
            );
        }
        assert!(self.nonces.insert(verify(parts, body)));
        let request: Value = serde_json::from_slice(body).unwrap();
        assert!(!String::from_utf8_lossy(body).contains("secret-test-material"));
        if path == "/std/sys/network/inspect" {
            assert!(!parts.headers.contains_key("if-match"));
            assert_eq!(
                request,
                json!({"name":"agent","version":"1.0.0","package_sha256":"b".repeat(64),"action":request["action"],"target":{"domain":"api.example"}})
            );
            let c = confirmation(request["action"].as_str().unwrap());
            self.pending = Some(c.clone());
            return (200, json!({"confirmation":c}));
        }
        assert_eq!(path, "/std/sys/network/commit");
        let c = self.pending.take().unwrap();
        assert_eq!(request["confirmation"], c);
        if self.stale {
            return (
                409,
                json!({"error":"network_confirmation_stale","message":"secret-test-material"}),
            );
        }
        if self.missing_receipt {
            return (200, Value::Null);
        }
        if let Some(import) = parts.headers.get("if-match") {
            let id = import
                .to_str()
                .unwrap()
                .strip_prefix("\"network-import-")
                .unwrap()
                .strip_suffix('"')
                .unwrap();
            let file = root.join(".network-secrets").join(format!("import-{id}"));
            let payload = fs::read(file).unwrap();
            assert_eq!(id, format!("{:x}", Sha256::digest(&payload)));
            let (meta, data) =
                payload[32..].split_at(payload[32..].iter().position(|b| *b == b'\n').unwrap());
            assert_eq!(
                serde_json::from_slice::<Value>(meta).unwrap(),
                json!({"policy":0,"purpose":"header","header_name":"authorization"})
            );
            assert_eq!(data, b"\nsecret-test-material");
            assert_eq!(request["policies"], c["current"][0]["policies"]);
            let mut result = receipt(&c, "allow");
            result["current"][0]["policies"][0]["materials"] = json!([{"purpose":"header","header_name":"authorization","material_ref":"d".repeat(64),"revision":1}]);
            return (200, result);
        }
        let effect = match c["action"].as_str().unwrap() {
            "deny" => "deny",
            "revoke" => "undecided",
            "allow" => "allow",
            _ => panic!("unexpected action"),
        };
        (200, receipt(&c, effect))
    }
}

#[tokio::test]
#[ignore = "run separately with OpenSSL 3, private test root and loopback QUIC sockets"]
async fn direct_terminal_reads_signs_commits_and_checks_unknown_results() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join(".dhttp");
    crate::test_credentials::generate(&home, &[("alice", ALICE, &owner())]);
    let peer = Dock::global()
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    dhttp::init().await.unwrap();
    let ca = fs::read(home.join("ca.crt")).unwrap();
    qtls::RootCerts::set(
        rustls_pemfile::certs(&mut ca.as_slice())
            .collect::<Result<Vec<_>, _>>()
            .unwrap(),
    )
    .unwrap();
    qdns::NameService::add(Arc::new(HostResolver(
        dhttp::resolve::EndpointAddr::direct(peer.socket().address()),
    )));
    let profile = IdentityProfile::try_from(home.join("alice")).unwrap();
    let endpoint = dhttp::Endpoint::from(
        qbase::endpoint::Endpoint::new(
            ALICE,
            profile.load_certificates().await.unwrap(),
            profile.load_private_key().await.unwrap(),
            profile.load_ocsp().await.unwrap(),
        )
        .unwrap(),
    );
    let host = Arc::new(Mutex::new(Host::default()));
    let _listener = endpoint
        .listen(
            dhttp::Scope::Loopback.into(),
            tower::service_fn({
                let host = host.clone();
                let root = profile.path().to_owned();
                move |request: http::Request<dhttp::Body>| {
                    let host = host.clone();
                    let root = root.clone();
                    async move {
                        let (parts, body) = request.into_parts();
                        let bytes = body.collect().await?.to_bytes();
                        let (status, response) = host.lock().unwrap().handle(&parts, &bytes, &root);
                        Ok::<_, dhttp::BoxError>(
                            http::Response::builder()
                                .status(status)
                                .header("server", "pishoo/0.9.5")
                                .header("content-type", "application/json")
                                .body(
                                    Full::new(bytes::Bytes::from(
                                        serde_json::to_vec(&response).unwrap(),
                                    ))
                                    .boxed_unsync(),
                                )
                                .unwrap(),
                        )
                    }
                }
            }),
        )
        .unwrap();
    let owner = local_owner(&endpoint).unwrap();
    let (_, pin) = package_list(&endpoint, &owner).await.unwrap();
    let client = Client {
        endpoint: &endpoint,
        owner: &owner,
        pin: &pin,
    };
    let path = profile.path();
    review(
        &endpoint,
        &owner,
        &pin,
        Lookup::Show("agent", Some("1.0.0")),
    )
    .await
    .unwrap();
    assert_eq!(host.lock().unwrap().requests.len(), 3);
    let receipt = json!({"id":"author.dhttp.net/agent","version":"1.0.0"});
    review(&endpoint, &owner, &pin, Lookup::Installed(&receipt))
        .await
        .unwrap();
    let rebound = json!({"id":"different.dhttp.net/agent","version":"1.0.0"});
    assert!(
        review(&endpoint, &owner, &pin, Lookup::Installed(&rebound))
            .await
            .is_err()
    );
    let prompts = RefCell::new(Vec::new());
    let ask = |s: &str| {
        prompts.borrow_mut().push(s.to_owned());
        Ok(())
    };
    let result = manage(&client, path, &Command::Allow(selection()), |_| {
        snafu::whatever!("cancel")
    })
    .await;
    assert!(result.is_err());
    assert_eq!(host.lock().unwrap().nonces.len(), 0);
    let result = manage(&client, path, &Command::Allow(selection()), |verb| {
        if verb == "commit" {
            snafu::whatever!("cancel")
        }
        Ok(())
    })
    .await;
    assert!(result.is_err());
    assert_eq!(host.lock().unwrap().nonces.len(), 1);
    for command in [
        Command::Allow(selection()),
        Command::Deny(selection()),
        Command::Revoke(selection()),
    ] {
        manage(&client, path, &command, ask).await.unwrap();
        assert_eq!(prompts.take(), ["read", "commit"]);
    }
    let file = path.join("local");
    fs::write(&file, b"secret-test-material").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let import = Command::Import {
        release: selection(),
        policy: 0,
        purpose: "header".into(),
        header_name: Some("Authorization".into()),
        file,
    };
    manage(&client, path, &import, ask).await.unwrap();
    assert_eq!(prompts.take(), ["read", "commit"]);
    assert_eq!(
        fs::read_dir(path.join(".network-secrets")).unwrap().count(),
        0
    );
    host.lock().unwrap().stale = true;
    let e = manage(&client, path, &Command::Deny(selection()), ask)
        .await
        .unwrap_err();
    let message = snafu::Report::from_error(e).to_string();
    assert!(
        message.contains("network_confirmation_stale") && !message.contains("secret-test-material")
    );
    assert_eq!(prompts.take(), ["read", "commit"]);
    host.lock().unwrap().stale = false;
    host.lock().unwrap().missing_receipt = true;
    let e = manage(&client, path, &Command::Revoke(selection()), ask)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("unknown"));
    assert_eq!(prompts.take(), ["read", "commit", "read"]);
    let host = host.lock().unwrap();
    assert_eq!(host.nonces.len(), 14);
    assert_eq!(
        host.requests
            .iter()
            .filter(|s| s.ends_with("/commit"))
            .count(),
        6
    );
    assert_eq!(host.requests.last().unwrap(), "/std/sys/network/inspect");
}

// Optional cross-repo entry point. Pishoo owns the temporary alice identity,
// the pinned 0.9.5 router, the WAZ and the lifetime of the loopback listener.
#[tokio::test]
#[ignore = "N24 only, run alone against a temporary Pishoo loopback host"]
async fn n24_direct_owner() {
    let home = PathBuf::from(std::env::var_os("N24_HOME").expect("N24 fixture home"));
    let addr: std::net::SocketAddr = std::env::var("N24_UDP")
        .expect("N24 loopback address")
        .parse()
        .unwrap();
    assert_eq!(addr.ip(), std::net::Ipv4Addr::LOCALHOST);
    assert_ne!(addr.port(), 0);
    dhttp::init().await.unwrap();
    qtls::RootCerts::set([dhttp::CertificateDer::from(
        fs::read(home.join("ca.der")).unwrap(),
    )])
    .unwrap();
    let _socket = Dock::global()
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    qdns::NameService::add(Arc::new(HostResolver(
        dhttp::resolve::EndpointAddr::direct(addr),
    )));
    let profile = IdentityProfile::try_from(home.join("alice")).unwrap();
    let endpoint = dhttp::Endpoint::from(
        qbase::endpoint::Endpoint::new(
            ALICE,
            profile.load_certificates().await.unwrap(),
            profile.load_private_key().await.unwrap(),
            profile.load_ocsp().await.unwrap(),
        )
        .unwrap(),
    );
    let owner = local_owner(&endpoint).unwrap();
    let (_, pin) = package_list(&endpoint, &owner).await.unwrap();
    assert_eq!(pin.release(), Some("0.9.5"));
    assert!(enabled(&pin));
    let client = Client {
        endpoint: &endpoint,
        owner: &owner,
        pin: &pin,
    };
    review(
        &endpoint,
        &owner,
        &pin,
        Lookup::Show("agent", Some("1.0.0")),
    )
    .await
    .unwrap();
    let command = Command::Allow(Selection {
        name: "agent".into(),
        version: "1.0.0".into(),
        target: "localhost".into(),
    });
    let prompts = RefCell::new(Vec::new());
    manage(&client, profile.path(), &command, |phase| {
        prompts.borrow_mut().push(phase.to_owned());
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(prompts.take(), ["read", "commit"]);
}
