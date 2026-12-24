use std::{collections::BTreeMap, path::Path, sync::Arc};

use base64::{Engine as _, engine::general_purpose::STANDARD};

use super::*;
use crate::{
    loopback::{PeerResolver, endpoint},
    package::{bounded_read, manifest_identity, signature_envelope},
    test_credentials as credentials,
};

#[test]
fn catalogue_preflight_rejects_the_legacy_store_protocol() {
    let response = |value: Value| http::Response::new(serde_json::to_vec(&value).unwrap());
    assert!(check_catalogue(&response(json!({"packages":[],"total":0}))).is_ok());
    let package = json!({"author":"std.dhttp.net","author_owner_hash":"a".repeat(64),
        "download_path":"/store/v1/packages/std.dhttp.net/profile/versions/1.0.0/package.waz"});
    assert!(check_catalogue(&response(json!({"packages":[package.clone()],"total":1}))).is_ok());
    let mut legacy = package;
    legacy["publisher"] = legacy["author"].clone();
    assert!(check_catalogue(&response(json!({"packages":[legacy],"total":1}))).is_err());
    for invalid in [
        json!({}),
        json!({"packages":[],"total":1}),
        json!({"packages":[{"publisher":"std.dhttp.net","download_path":"package.pkg"}],"total":1}),
    ] {
        assert!(check_catalogue(&response(invalid)).is_err());
    }
}

#[test]
fn upload_cli_accepts_only_the_designed_arguments() {
    use clap::Parser;
    for args in [
        vec!["jade", "publish"],
        vec!["jade", "publish", "."],
        vec!["jade", "publish", "jade.toml"],
        vec!["jade", "publish", "package.waz"],
        vec!["jade", "publish", "package.waz", "--json"],
    ] {
        assert!(matches!(
            crate::Cli::try_parse_from(args).unwrap().options,
            crate::cli::Command::Publish { .. }
        ));
    }
    assert!(crate::Cli::try_parse_from(["jade", "publish", "--prepare"]).is_err());
    assert!(crate::Cli::try_parse_from(["jade", "build", "--signing-sequence", "1"]).is_err());
    assert!(crate::Cli::try_parse_from(["jade", "publish", "--signing-sequence", "1"]).is_ok());
    for flag in [
        "--kind",
        "--name",
        "--version",
        "--store",
        "--source",
        "--force",
        "--home",
    ] {
        assert!(
            crate::Cli::try_parse_from(["jade", "publish", "package.waz", flag, "override"])
                .is_err(),
            "{flag}"
        );
    }
    for (flag, kind) in [
        ("--help", clap::error::ErrorKind::DisplayHelp),
        ("--version", clap::error::ErrorKind::DisplayVersion),
    ] {
        assert_eq!(
            crate::Cli::try_parse_from(["jade", "publish", flag])
                .unwrap_err()
                .kind(),
            kind
        );
    }
}

fn metadata(kind: &str, name: &str, dependencies: Value) -> Value {
    let mut value = json!({"id":format!("alice.dhttp.net/{name}"),"author":"alice.dhttp.net","name":name,
        "version":"1.0.0","kind":kind,"title":"Upload test","description":"Test package","license":"MIT",
        "changelog":"Initial release; compatible data","dependencies":dependencies});
    if kind == "app" {
        value["entry"] = "/".into();
    }
    value
}

fn build(metadata: &Value, authority: Option<&dhttp::LocalAuthority>, content: &str) -> Vec<u8> {
    let mut package = json!({
        "author": metadata["author"], "name": metadata["name"], "version": metadata["version"],
        "title": metadata["title"], "description": metadata["description"], "license": metadata["license"],
        "release-notes": metadata["changelog"],
    });
    if let Some(repository) = metadata.get("repository") {
        package["repository"] = repository.clone();
    }
    let mut manifest =
        json!({"format":"waz/2", "package":package, "dependencies":metadata["dependencies"]});
    let mut files = BTreeMap::new();
    if metadata["kind"] == "lib" {
        let doc = serde_json::to_vec(&json!({
            "openapi":"3.1.0","info":{"title":"Upload API","description":content,"version":"1.0.0"},
            "paths":{"/page":{"get":{"operationId":"readPage","summary":"Read page","responses":{"200":{"description":"OK"}}}}}
        })).unwrap();
        let backend = crate::pack::embedded_openapi(
            include_bytes!("../fixtures/upload-handler.wasm").to_vec(),
            Some(&doc),
        )
        .unwrap();
        let path = format!("wasm/{}.wasm", metadata["name"].as_str().unwrap());
        manifest["wasm"] = path.clone().into();
        files.insert(path, backend);
    } else {
        manifest["web"] = "web".into();
        files.insert("web/index.html".into(), content.as_bytes().to_vec());
    }
    files.insert(
        "manifest.toml".into(),
        toml::to_string_pretty(&manifest).unwrap().into_bytes(),
    );
    if let Some(authority) = authority {
        let payload = crate::archive::waz_payload(&files).unwrap();
        let mut input = b"pishoo-waz-signature-v2\0".to_vec();
        for i in (0..payload.len()).step_by(2) {
            input.push(u8::from_str_radix(&payload[i..i + 2], 16).unwrap());
        }
        let signature = authority
            .sign(qtls::SignatureScheme::ECDSA_NISTP384_SHA384, &input)
            .unwrap();
        let envelope = json!({"signature":{"version":1,
            "certificates":authority.certificates().iter().map(|c|STANDARD.encode(c.as_ref())).collect::<Vec<_>>(),
            "value":STANDARD.encode(signature)}});
        files
            .get_mut("manifest.toml")
            .unwrap()
            .extend_from_slice(toml::to_string_pretty(&envelope).unwrap().as_bytes());
    }
    crate::archive::waz_write(&files).unwrap()
}

fn local(name: &str, owner: &str) -> dhttp::LocalAuthority {
    let (certificates, key) = crate::test_credentials::developer(name, owner);
    dhttp::LocalAuthority::new(
        &qtls::default_provider(),
        Arc::from(name),
        certificates,
        key,
        vec![1],
    )
    .unwrap()
}

fn release(metadata: &Value, bytes: &[u8], owner: &str) -> Value {
    let mut value = metadata.clone();
    value["author_owner_hash"] = owner.into();
    value["package_sha256"] = digest(bytes).into();
    value["size"] = bytes.len().into();
    for key in ["kind", "entry", "host"] {
        value.as_object_mut().unwrap().remove(key);
    }
    value["download_path"] = format!("{}/package.waz", version_path(metadata).unwrap()).into();
    value["status"] = "published".into();
    if let Ok(envelope) = signature_envelope(bytes) {
        value["signer_certificates"] = envelope["certificates"].clone();
    }
    value
}

#[test]
fn paths_and_protocol_proofs_are_exact() {
    for kind in ["app", "lib"] {
        let metadata = metadata(kind, "note", json!([]));
        let bytes = build(&metadata, None, "test");
        let path = version_path(&metadata).unwrap();
        assert_eq!(
            path,
            "/store/v1/packages/alice.dhttp.net/note/versions/1.0.0"
        );
        let proof = release(&metadata, &bytes, &"a".repeat(64));
        let response = http::Response::new(serde_json::to_vec(&proof).unwrap());
        assert!(release_metadata(&response, &metadata, &"a".repeat(64)).is_ok());
        for (key, invalid) in [
            ("id", json!("alice.dhttp.net/other")),
            ("kind", json!("bogus")),
            ("author", json!("bob.dhttp.net")),
            ("version", json!("2.0.0")),
            ("status", json!("pending")),
            ("status", json!("yanked")),
            ("size", json!(0)),
            ("size", json!(PACKAGE_LIMIT + 1)),
            ("package_sha256", json!("xyz")),
            ("author_owner_hash", json!("b".repeat(64))),
            ("download_path", json!("https://evil.example/package.waz")),
            ("download_path", json!(format!("{path}/../app.waz"))),
        ] {
            let mut bad = proof.clone();
            bad[key] = invalid;
            assert!(
                release_metadata(
                    &http::Response::new(serde_json::to_vec(&bad).unwrap()),
                    &metadata,
                    &"a".repeat(64)
                )
                .is_err(),
                "{key}"
            );
        }
    }
    for name in ["../bad", "a//b", "Bad", "a%2fb", "", "name?x", "name#x"] {
        assert!(version_path(&metadata("app", name, json!([]))).is_err());
    }
    for version in [
        "latest",
        "01.0.0",
        "1.0",
        "1.0.0-rc",
        "1.0.0+meta",
        "1.0.0/evil",
    ] {
        let mut value = metadata("app", "note", json!([]));
        value["version"] = version.into();
        assert!(version_path(&value).is_err());
    }
}

#[test]
fn parses_manifest_without_treating_it_as_verified_and_preserves_payload_identity() {
    let owner = "a".repeat(64);
    let alice = local("alice.dhttp.net", &owner);
    let rotated = local("alice.dhttp.net", &owner);
    for kind in ["app", "lib"] {
        let metadata = metadata(kind, "note", json!([]));
        let original = build(&metadata, Some(&alice), "test");
        let resigned = build(&metadata, Some(&rotated), "test");
        let files = crate::archive::waz_read(&original).unwrap();
        let document = crate::archive::waz_manifest(&files).unwrap();
        assert_eq!(manifest_identity(&document).unwrap()["id"], metadata["id"]);
        assert_ne!(digest(&original), digest(&resigned));
        assert_eq!(
            payload_digest(&original).unwrap(),
            payload_digest(&resigned).unwrap()
        );
        assert_ne!(
            payload_digest(&original).unwrap(),
            payload_digest(&build(&metadata, Some(&alice), "different")).unwrap()
        );
        let chain = package_certificates(&original).unwrap();
        assert!(verify_author(&metadata, &chain, &alice).is_ok());
        assert!(
            verify_author(&metadata, &chain, &rotated).is_ok(),
            "same-owner key rotation is allowed"
        );
        let mut wrong = metadata.clone();
        wrong["author"] = "bob.dhttp.net".into();
        assert!(verify_author(&wrong, &chain, &alice).is_err());
    }
    assert!(manifest_identity(&json!({})).is_err());
}

#[test]
fn package_inspection_rejects_unknown_manifest_fields() {
    let source = metadata("app", "note", json!([]));
    let mut files = crate::archive::waz_read(&build(&source, None, "test")).unwrap();
    let mut manifest = crate::archive::waz_manifest(&files).unwrap();
    manifest["host"] = true.into();
    files.insert(
        "manifest.toml".into(),
        toml::to_string_pretty(&manifest).unwrap().into_bytes(),
    );
    let bytes = crate::archive::waz_write(&files).unwrap();
    assert!(crate::package::inspect_contents(&bytes).is_err());
}

#[tokio::test]
async fn snapshot_is_bounded_and_survives_original_replacement() {
    let directory = tempfile::tempdir().unwrap();
    assert!(read_snapshot(directory.path()).await.is_err());
    let path = directory.path().join("input.waz");
    std::fs::write(&path, b"original").unwrap();
    let snapshot = read_snapshot(&path).await.unwrap();
    std::fs::write(&path, b"changed").unwrap();
    assert_eq!(snapshot, b"original");
    let file = std::fs::File::create(&path).unwrap();
    file.set_len(PACKAGE_LIMIT as u64 + 1).unwrap();
    assert!(read_snapshot(&path).await.is_err());
    assert!(bounded_read(b"12345".as_slice(), 4, "test").await.is_err());
    #[cfg(unix)]
    {
        let link = directory.path().join("symlink");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(read_snapshot(&link).await.is_err());
        let fifo = directory.path().join("fifo");
        let output = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(
            tokio::time::timeout(Duration::from_secs(1), read_snapshot(&fifo))
                .await
                .unwrap()
                .is_err()
        );
    }
}

fn body(bytes: Vec<u8>) -> dhttp::Body {
    http_body_util::Full::new(bytes::Bytes::from(bytes))
        .map_err(Into::into)
        .boxed_unsync()
}

fn response(status: StatusCode, value: Value) -> http::Response<dhttp::Body> {
    http::Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(body(serde_json::to_vec(&value).unwrap()))
        .unwrap()
}

#[tokio::test]
#[ignore = "requires OpenSSL and local UDP socket permission"]
async fn real_http3_publish_retry_dependencies_and_read_only_recovery() {
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    use qprotocol::Dock;
    let root = tempfile::tempdir().unwrap();
    let owner = "a".repeat(64);
    credentials::generate(
        root.path(),
        &[
            ("store", STORE_NAME, STORE_OWNER),
            ("alice", "alice.dhttp.net", &owner),
            ("rotated", "alice.dhttp.net", &owner),
            ("wrong", "wrong.dhttp.net", &"b".repeat(64)),
        ],
    );
    let ca = std::fs::read(root.path().join("ca.crt")).unwrap();
    let peer = Dock::global()
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    dhttp::init().await.unwrap();
    qtls::RootCerts::set(
        rustls_pemfile::certs(&mut ca.as_slice())
            .collect::<Result<Vec<_>, _>>()
            .unwrap(),
    )
    .unwrap();
    dhttp::resolve::NameService::add(Arc::new(PeerResolver(
        dhttp::resolve::EndpointAddr::direct(peer.socket().address()),
        STORE_NAME,
    )));
    let store = endpoint(root.path(), "store", STORE_NAME).await;
    let client = endpoint(root.path(), "alice", "alice.dhttp.net").await;
    // Sign packages with trusted developer credentials, independently of the
    // ordinary TLS credentials generated for the loopback transport fixture.
    let authority = local("alice.dhttp.net", &owner);
    let rotated_authority = local("alice.dhttp.net", &owner);
    let upload_authority = client.local_authority().unwrap().unwrap();
    let packages = Arc::new(Mutex::new(BTreeMap::<String, (Vec<u8>, Value)>::new()));
    let puts = Arc::new(AtomicUsize::new(0));
    let gets = Arc::new(AtomicUsize::new(0));
    let listening = store.listen(dhttp::Scope::Loopback.into(), tower::service_fn({
        let packages = packages.clone(); let puts = puts.clone(); let gets = gets.clone();
        let owner = owner.clone();
        move |request: http::Request<dhttp::Body>| {
            let packages = packages.clone(); let puts = puts.clone(); let gets = gets.clone(); let owner = owner.clone();
            async move {
                let path = request.uri().path().to_owned();
                let method = request.method().clone();
                let remote = request.extensions().get::<dhttp::HandshakeSummary>().unwrap().remote.clone().unwrap();
                assert_eq!(remote.name(), "alice.dhttp.net");
                if method == http::Method::GET {
                    if path == "/store/v1/packages" {
                        let saved = packages.lock().unwrap();
                        return Ok::<_, dhttp::BoxError>(response(StatusCode::OK, json!({
                            "packages":saved.values().take(1).map(|(_, m)|m.clone()).collect::<Vec<_>>(),
                            "total":saved.len()
                        })));
                    }
                    gets.fetch_add(1, Ordering::SeqCst);
                    let download = path.ends_with(".waz");
                    let key = if download { path.rsplit_once('/').unwrap().0 } else { path.as_str() };
                    let saved = packages.lock().unwrap().get(key).cloned();
                    return Ok::<_, dhttp::BoxError>(match saved {
                        None => response(StatusCode::NOT_FOUND, json!({"error":"not_found"})),
                        Some((_, metadata)) if download && metadata["status"] == "yanked" => response(StatusCode::GONE, json!({"error":"yanked"})),
                        Some((bytes, _)) if download => http::Response::builder().header(header::CONTENT_TYPE, "application/zip").body(body(bytes)).unwrap(),
                        Some((_, metadata)) => response(StatusCode::OK, metadata),
                    });
                }
                assert_eq!(method, http::Method::PUT);
                puts.fetch_add(1, Ordering::SeqCst);
                assert_eq!(request.headers()[header::CONTENT_TYPE], "application/zip");
                let bytes = request.into_body().collect().await?.to_bytes().to_vec();
                let metadata = inspect_package(&bytes)?;
                assert_eq!(version_path(&metadata).unwrap(), path);
                assert_eq!(owner_hash(&package_certificates(&bytes).unwrap()).unwrap(), owner_hash(remote.certificates()).unwrap());
                let proof = release(&metadata, &bytes, &owner);
                let mut saved = packages.lock().unwrap();
                if saved.contains_key(&path) {
                    return Ok(response(StatusCode::CONFLICT, json!({"code":"package_version_conflict","message":"version already uploaded"})));
                }
                for dependency in metadata["dependencies"].as_array().unwrap() {
                    if !saved.values().any(|(_, release)| release["name"] == dependency["name"] && release["version"] == dependency["version"] && release["status"] == "published") {
                        return Ok(response(StatusCode::UNPROCESSABLE_ENTITY, json!({"error":"dependency_unavailable",
                            "message":format!("Package {}@{} is missing or withdrawn", dependency["name"].as_str().unwrap(), dependency["version"].as_str().unwrap())})));
                    }
                }
                if metadata["name"] != "unsaved" { saved.insert(path.clone(), (bytes, proof.clone())); }
                if metadata["name"] == "lost" || metadata["name"] == "unsaved" {
                    return Ok(response(StatusCode::INTERNAL_SERVER_ERROR, json!({"error":"response_lost"})));
                }
                if metadata["name"] == "redirect" {
                    return Ok(http::Response::builder().status(StatusCode::TEMPORARY_REDIRECT)
                        .header(header::LOCATION, "https://evil.invalid/package").body(body(vec![])).unwrap());
                }
                if metadata["name"] == "trailer" {
                    let mut trailers = http::HeaderMap::new();
                    trailers.insert("x-upload-test", HeaderValue::from_static("trailer"));
                    let frames = futures::stream::iter([Ok::<_, dhttp::BoxError>(http_body::Frame::data(bytes::Bytes::from(serde_json::to_vec(&proof).unwrap()))),
                        Ok(http_body::Frame::trailers(trailers))]);
                    return Ok(http::Response::builder().status(StatusCode::CREATED).header(header::CONTENT_TYPE,"application/json")
                        .body(http_body_util::StreamBody::new(frames).boxed_unsync()).unwrap());
                }
                Ok(response(StatusCode::CREATED, proof))
            }
        }
    })).unwrap();
    for kind in ["app", "lib"] {
        let metadata = metadata(kind, &format!("note-{kind}"), json!([]));
        let bytes = build(&metadata, Some(&authority), "test");
        let checked = inspect_package(&bytes).unwrap();
        verify_author(
            &checked,
            &package_certificates(&bytes).unwrap(),
            &upload_authority,
        )
        .unwrap();
        assert_eq!(
            publish(&client, &bytes, &checked, &owner).await.unwrap()["outcome"],
            "published"
        );
        assert_eq!(
            publish(&client, &bytes, &checked, &owner)
                .await
                .unwrap_err()
                .code,
            "E_VERSION_CONFLICT"
        );
        let rotated_package = build(&metadata, Some(&rotated_authority), "test");
        assert!(
            verify_author(
                &checked,
                &package_certificates(&rotated_package).unwrap(),
                &upload_authority
            )
            .is_ok(),
            "same-owner signing key rotation remains valid for upload"
        );
        // A CLI run loads one author endpoint. Same-name endpoints share a
        // connection pool, so test resigning with its retained real credentials.
        let resigned = build(&metadata, Some(&authority), "test");
        assert_ne!(digest(&bytes), digest(&resigned));
        let before = gets.load(Ordering::SeqCst);
        assert_eq!(
            publish(&client, &resigned, &checked, &owner)
                .await
                .unwrap_err()
                .code,
            "E_VERSION_CONFLICT"
        );
        assert_eq!(
            gets.load(Ordering::SeqCst),
            before,
            "duplicate rejection only reads the catalogue"
        );
        assert!(
            publish(
                &client,
                &build(&metadata, Some(&authority), "changed"),
                &checked,
                &owner
            )
            .await
            .unwrap_err()
            .to_string()
            .contains("409")
        );
        let unsigned = build(&metadata, None, "test");
        assert!(inspect_package(&unsigned).is_err());
        let mut tampered = bytes.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(inspect_package(&tampered).is_err());
    }
    let dependency = json!([{"name":"backend","version":"1.0.0"}]);
    for kind in ["app", "lib"] {
        let metadata = metadata(kind, &format!("parent-{kind}"), dependency.clone());
        let bytes = build(&metadata, Some(&authority), "parent");
        let error = publish(&client, &bytes, &metadata, &owner)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("backend@1.0.0"), "{error}");
    }
    // Any published Pkg can satisfy an exact package dependency.
    let lib = metadata("app", "backend", json!([]));
    publish(
        &client,
        &build(&lib, Some(&authority), "frontend"),
        &lib,
        &owner,
    )
    .await
    .unwrap();
    for kind in ["app", "lib"] {
        let parent = metadata(kind, &format!("parent-{kind}"), dependency.clone());
        assert_eq!(
            publish(
                &client,
                &build(&parent, Some(&authority), "parent"),
                &parent,
                &owner
            )
            .await
            .unwrap()["outcome"],
            "published"
        );
    }
    packages
        .lock()
        .unwrap()
        .get_mut(&version_path(&lib).unwrap())
        .unwrap()
        .1["status"] = "yanked".into();
    let blocked = metadata("app", "blocked", dependency);
    assert!(
        publish(
            &client,
            &build(&blocked, Some(&authority), "parent"),
            &blocked,
            &owner
        )
        .await
        .is_err()
    );
    assert!(
        publish(
            &client,
            &build(&lib, Some(&authority), "frontend"),
            &lib,
            &owner
        )
        .await
        .unwrap_err()
        .code
            == "E_VERSION_CONFLICT"
    );
    for name in ["lost", "unsaved", "redirect", "trailer"] {
        let metadata = metadata("app", name, json!([]));
        let before = puts.load(Ordering::SeqCst);
        let get_before = gets.load(Ordering::SeqCst);
        let result = publish(
            &client,
            &build(&metadata, Some(&authority), "test"),
            &metadata,
            &owner,
        )
        .await;
        assert_eq!(
            puts.load(Ordering::SeqCst),
            before + 1,
            "never repeat PUT automatically"
        );
        if name == "lost" || name == "trailer" {
            assert_eq!(result.unwrap()["outcome"], "published");
        } else if name == "unsaved" {
            assert_eq!(result.unwrap_err().code, "E_PUBLISH_OUTCOME_UNKNOWN");
        } else {
            assert!(result.unwrap_err().to_string().contains("307"));
        }
        assert_eq!(
            gets.load(Ordering::SeqCst),
            get_before + usize::from(name != "redirect")
        );
    }
    let mut snapshot_metadata = metadata("app", "snapshot", json!([]));
    snapshot_metadata["repository"] = "https://github.com/genmeta/upload-test".into();
    let snapshot_bytes = build(&snapshot_metadata, Some(&authority), "original");
    let input = root.path().join("snapshot.waz");
    std::fs::write(&input, &snapshot_bytes).unwrap();
    let snapshot = read_snapshot(&input).await.unwrap();
    let checked = inspect_package(&snapshot).unwrap();
    assert_eq!(checked["repository"], snapshot_metadata["repository"]);
    std::fs::write(
        &input,
        build(&snapshot_metadata, Some(&authority), "changed"),
    )
    .unwrap();
    publish(&client, &snapshot, &checked, &owner).await.unwrap();
    let proof = get(&client, &version_path(&checked).unwrap(), false)
        .await
        .unwrap();
    let proof: Value = serde_json::from_slice(proof.body()).unwrap();
    assert_eq!(proof["repository"], checked["repository"]);
    assert_eq!(proof["package_sha256"], digest(&snapshot_bytes));
    assert_ne!(
        proof["package_sha256"],
        digest(&std::fs::read(&input).unwrap())
    );
    // A trusted version match with another digest cannot prove the same content.
    let lost = metadata("app", "lost", json!([]));
    let different = build(&lost, Some(&authority), "other content");
    assert!(reconcile(&client, &different, &lost, &owner).await.is_err());
    // Before-stream pinning prevents package bytes reaching a different owner.
    let count = puts.load(Ordering::SeqCst);
    let error = client
        .put(store_uri(&version_path(&lost).unwrap()).unwrap())
        .owner(OwnerHash::try_from("b".repeat(64).as_str()).unwrap())
        .await;
    assert!(error.is_err());
    assert_eq!(puts.load(Ordering::SeqCst), count);
    drop(listening);
    drop(peer);
}

#[tokio::test]
async fn publication_rejects_network_before_credentials_or_signing() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("demo.waz");
    let author = local("alice.dhttp.net", &"a".repeat(64));
    for signer in [None, Some(&author)] {
        let bytes = build(&metadata("lib", "demo", json!([])), signer, "test");
        let mut files = crate::archive::waz_read(&bytes).unwrap();
        let manifest = files.get_mut("manifest.toml").unwrap();
        let (mut document, boundary) = jade_waz::archive::waz_toml(manifest).unwrap();
        document["package"]["pishoo-version"] = ">=0.9.5".into();
        document["network"] = json!({"version":1, "domains":[]});
        let original_signature = manifest[boundary..].to_vec();
        document.as_object_mut().unwrap().remove("signature");
        *manifest = toml::to_string_pretty(&document).unwrap().into_bytes();
        manifest.extend(original_signature);
        let candidate = crate::archive::waz_write(&files).unwrap();
        std::fs::write(&path, &candidate).unwrap();
        if signer.is_none() {
            // Existing unsigned snapshots can be inspected for development deployment.
            let metadata = crate::package::inspect_unsigned(&candidate).unwrap();
            assert_eq!(
                metadata["addressing"],
                json!({"mode":"explicit","version":1,"domains":[]})
            );
            let (certificates, key) = credentials::developer("alice.dhttp.net", &"a".repeat(64));
            let key = qtls::default_provider()
                .key_provider
                .load_private_key(key)
                .unwrap();
            assert!(
                sign_package(files, &certificates, &key)
                    .unwrap_err()
                    .to_string()
                    .contains("[network]")
            );
        } else {
            assert_eq!(
                inspect_package(&candidate).unwrap_err().code,
                "E_SIGNATURE_INVALID"
            );
        }
        let error = read_input(&path).await.unwrap_err();
        assert_eq!(error.code, "E_PACKAGE_INVALID");
        assert!(error.message.contains("[network]"));
        assert_eq!(std::fs::read(&path).unwrap(), candidate);
    }
}

#[test]
fn publication_inspection_is_local_and_requires_an_intact_signed_container() {
    let author = local("alice.dhttp.net", &"a".repeat(64));
    let mut metadata = metadata("app", "offline", json!([]));
    metadata["repository"] = "https://example.com/source".into();
    let bytes = build(&metadata, Some(&author), "offline page");
    let parsed = inspect_package(&bytes).unwrap();
    assert_eq!(parsed["id"], metadata["id"]);
    assert_eq!(parsed["repository"], metadata["repository"]);
    assert_eq!(parsed["dependencies"], metadata["dependencies"]);
    assert_eq!(parsed["title"], metadata["title"]);
    assert!(inspect_package(&build(&metadata, None, "offline page")).is_err());
    let mut files = crate::archive::waz_read(&bytes).unwrap();
    files.get_mut("web/index.html").unwrap()[0] ^= 1;
    let tampered = crate::archive::waz_write(&files).unwrap();
    assert!(inspect_package(&tampered).is_err());
    assert!(inspect_package(b"not a ZIP").is_err());
}

#[test]
fn a_valid_container_with_a_forged_signature_is_rejected_locally() {
    let authority = local("alice.dhttp.net", &"a".repeat(64));
    let metadata = metadata("app", "forged", json!([]));
    let bytes = build(&metadata, Some(&authority), "signed content");
    let mut files = crate::archive::waz_read(&bytes).unwrap();
    let mut envelope = crate::archive::waz_signature(&files).unwrap();
    let mut signature = STANDARD
        .decode(envelope["value"].as_str().unwrap())
        .unwrap();
    let last = signature.len() - 1;
    signature[last] ^= 1;
    envelope["value"] = STANDARD.encode(signature).into();
    let manifest = files.get_mut("manifest.toml").unwrap();
    let source = std::str::from_utf8(manifest).unwrap();
    let boundary = source.find("[signature]").unwrap();
    manifest.truncate(boundary);
    let signature = json!({"signature":envelope});
    manifest.extend_from_slice(toml::to_string_pretty(&signature).unwrap().as_bytes());
    let forged = crate::archive::waz_write(&files).unwrap();
    assert!(crate::archive::waz_read(&forged).is_ok());
    let error = inspect_package(&forged).unwrap_err();
    assert_eq!(error.code, "E_SIGNATURE_INVALID");
}

fn publish_project(root: &Path, name: &str, version: &str, author: &str) {
    std::fs::write(root.join("jade.toml"), format!("[package]\nname='{name}'\nversion='{version}'\nauthor='{author}'\ndescription='Test'\nlicense='MIT'\n")).unwrap();
    std::fs::create_dir_all(root.join("build")).unwrap();
}

#[tokio::test]
async fn project_publish_reads_only_the_exact_prebuilt_package_and_preserves_bytes() {
    let root = tempfile::tempdir().unwrap();
    publish_project(root.path(), "note", "1.0.0", "alice.dhttp.net");
    // Publication must not inspect or execute a frontend build script.
    std::fs::write(
        root.path().join("package.json"),
        "not valid JSON and not a build input",
    )
    .unwrap();
    let authority = local("alice.dhttp.net", &"a".repeat(64));
    let bytes = build(
        &metadata("app", "note", json!([])),
        Some(&authority),
        "prebuilt",
    );
    let file = root.path().join("build/note-1.0.0.waz");
    std::fs::write(&file, &bytes).unwrap();
    for input in [
        root.path().to_path_buf(),
        root.path().join("jade.toml"),
        file.clone(),
    ] {
        let (snapshot, identity) = read_input(&input).await.unwrap();
        assert_eq!(snapshot, bytes);
        assert_eq!(identity["name"], "note");
        assert_eq!(std::fs::read(&file).unwrap(), bytes);
    }
}

#[tokio::test]
async fn project_publish_never_falls_back_to_another_version_or_builds_a_missing_package() {
    let root = tempfile::tempdir().unwrap();
    publish_project(root.path(), "note", "2.0.0", "alice.dhttp.net");
    std::fs::write(root.path().join("build/note-1.0.0.waz"), "old output").unwrap();
    let error = read_input(root.path()).await.unwrap_err();
    assert_eq!(error.code, "E_BUILD_REQUIRED");
    assert!(error.hint.unwrap().contains("jade build"));
    assert!(!root.path().join("build/note-2.0.0.waz").exists());
}

#[tokio::test]
async fn project_publish_rejects_renamed_packages_with_the_wrong_identity() {
    let root = tempfile::tempdir().unwrap();
    let authority = local("alice.dhttp.net", &"a".repeat(64));
    let bytes = build(
        &metadata("app", "note", json!([])),
        Some(&authority),
        "prebuilt",
    );
    for (name, version, author) in [
        ("other", "1.0.0", "alice.dhttp.net"),
        ("note", "2.0.0", "alice.dhttp.net"),
        ("note", "1.0.0", "bob.dhttp.net"),
    ] {
        publish_project(root.path(), name, version, author);
        std::fs::write(
            root.path().join(format!("build/{name}-{version}.waz")),
            &bytes,
        )
        .unwrap();
        assert_eq!(
            read_input(root.path()).await.unwrap_err().code,
            "E_PACKAGE_MISMATCH"
        );
    }
}

#[tokio::test]
async fn publication_signs_only_the_built_payload_and_preserves_the_source_archive() {
    let root = tempfile::tempdir().unwrap();
    publish_project(root.path(), "note", "1.0.0", "alice.dhttp.net");
    let unsigned = build(
        &metadata("app", "note", json!([])),
        None,
        "reviewed content",
    );
    let file = root.path().join("build/note-1.0.0.waz");
    std::fs::write(&file, &unsigned).unwrap();
    // Source discovery must not participate in signing a previously built snapshot.
    std::fs::write(root.path().join("package.json"), "invalid JSON").unwrap();
    let (snapshot, _) = read_input(root.path()).await.unwrap();
    assert!(inspect_package(&snapshot).is_err());
    let files = crate::archive::waz_read(&snapshot).unwrap();
    let (certificates, key) = credentials::developer("alice.dhttp.net", &"a".repeat(64));
    let key = qtls::default_provider()
        .key_provider
        .load_private_key(key)
        .unwrap();
    let signed = sign_package(files.clone(), &certificates, &key).unwrap();
    assert_eq!(inspect_package(&signed).unwrap()["name"], "note");
    assert_eq!(
        payload_digest(&signed).unwrap(),
        payload_digest(&snapshot).unwrap()
    );
    let mut released = crate::archive::waz_read(&signed).unwrap();
    let manifest = released.get_mut("manifest.toml").unwrap();
    let boundary = std::str::from_utf8(manifest)
        .unwrap()
        .find("[signature]")
        .unwrap();
    manifest.truncate(boundary);
    assert_eq!(released, files);
    assert_eq!(std::fs::read(&file).unwrap(), unsigned);
    std::fs::write(&file, &signed).unwrap();
    assert_eq!(read_input(root.path()).await.unwrap().0, signed);
    let mut tampered = crate::archive::waz_read(&signed).unwrap();
    tampered.insert("web/index.html".into(), b"tampered".to_vec());
    std::fs::write(&file, crate::archive::waz_write(&tampered).unwrap()).unwrap();
    assert_eq!(
        read_input(root.path()).await.unwrap_err().code,
        "E_SIGNATURE_INVALID"
    );
}

#[test]
fn signed_snapshot_is_durable_before_upload_and_changed_inputs_are_preserved() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("app.waz");
    std::fs::write(&file, b"unsigned").unwrap();
    persist_signed_snapshot(&file, b"unsigned", b"signed bytes").unwrap();
    assert_eq!(std::fs::read(&file).unwrap(), b"signed bytes");
    assert!(persist_signed_snapshot(&file, b"unsigned", b"another signature").is_err());
    assert_eq!(std::fs::read(&file).unwrap(), b"signed bytes");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&file, root.path().join("link.waz")).unwrap();
        assert!(
            persist_signed_snapshot(
                &root.path().join("link.waz"),
                b"signed bytes",
                b"replacement"
            )
            .is_err()
        );
    }
}

#[test]
fn publication_confirmation_requires_the_complete_uploaded_archive() {
    let bytes = b"exact uploaded archive";
    let release = json!({"package_sha256":digest(bytes),"size":bytes.len()});
    confirm_release(&release, bytes).unwrap();
    assert!(confirm_release(&release, b"different signed archive").is_err());
    let mut wrong_size = release;
    wrong_size["size"] = 1.into();
    assert!(confirm_release(&wrong_size, bytes).is_err());
}

#[test]
fn hierarchical_package_store_paths_map_every_name_segment() {
    assert_eq!(
        version_path(&metadata("app", "comm/group", json!([]))).unwrap(),
        "/store/v1/packages/alice.dhttp.net/comm/group/versions/1.0.0"
    );
}

#[path = "network.rs"]
mod network;
