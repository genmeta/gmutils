use super::*;

fn release(author: &str, name: &str, _kind: &str, version: &str) -> Value {
    let collection = "packages";
    let value = json!({
        "id": format!("{author}/{name}"), "author": author, "name": name,
        "version": version, "status": "published", "size": 4096,
        "package_sha256": "a".repeat(64), "author_owner_hash": "b".repeat(64),
        "download_path": format!("/store/v1/{collection}/{author}/{}/versions/{version}/package.waz", name.to_owned()),
        "title": "Package", "description": "Description", "changelog": "Initial release", "dependencies": [],
    });
    value
}

fn catalog(items: Vec<Value>, page: u64, total: u64) -> Vec<u8> {
    serde_json::to_vec(&json!({"packages": items, "page": page, "page_size": 100, "total": total}))
        .unwrap()
}

fn report(error: Whatever) -> String {
    snafu::Report::from_error(error).to_string()
}

#[test]
fn input_accepts_only_store_names_and_exact_versions() {
    for name in [
        "workspace",
        "dev.dhttp.net/workspace",
        "dev.dhttp.net/chat",
        "comm/group",
        "dev/workspace",
        "dev.dhttp.net/a/b",
        "tools/list",
        "tools/install",
    ] {
        assert!(validate_input(name, Some("0.2.0")).is_ok());
    }
    for name in [
        "",
        ".",
        "..",
        "./workspace",
        "../workspace",
        "/workspace",
        "~/workspace",
        "C:\\workspace",
        "workspace.waz",
        "https://github.com/a/b",
        "file:///tmp/a",
        "Workspace",
        "workspace@0.2.0",
        "dev.dhttp.net/Workspace",
        "list",
        "install",
        "dev.dhttp.net/list",
        "dev.dhttp.net/install",
    ] {
        assert!(validate_input(name, None).is_err(), "{name}");
    }
    for version in [
        "",
        "1.0",
        "1.0.0.0",
        "01.0.0",
        "1.00.0",
        "-1.0.0",
        "1.0.0-beta",
        "1.0.0+build",
        "latest",
        "18446744073709551616.0.0",
    ] {
        assert!(!valid_version(version), "{version}");
    }
    assert!(valid_version("18446744073709551615.0.0"));
}

#[tokio::test]
async fn invalid_input_makes_no_requests() {
    assert!(
        resolve("./workspace", None, None, |_| async {
            panic!("no network or file fallback")
        })
        .await
        .is_err()
    );
}

#[tokio::test]
async fn unique_short_name_filters_fuzzy_matches_and_reads_latest_detail() {
    let target = release("dev.dhttp.net", "workspace", "app", "0.2.0");
    let mut similar = release("other.dhttp.net", "workspace-extra", "app", "10.0.0");
    similar["title"] = json!("workspace");
    let mut requests = Vec::new();
    let result = resolve("workspace", None, None, |path| {
        requests.push(path.clone());
        let bytes = if path.contains('?') {
            catalog(vec![similar.clone(), target.clone()], 1, 2)
        } else {
            serde_json::to_vec(&target).unwrap()
        };
        async { Ok(bytes) }
    })
    .await
    .unwrap();
    assert_eq!(result["id"], "dev.dhttp.net/workspace");
    assert_eq!(
        requests,
        [
            "/store/v1/packages?q=workspace&page=1&page_size=100",
            "/store/v1/packages/dev.dhttp.net/workspace"
        ]
    );
}

#[tokio::test]
async fn ambiguity_on_later_page_lists_full_ids_and_never_installs() {
    let mut first = vec![release("first.dhttp.net", "workspace", "app", "0.2.0")];
    first.extend(
        (1..100).map(|i| release("dev.dhttp.net", &format!("similar-{i}"), "app", "1.0.0")),
    );
    let second = vec![release("second.dhttp.net", "workspace", "app", "0.2.0")];
    let mut calls = 0;
    let error = resolve("workspace", None, None, |_| {
        calls += 1;
        let bytes = if calls == 1 {
            catalog(first.clone(), 1, 101)
        } else {
            catalog(second.clone(), 2, 101)
        };
        async { Ok(bytes) }
    })
    .await
    .unwrap_err();
    let message = report(error);
    assert!(message.contains("first~/workspace") && message.contains("second~/workspace"));
    assert_eq!(calls, 2);
}

#[tokio::test]
async fn full_id_and_explicit_lib_version_use_only_exact_endpoint() {
    let target = release("dev.dhttp.net", "chat", "lib", "0.2.0");
    let result = resolve("dev.dhttp.net/chat", Some("0.2.0"), None, |path| {
        assert_eq!(path, "/store/v1/packages/dev.dhttp.net/chat/versions/0.2.0");
        let bytes = serde_json::to_vec(&target).unwrap();
        async { Ok(bytes) }
    })
    .await
    .unwrap();
    assert_eq!(
        install_body(&result),
        json!({"author":"dev.dhttp.net","name":"chat", "version":"0.2.0"})
    );
}

#[tokio::test]
async fn missing_legal_name_is_a_store_error_without_file_fallback() {
    let mut calls = 0;
    let error = resolve("workspace", None, None, |_| {
        calls += 1;
        async { Ok(catalog(vec![], 1, 0)) }
    })
    .await
    .unwrap_err();
    assert!(report(error).contains("No published package"));
    assert_eq!(calls, 1);
}

#[tokio::test]
async fn invalid_pagination_and_budgets_fail_closed() {
    for value in [
        json!({"apps":[], "page":0,"page_size":100,"total":0}),
        json!({"apps":[], "page":1,"page_size":101,"total":0}),
        json!({"apps":[], "page":1,"page_size":100,"total":10001}),
        json!({"apps":[], "page":1,"page_size":100,"total":1}),
        json!({"apps":[], "page":1,"page_size":100,"total":-1}),
        json!({"libs":[], "page":1,"page_size":100,"total":0}),
    ] {
        assert!(
            resolve("workspace", None, None, |_| {
                let bytes = serde_json::to_vec(&value).unwrap();
                async { Ok(bytes) }
            })
            .await
            .is_err(),
            "{value}"
        );
    }
    let mut remaining = 2;
    assert!(decode_resolution(b"null", &mut remaining).is_err());
    assert!(decode_resolution(&vec![b' '; JSON_LIMIT + 1], &mut RESOLUTION_BYTES.clone()).is_err());
}

#[tokio::test]
async fn failed_or_changed_later_page_does_not_establish_uniqueness() {
    let first: Vec<_> = (0..100)
        .map(|i| {
            release(
                "dev.dhttp.net",
                if i == 0 { "workspace" } else { "similar" },
                "app",
                "0.2.0",
            )
        })
        .enumerate()
        .map(|(i, value)| {
            if i < 2 {
                value
            } else {
                release("dev.dhttp.net", &format!("similar-{i}"), "app", "0.2.0")
            }
        })
        .collect();
    for total in [100, 102] {
        let mut calls = 0;
        let error = resolve("workspace", None, None, |_| {
            calls += 1;
            let bytes = if calls == 1 {
                catalog(first.clone(), 1, 101)
            } else {
                catalog(vec![], 2, total)
            };
            async { Ok(bytes) }
        })
        .await
        .unwrap_err();
        assert!(report(error).contains("total changed"));
        assert_eq!(calls, 2);
    }
    let mut calls = 0;
    let result = resolve("workspace", None, None, |_| {
        calls += 1;
        let bytes = catalog(first.clone(), 1, 101);
        async move {
            if calls == 1 {
                Ok(bytes)
            } else {
                whatever!("page unavailable")
            }
        }
    })
    .await;
    assert!(report(result.unwrap_err()).contains("resolution incomplete"));
}

#[test]
fn release_validation_rejects_withdrawn_and_mismatched_proofs() {
    let base = release("dev.dhttp.net", "workspace", "app", "0.2.0");
    for (key, value) in [
        ("id", json!("other.dhttp.net/workspace")),
        ("kind", json!("lib")),
        ("version", json!("0.3.0")),
        ("status", json!("yanked")),
        ("size", json!(0)),
        ("size", json!(64 * 1024 * 1024 + 1)),
        ("package_sha256", json!("bad")),
        ("author_owner_hash", json!("A".repeat(64))),
        ("download_path", json!("https://example.com/app.waz")),
    ] {
        let mut value_to_check = base.clone();
        value_to_check[key] = value;
        assert!(
            validate_release(
                &value_to_check,
                Some("dev.dhttp.net/workspace"),
                Some("0.2.0")
            )
            .is_err(),
            "{key}"
        );
    }
    let mut legacy = base.clone();
    legacy.as_object_mut().unwrap().remove("title");
    legacy["openapi"] = json!({"info":{"title":"Legacy"}});
    assert!(validate_detail(&legacy).is_err());
    let mut legacy = base;
    legacy["openapi"] = json!({});
    assert!(validate_detail(&legacy).is_err());
}

#[test]
fn success_requires_matching_identity_version_and_saved_entry() {
    for (author, displayed_id) in [
        ("dev.dhttp.net", "dev~/workspace"),
        ("std.dhttp.net", "std~/workspace"),
    ] {
        let release = release(author, "workspace", "app", "0.2.0");
        let mut installed = release.clone();
        installed["has_app"] = true.into();
        installed["entry"] = "/".into();
        assert_eq!(
            display::package_output(success(&installed, &release, "alice.dhttp.net").unwrap()),
            json!({"id":displayed_id,"version":"0.2.0","identity":"alice~","entry_url":"https://alice~/app/workspace/"})
        );
        assert_eq!(
            install_body(&release),
            json!({"author":author,"name":"workspace","version":"0.2.0"})
        );
        for key in ["id", "version", "entry"] {
            let mut changed = installed.clone();
            changed[key] = "wrong".into();
            assert!(success(&changed, &release, "alice.dhttp.net").is_err());
        }
        let backend = release.clone();
        assert!(
            display::package_output(success(&backend, &release, "alice.dhttp.net").unwrap())
                .get("entry_url")
                .is_none()
        );
    }
}

#[test]
fn service_errors_preserve_approval_and_partial_install_semantics() {
    for status in [
        StatusCode::ACCEPTED,
        StatusCode::FORBIDDEN,
        StatusCode::CONFLICT,
        StatusCode::NOT_FOUND,
        StatusCode::SERVICE_UNAVAILABLE,
    ] {
        let text = report(install_status(status, b"server diagnostic").unwrap_err());
        assert!(text.contains("server diagnostic"));
        if status == StatusCode::CONFLICT {
            assert!(text.contains("retained"));
        }
        if status == StatusCode::NOT_FOUND {
            assert!(text.contains("Start or enable"));
        }
        if status == StatusCode::ACCEPTED {
            assert!(text.contains("has not completed"));
        }
    }
}

#[tokio::test]
async fn identity_resolution_never_picks_the_first_directory_or_falls_back_to_anonymous() {
    let directory = tempfile::tempdir().unwrap();
    let home = DhttpHome::new(directory.path().to_owned());
    let profile_path = home.join_identity_name("first.dhttp.net").unwrap();
    std::fs::create_dir(&profile_path).unwrap();
    let error = identity(&home, None).await.unwrap_err();
    assert!(report(error).contains("No default identity"));
    let explicit = identity(&home, Some("first".into())).await.unwrap();
    assert_eq!(explicit.name(), "first.dhttp.net");
    assert_eq!(explicit.path(), profile_path);
    assert!(identity(&home, Some("missing".into())).await.is_err());
    let mut settings = home.new_settings();
    settings
        .settings_mut()
        .set_default_identity_name("first".parse().unwrap());
    settings.save().await.unwrap();
    assert_eq!(
        identity(&home, None).await.unwrap().name(),
        "first.dhttp.net"
    );
    // Resolving a directory is not enough to create an authenticated Endpoint.
    assert!(
        genmeta_identity::endpoint::load(explicit.path())
            .await
            .is_err()
    );
    assert!(!profile_path.join("config.db").exists());
    assert!(!profile_path.join("app").exists());
    assert!(!profile_path.join("lib").exists());
}

#[test]
fn package_cli_is_top_level_and_has_no_app_or_lib_selection() {
    use clap::Parser;

    use crate::{Options, PackageCommand};
    assert!(matches!(
        Options::try_parse_from(["genmeta", "install", "workspace"]).unwrap(),
        Options::Package(PackageCommand::Install {
            target: Some(_),
            ..
        })
    ));
    for operation in ["install", "update", "uninstall"] {
        assert!(
            Options::try_parse_from(["genmeta", operation, "alice/message", "--id", "alice"])
                .is_ok()
        );
        for removed in ["--app", "--lib"] {
            assert!(Options::try_parse_from(["genmeta", operation, "workspace", removed]).is_err());
        }
    }
    let parsed = Options::try_parse_from([
        "genmeta",
        "uninstall",
        "std/comm/group",
        "std/comm/message",
        "--id",
        "alice",
    ])
    .unwrap();
    assert!(
        matches!(parsed, Options::Package(PackageCommand::Uninstall { targets, .. }) if targets == ["std/comm/group", "std/comm/message"])
    );
    let single = Options::try_parse_from([
        "genmeta",
        "uninstall",
        "std/demo/message",
        "--version",
        "0.3.17",
        "--id",
        "alice",
    ])
    .unwrap();
    assert!(matches!(single,
        Options::Package(PackageCommand::Uninstall { targets, id: Some(id), version: Some(version) })
        if targets == ["std/demo/message"] && id == "alice" && version == "0.3.17"
    ));
    assert!(Options::try_parse_from(["genmeta", "install", "--list"]).is_ok());
    assert!(Options::try_parse_from(["genmeta", "install", "--info", "workspace"]).is_ok());
    for args in [
        vec!["genmeta", "package", "install", "workspace"],
        vec!["genmeta", "install"],
        vec!["genmeta", "install", "workspace", "--file", "workspace.waz"],
        vec!["genmeta", "uninstall", "workspace", "--version"],
        vec!["genmeta", "uninstall", "--version", "1.0.0"],
    ] {
        assert!(Options::try_parse_from(args).is_err());
    }
    let help = Options::try_parse_from(["genmeta", "install", "--help"])
        .unwrap_err()
        .to_string();
    assert!(help.contains("--id") && !help.contains("--lib") && !help.contains("--app"));
}

#[test]
fn installed_identity_and_update_preconditions() {
    let current = json!({"id":"alice.dhttp.net/message","version":"1.0.0"});
    assert!(validate_installed(&current, Some("message"), "zero.ai.dhttp.net").is_ok());
    assert!(
        validate_installed(&current, Some("std.dhttp.net/message"), "zero.ai.dhttp.net").is_err()
    );
    assert!(validate_installed(&current, Some("message"), "zero.ai.dhttp.net").is_ok());
    assert_eq!(
        choose_release_target("update", "message", Some(&current)).unwrap(),
        "alice.dhttp.net/message"
    );
    assert!(choose_release_target("update", "message", None).is_err());
}

#[test]
fn author_conflicts_show_the_selected_host_and_actionable_commands() {
    let current = json!({"id":"alice.smith.dhttp.net/hello","version":"1.0.0"});
    let requested = json!({"id":"bob.jones.dhttp.net/hello","version":"2.0.0"});
    let early = report(
        validate_installed(
            &current,
            Some("bob.jones.dhttp.net/hello"),
            "zero.ai.dhttp.net",
        )
        .unwrap_err(),
    );
    let late = report(
        require_same_package(
            current["id"].as_str().unwrap(),
            requested["id"].as_str().unwrap(),
            "zero.ai.dhttp.net",
        )
        .unwrap_err(),
    );
    assert_eq!(early, late);
    for expected in [
        "Package name conflict on zero.ai~",
        "Installed: alice.smith~/hello",
        "Requested: bob.jones~/hello",
        "genmeta uninstall alice.smith~/hello --id zero.ai~",
        "genmeta install bob.jones~/hello --id zero.ai~",
        "retains package data and access rules",
        "no package was changed",
    ] {
        assert!(early.contains(expected), "{early}");
    }
    assert!(!early.contains("specify its full ID"));

    let unrelated = json!({"id":"alice.smith.dhttp.net/unrelated","version":"1.0.0"});
    let error = report(
        validate_installed(
            &unrelated,
            Some("bob.jones.dhttp.net/hello"),
            "zero.ai.dhttp.net",
        )
        .unwrap_err(),
    );
    assert!(error.contains("Package query returned alice.smith~/unrelated"));
    assert!(!error.contains("genmeta uninstall"));
}

#[tokio::test]
async fn missing_explicit_package_names_the_author_without_trying_other_authors() {
    let target = normalize_target("dev.genmeta.tech/hello");
    let mut calls = Vec::new();
    let error = resolve(&target, Some("1.0.0"), None, |path| {
        calls.push(path);
        async { whatever!("Store package was not found") }
    })
    .await
    .unwrap_err();
    assert_eq!(
        calls,
        ["/store/v1/packages/dev.genmeta.tech.dhttp.net/hello/versions/1.0.0"]
    );
    let message = report(error);
    assert!(message.contains("Cannot resolve dev.genmeta.tech~/hello v1.0.0 from store.dhttp.net"));
}

#[test]
fn both_store_and_service_require_the_expected_name_and_owner() {
    let certificates = rustls_pemfile::certs(
        &mut include_bytes!("../../../genmeta-identity/tests/fixtures/install/chain.pem")
            .as_slice(),
    )
    .collect::<Result<Vec<_>, _>>()
    .unwrap();
    let owner = dhttp_identity::identity::extract_dhttp_subject_key_identifier(&certificates)
        .unwrap()
        .owner_hash()
        .clone();
    assert!(
        verify_peer(
            "alice.smith.dhttp.net",
            &certificates,
            "alice.smith.dhttp.net",
            &owner
        )
        .is_ok()
    );
    assert!(
        verify_peer(
            "wrong.dhttp.net",
            &certificates,
            "alice.smith.dhttp.net",
            &owner
        )
        .is_err()
    );
    let wrong_owner = OwnerHash::try_from("f".repeat(64).as_str()).unwrap();
    assert!(
        verify_peer(
            "alice.smith.dhttp.net",
            &certificates,
            "alice.smith.dhttp.net",
            &wrong_owner
        )
        .is_err()
    );
    let store_owner = OwnerHash::try_from(STORE_OWNER).unwrap();
    assert!(verify_peer(STORE, &certificates, STORE, &store_owner).is_err());
    assert!(verify_peer(STORE, &[], STORE, &store_owner).is_err());
    let response = Response::new(
        http_body_util::Empty::<bytes::Bytes>::new()
            .map_err(Into::into)
            .boxed_unsync(),
    );
    assert!(verify_remote(&response, STORE, &store_owner).is_err());
}

#[tokio::test]
async fn response_body_is_bounded_and_preserves_plain_text_service_errors() {
    let response = Response::new(
        http_body_util::Full::new(bytes::Bytes::from_static(b"access denied"))
            .map_err(Into::into)
            .boxed_unsync(),
    );
    assert!(require_json(&response).is_err());
    assert_eq!(read_body(response).await.unwrap(), b"access denied");
    let response = Response::new(
        http_body_util::Full::new(bytes::Bytes::from(vec![b' '; JSON_LIMIT + 1]))
            .map_err(Into::into)
            .boxed_unsync(),
    );
    assert!(report(read_body(response).await.unwrap_err()).contains("2 MiB"));
    let response = Response::new(
        http_body_util::StreamBody::new(futures::stream::iter([
            Ok::<_, dhttp::BoxError>(http_body::Frame::data(bytes::Bytes::from_static(b"{}"))),
            Err(std::io::Error::other("stream reset").into()),
        ]))
        .boxed_unsync(),
    );
    assert!(report(read_body(response).await.unwrap_err()).contains("interrupted"));
    for status in [StatusCode::REQUEST_TIMEOUT, StatusCode::GATEWAY_TIMEOUT] {
        assert!(
            report(install_status(status, b"deadline").unwrap_err()).contains("outcome is unknown")
        );
    }
}

#[tokio::test(start_paused = true)]
async fn resolution_deadline_covers_all_pages_instead_of_resetting_per_request() {
    let mut calls = 0;
    let start = tokio::time::Instant::now();
    let error = resolve_with_deadline("workspace", None, None, |_| {
        calls += 1;
        let page = calls;
        async move {
            tokio::time::sleep(Duration::from_secs(70)).await;
            let items = (0..100)
                .map(|i| release("dev.dhttp.net", &format!("name-{i}"), "app", "0.2.0"))
                .collect();
            Ok(catalog(items, page, 101))
        }
    })
    .await
    .unwrap_err();
    assert!(report(error).contains("120-second deadline"));
    assert_eq!(calls, 2);
    assert_eq!(start.elapsed(), RESOLUTION_TIMEOUT);
}

#[tokio::test(start_paused = true)]
async fn installation_timeout_is_unknown_and_never_retries_the_write() {
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let start = tokio::time::Instant::now();
    let error = wait_for_install(async {
        calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::future::pending::<Result<Value, Whatever>>().await
    })
    .await
    .unwrap_err();
    let message = report(error);
    assert!(
        message.contains("outcome is unknown") && message.contains("not guarantee cancellation")
    );
    assert_eq!(start.elapsed(), INSTALL_TIMEOUT);
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
}

use crate::test_credentials as host_credentials;

#[derive(Debug)]
struct HostResolver(dhttp::resolve::EndpointAddr);
impl std::fmt::Display for HostResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("host API loopback fixture")
    }
}
impl dhttp::resolve::Publish for HostResolver {
    fn publish<'a>(
        &'a self,
        _: &mut dyn Iterator<Item = dhttp::resolve::EndpointAddr>,
    ) -> dhttp::resolve::PublishFuture<'a> {
        Box::pin(async { Ok(()) })
    }
}

impl dhttp::resolve::Resolve for HostResolver {
    fn lookup<'a>(
        &'a self,
        name: &'a str,
        _: &'a str,
        _: Option<dhttp::resolve::Family>,
    ) -> dhttp::resolve::ResolveFuture<'a> {
        use futures::{FutureExt, StreamExt};
        async move {
            assert_eq!(name, "alice.dhttp.net");
            Ok(futures::stream::iter([(dhttp::resolve::Source::System, self.0)]).boxed())
        }
        .boxed()
    }
}

#[tokio::test]
#[ignore = "run alone; owns TLS roots and local QUIC sockets; requires OpenSSL 3"]
async fn host_api_commands_authenticate_and_preserve_methods_bodies_and_errors() {
    use std::sync::{Arc, Mutex};

    use qprotocol::Dock;
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join(".dhttp");
    host_credentials::generate(&home, &[("alice", "alice.dhttp.net", &"a".repeat(64))]);
    let peer = Dock::global()
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    dhttp::init().await.unwrap();
    let ca = std::fs::read(home.join("ca.crt")).unwrap();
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
            "alice.dhttp.net",
            profile.load_certificates().await.unwrap(),
            profile.load_private_key().await.unwrap(),
            profile.load_ocsp().await.unwrap(),
        )
        .unwrap(),
    );
    let requests = Arc::new(Mutex::new(Vec::new()));
    let legacy_host = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let listening = endpoint
        .listen(
            dhttp::Scope::Loopback.into(),
            tower::service_fn({
                let requests = requests.clone();
                let legacy_host = legacy_host.clone();
                move |request: http::Request<dhttp::Body>| {
                    let requests = requests.clone();
                    let legacy = legacy_host.load(std::sync::atomic::Ordering::Relaxed);
                    async move {
                        let peer = request
                            .extensions()
                            .get::<dhttp::HandshakeSummary>()
                            .unwrap()
                            .remote
                            .as_ref()
                            .unwrap();
                        assert_eq!(peer.name(), "alice.dhttp.net");
                        let method = request.method().clone();
                        let path = request.uri().path_and_query().unwrap().to_string();
                        if path == "/std/sys/pkg/list" {
                            assert!(!request.headers().contains_key("accept-version"));
                        } else {
                            assert_eq!(request.headers()["accept-version"], "=0.9.5");
                        }
                        if matches!(path.as_str(), "/std/sys/pkg/install" | "/std/sys/pkg") {
                            assert_eq!(request.headers()[header::CONTENT_TYPE], "application/json");
                        }
                        if path == "/std/sys/pkg/demo" && method == http::Method::DELETE {
                            assert_eq!(request.headers()["expected-package-id"], "alice.dhttp.net/demo");
                        }
                        let expected_id = request.headers().get("expected-package-id").cloned();
                        let bytes = request.into_body().collect().await?.to_bytes();
                        requests
                            .lock()
                            .unwrap()
                            .push((method.clone(), path.clone(), bytes.to_vec()));
                        let (status, value) = if path == "/std/sys/pkg?upgradable=true" {
                            assert_eq!(method, http::Method::GET);
                            (StatusCode::OK,json!([{"name":"demo","author":"alice.dhttp.net","version":"1.0.0","latest_version":"1.1.0"}]))
                        } else if path == "/std/sys/pkg" && method == http::Method::POST {
                            let input: Value = serde_json::from_slice(&bytes).unwrap();
                            match input["name"].as_str() {
                                Some("demo") => {
                                    let mut expected = json!({"author":"alice.dhttp.net","name":"demo","version":input["version"]});
                                    if input.get("from_version").is_some() {
                                        expected["from_version"]="1.0.0".into();
                                        if input["version"]=="1.2.0" {
                                            return Ok::<_,dhttp::BoxError>(http::Response::builder().status(StatusCode::CONFLICT)
                                                .body(http_body_util::Full::new(bytes::Bytes::from_static(br#"{"error":"package_version_conflict","message":"changed"}"#)).boxed_unsync()).unwrap());
                                        }
                                    }
                                    assert_eq!(input, expected);
                                    let version = input["version"].as_str().unwrap();
                                    assert!(matches!(version, "1.0.0" | "1.1.0"));
                                    (StatusCode::OK, json!({"has_app":true,"id":"alice.dhttp.net/demo","version":version,"entry":"/"}))
                                }
                                Some("broken") => (
                                    StatusCode::BAD_REQUEST,
                                    json!({"error":"invalid signature"}),
                                ),
                                _ => panic!("unexpected installation request {input}"),
                            }
                        } else if path == "/std/sys/pkg" {
                            assert_eq!(method, http::Method::DELETE);
                            let input: Value = serde_json::from_slice(&bytes).unwrap();
                            if input["packages"][0].is_object() {
                                let version = input["packages"][0]["version"].as_str().unwrap();
                                assert_eq!(input, json!({"packages":[{"id":"alice.dhttp.net/std/demo/message","version":version}]}));
                                match version {
                                    "0.3.16" => (StatusCode::NO_CONTENT, Value::Null),
                                    "0.3.17" => (StatusCode::CONFLICT, json!({"error":"package_in_use","message":"required by Group"})),
                                    "0.3.99" => (StatusCode::NOT_FOUND, json!({"error":"not_found","message":"no such release"})),
                                    _ => panic!("unexpected release {version}"),
                                }
                            } else {
                                assert_eq!(input,json!({"packages":["alice.dhttp.net/one","bob.dhttp.net/tools/two"]}));
                                (StatusCode::NO_CONTENT, Value::Null)
                            }
                        } else if path == "/std/sys/pkg/std/demo/message" {
                            if method == http::Method::DELETE {
                                assert!(bytes.is_empty());
                                assert_eq!(expected_id.unwrap(), "alice.dhttp.net/std/demo/message");
                                (StatusCode::CONFLICT,json!({"error":"package_in_use","message":"required by Group"}))
                            } else {
                                assert_eq!(method,http::Method::GET);
                                (StatusCode::OK,json!({"id":"alice.dhttp.net/std/demo/message","version":"0.3.17"}))
                            }
                        } else if let Some(id) = match path.as_str() {
                            "/std/sys/pkg/one" => Some("alice.dhttp.net/one"),
                            "/std/sys/pkg/tools/two" => Some("bob.dhttp.net/tools/two"),
                            _ => None,
                        } {
                            assert_eq!(method, http::Method::GET);
                            let response = http::Response::builder()
                                .header("server","pishoo/0.9.5").header("package-id", id)
                                .header(header::CONTENT_TYPE, "application/json")
                                .body(http_body_util::Full::new(bytes::Bytes::from(
                                    serde_json::to_vec(&json!({"id":id,"version":"1.0.0"})).unwrap(),
                                )).boxed_unsync()).unwrap();
                            return Ok::<_, dhttp::BoxError>(response);
                        } else if path == "/std/sys/pkg/list" {
                            assert_eq!(method, http::Method::GET);
                            assert!(bytes.is_empty());
                            (StatusCode::OK, json!([
                                {"id":"alice.dhttp.net/demo","author":"alice.dhttp.net","is_root":true,"version":"1.0.0","dependencies":[]},
                                {"id":"alice.dhttp.net/std/demo/message","version":"0.3.17","dependencies":[{"name":"std/demo/group"}]},
                                {"id":"alice.dhttp.net/std/demo/group","version":"0.1.12","dependencies":[{"name":"std/demo/message"}]}
                            ]))
                        } else if path == "/std/sys/pkg/demo" {
                            assert!(bytes.is_empty());
                            if method == http::Method::DELETE {
                                (StatusCode::NO_CONTENT, Value::Null)
                            } else if requests.lock().unwrap().iter().any(|(method, path, _)| method == http::Method::DELETE && path == "/std/sys/pkg/demo") {
                                (StatusCode::NOT_FOUND, Value::Null)
                            } else {
                                (StatusCode::OK, json!({"has_app":true,"id":"alice.dhttp.net/demo","name":"demo","version":"1.0.0","entry":"/"}))
                            }
                        } else if path.starts_with("/std/sys/mount?") {
                            assert_eq!(method, http::Method::DELETE);
                            assert!(bytes.is_empty());
                            (StatusCode::NO_CONTENT, Value::Null)
                        } else if path == "/std/sys/mount/list" {
                            assert_eq!(method, http::Method::GET);
                            (StatusCode::OK, json!({"items":[]}))
                        } else {
                            assert_eq!(path, "/std/sys/mount");
                            assert_eq!(method, http::Method::PUT);
                            (StatusCode::OK, json!({"items":[]}))
                        };
                        let body = http_body_util::Full::new(bytes::Bytes::from(
                            if status == StatusCode::NO_CONTENT { Vec::new() } else { serde_json::to_vec(&value).unwrap() },
                        ))
                                                .boxed_unsync();
                        let mut response = http::Response::builder()
                            .status(status)
                            .header("package-id", if path == "/std/sys/pkg/std/demo/message" { "alice.dhttp.net/std/demo/message" } else { "alice.dhttp.net/demo" });
                        if legacy {
                            response = response.header("pishoo-version","0.9.4");
                        } else {
                            response = response.header("server","pishoo/0.9.5");
                        }
                        if status != StatusCode::NO_CONTENT {
                            response = response.header(header::CONTENT_TYPE, "application/json");
                        }
                        Ok::<_, dhttp::BoxError>(response.body(body).unwrap())
                    }
                }
            }),
        )
        .unwrap();
    let authority = endpoint.local_authority().unwrap().unwrap();
    let owner =
        dhttp_identity::identity::extract_dhttp_subject_key_identifier(authority.certificates())
            .unwrap()
            .owner_hash()
            .clone();
    let (_, pin) = package_list(&endpoint, &owner).await.unwrap();
    assert_eq!(pin.selector().unwrap(), "=0.9.5");
    assert_eq!(requests.lock().unwrap().remove(0).1, "/std/sys/pkg/list");
    let app = release("alice.dhttp.net", "demo", "app", "1.0.0");
    let result = install(&endpoint, &owner, &pin, &app).await.unwrap();
    assert!(result.get("kind").is_none());
    let lib = release("alice.dhttp.net", "broken", "lib", "1.0.0");
    let error = install(&endpoint, &owner, &pin, &lib).await.unwrap_err();
    assert!(report(error).contains("invalid signature"));
    assert_eq!(
        requests.lock().unwrap()[0],
        (
            http::Method::POST,
            "/std/sys/pkg".into(),
            br#"{"author":"alice.dhttp.net","name":"demo","version":"1.0.0"}"#.to_vec()
        )
    );
    assert_eq!(
        host_exchange(
            &endpoint,
            &owner,
            &pin,
            http::Method::PUT,
            "/std/sys/mount",
            br#"{"location":"/api","proxy_pass":"127.0.0.1:8080"}"#.to_vec(),
            "application/json"
        )
        .await
        .unwrap(),
        json!({"items":[]})
    );
    assert_eq!(requests.lock().unwrap()[2].0, http::Method::PUT);
    host_exchange(
        &endpoint,
        &owner,
        &pin,
        http::Method::GET,
        "/std/sys/mount/list",
        Vec::new(),
        "application/json",
    )
    .await
    .unwrap();
    let unmount = "/std/sys/mount?location=%3D%20%2Fapi&proxy_pass=http%3A%2F%2F127.0.0.1%3A8080";
    assert_eq!(
        host_exchange(
            &endpoint,
            &owner,
            &pin,
            http::Method::DELETE,
            unmount,
            Vec::new(),
            "application/json"
        )
        .await
        .unwrap(),
        Value::Null
    );
    {
        let calls = requests.lock().unwrap();
        assert_eq!(calls.len(), 5);
        assert_eq!(calls[2].1, "/std/sys/mount");
        assert_eq!(
            serde_json::from_slice::<Value>(&calls[2].2).unwrap(),
            json!({"location":"/api", "proxy_pass":"127.0.0.1:8080"})
        );
        assert_eq!(
            calls[3],
            (http::Method::GET, "/std/sys/mount/list".into(), Vec::new())
        );
        assert_eq!(calls[4], (http::Method::DELETE, unmount.into(), Vec::new()));
    }
    let saved = super::catalog(&endpoint, &owner, &pin, "alice.dhttp.net/demo", true, false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        display::package_output(success(&saved, &app, endpoint.name().unwrap()).unwrap())["entry_url"],
        "https://alice~/app/demo/"
    );
    let removed: Value = serde_json::from_str(
        &uninstall_packages(&endpoint, &owner, &["demo".into()], None)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(removed["id"], "alice~/demo");
    assert_eq!(removed["identity"], "alice~");
    assert!(removed.get("version").is_none());
    assert_eq!(removed["removed"], true);
    assert_eq!(removed["data_retained"], true);
    assert!(
        super::catalog(
            &endpoint,
            &owner,
            &pin,
            "alice.dhttp.net/demo",
            false,
            false
        )
        .await
        .unwrap()
        .is_none()
    );
    let (all, _) = package_list(&endpoint, &owner).await.unwrap();
    assert_eq!(all[0]["id"], "alice.dhttp.net/demo");
    let updated = release("alice.dhttp.net", "demo", "app", "1.1.0");
    assert_eq!(
        install(&endpoint, &owner, &pin, &updated).await.unwrap()["version"],
        "1.1.0"
    );
    assert_eq!(
        host_package_path("alice.dhttp.net/std/comm/demo"),
        "/std/sys/pkg/std/comm/demo"
    );
    assert_eq!(requests.lock().unwrap().len(), 12);
    let mut current = saved;
    // The host owns the decision even when the root looks healthy and
    // the only failed package is a transitive dependency.
    for (root, dependency) in [
        ("loaded", "loaded"),
        ("failed", "loaded"),
        ("loaded", "failed"),
    ] {
        current["load_status"] = json!(root);
        current["dependencies"] = json!([{"name":"tools/two","load_status":dependency}]);
        let receipt = install_selected(&endpoint, &owner, &pin, Some(&current), &app)
            .await
            .unwrap();
        assert_eq!(receipt["version"], "1.0.0");
        assert!(receipt.get("unchanged").is_none());
    }
    assert_eq!(requests.lock().unwrap().len(), 15);
    let other = release("bob.dhttp.net", "demo", "app", "1.0.0");
    let error = install_selected(&endpoint, &owner, &pin, Some(&current), &other)
        .await
        .unwrap_err();
    assert!(report(error).contains("Package name conflict"));
    assert_eq!(requests.lock().unwrap().len(), 15);
    requests.lock().unwrap().clear();
    uninstall_packages(&endpoint, &owner, &["one".into(), "tools/two".into()], None)
        .await
        .unwrap();
    {
        let calls = requests.lock().unwrap();
        assert_eq!(calls.len(), 4);
        assert_eq!(calls[3].0, http::Method::DELETE);
        assert_eq!(calls[3].1, "/std/sys/pkg");
    }
    let target = ["std/demo/message".to_owned()];
    // A retained, non-default release is addressed by the requested version.
    requests.lock().unwrap().clear();
    let receipt: Value = serde_json::from_str(
        &uninstall_packages(&endpoint, &owner, &target, Some("0.3.16"))
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        receipt,
        json!({"id":"alice~/std/demo/message","identity":"alice~","removed":true,"data_retained":true,"version":"0.3.16"})
    );
    let calls = std::mem::take(&mut *requests.lock().unwrap());
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[2].0, http::Method::DELETE);
    assert_eq!(calls[2].1, "/std/sys/pkg");
    assert_eq!(
        serde_json::from_slice::<Value>(&calls[2].2).unwrap(),
        json!({"packages":[{"id":"alice.dhttp.net/std/demo/message","version":"0.3.16"}]})
    );
    for (version, path, reason) in [
        (Some("0.3.17"), "/std/sys/pkg", "package_in_use"),
        (Some("0.3.99"), "/std/sys/pkg", "not_found"),
        (None, "/std/sys/pkg/std/demo/message", "package_in_use"),
    ] {
        let err = uninstall_packages(&endpoint, &owner, &target, version)
            .await
            .unwrap_err();
        assert!(report(err).contains(reason));
        let calls = std::mem::take(&mut *requests.lock().unwrap());
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[2].0, http::Method::DELETE);
        assert_eq!(calls[2].1, path);
    }
    let receipt = update_selected(&endpoint, &owner, &pin, &current, None)
        .await
        .unwrap();
    assert_eq!(receipt["version"], "1.1.0");
    let calls = std::mem::take(&mut *requests.lock().unwrap());
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].1, "/std/sys/pkg?upgradable=true");
    assert_eq!(calls[1].1, "/std/sys/pkg");
    assert_eq!(
        serde_json::from_slice::<Value>(&calls[1].2).unwrap(),
        json!({"name":"demo","author":"alice.dhttp.net","from_version":"1.0.0","version":"1.1.0"})
    );
    let refusal = update_selected(&endpoint, &owner, &pin, &current, Some("1.2.0"))
        .await
        .unwrap_err();
    assert!(report(refusal).contains("package_version_conflict"));
    assert_eq!(std::mem::take(&mut *requests.lock().unwrap()).len(), 1);
    legacy_host.store(true, std::sync::atomic::Ordering::Relaxed);
    let err = uninstall_packages(&endpoint, &owner, &target, Some("0.3.16"))
        .await
        .unwrap_err();
    assert!(report(err).contains("0.9.5"));
    let calls = std::mem::take(&mut *requests.lock().unwrap());
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].1, "/std/sys/pkg/list");
    drop(listening);
}

#[test]
fn abbreviated_authors_expand_without_changing_bare_names() {
    assert_eq!(normalize_target("workspace"), "workspace");
    assert_eq!(normalize_target("message"), "message");
    assert_eq!(normalize_target("alice/message"), "alice/message");
    assert_eq!(
        normalize_target("alice.smith/message"),
        "alice.smith.dhttp.net/message"
    );
    assert_eq!(
        normalize_target("alice.dhttp.net/message"),
        "alice.dhttp.net/message"
    );
    for id in ["std.dhttp.net/workspace", "alice.smith.dhttp.net/message"] {
        let displayed = display::package_id(id);
        if displayed.starts_with("std/") {
            assert_eq!(normalize_target(&displayed), displayed);
        } else {
            assert_eq!(normalize_target(&displayed), id);
        }
    }
    assert!(!valid_target(&normalize_target("@alice/message")));
}

#[tokio::test]
async fn first_bare_install_resolves_a_unique_nonofficial_author() {
    let target = normalize_target("journal");
    let selected = choose_release_target("install", &target, None).unwrap();
    let published = release("dev.alice.smith.dhttp.net", "journal", "app", "0.1.3");
    let mut requests = Vec::new();
    let result = resolve(selected, Some("0.1.3"), None, |path| {
        requests.push(path.clone());
        let bytes = if path.contains('?') {
            catalog(vec![published.clone()], 1, 1)
        } else {
            serde_json::to_vec(&published).unwrap()
        };
        async { Ok(bytes) }
    })
    .await
    .unwrap();
    assert_eq!(result["id"], "dev.alice.smith.dhttp.net/journal");
    assert_eq!(
        requests,
        [
            "/store/v1/packages?q=journal&page=1&page_size=100",
            "/store/v1/packages/dev.alice.smith.dhttp.net/journal/versions/0.1.3"
        ]
    );
}

#[tokio::test]
async fn bare_install_keeps_the_installed_author_without_searching_the_store() {
    // Historical author IDs are preserved rather than gaining a dev. prefix.
    for author in ["alice.smith.dhttp.net", "dev.alice.smith.dhttp.net"] {
        let target = normalize_target("journal");
        let current = release(author, "journal", "app", "0.1.2");
        validate_installed(&current, Some(&target), "zero.ai.dhttp.net").unwrap();
        let selected = choose_release_target("install", &target, Some(&current)).unwrap();
        let published = release(author, "journal", "app", "0.1.3");
        let mut requests = Vec::new();
        let result = resolve(selected, None, None, |path| {
            requests.push(path);
            let bytes = serde_json::to_vec(&published).unwrap();
            async { Ok(bytes) }
        })
        .await
        .unwrap();
        assert_eq!(requests, [format!("/store/v1/packages/{author}/journal")]);
        assert_eq!(result["id"], current["id"]);
        assert_eq!(result["version"], "0.1.3");
    }
}

#[tokio::test]
async fn first_bare_install_lists_all_authors_without_preferring_the_official_author() {
    let target = normalize_target("journal");
    let selected = choose_release_target("install", &target, None).unwrap();
    let mut requests = Vec::new();
    let error = resolve(selected, None, None, |path| {
        requests.push(path);
        let bytes = catalog(
            vec![
                release("dev.genmeta.tech.dhttp.net", "journal", "app", "1.0.0"),
                release("dev.alice.smith.dhttp.net", "journal", "app", "0.1.3"),
            ],
            1,
            2,
        );
        async { Ok(bytes) }
    })
    .await
    .unwrap_err();
    let message = report(error);
    assert!(message.contains("Ambiguous package name"));
    assert!(message.contains("dev.genmeta.tech~/journal"));
    assert!(message.contains("dev.alice.smith~/journal"));
    assert_eq!(
        requests,
        ["/store/v1/packages?q=journal&page=1&page_size=100"]
    );
}

#[test]
fn update_follows_committed_maintenance_author_and_keeps_canonical_id_checks() {
    let current =
        serde_json::json!({"id":"dev.genmeta.tech.dhttp.net/workspace","version":"0.3.5"});
    assert_eq!(
        choose_release_target("update", "workspace", Some(&current)).unwrap(),
        "dev.genmeta.tech.dhttp.net/workspace"
    );
    let next = serde_json::json!({"id":"dev.genmeta.tech.dhttp.net/workspace","version":"0.3.6"});
    require_same_package(
        current["id"].as_str().unwrap(),
        next["id"].as_str().unwrap(),
        "zero.ai.dhttp.net",
    )
    .unwrap();
    let other = serde_json::json!({"id":"dev.attacker.dhttp.net/workspace","version":"0.3.6"});
    assert!(
        require_same_package(
            current["id"].as_str().unwrap(),
            other["id"].as_str().unwrap(),
            "zero.ai.dhttp.net"
        )
        .is_err()
    );
}

#[test]
fn installation_requires_a_host_with_developer_author_and_migration_support() {
    for version in [
        None,
        Some("0.9.0"),
        Some("0.9.1-alpha.1"),
        Some("0.9.1-beta.1"),
        Some("0.9.1-preview"),
        Some("0.9.1-preview.0"),
        Some("0.9.1-preview.1"),
        Some("0.9.1-preview.1+build.2"),
        Some("0.9.1-preview.2"),
        Some("0.9.1-preview.10"),
        Some("invalid"),
    ] {
        let mut headers = http::HeaderMap::new();
        if let Some(version) = version {
            headers.insert("pishoo-version", version.parse().unwrap());
        }
        assert!(require_install_host(&headers).is_err());
        if let Some(version) = version {
            headers.clear();
            headers.insert(header::SERVER, format!("pishoo/{version}").parse().unwrap());
            assert!(require_install_host(&headers).is_err());
        }
    }
    for version in [
        "0.9.1",
        "0.9.1+build.2",
        "0.9.2-preview.1",
        "0.10.0-preview.1",
        "1.0.0",
    ] {
        let mut headers = http::HeaderMap::new();
        headers.insert(header::SERVER, format!("pishoo/{version}").parse().unwrap());
        require_install_host(&headers).unwrap();
        headers.insert("pishoo-version", version.parse().unwrap());
        require_install_host(&headers).unwrap();
        headers.remove(header::SERVER);
        require_install_host(&headers).unwrap();
    }
}

#[test]
fn installation_rejects_ambiguous_host_versions() {
    for server in [
        "other/1.0.0",
        "1.0.0",
        "pishoo/0.9.4",
        "pishoo/1.0.0, pishoo/1.0.0",
    ] {
        let mut headers = http::HeaderMap::new();
        headers.insert(header::SERVER, server.parse().unwrap());
        headers.insert("pishoo-version", "1.0.0".parse().unwrap());
        assert!(require_install_host(&headers).is_err());
    }
    for (key, value) in [
        (header::SERVER.as_str(), "pishoo/1.0.0"),
        ("pishoo-version", "1.0.0"),
    ] {
        let mut headers = http::HeaderMap::new();
        headers.append(key, value.parse().unwrap());
        headers.append(key, value.parse().unwrap());
        assert!(require_install_host(&headers).is_err());
    }
}

#[test]
fn hierarchical_names_and_qualified_ids_keep_the_entire_package_name() {
    assert_eq!(normalize_target("comm/group"), "comm/group");
    assert!(valid_target("comm/group"));
    assert!(valid_target("dev.genmeta.tech.dhttp.net/comm/group"));
    assert_eq!(
        package_name("dev.genmeta.tech.dhttp.net/comm/group"),
        "comm/group"
    );
    assert_eq!(
        store_id("dev.genmeta.tech.dhttp.net/comm/group"),
        "dev.genmeta.tech.dhttp.net/comm/group"
    );
}

#[tokio::test]
async fn std_namespace_names_never_fall_back_to_a_short_publisher() {
    let target = normalize_target("std/comm/message");
    assert_eq!(target, "std/comm/message");
    assert!(valid_target(&target));
    let mut requests = Vec::new();
    let result = resolve(&target, Some("0.3.4"), None, |path| {
        requests.push(path);
        async { Ok(catalog(vec![], 1, 0)) }
    })
    .await;
    assert!(result.is_err());
    assert_eq!(
        requests,
        ["/store/v1/packages?q=std%2Fcomm%2Fmessage&page=1&page_size=100"]
    );
    assert_eq!(normalize_target("std~/message"), "std.dhttp.net/message");
}

#[tokio::test]
async fn std_namespace_names_resolve_as_complete_store_names() {
    let published = release("dev.genmeta.tech.dhttp.net", "std/profile", "lib", "0.3.1");
    let mut requests = Vec::new();
    let selected = resolve("std/profile", Some("0.3.1"), None, |path| {
        requests.push(path.clone());
        let bytes = if path.contains('?') {
            catalog(vec![published.clone()], 1, 1)
        } else {
            serde_json::to_vec(&published).unwrap()
        };
        async { Ok(bytes) }
    })
    .await
    .unwrap();
    assert_eq!(selected["name"], "std/profile");
    assert_eq!(
        requests[1],
        "/store/v1/packages/dev.genmeta.tech.dhttp.net/std/profile/versions/0.3.1"
    );
}

#[tokio::test]
async fn uninstall_rejects_ambiguous_or_invalid_versions_before_loading_credentials() {
    let targets = vec!["std/demo/message".into(), "std/demo/group".into()];
    let error = uninstall(targets, None, Some("0.3.17".into()))
        .await
        .unwrap_err();
    assert!(report(error).contains("exactly one package"));
    for version in ["", "0.3", "^0.3.17", "=0.3.17", "0.3.017", "*"] {
        let error = uninstall(vec!["std/demo/message".into()], None, Some(version.into()))
            .await
            .unwrap_err();
        assert!(report(error).contains("MAJOR.MINOR.PATCH"), "{version}");
    }
}

#[test]
fn management_pins_start_at_0_9_5_and_require_an_unambiguous_server() {
    let mut headers = http::HeaderMap::new();
    headers.insert("pishoo-version", "0.9.4".parse().unwrap());
    assert!(
        HostVersion::from_list(&headers)
            .unwrap()
            .selector()
            .is_none()
    );
    headers.insert(header::SERVER, "pishoo/0.9.4".parse().unwrap());
    assert!(
        HostVersion::from_list(&headers)
            .unwrap()
            .selector()
            .is_none()
    );
    headers.remove("pishoo-version");
    for release in ["0.9.5", "0.9.10", "0.10.0", "1.0.0"] {
        headers.insert(header::SERVER, format!("pishoo/{release}").parse().unwrap());
        let pin = HostVersion::from_list(&headers).unwrap();
        assert_eq!(
            pin.selector().unwrap().to_str().unwrap(),
            format!("={release}")
        );
        pin.verify(&headers).unwrap();
        headers.insert(header::SERVER, "pishoo/0.9.4".parse().unwrap());
        assert!(pin.verify(&headers).is_err());
        headers.remove(header::SERVER);
        assert!(pin.verify(&headers).is_err());
    }
    headers.insert(header::SERVER, "pishoo/0.9.5".parse().unwrap());
    headers.insert("pishoo-version", "0.9.4".parse().unwrap());
    assert!(HostVersion::from_list(&headers).is_err());
    headers.remove("pishoo-version");
    headers.append(header::SERVER, "pishoo/0.9.5".parse().unwrap());
    assert!(HostVersion::from_list(&headers).is_err());
    headers.insert(header::SERVER, "pishoo/0.9".parse().unwrap());
    assert!(HostVersion::from_list(&headers).is_err());
}

#[tokio::test]
async fn negotiated_install_filters_both_catalog_and_latest_but_keeps_exact_detail() {
    let mut calls = Vec::new();
    let mut next = release("dev.alice.dhttp.net", "workspace", "app", "0.4.3");
    next["pishoo_version"] = ">=0.9.5".into();
    for version in [None, Some("0.4.3")] {
        let selected = resolve("workspace", version, Some("0.9.5"), |path| {
            let response = if path.starts_with("/store/v1/packages?") {
                catalog(vec![next.clone()], 1, 1)
            } else {
                serde_json::to_vec(&next).unwrap()
            };
            calls.push(path);
            async move { Ok(response) }
        })
        .await
        .unwrap();
        assert_eq!(selected["version"], "0.4.3");
    }
    assert_eq!(
        calls,
        [
            "/store/v1/packages?q=workspace&page=1&page_size=100&pishoo_version=0.9.5",
            "/store/v1/packages/dev.alice.dhttp.net/workspace?pishoo_version=0.9.5",
            "/store/v1/packages?q=workspace&page=1&page_size=100&pishoo_version=0.9.5",
            "/store/v1/packages/dev.alice.dhttp.net/workspace/versions/0.4.3"
        ]
    );
    next["pishoo_version"] = ">=0.10.0".into();
    assert!(
        resolve(
            "dev.alice.dhttp.net/workspace",
            None,
            Some("0.9.5"),
            |_| async { Ok(serde_json::to_vec(&next).unwrap()) }
        )
        .await
        .is_err()
    );
}

#[test]
fn independent_updates_reject_ambiguous_stale_or_rebound_targets() {
    let mut current = json!({"id":"alice.dhttp.net/demo","version":"1.0.0"});
    let row = json!({"name":"demo","author":"alice.dhttp.net","version":"1.0.0","latest_version":"1.1.0"});
    assert_eq!(
        independent_target(&current, None, &json!([])).unwrap(),
        None
    );
    assert!(independent_target(&current, Some("1.0.0"), &Value::Null).is_err());
    assert!(independent_target(&current, Some("0.9.9"), &Value::Null).is_err());
    assert!(independent_target(&current, None, &json!([row, row])).is_err());
    for key in ["author", "version", "latest_version"] {
        let mut bad = row.clone();
        bad[key] = "0.2.0".into();
        assert!(independent_target(&current, None, &json!([bad])).is_err());
    }
    current["development"] = true.into();
    assert!(independent_target(&current, Some("1.2.0"), &Value::Null).is_err());
}
