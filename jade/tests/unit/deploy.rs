use super::*;

#[tokio::test]
async fn deploy_builds_once_and_can_retry_the_original_waz() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("jade.toml"), "[package]\nname='demo/hello'\nauthor='dev.alex.chen'\nversion='1.0.0'\ndescription='Demo'\nlicense='MIT'\n").unwrap();
    std::fs::create_dir(root.path().join("public")).unwrap();
    let index = root.path().join("public/index.html");
    std::fs::write(&index, "first").unwrap();
    let (report, bytes) = snapshot(root.path().into()).await.unwrap();
    assert_eq!(report["id"], "dev.alex.chen.dhttp.net/demo/hello");
    assert_eq!(report["package_sha256"], package::digest(&bytes));
    let path = root.path().join("build/demo/hello-1.0.0.waz");
    assert_eq!(
        undeploy_request(path.clone()).await.unwrap(),
        undeploy_request(root.path().into()).await.unwrap()
    );
    std::fs::write(index, "second").unwrap();
    assert_eq!(snapshot(path.clone()).await.unwrap().1, bytes);
    assert_ne!(snapshot(root.path().into()).await.unwrap().1, bytes);
    let mut files = crate::archive::waz_read(&bytes).unwrap();
    files
        .get_mut("manifest.toml")
        .unwrap()
        .extend_from_slice(b"\n[signature]\nvalue='broken'\n");
    std::fs::write(&path, crate::archive::waz_write(&files).unwrap()).unwrap();
    assert_eq!(
        undeploy_request(path.clone()).await.unwrap_err().code,
        "E_PACKAGE_INVALID"
    );
    assert_eq!(snapshot(path).await.unwrap_err().code, "E_PACKAGE_INVALID");
}

#[test]
fn only_an_exact_committed_deployment_is_success() {
    let expected =
        json!({"id":"alex.chen.dhttp.net/hello","version":"1.0.0","package_sha256":"a".repeat(64)});
    let response = |status: u16, value: &Value| {
        http::Response::builder()
            .status(status)
            .header("server", "pishoo/0.9.5")
            .body(serde_json::to_vec(value).unwrap())
            .unwrap()
    };
    confirm(&response(200, &expected), &expected).unwrap();
    for field in ["id", "version", "package_sha256"] {
        let mut changed = expected.clone();
        changed[field] = "different".into();
        assert_eq!(
            confirm(&response(200, &changed), &expected)
                .unwrap_err()
                .code,
            "E_DEPLOY_UNKNOWN"
        );
    }
    for (status, code) in [
        (202, "E_DEPLOY_PENDING"),
        (403, "E_DEPLOY_REJECTED"),
        (409, "E_DEPLOY_REJECTED"),
        (204, "E_DEPLOY_UNKNOWN"),
        (504, "E_DEPLOY_UNKNOWN"),
    ] {
        assert_eq!(
            confirm(&response(status, &expected), &expected)
                .unwrap_err()
                .code,
            code
        );
    }
    let conflict = response(409, &json!({"error":"package_version_conflict"}));
    let error = confirm(&conflict, &expected).unwrap_err();
    assert_eq!(error.code, "E_DEPLOY_REJECTED");
    assert!(error.hint.unwrap().contains("package.version"));
    assert_eq!(
        error.context.unwrap()["response"]["error"],
        "package_version_conflict"
    );
    let mut stale = response(200, &expected);
    stale
        .headers_mut()
        .insert("server", HeaderValue::from_static("pishoo/0.9.3"));
    assert!(confirm(&stale, &expected).is_err());
}

#[tokio::test]
async fn local_and_delegated_identity_selection_are_independent_of_the_build() {
    let root = tempfile::tempdir().unwrap();
    let home = genmeta_identity::home::DhttpHome::new(root.path().into());
    let report = json!({"id":"dev.author.test.dhttp.net/demo"});
    let host = identity::normalize("dev.remote.test").unwrap();
    let caller = identity::normalize("bob.lee").unwrap();
    assert_eq!(
        identities(&home, None, None, &report).await.unwrap(),
        (
            "dev.author.test.dhttp.net".into(),
            "dev.author.test.dhttp.net".into()
        )
    );
    assert_eq!(
        identities(&home, None, Some(caller.clone()), &report)
            .await
            .unwrap(),
        (caller.clone(), caller.clone())
    );
    assert_eq!(
        identities(&home, Some(host.clone()), Some(caller.clone()), &report)
            .await
            .unwrap(),
        (host.clone(), caller.clone())
    );
    assert_eq!(
        identities(&home, Some(host.clone()), None, &report)
            .await
            .unwrap_err()
            .code,
        "E_IDENTITY_REQUIRED"
    );
    std::fs::write(
        home.settings_path(),
        "[default]\nname='bob.lee.dhttp.net'\n",
    )
    .unwrap();
    assert_eq!(
        identities(&home, Some(host.clone()), None, &report)
            .await
            .unwrap(),
        (host, caller)
    );
}

#[tokio::test]
async fn project_batches_recursive_local_builds_once_and_preserves_store_edges() {
    let root = tempfile::tempdir().unwrap();
    for (name, child) in [("zapp", "helper"), ("helper", "base"), ("base", "zapp")] {
        let path = root.path().join(name);
        std::fs::create_dir_all(path.join("public")).unwrap();
        std::fs::write(path.join("public/index.html"), name).unwrap();
        let author = match name {
            "zapp" => "author='dev.alex.chen'",
            "helper" => "author='dev.bob.lee'",
            _ => "",
        };
        let manifest = format!(
            "[package]\nname='{name}'\nversion='1.0.0'\ndescription='Static test'\nlicense='MIT'\n{author}\n[[dependencies]]\nname='{child}'\nversion='^1'\npath='../{child}/jade.toml'\n[[dependencies]]\nname='published'\nversion='=2.0.0'\n"
        );
        std::fs::write(path.join("jade.toml"), manifest).unwrap();
    }
    let project = root.path().join("zapp/jade.toml");
    let (report, bytes) = snapshot(project.clone()).await.unwrap();
    let parts = deploy::split(&bytes).unwrap();
    assert_eq!(parts.len(), 3);
    assert_eq!(report["batch_sha256"], package::digest(&bytes));
    assert_eq!(report["package_sha256"], package::digest(parts[0]));
    assert_eq!(report["dependencies"].as_array().unwrap().len(), 2);
    for (waz, name) in parts.iter().zip(["zapp", "base", "helper"]) {
        assert_eq!(
            *waz,
            std::fs::read(root.path().join(format!("{name}/build/{name}-1.0.0.waz"))).unwrap()
        );
        let m = package::inspect_unsigned(waz).unwrap();
        assert_eq!(m["name"], name);
        assert_eq!(
            m["author"],
            if name == "helper" {
                "dev.bob.lee.dhttp.net"
            } else {
                "dev.alex.chen.dhttp.net"
            }
        );
        let deps = m["dependencies"].as_array().unwrap();
        assert!(deps.iter().all(|dep| dep.get("path").is_none()));
        assert!(deps.contains(&json!({"name":"published","version":"=2.0.0"})));
    }
    let receipt = |body: &Value| {
        http::Response::builder()
            .header("server", "pishoo/0.9.5")
            .body(serde_json::to_vec(body).unwrap())
            .unwrap()
    };
    confirm(&receipt(&report), &report).unwrap();
    let mut incomplete = report.clone();
    incomplete.as_object_mut().unwrap().remove("batch_sha256");
    assert_eq!(
        confirm(&receipt(&incomplete), &report).unwrap_err().code,
        "E_DEPLOY_UNKNOWN"
    );
    let source = std::fs::read_to_string(&project)
        .unwrap()
        .replace("version='^1'", "version='=2.0.0'");
    std::fs::write(&project, source).unwrap();
    assert_eq!(
        snapshot(project).await.unwrap_err().code,
        "E_CONFIG_INVALID"
    );
}

fn project(root: &Path) {
    std::fs::write(
        root.join("jade.toml"),
        "[package]\nname='hello'\nversion='1.0.0'\ndescription='Local project'\nlicense='MIT'\n",
    )
    .unwrap();
    std::fs::create_dir(root.join("public")).unwrap();
    std::fs::write(root.join("public/index.html"), "first").unwrap();
}

fn projects(path: &Path) -> Result<BTreeMap<String, PathBuf>> {
    let (root, project) = crate::project::read(path)?;
    local_projects(&root, &project)
}

async fn built_files(path: &Path) -> BTreeMap<String, Vec<u8>> {
    let (_, bytes) = crate::pack::build(
        path.to_owned(),
        None,
        false,
        Some("dev.test.sky.lee.dhttp.net"),
    )
    .await
    .unwrap();
    crate::archive::waz_read(&bytes).unwrap()
}

#[tokio::test]
async fn local_dependencies_resolve_from_each_manifest_and_paths_stay_out_of_packages() {
    let root = tempfile::tempdir().unwrap();
    let app = root.path().join("app");
    let local = root.path().join("profile");
    for path in [&app, &local] {
        std::fs::create_dir(path).unwrap();
        project(path);
    }
    let app_manifest = std::fs::read_to_string(app.join("jade.toml")).unwrap();
    std::fs::write(app.join("jade.toml"), format!("{app_manifest}\n[[dependencies]]\nname='profile'\nversion='1.0.0'\npath='../profile'\n\n[[dependencies]]\nname='message'\nversion='0.2.1'\n")).unwrap();
    let local_manifest = std::fs::read_to_string(local.join("jade.toml"))
        .unwrap()
        .replace("name='hello'", "name='profile'\nauthor='std.dhttp.net'");
    std::fs::write(local.join("jade.toml"), local_manifest).unwrap();
    let locals = projects(&app.join("jade.toml")).unwrap();
    assert_eq!(locals.len(), 2);
    assert_eq!(locals["profile"], local.canonicalize().unwrap());
    let files = built_files(&app).await;
    let manifest = crate::archive::waz_manifest(&files).unwrap();
    assert_eq!(manifest["dependencies"].as_array().unwrap().len(), 2);
    assert!(
        manifest["dependencies"]
            .as_array()
            .unwrap()
            .iter()
            .all(|dep| dep.get("path").is_none() && dep.get("author").is_none())
    );
    assert!(!String::from_utf8_lossy(&files["manifest.toml"]).contains("../profile"));
    std::fs::write(
        local.join("jade.toml"),
        std::fs::read_to_string(local.join("jade.toml"))
            .unwrap()
            .replace("version='1.0.0'", "version='1.0.1'"),
    )
    .unwrap();
    // Cargo's bare 1.0.0 permits 1.0.1. Only an explicit pin rejects the patch.
    assert!(projects(&app).is_ok());
    let entry = app.join("jade.toml");
    let pinned = std::fs::read_to_string(&entry)
        .unwrap()
        .replace("version='1.0.0'\npath=", "version='=1.0.0'\npath=");
    std::fs::write(entry, pinned).unwrap();
    assert!(projects(&app).is_err());
}

#[test]
fn local_dependency_cycle_is_collected_once() {
    let root = tempfile::tempdir().unwrap();
    let message = root.path().join("message");
    let group = root.path().join("group");
    for (path, name, dep) in [(&message, "message", "group"), (&group, "group", "message")] {
        std::fs::create_dir(path).unwrap();
        project(path);
        let manifest = path.join("jade.toml");
        let text = std::fs::read_to_string(&manifest)
            .unwrap()
            .replace("name='hello'", &format!("name='std/comm/{name}'"));
        std::fs::write(manifest, format!("{text}\n[[dependencies]]\nname='std/comm/{dep}'\nversion='1.0.0'\npath='../{dep}'\n")).unwrap();
    }
    let local = projects(&message).unwrap();
    assert_eq!(local.len(), 2);
    assert_eq!(local["std/comm/message"], message.canonicalize().unwrap());
    assert_eq!(local["std/comm/group"], group.canonicalize().unwrap());

    let manifest = group.join("jade.toml");
    let text = std::fs::read_to_string(&manifest)
        .unwrap()
        .replace("path='../message'", "");
    std::fs::write(&manifest, &text).unwrap();
    assert_eq!(projects(&message).unwrap().len(), 2);
    let text = text.replace(
        "name='std/comm/message'\nversion='1.0.0'",
        "name='std/comm/message'\nversion='2.0.0'",
    );
    std::fs::write(&manifest, text).unwrap();
    assert!(projects(&message).is_err());
}

#[test]
fn conflicting_versions_in_one_manifest_are_rejected() {
    let root = tempfile::tempdir().unwrap();
    project(root.path());
    let manifest = std::fs::read_to_string(root.path().join("jade.toml")).unwrap();
    std::fs::write(root.path().join("jade.toml"), format!("{manifest}\n[[dependencies]]\nname='message'\nversion='0.2.1'\n\n[[dependencies]]\nname='message'\nversion='0.3.0'\n")).unwrap();
    assert!(projects(root.path()).is_err());
}

#[tokio::test]
async fn root_static_package_never_embeds_local_dependency_configuration() {
    let root = tempfile::tempdir().unwrap();
    project(root.path());
    std::fs::rename(
        root.path().join("public/index.html"),
        root.path().join("index.html"),
    )
    .unwrap();
    std::fs::remove_dir(root.path().join("public")).unwrap();
    let files = built_files(root.path()).await;
    assert!(!files.contains_key("web/jade.toml"));
}

#[tokio::test]
async fn different_local_apps_can_require_different_remote_versions() {
    let root = tempfile::tempdir().unwrap();
    project(root.path());
    for (name, version) in [("a", "1.0.0"), ("b", "2.0.0")] {
        let path = root.path().join(name);
        std::fs::create_dir(&path).unwrap();
        project(&path);
        std::fs::write(path.join("jade.toml"), format!("[package]\nname='{name}'\nversion='1.0.0'\ndescription='Local app'\nlicense='MIT'\n[[dependencies]]\nname='shared'\nversion='{version}'\n")).unwrap();
    }
    let manifest = root.path().join("jade.toml");
    let mut text = std::fs::read_to_string(&manifest).unwrap();
    text.push_str("\n[[dependencies]]\nname='a'\nversion='1.0.0'\npath='a'\n[[dependencies]]\nname='b'\nversion='1.0.0'\npath='b'\n");
    std::fs::write(&manifest, text).unwrap();
    let (root, config) = crate::project::read(&manifest).unwrap();
    assert_eq!(local_projects(&root, &config).unwrap().len(), 3);
    for (name, version) in [("a", "1.0.0"), ("b", "2.0.0")] {
        let files = built_files(&root.join(name)).await;
        let manifest = crate::archive::waz_manifest(&files).unwrap();
        assert_eq!(
            manifest["dependencies"],
            json!([{"name":"shared","version":version}])
        );
    }
}

#[tokio::test]
async fn minimum_host_round_trips_in_deployment_waz() {
    let root = tempfile::tempdir().unwrap();
    project(root.path());
    let file = root.path().join("jade.toml");
    let base = std::fs::read_to_string(&file).unwrap();
    for invalid in [
        "0.1 || 0.2",
        "^^1.0",
        ">=0.9.4, <0.9.4",
        "0.01.0",
        "=1.2.3-rc.1",
        "1.2.3+",
        "",
    ] {
        std::fs::write(&file, format!("{base}pishoo-version='{invalid}'\n")).unwrap();
        assert!(crate::project::read(root.path()).is_err(), "{invalid}");
    }
    for requirement in ["0.10.0", "=0.9.4", "^0.9.4", ">=0.9.4, <0.11.0"].into_iter() {
        std::fs::write(&file, format!("{base}pishoo-version='{requirement}'\n")).unwrap();
        let files = built_files(root.path()).await;
        let manifest = crate::archive::waz_manifest(&files).unwrap();
        assert_eq!(manifest["package"]["pishoo-version"], requirement);
        assert_eq!(
            crate::package::manifest_identity(&manifest).unwrap()["pishoo_version"],
            requirement
        );
    }
}

#[derive(Debug)]
struct DevelopmentPeer(dhttp::resolve::EndpointAddr);
impl std::fmt::Display for DevelopmentPeer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("development test host")
    }
}
impl dhttp::resolve::Publish for DevelopmentPeer {
    fn publish<'a>(
        &'a self,
        _: &mut dyn Iterator<Item = dhttp::resolve::EndpointAddr>,
    ) -> dhttp::resolve::PublishFuture<'a> {
        Box::pin(async { Ok(()) })
    }
}

impl dhttp::resolve::Resolve for DevelopmentPeer {
    fn lookup<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        _: Option<dhttp::resolve::Family>,
    ) -> dhttp::resolve::ResolveFuture<'a> {
        use futures::{FutureExt, StreamExt};
        async move { Ok(futures::stream::iter([(dhttp::resolve::Source::System, self.0)]).boxed()) }
            .boxed()
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "run alone; generates ordinary TLS credentials and owns global TLS/DNS/UDP"]
async fn real_http3_deploys_with_ordinary_identity_credentials() {
    use std::sync::Arc;

    use http_body_util::BodyExt;
    use qprotocol::Dock;
    let root = tempfile::tempdir().unwrap();
    let host = "dev.zero.ai.dhttp.net";
    crate::test_credentials::generate(root.path(), &[("dev.zero.ai", host, &"a".repeat(64))]);
    let profile =
        genmeta_identity::home::IdentityProfile::try_from(root.path().join("dev.zero.ai")).unwrap();
    let ca = std::fs::read(root.path().join("ca.crt")).unwrap();
    let peer = Dock::global()
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    dhttp::init().await.unwrap();
    qtls::RootCerts::set(
        rustls_pemfile::certs(&mut ca.as_slice())
            .collect::<std::result::Result<Vec<_>, _>>()
            .unwrap(),
    )
    .unwrap();
    dhttp::resolve::NameService::add(Arc::new(DevelopmentPeer(
        dhttp::resolve::EndpointAddr::direct(peer.socket().address()),
    )));
    let endpoint = dhttp::Endpoint::from(
        qbase::endpoint::Endpoint::new(
            host,
            profile.load_certificates().await.unwrap(),
            profile.load_private_key().await.unwrap(),
            profile.load_ocsp().await.unwrap(),
        )
        .unwrap(),
    );

    let project_dir = root.path().join("app");
    std::fs::create_dir(&project_dir).unwrap();
    project(&project_dir);
    let (report, bytes) = crate::pack::build(project_dir, None, false, Some(host))
        .await
        .unwrap();
    let service = tower::service_fn(move |request: http::Request<dhttp::Body>| async move {
        assert_eq!(request.uri().path(), "/std/sys/deploy");
        let peer = request
            .extensions()
            .get::<dhttp::HandshakeSummary>()
            .unwrap();
        assert_eq!(peer.remote.as_ref().unwrap().name(), host);
        let (parts, body) = request.into_parts();
        let bytes = body.collect().await.unwrap().to_bytes();
        let response = match parts.method {
            http::Method::DELETE => {
                assert_eq!(parts.headers[header::CONTENT_TYPE], "application/json");
                let request: Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(
                    request,
                    json!({"id":format!("{host}/hello"), "version":"1.0.0"})
                );
                json!({"id":request["id"], "version":request["version"], "removed":true, "data_retained":true})
            }
            http::Method::POST => {
                assert_eq!(parts.headers[header::CONTENT_TYPE], "application/zip");
                let metadata = package::inspect_unsigned(&bytes).unwrap();
                json!({"id":metadata["id"], "version":metadata["version"], "package_sha256":package::digest(&bytes)})
            }
            other => panic!("unexpected deployment method {other}"),
        };
        let body =
            http_body_util::Full::new(bytes::Bytes::from(response.to_string())).boxed_unsync();
        Ok::<_, dhttp::BoxError>(
            http::Response::builder()
                .header(header::SERVER, "pishoo/0.9.5")
                .header(header::CONTENT_TYPE, "application/json")
                .body(body)
                .unwrap(),
        )
    });
    let _listener = endpoint
        .listen(dhttp::Scope::Loopback.into(), service)
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(20),
        send(&endpoint, host, Action::Deploy, bytes, &report),
    )
    .await
    .unwrap()
    .unwrap();

    let (report, bytes) = undeploy_request(root.path().join("app/build/hello-1.0.0.waz"))
        .await
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(20),
        send(&endpoint, host, Action::Undeploy, bytes, &report),
    )
    .await
    .unwrap()
    .unwrap();
}

#[tokio::test]
async fn undeploy_reads_only_the_requested_identity_and_verifies_the_receipt() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("jade.toml"), "[package]\nname='demo'\nauthor='test.sky.lee'\nversion='1.2.3'\ndescription='Demo'\nlicense='MIT'\n[[dependencies]]\nname='other'\nversion='^1'\npath='missing'\n").unwrap();
    let (expected, bytes) = undeploy_request(root.path().into()).await.unwrap();
    assert!(!root.path().join("build").exists());
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap(),
        json!({"id":"test.sky.lee.dhttp.net/demo","version":"1.2.3"})
    );
    let response = |receipt: &Value| {
        http::Response::builder()
            .header("server", "pishoo/0.9.5")
            .body(serde_json::to_vec(receipt).unwrap())
            .unwrap()
    };
    confirm(&response(&expected), &expected).unwrap();
    for field in ["id", "version", "removed", "data_retained"] {
        let mut changed = expected.clone();
        changed.as_object_mut().unwrap().remove(field);
        assert_eq!(
            confirm(&response(&changed), &expected).unwrap_err().code,
            "E_DEPLOY_UNKNOWN"
        );
    }
}
