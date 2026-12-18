use super::*;

#[tokio::test]
async fn hosting_credentials_require_a_matching_key_but_not_cached_ocsp() {
    let root = tempfile::tempdir().unwrap();
    let host = "dev.zero.ai.dhttp.net";
    crate::test_credentials::generate(root.path(), &[("dev.zero.ai", host, &"a".repeat(64))]);
    let profile =
        genmeta_identity::home::IdentityProfile::try_from(root.path().join("dev.zero.ai")).unwrap();
    std::fs::remove_file(profile.ocsp_path()).unwrap();
    validate_host(&profile).await.unwrap();

    let key = rcgen::KeyPair::generate().unwrap();
    std::fs::remove_file(profile.key_path()).unwrap();
    std::fs::write(profile.key_path(), key.serialize_pem()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(profile.key_path(), std::fs::Permissions::from_mode(0o400))
            .unwrap();
    }
    let error = validate_host(&profile).await.unwrap_err();
    assert_eq!(error.code, "E_IDENTITY_UNAVAILABLE");
    assert!(
        error
            .hint
            .unwrap()
            .contains("genmeta identity apply dev.zero.ai")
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

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn build_stages_plain_files_without_changing_the_release() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("project");
    std::fs::create_dir(&source).unwrap();
    project(&source);
    let manifest = source.join("jade.toml");
    std::fs::write(
        &manifest,
        std::fs::read_to_string(&manifest)
            .unwrap()
            .replace("name='hello'", "name='hello'\nauthor='dev.test.sky.lee'"),
    )
    .unwrap();

    crate::pack::run(source.clone(), None, false).await.unwrap();
    let release = source.join("build/hello-1.0.0.waz");
    let original = std::fs::read(&release).unwrap();
    let (_, files) = build(&source, "dev.test.sky.lee.dhttp.net").await.unwrap();
    let package = stage_package(root.path().join("package"), &files).unwrap();
    assert_eq!(package["name"], "hello");
    assert_eq!(package["author"], "dev.test.sky.lee.dhttp.net");
    assert_eq!(package["version"], "1.0.0");
    assert_eq!(package["wasm"], Value::Null);
    assert_eq!(package["dependencies"], json!([]));
    let app = Path::new(package["app"].as_str().unwrap());
    assert!(app.is_absolute());
    assert_eq!(std::fs::read(app.join("index.html")).unwrap(), b"first");
    assert_eq!(std::fs::read(&release).unwrap(), original);
    assert_eq!(crate::archive::waz_read(&original).unwrap(), files);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn stage_rejects_assets_that_escape_the_app_directory() {
    let root = tempfile::tempdir().unwrap();
    project(root.path());
    let (_, mut files) = build(root.path(), "test.sky.lee.dhttp.net").await.unwrap();
    files.insert("web/../outside".into(), b"unexpected".to_vec());
    assert!(stage_package(root.path().join("package"), &files).is_err());
    assert!(!root.path().join("package/outside").exists());
}

#[test]
fn watcher_tracks_contents_and_ignores_build_outputs_and_dependencies() {
    let root = tempfile::tempdir().unwrap();
    project(root.path());
    let before = source_fingerprint(root.path()).unwrap();
    for ignored in ["build", "target", "node_modules", ".git", ".jade"] {
        std::fs::create_dir(root.path().join(ignored)).unwrap();
        std::fs::write(root.path().join(ignored).join("generated"), "output").unwrap();
    }
    assert_eq!(source_fingerprint(root.path()).unwrap(), before);
    std::fs::write(root.path().join("public/index.html"), "second").unwrap();
    assert_ne!(source_fingerprint(root.path()).unwrap(), before);
    std::fs::create_dir_all(root.path().join("wasm/src")).unwrap();
    std::fs::write(root.path().join("wasm/src/lib.rs"), "first").unwrap();
    let before = source_fingerprint(root.path()).unwrap();
    std::fs::write(root.path().join("wasm/src/lib.rs"), "second").unwrap();
    assert_ne!(source_fingerprint(root.path()).unwrap(), before);
    let before = source_fingerprint(root.path()).unwrap();
    std::fs::create_dir_all(root.path().join("wasm/target")).unwrap();
    std::fs::write(root.path().join("wasm/target/output.wasm"), "generated").unwrap();
    assert_eq!(source_fingerprint(root.path()).unwrap(), before);
}

#[test]
fn watcher_includes_static_dist_projects_but_excludes_compiler_dist_output() {
    let root = tempfile::tempdir().unwrap();
    project(root.path());
    std::fs::rename(root.path().join("public"), root.path().join("dist")).unwrap();
    let first = source_fingerprint(root.path()).unwrap();
    std::fs::write(root.path().join("dist/index.html"), "edited static input").unwrap();
    assert_ne!(source_fingerprint(root.path()).unwrap(), first);
    std::fs::write(
        root.path().join("package.json"),
        r#"{"scripts":{"build":"vite build"}}"#,
    )
    .unwrap();
    let before_output = source_fingerprint(root.path()).unwrap();
    std::fs::write(root.path().join("dist/index.html"), "compiler output").unwrap();
    assert_eq!(source_fingerprint(root.path()).unwrap(), before_output);
}

#[tokio::test]
async fn default_identity_resolves_its_child_while_configured_author_is_used_exactly() {
    let root = tempfile::tempdir().unwrap();
    let home = genmeta_identity::home::DhttpHome::new(root.path().to_path_buf());
    assert_eq!(
        crate::identity::default_developer_name(&home)
            .await
            .unwrap_err()
            .code,
        "E_IDENTITY_REQUIRED"
    );
    assert_eq!(
        crate::identity::select(Some("dev.one.ai")).await.unwrap(),
        "dev.one.ai.dhttp.net"
    );
    std::fs::write(
        home.settings_path(),
        "[default]\nname='dev.wang.dhttp.net'\n",
    )
    .unwrap();
    assert_eq!(
        crate::identity::default_developer_name(&home)
            .await
            .unwrap(),
        "dev.dev.wang.dhttp.net"
    );
    std::fs::write(
        home.settings_path(),
        "[default]\nname='dev.dev.wang.dhttp.net'\n",
    )
    .unwrap();
    assert_eq!(
        crate::identity::default_developer_name(&home)
            .await
            .unwrap(),
        "dev.dev.wang.dhttp.net"
    );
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
    let (locals, remote) = projects(&app.join("jade.toml"), "dev.zero.ai.dhttp.net").unwrap();
    assert_eq!(locals.len(), 2);
    assert_eq!(locals["profile"], local.canonicalize().unwrap());
    assert_eq!(remote, vec![json!({"name":"message","version":"0.2.1"})]);
    let before = graph_fingerprint(&locals).unwrap();
    std::fs::write(local.join("public/index.html"), "local dependency changed").unwrap();
    assert_ne!(before, graph_fingerprint(&locals).unwrap());
    let (_, files) = build(&app, "dev.zero.ai.dhttp.net").await.unwrap();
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
    assert!(projects(&app, "dev.zero.ai.dhttp.net").is_ok());
    let entry = app.join("jade.toml");
    let pinned = std::fs::read_to_string(&entry)
        .unwrap()
        .replace("version='1.0.0'\npath=", "version='=1.0.0'\npath=");
    std::fs::write(entry, pinned).unwrap();
    assert!(projects(&app, "dev.zero.ai.dhttp.net").is_err());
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
    let (local, remote) = projects(&message, "dev.zero.ai.dhttp.net").unwrap();
    assert_eq!(local.len(), 2);
    assert_eq!(local["std/comm/message"], message.canonicalize().unwrap());
    assert_eq!(local["std/comm/group"], group.canonicalize().unwrap());
    assert!(remote.is_empty());

    let manifest = group.join("jade.toml");
    let text = std::fs::read_to_string(&manifest)
        .unwrap()
        .replace("path='../message'", "");
    std::fs::write(&manifest, &text).unwrap();
    assert!(
        projects(&message, "dev.zero.ai.dhttp.net")
            .unwrap()
            .1
            .is_empty()
    );
    let text = text.replace(
        "name='std/comm/message'\nversion='1.0.0'",
        "name='std/comm/message'\nversion='2.0.0'",
    );
    std::fs::write(&manifest, text).unwrap();
    assert!(projects(&message, "dev.zero.ai.dhttp.net").is_err());
}

#[test]
fn conflicting_versions_in_one_manifest_are_rejected() {
    let root = tempfile::tempdir().unwrap();
    project(root.path());
    let manifest = std::fs::read_to_string(root.path().join("jade.toml")).unwrap();
    std::fs::write(root.path().join("jade.toml"), format!("{manifest}\n[[dependencies]]\nname='message'\nversion='0.2.1'\n\n[[dependencies]]\nname='message'\nversion='0.3.0'\n")).unwrap();
    assert!(projects(root.path(), "dev.zero.ai.dhttp.net").is_err());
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
async fn real_http3_installs_exact_dependencies_using_ordinary_identity_credentials() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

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
    let incorrect = Arc::new(AtomicBool::new(false));
    let dependency = json!({"name":"message","version":"0.2.1"});
    let pin = json!({"name":"message","version":"=0.2.1"});
    let listener = endpoint
        .listen(
            dhttp::Scope::Loopback.into(),
            tower::service_fn({
                let incorrect = incorrect.clone();
                let dependency = dependency.clone();
                move |request: http::Request<dhttp::Body>| {
                    let incorrect = incorrect.clone();
                    let dependency = dependency.clone();
                    async move {
                        if request.uri().path() == "/std/sys/pkg/list" {
                            assert_eq!(request.method(), http::Method::GET);
                            assert!(!request.headers().contains_key("accept-version"));
                            let body = http_body_util::Full::new(bytes::Bytes::from_static(b"[]"))
                                .boxed_unsync();
                            return Ok(http::Response::builder()
                                .header("server", "pishoo/0.9.5")
                                .body(body)
                                .unwrap());
                        }
                        assert_eq!(request.method(), http::Method::POST);
                        assert_eq!(request.headers()["accept-version"], "=0.9.5");
                        assert_eq!(request.uri().path(), "/std/sys/pkg/install");
                        let handshake = request
                            .extensions()
                            .get::<dhttp::HandshakeSummary>()
                            .unwrap();
                        assert_eq!(
                            handshake.remote.as_ref().unwrap().name(),
                            "dev.zero.ai.dhttp.net"
                        );
                        let bytes = request.into_body().collect().await.unwrap().to_bytes();
                        assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), dependency);
                        let mut saved = dependency;
                        if incorrect.load(Ordering::SeqCst) {
                            saved["version"] = "9.9.9".into();
                        }
                        let body = http_body_util::Full::new(bytes::Bytes::from(
                            serde_json::to_vec(&saved).unwrap(),
                        ))
                        .boxed_unsync();
                        Ok::<_, dhttp::BoxError>(
                            http::Response::builder()
                                .header("server", "pishoo/0.9.5")
                                .body(body)
                                .unwrap(),
                        )
                    }
                }
            }),
        )
        .unwrap();
    assert!(!profile.path().join("code-signing").exists());
    install_from_host(&endpoint, host, std::slice::from_ref(&pin))
        .await
        .unwrap();
    incorrect.store(true, Ordering::SeqCst);
    assert_eq!(
        install_from_host(&endpoint, host, &[pin])
            .await
            .unwrap_err()
            .code,
        "E_INSTALL_FAILED"
    );
    drop(listener);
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
    let (_, files) = build(root.path(), "dev.zero.ai.dhttp.net").await.unwrap();
    assert!(!files.contains_key("public/jade.toml"));
}

#[test]
fn changing_the_root_author_requires_restarting_the_running_identity() {
    let root = tempfile::tempdir().unwrap();
    project(root.path());
    let manifest = root.path().join("jade.toml");
    let initial = std::fs::read_to_string(&manifest).unwrap();
    std::fs::write(&manifest, format!("{initial}\nauthor='dev.alice.smith'\n")).unwrap();
    projects(root.path(), "dev.alice.smith.dhttp.net").unwrap();
    std::fs::write(&manifest, format!("{initial}\nauthor='dev.bob.smith'\n")).unwrap();
    let error = projects(root.path(), "dev.alice.smith.dhttp.net").unwrap_err();
    assert_eq!(error.code, "E_IDENTITY_MISMATCH");
    assert!(error.hint.unwrap().contains("Restart jade run"));
    projects(root.path(), "dev.bob.smith.dhttp.net").unwrap();
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn dev_install_receives_one_manifest_for_the_entire_cycle() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let profile = root.path().join("identity");
    std::fs::create_dir(&profile).unwrap();
    let script = root.path().join("pishoo");
    std::fs::write(
        &script,
        r#"#!/bin/sh
set -eu
test "$#" = 5
test "$1" = dev-install
test "$2" = --profile
test "$4" = --manifest
test ! -e "$3/received.json"
cp "$5" "$3/received.json"
"#,
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    let stage = tempfile::tempdir().unwrap();
    let packages = vec![
        json!({"name":"std/comm/message","author":"dev.genmeta.tech.dhttp.net","version":"0.3.8","wasm":stage.path().join("message.wasm"),"app":null,"dependencies":[{"name":"std/comm/group","version":"0.1.5"}]}),
        json!({"name":"std/comm/group","author":"dev.genmeta.tech.dhttp.net","version":"0.1.5","wasm":stage.path().join("group.wasm"),"app":null,"dependencies":[{"name":"std/comm/message","version":"0.3.8"}]}),
    ];
    install_batch(script.as_os_str(), &profile, stage.path(), &packages)
        .await
        .unwrap();
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(profile.join("received.json")).unwrap()).unwrap();
    assert_eq!(manifest, json!(packages));
    assert!(!profile.join("lib").exists());
    assert!(!profile.join("app").exists());

    let error = install_batch(
        std::ffi::OsStr::new("/usr/bin/false"),
        &profile,
        stage.path(),
        &packages,
    )
    .await
    .unwrap_err();
    assert_eq!(error.code, "E_INSTALL_FAILED");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn fresh_archives_only_the_selected_data_volume() {
    let root = tempfile::tempdir().unwrap();
    let data = data_directory(root.path(), "std/comm/group", "dev.genmeta.tech.dhttp.net");
    let other = data_directory(
        root.path(),
        "std/comm/message",
        "dev.genmeta.tech.dhttp.net",
    );
    for path in [&data, &other] {
        std::fs::create_dir_all(path).unwrap();
        std::fs::write(path.join("database"), b"saved").unwrap();
    }
    let reports = [json!({"data_directory":data,"has_api":true})];
    archive_data(root.path(), &reports).unwrap();
    assert!(!data.exists());
    assert!(other.join("database").is_file());
    let archive = std::fs::read_dir(data.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".group-previous-")
        })
        .unwrap();
    assert_eq!(std::fs::read(archive.join("database")).unwrap(), b"saved");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn namespaces_are_applied_once_in_development_storage() {
    let root = Path::new("/example");
    let author = "dev.genmeta.tech.dhttp.net";
    let standard = root.join(".volume/std/comm/group");
    assert_eq!(data_directory(root, "std/comm/group", author), standard);
    assert_eq!(data_directory(root, "comm/group", author), standard);
    assert_eq!(
        data_directory(root, "comm/group", "dev.zero.ai.dhttp.net"),
        root.join(".volume/comm/group")
    );
}

#[test]
fn different_local_apps_can_require_different_remote_versions() {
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
    let (_, remote) = projects(&manifest, "dev.zero.ai.dhttp.net").unwrap();
    assert_eq!(
        remote,
        vec![
            json!({"name":"shared","version":"1.0.0"}),
            json!({"name":"shared","version":"2.0.0"})
        ]
    );
}

#[test]
fn local_requirements_follow_cargo() {
    for (actual, req, matches) in [
        ("0.1.6", "0.1.5", true),
        ("0.1.6", "=0.1.5", false),
        ("0.1.5", "=0.1.5", true),
        ("0.1.6", "^0.1.5", true),
        ("0.2.0", "^0.1.5", false),
        ("1.9.9", "^1.2.3", true),
        ("2.0.0", "^1.2.3", false),
        ("0.0.4", "^0.0.3", false),
    ] {
        assert_eq!(satisfies(actual, req), matches);
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn minimum_host_round_trips_in_waz_and_dev_install() {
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
    for (index, requirement) in ["0.10.0", "=0.9.4", "^0.9.4", ">=0.9.4, <0.11.0"]
        .into_iter()
        .enumerate()
    {
        std::fs::write(&file, format!("{base}pishoo-version='{requirement}'\n")).unwrap();
        let (_, files) = build(root.path(), "dev.test.sky.lee.dhttp.net")
            .await
            .unwrap();
        let manifest = crate::archive::waz_manifest(&files).unwrap();
        assert_eq!(manifest["package"]["pishoo-version"], requirement);
        assert_eq!(
            crate::package::manifest_identity(&manifest).unwrap()["pishoo_version"],
            requirement
        );
        let staged = stage_package(root.path().join(format!("stage-{index}")), &files).unwrap();
        assert_eq!(staged["pishoo_version"], requirement);
    }
}
