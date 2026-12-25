//! Only this task can create and sign network-aware snapshots. No store connection.
use std::fs;

use super::*;
use crate::{
    archive::{CANDIDATE, waz_manifest, waz_read, waz_write},
    cli::{Command, Template},
};

const AUTHOR: &str = "developer.dhttp.net";

async fn create(path: &Path, template: Template) -> Value {
    crate::cli::run(
        Command::Create {
            path: path.into(),
            name: None,
            template,
        },
        true,
    )
    .await
    .unwrap();
    toml::from_str(&fs::read_to_string(path.join("jade.toml")).unwrap()).unwrap()
}

#[tokio::test]
async fn templates_only_opt_in_backend_projects_in_the_candidate() {
    let root = tempfile::tempdir().unwrap();
    for (name, template, backend) in [
        ("api", Template::Api, true),
        ("fullstack", Template::Fullstack, true),
        ("static", Template::Static, false),
        ("web", Template::Web, false),
    ] {
        let ordinary = create(&root.path().join(format!("old-{name}")), template).await;
        assert!(ordinary.get("network").is_none());
        assert!(ordinary["package"].get("pishoo").is_none());
        let path = root.path().join(name);
        let doc = CANDIDATE
            .scope((), async {
                let doc = create(&path, template).await;
                crate::project::read(&path).unwrap();
                doc
            })
            .await;
        if backend {
            assert_eq!(doc["network"], json!({"domains":[]}));
            assert_eq!(doc["package"]["pishoo"], ">=0.9.5");
            // The ordinary reader understands H. Building and publishing
            // stay gated independently, before compiling sources or loading credentials.
            assert!(crate::project::read(&path).is_ok());
            let error = crate::pack::build(path.clone(), None, false, None)
                .await
                .unwrap_err();
            assert!(error.message.contains("[network]"));
            let error = read_input(&path).await.unwrap_err();
            assert!(error.message.contains("[network]"));
        } else {
            assert!(doc.get("network").is_none());
            assert!(doc["package"].get("pishoo").is_none());
        }
    }
}

fn component(root: &Path) {
    let doc = serde_json::to_vec(&json!({
        "openapi":"3.1.0","info":{"title":"Test","version":"0.1.0"},
        "paths":{"/page":{"get":{"operationId":"readPage","summary":"Read page","responses":{"200":{"description":"OK"}}}}}
    })).unwrap();
    let bytes = crate::pack::embedded_openapi(
        include_bytes!("../fixtures/upload-handler.wasm").to_vec(),
        Some(&doc),
    )
    .unwrap();
    fs::write(root.join("lib.wasm"), bytes).unwrap();
}

#[tokio::test]
async fn project_declarations_fail_before_build_or_overwrite() {
    CANDIDATE.scope((), reject_bad_projects()).await;
}

async fn reject_bad_projects() {
    let root = tempfile::tempdir().unwrap();
    let base = "[package]\nname='hello'\nversion='0.1.0'\nauthor='developer'\ndescription='Test'\nlicense='MIT'\n";
    let file = root.path().join("jade.toml");
    fs::write(root.path().join("index.html"), "test").unwrap();
    fs::write(
        &file,
        format!("{base}pishoo='>=0.9.5'\n[network]\ndomains=[]"),
    )
    .unwrap();
    assert!(
        crate::project::read(root.path())
            .unwrap_err()
            .message
            .contains("Lib")
    );
    component(root.path());
    fs::write(&file, format!("network=[[]]\n{base}pishoo='>=0.9.5'\n")).unwrap();
    assert!(crate::project::read(root.path()).is_err());
    let mut bad = vec![
        "domains=['dhttp.net']".to_owned(),
        "domains=['127.0.0.1']".into(),
        "domains=['A.test','a.test.']".into(),
        "domains=['*.example']".into(),
        "domains=[]\nversion=1".into(),
        "domains=[]\npath='/'".into(),
        "domains=[1]".into(),
        "".into(),
    ];
    bad.push(format!(
        "domains={:?}",
        (0..101).map(|i| format!("h{i}.test")).collect::<Vec<_>>()
    ));
    for block in bad {
        fs::write(&file, format!("{base}pishoo='>=0.9.5'\n[network]\n{block}")).unwrap();
        assert!(crate::project::read(root.path()).is_err(), "{block}");
    }
    fs::write(&file, base).unwrap();
    let (report, old) = crate::pack::build(root.path().into(), None, false, None)
        .await
        .unwrap();
    assert_eq!(report["addressing"], json!({"mode":"legacy"}));
    assert_eq!(fs::read_to_string(&file).unwrap(), base);
    for req in [
        "",
        "pishoo='>=0.9.4'",
        "pishoo='>=0.9.5, <0.9.5'",
        "pishoo='>=0.9.5-alpha'",
    ] {
        let source = format!("{base}{req}\n[network]\ndomains=[]\n");
        fs::write(&file, &source).unwrap();
        let error = crate::pack::build(root.path().into(), None, false, None)
            .await
            .unwrap_err();
        assert_eq!(error.code, "E_CONFIG_INVALID");
        assert_eq!(fs::read_to_string(&file).unwrap(), source);
        assert_eq!(
            fs::read(root.path().join("build/hello-0.1.0.waz")).unwrap(),
            old
        );
    }
}

// Exercise the generated jade.toml and the actual build/inspect/sign flow without
// invoking npm or fetching a template SDK. Use the checked-in WASI component.
async fn snapshots(output: &Path) {
    let root = tempfile::tempdir().unwrap();
    let (certificates, key) = credentials::developer(AUTHOR, &"a".repeat(64));
    let key = qtls::default_provider()
        .key_provider
        .load_private_key(key)
        .unwrap();
    for (name, template) in [
        ("empty", Template::Api),
        ("exact", Template::Fullstack),
        ("legacy", Template::Api),
    ] {
        let project = root.path().join(name);
        let mut doc = create(&project, template).await;
        fs::rename(project.join("wasm"), project.join("example")).unwrap();
        component(&project);
        if name == "exact" {
            fs::rename(
                project.join("web/package.json"),
                project.join("example/package.json"),
            )
            .unwrap();
            doc["network"]["domains"] = json!(["API.Example.", "bücher.example"]);
            doc["package"]["pishoo"] = json!(">0.9.4, <0.10");
        } else if name == "legacy" {
            doc.as_object_mut().unwrap().remove("network");
            doc["package"].as_object_mut().unwrap().remove("pishoo");
        }
        doc["package"]["author"] = json!(AUTHOR);
        let config = project.join("jade.toml");
        let source = toml::to_string_pretty(&doc).unwrap();
        fs::write(&config, &source).unwrap();
        let (report, unsigned) = crate::pack::build(project.clone(), None, false, None)
            .await
            .unwrap();
        let file = Path::new(report["file"].as_str().unwrap());
        let (snapshot, metadata) = read_input(&project).await.unwrap();
        assert_eq!(snapshot, unsigned);
        assert_eq!(read_input(file).await.unwrap().0, unsigned);
        assert_eq!(report["addressing"], metadata["addressing"]);
        let files = waz_read(&unsigned).unwrap();
        let release = waz_manifest(&files).unwrap();
        assert!(release.get("signature").is_none());
        assert_eq!(release.get("web").is_some(), name == "exact");
        if name == "legacy" {
            assert!(release.get("network").is_none());
            assert_eq!(metadata["addressing"], json!({"mode":"legacy"}));
        } else {
            let domains = if name == "exact" {
                json!(["api.example", "xn--bcher-kva.example"])
            } else {
                json!([])
            };
            assert_eq!(release["network"], json!({"version":1,"domains":domains}));
            assert_eq!(
                release["package"]["pishoo-version"],
                doc["package"]["pishoo"]
            );
            assert_eq!(
                metadata["addressing"],
                json!({"mode":"explicit","version":1,"domains":domains})
            );
        }
        if name == "empty" {
            for req in [
                None,
                Some(">=0.9.4"),
                Some(">=0.9.5, <0.9.5"),
                Some(">=0.9.5-alpha"),
            ] {
                let mut malformed = files.clone();
                let mut manifest = release.clone();
                if let Some(req) = req {
                    manifest["package"]["pishoo-version"] = req.into();
                } else {
                    manifest["package"]
                        .as_object_mut()
                        .unwrap()
                        .remove("pishoo-version");
                }
                malformed.insert(
                    "manifest.toml".into(),
                    toml::to_string_pretty(&manifest).unwrap().into_bytes(),
                );
                let bytes = waz_write(&malformed).unwrap();
                fs::write(file, &bytes).unwrap();
                assert_eq!(
                    read_input(&project).await.unwrap_err().code,
                    "E_PACKAGE_INVALID"
                );
                assert_eq!(
                    read_input(file).await.unwrap_err().code,
                    "E_PACKAGE_INVALID"
                );
                assert!(sign_package(malformed, &certificates, &key).is_err());
                assert_eq!(fs::read(file).unwrap(), bytes);
            }
            fs::write(file, &unsigned).unwrap();
        }
        let signed = sign_package(files, &certificates, &key).unwrap();
        assert_eq!(inspect_package(&signed).unwrap(), metadata);
        assert_eq!(
            payload_digest(&signed).unwrap(),
            payload_digest(&unsigned).unwrap()
        );
        persist_signed_snapshot(&project, &unsigned, &signed).unwrap();
        assert_eq!(read_input(&project).await.unwrap().0, signed);
        assert_eq!(fs::read_to_string(&config).unwrap(), source);
        fs::write(output.join(format!("{name}.waz")), signed).unwrap();
    }
}

#[tokio::test]
async fn verify_original_host_floor_before_signing() {
    let temp = tempfile::tempdir().unwrap();
    CANDIDATE.scope((), snapshots(temp.path())).await;
    for name in ["empty", "exact", "legacy"] {
        let bytes = fs::read(temp.path().join(format!("{name}.waz"))).unwrap();
        let metadata = inspect_package(&bytes).unwrap();
        assert_eq!(
            metadata["addressing"]["mode"],
            if name == "legacy" {
                "legacy"
            } else {
                "explicit"
            }
        );
        let file = temp.path().join(format!("{name}.waz"));
        assert_eq!(read_input(&file).await.is_ok(), name == "legacy");
        assert_eq!(fs::read(&file).unwrap(), bytes);
    }
}

#[tokio::test]
#[ignore = "export isolated Jade snapshots for Registry"]
async fn export_candidate_snapshots() {
    let out = PathBuf::from(std::env::var_os("WAZ_CANDIDATE_OUTPUT").unwrap());
    fs::create_dir(&out).unwrap();
    CANDIDATE.scope((), snapshots(&out)).await;
}
