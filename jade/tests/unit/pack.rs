use super::*;

#[test]
fn package_compat_is_in_the_component_once() {
    let mut wasm = b"\0asm\x0d\0\x01\0".to_vec();
    embed_compat(&mut wasm, Some(">=0.3.8"), "0.3.9").unwrap();
    assert!(wasm.ends_with(b"pishoo:db-lib-versions>=0.3.8"));
    let original = wasm.clone();
    embed_compat(&mut wasm, None, "0.3.9").unwrap();
    embed_compat(&mut wasm, Some(">=0.3.8"), "0.3.9").unwrap();
    assert_eq!(wasm, original);
    assert!(embed_compat(&mut wasm, Some("^0.3.9"), "0.3.9").is_err());
    wasm.extend_from_within(8..);
    assert!(embed_compat(&mut wasm, None, "0.3.9").is_err());
}

#[test]
fn jade_short_requirements_keep_the_waz_host_field() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let file = root.join("jade.toml");
    let base = "[package]\nname='hello'\nversion='0.3.9'\ndescription='Test'\nlicense='MIT'\npishoo='>=0.9.5'\n";
    std::fs::write(root.join("index.html"), "hello").unwrap();
    std::fs::write(&file, format!("{base}compat='>=0.3.8'")).unwrap();
    assert!(crate::project::read(root).is_err());
    std::fs::write(root.join("lib.wasm"), []).unwrap();
    let (_, config) = crate::project::read(root).unwrap();
    assert_eq!(config.package.compat.as_deref(), Some(">=0.3.8"));
    let doc = config.release_manifest("alice.dhttp.net");
    assert_eq!(doc["package"]["pishoo-version"], ">=0.9.5");
    assert!(doc["package"].get("compat").is_none());
    for invalid in [
        "compat='>=0.4.0'",
        "compat='oops'",
        "pishoo-version='0.9.5'",
    ] {
        std::fs::write(&file, format!("{base}{invalid}")).unwrap();
        assert!(crate::project::read(root).is_err());
    }
}

#[test]
fn promotes_rust_command_sections_before_signing() {
    let program = b"\0asm\x0d\0\x01\0";
    let name = b"pishoo:command/sh";
    let mut payload = Vec::new();
    wasm_write_length(name.len(), &mut payload);
    payload.extend_from_slice(name);
    payload.extend_from_slice(program);
    let mut module = b"\0asm\x01\0\0\0".to_vec();
    module.push(0);
    wasm_write_length(payload.len(), &mut module);
    module.extend_from_slice(&payload);
    let mut backend = b"\0asm\x0d\0\x01\0".to_vec();
    backend.push(1);
    wasm_write_length(module.len(), &mut backend);
    backend.extend_from_slice(&module);
    let document = br#"{"openapi":"3.1.0","paths":{}}"#;
    let output = embedded_openapi(backend.clone(), Some(document)).unwrap();
    let sections = wasmparser::Parser::new(0)
        .parse_all(&output)
        .filter_map(|payload| match payload.unwrap() {
            wasmparser::Payload::CustomSection(section)
                if section.name() == "pishoo:command/sh" =>
            {
                Some(section.data())
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(sections, vec![program.as_slice()]);
    assert_eq!(embedded_openapi(output.clone(), None).unwrap(), output);
    backend.push(0);
    wasm_write_length(payload.len(), &mut backend);
    backend.extend_from_slice(&payload);
    assert!(embedded_openapi(backend, Some(document)).is_err());
}

#[test]
fn embeds_one_openapi_before_package_signing() {
    let document = br#"{"openapi":"3.1.0","info":{"version":"1.0.0"},"paths":{}}"#;
    let original = b"\0asm\x0d\0\x01\0".to_vec();
    let embedded = embedded_openapi(original.clone(), Some(document)).unwrap();
    assert!(embedded.starts_with(&original));
    assert!(
        embedded
            .windows(document.len())
            .any(|bytes| bytes == document)
    );
    assert_eq!(embedded_openapi(embedded.clone(), None).unwrap(), embedded);
    assert_eq!(
        embedded_openapi(embedded.clone(), Some(document)).unwrap(),
        embedded
    );
    assert!(embedded_openapi(embedded, Some(br#"{"openapi":"3.1.0","paths":{"/x":{}}}"#)).is_err());
    assert!(embedded_openapi(original, None).is_err());
}

#[test]
fn rejects_duplicate_and_truncated_embedded_documents() {
    let document = br#"{"openapi":"3.1.0","paths":{}}"#;
    let original = b"\0asm\x0d\0\x01\0".to_vec();
    let mut embedded = embedded_openapi(original, Some(document)).unwrap();
    embedded.extend_from_within(8..);
    assert!(embedded_openapi(embedded, None).is_err());
    assert!(embedded_openapi(b"\0asm\x0d\0\x01\0\0\x80".to_vec(), None).is_err());
}

#[tokio::test]
async fn static_resources_exclude_local_dependency_projects_and_nested_manifests() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::write(root.join("index.html"), "application").unwrap();
    std::fs::write(root.join("jade.toml"), "[package]\nname='application'\nversion='1.0.0'\ndescription='Test'\nlicense='MIT'\n[[dependencies]]\nname='child'\nversion='1.0.0'\npath='packages/child/config.toml'\n").unwrap();
    for directory in ["packages/child", "assets/indirect"] {
        let path = root.join(directory);
        std::fs::create_dir_all(path.join("build")).unwrap();
        std::fs::write(path.join("build/private-key"), "local cache").unwrap();
        std::fs::write(path.join("source"), "private source").unwrap();
    }
    std::fs::write(
        root.join("packages/child/config.toml"),
        "path='/private/local/source'",
    )
    .unwrap();
    std::fs::write(
        root.join("assets/indirect/jade.toml"),
        "path='/private/transitive/source'",
    )
    .unwrap();
    std::fs::write(root.join("assets/style.css"), "body {}").unwrap();
    let (root, config) = crate::project::read(root).unwrap();
    let files = build_files(
        &root,
        &config,
        "dev.alex.chen.dhttp.net",
        &root.join("build/application-1.0.0.waz"),
    )
    .await
    .unwrap();
    let archive = crate::archive::waz_write(&files).unwrap();
    let packaged = crate::archive::waz_read(&archive).unwrap();
    assert_eq!(packaged["web/index.html"], b"application");
    assert!(!packaged.contains_key("web/jade.toml"));
    assert_eq!(packaged["web/assets/style.css"], b"body {}");
    assert!(
        !packaged
            .keys()
            .any(|path| path.starts_with("web/packages/child/")
                || path.starts_with("web/assets/indirect/"))
    );
    assert!(!packaged.values().any(|bytes| {
        bytes
            .windows(b"/private/".len())
            .any(|part| part == b"/private/")
    }));
}

#[test]
fn hierarchical_package_identity_is_not_reduced_to_its_leaf() {
    for name in ["message", "comm/message", "live/video/room"] {
        assert!(valid_id(&format!("dev.genmeta.tech.dhttp.net/{name}")));
    }
    for name in [
        "comm//group",
        "/comm/group",
        "comm/../group",
        "comm/group/",
        "comm%2Fgroup",
        "comm/Group",
    ] {
        assert!(!valid_id(&format!("dev.genmeta.tech.dhttp.net/{name}")));
    }
}

#[tokio::test]
async fn new_standard_lib_builds_require_the_std_namespace() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join("jade.toml"),
        "[package]\nname='profile'\nversion='1.0.0'\ndescription='Test'\nlicense='MIT'\n",
    )
    .unwrap();
    std::fs::write(root.path().join("lib.wasm"), b"\0asm\x0d\0\x01\0").unwrap();
    let (project, config) = crate::project::read(root.path()).unwrap();
    let error = build_files(
        &project,
        &config,
        "dev.genmeta.tech.dhttp.net",
        &root.path().join("build/output.waz"),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code, "E_CONFIG_INVALID");
    assert!(error.message.contains("std/"));
}

#[test]
fn metadata_and_exact_lookup_require_the_same_stable_release() {
    let original = serde_json::json!({
        "package": {"author":"alice.dhttp.net","name":"docs","title":"Docs",
            "description":"Docs","license":"MIT","release-notes":"Release","version":"1.0.0"},
        "dependencies":[{"name":"notes","version":"1.0.0"}]
    });
    for (raw, expected) in [
        ("0.0.0", true),
        ("18446744073709551615.0.0", true),
        ("18446744073709551616.0.0", false),
        ("1.2.3+build", false),
        ("1.2.3-rc.1", false),
        ("01.2.3", false),
        ("=1.2.3", false),
        ("^1.2.3", false),
        ("1.2", false),
    ] {
        let mut package = original.clone();
        package["package"]["version"] = raw.into();
        assert_eq!(validate_metadata(&package, true).is_ok(), expected, "{raw}");
        assert_eq!(
            crate::package::version_path(&package["package"]).is_ok(),
            expected,
            "{raw}"
        );
        let mut caller = original.clone();
        caller["dependencies"][0]["version"] = raw.into();
        assert_eq!(validate_metadata(&caller, true).is_ok(), expected, "{raw}");
    }
}

#[test]
fn dependency_constraints_do_not_change_the_release_identity() {
    for (raw, valid) in [
        ("0.1.5", true),
        ("=0.1.5", true),
        ("^0.1.5", true),
        ("^1.2.3", true),
        ("^1.2", true),
        ("^01.2.3", false),
        ("^1.2.3-beta", true),
        ("^^1.2.3", false),
    ] {
        let mut manifest = serde_json::json!({
            "format":"waz/2", "package":{"author":"alice.dhttp.net","name":"demo","version":"1.0.0",
            "title":"Demo","description":"Demo","license":"MIT","release-notes":"Test"},
            "dependencies":[{"name":"std/comm/group","version":raw}]
        });
        assert_eq!(validate_metadata(&manifest, true).is_ok(), valid, "{raw}");
        manifest["package"]["version"] = raw.into();
        assert_eq!(
            crate::package::version_path(&manifest["package"]).is_ok(),
            raw == "0.1.5"
        );
    }
}
