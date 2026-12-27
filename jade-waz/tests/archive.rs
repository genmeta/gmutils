#![cfg(feature = "archive")]

use jade_waz::archive::{
    Files, signature_v2, waz_layout, waz_manifest, waz_payload, waz_signature, waz_toml,
};

const MANIFEST: &str = r#"format = "waz/2"
dependencies = []
frontend = "web"

[package]
author = "alice.dhttp.net"
name = "comm/demo"
version = "1.0.0"
title = "Demo"
description = "Signed documentation"
license = "MIT"
release-notes = "Initial"

[docs]
manual = "docs/manual.md"
readme = "https://example.com/readme"
"#;

fn demo() -> Files {
    Files::from([
        ("manifest.toml".to_owned(), MANIFEST.as_bytes().to_vec()),
        ("web/index.html".to_owned(), b"<h1>Demo</h1>".to_vec()),
        ("docs/manual.md".to_owned(), b"# Demo\n".to_vec()),
    ])
}

#[test]
fn waz_v2_toml_signature_boundary_and_payload_match_the_shared_vector() {
    let mut files = demo();
    waz_layout(&files, &waz_manifest(&files).unwrap()).unwrap();
    let payload = waz_payload(&files).unwrap();
    assert_eq!(
        payload,
        "d59bc128cfbd4d8735c597f9c284d2a89365110287c6efb5d24ef6c594cad9e2"
    );
    let signature = b"[signature]\nversion = 1\ncertificates = ['certificate']\nvalue = 'first'\n";
    files
        .get_mut("manifest.toml")
        .unwrap()
        .extend_from_slice(signature);
    assert_eq!(waz_payload(&files).unwrap(), payload);
    let mut changed = files.clone();
    changed.insert(
        "manifest.toml".into(),
        [
            MANIFEST.as_bytes(),
            b"[signature]\nversion = 1\ncertificates = ['other']\nvalue = 'second'\n",
        ]
        .concat(),
    );
    assert_eq!(waz_payload(&changed).unwrap(), payload);
    changed = files.clone();
    changed.insert("docs/manual.md".into(), b"# Changed\n".to_vec());
    assert_ne!(waz_payload(&changed).unwrap(), payload);
    changed = files.clone();
    changed.insert(
        "manifest.toml".into(),
        [
            b"# Added comment\n".as_slice(),
            files["manifest.toml"].as_slice(),
        ]
        .concat(),
    );
    assert_ne!(waz_payload(&changed).unwrap(), payload);
    assert_eq!(signature_v2(&files).unwrap()["value"], "first");
    assert_eq!(waz_signature(&files).unwrap()["signature"], "first");
    for suffix in ["[extra]\nvalue = 1\n", "[package]\nname = 'forged'\n"] {
        let mut bytes = files["manifest.toml"].clone();
        bytes.extend_from_slice(suffix.as_bytes());
        assert!(waz_toml(&bytes).is_err());
    }
    // Parser source spans distinguish a header-looking line inside a signed string.
    let multiline = MANIFEST.replace(
        "description = \"Signed documentation\"",
        "description = '''\nLiteral text\n[signature]\ninside the description\n'''",
    );
    let multiline = [multiline.as_bytes(), signature].concat();
    let (document, boundary) = waz_toml(&multiline).unwrap();
    assert!(
        document["package"]["description"]
            .as_str()
            .unwrap()
            .contains("[signature]")
    );
    assert_eq!(&multiline[boundary..], signature);
    let dotted = format!("signature.value = 'forged'\n{MANIFEST}");
    assert!(waz_toml(dotted.as_bytes()).is_err());
    let duplicated = format!("{MANIFEST}format = 'waz/2'\nformat = 'waz/2'\n");
    assert!(waz_toml(duplicated.as_bytes()).is_err());
    files.insert("signature.json".into(), b"{}".to_vec());
    assert!(waz_layout(&files, &waz_manifest(&files).unwrap()).is_err());
}

#[test]
fn waz_v2_runtime_paths_document_links_and_format_are_checked() {
    let mut files = demo();
    let document = waz_manifest(&files).unwrap();
    for (field, value) in [
        ("format", "waz/3"),
        ("wasm", "wasm/other.wasm"),
        ("web", "web"), // A legacy frontend declaration already exists.
        ("backend", "wasm/other.wasm"),
        ("frontend", "public"),
    ] {
        let mut changed = document.clone();
        changed[field] = value.into();
        assert!(waz_layout(&files, &changed).is_err());
    }
    for url in [
        "http://example.com/readme",
        "https://user:password@example.com/readme",
        "javascript:alert(1)",
    ] {
        let mut changed = document.clone();
        changed["docs"]["readme"] = url.into();
        assert!(waz_layout(&files, &changed).is_err());
    }
    let mut standard = document.clone();
    standard["package"]["name"] = "std/comm/demo".into();
    assert!(waz_layout(&files, &standard).is_err());
    standard["package"]["author"] = "dev.genmeta.tech.dhttp.net".into();
    waz_layout(&files, &standard).unwrap();
    files.remove("docs/manual.md");
    assert!(waz_layout(&files, &document).is_err());
    files.insert("docs/manual.md".into(), vec![0xff]);
    assert!(waz_layout(&files, &document).is_err());
}
