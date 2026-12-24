use std::{
    collections::BTreeMap,
    io::{Cursor, Write},
};

use super::*;

fn files() -> BTreeMap<String, Vec<u8>> {
    BTreeMap::from([
        (
            "manifest.toml".into(),
            toml::to_string_pretty(&serde_json::json!({
                "format":"waz/2", "package":{"author":"alice","name":"demo","version":"1.0.0",
                    "title":"Demo","description":"Test","license":"MIT","release-notes":"Initial"},
                "dependencies":[], "web":"web"
            }))
            .unwrap()
            .into_bytes(),
        ),
        ("web/index.html".into(), b"<h1>Hello</h1>".to_vec()),
        ("docs/manual.md".into(), b"# Demo".to_vec()),
    ])
}

#[test]
fn standard_zip_roundtrip_preserves_files_and_manifest() {
    let files = files();
    let bytes = waz_write(&files).unwrap();
    assert!(bytes.starts_with(b"PK\x03\x04"));
    let decoded = waz_read(&bytes).unwrap();
    assert_eq!(decoded, files);
    let manifest = waz_manifest(&decoded).unwrap();
    assert_eq!(manifest["format"], "waz/2");
    assert_eq!(manifest["package"]["author"], "alice.dhttp.net");
    waz_layout(&decoded, &manifest).unwrap();
    let mut changed = files.clone();
    changed.insert("docs/manual.md".into(), b"# Changed".to_vec());
    assert_ne!(waz_payload(&changed).unwrap(), waz_payload(&files).unwrap());
}

#[test]
fn rejects_legacy_package_entries() {
    let options = zip::write::SimpleFileOptions::default();
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    writer.start_file("manifest.json", options).unwrap();
    writer.write_all(br#"{"format":"waz/1"}"#).unwrap();
    assert!(waz_read(&writer.finish().unwrap().into_inner()).is_err());

    let mut files = files();
    files.insert("signature.json".into(), b"{}".to_vec());
    assert!(waz_write(&files).is_err());
}

#[test]
fn zip_rejects_ambiguous_paths_symlinks_and_oversized_entries() {
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for name in [
        "../manual.md",
        "/manual.md",
        "web/../index.html",
        "web\\index.html",
        "web/a/",
        "unlisted.txt",
    ] {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        writer.start_file("manifest.toml", options).unwrap();
        writer.write_all(&files()["manifest.toml"]).unwrap();
        writer.start_file(name, options).unwrap();
        writer.write_all(b"content").unwrap();
        let bytes = writer.finish().unwrap().into_inner();
        assert!(waz_read(&bytes).is_err(), "{name}");
    }
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    writer.start_file("manifest.toml", options).unwrap();
    writer.write_all(&files()["manifest.toml"]).unwrap();
    writer
        .add_symlink("docs/topic.md", "/etc/passwd", options)
        .unwrap();
    assert!(waz_read(&writer.finish().unwrap().into_inner()).is_err());
    let mut files = files();
    files.insert("docs/topic.md".into(), vec![0; 16 * 1024 * 1024 + 1]);
    assert!(waz_write(&files).is_err());
}

#[test]
fn zip_rejects_trailing_data_header_disagreement_and_missing_runtime() {
    let bytes = waz_write(&files()).unwrap();
    let mut changed = bytes.clone();
    changed.push(0);
    assert!(waz_read(&changed).is_err());
    changed = bytes.clone();
    changed[30] ^= 1;
    assert!(waz_read(&changed).is_err());
    changed = bytes;
    changed[6] |= 1;
    assert!(waz_read(&changed).is_err());
    let mut files = files();
    files.remove("web/index.html");
    assert!(waz_layout(&files, &waz_manifest(&files).unwrap()).is_err());
}

tokio::task_local! {
    pub(crate) static CANDIDATE: ();
}

pub(crate) fn network_writes_enabled() -> bool {
    CANDIDATE.try_with(|_| ()).is_ok()
}
