use super::*;

#[test]
fn review_keeps_the_original_manifest_and_distinguishes_empty_from_legacy() {
    let mut files = Files::from([
        (
            "manifest.toml".into(),
            b"format = 'waz/2'\nwasm = 'wasm/demo.wasm'\ndependencies = []\n\
              [package]\nname = 'demo'\nversion = '1.0.0'\nauthor = 'alice'\n\
              title = 'Demo'\ndescription = 'Demo'\nlicense = 'MIT'\n\
              release-notes = 'Initial'\npishoo-version = '>=0.9.5'\n"
                .to_vec(),
        ),
        ("wasm/demo.wasm".into(), b"\0asm\x0d\0\x01\0".to_vec()),
    ]);
    let floor = Some(crate::archive::FIRST_NETWORK_HOST);
    let legacy = review_manifest(&files, None).unwrap();
    assert_eq!(legacy, review_manifest(&files, floor).unwrap());
    assert_eq!(legacy.1["addressing"], json!({"mode":"legacy"}));
    for (block, domains) in [
        ("version=1\ndomains=[]", json!([])),
        (
            "version=1\ndomains=['API.Example.']",
            json!(["api.example"]),
        ),
    ] {
        let mut candidate = files.clone();
        candidate
            .get_mut("manifest.toml")
            .unwrap()
            .extend_from_slice(format!("[network]\n{block}\n").as_bytes());
        let bytes = crate::archive::waz_write(&candidate).unwrap();
        let decoded = crate::archive::waz_read(&bytes).unwrap();
        let (document, metadata) = review_manifest(&decoded, floor).unwrap();
        assert_eq!(
            metadata["addressing"],
            json!({"mode":"explicit","version":1,"domains":domains})
        );
        assert_eq!(document, crate::archive::waz_manifest(&candidate).unwrap());
        assert_eq!(decoded, candidate);
        assert!(review_manifest(&decoded, Some("0.9.6")).is_err());
        assert!(review_manifest(&decoded, None).is_err());
    }
    files
        .get_mut("manifest.toml")
        .unwrap()
        .extend_from_slice(b"[network]\nversion=2\ndomains=[]\n");
    assert!(
        review_manifest(&files, floor)
            .unwrap_err()
            .to_string()
            .contains("network version")
    );
}

#[test]
#[ignore = "requires N01 downloads and exported archives"]
fn review_network_archives() {
    use std::{env, fs, path::PathBuf};

    let cases = env::var_os("WAZ_NETWORK_CASES").unwrap();
    let vectors: Value = serde_json::from_slice(&fs::read(cases).unwrap()).unwrap();
    let floor = Some(vectors["test_host_floor"].as_str().unwrap());
    let published = PathBuf::from(env::var_os("PISHOO_RELEASE_ARTIFACTS").unwrap());
    let isolated = PathBuf::from(env::var_os("WAZ_NETWORK_OUTPUT").unwrap());
    for case in vectors["published"].as_array().unwrap() {
        let file = case["file"].as_str().unwrap();
        let bytes = fs::read(published.join(file)).unwrap();
        assert_eq!(digest(&bytes), case["sha256"], "{file}");
        // Historical v1 review does not make v1 a valid Jade build or upload.
        let files = jade_waz::archive::waz_read(&bytes).unwrap();
        let (document, metadata) = review_manifest(&files, floor).unwrap();
        assert_eq!(document["format"], case["format"]);
        assert_eq!(metadata["name"], case["name"]);
        assert_eq!(metadata["version"], case["version"]);
        assert_eq!(document, crate::archive::waz_manifest(&files).unwrap());
        assert!(document.get("network").is_none());
        if crate::archive::waz_backend(&files).is_some() {
            assert_eq!(metadata["addressing"], json!({"mode":"legacy"}));
        } else {
            assert!(metadata.get("addressing").is_none());
        }
    }
    for case in vectors["isolated"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let bytes = fs::read(isolated.join(format!("{id}.waz"))).unwrap();
        assert_eq!(digest(&bytes), case["sha256"], "{id}");
        let files = crate::archive::waz_read(&bytes).unwrap();
        let review = review_manifest(&files, floor);
        let expected = &case["expect"];
        assert_eq!(
            review_manifest(&files, None).is_ok(),
            expected == "legacy",
            "{id}"
        );
        if expected == "reject" {
            assert!(review.is_err(), "accepted {id}");
        } else {
            let (document, metadata) = review.unwrap();
            assert_eq!(
                document,
                crate::archive::waz_manifest(&files).unwrap(),
                "{id}"
            );
            let mode = if expected == "legacy" {
                json!({"mode":"legacy"})
            } else {
                json!({"mode":"explicit","version":1,"domains":expected})
            };
            assert_eq!(metadata["addressing"], mode, "{id}");
        }
    }
}
