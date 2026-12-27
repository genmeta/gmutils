#![cfg(feature = "archive")]

use std::{
    env, fs,
    io::{Cursor, Write},
    path::PathBuf,
};

use jade_waz::{
    archive::{
        Files, Network, network_domain, read_manifest_with_network, validate_manifest, waz_layout,
        waz_manifest, waz_payload, waz_read, waz_signature, waz_write,
    },
    signing::{Format, certificates, signature_bytes, verify_content},
};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn vectors() -> Value {
    serde_json::from_str(include_str!("network.json")).unwrap()
}

// The isolated fixtures are unsigned parser inputs, never release evidence.
fn isolated_files(case: &Value) -> Files {
    let (runtime, path, bytes) = if case["web"] == true {
        ("web = 'web'", "web/index.html", b"demo".as_slice())
    } else {
        (
            "wasm = 'wasm/demo.wasm'",
            "wasm/demo.wasm",
            b"\0asm\x0d\0\x01\0".as_slice(),
        )
    };
    let mut manifest = format!(
        "format = 'waz/2'\n{runtime}\ndependencies = []\n[package]\nauthor = 'alice'\nname = 'demo'\nversion = '1.0.0'\ntitle = 'Demo'\ndescription = 'Test'\nlicense = 'MIT'\nrelease-notes = 'Initial'\n"
    );
    let requirement = match case.get("requirement") {
        None => Some(">=99.0.0"),
        Some(value) => value.as_str(),
    };
    if let Some(req) = requirement {
        manifest.push_str(&format!("pishoo-version = '{req}'\n"));
    }
    if let Some(block) = case["network"].as_str() {
        manifest.push_str(&format!("[network]\n{block}\n"));
    }
    Files::from([
        ("manifest.toml".into(), manifest.into_bytes()),
        (path.into(), bytes.to_vec()),
    ])
}

// The original corpus has the Unix creator byte in every central-directory
// entry. zip defaults to DOS on Windows, even with explicit Unix permissions.
fn fixture_archive(files: &Files) -> Vec<u8> {
    let options = zip::write::SimpleFileOptions::default()
        .system(zip::System::Unix)
        .compression_method(zip::CompressionMethod::Deflated)
        .compression_level(Some(6))
        .last_modified_time(zip::DateTime::default())
        .unix_permissions(0o644);
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, bytes) in files {
        writer.start_file(name, options).unwrap();
        writer.write_all(bytes).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

#[test]
fn isolated_network_archives() {
    let cases = vectors();
    for case in cases["isolated"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let input = isolated_files(case);
        let bytes = fixture_archive(&input);
        assert_eq!(
            format!("{:x}", Sha256::digest(&bytes)),
            case["sha256"],
            "{id}"
        );
        let files = waz_read(&bytes).unwrap();
        assert_eq!(files, input, "{id}");
        // The production writer must preserve the same contents on every OS.
        assert_eq!(
            waz_read(&waz_write(&input).unwrap()).unwrap(),
            input,
            "{id}"
        );
        let doc = waz_manifest(&files).unwrap();
        assert_eq!(
            waz_layout(&files, &doc).is_ok(),
            case["expect"] == "legacy",
            "{id}"
        );
        let floor = cases["test_host_floor"].as_str().unwrap().parse().unwrap();
        let actual = read_manifest_with_network(&files, &floor);
        let expected = &case["expect"];
        match expected.as_str() {
            Some("legacy") => assert_eq!(actual.unwrap(), (doc, Network::Legacy), "{id}"),
            Some("reject") => assert!(actual.is_err(), "accepted {id}"),
            None => {
                let (manifest, network) = actual.unwrap();
                assert_eq!(doc, manifest, "{id}");
                let Network::V1 { domains } = network else {
                    panic!("lost declaration: {id}")
                };
                assert_eq!(serde_json::json!(domains), *expected, "{id}");
                assert!(validate_manifest(&doc).is_err(), "{id}");
            }
            _ => panic!("unknown expectation: {id}"),
        }
        if let Some(dir) = env::var_os("WAZ_NETWORK_OUTPUT") {
            fs::write(PathBuf::from(dir).join(format!("{id}.waz")), bytes).unwrap();
        }
    }
}

#[test]
#[ignore = "requires the original store downloads under PISHOO_RELEASE_ARTIFACTS"]
fn published_network_archives() {
    let root = PathBuf::from(env::var_os("PISHOO_RELEASE_ARTIFACTS").unwrap());
    let cases = vectors();
    let floor = cases["test_host_floor"].as_str().unwrap().parse().unwrap();
    for case in cases["published"].as_array().unwrap() {
        let file = case["file"].as_str().unwrap();
        let bytes = fs::read(root.join(file)).unwrap();
        assert_eq!(
            format!("{:x}", Sha256::digest(&bytes)),
            case["sha256"],
            "{file}"
        );
        let files = waz_read(&bytes).unwrap();
        let doc = waz_manifest(&files).unwrap();
        waz_layout(&files, &doc).unwrap();
        validate_manifest(&doc).unwrap();
        assert_eq!(doc["format"], case["format"]);
        assert_eq!(doc["package"]["name"], case["name"]);
        assert_eq!(doc["package"]["version"], case["version"]);
        assert!(doc.get("network").is_none());
        assert_eq!(
            read_manifest_with_network(&files, &floor).unwrap(),
            (doc.clone(), Network::Legacy)
        );
        let envelope = waz_signature(&files).unwrap();
        let chain = certificates(&envelope).unwrap();
        let signature = signature_bytes(&envelope).unwrap();
        let author = doc["package"]["author"].as_str().unwrap();
        let format = Format::of(&files).unwrap();
        let verifies = |files: &Files| {
            verify_content(
                &chain,
                author,
                format,
                &waz_payload(files).unwrap(),
                &signature,
            )
            .unwrap()
        };
        assert!(verifies(&files), "{file}");
        if format == Format::V2 {
            // Work exclusively in memory. The real publisher signature must no
            // longer verify if an otherwise unchanged manifest gains a block.
            let mut changed = files;
            let manifest = changed.get_mut("manifest.toml").unwrap();
            let boundary = jade_waz::archive::waz_toml(manifest).unwrap().1;
            let block = b"[network]\nversion = 1\ndomains = []\n";
            manifest.splice(boundary..boundary, block.iter().copied());
            assert_eq!(waz_signature(&changed).unwrap(), envelope);
            assert!(!verifies(&changed), "{file}");
        }
        println!("verified {file} {}", case["sha256"]);
    }
}

#[test]
fn network_is_covered_by_the_original_signed_payload() {
    use jade_waz::signing::sign_v2;
    use rustls_pki_types::CertificateDer;

    let cases = vectors();
    let sample = |id: &str| {
        let case = cases["isolated"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["id"] == id)
            .unwrap();
        waz_read(&waz_write(&isolated_files(case)).unwrap()).unwrap()
    };
    let files = sample("exact");
    let digest = waz_payload(&files).unwrap();
    let archive = sign_v2(files, &[CertificateDer::from(vec![1])], |data| {
        assert_eq!(data, Format::V2.signature_input(&digest).unwrap());
        Ok(vec![2])
    })
    .unwrap();
    let signed = waz_read(&archive).unwrap();
    let floor = cases["test_host_floor"].as_str().unwrap().parse().unwrap();
    read_manifest_with_network(&signed, &floor).unwrap();
    assert_eq!(waz_payload(&signed).unwrap(), digest);
    let manifest = &signed["manifest.toml"];
    let boundary = jade_waz::archive::waz_toml(manifest).unwrap().1;
    for id in ["empty", "absent"] {
        let mut modified = sample(id);
        modified
            .get_mut("manifest.toml")
            .unwrap()
            .extend_from_slice(&manifest[boundary..]);
        assert_eq!(
            waz_signature(&modified).unwrap(),
            waz_signature(&signed).unwrap()
        );
        assert_ne!(waz_payload(&modified).unwrap(), digest);
    }
}

#[test]
fn network_floor_cannot_admit_a_prerelease_of_the_first_host() {
    use jade_waz::version::{excludes_older_hosts, host_requirement};
    let floor = "99.0.0".parse().unwrap();
    let earlier = "99.0.0-rc.1".parse().unwrap();
    for raw in [">=99.0.0-alpha", "^99.0.0-0"] {
        let (minimum, req) = host_requirement(raw).unwrap();
        assert_eq!(minimum, floor);
        assert!(req.matches(&earlier));
        assert!(!excludes_older_hosts(raw, &floor));

        let legacy = waz_write(&isolated_files(&serde_json::json!({"requirement":raw}))).unwrap();
        let files = waz_read(&legacy).unwrap();
        let (_, mode) = read_manifest_with_network(&files, &floor).unwrap();
        assert_eq!(mode, Network::Legacy);
    }
    assert!(!excludes_older_hosts(">=99, <100.0.0-alpha", &floor));
}

#[test]
fn only_exact_dns_names_and_stable_host_bounds_are_accepted() {
    use jade_waz::version::excludes_older_hosts;
    for raw in [
        "-a",
        "a-",
        "_service",
        "a b",
        ".",
        "a\0b",
        "a:443",
        "a#b",
        "::1",
        "0177.0.0.1",
    ] {
        assert!(network_domain(raw).is_err(), "{raw:?}");
    }
    let label = "a".repeat(63);
    assert_eq!(network_domain(&label).unwrap(), label);
    assert!(network_domain(&"a".repeat(64)).is_err());
    assert!(network_domain(&[label.as_str(); 4].join(".")).is_err());
    let floor = "99.0.0".parse().unwrap();
    assert!(excludes_older_hosts(">=100", &floor));
    assert!(!excludes_older_hosts(">=98, <100", &floor));
    assert!(!excludes_older_hosts(
        ">=99",
        &"99.0.0-rc.1".parse().unwrap()
    ));
    let v1 = Files::from([
        ("manifest.json".into(), br#"{"format":"waz/1","backend":"backend.wasm","package":{"name":"demo","author":"alice","version":"1.0.0","title":"Demo","description":"Demo","license":"MIT","release-notes":"Initial"},"dependencies":[],"network":{"version":1,"domains":[]}}"#.to_vec()),
        ("backend.wasm".into(), vec![]),
    ]);
    assert!(read_manifest_with_network(&v1, &floor).is_err());
}
