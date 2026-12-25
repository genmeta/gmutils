use jade_waz::version::{
    Requirement, dependency_requirement, host_requirement, release, satisfies,
};

#[test]
fn cargo_requirements_apply_to_dependencies_and_hosts() {
    assert!(satisfies("1.9.0", "1.2.3"));
    assert!(!satisfies("1.9.0", "=1.2.3"));
    let newer = release("2.0.0").unwrap();
    assert!(!host_requirement("1.2.3").unwrap().1.matches(&newer));
    for raw in [
        "*",
        "1.2",
        "1.2.*",
        "1.2.3",
        "= 1.2.3",
        "^1.2.3",
        "~0.3.0",
        ">0.1, <=1.9.0",
    ] {
        let req = dependency_requirement(raw).unwrap();
        assert_eq!(req, semver::VersionReq::parse(raw).unwrap());
        assert_eq!(host_requirement(raw).unwrap().1, req);
        for actual in ["0.0.4", "0.3.1", "1.2.3", "1.2.4", "2.0.0"] {
            assert_eq!(
                req.matches(&release(actual).unwrap()),
                satisfies(actual, raw)
            );
        }
    }
    for raw in [
        "01.2.3",
        "1.2 || 2",
        "==1.0.0",
        ">=1, <1",
        ">18446744073709551615",
        ">=1.0 <2.0",
        "",
    ] {
        assert!(Requirement::dependency(raw).is_none(), "{raw}");
    }
}

#[test]
fn lower_bounds_and_overlaps_include_partial_comparators_and_carry() {
    for (raw, start) in [
        ("*", "0.0.0"),
        ("<2, >1.4", "1.5.0"),
        (">1", "2.0.0"),
        (">1.2.3-rc.1", "1.2.3"),
        (">1.2.18446744073709551615", "1.3.0"),
        (">=1.1, ~1.2.3, <=1.3", "1.2.3"),
    ] {
        assert_eq!(host_requirement(raw).unwrap().0.to_string(), start);
    }
    let bound = Requirement::dependency("^0.1.5").unwrap();
    for (raw, expected) in [
        ("<=0.1.4", false),
        ("~0.1.6", true),
        (">=0.1.5, <0.1.6", true),
        ("0.2", false),
    ] {
        assert_eq!(
            bound.overlaps(&dependency_requirement(raw).unwrap()),
            expected
        );
    }
}

#[cfg(feature = "archive")]
mod packages {
    use jade_waz::{
        archive::*,
        signing::{Format, sign_v2},
    };
    use rustls_pki_types::CertificateDer;

    #[test]
    fn v1_is_readable_but_cannot_enter_the_jade_writer() {
        let files = Files::from([
            (
                "manifest.json".into(),
                br#"{"format":"waz/1","frontend":"public"}"#.to_vec(),
            ),
            ("public/index.html".into(), b"v1".to_vec()),
        ]);
        let bytes = waz_write(&files).unwrap();
        assert_eq!(waz_read(&bytes).unwrap(), files);
        assert!(read_v2(&bytes).is_err());
        assert!(write_v2(&files).is_err());
        let digest = waz_payload(&files).unwrap();
        assert_ne!(
            Format::V1.signature_input(&digest).unwrap(),
            Format::V2.signature_input(&digest).unwrap()
        );
        assert!(Format::V2.signature_input("invalid").is_err());
    }

    #[test]
    fn manifest_checks_preserve_legacy_pins_and_reject_unknown_fields() {
        let mut doc = serde_json::json!({
            "format":"waz/1", "package":{"name":"demo","author":"alice","version":"1.0.0",
            "title":"Demo","description":"Demo","license":"MIT","release-notes":"Initial"},
            "dependencies":[{"name":"lib","version":"^1.2.3"}]
        });
        assert!(validate_fields(&doc).is_err());
        doc["format"] = "waz/2".into();
        validate_manifest(&doc).unwrap();
        assert_eq!(doc["dependencies"][0]["version"], "^1.2.3");
        doc["dependencies"][0]["path"] = "private".into();
        assert!(validate_manifest(&doc).is_err());
    }

    #[test]
    fn signing_preserves_payload_and_rejects_resigning() {
        let files = Files::from([
            (
                "manifest.toml".into(),
                b"format = 'waz/2'\nweb = 'web'\n[package]\nauthor = 'alice'\n".to_vec(),
            ),
            ("web/index.html".into(), b"v2".to_vec()),
        ]);
        let digest = waz_payload(&files).unwrap();
        let certs = [CertificateDer::from(vec![1, 2])];
        let signed = sign_v2(files, &certs, |input| {
            assert_eq!(input, Format::V2.signature_input(&digest).unwrap());
            Ok(vec![1, 2, 3])
        })
        .unwrap();
        let files = read_v2(&signed).unwrap();
        let mut envelope = waz_signature(&files).unwrap();
        assert_eq!(
            jade_waz::signing::signature_bytes(&envelope).unwrap(),
            vec![1, 2, 3]
        );
        envelope["version"] = 2.into();
        assert!(jade_waz::signing::signature_bytes(&envelope).is_err());
        assert_eq!(waz_payload(&files).unwrap(), digest);
        assert_eq!(
            waz_signature(&files).unwrap()["signature"],
            signature_v2(&files).unwrap()["value"]
        );
        assert!(sign_v2(files, &certs, |_| panic!("must not sign twice")).is_err());
    }
}

#[cfg(feature = "archive")]
#[test]
fn deployment_batch_has_exact_bounded_frames() {
    use jade_waz::deploy::{MAX_PACKAGES, append, split};
    let mut batch = vec![];
    append(&mut batch, b"root").unwrap();
    assert!(split(&batch).is_err());
    append(&mut batch, b"lib").unwrap();
    assert_eq!(split(&batch).unwrap(), [b"root".as_slice(), b"lib"]);
    for n in 0..batch.len() {
        assert!(split(&batch[..n]).is_err());
    }
    assert!(split(&[0; 8]).is_err());
    assert!(split(&[255; 4]).is_err());
    assert!(split(&[0, 0, 0, 1, 1].repeat(MAX_PACKAGES + 1)).is_err());
}

#[cfg(feature = "archive")]
#[test]
fn historical_dependencies_follow_the_archive_format() {
    use jade_waz::signing::Format;
    let raw = "0.3.8";
    assert_eq!(Format::V1.dependency_selector(raw), "=0.3.8");
    assert!(!satisfies("0.3.9", &Format::V1.dependency_selector(raw)));
    for spec in [raw, "^0.3.8", "=0.3.8"] {
        assert_eq!(Format::V2.dependency_selector(spec), spec);
        assert_eq!(
            satisfies("0.3.9", &Format::V2.dependency_selector(spec)),
            spec != "=0.3.8"
        );
    }
}
