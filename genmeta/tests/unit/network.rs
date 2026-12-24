use std::fs;

use clap::Parser;

use super::*;

const ALICE: &str = "alice.dhttp.net";
fn owner() -> String {
    "a".repeat(64)
}
fn release() -> Value {
    json!({"name":"agent","version":"1.0.0","channel":"store","package_sha256":"b".repeat(64),"publisher_subject":"c".repeat(64)})
}
fn row() -> Value {
    json!({"id":"author.dhttp.net/agent","name":"agent","version":"1.0.0","author":"author.dhttp.net",
        "author_owner_hash":"c".repeat(64),"package_sha256":"b".repeat(64),
        "network":{"version":1,"domains":["api.example"],"owner":{"channel":"store",
            "decisions":[{"target":{"domain":"api.example"},"scope":"publisher","effect":"undecided",
              "restricted":false,"managed":{"private_ca":false,"client_certificate":false,"managed_headers":false}}],
            "recent_denials":[{"domain":"model.example","first_seen":1,"last_seen":3,"count":2}]}},
        "dependencies":[{"name":"std/demo","version":"=1.2.3"}]})
}
fn policy() -> Value {
    json!({"scheme":"https","port":443,"address_range":"public","http2_only":false,"materials":[]})
}
fn selection() -> Selection {
    Selection {
        name: "agent".into(),
        version: "1.0.0".into(),
        target: "Api.Example.".into(),
    }
}
fn confirmation(action: &str) -> Value {
    json!({"owner":{"name":ALICE,"subject":owner()},"release":release(),"target":{"domain":"api.example"},
        "action":action,"scope":"publisher","affected":[release()],
        "current":[{"scope":"publisher","binding":"c".repeat(64),"effect":"allow","policies":[policy()]}]})
}
fn receipt(c: &Value, effect: &str) -> Value {
    let mut r = json!({"scope":c["scope"],"affected":c["affected"],"current":c["current"]});
    r["current"][0]["effect"] = effect.into();
    if effect != "allow" {
        r["current"][0]["policies"] = json!([])
    }
    r
}

#[test]
fn parsing_excludes_automatic_approval_and_general_signing() {
    for op in ["allow", "deny", "revoke"] {
        let args = [
            "genmeta",
            "network",
            op,
            "agent",
            "--version",
            "1.0.0",
            "--target",
            "api.example",
        ];
        assert!(crate::Cli::try_parse_from(args).is_ok());
        for extra in ["--yes", "--stdin", "--url", "--sign", "--as"] {
            assert!(crate::Cli::try_parse_from(args.into_iter().chain([extra])).is_err())
        }
    }
    assert!(
        crate::Cli::try_parse_from(["genmeta", "network", "show", "agent", "--id", "alice"])
            .is_ok()
    );
    assert!(
        crate::Cli::try_parse_from(["genmeta", "install", "agent", "--allow", "api.example"])
            .is_err()
    );
    assert!(
        crate::Cli::try_parse_from([
            "genmeta",
            "network",
            "deny",
            "agent",
            "--target",
            "api.example"
        ])
        .is_err()
    );
    if !io::stdin().is_terminal() {
        assert!(confirm("commit").is_err());
    }
}

#[test]
fn only_authenticated_stable_hosts_at_or_above_the_floor_can_sign() {
    for (version, expected) in [
        ("0.9.4", false),
        ("0.9.5", true),
        ("0.9.6", true),
        ("0.10.0", true),
        ("1.0.0", true),
    ] {
        let mut headers = http::HeaderMap::new();
        headers.insert("server", format!("pishoo/{version}").parse().unwrap());
        let pin = HostVersion::from_list(&headers).unwrap();
        assert_eq!(enabled(&pin), expected);
        if expected {
            assert_eq!(
                pin.selector().unwrap().to_str().unwrap(),
                format!("={version}")
            )
        }
    }
    for version in ["0.9.5-rc.1", "0.10.0-alpha", "0.9.5+build", "invalid"] {
        let mut headers = http::HeaderMap::new();
        headers.insert("server", format!("pishoo/{version}").parse().unwrap());
        assert!(HostVersion::from_list(&headers).is_err());
    }
    let mut headers = http::HeaderMap::new();
    headers.insert("pishoo-version", "0.9.5".parse().unwrap());
    assert!(!enabled(&HostVersion::from_list(&headers).unwrap()));
    headers.insert("server", "pishoo/0.9.6".parse().unwrap());
    assert!(HostVersion::from_list(&headers).is_err());
    assert!(!enabled(&HostVersion::default()));
}

#[test]
fn display_distinguishes_empty_declarations_denial_and_development() {
    let mut item = row();
    let output = catalog::render(&item).unwrap();
    for s in [
        "author.dhttp.net/agent",
        "1.0.0",
        "api.example",
        "not authorized",
        "dynamic",
        "model.example",
        "count 2",
        "publisher",
        &"b".repeat(64),
    ] {
        assert!(output.contains(s));
    }
    item["network"]["owner"]["channel"] = "development".into();
    item["development"] = true.into();
    assert!(Release::selected(&item).is_err());
    item.as_object_mut().unwrap().remove("author_owner_hash");
    assert!(Release::selected(&item).is_ok());
    item["network"]["owner"]["unexpected_secret"] = "never-echo".into();
    assert!(!crate::display::package_details(&item).contains("never-echo"));
    item["network"] = json!({"version":1,"domains":[]});
    assert!(summary(&item).unwrap().contains("Declared domains []"));
    assert!(Release::selected(&item).is_err());
    item["network"] = json!({"version":0});
    assert!(summary(&item).unwrap().contains("Legacy"));
}

#[test]
fn inspect_validates_direct_identity_build_action_target_and_affected() {
    let input = confirmation("allow");
    let release = Release::selected(&row()).unwrap();
    let check = |v: Value| {
        let c: Confirmation = model::decode(v.to_string().as_bytes()).unwrap();
        c.verify(
            ALICE,
            &owner(),
            &release,
            &Target::parse("Api.Example.").unwrap(),
            Action::Allow,
        )
    };
    assert!(check(input.clone()).is_ok());
    for (pointer, value) in [
        ("/owner/name", json!("bob.dhttp.net")),
        ("/owner/subject", json!("f".repeat(64))),
        ("/release/package_sha256", json!("f".repeat(64))),
        ("/release/publisher_subject", json!("f".repeat(64))),
        ("/action", json!("deny")),
        ("/target/domain", json!("another.example")),
        ("/affected", json!([])),
        ("/current", json!([])),
        ("/current/0/binding", json!("f".repeat(64))),
    ] {
        let mut bad = input.clone();
        *bad.pointer_mut(pointer).unwrap() = value;
        assert!(check(bad).is_err());
    }
    assert!(Target::parse("dhttp.net").is_err());
    assert!(Target::parse("https://api.example").is_err());
}

#[test]
fn replacement_is_typed_and_rejects_ambiguity_before_signing() {
    let path = tempfile::NamedTempFile::new().unwrap();
    for raw in [
        r#"[{"scheme":"https","scheme":"http","port":80,"address_range":"public","http2_only":false,"materials":[]}]"#,
        r#"[{"scheme":"https","port":443,"address_range":"public","http2_only":false,"materials":[],"limits":null}]"#,
        r#"[{"scheme":"https","port":443,"address_range":"public","http2_only":false,"materials":[],"secret":"no"}]"#,
        r#"[{"scheme":"https","port":443,"address_range":"public","http2_only":false,"materials":[],"limits":{"read_idle_ms":0}}]"#,
        r#"[{"scheme":"https","port":443,"address_range":"public","http2_only":false}]"#,
    ] {
        fs::write(path.path(), raw).unwrap();
        assert!(model::replacement(path.path(), &Target::parse("api.example").unwrap()).is_err());
    }
    fs::write(path.path(), "[]").unwrap();
    assert!(model::replacement(path.path(), &Target::parse("::1").unwrap()).is_err());
    let c: Confirmation =
        model::decode(confirmation("replace_policies").to_string().as_bytes()).unwrap();
    let cmd = Command::ReplacePolicies {
        release: selection(),
        policies: path.path().into(),
    };
    let plan = plan(&cmd, &c).unwrap();
    assert_eq!(plan.body["policies"], json!([]));
    assert!(policies_match(&plan, &[]));
    assert!(!policies_match(&plan, &c.selected().unwrap().policies));
}

#[test]
fn mapped_ip_targets_and_exact_policies_use_the_same_canonical_address() {
    let path = tempfile::NamedTempFile::new().unwrap();
    let target = Target::parse("::ffff:127.0.0.1").unwrap();
    assert_eq!(json!(target), json!({"ip":"127.0.0.1"}));
    assert_eq!(json!(Target::parse("::1").unwrap()), json!({"ip":"::1"}));
    assert!(Target::parse("::ffff:127.0.0.1/128").is_err());
    let replace = |address: &str, selected: &Target| {
        let mut p = policy();
        p["address_range"] = address.into();
        fs::write(path.path(), json!([p]).to_string()).unwrap();
        model::replacement(path.path(), selected)
    };
    for exact in ["127.0.0.1", "::ffff:127.0.0.1", "0:0:0:0:0:FFFF:7F00:1"] {
        let policies = replace(exact, &target).unwrap();
        assert_eq!(json!(policies)[0]["address_range"], "127.0.0.1");
    }
    for wrong in [
        "public",
        "::1",
        "::ffff:127.0.0.2",
        "127.0.0.1/32",
        "::ffff:127.0.0.1/128",
        "127.1",
    ] {
        assert!(replace(wrong, &target).is_err(), "{wrong}");
    }
    let domain = Target::parse("api.example").unwrap();
    for range in ["public", "10.0.0.0/8", "fd00::/8", "::ffff:10.0.0.0/104"] {
        assert_eq!(
            json!(replace(range, &domain).unwrap())[0]["address_range"],
            range
        );
    }
}

#[test]
fn receipts_must_confirm_effect_and_original_scope() {
    for (action, effect) in [
        ("allow", "allow"),
        ("deny", "deny"),
        ("revoke", "undecided"),
        ("replace_policies", "allow"),
    ] {
        let input = confirmation(action);
        let c: Confirmation = model::decode(input.to_string().as_bytes()).unwrap();
        let verify = |v: Value| {
            let result: Receipt = model::decode(v.to_string().as_bytes()).unwrap();
            c.committed(&result).is_ok()
        };
        let mut r = receipt(&input, effect);
        assert!(verify(r.clone()));
        r["scope"] = "build".into();
        assert!(!verify(r.clone()));
        r["scope"] = "publisher".into();
        r["affected"] = json!([]);
        assert!(!verify(r));
        assert!(!verify(receipt(
            &input,
            if effect == "allow" { "deny" } else { "allow" }
        )));
    }
}

#[cfg(unix)]
#[test]
fn import_is_private_salted_and_deleted_on_failure() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use sha2::{Digest, Sha256};
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("secret");
    let data = b"only in protected files";
    fs::write(&source, data).unwrap();
    fs::set_permissions(&source, fs::Permissions::from_mode(0o600)).unwrap();
    let meta = json!({"policy":0,"purpose":"header","header_name":"authorization"});
    let stage = || material::stage(root.path(), &source, &meta);
    let dir = root.path().join(".network-secrets");
    let a = stage().unwrap();
    let b = stage().unwrap();
    assert_ne!(a.id, b.id);
    let file = dir.join(format!("import-{}", a.id));
    assert_eq!(
        fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let bytes = fs::read(&file).unwrap();
    assert_eq!(a.id, format!("{:x}", Sha256::digest(&bytes)));
    assert_eq!(
        &bytes[32..],
        [format!("{meta}\n").as_bytes(), data].concat()
    );
    drop((a, b));
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    let link = root.path().join("link");
    symlink(&source, &link).unwrap();
    assert!(material::stage(root.path(), &link, &meta).is_err());
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(stage().is_err());
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::hard_link(&source, root.path().join("copy")).unwrap();
    assert!(stage().is_err());
}

#[cfg(unix)]
#[path = "network/loopback.rs"]
mod loopback;

#[test]
fn install_review_uses_the_resolved_author_and_full_package_path() {
    // Either verified identity can be the resolution of the input alice/demo.
    for (id, author, name) in [
        ("alice.dhttp.net/demo", "alice.dhttp.net", "demo"),
        (
            "publisher.dhttp.net/alice/demo",
            "publisher.dhttp.net",
            "alice/demo",
        ),
        (
            "publisher.dhttp.net/std/comm/message",
            "publisher.dhttp.net",
            "std/comm/message",
        ),
    ] {
        let receipt = json!({"id":id,"version":"1.2.3"});
        assert_eq!(
            Lookup::Installed(&receipt).root().unwrap(),
            (name, Some("1.2.3"), Some(author))
        );
    }
    assert!(
        Lookup::Installed(&json!({"version":"1.2.3"}))
            .root()
            .is_err()
    );
    assert!(
        Lookup::Installed(&json!({"id":"alice.dhttp.net/demo"}))
            .root()
            .is_err()
    );
}
