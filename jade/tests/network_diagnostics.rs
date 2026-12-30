//! Invalid declarations fail before compiling or touching an existing WAZ.
use std::{fs, process::Command};

use serde_json::Value;

const PACKAGE: &str = "[package]\nname='test'\nversion='1.0.0'\ndescription='Test'\nlicense='MIT'\npishoo='>=0.9.5'\n";

fn failure(source: &str) -> Value {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jade.toml");
    fs::write(&path, source).unwrap();
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_jade"))
            .current_dir(root.path())
            .env("DHTTP_HOME", root.path().join("home"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        for bytes in [&out.stdout, &out.stderr] {
            assert!(!String::from_utf8_lossy(bytes).contains("secret-ticket"));
        }
        out
    };
    let machine = run(&["--json", "build"]);
    let text = run(&["build"]);
    let mut result: Value = serde_json::from_slice(&machine.stdout).unwrap();
    assert_eq!(result["status"], "error");
    let error = result["error"].take();
    assert_eq!(error["code"], "E_CONFIG_INVALID");
    let context = &error["context"];
    assert!(context["file"].as_str().unwrap().ends_with("jade.toml"));
    assert!(
        context["line"].is_number() && context["column"].is_number(),
        "{source}"
    );
    let stderr = String::from_utf8(text.stderr).unwrap();
    assert!(stderr.contains(error["message"].as_str().unwrap()));
    if let Some(hint) = error["hint"].as_str() {
        assert!(stderr.contains(hint));
    }
    assert_eq!(fs::read_to_string(&path).unwrap(), source);
    assert!(!root.path().join("build").exists());
    error
}

#[test]
fn invalid_network_entries_have_matching_safe_cli_and_json_diagnostics() {
    let check = |block: &str, field: &str, detail: &str, hint: &str| {
        let error = failure(&format!("{PACKAGE}[network]\n{block}\n"));
        assert_eq!(error["context"]["field"], field);
        let message = error["message"].as_str().unwrap();
        assert!(
            message.contains(field) && message.contains(detail),
            "{message}"
        );
        assert!(error["hint"].as_str().unwrap().contains(hint), "{error}");
    };
    let first = "network.domains[0]";
    let second = "network.domains[1]";
    check(
        "domains=['other.example','http://127.0.0.1:18084/secret-ticket']",
        second,
        "without a path",
        "http://127.0.0.1:18084",
    );
    check(
        "domains=['example.com','https://EXAMPLE.COM:443']",
        second,
        "duplicates",
        "once",
    );
    check(
        "domains=['https://[::1]:0']",
        first,
        "invalid port",
        "65535",
    );
    check(
        "domains=['https://example.com:65536']",
        first,
        "invalid port",
        "65535",
    );
    check(
        "domains=['ftp://host']",
        first,
        "invalid scheme",
        "https://",
    );
    check(
        "domains=['127.0.0.1']",
        first,
        "IP address",
        "https://127.0.0.1",
    );
    for reserved in ["DHTTP.NET.", "team。ＤＨＴＴＰ。net。"] {
        check(
            &format!("domains=['{reserved}']"),
            first,
            "reserved DHttp",
            "identity API",
        );
    }
    for target in [
        "https://user:secret-ticket@example.com/path",
        "http://host/path?key=secret-ticket",
        "http://host/#secret-ticket",
        "api.example/path.dhttp.net",
    ] {
        check(
            &format!("domains=['{target}']"),
            first,
            "ordinary HTTP origin",
            "api.example.com",
        );
    }
    for block in ["", "domains='secret-ticket'"] {
        check(block, "network.domains", "array", "domains = []");
    }
    check("domains=['example.com',1]", second, "string", "Quote");
}

#[test]
fn extra_network_fields_report_the_key_location_without_echoing_keys_or_values() {
    for extra in [
        "url='https://user:secret-ticket@example.org/login?key=secret-ticket'",
        "'secret-ticket'=true",
    ] {
        let error = failure(&format!("{PACKAGE}[network]\ndomains=[]\n{extra}\n"));
        assert_eq!(error["context"]["field"], "network");
        assert_eq!(error["context"]["line"], 9);
        assert_eq!(error["context"]["column"], 1);
        assert!(error["hint"].as_str().unwrap().contains("only domains"));
    }
}

#[test]
fn syntax_errors_report_location_without_the_source_line() {
    let error = failure(&format!(
        "{PACKAGE}[network]\ndomains=['http://secret-ticket@host' !!]\n"
    ));
    assert_eq!(error["context"]["line"], 8);

    let source = format!("{PACKAGE}[network]\ndomains=[\n  'example.com',\n  17,\n]\n");
    let error = failure(&source);
    assert_eq!(error["context"]["field"], "network.domains[1]");
    assert_eq!(error["context"]["line"], 10);
    assert_eq!(error["context"]["column"], 3);

    // A malformed network entry must not replace an earlier, unrelated type error.
    let error = failure(&format!("dependencies=17\n{source}"));
    assert_eq!(error["context"]["line"], 1);
}
