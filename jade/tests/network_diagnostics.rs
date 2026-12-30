//! Invalid declarations fail before compiling or touching an existing WAZ.
use std::{fs, process::Command};

use serde_json::Value;

#[test]
fn invalid_network_entries_have_matching_safe_cli_and_json_diagnostics() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("jade.toml");
    let manifest = "[package]\nname='test'\nversion='1.0.0'\ndescription='Test'\nlicense='MIT'\npishoo='>=0.9.5'\n[network]\n";
    for (block, field, detail, hint) in [
        (
            "domains=['other.example','http://127.0.0.1:18084/secret-ticket']",
            "network.domains[1]",
            "without a path",
            "http://127.0.0.1:18084",
        ),
        (
            "domains=['https://[::1]:0']",
            "network.domains[0]",
            "invalid port",
            "65535",
        ),
        (
            "domains=['DHTTP.NET.']",
            "network.domains[0]",
            "reserved DHttp",
            "identity API",
        ),
        (
            "domains=['ftp://host']",
            "network.domains[0]",
            "invalid scheme",
            "https://",
        ),
        (
            "domains=['https://example.com:65536']",
            "network.domains[0]",
            "invalid port",
            "65535",
        ),
        (
            "domains=['example.com','https://EXAMPLE.COM:443']",
            "network.domains[1]",
            "duplicates",
            "once",
        ),
        (
            "domains=['https://user:secret-ticket@example.com/path']",
            "network.domains[0]",
            "origin",
            "api.example.com",
        ),
        (
            "domains=['http://host/path?key=secret-ticket']",
            "network.domains[0]",
            "origin",
            "api.example.com",
        ),
        (
            "domains=['http://host/#secret-ticket']",
            "network.domains[0]",
            "origin",
            "api.example.com",
        ),
        (
            "domains=['example.com',1]",
            "network.domains[1]",
            "string",
            "Quote",
        ),
        (
            "domains='secret-ticket'",
            "network.domains",
            "array",
            "domains = []",
        ),
        ("", "network.domains", "array", "domains = []"),
    ] {
        let source = format!("{manifest}{block}\n");
        fs::write(&path, &source).unwrap();
        let run = |json: bool| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_jade"));
            if json {
                command.arg("--json");
            }
            let out = command
                .current_dir(root.path())
                .env("DHTTP_HOME", root.path().join("home"))
                .arg("build")
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(1));
            for bytes in [&out.stdout, &out.stderr] {
                assert!(!String::from_utf8_lossy(bytes).contains("secret-ticket"));
            }
            out
        };
        let machine = run(true);
        let text = run(false);
        let result: Value = serde_json::from_slice(&machine.stdout).unwrap();
        assert_eq!(result["status"], "error");
        let error = &result["error"];
        assert_eq!(error["code"], "E_CONFIG_INVALID");
        assert_eq!(error["context"]["field"], field);
        assert!(
            error["context"]["file"]
                .as_str()
                .unwrap()
                .ends_with("jade.toml")
        );
        let message = error["message"].as_str().unwrap();
        assert!(
            message.contains(field) && message.contains(detail),
            "{message}"
        );
        let advice = error["hint"].as_str().unwrap();
        assert!(advice.contains(hint), "{advice}");
        let stderr = String::from_utf8(text.stderr).unwrap();
        assert!(stderr.contains(message) && stderr.contains(advice));
        assert_eq!(fs::read_to_string(&path).unwrap(), source);
        assert!(!root.path().join("build").exists());
    }
}

#[test]
fn syntax_errors_report_location_without_the_source_line() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("jade.toml"),
        "[package]\nname='app'\nversion='1.0.0'\nlicense='MIT'\ndescription='ok'\n[network]\ndomains=['http://secret-ticket@host' !!]\n").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_jade"))
        .current_dir(root.path())
        .env("DHTTP_HOME", root.path().join("home"))
        .args(["--json", "build"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["error"]["code"], "E_CONFIG_INVALID");
    assert_eq!(result["error"]["context"]["line"], 7);
    assert!(result["error"]["context"]["column"].is_number());
    assert!(!result.to_string().contains("secret-ticket"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("secret-ticket"));
}
