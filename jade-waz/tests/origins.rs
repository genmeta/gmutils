#![cfg(feature = "archive")]

use jade_waz::archive::network_target;

#[test]
fn origins_are_exact_and_canonical() {
    for (raw, expected) in [
        ("BÜCHER.example.", "xn--bcher-kva.example"),
        ("https://API.example.:443", "api.example"),
        ("HTTP://API.EXAMPLE:80", "http://api.example"),
        ("http://192.168.0.1:8080", "http://192.168.0.1:8080"),
        ("https://127.0.0.1:443", "https://127.0.0.1"),
        ("https://[fd00:0:0::1]:65535", "https://[fd00::1]:65535"),
        ("http://[::ffff:10.0.0.1]:443", "http://10.0.0.1:443"),
        ("https://internal:80", "https://internal:80"),
    ] {
        assert_eq!(network_target(raw).unwrap(), expected);
    }
}

#[test]
fn reject_ambiguous_targets_and_dhttp_names() {
    for raw in [
        "192.168.0.1",
        "example.org:80",
        "ftp://host",
        "http://",
        "http://:80",
        "http://a:0",
        "http://u@host",
        "https://x:65536",
        "http://a:+80",
        "http://host:",
        "https://example.net/",
        "http://foo?q",
        "http://foo#z",
        "http://a\\b",
        "http://127.1",
        "http://0x7f000001",
        "http://1.2.3.04",
        "http://[::1]foo",
        "http://::1",
        "https://[::1%25en0]",
        "http://%61bc",
        "https://*.example",
        "http://a.dhttp.net",
        "https://~",
        "https://a~:5",
    ] {
        assert!(network_target(raw).is_err(), "{raw}");
    }
}
