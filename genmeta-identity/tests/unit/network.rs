use super::*;

#[test]
fn legacy_http_dns_is_rejected_without_selecting_h3() {
    assert_eq!("H3".parse(), Ok(DnsScheme::H3));
    assert_eq!(DnsScheme::Mdns.to_string(), "mdns");
    assert_eq!("h3".parse(), Ok(DnsScheme::H3));
    assert_eq!("mdns".parse(), Ok(DnsScheme::Mdns));
    assert_eq!("system".parse(), Ok(DnsScheme::System));
    assert_eq!(
        "http".parse::<DnsScheme>(),
        Err("DNS scheme 'http' is no longer supported".into())
    );
}

#[tokio::test]
async fn h3_bootstrap_resolves_only_its_configured_server() {
    use futures::StreamExt;

    let bootstrap = H3Bootstrap::new("https://127.0.0.1:8443").unwrap();
    let mut records = bootstrap.lookup("127.0.0.1:8443", "", None).await.unwrap();
    let (source, endpoint) = records.next().await.unwrap();
    assert_eq!(source, qdns::Source::System);
    assert_eq!(
        endpoint,
        EndpointAddr::direct("127.0.0.1:8443".parse().unwrap())
    );
    for unrelated in [
        "127.0.0.2",
        "localhost",
        "other.127.0.0.1",
        "alice.dhttp.net",
    ] {
        let error = bootstrap
            .lookup(unrelated, "443", None)
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }
    assert!(bootstrap.publish(&mut std::iter::empty()).await.is_ok());
}

#[tokio::test]
async fn h3_bootstrap_accepts_a_dns_root_dot_and_rejects_suffixes() {
    use futures::StreamExt;

    let bootstrap = H3Bootstrap::new("https://LOCALHOST./").unwrap();
    let mut records = bootstrap.lookup("LocalHost", "443", None).await.unwrap();
    assert_eq!(records.next().await.unwrap().0, qdns::Source::System);
    for unrelated in ["localhost.invalid", "notlocalhost", "not.localhost"] {
        assert!(bootstrap.lookup(unrelated, "443", None).await.is_err());
    }
    assert_eq!(H3Bootstrap::new("https://[::1]:443").unwrap().0, "::1");
    assert!(H3Bootstrap::new("invalid").is_err());
}

#[tokio::test]
#[ignore = "run alone; owns the process-wide DNS service and opens local sockets"]
async fn business_resolvers_are_reused_across_initialization() {
    init(Scope::Internal.into()).await.unwrap();
    let count = NameService::get().to_string();
    init(Scope::Internal.into()).await.unwrap();
    assert_eq!(NameService::get().to_string(), count);

    let both = Scope::Internal | Scope::External;
    init(both).await.unwrap();
    let count = NameService::get().to_string();
    init(both).await.unwrap();
    assert_eq!(NameService::get().to_string(), count);
}

#[tokio::test]
#[ignore = "run alone; owns the process-wide DNS service and opens local sockets"]
async fn explicit_mdns_registers_only_one_source() {
    init_with_interfaces(&[DnsScheme::Mdns], &[]).await.unwrap();
    init_with_interfaces(&[DnsScheme::Mdns], &[]).await.unwrap();
    assert_eq!(NameService::get().to_string(), "Name Service (1 sources)");
}

#[tokio::test]
#[ignore = "run alone; owns the process-wide DNS service and opens local sockets"]
async fn explicit_h3_registers_only_one_source() {
    init_with_interfaces(&[DnsScheme::H3], &[]).await.unwrap();
    assert_eq!(NameService::get().to_string(), "Name Service (1 sources)");
}
