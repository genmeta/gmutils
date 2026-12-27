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
