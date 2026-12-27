//! NameService is global, so keep this test in a separate process.
use genmeta_identity::network::{DnsScheme, request_resolver};
use qdns::NameService;

#[tokio::test]
async fn h3_connections_get_a_bootstrap_source_without_changing_the_query_snapshot() {
    let requested = request_resolver(&[DnsScheme::H3], &[]).await.unwrap();
    assert_eq!(requested.to_string(), "Name Service (1 sources)");
    let transport = NameService::get();
    assert_eq!(transport.to_string(), "Name Service (2 sources)");
    assert!(requested.lookup("127.0.0.1", "443", None).await.is_err());
    assert!(transport.lookup("127.0.0.1", "443", None).await.is_err());
    let again = request_resolver(&[DnsScheme::H3], &[]).await.unwrap();
    assert!(std::sync::Arc::ptr_eq(&requested, &again));
    assert_eq!(NameService::get().to_string(), transport.to_string());
    assert!(request_resolver(&[DnsScheme::System], &[]).await.is_err());
}
