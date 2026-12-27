use clap::Parser;
use futures::StreamExt;
use genmeta_nslookup::{Error, Options, run};
use qdns::{NameService, Source};

#[tokio::test]
async fn h3_bootstrap_does_not_add_system_dns_to_the_target_lookup() {
    // The target must stay H3-only, even for a name the system can resolve locally.
    let options = Options::parse_from(["nslookup", "--anonymous", "127.0.0.1", "h3"]);
    assert!(matches!(run(options).await, Err(Error::LookUp { .. })));

    // The H3 transport takes its own snapshot when it connects to the resolver.
    let mut records = NameService::get()
        .lookup("127.0.0.1", "443", None)
        .await
        .unwrap();
    assert!(matches!(records.next().await, Some((Source::System, _))));
}
