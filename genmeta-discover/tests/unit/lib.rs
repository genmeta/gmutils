use super::{DHTTP_MDNS_SERVICE_DOMAIN, domain_with_default_mdns_service};

#[test]
fn domain_with_default_mdns_service_appends_configured_service_suffix() {
    assert_eq!(
        domain_with_default_mdns_service("reimu.pilot"),
        format!("reimu.pilot.{DHTTP_MDNS_SERVICE_DOMAIN}")
    );
}

#[test]
fn domain_with_default_mdns_service_keeps_empty_and_full_names() {
    assert_eq!(domain_with_default_mdns_service(""), "");
    assert_eq!(
        domain_with_default_mdns_service(DHTTP_MDNS_SERVICE_DOMAIN),
        DHTTP_MDNS_SERVICE_DOMAIN
    );
    let full_name = format!("reimu.pilot.{DHTTP_MDNS_SERVICE_DOMAIN}");
    assert_eq!(domain_with_default_mdns_service(&full_name), full_name);
}

#[test]
fn discovery_encodes_multicast_query_for_the_dhttp_service() {
    let encoded = super::discovery_query("").to_bytes().unwrap();
    let (remaining, packet) = super::be_packet(&encoded).unwrap();
    assert!(remaining.is_empty());
    assert!(packet.is_query());
    assert_eq!(packet.id(), 0);
    assert_eq!(packet.questions.len(), 1);
    assert_eq!(packet.questions[0].name, DHTTP_MDNS_SERVICE_DOMAIN);
    assert!(!packet.questions[0].prefer_unicast);
    assert_eq!(
        super::discovery_query(DHTTP_MDNS_SERVICE_DOMAIN)
            .to_bytes()
            .unwrap(),
        encoded
    );
}

#[test]
fn filtered_discovery_also_queries_the_exact_published_name() {
    let full_name = format!("alice.smith.{DHTTP_MDNS_SERVICE_DOMAIN}");
    for domain in ["alice.smith", full_name.as_str()] {
        let name = domain_with_default_mdns_service(domain);
        let wire = super::discovery_query(&name).to_bytes().unwrap();
        let (rest, packet) = super::be_packet(&wire).unwrap();
        assert!(rest.is_empty());
        assert!(packet.is_query());
        assert_eq!(packet.id(), 0);
        assert_eq!(packet.questions.len(), 2);
        assert_eq!(packet.questions[0].name, DHTTP_MDNS_SERVICE_DOMAIN);
        assert_eq!(packet.questions[1].name, full_name);
        assert!(packet.questions.iter().all(|q| !q.prefer_unicast));
    }
}
