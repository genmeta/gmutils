use std::{fmt, process::Command, sync::Arc, time::Duration};

use clap::Parser;
use futures::{StreamExt, stream};
use genmeta_nslookup::{Options, run};
use qdns::{
    EndpointAddr, Family, NameService, Publish, PublishFuture, Resolve, ResolveFuture, Source,
};

const MDNS: &str = "MDNS Resolver(192.0.2.1):\n192.0.2.10:10001";
const H3: &str = "DoH Resolver(https://resolver.invalid):\n192.0.2.20:10002";

#[derive(Debug)]
struct Answer {
    source: Source,
    address: &'static str,
    late: bool,
}

impl fmt::Display for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.source.fmt(f)
    }
}

impl Publish for Answer {
    fn publish<'a>(&'a self, _: &mut dyn Iterator<Item = EndpointAddr>) -> PublishFuture<'a> {
        Box::pin(async { Ok(()) })
    }
}

impl Resolve for Answer {
    fn lookup<'a>(&'a self, name: &'a str, port: &'a str, _: Option<Family>) -> ResolveFuture<'a> {
        assert_eq!((name, port), ("probe.invalid", "443"));
        let record = (
            self.source.clone(),
            EndpointAddr::direct(self.address.parse().unwrap()),
        );
        Box::pin(async move {
            // Exercise both a pending resolver and a pending record in an open stream.
            let delay = Duration::from_millis(30);
            if self.late && matches!(self.source, Source::Mdns { .. }) {
                tokio::time::sleep(delay).await;
            }
            let delay_record = self.late && matches!(self.source, Source::Doh { .. });
            Ok(stream::once(async move {
                if delay_record {
                    tokio::time::sleep(delay).await;
                }
                record
            })
            .boxed())
        })
    }
}

async fn query(case: &str) {
    // The real resolvers reject .invalid locally. Only the fixture services
    // below supply records, through the normal qdns merge and CLI print loop.
    let mut args = vec!["nslookup", "--anonymous", "probe.invalid"];
    if case != "h3" {
        NameService::add(Arc::new(Answer {
            source: Source::Mdns {
                nic_ip: "192.0.2.1".parse().unwrap(),
            },
            address: "192.0.2.10:10001",
            late: case == "late-mdns",
        }));
    }
    if case != "mdns" {
        NameService::add(Arc::new(Answer {
            source: Source::Doh {
                url: "https://resolver.invalid".into(),
            },
            address: "192.0.2.20:10002",
            late: case == "late-h3",
        }));
    }
    match case {
        "mdns" | "h3" => args.push(case),
        "late-mdns" => args.push("-s"),
        "late-h3" => {}
        _ => unreachable!(),
    }
    tokio::time::timeout(Duration::from_secs(5), run(Options::parse_from(args)))
        .await
        .expect("lookup did not finish")
        .unwrap();
}

#[tokio::test]
async fn prints_every_selected_source_in_arrival_order() {
    const CASE: &str = "GMUTILS_TEST_RESOLVER_CASE";
    if let Ok(case) = std::env::var(CASE) {
        query(&case).await;
        return;
    }
    // NameService and the CLI's tracing subscriber are process-wide.
    for (case, expected) in [
        ("mdns", vec![MDNS]),
        ("h3", vec![H3]),
        ("late-mdns", vec![H3, MDNS]),
        ("late-h3", vec![MDNS, H3]),
    ] {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "prints_every_selected_source_in_arrival_order",
                "--nocapture",
            ])
            .env(CASE, case)
            .env("DHTTP_NIC_NAMES", "")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{case}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout)
            .unwrap()
            .replace("\r\n", "\n");
        assert!(
            stdout.contains(&format!("Name: probe.invalid:\n{}\n", expected.join("\n"))),
            "{case}: {stdout}"
        );
        assert_eq!(
            stdout.matches(" Resolver(").count(),
            expected.len(),
            "{case}: {stdout}"
        );
    }
}
