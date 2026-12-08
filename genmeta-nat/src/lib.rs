use std::{
    collections::{HashMap, HashSet},
    io::IsTerminal,
    string::String as BindPattern,
    time::Duration,
};

use clap::Parser;
use dhttp::resolve::EndpointAddr;
use dhttp_identity::name::DhttpName as Name;
use genmeta_identity::{home, network::DnsScheme};
use qprotocol::addr_book::Candidate;
use snafu::{ResultExt, Snafu};

#[derive(Parser, Debug, Clone)]
#[command(name = "nat-detect", version, about)]
pub struct Options {
    /// Enable debug logs
    #[arg(long, global = true)]
    pub verb: bool,

    /// Client identity
    #[arg(short, long)]
    pub id: Option<Name<'static>>,
    /// Use the global dhttp home
    #[arg(long)]
    pub global: bool,
    /// Skip identity loading
    #[arg(long, conflicts_with = "id")]
    pub anonymous: bool,
    /// Interface names or local IPs to include in the report
    #[arg(long = "interface", default_value = "*")]
    pub binds: Vec<BindPattern>,
    /// Show local bindings and incomplete observations
    #[arg(short, long)]
    pub verbose: bool,
}
impl Options {
    fn home_scope(&self) -> home::HomeScope {
        if self.global {
            home::HomeScope::Global
        } else {
            home::HomeScope::User
        }
    }
}
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum Error {
    #[snafu(display("failed to initialize DHTTP NAT diagnostics"))]
    Network { source: dhttp::Error },
    #[snafu(display("failed to load dhttp home"))]
    Home { source: home::LoadDhttpHomeError },
    #[snafu(display("failed to load selected identity"))]
    Identity {
        source: home::ssl::ResolveIdentityProfileError,
    },
}

fn init_tracing(verb: bool) {
    tracing_subscriber::fmt()
        .with_ansi(std::io::stderr().is_terminal())
        .with_timer(tracing_subscriber::fmt::time::LocalTime::rfc_3339())
        .with_writer(std::io::stderr)
        .with_max_level(if verb {
            tracing_subscriber::filter::LevelFilter::DEBUG
        } else {
            tracing_subscriber::filter::LevelFilter::OFF
        })
        .init();
}

fn selected(patterns: &[BindPattern], device: &str, ip: std::net::IpAddr) -> bool {
    patterns
        .iter()
        .any(|p| p == "*" || p == device || p == &ip.to_string())
}

pub async fn run(options: Options) -> Result<(), Error> {
    init_tracing(options.verb);
    genmeta_identity::network::init(&[DnsScheme::System, DnsScheme::H3])
        .await
        .context(error::NetworkSnafu)?;
    if let Some(name) = options.id.as_ref() {
        let home = home::DhttpHome::load(options.home_scope()).context(error::HomeSnafu)?;
        let profile = home
            .resolve_identity_profile((name.borrow()).as_full())
            .await
            .context(error::IdentitySnafu)?;
        genmeta_identity::endpoint::load_with_ocsp(profile.path())
            .await
            .map_err(std::io::Error::other)
            .map_err(dhttp::Error::from)
            .context(error::NetworkSnafu)?;
    }
    let candidates: HashMap<_, _> = dhttp::active_bindings()
        .context(error::NetworkSnafu)?
        .into_iter()
        .filter(|binding| {
            !binding.address.ip().is_loopback()
                && selected(&options.binds, &binding.device, binding.address.ip())
        })
        .map(|binding| (binding.address, binding.device))
        .collect();
    let (updates, mut events) = tokio::sync::mpsc::unbounded_channel();
    dhttp::AddressBook::global().attach_puncher(updates);
    let mut completed = HashSet::new();
    let mut successes = 0;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while completed.len() < candidates.len() {
        let event = match tokio::time::timeout_at(deadline, events.recv()).await {
            Ok(Some(event)) => event,
            _ => break,
        };
        if let Candidate::New { link, nat } = event {
            let bound = link.src;
            if !candidates.contains_key(&bound)
                || (link.src == link.dst
                    && EndpointAddr::direct(bound).scope() != Some(dhttp::Scope::External))
                || !completed.insert(bound)
            {
                continue;
            }
            println!(
                "Interface: {} ({bound})\nNAT type: {nat:?}\nExternal IP: {}",
                candidates[&bound],
                link.dst.ip()
            );
            successes += 1;
        }
    }
    println!(
        "Detected NAT on {successes} of {} candidate interfaces.",
        candidates.len()
    );
    if options.verbose {
        for (bound, device) in candidates {
            if !completed.contains(&bound) {
                println!(
                    "Interface: {device} ({bound}): no public mapping; NAT classification: None"
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "../tests/unit/lib.rs"]
mod tests;
