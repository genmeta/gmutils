//! Process-wide DHTTP initialization shared by the CLI commands.
use std::{fmt, io, str::FromStr, sync::Arc};

use ddns::{
    DHTTP_MDNS_SERVICE_DOMAIN, DHTTP_NAME_SERVICE, H3Resolver, Mdns, MdnsBinding, Resolver,
};
use dhttp::{Scope, Scopes};
use qdns::{EndpointAddr, NameService};
use tokio::sync::OnceCell;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DnsScheme {
    System,
    Mdns,
    H3,
}

impl FromStr for DnsScheme {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "system" => Ok(Self::System),
            "mdns" => Ok(Self::Mdns),
            "h3" => Ok(Self::H3),
            "http" => Err("DNS scheme 'http' is no longer supported".into()),
            _ => Err(format!("unsupported DNS scheme: {value}")),
        }
    }
}

impl fmt::Display for DnsScheme {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::System => "system",
            Self::Mdns => "mdns",
            Self::H3 => "h3",
        })
    }
}

async fn init_transport() -> dhttp::Result<()> {
    dhttp::init().await?;
    if let Some(root) = crate::bootstrap::CONFIGURED_ROOT_CA_DER {
        static CUSTOM_ROOT: OnceCell<()> = OnceCell::const_new();
        CUSTOM_ROOT
            .get_or_try_init(|| async { qtls::RootCerts::set([qtls::CertificateDer::from(root)]) })
            .await?;
    }
    Ok(())
}

/// Business commands use system DNS and the DHTTP sources for their scopes.
/// Keep the resolvers alive on the command's runtime, including across Jade
/// watch rebuilds. Each scope adds its source at most once in the process.
pub async fn init(scopes: Scopes) -> dhttp::Result<()> {
    static INTERNAL: OnceCell<Resolver> = OnceCell::const_new();
    static EXTERNAL: OnceCell<Resolver> = OnceCell::const_new();
    static SYSTEM: OnceCell<Resolver> = OnceCell::const_new();

    init_transport().await?;
    for (scope, resolver) in [(Scope::Internal, &INTERNAL), (Scope::External, &EXTERNAL)] {
        if scopes.contains(scope) {
            resolver
                .get_or_try_init(|| async { Resolver::new(scope.into()).map_err(io::Error::other) })
                .await?;
        }
    }
    if !scopes.contains(Scope::Internal) && !scopes.contains(Scope::External) {
        SYSTEM
            .get_or_try_init(|| async {
                Resolver::new(Scope::Loopback.into()).map_err(io::Error::other)
            })
            .await?;
    }
    Ok(())
}

/// Register exactly the requested resolvers for a standalone command.
/// The process-wide name service has no operation to remove a source.
pub async fn init_with_interfaces(schemes: &[DnsScheme], binds: &[String]) -> dhttp::Result<()> {
    if binds.iter().any(|bind| bind != "*") {
        return Err(dhttp::Error::InvalidRequest(
            "selecting individual interfaces with --interface is deprecated; use --interface '*'"
                .into(),
        ));
    }
    let mut schemes = schemes.to_vec();
    schemes.sort_unstable();
    schemes.dedup();

    static SELECTED: OnceCell<Vec<DnsScheme>> = OnceCell::const_new();
    init_transport().await?;
    let selected = SELECTED
        .get_or_try_init(|| async {
            // Validate the origin before starting a process-wide listener.
            let h3 = if schemes.contains(&DnsScheme::H3) {
                let origin = DHTTP_NAME_SERVICE.parse().map_err(io::Error::other)?;
                Some(H3Resolver::new(origin).map_err(io::Error::other)?)
            } else {
                None
            };
            let mdns = if schemes.contains(&DnsScheme::Mdns) {
                Some(start_mdns().await?)
            } else {
                None
            };
            if schemes.contains(&DnsScheme::System) {
                NameService::add(Arc::new(qdns::SystemDNS));
            }
            if let Some(mdns) = mdns {
                NameService::add(Arc::new(mdns));
            }
            if let Some(h3) = h3 {
                NameService::add(Arc::new(h3));
            }
            Ok::<_, dhttp::Error>(schemes.clone())
        })
        .await?;
    if selected != &schemes {
        return Err(dhttp::Error::InvalidRequest(
            "DNS sources are already configured for this process".into(),
        ));
    }
    Ok(())
}

async fn start_mdns() -> dhttp::Result<Mdns> {
    let mdns = Mdns::new(DHTTP_MDNS_SERVICE_DOMAIN).map_err(io::Error::other)?;
    let mut bindings = dhttp::watch_bindings()?;
    let current = bindings.borrow_and_update().clone();
    sync_mdns(&mdns, &current).await;
    let resolver = mdns.clone();
    tokio::spawn(async move {
        while bindings.changed().await.is_ok() {
            let current = bindings.borrow_and_update().clone();
            sync_mdns(&resolver, &current).await;
        }
        if let Err(error) = resolver.shutdown().await {
            tracing::warn!(%error, "failed to shut down mDNS");
        }
    });
    Ok(mdns)
}

async fn sync_mdns(mdns: &Mdns, bindings: &[dhttp::NetworkBinding]) {
    let bindings = bindings
        .iter()
        .filter(|binding| {
            binding.address.port() != 0
                && EndpointAddr::direct(binding.address).scope() == Some(Scope::Internal)
        })
        .map(|binding| MdnsBinding::new(binding.device.as_str(), binding.address.ip()));
    for error in mdns.sync_bindings(bindings).await {
        tracing::warn!(%error, "failed to sync mDNS binding");
    }
}

#[cfg(test)]
#[path = "../tests/unit/network.rs"]
mod tests;
