//! Process-wide DHTTP initialization shared by the CLI commands.
use std::{fmt, io, str::FromStr};

use dhttp::Scope;
use tokio::sync::OnceCell;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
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

pub async fn init_with_interfaces(schemes: &[DnsScheme], binds: &[String]) -> dhttp::Result<()> {
    if binds.iter().any(|bind| bind != "*") {
        return Err(dhttp::Error::InvalidRequest(
            "selecting individual interfaces with --interface is deprecated; use --interface '*'"
                .into(),
        ));
    }
    init(schemes).await
}

pub async fn init(schemes: &[DnsScheme]) -> dhttp::Result<()> {
    dhttp::init().await?;
    if let Some(root) = crate::bootstrap::CONFIGURED_ROOT_CA_DER {
        qtls::RootCerts::set([qtls::CertificateDer::from(root)])?;
    }

    static SYSTEM: OnceCell<ddns::Resolver> = OnceCell::const_new();
    static MDNS: OnceCell<ddns::Resolver> = OnceCell::const_new();
    static H3: OnceCell<ddns::Resolver> = OnceCell::const_new();

    for scheme in schemes {
        let (resolver, scopes) = match scheme {
            DnsScheme::System => (&SYSTEM, Scope::Loopback.into()),
            DnsScheme::Mdns => (&MDNS, Scope::Internal.into()),
            DnsScheme::H3 => (&H3, Scope::External.into()),
        };
        resolver
            .get_or_try_init(|| async { ddns::Resolver::new(scopes).map_err(io::Error::other) })
            .await?;
    }
    Ok(())
}
