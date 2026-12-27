use std::{
    collections::{HashMap, HashSet},
    io::IsTerminal,
    string::String as BindPattern,
};

use clap::Parser;
use dhttp_identity::name::DhttpName as Name;
use futures::StreamExt;
use genmeta_identity::{
    home,
    home::{DhttpHome, IdentityProfile},
    network::DnsScheme,
};
use snafu::{IntoError, ResultExt, Snafu};

#[derive(Parser, Debug, Clone)]
#[command(name = "nslookup", version, about)]
pub struct Options {
    /// Enable debug logs
    #[arg(long, global = true)]
    verb: bool,

    /// Name to query (use a trailing ~ for a DHTTP identity)
    #[arg(index = 1, value_parser = parse_query_name)]
    name: String,

    /// DNS resolution scheme (e.g. system, mdns, h3)
    #[arg(index = 2, default_value = "mdns,h3", value_delimiter = ',')]
    schemes: Vec<DnsScheme>,

    /// Client identity
    #[arg(short, long)]
    id: Option<Name<'static>>,

    /// Use the global dhttp home instead of the default user home
    #[arg(long)]
    global: bool,

    /// Skip identity loading and use anonymous mode
    #[arg(long, conflicts_with = "id")]
    anonymous: bool,

    /// Print records as they are resolved
    #[arg(short, long, default_value = "true")]
    streaming: bool,

    /// Bind patterns for local network interfaces
    #[arg(long = "interface", value_name = "bind", default_value = "*",
          hide = cfg!(not(debug_assertions)))]
    binds: Vec<BindPattern>,
}

pub fn display_identity(name: &str) -> std::borrow::Cow<'_, str> {
    let mut rendered = String::new();
    let mut copied = 0;
    let lowercase = name.to_ascii_lowercase();
    for (start, _) in lowercase.match_indices("dhttp.net") {
        let end = start + "dhttp.net".len();
        if name
            .as_bytes()
            .get(end)
            .is_some_and(|next| next.is_ascii_alphanumeric() || matches!(next, b'.' | b'_' | b'-'))
        {
            continue;
        }
        let begin = match start.checked_sub(1).map(|index| name.as_bytes()[index]) {
            Some(b'.') => start - 1,
            Some(previous)
                if previous.is_ascii_alphanumeric() || matches!(previous, b'_' | b'-') =>
            {
                continue;
            }
            _ => start,
        };
        rendered.push_str(&name[copied..begin]);
        rendered.push('~');
        copied = end;
    }
    if copied == 0 {
        std::borrow::Cow::Borrowed(name)
    } else {
        rendered.push_str(&name[copied..]);
        std::borrow::Cow::Owned(rendered)
    }
}

fn parse_query_name(input: &str) -> Result<String, String> {
    genmeta_identity::home::normalize_dns_name(input)
        .ok_or_else(|| format!("invalid DNS name: {input}"))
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
    #[snafu(display("failed to load dhttp home"))]
    LoadDhttpHome { source: home::LoadDhttpHomeError },
    #[snafu(display("failed to load explicit identity `{name}`"))]
    LoadExplicitIdentity {
        name: Name<'static>,
        source: genmeta_identity::home::ssl::ResolveIdentityProfileError,
    },
    #[snafu(display("failed to load identity certificate and key"))]
    LoadIdentitySsl {
        source: genmeta_identity::home::ssl::LoadIdentityError,
    },
    #[snafu(display("failed to build dhttp endpoint"))]
    BuildEndpoint { source: dhttp::Error },
    #[snafu(display("failed to lookup dns records of `{}`", display_identity(name)))]
    LookUp {
        name: String,
        source: std::io::Error,
    },
}

/// Initialize tracing subscriber with stderr output.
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

async fn load_identity_profile(options: &Options) -> Result<Option<IdentityProfile>, Error> {
    if options.anonymous {
        return Ok(None);
    }

    let home = match DhttpHome::load(options.home_scope()) {
        Ok(home) => home,
        Err(source) if options.id.is_none() => {
            tracing::warn!(
                error = %snafu::Report::from_error(&source),
                "failed to load dhttp home, using anonymous endpoint"
            );
            return Ok(None);
        }
        Err(source) => return Err(error::LoadDhttpHomeSnafu.into_error(source)),
    };

    if let Some(name) = &options.id {
        tracing::debug!(%name, "trying to load command line identity");
        return home
            .resolve_identity_profile((name.clone()).as_full())
            .await
            .context(error::LoadExplicitIdentitySnafu { name: name.clone() })
            .map(Some);
    }

    match home.resolve_default_identity_profile().await {
        Ok(identity) => {
            tracing::debug!(name = %identity.name(), "using default identity");
            Ok(Some(identity))
        }
        Err(source) => {
            tracing::debug!(
                error = %snafu::Report::from_error(&source),
                "failed to load default identity, using anonymous endpoint"
            );
            Ok(None)
        }
    }
}

pub async fn run(options: Options) -> Result<(), Error> {
    init_tracing(options.verb);
    let identity_profile = load_identity_profile(&options).await?;
    // Network initialization installs the trust roots needed to validate cached OCSP staples.
    genmeta_identity::network::init_with_interfaces(&options.schemes, &options.binds)
        .await
        .context(error::BuildEndpointSnafu)?;

    // Validate a selected identity even though DNS lookup itself doesn't require credentials.
    if let Some(profile) = &identity_profile {
        genmeta_identity::endpoint::load_with_ocsp(profile.path())
            .await
            .map_err(std::io::Error::other)
            .map_err(dhttp::Error::from)
            .context(error::BuildEndpointSnafu)?;
    }

    // Snapshot the requested sources before enabling system DNS for the H3 server.
    // QUIC takes a separate snapshot when it connects to that server.
    let resolver = qdns::NameService::get();
    if options.schemes.contains(&DnsScheme::H3) && !options.schemes.contains(&DnsScheme::System) {
        qdns::NameService::add(std::sync::Arc::new(qdns::SystemDNS));
    }

    let mut lookup =
        resolver
            .lookup(&options.name, "443", None)
            .await
            .context(error::LookUpSnafu {
                name: options.name.to_owned(),
            })?;

    if options.streaming {
        println!("Name: {}:", display_identity(&options.name));
        let mut last_source = None;
        while let Some((source, endpoint_addr)) = lookup.next().await {
            if !last_source.as_ref().is_some_and(|last| last == &source) {
                println!("{source}:");
            }
            println!("{endpoint_addr}");
            last_source = Some(source);
        }
    } else {
        let mut endpoint_addrs = HashMap::new();

        let collect = lookup.for_each(|(source, endpoint)| {
            endpoint_addrs
                .entry(source)
                .or_insert_with(HashSet::new)
                .insert(endpoint);
            async {}
        });
        collect.await;

        println!("Name: {}:", display_identity(&options.name));
        for (source, endpoint_addrs) in endpoint_addrs.into_iter() {
            println!("{source}:");
            for endpoint_addr in endpoint_addrs.into_iter().collect::<HashSet<_>>() {
                println!("Address: {endpoint_addr}");
            }
        }
    }

    Ok(())
}

#[cfg(test)]
#[path = "../tests/unit/lib.rs"]
mod tests;
