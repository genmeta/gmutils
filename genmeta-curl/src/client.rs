use std::time::Duration;

use genmeta_identity::home::{DhttpHome, IdentityProfile};
use http::Uri;
use snafu::{IntoError, ResultExt, ensure};

use crate::{
    cli::Options,
    error::{self, Error},
};

pub(crate) struct ClientSession {
    pub(crate) endpoint: dhttp::Endpoint,
    pub(crate) resolver: std::sync::Arc<dyn qdns::Service>,
    pub(crate) connect_timeout: Duration,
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

pub(crate) fn normalize_cli_uri(uri: Uri, self_name: Option<&str>) -> Result<Uri, Error> {
    let uri = dhttp::expand_uri(self_name, uri).context(error::NormalizeUriSnafu)?;

    let mut parts = uri.into_parts();
    if parts.scheme.is_none() && parts.authority.is_some() && parts.path_and_query.is_none() {
        parts.scheme = Some(http::uri::Scheme::HTTPS);
        parts.path_and_query = Some(http::uri::PathAndQuery::from_static("/"));
    }

    Uri::from_parts(parts).context(error::ConstructRequestUriSnafu)
}

pub(crate) async fn setup_client(options: &mut Options) -> Result<ClientSession, Error> {
    let identity_profile = load_identity_profile(options).await?;

    // Normalize DHTTP shorthand in URI using loaded identity (--id > default identity).
    options.uri = normalize_cli_uri(
        options.uri.clone(),
        identity_profile.as_ref().map(|id| id.name()),
    )?;
    ensure!(
        options.uri.authority().is_some(),
        error::MissingAuthoritySnafu
    );

    let resolver = genmeta_identity::network::request_resolver(&options.dns, &options.binds)
        .await
        .context(error::BuildEndpointSnafu)?;
    let endpoint = match &identity_profile {
        Some(profile) => genmeta_identity::endpoint::load_with_ocsp(profile.path())
            .await
            .map_err(std::io::Error::other)
            .map_err(dhttp::Error::from)
            .context(error::BuildEndpointSnafu)?,
        None => dhttp::Endpoint::anonymous(),
    };

    let connect_timeout = connect_timeout_from_secs(options.connect_timeout);

    Ok(ClientSession {
        endpoint,
        resolver,
        connect_timeout,
    })
}

pub(crate) fn connect_timeout_from_secs(seconds: u64) -> Duration {
    if seconds == 0 {
        Duration::MAX
    } else {
        Duration::from_secs(seconds)
    }
}
