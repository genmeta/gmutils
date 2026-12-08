//! Renew the running proxy's OCSP staple without interrupting active requests.
use std::time::Duration;

use genmeta_identity::home::IdentityProfile;
use tokio::sync::watch;

const MAX_REFRESH_DELAY: Duration = Duration::from_secs(24 * 60 * 60);
const RETRY_DELAY: Duration = Duration::from_secs(60);

pub(super) async fn maintain(
    profile: Option<IdentityProfile>,
    updates: watch::Sender<Option<dhttp::Endpoint>>,
) {
    let endpoint = updates.borrow().clone();
    let (Some(profile), Some(mut endpoint)) = (profile, endpoint) else {
        return std::future::pending().await;
    };
    let mut delay = endpoint_refresh_delay(&endpoint);
    loop {
        tokio::time::sleep(delay).await;
        match dhttp::ocsp::refresh_endpoint(
            &profile,
            &endpoint,
            &[genmeta_identity::DHTTP_ROOT_CA_DER],
        )
        .await
        {
            Ok(replacement) => {
                delay = endpoint_refresh_delay(&replacement);
                endpoint = replacement;
                updates.send_replace(Some(endpoint.clone()));
                tracing::info!(identity = %profile.name(), "proxy OCSP refreshed");
            }
            Err(error) => {
                delay = RETRY_DELAY;
                tracing::warn!(identity = %profile.name(), %error, "proxy OCSP refresh failed, retrying");
            }
        }
    }
}

fn endpoint_refresh_delay(endpoint: &dhttp::Endpoint) -> Duration {
    match endpoint.local_authority() {
        Ok(Some(authority)) => dhttp::ocsp::next_refresh_delay(
            authority.ocsp(),
            qtls::UnixTime::now().as_secs(),
            MAX_REFRESH_DELAY,
            RETRY_DELAY,
        ),
        _ => RETRY_DELAY,
    }
}

#[cfg(test)]
#[path = "../tests/unit/ocsp.rs"]
mod tests;
