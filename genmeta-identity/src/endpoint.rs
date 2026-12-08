//! Adapt shared endpoint loading to the CLI's local credential and OCSP errors.
use std::{io, path::Path};

use dhttp::home::IdentityProfile;
use snafu::{ResultExt, Snafu};

#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum LoadEndpointError {
    #[snafu(display("invalid identity profile path"))]
    Profile { source: io::Error },
    #[snafu(display("invalid endpoint identity name: {name}"))]
    InvalidName { name: String },
    #[snafu(display("cannot load the installed identity"))]
    Identity { source: io::Error },
    #[snafu(display("cannot load the OCSP staple"))]
    ReadOcsp { source: io::Error },
    #[snafu(display("cannot refresh the OCSP staple"))]
    RefreshOcsp { source: io::Error },
    #[snafu(display("invalid endpoint credentials"))]
    Credentials { source: dhttp::Error },
}

pub async fn load(path: &Path) -> Result<dhttp::Endpoint, LoadEndpointError> {
    let profile = IdentityProfile::try_from(path).context(load_endpoint_error::ProfileSnafu)?;
    profile
        .load_endpoint()
        .await
        .context(load_endpoint_error::CredentialsSnafu)
}

pub async fn load_with_ocsp(path: &Path) -> Result<dhttp::Endpoint, LoadEndpointError> {
    use load_endpoint_error::*;

    let profile = IdentityProfile::try_from(path).context(ProfileSnafu)?;
    snafu::ensure!(
        !profile.name().starts_with("*."),
        InvalidNameSnafu {
            name: profile.name()
        }
    );
    let identity = profile.load_identity().await.context(IdentitySnafu)?;
    match profile.load_ocsp().await {
        Ok(staple)
            if qtls::validate_ocsp(&staple, identity.certs(), qtls::UnixTime::now()).is_ok() =>
        {
            return profile
                .endpoint_with_credentials(
                    identity.certs().to_vec(),
                    identity.key().clone_key(),
                    staple,
                )
                .context(CredentialsSnafu);
        }
        Ok(_) => (),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::InvalidData
            ) => {}
        Err(error) => return Err(error).context(ReadOcspSnafu),
    };
    let staple = dhttp::ocsp::fetch_with_roots(identity.certs(), &[crate::DHTTP_ROOT_CA_DER])
        .await
        .context(RefreshOcspSnafu)?;
    let endpoint = profile
        .endpoint_with_credentials(
            identity.certs().to_vec(),
            identity.key().clone_key(),
            staple.clone(),
        )
        .context(CredentialsSnafu)?;
    dhttp::ocsp::cache_atomic(&profile, &staple).context(RefreshOcspSnafu)?;
    Ok(endpoint)
}

pub(crate) fn client_cert_verifier()
-> std::sync::Arc<dyn rustls::server::danger::ClientCertVerifier> {
    use std::sync::{Arc, LazyLock};

    use rustls::{
        RootCertStore,
        server::{WebPkiClientVerifier, danger::ClientCertVerifier},
    };

    static VERIFIER: LazyLock<Arc<dyn ClientCertVerifier>> = LazyLock::new(|| {
        let mut roots = RootCertStore::empty();
        roots
            .add(qtls::CertificateDer::from(crate::DHTTP_ROOT_CA_DER))
            .expect("DHTTP contains a valid trust anchor");
        WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(qtls::default_provider()),
        )
        .build()
        .expect("the DHTTP trust store contains a root")
    });
    VERIFIER.clone()
}
