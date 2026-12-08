use std::path::PathBuf;

use chrono::{DateTime, Utc};
use dhttp_identity::certificate::CertificateChainKey;
use sha2::{Digest, Sha256};
use x509_parser::{certificate::X509Certificate, prelude::FromDer};

use crate::home::IdentityProfile;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CertificateAction {
    Apply,
    Renew,
    Replace,
}

#[derive(Debug, Snafu)]
pub(crate) enum RecordError {
    #[snafu(display("failed to parse leaf certificate"))]
    Parse {
        source: x509_parser::nom::Err<x509_parser::error::X509Error>,
    },
    #[snafu(display("leaf certificate DER has trailing bytes"))]
    TrailingData,
    #[snafu(display("failed to parse leaf certificate extended key usage"))]
    ExtendedKeyUsage {
        source: x509_parser::error::X509Error,
    },
    #[snafu(display("leaf certificate expiry is outside the supported timestamp range"))]
    ExpiryOutOfRange,
    #[snafu(display("certificate log record exceeds 64 KiB"))]
    TooLong,
}

fn format_record(
    action: CertificateAction,
    chain: &CertificateChainKey,
    leaf: &[u8],
) -> Result<String, RecordError> {
    use std::fmt::Write as _;
    let (remaining, certificate) = X509Certificate::from_der(leaf).context(ParseSnafu)?;
    snafu::ensure!(remaining.is_empty(), TrailingDataSnafu);
    let issuer = certificate.issuer();
    let issuer = issuer
        .iter_organization()
        .chain(issuer.iter_common_name())
        .find_map(|value| value.as_str().ok())
        .map(|value| {
            let mut escaped = String::from("\"");
            for byte in value.bytes() {
                match byte {
                    b'"' => escaped.push_str("\\\""),
                    b'\\' => escaped.push_str("\\\\"),
                    byte if byte.is_ascii_control() || !byte.is_ascii() => {
                        write!(&mut escaped, "\\x{byte:02x}").expect("writing to a String");
                    }
                    byte => escaped.push(char::from(byte)),
                }
            }
            escaped.push('"');
            escaped
        })
        .unwrap_or_else(|| "-".to_owned());
    let usage = certificate
        .extended_key_usage()
        .context(ExtendedKeyUsageSnafu)?
        .map_or("unrestricted", |extension| {
            match (extension.value.client_auth, extension.value.server_auth) {
                (true, true) => "client and server",
                (true, false) => "client only",
                (false, true) => "server only",
                (false, false) => "other",
            }
        });
    let recorded_at = chrono::Local::now();
    let expires_at =
        DateTime::<Utc>::from_timestamp(certificate.validity().not_after.timestamp(), 0)
            .context(ExpiryOutOfRangeSnafu)?;
    let date_format = "[%d/%b/%Y:%H:%M:%S %z]";
    let action = match action {
        CertificateAction::Apply => "APPLY",
        CertificateAction::Renew => "RENEW",
        CertificateAction::Replace => "REPLACE",
    };
    let fingerprint = Sha256::digest(leaf);
    let record = format!(
        "{} {action} {issuer} \"{usage}\" {chain} {} \"sha256:{fingerprint:x}\"\n",
        recorded_at.format(date_format),
        expires_at.format(date_format)
    );
    snafu::ensure!(record.len() <= 64 * 1024, TooLongSnafu);
    Ok(record)
}
use snafu::{OptionExt, ResultExt, Snafu};
use tokio::io::AsyncWriteExt;

#[derive(Debug, Snafu)]
#[snafu(module)]
pub(crate) enum WriteCertificateLogError {
    #[snafu(display("failed to load committed identity {}", profile.name()))]
    LoadIdentity {
        profile: Box<IdentityProfile>,
        source: crate::home::ssl::LoadIdentityError,
    },
    #[snafu(display("committed identity {} has no leaf certificate", profile.name()))]
    MissingLeaf { profile: Box<IdentityProfile> },
    #[snafu(display(
        "failed to extract DHTTP certificate chain key from committed identity {}",
        profile.name()
    ))]
    Chain {
        profile: Box<IdentityProfile>,
        source: dhttp_identity::identity::ExtractDhttpSubjectKeyIdentifierError,
    },
    #[snafu(display("failed to construct certificate log record for {}", profile.name()))]
    BuildRecord {
        profile: Box<IdentityProfile>,
        source: RecordError,
    },
    #[snafu(display("failed to create certificate log directory {}", path.display()))]
    CreateDirectory {
        path: PathBuf,
        source: std::io::Error,
    },
    #[snafu(display("failed to open certificate log {}", path.display()))]
    Open {
        path: PathBuf,
        source: std::io::Error,
    },
    #[snafu(display("failed to append certificate log {}", path.display()))]
    Write {
        path: PathBuf,
        source: std::io::Error,
    },
}

pub(crate) async fn write_after_commit(
    profile: &IdentityProfile,
    action: CertificateAction,
) -> Result<(), WriteCertificateLogError> {
    let identity =
        profile
            .load_identity()
            .await
            .context(write_certificate_log_error::LoadIdentitySnafu {
                profile: Box::new(profile.clone()),
            })?;
    let leaf = identity
        .certs()
        .first()
        .context(write_certificate_log_error::MissingLeafSnafu {
            profile: Box::new(profile.clone()),
        })?;
    let chain = dhttp_identity::identity::extract_dhttp_subject_key_identifier(identity.certs())
        .context(write_certificate_log_error::ChainSnafu {
            profile: Box::new(profile.clone()),
        })?
        .chain()
        .clone();
    let formatted = format_record(action, &chain, leaf.as_ref()).context(
        write_certificate_log_error::BuildRecordSnafu {
            profile: Box::new(profile.clone()),
        },
    )?;

    let directory = profile.join("log");
    let legacy = profile.join("logs");
    if !directory.exists() && legacy.exists() {
        let metadata = tokio::fs::symlink_metadata(&legacy)
            .await
            .context(write_certificate_log_error::CreateDirectorySnafu { path: &legacy })?;
        if !metadata.file_type().is_dir() {
            return Err(WriteCertificateLogError::CreateDirectory {
                path: legacy,
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "legacy log directory must be a real directory",
                ),
            });
        }
        tokio::fs::rename(&legacy, &directory)
            .await
            .context(write_certificate_log_error::CreateDirectorySnafu { path: &directory })?;
    }
    tokio::fs::create_dir_all(&directory)
        .await
        .context(write_certificate_log_error::CreateDirectorySnafu { path: &directory })?;
    let path = profile.join("log/cert.log");
    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .await
        .context(write_certificate_log_error::OpenSnafu { path: &path })?;
    file.write_all(formatted.as_bytes())
        .await
        .context(write_certificate_log_error::WriteSnafu { path: &path })
}

#[cfg(test)]
#[path = "../../tests/unit/cli/certificate_log.rs"]
mod tests;
