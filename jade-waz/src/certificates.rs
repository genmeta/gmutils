//! Offline developer certificate profile. Trust anchors and verification time belong to the caller.
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChainError {
    Untrusted,
    MissingUsage,
    Usage,
    Constraints,
    Subject,
    CommonName,
}

impl std::fmt::Display for ChainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Untrusted => "developer certificate chain is not trusted",
            Self::MissingUsage => "a codeSigning developer certificate is required",
            Self::Usage => "the exact codeSigning certificate profile is required",
            Self::Constraints => "invalid developer leaf or issuer constraints",
            Self::Subject => "developer certificate SAN differs from author",
            Self::CommonName => "developer subject differs from canonical author",
        })
    }
}

impl std::error::Error for ChainError {}

/// Require a developer leaf, its dedicated issuer and optionally the exact pinned root.
/// The caller must independently bind the expected owner and enforce revocation policy.
pub fn verify_chain(
    certificates: &[CertificateDer<'_>],
    domain: &str,
    at: UnixTime,
    root: &[u8],
) -> Result<(), ChainError> {
    if !(2..=3).contains(&certificates.len()) {
        return Err(ChainError::Untrusted);
    }
    if certificates.len() == 3 && certificates[2].as_ref() != root {
        return Err(ChainError::Untrusted);
    }
    for (index, der) in certificates.iter().take(2).enumerate() {
        let (rest, cert) =
            x509_parser::parse_x509_certificate(der.as_ref()).map_err(|_| ChainError::Untrusted)?;
        let p384 = cert.public_key().algorithm.algorithm.to_id_string() == "1.2.840.10045.2.1"
            && cert
                .public_key()
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .is_some_and(|oid| oid.to_id_string() == "1.3.132.0.34");
        if !rest.is_empty()
            || !p384
            || cert.signature_algorithm.algorithm.to_id_string() != "1.2.840.10045.4.3.3"
            || cert.tbs_certificate.signature.algorithm != cert.signature_algorithm.algorithm
        {
            return Err(ChainError::Untrusted);
        }
        let basic = cert
            .basic_constraints()
            .map_err(|_| ChainError::Untrusted)?
            .ok_or(ChainError::Untrusted)?;
        let ku = cert
            .key_usage()
            .map_err(|_| ChainError::Untrusted)?
            .ok_or(ChainError::Untrusted)?;
        let eku = cert
            .extended_key_usage()
            .map_err(|_| ChainError::Untrusted)?
            .ok_or(ChainError::MissingUsage)?;
        if !basic.critical
            || !ku.critical
            || !eku.value.code_signing
            || eku.value.any
            || (eku.value.server_auth != eku.value.client_auth)
            || eku.value.email_protection
            || eku.value.time_stamping
            || eku.value.ocsp_signing
            || !eku.value.other.is_empty()
        {
            return Err(ChainError::Usage);
        }
        if index == 0 {
            if basic.value.ca || basic.value.path_len_constraint.is_some() || ku.value.flags != 1 {
                return Err(ChainError::Constraints);
            }
            let names = cert
                .subject_alternative_name()
                .map_err(|_| ChainError::Untrusted)?
                .ok_or(ChainError::Untrusted)?;
            if names.value.general_names.len() != 1
                || !matches!(&names.value.general_names[0], x509_parser::extensions::GeneralName::DNSName(name) if *name == domain)
            {
                return Err(ChainError::Subject);
            }
            let mut cn = cert.subject().iter_common_name();
            if cn.next().and_then(|n| n.as_str().ok()) != Some(domain) || cn.next().is_some() {
                return Err(ChainError::CommonName);
            }
        } else if !basic.value.ca
            || basic.value.path_len_constraint != Some(0)
            || !matches!(ku.value.flags, 33 | 97)
        {
            return Err(ChainError::Constraints);
        }
    }
    let root = CertificateDer::from(root);
    let anchor = webpki::anchor_from_trusted_cert(&root).map_err(|_| ChainError::Untrusted)?;
    let anchors = [anchor];
    let leaf =
        webpki::EndEntityCert::try_from(&certificates[0]).map_err(|_| ChainError::Untrusted)?;
    leaf.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        &anchors,
        &certificates[1..2],
        at,
        webpki::KeyUsage::required(&[0x2b, 6, 1, 5, 5, 7, 3, 3]),
        None,
        None,
    )
    .map_err(|_| ChainError::Untrusted)?;
    leaf.verify_is_valid_for_subject_name(
        &ServerName::try_from(domain).map_err(|_| ChainError::Untrusted)?,
    )
    .map_err(|_| ChainError::Untrusted)?;
    let ski = dhttp_identity::identity::extract_dhttp_subject_key_identifier(certificates)
        .map_err(|_| ChainError::Untrusted)?;
    if ski.chain().usage() != dhttp_identity::certificate::CertificateUsage::ClientAndServer {
        return Err(ChainError::Untrusted);
    }
    Ok(())
}
