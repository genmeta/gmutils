//! Standard ZIP inspection and local signature verification.
use std::path::Path;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use dhttp_identity::name::DhttpName;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use snafu::{FromString, OptionExt, ResultExt, Whatever, whatever};
use tokio::io::{AsyncRead, AsyncReadExt};

pub(crate) const PACKAGE_LIMIT: usize = 64 * 1024 * 1024;

pub(crate) async fn read_snapshot(path: &Path) -> Result<Vec<u8>, Whatever> {
    // O_NONBLOCK prevents a replacement FIFO from blocking before fstat; use the
    // opened handle's metadata and never reopen the user's pathname afterwards.
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let file = options
        .open(path)
        .whatever_context(format!("cannot open upload file {}", path.display()))?;
    let metadata = file
        .metadata()
        .whatever_context("cannot inspect upload file")?;
    if !metadata.is_file() {
        whatever!("upload requires one local regular file");
    }
    if metadata.len() > PACKAGE_LIMIT as u64 {
        whatever!("upload file exceeds 64 MiB");
    }
    bounded_read(
        tokio::fs::File::from_std(file),
        PACKAGE_LIMIT,
        "upload file",
    )
    .await
}

pub(crate) async fn bounded_read(
    reader: impl AsyncRead + Unpin,
    limit: usize,
    label: &str,
) -> Result<Vec<u8>, Whatever> {
    let mut bytes = Vec::new();
    reader
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .await
        .whatever_context(format!("failed to read {label}"))?;
    if bytes.len() > limit {
        whatever!("{label} exceeds its size limit ({limit} bytes)");
    }
    Ok(bytes)
}

pub(crate) fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str, Whatever> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .whatever_context(format!("missing or invalid {key}"))
}

// Extract identity independently of signature verification.
pub(crate) fn manifest_identity(document: &Value) -> Result<Value, Whatever> {
    let package = &document["package"];
    let author = text(package, "author")?;
    let name = text(package, "name")?;
    let mut result = json!({"id":format!("{author}/{name}"),"author":author,"name":name,"version":text(package, "version")?});
    if let Some(floor) = package.get("pishoo-version") {
        result["pishoo_version"] = floor.clone();
    }
    if let Some(repository) = package.get("repository") {
        result["repository"] = repository.clone();
    }
    Ok(result)
}

pub(crate) async fn inspect_package(bytes: &[u8]) -> crate::error::Result<Value> {
    let metadata = inspect_contents(bytes).await?;
    let author =
        text(&metadata, "author").map_err(|e| crate::error::Error::new("E_PACKAGE_INVALID", e))?;
    verify_signature(bytes, author)
        .map_err(|e| crate::error::Error::new("E_SIGNATURE_INVALID", e))?;
    Ok(metadata)
}

/// Validate build artifacts independently of publication credentials.
pub(crate) async fn inspect_contents(bytes: &[u8]) -> crate::error::Result<Value> {
    use crate::error::Error;
    (|| -> Result<Value, Box<dyn std::error::Error>> {
        let files = crate::archive::waz_read(bytes)
            .map_err(|error| -> Box<dyn std::error::Error> { error })?;
        let document = crate::archive::waz_manifest(&files)
            .map_err(|error| -> Box<dyn std::error::Error> { error })?;
        crate::archive::waz_layout(&files, &document)
            .map_err(|error| -> Box<dyn std::error::Error> { error })?;
        if document.get("signature").is_some() {
            crate::archive::waz_signature(&files)
                .map_err(|error| -> Box<dyn std::error::Error> { error })?;
        }
        let backend = crate::archive::waz_backend(&files);
        crate::pack::validate_metadata(&document, backend.is_some())?;
        let mut metadata = manifest_identity(&document)?;
        if let Some(backend) = backend {
            crate::project::validate_component(
                backend,
                text(&metadata, "version")?,
                text(&metadata, "author")?,
            )?;
        }
        for key in ["title", "description", "license"] {
            metadata[key] = document["package"][key].clone();
        }
        metadata["changelog"] = document["package"]["release-notes"].clone();
        metadata["dependencies"] = document["dependencies"].clone();
        if let Some(docs) = document.get("docs") {
            metadata["docs"] = docs.clone();
        }
        if files.contains_key("web/index.html") {
            metadata["entry"] = "/".into();
        }
        version_path(&metadata)?;
        Ok(metadata)
    })()
    .map_err(|e| Error::new("E_PACKAGE_INVALID", e))
}

pub(crate) fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

// Hash the sorted, uncompressed ZIP files independently of archive metadata.
pub(crate) fn payload_digest(bytes: &[u8]) -> Result<String, Whatever> {
    let files = crate::archive::waz_read(bytes)
        .map_err(|error| Whatever::without_source(error.to_string()))?;
    crate::archive::waz_payload(&files).map_err(|error| Whatever::without_source(error.to_string()))
}

pub(crate) fn signature_envelope(bytes: &[u8]) -> Result<Value, Whatever> {
    let files = crate::archive::waz_read(bytes)
        .map_err(|error| Whatever::without_source(error.to_string()))?;
    crate::archive::waz_signature(&files)
        .map_err(|error| Whatever::without_source(error.to_string()))
}

pub(crate) fn package_certificates(
    bytes: &[u8],
) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, Whatever> {
    signature_envelope(bytes)?["certificates"]
        .as_array()
        .filter(|v| !v.is_empty())
        .whatever_context("missing package signer certificates")?
        .iter()
        .map(|value| {
            STANDARD
                .decode(
                    value
                        .as_str()
                        .whatever_context("invalid signer certificate")?,
                )
                .map(rustls::pki_types::CertificateDer::from)
                .whatever_context("invalid signer certificate encoding")
        })
        .collect()
}

pub(crate) fn owner_hash(
    certificates: &[rustls::pki_types::CertificateDer<'_>],
) -> Result<String, Whatever> {
    Ok(
        dhttp_identity::identity::extract_dhttp_subject_key_identifier(certificates)
            .whatever_context("invalid identity owner_hash")?
            .owner_hash()
            .as_str()
            .to_owned(),
    )
}

/// Independently validate the developer path and exact profile. Online status is
/// checked separately at publication, and again by Registry.
pub(crate) fn check_certificates(
    certificates: &[rustls::pki_types::CertificateDer<'_>],
    author: &str,
) -> Result<(), Whatever> {
    #[cfg(not(test))]
    genmeta_identity::code_signing::verify_chain(
        certificates,
        author,
        rustls::pki_types::UnixTime::now(),
    )?;
    #[cfg(test)]
    test_support::verify_certificates(certificates, author)?;
    let first = certificates
        .first()
        .whatever_context("missing signer certificates")?;
    for der in certificates {
        let (trailing, _) = x509_parser::parse_x509_certificate(der.as_ref())
            .whatever_context("invalid signer certificate")?;
        if !trailing.is_empty() {
            whatever!("trailing signer certificate data");
        }
    }
    let (_, certificate) = x509_parser::parse_x509_certificate(first.as_ref())
        .whatever_context("invalid signer certificate")?;
    owner_hash(certificates)?;
    if certificate
        .subject_alternative_name()
        .whatever_context("invalid signer names")?
        .is_none_or(|names| {
            !names.value.general_names.iter().any(|name|
            matches!(name, x509_parser::extensions::GeneralName::DNSName(name) if *name == author))
        })
    {
        whatever!("signer certificate and author disagree");
    }
    Ok(())
}

fn verify_signature(bytes: &[u8], author: &str) -> Result<(), Whatever> {
    let envelope = signature_envelope(bytes)?;
    if envelope.as_object().is_none_or(|object| object.len() != 3)
        || envelope["version"].as_u64() != Some(1)
    {
        whatever!("unsupported signature envelope");
    }
    let certificates = package_certificates(bytes)?;
    check_certificates(&certificates, author)?;
    let (_, certificate) = x509_parser::parse_x509_certificate(certificates[0].as_ref())
        .whatever_context("invalid signer certificate")?;
    let signature = STANDARD
        .decode(text(&envelope, "value")?)
        .whatever_context("invalid signature encoding")?;
    if signature.is_empty() || signature.len() > 8192 {
        whatever!("invalid signature size");
    }
    let input =
        signature_input(&payload_digest(bytes)?).whatever_context("invalid payload digest")?;
    if !dhttp_identity::identity::verify_signature(
        certificate.public_key().raw.into(),
        &input,
        &signature,
    )
    .whatever_context("unsupported author signing key")?
    {
        whatever!("author signature verification failed");
    }
    Ok(())
}

// Package versions and exact store URLs always use a stable triple.
pub(super) fn valid_version(value: &str) -> bool {
    semver::Version::parse(value)
        .is_ok_and(|version| version.pre.is_empty() && version.build.is_empty())
}

// A bare host version is an inclusive minimum. Dependency pins follow a
// different grammar. Keep the original manifest text for signature checks.
pub(super) fn host_requirement(raw: &str) -> Option<(semver::Version, semver::VersionReq)> {
    fn stable(text: &str) -> Option<semver::Version> {
        let v = semver::Version::parse(text).ok()?;
        (v.pre.is_empty() && v.build.is_empty()).then_some(v)
    }
    let (base, expression) = if let Some(range) = raw.strip_prefix(">=") {
        if let Some((start, end)) = range.split_once(',') {
            let lo = stable(start.trim_matches(' '))?;
            let hi = stable(
                end.trim_start_matches(' ')
                    .strip_prefix('<')?
                    .trim_start_matches(' '),
            )?;
            if lo >= hi {
                return None;
            }
            let expr = format!(">={lo}, <{hi}");
            (lo, expr)
        } else {
            let lo = stable(range.trim_start_matches(' '))?;
            (lo.clone(), format!(">={lo}"))
        }
    } else if let Some(base) = raw.strip_prefix(['^', '=']) {
        (stable(base)?, raw.to_owned())
    } else {
        (stable(raw)?, format!(">={raw}"))
    };
    Some((base, semver::VersionReq::parse(&expression).ok()?))
}

pub(super) fn dependency_requirement(raw: &str) -> Option<semver::VersionReq> {
    let base = raw.strip_prefix(['=', '^']).unwrap_or(raw);
    if !valid_version(base) {
        return None;
    }
    let op = if raw.starts_with('^') { '^' } else { '=' };
    semver::VersionReq::parse(&format!("{op}{base}")).ok()
}

pub(crate) fn version_path(metadata: &Value) -> Result<String, Whatever> {
    let author = text(metadata, "author")?;
    let normalized: DhttpName<'static> =
        author.parse().whatever_context("invalid package author")?;
    let name = text(metadata, "name")?;
    let version = text(metadata, "version")?;
    if normalized.as_full() != author
        || name.len() > 63
        || !name.split('/').all(|segment| {
            segment
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_lowercase)
                && segment
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
        || !valid_version(version)
    {
        whatever!("invalid normalized package identity or exact version");
    }
    Ok(format!(
        "/store/v1/packages/{author}/{}/versions/{version}",
        name.to_owned()
    ))
}

pub(crate) fn signature_input(digest: &str) -> Result<Vec<u8>, std::num::ParseIntError> {
    let mut input = b"pishoo-waz-signature-v2\0".to_vec();
    for offset in (0..digest.len()).step_by(2) {
        input.push(u8::from_str_radix(&digest[offset..offset + 2], 16)?);
    }
    Ok(input)
}

#[cfg(test)]
#[path = "../tests/common/package_signing.rs"]
mod test_support;
