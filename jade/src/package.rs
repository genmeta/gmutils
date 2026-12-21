//! Standard ZIP inspection and local signature verification.
use std::path::Path;

use dhttp_identity::name::DhttpName;
pub(crate) use jade_waz::archive::WAZ_LIMIT as PACKAGE_LIMIT;
use jade_waz::signing;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use snafu::{FromString, OptionExt, ResultExt, Whatever, whatever};
use tokio::io::{AsyncRead, AsyncReadExt};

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
    inspect_build(bytes, false)
}

pub(crate) fn inspect_unsigned(bytes: &[u8]) -> crate::error::Result<Value> {
    inspect_build(bytes, true)
}

fn inspect_build(bytes: &[u8], unsigned_only: bool) -> crate::error::Result<Value> {
    use crate::error::Error;
    (|| -> Result<Value, Box<dyn std::error::Error>> {
        let files = crate::archive::waz_read(bytes)
            .map_err(|error| -> Box<dyn std::error::Error> { error })?;
        let document = crate::archive::waz_manifest(&files)
            .map_err(|error| -> Box<dyn std::error::Error> { error })?;
        crate::archive::waz_layout(&files, &document)
            .map_err(|error| -> Box<dyn std::error::Error> { error })?;
        if document.get("signature").is_some() {
            if unsigned_only {
                return Err("Deploy requires an unsigned WAZ from jade build".into());
            }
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
    signing::certificates(&signature_envelope(bytes)?)
        .map_err(|err| Whatever::without_source(err.to_string()))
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
    Ok(())
}

fn verify_signature(bytes: &[u8], author: &str) -> Result<(), Whatever> {
    let files = crate::archive::waz_read(bytes)
        .map_err(|error| Whatever::without_source(error.to_string()))?;
    let envelope = jade_waz::archive::waz_signature(&files)
        .map_err(|error| Whatever::without_source(error.to_string()))?;
    let certificates = signing::certificates(&envelope)
        .map_err(|err| Whatever::without_source(err.to_string()))?;
    check_certificates(&certificates, author)?;
    let signature = signing::signature_bytes(&envelope)
        .map_err(|err| Whatever::without_source(err.to_string()))?;
    if !signing::verify_content(
        &certificates,
        author,
        signing::Format::V2,
        &crate::archive::waz_payload(&files)
            .map_err(|err| Whatever::without_source(err.to_string()))?,
        &signature,
    )
    .map_err(|err| Whatever::without_source(err.to_string()))?
    {
        whatever!("author signature verification failed");
    }
    Ok(())
}

pub(super) use jade_waz::version::release_version as valid_version;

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

#[cfg(test)]
#[path = "../tests/common/package_signing.rs"]
mod test_support;
