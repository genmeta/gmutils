//! ZIP bounds, original manifest bytes, signature boundaries and runtime layout.
use std::collections::BTreeMap;

use serde_json::Value;

pub type Files = BTreeMap<String, Vec<u8>>;
pub type WazResult<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
pub const WAZ_LIMIT: usize = 64 * 1024 * 1024;

fn waz_is_zip(bytes: &[u8]) -> bool {
    bytes.starts_with(b"PK\x03\x04")
}

fn waz_path(path: &str, v2_only: bool) -> bool {
    !path.is_empty()
        && path.len() <= 1024
        && !path.contains(['\\', ':', '?', '#', '%'])
        && !path.chars().any(|c| c.is_control() || c.is_whitespace())
        && path.split('/').count() <= 33
        && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
        && ((!v2_only
            && (matches!(
                path,
                "manifest.json" | "signature.json" | "backend.wasm" | "README.md" | "CHANGELOG.md"
            ) || path.starts_with("public/")))
            || path == "manifest.toml"
            || path.starts_with("wasm/")
            || path.starts_with("web/")
            || path.starts_with("docs/"))
}

/// Read either published format. The manifest selects the protocol exactly once.
pub fn waz_read(bytes: &[u8]) -> WazResult<Files> {
    read_zip(bytes, false)
}

/// Jade only creates and publishes v2 packages.
pub fn read_v2(bytes: &[u8]) -> WazResult<Files> {
    read_zip(bytes, true)
}

fn read_zip(bytes: &[u8], v2_only: bool) -> WazResult<Files> {
    use std::io::Read;

    if bytes.len() > WAZ_LIMIT || !waz_is_zip(bytes) || bytes.len() < 22 {
        return Err("expected a bounded standard ZIP package".into());
    }
    // This profile uses ordinary single-disk ZIP, without ZIP64, comments,
    // self-extracting prefixes or trailing data. Every byte belongs to the archive.
    let end = bytes.len() - 22;
    let eocd = &bytes[end..];
    let u16_at = |offset: usize| u16::from_le_bytes(eocd[offset..offset + 2].try_into().unwrap());
    let u32_at =
        |offset: usize| u32::from_le_bytes(eocd[offset..offset + 4].try_into().unwrap()) as usize;
    let count = u16_at(10) as usize;
    let directory_size = u32_at(12);
    let directory_start = u32_at(16);
    if eocd[..4] != *b"PK\x05\x06"
        || u16_at(4) != 0
        || u16_at(6) != 0
        || u16_at(20) != 0
        || u16_at(8) as usize != count
        || count == 0
        || count > 4096
        || directory_start.checked_add(directory_size) != Some(end)
    {
        return Err("invalid ZIP end record or entry budget".into());
    }
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes))?;
    if archive.len() != count || archive.offset() != 0 {
        return Err("ZIP central directory disagrees with archive".into());
    }
    let mut files = BTreeMap::new();
    let mut spans = BTreeMap::new();
    let mut central_spans = BTreeMap::new();
    let mut remaining = WAZ_LIMIT;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index)?;
        let name = std::str::from_utf8(entry.name_raw())?.to_owned();
        if !waz_path(&name, v2_only)
            || entry.is_dir()
            || entry.encrypted()
            || !matches!(
                entry.compression(),
                zip::CompressionMethod::Stored | zip::CompressionMethod::Deflated
            )
            || entry
                .unix_mode()
                .is_some_and(|mode| !matches!(mode & 0o170000, 0 | 0o100000))
            || files.contains_key(&name)
        {
            return Err(format!("invalid, duplicate or unsupported ZIP entry: {name}").into());
        }
        let limit = match name.as_str() {
            "manifest.json" | "manifest.toml" => 1024 * 1024,
            "signature.json" => 64 * 1024,
            "backend.wasm" => WAZ_LIMIT,
            _ if name.starts_with("wasm/") => WAZ_LIMIT,
            _ => 16 * 1024 * 1024,
        }
        .min(remaining);
        let size = usize::try_from(entry.size())?;
        if size > limit {
            return Err(format!("ZIP entry exceeds its decompressed size limit: {name}").into());
        }
        let start = usize::try_from(entry.header_start())?;
        let data = usize::try_from(entry.data_start().ok_or("missing ZIP data offset")?)?;
        let stop = data
            .checked_add(usize::try_from(entry.compressed_size())?)
            .ok_or("ZIP span overflow")?;
        let header = bytes
            .get(start..start.checked_add(30).ok_or("ZIP header overflow")?)
            .ok_or("truncated ZIP local header")?;
        let name_length = u16::from_le_bytes(header[26..28].try_into().unwrap()) as usize;
        let extra_length = u16::from_le_bytes(header[28..30].try_into().unwrap()) as usize;
        let flags = u16::from_le_bytes(header[6..8].try_into().unwrap());
        let central_start = usize::try_from(entry.central_header_start())?;
        let central = bytes
            .get(
                central_start
                    ..central_start
                        .checked_add(46)
                        .ok_or("ZIP directory overflow")?,
            )
            .ok_or("truncated ZIP central header")?;
        let central_length = 46
            + u16::from_le_bytes(central[28..30].try_into().unwrap()) as usize
            + u16::from_le_bytes(central[30..32].try_into().unwrap()) as usize
            + u16::from_le_bytes(central[32..34].try_into().unwrap()) as usize;
        let central_end = central_start
            .checked_add(central_length)
            .ok_or("ZIP directory span overflow")?;
        if central[..4] != *b"PK\x01\x02"
            || central_start < directory_start
            || central_end > end
            || u16::from_le_bytes(central[8..10].try_into().unwrap()) != flags
            || central_spans.insert(central_start, central_end).is_some()
        {
            return Err("invalid ZIP central header".into());
        }
        if header[..4] != *b"PK\x03\x04"
            || flags & !0x0806 != 0 // UTF-8 and Deflate level hints only; no encryption/descriptors.
            || bytes.get(start + 30..start + 30 + name_length) != Some(name.as_bytes())
            || start + 30 + name_length + extra_length != data
            || u16::from_le_bytes(header[8..10].try_into().unwrap()) != if entry.compression() == zip::CompressionMethod::Stored { 0 } else { 8 }
            || u32::from_le_bytes(header[14..18].try_into().unwrap()) != entry.crc32()
            || u32::from_le_bytes(header[18..22].try_into().unwrap()) as u64 != entry.compressed_size()
            || u32::from_le_bytes(header[22..26].try_into().unwrap()) as u64 != entry.size()
            || stop > directory_start || spans.insert(start, stop).is_some()
        {
            return Err("ZIP local header disagrees with the central directory".into());
        }
        let mut content = Vec::new();
        entry
            .by_ref()
            .take(size as u64 + 1)
            .read_to_end(&mut content)?;
        if content.len() != size {
            return Err("ZIP decompressed size disagrees with header".into());
        }
        remaining -= content.len();
        files.insert(name, content);
    }
    let mut cursor = 0;
    for (start, stop) in spans {
        if start != cursor {
            return Err("overlapping or unindexed ZIP data".into());
        }
        cursor = stop;
    }
    if cursor != directory_start {
        return Err("unindexed ZIP data before directory".into());
    }
    for (start, stop) in central_spans {
        if start != cursor {
            return Err("overlapping or unindexed ZIP directory".into());
        }
        cursor = stop;
    }
    if cursor != end {
        return Err("unindexed ZIP directory data".into());
    }
    for name in files.keys() {
        let mut ancestor = name.as_str();
        while let Some((parent, _)) = ancestor.rsplit_once('/') {
            if files.contains_key(parent) {
                return Err("ZIP file conflicts with a directory".into());
            }
            ancestor = parent;
        }
    }
    if files.contains_key("manifest.json") == files.contains_key("manifest.toml") {
        return Err("ZIP package requires exactly one manifest.json or manifest.toml".into());
    }
    if let Some(manifest) = files.get("manifest.toml") {
        waz_toml(manifest)?;
    }
    Ok(files)
}

pub fn waz_payload(files: &Files) -> WazResult<String> {
    use sha2::{Digest, Sha256};
    let modern = files.contains_key("manifest.toml");
    let mut digest = Sha256::new();
    digest.update(if modern {
        b"pishoo-waz-payload-v2\0"
    } else {
        b"pishoo-waz-payload-v1\0"
    });
    for (name, bytes) in files
        .iter()
        .filter(|(name, _)| modern || name.as_str() != "signature.json")
    {
        let content = if name == "manifest.toml" {
            &bytes[..waz_toml(bytes)?.1]
        } else {
            bytes.as_slice()
        };
        digest.update((name.len() as u32).to_le_bytes());
        digest.update(name.as_bytes());
        digest.update((content.len() as u64).to_le_bytes());
        digest.update(Sha256::digest(content));
    }
    Ok(format!("{:x}", digest.finalize()))
}

/// Preserve the signed byte boundary. Re-serializing the TOML changes the payload.
pub fn waz_toml(bytes: &[u8]) -> WazResult<(serde_json::Value, usize)> {
    let source = std::str::from_utf8(bytes)?;
    let document: Value = toml::from_str(source)?;
    if document.get("signature").is_none() {
        return Ok((document, bytes.len()));
    }
    let positions: BTreeMap<String, toml::Spanned<Value>> = toml::from_str(source)?;
    let span = positions
        .get("signature")
        .ok_or("missing signature table")?
        .span();
    let boundary = span.start;
    let after_header = &source[span.end..];
    if source.get(span) != Some("[signature]")
        || (boundary != 0 && bytes[boundary - 1] != b'\n')
        || !(after_header.is_empty()
            || after_header.starts_with('\n')
            || after_header.starts_with("\r\n"))
    {
        return Err("signature must use a final [signature] table on its own line".into());
    }
    if bytes.len() - boundary > 64 * 1024 {
        return Err("publisher signature exceeds 64 KiB".into());
    }
    let unsigned: Value = toml::from_str(&source[..boundary])?;
    let suffix: Value = toml::from_str(&source[boundary..])?;
    let mut expected = document.clone();
    expected
        .as_object_mut()
        .ok_or("manifest must be a table")?
        .remove("signature");
    if unsigned != expected
        || suffix.as_object().is_none_or(|fields| fields.len() != 1)
        || suffix["signature"] != document["signature"]
    {
        return Err("signature must be last and contain only its own fields".into());
    }
    Ok((document, boundary))
}

pub fn waz_manifest(files: &Files) -> WazResult<serde_json::Value> {
    if let Some(bytes) = files.get("manifest.toml") {
        let (mut manifest, _) = waz_toml(bytes)?;
        let author = manifest["package"]["author"]
            .as_str()
            .ok_or("missing package author")?;
        if !author.ends_with(".dhttp.net") {
            manifest["package"]["author"] = format!("{author}.dhttp.net").into();
        }
        Ok(manifest)
    } else {
        Ok(serde_json::from_slice(
            files
                .get("manifest.json")
                .ok_or("missing package manifest")?,
        )?)
    }
}

pub fn waz_signature(files: &Files) -> WazResult<serde_json::Value> {
    if files.contains_key("manifest.toml") {
        let mut signature = signature_v2(files)?;
        let fields = signature
            .as_object_mut()
            .ok_or("missing publisher signature")?;
        let value = fields.remove("value").ok_or("missing signature value")?;
        fields.insert("signature".into(), value);
        Ok(signature)
    } else {
        Ok(serde_json::from_slice(
            files
                .get("signature.json")
                .ok_or("missing publisher signature")?,
        )?)
    }
}

pub fn waz_backend(files: &Files) -> Option<&Vec<u8>> {
    files.get("backend.wasm").or_else(|| {
        files
            .iter()
            .find(|(name, _)| name.starts_with("wasm/"))
            .map(|(_, bytes)| bytes)
    })
}

/// A missing declaration retains the legacy DHttp interpretation, even on new hosts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Network {
    Legacy,
    V1 { domains: Vec<String> },
}

/// Exact, ordinary DNS names only. Never parse a URL or decode escapes here.
/// Host parsing also detects shortened, integer, octal and hexadecimal IPv4.
pub fn network_domain(raw: &str) -> WazResult<String> {
    if raw.contains(['%', '~']) || raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("invalid network domain".into());
    }
    let url::Host::Domain(mut name) =
        url::Host::parse(raw).map_err(|_| "invalid network domain")?
    else {
        return Err("network domains cannot be IP addresses".into());
    };
    // Remove one root dot after IDNA has mapped alternate separators.
    if name.ends_with('.') {
        name.pop();
    }
    if name.len() > 253
        || name.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err("invalid network domain".into());
    }
    if name == "dhttp.net" || name.ends_with(".dhttp.net") {
        return Err("reserved DHttp domain".into());
    }
    Ok(name)
}

/// Canonical key for a single declared HTTP origin. Bare DNS names retain
/// their original HTTPS:443 meaning. Do not accept URL parser shortcuts
/// such as credentials, paths, escaped hosts or alternate IPv4 spellings.
pub fn network_target(raw: &str) -> WazResult<String> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let Some((scheme, authority)) = raw.split_once("://") else {
        return network_domain(raw);
    };
    let (scheme, default) = match scheme.to_ascii_lowercase().as_str() {
        "http" => ("http", 80),
        "https" => ("https", 443),
        _ => return Err("invalid network scheme".into()),
    };
    if authority.is_empty() || authority.contains(['/', '?', '#', '%', '@', '\\']) {
        return Err("expected a network origin without credentials, path or query".into());
    }
    let (host, suffix, literal) = if let Some(raw) = authority.strip_prefix('[') {
        let (addr, suffix) = raw.split_once(']').ok_or("invalid IPv6 literal")?;
        let host = match addr.parse::<Ipv6Addr>()?.to_canonical() {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
        };
        (host, suffix, true)
    } else {
        let (host, suffix) = authority.split_at(authority.find(':').unwrap_or(authority.len()));
        match host.parse::<Ipv4Addr>() {
            Ok(v4) => (v4.to_string(), suffix, true),
            Err(_) => (network_domain(host)?, suffix, false),
        }
    };
    let port = if suffix.is_empty() {
        default
    } else {
        suffix
            .strip_prefix(':')
            .filter(|s| s.bytes().all(|c| c.is_ascii_digit()))
            .and_then(|s| s.parse::<u16>().ok())
            .filter(|&port| port != 0)
            .ok_or("invalid network port")?
    };
    Ok(if port != default {
        format!("{scheme}://{host}:{port}")
    } else if !literal && scheme == "https" {
        host
    } else {
        format!("{scheme}://{host}")
    })
}

/// Opt-in reader. The caller supplies the first stable host with full network
/// support, never a value taken from the archive or the currently running host.
/// Reading does not authorize publication, installation or access to a target.
pub fn read_manifest_with_network(
    files: &Files,
    first_supported: &semver::Version,
) -> WazResult<(Value, Network)> {
    let document = waz_manifest(files)?;
    check_layout(files, &document, true)?;
    check_manifest(&document)?;
    let Some(block) = document.get("network") else {
        return Ok((document, Network::Legacy));
    };
    if waz_backend(files).is_none() {
        return Err("network requires a Lib".into());
    }
    let fields = block.as_object().ok_or("network must be a table")?;
    if fields
        .keys()
        .any(|k| !matches!(k.as_str(), "version" | "domains"))
    {
        return Err("unknown network field".into());
    }
    if block["version"].as_u64() != Some(1) {
        return Err("missing or unsupported network version".into());
    }
    let entries = block["domains"]
        .as_array()
        .ok_or("network.domains must be an array")?;
    if entries.len() > 100 {
        return Err("network.domains allows at most 100 entries".into());
    }
    let requirement = document["package"]["pishoo-version"]
        .as_str()
        .ok_or("network requires package.pishoo-version")?;
    if !crate::version::excludes_older_hosts(requirement, first_supported) {
        return Err(
            "network requires a supported host range without prerelease comparators".into(),
        );
    }
    let domains = entries
        .iter()
        .map(|item| network_target(item.as_str().ok_or("network targets must be strings")?))
        .collect::<WazResult<Vec<_>>>()?;
    let mut seen = std::collections::HashSet::new();
    if domains.iter().any(|domain| !seen.insert(domain)) {
        return Err("duplicate network domain".into());
    }
    Ok((document, Network::V1 { domains }))
}

pub fn waz_layout(files: &Files, document: &serde_json::Value) -> WazResult<()> {
    // Existing callers cannot retain the mode and must continue to reject it.
    check_layout(files, document, false)
}

fn check_layout(files: &Files, document: &Value, network: bool) -> WazResult<()> {
    let modern = files.contains_key("manifest.toml");
    let format = if modern { "waz/2" } else { "waz/1" };
    let (wasm_key, web_key) =
        if modern && (document.get("wasm").is_some() || document.get("web").is_some()) {
            ("wasm", "web")
        } else {
            ("backend", "frontend")
        };
    if document["format"] != format
        || document.as_object().is_none_or(|fields| {
            fields.keys().any(|key| {
                !(matches!(key.as_str(), "format" | "package" | "dependencies")
                    || key == wasm_key
                    || key == web_key
                    || modern && matches!(key.as_str(), "docs" | "signature")
                    || modern && network && key == "network")
            })
        })
    {
        return Err("unsupported WAZ manifest format or field".into());
    }
    if modern
        && document["package"]["name"]
            .as_str()
            .is_some_and(|name| name.starts_with("std/"))
        && !matches!(
            document["package"]["author"].as_str(),
            Some("std.dhttp.net" | "dev.genmeta.tech.dhttp.net")
        )
    {
        return Err("std/ package names require a standard publisher".into());
    }
    let backend = if modern {
        format!(
            "wasm/{}.wasm",
            document["package"]["name"]
                .as_str()
                .ok_or("missing package name")?
        )
    } else {
        "backend.wasm".to_owned()
    };
    let frontend = if modern { "web" } else { "public" };
    let prefix = format!("{frontend}/");
    let has_frontend = document.get(web_key).is_some();
    let has_backend = document.get(wasm_key).is_some();
    if (has_backend && document[wasm_key] != backend)
        || (has_frontend && document[web_key] != frontend)
        || has_backend != files.contains_key(&backend)
        || has_frontend != files.keys().any(|name| name.starts_with(&prefix))
        || (has_frontend && !files.contains_key(&format!("{prefix}index.html")))
        || (!has_backend && !has_frontend)
        || files
            .keys()
            .any(|name| name.starts_with("wasm/") && name != &backend)
    {
        return Err("WAZ manifest runtime paths disagree with package files".into());
    }
    if modern {
        if files.keys().any(|name| {
            matches!(
                name.as_str(),
                "manifest.json" | "signature.json" | "backend.wasm" | "README.md" | "CHANGELOG.md"
            ) || name.starts_with("public/")
        }) {
            return Err("WAZ v2 contains legacy package entries".into());
        }
        if let Some(docs) = document.get("docs") {
            let fields = docs.as_object().ok_or("docs must be a table")?;
            for (key, value) in fields {
                let path = value.as_str().ok_or("document locations must be strings")?;
                match key.as_str() {
                    "manual" if path == "docs/manual.md" && files.contains_key(path) => {}
                    "readme" | "changelog" => {
                        let url = url::Url::parse(path)?;
                        if url.scheme() != "https"
                            || url.host_str().is_none()
                            || !url.username().is_empty()
                            || url.password().is_some()
                            || path.chars().any(char::is_whitespace)
                        {
                            return Err(
                                "external document links require HTTPS URLs without credentials"
                                    .into(),
                            );
                        }
                    }
                    _ => return Err("unknown document field or missing docs/manual.md".into()),
                }
            }
        }
        for (name, bytes) in files.iter().filter(|(name, _)| name.starts_with("docs/")) {
            if !name.ends_with(".md") {
                return Err("package manuals must be Markdown files".into());
            }
            std::str::from_utf8(bytes)?;
        }
    } else if files.keys().any(|name| {
        name == "manifest.toml"
            || name.starts_with("wasm/")
            || name.starts_with("web/")
            || name.starts_with("docs/")
    }) {
        return Err("WAZ v1 contains unsupported package entries".into());
    }
    Ok(())
}

pub fn signature_v2(files: &Files) -> WazResult<serde_json::Value> {
    let (document, _) = waz_toml(files.get("manifest.toml").ok_or("missing manifest.toml")?)?;
    let signature = &document["signature"];
    let fields = signature.as_object().ok_or("missing publisher signature")?;
    if fields.len() != 3
        || !["version", "certificates", "value"]
            .iter()
            .all(|key| fields.contains_key(*key))
    {
        return Err("unsupported signature envelope".into());
    }
    Ok(signature.clone())
}

pub fn waz_write(files: &Files) -> WazResult<Vec<u8>> {
    write_zip(files, false)
}

pub fn write_v2(files: &Files) -> WazResult<Vec<u8>> {
    write_zip(files, true)
}

fn write_zip(files: &Files, v2_only: bool) -> WazResult<Vec<u8>> {
    use std::io::Write;
    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .compression_level(Some(6))
        .last_modified_time(zip::DateTime::default())
        .unix_permissions(0o644);
    for (name, bytes) in files {
        writer.start_file(name, options)?;
        writer.write_all(bytes)?;
    }
    let bytes = writer.finish()?.into_inner();
    read_zip(&bytes, v2_only)?;
    Ok(bytes)
}

/// Validate the fields needed for a lossless projection before publication policy is applied.
/// A v1 dependency always carries a concrete version, even in historical projections.
pub fn validate_fields(document: &Value) -> WazResult<()> {
    let modern = document["format"] == "waz/2";
    let package = document["package"]
        .as_object()
        .ok_or("missing WAZ package table")?;
    if package.keys().any(|key| {
        !(matches!(
            key.as_str(),
            "author"
                | "name"
                | "version"
                | "title"
                | "description"
                | "license"
                | "release-notes"
                | "repository"
        ) || modern && key == "pishoo-version")
    }) {
        return Err("unknown WAZ package field".into());
    }
    for field in [
        "author",
        "name",
        "version",
        "title",
        "description",
        "license",
        "release-notes",
    ] {
        if package
            .get(field)
            .and_then(Value::as_str)
            .is_none_or(|s| s.trim().is_empty())
        {
            return Err(format!("missing WAZ package {field}").into());
        }
    }
    let dependencies = document["dependencies"]
        .as_array()
        .filter(|deps| deps.len() <= 100)
        .ok_or("dependencies requires an explicit array with at most 100 packages")?;
    for dependency in dependencies {
        let fields = dependency.as_object().ok_or("invalid WAZ dependency")?;
        if fields.len() != 2 + usize::from(fields.contains_key("author"))
            || !fields.contains_key("name")
            || !fields.contains_key("version")
        {
            return Err(
                "WAZ dependency requires name and version (legacy author is optional)".into(),
            );
        }
        if !modern
            && dependency["version"]
                .as_str()
                .is_none_or(|v| !crate::version::release_version(v))
        {
            return Err("legacy WAZ dependencies require exact versions".into());
        }
    }
    Ok(())
}

/// Validate release and dependency requirements in the original manifest.
pub fn validate_manifest(document: &Value) -> WazResult<()> {
    if document.get("network").is_some() {
        return Err("network requires a network-aware reader".into());
    }
    check_manifest(document)
}

fn check_manifest(document: &Value) -> WazResult<()> {
    use crate::version::{Requirement, host_requirement, release_version};
    validate_fields(document)?;
    let package = &document["package"];
    if package["version"]
        .as_str()
        .is_none_or(|v| !release_version(v))
    {
        return Err("version must be MAJOR.MINOR.PATCH".into());
    }
    if let Some(raw) = package.get("pishoo-version")
        && raw.as_str().and_then(host_requirement).is_none()
    {
        return Err("invalid pishoo-version requirement".into());
    }
    let mut names = std::collections::HashSet::new();
    for dependency in document["dependencies"]
        .as_array()
        .ok_or("missing dependencies")?
    {
        let name = dependency["name"]
            .as_str()
            .ok_or("missing dependency name")?;
        if dependency
            .get("author")
            .is_some_and(|a| a.as_str().is_none_or(|s| s.trim().is_empty()))
            || name.is_empty()
            || package["name"] == name
            || !names.insert(name)
            || dependency["version"]
                .as_str()
                .and_then(Requirement::dependency)
                .is_none()
        {
            return Err("invalid, duplicate or self package dependency".into());
        }
    }
    Ok(())
}

pub fn validate_repository(repository: &Value) -> WazResult<()> {
    let raw = repository
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or("repository must be a nonempty HTTPS URL")?;
    let url = url::Url::parse(raw).map_err(|_| "invalid repository URL")?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !raw
            .get(..8)
            .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
        || raw[8..]
            .split(['/', '?', '#'])
            .next()
            .is_none_or(str::is_empty)
        || !url.username().is_empty()
        || url.password().is_some()
        || raw[8..]
            .split(['/', '?', '#'])
            .next()
            .is_some_and(|s| s.contains('@'))
        || raw.chars().any(char::is_whitespace)
    {
        return Err("repository must be an HTTPS URL with a host and without credentials".into());
    }
    Ok(())
}
