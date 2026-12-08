//! WAZ v2 TOML releases in bounded ZIP archives.
//! This stateless codec is mirrored in the independent host and registry validators.

type WazResult<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
const WAZ_LIMIT: usize = 64 * 1024 * 1024;

fn waz_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 1024
        && !path.contains(['\\', ':', '?', '#', '%'])
        && !path.chars().any(|c| c.is_control() || c.is_whitespace())
        && path.split('/').count() <= 33
        && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
        && (path == "manifest.toml"
            || path.starts_with("wasm/")
            || path.starts_with("web/")
            || path.starts_with("docs/"))
}

pub(crate) fn waz_read(bytes: &[u8]) -> WazResult<std::collections::BTreeMap<String, Vec<u8>>> {
    use std::io::Read;

    if bytes.len() > WAZ_LIMIT || !bytes.starts_with(b"PK\x03\x04") || bytes.len() < 22 {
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
    let mut files = std::collections::BTreeMap::new();
    let mut spans = std::collections::BTreeMap::new();
    let mut central_spans = std::collections::BTreeMap::new();
    let mut remaining = WAZ_LIMIT;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index)?;
        let name = std::str::from_utf8(entry.name_raw())?.to_owned();
        if !waz_path(&name)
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
            "manifest.toml" => 1024 * 1024,
            _ if name.starts_with("wasm/") => WAZ_LIMIT,
            _ => 16 * 1024 * 1024,
        }
        .min(remaining);
        let size = usize::try_from(entry.size())?;
        if size > limit {
            return Err(format!("ZIP entry exceeds its decompressed size limit: {name}").into());
        }
        let start = usize::try_from(entry.header_start())?;
        let data = usize::try_from(entry.data_start())?;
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
    waz_toml(files.get("manifest.toml").ok_or("missing manifest.toml")?)?;
    Ok(files)
}

pub(crate) fn waz_payload(
    files: &std::collections::BTreeMap<String, Vec<u8>>,
) -> WazResult<String> {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    digest.update(b"pishoo-waz-payload-v2\0");
    for (name, bytes) in files {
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

// These stateless boundary helpers are mirrored in Jade, Pishoo and the store.
fn waz_toml(bytes: &[u8]) -> WazResult<(serde_json::Value, usize)> {
    use serde_json::Value;
    let source = std::str::from_utf8(bytes)?;
    let document: Value = toml::from_str(source)?;
    if document.get("signature").is_none() {
        return Ok((document, bytes.len()));
    }
    let positions: std::collections::BTreeMap<String, toml::Spanned<Value>> =
        toml::from_str(source)?;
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

pub(crate) fn waz_manifest(
    files: &std::collections::BTreeMap<String, Vec<u8>>,
) -> WazResult<serde_json::Value> {
    let (mut manifest, _) = waz_toml(files.get("manifest.toml").ok_or("missing manifest.toml")?)?;
    let author = manifest["package"]["author"]
        .as_str()
        .ok_or("missing package author")?;
    if !author.ends_with(".dhttp.net") {
        manifest["package"]["author"] = format!("{author}.dhttp.net").into();
    }
    Ok(manifest)
}

pub(crate) fn waz_signature(
    files: &std::collections::BTreeMap<String, Vec<u8>>,
) -> WazResult<serde_json::Value> {
    let document = waz_manifest(files)?;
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

pub(crate) fn waz_backend(files: &std::collections::BTreeMap<String, Vec<u8>>) -> Option<&Vec<u8>> {
    files
        .iter()
        .find(|(name, _)| name.starts_with("wasm/"))
        .map(|(_, bytes)| bytes)
}

pub(crate) fn waz_layout(
    files: &std::collections::BTreeMap<String, Vec<u8>>,
    document: &serde_json::Value,
) -> WazResult<()> {
    let (wasm_key, web_key) = if document.get("wasm").is_some() || document.get("web").is_some() {
        ("wasm", "web")
    } else {
        ("backend", "frontend")
    };
    if document["format"] != "waz/2"
        || document.as_object().is_none_or(|fields| {
            fields.keys().any(|key| {
                !(matches!(
                    key.as_str(),
                    "format" | "package" | "dependencies" | "docs" | "signature"
                ) || key == wasm_key
                    || key == web_key)
            })
        })
    {
        return Err("unsupported WAZ manifest format or field".into());
    }
    if document["package"]["name"]
        .as_str()
        .is_some_and(|name| name.starts_with("std/"))
        && !matches!(
            document["package"]["author"].as_str(),
            Some("std.dhttp.net" | "dev.genmeta.tech.dhttp.net")
        )
    {
        return Err("std/ package names require a standard publisher".into());
    }
    let backend = format!(
        "wasm/{}.wasm",
        document["package"]["name"]
            .as_str()
            .ok_or("missing package name")?
    );
    let has_frontend = document.get(web_key).is_some();
    let has_backend = document.get(wasm_key).is_some();
    if (has_backend && document[wasm_key] != backend)
        || (has_frontend && document[web_key] != "web")
        || has_backend != files.contains_key(&backend)
        || has_frontend != files.keys().any(|name| name.starts_with("web/"))
        || (has_frontend && !files.contains_key("web/index.html"))
        || (!has_backend && !has_frontend)
        || files
            .keys()
            .any(|name| name.starts_with("wasm/") && name != &backend)
    {
        return Err("WAZ manifest runtime paths disagree with package files".into());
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
                            "external document links require HTTPS URLs without credentials".into(),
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
    Ok(())
}

pub(crate) fn waz_write(files: &std::collections::BTreeMap<String, Vec<u8>>) -> WazResult<Vec<u8>> {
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
    waz_read(&bytes)?;
    Ok(bytes)
}

#[cfg(test)]
#[path = "../tests/unit/archive.rs"]
mod tests;
