//! WAZ content signatures. Only the original bytes determine the payload.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustls_pki_types::CertificateDer;
use serde_json::{Value, json};

use crate::archive::{Files, WazResult, waz_payload, waz_toml, write_v2};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Format {
    V1,
    V2,
}

impl Format {
    pub fn of(files: &Files) -> WazResult<Self> {
        match (
            files.contains_key("manifest.json"),
            files.contains_key("manifest.toml"),
        ) {
            (true, false) => Ok(Self::V1),
            (false, true) => Ok(Self::V2),
            _ => Err("expected exactly one WAZ manifest".into()),
        }
    }

    /// Convert a validated signed dependency to its install-time selector.
    /// V1 only permits concrete triples. V2 keeps the original Cargo syntax.
    pub fn dependency_selector(self, raw: &str) -> std::borrow::Cow<'_, str> {
        match self {
            Self::V1 => format!("={raw}").into(),
            Self::V2 => raw.into(),
        }
    }

    pub fn signature_input(self, digest: &str) -> WazResult<Vec<u8>> {
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid WAZ payload SHA-256".into());
        }
        let mut input = match self {
            Self::V1 => b"pishoo-waz-signature-v1\0",
            Self::V2 => b"pishoo-waz-signature-v2\0",
        }
        .to_vec();
        for i in (0..digest.len()).step_by(2) {
            input.push(u8::from_str_radix(&digest[i..i + 2], 16)?);
        }
        Ok(input)
    }
}

pub fn certificates(envelope: &Value) -> WazResult<Vec<CertificateDer<'static>>> {
    envelope["certificates"]
        .as_array()
        .filter(|chain| !chain.is_empty())
        .ok_or("missing signer certificates")?
        .iter()
        .map(|item| {
            let der = STANDARD.decode(item.as_str().ok_or("invalid signer certificate")?)?;
            if der.is_empty() {
                return Err("empty signer certificate".into());
            }
            Ok(CertificateDer::from(der))
        })
        .collect()
}

/// Decode the normalized envelope returned by archive::waz_signature for either format.
pub fn signature_bytes(envelope: &Value) -> WazResult<Vec<u8>> {
    if envelope.as_object().is_none_or(|o| o.len() != 3)
        || envelope["version"].as_u64() != Some(1)
        || envelope["certificates"]
            .as_array()
            .is_none_or(Vec::is_empty)
    {
        return Err("unsupported signature envelope".into());
    }
    let encoded = envelope["signature"]
        .as_str()
        .ok_or("missing publisher signature")?;

    let signature = STANDARD
        .decode(encoded)
        .map_err(|_| "invalid signature encoding")?;
    if signature.is_empty() || signature.len() > 8192 {
        return Err("invalid signature size".into());
    }
    Ok(signature)
}

/// Verify the content binding only. The supplied chain must be authenticated separately.
pub fn verify_content(
    chain: &[CertificateDer<'_>],
    publisher: &str,
    format: Format,
    digest: &str,
    signature: &[u8],
) -> WazResult<bool> {
    let leaf = chain.first().ok_or("missing signer certificate")?;
    let (remaining, cert) = x509_parser::parse_x509_certificate(leaf.as_ref())
        .map_err(|_| "invalid signer certificate")?;
    if !remaining.is_empty() {
        return Err("trailing signer certificate data".into());
    }
    dhttp_identity::identity::extract_dhttp_subject_key_identifier(chain)
        .map_err(|_| "invalid signer owner_hash")?;
    if cert.subject_alternative_name().map_err(|_| "invalid signer names")?
        .is_none_or(|names| !names.value.general_names.iter().any(|name|
            matches!(name, x509_parser::extensions::GeneralName::DNSName(name) if *name == publisher))) {
        return Err("signer certificate and publisher disagree".into());
    }
    let input = format.signature_input(digest)?;
    dhttp_identity::identity::verify_signature(cert.public_key().raw.into(), &input, signature)
        .map_err(|_| "unsupported publisher signing key".into())
}

/// Sign an unsigned v2 snapshot once. The private key never enters the codec.
pub fn sign_v2(
    mut files: Files,
    certificates: &[CertificateDer<'_>],
    sign: impl FnOnce(&[u8]) -> WazResult<Vec<u8>>,
) -> WazResult<Vec<u8>> {
    if Format::of(&files)? != Format::V2 {
        return Err("expected WAZ v2".into());
    }
    let manifest = &files["manifest.toml"];
    if waz_toml(manifest)?.0.get("signature").is_some() {
        return Err("package is already signed".into());
    }
    if !manifest.ends_with(b"\n") {
        return Err("unsigned manifest must end with a newline".into());
    }
    let digest = waz_payload(&files)?;
    let signature = sign(&Format::V2.signature_input(&digest)?)?;
    if signature.is_empty() || signature.len() > 8192 || certificates.is_empty() {
        return Err("invalid publisher signature".into());
    }
    let table = json!({"signature":{
        "version":1,
        "certificates":certificates.iter().map(|cert|STANDARD.encode(cert.as_ref())).collect::<Vec<_>>(),
        "value":STANDARD.encode(signature),
    }});
    files
        .get_mut("manifest.toml")
        .ok_or("missing manifest.toml")?
        .extend_from_slice(toml::to_string_pretty(&table)?.as_bytes());
    if waz_payload(&files)? != digest {
        return Err("final package content differs from signed payload".into());
    }
    write_v2(&files)
}
