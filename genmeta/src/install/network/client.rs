//! Private, fixed-purpose signer. The only two destinations are the direct
//! local Owner's inspect and commit routes. No generic curl/forward signer.
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::Full;
use serde_json::Value;
use sha2::{Digest, Sha256};
use snafu::{OptionExt, ResultExt, Whatever, ensure_whatever, whatever};

use super::{
    super::{
        HostVersion, OwnerHash, RESOLUTION_TIMEOUT, read_body, require_json, uri, verify_remote,
    },
    enabled,
};

pub(super) struct Client<'a> {
    pub endpoint: &'a dhttp::Endpoint,
    pub owner: &'a OwnerHash,
    pub pin: &'a HostVersion,
}

#[derive(Clone, Copy)]
pub(super) enum Operation<'a> {
    Inspect,
    Commit(Option<&'a str>),
}
pub(super) enum Outcome {
    Response(Vec<u8>),
    Unknown,
}

fn sign(local: &dhttp::LocalAuthority, message: &[u8]) -> Result<Vec<u8>, Whatever> {
    use qtls::SignatureScheme::*;
    for scheme in [
        RSA_PSS_SHA512,
        ECDSA_NISTP256_SHA256,
        ECDSA_NISTP384_SHA384,
        ED25519,
    ] {
        match local.sign(scheme, message) {
            Ok(signature) => return Ok(signature),
            Err(qtls::SignError::UnsupportedScheme { .. }) => continue,
            Err(_) => break,
        }
    }
    whatever!("Unable to sign network confirmation with the direct Owner key")
}

fn refusal(status: StatusCode, bytes: &[u8]) -> Result<Outcome, Whatever> {
    let value: Value = serde_json::from_slice(bytes).unwrap_or_default();
    let code = value["error"]
        .as_str()
        .filter(|s| {
            s.len() <= 96
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b == b'_' || b.is_ascii_digit())
        })
        .unwrap_or("network_request_failed");
    let hint = match (status, code) {
        (StatusCode::CONFLICT, "network_confirmation_stale") => {
            "Release or previous decision changed. Read the package again and confirm the new facts."
        }
        (_, "network_material_invalid" | "network_material_unavailable") => {
            "Material change failed. The previous binding remains in effect."
        }
        (StatusCode::FORBIDDEN, _) => {
            "Check the direct Owner identity, signature and policy. Deployment rights do not authorize this action."
        }
        _ => "The host rejected the management request.",
    };
    whatever!("Pishoo HTTP {status} ({code}). {hint}")
}

impl Client<'_> {
    fn request(
        &self,
        operation: Operation<'_>,
        body: &Value,
    ) -> Result<Request<Full<Bytes>>, Whatever> {
        ensure_whatever!(
            enabled(self.pin),
            "No supported host for network management"
        );
        let pin = self
            .pin
            .selector()
            .and_then(|v| v.to_str().ok())
            .whatever_context("Missing exact host version")?;
        let local = self
            .endpoint
            .local_authority()
            .whatever_context("Cannot load signing credentials")?
            .whatever_context("No direct local identity")?;
        let (path, import) = match operation {
            Operation::Inspect => ("/std/sys/network/inspect", None),
            Operation::Commit(import) => ("/std/sys/network/commit", import),
        };
        let target = uri(local.name(), path)?;
        let bytes = serde_json::to_vec(body).whatever_context("Cannot encode network operation")?;
        ensure_whatever!(bytes.len() <= 65536, "Network operation exceeds 64 KiB");
        let digest = format!("sha-256=:{}:", STANDARD.encode(Sha256::digest(&bytes)));
        let mut request = Request::post(&target)
            .header("content-type", "application/json")
            .header("accept-version", pin)
            .header("content-digest", &digest);
        let mut fields = String::from(r#""@method" "@target-uri" "content-type""#);
        let mut base = format!(
            "\"@method\": POST\n\"@target-uri\": {target}\n\"content-type\": application/json"
        );
        if let Some(id) = import {
            let condition = format!("\"network-import-{id}\"");
            request = request.header("if-match", &condition);
            fields.push_str(" \"if-match\"");
            base.push_str(&format!("\n\"if-match\": {condition}"));
        }
        fields.push_str(" \"accept-version\" \"content-digest\"");
        let created = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .whatever_context("Invalid system time")?
            .as_secs();
        let mut random = [0u8; 16];
        getrandom::fill(&mut random)
            .ok()
            .whatever_context("Cannot generate request identifier")?;
        let nonce = u128::from_be_bytes(random);
        let params = format!(
            "({fields});created={created};expires={};nonce=\"{nonce:032x}\";keyid=\"{}\";tag=\"pishoo.network.v1\"",
            created + 60,
            self.owner
        );
        base.push_str(&format!("\n\"accept-version\": {pin}\n\"content-digest\": {digest}\n\"@signature-params\": {params}"));
        let signature = STANDARD.encode(sign(&local, base.as_bytes())?);
        let mut request = request
            .header("signature-input", format!("op={params}"))
            .header("signature", format!("op=:{signature}:"))
            .body(Full::new(Bytes::from(bytes)))
            .whatever_context("Invalid network request")?;
        request.extensions_mut().insert(self.owner.clone());
        Ok(request)
    }

    pub async fn send(&self, operation: Operation<'_>, body: &Value) -> Result<Outcome, Whatever> {
        let request = self.request(operation, body)?;
        // No second exchange on rejection, upload failure, or a lost receipt.
        // Await a final response even if an early refusal stopped the upload.
        let reply = tokio::time::timeout(RESOLUTION_TIMEOUT, async {
            let (upload, reply) = self.endpoint.exchange(request).await.ok()?;
            let (sent, response) = tokio::join!(upload, reply);
            let response = response.ok()?;
            let host = self.endpoint.name()?;
            verify_remote(&response, host, self.owner).ok()?;
            let status = response.status();
            if status == StatusCode::OK {
                sent.ok()?;
                self.pin.verify(response.headers()).ok()?;
                require_json(&response).ok()?;
                Some(Ok(Outcome::Response(read_body(response).await.ok()?)))
            } else if status.is_client_error() && status != StatusCode::REQUEST_TIMEOUT
                || status == StatusCode::SERVICE_UNAVAILABLE
            {
                Some(refusal(
                    status,
                    &read_body(response).await.unwrap_or_default(),
                ))
            } else {
                None
            }
        })
        .await;
        match reply {
            Ok(Some(result)) => result,
            _ => Ok(Outcome::Unknown),
        }
    }
}
