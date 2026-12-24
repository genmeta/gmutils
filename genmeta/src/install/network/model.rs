//! The terminal only accepts a complete host snapshot. No arbitrary JSON
//! fields from policy files or replies can enter the network signer.
use std::{
    net::IpAddr,
    num::{NonZeroU16, NonZeroU64},
    path::Path,
};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use snafu::{OptionExt, ResultExt, Whatever, ensure_whatever};

use super::super::{valid_hash, valid_name, valid_version};

#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "lowercase")]
pub(super) enum Target {
    Domain(String),
    Ip(IpAddr),
}
impl Target {
    pub fn parse(s: &str) -> Result<Self, Whatever> {
        if let Ok(ip) = s.parse::<IpAddr>() {
            return Ok(Self::Ip(ip.to_canonical()));
        }
        let domain = jade_waz::archive::network_domain(s)
            .ok()
            .whatever_context("Expected one ordinary domain or IP address")?;
        Ok(Self::Domain(domain))
    }
}

#[derive(Clone, Copy, PartialEq, Serialize, Deserialize, Debug, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub(super) enum Action {
    Allow,
    Deny,
    Revoke,
    ReplacePolicies,
}
#[derive(Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Scope {
    Publisher,
    Build,
}
#[derive(Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Effect {
    Allow,
    Deny,
    Undecided,
}
#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Release {
    pub name: String,
    pub version: String,
    pub channel: String,
    pub package_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher_subject: Option<String>,
}

impl Release {
    fn valid(&self) -> bool {
        valid_name(&self.name)
            && valid_version(&self.version)
            && valid_hash(&json!(self.package_sha256))
            && match self.channel.as_str() {
                "development" => self.publisher_subject.is_none(),
                "store" => valid_hash(&json!(self.publisher_subject)),
                _ => false,
            }
    }
    pub fn selected(package: &Value) -> Result<Self, Whatever> {
        let channel = package["network"]["owner"]["channel"].as_str().whatever_context("No direct Owner view. Installing or deploying a package does not confer approval rights.")?;
        let release = Self {
            name: package["name"].as_str().unwrap_or_default().into(),
            version: package["version"].as_str().unwrap_or_default().into(),
            package_sha256: package["package_sha256"]
                .as_str()
                .unwrap_or_default()
                .into(),
            channel: channel.into(),
            publisher_subject: package["author_owner_hash"].as_str().map(str::to_owned),
        };
        ensure_whatever!(
            release.valid()
                && package["network"]["version"] == 1
                && package["network"]["domains"].is_array()
                && (channel == "development") == (package["development"] == true)
                && package["load_status"] != "failed",
            "Unverified release, network declaration or origin"
        );
        Ok(release)
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Material {
    pub purpose: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header_name: Option<String>,
    pub material_ref: String,
    pub revision: NonZeroU64,
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
struct Limits {
    #[serde(skip_serializing_if = "Option::is_none")]
    connect_timeout_ms: Option<NonZeroU64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    first_byte_timeout_ms: Option<NonZeroU64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    read_idle_ms: Option<NonZeroU64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    write_idle_ms: Option<NonZeroU64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_request_bytes: Option<NonZeroU64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_response_bytes: Option<NonZeroU64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_concurrent: Option<NonZeroU64>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Policy {
    pub scheme: String,
    pub port: NonZeroU16,
    address_range: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path_prefix: Option<String>,
    pub http2_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    limits: Option<Limits>,
    pub materials: Vec<Material>,
}

impl Policy {
    fn valid(&self) -> bool {
        let https = self.scheme == "https";
        (https || self.scheme == "http" && self.materials.is_empty())
            && self.materials.iter().all(|m| {
                valid_hash(&json!(m.material_ref))
                    && match m.purpose.as_str() {
                        "ca" | "mtls" => m.header_name.is_none(),
                        "header" => m
                            .header_name
                            .as_ref()
                            .is_some_and(|s| s.parse::<http::HeaderName>().is_ok()),
                        _ => false,
                    }
            })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Owner {
    name: String,
    subject: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct State {
    scope: Scope,
    binding: String,
    pub effect: Effect,
    pub policies: Vec<Policy>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Inspection {
    pub confirmation: Confirmation,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Confirmation {
    owner: Owner,
    pub release: Release,
    pub target: Target,
    pub action: Action,
    pub scope: Scope,
    affected: Vec<Release>,
    current: Vec<State>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Receipt {
    scope: Scope,
    affected: Vec<Release>,
    current: Vec<State>,
}

pub(super) fn decode<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T, Whatever> {
    // Struct decoding rejects duplicates. Check round-trip equality to also
    // reject explicit null for optional properties, including nested limits.
    let v: T = serde_json::from_slice(bytes)
        .ok()
        .whatever_context("Malformed network document")?;
    ensure_whatever!(
        serde_json::from_slice::<Value>(bytes).ok().as_ref() == Some(&json!(v)),
        "Ambiguous network document"
    );
    Ok(v)
}

pub(super) fn replacement(path: &Path, target: &Target) -> Result<Vec<Policy>, Whatever> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(65537).read_to_end(&mut bytes))
        .whatever_context("Cannot read policy document")?;
    ensure_whatever!(bytes.len() <= 65536, "Policy document too large");
    let mut policies: Vec<Policy> = decode(&bytes)?;
    for policy in &mut policies {
        // Canonicalize only whole IP literals, never a CIDR's base or prefix.
        let exact = policy
            .address_range
            .parse::<IpAddr>()
            .ok()
            .map(|ip| ip.to_canonical());
        if let Target::Ip(ip) = target {
            ensure_whatever!(
                exact == Some(*ip),
                "Direct IP policies require the exact target address"
            );
        }
        if let Some(ip) = exact {
            policy.address_range = ip.to_string();
        }
        // The host omits an all-default limits row on read-back.
        if policy
            .limits
            .as_ref()
            .is_some_and(|limits| json!(limits) == json!({}))
        {
            policy.limits = None;
        }
    }
    ensure_whatever!(
        (!matches!(target, Target::Ip(_)) || !policies.is_empty())
            && policies.iter().all(Policy::valid),
        "Invalid network policies"
    );
    Ok(policies)
}

impl Confirmation {
    fn state<'a>(&self, current: &'a [State]) -> Result<&'a State, Whatever> {
        let binding = match self.scope {
            Scope::Publisher => self
                .release
                .publisher_subject
                .as_ref()
                .whatever_context("Missing publisher")?,
            Scope::Build => &self.release.package_sha256,
        };
        let mut keys = std::collections::BTreeSet::new();
        ensure_whatever!(
            current.iter().all(|s| valid_hash(&json!(s.binding))
                && keys.insert((s.scope == Scope::Build, &s.binding))
                && s.policies.iter().all(Policy::valid)),
            "Malformed network decisions"
        );
        current
            .iter()
            .find(|s| s.scope == self.scope && &s.binding == binding)
            .whatever_context("Missing selected decision")
    }
    pub fn selected(&self) -> Result<&State, Whatever> {
        self.state(&self.current)
    }
    pub fn verify(
        &self,
        host: &str,
        subject: &str,
        release: &Release,
        target: &Target,
        action: Action,
    ) -> Result<(), Whatever> {
        ensure_whatever!(
            self.owner.name == host
                && self.owner.subject == subject
                && &self.release == release
                && &self.target == target
                && self.action == action
                && self.affected.contains(release)
                && self
                    .affected
                    .iter()
                    .all(|r| r.valid() && r.name == release.name),
            "Owner, target, action or affected releases do not match. Refresh before confirming."
        );
        self.selected()?;
        Ok(())
    }
    pub fn committed<'a>(&self, receipt: &'a Receipt) -> Result<&'a State, Whatever> {
        ensure_whatever!(
            receipt.scope == self.scope && receipt.affected == self.affected,
            "Unexpected receipt scope or affected releases"
        );
        let state = self.state(&receipt.current)?;
        let expected = match self.action {
            Action::Allow | Action::ReplacePolicies => Effect::Allow,
            Action::Deny => Effect::Deny,
            Action::Revoke => Effect::Undecided,
        };
        ensure_whatever!(state.effect == expected, "Unexpected network decision");
        Ok(state)
    }
}
