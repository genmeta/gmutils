use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::Deserialize;
use serde_json::{Value, json};
use snafu::{OptionExt, Whatever, ensure_whatever};

use super::{
    super::{
        HostVersion, OwnerHash, host_exchange, host_package_path, qualified, valid_name,
        valid_target, valid_version, validate_installed,
    },
    model::Target,
};

pub(super) async fn versions(
    endpoint: &dhttp::Endpoint,
    owner: &OwnerHash,
    pin: &HostVersion,
    name: &str,
) -> Result<Vec<Value>, Whatever> {
    ensure_whatever!(
        valid_name(name) && pin.selector().is_some(),
        "A full local package name and a versioned host are required"
    );
    let mut catalog = host_exchange(
        endpoint,
        owner,
        pin,
        http::Method::GET,
        &format!("{}?versions=all", host_package_path(name)),
        Vec::new(),
        "application/json",
    )
    .await?;
    let Some(Value::Array(rows)) = catalog.get_mut("versions").map(Value::take) else {
        snafu::whatever!("Missing package versions")
    };
    let host = endpoint.name().whatever_context("Missing host")?;
    let mut versions = BTreeSet::new();
    for row in &rows {
        validate_installed(row, Some(name), host)?;
        ensure_whatever!(
            row["name"] == name
                && row["id"] == catalog["id"]
                && versions.insert(row["version"].as_str().unwrap()),
            "Ambiguous installed release"
        );
    }
    ensure_whatever!(
        catalog["default_version"]
            .as_str()
            .is_some_and(|v| versions.contains(v)),
        "Unconfirmed default release"
    );
    Ok(rows)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct View {
    channel: String,
    decisions: Vec<Decision>,
    recent_denials: Vec<Denial>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    target: Target,
    scope: String,
    effect: String,
    restricted: bool,
    managed: Managed,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Managed {
    private_ca: bool,
    client_certificate: bool,
    managed_headers: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Denial {
    domain: String,
    first_seen: u64,
    last_seen: u64,
    count: u64,
}

pub(crate) fn summary(package: &Value) -> Result<String, Whatever> {
    let network = &package["network"];
    match network["version"].as_u64() {
        Some(0) => return Ok("Legacy DHttp addressing".into()),
        Some(1) => (),
        _ => return Ok("Network facts unavailable".into()),
    }
    let domains: Vec<String> = serde_json::from_value(network["domains"].clone())
        .ok()
        .whatever_context("Missing verified domains")?;
    let mut lines = vec![format!("Declared domains {}", json!(domains))];
    if let Some(owner) = network.get("owner") {
        let view: View = serde_json::from_value(owner.clone())
            .ok()
            .whatever_context("Invalid direct Owner view")?;
        lines.push(format!("Channel {}", json!(view.channel)));
        for d in view.decisions {
            let credentials = d.managed;
            let effect = match d.effect.as_str() {
                "allow" => "allowed",
                "deny" => "denied",
                "undecided" => "not authorized",
                _ => snafu::whatever!("Unrecognized decision"),
            };
            let scope = match d.scope.as_str() {
                "publisher" => "publisher",
                "build" => "this build",
                _ => snafu::whatever!("Unrecognized decision scope"),
            };
            lines.push(format!(
                "{} {effect} ({scope}). Restricted {}, private CA {}, mTLS {}, managed headers {}",
                json!(d.target),
                d.restricted,
                credentials.private_ca,
                credentials.client_certificate,
                credentials.managed_headers
            ));
        }
        for d in view.recent_denials {
            let source = if domains.contains(&d.domain) {
                "declared"
            } else {
                "dynamic"
            };
            lines.push(format!("Recent denial for {source} {}, count {}, first {}, last {} (Unix seconds). The request has ended.",json!(d.domain),d.count,d.first_seen,d.last_seen));
        }
    } else {
        lines.push("No direct Owner view. Approval status unknown.".into());
    }
    Ok(lines.join("\n  "))
}

pub(super) fn render(row: &Value) -> Result<String, Whatever> {
    let mut lines = vec![format!("Installed {} {}", row["id"], row["version"])];
    if let Some(hash) = row.get("package_sha256") {
        lines.push(format!("Archive SHA-256 {hash}"));
    }
    if let Some(publisher) = row.get("author_owner_hash") {
        lines.push(format!("Verified publisher subject {publisher}"));
    }
    lines.push(summary(row)?);
    Ok(lines.join("\n  "))
}

pub(crate) enum Lookup<'a> {
    Show(&'a str, Option<&'a str>),
    Installed(&'a Value),
}

impl Lookup<'_> {
    // An old short-author spelling can also be a hierarchical package name.
    // The verified installation receipt resolves that ambiguity exactly once.
    pub(super) fn root(&self) -> Result<(&str, Option<&str>, Option<&str>), Whatever> {
        match self {
            Self::Show(name, version) => Ok((name, *version, None)),
            Self::Installed(receipt) => {
                let (author, name) = receipt["id"]
                    .as_str()
                    .filter(|s| qualified(s) && valid_target(s))
                    .and_then(|s| s.split_once('/'))
                    .whatever_context("Missing installed package identity")?;
                let version = receipt["version"]
                    .as_str()
                    .filter(|s| valid_version(s))
                    .whatever_context("Missing installed release")?;
                Ok((name, Some(version), Some(author)))
            }
        }
    }

    // Store installation resolves the highest matching store release. General
    // inspection still shows all retained matches, including development.
    fn matching<'a>(
        &self,
        rows: &'a [Value],
        name: &str,
        author: Option<&str>,
        requirement: Option<&str>,
    ) -> Result<Vec<&'a Value>, Whatever> {
        let id = author.map(|a| format!("{a}/{name}"));
        let matches = rows.iter().filter(|row| {
            id.as_ref().is_none_or(|id| row["id"] == *id)
                && requirement.is_none_or(|req| {
                    jade_waz::version::satisfies(row["version"].as_str().unwrap(), req)
                })
        });
        let selected: Vec<_> = match self {
            Self::Show(..) => matches.collect(),
            Self::Installed(_) => matches
                .filter(|row| row.get("development").is_none_or(|v| v == false))
                .max_by_key(|row| jade_waz::version::release(row["version"].as_str().unwrap()))
                .into_iter()
                .collect(),
        };
        ensure_whatever!(
            !selected.is_empty(),
            "No matching installed release of {name}"
        );
        Ok(selected)
    }
}

pub(crate) async fn review(
    endpoint: &dhttp::Endpoint,
    owner: &OwnerHash,
    pin: &HostVersion,
    lookup: Lookup<'_>,
) -> Result<(), Whatever> {
    let (name, version, author) = lookup.root()?;
    let mut pending = VecDeque::from([(
        name.to_owned(),
        version.map(|v| format!("={v}")),
        author.map(str::to_owned),
    )]);
    let mut visited = BTreeSet::new();
    let mut catalogs = BTreeMap::new();
    while let Some((name, requirement, author)) = pending.pop_front() {
        if !catalogs.contains_key(&name) {
            catalogs.insert(name.clone(), versions(endpoint, owner, pin, &name).await?);
        }
        let rows = &catalogs[&name];
        for row in lookup.matching(rows, &name, author.as_deref(), requirement.as_deref())? {
            let v = row["version"].as_str().unwrap();
            if !visited.insert((name.clone(), v.to_owned())) {
                continue;
            }
            eprintln!("{}", render(row)?);
            for dep in row["dependencies"]
                .as_array()
                .whatever_context("Missing dependency facts")?
            {
                let child = dep["name"]
                    .as_str()
                    .filter(|s| valid_name(s))
                    .whatever_context("Invalid dependency name")?;
                let req = dep["version"]
                    .as_str()
                    .whatever_context("Missing dependency version")?;
                eprintln!("  Dependency {child} requires {}", json!(req));
                pending.push_back((
                    child.to_owned(),
                    Some(req.to_owned()),
                    dep["author"].as_str().map(str::to_owned),
                ));
            }
        }
    }
    eprintln!(
        "Installation does not grant network access. Approval affects new requests only. TLS and upstream authorization are separate. An upstream 401, 403 or 413 is a service refusal."
    );
    Ok(())
}

#[cfg(test)]
#[path = "../../../tests/unit/network/catalog.rs"]
mod tests;
