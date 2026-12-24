//! Approval is a separate, interactive operation on the direct Owner's host.
use std::{
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
};

use serde_json::{Value, json};
use snafu::{OptionExt, ResultExt, Whatever, ensure_whatever, whatever};

use super::{
    DhttpHome, HomeScope, HostVersion, identity, init_network, local_owner, package_list,
    valid_name, valid_version,
};

mod catalog;
mod client;
mod material;
mod model;
pub(crate) use catalog::{Lookup, review, summary};
use client::{Client, Operation, Outcome};
use model::{Action, Confirmation, Inspection, Policy, Receipt, Release, Scope, Target};

#[cfg(test)]
#[path = "../../tests/unit/network.rs"]
mod tests;

pub(crate) fn enabled(pin: &HostVersion) -> bool {
    // HostVersion only pins an authenticated, unambiguous stable Server
    // identity. The selector remains exact throughout inspection and commit.
    pin.release()
        .is_some_and(|version| jade_waz::version::satisfies(version, ">=0.9.5"))
}

#[derive(Debug, Clone, clap::Args)]
#[command(
    after_help = "Changes require Pishoo 0.9.5 or later and a direct Owner at a trusted terminal. Check the exact release and target before confirming."
)]
pub(crate) struct Options {
    /// Local identity running Pishoo
    #[arg(long, global = true)]
    id: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Clone, clap::Args)]
struct Selection {
    /// Full local package name, including any std/ prefix
    name: String,
    /// Exact installed version
    #[arg(long)]
    version: String,
    /// One ordinary domain or exact IP address
    #[arg(long)]
    target: String,
}

#[derive(Debug, Clone, clap::Subcommand)]
enum Command {
    /// Show installed releases, dependencies and redacted network facts
    Show {
        name: String,
        #[arg(long)]
        version: Option<String>,
    },
    /// Read back the current scope and decisions for one operation
    Inspect {
        #[command(flatten)]
        release: Selection,
        #[arg(long, value_enum)]
        action: Action,
    },
    /// Allow this domain for new requests
    Allow(Selection),
    /// Deny this domain
    Deny(Selection),
    /// Revoke the selected domain or IP permission
    Revoke(Selection),
    /// Replace all policies with a JSON array. Omit a reference to unbind it
    #[command(after_help = r#"Example policy file
[{"scheme":"https","port":443,"address_range":"public","http2_only":false,"materials":[]}]
Use [] to restore the default for an allowed domain. For IPs specify an exact address. Retain existing material references only by copying the full entries from inspect. Never put keys or tokens in this file."#)]
    ReplacePolicies {
        #[command(flatten)]
        release: Selection,
        #[arg(long)]
        policies: PathBuf,
    },
    /// Import or rotate a protected material on the local host (Unix)
    Import {
        #[command(flatten)]
        release: Selection,
        /// Zero-based index in the selected existing HTTPS policies
        #[arg(long)]
        policy: usize,
        #[arg(long,value_parser=["ca","mtls","header"])]
        purpose: String,
        /// Required only for a managed header
        #[arg(long)]
        header_name: Option<String>,
        /// Private input file (0600 or 0400). Never enter the material on the command line
        #[arg(long)]
        file: PathBuf,
    },
}

impl Command {
    fn operation(&self) -> Option<(&Selection, Action)> {
        Some(match self {
            Self::Show { .. } => return None,
            Self::Inspect { release, action } => (release, *action),
            Self::Allow(r) => (r, Action::Allow),
            Self::Deny(r) => (r, Action::Deny),
            Self::Revoke(r) => (r, Action::Revoke),
            Self::ReplacePolicies { release, .. } | Self::Import { release, .. } => {
                (release, Action::ReplacePolicies)
            }
        })
    }
}

const DEFAULT: &str = "Only this exact domain over public HTTPS on port 443, all ordinary methods and paths, without host credentials.";

fn confirm(verb: &str) -> Result<(), Whatever> {
    ensure_whatever!(
        io::stdin().is_terminal() && io::stderr().is_terminal(),
        "Use an interactive Owner terminal. Redirected input and output cannot confirm."
    );
    let mut challenge = [0u8; 4];
    getrandom::fill(&mut challenge)
        .ok()
        .whatever_context("Cannot prepare confirmation")?;
    let prompt = format!("{verb} {:08x}", u32::from_be_bytes(challenge));
    eprint!("Type {prompt} to proceed, or press Enter to cancel. ");
    io::stderr()
        .flush()
        .whatever_context("Cannot display confirmation")?;
    let mut text = String::new();
    io::stdin()
        .read_line(&mut text)
        .whatever_context("Cannot read confirmation")?;
    ensure_whatever!(text.trim_end() == prompt, "Cancelled");
    Ok(())
}

struct Plan<'a> {
    body: Value,
    import: Option<(&'a Path, Value)>,
}
fn plan<'a>(command: &'a Command, c: &Confirmation) -> Result<Plan<'a>, Whatever> {
    let mut body = json!({"confirmation":c});
    let mut import = None;
    let selected = c.selected()?;
    if c.scope == Scope::Publisher {
        if matches!(c.action, Action::Deny | Action::Revoke) {
            eprintln!(
                "Removes supplemental grants for this domain, including development builds. A publisher denial applies to all of this publisher's store releases."
            );
        } else {
            eprintln!("Applies to this publisher's store releases that declare this domain.");
        }
    } else {
        eprintln!("Applies only to this exact build.");
        if c.release.channel == "store" && matches!(c.target, Target::Domain(_)) {
            eprintln!("A publisher denial for this domain still takes precedence.");
        }
    }
    match command {
        Command::ReplacePolicies { policies, .. } => {
            let proposed = model::replacement(policies, matches!(c.target, Target::Ip(_)))?;
            if proposed.is_empty() {
                eprintln!("Removing all restrictions restores the wider default. {DEFAULT}");
            } else {
                eprintln!(
                    "These policies replace the entire existing scope. Unmatched requests are denied."
                )
            }
            eprintln!(
                "Dropping a material reference removes its binding. Revoke access if authentication must remain mandatory."
            );
            body["policies"] = json!(proposed);
        }
        Command::Import {
            policy,
            purpose,
            header_name,
            file,
            ..
        } => {
            ensure_whatever!(
                selected
                    .policies
                    .get(*policy)
                    .is_some_and(|p| p.scheme == "https"),
                "Select an existing HTTPS policy"
            );
            ensure_whatever!(
                (purpose == "header") == header_name.is_some(),
                "Only header imports require --header-name"
            );
            let mut meta = json!({"policy":policy,"purpose":purpose});
            if let Some(name) = header_name {
                let name = name
                    .parse::<http::HeaderName>()
                    .whatever_context("Invalid managed header name")?;
                meta["header_name"] = name.as_str().into();
            }
            eprintln!("Import or rotate at {meta}. The material stays on this host.");
            body["policies"] = json!(selected.policies);
            import = Some((file.as_path(), meta));
        }
        Command::Allow(_) if selected.policies.is_empty() => eprintln!("{DEFAULT}"),
        Command::Allow(_) => eprintln!("Existing restrictions remain in force."),
        Command::Revoke(_) | Command::Deny(_) => {
            eprintln!("Active requests under revoked grants will be cancelled.")
        }
        _ => (),
    }
    if let Some(proposed) = body.get("policies") {
        show("Proposed policies", proposed)?
    }
    Ok(Plan { body, import })
}

fn show(label: &str, value: &Value) -> Result<(), Whatever> {
    // Encode control characters from the host and policy file for the TTY.
    let text =
        serde_json::to_string_pretty(value).whatever_context("Cannot display confirmation")?;
    // Escape non-ASCII (including bidi controls) without escaping the
    // structural whitespace of the formatted JSON.
    let text = text
        .chars()
        .map(|ch| {
            if ch.is_ascii() && !ch.is_ascii_control() || ch == '\n' {
                ch.to_string()
            } else {
                ch.escape_unicode().to_string()
            }
        })
        .collect::<String>();
    eprintln!("{label}\n{text}");
    Ok(())
}

struct Query<'a> {
    release: &'a Release,
    target: Target,
    action: Action,
}
impl Query<'_> {
    async fn inspect(
        &self,
        client: &Client<'_>,
        ask: &impl Fn(&str) -> Result<(), Whatever>,
    ) -> Result<Confirmation, Whatever> {
        let request = json!({"name":self.release.name,"version":self.release.version,"package_sha256":self.release.package_sha256,"target":self.target,"action":self.action});
        let host = client
            .endpoint
            .name()
            .whatever_context("Missing direct Owner identity")?;
        eprintln!(
            "Host {host} ({}) using Pishoo {}",
            client.owner,
            client.pin.release().unwrap_or_default()
        );
        show("Selected release", &json!(self.release))?;
        show("Read current network decisions for", &request)?;
        ask("read")?;
        let Outcome::Response(bytes) = client.send(Operation::Inspect, &request).await? else {
            whatever!("No verified response to network inspection")
        };
        let Inspection { confirmation: c } = model::decode(&bytes)?;
        c.verify(
            host,
            client.owner.as_str(),
            self.release,
            &self.target,
            self.action,
        )?;
        show(
            "Verified scope, affected releases and current decisions",
            &json!(c),
        )?;
        Ok(c)
    }
}

pub(crate) async fn run(options: Options) -> Result<(), Whatever> {
    let command = options.command;
    let (name, version) = match &command {
        Command::Show { name, version } => (name, version.as_deref()),
        _ => {
            let (r, _) = command.operation().unwrap();
            (&r.name, Some(r.version.as_str()))
        }
    };
    ensure_whatever!(
        valid_name(name) && version.is_none_or(valid_version),
        "Expected a local package name and an exact release version"
    );
    let home = DhttpHome::load(HomeScope::User).whatever_context("Cannot load identity home")?;
    let profile = identity(&home, options.id).await?;
    init_network().await?;
    let endpoint = genmeta_identity::endpoint::load_with_ocsp(profile.path())
        .await
        .whatever_context("Cannot load selected identity credentials")?;
    let owner = local_owner(&endpoint)?;
    let (_, pin) = package_list(&endpoint, &owner).await?;
    if matches!(command, Command::Show { .. }) {
        if !enabled(&pin) {
            eprintln!("Network approval is unavailable for this CLI and host.");
        }
        return review(&endpoint, &owner, &pin, Lookup::Show(name, version)).await;
    }
    let client = Client {
        endpoint: &endpoint,
        owner: &owner,
        pin: &pin,
    };
    manage(&client, profile.path(), &command, confirm).await
}

async fn manage(
    client: &Client<'_>,
    profile: &Path,
    command: &Command,
    ask: impl Fn(&str) -> Result<(), Whatever>,
) -> Result<(), Whatever> {
    ensure_whatever!(
        enabled(client.pin),
        "Network management unavailable for this CLI and host. No operation was signed."
    );
    let (release, action) = command
        .operation()
        .whatever_context("Expected a network operation")?;
    let target = Target::parse(&release.target)?;
    ensure_whatever!(
        !matches!(target, Target::Ip(_))
            || matches!(action, Action::Revoke | Action::ReplacePolicies),
        "IP addresses require explicit policies or revocation"
    );
    let rows = catalog::versions(client.endpoint, client.owner, client.pin, &release.name).await?;
    let row = rows
        .iter()
        .find(|row| row["version"] == release.version)
        .whatever_context("Exact release is not installed")?;
    let release = Release::selected(row)?;
    let query = Query {
        release: &release,
        target,
        action,
    };
    let c = query.inspect(client, &ask).await?;
    if matches!(command, Command::Inspect { .. }) {
        return Ok(());
    }
    let plan = plan(command, &c)?;
    ask("commit")?;
    let pending = plan
        .import
        .as_ref()
        .map(|(file, meta)| material::stage(profile, file, meta))
        .transpose()
        .whatever_context("Cannot prepare local material. Check file ownership and permissions.")?;
    let outcome = client
        .send(
            Operation::Commit(pending.as_ref().map(|p| p.id.as_str())),
            &plan.body,
        )
        .await?;
    drop(pending);
    if let Outcome::Response(bytes) = outcome
        && let Ok(receipt) = model::decode::<Receipt>(&bytes)
        && let Ok(state) = c.committed(&receipt)
        && policies_match(&plan, state.policies.as_slice())
    {
        show("Network change confirmed", &json!(receipt))?;
        eprintln!(
            "Approval applies only to new requests. No request was replayed. TLS and upstream authorization are separate."
        );
        return Ok(());
    }
    eprintln!(
        "Network change outcome unknown. No write will be retried. Verify the same release and target by reading back its current decisions."
    );
    query
        .inspect(client, &ask)
        .await
        .whatever_context("Network change outcome unknown. Read-back unavailable.")?;
    whatever!("Read-back shows current state only. The original write receipt is unknown.")
}

fn policies_match(plan: &Plan<'_>, after: &[Policy]) -> bool {
    let Some(proposed) = plan.body.get("policies") else {
        return true;
    };
    let Ok(proposed) = serde_json::from_value::<Vec<Policy>>(proposed.clone()) else {
        return false;
    };
    if proposed.len() != after.len() {
        return false;
    }
    for (i, (mut before, now)) in proposed.into_iter().zip(after).enumerate() {
        let import = plan
            .import
            .as_ref()
            .map(|(_, m)| m)
            .filter(|m| m["policy"] == i);
        let mut actual = now.clone();
        let old = std::mem::take(&mut before.materials);
        let new = std::mem::take(&mut actual.materials);
        if before != actual {
            return false;
        }
        let mut found = false;
        for m in &new {
            let previous = old
                .iter()
                .find(|p| p.purpose == m.purpose && p.header_name == m.header_name);
            if import.is_some_and(|info| {
                info["purpose"] == m.purpose && info["header_name"] == json!(m.header_name)
            }) {
                if found
                    || previous.map_or(Some(1), |p| p.revision.get().checked_add(1))
                        != Some(m.revision.get())
                    || previous.is_some_and(|p| p.material_ref == m.material_ref)
                {
                    return false;
                }
                found = true;
            } else if !previous.is_some_and(|p| {
                p == m
                    || p.revision.get().checked_add(1) == Some(m.revision.get())
                        && p.material_ref != m.material_ref
            }) {
                return false;
            }
        }
        if found != import.is_some()
            || !old.iter().all(|p| {
                new.iter()
                    .any(|m| p.purpose == m.purpose && p.header_name == m.header_name)
            })
        {
            return false;
        }
    }
    true
}
