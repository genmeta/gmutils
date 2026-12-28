//! Human rendering is separate from the canonical machine result.
use std::{borrow::Cow, io::Write, path::Path, process::ExitCode};

pub(super) use genmeta_identity::display_identity as identity;
use serde_json::{Value, json};

use crate::error::{Error, Result};

pub(super) fn publisher(name: &str) -> Cow<'_, str> {
    identity(name)
}
pub(super) fn package_id(id: &str) -> Cow<'_, str> {
    match id.split_once('/') {
        Some((author, name)) => Cow::Owned(format!("{}/{name}", publisher(author))),
        None => Cow::Borrowed(id),
    }
}

#[cfg(test)]
#[path = "../tests/unit/display.rs"]
mod tests;

fn path(value: &Value) -> String {
    let path = Path::new(value.as_str().unwrap_or_default());
    std::env::current_dir()
        .ok()
        .and_then(|cwd| path.strip_prefix(cwd).ok())
        .unwrap_or(path)
        .display()
        .to_string()
}

fn argument(text: &str) -> String {
    if !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-~".contains(c))
    {
        return text.to_owned();
    }
    #[cfg(windows)]
    {
        format!("'{}'", text.replace('\'', "''"))
    }
    #[cfg(not(windows))]
    {
        format!("'{}'", text.replace('\'', "'\"'\"'"))
    }
}

pub(super) fn output(mut value: Value) -> Value {
    match &mut value {
        Value::Array(items) => {
            for item in items {
                *item = output(item.take());
            }
        }
        Value::Object(fields) => {
            for (key, field) in fields {
                match field {
                    Value::String(text)
                        if matches!(
                            key.as_str(),
                            "id" | "author"
                                | "identity"
                                | "host"
                                | "api"
                                | "app"
                                | "url"
                                | "message"
                                | "hint"
                                | "expected_author"
                                | "actual_author"
                        ) =>
                    {
                        *text = identity(text).into_owned();
                    }
                    Value::Array(_) | Value::Object(_) => *field = output(field.take()),
                    _ => {}
                }
            }
        }
        _ => {}
    }
    value
}

pub(super) fn success(command: &str, machine: bool, verbose: bool, result: Value) -> Result<()> {
    let mut stdout = std::io::stdout().lock();
    if machine {
        let envelope =
            json!({"schema_version":1,"command":command,"status":"ok","result":output(result)});
        writeln!(stdout, "{envelope}")?;
    } else if command == "undeploy" {
        writeln!(
            stdout,
            "Undeployed {} v{} from {} as {}. Data and dependencies retained.",
            package_id(result["id"].as_str().unwrap_or_default()),
            result["version"].as_str().unwrap_or_default(),
            identity(result["host"].as_str().unwrap_or_default()),
            identity(result["identity"].as_str().unwrap_or_default())
        )?;
    } else if command == "deploy" {
        writeln!(
            stdout,
            "Deployed {} v{} to {} as {}",
            package_id(result["id"].as_str().unwrap_or_default()),
            result["version"].as_str().unwrap_or_default(),
            identity(result["host"].as_str().unwrap_or_default()),
            identity(result["identity"].as_str().unwrap_or_default())
        )?;
        if let Some(deps) = result["dependencies"].as_array() {
            writeln!(stdout, "Local dependencies: {}", deps.len())?;
        }
        writeln!(stdout, "File:           {}", path(&result["file"]))?;
        writeln!(
            stdout,
            "Package SHA256: {}",
            result["package_sha256"].as_str().unwrap_or_default()
        )?;
    } else if command == "create" {
        let project = path(&result["path"]);
        writeln!(
            stdout,
            "Created {} at {}",
            result["name"].as_str().unwrap_or_default(),
            project
        )?;
        writeln!(stdout, "Deploy: jade deploy --path {}", argument(&project))?;
        writeln!(stdout, "Build: jade build {}", argument(&project))?;
    } else if command == "publish" && !verbose {
        let outcome = if result["outcome"] == "already-published" {
            "Unchanged"
        } else {
            "Published"
        };
        writeln!(
            stdout,
            "{outcome:>12} {} v{}{}",
            package_id(result["id"].as_str().unwrap_or_default()),
            result["version"].as_str().unwrap_or_default(),
            if result["outcome"] == "already-published" {
                " (already published)"
            } else {
                ""
            }
        )?;
    } else {
        writeln!(
            stdout,
            "Package:        {}",
            package_id(result["id"].as_str().unwrap_or_default())
        )?;
        writeln!(
            stdout,
            "Version:        {}",
            result["version"].as_str().unwrap_or_default()
        )?;
        if command == "build" {
            if result["addressing"]["mode"] == "legacy" {
                writeln!(
                    stdout,
                    "Addressing:     Bare hostnames resolve as DHttp identities. Ordinary HTTP/HTTPS is disabled."
                )?;
            }
            if result["addressing"]["mode"] == "explicit" {
                let domains = &result["addressing"]["domains"];
                if domains.as_array().is_some_and(Vec::is_empty) {
                    writeln!(
                        stdout,
                        "Addressing:     No ordinary HTTP/HTTPS destinations declared."
                    )?;
                } else {
                    writeln!(
                        stdout,
                        "Addressing:     Allowed HTTP/HTTPS destinations: {domains}"
                    )?;
                }
                writeln!(
                    stdout,
                    "                Use ~ or a full DHttp name for DHttp requests."
                )?;
            }
            let file = path(&result["file"]);
            writeln!(stdout, "File:           {file}")?;
            writeln!(stdout, "Size:           {} bytes", result["size"])?;
            writeln!(
                stdout,
                "Package SHA256: {}",
                result["package_sha256"].as_str().unwrap_or_default()
            )?;
            writeln!(
                stdout,
                "Payload SHA256: {}",
                result["payload_sha256"].as_str().unwrap_or_default()
            )?;
            writeln!(stdout, "\nPublish: jade publish {}", argument(&file))?;
        } else {
            writeln!(
                stdout,
                "Result:         {}",
                result["outcome"].as_str().unwrap_or_default()
            )?;
            writeln!(
                stdout,
                "Package SHA256: {}",
                result["package_sha256"].as_str().unwrap_or_default()
            )?;
            writeln!(
                stdout,
                "Payload SHA256: {}",
                result["payload_sha256"].as_str().unwrap_or_default()
            )?;
        }
    }
    Ok(())
}

pub(super) fn failure(command: Option<&str>, machine: bool, error: &Error) -> ExitCode {
    if machine {
        let mut envelope = json!({"schema_version":1,"command":command,"status":"error","error":output(error.json())});
        if matches!(error.code, "E_PUBLISH_OUTCOME_UNKNOWN" | "E_DEPLOY_UNKNOWN") {
            envelope["result"] = json!({"outcome":"unknown"});
        }
        let _ = writeln!(std::io::stdout().lock(), "{envelope}");
    }
    eprintln!("error[{}]: {}", error.code, identity(&error.message));
    if let Some(hint) = &error.hint {
        eprintln!("hint: {}", identity(hint));
    }
    ExitCode::from(error.exit_code())
}
