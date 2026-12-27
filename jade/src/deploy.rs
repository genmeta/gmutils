//! Send a development project and its local dependencies to a local or remote identity.
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::Duration,
};

use http::{HeaderValue, StatusCode, header};
use jade_waz::deploy::{self, BATCH_TYPE};
use serde_json::{Value, json};

use crate::{
    error::{Error, Result},
    identity, package,
};

const HOST_REQUIREMENT: &str = ">=0.9.5";

async fn identities(
    home: &genmeta_identity::home::DhttpHome,
    target: Option<String>,
    id: Option<String>,
    report: &Value,
) -> Result<(String, String)> {
    let caller = match (id, &target) {
        (Some(name), _) => name,
        (None, Some(_)) => identity::default_name(home).await.map_err(|e| {
            e.hint("Specify --id NAME or set a default with `genmeta identity default NAME`.")
        })?,
        // With no arguments, use the local development identity selected by build.
        (None, None) => report["id"]
            .as_str()
            .and_then(|s| s.split_once('/'))
            .ok_or_else(|| Error::new("E_PACKAGE_INVALID", "Missing build author"))?
            .0
            .to_owned(),
    };
    Ok((target.unwrap_or_else(|| caller.clone()), caller))
}

pub(super) enum Action {
    Deploy,
    Undeploy,
}

pub(super) async fn run(
    action: Action,
    path: PathBuf,
    target: Option<&str>,
    id: Option<&str>,
) -> Result<Value> {
    let target = target.map(identity::normalize).transpose()?;
    let id = id.map(identity::normalize).transpose()?;
    let home = identity::home()?;
    let (mut report, bytes) = match action {
        Action::Deploy => snapshot(path).await?,
        Action::Undeploy => undeploy_request(path).await?,
    };
    let (host, caller) = identities(&home, target, id, &report).await?;
    let profile = home
        .resolve_identity_profile_exactly(&caller)
        .await
        .map_err(|e| Error::new("E_IDENTITY_UNAVAILABLE", e))?;
    let endpoint = tokio::time::timeout(Duration::from_secs(30), async {
        crate::upload::init_network()
            .await
            .map_err(|e| Error::new("E_HOST_UNAVAILABLE", e))?;
        genmeta_identity::endpoint::load_with_ocsp(profile.path())
            .await
            .map_err(|e| Error::new("E_IDENTITY_UNAVAILABLE", e))
    })
    .await
    .map_err(|e| Error::new("E_HOST_UNAVAILABLE", e))??;
    if endpoint.name() != Some(&caller) {
        return Err(Error::new(
            "E_IDENTITY_MISMATCH",
            "Local deployment identity mismatch",
        ));
    }
    tokio::time::timeout(
        Duration::from_secs(180),
        send(&endpoint, &host, action, bytes, &report),
    )
    .await
    .map_err(unknown)??;
    report["host"] = host.into();
    report["identity"] = caller.into();
    Ok(report)
}

// Resolve each path relative to its declaring manifest. A pathless edge
// may also refer to a project supplied elsewhere in the same graph.
fn local_projects(
    root: &Path,
    manifest: &crate::project::Manifest,
) -> Result<BTreeMap<String, PathBuf>> {
    fn visit(
        root: &Path,
        project: &crate::project::Manifest,
        locals: &mut BTreeMap<String, (PathBuf, String)>,
        requirements: &mut Vec<(String, String)>,
    ) -> Result<()> {
        let name = &project.package.name;
        if let Some((previous, _)) = locals.get(name) {
            if previous != root {
                return Err(Error::new(
                    "E_CONFIG_INVALID",
                    format!("Multiple local projects named {name}"),
                ));
            }
            return Ok(());
        }
        if locals.len() >= deploy::MAX_PACKAGES {
            return Err(Error::new(
                "E_CONFIG_INVALID",
                format!(
                    "A deployment can contain at most {} packages",
                    deploy::MAX_PACKAGES
                ),
            ));
        }
        locals.insert(
            name.clone(),
            (root.to_owned(), project.package.version.clone()),
        );
        for dep in &project.dependencies {
            requirements.push((dep.name.clone(), dep.version.clone()));
            if let Some(path) = &dep.path {
                let (child, manifest) = crate::project::read(&root.join(path))?;
                if manifest.package.name != dep.name {
                    return Err(Error::new(
                        "E_CONFIG_INVALID",
                        format!("Local dependency {} does not match name/version", dep.name),
                    ));
                }
                visit(&child, &manifest, locals, requirements)?;
            }
        }
        Ok(())
    }
    let mut locals = BTreeMap::new();
    let mut requirements = Vec::new();
    visit(root, manifest, &mut locals, &mut requirements)?;
    for (name, requirement) in requirements {
        if let Some((_, version)) = locals.get(&name)
            && !jade_waz::version::satisfies(version, &requirement)
        {
            return Err(Error::new(
                "E_CONFIG_INVALID",
                format!("Local dependency {name} does not match version {requirement}"),
            ));
        }
    }
    Ok(locals
        .into_iter()
        .map(|(name, (path, _))| (name, path))
        .collect())
}

fn is_waz(path: &Path) -> bool {
    path.extension().is_some_and(|ext| ext == "waz") && !path.is_dir()
}

// Never rebuild or walk the dependency graph when removing a release.
async fn undeploy_request(path: PathBuf) -> Result<(Value, Vec<u8>)> {
    let (id, version) = if is_waz(&path) {
        let (metadata, _) = snapshot(path).await?;
        (metadata["id"].clone(), metadata["version"].clone())
    } else {
        let (_, manifest) = crate::project::read_manifest(&path)?;
        let package = manifest.package;
        let author = identity::select(package.author.as_deref()).await?;
        let id = format!("{author}/{}", package.name);
        if !crate::pack::valid_id(&id) || !package::valid_version(&package.version) {
            return Err(Error::new(
                "E_CONFIG_INVALID",
                "Expected a package name and exact release version",
            ));
        }
        (Value::String(id), Value::String(package.version))
    };
    let request = json!({"id":id,"version":version});
    let expected = json!({"id":id,"version":version,"removed":true,"data_retained":true});
    Ok((expected, request.to_string().into_bytes()))
}

async fn snapshot(path: PathBuf) -> Result<(Value, Vec<u8>)> {
    if !is_waz(&path) {
        let (root, manifest) = crate::project::read(&path)?;
        let mut locals = local_projects(&root, &manifest)?;
        locals.remove(&manifest.package.name);
        let author = identity::select(manifest.package.author.as_deref()).await?;
        let (mut report, root_bytes) = crate::pack::build(root, None, false, Some(&author)).await?;
        if locals.is_empty() {
            return Ok((report, root_bytes));
        }
        let mut batch = Vec::new();
        let invalid = |e| Error::new("E_ARTIFACT_INVALID", e);
        deploy::append(&mut batch, &root_bytes).map_err(invalid)?;
        drop(root_bytes);
        let mut dependencies = Vec::new();
        for (_, path) in locals {
            let (dependency, bytes) = crate::pack::build(path, None, false, Some(&author)).await?;
            deploy::append(&mut batch, &bytes).map_err(invalid)?;
            dependencies.push(dependency);
        }
        report["dependencies"] = dependencies.into();
        report["batch_sha256"] = package::digest(&batch).into();
        return Ok((report, batch));
    }
    crate::pack::reject_url(path.as_os_str()).map_err(|e| Error::new("E_CONFIG_INVALID", e))?;
    let bytes = package::read_snapshot(&path)
        .await
        .map_err(|e| Error::new("E_PACKAGE_INVALID", e))?;
    let metadata = package::inspect_unsigned(&bytes)?;
    let report = json!({
        "file":path, "id":metadata["id"], "version":metadata["version"], "size":bytes.len(),
        "package_sha256":package::digest(&bytes),
        "payload_sha256":package::payload_digest(&bytes).map_err(|e| Error::new("E_PACKAGE_INVALID", e))?
    });
    Ok((report, bytes))
}

fn unknown(error: impl std::fmt::Display) -> Error {
    Error::new(
        "E_DEPLOY_UNKNOWN",
        format!("Deployment outcome unknown ({error})"),
    )
    .hint("Check the target before retrying and reuse the original request.")
}

async fn send(
    endpoint: &dhttp::Endpoint,
    host: &str,
    action: Action,
    bytes: Vec<u8>,
    expected: &Value,
) -> Result<()> {
    let uri = format!("https://{host}/std/sys/deploy")
        .parse()
        .map_err(|e| Error::new("E_CONFIG_INVALID", e))?;
    let (mut request, mime) = match action {
        Action::Deploy if expected.get("batch_sha256").is_some() => {
            (endpoint.post(uri), BATCH_TYPE)
        }
        Action::Deploy => (endpoint.post(uri), "application/zip"),
        Action::Undeploy => (endpoint.delete(uri), "application/json"),
    };
    // Only self-deployments have a local owner to pin. A delegate's
    // owner hash must never be substituted for the target's.
    if endpoint.name() == Some(host) {
        let local = endpoint
            .local_authority()
            .map_err(|e| Error::new("E_IDENTITY_UNAVAILABLE", e))?
            .ok_or_else(|| Error::new("E_IDENTITY_UNAVAILABLE", "Missing local identity"))?;
        let ski =
            dhttp_identity::identity::extract_dhttp_subject_key_identifier(local.certificates())
                .map_err(|e| Error::new("E_IDENTITY_UNAVAILABLE", e))?;
        request = request.owner(ski.owner_hash().clone());
    }
    let (send, receive) = request
        .header(
            http::HeaderName::from_static("accept-version"),
            HeaderValue::from_static(HOST_REQUIREMENT),
        )
        .header(header::CONTENT_TYPE, HeaderValue::from_static(mime))
        .header(header::CONTENT_LENGTH, HeaderValue::from(bytes.len()))
        .header(header::ACCEPT, HeaderValue::from_static("application/json"))
        .body(http_body_util::Full::new(bytes::Bytes::from(bytes)))
        .await
        .map_err(unknown)?;
    // Keep an early ACL or version rejection even if the peer stops reading the upload.
    tokio::pin!(send, receive);
    let (sent, response) = tokio::select! {
        result = &mut send => (Some(result), receive.await),
        response = &mut receive => (None, response),
    };
    let response = response.map_err(unknown)?;
    if response
        .extensions()
        .get::<dhttp::RemoteAuthority>()
        .is_none_or(|peer| peer.name() != host)
    {
        return Err(unknown("unexpected deployment server identity"));
    }
    let response = crate::upload::read_bounded_response(response, 64 * 1024, "application/json")
        .await
        .map_err(unknown)?;
    confirm(&response, expected)?;
    match sent {
        Some(result) => result,
        None => send.await,
    }
    .map_err(unknown)
}

fn confirm(response: &http::Response<Vec<u8>>, expected: &Value) -> Result<()> {
    let status = response.status();
    if matches!(
        status,
        StatusCode::GATEWAY_TIMEOUT | StatusCode::BAD_GATEWAY
    ) {
        return Err(unknown(format!(
            "HTTP {status} {}",
            String::from_utf8_lossy(response.body())
        )));
    }
    if status.is_client_error() || status.is_server_error() || status == StatusCode::ACCEPTED {
        let detail = String::from_utf8_lossy(response.body());
        let code = if status == StatusCode::ACCEPTED {
            "E_DEPLOY_PENDING"
        } else {
            "E_DEPLOY_REJECTED"
        };
        let body = serde_json::from_slice::<Value>(response.body())
            .unwrap_or_else(|_| Value::String(detail.to_string()));
        let mut error = Error::new(code, format!("HTTP {status} {detail}"));
        if status == StatusCode::CONFLICT
            && body["error"] == "package_version_conflict"
            && expected.get("package_sha256").is_some()
        {
            error = error.hint("Check the versions installed on the target. A development build needs a different package.version from every store release. Rebuild after changing jade.toml.");
        }
        return Err(error.context(json!({"status":status.as_u16(), "response":body})));
    }
    if status != StatusCode::OK {
        return Err(unknown(format!("unexpected HTTP {status}")));
    }
    let mut servers = response.headers().get_all(header::SERVER).iter();
    if !servers
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("pishoo/"))
        .is_some_and(|v| jade_waz::version::satisfies(v, HOST_REQUIREMENT))
        || servers.next().is_some()
    {
        return Err(unknown("missing or incompatible Pishoo version"));
    }
    let receipt: Value = serde_json::from_slice(response.body()).map_err(unknown)?;
    if expected.get("removed").is_some() {
        if receipt != *expected {
            return Err(unknown("undeploy receipt mismatch"));
        }
        return Ok(());
    }
    for field in ["id", "version", "package_sha256"] {
        if receipt[field].as_str().is_none() || receipt[field] != expected[field] {
            return Err(unknown(format!("deployment receipt mismatch for {field}")));
        }
    }
    if receipt.get("batch_sha256") != expected.get("batch_sha256") {
        return Err(unknown("deployment batch receipt mismatch"));
    }
    Ok(())
}

#[cfg(test)]
#[path = "../tests/unit/deploy.rs"]
mod tests;
