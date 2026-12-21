//! Resolve a release from the pinned store; the running Pishoo owns installation.
use std::{collections::BTreeSet, future::Future, time::Duration};

use dhttp_identity::certificate::OwnerHash;
use genmeta_identity::{
    home::{DhttpHome, HomeScope, IdentityProfile},
    management::HostVersion,
};
use http::{Response, StatusCode, Uri, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use snafu::{OptionExt, ResultExt, Whatever, ensure_whatever, whatever};

use crate::display;

const STORE: &str = match option_env!("PISHOO_REGISTRY_NAME") {
    Some(value) => value,
    None => "store.dhttp.net",
};
const STORE_OWNER: &str = match option_env!("PISHOO_REGISTRY_OWNER_HASH") {
    Some(value) => value,
    None => "ffc3e50e1dfb7baca1cc07a7cbfcf8cb34a9bf5a9c25024fcf9a9786bb230746",
};
const JSON_LIMIT: usize = 2 * 1024 * 1024;
const RESOLUTION_BYTES: usize = 20 * 1024 * 1024;
const CANDIDATE_LIMIT: u64 = 10_000;
const PAGE_SIZE: u64 = 100;
const RESOLUTION_TIMEOUT: Duration = Duration::from_secs(120);
const INSTALL_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const UNKNOWN: &str = "Installation outcome is unknown; the server may still be installing. Check the catalog and server logs before explicitly retrying. The request will not be retried automatically.";
const PARTIAL: &str = "Dependencies already installed successfully are retained; installation is not a transaction across packages.";
const SERVICE: &str = "Start or enable the correct Pishoo service for the selected identity, and check the installation route and access permissions.";

fn valid_name(name: &str) -> bool {
    !matches!(name, "list" | "install")
        && name.len() <= 63
        && name.split('/').all(|segment| {
            segment
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_lowercase)
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn qualified(target: &str) -> bool {
    target
        .split_once('/')
        .is_some_and(|(author, _)| author.contains('.') || author.ends_with('~'))
}

fn package_name(target: &str) -> &str {
    if qualified(target) {
        target.split_once('/').unwrap().1
    } else {
        target
    }
}

fn store_id(id: &str) -> String {
    let (author, name) = id.split_once('/').unwrap();
    format!("{author}/{name}")
}

fn valid_target(target: &str) -> bool {
    if qualified(target) {
        let (author, name) = target.split_once('/').unwrap();
        genmeta_identity::home::normalize_name(author).as_deref() == Some(author)
            && valid_name(name)
    } else {
        valid_name(target)
    }
}

fn normalize_target(target: &str) -> String {
    if (qualified(target) || !valid_name(target))
        && let Some((author, name)) = target.split_once('/')
        && let Some(author) = genmeta_identity::home::normalize_name(author)
    {
        return format!("{author}/{name}");
    }
    target.to_owned()
}

fn valid_version(version: &str) -> bool {
    let parts: Vec<_> = version.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|part| {
            !part.is_empty()
                && (part.len() == 1 || !part.starts_with('0'))
                && part.bytes().all(|b| b.is_ascii_digit())
                && part.parse::<u64>().is_ok()
        })
}

fn valid_hash(value: &Value) -> bool {
    value.as_str().is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn validate_input(target: &str, version: Option<&str>) -> Result<(), Whatever> {
    ensure_whatever!(
        valid_target(target),
        "TARGET must be a valid short name or canonical author/name; local paths, .waz files, URLs, and name@version are not supported"
    );
    ensure_whatever!(
        version.is_none_or(valid_version),
        "Version must be MAJOR.MINOR.PATCH without leading zeros"
    );
    Ok(())
}

fn validate_release(
    value: &Value,
    expected: Option<&str>,
    version: Option<&str>,
) -> Result<(), Whatever> {
    let id = value["id"].as_str().unwrap_or("");
    let author = value["author"].as_str().unwrap_or("");
    let name = value["name"].as_str().unwrap_or("");
    let release = value["version"].as_str().unwrap_or("");
    let collection = "packages";
    ensure_whatever!(
        value.get("kind").is_none()
            && id.contains('/')
            && valid_target(id)
            && id == format!("{author}/{name}")
            && expected.is_none_or(|expected| id == expected)
            && valid_version(release)
            && version.is_none_or(|version| release == version),
        "Store package identity or version does not match; the store may not support the current package protocol"
    );
    ensure_whatever!(
        value["status"] == "published",
        "Store release has been withdrawn or is not published: {} {release}",
        display::package_id(id)
    );
    ensure_whatever!(
        value["size"]
            .as_u64()
            .is_some_and(|s| s > 0 && s <= 64 * 1024 * 1024)
            && valid_hash(&value["package_sha256"])
            && valid_hash(&value["author_owner_hash"])
            && value["download_path"]
                == format!(
                    "/store/v1/{collection}/{}/versions/{release}/package.waz",
                    store_id(id)
                ),
        "Invalid store package size, digest, author owner hash, or download path"
    );
    Ok(())
}

fn validate_detail(value: &Value) -> Result<(), Whatever> {
    ensure_whatever!(
        ["kind", "openapi", "host", "entry", "has_lib", "has_app"]
            .iter()
            .all(|key| value.get(*key).is_none()),
        "Store details must contain package metadata only"
    );
    // No fallback to the old OpenAPI package metadata contract.
    ensure_whatever!(
        ["title", "description", "changelog"]
            .iter()
            .all(|key| value[*key]
                .as_str()
                .is_some_and(|text| !text.trim().is_empty()))
            && value["dependencies"]
                .as_array()
                .is_some_and(|items| items.len() <= 100),
        "Store details do not support the current manifest metadata protocol"
    );
    Ok(())
}

async fn resolve<F, Fut>(
    target: &str,
    version: Option<&str>,
    host_version: Option<&str>,
    mut get: F,
) -> Result<Value, Whatever>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<Vec<u8>, Whatever>>,
{
    validate_input(target, version)?;
    let collection = "packages";
    let host_query = host_version.map(|release| format!("pishoo_version={release}"));
    let mut remaining = RESOLUTION_BYTES;
    let id = if qualified(target) {
        target.to_owned()
    } else {
        let mut matches = BTreeSet::new();
        let mut seen = BTreeSet::new();
        let mut expected_total = None;
        let mut page = 1;
        loop {
            let bytes = get(format!(
                "/store/v1/{collection}?q={}&page={page}&page_size={PAGE_SIZE}{}",
                target.replace('/', "%2F"),
                host_query
                    .as_deref()
                    .map(|q| format!("&{q}"))
                    .unwrap_or_default()
            ))
            .await
            .whatever_context("Store resolution incomplete: catalog page request failed")?;
            let value = decode_resolution(&bytes, &mut remaining)?;
            let total = value["total"].as_u64();
            ensure_whatever!(
                value["page"].as_u64() == Some(page)
                    && value["page_size"].as_u64() == Some(PAGE_SIZE)
                    && total.is_some(),
                "Store resolution incomplete: invalid pagination"
            );
            let total = total.unwrap();
            ensure_whatever!(
                total <= CANDIDATE_LIMIT,
                "Store resolution incomplete: candidate budget exceeded"
            );
            ensure_whatever!(
                expected_total.is_none_or(|previous| previous == total),
                "Store resolution incomplete: catalog total changed during the query"
            );
            expected_total = Some(total);
            let Some(items) = value[collection].as_array() else {
                whatever!("Store resolution incomplete: missing catalog entries");
            };
            let offset = (page - 1) * PAGE_SIZE;
            ensure_whatever!(
                offset <= total && items.len() as u64 == (total - offset).min(PAGE_SIZE),
                "Store resolution incomplete: inconsistent page length"
            );
            for item in items {
                validate_release(item, None, None)
                    .whatever_context("Store resolution incomplete: invalid catalog entry")?;
                let id = item["id"].as_str().unwrap();
                // The real catalog returns one latest release per full ID. An overlap
                // means a moving catalog may have skipped unseen entries.
                ensure_whatever!(
                    seen.insert(id.to_owned()),
                    "Store resolution incomplete: overlapping catalog entries indicate inconsistent pagination"
                );
                if item["name"] == target {
                    matches.insert(id.to_owned());
                }
            }
            if offset + items.len() as u64 == total {
                break;
            }
            page += 1;
        }
        if matches.is_empty()
            && !target.starts_with("std/")
            && let Some((author, name)) = target.split_once('/')
            && let Some(author) = genmeta_identity::home::normalize_name(author)
        {
            matches.insert(format!("{author}/{name}"));
        }
        ensure_whatever!(
            !matches.is_empty(),
            "No published package named {target} was found in the store"
        );
        ensure_whatever!(
            matches.len() == 1,
            "Ambiguous package name; specify one of these full IDs: {}",
            matches
                .iter()
                .map(|id| display::package_id(id))
                .collect::<Vec<_>>()
                .join(", ")
        );
        matches.into_iter().next().unwrap()
    };
    let path = format!(
        "/store/v1/{collection}/{}{}",
        store_id(&id),
        match (version, host_query) {
            (Some(v), _) => format!("/versions/{v}"),
            (None, Some(query)) => format!("?{query}"),
            (None, None) => String::new(),
        }
    );
    let bytes = get(path).await.whatever_context(format!(
        "Cannot resolve {}{} from {STORE}",
        display::package_id(&id),
        version
            .map(|version| format!(" v{version}"))
            .unwrap_or_default()
    ))?;
    let value = decode_resolution(&bytes, &mut remaining)?;
    validate_release(&value, Some(&id), version)?;
    validate_detail(&value)?;
    if let (Some(host), Some(required)) = (host_version, value.get("pishoo_version")) {
        ensure_whatever!(
            required
                .as_str()
                .and_then(|raw| semver::VersionReq::parse(raw).ok())
                .is_some_and(|req| semver::Version::parse(host).is_ok_and(|v| req.matches(&v))),
            "Selected package requires Pishoo {required}; current host is {host}"
        );
    }
    Ok(value)
}

async fn resolve_with_deadline<F, Fut>(
    target: &str,
    version: Option<&str>,
    host_version: Option<&str>,
    get: F,
) -> Result<Value, Whatever>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<Vec<u8>, Whatever>>,
{
    tokio::time::timeout(
        RESOLUTION_TIMEOUT,
        resolve(target, version, host_version, get),
    )
    .await
    .whatever_context("Store resolution incomplete: the 120-second deadline was exceeded")?
}

fn decode_resolution(bytes: &[u8], remaining: &mut usize) -> Result<Value, Whatever> {
    ensure_whatever!(
        bytes.len() <= JSON_LIMIT && bytes.len() <= *remaining,
        "Store resolution incomplete: response byte budget exceeded"
    );
    *remaining -= bytes.len();
    serde_json::from_slice(bytes).whatever_context("Store resolution incomplete: invalid JSON")
}

fn uri(name: &str, path: &str) -> Result<Uri, Whatever> {
    Uri::builder()
        .scheme("https")
        .authority(name)
        .path_and_query(path)
        .build()
        .whatever_context("Failed to construct request URI")
}

fn verify_remote(
    response: &Response<dhttp::Body>,
    name: &str,
    owner: &OwnerHash,
) -> Result<(), Whatever> {
    let Some(remote) = response.extensions().get::<dhttp::RemoteAuthority>() else {
        whatever!("Response has no authenticated remote authority");
    };
    verify_peer(remote.name(), remote.certificates(), name, owner)
}

fn verify_peer(
    remote_name: &str,
    certificates: &[dhttp::CertificateDer<'static>],
    name: &str,
    owner: &OwnerHash,
) -> Result<(), Whatever> {
    let ski = dhttp_identity::identity::extract_dhttp_subject_key_identifier(certificates)
        .whatever_context("Failed to read the remote owner hash")?;
    ensure_whatever!(
        remote_name == name && ski.owner_hash() == owner,
        "Remote service name or owner hash does not match the expected identity"
    );
    Ok(())
}

fn require_json(response: &Response<dhttp::Body>) -> Result<(), Whatever> {
    ensure_whatever!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json")),
        "Response content type must be application/json"
    );
    Ok(())
}

async fn read_body(response: Response<dhttp::Body>) -> Result<Vec<u8>, Whatever> {
    let mut body = response.into_body();
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.whatever_context("Response body was interrupted")?;
        if let Ok(data) = frame.into_data() {
            ensure_whatever!(
                data.len() <= JSON_LIMIT.saturating_sub(bytes.len()),
                "Response exceeds the 2 MiB limit"
            );
            bytes.extend_from_slice(&data);
        } else {
            whatever!("Response trailers are not supported");
        }
    }
    Ok(bytes)
}

async fn store_get(endpoint: &dhttp::Endpoint, path: &str) -> Result<Vec<u8>, Whatever> {
    let owner =
        OwnerHash::try_from(STORE_OWNER).whatever_context("Invalid pinned store owner hash")?;
    let response = endpoint
        .get(uri(STORE, path)?)
        .owner(owner.clone())
        .header(
            header::ACCEPT,
            http::HeaderValue::from_static("application/json"),
        )
        .await
        .whatever_context("Failed to connect to the trusted store")?;
    verify_remote(&response, STORE, &owner)?;
    match response.status() {
        StatusCode::OK => {
            require_json(&response)?;
            read_body(response).await
        }
        StatusCode::NOT_FOUND => whatever!(
            "Store package or version was not found, or no published release is available"
        ),
        StatusCode::GONE => whatever!("The requested store version has been withdrawn"),
        status => whatever!("Store request failed (HTTP {status}); redirects are not followed"),
    }
}

async fn identity(home: &DhttpHome, id: Option<String>) -> Result<IdentityProfile, Whatever> {
    match id {
        Some(name) => {
            let name: dhttp_identity::name::DhttpName<'static> = name.parse()
                .whatever_context("Invalid identity name; configure an identity or use --id")?;
            home.resolve_identity_profile(name.as_full()).await
                .whatever_context("Selected identity does not exist; configure an identity or use --id")
        }
        None => home.resolve_default_identity_profile().await
            .whatever_context("No default identity is available; configure one with genmeta identity default <name>, or use --id"),
    }
}

async fn init_network() -> Result<(), Whatever> {
    genmeta_identity::network::init(dhttp::Scope::Internal | dhttp::Scope::External)
        .await
        .whatever_context("Failed to initialize the DHTTP network")
}

fn install_body(release: &Value) -> Value {
    json!({"author":release["author"],"name":release["name"],"version":release["version"]})
}

fn success(result: &Value, release: &Value, identity: &str) -> Result<Value, Whatever> {
    ensure_whatever!(
        ["id", "version"]
            .iter()
            .all(|key| result[*key] == release[*key]),
        "Installation response id/version does not match the selected package. {UNKNOWN}"
    );
    let mut output =
        json!({"id": result["id"], "version": result["version"], "identity": identity});
    if result["has_app"] == true {
        ensure_whatever!(
            result["entry"] == "/",
            "App installation response has no valid saved entry. {UNKNOWN}"
        );
        let name = release["name"].as_str().unwrap();
        let mount = name.strip_prefix("std/").unwrap_or(name);
        output["entry_url"] = json!(format!("https://{identity}/app/{mount}/"));
    }
    Ok(output)
}

fn install_status(status: StatusCode, bytes: &[u8]) -> Result<(), Whatever> {
    match status {
        StatusCode::OK => Ok(()),
        StatusCode::ACCEPTED => whatever!(
            "Service returned an approval response; installation has not completed (HTTP 202): {}",
            String::from_utf8_lossy(bytes)
        ),
        StatusCode::NOT_FOUND | StatusCode::SERVICE_UNAVAILABLE => whatever!(
            "Installation service unavailable (HTTP {status}): {}. {SERVICE}",
            String::from_utf8_lossy(bytes)
        ),
        StatusCode::REQUEST_TIMEOUT | StatusCode::GATEWAY_TIMEOUT => whatever!(
            "Service returned HTTP {status}: {}. {UNKNOWN} {PARTIAL}",
            String::from_utf8_lossy(bytes)
        ),
        _ => whatever!(
            "Installation failed (HTTP {status}): {}. {PARTIAL}",
            String::from_utf8_lossy(bytes)
        ),
    }
}

fn host_package_path(target: &str) -> String {
    format!("/std/sys/pkg/{}", package_name(target))
}

async fn install(
    endpoint: &dhttp::Endpoint,
    owner: &OwnerHash,
    pin: &HostVersion,
    release: &Value,
) -> Result<Value, Whatever> {
    let host = endpoint
        .name()
        .whatever_context("Selected endpoint has no identity")?;
    let bytes = serde_json::to_vec(&install_body(release))
        .whatever_context("Failed to encode installation JSON")?;
    let path = if pin.selector().is_some() {
        "/std/sys/pkg"
    } else {
        "/std/sys/pkg/install"
    };
    let (upload, receive) = pin
        .apply(endpoint.post(uri(host, path)?).owner(owner.clone()))
        .header(
            header::ACCEPT,
            http::HeaderValue::from_static("application/json"),
        )
        .header(
            header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/json"),
        )
        .body(http_body_util::Full::new(bytes::Bytes::from(bytes)))
        .await
        .whatever_context(format!(
            "Failed to connect to the selected identity service. {SERVICE}"
        ))?;
    let (_, response) =
        tokio::try_join!(upload, receive).whatever_context(format!("{UNKNOWN} {PARTIAL}"))?;
    verify_remote(&response, host, owner).whatever_context(UNKNOWN)?;
    let status = response.status();
    if status == StatusCode::OK {
        pin.verify(response.headers()).whatever_context(UNKNOWN)?;
        require_json(&response).whatever_context(UNKNOWN)?;
    }
    let bytes = read_body(response)
        .await
        .whatever_context(format!("{UNKNOWN} {PARTIAL}"))?;
    install_status(status, &bytes)?;
    let value = serde_json::from_slice(&bytes).whatever_context(UNKNOWN)?;
    success(&value, release, host)
}

async fn wait_for_install(
    request: impl Future<Output = Result<Value, Whatever>>,
) -> Result<Value, Whatever> {
    tokio::select! {
        result = tokio::time::timeout(INSTALL_TIMEOUT, request) =>
            result.whatever_context(format!("{UNKNOWN} {PARTIAL} The 15-minute deadline was exceeded; timing out does not guarantee cancellation on the server. {SERVICE}"))?,
        signal = tokio::signal::ctrl_c() => {
            signal.whatever_context("Failed to listen for interruption")?;
            whatever!("Installation interrupted. {UNKNOWN} {PARTIAL}");
        }
    }
}

// Catalog and mutation requests always authenticate the selected identity service.
async fn package_list(
    endpoint: &dhttp::Endpoint,
    owner: &OwnerHash,
) -> Result<(Value, HostVersion), Whatever> {
    let host = endpoint
        .name()
        .whatever_context("Selected endpoint has no identity")?;
    tokio::time::timeout(RESOLUTION_TIMEOUT, async {
        let response = endpoint
            .get(uri(host, "/std/sys/pkg/list")?)
            .owner(owner.clone())
            .header(
                header::ACCEPT,
                http::HeaderValue::from_static("application/json"),
            )
            .await
            .whatever_context(format!(
                "Cannot query the selected identity service. {SERVICE}"
            ))?;
        verify_remote(&response, host, owner)?;
        ensure_whatever!(
            response.status() == StatusCode::OK,
            "Package query failed (HTTP {}); no change was made",
            response.status()
        );
        require_json(&response)?;
        let pin = HostVersion::from_list(response.headers())
            .whatever_context("Invalid management capabilities")?;
        let value: Value = serde_json::from_slice(&read_body(response).await?)
            .whatever_context("Invalid installed package catalog")?;
        let items = value
            .as_array()
            .whatever_context("Invalid installed package catalog: expected an array")?;
        for item in items {
            validate_installed(item, None, host)?;
        }
        Ok((value, pin))
    })
    .await
    .whatever_context("Package query timed out; no change was made")?
}

async fn catalog(
    endpoint: &dhttp::Endpoint,
    owner: &OwnerHash,
    pin: &HostVersion,
    target: &str,
    require_removal_support: bool,
    require_signing_support: bool,
) -> Result<Option<Value>, Whatever> {
    let host = endpoint
        .name()
        .whatever_context("Selected endpoint has no identity")?;
    let path = host_package_path(target);
    tokio::time::timeout(RESOLUTION_TIMEOUT, async {
        let response = pin.apply(endpoint.get(uri(host, &path)?)
            .owner(owner.clone()))
            .header(header::ACCEPT, http::HeaderValue::from_static("application/json"))
            .await.whatever_context(format!("Cannot query the selected identity service. {SERVICE}"))?;
        verify_remote(&response, host, owner)?;
        let status = response.status();
        if status == StatusCode::OK || status == StatusCode::NOT_FOUND {
            pin.verify(response.headers()).whatever_context("Unexpected Pishoo version")?;
            if require_signing_support { require_install_host(response.headers())?; }
        }
        let package_id = response.headers().get("package-id").cloned();
        if status == StatusCode::NOT_FOUND {
            // An exact hierarchical name takes priority. If absent, retain the
            // historical short-author spelling for installed package commands.
            if !qualified(target) && !target.starts_with("std/") && let Some((author, name)) = target.split_once('/')
                && let Some(author) = genmeta_identity::home::normalize_name(author) {
                let qualified_target = format!("{author}/{name}");
                return Box::pin(catalog(endpoint, owner, pin, &qualified_target, require_removal_support, require_signing_support)).await;
            }
            return Ok(None);
        }
        ensure_whatever!(status == StatusCode::OK,
            "Package query failed (HTTP {status}); no package was changed");
        require_json(&response)?;
        let bytes = read_body(response).await?;
        let value: Value = serde_json::from_slice(&bytes)
            .whatever_context("Invalid installed package catalog")?;
        validate_installed(&value, Some(target), host)?;
        if require_removal_support {
            ensure_whatever!(package_id.as_ref().and_then(|header| header.to_str().ok()) == value["id"].as_str(),
                "The service does not support identity-checked removal; update Pishoo before removing this package");
        }
        Ok(Some(value))
    }).await.whatever_context("Package query timed out; no package was changed")?
}

fn validate_installed(value: &Value, target: Option<&str>, host: &str) -> Result<(), Whatever> {
    let id = value["id"].as_str().unwrap_or("");
    ensure_whatever!(
        valid_target(id) && value["version"].as_str().is_some_and(valid_version),
        "Invalid installed package identity or version"
    );
    if let Some(target) = target {
        ensure_whatever!(
            package_name(id) == package_name(target),
            "Package query returned {}, but {} was requested; no package was changed",
            display::package_id(id),
            display::package_id(target)
        );
        if qualified(target) {
            require_same_package(id, target, host)?;
        }
    }
    Ok(())
}

async fn remove_whole(
    endpoint: &dhttp::Endpoint,
    owner: &OwnerHash,
    pin: &HostVersion,
    id: &str,
) -> Result<(), Whatever> {
    let host = endpoint
        .name()
        .whatever_context("Selected endpoint has no identity")?;
    let path = host_package_path(id);
    // The host checks the full identity again; a replacement author must
    // never be deleted just because it occupies the same short name.
    let condition =
        http::HeaderValue::from_str(id).whatever_context("Invalid package removal precondition")?;
    let response = pin
        .apply(endpoint.delete(uri(host, &path)?).owner(owner.clone()))
        .header("expected-package-id".parse().unwrap(), condition)
        .await
        .whatever_context(
            "Removal outcome is unknown; query the installed catalog before retrying",
        )?;
    verify_remote(&response, host, owner)?;
    let status = response.status();
    if status == StatusCode::NO_CONTENT {
        pin.verify(response.headers())
            .whatever_context("Removal outcome unknown; check the installed packages")?;
    }
    let has_content_type = response.headers().contains_key(header::CONTENT_TYPE);
    let bytes = read_body(response).await?;
    ensure_whatever!(
        status == StatusCode::NO_CONTENT,
        "Package removal failed (HTTP {status}): {}",
        host_error(&bytes)
    );
    ensure_whatever!(
        !has_content_type && bytes.is_empty(),
        "Invalid removal receipt: expected an empty 204 without Content-Type"
    );
    Ok(())
}

fn choose_release_target<'a>(
    operation: &str,
    target: &'a str,
    current: Option<&'a Value>,
) -> Result<&'a str, Whatever> {
    if operation == "update" || (operation == "install" && !qualified(target) && current.is_some())
    {
        let Some(current) = current else {
            whatever!(
                "Package {} is not installed; use genmeta install",
                display::package_id(target)
            );
        };
        let id = current["id"].as_str().unwrap();
        ensure_whatever!(
            id.contains('/'),
            "Legacy package {} has no author; remove it explicitly before installing a published package",
            display::package_id(id)
        );
        Ok(id)
    } else {
        Ok(target)
    }
}

fn require_same_package(installed: &str, requested: &str, host: &str) -> Result<(), Whatever> {
    ensure_whatever!(
        installed == requested,
        "Package name conflict on {}.\n  Installed: {}\n  Requested: {}\nTo switch authors, uninstall the installed package first:\n  genmeta uninstall {} --id {}\n  genmeta install {} --id {}\nUninstalling retains package data and access rules; no package was changed",
        display::identity(host),
        display::package_id(installed),
        display::package_id(requested),
        display::package_id(installed),
        display::identity(host),
        display::package_id(requested),
        display::identity(host)
    );
    Ok(())
}

pub(super) async fn run(
    operation: &str,
    target: Option<String>,
    id: Option<String>,
    version: Option<String>,
    verbose: bool,
) -> Result<(), Whatever> {
    let target = target.map(|target| normalize_target(&target));
    if let Some(target) = &target {
        validate_input(target, version.as_deref())?;
    }
    let home = DhttpHome::load(HomeScope::User)
        .whatever_context("Failed to load the identity home; configure an identity or use --id")?;
    let profile = identity(&home, id).await?;
    init_network().await?;
    let endpoint = genmeta_identity::endpoint::load_with_ocsp(profile.path()).await
        .whatever_context("Selected identity credentials are incomplete or invalid; configure an identity or use --id")?;
    let host = profile.name();
    let owner = local_owner(&endpoint)?;
    let (packages, pin) = package_list(&endpoint, &owner).await?;
    if operation == "list" {
        println!(
            "{}",
            display::package_list(packages.as_array().unwrap(), verbose)
        );
        return Ok(());
    }
    let target = target.as_deref().unwrap();
    let current = catalog(
        &endpoint,
        &owner,
        &pin,
        target,
        false,
        matches!(operation, "install" | "update"),
    )
    .await?;
    if operation == "info" {
        let Some(current) = current else {
            whatever!("Package {} is not installed", display::package_id(target))
        };
        println!("{}", display::package_details(&current));
        return Ok(());
    }
    let selected = choose_release_target(operation, target, current.as_ref())?;
    let output = if operation == "update" && pin.selector().is_some() {
        let current = current
            .as_ref()
            .whatever_context("Package is not installed")?;
        update_selected(&endpoint, &owner, &pin, current, version.as_deref()).await?
    } else {
        eprintln!(
            "Resolving package {} from the store for identity {}",
            display::package_id(selected),
            display::identity(host)
        );
        let release = resolve_with_deadline(selected, version.as_deref(), pin.release(), |path| {
            let endpoint = &endpoint;
            async move { store_get(endpoint, &path).await }
        })
        .await?;
        install_selected(&endpoint, &owner, &pin, current.as_ref(), &release).await?
    };
    println!(
        "{}",
        serde_json::to_string(&display::package_output(output))
            .whatever_context("Failed to encode success output")?
    );
    Ok(())
}

// Only the selected host knows the retained versions, dependency graph and shared volumes.
fn independent_target(
    current: &Value,
    requested: Option<&str>,
    candidates: &Value,
) -> Result<Option<Value>, Whatever> {
    let id = current["id"]
        .as_str()
        .whatever_context("Missing installed package ID")?;
    let (author, name) = id
        .split_once('/')
        .whatever_context("Missing installed publisher")?;
    let from = current["version"]
        .as_str()
        .filter(|v| valid_version(v))
        .whatever_context("Missing installed version")?;
    ensure_whatever!(
        current["development"] != true,
        "Remove the active deployment before updating this package"
    );
    let version = match requested {
        Some(version) => version,
        None => {
            let rows = candidates
                .as_array()
                .whatever_context("Invalid upgrade list")?;
            let mut selected = None;
            for row in rows {
                let publisher = row["author"]
                    .as_str()
                    .whatever_context("Missing upgrade publisher")?;
                let package = row["name"]
                    .as_str()
                    .whatever_context("Missing upgrade package name")?;
                let next = row["latest_version"]
                    .as_str()
                    .filter(|v| valid_version(v))
                    .whatever_context("Invalid upgrade version")?;
                if package == name {
                    ensure_whatever!(publisher == author, "Upgrade publisher changed for {name}");
                    ensure_whatever!(
                        row["version"] == from,
                        "Installed version changed for {name}; refresh before upgrading"
                    );
                    ensure_whatever!(
                        selected.replace(next).is_none(),
                        "Duplicate upgrade candidate for {name}"
                    );
                }
            }
            let Some(next) = selected else {
                return Ok(None);
            };
            next
        }
    };
    ensure_whatever!(
        valid_version(version)
            && semver::Version::parse(version).ok() > semver::Version::parse(from).ok(),
        "An independent update requires a version newer than {from}"
    );
    Ok(Some(
        json!({"author":author,"name":name,"version":version,"from_version":from}),
    ))
}

async fn update_selected(
    endpoint: &dhttp::Endpoint,
    owner: &OwnerHash,
    pin: &HostVersion,
    current: &Value,
    version: Option<&str>,
) -> Result<Value, Whatever> {
    let host = endpoint
        .name()
        .whatever_context("Selected endpoint has no identity")?;
    let candidates = if version.is_some() {
        Value::Null
    } else {
        host_exchange(
            endpoint,
            owner,
            pin,
            http::Method::GET,
            "/std/sys/pkg?upgradable=true",
            Vec::new(),
            "application/json",
        )
        .await?
    };
    let Some(target) = independent_target(current, version, &candidates)? else {
        return Ok(
            json!({"id":current["id"],"version":current["version"],"identity":host,"updated":false}),
        );
    };
    let body = serde_json::to_vec(&target).whatever_context("Failed to encode upgrade")?;
    let response = host_exchange(
        endpoint,
        owner,
        pin,
        http::Method::POST,
        "/std/sys/pkg",
        body,
        "application/json",
    )
    .await?;
    success(
        &response,
        &json!({"id":current["id"],"version":target["version"],"name":target["name"]}),
        host,
    )
}

async fn install_selected(
    endpoint: &dhttp::Endpoint,
    owner: &OwnerHash,
    pin: &HostVersion,
    current: Option<&Value>,
    release: &Value,
) -> Result<Value, Whatever> {
    let host = endpoint
        .name()
        .whatever_context("Selected endpoint has no identity")?;
    let requested = release["id"].as_str().unwrap();
    if let Some(current) = current {
        require_same_package(current["id"].as_str().unwrap(), requested, host)?;
    }
    eprintln!(
        "{} package {} v{} for identity {}",
        if current.is_some() {
            "Updating"
        } else {
            "Installing"
        },
        display::package_id(requested),
        release["version"].as_str().unwrap(),
        display::identity(host)
    );
    wait_for_install(install(endpoint, owner, pin, release)).await
}

pub(super) async fn uninstall(
    targets: Vec<String>,
    id: Option<String>,
    version: Option<String>,
) -> Result<(), Whatever> {
    ensure_whatever!(
        version.is_none() || targets.len() == 1,
        "--version requires exactly one package"
    );
    let targets = targets
        .into_iter()
        .map(|target| normalize_target(&target))
        .collect::<Vec<_>>();
    for target in &targets {
        validate_input(target, version.as_deref())?;
    }
    let home = DhttpHome::load(HomeScope::User)
        .whatever_context("Failed to load the identity home; configure an identity or use --id")?;
    let profile = identity(&home, id).await?;
    init_network().await?;
    let endpoint = genmeta_identity::endpoint::load_with_ocsp(profile.path()).await
        .whatever_context("Selected identity credentials are incomplete or invalid; configure an identity or use --id")?;
    let owner = local_owner(&endpoint)?;
    let output = uninstall_packages(&endpoint, &owner, &targets, version.as_deref()).await?;
    println!("{output}");
    Ok(())
}

async fn uninstall_packages(
    endpoint: &dhttp::Endpoint,
    owner: &OwnerHash,
    targets: &[String],
    version: Option<&str>,
) -> Result<String, Whatever> {
    let (_, pin) = package_list(endpoint, owner).await?;
    ensure_whatever!(
        version.is_none() || pin.selector().is_some(),
        "Removing one release requires Pishoo 0.9.5 or later; no package was changed"
    );
    let mut ids = Vec::with_capacity(targets.len());
    for target in targets {
        let Some(current) = catalog(endpoint, owner, &pin, target, true, false).await? else {
            whatever!("Package {} is not installed", display::package_id(target));
        };
        ids.push(current["id"].as_str().unwrap().to_owned());
    }
    // The host checks all retained releases under its identity lock. A cycle
    // in the default catalog never authorizes removing additional packages.
    if let [id] = ids.as_slice() {
        let host = endpoint
            .name()
            .whatever_context("Selected endpoint has no identity")?;
        let mut output = json!({"id":id,"identity":host,"removed":true,"data_retained":true});
        if let Some(version) = version {
            ensure_whatever!(
                qualified(id),
                "Version removal requires a full installed package ID"
            );
            remove_targets(endpoint, owner, &pin, json!([{"id":id,"version":version}])).await?;
            output["version"] = version.into();
        } else {
            tokio::time::timeout(RESOLUTION_TIMEOUT, remove_whole(endpoint, owner, &pin, id))
                .await
                .whatever_context("Removal timed out; query the catalog before retrying")??;
        }
        return serde_json::to_string_pretty(&display::package_output(output))
            .whatever_context("Cannot encode package result");
    }
    ensure_whatever!(version.is_none(), "--version requires exactly one package");
    ensure_whatever!(
        (1..=100).contains(&ids.len()),
        "Batch removal requires 1 to 100 packages"
    );
    ensure_whatever!(
        ids.iter().collect::<BTreeSet<_>>().len() == ids.len(),
        "Duplicate package requested; no package was changed"
    );
    remove_targets(endpoint, owner, &pin, json!(&ids)).await?;
    let names = ids
        .iter()
        .map(|id| display::package_id(id))
        .collect::<Vec<_>>();
    Ok(format!("Uninstalled {}", names.join(", ")))
}

async fn remove_targets(
    endpoint: &dhttp::Endpoint,
    owner: &OwnerHash,
    pin: &HostVersion,
    packages: Value,
) -> Result<(), Whatever> {
    let body = serde_json::to_vec(&json!({"packages": packages}))
        .whatever_context("Cannot encode package removal")?;
    host_exchange(
        endpoint,
        owner,
        pin,
        http::Method::DELETE,
        "/std/sys/pkg",
        body,
        "application/json",
    )
    .await?;
    Ok(())
}

// These commands use the host's existing authorization and validation boundaries.
pub(super) async fn host_request(
    id: Option<String>,
    method: http::Method,
    path: &str,
    body: Vec<u8>,
    content_type: &'static str,
) -> Result<Value, Whatever> {
    let home = DhttpHome::load(HomeScope::User).whatever_context("Cannot load identity home")?;
    let profile = identity(&home, id).await?;
    init_network().await?;
    let endpoint = genmeta_identity::endpoint::load_with_ocsp(profile.path())
        .await
        .whatever_context("Cannot load selected identity credentials")?;
    let owner = local_owner(&endpoint)?;
    let (_, pin) = package_list(&endpoint, &owner).await?;
    host_exchange(&endpoint, &owner, &pin, method, path, body, content_type).await
}

fn local_owner(endpoint: &dhttp::Endpoint) -> Result<OwnerHash, Whatever> {
    let identity = endpoint
        .identity()
        .whatever_context("Missing local identity credentials")?;
    let ski = dhttp_identity::identity::extract_dhttp_subject_key_identifier(identity.cert_chain())
        .whatever_context("Local credentials have no valid owner hash")?;
    Ok(ski.owner_hash().clone())
}

async fn host_exchange(
    endpoint: &dhttp::Endpoint,
    owner: &OwnerHash,
    pin: &HostVersion,
    method: http::Method,
    path: &str,
    body: Vec<u8>,
    content_type: &'static str,
) -> Result<Value, Whatever> {
    let host = endpoint
        .name()
        .whatever_context("Selected endpoint has no identity")?;
    tokio::time::timeout(INSTALL_TIMEOUT, async {
        let deleting = method == http::Method::DELETE;
        let mut request = http::Request::builder()
            .method(method)
            .uri(uri(host, path)?)
            .header(header::ACCEPT, "application/json");
        if let Some(value) = pin.selector() {
            request = request.header("accept-version", value);
        }
        if !body.is_empty() {
            request = request.header(header::CONTENT_TYPE, content_type);
        }
        let mut request = request
            .body(http_body_util::Full::new(bytes::Bytes::from(body)))
            .whatever_context("Invalid host request")?;
        request.extensions_mut().insert(owner.clone());
        let (upload, response) = endpoint.exchange(request).await.whatever_context(format!(
            "Cannot connect to selected Pishoo service. {SERVICE}"
        ))?;
        let (_, response) = tokio::try_join!(upload, response).whatever_context(
            "Request failed; a write outcome may be unknown. Inspect the service before retrying",
        )?;
        verify_remote(&response, host, owner)?;
        let status = response.status();
        if status.is_success() {
            pin.verify(response.headers()).whatever_context(
                "Unexpected Pishoo version. Check the result before retrying a write",
            )?;
        }
        let has_content_type = response.headers().contains_key(header::CONTENT_TYPE);
        let bytes = read_body(response).await?;
        let expected = if deleting {
            StatusCode::NO_CONTENT
        } else {
            StatusCode::OK
        };
        ensure_whatever!(
            status == expected,
            "Pishoo returned HTTP {status}: {}",
            host_error(&bytes)
        );
        ensure_whatever!(
            !deleting || !has_content_type && bytes.is_empty(),
            "Invalid Pishoo removal receipt: expected an empty 204 without Content-Type"
        );
        if bytes.is_empty() {
            Ok(Value::Null)
        } else {
            serde_json::from_slice(&bytes).whatever_context("Invalid Pishoo JSON response")
        }
    })
    .await
    .whatever_context(
        "Request timed out; a write may still complete. Inspect the service before retrying",
    )?
}

fn host_error(bytes: &[u8]) -> String {
    serde_json::from_slice::<Value>(bytes)
        .ok()
        .and_then(|value| {
            Some(format!(
                "{}: {}",
                value["error"].as_str()?,
                value["message"].as_str()?
            ))
        })
        .unwrap_or_else(|| String::from_utf8_lossy(bytes).into_owned())
}

#[cfg(test)]
#[path = "../tests/unit/install.rs"]
mod tests;

fn reported_host_version(headers: &http::HeaderMap) -> Option<&str> {
    let mut servers = headers.get_all(header::SERVER).iter();
    let mut legacy = headers.get_all("pishoo-version").iter();
    let version = match (servers.next(), legacy.next()) {
        (Some(server), old) => {
            let version = server.to_str().ok()?.strip_prefix("pishoo/")?;
            if old.is_some_and(|value| value != version) {
                return None;
            }
            version
        }
        (None, Some(old)) => old.to_str().ok()?,
        (None, None) => return None,
    };
    (servers.next().is_none() && legacy.next().is_none()).then_some(version)
}

fn require_install_host(headers: &http::HeaderMap) -> Result<(), Whatever> {
    let minimum = semver::Version::parse("0.9.1").expect("valid minimum Pishoo version");
    let reported = reported_host_version(headers)
        .unwrap_or("unknown (missing or invalid Pishoo server version)");
    let version = semver::Version::parse(reported).ok();
    ensure_whatever!(
        version.is_some_and(|version| version >= minimum),
        "Package installation requires Pishoo 0.9.1 or newer; the selected service reports {reported}. Upgrade Pishoo and restart its service before installing or updating packages"
    );
    Ok(())
}
