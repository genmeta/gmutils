//! Jade configuration and native source builds. No per-project build scripts.
use std::{
    collections::{BTreeMap, HashSet},
    path::{Path, PathBuf},
    process::Stdio,
};

use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

use crate::error::{Error, Result};

pub(crate) const BUILD_DIR: &str = "build";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Manifest {
    pub package: Package,
    pub(crate) network: Option<BTreeMap<String, Vec<String>>>,
    #[serde(skip)]
    pub frontend: Option<PathBuf>,
    #[serde(skip)]
    pub backend: Option<PathBuf>,
    #[serde(default)]
    pub dependencies: Vec<Dependency>,
    #[serde(default)]
    pub docs: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub(crate) struct Package {
    pub name: String,
    pub version: String,
    #[serde(rename = "pishoo", alias = "pishoo-version")]
    pub pishoo_version: Option<String>,
    pub compat: Option<String>,
    pub description: String,
    pub license: String,
    pub author: Option<String>,
    pub title: Option<String>,
    pub release_notes: Option<String>,
    pub repository: Option<String>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Dependency {
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) path: Option<PathBuf>,
}

fn network_error(path: &Path, field: &str, reason: &str, hint: impl Into<String>) -> Error {
    Error::new(
        "E_CONFIG_INVALID",
        format!("{} {field} {reason}", path.display()),
    )
    .hint(hint)
    .context(json!({"file": path, "field": field}))
}

// Only offer a corrected origin after validating it independently. Never
// echo the supplied path, credentials, query, fragment or parser text.
fn target_error(path: &Path, field: &str, value: &str) -> Error {
    let invalid = || {
        network_error(
            path,
            field,
            "must be a DNS name or an ordinary HTTP origin",
            "Declare a DNS name or an origin such as https://api.example.com without credentials, path, query or fragment.",
        )
    };
    if value.contains(['@', '%', '?', '#', '\\']) {
        return invalid();
    }
    if let Some((scheme, rest)) = value.split_once("://") {
        if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
            return network_error(
                path,
                field,
                "has an invalid scheme",
                "Use http:// or https:// for an ordinary HTTP origin.",
            );
        }
        if let Some((authority, _)) = rest.split_once('/') {
            let origin = format!("{scheme}://{authority}");
            if jade_waz::archive::network_target(&origin).is_ok() {
                return network_error(
                    path,
                    field,
                    "must contain an origin without a path",
                    format!("Declare {origin} and put the path in the request URL."),
                );
            }
        } else if let Some((host, _)) = rest.rsplit_once(':')
            && jade_waz::archive::network_target(&format!("{scheme}://{host}")).is_ok()
        {
            return network_error(
                path,
                field,
                "has an invalid port",
                "Use a decimal port from 1 to 65535, for example http://127.0.0.1:8080.",
            );
        }
    } else if value.parse::<std::net::IpAddr>().is_ok() {
        return network_error(
            path,
            field,
            "requires a full origin for an IP address",
            "Specify the protocol, for example https://127.0.0.1.",
        );
    }
    let host = value
        .split_once("://")
        .map_or(value, |(_, rest)| rest)
        .split(':')
        .next()
        .unwrap_or_default()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host == "dhttp.net" || host.ends_with(".dhttp.net") || host.ends_with('~') {
        return network_error(
            path,
            field,
            "uses a reserved DHttp name",
            "Use the DHttp identity API for this destination.",
        );
    }
    invalid()
}

fn invalid_domains(path: &Path) -> Error {
    network_error(
        path,
        "network.domains",
        "must be the only field in [network] and an array of strings",
        "Use domains = [] to deny all ordinary HTTP destinations.",
    )
}

// Keep the parsed manifest strongly typed. Only inspect raw TOML on a
// deserialization error, to report an offending index without its value.
fn network_type_error(path: &Path, source: &str) -> Option<Error> {
    let doc = toml::from_str::<toml::Table>(source).ok()?;
    let network = doc.get("network")?;
    let Some(domains) = network.get("domains").and_then(toml::Value::as_array) else {
        return Some(invalid_domains(path));
    };
    domains.iter().position(|item| !item.is_str()).map(|index| {
        network_error(
            path,
            &format!("network.domains[{index}]"),
            "must be a string",
            "Quote the DNS name or HTTP origin.",
        )
    })
}

fn validate_network(
    path: &Path,
    network: &mut BTreeMap<String, Vec<String>>,
    host: Option<&str>,
) -> Result<()> {
    let first = jade_waz::version::release(crate::archive::FIRST_NETWORK_HOST)
        .expect("valid first network host");
    if !host.is_some_and(|req| jade_waz::version::excludes_older_hosts(req, &first)) {
        return Err(network_error(
            path,
            "package.pishoo",
            &format!("must exclude hosts before {first} and all prereleases for [network]"),
            format!("Set package.pishoo to \">={first}\" or a stricter compatible requirement."),
        ));
    }
    if network.len() != 1 {
        return Err(invalid_domains(path));
    }
    let domains = network
        .get_mut("domains")
        .ok_or_else(|| invalid_domains(path))?;
    if domains.len() > 100 {
        return Err(network_error(
            path,
            "network.domains",
            "allows at most 100 entries",
            "Remove unused origins.",
        ));
    }
    let mut seen = HashSet::new();
    for (index, value) in domains.iter_mut().enumerate() {
        let field = format!("network.domains[{index}]");
        *value = jade_waz::archive::network_target(value)
            .map_err(|_| target_error(path, &field, value))?;
        if !seen.insert(value.as_str()) {
            return Err(network_error(
                path,
                &field,
                "duplicates an earlier origin",
                "Keep each normalized origin only once.",
            ));
        }
    }
    Ok(())
}

pub(crate) fn read_manifest(path: &Path) -> Result<(PathBuf, Manifest)> {
    crate::pack::reject_url(path.as_os_str()).map_err(|e| Error::new("E_CONFIG_INVALID", e))?;
    let path = if path.is_dir() {
        path.join("jade.toml")
    } else {
        path.to_owned()
    };
    let source = crate::pack::read_bounded(&path, 1024 * 1024)
        .map_err(|e| Error::new("E_CONFIG_INVALID", e).context(json!({"file":path})))?;
    let source = std::str::from_utf8(&source).map_err(|e| Error::new("E_CONFIG_INVALID", e))?;
    let mut manifest: Manifest = toml::from_str(source).map_err(|mut e: toml::de::Error| {
        if let Some(error) = network_type_error(&path, source) {
            return error;
        }
        let mut context = json!({"file":path});
        if let Some(span) = e.span() {
            let prefix = &source[..span.start.min(source.len())];
            context["line"] = (prefix.bytes().filter(|c| *c == b'\n').count() + 1).into();
            context["column"] = (prefix
                .rsplit('\n')
                .next()
                .unwrap_or_default()
                .chars()
                .count()
                + 1)
            .into();
        }
        // The default TOML display includes the source line, which may hold credentials.
        e.set_input(None);
        let reason = e.to_string();
        let location = match (context["line"].as_u64(), context["column"].as_u64()) {
            (Some(line), Some(column)) => format!("{}:{line}:{column}", path.display()),
            _ => path.display().to_string(),
        };
        Error::new(
            "E_CONFIG_INVALID",
            format!("{location} {}", reason.trim_end()),
        )
        .context(context)
    })?;
    if let Some(network) = &mut manifest.network {
        validate_network(&path, network, manifest.package.pishoo_version.as_deref())?;
    }
    let path = std::fs::canonicalize(&path)?;
    Ok((path.parent().unwrap().to_path_buf(), manifest))
}

pub(crate) fn read(path: &Path) -> Result<(PathBuf, Manifest)> {
    let (root, mut manifest) = read_manifest(path)?;
    let path = root.join("jade.toml");
    let root = root.as_path();
    manifest.frontend = discover_frontend(root)?;
    manifest.backend = discover_backend(root)?;
    if manifest.frontend.is_none() && manifest.backend.is_none() {
        return Err(
            Error::new("E_CONFIG_INVALID", "No frontend or backend found")
                .hint("Add index.html, public/index.html, a frontend package.json build script, or a Rust backend")
                .context(json!({"file":path})),
        );
    }
    if manifest.network.is_some() && manifest.backend.is_none() {
        return Err(network_error(
            &path,
            "[network]",
            "requires a Lib",
            "Remove the network table from a frontend-only project.",
        ));
    }
    if let Some(req) = &manifest.package.compat
        && (manifest.backend.is_none()
            || req.len() > 256
            || !jade_waz::version::satisfies(&manifest.package.version, req))
    {
        return Err(Error::new(
            "E_CONFIG_INVALID",
            "package.compat requires a Lib and must include its own version",
        ));
    }
    let author = manifest
        .package
        .author
        .as_deref()
        .unwrap_or("jade-validation.dhttp.net");
    let release = manifest.release_manifest(&crate::identity::normalize(author)?);
    crate::pack::validate_metadata(&release, manifest.backend.is_some())
        .map_err(|e| Error::new("E_CONFIG_INVALID", e).context(json!({"file":path})))?;
    Ok((root.to_path_buf(), manifest))
}

fn discover_frontend(root: &Path) -> Result<Option<PathBuf>> {
    let mut candidates = Vec::new();
    for source in [".", "web", "app"] {
        let path = root.join(source);
        if marker_exists(&path.join("package.json"))?
            && node_package(&local_path(root, Path::new(source))?)?
                .as_ref()
                .and_then(|package| package.get("scripts"))
                .and_then(|scripts| scripts.get("build"))
                .is_some()
        {
            candidates.push(PathBuf::from(source));
        }
    }
    // Source wins over static fallbacks, including stale dist outputs.
    for sources in [
        &[".", "web", "app", "public"][..],
        &["dist", "web/dist", "app/dist"][..],
    ] {
        if !candidates.is_empty() {
            break;
        }
        for source in sources {
            if marker_exists(&root.join(source).join("index.html"))? {
                candidates.push(PathBuf::from(source));
            }
        }
    }
    if candidates.len() > 1 {
        return Err(Error::new(
            "E_CONFIG_INVALID",
            format!(
                "Multiple frontend sources found: {}",
                candidates
                    .iter()
                    .map(|path| path.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )
        .hint("Keep one frontend build project or one static entry directory"));
    }
    Ok(candidates.pop())
}

fn marker_exists(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(Error::new("E_CONFIG_INVALID", error)),
    }
}

fn discover_backend(root: &Path) -> Result<Option<PathBuf>> {
    let mut candidates = Vec::new();
    for (marker, source) in [
        ("Cargo.toml", "."),
        ("wasm/Cargo.toml", "wasm"),
        ("lib/Cargo.toml", "lib"),
    ] {
        match std::fs::symlink_metadata(root.join(marker)) {
            Ok(_) => candidates.push((marker, PathBuf::from(source))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(Error::new("E_CONFIG_INVALID", error)),
        }
    }
    if candidates.len() > 1 {
        return Err(Error::new(
            "E_CONFIG_INVALID",
            format!(
                "Multiple Rust backend sources found: {}",
                candidates
                    .iter()
                    .map(|(marker, _)| *marker)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )
        .hint("Keep one Rust backend source: Cargo.toml, wasm/Cargo.toml or lib/Cargo.toml"));
    }
    if let Some((_, source)) = candidates.pop() {
        return Ok(Some(source));
    }
    // A prebuilt Component is a fallback; old build outputs must not mask source.
    match std::fs::symlink_metadata(root.join("lib.wasm")) {
        Ok(_) => Ok(Some(PathBuf::from("lib.wasm"))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(Error::new("E_CONFIG_INVALID", error)),
    }
}

impl Manifest {
    // Base metadata only. The build attaches network alongside the runtime
    // paths, then validates the complete archive with the shared reader.
    pub(crate) fn release_manifest(&self, author: &str) -> Value {
        let package = &self.package;
        let mut metadata = json!({
            "author": author,
            "name": package.name,
            "version": package.version,
            "title": package.title.as_ref().unwrap_or(&package.name),
            "description": package.description,
            "license": package.license,
            "release-notes": package.release_notes.clone().unwrap_or_else(|| format!("Release {}", package.version)),
        });
        if let Some(version) = &package.pishoo_version {
            metadata["pishoo-version"] = version.clone().into();
        }
        if let Some(repository) = &package.repository {
            metadata["repository"] = repository.clone().into();
        }
        let dependencies = self
            .dependencies
            .iter()
            .map(|dep| json!({"name": dep.name, "version": dep.version}))
            .collect::<Vec<_>>();
        let mut manifest =
            json!({"format": "waz/2", "package": metadata, "dependencies": dependencies});
        if !self.docs.is_empty() {
            manifest["docs"] = json!(self.docs);
        }
        manifest
    }
}

pub(crate) fn local_path(root: &Path, path: &Path) -> Result<PathBuf> {
    let path = path
        .to_str()
        .ok_or_else(|| Error::new("E_CONFIG_INVALID", "Artifact path must be UTF-8"))?;
    crate::pack::local_content_path(root, path).map_err(|e| Error::new("E_ARTIFACT_INVALID", e))
}

pub(crate) async fn frontend(root: &Path, source: &Path) -> Result<PathBuf> {
    let path = local_path(root, source)?;
    if !path.is_dir() {
        return Err(Error::new(
            "E_ARTIFACT_INVALID",
            "Frontend source must be a directory",
        ));
    }
    let package = node_package(&path)?;
    let directory = if package
        .as_ref()
        .and_then(|p| p.get("scripts"))
        .and_then(|s| s.get("build"))
        .is_some()
    {
        let manager = node_manager(&path, package.as_ref().unwrap())?;
        // Build tools such as Vite live in devDependencies, even for production builds.
        let install_args: &[&str] = match manager {
            "npm" => &["install", "--include=dev"],
            "pnpm" => &["install", "--prod=false"],
            _ => &["install"],
        };
        eprintln!(
            "  Installing  frontend dependencies ({manager} {})",
            install_args.join(" ")
        );
        run(manager, install_args, &path).await?;
        eprintln!("  Building  frontend ({manager} run build)");
        run(manager, &["run", "build"], &path).await?;
        local_path(root, &path.join("dist"))?
    } else {
        path
    };
    if !directory.is_dir() || !directory.join("index.html").is_file() {
        return Err(Error::new(
            "E_ARTIFACT_INVALID",
            format!(
                "Frontend output requires index.html: {}",
                directory.display()
            ),
        ));
    }
    Ok(directory)
}

fn node_package(path: &Path) -> Result<Option<Value>> {
    let package_path = path.join("package.json");
    let package = if package_path.exists() {
        let bytes = crate::pack::read_bounded(&package_path, 1024 * 1024)
            .map_err(|e| Error::new("E_CONFIG_INVALID", e))?;
        Some(serde_json::from_slice::<Value>(&bytes).map_err(|e| {
            Error::new(
                "E_CONFIG_INVALID",
                format!("{}: {e}", package_path.display()),
            )
        })?)
    } else {
        None
    };
    let script = package.as_ref().and_then(|p| p.get("scripts"));
    if script.is_some_and(|s| !s.is_object()) {
        return Err(Error::new(
            "E_CONFIG_INVALID",
            "package.json scripts must be an object",
        ));
    }
    let build = script.and_then(|s| s.get("build"));
    if let Some(build) = build
        && build.as_str().is_none_or(|s| s.trim().is_empty())
    {
        return Err(Error::new(
            "E_CONFIG_INVALID",
            "package.json scripts.build must be a nonempty string",
        ));
    }
    Ok(package)
}

fn node_manager<'a>(path: &Path, package: &'a Value) -> Result<&'a str> {
    let explicit = match package.get("packageManager") {
        Some(value) => {
            let value = value
                .as_str()
                .ok_or_else(|| Error::new("E_CONFIG_INVALID", "packageManager must be a string"))?;
            let manager = value.split('@').next().unwrap_or_default();
            if !matches!(manager, "npm" | "pnpm" | "bun") {
                return Err(Error::new(
                    "E_TOOLCHAIN_UNAVAILABLE",
                    format!("Unsupported package manager: {manager}"),
                ));
            }
            Some(manager)
        }
        None => None,
    };
    let npm = path.join("package-lock.json").exists() || path.join("npm-shrinkwrap.json").exists();
    let pnpm = path.join("pnpm-lock.yaml").exists();
    let bun = path.join("bun.lock").exists() || path.join("bun.lockb").exists();
    if let Some(manager) = explicit {
        return Ok(manager);
    }
    match (npm, pnpm, bun) {
        (true, true, _) | (true, _, true) | (_, true, true) => Err(Error::new(
            "E_CONFIG_INVALID",
            "Multiple package-manager lockfiles",
        )
        .hint("Set packageManager in package.json")),
        (false, true, false) => Ok("pnpm"),
        (false, false, true) => Ok("bun"),
        _ if path.join("yarn.lock").exists() => Err(Error::new(
            "E_TOOLCHAIN_UNAVAILABLE",
            "This frontend uses an unsupported package manager",
        )),
        _ => Ok("npm"),
    }
}

async fn run(program: &str, args: &[&str], directory: &Path) -> Result<()> {
    #[cfg(windows)]
    let executable = std::env::var_os("PATH")
        .and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|path| path.join(format!("{program}.cmd")))
                .find(|path| path.is_file())
        })
        .unwrap_or_else(|| PathBuf::from(program));
    #[cfg(not(windows))]
    let executable = program;
    let status = tokio::process::Command::new(executable)
        .args(args)
        .current_dir(directory)
        .stdin(Stdio::null())
        .stdout(Stdio::from(std::io::stderr()))
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .status()
        .await
        .map_err(|e| {
            Error::new(
                "E_TOOLCHAIN_UNAVAILABLE",
                format!("Cannot run {program}: {e}"),
            )
        })?;
    if !status.success() {
        return Err(Error::new(
            "E_BUILD_FAILED",
            format!("{program} {} failed ({status})", args.join(" ")),
        ));
    }
    Ok(())
}

pub(crate) async fn backend(root: &Path, source: &Path, manifest: &Manifest) -> Result<Vec<u8>> {
    let package = &manifest.package;
    let path = local_path(root, source)?;
    let source = path.is_dir();
    let file = if source {
        cargo_build(root, &path, manifest.network.is_some()).await?
    } else {
        path.clone()
    };
    let mut bytes = crate::pack::read_bounded(&file, crate::package::PACKAGE_LIMIT)
        .map_err(|e| Error::new("E_ARTIFACT_INVALID", e))?;
    if source {
        let routes = declared_routes(&bytes)?;
        let api_file = path.join("openapi.json");
        let document = match (routes, api_file.try_exists()?) {
            (Some(_), true) => {
                return Err(Error::new(
                    "E_CONFIG_INVALID",
                    "Choose one OpenAPI source: route metadata or openapi.json",
                ));
            }
            (Some(routes), false) => Some(openapi(&routes, package)?),
            (None, true) => {
                let api_file = local_path(root, &api_file)?;
                Some(
                    crate::pack::read_bounded(&api_file, 1024 * 1024)
                        .map_err(|e| Error::new("E_ARTIFACT_INVALID", e))?,
                )
            }
            (None, false) => None,
        };
        if let Some(document) = document {
            bytes = crate::pack::embedded_openapi(bytes, Some(&document))
                .map_err(|e| Error::new("E_ARTIFACT_INVALID", e))?;
        }
    }
    Ok(bytes)
}

fn wasi_sdk_hint() -> &'static str {
    if cfg!(windows) {
        "Install WASI SDK from https://github.com/WebAssembly/wasi-sdk/releases and set WASI_SDK_PATH to the extracted SDK root (containing bin and share/wasi-sysroot). In PowerShell:\n  $env:WASI_SDK_PATH = 'C:\\path\\to\\wasi-sdk'\nThen retry jade build."
    } else {
        "Install WASI SDK from https://github.com/WebAssembly/wasi-sdk/releases and set WASI_SDK_PATH to the extracted SDK root (containing bin and share/wasi-sysroot):\n  export WASI_SDK_PATH=\"/path/to/wasi-sdk\"\nThen retry jade build."
    }
}

#[derive(Default)]
struct CargoDiagnostics {
    wasi_target: bool,
    missing_c_toolchain: bool,
    missing_wasi_sysroot: bool,
    missing_rust_target: bool,
}

impl CargoDiagnostics {
    fn observe(&mut self, text: &str) {
        let text = text.to_ascii_lowercase();
        self.wasi_target |= text.contains("wasm32-wasi");
        self.missing_wasi_sysroot |= text.contains("environment variable wasi_sysroot not defined");
        for line in text.lines() {
            self.missing_rust_target |=
                line.contains("wasm32-wasip2") && line.contains("target may not be installed");
            self.missing_c_toolchain |= line.contains("failed to find tool")
                && (line.contains("\"clang\"") || line.contains("\"clang++\""));
            if let Some((_, detail)) = line.split_once("fatal error:")
                && (detail.contains("file not found")
                    || detail.contains("no such file or directory"))
            {
                let header = detail
                    .split([' ', '\t', '\'', '"', '<', '>', ':'])
                    .find(|part| !part.is_empty());
                self.missing_c_toolchain |= header.is_some_and(|header| {
                    [
                        "stdio.h",
                        "stdlib.h",
                        "string.h",
                        "stdint.h",
                        "stddef.h",
                        "stdbool.h",
                        "limits.h",
                        "errno.h",
                        "assert.h",
                        "math.h",
                        "time.h",
                        "iostream",
                        "vector",
                        "string",
                        "memory",
                        "cstddef",
                        "cstdio",
                        "cstdlib",
                        "cstdint",
                    ]
                    .contains(&header)
                });
            }
        }
    }

    fn merge(&mut self, other: Self) {
        self.wasi_target |= other.wasi_target;
        self.missing_c_toolchain |= other.missing_c_toolchain;
        self.missing_wasi_sysroot |= other.missing_wasi_sysroot;
        self.missing_rust_target |= other.missing_rust_target;
    }

    fn hint(&self) -> &'static str {
        if self.missing_rust_target {
            "Install the missing Rust target with: rustup target add wasm32-wasip2"
        } else if self.missing_wasi_sysroot || (self.wasi_target && self.missing_c_toolchain) {
            wasi_sdk_hint()
        } else {
            "Check the Cargo diagnostics above for the failing crate and error"
        }
    }
}

async fn forward_cargo_stderr(mut stderr: tokio::process::ChildStderr) -> Result<CargoDiagnostics> {
    let mut diagnostics = CargoDiagnostics::default();
    let mut output = tokio::io::stderr();
    let mut buffer = [0; 8192];
    let mut window = Vec::new();
    loop {
        let count = stderr.read(&mut buffer).await?;
        if count == 0 {
            break;
        }
        output.write_all(&buffer[..count]).await?;
        window.extend_from_slice(&buffer[..count]);
        diagnostics.observe(&String::from_utf8_lossy(&window));
        // Retain only a small overlap to recognize diagnostics split across reads.
        if window.len() > 2048 {
            window.drain(..window.len() - 2048);
        }
    }
    output.flush().await?;
    Ok(diagnostics)
}

async fn cargo_build(root: &Path, path: &Path, explicit_network: bool) -> Result<PathBuf> {
    let manifest = local_path(root, &path.join("Cargo.toml"))?;
    eprintln!("  Building  Rust HTTP API (wasm32-wasip2)");
    let mut command = tokio::process::Command::new("cargo");
    command
        .args([
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--manifest-path",
        ])
        .arg(&manifest)
        .current_dir(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    let mut child = command
        .spawn()
        .map_err(|e| Error::new("E_TOOLCHAIN_UNAVAILABLE", format!("Cannot run cargo: {e}")))?;
    let mut metadata = Vec::new();
    child
        .stdout
        .take()
        .unwrap()
        .take(4 * 1024 * 1024 + 1)
        .read_to_end(&mut metadata)
        .await?;
    if metadata.len() > 4 * 1024 * 1024 {
        return Err(Error::new("E_BUILD_FAILED", "Cargo metadata exceeds 4 MiB"));
    }
    if !child.wait().await?.success() {
        return Err(Error::new("E_BUILD_FAILED", "Cargo metadata failed"));
    }
    let metadata: Value =
        serde_json::from_slice(&metadata).map_err(|e| Error::new("E_BUILD_FAILED", e))?;
    let packages = metadata["packages"]
        .as_array()
        .ok_or_else(|| Error::new("E_BUILD_FAILED", "Cargo did not return packages"))?;
    let package = packages
        .iter()
        .find(|p| {
            p["manifest_path"]
                .as_str()
                .is_some_and(|p| Path::new(p) == manifest)
        })
        .ok_or_else(|| {
            Error::new(
                "E_CONFIG_INVALID",
                "Backend source must contain one Rust package",
            )
        })?;
    let id = package["id"].as_str().unwrap_or_default();
    let has_sdk = package["dependencies"]
        .as_array()
        .is_some_and(|deps| deps.iter().any(|d| d["name"] == "wasip2"));
    let cdylibs = package["targets"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|t| {
            t["crate_types"]
                .as_array()
                .is_some_and(|k| k.iter().any(|v| v == "cdylib"))
        })
        .count();
    if !has_sdk || cdylibs != 1 {
        return Err(Error::new(
            "E_CONFIG_INVALID",
            "Rust backend requires one cdylib and WASI HTTP bindings",
        )
        .hint("Start with jade create PATH --template api, or provide a prebuilt Component"));
    }
    let target_dir = root.join(BUILD_DIR).join("target");
    crate::pack::resolved_output(&target_dir).map_err(|e| Error::new("E_OUTPUT_CONFLICT", e))?;
    let mut command = tokio::process::Command::new("cargo");
    command
        .args([
            "build",
            "--release",
            "--lib",
            "--target",
            "wasm32-wasip2",
            "--message-format=json-render-diagnostics",
            "--manifest-path",
        ])
        .arg(&manifest)
        .arg("--target-dir")
        .arg(&target_dir)
        // Cargo tracks option_env! changes when switching manifest modes.
        // Override any parent value, including on an incremental rebuild.
        .env(
            "JADE_NETWORK_ADDRESSING",
            if explicit_network {
                "explicit"
            } else {
                "legacy"
            },
        )
        .current_dir(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    // Native C dependencies use the same installed WASI toolchain as Cargo.
    // Application-specific flags stay in the application's Cargo configuration.
    if let Some(sdk) = std::env::var_os("WASI_SDK_PATH") {
        let sdk = PathBuf::from(sdk);
        for (key, tool) in [
            ("CC_wasm32_wasip2", "clang"),
            ("AR_wasm32_wasip2", "llvm-ar"),
        ] {
            if std::env::var_os(key).is_none() {
                let tool = sdk.join("bin").join(if cfg!(windows) {
                    format!("{tool}.exe")
                } else {
                    tool.to_owned()
                });
                if !tool.is_file() {
                    return Err(Error::new(
                        "E_TOOLCHAIN_UNAVAILABLE",
                        format!("WASI_SDK_PATH is missing {}", tool.display()),
                    )
                    .hint(wasi_sdk_hint()));
                }
                command.env(key, tool);
            }
        }
    }
    let mut child = command
        .spawn()
        .map_err(|e| Error::new("E_TOOLCHAIN_UNAVAILABLE", e))?;
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let stderr = child.stderr.take().unwrap();
    let stdout = async {
        let mut output = None;
        let mut diagnostics = CargoDiagnostics::default();
        while let Some(line) = lines.next_line().await? {
            if line.len() > 4 * 1024 * 1024 {
                return Err(Error::new(
                    "E_BUILD_FAILED",
                    "Cargo diagnostic exceeds 4 MiB",
                ));
            }
            match serde_json::from_str::<Value>(&line) {
                Ok(message)
                    if message["reason"] == "compiler-artifact" && message["package_id"] == id =>
                {
                    for file in message["filenames"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                    {
                        if Path::new(file).extension().is_some_and(|ext| ext == "wasm") {
                            if output.is_some() {
                                return Err(Error::new(
                                    "E_BUILD_FAILED",
                                    "Cargo returned multiple backend Components",
                                ));
                            }
                            output = Some(PathBuf::from(file));
                        }
                    }
                }
                Ok(message) => {
                    if let Some(rendered) = message["message"]["rendered"].as_str() {
                        diagnostics.observe(rendered);
                        eprint!("{rendered}");
                    }
                }
                Err(_) => {
                    diagnostics.observe(&line);
                    eprintln!("{line}");
                }
            }
        }
        Ok((output, diagnostics))
    };
    let ((output, mut diagnostics), stderr_diagnostics) =
        tokio::try_join!(stdout, forward_cargo_stderr(stderr))?;
    diagnostics.merge(stderr_diagnostics);
    if !child.wait().await?.success() {
        return Err(
            Error::new("E_BUILD_FAILED", "Rust backend compilation failed")
                .hint(diagnostics.hint()),
        );
    }
    let output = output.ok_or_else(|| {
        Error::new(
            "E_BUILD_FAILED",
            "Cargo did not produce a backend Component",
        )
    })?;
    local_path(root, &output)
}

fn declared_routes(bytes: &[u8]) -> Result<Option<Value>> {
    let mut routes = None;
    for item in wasmparser::Parser::new(0).parse_all(bytes) {
        if let wasmparser::Payload::CustomSection(section) =
            item.map_err(|e| Error::new("E_ARTIFACT_INVALID", e))?
            && section.name() == "jade:routes"
        {
            if routes.is_some() || section.data().len() > 1024 * 1024 {
                return Err(Error::new(
                    "E_ARTIFACT_INVALID",
                    "Duplicate or oversized route declarations",
                ));
            }
            routes = Some(serde_json::from_slice(section.data()).map_err(|e| {
                Error::new("E_ARTIFACT_INVALID", format!("Invalid route metadata: {e}"))
            })?);
        }
    }
    Ok(routes)
}

fn openapi(routes: &Value, package: &Package) -> Result<Vec<u8>> {
    let routes = routes
        .as_array()
        .ok_or_else(|| Error::new("E_ARTIFACT_INVALID", "Route metadata must be an array"))?;
    let mut paths = serde_json::Map::new();
    for route in routes {
        let path = route["path"]
            .as_str()
            .ok_or_else(|| Error::new("E_ARTIFACT_INVALID", "Route has no path"))?;
        let method = route["method"]
            .as_str()
            .ok_or_else(|| Error::new("E_ARTIFACT_INVALID", "Route has no method"))?;
        let handler = route["handler"]
            .as_str()
            .ok_or_else(|| Error::new("E_ARTIFACT_INVALID", "Route has no handler"))?;
        let item = paths.entry(path.to_owned()).or_insert_with(|| json!({}));
        if item.get(method).is_some() {
            return Err(Error::new("E_ARTIFACT_INVALID", "Duplicate route"));
        }
        item[method] = json!({"operationId":handler,"summary":handler.replace('_'," "),
            "responses":{"200":{"description":"Success","content":{"application/json":{"schema":{}}}}}});
    }
    serde_json::to_vec(&json!({"openapi":"3.1.0","info":{"title":package.title.as_ref().unwrap_or(&package.name),"version":package.version},"paths":paths}))
        .map_err(|e|Error::new("E_ARTIFACT_INVALID",e))
}

/// Validate structure and the host's HTTP entry point without executing guest code.
pub(crate) fn validate_component(bytes: &[u8], version: &str, author: &str) -> Result<()> {
    let invalid = |message: &str| Error::new("E_ARTIFACT_INVALID", message);
    if bytes.get(..8) != Some(b"\0asm\x0d\0\x01\0") {
        return Err(invalid("Backend must be a WASM Component"));
    }
    let mut features = wasmparser::WasmFeatures::default();
    features.set(wasmparser::WasmFeatures::THREADS, false);
    wasmparser::Validator::new_with_features(features)
        .validate_all(bytes)
        .map_err(|e| invalid(&format!("Invalid backend Component: {e}")))?;
    let mut depth = 0;
    let mut document = None;
    for item in wasmparser::Parser::new(0).parse_all(bytes) {
        match item.map_err(|e| invalid(&e.to_string()))? {
            wasmparser::Payload::ModuleSection { .. }
            | wasmparser::Payload::ComponentSection { .. } => depth += 1,
            wasmparser::Payload::End(_) if depth > 0 => depth -= 1,
            wasmparser::Payload::CustomSection(section) if section.name() == "pishoo:signature" => {
                return Err(invalid("Backend must not embed a second signature"));
            }
            wasmparser::Payload::CustomSection(section) if section.name() == "pishoo:openapi" => {
                if depth != 0 || document.is_some() || section.data().len() > 1024 * 1024 {
                    return Err(invalid(
                        "OpenAPI must be one bounded top-level custom section",
                    ));
                }
                document = Some(section.data());
            }
            _ => {}
        }
    }
    let document: Value = serde_json::from_slice(document.ok_or_else(|| {
        invalid("Missing embedded OpenAPI; use the API template or provide a prepared Component")
    })?)
    .map_err(|e| invalid(&format!("Invalid OpenAPI JSON: {e}")))?;
    if !document["openapi"]
        .as_str()
        .is_some_and(|s| s.starts_with("3.1."))
        || document["info"]["version"] != version
        || document["info"]["title"]
            .as_str()
            .is_none_or(|s| s.trim().is_empty())
    {
        return Err(invalid(
            "OpenAPI requires version 3.1.x, an info.title and the package's info.version",
        ));
    }
    let paths = document["paths"]
        .as_object()
        .ok_or_else(|| invalid("OpenAPI paths must be an object"))?;
    let mut operation_ids = HashSet::new();
    let mut declared = Vec::<&str>::new();
    for (path, item) in paths {
        if !path.starts_with('/')
            || path.contains(['?', '#', '%', '\\'])
            || !valid_path_parameters(path)
            || path.contains("//")
            || path.chars().any(|c| c.is_whitespace() || c.is_control())
            || path.split('/').any(|s| s == "." || s == "..")
            || path.len() > 1024
            || (path != "/" && path.ends_with('/'))
            || item.get("$ref").is_some()
            || ["/api", "/app"]
                .iter()
                .any(|p| path == p || path.starts_with(&format!("{p}/")))
        {
            return Err(invalid(&format!("Unsupported OpenAPI path: {path}")));
        }
        if declared.iter().any(|other| {
            api_paths_overlap(other, path)
                && !more_specific(other, path)
                && !more_specific(path, other)
        }) {
            return Err(invalid("Overlapping OpenAPI paths"));
        }
        declared.push(path);
        if crate::identity::is_standard_author(author)
            && [
                "/std",
                "/sys",
                "/acl",
                "/contact",
                "/contacts",
                "/forward",
                "/file",
                "/pishoo",
            ]
            .iter()
            .any(|prefix| path == prefix || path.starts_with(&format!("{prefix}/")))
        {
            return Err(invalid(
                "Standard API paths conflict with a native namespace",
            ));
        }
        for method in [
            "get", "head", "post", "put", "patch", "delete", "options", "trace",
        ] {
            if let Some(operation) = item.get(method) {
                let id = operation["operationId"]
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| invalid("OpenAPI operationId is required"))?;
                if !operation_ids.insert(id)
                    || operation["summary"]
                        .as_str()
                        .is_none_or(|s| s.trim().is_empty())
                    || operation["responses"]
                        .as_object()
                        .is_none_or(|r| r.is_empty())
                {
                    return Err(invalid(
                        "OpenAPI operations require unique IDs, summaries and responses",
                    ));
                }
            }
        }
    }
    let wit_parser::decoding::DecodedWasm::Component(resolve, world) =
        wit_parser::decoding::decode(bytes)
            .map_err(|e| invalid(&format!("Cannot decode backend interface: {e}")))?
    else {
        return Err(invalid("Expected a Component interface"));
    };
    let world = &resolve.worlds[world];
    let mut handler = None;
    for item in world.exports.values() {
        if let wit_parser::WorldItem::Interface { id, .. } = item {
            let interface = &resolve.interfaces[*id];
            if interface.name.as_deref() == Some("incoming-handler") && wasi_http(&resolve, *id) {
                handler = Some(interface);
            }
        }
    }
    let handler =
        handler.ok_or_else(|| invalid("Backend must export wasi:http/incoming-handler@0.2.x"))?;
    let handle = handler
        .functions
        .get("handle")
        .ok_or_else(|| invalid("Missing HTTP handle function"))?;
    if handler.functions.len() != 1
        || handle.kind != wit_parser::FunctionKind::Freestanding
        || handle.result.is_some()
        || handle.params.len() != 2
        || !http_resource(&resolve, handle.params[0].1, "incoming-request")
        || !http_resource(&resolve, handle.params[1].1, "response-outparam")
    {
        return Err(invalid("HTTP handler has an incompatible signature"));
    }
    for item in world.imports.values() {
        let wit_parser::WorldItem::Interface { id, .. } = item else {
            return Err(invalid("Unsupported top-level backend import"));
        };
        let interface = &resolve.interfaces[*id];
        let package = &resolve.packages[interface
            .package
            .ok_or_else(|| invalid("Unnamed backend import"))?]
        .name;
        let interface_name = interface.name.as_deref().unwrap_or_default();
        let supported = if package.namespace == "wasi"
            && package
                .version
                .as_ref()
                .is_some_and(|v| v.major == 0 && v.minor == 2)
        {
            match package.name.as_str() {
                "http" => matches!(interface_name, "types" | "outgoing-handler"),
                "io" => matches!(interface_name, "poll" | "streams" | "error"),
                "clocks" => matches!(interface_name, "wall-clock" | "monotonic-clock"),
                "random" => matches!(interface_name, "random" | "insecure" | "insecure-seed"),
                "filesystem" => matches!(interface_name, "types" | "preopens"),
                "cli" => matches!(
                    interface_name,
                    "environment"
                        | "exit"
                        | "stdin"
                        | "stdout"
                        | "stderr"
                        | "terminal-input"
                        | "terminal-output"
                        | "terminal-stdin"
                        | "terminal-stdout"
                        | "terminal-stderr"
                ),
                _ => false,
            }
        } else {
            let identity = package.name == "identity"
                && package.version.as_ref().is_some_and(|v| {
                    v.major == 0
                        && ((v.minor == 1
                            && matches!(interface_name, "request-identity" | "signatures"))
                            || (v.minor == 2 && interface_name == "request-identity")
                            || (v.minor == 3 && v.patch == 0 && interface_name == "call-context"))
                });
            let execution = package.name == "execution"
                && interface_name == "runtime"
                && package
                    .version
                    .as_ref()
                    .is_some_and(|v| v.major == 0 && v.minor == 1 && v.patch == 0);
            let host = package.name == "host"
                && package.version.as_ref().is_some_and(|v| {
                    v.major == 1
                        && v.minor == 0
                        && v.patch == 0
                        && v.pre.is_empty()
                        && v.build.is_empty()
                })
                && matches!(interface_name, "identity" | "signatures" | "db" | "fs");
            package.namespace == "pishoo" && (identity || execution || host)
        };
        if !supported {
            return Err(invalid(&format!(
                "Unsupported host import: {}/{interface_name}",
                package
            )));
        }
    }
    Ok(())
}

fn wasi_http(resolve: &wit_parser::Resolve, interface: wit_parser::InterfaceId) -> bool {
    resolve.interfaces[interface].package.is_some_and(|id| {
        let name = &resolve.packages[id].name;
        name.namespace == "wasi"
            && name.name == "http"
            && name
                .version
                .as_ref()
                .is_some_and(|v| v.major == 0 && v.minor == 2)
    })
}
fn http_resource(resolve: &wit_parser::Resolve, mut ty: wit_parser::Type, name: &str) -> bool {
    // Types form a validated graph; aliases can occur before both the handle and resource.
    for _ in 0..resolve.types.len() {
        let wit_parser::Type::Id(id) = ty else {
            return false;
        };
        match resolve.types[id].kind {
            wit_parser::TypeDefKind::Type(alias) => ty = alias,
            wit_parser::TypeDefKind::Handle(wit_parser::Handle::Own(mut resource)) => {
                for _ in 0..resolve.types.len() {
                    match resolve.types[resource].kind {
                        wit_parser::TypeDefKind::Type(wit_parser::Type::Id(alias)) => {
                            resource = alias
                        }
                        wit_parser::TypeDefKind::Resource => {
                            return resolve.types[resource].name.as_deref() == Some(name)
                                && matches!(resolve.types[resource].owner,wit_parser::TypeOwner::Interface(owner) if resolve.interfaces[owner].name.as_deref()==Some("types") && wasi_http(resolve,owner));
                        }
                        _ => return false,
                    }
                }
                return false;
            }
            _ => return false,
        }
    }
    false
}

fn valid_path_parameters(path: &str) -> bool {
    if path
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or("")
        .contains(['{', '}'])
    {
        return false;
    }
    let mut names = HashSet::new();
    path.split('/').all(|segment| {
        if !segment.contains(['{', '}']) {
            return true;
        }
        let Some(name) = segment.strip_prefix('{').and_then(|v| v.strip_suffix('}')) else {
            return false;
        };
        !name.is_empty()
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && names.insert(name)
    })
}
// Within one provider a narrower template may coexist with its strict
// superset. Intersections where each side fixes a different segment remain
// ambiguous, even if one side happens to have more literal segments overall.
fn more_specific(narrow: &str, broad: &str) -> bool {
    let mut strict = false;
    for (left, right) in narrow.split('/').zip(broad.split('/')) {
        if left.starts_with('{') && !right.starts_with('{') {
            return false;
        }
        strict |= !left.starts_with('{') && right.starts_with('{');
    }
    strict
}

fn api_paths_overlap(left: &str, right: &str) -> bool {
    let mut right = right.split('/');
    for left in left.split('/') {
        let Some(right) = right.next() else {
            return false;
        };
        if left == right {
            continue;
        }
        if left.is_empty() || right.is_empty() {
            return false;
        }
        if !left.starts_with('{') && !right.starts_with('{') {
            return false;
        }
    }
    right.next().is_none()
}

#[cfg(test)]
#[path = "../tests/unit/project.rs"]
mod tests;
