//! Build and watch a dependency graph on a separate, ordinary development identity.
use std::path::PathBuf;
#[cfg(any(test, target_os = "linux", target_os = "macos"))]
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use serde_json::Value;
#[cfg(any(test, target_os = "linux", target_os = "macos"))]
use serde_json::json;
#[cfg(any(test, target_os = "linux", target_os = "macos"))]
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

pub(super) async fn run(path: PathBuf, fresh: bool, machine: bool) -> Result<Value> {
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (path, fresh, machine);
        Err(Error::new(
            "E_DEV_UNSUPPORTED",
            "Local development publishing requires Linux or macOS",
        ))
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let home = crate::identity::home()?;
        let (project, config) = crate::project::read(&path)?;
        let host = crate::identity::select(config.package.author.as_deref()).await?;
        let profile = home
            .resolve_identity_profile_exactly(&host)
            .await
            .map_err(|error| match error {
                genmeta_identity::home::ssl::ResolveIdentityProfileError::ExactNotFound {
                    ..
                } => {
                    let name = host
                        .strip_suffix(genmeta_identity::home::DHTTP_SUFFIX)
                        .unwrap_or(&host);
                    Error::new(
                        "E_IDENTITY_UNAVAILABLE",
                        format!("Development identity {name} is not set up yet."),
                    )
                    .hint(format!(
                        "Run `genmeta identity apply {name}`, then retry `jade run`."
                    ))
                }
                error => Error::new("E_IDENTITY_UNAVAILABLE", error),
            })?;
        validate_host(&profile).await?;
        let profile = profile.path().canonicalize()?;
        if profile.to_str().is_none() {
            return Err(Error::new(
                "E_IDENTITY_UNAVAILABLE",
                "The development identity path must be UTF-8",
            ));
        }
        let data_directory = data_directory(&profile, &config.package.name, &host);
        projects(&project, &host)?;
        prepare_host(&profile).await?;
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let mut stop = std::pin::pin!(async {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => (),
                _ = terminate.recv() => (),
            }
        });
        let mut previous = None;
        let mut installed_dependencies = None;
        let mut published = false;
        let mut reset_data = fresh;
        let mut last_error = None;
        loop {
            let build_candidate = async {
                let (locals, remote) = projects(&project, &host)?;
                let fingerprint = graph_fingerprint(&locals)?;
                if previous.as_ref() == Some(&fingerprint) {
                    return Ok(None);
                }
                previous = Some(fingerprint.clone());
                check_development_host(&locals).await?;
                if installed_dependencies.as_ref() != Some(&remote) {
                    install_dependencies(&profile, &host, &remote).await?;
                    installed_dependencies = Some(remote);
                }
                let staged = tempfile::tempdir()?;
                let staging_root = staged.path().canonicalize()?;
                let mut packages = Vec::new();
                let mut reports = Vec::new();
                for (index, (name, path)) in locals.iter().enumerate() {
                    eprintln!("Building  {name}");
                    let (name, files) = build(path, &host).await?;
                    let package = stage_package(staging_root.join(index.to_string()), &files)?;
                    reports.push(package_report(&profile, &host, &name, &package, &files)?);
                    packages.push(package);
                }
                if graph_fingerprint(&locals)? != fingerprint {
                    previous = None;
                    return Ok(None);
                }
                Ok::<_, Error>(Some((staged, packages, reports)))
            };
            let candidate = tokio::select! {
                _ = &mut stop => break,
                candidate = build_candidate => candidate,
            };
            let result = match candidate {
                Ok(None) => Ok(()),
                Ok(Some((staged, packages, reports))) => {
                    async {
                        if reset_data {
                            archive_data(&profile, &reports)?;
                            reset_data = false;
                        }
                        // Wait for the host's batch transaction to finish before acting on a stop signal.
                        install_batch(&pishoo_executable(), &profile, staged.path(), &packages).await?;
                        for report in reports {
                            if machine {
                                eprintln!("{}", json!({"command":"run","event":"published","result":crate::display::output(report)}));
                            } else {
                                eprintln!("Installed {}", report["name"].as_str().unwrap());
                                for key in ["api", "app"] {
                                    if let Some(url) = report[key].as_str() {
                                        eprintln!("{key}  {}", crate::display::identity(url));
                                    }
                                }
                            }
                        }
                        if !published {
                            eprintln!("Watching local projects. Ctrl+C stops watching; installed packages and data remain.");
                        }
                        published = true;
                        Ok(())
                    }.await
                }
                Err(error) => Err(error),
            };
            if let Err(error) = result {
                if previous.is_none()
                    || (!published
                        && matches!(
                            error.code,
                            "E_INSTALL_FAILED" | "E_HOST_UNAVAILABLE" | "E_IDENTITY_UNAVAILABLE"
                        ))
                {
                    return Err(error);
                }
                let message = if machine {
                    json!({"command":"run","event":"not_applied","error":crate::display::output(error.json())}).to_string()
                } else {
                    let mut message = format!(
                        "error[{}]: {}",
                        error.code,
                        crate::display::identity(&error.message)
                    );
                    if let Some(hint) = &error.hint {
                        message.push_str(&format!("\nhint: {}", crate::display::identity(hint)));
                    }
                    message
                };
                if last_error.as_ref() != Some(&message) {
                    eprintln!("{message}");
                }
                last_error = Some(message);
            } else {
                last_error = None;
            }
            tokio::select! {
                _ = &mut stop => break,
                _ = tokio::time::sleep(std::time::Duration::from_millis(500)) => (),
            }
        }
        Ok(json!({"stopped": true, "removed": false, "data_directory": data_directory}))
    }
}

#[cfg(any(test, target_os = "linux", target_os = "macos"))]
async fn build(path: &Path, host: &str) -> Result<(String, BTreeMap<String, Vec<u8>>)> {
    let (project, config) = crate::project::read(path)?;
    let author = crate::identity::normalize(config.package.author.as_deref().unwrap_or(host))?;
    let files = crate::pack::build_files(
        &project,
        &config,
        &author,
        &project
            .join(crate::project::BUILD_DIR)
            .join(".development-files"),
    )
    .await?;
    Ok((config.package.name, files))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn check_development_host(locals: &BTreeMap<String, PathBuf>) -> Result<()> {
    let mut requirements = Vec::new();
    for path in locals.values() {
        if let Some(raw) = crate::project::read_manifest(path)?
            .1
            .package
            .pishoo_version
        {
            let (_, requirement) = crate::package::host_requirement(&raw).ok_or_else(|| {
                Error::new("E_CONFIG_INVALID", "Invalid pishoo-version requirement")
            })?;
            requirements.push((raw, requirement));
        }
    }
    if requirements.is_empty() {
        return Ok(());
    }
    let output = tokio::process::Command::new(pishoo_executable())
        .arg("--version")
        .output()
        .await
        .map_err(|e| Error::new("E_HOST_UNAVAILABLE", e))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let actual = stdout
        .trim()
        .strip_prefix("pishoo ")
        .filter(|_| output.status.success())
        .and_then(jade_waz::version::release)
        .ok_or_else(|| Error::new("E_HOST_UNAVAILABLE", "Could not verify Pishoo version"))?;
    if let Some((raw, _)) = requirements.iter().find(|(_, rule)| !rule.matches(&actual)) {
        return Err(Error::new(
            "E_INSTALL_FAILED",
            format!("Incompatible Pishoo version: requirement {raw}, found {actual}"),
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn pishoo_executable() -> std::ffi::OsString {
    std::env::var_os("PISHOO_BIN").unwrap_or_else(|| "pishoo".into())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn stage_package(directory: PathBuf, files: &BTreeMap<String, Vec<u8>>) -> Result<Value> {
    if directory.to_str().is_none() {
        return Err(Error::new(
            "E_ARTIFACT_INVALID",
            "Development staging paths must be UTF-8",
        ));
    }
    let manifest = crate::archive::waz_manifest(files)
        .map_err(|error| Error::new("E_ARTIFACT_INVALID", error))?;
    std::fs::create_dir(&directory)?;
    let wasm = if let Some(bytes) = crate::archive::waz_backend(files) {
        let path = directory.join("lib.wasm");
        std::fs::write(&path, bytes)?;
        Some(path)
    } else {
        None
    };
    let app = if files.contains_key("web/index.html") {
        let path = directory.join("app");
        std::fs::create_dir(&path)?;
        for (name, contents) in files {
            let Some(relative) = name.strip_prefix("web/") else {
                continue;
            };
            let relative = Path::new(relative);
            if relative.as_os_str().is_empty()
                || relative
                    .components()
                    .any(|part| !matches!(part, std::path::Component::Normal(_)))
            {
                return Err(Error::new(
                    "E_ARTIFACT_INVALID",
                    "Invalid development resource path",
                ));
            }
            let target = path.join(relative);
            std::fs::create_dir_all(target.parent().unwrap())?;
            std::fs::write(target, contents)?;
        }
        Some(path)
    } else {
        None
    };
    let mut staged = json!({
        "name": manifest["package"]["name"],
        "author": manifest["package"]["author"],
        "version": manifest["package"]["version"],
        "wasm": wasm,
        "app": app,
        "dependencies": manifest["dependencies"],
    });
    if let Some(floor) = manifest["package"].get("pishoo-version") {
        staged["pishoo_version"] = floor.clone();
    }
    Ok(staged)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn install_batch(
    executable: &std::ffi::OsStr,
    profile: &Path,
    directory: &Path,
    packages: &[Value],
) -> Result<()> {
    let manifest = directory.join("manifest.json");
    let body =
        serde_json::to_vec(packages).map_err(|error| Error::new("E_ARTIFACT_INVALID", error))?;
    std::fs::write(&manifest, body)?;
    let output = tokio::process::Command::new(executable)
        .args(["dev-install", "--profile"])
        .arg(profile)
        .arg("--manifest")
        .arg(manifest)
        .process_group(0)
        .output()
        .await
        .map_err(|error| Error::new("E_HOST_UNAVAILABLE", error))?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        return Err(Error::new(
            "E_INSTALL_FAILED",
            format!(
                "pishoo dev-install exited with {}: {}",
                output.status,
                detail.trim()
            ),
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn data_directory(profile: &Path, name: &str, author: &str) -> PathBuf {
    let root = profile.join(".volume");
    if crate::identity::is_standard_author(author) && !name.starts_with("std/") {
        root.join("std").join(name)
    } else {
        root.join(name)
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn package_report(
    profile: &Path,
    host: &str,
    name: &str,
    package: &Value,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<Value> {
    let author = package["author"].as_str().unwrap();
    let has_api = !package["wasm"].is_null();
    let has_app = !package["app"].is_null();
    let mut report = json!({
        "name": name,
        "host": host,
        "has_api": has_api,
        "has_app": has_app,
        "data_directory": data_directory(profile, name, author),
    });
    if has_api {
        let bytes = crate::archive::waz_backend(files)
            .ok_or_else(|| Error::new("E_ARTIFACT_INVALID", "Missing backend"))?;
        let document = wasmparser::Parser::new(0)
            .parse_all(bytes)
            .find_map(|payload| match payload {
                Ok(wasmparser::Payload::CustomSection(section))
                    if section.name() == "pishoo:openapi" =>
                {
                    Some(section.data())
                }
                _ => None,
            })
            .ok_or_else(|| Error::new("E_ARTIFACT_INVALID", "Missing backend OpenAPI"))?;
        let document: Value = serde_json::from_slice(document)
            .map_err(|error| Error::new("E_ARTIFACT_INVALID", error))?;
        let path = document["paths"]
            .as_object()
            .and_then(|paths| paths.keys().next())
            .ok_or_else(|| Error::new("E_ARTIFACT_INVALID", "Missing API path"))?;
        let base = if crate::identity::is_standard_author(author) {
            "/std".to_owned()
        } else {
            format!("/{name}")
        };
        report["api"] = format!("https://{host}{base}{path}").into();
    }
    if has_app {
        report["app"] = format!(
            "https://{host}/app/{}/",
            name.strip_prefix("std/").unwrap_or(name)
        )
        .into();
    }
    Ok(report)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn archive_data(profile: &Path, reports: &[Value]) -> Result<()> {
    use std::io::ErrorKind;

    use rustix::fs::{FlockOperation, flock};

    let owner = profile.metadata()?;
    let root = private_directory(profile, &owner)?;
    flock(&root, FlockOperation::LockExclusive).map_err(std::io::Error::from)?;
    let volume = profile.join(".volume");
    let volume_handle = private_directory(&volume, &owner)?;
    flock(&volume_handle, FlockOperation::LockExclusive).map_err(std::io::Error::from)?;
    for report in reports {
        let data = Path::new(report["data_directory"].as_str().ok_or_else(|| {
            Error::new("E_OUTPUT_CONFLICT", "Development data path is not UTF-8")
        })?);
        if let Err(error) = data.symlink_metadata() {
            if error.kind() == ErrorKind::NotFound {
                continue;
            }
            return Err(error.into());
        }
        let parent = data.parent().unwrap();
        let mut directory = volume.clone();
        for part in parent.strip_prefix(&volume).unwrap().components() {
            directory.push(part);
            private_directory(&directory, &owner)?;
        }
        private_directory(data, &owner)?;
        let name = data.file_name().unwrap().to_string_lossy();
        let archived = tempfile::Builder::new()
            .prefix(&format!(".{name}-previous-"))
            .tempdir_in(parent)?;
        std::fs::rename(data, archived.path())?;
        let _ = archived.keep();
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn private_directory(path: &Path, owner: &std::fs::Metadata) -> Result<std::fs::File> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let created = match std::fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => true,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(error) => return Err(error.into()),
    };
    let file = std::fs::File::from(
        rustix::fs::open(
            path,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(std::io::Error::from)?,
    );
    if created && unsafe { libc::geteuid() } == 0 {
        use std::os::fd::AsRawFd;
        if unsafe { libc::fchown(file.as_raw_fd(), owner.uid(), owner.gid()) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    let metadata = file.metadata()?;
    if metadata.uid() != owner.uid() || metadata.mode() & 0o022 != 0 {
        return Err(Error::new(
            "E_OUTPUT_CONFLICT",
            "Development directories must belong to the identity owner and not be writable by other users",
        ));
    }
    Ok(file)
}

#[cfg(any(test, target_os = "linux", target_os = "macos"))]
fn satisfies(actual: &str, requirement: &str) -> bool {
    jade_waz::version::satisfies(actual, requirement)
}

// Local paths resolve against the manifest that declares them, including nested dependencies.
#[cfg(any(test, target_os = "linux", target_os = "macos"))]
fn projects(root: &Path, host: &str) -> Result<(BTreeMap<String, PathBuf>, Vec<Value>)> {
    let (_, manifest) = crate::project::read_manifest(root)?;
    if let Some(author) = manifest.package.author
        && crate::identity::normalize(&author)? != host
    {
        return Err(Error::new(
            "E_IDENTITY_MISMATCH",
            "The project author changed while running",
        )
        .hint("Restart jade run after changing package.author to use the new identity."));
    }
    fn visit(
        path: &Path,
        visited: &mut BTreeSet<PathBuf>,
        locals: &mut BTreeMap<String, PathBuf>,
        remote: &mut BTreeMap<(String, String), Value>,
    ) -> Result<()> {
        let (root, manifest) = crate::project::read(path)?;
        if !visited.insert(root.clone()) {
            return Ok(());
        }
        if visited.len() > 100 {
            return Err(Error::new(
                "E_CONFIG_INVALID",
                "A local installation batch can contain at most 100 packages",
            ));
        }
        let name = &manifest.package.name;
        if let Some(previous) = locals.get(name)
            && previous != &root
        {
            return Err(Error::new(
                "E_CONFIG_INVALID",
                format!("Multiple local projects named {name}"),
            ));
        }
        locals.insert(name.clone(), root.clone());
        for dependency in &manifest.dependencies {
            if let Some(path) = &dependency.path {
                let path = root.join(path);
                let (_, local) = crate::project::read(&path)?;
                if local.package.name != dependency.name
                    || !satisfies(&local.package.version, &dependency.version)
                {
                    return Err(Error::new(
                        "E_CONFIG_INVALID",
                        format!(
                            "Local dependency {} does not match name/version",
                            dependency.name
                        ),
                    ));
                }
                visit(&path, visited, locals, remote)?;
            } else {
                remote.insert(
                    (dependency.name.clone(), dependency.version.clone()),
                    json!({"name":dependency.name,"version":dependency.version}),
                );
            }
        }
        Ok(())
    }
    let mut locals = BTreeMap::new();
    let mut remote = BTreeMap::new();
    visit(root, &mut BTreeSet::new(), &mut locals, &mut remote)?;
    let mut external = Vec::new();
    for ((name, version), dependency) in remote {
        if let Some(path) = locals.get(&name) {
            let (_, project) = crate::project::read_manifest(path)?;
            if !satisfies(&project.package.version, &version) {
                return Err(Error::new(
                    "E_CONFIG_INVALID",
                    format!("Local dependency {name} does not match version {version}"),
                ));
            }
        } else {
            external.push(dependency);
        }
    }
    Ok((locals, external))
}

#[cfg(any(test, target_os = "linux", target_os = "macos"))]
fn graph_fingerprint(projects: &BTreeMap<String, PathBuf>) -> Result<Vec<u8>> {
    let mut digest = Sha256::new();
    for (name, path) in projects {
        digest.update(name.as_bytes());
        digest.update(path.as_os_str().as_encoded_bytes());
        digest.update(source_fingerprint(path)?);
    }
    Ok(digest.finalize().to_vec())
}

#[cfg(any(test, target_os = "linux", target_os = "macos"))]
async fn validate_host(profile: &genmeta_identity::home::IdentityProfile) -> Result<()> {
    let name = profile
        .name()
        .strip_suffix(genmeta_identity::home::DHTTP_SUFFIX)
        .unwrap_or(profile.name());
    let unavailable = |detail: String| {
        Error::new(
            "E_IDENTITY_UNAVAILABLE",
            format!("Development identity {name} needs ordinary hosting credentials: {detail}"),
        )
        .hint(format!(
            "Run `genmeta identity apply {name}`, then retry `jade run`."
        ))
    };
    // An existing profile may contain only a pending developer request or code-signing
    // credentials. Pishoo discovers ordinary SSL identities, not profile directories.
    let certificates = profile
        .load_certificates()
        .await
        .map_err(|error| unavailable(error.to_string()))?;
    let key = profile
        .load_private_key()
        .await
        .map_err(|error| unavailable(error.to_string()))?;
    let ski = dhttp_identity::identity::extract_dhttp_subject_key_identifier(&certificates)
        .map_err(|error| unavailable(error.to_string()))?;
    if ski.chain().usage() != dhttp_identity::certificate::CertificateUsage::ClientAndServer {
        return Err(unavailable(
            "a ClientAndServer certificate is required".into(),
        ));
    }
    rustls::sign::CertifiedKey::from_der(
        certificates,
        key,
        &rustls::crypto::ring::default_provider(),
    )
    .map_err(|error| unavailable(error.to_string()))?;
    // The host refreshes OCSP when loading this identity; no network setup is needed here.
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn prepare_host(profile: &Path) -> Result<()> {
    // Reuse the existing daemon; this subprocess only writes its normal identity configuration.
    let output = tokio::process::Command::new(pishoo_executable())
        .arg("configure")
        .arg("--profile")
        .arg(profile)
        .args(["--listen", "all"])
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|e| Error::new("E_HOST_UNAVAILABLE", e))?;
    if !output.status.success() {
        return Err(Error::new(
            "E_HOST_UNAVAILABLE",
            String::from_utf8_lossy(&output.stderr),
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn install_dependencies(profile: &Path, host: &str, dependencies: &[Value]) -> Result<()> {
    if dependencies.is_empty() {
        return Ok(());
    }
    crate::upload::init_network()
        .await
        .map_err(|e| Error::new("E_HOST_UNAVAILABLE", e))?;
    let endpoint = genmeta_identity::endpoint::load_with_ocsp(profile)
        .await
        .map_err(|e| Error::new("E_IDENTITY_UNAVAILABLE", e))?;
    install_from_host(&endpoint, host, dependencies).await
}

#[cfg(any(test, target_os = "linux", target_os = "macos"))]
async fn install_from_host(
    endpoint: &dhttp::Endpoint,
    host: &str,
    dependencies: &[Value],
) -> Result<()> {
    use http_body_util::BodyExt;
    let local = endpoint
        .local_authority()
        .map_err(|e| Error::new("E_IDENTITY_UNAVAILABLE", e))?
        .ok_or_else(|| Error::new("E_IDENTITY_UNAVAILABLE", "missing local identity"))?;
    let owner =
        dhttp_identity::identity::extract_dhttp_subject_key_identifier(local.certificates())
            .map_err(|e| Error::new("E_IDENTITY_UNAVAILABLE", e))?
            .owner_hash()
            .clone();
    // Ranges are constraints, never install targets. Validate all of them
    // before issuing an exact install, even when another local caller pins the Lib.
    let mut ranges = Vec::new();
    let mut pins = Vec::new();
    for item in dependencies {
        use jade_waz::version::Requirement;
        let raw = item["version"].as_str().unwrap_or_default();
        match Requirement::dependency(raw) {
            Some(Requirement::Exact(version)) => {
                let mut target = item.clone();
                target["version"] = version.to_string().into();
                pins.push(target);
            }
            Some(Requirement::Range(_)) => ranges.push(item),
            None => {
                return Err(Error::new(
                    "E_CONFIG_INVALID",
                    "Invalid dependency requirement",
                ));
            }
        }
    }
    if dependencies.is_empty() {
        return Ok(());
    }
    let list = async {
        let uri = format!("https://{host}/std/sys/pkg/list")
            .parse()
            .map_err(|e| Error::new("E_HOST_UNAVAILABLE", e))?;
        let response = endpoint
            .get(uri)
            .owner(owner.clone())
            .await
            .map_err(|e| Error::new("E_HOST_UNAVAILABLE", e))?;
        let status = response.status();
        let version = if status == http::StatusCode::OK {
            genmeta_identity::management::HostVersion::from_list(response.headers())
                .map_err(|e| Error::new("E_HOST_UNAVAILABLE", e))?
        } else {
            Default::default()
        };
        let data = http_body_util::Limited::new(response.into_body(), 4 * 1024 * 1024)
            .collect()
            .await
            .map_err(|e| Error::new("E_INSTALL_FAILED", e))?
            .to_bytes();
        if status != http::StatusCode::OK {
            return Err(Error::new(
                "E_INSTALL_FAILED",
                format!(
                    "Package list: HTTP {status}: {}",
                    String::from_utf8_lossy(&data)
                ),
            ));
        }
        let installed = serde_json::from_slice::<Vec<Value>>(&data)
            .map_err(|e| Error::new("E_INSTALL_FAILED", e))?;
        Ok((installed, version))
    };
    let (installed, version) = tokio::time::timeout(std::time::Duration::from_secs(30), list)
        .await
        .map_err(|e| Error::new("E_HOST_UNAVAILABLE", e))??;
    for dep in ranges {
        let expected = dep["version"].as_str().unwrap();
        let matches = installed.iter().any(|row| {
            row["name"] == dep["name"]
                && row["version"]
                    .as_str()
                    .is_some_and(|v| satisfies(v, expected))
        });
        if !matches {
            return Err(Error::new(
                "E_INSTALL_FAILED",
                format!("Install a matching release before running: {dep}"),
            ));
        }
    }
    for dependency in pins {
        let operation = async {
            let uri: http::Uri = format!("https://{host}/std/sys/pkg/install")
                .parse()
                .map_err(|e| Error::new("E_HOST_UNAVAILABLE", e))?;
            let bytes =
                serde_json::to_vec(&dependency).map_err(|e| Error::new("E_CONFIG_INVALID", e))?;
            let (upload, receive) = version
                .apply(endpoint.post(uri).owner(owner.clone()))
                .header(
                    http::header::CONTENT_TYPE,
                    http::HeaderValue::from_static("application/json"),
                )
                .body(http_body_util::Full::new(bytes::Bytes::from(bytes)))
                .await
                .map_err(|e| Error::new("E_HOST_UNAVAILABLE", e))?;
            let (_, response) =
                tokio::try_join!(upload, receive).map_err(|e| Error::new("E_INSTALL_FAILED", e))?;
            let status = response.status();
            if status == http::StatusCode::OK {
                version.verify(response.headers()).map_err(|e| {
                    Error::new(
                        "E_INSTALL_FAILED",
                        format!("{e}; installation outcome unknown"),
                    )
                })?;
            }
            let bytes = http_body_util::Limited::new(response.into_body(), 1024 * 1024)
                .collect()
                .await
                .map_err(|e| Error::new("E_INSTALL_FAILED", e))?
                .to_bytes();
            if status != http::StatusCode::OK {
                return Err(Error::new(
                    "E_INSTALL_FAILED",
                    format!(
                        "{dependency}: HTTP {status}: {}",
                        String::from_utf8_lossy(&bytes)
                    ),
                ));
            }
            let installed: Value =
                serde_json::from_slice(&bytes).map_err(|e| Error::new("E_INSTALL_FAILED", e))?;
            if installed["name"] != dependency["name"]
                || installed["version"] != dependency["version"]
            {
                return Err(Error::new(
                    "E_INSTALL_FAILED",
                    "Host returned a different dependency version",
                ));
            }
            Ok(())
        };
        tokio::time::timeout(std::time::Duration::from_secs(120), operation)
            .await
            .map_err(|e| Error::new("E_INSTALL_FAILED", e))??;
    }
    Ok(())
}

#[cfg(any(test, target_os = "linux", target_os = "macos"))]
fn source_fingerprint(root: &Path) -> Result<Vec<u8>> {
    let canonical_root = root.canonicalize()?;
    let root = canonical_root.as_path();
    fn collect(
        root: &Path,
        directory: &Path,
        files: &mut BTreeMap<PathBuf, Vec<u8>>,
        remaining: &mut usize,
        frontend_output: Option<&Path>,
    ) -> Result<()> {
        for entry in std::fs::read_dir(directory)? {
            let entry = entry?;
            let path = entry.path();
            let name = entry.file_name();
            if matches!(
                name.to_str(),
                Some(".git" | "target" | "node_modules" | "build" | ".jade" | ".DS_Store")
            ) {
                continue;
            }
            if frontend_output == Some(path.as_path()) {
                continue;
            }
            let kind = entry.file_type()?;
            let relative = path
                .strip_prefix(root)
                .map_err(|e| Error::new("E_ARTIFACT_INVALID", e))?
                .to_path_buf();
            if kind.is_dir() {
                collect(root, &path, files, remaining, frontend_output)?;
            } else if kind.is_file() {
                if files.len() >= 20_000 {
                    return Err(Error::new(
                        "E_ARTIFACT_INVALID",
                        "Project watcher exceeds 20000 files",
                    ));
                }
                let bytes = crate::pack::read_bounded(&path, (*remaining).min(64 * 1024 * 1024))
                    .map_err(|e| Error::new("E_ARTIFACT_INVALID", e))?;
                *remaining -= bytes.len();
                files.insert(relative, bytes);
            } else if kind.is_symlink() {
                files.insert(
                    relative,
                    std::fs::read_link(&path)?
                        .as_os_str()
                        .as_encoded_bytes()
                        .to_vec(),
                );
            }
        }
        Ok(())
    }
    let frontend_output = crate::project::read(root)
        .ok()
        .and_then(|(project, config)| {
            let source = project.join(config.frontend?);
            let bytes =
                crate::pack::read_bounded(&source.join("package.json"), 1024 * 1024).ok()?;
            let package: Value = serde_json::from_slice(&bytes).ok()?;
            package["scripts"]["build"]
                .is_string()
                .then(|| source.join("dist"))
        });
    let mut files = BTreeMap::new();
    collect(
        root,
        root,
        &mut files,
        &mut (256 * 1024 * 1024),
        frontend_output.as_deref(),
    )?;
    let mut digest = Sha256::new();
    for (path, bytes) in files {
        digest.update(path.as_os_str().as_encoded_bytes());
        digest.update([0]);
        digest.update(Sha256::digest(bytes));
    }
    Ok(digest.finalize().to_vec())
}

#[cfg(test)]
#[path = "../tests/unit/run.rs"]
mod tests;
