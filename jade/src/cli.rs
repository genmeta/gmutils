//! Project commands and atomic template creation.
use std::{fs, path::PathBuf};

use serde_json::{Value, json};

use crate::error::{Error, Result};

#[derive(clap::ValueEnum, Debug, Clone, Copy)]
pub(super) enum Template {
    Static,
    Web,
    Api,
    Fullstack,
}

#[derive(clap::Subcommand, Debug)]
pub(super) enum Command {
    /// Create a project in a new directory
    #[command(
        version,
        after_help = "Examples:\n  jade create hello                             # Vite frontend + Rust API (default)\n  jade create website --template static         # Static HTML\n  jade create frontend --template web           # Vite frontend\n  jade create service --template api            # Rust HTTP API\n  jade create application --template fullstack  # Frontend calling a Rust API\n\nAPI and fullstack templates include GET /whoami."
    )]
    Create {
        path: PathBuf,
        /// Package name, independent of the directory name
        #[arg(long)]
        name: Option<String>,
        /// Initial source files to generate
        #[arg(long, value_enum, default_value = "fullstack")]
        template: Template,
    },
    /// Build sources or declared artifacts into an unsigned package
    #[command(version)]
    Build {
        /// Project directory or Jade configuration file
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Package output file (default build/NAME-VERSION.waz)
        #[arg(short, long, value_name = "FILE.waz")]
        output: Option<PathBuf>,
        /// Replace an existing explicit output file
        #[arg(long, requires = "output")]
        overwrite: bool,
    },
    /// Build and install a WAZ persistently on a local or remote Pishoo identity
    #[command(
        version,
        after_help = "Examples:\n  jade deploy\n  jade deploy dev.alex.chen --id bob.lee\n  jade deploy dev.alex.chen --path build/hello-0.1.0.waz"
    )]
    Deploy(Deployment),
    /// Remove the exact unsigned development release, retaining data and dependencies
    #[command(
        version,
        after_help = "Examples:\n  jade undeploy\n  jade undeploy dev.alex.chen --id bob.lee\n  jade undeploy --path build/hello-0.1.0.waz"
    )]
    Undeploy(Deployment),
    /// Sign and publish a built package; never rebuild sources
    #[command(version)]
    Publish {
        /// Project directory, jade.toml, or a built FILE.waz
        #[arg(default_value = ".", value_name = "PATH")]
        file: PathBuf,
        /// Account email used only when developer setup is needed
        #[arg(long)]
        email: Option<String>,
        /// Developer certificate sequence for signing and upload
        #[arg(long)]
        signing_sequence: Option<u32>,
    },
}

#[derive(clap::Args, Debug)]
pub(super) struct Deployment {
    /// Target identity (default: the local caller)
    target: Option<String>,
    /// Caller (default: DHTTP default with TARGET, local WAZ author without TARGET)
    #[arg(long, value_name = "NAME")]
    id: Option<String>,
    /// Project directory, jade.toml, or an existing unsigned FILE.waz
    #[arg(short, long, default_value = ".")]
    path: PathBuf,
}

impl Command {
    pub(super) fn name(&self) -> &'static str {
        match self {
            Self::Create { .. } => "create",
            Self::Build { .. } => "build",
            Self::Publish { .. } => "publish",
            Self::Deploy(_) => "deploy",
            Self::Undeploy(_) => "undeploy",
        }
    }
}
pub(super) async fn run(command: Command, machine: bool) -> Result<Value> {
    match command {
        Command::Create {
            path,
            name,
            template,
        } => create(path, name, template),
        Command::Build {
            path,
            output,
            overwrite,
        } => crate::pack::run(path, output, overwrite).await,
        Command::Deploy(Deployment { path, target, id }) => {
            crate::deploy::run(
                crate::deploy::Action::Deploy,
                path,
                target.as_deref(),
                id.as_deref(),
            )
            .await
        }
        Command::Undeploy(Deployment { path, target, id }) => {
            crate::deploy::run(
                crate::deploy::Action::Undeploy,
                path,
                target.as_deref(),
                id.as_deref(),
            )
            .await
        }
        Command::Publish {
            file,
            email,
            signing_sequence,
        } => crate::upload::run(file, email, signing_sequence, machine).await,
    }
}

fn create(path: PathBuf, name: Option<String>, template: Template) -> Result<Value> {
    crate::pack::reject_url(path.as_os_str()).map_err(|e| Error::new("E_CONFIG_INVALID", e))?;
    let name = name
        .or_else(|| {
            path.file_name()
                .and_then(|name| name.to_str())
                .map(str::to_owned)
        })
        .ok_or_else(|| {
            Error::new(
                "E_CONFIG_INVALID",
                "Specify --name for this project directory",
            )
        })?;
    if !crate::pack::valid_id(&format!("jade-template.dhttp.net/{name}")) {
        return Err(Error::new("E_CONFIG_INVALID","Package name must contain at most 63 lowercase letters, digits, hyphens or slash separators; each segment must start with a letter").hint("Use --name to choose a package name independently of the directory"));
    }
    if fs::symlink_metadata(&path).is_ok() {
        return Err(Error::new(
            "E_OUTPUT_CONFLICT",
            "Project path already exists; use a new path",
        ));
    }
    let path =
        crate::pack::resolved_output(&path).map_err(|e| Error::new("E_OUTPUT_CONFLICT", e))?;
    let parent = path
        .parent()
        .ok_or_else(|| Error::new("E_CONFIG_INVALID", "Project path has no parent"))?;
    let parent = fs::canonicalize(parent).map_err(|e| {
        Error::new(
            "E_CONFIG_INVALID",
            format!("Project parent must exist: {e}"),
        )
    })?;
    let target = parent.join(path.file_name().unwrap());
    let temporary = tempfile::Builder::new()
        .prefix(".jade-create-")
        .tempdir_in(&parent)?;
    let root = temporary.path();
    let source_name = name.replace('/', "-");
    let mut config = json!({"package":{"name":name,"version":"0.1.0","description":format!("{name} application"),"license":"Apache-2.0"},"docs":{"manual":"docs/manual.md"}});
    let mut ignore = format!("/{}/\n", crate::project::BUILD_DIR);
    match template {
        Template::Static => {
            fs::create_dir(root.join("public"))?;
            fs::write(
                root.join("public/index.html"),
                format!(
                    "<!doctype html>\n<html lang=\"en\"><meta charset=\"utf-8\"><title>{name}</title><h1>{name}</h1></html>\n"
                ),
            )?;
        }
        Template::Web | Template::Fullstack => {
            fs::create_dir_all(root.join("web/src"))?;
            fs::write(root.join("web/package.json"),serde_json::to_string_pretty(&json!({"name":source_name,"version":"0.1.0","private":true,"type":"module","scripts":{"dev":"vite","build":"vite build"},"devDependencies":{"vite":"^8.3.0"}})).map_err(|e|Error::new("E_INTERNAL",e))?)?;
            fs::write(
                root.join("web/vite.config.js"),
                "export default { base: './' };\n",
            )?;
            fs::write(
                root.join("web/index.html"),
                include_str!("../templates/web/index.html").replace("__JADE_NAME__", &name),
            )?;
            let api = if matches!(template, Template::Fullstack) {
                format!("\"/{name}/whoami\"")
            } else {
                "null".to_owned()
            };
            fs::write(
                root.join("web/src/main.js"),
                include_str!("../templates/web/src/main.js")
                    .replace("__JADE_NAME__", &name)
                    .replace("__JADE_API__", &api),
            )?;
            fs::write(
                root.join("web/src/style.css"),
                include_str!("../templates/web/src/style.css"),
            )?;
            ignore.push_str("/web/node_modules/\n/web/dist/\n");
        }
        Template::Api => {}
    }
    if matches!(template, Template::Api | Template::Fullstack) {
        let first = crate::archive::FIRST_NETWORK_HOST;
        config["package"]["pishoo"] = format!(">={first}").into();
        config["network"] = json!({"domains":[]});
        fs::create_dir_all(root.join("wasm/src"))?;
        fs::write(
            root.join("wasm/Cargo.toml"),
            format!(
                r#"[package]
name = "{source_name}"
version = "0.1.0"
edition = "2024"
publish = false

[workspace]

[lib]
crate-type = ["cdylib"]

[dependencies]
pishoo-sdk = "=0.2.1"
wasip2 = "=1.0.4"
serde_json = "1"
"#
            ),
        )?;
        fs::write(
            root.join("wasm/src/lib.rs"),
            include_str!("../templates/wasm/src/lib.rs"),
        )?;
        ignore.push_str("/wasm/target/\n");
    }
    fs::write(
        root.join("jade.toml"),
        toml::to_string_pretty(&config).map_err(|e| Error::new("E_INTERNAL", e))?,
    )?;
    fs::write(root.join(".gitignore"), ignore)?;
    fs::create_dir(root.join("docs"))?;
    let app_name = name.strip_prefix("std/").unwrap_or(name.as_str());
    let mut manual = format!(
        "# {name}\n\n## NAME\n\n{name} - identity-aware Pishoo application\n\n## SYNOPSIS\n\n"
    );
    if matches!(
        template,
        Template::Static | Template::Web | Template::Fullstack
    ) {
        manual.push_str(&format!("`/app/{app_name}/`\n\n"));
    }
    if matches!(template, Template::Api | Template::Fullstack) {
        manual.push_str(&format!("`GET /{name}/whoami`\n\n"));
    }
    manual.push_str("## DESCRIPTION\n\nThe package runs on a Pishoo hosting identity. Requests use the authenticated visitor identity supplied by the host.\n\n");
    if matches!(template, Template::Api | Template::Fullstack) {
        manual.push_str(&format!("## API\n\n`GET /{name}/whoami` returns the authenticated visitor's name, or `anonymous`.\n\n"));
    }
    manual.push_str("## PERMISSIONS\n\nThe host checks the visitor's identity, HTTP method and requested path against its ACL. Configure access on the hosting identity.\n\n## FILES\n\nThe WAZ release contains the declared frontend and backend resources and this manual.\n\n## COMPATIBILITY\n\nThe release manifest records the package version and WAZ format.\n");
    fs::write(root.join("docs/manual.md"), manual)?;
    let mut readme = format!("# {name}\n\n");
    if matches!(template, Template::Web | Template::Fullstack) {
        readme.push_str("Frontend: `web/index.html`, `web/src/main.js` and `web/src/style.css`. Requires Node.js and npm.\n\n");
    }
    if matches!(template, Template::Api | Template::Fullstack) {
        readme.push_str("API: `wasm/src/lib.rs`. Requires Rust with `wasm32-wasip2` installed. Keep `ROUTES` in sync with the handlers.\n\n");
        readme.push_str("The backend starts with no ordinary HTTP or HTTPS destinations. Edit `domains` under `[network]` in `jade.toml` and redeploy. A bare domain enables public HTTPS on port 443. Use an exact origin for HTTP, IP addresses or other ports. See the [network guide](https://github.com/genmeta/gmutils/blob/v0.9.6/jade/NETWORK.zh-CN.md).\n\n");
    }
    readme.push_str(r#"## Deploy

Start Pishoo with the target identity listening. From this directory, deploy your project.

```sh
jade deploy
```

Jade builds an unsigned WAZ and installs it on the development identity. Edit the source and repeat `jade deploy` to apply changes. The application, dependencies and data remain installed after Jade exits and Pishoo restarts. To remove this development release while keeping data and dependencies, use `jade undeploy` with the same target and caller.

Use `jade deploy dev.alex.chen --id bob.lee` to send the same build to a different identity that granted Bob deployment permission. Only the caller needs local credentials. The visitor can differ from both the author and the host.

"#);
    if matches!(
        template,
        Template::Static | Template::Web | Template::Fullstack
    ) {
        readme.push_str(&format!(
            "Open `/app/{app_name}/` on the target identity.\n\n"
        ));
    }
    if matches!(template, Template::Api | Template::Fullstack) {
        readme.push_str(&format!("GET `/{name}/whoami` returns the verified visitor's name, or `anonymous`. The visitor can differ from the hosting identity.\n\n"));
    }
    readme.push_str(&format!(r#"## Build and publish

```sh
jade build
# Review build/{name}-0.1.0.waz before publishing.
jade publish
```

This project starts without `package.author`. Jade uses the development child of the DHTTP default identity, retaining an existing development child. To fix the author, add `author = "dev.alex.chen"` under `[package]` in `jade.toml`. Build records this name in the WAZ. Use `--id` with `deploy` or `undeploy` to select the caller.

Build needs no credentials. Publish uses the existing WAZ and its author's developer credentials. It verifies already signed packages and uploads them unchanged. A configured author must match the built author. Use `jade publish FILE.waz` to select a file explicitly.

Build output and Cargo's cache go under `build/`. Jade includes Markdown manuals from `docs/`. Configure external README and CHANGELOG URLs under `[docs]` in `jade.toml`.
"#));
    fs::write(root.join("README.md"), readme)?;
    commit_directory(root, &target).map_err(|e| {
        Error::new(
            "E_OUTPUT_CONFLICT",
            format!("Cannot create project; use a new path: {e}"),
        )
    })?;
    Ok(json!({"path":target,"manifest":target.join("jade.toml"),"name":name}))
}

fn commit_directory(source: &std::path::Path, target: &std::path::Path) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        rustix::fs::renameat_with(
            rustix::fs::CWD,
            source,
            rustix::fs::CWD,
            target,
            rustix::fs::RenameFlags::NOREPLACE,
        )?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::ffi::OsStrExt;
        let source = std::ffi::CString::new(source.as_os_str().as_bytes())?;
        let target = std::ffi::CString::new(target.as_os_str().as_bytes())?;
        // RENAME_EXCL keeps an existing directory intact, even if it is empty.
        if unsafe { libc::renamex_np(source.as_ptr(), target.as_ptr(), libc::RENAME_EXCL) } == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        std::fs::rename(source, target)
    }
}
