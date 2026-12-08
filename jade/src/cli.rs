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
    /// Build, install and watch local projects on the selected development identity
    #[command(version)]
    Run {
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Archive previous test data and start with an empty directory
        #[arg(long)]
        fresh: bool,
    },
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

impl Command {
    pub(super) fn name(&self) -> &'static str {
        match self {
            Self::Create { .. } => "create",
            Self::Build { .. } => "build",
            Self::Publish { .. } => "publish",
            Self::Run { .. } => "run",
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
        Command::Run { path, fresh } => crate::run::run(path, fresh, machine).await,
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
    let config = json!({"package":{"name":name,"version":"0.1.0","description":format!("{name} application"),"license":"Apache-2.0"},"docs":{"manual":"docs/manual.md"}});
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
pishoo-sdk = {{ version = "=0.1.0-preview.2", git = "https://github.com/genmeta/pishoo.git", rev = "daa6cde34dcabd642136ce662945bdaebb830e0f" }}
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
    }
    readme.push_str("## Develop locally\n\nStart Pishoo, then run:\n\n```sh\njade run\n```\n\nRun and build both use `package.author` when configured. Otherwise they select the `dev` child of your DHTTP default identity, retaining an existing development child. For example, a default of `alex.chen` selects `dev.alex.chen`; a main name `dev.wang` selects `dev.dev.wang`. If neither author nor default is configured, Jade asks you to configure one. It never invents a fallback name. The selected identity needs ordinary hosting credentials; follow Jade's setup hint if they are missing. No developer certificate or subscription is needed. Changes rebuild and install together through Pishoo. Ctrl+C stops watching; installed packages and their data remain.\n\nThe visitor accessing the application can differ from its author and host. Local run does not generate or change the release WAZ.\n\n");
    if matches!(
        template,
        Template::Static | Template::Web | Template::Fullstack
    ) {
        readme.push_str(&format!(
            "Open `/app/{app_name}/` on the development identity, using the URL printed by Jade.\n\n"
        ));
    }
    if matches!(template, Template::Api | Template::Fullstack) {
        readme.push_str(&format!("GET `/{name}/whoami` returns the verified visitor's name, or `anonymous`. The visitor can differ from the hosting identity.\n\n"));
    }
    readme.push_str(&format!("## Build and publish\n\nAfter testing, build and review the unsigned package, then publish it:\n\n```sh\njade build\n# Review build/{name}-0.1.0.waz, then upload it.\njade publish\n```\n\nThis project starts without `package.author`. With no author, run and build use your default development identity. Build records the author in the WAZ without writing it back to `jade.toml`. Publish uses the existing package's author, even if your default identity has since changed. Build requires no identity credentials or subscription. Publish guides first-time developer setup, signs the existing build, saves the signed WAZ and uploads it without rebuilding sources. Already signed packages are verified and uploaded unchanged. Run after source changes does not update the release; build again before publishing those changes.\n\nTo fix the author and host, add `author = \"dev.alex.chen\"` under `[package]` in `jade.toml`. Configured names never gain or lose `dev.`. Jade commands have no `--id` option. When publishing from a project, its configured author must match the built author. An explicit `jade publish FILE.waz` uses only that package.\n\nBuild output and Cargo's cache go under `build/`. `docs/*.md` manuals are included recursively. Configure external README and CHANGELOG URLs under `[docs]` in `jade.toml`.\n"));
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
