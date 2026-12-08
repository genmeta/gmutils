//! DHTTP credential paths and CLI default identity settings.

use std::{
    io,
    path::{Path, PathBuf},
};

use dhttp::home::IdentityHome;
pub use dhttp::home::{HomeScope, IdentityProfile, normalize_identity_name as normalize_name};

pub mod settings;
#[path = "home/resolve.rs"]
pub mod ssl;

#[derive(Debug, snafu::Snafu)]
#[snafu(display("cannot locate DHTTP home"))]
pub struct LoadDhttpHomeError {
    source: io::Error,
}

// The CLI adds its default identity settings to the shared on-disk layout.
#[derive(Debug, Clone)]
pub struct DhttpHome(IdentityHome);

impl DhttpHome {
    pub fn new(path: PathBuf) -> Self {
        Self(IdentityHome::new(path))
    }

    pub fn load(scope: HomeScope) -> Result<Self, LoadDhttpHomeError> {
        IdentityHome::load(scope)
            .map(Self)
            .map_err(|source| LoadDhttpHomeError { source })
    }

    pub fn as_path(&self) -> &Path {
        self.0.as_path()
    }

    pub fn join(&self, path: impl AsRef<Path>) -> PathBuf {
        self.0.join(path)
    }

    pub fn identity_profile(&self, name: &str) -> io::Result<IdentityProfile> {
        self.0.identity_profile(name)
    }

    pub fn join_identity_name(&self, name: &str) -> io::Result<PathBuf> {
        Ok(self.identity_profile(name)?.path().to_path_buf())
    }
}

impl AsRef<Path> for DhttpHome {
    fn as_ref(&self) -> &Path {
        self.as_path()
    }
}

pub const DHTTP_SUFFIX: &str = dhttp_identity::name::DhttpName::SUFFIX;

/// Normalize a lookup name, expanding only an explicit trailing `~`.
/// Ordinary DNS names retain their namespace; single-label hosts are allowed.
pub fn normalize_dns_name(input: &str) -> Option<String> {
    let name = input.trim().to_ascii_lowercase();
    let name = name.strip_suffix('.').unwrap_or(&name);
    let name = if let Some(partial) = name.strip_suffix('~') {
        format!("{partial}{DHTTP_SUFFIX}")
    } else {
        name.to_owned()
    };
    is_valid_dns_labels(&name).then_some(name)
}

fn is_valid_dns_labels(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}
