//! Install certificate issuance results as one credential directory.
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

use snafu::{IntoError, ResultExt, Snafu};
use tokio::{
    fs,
    io::{self, AsyncWriteExt},
};

use crate::home::{
    IdentityProfile,
    ssl::{CERT_FILE_NAME, KEY_FILE_NAME, SSL_DIR_NAME},
};

static SAVE_IDENTITY_TRANSACTION_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Snafu, Debug)]
#[snafu(module)]
pub enum SaveIdentityError {
    #[snafu(display("failed to create identity directory at {}", path.display()))]
    CreateIdentityDir { path: PathBuf, source: io::Error },
    #[snafu(display("failed to create staged identity material at {}", path.display()))]
    CreateStageDir { path: PathBuf, source: io::Error },
    #[snafu(display("failed to get metadata for path {}", path.display()))]
    Metadata { path: PathBuf, source: io::Error },
    #[snafu(display(
        "failed to preserve old identity material from {} at {}",
        from.display(),
        to.display()
    ))]
    PreserveOld {
        from: PathBuf,
        to: PathBuf,
        source: io::Error,
    },
    #[snafu(display("failed to create file at {}", path.display()))]
    Create { path: PathBuf, source: io::Error },
    #[snafu(display("failed to write to file at {}", path.display()))]
    Write { path: PathBuf, source: io::Error },
    #[snafu(display("failed to commit identity material at {}", path.display()))]
    Commit { path: PathBuf, source: io::Error },
    #[snafu(display(
        "failed to restore old identity material from {} to {}",
        from.display(),
        to.display()
    ))]
    Rollback {
        from: PathBuf,
        to: PathBuf,
        source: io::Error,
    },
}

pub async fn save_identity(
    profile: &IdentityProfile,
    cert: &[u8],
    key: &[u8],
) -> Result<(), SaveIdentityError> {
    fs::create_dir_all(profile.path()).await.context(
        save_identity_error::CreateIdentityDirSnafu {
            path: profile.path(),
        },
    )?;

    let transaction_id = SAVE_IDENTITY_TRANSACTION_ID.fetch_add(1, Ordering::Relaxed);
    let unique_suffix = format!("{}-{transaction_id}", std::process::id());
    let stage_dir = profile.join(format!(".{SSL_DIR_NAME}-stage-{unique_suffix}"));
    let backup_dir = profile.join(format!(".{SSL_DIR_NAME}-backup-{unique_suffix}"));
    let ssl_dir = profile.ssl_dir();

    fs::create_dir(stage_dir.as_path()).await.context(
        save_identity_error::CreateStageDirSnafu {
            path: stage_dir.clone(),
        },
    )?;

    if let Err(error) = write_material_file(stage_dir.join(CERT_FILE_NAME), cert).await {
        let _ = fs::remove_dir_all(stage_dir.as_path()).await;
        return Err(error);
    }
    if let Err(error) = write_material_file(stage_dir.join(KEY_FILE_NAME), key).await {
        let _ = fs::remove_dir_all(stage_dir.as_path()).await;
        return Err(error);
    }

    let had_old_material = match fs::symlink_metadata(ssl_dir.as_path()).await {
        Ok(_) => true,
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => {
            let _ = fs::remove_dir_all(stage_dir.as_path()).await;
            return Err(save_identity_error::MetadataSnafu { path: ssl_dir }.into_error(error));
        }
    };

    if had_old_material
        && let Err(error) = fs::rename(ssl_dir.as_path(), backup_dir.as_path()).await
    {
        let _ = fs::remove_dir_all(stage_dir.as_path()).await;
        return Err(save_identity_error::PreserveOldSnafu {
            from: ssl_dir,
            to: backup_dir,
        }
        .into_error(error));
    }

    if let Err(commit_error) = fs::rename(stage_dir.as_path(), ssl_dir.as_path()).await {
        if had_old_material
            && let Err(rollback_error) = fs::rename(backup_dir.as_path(), ssl_dir.as_path()).await
        {
            let _ = fs::remove_dir_all(stage_dir.as_path()).await;
            return Err(save_identity_error::RollbackSnafu {
                from: backup_dir,
                to: ssl_dir,
            }
            .into_error(rollback_error));
        }

        let _ = fs::remove_dir_all(stage_dir.as_path()).await;
        return Err(save_identity_error::CommitSnafu { path: ssl_dir }.into_error(commit_error));
    }

    if had_old_material {
        // The new material is already committed. Backup removal is best-effort so a
        // housekeeping error cannot turn a successful replacement into a reported
        // failure whose observable state contradicts the result.
        let _ = fs::remove_dir_all(backup_dir.as_path()).await;
    }

    Ok(())
}

async fn write_material_file(path: PathBuf, contents: &[u8]) -> Result<(), SaveIdentityError> {
    let mut open_options = fs::OpenOptions::new();
    open_options.create_new(true).write(true);
    #[cfg(unix)]
    open_options.mode(0o400);

    let mut file = open_options
        .open(path.as_path())
        .await
        .context(save_identity_error::CreateSnafu { path: path.clone() })?;
    file.write_all(contents)
        .await
        .context(save_identity_error::WriteSnafu { path: path.clone() })?;
    file.flush()
        .await
        .context(save_identity_error::WriteSnafu { path: path.clone() })?;
    file.sync_all()
        .await
        .context(save_identity_error::WriteSnafu { path })
}
