//! Signed one-use local handoff. The request contains only a salted digest.
//! Never pass a secret through arguments, environment, HTTP or error messages.
use std::{io, path::Path};

use serde_json::Value;

#[cfg(unix)]
pub(super) struct Import {
    directory: std::fs::File,
    pub id: String,
}

#[cfg(unix)]
impl Drop for Import {
    fn drop(&mut self) {
        use rustix::fs::{AtFlags, unlinkat};
        let _ = unlinkat(
            &self.directory,
            format!("import-{}", self.id),
            AtFlags::empty(),
        );
    }
}

#[cfg(unix)]
pub(super) fn stage(profile: &Path, source: &Path, metadata: &Value) -> io::Result<Import> {
    use std::{
        fs::File,
        io::{Read, Write},
        os::unix::fs::MetadataExt,
    };

    use rustix::fs::{Mode, OFlags, mkdirat, open, openat};
    use sha2::{Digest, Sha256};
    use zeroize::Zeroizing;

    let invalid = || io::Error::from(io::ErrorKind::PermissionDenied);
    let owner = rustix::process::geteuid().as_raw();
    let nofollow = OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let regular = |file: &File| -> io::Result<u32> {
        let meta = file.metadata()?;
        if !meta.is_file() || meta.uid() != owner || meta.nlink() != 1 {
            return Err(invalid());
        }
        Ok(meta.mode() & 0o7777)
    };
    let input = File::from(open(
        source,
        nofollow | OFlags::RDONLY | OFlags::NONBLOCK,
        Mode::empty(),
    )?);
    if !matches!(regular(&input)?, 0o600 | 0o400) {
        return Err(invalid());
    }
    const LIMIT: usize = 1024 * 1024;
    let mut bytes = Zeroizing::new(Vec::with_capacity(LIMIT + 4096));
    bytes.resize(32, 0);
    getrandom::fill(&mut bytes).map_err(|_| invalid())?;
    serde_json::to_writer(&mut *bytes, metadata)?;
    bytes.push(b'\n');
    let size = input.take(LIMIT as u64 + 1).read_to_end(&mut bytes)?;
    if !(1..=LIMIT).contains(&size) {
        return Err(invalid());
    }
    let dir_flags = nofollow | OFlags::RDONLY | OFlags::DIRECTORY;
    let root = File::from(open(profile, dir_flags, Mode::empty())?);
    let meta = root.metadata()?;
    if meta.uid() != owner || meta.mode() & 0o022 != 0 {
        return Err(invalid());
    }
    let name = ".network-secrets";
    match mkdirat(&root, name, Mode::RWXU) {
        Ok(()) => root.sync_all()?,
        Err(rustix::io::Errno::EXIST) => (),
        Err(e) => return Err(e.into()),
    }
    let directory = File::from(openat(&root, name, dir_flags, Mode::empty())?);
    let meta = directory.metadata()?;
    if meta.uid() != owner || meta.mode() & 0o7777 != 0o700 {
        return Err(invalid());
    }
    let id = format!("{:x}", Sha256::digest(&*bytes));
    let mut file = File::from(openat(
        &directory,
        format!("import-{id}"),
        nofollow | OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
        Mode::RUSR | Mode::WUSR,
    )?);
    let pending = Import { directory, id };
    if regular(&file)? != 0o600 {
        return Err(invalid());
    }
    file.write_all(&bytes)?;
    file.sync_all()?;
    pending.directory.sync_all()?;
    Ok(pending)
}

#[cfg(not(unix))]
pub(super) struct Import {
    pub id: String,
}
#[cfg(not(unix))]
pub(super) fn stage(_: &Path, _: &Path, _: &Value) -> io::Result<Import> {
    Err(io::ErrorKind::Unsupported.into())
}
