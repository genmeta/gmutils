//! The root WAZ comes first. Each unmodified WAZ is prefixed by its
//! four-byte big-endian length. Single archives keep application/zip.
use crate::archive::WAZ_LIMIT;

pub const BATCH_TYPE: &str = "application/vnd.pishoo.waz-batch.v1";
pub const MAX_PACKAGES: usize = 100;

pub fn append(batch: &mut Vec<u8>, waz: &[u8]) -> Result<(), &'static str> {
    if waz.is_empty() || waz.len() > WAZ_LIMIT || batch.len() + 4 + waz.len() > WAZ_LIMIT {
        return Err("deployment batch exceeds 64 MiB or contains an empty WAZ");
    }
    batch.extend_from_slice(&(waz.len() as u32).to_be_bytes());
    batch.extend_from_slice(waz);
    Ok(())
}

pub fn split(mut bytes: &[u8]) -> Result<Vec<&[u8]>, &'static str> {
    if bytes.len() > WAZ_LIMIT {
        return Err("deployment batch exceeds 64 MiB");
    }
    let mut packages = Vec::new();
    while !bytes.is_empty() {
        if packages.len() == MAX_PACKAGES {
            return Err("deployment exceeds 100 packages");
        }
        let (header, rest) = bytes.split_at_checked(4).ok_or("truncated WAZ length")?;
        let len = u32::from_be_bytes(header.try_into().unwrap()) as usize;
        let (waz, tail) = rest
            .split_at_checked(len)
            .ok_or("truncated deployment WAZ")?;
        if waz.is_empty() {
            return Err("empty deployment WAZ");
        }
        packages.push(waz);
        bytes = tail;
    }
    if packages.len() < 2 {
        return Err("a deployment batch requires at least two packages");
    }
    Ok(packages)
}
