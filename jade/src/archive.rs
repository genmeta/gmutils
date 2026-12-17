//! Jade produces v2 exclusively. Published v1 archives remain readable by the store and host.
#[cfg(test)]
use jade_waz::archive::waz_toml;
pub(crate) use jade_waz::archive::{
    read_v2 as waz_read, signature_v2 as waz_signature, waz_backend, waz_layout, waz_manifest,
    waz_payload, write_v2 as waz_write,
};

#[cfg(test)]
#[path = "../tests/unit/archive.rs"]
mod tests;
