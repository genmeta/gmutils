//! Jade produces v2 exclusively. Published v1 archives remain readable by the store and host.
pub(crate) use jade_waz::archive::{
    read_v2 as waz_read, signature_v2 as waz_signature, waz_backend, waz_layout, waz_manifest,
    waz_payload, write_v2 as waz_write,
};

// Reader compatibility is fixed by the host contract. Distribution of the
// shared reader and Registry rollout are separate prerequisites for writing.
pub(crate) const FIRST_NETWORK_HOST: &str = "0.9.5";

#[cfg(not(test))]
pub(crate) fn network_writes_enabled() -> bool {
    false
}

#[cfg(test)]
pub(crate) use tests::{CANDIDATE, network_writes_enabled};

pub(crate) fn require_writer(explicit: bool) -> Result<(), &'static str> {
    if explicit && !network_writes_enabled() {
        return Err(
            "Building and publishing WAZ with [network] is disabled pending reader and Registry rollout",
        );
    }
    Ok(())
}

/// Validate the original manifest separately from component loading and signing.
pub(crate) fn read_manifest(
    files: &jade_waz::archive::Files,
    first_network_host: Option<&str>,
) -> jade_waz::archive::WazResult<(serde_json::Value, jade_waz::archive::Network)> {
    if let Some(version) = first_network_host {
        let floor = jade_waz::version::release(version).ok_or("invalid network host floor")?;
        return jade_waz::archive::read_manifest_with_network(files, &floor);
    }
    let document = waz_manifest(files)?;
    if document.get("network").is_some() {
        return Err("Legacy readers do not support WAZ [network]".into());
    }
    waz_layout(files, &document)?;
    jade_waz::archive::validate_manifest(&document)?;
    Ok((document, jade_waz::archive::Network::Legacy))
}

#[cfg(test)]
#[path = "../tests/unit/archive.rs"]
mod tests;
