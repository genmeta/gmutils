//! Bind management calls to a Pishoo release after an authenticated list read.
use std::io;

use http::{HeaderMap, HeaderValue, header};

#[derive(Default)]
pub struct HostVersion(Option<HeaderValue>);

impl HostVersion {
    /// Call only on a successful package list from the selected identity.
    pub fn from_list(headers: &HeaderMap) -> io::Result<Self> {
        // Older releases reported only Pishoo-Version. It is never a
        // signal to send a selector they cannot parse.
        if !headers.contains_key(header::SERVER) {
            return Ok(Self::default());
        }
        let version =
            server(headers).ok_or_else(|| io::Error::other("Invalid Pishoo Server header"))?;
        if !jade_waz::version::satisfies(version, ">=0.9.5") {
            return Ok(Self::default());
        }
        Ok(Self(Some(
            HeaderValue::from_str(&format!("={version}")).map_err(io::Error::other)?,
        )))
    }

    pub fn selector(&self) -> Option<&HeaderValue> {
        self.0.as_ref()
    }

    /// The exact release negotiated from the authenticated package list.
    pub fn release(&self) -> Option<&str> {
        self.selector()?.to_str().ok()?.strip_prefix('=')
    }

    pub fn apply<B>(&self, request: dhttp::Request<B>) -> dhttp::Request<B> {
        match &self.0 {
            Some(pin) => {
                request.header(http::HeaderName::from_static("accept-version"), pin.clone())
            }
            None => request,
        }
    }

    /// Verify successful responses only. Explicit refusals retain their own errors.
    pub fn verify(&self, headers: &HeaderMap) -> io::Result<()> {
        if let Some(pin) = &self.0
            && server(headers).is_none_or(|actual| actual.as_bytes() != &pin.as_bytes()[1..])
        {
            return Err(io::Error::other(
                "Pishoo Server version did not match the negotiated release",
            ));
        }
        Ok(())
    }
}

fn server(headers: &HeaderMap) -> Option<&str> {
    let mut servers = headers.get_all(header::SERVER).iter();
    let version = servers.next()?.to_str().ok()?.strip_prefix("pishoo/")?;
    let mut legacy = headers.get_all("pishoo-version").iter();
    if servers.next().is_some()
        || legacy.next().is_some_and(|value| value != version)
        || legacy.next().is_some()
        || !jade_waz::version::release_version(version)
    {
        return None;
    }
    Some(version)
}
