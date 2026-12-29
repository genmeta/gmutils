//! Validate the negotiated list before exposing it to the HTTP/1.1 client.
use std::collections::{BTreeMap, BTreeSet};

use http::{HeaderMap, HeaderName, HeaderValue, header::SEC_WEBSOCKET_EXTENSIONS};
use snafu::FromString;

use crate::Error;

pub(super) struct Extension {
    name: String,
    params: BTreeMap<String, String>,
}

// RFC 6455 §9.1 requires even a quoted value to be a token once unescaped.
// Thus neither ',' nor ';' can occur inside a valid parameter value.
fn token(raw: &str) -> Option<&str> {
    let value = raw.trim_ascii();
    HeaderName::from_bytes(value.as_bytes()).ok()?;
    Some(value)
}

fn parameter(raw: &str) -> Option<String> {
    let raw = raw.trim_ascii();
    let Some(quoted) = raw.strip_prefix('"') else {
        return Some(token(raw)?.to_owned());
    };
    let mut chars = quoted.strip_suffix('"')?.chars();
    let mut value = String::new();
    while let Some(c) = chars.next() {
        value.push(if c == '\\' { chars.next()? } else { c });
    }
    HeaderName::from_bytes(value.as_bytes()).ok()?;
    Some(value)
}

impl Extension {
    fn parse(raw: &str) -> Option<Self> {
        let mut parts = raw.split(';');
        let name = token(parts.next()?)?.to_owned();
        let mut params = BTreeMap::new();
        for part in parts {
            let (key, value) = match part.split_once('=') {
                Some((key, raw)) => (token(key)?, parameter(raw)?),
                None => (token(part)?, String::new()),
            };
            if params.insert(key.to_owned(), value).is_some() {
                return None;
            }
        }
        Some(Self { name, params })
    }

    // RFC 7692 §7.1. A client window may be requested only if offered.
    // The server can choose stricter settings for its own compressor.
    fn valid_deflate(&self, offer: bool) -> bool {
        self.params.iter().all(|(key, value)| match key.as_str() {
            "server_no_context_takeover" | "client_no_context_takeover" => value.is_empty(),
            "client_max_window_bits" if offer && value.is_empty() => true,
            "server_max_window_bits" | "client_max_window_bits" => {
                !value.starts_with(['0', '+']) && matches!(value.parse::<u8>(), Ok(8..=15))
            }
            _ => false,
        })
    }

    fn accepts(&self, selected: &Self) -> bool {
        if self.name != selected.name {
            return false;
        }
        if self.name != "permessage-deflate" {
            return true;
        }
        let (offer, reply) = (&self.params, &selected.params);
        if !self.valid_deflate(true) || !selected.valid_deflate(false) {
            return false;
        }
        if offer.contains_key("server_no_context_takeover")
            && !reply.contains_key("server_no_context_takeover")
        {
            return false;
        }
        if reply.contains_key("client_max_window_bits")
            && !offer.contains_key("client_max_window_bits")
        {
            return false;
        }
        self.server_window()
            .is_none_or(|limit| selected.server_window().is_some_and(|bits| bits <= limit))
    }

    fn server_window(&self) -> Option<u8> {
        self.params.get("server_max_window_bits")?.parse().ok()
    }
}

pub(super) fn offers(headers: &HeaderMap) -> Option<Vec<Extension>> {
    let mut offers = Vec::new();
    for field in headers.get_all(SEC_WEBSOCKET_EXTENSIONS) {
        for entry in field.to_str().ok()?.split(',') {
            offers.push(Extension::parse(entry)?);
        }
    }
    Some(offers)
}

pub(super) fn selected<'a>(
    headers: &'a HeaderMap,
    offers: &[Extension],
) -> Result<Option<&'a HeaderValue>, Error> {
    let invalid = || Error::without_source("invalid upstream WebSocket extensions".into());
    let mut fields = headers.get_all(SEC_WEBSOCKET_EXTENSIONS).iter();
    let Some(field) = fields.next() else {
        return Ok(None);
    };
    if fields.next().is_some() {
        return Err(invalid());
    }
    let mut seen = BTreeSet::new();
    for entry in field.to_str().map_err(|_| invalid())?.split(',') {
        let selected = Extension::parse(entry).ok_or_else(invalid)?;
        if !offers.iter().any(|offer| offer.accepts(&selected)) || !seen.insert(selected.name) {
            return Err(invalid());
        }
    }
    Ok(Some(field))
}
