//! Shared WAZ protocol. Callers supply trust and enforce their own admission policies.
#[cfg(feature = "archive")]
pub mod archive;
#[cfg(feature = "certificates")]
pub mod certificates;
#[cfg(feature = "archive")]
pub mod deploy;
#[cfg(feature = "archive")]
pub mod signing;
pub mod version;

/// WAZ package path syntax. Each consumer also reserves its own route names.
pub fn valid_package_name(name: &str) -> bool {
    name.len() <= 63
        && name.split('/').all(|segment| {
            segment
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_lowercase)
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}
