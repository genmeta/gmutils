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
