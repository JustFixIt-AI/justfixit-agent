//! Security module.
//!
//! Handles cryptographic signature verification of JFX packages,
//! TLS configuration for secure communication with the cloud API,
//! and command/path whitelisting for defense-in-depth executor safety.

pub mod command_whitelist;
pub mod http_bounds;
pub mod prompt_sanitizer;
pub mod remote_policy;
pub mod safe_executor;
pub mod signatures;
pub mod tls;
