//! WIT interface definitions for justfixit.AI diagnostic WASM modules.
//!
//! This crate contains the WIT files that define the contract between
//! WASM diagnostic modules (guests) and the host runtime.
//! The actual WIT definitions live in `wit/world.wit`.

/// Path to the WIT directory, for use by host and guest build scripts.
pub const WIT_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/wit");
