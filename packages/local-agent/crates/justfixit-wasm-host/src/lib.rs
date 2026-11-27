#![allow(clippy::unwrap_used)]
#![allow(clippy::panic)]
// WASM host — suppress pedantic lints until stabilized
#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::unnecessary_wraps)]
#![allow(clippy::elidable_lifetime_names)]
#![allow(clippy::implicit_clone)]
#![allow(clippy::manual_string_new)]
#![allow(missing_debug_implementations)]
#![allow(clippy::disallowed_types)]
//! Wasmtime host runtime for justfixit.AI diagnostic WASM modules.
//!
//! Loads WASM component-model modules that implement the `diagnostic-module`
//! world (defined in justfixit-wit), provides host-fs/host-archive/host-clock
//! implementations backed by native I/O, and exposes a simple API for running
//! diagnostics.

pub mod error;
pub mod host_state;
pub mod linker_setup;
pub mod runtime;

pub use error::WasmHostError;
pub use runtime::{WasmDiagnosticRuntime, WasmModule};
