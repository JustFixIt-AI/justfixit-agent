//! Wasmtime host runtime for justfixit.AI diagnostic WASM modules.
//!
//! Loads cryptographically signed WASM component-model modules implementing the
//! `diagnostic-module` world (defined in `justfixit-wit`), provides read-only
//! instance-confined `host-fs`, bounded `host-archive`, and `host-clock`
//! capabilities, and enforces fuel, epoch timeout, and memory limits (#190).

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::panic))]
#![allow(missing_debug_implementations)]

pub mod error;
pub mod host_state;
pub mod linker_setup;
pub mod runtime;

pub use error::WasmHostError;
pub use host_state::{
  HostState, MAX_ARCHIVE_ENTRIES, MAX_ARCHIVE_FILE_BYTES, MAX_ARCHIVE_HANDLES,
  MAX_CENTRAL_DIR_BYTES, MAX_DIR_ENTRIES, MAX_DIR_INSPECTED, MAX_HOST_READ_BYTES, MAX_MEMORY_BYTES,
  MAX_RESOURCE_TABLE_ENTRIES, guest_display_path, open_regular_file_nofollow, validate_zip_eocd,
};
pub use runtime::{
  DEFAULT_EPOCH_TICKS, DEFAULT_FUEL_LIMIT, EPOCH_TICK_INTERVAL_MS, MAX_METADATA_STRING_BYTES,
  MAX_REPORT_BYTES, MAX_WASM_MODULE_BYTES, WasmDiagnosticRuntime, WasmModule,
  verify_wasm_signature, wasm_signature_path,
};
