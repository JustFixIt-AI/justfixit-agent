//! WASM module runner for Minecraft diagnostics.
//!
//! Wraps the sandboxed `justfixit-wasm-host` runtime to load cryptographically
//! signed WASM diagnostic modules and execute read-only diagnostics confined to
//! the target instance directory (#190).

use justfixit_minecraft_core::DiagnosticReport;
use justfixit_wasm_host::{WasmDiagnosticRuntime, WasmHostError};
use std::path::Path;
use tracing::info;

/// Synchronous runner for sandboxed WASM diagnostic modules.
/// Callers inside an async Tokio runtime must offload execution via `tokio::task::spawn_blocking`.
pub struct WasmModuleRunner {
  runtime: WasmDiagnosticRuntime,
}

impl WasmModuleRunner {
  pub fn new() -> Result<Self, WasmHostError> {
    let runtime = WasmDiagnosticRuntime::new()?;
    Ok(Self { runtime })
  }

  /// Load a signed WASM module from `wasm_path` (requiring `<wasm_path>.sig`
  /// verified against the compiled-in trust anchor) and run confined diagnostics.
  pub fn diagnose_with_module(
    &self,
    wasm_path: &Path,
    instance_path: &Path,
  ) -> Result<DiagnosticReport, WasmHostError> {
    let module = self.runtime.load_module_from_file(wasm_path)?;

    let name = module.module_name()?;
    let version = module.module_version()?;
    info!(name, version, "loaded verified WASM diagnostic module");

    let system_ram = sysinfo::System::new_all().total_memory();
    module.diagnose(&instance_path.display().to_string(), system_ram)
  }

  /// Load a WASM module from bytes with its Ed25519 hex signature verified
  /// against the compiled-in trust anchor and run confined diagnostics.
  pub fn diagnose_with_bytes(
    &self,
    wasm_bytes: &[u8],
    sig_hex: &str,
    instance_path: &Path,
  ) -> Result<DiagnosticReport, WasmHostError> {
    let module = self.runtime.load_module(wasm_bytes, sig_hex)?;

    let name = module.module_name()?;
    let version = module.module_version()?;
    info!(
      name,
      version, "loaded verified WASM diagnostic module from bytes"
    );

    let system_ram = sysinfo::System::new_all().total_memory();
    module.diagnose(&instance_path.display().to_string(), system_ram)
  }
}
