//! WASM module runner for Minecraft diagnostics.
//!
//! Wraps the justfixit-wasm-host runtime to load and execute WASM diagnostic
//! modules. Provides a simple interface matching MinecraftRepair's diagnose().

use justfixit_minecraft_core::DiagnosticReport;
use justfixit_wasm_host::{WasmDiagnosticRuntime, WasmHostError};
use std::path::Path;
use tracing::info;

pub struct WasmModuleRunner {
  runtime: WasmDiagnosticRuntime,
}

impl WasmModuleRunner {
  pub fn new() -> Result<Self, WasmHostError> {
    let runtime = WasmDiagnosticRuntime::new()?;
    Ok(Self { runtime })
  }

  pub fn diagnose_with_module(
    &self,
    wasm_path: &Path,
    instance_path: &Path,
  ) -> Result<DiagnosticReport, WasmHostError> {
    let module = self
      .runtime
      .load_module_from_file(&wasm_path.display().to_string())?;

    let name = module.module_name()?;
    let version = module.module_version()?;
    info!(name, version, "loaded WASM diagnostic module");

    let system_ram = sysinfo::System::new_all().total_memory();
    module.diagnose(&instance_path.display().to_string(), system_ram)
  }

  pub fn diagnose_with_bytes(
    &self,
    wasm_bytes: &[u8],
    instance_path: &Path,
  ) -> Result<DiagnosticReport, WasmHostError> {
    let module = self.runtime.load_module(wasm_bytes)?;

    let name = module.module_name()?;
    let version = module.module_version()?;
    info!(name, version, "loaded WASM diagnostic module from bytes");

    let system_ram = sysinfo::System::new_all().total_memory();
    module.diagnose(&instance_path.display().to_string(), system_ram)
  }
}
