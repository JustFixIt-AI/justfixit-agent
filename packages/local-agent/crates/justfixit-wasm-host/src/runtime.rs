use crate::error::WasmHostError;
use crate::host_state::HostState;
use crate::linker_setup::register_host_functions;
use justfixit_minecraft_core::DiagnosticReport;
use tracing::info;
use wasmtime::component::{Component, Linker, Val};
use wasmtime::{Config, Engine, Store};
use wasmtime_wasi::WasiCtxBuilder;

pub struct WasmDiagnosticRuntime {
  engine: Engine,
  linker: Linker<HostState>,
}

impl WasmDiagnosticRuntime {
  pub fn new() -> Result<Self, WasmHostError> {
    let mut config = Config::new();
    config.wasm_component_model(true);
    let engine = Engine::new(&config)?;

    let mut linker: Linker<HostState> = Linker::new(&engine);
    wasmtime_wasi::p2::add_to_linker_sync(&mut linker)?;
    register_host_functions(&mut linker)?;

    info!("WASM diagnostic runtime initialized");
    Ok(Self { engine, linker })
  }

  pub fn load_module(&self, wasm_bytes: &[u8]) -> Result<WasmModule<'_>, WasmHostError> {
    let component = Component::new(&self.engine, wasm_bytes)?;
    Ok(WasmModule {
      engine: self.engine.clone(),
      linker: &self.linker,
      component,
    })
  }

  pub fn load_module_from_file(&self, path: &str) -> Result<WasmModule<'_>, WasmHostError> {
    let bytes = std::fs::read(path).map_err(|e| WasmHostError::ModuleLoad {
      path: path.to_string(),
      source: e,
    })?;
    self.load_module(&bytes)
  }
}

pub struct WasmModule<'a> {
  engine: Engine,
  linker: &'a Linker<HostState>,
  component: Component,
}

impl<'a> WasmModule<'a> {
  pub fn module_name(&self) -> Result<String, WasmHostError> {
    let mut store = self.new_store()?;
    let instance = self.linker.instantiate(&mut store, &self.component)?;

    let func = instance
      .get_func(&mut store, "module-name")
      .ok_or_else(|| WasmHostError::MissingExport("module-name".into()))?;

    let mut results = vec![Val::String("".into())];
    func.call(&mut store, &[], &mut results)?;

    match &results[0] {
      Val::String(s) => Ok(s.to_string()),
      other => Err(WasmHostError::InvalidResult(format!(
        "module-name returned {other:?}"
      ))),
    }
  }

  pub fn module_version(&self) -> Result<String, WasmHostError> {
    let mut store = self.new_store()?;
    let instance = self.linker.instantiate(&mut store, &self.component)?;

    let func = instance
      .get_func(&mut store, "module-version")
      .ok_or_else(|| WasmHostError::MissingExport("module-version".into()))?;

    let mut results = vec![Val::String("".into())];
    func.call(&mut store, &[], &mut results)?;

    match &results[0] {
      Val::String(s) => Ok(s.to_string()),
      other => Err(WasmHostError::InvalidResult(format!(
        "module-version returned {other:?}"
      ))),
    }
  }

  pub fn diagnose(
    &self,
    instance_path: &str,
    system_ram_bytes: u64,
  ) -> Result<DiagnosticReport, WasmHostError> {
    let mut store = self.new_store()?;
    let instance = self.linker.instantiate(&mut store, &self.component)?;

    let func = instance
      .get_func(&mut store, "diagnose")
      .ok_or_else(|| WasmHostError::MissingExport("diagnose".into()))?;

    info!(instance_path, "running WASM diagnostic module");

    let mut results = vec![Val::String("".into())];
    func.call(
      &mut store,
      &[
        Val::String(instance_path.into()),
        Val::U64(system_ram_bytes),
      ],
      &mut results,
    )?;

    match &results[0] {
      Val::String(json) => {
        let report: DiagnosticReport = serde_json::from_str(json)?;
        Ok(report)
      }
      other => Err(WasmHostError::InvalidResult(format!(
        "diagnose returned {other:?}"
      ))),
    }
  }

  fn new_store(&self) -> Result<Store<HostState>, WasmHostError> {
    let wasi = WasiCtxBuilder::new().build();
    let state = HostState::new(wasi);
    Ok(Store::new(&self.engine, state))
  }
}
