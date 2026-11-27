use thiserror::Error;

#[derive(Debug, Error)]
pub enum WasmHostError {
  #[error("wasmtime error: {0}")]
  Wasmtime(#[from] wasmtime::Error),

  #[error("failed to load WASM module from {path}: {source}")]
  ModuleLoad {
    path: String,
    source: std::io::Error,
  },

  #[error("module missing required export: {0}")]
  MissingExport(String),

  #[error("failed to deserialize diagnostic report: {0}")]
  DeserializeReport(#[from] serde_json::Error),

  #[error("diagnose returned invalid result: {0}")]
  InvalidResult(String),
}
