use thiserror::Error;

/// Errors returned by the sandboxed WASM diagnostic host runtime.
#[derive(Debug, Error)]
pub enum WasmHostError {
  #[error("wasmtime error: {0}")]
  Wasmtime(#[from] wasmtime::Error),

  #[error("failed to load WASM module from {path}: {source}")]
  ModuleLoad {
    path: String,
    source: std::io::Error,
  },

  #[error("WASM module size {size} bytes exceeds maximum allowed {max} bytes")]
  ModuleTooLarge { size: usize, max: usize },

  #[error("WASM module signature verification failed: {0}")]
  InvalidSignature(String),

  #[error("failed to resolve trusted WASM signing key: {0}")]
  UntrustedKey(String),

  #[error("invalid diagnostic instance root '{path}': {reason}")]
  InvalidInstanceRoot { path: String, reason: String },

  #[error("module missing required export: {0}")]
  MissingExport(String),

  #[error("WASM module exceeded CPU fuel budget")]
  FuelExhausted,

  #[error("WASM module exceeded execution wall-clock timeout")]
  ExecutionTimeout,

  #[error("diagnostic report size {size} bytes exceeds maximum allowed {max} bytes")]
  ReportTooLarge { size: usize, max: usize },

  #[error("failed to deserialize diagnostic report: {0}")]
  DeserializeReport(#[from] serde_json::Error),

  #[error("diagnose returned invalid result: {0}")]
  InvalidResult(String),
}
