#![allow(missing_docs)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]
#![cfg_attr(test, allow(clippy::unwrap_used))]
#![cfg_attr(not(test), deny(clippy::panic))]
#![cfg_attr(test, allow(clippy::panic))]
#![cfg_attr(test, allow(clippy::manual_string_new, clippy::needless_collect))]
#![cfg_attr(test, allow(unused_variables, unused_imports))]
#![allow(clippy::collapsible_if)]
//! justfixit-jfx — JFX language library.
//!
//! A standalone Rust library for parsing, validating, translating,
//! and executing JFX fix packages. Provider-agnostic: defines traits
//! at crate boundaries so consumers supply concrete implementations.

pub mod canonical;
pub mod dry_run;
pub mod interpreter;
pub mod loader;
pub mod operations;
pub mod parser;
pub mod platform;
pub mod preflight;
pub mod prompts;
pub mod security;
pub mod trust;
pub mod validator;

pub use canonical::{CanonicalError, recompute_content_hash};
pub use loader::{
  LoaderError, load_from_bytes, load_from_path, load_verified, load_verified_from_path,
};
pub use operations::{
  ALL_OPERATION_NAMES, JfxOperation, WHITELISTED_SYSTEM_TOOLS, is_destructive, is_known_operation,
  is_read_only, is_restorative, operation_category,
};
pub use parser::{OnFailPolicy, ParseError, ParsedOperation, parse_operation};
pub use platform::{
  PlatformCommand, PlatformTranslator, TranslateError, detect_platform, is_denied_path,
};
pub use preflight::{ErrorSeverity, PreflightError, PreflightReport, PreflightWarning, preflight};
pub use security::DeniedPathsConfig;
pub use trust::{
  TRUSTED_KEY_ENV_VAR, default_trusted_key_hex, is_demo_or_placeholder_key, resolve_trusted_key,
};
pub use validator::{
  MAX_OPERATION_LENGTH, MAX_STEPS, ValidationError, ValidationResult, ValidatorError,
  validate_package,
};

/// Errors from JFX operations.
#[derive(Debug, thiserror::Error)]
pub enum JfxError {
  /// Grammar file could not be loaded.
  #[error("grammar load error: {0}")]
  GrammarLoad(String),
  /// LLM inference failed during generation.
  #[error("inference error: {0}")]
  InferenceFailed(String),
  /// Generated output failed validation.
  #[error("validation error: {0}")]
  ValidationFailed(String),
  /// All retry attempts exhausted.
  #[error("all {attempts} retries exhausted, last error: {last_error}")]
  RetriesExhausted { attempts: u32, last_error: String },
}

/// A loaded JFX package with validated structure.
///
/// Wraps the raw JSON value and provides typed accessors for the
/// most commonly needed fields. The full JFX schema is rich and
/// platform-specific, so we keep the raw value available for
/// downstream consumers (executor, safety pipeline, etc.).
#[derive(Debug, Clone)]
pub struct LoadedPackage {
  pub package_id: String,
  pub version: String,
  pub jfx_version: String,
  pub raw: serde_json::Value,
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn error_display_grammar_load() {
    let err = JfxError::GrammarLoad("file not found".into());
    assert_eq!(err.to_string(), "grammar load error: file not found");
  }

  #[test]
  fn error_display_inference_failed() {
    let err = JfxError::InferenceFailed("timeout".into());
    assert_eq!(err.to_string(), "inference error: timeout");
  }

  #[test]
  fn error_display_validation_failed() {
    let err = JfxError::ValidationFailed("missing key".into());
    assert_eq!(err.to_string(), "validation error: missing key");
  }

  #[test]
  fn error_display_retries_exhausted() {
    let err = JfxError::RetriesExhausted {
      attempts: 3,
      last_error: "bad json".into(),
    };
    assert_eq!(
      err.to_string(),
      "all 3 retries exhausted, last error: bad json"
    );
  }

  #[test]
  fn error_is_send_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<JfxError>();
  }
}
