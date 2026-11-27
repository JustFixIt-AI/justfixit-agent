//! JFX package generation, loading, and validation.
//!
//! Core JFX types (operations, parser, validator, interpreter, platform,
//! security, dry_run, prompts) live in the standalone `justfixit-jfx` crate.
//! This module provides agent-specific functionality that depends on
//! agent internals (LLM, safety pipeline, package cache, hardware tiers).

pub mod ai_loop;
pub mod generator;
pub mod loader;

// Re-export the entire justfixit-jfx public API so existing agent code
// can continue to use `crate::jfx::*` paths unchanged.
pub use justfixit_jfx::dry_run;
pub use justfixit_jfx::interpreter;
pub use justfixit_jfx::operations;
pub use justfixit_jfx::parser;
pub use justfixit_jfx::platform;
pub use justfixit_jfx::prompts;
pub use justfixit_jfx::security;
pub use justfixit_jfx::validator;

pub use justfixit_jfx::{
  ALL_OPERATION_NAMES, JfxOperation, WHITELISTED_SYSTEM_TOOLS, is_known_operation, is_read_only,
  operation_category,
};
pub use justfixit_jfx::{DeniedPathsConfig, LoadedPackage};
pub use justfixit_jfx::{OnFailPolicy, ParseError, ParsedOperation, parse_operation};
pub use justfixit_jfx::{
  PlatformCommand, PlatformTranslator, TranslateError, detect_platform, is_denied_path,
};
pub use justfixit_jfx::{ValidationError, ValidationResult, ValidatorError, validate_package};

pub use generator::{JfxGenerator, JfxGeneratorConfig};
pub use loader::{
  LoaderError, load_from_cache, load_from_path, load_verified_from_cache, load_verified_from_path,
};

/// Errors from JFX generation.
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

impl From<crate::llm::LlmError> for JfxError {
  fn from(err: crate::llm::LlmError) -> Self {
    Self::InferenceFailed(err.to_string())
  }
}

impl From<justfixit_jfx::JfxError> for JfxError {
  fn from(err: justfixit_jfx::JfxError) -> Self {
    match err {
      justfixit_jfx::JfxError::GrammarLoad(s) => Self::GrammarLoad(s),
      justfixit_jfx::JfxError::InferenceFailed(s) => Self::InferenceFailed(s),
      justfixit_jfx::JfxError::ValidationFailed(s) => Self::ValidationFailed(s),
      justfixit_jfx::JfxError::RetriesExhausted {
        attempts,
        last_error,
      } => Self::RetriesExhausted {
        attempts,
        last_error,
      },
    }
  }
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

  #[test]
  fn error_from_llm_error() {
    let llm_err = crate::llm::LlmError::InferenceFailed("model crashed".into());
    let jfx_err: JfxError = llm_err.into();
    match jfx_err {
      JfxError::InferenceFailed(msg) => assert!(msg.contains("model crashed")),
      other => panic!("expected InferenceFailed, got: {other:?}"),
    }
  }
}
