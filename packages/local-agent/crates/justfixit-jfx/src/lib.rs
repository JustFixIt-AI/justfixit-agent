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
pub mod hybrid_v2;
pub mod interpreter;
pub mod loader;
pub mod operations;
pub mod parser;
pub mod platform;
pub mod policy;
pub mod predicate;
pub mod preflight;
pub mod prompts;
pub mod revocation;
pub mod security;
pub mod trust;
pub mod validator;

pub use canonical::{
  CanonicalError, MAX_CANONICAL_DEPTH, MAX_SAFE_INTEGER, canonical_package_bytes,
  canonicalize_raw_json, canonicalize_value, parse_json_no_duplicate_keys, recompute_content_hash,
  recompute_content_hash_sha384,
};
pub use hybrid_v2::{
  HYBRID_V2_ALG, HYBRID_V2_DIGEST_ALG, HYBRID_V2_SIG_VERSION, HybridDomain, HybridKeyPairV2,
  HybridPublicKeyV2, HybridV2Error, MAX_ENVELOPE_V2_HEADER_BYTES, MAX_SECURITY_POLICY_BYTES,
  ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES, P384_RAW_POINT_BYTES, P384_SPKI_DER_BYTES,
  P384_SPKI_PREFIX, REVOCATIONS_SIG_DOMAIN_V1, SECURITY_POLICY_SIG_DOMAIN_V1, SignatureEnvelopeV2,
  SignatureVerificationPolicy, Signatures, build_security_policy_signed_payload,
  build_security_policy_v1_signing_input, decode_envelope_v2_header, encode_envelope_v2_header,
  package_has_v2_signature_material, parse_envelope_v2_json, sign_hybrid_v2,
  validate_hybrid_public_key_v2, validate_v2_dual_slot_independence, verify_hybrid_v2,
  verify_package_hybrid_v2, verify_package_hybrid_v2_with_roles,
};
pub use loader::{
  LoaderError, load_from_bytes, load_from_path, load_verified, load_verified_from_path,
  load_verified_hybrid_v2, load_verified_hybrid_v2_with_roles, load_verified_with_policy,
};
pub use operations::{
  ALL_OPERATION_NAMES, JfxOperation, WHITELISTED_SYSTEM_TOOLS, is_destructive, is_known_operation,
  is_read_only, is_restorative, operation_category,
};
pub use parser::{
  MAX_WAIT_SECONDS, MIN_WAIT_SECONDS, OnFailPolicy, ParseError, ParsedOperation, parse_operation,
};
pub use platform::{
  PlatformCommand, PlatformTranslator, TranslateError, detect_platform, is_denied_path,
};
pub use predicate::{
  ComparisonOperator, DiagnosticCommandOutput, ParsedConditionPredicate,
  evaluate_predicate_comparison, evaluate_predicate_comparison_with_disk_threshold,
  normalize_diagnostic_value, parse_condition_predicate, parse_df_available_gb,
};
pub use preflight::{ErrorSeverity, PreflightError, PreflightReport, PreflightWarning, preflight};
#[cfg(test)]
pub use revocation::clear_installed_revocations;
pub use revocation::{
  KillSwitchRevokedPackage, MAX_REVOCATIONS_FILE_BYTES, REVOCATIONS_SCHEMA_VERSION,
  RevocationCheckMatch, RevocationError, RevocationManifest, RevokedPackageEntry,
  builtin_revocation_manifest, check_effective_package_revocation,
  check_effective_package_value_revocation, check_package_value_revocation,
  effective_revocation_manifest, install_catalog_kill_switch_revocations,
  install_verified_revocation_manifest, load_verified_revocations_from_base_dir,
  load_verified_revocations_from_cache_dir, parse_revocation_manifest, verify_revocations_v1,
  verify_revocations_v2, verify_revocations_with_policy,
};
pub use security::DeniedPathsConfig;
pub use trust::{
  KEY_ROTATION_SCHEMA_VERSION, KEY_ROTATION_V2_SCHEMA_VERSION, KeyRotationError,
  SELF_HOSTED_CATALOG_URL_ENV_VAR, SELF_HOSTED_PUBLIC_KEY_ENV_VAR, SelfHostedCatalogConfig,
  SelfHostedCatalogError, SignedKeyRotation, SignedKeyRotationV2, TRUST_ANCHORS_V2_SCHEMA_VERSION,
  TRUSTED_KEY_ENV_VAR, TrustAnchorRolesV2, TrustAnchorV2Error, TrustAnchorV2Status, TrustAnchorsV2,
  TrustRoleV2, clear_rotated_key, clear_rotated_v2_keys, compiled_trusted_v2_anchors,
  default_trusted_key_hex, default_trusted_v2_keys, install_signed_key_rotation,
  install_signed_key_rotation_v2, install_signed_key_rotation_v2_at, is_demo_or_placeholder_key,
  is_demo_or_placeholder_v2_key, load_and_install_rotation_file,
  parse_and_validate_v2_trust_anchors, resolve_self_hosted_catalog_config, resolve_trusted_key,
  resolve_trusted_v2_keys, validate_self_hosted_catalog_config,
  validate_self_hosted_catalog_config_with_policy, validate_self_hosted_catalog_url,
  verify_key_rotation_v2_with_anchors, verify_key_rotation_with_anchor, verify_signed_key_rotation,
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
