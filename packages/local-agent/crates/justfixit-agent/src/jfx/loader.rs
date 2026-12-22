//! JFX package loader — load packages from file paths or the package cache.
//!
//! Provides two modes:
//! - **Legacy mode**: `load_from_path(path)` — loads a JFX JSON file from any arbitrary path
//! - **Cache mode**: `load_from_cache(cache, id, version)` — loads via the package cache with
//!   ID + version resolution

use crate::cache::package_cache::{CacheError, PackageCache};
use std::path::Path;

pub use justfixit_jfx::LoadedPackage;

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum LoaderError {
  #[error("IO error: {0}")]
  Io(#[from] std::io::Error),

  #[error("JSON parse error: {0}")]
  Json(#[from] serde_json::Error),

  #[error("cache error: {0}")]
  Cache(#[from] CacheError),

  #[error("missing required field: {0}")]
  MissingField(String),

  /// Load-time SignatureGate (AGNT-02) rejected the package.
  #[error("signature rejected: {0}")]
  SignatureRejected(String),

  /// The package matched the compiled-in or verified remote revocation list.
  #[error("package {package_id}@{version} is revoked: {reason}")]
  PackageRevoked {
    package_id: String,
    version: String,
    reason: String,
  },

  /// No trusted public key is configured, so no package can be trusted.
  /// Fail-closed: production load paths refuse to load rather than skip
  /// verification.
  #[error("no trusted public key configured (set JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX)")]
  NoTrustedKey,
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Load a JFX package from a file path **without** signature verification.
///
/// Structural parse only. Reserved for internal/test use and explicitly-opted
/// dev flows. Production load paths MUST use [`load_verified_from_path`] so the
/// load-time SignatureGate (AGNT-02) rejects unsigned/tampered packages.
pub fn load_from_path(path: &Path) -> Result<LoadedPackage, LoaderError> {
  let data = std::fs::read(path)?;
  parse_jfx_bytes(&data)
}

/// Load a JFX package from the package cache **without** signature
/// verification. See [`load_from_path`] — prefer [`load_verified_from_cache`]
/// on production paths.
pub fn load_from_cache(
  cache: &PackageCache,
  package_id: &str,
  version: Option<&str>,
) -> Result<LoadedPackage, LoaderError> {
  let data = cache.load_by_id(package_id, version)?;
  parse_jfx_bytes(&data)
}

/// Load a JFX package from a file path through the load-time SignatureGate
/// (AGNT-02). Hard-rejects packages with a missing or invalid Ed25519
/// signature against the trusted key resolved from configuration.
///
/// Fail-closed: if no trusted key is configured, returns
/// [`LoaderError::NoTrustedKey`] rather than loading an unverified package.
pub fn load_verified_from_path(path: &Path) -> Result<LoadedPackage, LoaderError> {
  let data = std::fs::read(path)?;
  load_verified_bytes(&data)
}

/// Load a JFX package from the package cache through the load-time
/// SignatureGate (AGNT-02). See [`load_verified_from_path`].
pub fn load_verified_from_cache(
  cache: &PackageCache,
  package_id: &str,
  version: Option<&str>,
) -> Result<LoadedPackage, LoaderError> {
  let data = cache.load_by_id(package_id, version)?;
  load_verified_bytes(&data)
}

fn load_verified_bytes(data: &[u8]) -> Result<LoadedPackage, LoaderError> {
  let (v2_keys, policy) = crate::cache::resolve_hybrid_v2_trust_config();
  let v1_keys = crate::cache::resolve_all_trusted_jfx_keys();
  if v1_keys.is_empty() && v2_keys.is_empty() {
    return Err(LoaderError::NoTrustedKey);
  }
  load_verified_bytes_with_policy(data, &v1_keys, &v2_keys, policy)
}

/// Verify and load a JFX package under an explicit
/// [`justfixit_jfx::SignatureVerificationPolicy`] (`ADR-019`).
pub fn load_verified_bytes_with_policy(
  data: &[u8],
  v1_trusted_pubkeys_hex: &[String],
  v2_trusted_keys: &[justfixit_jfx::HybridPublicKeyV2],
  policy: justfixit_jfx::SignatureVerificationPolicy,
) -> Result<LoadedPackage, LoaderError> {
  if v1_trusted_pubkeys_hex.is_empty() && v2_trusted_keys.is_empty() {
    return Err(LoaderError::NoTrustedKey);
  }
  justfixit_jfx::load_verified_with_policy(data, v1_trusted_pubkeys_hex, v2_trusted_keys, policy)
    .map_err(|e| match e {
      justfixit_jfx::LoaderError::PackageRevoked {
        package_id,
        version,
        reason,
      } => LoaderError::PackageRevoked {
        package_id,
        version,
        reason,
      },
      other => LoaderError::SignatureRejected(other.to_string()),
    })
}

/// Testable inner verifier — accepts the trusted public key explicitly rather
/// than reading it from the environment (mirrors minecraft's
/// `verify_signatures_with_key`). Fail-closed: `None` → [`LoaderError::NoTrustedKey`].
#[cfg(test)]
fn load_verified_bytes_with_key(
  data: &[u8],
  trusted_pubkey_hex: Option<&str>,
) -> Result<LoadedPackage, LoaderError> {
  let trusted_hex = trusted_pubkey_hex.ok_or(LoaderError::NoTrustedKey)?;
  justfixit_jfx::load_verified(data, trusted_hex).map_err(|e| match e {
    justfixit_jfx::LoaderError::PackageRevoked {
      package_id,
      version,
      reason,
    } => LoaderError::PackageRevoked {
      package_id,
      version,
      reason,
    },
    other => LoaderError::SignatureRejected(other.to_string()),
  })
}

/// Resolve the trusted Ed25519 public key (64-char hex) from configuration.
///
/// Delegates to [`justfixit_jfx::resolve_trusted_key`] — the single trust
/// resolver shared by the executor and the minecraft repair path. Precedence:
/// `JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX` env override > compiled-in channel
/// default (fresh installs verify with zero setup).
#[cfg(test)]
fn resolve_trusted_pubkey_hex() -> Option<String> {
  justfixit_jfx::resolve_trusted_key()
}

// ---------------------------------------------------------------------------
// Internal
// ---------------------------------------------------------------------------

fn parse_jfx_bytes(data: &[u8]) -> Result<LoadedPackage, LoaderError> {
  let value: serde_json::Value = serde_json::from_slice(data)?;

  let obj = value
    .as_object()
    .ok_or_else(|| LoaderError::MissingField("root must be a JSON object".into()))?;

  let package_id = obj
    .get("package_id")
    .and_then(|v| v.as_str())
    .ok_or_else(|| LoaderError::MissingField("package_id".into()))?
    .to_string();

  let version = obj
    .get("version")
    .and_then(|v| v.as_str())
    .ok_or_else(|| LoaderError::MissingField("version".into()))?
    .to_string();

  let jfx_version = obj
    .get("jfx_version")
    .and_then(|v| v.as_str())
    .ok_or_else(|| LoaderError::MissingField("jfx_version".into()))?
    .to_string();

  // Validate that required sections exist
  for key in &["metadata", "execution", "rollback"] {
    if !obj.contains_key(*key) {
      return Err(LoaderError::MissingField(key.to_string()));
    }
  }

  Ok(LoadedPackage {
    package_id,
    version,
    jfx_version,
    raw: value,
  })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use crate::cache::PackageCache;

  const SAMPLE_JFX: &str = r#"{
        "jfx_version": "1.0",
        "package_id": "com.test.example.fix",
        "version": "1.0.0",
        "metadata": {
            "name": "Example Fix",
            "description": "A test fix",
            "author": "test",
            "platform": ["windows"],
            "category": "test",
            "risk_level": "low",
            "estimated_time_minutes": 1,
            "requires_reboot": false,
            "tags": ["test"]
        },
        "signatures": {
            "vendor": { "signer": "test", "signature": "sig", "certificate": "cert" },
            "platform": { "signer": "test", "signature": "sig", "certificate": "cert" },
            "content_hash": "sha256:test"
        },
        "diagnostics": {
            "detection_rules": ["CHECK_SERVICE status TestSvc"],
            "applies_when": "ANY"
        },
        "prerequisites": [],
        "execution": {
            "pre_flight": ["LOG 'starting'"],
            "steps": [
                { "step": 1, "action": "LOG 'doing work'", "on_fail": "CONTINUE" }
            ],
            "post_flight": ["LOG 'done'"]
        },
        "rollback": {
            "steps": [
                { "step": 1, "action": "LOG 'rolling back'", "on_fail": "CONTINUE" }
            ]
        },
        "verification": {
            "success_criteria": ["CHECK_SERVICE status TestSvc == running"],
            "timeout_minutes": 1
        }
    }"#;

  #[test]
  fn load_from_path_valid_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.jfx");
    std::fs::write(&path, SAMPLE_JFX).unwrap();

    let pkg = load_from_path(&path).unwrap();
    assert_eq!(pkg.package_id, "com.test.example.fix");
    assert_eq!(pkg.version, "1.0.0");
    assert_eq!(pkg.jfx_version, "1.0");
    assert!(pkg.raw.is_object());
  }

  #[test]
  fn load_from_path_nonexistent() {
    let result = load_from_path(Path::new("/nonexistent/file.jfx"));
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), LoaderError::Io(_)));
  }

  #[test]
  fn load_from_path_invalid_json() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bad.jfx");
    std::fs::write(&path, "not json {{{").unwrap();

    let result = load_from_path(&path);
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), LoaderError::Json(_)));
  }

  #[test]
  fn load_from_path_missing_package_id() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("missing.jfx");
    std::fs::write(
            &path,
            r#"{"jfx_version": "1.0", "version": "1.0.0", "metadata": {}, "execution": {}, "rollback": {}}"#,
        )
        .unwrap();

    let result = load_from_path(&path);
    assert!(result.is_err());
    match result.unwrap_err() {
      LoaderError::MissingField(f) => assert_eq!(f, "package_id"),
      other => panic!("expected MissingField, got: {other:?}"),
    }
  }

  #[test]
  fn load_from_path_missing_execution() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("noexec.jfx");
    std::fs::write(
            &path,
            r#"{"jfx_version": "1.0", "package_id": "com.test.x", "version": "1.0.0", "metadata": {}, "rollback": {}}"#,
        )
        .unwrap();

    let result = load_from_path(&path);
    assert!(result.is_err());
    match result.unwrap_err() {
      LoaderError::MissingField(f) => assert_eq!(f, "execution"),
      other => panic!("expected MissingField(execution), got: {other:?}"),
    }
  }

  #[test]
  fn load_from_cache_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let mut cache = PackageCache::new(dir.path()).unwrap();

    cache
      .save_package(
        "com.test.example.fix",
        "1.0.0",
        3,
        &[],
        &[],
        SAMPLE_JFX.as_bytes(),
      )
      .unwrap();

    let pkg = load_from_cache(&cache, "com.test.example.fix", Some("1.0.0")).unwrap();
    assert_eq!(pkg.package_id, "com.test.example.fix");
    assert_eq!(pkg.version, "1.0.0");
  }

  #[test]
  fn load_from_cache_resolves_latest() {
    let dir = tempfile::tempdir().unwrap();
    let mut cache = PackageCache::new(dir.path()).unwrap();

    cache
      .save_package(
        "com.test.example.fix",
        "1.0.0",
        3,
        &[],
        &[],
        SAMPLE_JFX.as_bytes(),
      )
      .unwrap();

    // Load with None version → resolves to latest (1.0.0)
    let pkg = load_from_cache(&cache, "com.test.example.fix", None).unwrap();
    assert_eq!(pkg.version, "1.0.0");
  }

  #[test]
  fn load_from_cache_not_found() {
    let dir = tempfile::tempdir().unwrap();
    let cache = PackageCache::new(dir.path()).unwrap();

    let result = load_from_cache(&cache, "com.nonexistent.pkg", None);
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), LoaderError::Cache(_)));
  }

  #[test]
  fn parse_jfx_bytes_non_object() {
    let data = b"[1, 2, 3]";
    let result = parse_jfx_bytes(data);
    assert!(result.is_err());
    match result.unwrap_err() {
      LoaderError::MissingField(f) => assert!(f.contains("root must be")),
      other => panic!("expected MissingField, got: {other:?}"),
    }
  }

  #[test]
  fn loaded_package_raw_has_all_fields() {
    let data = SAMPLE_JFX.as_bytes();
    let pkg = parse_jfx_bytes(data).unwrap();

    let obj = pkg.raw.as_object().unwrap();
    assert!(obj.contains_key("metadata"));
    assert!(obj.contains_key("execution"));
    assert!(obj.contains_key("rollback"));
    assert!(obj.contains_key("signatures"));
    assert!(obj.contains_key("diagnostics"));
  }

  // -------------------------------------------------------------------------
  // SignatureGate wiring (AGNT-02) — agent loader delegates to the verified
  // jfx gate with the trusted key resolved from configuration. Tests inject
  // the key explicitly (no env mutation) via `load_verified_bytes_with_key`,
  // mirroring minecraft's `verify_signatures_with_key`.
  // -------------------------------------------------------------------------

  use ed25519_dalek::{Signer, SigningKey};
  use rand::rngs::OsRng;

  fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
  }

  /// A full wire package (with required sections) carrying a platform
  /// signature over its CANONICAL content hash, signed by `signing_key`.
  ///
  /// The `content_hash` is recomputed from the body (sans `signatures`) via the
  /// shared `recompute_content_hash`, so the gate's content_hash↔body binding
  /// accepts it. The signature is Ed25519 over that real hash.
  fn signed_full_package(signing_key: &SigningKey) -> String {
    let body = serde_json::json!({
      "jfx_version": "1.0",
      "package_id": "com.test.signed.fix",
      "version": "1.0.0",
      "metadata": {},
      "execution": { "steps": [] },
      "rollback": { "steps": [] }
    });
    let content_hash = justfixit_jfx::recompute_content_hash(&body)
      .expect("recompute content hash for test fixture");
    let sig_hex = hex_encode(&signing_key.sign(content_hash.as_bytes()).to_bytes());

    let mut full = body;
    full.as_object_mut().unwrap().insert(
      "signatures".to_string(),
      serde_json::json!({
        "platform": { "signer": "justfixit.ai", "signature": sig_hex, "certificate": "cert" },
        "content_hash": content_hash
      }),
    );
    serde_json::to_string(&full).expect("serialize signed test package")
  }

  #[test]
  fn load_verified_accepts_valid_signature() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let pubkey_hex = hex_encode(&signing_key.verifying_key().to_bytes());
    let json = signed_full_package(&signing_key);

    let pkg = load_verified_bytes_with_key(json.as_bytes(), Some(&pubkey_hex))
      .expect("validly-signed package must load");
    assert_eq!(pkg.package_id, "com.test.signed.fix");
  }

  #[test]
  fn load_verified_rejects_tampered_signature() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let pubkey_hex = hex_encode(&signing_key.verifying_key().to_bytes());
    // Tamper the BODY (package_id) post-signing while leaving signatures
    // (content_hash + signature) intact. The Ed25519 check still passes over
    // the declared hash STRING, so the content_hash↔body binding must reject.
    let json =
      signed_full_package(&signing_key).replace("com.test.signed.fix", "com.attacker.swapped.fix");

    let result = load_verified_bytes_with_key(json.as_bytes(), Some(&pubkey_hex));
    assert!(
      matches!(result, Err(LoaderError::SignatureRejected(_))),
      "tampered package must be rejected, got: {result:?}"
    );
  }

  #[test]
  fn load_verified_rejects_wrong_key() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let other_key = SigningKey::generate(&mut OsRng);
    let wrong_hex = hex_encode(&other_key.verifying_key().to_bytes());
    let json = signed_full_package(&signing_key);

    let result = load_verified_bytes_with_key(json.as_bytes(), Some(&wrong_hex));
    assert!(
      matches!(result, Err(LoaderError::SignatureRejected(_))),
      "wrong-key package must be rejected, got: {result:?}"
    );
  }

  #[test]
  fn load_verified_fails_closed_without_trusted_key() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let json = signed_full_package(&signing_key);

    let result = load_verified_bytes_with_key(json.as_bytes(), None);
    assert!(
      matches!(result, Err(LoaderError::NoTrustedKey)),
      "missing trusted key must fail closed, got: {result:?}"
    );
  }
}
