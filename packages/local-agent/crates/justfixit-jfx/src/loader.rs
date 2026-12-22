//! JFX package loader — load packages from file paths or raw bytes.
//!
//! Provides basic loading without cache dependencies. The agent crate
//! extends this with cache-based loading via `PackageCache`.

use crate::LoadedPackage;
use std::path::Path;

#[derive(Debug, thiserror::Error)]
pub enum LoaderError {
  #[error("IO error: {0}")]
  Io(#[from] std::io::Error),

  #[error("JSON parse error: {0}")]
  Json(String),

  #[error("missing required field: {0}")]
  MissingField(String),

  /// The load-time SignatureGate (AGNT-02) rejected the package: its Ed25519
  /// signature was missing, malformed, or did not verify under the trusted
  /// public key. Fail-closed — an unsigned/untrusted package never loads.
  #[error("signature rejected: {0}")]
  SignatureRejected(String),

  /// The package matched the compiled-in or verified remote revocation list
  /// (by `(package_id, version)` or canonical content hash). Fail-closed.
  #[error("package {package_id}@{version} is revoked: {reason}")]
  PackageRevoked {
    package_id: String,
    version: String,
    reason: String,
  },
}

fn enforce_effective_revocation(raw: &serde_json::Value) -> Result<(), LoaderError> {
  match crate::revocation::check_effective_package_value_revocation(raw) {
    Ok(Some(hit)) => Err(LoaderError::PackageRevoked {
      package_id: hit.package_id,
      version: hit.version,
      reason: hit.reason,
    }),
    Ok(None) => Ok(()),
    Err(err) => Err(LoaderError::SignatureRejected(format!(
      "revocation check failed closed: {err}"
    ))),
  }
}

/// Load a JFX package from a file path.
pub fn load_from_path(path: &Path) -> Result<LoadedPackage, LoaderError> {
  let data = std::fs::read(path)?;
  parse_jfx_bytes(&data)
}

/// Load a JFX package from raw bytes.
///
/// **Unverified.** Performs structural parsing only — it does NOT check the
/// package signature. Reserved for internal/test use. Production load paths
/// MUST use [`load_verified`] / [`load_verified_from_path`] so that the
/// load-time SignatureGate (AGNT-02) rejects unsigned or tampered packages.
pub fn load_from_bytes(data: &[u8]) -> Result<LoadedPackage, LoaderError> {
  parse_jfx_bytes(data)
}

/// Load a JFX package from raw bytes, hard-rejecting any package whose
/// Ed25519 signature is missing, malformed, or does not verify under the
/// supplied trusted public key (AGNT-02 SignatureGate / VAL-01).
///
/// This is the load-time trust boundary: an untrusted package never even
/// parses into a [`LoadedPackage`]. The verification scheme matches the
/// agent's wire format and `justfixit-minecraft-native`'s
/// `verify_signatures_with_key` — Ed25519 over the bytes of
/// `signatures.content_hash`, preferring the `platform` signature and
/// falling back to `vendor`.
///
/// # Arguments
/// * `data` — raw JFX package bytes (JSON wire format)
/// * `trusted_pubkey_hex` — the trusted Ed25519 public key as 64-char hex
///   (32 bytes). Supplied by the caller (typically via
///   [`crate::trust::resolve_trusted_key`], which resolves
///   `JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX` or the compiled-in channel default —
///   see `trust.rs`). The loader itself takes the key as a plain parameter
///   and never reads env/config directly; the crate does embed a compiled-in
///   channel default (`trust.rs`), but resolving it into a value the loader
///   can use is the caller's responsibility.
///
/// Fail-closed: any missing/invalid input yields [`LoaderError::SignatureRejected`].
pub fn load_verified(data: &[u8], trusted_pubkey_hex: &str) -> Result<LoadedPackage, LoaderError> {
  let package = parse_jfx_bytes(data)?;
  enforce_effective_revocation(&package.raw)?;
  verify_package_signature(&package.raw, trusted_pubkey_hex)?;
  Ok(package)
}

/// Load a JFX package from raw bytes, enforcing hybrid v2 (`ML-DSA-87 + ECDSA P-384 / SHA-384`)
/// dual-signature and canonical `content_hash_sha384` verification (`ADR-019` Phase 2).
///
/// Fail-closed: rejects any missing/malformed/invalid hybrid v2 envelope or SHA-384 mismatch
/// with [`LoaderError::SignatureRejected`], and rejects revoked packages with
/// [`LoaderError::PackageRevoked`].
pub fn load_verified_hybrid_v2(
  data: &[u8],
  trusted_keys: &[crate::hybrid_v2::HybridPublicKeyV2],
) -> Result<LoadedPackage, LoaderError> {
  let package = parse_jfx_bytes(data)?;
  enforce_effective_revocation(&package.raw)?;
  crate::hybrid_v2::verify_package_hybrid_v2(&package.raw, trusted_keys)
    .map_err(|e| LoaderError::SignatureRejected(e.to_string()))?;
  Ok(package)
}

/// Load a JFX package from raw bytes using separate `fix-packages-platform`
/// and `fix-packages-vendor` trust key lists, enforcing `vendor != platform`
/// key and signature independence.
pub fn load_verified_hybrid_v2_with_roles(
  data: &[u8],
  platform_keys: &[crate::hybrid_v2::HybridPublicKeyV2],
  vendor_keys: &[crate::hybrid_v2::HybridPublicKeyV2],
) -> Result<LoadedPackage, LoaderError> {
  let package = parse_jfx_bytes(data)?;
  enforce_effective_revocation(&package.raw)?;
  crate::hybrid_v2::verify_package_hybrid_v2_with_roles(&package.raw, platform_keys, vendor_keys)
    .map_err(|e| LoaderError::SignatureRejected(e.to_string()))?;
  Ok(package)
}

/// Load a JFX package from raw bytes under an explicit [`crate::hybrid_v2::SignatureVerificationPolicy`].
///
/// # Security Invariants (Fail-Closed)
/// - Enforces the compiled-in and verified remote revocation list, returning
///   [`LoaderError::PackageRevoked`] for any revoked `(package_id, version)` or
///   content hash.
/// - `HybridV2Required` unconditionally
///   verifies `signatures.content_hash_sha384` and `signatures.v2` over `HybridDomain::Jfx`
///   against `v2_trusted_keys`. Legacy v1-only packages and empty `v2_trusted_keys` fail closed.
/// - `DualTransition` enforces:
///   - If the package carries ANY v2 signature material (`signatures.v2` or
///     `signatures.content_hash_sha384`) and either `require_v2_when_present` is `true`
///     or `v2_trusted_keys` is non-empty, full hybrid v2 verification MUST succeed —
///     corrupt, forged, cross-domain, or stripped-v2 downgrade attempts NEVER fall back to v1.
///   - Otherwise verifies legacy v1 Ed25519 against `v1_trusted_pubkeys_hex` (failing closed
///     if empty or if no key verifies).
pub fn load_verified_with_policy(
  data: &[u8],
  v1_trusted_pubkeys_hex: &[String],
  v2_trusted_keys: &[crate::hybrid_v2::HybridPublicKeyV2],
  policy: crate::hybrid_v2::SignatureVerificationPolicy,
) -> Result<LoadedPackage, LoaderError> {
  let package = parse_jfx_bytes(data)?;
  enforce_effective_revocation(&package.raw)?;
  match policy {
    crate::hybrid_v2::SignatureVerificationPolicy::HybridV2Required => {
      crate::hybrid_v2::verify_package_hybrid_v2(&package.raw, v2_trusted_keys)
        .map_err(|e| LoaderError::SignatureRejected(e.to_string()))?;
      Ok(package)
    }
    crate::hybrid_v2::SignatureVerificationPolicy::DualTransition {
      require_v2_when_present,
    } => {
      let has_v2 = crate::hybrid_v2::package_has_v2_signature_material(&package.raw);
      if has_v2 && (require_v2_when_present || !v2_trusted_keys.is_empty()) {
        crate::hybrid_v2::verify_package_hybrid_v2(&package.raw, v2_trusted_keys)
          .map_err(|e| LoaderError::SignatureRejected(e.to_string()))?;
        return Ok(package);
      }

      let mut attempted = false;
      let mut last_err: Option<LoaderError> = None;
      for key in v1_trusted_pubkeys_hex {
        let trimmed = key.trim();
        if trimmed.is_empty() {
          continue;
        }
        attempted = true;
        match verify_package_signature(&package.raw, trimmed) {
          Ok(()) => return Ok(package),
          Err(e) => last_err = Some(e),
        }
      }
      if !attempted {
        return Err(LoaderError::SignatureRejected(
          "no trusted Ed25519 public keys configured".into(),
        ));
      }
      Err(last_err.unwrap_or_else(|| {
        LoaderError::SignatureRejected("Ed25519 signature verification failed".into())
      }))
    }
  }
}

/// Load a JFX package from a file path through the load-time SignatureGate.
///
/// See [`load_verified`]. Unsigned/untrusted packages are rejected before a
/// [`LoadedPackage`] is returned.
pub fn load_verified_from_path(
  path: &Path,
  trusted_pubkey_hex: &str,
) -> Result<LoadedPackage, LoaderError> {
  let data = std::fs::read(path)?;
  load_verified(&data, trusted_pubkey_hex)
}

fn parse_jfx_bytes(data: &[u8]) -> Result<LoadedPackage, LoaderError> {
  let value = crate::canonical::parse_json_no_duplicate_keys(data)
    .map_err(|e| LoaderError::Json(e.to_string()))?;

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

  Ok(LoadedPackage {
    package_id,
    version,
    jfx_version,
    raw: value,
  })
}

/// Verify the package's Ed25519 signature against the trusted public key.
///
/// Matches the agent wire format and `justfixit-minecraft-native`'s
/// `verify_signatures_with_key`: the signed payload is the bytes of
/// `signatures.content_hash`; the signature is the hex `signature` of the
/// `platform` entry (falling back to `vendor`); both verified under the
/// supplied trusted key. Fail-closed on any missing/invalid input.
fn verify_package_signature(
  raw: &serde_json::Value,
  trusted_pubkey_hex: &str,
) -> Result<(), LoaderError> {
  use ed25519_dalek::{Signature, VerifyingKey};

  let reject = |msg: &str| LoaderError::SignatureRejected(msg.to_string());

  let signatures = raw
    .get("signatures")
    .and_then(|v| v.as_object())
    .ok_or_else(|| reject("package has no `signatures` block"))?;

  crate::hybrid_v2::validate_v2_dual_slot_independence(raw).map_err(|e| reject(&e.to_string()))?;

  // SIGNATURE_CONTRACT.md §1.8: if `signature_format` is present, it MUST be
  // `"ed25519"`. Hard-reject any other value or non-string type.
  if let Some(fmt_val) = signatures.get("signature_format") {
    match fmt_val.as_str() {
      Some("ed25519") => {}
      Some(other) => {
        return Err(reject(&format!(
          "unsupported signature_format `{other}` (only `ed25519` is permitted)"
        )));
      }
      None => {
        return Err(reject("signature_format must be the string `ed25519`"));
      }
    }
  }

  let content_hash = signatures
    .get("content_hash")
    .and_then(|v| v.as_str())
    .ok_or_else(|| reject("signatures block has no `content_hash`"))?;

  // Bind the declared content_hash to the actual package body: recompute the
  // canonical (RFC 8785) hash of the package with the `signatures` block
  // removed and reject on mismatch. Without this, an attacker who tampers the
  // body but preserves the declared hash+signature would pass verification —
  // the Ed25519 check below only proves the signer authorized this hash
  // STRING, not that the body still matches it. Fail-closed.
  let recomputed = crate::canonical::recompute_content_hash(raw)
    .map_err(|e| reject(&format!("could not recompute content hash: {e}")))?;
  if recomputed != content_hash {
    return Err(reject(
      "content_hash does not match package content (body tampered)",
    ));
  }

  // Prefer the platform signature, fall back to vendor ONLY when platform is
  // absent or explicitly null (SIGNATURE_CONTRACT.md §1.6; matches TS parity).
  let entry = match signatures.get("platform") {
    Some(v) if !v.is_null() => v
      .as_object()
      .ok_or_else(|| reject("platform signature entry must be an object or null"))?,
    _ => signatures
      .get("vendor")
      .and_then(|v| v.as_object())
      .ok_or_else(|| reject("no platform or vendor signature on package"))?,
  };

  let signature_hex = entry
    .get("signature")
    .and_then(|v| v.as_str())
    .ok_or_else(|| reject("signature entry has no `signature` field"))?;

  let pk_bytes: [u8; 32] = decode_hex_fixed(trusted_pubkey_hex)
    .ok_or_else(|| reject("trusted public key is not valid 32-byte hex"))?;

  let sig_bytes: [u8; 64] =
    decode_hex_fixed(signature_hex).ok_or_else(|| reject("signature is not valid 64-byte hex"))?;

  let verifying_key =
    VerifyingKey::from_bytes(&pk_bytes).map_err(|e| reject(&format!("invalid public key: {e}")))?;

  let signature = Signature::from_bytes(&sig_bytes);

  verifying_key
    .verify_strict(content_hash.as_bytes(), &signature)
    .map_err(|_| reject("signature does not match content_hash under the trusted key"))
}

/// Decode a hex string to exactly `N` bytes. Returns `None` on length
/// mismatch, non-ASCII, or non-hex characters (never panics on UTF-8 boundaries
/// and rejects leading `+` accepted by `u8::from_str_radix`).
fn decode_hex_fixed<const N: usize>(s: &str) -> Option<[u8; N]> {
  if s.len() != N * 2 || !s.is_ascii() || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
    return None;
  }
  let mut out = [0u8; N];
  for (i, byte) in out.iter_mut().enumerate() {
    *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
  }
  Some(out)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn load_from_bytes_valid() {
    let json = r#"{
            "package_id": "test-pkg",
            "version": "1.0.0",
            "jfx_version": "1.0",
            "metadata": {}
        }"#;
    let pkg = load_from_bytes(json.as_bytes()).unwrap();
    assert_eq!(pkg.package_id, "test-pkg");
    assert_eq!(pkg.version, "1.0.0");
    assert_eq!(pkg.jfx_version, "1.0");
  }

  #[test]
  fn load_from_bytes_missing_package_id() {
    let json = r#"{"version": "1.0.0", "jfx_version": "1.0"}"#;
    let err = load_from_bytes(json.as_bytes()).unwrap_err();
    assert!(err.to_string().contains("package_id"));
  }

  #[test]
  fn load_from_bytes_invalid_json() {
    let err = load_from_bytes(b"not json").unwrap_err();
    assert!(matches!(err, LoaderError::Json(_)));
  }

  #[test]
  fn load_from_bytes_and_load_verified_reject_duplicate_keys() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let pubkey_hex = hex_encode(&signing_key.verifying_key().to_bytes());
    for dup_json in [
      r#"{"package_id":"test-pkg","version":"1.0.0","jfx_version":"1.0","execution":{},"execution":{}}"#,
      r#"{"package_id":"test-pkg","version":"1.0.0","jfx_version":"1.0","execution":{},"\u0065xecution":{}}"#,
      r#"{"package_id":"test-pkg","version":"1.0.0","jfx_version":"1.0","execution":{"steps":[{"op":"A","op":"B"}]}}"#,
    ] {
      let err = load_from_bytes(dup_json.as_bytes()).unwrap_err();
      assert!(
        matches!(err, LoaderError::Json(_)),
        "expected LoaderError::Json for {dup_json}, got {err:?}"
      );
      let ver_err = load_verified(dup_json.as_bytes(), &pubkey_hex).unwrap_err();
      assert!(
        matches!(ver_err, LoaderError::Json(_)),
        "expected LoaderError::Json in load_verified for {dup_json}, got {ver_err:?}"
      );
    }
  }

  // -------------------------------------------------------------------------
  // SignatureGate (AGNT-02) — load-time Ed25519 verification.
  //
  // Scheme matches justfixit-minecraft-native::repair::verify_signatures_with_key
  // and the on-disk wire format (`signatures` block with platform/vendor
  // entries + `content_hash`): Ed25519 over the bytes of `content_hash`,
  // verified against the trusted public key. Fail-closed on any
  // missing/invalid input.
  // -------------------------------------------------------------------------

  use ed25519_dalek::{Signer, SigningKey};
  use rand::rngs::OsRng;

  fn hex_encode(bytes: &[u8]) -> String {
    bytes
      .iter()
      .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        use std::fmt::Write;
        write!(s, "{b:02x}").unwrap();
        s
      })
  }

  /// Build a signed wire package whose platform signature is produced by
  /// `signing_key` over the CANONICAL content hash of the body.
  ///
  /// The content_hash is recomputed from the body (sans `signatures`) via the
  /// shared `recompute_content_hash`, so the content_hash↔body binding accepts
  /// it. The signature is Ed25519 over that real hash.
  fn signed_package_json(signing_key: &SigningKey) -> String {
    let body = serde_json::json!({
      "package_id": "test-pkg",
      "version": "1.0.0",
      "jfx_version": "1.0"
    });
    let content_hash = crate::canonical::recompute_content_hash(&body)
      .expect("recompute content hash for test fixture");
    let sig_hex = hex_encode(&signing_key.sign(content_hash.as_bytes()).to_bytes());

    let mut full = body;
    full.as_object_mut().unwrap().insert(
      "signatures".to_string(),
      serde_json::json!({
        "platform": { "signer": "justfixit.ai", "signature": sig_hex, "certificate": "cert" },
        "content_hash": content_hash,
        "signature_format": "ed25519"
      }),
    );
    serde_json::to_string(&full).expect("serialize signed test package")
  }

  #[test]
  fn load_verified_rejects_missing_signature() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let pubkey_hex = hex_encode(&signing_key.verifying_key().to_bytes());
    // No `signatures` block at all.
    let json = r#"{
      "package_id": "test-pkg",
      "version": "1.0.0",
      "jfx_version": "1.0"
    }"#;
    let err = load_verified(json.as_bytes(), &pubkey_hex).unwrap_err();
    assert!(
      matches!(err, LoaderError::SignatureRejected(_)),
      "missing signature must be rejected, got: {err:?}"
    );
  }

  #[test]
  fn load_verified_rejects_tampered_signature() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let pubkey_hex = hex_encode(&signing_key.verifying_key().to_bytes());
    // Tamper the BODY (package_id) after signing while leaving the signatures
    // block (content_hash + signature) intact. The Ed25519 check still passes
    // over the declared hash STRING, so the content_hash↔body binding must
    // reject the mismatch.
    let json =
      signed_package_json(&signing_key).replace("\"test-pkg\"", "\"attacker-swapped-pkg\"");
    let err = load_verified(json.as_bytes(), &pubkey_hex).unwrap_err();
    assert!(
      matches!(err, LoaderError::SignatureRejected(_)),
      "tampered package must be rejected, got: {err:?}"
    );
  }

  #[test]
  fn load_verified_rejects_wrong_key() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let other_key = SigningKey::generate(&mut OsRng);
    let wrong_pubkey_hex = hex_encode(&other_key.verifying_key().to_bytes());
    let json = signed_package_json(&signing_key);
    let err = load_verified(json.as_bytes(), &wrong_pubkey_hex).unwrap_err();
    assert!(
      matches!(err, LoaderError::SignatureRejected(_)),
      "signature under a different key must be rejected, got: {err:?}"
    );
  }

  #[test]
  fn load_verified_accepts_valid_signature() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let pubkey_hex = hex_encode(&signing_key.verifying_key().to_bytes());
    let json = signed_package_json(&signing_key);
    let pkg =
      load_verified(json.as_bytes(), &pubkey_hex).expect("validly-signed package must load");
    assert_eq!(pkg.package_id, "test-pkg");
    assert_eq!(pkg.version, "1.0.0");
  }

  #[test]
  fn load_verified_rejects_invalid_trusted_key() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let json = signed_package_json(&signing_key);
    let err = load_verified(json.as_bytes(), "not-a-valid-hex-key").unwrap_err();
    assert!(
      matches!(err, LoaderError::SignatureRejected(_)),
      "invalid trusted key must fail closed, got: {err:?}"
    );
  }

  #[test]
  fn load_verified_accepts_vendor_fallback() {
    // No platform signature — vendor signature should be used as fallback.
    let signing_key = SigningKey::generate(&mut OsRng);
    let pubkey_hex = hex_encode(&signing_key.verifying_key().to_bytes());
    let body = serde_json::json!({
      "package_id": "vendor-pkg",
      "version": "2.0.0",
      "jfx_version": "1.0"
    });
    // Bind the content_hash to the body so the gate accepts it.
    let content_hash = crate::canonical::recompute_content_hash(&body)
      .expect("recompute content hash for test fixture");
    let sig_hex = hex_encode(&signing_key.sign(content_hash.as_bytes()).to_bytes());
    let mut full = body;
    full.as_object_mut().unwrap().insert(
      "signatures".to_string(),
      serde_json::json!({
        "vendor": { "signer": "acme", "signature": sig_hex, "certificate": "cert" },
        "content_hash": content_hash
      }),
    );
    let json = serde_json::to_string(&full).expect("serialize vendor package");
    let pkg = load_verified(json.as_bytes(), &pubkey_hex)
      .expect("vendor-signed package must load via fallback");
    assert_eq!(pkg.package_id, "vendor-pkg");
  }

  #[test]
  fn load_verified_rejects_non_ed25519_signature_format() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let pubkey_hex = hex_encode(&signing_key.verifying_key().to_bytes());
    let json = signed_package_json(&signing_key).replace("\"ed25519\"", "\"rsa-sha256\"");
    let err = load_verified(json.as_bytes(), &pubkey_hex).unwrap_err();
    assert!(matches!(err, LoaderError::SignatureRejected(_)));
  }

  #[test]
  fn load_verified_accepts_vendor_when_platform_is_null() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let pubkey_hex = hex_encode(&signing_key.verifying_key().to_bytes());
    let body = serde_json::json!({
      "package_id": "vendor-null-platform",
      "version": "1.0.0",
      "jfx_version": "1.0"
    });
    let content_hash = crate::canonical::recompute_content_hash(&body).unwrap();
    let sig_hex = hex_encode(&signing_key.sign(content_hash.as_bytes()).to_bytes());
    let mut full = body;
    full.as_object_mut().unwrap().insert(
      "signatures".to_string(),
      serde_json::json!({
        "platform": null,
        "vendor": { "signer": "acme", "signature": sig_hex },
        "content_hash": content_hash,
        "signature_format": "ed25519"
      }),
    );
    let pkg = load_verified(
      serde_json::to_string(&full).unwrap().as_bytes(),
      &pubkey_hex,
    )
    .expect("platform: null must fall back to vendor signature");
    assert_eq!(pkg.package_id, "vendor-null-platform");
  }

  #[test]
  fn decode_hex_fixed_rejects_multibyte_utf8_and_plus_prefix_without_panic() {
    // 64 * 2 = 128 bytes of multi-byte UTF-8 ('é' is 2 bytes each, 64 chars = 128 bytes)
    let multibyte = "é".repeat(64);
    assert_eq!(multibyte.len(), 128);
    assert!(decode_hex_fixed::<64>(&multibyte).is_none());
    let plus_hex = format!("+a{}", "0".repeat(62));
    assert!(decode_hex_fixed::<32>(&plus_hex).is_none());
  }

  #[test]
  fn load_verified_rejects_non_null_non_object_platform_signature() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let pubkey_hex = hex_encode(&signing_key.verifying_key().to_bytes());
    let body = serde_json::json!({
      "package_id": "invalid-platform-type",
      "version": "1.0.0",
      "jfx_version": "1.0"
    });
    let content_hash = crate::canonical::recompute_content_hash(&body).unwrap();
    let sig_hex = hex_encode(&signing_key.sign(content_hash.as_bytes()).to_bytes());
    let mut full = body;
    full.as_object_mut().unwrap().insert(
      "signatures".to_string(),
      serde_json::json!({
        "platform": "not-an-object",
        "vendor": { "signer": "acme", "signature": sig_hex },
        "content_hash": content_hash,
        "signature_format": "ed25519"
      }),
    );
    let err = load_verified(
      serde_json::to_string(&full).unwrap().as_bytes(),
      &pubkey_hex,
    )
    .unwrap_err();
    assert!(matches!(err, LoaderError::SignatureRejected(_)));
  }

  fn dual_signed_package_value(
    v1_key: &SigningKey,
    v2_key: &crate::hybrid_v2::HybridKeyPairV2,
    v2_domain: crate::hybrid_v2::HybridDomain,
  ) -> serde_json::Value {
    let body = serde_json::json!({
      "package_id": "test-hybrid-pkg",
      "version": "1.0.0",
      "jfx_version": "1.0"
    });
    let content_hash = crate::canonical::recompute_content_hash(&body).unwrap();
    let content_hash_sha384 = crate::canonical::recompute_content_hash_sha384(&body).unwrap();
    let canonical = crate::canonical::canonical_package_bytes(&body).unwrap();
    let v1_sig_hex = hex_encode(&v1_key.sign(content_hash.as_bytes()).to_bytes());
    let v2_env = crate::hybrid_v2::sign_hybrid_v2(v2_domain, &canonical, v2_key).unwrap();

    let mut full = body;
    full.as_object_mut().unwrap().insert(
      "signatures".to_string(),
      serde_json::json!({
        "platform": { "signer": "justfixit.ai", "signature": v1_sig_hex, "certificate": "cert" },
        "content_hash": content_hash,
        "content_hash_sha384": content_hash_sha384,
        "signature_format": "ed25519",
        "v2": v2_env
      }),
    );
    full
  }

  #[test]
  fn load_verified_with_policy_rejects_v1_only_under_hybrid_v2_required() {
    let v1_key = SigningKey::generate(&mut OsRng);
    let v1_pub = hex_encode(&v1_key.verifying_key().to_bytes());
    let v2_key = crate::hybrid_v2::HybridKeyPairV2::generate("prod-pqc-2026").unwrap();
    let v1_only_json = signed_package_json(&v1_key);

    let err = load_verified_with_policy(
      v1_only_json.as_bytes(),
      std::slice::from_ref(&v1_pub),
      std::slice::from_ref(v2_key.public_key()),
      crate::hybrid_v2::SignatureVerificationPolicy::HybridV2Required,
    )
    .unwrap_err();
    assert!(
      matches!(err, LoaderError::SignatureRejected(_)),
      "v1-only package must be rejected under HybridV2Required, got {err:?}"
    );

    // Same v1-only package succeeds under explicit DualTransition
    let loaded = load_verified_with_policy(
      v1_only_json.as_bytes(),
      &[v1_pub],
      std::slice::from_ref(v2_key.public_key()),
      crate::hybrid_v2::SignatureVerificationPolicy::DualTransition {
        require_v2_when_present: true,
      },
    )
    .expect("v1-only package must load under explicit DualTransition");
    assert_eq!(loaded.package_id, "test-pkg");
  }

  #[test]
  fn load_verified_with_policy_accepts_valid_v2_and_rejects_cross_domain_and_downgrade() {
    let v1_key = SigningKey::generate(&mut OsRng);
    let v1_pub = hex_encode(&v1_key.verifying_key().to_bytes());
    let v2_key = crate::hybrid_v2::HybridKeyPairV2::generate("prod-pqc-2026").unwrap();

    // 1. Valid HybridDomain::Jfx succeeds under HybridV2Required (even without v1 keys)
    let valid_val =
      dual_signed_package_value(&v1_key, &v2_key, crate::hybrid_v2::HybridDomain::Jfx);
    let valid_bytes = serde_json::to_vec(&valid_val).unwrap();
    let loaded = load_verified_with_policy(
      &valid_bytes,
      &[],
      std::slice::from_ref(v2_key.public_key()),
      crate::hybrid_v2::SignatureVerificationPolicy::HybridV2Required,
    )
    .expect("valid Hybrid v2 package must load under HybridV2Required");
    assert_eq!(loaded.package_id, "test-hybrid-pkg");

    // 2. Cross-domain (HybridDomain::Catalog) rejected fail-closed under BOTH policies
    let cross_val =
      dual_signed_package_value(&v1_key, &v2_key, crate::hybrid_v2::HybridDomain::Catalog);
    let cross_bytes = serde_json::to_vec(&cross_val).unwrap();
    for policy in [
      crate::hybrid_v2::SignatureVerificationPolicy::HybridV2Required,
      crate::hybrid_v2::SignatureVerificationPolicy::DualTransition {
        require_v2_when_present: true,
      },
    ] {
      let err = load_verified_with_policy(
        &cross_bytes,
        std::slice::from_ref(&v1_pub),
        std::slice::from_ref(v2_key.public_key()),
        policy,
      )
      .unwrap_err();
      assert!(
        matches!(err, LoaderError::SignatureRejected(_)),
        "cross-domain v2 signature must be rejected under {policy:?}, got {err:?}"
      );
    }

    // 3. Downgrade attempt: strip `signatures.v2` while leaving `content_hash_sha384`
    let mut stripped = valid_val;
    stripped
      .get_mut("signatures")
      .unwrap()
      .as_object_mut()
      .unwrap()
      .remove("v2");
    let stripped_bytes = serde_json::to_vec(&stripped).unwrap();
    for policy in [
      crate::hybrid_v2::SignatureVerificationPolicy::HybridV2Required,
      crate::hybrid_v2::SignatureVerificationPolicy::DualTransition {
        require_v2_when_present: true,
      },
    ] {
      let err = load_verified_with_policy(
        &stripped_bytes,
        std::slice::from_ref(&v1_pub),
        std::slice::from_ref(v2_key.public_key()),
        policy,
      )
      .unwrap_err();
      assert!(
        matches!(err, LoaderError::SignatureRejected(_)),
        "stripped v2 downgrade must fail closed under {policy:?}, got {err:?}"
      );
    }

    // 4. Default policy helper switches to HybridV2Required when hybrid keys are present
    assert_eq!(
      crate::hybrid_v2::SignatureVerificationPolicy::default_for_hybrid_keys(&[]),
      crate::hybrid_v2::SignatureVerificationPolicy::DualTransition {
        require_v2_when_present: true
      }
    );
    assert_eq!(
      crate::hybrid_v2::SignatureVerificationPolicy::default_for_hybrid_keys(std::slice::from_ref(
        v2_key.public_key()
      )),
      crate::hybrid_v2::SignatureVerificationPolicy::HybridV2Required
    );
  }

  #[test]
  fn load_verified_variants_reject_revoked_packages_by_id_and_by_content_hash() {
    let v1_key = SigningKey::generate(&mut OsRng);
    let v1_pub = hex_encode(&v1_key.verifying_key().to_bytes());
    let v2_key = crate::hybrid_v2::HybridKeyPairV2::generate("rev-loader-v2").unwrap();

    // 1. Package matching a compiled-in revoked (package_id, version) fails with PackageRevoked
    //    across load_verified, load_verified_hybrid_v2, and load_verified_with_policy.
    let body_by_id = serde_json::json!({
      "package_id": "com.justfixit.macos.network.fix-slow-internet",
      "version": "1.0.0",
      "jfx_version": "1.0"
    });
    let ch = crate::canonical::recompute_content_hash(&body_by_id).unwrap();
    let ch384 = crate::canonical::recompute_content_hash_sha384(&body_by_id).unwrap();
    let canonical = crate::canonical::canonical_package_bytes(&body_by_id).unwrap();
    let v1_sig = hex_encode(&v1_key.sign(ch.as_bytes()).to_bytes());
    let v2_env =
      crate::hybrid_v2::sign_hybrid_v2(crate::hybrid_v2::HybridDomain::Jfx, &canonical, &v2_key)
        .unwrap();
    let mut full_by_id = body_by_id;
    full_by_id.as_object_mut().unwrap().insert(
      "signatures".to_string(),
      serde_json::json!({
        "platform": { "signer": "justfixit.ai", "signature": v1_sig, "certificate": "cert" },
        "content_hash": ch,
        "content_hash_sha384": ch384,
        "signature_format": "ed25519",
        "v2": v2_env
      }),
    );
    let bytes_by_id = serde_json::to_vec(&full_by_id).unwrap();

    assert!(matches!(
      load_verified(&bytes_by_id, &v1_pub),
      Err(LoaderError::PackageRevoked { .. })
    ));
    assert!(matches!(
      load_verified_hybrid_v2(&bytes_by_id, std::slice::from_ref(v2_key.public_key())),
      Err(LoaderError::PackageRevoked { .. })
    ));
    assert!(matches!(
      load_verified_with_policy(
        &bytes_by_id,
        std::slice::from_ref(&v1_pub),
        std::slice::from_ref(v2_key.public_key()),
        crate::hybrid_v2::SignatureVerificationPolicy::HybridV2Required,
      ),
      Err(LoaderError::PackageRevoked { .. })
    ));

    // 2. Package with non-revoked ID/version whose content_hash matches a revoked hash
    //    is ALSO rejected with PackageRevoked.
    let body_by_hash = serde_json::json!({
      "package_id": "com.example.renamed.pkg",
      "version": "9.9.9",
      "jfx_version": "1.0"
    });
    let revoked_hash = "sha256:e29de3f337ea4148abb98b3174c3408dac3af8fa259381d8e657b2b1b6bab7bf";
    let sig_hash = hex_encode(&v1_key.sign(revoked_hash.as_bytes()).to_bytes());
    let mut full_by_hash = body_by_hash;
    full_by_hash.as_object_mut().unwrap().insert(
      "signatures".to_string(),
      serde_json::json!({
        "platform": { "signer": "justfixit.ai", "signature": sig_hash, "certificate": "cert" },
        "content_hash": revoked_hash,
        "signature_format": "ed25519"
      }),
    );
    let bytes_by_hash = serde_json::to_vec(&full_by_hash).unwrap();
    assert!(matches!(
      load_verified(&bytes_by_hash, &v1_pub),
      Err(LoaderError::PackageRevoked { .. })
    ));
  }

  #[test]
  fn loader_rejects_v2_dual_slot_vendor_equal_platform_across_all_entry_points() {
    let v1_plat = SigningKey::generate(&mut OsRng);
    let v1_vend = SigningKey::generate(&mut OsRng);
    let v1_plat_pub = hex_encode(&v1_plat.verifying_key().to_bytes());
    let v2_plat = crate::hybrid_v2::HybridKeyPairV2::generate("plat-v2-2026").unwrap();
    let v2_vend = crate::hybrid_v2::HybridKeyPairV2::generate("vend-v2-2026").unwrap();

    let body = serde_json::json!({
      "package_id": "test-dual-slot-loader",
      "version": "1.0.0",
      "jfx_version": "1.0"
    });
    let sha256 = crate::canonical::recompute_content_hash(&body).unwrap();
    let sha384 = crate::canonical::recompute_content_hash_sha384(&body).unwrap();
    let canonical = crate::canonical::canonical_package_bytes(&body).unwrap();
    let v1_plat_sig = hex_encode(&v1_plat.sign(sha256.as_bytes()).to_bytes());
    let v1_vend_sig = hex_encode(&v1_vend.sign(sha256.as_bytes()).to_bytes());
    let v2_plat_env =
      crate::hybrid_v2::sign_hybrid_v2(crate::hybrid_v2::HybridDomain::Jfx, &canonical, &v2_plat)
        .unwrap();
    let v2_vend_env =
      crate::hybrid_v2::sign_hybrid_v2(crate::hybrid_v2::HybridDomain::Jfx, &canonical, &v2_vend)
        .unwrap();

    // Independent dual-slot package succeeds
    let mut pkg = body;
    pkg.as_object_mut().unwrap().insert(
      "signatures".into(),
      serde_json::json!({
        "platform": { "signer": "platform.justfixit.ai", "signature": v1_plat_sig },
        "vendor": { "signer": "vendor.example.com", "signature": v1_vend_sig },
        "content_hash": sha256,
        "content_hash_sha384": sha384,
        "signature_format": "ed25519",
        "v2": v2_plat_env,
        "v2_vendor": v2_vend_env,
      }),
    );
    let valid_bytes = serde_json::to_vec(&pkg).unwrap();
    let loaded = load_verified_hybrid_v2_with_roles(
      &valid_bytes,
      std::slice::from_ref(v2_plat.public_key()),
      std::slice::from_ref(v2_vend.public_key()),
    )
    .expect("independent vendor and platform slots must load");
    assert_eq!(loaded.package_id, "test-dual-slot-loader");

    // Colliding vendor/platform v1 slot signature bytes on a v2 package -> rejected
    // by BOTH load_verified AND load_verified_hybrid_v2 AND load_verified_with_policy
    let mut same_slot_sig = pkg.clone();
    same_slot_sig["signatures"]["vendor"]["signature"] = serde_json::json!(v1_plat_sig);
    let bad_bytes = serde_json::to_vec(&same_slot_sig).unwrap();
    assert!(matches!(
      load_verified(&bad_bytes, &v1_plat_pub),
      Err(LoaderError::SignatureRejected(_))
    ));
    assert!(matches!(
      load_verified_hybrid_v2(
        &bad_bytes,
        &[v2_plat.public_key().clone(), v2_vend.public_key().clone()],
      ),
      Err(LoaderError::SignatureRejected(_))
    ));
    assert!(matches!(
      load_verified_with_policy(
        &bad_bytes,
        std::slice::from_ref(&v1_plat_pub),
        std::slice::from_ref(v2_plat.public_key()),
        crate::hybrid_v2::SignatureVerificationPolicy::HybridV2Required,
      ),
      Err(LoaderError::SignatureRejected(_))
    ));

    // Colliding key_id across v2 and v2_vendor -> rejected
    let mut same_v2_key_id = pkg;
    same_v2_key_id["signatures"]["v2_vendor"]["key_id"] = serde_json::json!("plat-v2-2026");
    let bad_v2_bytes = serde_json::to_vec(&same_v2_key_id).unwrap();
    assert!(matches!(
      load_verified_hybrid_v2_with_roles(
        &bad_v2_bytes,
        std::slice::from_ref(v2_plat.public_key()),
        std::slice::from_ref(v2_vend.public_key()),
      ),
      Err(LoaderError::SignatureRejected(_))
    ));
  }
}
