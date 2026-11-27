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
  Json(#[from] serde_json::Error),

  #[error("missing required field: {0}")]
  MissingField(String),

  /// The load-time SignatureGate (AGNT-02) rejected the package: its Ed25519
  /// signature was missing, malformed, or did not verify under the trusted
  /// public key. Fail-closed — an unsigned/untrusted package never loads.
  #[error("signature rejected: {0}")]
  SignatureRejected(String),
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
  verify_package_signature(&package.raw, trusted_pubkey_hex)?;
  Ok(package)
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
  use ed25519_dalek::{Signature, Verifier, VerifyingKey};

  let reject = |msg: &str| LoaderError::SignatureRejected(msg.to_string());

  let signatures = raw
    .get("signatures")
    .and_then(|v| v.as_object())
    .ok_or_else(|| reject("package has no `signatures` block"))?;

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

  // Prefer the platform signature, fall back to vendor.
  let entry = signatures
    .get("platform")
    .or_else(|| signatures.get("vendor"))
    .and_then(|v| v.as_object())
    .ok_or_else(|| reject("no platform or vendor signature on package"))?;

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
    .verify(content_hash.as_bytes(), &signature)
    .map_err(|_| reject("signature does not match content_hash under the trusted key"))
}

/// Decode a hex string to exactly `N` bytes. Returns `None` on length
/// mismatch or invalid hex. Avoids a `hex` crate dependency in the loader —
/// mirrors `justfixit-minecraft-native`'s `decode_hex_fixed`.
fn decode_hex_fixed<const N: usize>(s: &str) -> Option<[u8; N]> {
  if s.len() != N * 2 {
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
        "content_hash": content_hash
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
}
