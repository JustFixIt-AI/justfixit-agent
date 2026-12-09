//! Canonical content-hash recompute for the JFX Signature Contract.
//!
//! Mirrors the single TypeScript producer `computeContentHash`
//! (`packages/jfx-lang/src/signature-contract.ts`):
//!
//! ```text
//! content_hash = "sha256:" + sha256_hex( canonicalize(pkg without `signatures`) )
//! ```
//!
//! where `canonicalize` is RFC 8785 (JCS) — the npm `canonicalize` package on
//! the TS side, `serde_jcs` here. The hash is over the UTF-8 bytes of the
//! canonical JSON string, emitted as lowercase hex. See
//! `docs/architecture/SIGNATURE_CONTRACT.md`.

use sha2::{Digest, Sha256, Sha384};

/// Errors from canonical content-hash recompute.
#[derive(Debug, thiserror::Error)]
pub enum CanonicalError {
  /// RFC 8785 (JCS) canonicalization failed.
  #[error("JCS canonicalization failed: {0}")]
  Canonicalize(String),
}

/// Compute the RFC 8785 (JCS) canonical UTF-8 bytes of a package with the
/// `signatures` block removed.
pub fn canonical_package_bytes(raw: &serde_json::Value) -> Result<Vec<u8>, CanonicalError> {
  let mut obj = raw.clone();
  if let Some(map) = obj.as_object_mut() {
    map.remove("signatures");
  }
  let canonical =
    serde_jcs::to_string(&obj).map_err(|e| CanonicalError::Canonicalize(e.to_string()))?;
  Ok(canonical.into_bytes())
}

/// Recompute the canonical content hash of a package.
///
/// Per the JFX Signature Contract: sha256 of the RFC 8785 (JCS) canonical form
/// of the package with the `signatures` block removed, prefixed `sha256:`. MUST
/// byte-match the TS helper's `computeContentHash`. See
/// docs/architecture/SIGNATURE_CONTRACT.md.
pub fn recompute_content_hash(raw: &serde_json::Value) -> Result<String, CanonicalError> {
  let canonical = canonical_package_bytes(raw)?;
  let digest = Sha256::digest(&canonical);
  Ok(format!("sha256:{}", hex::encode(digest)))
}

/// Recompute the canonical SHA-384 content hash (`sha384:<96-hex>`) of a package
/// (`ADR-019` Phase 2). MUST byte-match TypeScript `computeCanonicalContentHashSha384`.
pub fn recompute_content_hash_sha384(raw: &serde_json::Value) -> Result<String, CanonicalError> {
  let canonical = canonical_package_bytes(raw)?;
  let digest = Sha384::digest(&canonical);
  Ok(format!("sha384:{}", hex::encode(digest)))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn removes_signatures_before_hashing() {
    let with_sig = serde_json::json!({
      "a": 1,
      "signatures": { "content_hash": "sha256:whatever" }
    });
    let without_sig = serde_json::json!({ "a": 1 });
    assert_eq!(
      recompute_content_hash(&with_sig).unwrap(),
      recompute_content_hash(&without_sig).unwrap()
    );
  }

  #[test]
  fn lowercase_hex_with_prefix() {
    let v = serde_json::json!({ "k": "v" });
    let h = recompute_content_hash(&v).unwrap();
    assert!(h.starts_with("sha256:"));
    let hex_part = &h["sha256:".len()..];
    assert_eq!(hex_part.len(), 64);
    assert!(
      hex_part
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    );
  }
}
