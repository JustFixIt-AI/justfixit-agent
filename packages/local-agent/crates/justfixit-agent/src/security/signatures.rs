//! JFX package signature verification using Ed25519.
//!
//! Every JFX package is signed by its author (vendor, community contributor,
//! or the platform itself). The local agent verifies signatures before
//! executing any package.
//!
//! Signature hierarchy:
//!   1. Vendor-signed (highest trust — e.g., Microsoft signing Office fixes)
//!   2. Platform-signed (justfixit.AI signs community-reviewed packages)
//!   3. Community-signed (individual contributors)

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use tracing::debug;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum SignatureError {
  #[error("invalid public key: {0}")]
  InvalidPublicKey(String),

  #[error("invalid signature format: {0}")]
  InvalidSignatureFormat(String),

  #[error("signature verification failed")]
  VerificationFailed,

  #[error("hash mismatch: expected {expected}, got {actual}")]
  HashMismatch { expected: String, actual: String },
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Verify an Ed25519 signature over the given content.
///
/// # Arguments
/// * `public_key_bytes` — 32-byte Ed25519 public key
/// * `content` — the data that was signed
/// * `signature_bytes` — 64-byte Ed25519 signature
pub fn verify_signature(
  public_key_bytes: &[u8; 32],
  content: &[u8],
  signature_bytes: &[u8],
) -> Result<(), SignatureError> {
  let verifying_key = VerifyingKey::from_bytes(public_key_bytes)
    .map_err(|e| SignatureError::InvalidPublicKey(e.to_string()))?;

  let sig_array: [u8; 64] = signature_bytes.try_into().map_err(|_| {
    SignatureError::InvalidSignatureFormat(format!(
      "expected 64 bytes, got {}",
      signature_bytes.len()
    ))
  })?;

  let signature = Signature::from_bytes(&sig_array);

  verifying_key
    .verify(content, &signature)
    .map_err(|_| SignatureError::VerificationFailed)?;

  debug!("signature verified successfully");
  Ok(())
}

/// Compute the SHA-256 hash of arbitrary data and return it as a hex string.
pub fn sha256_hex(data: &[u8]) -> String {
  let mut hasher = Sha256::new();
  hasher.update(data);
  let result = hasher.finalize();
  hex_encode(&result)
}

/// Verify that content matches an expected SHA-256 hash.
pub fn verify_hash(content: &[u8], expected_hex: &str) -> Result<(), SignatureError> {
  let actual = sha256_hex(content);
  if actual != expected_hex {
    return Err(SignatureError::HashMismatch {
      expected: expected_hex.to_string(),
      actual,
    });
  }
  Ok(())
}

/// Generate a new Ed25519 keypair. Intended for testing; not for production
/// key management.
///
/// Returns `(signing_key, public_key_bytes)`.
///
/// Gated behind `#[cfg(any(test, feature = "dev"))]` to prevent accidental
/// use in release builds. Production agents must use KMS-held keys.
#[cfg(any(test, feature = "dev"))]
pub fn generate_test_keypair() -> (ed25519_dalek::SigningKey, [u8; 32]) {
  use ed25519_dalek::SigningKey;
  use rand::rngs::OsRng;

  let signing_key = SigningKey::generate(&mut OsRng);
  let public_key_bytes: [u8; 32] = signing_key.verifying_key().to_bytes();
  (signing_key, public_key_bytes)
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn hex_encode(bytes: &[u8]) -> String {
  bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use ed25519_dalek::Signer;

  #[test]
  fn sign_and_verify_roundtrip() {
    let (signing_key, pub_bytes) = generate_test_keypair();
    let message = b"test message for JFX package";
    let signature = signing_key.sign(message);

    let result = verify_signature(&pub_bytes, message, &signature.to_bytes());
    assert!(result.is_ok());
  }

  #[test]
  fn verify_rejects_wrong_key() {
    let (signing_key, _pub_bytes) = generate_test_keypair();
    let (_other_key, other_pub) = generate_test_keypair();

    let message = b"test message";
    let signature = signing_key.sign(message);

    let result = verify_signature(&other_pub, message, &signature.to_bytes());
    assert!(result.is_err());
  }

  #[test]
  fn verify_rejects_tampered_message() {
    let (signing_key, pub_bytes) = generate_test_keypair();
    let message = b"original message";
    let signature = signing_key.sign(message);

    let result = verify_signature(&pub_bytes, b"tampered message", &signature.to_bytes());
    assert!(result.is_err());
  }

  #[test]
  fn verify_rejects_invalid_signature_length() {
    let (_signing_key, pub_bytes) = generate_test_keypair();
    let result = verify_signature(&pub_bytes, b"msg", &[0u8; 32]);
    assert!(matches!(
      result,
      Err(SignatureError::InvalidSignatureFormat(_))
    ));
  }

  #[test]
  fn sha256_hex_deterministic() {
    let a = sha256_hex(b"hello world");
    let b = sha256_hex(b"hello world");
    assert_eq!(a, b);
    assert_eq!(a.len(), 64); // 32 bytes = 64 hex chars
  }

  #[test]
  fn verify_hash_success() {
    let data = b"test data";
    let hash = sha256_hex(data);
    assert!(verify_hash(data, &hash).is_ok());
  }

  #[test]
  fn verify_hash_mismatch() {
    let data = b"test data";
    let result = verify_hash(
      data,
      "0000000000000000000000000000000000000000000000000000000000000000",
    );
    assert!(matches!(result, Err(SignatureError::HashMismatch { .. })));
  }
}
