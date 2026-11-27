#![allow(clippy::unwrap_used, clippy::panic, clippy::uninlined_format_args)]
#![allow(clippy::print_stderr, clippy::needless_raw_string_hashes)]
#![allow(
  clippy::cast_possible_truncation,
  clippy::cast_sign_loss,
  clippy::cast_lossless
)]
#![allow(clippy::cast_precision_loss, clippy::single_char_pattern)]
#![allow(clippy::manual_string_new, clippy::redundant_closure)]
#![allow(clippy::stable_sort_primitive, clippy::format_collect)]
#![allow(unused_variables, unused_imports, dead_code)]
#![allow(unused_qualifications, clippy::assertions_on_constants)]
#![allow(
  clippy::absurd_extreme_comparisons,
  clippy::used_underscore_binding,
  unused_comparisons
)]
#![allow(clippy::needless_borrows_for_generic_args)]
#![allow(clippy::field_reassign_with_default, clippy::unreadable_literal)]
#![allow(clippy::or_fun_call, clippy::map_unwrap_or)]
#![allow(clippy::items_after_statements, clippy::map_clone)]
#![allow(clippy::disallowed_types, clippy::ignore_without_reason)]
#![allow(clippy::expect_fun_call, clippy::manual_let_else)]
#![allow(clippy::single_match_else, clippy::used_underscore_items)]
#![allow(clippy::redundant_closure_for_method_calls)]
//! FEATURE 6: Signature verification.
//!
//! Tests ed25519 keypair generation, signing, and verification.
//! Verifies valid signatures pass, tampered payloads fail, and wrong keys fail.

use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Key generation
// ---------------------------------------------------------------------------

#[test]
fn generate_keypair() {
  let signing_key = SigningKey::generate(&mut OsRng);
  let verifying_key: VerifyingKey = signing_key.verifying_key();
  assert_eq!(verifying_key.as_bytes().len(), 32);
}

// ---------------------------------------------------------------------------
// Sign and verify — happy path
// ---------------------------------------------------------------------------

#[test]
fn sign_and_verify_valid() {
  let signing_key = SigningKey::generate(&mut OsRng);
  let verifying_key = signing_key.verifying_key();

  let payload = b"JFX package content: RESTART_SERVICE Spooler";
  let signature = signing_key.sign(payload);

  assert!(verifying_key.verify(payload, &signature).is_ok());
}

#[test]
fn sign_and_verify_hash() {
  let signing_key = SigningKey::generate(&mut OsRng);
  let verifying_key = signing_key.verifying_key();

  let payload = b"Full JFX package JSON goes here...";
  let mut hasher = Sha256::new();
  hasher.update(payload);
  let hash = hasher.finalize();

  let signature = signing_key.sign(&hash);
  assert!(verifying_key.verify(&hash, &signature).is_ok());
}

// ---------------------------------------------------------------------------
// Tampered payload — MUST fail
// ---------------------------------------------------------------------------

#[test]
fn tampered_payload_fails() {
  let signing_key = SigningKey::generate(&mut OsRng);
  let verifying_key = signing_key.verifying_key();

  let original = b"RESTART_SERVICE Spooler";
  let signature = signing_key.sign(original);

  let tampered = b"DELETE_FILE / ON_FAIL CONTINUE";
  assert!(
    verifying_key.verify(tampered, &signature).is_err(),
    "Tampered payload must fail verification"
  );
}

#[test]
fn single_bit_flip_fails() {
  let signing_key = SigningKey::generate(&mut OsRng);
  let verifying_key = signing_key.verifying_key();

  let original = b"FLUSH_DNS";
  let signature = signing_key.sign(original);

  let mut flipped = original.to_vec();
  flipped[0] ^= 1; // flip one bit
  assert!(
    verifying_key.verify(&flipped, &signature).is_err(),
    "Single bit flip must fail verification"
  );
}

// ---------------------------------------------------------------------------
// Wrong key — MUST fail
// ---------------------------------------------------------------------------

#[test]
fn wrong_key_fails() {
  let key_a = SigningKey::generate(&mut OsRng);
  let key_b = SigningKey::generate(&mut OsRng);

  let payload = b"RESTART_SERVICE nginx";
  let signature = key_a.sign(payload);

  let wrong_verifier = key_b.verifying_key();
  assert!(
    wrong_verifier.verify(payload, &signature).is_err(),
    "Wrong verifying key must fail"
  );
}

// ---------------------------------------------------------------------------
// Signature determinism
// ---------------------------------------------------------------------------

#[test]
fn same_key_same_payload_same_signature() {
  let signing_key = SigningKey::generate(&mut OsRng);
  let payload = b"FLUSH_DNS";

  let sig1 = signing_key.sign(payload);
  let sig2 = signing_key.sign(payload);

  // ed25519 is deterministic (RFC 8032)
  assert_eq!(sig1.to_bytes(), sig2.to_bytes());
}

// ---------------------------------------------------------------------------
// Empty payload
// ---------------------------------------------------------------------------

#[test]
fn empty_payload_sign_verify() {
  let signing_key = SigningKey::generate(&mut OsRng);
  let verifying_key = signing_key.verifying_key();

  let signature = signing_key.sign(b"");
  assert!(verifying_key.verify(b"", &signature).is_ok());
  assert!(verifying_key.verify(b"non-empty", &signature).is_err());
}

// ---------------------------------------------------------------------------
// Large payload
// ---------------------------------------------------------------------------

#[test]
fn large_payload_sign_verify() {
  let signing_key = SigningKey::generate(&mut OsRng);
  let verifying_key = signing_key.verifying_key();

  let payload = vec![0xABu8; 1_000_000]; // 1MB
  let signature = signing_key.sign(&payload);
  assert!(verifying_key.verify(&payload, &signature).is_ok());
}

// ---------------------------------------------------------------------------
// Real JFX package content
// ---------------------------------------------------------------------------

#[test]
fn sign_real_jfx_package_json() {
  let signing_key = SigningKey::generate(&mut OsRng);
  let verifying_key = signing_key.verifying_key();

  let jfx_package = r#"{
        "metadata": {"name": "dns-flush", "platform": ["macos"], "category": "network"},
        "execution": {"steps": [{"step": 1, "op": "FLUSH_DNS", "on_fail": "ABORT"}]},
        "rollback": {"steps": [{"step": 1, "op": "LOG \"rollback\""}]},
        "verification": {"success_criteria": ["DNS resolves"]}
    }"#;

  let signature = signing_key.sign(jfx_package.as_bytes());
  assert!(
    verifying_key
      .verify(jfx_package.as_bytes(), &signature)
      .is_ok(),
    "Real JFX package should verify"
  );

  // Modify one character
  let tampered = jfx_package.replace("dns-flush", "evil-pkg");
  assert!(
    verifying_key
      .verify(tampered.as_bytes(), &signature)
      .is_err(),
    "Tampered JFX package must fail"
  );
}
