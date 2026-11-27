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
//! Integration tests for the cryptographic signature module.

use justfixit_agent::security::signatures;

#[test]
fn sign_and_verify_roundtrip() {
  let (signing_key, pub_bytes) = signatures::generate_test_keypair();

  let message = b"JFX package content hash for verification";
  let signature = ed25519_dalek::Signer::sign(&signing_key, message);

  let result = signatures::verify_signature(&pub_bytes, message, &signature.to_bytes());
  assert!(
    result.is_ok(),
    "valid signature should verify: {:?}",
    result
  );
}

#[test]
fn verify_rejects_tampered_content() {
  let (signing_key, pub_bytes) = signatures::generate_test_keypair();

  let original = b"original package content";
  let signature = ed25519_dalek::Signer::sign(&signing_key, &original[..]);

  let tampered = b"tampered package content";
  let result = signatures::verify_signature(&pub_bytes, tampered, &signature.to_bytes());
  assert!(result.is_err(), "tampered content should fail verification");
}

#[test]
fn verify_rejects_wrong_public_key() {
  let (signing_key, _correct_pub) = signatures::generate_test_keypair();
  let (_other_key, wrong_pub) = signatures::generate_test_keypair();

  let message = b"test data";
  let signature = ed25519_dalek::Signer::sign(&signing_key, message);

  let result = signatures::verify_signature(&wrong_pub, message, &signature.to_bytes());
  assert!(result.is_err(), "wrong public key should fail verification");
}

#[test]
fn verify_rejects_truncated_signature() {
  let (_signing_key, pub_bytes) = signatures::generate_test_keypair();
  let truncated = vec![0u8; 32]; // should be 64 bytes
  let result = signatures::verify_signature(&pub_bytes, b"msg", &truncated);
  assert!(result.is_err(), "truncated signature should fail");
}

#[test]
fn verify_rejects_empty_signature() {
  let (_signing_key, pub_bytes) = signatures::generate_test_keypair();
  let result = signatures::verify_signature(&pub_bytes, b"msg", &[]);
  assert!(result.is_err(), "empty signature should fail");
}

#[test]
fn sha256_produces_consistent_output() {
  let hash1 = signatures::sha256_hex(b"hello justfixit");
  let hash2 = signatures::sha256_hex(b"hello justfixit");
  assert_eq!(hash1, hash2, "same input should produce same hash");
  assert_eq!(hash1.len(), 64, "SHA-256 hex should be 64 characters");
}

#[test]
fn sha256_different_inputs_different_hashes() {
  let a = signatures::sha256_hex(b"input A");
  let b = signatures::sha256_hex(b"input B");
  assert_ne!(a, b, "different inputs should produce different hashes");
}

#[test]
fn verify_hash_succeeds_on_correct_hash() {
  let data = b"some important data";
  let hash = signatures::sha256_hex(data);
  assert!(signatures::verify_hash(data, &hash).is_ok());
}

#[test]
fn verify_hash_fails_on_wrong_hash() {
  let data = b"some important data";
  let wrong_hash = "0".repeat(64);
  let result = signatures::verify_hash(data, &wrong_hash);
  assert!(result.is_err(), "wrong hash should fail verification");
}

#[test]
fn multiple_signatures_on_same_data_verify() {
  let (key1, pub1) = signatures::generate_test_keypair();
  let (key2, pub2) = signatures::generate_test_keypair();

  let data = b"shared fix package content";

  let sig1 = ed25519_dalek::Signer::sign(&key1, &data[..]);
  let sig2 = ed25519_dalek::Signer::sign(&key2, &data[..]);

  // Each signature verifies with its own key
  assert!(signatures::verify_signature(&pub1, data, &sig1.to_bytes()).is_ok());
  assert!(signatures::verify_signature(&pub2, data, &sig2.to_bytes()).is_ok());

  // Cross-verification fails
  assert!(signatures::verify_signature(&pub1, data, &sig2.to_bytes()).is_err());
  assert!(signatures::verify_signature(&pub2, data, &sig1.to_bytes()).is_err());
}

#[test]
fn large_payload_signing() {
  let (signing_key, pub_bytes) = signatures::generate_test_keypair();

  // Simulate a large JFX package payload
  let large_data: Vec<u8> = (0..100_000).map(|i| (i % 256) as u8).collect();
  let signature = ed25519_dalek::Signer::sign(&signing_key, &large_data);

  assert!(signatures::verify_signature(&pub_bytes, &large_data, &signature.to_bytes()).is_ok());
}
