// Pins cross-language agreement: the Rust gate (loader.rs, UNCHANGED) accepts a
// TS-produced golden vector and rejects the tampered one. See SIGNATURE_CONTRACT.md.
use std::fs;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
  // crate dir = packages/local-agent/crates/justfixit-jfx
  PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../..")
}

fn read(p: &str) -> Vec<u8> {
  fs::read(repo_root().join(p)).expect("read fixture")
}

#[test]
fn rust_accepts_golden_vector() {
  let pubkey =
    String::from_utf8(read("fixtures/signing/golden-vector.pubkey.hex")).expect("pubkey utf8");
  let bytes = read("fixtures/signing/golden-vector.json");
  assert!(justfixit_jfx::load_verified(&bytes, pubkey.trim()).is_ok());
}

#[test]
fn rust_rejects_tampered_golden_vector() {
  let pubkey =
    String::from_utf8(read("fixtures/signing/golden-vector.pubkey.hex")).expect("pubkey utf8");
  let bytes = read("fixtures/signing/golden-vector.tampered.json");
  assert!(justfixit_jfx::load_verified(&bytes, pubkey.trim()).is_err());
}

// Body-tampered vector: the BODY (metadata.name) was mutated post-signing but
// the signatures block (content_hash + signature) was left UNCHANGED. The
// Ed25519 signature still verifies over the declared content_hash STRING, so
// before content_hash↔body binding this package was ACCEPTED. The gate now
// recomputes the canonical hash of the body and must reject the mismatch.
#[test]
fn rust_rejects_body_tampered_golden_vector() {
  let pubkey =
    String::from_utf8(read("fixtures/signing/golden-vector.pubkey.hex")).expect("pubkey utf8");
  let bytes = read("fixtures/signing/golden-vector.body-tampered.json");
  assert!(justfixit_jfx::load_verified(&bytes, pubkey.trim()).is_err());
}
