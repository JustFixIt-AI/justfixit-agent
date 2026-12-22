//! Cross-language sign -> verify interop proof (SIGN-02).
//!
//! Proves that a JFX package signed by the canonical producer
//! (`scripts/sign-package.mjs`, Node/ESM) is ACCEPTED by the Rust load-time
//! SignatureGate (`justfixit_jfx::loader::load_verified`), and that tampering
//! the signed package makes the loader reject it.
//!
//! The two sides share ONE scheme:
//!   Ed25519 over the UTF-8 bytes of `signatures.content_hash`, the signature
//!   stored as 128-char lowercase hex in `signatures.platform.signature`
//!   (vendor as fallback), verified under `JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX`.
//!
//! The signer is the single producer of this scheme; this test is the
//! headline cross-language acceptance proof for Phase 2 (unify the trust
//! chain).

#![allow(clippy::print_stderr)] // eprintln! used for environment-skip notices

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use ed25519_dalek::{SigningKey, VerifyingKey};
use justfixit_jfx::loader::{LoaderError, load_verified};
use rand::rngs::OsRng;

fn repo_root() -> PathBuf {
  // crate dir = <root>/packages/local-agent/crates/justfixit-jfx
  let canon = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    .join("..")
    .join("..")
    .join("..")
    .join("..")
    .canonicalize()
    .expect("canonicalize repo root");
  // On Windows, canonicalize() yields a verbatim (\\?\C:\...) path that Node
  // rejects as a script argument; strip the prefix.
  #[cfg(windows)]
  {
    let s = canon.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
      return PathBuf::from(stripped);
    }
  }
  canon
}

/// The interop tests need `node` on PATH plus the built signature-contract
/// helper (`packages/jfx-lang/dist`, imported by sign-package.mjs). Runners
/// without a Node toolchain (e.g. a Windows Rust gate) cannot
/// exercise the cross-language contract, so by default the tests skip loudly
/// (greppable `SKIP-INTEROP` marker) instead of failing.
///
/// CI enforcement: the dedicated `test-sign-interop` job in
/// `.github/workflows/ci.yml` provisions node, builds jfx-lang, and runs this
/// suite with `JFX_INTEROP_REQUIRED=1` — in that mode a missing environment
/// is a hard test FAILURE (panic), so the signature contract can never
/// silently lose coverage again. Returns `Some(reason)` when the environment
/// is missing and skipping is allowed.
fn interop_env_missing() -> Option<String> {
  let missing = check_interop_env();
  if let Some(reason) = &missing {
    let required = std::env::var("JFX_INTEROP_REQUIRED").is_ok_and(|v| v == "1");
    assert!(
      !required,
      "JFX_INTEROP_REQUIRED=1 but the interop environment is missing: {reason}. \
       The cross-language signature contract MUST be exercised on this runner — \
       refusing to skip-as-pass."
    );
  }
  missing
}

fn check_interop_env() -> Option<String> {
  let node_ok = Command::new("node")
    .arg("--version")
    .output()
    .is_ok_and(|o| o.status.success());
  if !node_ok {
    return Some("node not found on PATH".to_string());
  }
  let contract = repo_root()
    .join("packages")
    .join("jfx-lang")
    .join("dist")
    .join("signature-contract.js");
  if !contract.exists() {
    return Some(format!(
      "jfx-lang not built (missing {})",
      contract.display()
    ));
  }
  None
}

fn signer_script() -> PathBuf {
  repo_root().join("scripts").join("sign-package.mjs")
}

fn hex_encode(bytes: &[u8]) -> String {
  use std::fmt::Write as _;
  let mut s = String::with_capacity(bytes.len() * 2);
  for b in bytes {
    let _ = write!(s, "{b:02x}");
  }
  s
}

/// A minimal, fully schema-valid JFX 1.0 package that passes both TypeScript
/// `@justfixit/jfx-lang` `validatePackage()` and Rust `justfixit-jfx`
/// `validate_package()`: complete metadata, diagnostics, prerequisites, valid
/// allowlisted ops, valid rollback & verification, and an unsigned `signatures`
/// block with a placeholder `content_hash` (no malformed empty `vendor` /
/// `platform` blocks) that `scripts/sign-package.mjs` overwrites with the real
/// canonical hash and Ed25519 signature.
fn unsigned_package_json() -> String {
  r#"{
  "jfx_version": "1.0",
  "package_id": "com.interop.test-fix",
  "version": "1.0.0",
  "metadata": {
    "name": "Interop Test Fix",
    "description": "Cross-language sign/verify interop fixture for SIGN-02.",
    "author": "justfixit.ai",
    "platform": ["macos"],
    "category": "network",
    "risk_level": "low",
    "estimated_time_minutes": 1,
    "requires_reboot": false,
    "tags": ["interop", "dns"]
  },
  "signatures": {
    "content_hash": "sha256:0000000000000000000000000000000000000000000000000000000000000000"
  },
  "diagnostics": {
    "detection_rules": ["CHECK_DNS 'google.com'"],
    "applies_when": "ANY"
  },
  "prerequisites": ["GET_OS_VERSION"],
  "execution": {
    "steps": [
      { "step": 1, "op": "FLUSH_DNS", "on_fail": "ROLLBACK" }
    ]
  },
  "rollback": {
    "steps": [
      { "step": 1, "op": "FLUSH_DNS", "on_fail": "LOG_WARNING" }
    ]
  },
  "verification": {
    "success_criteria": ["CHECK_DNS 'google.com'"]
  }
}
"#
  .to_string()
}

/// Run the Node signer over `pkg_path` with the given private key hex.
/// Returns the captured stdout+stderr on success; panics with output on
/// failure so the test message is actionable.
fn run_signer(pkg_path: &std::path::Path, private_key_hex: &str) -> String {
  let output = Command::new("node")
    .arg(signer_script())
    .arg("--rust-bin")
    .arg(env!("CARGO_BIN_EXE_jfx-validate"))
    .arg(pkg_path)
    .env("JUSTFIXIT_SIGNING_PRIVATE_KEY_HEX", private_key_hex)
    .output()
    .expect("failed to spawn node — is node on PATH?");

  let stdout = String::from_utf8_lossy(&output.stdout);
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(
    output.status.success(),
    "signer failed (status {:?})\nstdout:\n{stdout}\nstderr:\n{stderr}",
    output.status.code()
  );
  format!("{stdout}\n{stderr}")
}

#[test]
fn node_signed_package_is_accepted_by_rust_loader() {
  if let Some(reason) = interop_env_missing() {
    eprintln!("SKIP-INTEROP node_signed_package_is_accepted_by_rust_loader: {reason}");
    return;
  }
  // Fresh throwaway keypair — never committed.
  let signing_key = SigningKey::generate(&mut OsRng);
  let private_hex = hex_encode(&signing_key.to_bytes());
  let verifying_key: VerifyingKey = signing_key.verifying_key();
  let pubkey_hex = hex_encode(&verifying_key.to_bytes());

  let tmp = tempfile::tempdir().expect("tempdir");
  let pkg_path = tmp.path().join("interop.fix.jfx");
  fs::write(&pkg_path, unsigned_package_json()).expect("write unsigned package");

  // PRODUCE: the Node signer validates, computes+sets content_hash, signs,
  // writes the signature into signatures.platform, and emits a .sig sidecar.
  run_signer(&pkg_path, &private_hex);

  // The sidecar must exist next to the package.
  let sidecar = pkg_path.with_extension("jfx.sig");
  assert!(
    sidecar.exists(),
    "signer must emit a .sig sidecar at {}",
    sidecar.display()
  );

  // VERIFY (cross-language): the Rust load-time SignatureGate accepts it.
  let signed_bytes = fs::read(&pkg_path).expect("read signed package");
  let pkg = load_verified(&signed_bytes, &pubkey_hex)
    .expect("Node-signed package MUST be accepted by Rust load_verified");
  assert_eq!(pkg.package_id, "com.interop.test-fix");
  assert_eq!(pkg.version, "1.0.0");
}

#[test]
fn tampering_a_node_signed_package_is_rejected_by_rust_loader() {
  if let Some(reason) = interop_env_missing() {
    eprintln!("SKIP-INTEROP tampering_a_node_signed_package_is_rejected_by_rust_loader: {reason}");
    return;
  }
  let signing_key = SigningKey::generate(&mut OsRng);
  let private_hex = hex_encode(&signing_key.to_bytes());
  let pubkey_hex = hex_encode(&signing_key.verifying_key().to_bytes());

  let tmp = tempfile::tempdir().expect("tempdir");
  let pkg_path = tmp.path().join("interop.fix.jfx");
  fs::write(&pkg_path, unsigned_package_json()).expect("write unsigned package");

  run_signer(&pkg_path, &private_hex);

  // Tamper: flip the content_hash AFTER signing. The signature now no longer
  // matches the content_hash string -> fail-closed rejection.
  let signed = fs::read_to_string(&pkg_path).expect("read signed package");
  let value: serde_json::Value = serde_json::from_str(&signed).expect("parse signed");
  let original_hash = value["signatures"]["content_hash"]
    .as_str()
    .expect("content_hash set by signer")
    .to_string();
  assert!(
    original_hash.starts_with("sha256:"),
    "signer must set a sha256: content_hash, got {original_hash}"
  );
  let tampered = signed.replace(&original_hash, "sha256:tampered-by-attacker");
  assert_ne!(tampered, signed, "tamper must change the bytes");

  let err = load_verified(tampered.as_bytes(), &pubkey_hex)
    .expect_err("tampered package MUST be rejected by Rust load_verified");
  assert!(
    matches!(err, LoaderError::SignatureRejected(_)),
    "expected SignatureRejected, got {err:?}"
  );
}

#[test]
fn node_signed_package_rejected_under_wrong_key() {
  if let Some(reason) = interop_env_missing() {
    eprintln!("SKIP-INTEROP node_signed_package_rejected_under_wrong_key: {reason}");
    return;
  }
  let signing_key = SigningKey::generate(&mut OsRng);
  let private_hex = hex_encode(&signing_key.to_bytes());
  let attacker_key = SigningKey::generate(&mut OsRng);
  let wrong_pubkey_hex = hex_encode(&attacker_key.verifying_key().to_bytes());

  let tmp = tempfile::tempdir().expect("tempdir");
  let pkg_path = tmp.path().join("interop.fix.jfx");
  fs::write(&pkg_path, unsigned_package_json()).expect("write unsigned package");

  run_signer(&pkg_path, &private_hex);

  let signed_bytes = fs::read(&pkg_path).expect("read signed package");
  let err = load_verified(&signed_bytes, &wrong_pubkey_hex)
    .expect_err("package signed by another key MUST be rejected");
  assert!(
    matches!(err, LoaderError::SignatureRejected(_)),
    "got {err:?}"
  );
}
