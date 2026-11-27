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
//! End-to-end executor integration test.
//!
//! Exercises the full JFX execution pipeline:
//!   1. Load a real JFX fixture from disk
//!   2. Generate ephemeral Ed25519 keypair and re-sign
//!   3. Verify signature (real Ed25519 verification)
//!   4. Check prerequisites
//!   5. Execute via dry-run (no real commands/snapshots)
//!   6. Verify outcome structure and health scores
//!
//! This is the most critical path in the agent and must always have coverage.

use ed25519_dalek::Signer;
use justfixit_agent::agent::executor;
use justfixit_agent::agent::loader;
use justfixit_agent::security::signatures;
use justfixit_agent::*;
use std::path::Path;

const FIXTURES_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

/// Re-sign a package in memory with an ephemeral dev keypair.
/// Returns the modified package and the public key bytes for verification.
fn sign_package_for_test(mut pkg: JfxPackage) -> (JfxPackage, [u8; 32]) {
  let (signing_key, public_key_bytes) = signatures::generate_test_keypair();

  // Uses the real canonical hash rather than a copy of it. Four hand-written
  // copies of this existed; when the digest was widened (P1-7) they silently
  // kept signing the old field set.
  let canonical = justfixit_agent::agent::executor::canonical_package_bytes(&pkg);

  let sig = signing_key.sign(&canonical);
  pkg.signature = sig
    .to_bytes()
    .iter()
    .map(|b| format!("{:02x}", b))
    .collect();

  (pkg, public_key_bytes)
}

// ---------------------------------------------------------------------------
// E2E: Load → Sign → Verify → Dry-run Execute → Check Outcome
// ---------------------------------------------------------------------------

// NOTE: the printer-spooler and dns-flush fixtures declare an
// OsType("macos") prerequisite, and prerequisites are enforced even in
// dry-run — so every test that needs a successful dry-run of those fixtures
// is gated to macOS. Signature/preflight failure tests still run everywhere
// (those gates fire before prerequisites).

#[cfg(target_os = "macos")]
#[tokio::test]
async fn e2e_load_sign_dryrun_printer_spooler() {
  let path = Path::new(FIXTURES_DIR).join("printer-spooler-fix.json");
  let pkg = loader::load_package(&path).expect("fixture should load");

  assert_eq!(pkg.name, "printer-spooler-restart");
  assert_eq!(pkg.steps.len(), 2);

  let (signed_pkg, pub_key) = sign_package_for_test(pkg);

  let outcome = executor::execute_package(&signed_pkg, &pub_key, true)
    .await
    .expect("dry-run execution should succeed");

  assert_eq!(outcome.status, ExecutionStatus::Success);
  assert_eq!(outcome.steps_completed, 2);
  assert_eq!(outcome.steps_total, 2);
  assert!(!outcome.rolled_back);
  assert!(outcome.error.is_none());
  assert!(outcome.health_before.value() > 0);
  assert!(outcome.health_after.value() > 0);
  assert!(outcome.completed_at >= outcome.started_at);
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn e2e_load_sign_dryrun_dns_flush() {
  let path = Path::new(FIXTURES_DIR).join("dns-flush-fix.json");
  let pkg = loader::load_package(&path).expect("fixture should load");

  assert_eq!(pkg.name, "dns-cache-flush");
  assert_eq!(pkg.steps.len(), 2);

  let (signed_pkg, pub_key) = sign_package_for_test(pkg);

  let outcome = executor::execute_package(&signed_pkg, &pub_key, true)
    .await
    .expect("dry-run execution should succeed");

  assert_eq!(outcome.status, ExecutionStatus::Success);
  assert_eq!(outcome.steps_completed, 2);
  assert_eq!(outcome.steps_total, 2);
  assert!(!outcome.rolled_back);
}

// ---------------------------------------------------------------------------
// Signature verification: tampered package must fail
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_tampered_package_fails_signature() {
  let path = Path::new(FIXTURES_DIR).join("printer-spooler-fix.json");
  let pkg = loader::load_package(&path).expect("fixture should load");

  let (mut signed_pkg, pub_key) = sign_package_for_test(pkg);

  // Tamper with the package after signing
  signed_pkg.description = "TAMPERED DESCRIPTION".into();

  let result = executor::execute_package(&signed_pkg, &pub_key, true).await;
  assert!(result.is_err(), "tampered package should fail verification");

  let err = result.unwrap_err().to_string();
  assert!(
    err.contains("signature") || err.contains("Signature"),
    "error should mention signature: {}",
    err
  );
}

// ---------------------------------------------------------------------------
// Wrong key must fail
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_wrong_key_fails_signature() {
  let path = Path::new(FIXTURES_DIR).join("dns-flush-fix.json");
  let pkg = loader::load_package(&path).expect("fixture should load");

  let (signed_pkg, _correct_key) = sign_package_for_test(pkg);

  // Use a different key for verification
  let (_other_signing_key, wrong_key) = signatures::generate_test_keypair();

  let result = executor::execute_package(&signed_pkg, &wrong_key, true).await;
  assert!(result.is_err(), "wrong key should fail verification");
}

// ---------------------------------------------------------------------------
// Outcome fields validation
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
#[tokio::test]
async fn e2e_outcome_has_valid_timestamps_and_package_id() {
  let path = Path::new(FIXTURES_DIR).join("printer-spooler-fix.json");
  let pkg = loader::load_package(&path).expect("fixture should load");
  let expected_id = pkg.id;

  let (signed_pkg, pub_key) = sign_package_for_test(pkg);

  let outcome = executor::execute_package(&signed_pkg, &pub_key, true)
    .await
    .expect("dry-run should succeed");

  assert_eq!(outcome.package_id, expected_id);
  assert!(outcome.completed_at >= outcome.started_at);
  assert_eq!(outcome.health_before, outcome.health_after);
}

// ---------------------------------------------------------------------------
// execute_fix_from_file_dev convenience function
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
#[tokio::test]
async fn e2e_execute_fix_from_file_dev_dryrun() {
  let path = Path::new(FIXTURES_DIR).join("printer-spooler-fix.json");

  let outcome = justfixit_agent::agent::execute_fix_from_file_dev(&path, true)
    .await
    .expect("dev dry-run should succeed");

  assert_eq!(outcome.status, ExecutionStatus::Success);
  assert!(!outcome.rolled_back);
}

// ---------------------------------------------------------------------------
// Dry-run produces no changed_paths (no real execution)
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
#[tokio::test]
async fn e2e_dryrun_produces_no_changed_paths() {
  let path = Path::new(FIXTURES_DIR).join("printer-spooler-fix.json");
  let pkg = loader::load_package(&path).expect("fixture should load");
  let (signed_pkg, pub_key) = sign_package_for_test(pkg);

  let outcome = executor::execute_package(&signed_pkg, &pub_key, true)
    .await
    .expect("dry-run should succeed");

  assert!(
    outcome.changed_paths.is_empty(),
    "dry-run must not produce changed_paths, got: {:?}",
    outcome.changed_paths
  );
}

// ---------------------------------------------------------------------------
// Invalid signature format (garbage hex, wrong length)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_garbage_signature_fails() {
  let path = Path::new(FIXTURES_DIR).join("dns-flush-fix.json");
  let mut pkg = loader::load_package(&path).expect("fixture should load");

  // Set signature to a non-hex string
  pkg.signature = "not_valid_hex_at_all!!!".into();

  let (_signing_key, pub_key) = signatures::generate_test_keypair();
  let result = executor::execute_package(&pkg, &pub_key, true).await;

  assert!(result.is_err(), "garbage signature should fail");
  let err = result.unwrap_err().to_string();
  assert!(
    err.contains("signature"),
    "error should mention signature: {}",
    err
  );
}

#[tokio::test]
async fn e2e_truncated_signature_fails() {
  let path = Path::new(FIXTURES_DIR).join("printer-spooler-fix.json");
  let mut pkg = loader::load_package(&path).expect("fixture should load");

  // Valid hex but only 16 bytes instead of 64
  pkg.signature = "ab".repeat(16);

  let (_signing_key, pub_key) = signatures::generate_test_keypair();
  let result = executor::execute_package(&pkg, &pub_key, true).await;

  assert!(result.is_err(), "truncated signature should fail");
  let err = result.unwrap_err().to_string();
  assert!(
    err.contains("signature") || err.contains("Signature"),
    "error should mention signature: {}",
    err
  );
}

// ---------------------------------------------------------------------------
// Prerequisite failure: wrong OS
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_prerequisite_wrong_os_fails() {
  let pkg = JfxPackage {
    id: uuid::Uuid::new_v4(),
    name: "wrong-os-fix".into(),
    version: "1.0.0".into(),
    description: "Fix that requires Plan 9".into(),
    author: "test".into(),
    tier: FixTier::Safe,
    signature: String::new(),
    prerequisites: vec![Prerequisite {
      check: PrerequisiteCheck::OsType("plan9".into()),
      description: "Requires Plan 9".into(),
    }],
    steps: vec![FixStep {
      order: 1,
      description: "Echo test".into(),
      action: StepAction::Command {
        cmd: "echo".into(),
        args: vec!["hello".into()],
      },
      timeout_seconds: 10,
      on_fail: FailurePolicy::Abort,
    }],
    on_fail: FailurePolicy::Rollback,
    sha256: "placeholder".into(),
  };

  // Sign it properly so it passes signature check
  let (signed_pkg, pub_key) = sign_package_for_test(pkg);

  let result = executor::execute_package(&signed_pkg, &pub_key, true).await;
  assert!(result.is_err(), "wrong OS prerequisite should fail");

  let err = result.unwrap_err().to_string();
  assert!(
    err.contains("prerequisite") || err.contains("OS"),
    "error should mention prerequisite or OS: {}",
    err
  );
}

// ---------------------------------------------------------------------------
// Prerequisite failure: missing file
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_prerequisite_missing_file_fails() {
  let pkg = JfxPackage {
    id: uuid::Uuid::new_v4(),
    name: "missing-file-fix".into(),
    version: "1.0.0".into(),
    description: "Fix requiring a nonexistent file".into(),
    author: "test".into(),
    tier: FixTier::Safe,
    signature: String::new(),
    prerequisites: vec![Prerequisite {
      check: PrerequisiteCheck::FileExists("/nonexistent/path/that/does/not/exist".into()),
      description: "Requires missing file".into(),
    }],
    steps: vec![FixStep {
      order: 1,
      description: "Echo test".into(),
      action: StepAction::Command {
        cmd: "echo".into(),
        args: vec!["hello".into()],
      },
      timeout_seconds: 10,
      on_fail: FailurePolicy::Abort,
    }],
    on_fail: FailurePolicy::Rollback,
    sha256: "placeholder".into(),
  };

  let (signed_pkg, pub_key) = sign_package_for_test(pkg);

  let result = executor::execute_package(&signed_pkg, &pub_key, true).await;
  assert!(result.is_err(), "missing file prerequisite should fail");

  let err = result.unwrap_err().to_string();
  assert!(
    err.contains("prerequisite") || err.contains("does not exist"),
    "error should mention prerequisite: {}",
    err
  );
}

// ---------------------------------------------------------------------------
// Pre-flight: placeholder values cause PreflightFailed
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_preflight_rejects_placeholder_in_command() {
  let pkg = JfxPackage {
    id: uuid::Uuid::new_v4(),
    name: "placeholder-fix".into(),
    version: "1.0.0".into(),
    description: "Fix with placeholder values".into(),
    author: "test".into(),
    tier: FixTier::Safe,
    signature: String::new(),
    prerequisites: vec![],
    steps: vec![FixStep {
      order: 1,
      description: "Step with TODO placeholder".into(),
      action: StepAction::Command {
        cmd: "echo".into(),
        args: vec!["TODO: replace this".into()],
      },
      timeout_seconds: 10,
      on_fail: FailurePolicy::Abort,
    }],
    on_fail: FailurePolicy::Rollback,
    sha256: "placeholder".into(),
  };

  let (signed_pkg, pub_key) = sign_package_for_test(pkg);

  let result = executor::execute_package(&signed_pkg, &pub_key, true).await;
  assert!(
    result.is_err(),
    "package with placeholder values should fail preflight"
  );

  let err = result.unwrap_err().to_string();
  assert!(
    err.contains("pre-flight") || err.contains("Pre-flight") || err.contains("preflight"),
    "error should mention preflight: {}",
    err
  );
}

#[tokio::test]
async fn e2e_preflight_rejects_mustache_template() {
  // Preflight scans the action string representation, which for Command
  // includes `cmd` and `args`. Put the mustache template in the args
  // so the placeholder detector sees it.
  let pkg = JfxPackage {
    id: uuid::Uuid::new_v4(),
    name: "template-fix".into(),
    version: "1.0.0".into(),
    description: "Fix with mustache template".into(),
    author: "test".into(),
    tier: FixTier::Safe,
    signature: String::new(),
    prerequisites: vec![],
    steps: vec![FixStep {
      order: 1,
      description: "Step with template in args".into(),
      action: StepAction::Command {
        cmd: "echo".into(),
        args: vec!["{{SERVER_HOST}}:{{PORT}}".into()],
      },
      timeout_seconds: 10,
      on_fail: FailurePolicy::Abort,
    }],
    on_fail: FailurePolicy::Rollback,
    sha256: "placeholder".into(),
  };

  let (signed_pkg, pub_key) = sign_package_for_test(pkg);

  let result = executor::execute_package(&signed_pkg, &pub_key, true).await;
  assert!(
    result.is_err(),
    "package with mustache templates should fail preflight"
  );

  let err = result.unwrap_err().to_string();
  assert!(
    err.contains("pre-flight") || err.contains("Pre-flight") || err.contains("preflight"),
    "error should mention preflight: {}",
    err
  );
}

// ---------------------------------------------------------------------------
// Pre-flight: valid package passes preflight and proceeds to dry-run
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_valid_package_passes_preflight_to_dryrun() {
  let pkg = JfxPackage {
    id: uuid::Uuid::new_v4(),
    name: "valid-multistep-fix".into(),
    version: "2.0.0".into(),
    description: "Multi-step fix that should pass all gates".into(),
    author: "test-suite".into(),
    tier: FixTier::Safe,
    signature: String::new(),
    prerequisites: vec![
      Prerequisite {
        check: PrerequisiteCheck::OsType(std::env::consts::OS.to_string()),
        description: "Current OS".into(),
      },
      Prerequisite {
        check: PrerequisiteCheck::MinDiskSpaceMb(1),
        description: "1MB disk space".into(),
      },
    ],
    steps: vec![
      FixStep {
        order: 1,
        description: "Echo diagnostic info".into(),
        action: StepAction::Command {
          cmd: "echo".into(),
          args: vec!["diagnosing...".into()],
        },
        timeout_seconds: 10,
        on_fail: FailurePolicy::Skip,
      },
      FixStep {
        order: 2,
        description: "Write temp config".into(),
        action: StepAction::WriteFile {
          path: "/tmp/justfixit-e2e-test.conf".into(),
          content: "fixed=true".into(),
        },
        timeout_seconds: 10,
        on_fail: FailurePolicy::Rollback,
      },
      FixStep {
        order: 3,
        description: "Clean up temp file".into(),
        action: StepAction::DeletePath {
          path: "/tmp/justfixit-e2e-test.conf".into(),
        },
        timeout_seconds: 10,
        on_fail: FailurePolicy::Skip,
      },
    ],
    on_fail: FailurePolicy::Rollback,
    sha256: "placeholder".into(),
  };

  let (signed_pkg, pub_key) = sign_package_for_test(pkg);

  let outcome = executor::execute_package(&signed_pkg, &pub_key, true)
    .await
    .expect("valid multi-step package should pass all gates in dry-run");

  assert_eq!(outcome.status, ExecutionStatus::Success);
  assert_eq!(outcome.steps_completed, 3);
  assert_eq!(outcome.steps_total, 3);
  assert!(!outcome.rolled_back);
  assert!(outcome.error.is_none());
  assert!(
    outcome.changed_paths.is_empty(),
    "dry-run should not modify anything"
  );
}

// ---------------------------------------------------------------------------
// Signature -> Prerequisite ordering: signature checked BEFORE prerequisites
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_signature_checked_before_prerequisites() {
  // Package with an impossible prerequisite AND a bad signature.
  // If signature is checked first, we get a signature error (not prerequisite).
  let pkg = JfxPackage {
    id: uuid::Uuid::new_v4(),
    name: "ordering-test".into(),
    version: "1.0.0".into(),
    description: "Tests gate ordering".into(),
    author: "test".into(),
    tier: FixTier::Safe,
    signature: "00".repeat(32), // wrong signature (valid hex, 32 bytes = wrong length for ed25519 which needs 64)
    prerequisites: vec![Prerequisite {
      check: PrerequisiteCheck::OsType("plan9".into()),
      description: "Impossible OS".into(),
    }],
    steps: vec![FixStep {
      order: 1,
      description: "Noop".into(),
      action: StepAction::Command {
        cmd: "echo".into(),
        args: vec!["test".into()],
      },
      timeout_seconds: 10,
      on_fail: FailurePolicy::Abort,
    }],
    on_fail: FailurePolicy::Rollback,
    sha256: "placeholder".into(),
  };

  let fake_key = [0u8; 32];
  let result = executor::execute_package(&pkg, &fake_key, true).await;

  assert!(result.is_err());
  let err = result.unwrap_err().to_string();
  // Should fail on signature, not prerequisite
  assert!(
    err.contains("signature"),
    "should fail on signature before prerequisites, got: {}",
    err
  );
}

// ---------------------------------------------------------------------------
// Health score invariant: dry-run health_before == health_after
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
#[tokio::test]
async fn e2e_dryrun_health_scores_equal() {
  let path = Path::new(FIXTURES_DIR).join("dns-flush-fix.json");
  let pkg = loader::load_package(&path).expect("fixture should load");
  let (signed_pkg, pub_key) = sign_package_for_test(pkg);

  let outcome = executor::execute_package(&signed_pkg, &pub_key, true)
    .await
    .expect("dry-run should succeed");

  assert_eq!(
    outcome.health_before,
    outcome.health_after,
    "dry-run should not change health: before={}, after={}",
    outcome.health_before.value(),
    outcome.health_after.value()
  );
}

// ---------------------------------------------------------------------------
// Multi-fixture: both fixtures produce identical structural guarantees
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_all_fixtures_produce_consistent_outcomes() {
  let fixture_files = ["printer-spooler-fix.json", "dns-flush-fix.json"];
  let mut executed = 0;

  for fixture in &fixture_files {
    let path = Path::new(FIXTURES_DIR).join(fixture);
    let pkg = loader::load_package(&path).expect(&format!("{} should load", fixture));

    // Fixtures pin a target OS via prerequisites (enforced even in dry-run);
    // skip the ones that cannot run on this host so the test stays meaningful
    // on every platform.
    let os_mismatch = pkg
      .prerequisites
      .iter()
      .any(|p| matches!(&p.check, PrerequisiteCheck::OsType(os) if os != std::env::consts::OS));
    if os_mismatch {
      eprintln!(
        "SKIP fixture {}: OS prerequisite not met on {}",
        fixture,
        std::env::consts::OS
      );
      continue;
    }

    let expected_steps = pkg.steps.len() as u32;
    let (signed_pkg, pub_key) = sign_package_for_test(pkg);

    let outcome = executor::execute_package(&signed_pkg, &pub_key, true)
      .await
      .expect(&format!("{} dry-run should succeed", fixture));

    assert_eq!(
      outcome.status,
      ExecutionStatus::Success,
      "fixture: {}",
      fixture
    );
    assert_eq!(
      outcome.steps_completed, expected_steps,
      "fixture: {}",
      fixture
    );
    assert_eq!(outcome.steps_total, expected_steps, "fixture: {}", fixture);
    assert!(!outcome.rolled_back, "fixture: {}", fixture);
    assert!(outcome.error.is_none(), "fixture: {}", fixture);
    assert!(outcome.changed_paths.is_empty(), "fixture: {}", fixture);
    assert!(outcome.health_before.value() > 0, "fixture: {}", fixture);
    assert_eq!(
      outcome.health_before, outcome.health_after,
      "fixture: {}",
      fixture
    );
    assert!(
      outcome.completed_at >= outcome.started_at,
      "fixture: {}",
      fixture
    );
    executed += 1;
  }

  // Guard against a vacuous pass: every current fixture pins macOS via an
  // OsType prerequisite, so on macOS at least one MUST run. On other
  // platforms (incl. the Windows CI gate) the zero-coverage is made explicit
  // and greppable instead of silently green. TODO: add a Windows-targeted
  // fixture so the multi-fixture invariant is real on the CI platform.
  if executed == 0 {
    assert!(
      !cfg!(target_os = "macos"),
      "no fixture executed on macOS — fixture list or prerequisites broken"
    );
    eprintln!(
      "SKIP-OS-FIXTURES e2e_all_fixtures_produce_consistent_outcomes: 0 of {} fixtures runnable on {}",
      fixture_files.len(),
      std::env::consts::OS
    );
  }
}
