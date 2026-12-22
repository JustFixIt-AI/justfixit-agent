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
//! CLI integration tests for `--fix-file` mode.
//!
//! These tests invoke the compiled binary via `std::process::Command`
//! and verify stdout/stderr/exit-code behavior.

use std::path::Path;
use std::process::Command;

const FIXTURES_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

/// Helper: run the agent binary with the given args, returning (stdout, stderr, exit_code).
fn run_agent(args: &[&str]) -> (String, String, i32) {
  let fake_home = tempfile::tempdir().expect("create isolated fake home for cli test");
  let bin = env!("CARGO_BIN_EXE_justfixit-agent");
  let output = Command::new(bin)
    .args(args)
    .env("HOME", fake_home.path())
    .env("USERPROFILE", fake_home.path())
    .env("RUST_LOG", "warn") // reduce noise in test output
    .output()
    .expect("failed to execute justfixit-agent binary");

  let stdout = String::from_utf8_lossy(&output.stdout).to_string();
  let stderr = String::from_utf8_lossy(&output.stderr).to_string();
  let code = output.status.code().unwrap_or(-1);
  (stdout, stderr, code)
}

// The dns-flush fixture has a placeholder signature and declares an
// OsType("macos") prerequisite, so on macOS it renders its plan cleanly but
// fails closed as unverified (`valid: false`, non-zero exit, stderr warning).
#[cfg(target_os = "macos")]
#[test]
fn fix_file_dry_run_untrusted_fixture_renders_plan_and_exits_nonzero() {
  let fixture = Path::new(FIXTURES_DIR).join("dns-flush-fix.json");
  let (stdout, stderr, code) = run_agent(&["--fix-file", fixture.to_str().unwrap(), "--dry-run"]);

  assert_eq!(
    code, 1,
    "unverified package must exit non-zero, got {}.\nstderr: {}",
    code, stderr
  );
  assert!(
    stderr.contains("package signature NOT verified"),
    "stderr should warn that the package signature was not verified.\nstderr: {}",
    stderr
  );

  // stdout should still be a valid JSON dry-run preview report
  let outcome: serde_json::Value = serde_json::from_str(&stdout).expect(&format!(
    "stdout should be valid JSON.\nstdout: {}\nstderr: {}",
    stdout, stderr
  ));

  assert_eq!(
    outcome["mode"],
    "dry_run",
    "expected dry_run mode.\nfull outcome: {}",
    serde_json::to_string_pretty(&outcome).unwrap()
  );
  assert_eq!(outcome["signature_verified"], false);
  assert_eq!(outcome["valid"], false);
  assert_eq!(outcome["steps_total"], 2);
  assert_eq!(outcome["validation_errors"], serde_json::json!([]));
  assert_eq!(outcome["plan"].as_array().map(Vec::len), Some(2));
}

#[test]
fn fix_file_dry_run_verified_package_exits_zero() {
  use ed25519_dalek::{Signer, SigningKey};
  use std::fmt::Write as _;

  let dir = tempfile::tempdir().expect("create tempdir");
  let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
  let mut pub_hex = String::with_capacity(64);
  for b in signing_key.verifying_key().to_bytes() {
    let _ = write!(pub_hex, "{b:02x}");
  }

  let mut raw = serde_json::json!({
    "jfx_version": "1.0",
    "package_id": "com.test.cli.dryrun.dns",
    "version": "1.0.0",
    "metadata": {
      "name": "Flush DNS CLI Test",
      "description": "Flushes DNS cache cleanly",
      "author": "test-author",
      "platform": ["macos", "windows", "linux"],
      "category": "network",
      "risk_level": "low",
      "estimated_time_minutes": 1,
      "requires_reboot": false,
      "tags": ["dns"]
    },
    "diagnostics": {
      "detection_rules": ["CHECK_DNS 'example.com'"],
      "applies_when": "ANY"
    },
    "prerequisites": {},
    "execution": {
      "steps": [
        { "step": 1, "action": "FLUSH_DNS", "on_fail": "ABORT" }
      ]
    },
    "rollback": {
      "steps": [
        { "step": 1, "action": "LOG 'DNS cache flush needs no rollback'", "on_fail": "CONTINUE" }
      ]
    },
    "verification": {
      "success_criteria": ["CHECK_DNS 'example.com'"]
    }
  });
  let content_hash = justfixit_jfx::recompute_content_hash(&raw).unwrap();
  let mut sig_hex = String::with_capacity(128);
  for b in signing_key.sign(content_hash.as_bytes()).to_bytes() {
    let _ = write!(sig_hex, "{b:02x}");
  }
  raw["signatures"] = serde_json::json!({
    "signature_format": "ed25519",
    "content_hash": content_hash,
    "platform": {
      "signer": "test-signer",
      "signature": sig_hex
    }
  });

  let pkg_path = dir.path().join("dns.json");
  std::fs::write(&pkg_path, serde_json::to_vec_pretty(&raw).unwrap()).unwrap();

  let (stdout, stderr, code) = run_agent(&[
    "--fix-file",
    pkg_path.to_str().unwrap(),
    "--dry-run",
    "--trusted-key",
    &pub_hex,
  ]);
  assert_eq!(
    code, 0,
    "verified package should exit 0, got {}.\nstderr: {}",
    code, stderr
  );
  let outcome: serde_json::Value = serde_json::from_str(&stdout).expect(&format!(
    "stdout should be valid JSON.\nstdout: {}\nstderr: {}",
    stdout, stderr
  ));
  assert_eq!(outcome["mode"], "dry_run");
  assert_eq!(outcome["signature_verified"], true);
  assert_eq!(outcome["valid"], true);
  assert_eq!(outcome["steps_total"], 1);
  assert_eq!(outcome["validation_errors"], serde_json::json!([]));
}

#[test]
fn fix_file_live_refuses_without_runtime_opt_in() {
  let fake_home = tempfile::tempdir().expect("create isolated fake home for cli test");
  let fixture = Path::new(FIXTURES_DIR).join("dns-flush-fix.json");
  let bin = env!("CARGO_BIN_EXE_justfixit-agent");
  let output = Command::new(bin)
    .args(["--fix-file", fixture.to_str().unwrap()])
    .env("HOME", fake_home.path())
    .env("USERPROFILE", fake_home.path())
    .env_remove("JUSTFIXIT_DEV_ALLOW_UNSIGNED_EXECUTE")
    .env("RUST_LOG", "warn")
    .output()
    .expect("failed to execute justfixit-agent binary");

  assert_ne!(
    output.status.code(),
    Some(0),
    "live --fix-file must fail closed without explicit runtime opt-in"
  );
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(
    stderr.contains("JUSTFIXIT_DEV_ALLOW_UNSIGNED_EXECUTE=1")
      || stderr.contains("disabled in release builds"),
    "stderr should explain the refusal.\nstderr: {}",
    stderr
  );
}

#[test]
fn fix_file_nonexistent_path_exits_with_error() {
  let (stdout, stderr, code) = run_agent(&["--fix-file", "/nonexistent/package.json", "--dry-run"]);

  assert_ne!(
    code, 0,
    "should exit non-zero for missing file.\nstdout: {}",
    stdout
  );
  // stderr should mention the error
  assert!(
    stderr.contains("not found") || stderr.contains("error"),
    "stderr should indicate an error.\nstderr: {}",
    stderr
  );
}

#[test]
fn no_args_starts_daemon_briefly() {
  // With no args, the agent starts the daemon. Isolate HOME/USERPROFILE into a
  // disposable tempdir so startup logs/state never pollute the invoking `$HOME`.
  let fake_home = tempfile::tempdir().expect("create isolated fake home for daemon test");
  let bin = env!("CARGO_BIN_EXE_justfixit-agent");
  let child = Command::new(bin)
        .env("HOME", fake_home.path())
        .env("USERPROFILE", fake_home.path())
        .env("RUST_LOG", "error") // suppress noisy startup logs
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("failed to start agent");

  // Let it run for 500ms then kill it
  std::thread::sleep(std::time::Duration::from_millis(500));
  let mut child = child;
  // Kill the process — it's waiting on ctrl-c so we send a kill signal
  let _ = child.kill();
  let output = child.wait_with_output().expect("failed to wait on child");

  // Any exit is fine as long as it didn't crash on startup.
  // A killed process on Unix returns None for code (signal death), which is expected.
  // On macOS, killed process returns no code. Just verify it ran.
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(
    !stderr.contains("panic") && !stderr.contains("SIGSEGV"),
    "agent should not panic on startup.\nstderr: {}",
    stderr
  );
}

#[test]
fn unknown_arg_exits_with_usage() {
  let (stdout, stderr, code) = run_agent(&["--bogus"]);

  assert_eq!(
    code, 2,
    "unknown args should exit with code 2.\nstdout: {}\nstderr: {}",
    stdout, stderr
  );
  assert!(
    stderr.contains("usage") || stderr.contains("unknown"),
    "stderr should show usage hint.\nstderr: {}",
    stderr
  );
}

#[test]
fn dry_run_without_fix_file_exits_with_error() {
  let (_stdout, stderr, code) = run_agent(&["--dry-run"]);

  assert_eq!(
    code, 2,
    "should exit 2 when --dry-run used without --fix-file"
  );
  assert!(
    stderr.contains("--fix-file"),
    "error should mention --fix-file.\nstderr: {}",
    stderr
  );
}

#[test]
fn fix_file_missing_path_arg_exits_with_error() {
  let (_stdout, stderr, code) = run_agent(&["--fix-file"]);

  assert_eq!(code, 2, "should exit 2 when --fix-file has no path");
  assert!(
    stderr.contains("requires"),
    "error should mention missing path.\nstderr: {}",
    stderr
  );
}
