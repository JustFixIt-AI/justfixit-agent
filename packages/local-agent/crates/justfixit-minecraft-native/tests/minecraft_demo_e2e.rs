// eprintln! is intentional here: this integration test prints the before/after
// demo output (issue + fix counts) so a human reading CI logs can see the
// flagship demo working end-to-end.
#![allow(clippy::print_stderr)]
//! End-to-end test for the flagship Minecraft demo.
//!
//! Drives the REAL chain the desktop demo uses:
//!   diagnose (crash parse + mod scan)  ->  select_jfx_packages
//!   ->  parse_jfx_package  ->  verify_signatures (Ed25519, fail-closed)
//!   ->  apply_fixes (JfxExecutor)
//! against `fixtures/minecraft-broken/`.
//!
//! Asserts: at least one issue detected (the fixture is a genuinely broken
//! instance), AND at least one JFX package applied with a signature that
//! verifies under the compiled-in trust anchor (production key since 2026-10-03).
//!
//! Before the fixture data fixes (crash filenames, real jars, real Ed25519
//! signatures) this test fails with 0 fixes — that is the RED baseline. After
//! the fixes it is GREEN.
//!
//! The demo's trust key is resolved by `justfixit_jfx::resolve_trusted_key`
//! (env `JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX` override > compiled-in channel
//! default — see `justfixit-jfx/src/trust.rs`), read by `verify_signatures`
//! inside `apply_fixes`. To keep this test hermetic — no process-global env
//! mutation that would race other tests — we drive the identically-behaving
//! `apply_fixes_with_key`, passing the resolved trust anchor explicitly.
//! `apply_fixes` resolves the key via the trust resolver and delegates to
//! this same function.

use justfixit_minecraft_core::orchestrator::MinecraftDiagnostics;
use justfixit_minecraft_native::repair::{PerPackageStatus, apply_fixes, apply_fixes_with_key};
use justfixit_minecraft_native::{NativeArchiveReader, NativeFileSystem};
use std::path::{Path, PathBuf};

/// Repo root, resolved from this test file: crate is at
/// `packages/local-agent/crates/justfixit-minecraft-native`, so up 5 levels.
fn repo_root() -> PathBuf {
  Path::new(env!("CARGO_MANIFEST_DIR"))
    .ancestors()
    .nth(4)
    .expect("repo root is 4 ancestors up from the crate manifest")
    .to_path_buf()
}

/// Recursively copy a directory tree (used to work on a throwaway copy of the
/// fixture so the JVM tuner can actually write launcher_profiles.json).
fn copy_dir(src: &Path, dst: &Path) {
  std::fs::create_dir_all(dst).expect("create dst dir");
  for entry in std::fs::read_dir(src).expect("read src dir") {
    let entry = entry.expect("dir entry");
    let from = entry.path();
    let to = dst.join(entry.file_name());
    if from.is_dir() {
      copy_dir(&from, &to);
    } else {
      std::fs::copy(&from, &to).expect("copy file");
    }
  }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn minecraft_broken_fixture_detects_and_fixes_with_verified_signature() {
  let root = repo_root();

  // The trust anchor this build compiles in — the key the shipped fixtures
  // are signed with. Since 2026-10-03 that is the production key
  // (config/trust/jfx-production-public-key.hex, re-signed with
  // scripts/resign-fixtures.mjs); a checkout without that file falls back to
  // the demo anchor. Reading DEMO_PUBLIC_KEY.hex directly here would test a
  // key the binary no longer trusts.
  let pub_key_hex =
    justfixit_jfx::resolve_trusted_key().expect("a trust anchor must be compiled in");
  assert_eq!(
    pub_key_hex.len(),
    64,
    "trust anchor must be 32-byte hex (64 chars)"
  );

  // Work on a throwaway copy so executed fixes don't mutate the committed
  // fixture.
  let tmp = tempfile::TempDir::new().expect("temp dir");
  let instance = tmp.path().join("minecraft-broken");
  copy_dir(&root.join("fixtures/minecraft-broken"), &instance);
  let instance_path = instance.display().to_string();

  let fs = NativeFileSystem;
  let ar = NativeArchiveReader;
  let system_ram = 16u64 * 1024 * 1024 * 1024; // 16 GiB

  // --- diagnose -----------------------------------------------------------
  let report = MinecraftDiagnostics::diagnose(&instance_path, system_ram, &fs, &ar);
  eprintln!(
    "DIAGNOSE: {} issue(s), {} crash report(s) analyzed, {} mods scanned",
    report.issues.len(),
    report.crash_reports_analyzed,
    report.mods_scanned,
  );
  for issue in &report.issues {
    eprintln!("  issue: {:?} - {}", issue.category, issue.description);
  }

  assert!(
    !report.issues.is_empty(),
    "demo fixture must surface >= 1 diagnostic issue (got 0 — crash files \
     mis-named or jars empty?)"
  );

  // --- apply_fixes (real select -> parse -> verify -> execute) ------------
  // skip_deps=true: don't make Modrinth network calls in CI.
  // dry_run=false: actually execute the deterministic JVM-tuner fix.
  let outcome = apply_fixes_with_key(
    &report,
    &instance_path,
    system_ram,
    false,
    true,
    Some(&pub_key_hex),
  )
  .await;
  eprintln!(
    "APPLY: attempted={} succeeded={} failed={} skipped={}",
    outcome.packages_attempted,
    outcome.packages_succeeded,
    outcome.packages_failed,
    outcome.packages_skipped,
  );
  for p in &outcome.per_package {
    eprintln!(
      "  package {} [{}] -> {:?} ({}/{} steps){}",
      p.package_id,
      p.package_name,
      p.status,
      p.steps_completed,
      p.steps_total,
      p.error
        .as_deref()
        .map(|e| format!(" err={e}"))
        .unwrap_or_default(),
    );
  }

  // No package may be skipped for signature reasons — that would mean the
  // fixtures aren't really signed under the trusted key.
  let sig_skipped: Vec<&str> = outcome
    .per_package
    .iter()
    .filter(|p| {
      matches!(
        p.status,
        PerPackageStatus::SkippedSigVerify | PerPackageStatus::SkippedSigVerifyMissingKey
      )
    })
    .map(|p| p.package_id.as_str())
    .collect();
  assert!(
    sig_skipped.is_empty(),
    "packages skipped for signature verification (fixtures not signed under \
     the compiled-in trust anchor): {sig_skipped:?}"
  );

  assert!(
    outcome.packages_succeeded >= 1,
    "demo must apply >= 1 verified fix (got {} succeeded). per_package: {:?}",
    outcome.packages_succeeded,
    outcome.per_package
  );
}

// ---------------------------------------------------------------------------
// Phase 2 of docs/plans/2026-07-02-trust-anchor-provisioning.md: prove the
// demo runs in a FRESH PROCESS WITH A CLEARED ENVIRONMENT — i.e. the
// compiled-in trust anchor (justfixit_jfx::trust) alone is enough, exactly
// like a fresh install where no one exported JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX.
// Guards against regressing back to env-only trust resolution.
// ---------------------------------------------------------------------------

/// Inner helper — NOT run directly (ignored); spawned with a cleared
/// environment by [`minecraft_demo_e2e_fresh_process_no_env`]. Drives the
/// PRODUCTION `apply_fixes` (resolver-based, no explicit key) and asserts a
/// demo-signed fix verifies + executes using only the compiled-in default.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "helper: spawned with a cleared env by minecraft_demo_e2e_fresh_process_no_env"]
async fn cleared_env_inner_demo_applies_fix_with_compiled_default() {
  assert!(
    std::env::var("JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX").is_err(),
    "harness bug: the spawned process must not carry the env override"
  );

  let root = repo_root();
  let tmp = tempfile::TempDir::new().expect("temp dir");
  let instance = tmp.path().join("minecraft-broken");
  copy_dir(&root.join("fixtures/minecraft-broken"), &instance);
  let instance_path = instance.display().to_string();

  let fs = NativeFileSystem;
  let ar = NativeArchiveReader;
  let system_ram = 16u64 * 1024 * 1024 * 1024; // 16 GiB

  let report = MinecraftDiagnostics::diagnose(&instance_path, system_ram, &fs, &ar);
  assert!(
    !report.issues.is_empty(),
    "demo fixture must surface >= 1 diagnostic issue"
  );

  // PRODUCTION path: apply_fixes resolves the trust anchor itself. With the
  // env cleared, only the compiled-in default can make verification pass.
  let outcome = apply_fixes(&report, &instance_path, system_ram, false, true).await;
  eprintln!(
    "CLEARED-ENV APPLY: attempted={} succeeded={} failed={} skipped={}",
    outcome.packages_attempted,
    outcome.packages_succeeded,
    outcome.packages_failed,
    outcome.packages_skipped,
  );

  let sig_skipped: Vec<&str> = outcome
    .per_package
    .iter()
    .filter(|p| {
      matches!(
        p.status,
        PerPackageStatus::SkippedSigVerify | PerPackageStatus::SkippedSigVerifyMissingKey
      )
    })
    .map(|p| p.package_id.as_str())
    .collect();
  assert!(
    sig_skipped.is_empty(),
    "with a cleared env the compiled-in trust anchor must verify the demo \
     fixtures; sig-skipped: {sig_skipped:?}"
  );
  assert!(
    outcome.packages_succeeded >= 1,
    "fresh-install path must apply >= 1 verified fix with zero env vars \
     (got {} succeeded). per_package: {:?}",
    outcome.packages_succeeded,
    outcome.per_package
  );
}

/// Spawns this test binary in a fresh process with a CLEARED environment and
/// runs the ignored inner test above — the fresh-install acceptance check
/// (plan Phase 2). Unix-only: `env_clear()` on Windows strips SystemRoot and
/// breaks unrelated process plumbing.
#[cfg(unix)]
#[test]
fn minecraft_demo_e2e_fresh_process_no_env() {
  let exe = std::env::current_exe().expect("current test binary path");
  let output = std::process::Command::new(&exe)
    .args([
      "--ignored",
      "--exact",
      "cleared_env_inner_demo_applies_fix_with_compiled_default",
    ])
    .env_clear()
    // Minimal PATH so process plumbing works; the point is that NO
    // JUSTFIXIT_* variable (and no HOME, TMPDIR, …) exists in the child.
    .env("PATH", "/usr/bin:/bin")
    .output()
    .expect("spawn cleared-env demo process");

  assert!(
    output.status.success(),
    "cleared-env demo process failed (compiled-in trust anchor not honored?)\n\
     --- stdout ---\n{}\n--- stderr ---\n{}",
    String::from_utf8_lossy(&output.stdout),
    String::from_utf8_lossy(&output.stderr),
  );
}
