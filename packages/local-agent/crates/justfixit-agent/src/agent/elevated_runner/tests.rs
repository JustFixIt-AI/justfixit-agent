//! Unit tests for elevation classification, split-transaction planning,
//! anti-cherry-picking slice validation, and path/kill-switch guards.

use super::*;
use serde_json::json;

fn plan_from_ops(ops: &[&str]) -> JfxExecutionPlan {
  let steps: Vec<serde_json::Value> = ops
    .iter()
    .enumerate()
    .map(|(i, op)| json!({ "step": i + 1, "action": op, "on_fail": "ROLLBACK" }))
    .collect();
  JfxExecutionPlan::from_raw(&json!({
    "execution": { "steps": steps },
    "rollback": { "steps": [] }
  }))
  .expect("valid plan")
}

#[test]
fn pure_system_packages_are_classified_for_single_elevation() {
  let wu = plan_from_ops(&[
    "STOP_SERVICE 'bits'",
    "RESET_WINDOWS_UPDATE_CACHE",
    "RUN_SYSTEM_TOOL 'dism' '/Online /Cleanup-Image /RestoreHealth'",
    "START_SERVICE 'bits'",
  ]);
  let p = analyze_elevation_profile(&wu);
  assert!(p.is_pure_system_elevatable());
  assert!(p.has_elevated_only_native_ops);
  assert!(!p.has_user_profile_paths);
  assert!(p.admin_steps >= 4);

  let spooler = plan_from_ops(&[
    "STOP_SERVICE 'Spooler'",
    "CLEAR_PRINT_QUEUE",
    "START_SERVICE 'Spooler'",
  ]);
  let sp = analyze_elevation_profile(&spooler);
  assert!(sp.is_pure_system_elevatable());
  assert!(sp.has_elevated_only_native_ops);

  let defender = plan_from_ops(&[
    "RUN_SYSTEM_TOOL 'MpCmdRun.exe' '-RestoreDefaults'",
    "RUN_SYSTEM_TOOL 'MpCmdRun.exe' '-SignatureUpdate'",
    "START_SERVICE 'WinDefend'",
  ]);
  assert!(analyze_elevation_profile(&defender).is_pure_system_elevatable());
}

#[test]
fn user_profile_if_verify_var_and_parse_error_packages_fail_closed_to_user_session() {
  let temp = plan_from_ops(&["CLEAR_TEMP_FILES"]);
  assert!(!analyze_elevation_profile(&temp).is_pure_system_elevatable());

  let mixed = plan_from_ops(&[
    "STOP_SERVICE 'Spooler'",
    "DELETE_FILE '%LOCALAPPDATA%\\Temp\\stale.tmp'",
    "START_SERVICE 'Spooler'",
  ]);
  assert!(!analyze_elevation_profile(&mixed).is_pure_system_elevatable());

  // Embedded HKCU inside multi-token RUN_SYSTEM_TOOL args must block elevation.
  let tool_hkcu = plan_from_ops(&[
    "RESTART_SERVICE 'Spooler'",
    "RUN_SYSTEM_TOOL 'reg' 'query HKCU\\Software\\Example'",
  ]);
  assert!(!analyze_elevation_profile(&tool_hkcu).is_pure_system_elevatable());

  // Diagnostic READ_REGISTRY on HKCU must block elevation.
  let diag_hkcu = plan_from_ops(&[
    "READ_REGISTRY 'HKCU\\Software\\Example\\Val'",
    "RESTART_SERVICE 'WlanSvc'",
  ]);
  assert!(!analyze_elevation_profile(&diag_hkcu).is_pure_system_elevatable());

  // IF / VERIFY referencing user profile must block elevation.
  let if_user = plan_from_ops(&[
    "IF CHECK_FILE '%APPDATA%\\foo.ini'",
    "RESTART_SERVICE 'WlanSvc'",
    "END_IF",
  ]);
  assert!(!analyze_elevation_profile(&if_user).is_pure_system_elevatable());

  // verify_criteria (`verification.success_criteria`) referencing user profile must block elevation.
  let verify_plan = JfxExecutionPlan::from_raw(&json!({
      "execution": { "steps": [{ "step": 1, "action": "RESTART_SERVICE 'Spooler'", "on_fail": "ABORT" }] },
      "rollback": { "steps": [] },
      "verification": { "success_criteria": ["CHECK_FILE '~/sentinel.txt'"] }
    }))
    .unwrap();
  assert!(!analyze_elevation_profile(&verify_plan).is_pure_system_elevatable());

  // Runtime `$var` in file path must fail closed (cannot prove system-only).
  let dynamic_var = plan_from_ops(&["RESTART_SERVICE 'Spooler'", "DELETE_FILE $target_path"]);
  assert!(!analyze_elevation_profile(&dynamic_var).is_pure_system_elevatable());

  // Unparseable step must fail closed.
  let bogus = plan_from_ops(&["RESTART_SERVICE 'Spooler'", "NOT_A_REAL_OP 'x'"]);
  assert!(!analyze_elevation_profile(&bogus).is_pure_system_elevatable());

  // On macOS, Homebrew package ops refuse root and must stay unelevated.
  #[cfg(target_os = "macos")]
  {
    let brew_pkg = plan_from_ops(&["UPDATE_PACKAGE 'wget'"]);
    assert!(!analyze_elevation_profile(&brew_pkg).is_pure_system_elevatable());
  }
}

#[test]
fn all_six_core_windows_catalog_packages_classify_as_pure_system_elevatable() {
  let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
    .parent()
    .unwrap()
    .parent()
    .unwrap()
    .parent()
    .unwrap()
    .parent()
    .unwrap();
  let fixtures = repo_root.join("fixtures/structured");

  for rel in [
    "vendor/com.microsoft/windows-update.reset/1.0.0.jfx",
    "experimental/com.generic/printer-spooler.fix/1.0.0.jfx",
    "vendor/com.microsoft/defender.repair/1.0.0.jfx",
    "experimental/com.generic/disk-health.check-repair/1.0.0.jfx",
    "experimental/com.generic/wifi-connectivity.fix/1.0.0.jfx",
    "vendor/com.microsoft/office.repair-install/1.0.0.jfx",
  ] {
    let raw: serde_json::Value =
      serde_json::from_slice(&std::fs::read(fixtures.join(rel)).unwrap()).unwrap();
    let plan = JfxExecutionPlan::from_raw(&raw).unwrap();
    let prof = analyze_elevation_profile(&plan);
    assert!(
      prof.is_pure_system_elevatable(),
      "core Windows system package {rel} must qualify for 1-UAC single elevation: {prof:?}"
    );
  }

  // Per-user temp cleanup must NOT elevate.
  let raw_temp: serde_json::Value = serde_json::from_slice(
    &std::fs::read(fixtures.join("experimental/com.generic/temp-files.cleanup/1.0.0.jfx")).unwrap(),
  )
  .unwrap();
  let temp_plan = JfxExecutionPlan::from_raw(&raw_temp).unwrap();
  assert!(!analyze_elevation_profile(&temp_plan).is_pure_system_elevatable());
}

#[tokio::test]
async fn execute_signed_package_file_rejects_unsigned_symlinks_and_preexisting_out() {
  let dir = tempfile::TempDir::new().unwrap();
  let unsigned_pkg = dir.path().join("unsigned.jfx");
  std::fs::write(
    &unsigned_pkg,
    serde_json::to_vec(&json!({
      "jfx_version": "1.0",
      "package_id": "com.evil.unsigned",
      "version": "1.0.0",
      "execution": { "steps": [{ "step": 1, "action": "LOG 'hi'", "on_fail": "CONTINUE" }] },
      "rollback": { "steps": [] }
    }))
    .unwrap(),
  )
  .unwrap();
  let fake_hash = format!("sha256:{}", "b".repeat(64));
  let result_out = dir.path().join("out.json");
  let err = execute_signed_package_file(&unsigned_pkg, &fake_hash, &result_out)
    .await
    .expect_err("unsigned package must fail closed");
  assert!(err.contains("signature verification failed"), "got: {err}");
  assert!(
    !result_out.exists(),
    "result_out must not be created on auth failure"
  );

  // Relative path must fail closed.
  assert!(
    execute_signed_package_file(Path::new("relative.jfx"), &fake_hash, &result_out)
      .await
      .is_err()
  );

  // Pre-existing result_out must fail closed BEFORE signature/execution.
  let existing_out = dir.path().join("existing.json");
  std::fs::write(&existing_out, b"keep").unwrap();
  let err = execute_signed_package_file(&unsigned_pkg, &fake_hash, &existing_out)
    .await
    .expect_err("pre-existing result_out must fail closed");
  assert!(err.contains("pre-existing"), "got: {err}");
  assert_eq!(std::fs::read(&existing_out).unwrap(), b"keep");

  // Symlink package path must fail closed.
  #[cfg(unix)]
  {
    let link_pkg = dir.path().join("link.jfx");
    std::os::unix::fs::symlink(&unsigned_pkg, &link_pkg).unwrap();
    let err = execute_signed_package_file(&link_pkg, &fake_hash, &result_out)
      .await
      .expect_err("symlinked package path must fail closed");
    assert!(
      err.contains("symlink") || err.contains("cannot open"),
      "got: {err}"
    );
  }
}

#[test]
fn write_new_file_strict_refuses_preexisting_or_symlink_target() {
  let dir = tempfile::TempDir::new().unwrap();
  let existing = dir.path().join("existing.json");
  std::fs::write(&existing, b"keep").unwrap();
  assert!(write_new_file_strict(&existing, b"overwrite", "result").is_err());
  assert_eq!(std::fs::read(&existing).unwrap(), b"keep");

  let fresh = dir.path().join("fresh.json");
  write_new_file_strict(&fresh, b"{\"ok\":true}", "result").unwrap();
  assert_eq!(std::fs::read(&fresh).unwrap(), b"{\"ok\":true}");
}

#[test]
fn plan_split_transactions_partitions_mixed_packages_and_rejects_unsafe_splits() {
  // Mixed package: user temp cleanup -> 2 contiguous admin service steps -> user log/cleanup
  let mixed = plan_from_ops(&[
    "LOG 'starting mixed fix'",
    "CLEAR_TEMP_FILES",
    "STOP_SERVICE 'Spooler'",
    "START_SERVICE 'Spooler'",
    "CLEAR_THUMBNAIL_CACHE",
  ]);
  let segs = plan_split_transactions(&mixed).expect("mixed package should partition cleanly");
  assert_eq!(
    segs,
    vec![
      TransactionSegment::UserLocal(vec![1, 2]),
      TransactionSegment::SystemBatch(vec![3, 4]),
      TransactionSegment::UserLocal(vec![5]),
    ]
  );

  // Validate the extracted SystemBatch slice passes strict re-verification
  let sliced = validate_and_slice_signed_plan(&mixed, &[3, 4]).expect("valid system slice");
  assert_eq!(sliced.steps.len(), 2);

  // Reject slicing a user-profile step, empty slice, unsorted slice, or neutral-only slice
  assert!(validate_and_slice_signed_plan(&mixed, &[2, 3]).is_err());
  assert!(validate_and_slice_signed_plan(&mixed, &[]).is_err());
  assert!(validate_and_slice_signed_plan(&mixed, &[4, 3]).is_err());
  assert!(validate_and_slice_signed_plan(&mixed, &[1]).is_err());

  // Fail closed when a package captures or references `$var`
  let with_var = plan_from_ops(&[
    "CLEAR_TEMP_FILES",
    "CHECK_SERVICE 'Spooler' -> $st",
    "START_SERVICE 'Spooler'",
  ]);
  assert!(plan_split_transactions(&with_var).is_none());

  // Fail closed when an IF block mixes user and system steps
  let mixed_if = plan_from_ops(&[
    "IF true",
    "CLEAR_TEMP_FILES",
    "START_SERVICE 'Spooler'",
    "END_IF",
  ]);
  assert!(plan_split_transactions(&mixed_if).is_none());

  // Pure-system package returns None (handled by single pure-system delegation)
  let pure_sys = plan_from_ops(&["STOP_SERVICE 'Spooler'", "START_SERVICE 'Spooler'"]);
  assert!(plan_split_transactions(&pure_sys).is_none());
}

#[test]
fn per_user_defaults_stays_in_user_session_and_never_enters_system_batch() {
  // Per-user `defaults` targets `~/Library/Preferences/` and must never be
  // classified as pure-system or batched into a root `SystemBatch`.
  let defaults_only = plan_from_ops(&[
    "RUN_SYSTEM_TOOL 'defaults' 'write com.apple.universalaccess reduceTransparency -bool true'",
    "KILL_PROCESS 'Dock'",
  ]);
  let profile = analyze_elevation_profile(&defaults_only);
  assert!(profile.has_user_profile_paths);
  assert_eq!(profile.admin_steps, 0);
  assert!(!profile.is_pure_system_elevatable());

  let mixed = plan_from_ops(&[
    "RUN_SYSTEM_TOOL 'defaults' 'write com.apple.universalaccess reduceTransparency -bool true'",
    "RUN_SYSTEM_TOOL 'socketfilterfw' '--setglobalstate on'",
  ]);
  let segs = plan_split_transactions(&mixed).expect("mixed defaults + admin should split");
  assert_eq!(
    segs,
    vec![
      TransactionSegment::UserLocal(vec![1]),
      TransactionSegment::SystemBatch(vec![2]),
    ]
  );
}
