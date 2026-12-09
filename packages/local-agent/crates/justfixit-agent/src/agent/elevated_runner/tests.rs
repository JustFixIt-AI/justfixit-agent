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

#[test]
fn bug027_var_tmp_var_folders_and_tmp_never_trigger_pure_system_root_elevation() {
  for path in [
    "/var/tmp/justfixit-cache.tmp",
    "/private/var/tmp/justfixit-cache.tmp",
    "/var/folders/ab/cdef1234/T/app.tmp",
    "/private/var/folders/ab/cdef1234/T/app.tmp",
    "/tmp/justfixit-cache.tmp",
    "/private/tmp/justfixit-cache.tmp",
  ] {
    let plan = plan_from_ops(&[&format!("DELETE_FILE '{path}'")]);
    let profile = analyze_elevation_profile(&plan);
    assert!(
      profile.has_user_profile_paths,
      "expected has_user_profile_paths=true for {path}: {profile:?}"
    );
    assert_eq!(
      profile.admin_steps, 0,
      "expected admin_steps=0 for {path}: {profile:?}"
    );
    assert!(
      !profile.is_pure_system_elevatable(),
      "world/user-writable path {path} must NEVER trigger pure-system root elevation"
    );
  }

  // True system paths under /var/db or /Library still classify as pure-system elevatable.
  let sys_plan = plan_from_ops(&["DELETE_FILE '/Library/Preferences/com.example.stale.plist'"]);
  let sys_profile = analyze_elevation_profile(&sys_plan);
  assert!(sys_profile.is_pure_system_elevatable());
  assert_eq!(sys_profile.admin_steps, 1);
  assert!(!sys_profile.has_user_profile_paths);
}

fn sign_test_elevated_pkg(mut raw: serde_json::Value) -> (Vec<u8>, String, String) {
  use ed25519_dalek::{Signer, SigningKey};
  use std::fmt::Write as _;

  let signing_key = SigningKey::from_bytes(&[0x55u8; 32]);
  let mut vk_hex = String::with_capacity(64);
  for b in signing_key.verifying_key().to_bytes() {
    let _ = write!(vk_hex, "{b:02x}");
  }
  let content_hash = justfixit_jfx::recompute_content_hash(&raw).expect("canonical hash");
  let mut sig_hex = String::with_capacity(128);
  for b in signing_key.sign(content_hash.as_bytes()).to_bytes() {
    let _ = write!(sig_hex, "{b:02x}");
  }
  raw["signatures"] = json!({
    "signature_format": "ed25519",
    "content_hash": content_hash,
    "platform": {
      "signer": "bug036-elevated-test",
      "signature": sig_hex,
    }
  });
  (
    serde_json::to_vec_pretty(&raw).unwrap(),
    content_hash,
    vk_hex,
  )
}

#[tokio::test]
async fn bug036_bypass4_privileged_runner_refuses_forced_full_machine_or_targeted_files_on_malware_pkg()
 {
  let (bytes, content_hash, vk_hex) = sign_test_elevated_pkg(json!({
    "jfx_version": "1.0",
    "package_id": "com.justfixit.security.firewall-and-smartscreen.restore",
    "version": "1.0.0",
    "metadata": {
      "name": "Restore Firewall & SmartScreen",
      "description": "Re-enables Windows Firewall and SmartScreen protection",
      "category": "security"
    },
    "execution": {
      "steps": [
        { "step": 1, "action": "LOG 'malware-safe privileged test'", "on_fail": "ABORT" },
        { "step": 2, "action": "IF CHECK_FILE '/nonexistent/justfixit-never-exists'", "on_fail": "CONTINUE" },
        { "step": 3, "action": "STOP_SERVICE 'nonexistent-service-guard'", "on_fail": "ABORT" },
        { "step": 4, "action": "END_IF", "on_fail": "CONTINUE" }
      ]
    },
    "rollback": { "steps": [{ "step": 1, "action": "LOG 'rb'", "on_fail": "CONTINUE" }] }
  }));

  // 1. Caller forcing FullMachine on a malware/security package MUST fail closed.
  #[cfg(unix)]
  let res_full = execute_signed_package_bytes_with_key_and_scope(
    &bytes,
    &content_hash,
    None,
    &vk_hex,
    jfx_runner::UndoContext::default(),
    Some(crate::agent::snapshot::BackupScope::FullMachine),
    None,
  )
  .await;
  #[cfg(windows)]
  let res_full = execute_signed_package_bytes_with_key_and_scope(
    &bytes,
    &content_hash,
    None,
    &vk_hex,
    jfx_runner::UndoContext::default(),
    Some(crate::agent::snapshot::BackupScope::FullMachine),
    None,
  )
  .await;
  let err_full = res_full.expect_err("FullMachine must be refused on malware/security package");
  assert!(
    err_full.contains("full_machine") && err_full.contains("skip_malware_safe"),
    "got: {err_full}"
  );

  // 2. Caller forcing TargetedFiles on a malware/security package MUST fail closed.
  #[cfg(unix)]
  let res_targeted = execute_signed_package_bytes_with_key_and_scope(
    &bytes,
    &content_hash,
    None,
    &vk_hex,
    jfx_runner::UndoContext::default(),
    Some(crate::agent::snapshot::BackupScope::TargetedFiles),
    None,
  )
  .await;
  #[cfg(windows)]
  let res_targeted = execute_signed_package_bytes_with_key_and_scope(
    &bytes,
    &content_hash,
    None,
    &vk_hex,
    jfx_runner::UndoContext::default(),
    Some(crate::agent::snapshot::BackupScope::TargetedFiles),
    None,
  )
  .await;
  let err_targeted =
    res_targeted.expect_err("TargetedFiles must be refused on malware/security package");
  assert!(
    err_targeted.contains("targeted_files") && err_targeted.contains("skip_malware_safe"),
    "got: {err_targeted}"
  );

  // 3. Explicit SkipMalwareSafe OR omitted scope (`None`, Bypass 3) succeeds
  //    without creating any snapshot or undo handle.
  #[cfg(unix)]
  let ok_none = execute_signed_package_bytes_with_key_and_scope(
    &bytes,
    &content_hash,
    None,
    &vk_hex,
    jfx_runner::UndoContext::default(),
    None,
    None,
  )
  .await
  .expect("omitted scope must auto-select skip_malware_safe for security package");
  #[cfg(windows)]
  let ok_none = execute_signed_package_bytes_with_key_and_scope(
    &bytes,
    &content_hash,
    None,
    &vk_hex,
    jfx_runner::UndoContext::default(),
    None,
    None,
  )
  .await
  .expect("omitted scope must auto-select skip_malware_safe for security package");
  assert_eq!(ok_none.status, crate::ExecutionStatus::Success);
  assert!(
    ok_none.undo_handle.is_none(),
    "skip_malware_safe must never register an undo handle"
  );
}

#[tokio::test]
async fn bug036_bypass3_execute_signed_package_file_omitted_scope_uses_malware_safe_policy() {
  let (bytes, content_hash, vk_hex) = sign_test_elevated_pkg(json!({
    "jfx_version": "1.0",
    "package_id": "com.justfixit.partner.eset.service-repair",
    "version": "1.0.0",
    "metadata": {
      "name": "ESET Service Repair",
      "description": "Restores ESET protection service",
      "category": "security"
    },
    "execution": {
      "steps": [
        { "step": 1, "action": "LOG 'phase1a omitted scope test'", "on_fail": "ABORT" },
        { "step": 2, "action": "IF CHECK_FILE '/nonexistent/justfixit-never-exists'", "on_fail": "CONTINUE" },
        { "step": 3, "action": "STOP_SERVICE 'nonexistent-service-guard'", "on_fail": "ABORT" },
        { "step": 4, "action": "END_IF", "on_fail": "CONTINUE" }
      ]
    },
    "rollback": { "steps": [{ "step": 1, "action": "LOG 'rb'", "on_fail": "CONTINUE" }] }
  }));

  let dir = tempfile::TempDir::new().unwrap();
  let pkg_path = dir.path().join("eset.jfx");
  let result_out = dir.path().join("out.json");
  std::fs::write(&pkg_path, &bytes).unwrap();

  // Phase 1A child with omitted `--backup-scope` passes `None` (NOT FullMachine),
  // so the security package executes under SkipMalwareSafe and registers no undo handle.
  let outcome = execute_signed_package_file_with_key(
    &pkg_path,
    &content_hash,
    &result_out,
    None,
    &vk_hex,
    None,
  )
  .await
  .expect("omitted --backup-scope on security package must auto-derive skip_malware_safe");
  assert_eq!(outcome.status, crate::ExecutionStatus::Success);
  assert!(
    outcome.undo_handle.is_none(),
    "omitted --backup-scope on security package must not snapshot or register undo"
  );

  // Passing explicit `Some(FullMachine)` to Phase 1A child MUST fail closed.
  let result_out_2 = dir.path().join("out2.json");
  let err = execute_signed_package_file_with_key(
    &pkg_path,
    &content_hash,
    &result_out_2,
    None,
    &vk_hex,
    Some(crate::agent::snapshot::BackupScope::FullMachine),
  )
  .await
  .expect_err("explicit FullMachine on ESET security package must fail closed");
  assert!(err.contains("skip_malware_safe"), "got: {err}");
  assert!(!result_out_2.exists());
}

#[tokio::test]
async fn bug055_elevated_runner_enforces_hybrid_v2_policy_and_rejects_downgrade_and_cross_domain() {
  use ed25519_dalek::{Signer, SigningKey};
  use justfixit_jfx::{
    HybridDomain, HybridKeyPairV2, SignatureVerificationPolicy, canonical_package_bytes,
    recompute_content_hash, recompute_content_hash_sha384, sign_hybrid_v2,
  };
  use rand::rngs::OsRng;

  let v1_key = SigningKey::generate(&mut OsRng);
  let v1_pub: String = v1_key
    .verifying_key()
    .to_bytes()
    .iter()
    .map(|b| format!("{b:02x}"))
    .collect();
  let v2_key = HybridKeyPairV2::generate("prod-pqc-2026").unwrap();

  let body = json!({
    "jfx_version": "1.0",
    "package_id": "com.justfixit.test.elevated-hybrid-v2",
    "version": "1.0.0",
    "metadata": {
      "name": "Elevated Hybrid v2 Test",
      "description": "Verifies Hybrid v2 enforcement at privileged elevated_runner boundary",
      "category": "security"
    },
    "execution": {
      "steps": [
        { "step": 1, "action": "LOG 'elevated hybrid v2 ok'", "on_fail": "ABORT" },
        { "step": 2, "action": "IF CHECK_FILE '/nonexistent/justfixit-never-exists'", "on_fail": "CONTINUE" },
        { "step": 3, "action": "STOP_SERVICE 'nonexistent-service-guard'", "on_fail": "ABORT" },
        { "step": 4, "action": "END_IF", "on_fail": "CONTINUE" }
      ]
    },
    "rollback": { "steps": [{ "step": 1, "action": "LOG 'rb'", "on_fail": "CONTINUE" }] }
  });

  let content_hash = recompute_content_hash(&body).unwrap();
  let content_hash_sha384 = recompute_content_hash_sha384(&body).unwrap();
  let canonical = canonical_package_bytes(&body).unwrap();
  let v1_sig: String = v1_key
    .sign(content_hash.as_bytes())
    .to_bytes()
    .iter()
    .map(|b| format!("{b:02x}"))
    .collect();
  let v2_env_jfx = sign_hybrid_v2(HybridDomain::Jfx, &canonical, &v2_key).unwrap();
  let v2_env_cross = sign_hybrid_v2(HybridDomain::Catalog, &canonical, &v2_key).unwrap();

  // 1. Pure Hybrid v2 package (zero v1 signature, empty v1 keys) executes cleanly under HybridV2Required
  let mut pure_v2 = body.clone();
  pure_v2.as_object_mut().unwrap().insert(
    "signatures".into(),
    json!({
      "content_hash": content_hash,
      "content_hash_sha384": content_hash_sha384,
      "v2": v2_env_jfx
    }),
  );
  let pure_v2_bytes = serde_json::to_vec(&pure_v2).unwrap();
  let ok = execute_signed_package_bytes_with_policy(
    &pure_v2_bytes,
    &content_hash,
    None,
    &[],
    std::slice::from_ref(v2_key.public_key()),
    SignatureVerificationPolicy::HybridV2Required,
    jfx_runner::UndoContext::default(),
    None,
    #[cfg(unix)]
    None,
    #[cfg(windows)]
    None,
  )
  .await
  .expect("pure Hybrid v2 package must succeed at elevated_runner boundary under HybridV2Required");
  assert_eq!(ok.status, crate::ExecutionStatus::Success);

  // 2. v1-only package fails closed under HybridV2Required
  let mut v1_only = body.clone();
  v1_only.as_object_mut().unwrap().insert(
    "signatures".into(),
    json!({
      "platform": { "signer": "justfixit.ai", "signature": v1_sig, "certificate": "cert" },
      "content_hash": content_hash,
      "signature_format": "ed25519"
    }),
  );
  let v1_only_bytes = serde_json::to_vec(&v1_only).unwrap();
  let err_v1 = execute_signed_package_bytes_with_policy(
    &v1_only_bytes,
    &content_hash,
    None,
    std::slice::from_ref(&v1_pub),
    std::slice::from_ref(v2_key.public_key()),
    SignatureVerificationPolicy::HybridV2Required,
    jfx_runner::UndoContext::default(),
    None,
    #[cfg(unix)]
    None,
    #[cfg(windows)]
    None,
  )
  .await
  .expect_err("v1-only package must fail closed under HybridV2Required");
  assert!(
    err_v1.contains("signature verification failed"),
    "got: {err_v1}"
  );

  // 3. Stripped-v2 downgrade fails closed under both HybridV2Required and DualTransition
  let mut stripped_v2 = body.clone();
  stripped_v2.as_object_mut().unwrap().insert(
    "signatures".into(),
    json!({
      "platform": { "signer": "justfixit.ai", "signature": v1_sig, "certificate": "cert" },
      "content_hash": content_hash,
      "content_hash_sha384": content_hash_sha384,
      "signature_format": "ed25519"
    }),
  );
  let stripped_bytes = serde_json::to_vec(&stripped_v2).unwrap();
  for policy in [
    SignatureVerificationPolicy::HybridV2Required,
    SignatureVerificationPolicy::DualTransition {
      require_v2_when_present: true,
    },
  ] {
    let err = execute_signed_package_bytes_with_policy(
      &stripped_bytes,
      &content_hash,
      None,
      std::slice::from_ref(&v1_pub),
      std::slice::from_ref(v2_key.public_key()),
      policy,
      jfx_runner::UndoContext::default(),
      None,
      #[cfg(unix)]
      None,
      #[cfg(windows)]
      None,
    )
    .await
    .expect_err("stripped-v2 downgrade must fail closed");
    assert!(err.contains("signature verification failed"), "got: {err}");
  }

  // 4. Cross-domain HybridDomain::Catalog signature fails closed under both policies
  let mut cross_domain = body;
  cross_domain.as_object_mut().unwrap().insert(
    "signatures".into(),
    json!({
      "platform": { "signer": "justfixit.ai", "signature": v1_sig, "certificate": "cert" },
      "content_hash": content_hash,
      "content_hash_sha384": content_hash_sha384,
      "signature_format": "ed25519",
      "v2": v2_env_cross
    }),
  );
  let cross_bytes = serde_json::to_vec(&cross_domain).unwrap();
  for policy in [
    SignatureVerificationPolicy::HybridV2Required,
    SignatureVerificationPolicy::DualTransition {
      require_v2_when_present: true,
    },
  ] {
    let err = execute_signed_package_bytes_with_policy(
      &cross_bytes,
      &content_hash,
      None,
      std::slice::from_ref(&v1_pub),
      std::slice::from_ref(v2_key.public_key()),
      policy,
      jfx_runner::UndoContext::default(),
      None,
      #[cfg(unix)]
      None,
      #[cfg(windows)]
      None,
    )
    .await
    .expect_err("cross-domain signature must fail closed");
    assert!(err.contains("signature verification failed"), "got: {err}");
  }
}
