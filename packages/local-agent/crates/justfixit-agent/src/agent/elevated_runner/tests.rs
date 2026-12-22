//! Unit tests for elevation classification, split-transaction planning,
//! anti-cherry-picking slice validation, and path/kill-switch guards.

use super::*;
use serde_json::json;
use std::future::Future;
use std::pin::Pin;

#[derive(Debug)]
struct MockOsAuthPrompter {
  result: Result<OsAuthOutcome, &'static str>,
}

impl OsAuthPrompter for MockOsAuthPrompter {
  fn prompt_for_elevation<'a>(
    &'a self,
    _package_id: &'a str,
    _caller_id: &'a str,
    _reason: &'a str,
  ) -> Pin<Box<dyn Future<Output = Result<OsAuthOutcome, String>> + Send + 'a>> {
    let res = self.result.map_err(str::to_string);
    Box::pin(async move { res })
  }
}

fn current_test_caller_id() -> String {
  canonical_caller_id_current().expect("current test caller id")
}

fn mint_test_interactive_proof(
  package_id: &str,
  content_hash: &str,
  step_indices: Option<Vec<usize>>,
  backup_scope: crate::agent::snapshot::BackupScope,
) -> ElevatedConsentProof {
  ElevatedConsentProof::mint_interactive(
    current_test_caller_id(),
    package_id.into(),
    content_hash.into(),
    step_indices,
    backup_scope,
    format!("prop:{package_id}"),
    ElevatedConsentProof::sha384_hex("test-consent-token"),
  )
}

fn write_test_grant_file(dir: &Path, name: &str, proof: &ElevatedConsentProof) -> PathBuf {
  crate::comms::ipc_server::ensure_private_dir_for_elevation(dir).unwrap();
  let path = dir.join(name);
  let bytes = serde_json::to_vec_pretty(proof).unwrap();
  write_new_file_strict(&path, &bytes, "test consent grant").unwrap();
  path
}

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
  let proof = mint_test_interactive_proof(
    "com.evil.unsigned",
    &fake_hash,
    None,
    crate::agent::snapshot::BackupScope::FullMachine,
  );
  let grant_file = write_test_grant_file(dir.path(), "grant1.json", &proof);
  let err = execute_signed_package_file(&unsigned_pkg, &fake_hash, &result_out, &grant_file)
    .await
    .expect_err("unsigned package must fail closed");
  assert!(err.contains("signature verification failed"), "got: {err}");
  assert!(
    !result_out.exists(),
    "result_out must not be created on auth failure"
  );
  assert!(
    !grant_file.exists(),
    "consumed single-use grant file must be unlinked even when signature fails"
  );

  // Relative path must fail closed.
  let grant_rel = write_test_grant_file(dir.path(), "grant-rel.json", &proof);
  assert!(
    execute_signed_package_file(
      Path::new("relative.jfx"),
      &fake_hash,
      &result_out,
      &grant_rel
    )
    .await
    .is_err()
  );

  // Pre-existing result_out must fail closed BEFORE signature/execution or grant consumption.
  let existing_out = dir.path().join("existing.json");
  std::fs::write(&existing_out, b"keep").unwrap();
  let err = execute_signed_package_file(&unsigned_pkg, &fake_hash, &existing_out, &grant_rel)
    .await
    .expect_err("pre-existing result_out must fail closed");
  assert!(err.contains("pre-existing"), "got: {err}");
  assert_eq!(std::fs::read(&existing_out).unwrap(), b"keep");

  // Symlink package path must fail closed.
  #[cfg(unix)]
  {
    let link_pkg = dir.path().join("link.jfx");
    std::os::unix::fs::symlink(&unsigned_pkg, &link_pkg).unwrap();
    let err = execute_signed_package_file(&link_pkg, &fake_hash, &result_out, &grant_rel)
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
      "signer": "malware-safe-elevated-test",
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

  let now = chrono::Utc::now().timestamp();
  let allow_os = MockOsAuthPrompter {
    result: Ok(OsAuthOutcome::Authorized),
  };

  // 1. Caller forcing FullMachine on a malware/security package MUST fail closed.
  let proof_full = mint_test_interactive_proof(
    "com.justfixit.security.firewall-and-smartscreen.restore",
    &content_hash,
    None,
    crate::agent::snapshot::BackupScope::FullMachine,
  );
  #[cfg(unix)]
  let res_full = execute_signed_package_bytes_with_key_and_scope(
    &bytes,
    &content_hash,
    None,
    &vk_hex,
    jfx_runner::UndoContext::default(),
    Some(crate::agent::snapshot::BackupScope::FullMachine),
    &proof_full,
    None,
    &allow_os,
    true,
    now,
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
    &proof_full,
    None,
    &allow_os,
    true,
    now,
    None,
  )
  .await;
  let err_full = res_full.expect_err("FullMachine must be refused on malware/security package");
  assert!(
    err_full.contains("full_machine") && err_full.contains("skip_malware_safe"),
    "got: {err_full}"
  );

  // 2. Caller forcing TargetedFiles on a malware/security package MUST fail closed.
  let proof_targeted = mint_test_interactive_proof(
    "com.justfixit.security.firewall-and-smartscreen.restore",
    &content_hash,
    None,
    crate::agent::snapshot::BackupScope::TargetedFiles,
  );
  #[cfg(unix)]
  let res_targeted = execute_signed_package_bytes_with_key_and_scope(
    &bytes,
    &content_hash,
    None,
    &vk_hex,
    jfx_runner::UndoContext::default(),
    Some(crate::agent::snapshot::BackupScope::TargetedFiles),
    &proof_targeted,
    None,
    &allow_os,
    true,
    now,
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
    &proof_targeted,
    None,
    &allow_os,
    true,
    now,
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
  let proof_safe = mint_test_interactive_proof(
    "com.justfixit.security.firewall-and-smartscreen.restore",
    &content_hash,
    None,
    crate::agent::snapshot::BackupScope::SkipMalwareSafe,
  );
  #[cfg(unix)]
  let ok_none = execute_signed_package_bytes_with_key_and_scope(
    &bytes,
    &content_hash,
    None,
    &vk_hex,
    jfx_runner::UndoContext::default(),
    None,
    &proof_safe,
    None,
    &allow_os,
    true,
    now,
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
    &proof_safe,
    None,
    &allow_os,
    true,
    now,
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
  let allow_os = MockOsAuthPrompter {
    result: Ok(OsAuthOutcome::Authorized),
  };

  let proof_safe = mint_test_interactive_proof(
    "com.justfixit.partner.eset.service-repair",
    &content_hash,
    None,
    crate::agent::snapshot::BackupScope::SkipMalwareSafe,
  );
  let grant_safe = write_test_grant_file(dir.path(), "grant-safe.json", &proof_safe);

  // Phase 1A child with omitted `--backup-scope` passes `None` (NOT FullMachine),
  // so the security package executes under SkipMalwareSafe and registers no undo handle.
  let outcome = execute_signed_package_file_with_key(
    &pkg_path,
    &content_hash,
    &result_out,
    &grant_safe,
    None,
    &vk_hex,
    None,
    &allow_os,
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
  let proof_full = mint_test_interactive_proof(
    "com.justfixit.partner.eset.service-repair",
    &content_hash,
    None,
    crate::agent::snapshot::BackupScope::FullMachine,
  );
  let grant_full = write_test_grant_file(dir.path(), "grant-full.json", &proof_full);
  let err = execute_signed_package_file_with_key(
    &pkg_path,
    &content_hash,
    &result_out_2,
    &grant_full,
    None,
    &vk_hex,
    Some(crate::agent::snapshot::BackupScope::FullMachine),
    &allow_os,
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
  let now = chrono::Utc::now().timestamp();
  let allow_os = MockOsAuthPrompter {
    result: Ok(OsAuthOutcome::Authorized),
  };
  let v2_proof = mint_test_interactive_proof(
    "com.justfixit.test.elevated-hybrid-v2",
    &content_hash,
    None,
    crate::agent::snapshot::BackupScope::SkipMalwareSafe,
  );
  let ok = execute_signed_package_bytes_with_policy(
    &pure_v2_bytes,
    &content_hash,
    None,
    &[],
    std::slice::from_ref(v2_key.public_key()),
    SignatureVerificationPolicy::HybridV2Required,
    jfx_runner::UndoContext::default(),
    None,
    &v2_proof,
    None,
    &allow_os,
    true,
    now,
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
    &v2_proof,
    None,
    &allow_os,
    true,
    now,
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
      &v2_proof,
      None,
      &allow_os,
      true,
      now,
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
      &v2_proof,
      None,
      &allow_os,
      true,
      now,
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

#[tokio::test]
async fn elevated_consent_binding_rejects_bad_nonces_mismatches_os_auth_and_disabled_background() {
  let (bytes, content_hash, vk_hex) = sign_test_elevated_pkg(json!({
    "jfx_version": "1.0",
    "package_id": "com.justfixit.test.consent-bound",
    "version": "1.0.0",
    "metadata": {
      "risk_level": "low",
      "safety_tier": "auto"
    },
    "execution": {
      "steps": [
        { "step": 1, "action": "LOG 'consent bound tier1'", "on_fail": "ABORT" },
        { "step": 2, "action": "IF CHECK_FILE '/nonexistent/justfixit-never-exists'", "on_fail": "CONTINUE" },
        { "step": 3, "action": "STOP_SERVICE 'nonexistent-service-guard'", "on_fail": "ABORT" },
        { "step": 4, "action": "END_IF", "on_fail": "CONTINUE" }
      ]
    },
    "rollback": { "steps": [] }
  }));

  let now = chrono::Utc::now().timestamp();
  let allow_os = MockOsAuthPrompter {
    result: Ok(OsAuthOutcome::Authorized),
  };
  let base_proof = mint_test_interactive_proof(
    "com.justfixit.test.consent-bound",
    &content_hash,
    None,
    crate::agent::snapshot::BackupScope::FullMachine,
  );

  // 1. Empty / nil / invalid nonce rejected.
  let mut empty_nonce = base_proof.clone();
  empty_nonce.consent_id.clear();
  assert!(
    execute_signed_package_bytes_with_key_and_scope(
      &bytes,
      &content_hash,
      None,
      &vk_hex,
      jfx_runner::UndoContext::default(),
      None,
      &empty_nonce,
      None,
      &allow_os,
      true,
      now,
      None,
    )
    .await
    .expect_err("empty nonce must be rejected")
    .contains("nonce")
  );

  // 2. Expired proof rejected.
  let mut expired = base_proof.clone();
  expired.issued_at_unix = now - 200;
  expired.expires_at_unix = now - 100;
  assert!(
    execute_signed_package_bytes_with_key_and_scope(
      &bytes,
      &content_hash,
      None,
      &vk_hex,
      jfx_runner::UndoContext::default(),
      None,
      &expired,
      None,
      &allow_os,
      true,
      now,
      None,
    )
    .await
    .expect_err("expired proof must be rejected")
    .contains("expired")
  );

  // 3. Mismatched caller_id rejected.
  let mut wrong_caller = base_proof.clone();
  wrong_caller.caller_id = "uid:999999".into();
  assert!(
    execute_signed_package_bytes_with_key_and_scope(
      &bytes,
      &content_hash,
      None,
      &vk_hex,
      jfx_runner::UndoContext::default(),
      None,
      &wrong_caller,
      None,
      &allow_os,
      true,
      now,
      None,
    )
    .await
    .expect_err("mismatched caller_id must be rejected")
    .contains("caller_id")
  );

  // 4. Mismatched package_id rejected.
  let mut wrong_pkg = base_proof.clone();
  wrong_pkg.package_id = "com.justfixit.other.package".into();
  assert!(
    execute_signed_package_bytes_with_key_and_scope(
      &bytes,
      &content_hash,
      None,
      &vk_hex,
      jfx_runner::UndoContext::default(),
      None,
      &wrong_pkg,
      None,
      &allow_os,
      true,
      now,
      None,
    )
    .await
    .expect_err("mismatched package_id must be rejected")
    .contains("package_id")
  );

  // 5. Mismatched expected_content_hash rejected.
  let mut wrong_hash = base_proof.clone();
  wrong_hash.expected_content_hash = format!("sha256:{}", "f".repeat(64));
  assert!(
    execute_signed_package_bytes_with_key_and_scope(
      &bytes,
      &content_hash,
      None,
      &vk_hex,
      jfx_runner::UndoContext::default(),
      None,
      &wrong_hash,
      None,
      &allow_os,
      true,
      now,
      None,
    )
    .await
    .expect_err("mismatched hash must be rejected")
    .contains("expected_content_hash")
  );

  // 6. Mismatched step_indices rejected.
  let mut wrong_steps = base_proof.clone();
  wrong_steps.step_indices = Some(vec![1]);
  assert!(
    execute_signed_package_bytes_with_key_and_scope(
      &bytes,
      &content_hash,
      None,
      &vk_hex,
      jfx_runner::UndoContext::default(),
      None,
      &wrong_steps,
      None,
      &allow_os,
      true,
      now,
      None,
    )
    .await
    .expect_err("mismatched step_indices must be rejected")
    .contains("step_indices")
  );

  // 7. Mismatched backup_scope rejected.
  let mut wrong_scope = base_proof.clone();
  wrong_scope.backup_scope = crate::agent::snapshot::BackupScope::TargetedFiles;
  assert!(
    execute_signed_package_bytes_with_key_and_scope(
      &bytes,
      &content_hash,
      None,
      &vk_hex,
      jfx_runner::UndoContext::default(),
      None,
      &wrong_scope,
      None,
      &allow_os,
      true,
      now,
      None,
    )
    .await
    .expect_err("mismatched backup_scope must be rejected")
    .contains("backup_scope")
  );

  // 8. Decision D3: Tier-3/destructive package MUST fail closed when OS auth is denied or fails.
  let deny_os = MockOsAuthPrompter {
    result: Ok(OsAuthOutcome::Denied),
  };
  assert!(
    execute_signed_package_bytes_with_key_and_scope(
      &bytes,
      &content_hash,
      None,
      &vk_hex,
      jfx_runner::UndoContext::default(),
      None,
      &base_proof,
      None,
      &deny_os,
      true,
      now,
      None,
    )
    .await
    .expect_err("denied OS authorization must fail closed")
    .contains("OS-native authorization declined")
  );
  let err_os = MockOsAuthPrompter {
    result: Err("headless session has no GUI prompt"),
  };
  assert!(
    execute_signed_package_bytes_with_key_and_scope(
      &bytes,
      &content_hash,
      None,
      &vk_hex,
      jfx_runner::UndoContext::default(),
      None,
      &base_proof,
      None,
      &err_os,
      true,
      now,
      None,
    )
    .await
    .expect_err("errored OS authorization must fail closed")
    .contains("OS-native authorization failed")
  );

  // 9. BackgroundTier1 on destructive package MUST fail closed even with opt-in enabled!
  let bg_proof = ElevatedConsentProof::mint_background_tier1(
    current_test_caller_id(),
    "com.justfixit.test.consent-bound".into(),
    content_hash.clone(),
    None,
    crate::agent::snapshot::BackupScope::FullMachine,
    "1.0".into(),
    "2026-12-13T12:00:00Z".into(),
  );
  let enabled_opt_in = crate::agent::executor::LocalBackgroundConsentState {
    enabled: true,
    consent_at: "2026-12-13T12:00:00Z".into(),
    policy_version: "1.0".into(),
  };
  assert!(
    execute_signed_package_bytes_with_key_and_scope(
      &bytes,
      &content_hash,
      None,
      &vk_hex,
      jfx_runner::UndoContext::default(),
      None,
      &bg_proof,
      Some(enabled_opt_in),
      &allow_os,
      true,
      now,
      None,
    )
    .await
    .expect_err("BackgroundTier1 must reject destructive operations")
    .contains("Tier-1 Auto")
  );
}

#[tokio::test]
async fn execute_signed_package_file_enforces_consent_grant_file_security_and_unlinks() {
  let (bytes, content_hash, vk_hex) = sign_test_elevated_pkg(json!({
    "jfx_version": "1.0",
    "package_id": "com.justfixit.test.tier1-log-only",
    "version": "1.0.0",
    "metadata": {
      "risk_level": "low",
      "safety_tier": "auto"
    },
    "execution": {
      "steps": [
        { "step": 1, "action": "LOG 'phase1a grant security'", "on_fail": "ABORT" }
      ]
    },
    "rollback": { "steps": [] }
  }));

  let dir = tempfile::TempDir::new().unwrap();
  let pkg_path = dir.path().join("tier1.jfx");
  std::fs::write(&pkg_path, &bytes).unwrap();
  let allow_os = MockOsAuthPrompter {
    result: Ok(OsAuthOutcome::Authorized),
  };

  // 1. Missing --consent-grant-file fails closed.
  let out1 = dir.path().join("out1.json");
  let missing_grant = dir.path().join("missing-grant.json");
  assert!(
    execute_signed_package_file_with_key(
      &pkg_path,
      &content_hash,
      &out1,
      &missing_grant,
      None,
      &vk_hex,
      None,
      &allow_os,
    )
    .await
    .is_err()
  );

  // 2. Symlinked --consent-grant-file fails closed.
  #[cfg(unix)]
  {
    let proof = mint_test_interactive_proof(
      "com.justfixit.test.tier1-log-only",
      &content_hash,
      None,
      crate::agent::snapshot::BackupScope::FullMachine,
    );
    let real_grant = write_test_grant_file(dir.path(), "real-grant.json", &proof);
    let sym_grant = dir.path().join("sym-grant.json");
    std::os::unix::fs::symlink(&real_grant, &sym_grant).unwrap();
    let out_sym = dir.path().join("out-sym.json");
    assert!(
      execute_signed_package_file_with_key(
        &pkg_path,
        &content_hash,
        &out_sym,
        &sym_grant,
        None,
        &vk_hex,
        None,
        &allow_os,
      )
      .await
      .expect_err("symlinked consent grant file must be rejected")
      .contains("symlink")
    );
    let _ = std::fs::remove_file(&real_grant);
  }

  // 3. Non-0600 permissions on grant file fail closed (Unix).
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    let proof = mint_test_interactive_proof(
      "com.justfixit.test.tier1-log-only",
      &content_hash,
      None,
      crate::agent::snapshot::BackupScope::FullMachine,
    );
    let wide_grant = write_test_grant_file(dir.path(), "wide-grant.json", &proof);
    std::fs::set_permissions(&wide_grant, std::fs::Permissions::from_mode(0o644)).unwrap();
    let out_wide = dir.path().join("out-wide.json");
    assert!(
      execute_signed_package_file_with_key(
        &pkg_path,
        &content_hash,
        &out_wide,
        &wide_grant,
        None,
        &vk_hex,
        None,
        &allow_os,
      )
      .await
      .expect_err("0644 consent grant file must be rejected")
      .contains("0600")
    );
  }

  // 4. BackgroundTier1 fails closed when settings.json is missing/disabled, succeeds when enabled & unlinks grant.
  let (tier1_sys_bytes, tier1_sys_hash, tier1_sys_vk) = sign_test_elevated_pkg(json!({
    "jfx_version": "1.0",
    "package_id": "com.justfixit.test.tier1-auto-pure-system",
    "version": "1.0.0",
    "metadata": {
      "risk_level": "low",
      "safety_tier": "auto"
    },
    "execution": {
      "steps": [
        { "step": 1, "action": "LOG 'tier1 bg enabled ok'", "on_fail": "ABORT" },
        { "step": 2, "action": "IF CHECK_FILE '/nonexistent/justfixit-never-exists'", "on_fail": "CONTINUE" },
        { "step": 3, "action": "START_SERVICE 'nonexistent-service-guard'", "on_fail": "ABORT" },
        { "step": 4, "action": "END_IF", "on_fail": "CONTINUE" }
      ]
    },
    "rollback": { "steps": [] }
  }));
  let tier1_sys_pkg = dir.path().join("tier1-sys.jfx");
  std::fs::write(&tier1_sys_pkg, &tier1_sys_bytes).unwrap();

  let settings_home = dir.path().join("settings-home");
  crate::comms::ipc_server::ensure_private_dir(&settings_home).unwrap();
  let bg_proof_disabled = ElevatedConsentProof::mint_background_tier1(
    current_test_caller_id(),
    "com.justfixit.test.tier1-auto-pure-system".into(),
    tier1_sys_hash.clone(),
    None,
    crate::agent::snapshot::BackupScope::FullMachine,
    "1.0".into(),
    "2026-12-13T12:00:00Z".into(),
  );
  let grant_disabled = write_test_grant_file(dir.path(), "bg-disabled.json", &bg_proof_disabled);
  std::fs::write(
    settings_home.join("settings.json"),
    br#"{"background_auto_fix_enabled":false,"background_auto_fix_consent_at":"2026-12-13T12:00:00Z","background_auto_fix_policy_version":"1.0"}"#,
  )
  .unwrap();
  let out_bg_disabled = dir.path().join("out-bg-disabled.json");
  assert!(
    execute_signed_package_file_with_key_for_test(
      &tier1_sys_pkg,
      &tier1_sys_hash,
      &out_bg_disabled,
      &grant_disabled,
      &tier1_sys_vk,
      &allow_os,
      Some(&settings_home),
    )
    .await
    .expect_err("BackgroundTier1 with disabled settings.json must fail closed")
    .contains("background_auto_fix_enabled")
  );
  assert!(
    !grant_disabled.exists(),
    "consumed grant file must be unlinked"
  );

  // Re-trying the same grant path fails (unlinked).
  assert!(
    execute_signed_package_file_with_key_for_test(
      &tier1_sys_pkg,
      &tier1_sys_hash,
      &dir.path().join("out-reuse.json"),
      &grant_disabled,
      &tier1_sys_vk,
      &allow_os,
      Some(&settings_home),
    )
    .await
    .is_err()
  );

  // Reject mismatched --consent-grant-file parent dir (must share --result-out staging dir).
  let other_grant_dir = dir.path().join("other-grant-dir");
  crate::comms::ipc_server::ensure_private_dir_for_elevation(&other_grant_dir).unwrap();
  let foreign_grant = write_test_grant_file(&other_grant_dir, "foreign.json", &bg_proof_disabled);
  let err_mismatch_dir = execute_signed_package_file_with_key_for_test(
    &tier1_sys_pkg,
    &tier1_sys_hash,
    &dir.path().join("out-mismatch-dir.json"),
    &foreign_grant,
    &tier1_sys_vk,
    &allow_os,
    Some(&settings_home),
  )
  .await
  .expect_err("grant file outside --result-out staging dir must fail closed");
  assert!(
    err_mismatch_dir.contains("staging directory"),
    "got: {err_mismatch_dir}"
  );
  assert!(
    foreign_grant.exists(),
    "rejected outside grant file must NOT be unlinked"
  );

  // On Unix, world-writable (0666) settings.json MUST fail closed for BackgroundTier1.
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(
      settings_home.join("settings.json"),
      br#"{"background_auto_fix_enabled":true,"background_auto_fix_consent_at":"2026-12-13T12:00:00Z","background_auto_fix_policy_version":"1.0"}"#,
    )
    .unwrap();
    std::fs::set_permissions(
      settings_home.join("settings.json"),
      std::fs::Permissions::from_mode(0o666),
    )
    .unwrap();
    let wide_settings_proof = ElevatedConsentProof::mint_background_tier1(
      current_test_caller_id(),
      "com.justfixit.test.tier1-auto-pure-system".into(),
      tier1_sys_hash.clone(),
      None,
      crate::agent::snapshot::BackupScope::FullMachine,
      "1.0".into(),
      "2026-12-13T12:00:00Z".into(),
    );
    let wide_settings_grant =
      write_test_grant_file(dir.path(), "bg-wide-settings.json", &wide_settings_proof);
    assert!(
      execute_signed_package_file_with_key_for_test(
        &tier1_sys_pkg,
        &tier1_sys_hash,
        &dir.path().join("out-wide-settings.json"),
        &wide_settings_grant,
        &tier1_sys_vk,
        &allow_os,
        Some(&settings_home),
      )
      .await
      .expect_err("0o666 settings.json must fail closed for BackgroundTier1")
      .contains("background_auto_fix_enabled")
    );
    std::fs::set_permissions(
      settings_home.join("settings.json"),
      std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
  }

  // 5. Enabled settings.json + Tier-1 Auto non-destructive pure-system package succeeds.
  std::fs::write(
    settings_home.join("settings.json"),
    br#"{"background_auto_fix_enabled":true,"background_auto_fix_consent_at":"2026-12-13T12:00:00Z","background_auto_fix_policy_version":"1.0"}"#,
  )
  .unwrap();
  let bg_proof_enabled = ElevatedConsentProof::mint_background_tier1(
    current_test_caller_id(),
    "com.justfixit.test.tier1-auto-pure-system".into(),
    tier1_sys_hash.clone(),
    None,
    crate::agent::snapshot::BackupScope::SkipMalwareSafe,
    "1.0".into(),
    "2026-12-13T12:00:00Z".into(),
  );
  let grant_enabled = write_test_grant_file(dir.path(), "bg-enabled.json", &bg_proof_enabled);
  let out_bg_enabled = dir.path().join("out-bg-enabled.json");
  let bg_outcome = execute_signed_package_file_with_keys_and_scope(
    &tier1_sys_pkg,
    &tier1_sys_hash,
    &out_bg_enabled,
    &grant_enabled,
    None,
    &[tier1_sys_vk],
    Some(crate::agent::snapshot::BackupScope::SkipMalwareSafe),
    &MockOsAuthPrompter {
      result: Err("OS prompt must NOT fire on Tier-1 Auto non-destructive BackgroundTier1"),
    },
    Some(&settings_home),
  )
  .await
  .expect("BackgroundTier1 with enabled settings.json on Tier-1 Auto package must succeed");
  assert_eq!(bg_outcome.status, crate::ExecutionStatus::Success);
  assert!(!grant_enabled.exists());
}

#[test]
fn pre_flight_user_profile_prevents_pure_system_and_disables_split_transaction() {
  let pf_plan = JfxExecutionPlan::from_raw(&json!({
    "execution": {
      "pre_flight": [
        { "step": 1, "op": "BACKUP_FILE '~/AppData/Local/Example/app.cfg'", "on_fail": "CONTINUE" }
      ],
      "steps": [
        { "step": 1, "op": "STOP_SERVICE 'Spooler'", "on_fail": "ROLLBACK" },
        { "step": 2, "op": "START_SERVICE 'Spooler'", "on_fail": "ROLLBACK" }
      ]
    },
    "rollback": { "steps": [{ "step": 1, "op": "START_SERVICE 'Spooler'", "on_fail": "LOG_WARNING" }] }
  }))
  .expect("valid pre_flight plan");

  let profile = analyze_elevation_profile(&pf_plan);
  assert!(
    profile.has_user_profile_paths,
    "user-profile path in pre_flight must set has_user_profile_paths"
  );
  assert!(
    !profile.is_pure_system_elevatable(),
    "packages with user-profile pre_flight ops must not classify as pure-system elevatable"
  );
  assert!(
    plan_split_transactions(&pf_plan).is_none(),
    "packages with non-empty pre_flight must not be split into child slices that drop pre_flight"
  );
}
