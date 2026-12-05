//! Tier 2: Live non-destructive OS execution & rollback verification suite.
//!
//! Gated by `JFX_LIVE_OS_TEST=1` (paired with `JUSTFIXIT_DISABLE_SYSTEM_SNAPSHOT=1`
//! so host VSS/APFS snapshots are never created or leaked). Runs real,
//! non-dry-run Wire JFX 1.0 packages against the host OS (Windows, macOS, and
//! Linux) using isolated temporary directories under `$HOME` and isolated
//! `HKCU` test keys, verifying real OS-level mutations alongside automatic and
//! persisted manual Undo. Wired into 3-OS GitHub Actions PR CI.

#![allow(clippy::unwrap_used, clippy::print_stderr, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use justfixit_agent::ExecutionStatus;
use justfixit_agent::agent::executor::{ExecutionGates, ExecutorError};
use justfixit_agent::agent::jfx_runner::execute_wire_package_gated;
use justfixit_agent::fix::file_undo;
use justfixit_jfx::LoadedPackage;
use serde_json::json;
use sha2::{Digest, Sha256};

fn live_os_enabled() -> bool {
  let enabled = std::env::var("JFX_LIVE_OS_TEST")
    .ok()
    .as_deref()
    .map(str::trim)
    == Some("1");
  if enabled {
    assert!(
      file_undo::system_snapshots_disabled(),
      "Tier 2 live OS tests require JUSTFIXIT_DISABLE_SYSTEM_SNAPSHOT=1 so real host VSS/APFS snapshots are never created or leaked"
    );
  }
  enabled
}

fn loaded_pkg(id: &str, raw: serde_json::Value) -> LoadedPackage {
  LoadedPackage {
    package_id: id.into(),
    version: "1.0.0".into(),
    jfx_version: "1.0".into(),
    raw,
  }
}

/// Deterministic SHA-256 tree snapshot of all regular files & directories under
/// `root`, ignoring `.justfixit-backups` retained history if present.
fn snapshot_tree_hashes(root: &Path) -> BTreeMap<String, Option<String>> {
  let mut out = BTreeMap::new();
  let mut stack = vec![root.to_path_buf()];
  while let Some(dir) = stack.pop() {
    let Ok(entries) = std::fs::read_dir(&dir) else {
      continue;
    };
    for entry in entries.flatten() {
      let path = entry.path();
      let rel = path
        .strip_prefix(root)
        .unwrap()
        .to_string_lossy()
        .replace('\\', "/");
      if rel == ".justfixit-backups" {
        continue;
      }
      let Ok(meta) = std::fs::symlink_metadata(&path) else {
        continue;
      };
      if meta.file_type().is_symlink() {
        out.insert(format!("{rel}@symlink"), None);
      } else if meta.is_dir() {
        out.insert(format!("{rel}/"), None);
        stack.push(path);
      } else {
        let bytes = std::fs::read(&path).unwrap_or_default();
        let digest = format!("{:x}", Sha256::digest(&bytes));
        out.insert(rel, Some(digest));
      }
    }
  }
  out
}

/// Cleanup guard that removes BOTH the undo record JSON and the retained
/// `<home>/.justfixit-backups/<session>` files created during a test run so
/// persistent hosts stay spotless on pass or panic.
struct UndoCleanupGuard {
  base_dir: PathBuf,
  handle: Option<String>,
  session_json_path: Option<PathBuf>,
  session_dir_path: Option<PathBuf>,
}

impl UndoCleanupGuard {
  fn from_handle(base_dir: PathBuf, handle: Option<String>) -> Self {
    let mut session_json_path = None;
    let mut session_dir_path = None;
    if let Some(ref h) = handle
      && let Some(rec) = file_undo::lookup(&base_dir, h)
      && !rec.session_path.is_empty()
    {
      let json_p = PathBuf::from(&rec.session_path);
      if let Some(stem) = rec.session_path.strip_suffix(".session.json") {
        session_dir_path = Some(PathBuf::from(stem));
      }
      session_json_path = Some(json_p);
    }
    Self {
      base_dir,
      handle,
      session_json_path,
      session_dir_path,
    }
  }
}

impl Drop for UndoCleanupGuard {
  fn drop(&mut self) {
    if let Some(ref handle) = self.handle {
      let digest = format!("{:x}", Sha256::digest(handle.as_bytes()));
      let path = self
        .base_dir
        .join("undo")
        .join(format!("{}.json", &digest[..32]));
      let _ = std::fs::remove_file(path);
    }
    if let Some(ref json_p) = self.session_json_path {
      let _ = std::fs::remove_file(json_p);
    }
    if let Some(ref dir_p) = self.session_dir_path {
      let _ = std::fs::remove_dir_all(dir_p);
    }
  }
}

/// Cleanup guard for rolled-back runs (where no `UndoRecord` is registered, so
/// `session_path` isn't returned): removes ONLY backup sessions under
/// `<home>/.justfixit-backups/` that backed up our test's unique tempdir name.
struct BackupSessionByMarkerGuard {
  backups_root: PathBuf,
  marker_dir_name: String,
}

impl Drop for BackupSessionByMarkerGuard {
  fn drop(&mut self) {
    let Ok(entries) = std::fs::read_dir(&self.backups_root) else {
      return;
    };
    for entry in entries.flatten() {
      let p = entry.path();
      if p.is_dir() && p.join(&self.marker_dir_name).exists() {
        let _ = std::fs::remove_dir_all(&p);
        let sibling_json = PathBuf::from(format!("{}.session.json", p.display()));
        let _ = std::fs::remove_file(sibling_json);
      }
    }
  }
}

#[tokio::test]
async fn live_file_config_permissions_symlink_guard_and_manual_undo() {
  if !live_os_enabled() {
    eprintln!("skipping Tier 2 live OS test (set JFX_LIVE_OS_TEST=1 to run)");
    return;
  }

  let home = dirs::home_dir().expect("home directory must exist");
  let base_dir = home.join(".justfixit");
  let tmp = tempfile::Builder::new()
    .prefix(".jfx-live-os-file-")
    .tempdir_in(&home)
    .expect("create isolated tempdir inside home");

  let cfg_path = tmp.path().join("app.conf");
  let bak_path = tmp.path().join("app.conf.bak");
  let stale_path = tmp.path().join("stale.tmp");
  let nested_dir = tmp.path().join("nested");
  std::fs::create_dir_all(&nested_dir).unwrap();
  std::fs::write(&cfg_path, "timeout=5\nmode=broken\n").unwrap();
  std::fs::write(&stale_path, "temporary junk to remove\n").unwrap();
  std::fs::write(nested_dir.join("keep.txt"), "do not touch\n").unwrap();

  let before_tree = snapshot_tree_hashes(tmp.path());

  // Build real Wire JFX 1.0 package mutating files + verifying live state.
  #[cfg(unix)]
  let steps = json!([
    { "step": 1, "op": format!("BACKUP_FILE '{}' '{}'", cfg_path.display(), bak_path.display()) },
    { "step": 2, "op": format!("MODIFY_CONFIG '{}' 'mode' 'fixed'", cfg_path.display()) },
    { "step": 3, "op": format!("DELETE_FILE '{}'", stale_path.display()) },
    { "step": 4, "op": format!("SET_PERMISSIONS '{}' '0600'", cfg_path.display()) },
    { "step": 5, "op": format!("CHECK_PERMISSION '{}' -> $perm", cfg_path.display()) },
    { "step": 6, "op": format!("VERIFY CHECK_FILE exists '{}' == true", bak_path.display()) },
    { "step": 7, "op": format!("VERIFY CHECK_FILE exists '{}' == false", stale_path.display()) }
  ]);
  #[cfg(windows)]
  let steps = json!([
    { "step": 1, "op": format!("BACKUP_FILE '{}' '{}'", cfg_path.display(), bak_path.display()) },
    { "step": 2, "op": format!("MODIFY_CONFIG '{}' 'mode' 'fixed'", cfg_path.display()) },
    { "step": 3, "op": format!("DELETE_FILE '{}'", stale_path.display()) },
    { "step": 4, "op": format!("CHECK_PERMISSION '{}'", cfg_path.display()) },
    { "step": 5, "op": format!("VERIFY CHECK_FILE exists '{}' == true", bak_path.display()) },
    { "step": 6, "op": format!("VERIFY CHECK_FILE exists '{}' == false", stale_path.display()) }
  ]);

  let pkg = loaded_pkg(
    "com.test.live-os.file-cycle",
    json!({
      "jfx_version": "1.0",
      "package_id": "com.test.live-os.file-cycle",
      "version": "1.0.0",
      "metadata": { "name": "Live OS File Cycle", "platform": ["windows", "macos", "linux"] },
      "execution": { "steps": steps },
      "rollback": { "steps": [] },
      "verification": {
        "success_criteria": [format!("CHECK_FILE exists '{}' == true", cfg_path.display())]
      }
    }),
  );

  let outcome = execute_wire_package_gated(&pkg, &ExecutionGates::none(), false)
    .await
    .expect("live Wire JFX file cycle must execute");
  assert_eq!(
    outcome.status,
    ExecutionStatus::Success,
    "live file cycle failed: {:?}",
    outcome.error
  );
  let handle = outcome
    .undo_handle
    .clone()
    .expect("successful file-mutating Wire JFX run must return persisted undo_handle");
  let mut guard = UndoCleanupGuard::from_handle(base_dir.clone(), Some(handle.clone()));

  // Verify live OS mutations occurred on disk (including real Unix chmod 0600).
  let mutated_cfg = std::fs::read_to_string(&cfg_path).unwrap();
  assert!(
    mutated_cfg.contains("mode=fixed"),
    "expected mode=fixed in app.conf, got: {mutated_cfg}"
  );
  assert!(bak_path.is_file(), "backup file must exist after fix");
  assert!(!stale_path.exists(), "stale.tmp must be deleted after fix");
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(
      mode, 0o600,
      "SET_PERMISSIONS 0600 must actually set file mode on disk"
    );
  }

  // Verify BOTH layers of symlink protection:
  // 1) Local symlink pointing to a benign file inside `tmp` passes preflight
  //    and MUST be refused at runtime by O_NOFOLLOW / is_symlink_or_reparse.
  // 2) Escape symlink pointing to a denied OS file MUST be blocked (preflight or runtime).
  let local_link = tmp.path().join("local_link.txt");
  let escape_link = tmp.path().join("escape_link.txt");

  #[cfg(unix)]
  let symlinks_ready = {
    std::os::unix::fs::symlink(&cfg_path, &local_link).expect("create local Unix symlink");
    std::os::unix::fs::symlink("/etc/hosts", &escape_link).expect("create escape Unix symlink");
    true
  };
  #[cfg(windows)]
  let symlinks_ready = match std::os::windows::fs::symlink_file(&cfg_path, &local_link) {
    Ok(()) => {
      std::os::windows::fs::symlink_file(r"C:\Windows\System32\drivers\etc\hosts", &escape_link)
        .expect("create escape Windows symlink");
      true
    }
    Err(e) if e.raw_os_error() == Some(1314) => {
      eprintln!("note: skipping Windows symlink check (ERROR_PRIVILEGE_NOT_HELD)");
      false
    }
    Err(e) => panic!("unexpected error creating Windows symlink: {e}"),
  };

  if symlinks_ready {
    // Layer B (runtime O_NOFOLLOW / reparse refusal on benign target):
    let local_sym_pkg = loaded_pkg(
      "com.test.live-os.local-symlink-guard",
      json!({
        "jfx_version": "1.0",
        "package_id": "com.test.live-os.local-symlink-guard",
        "version": "1.0.0",
        "metadata": { "name": "Local Symlink Guard", "platform": ["windows", "macos", "linux"] },
        "execution": {
          "steps": [
            { "step": 1, "op": format!("READ_FILE_CONTENT '{}'", local_link.display()), "on_fail": "ABORT" }
          ]
        },
        "rollback": { "steps": [] }
      }),
    );
    let local_out = execute_wire_package_gated(&local_sym_pkg, &ExecutionGates::none(), false)
      .await
      .expect("local symlink test must reach runtime O_NOFOLLOW check");
    assert_eq!(
      local_out.status,
      ExecutionStatus::Failed,
      "runtime O_NOFOLLOW/reparse guard must fail local symlink read (got {:?})",
      local_out.status
    );
    let err_lower = local_out
      .error
      .as_deref()
      .unwrap_or("")
      .to_ascii_lowercase();
    assert!(
      err_lower.contains("symlink") || err_lower.contains("reparse"),
      "expected symlink/reparse refusal error, got: {:?}",
      local_out.error
    );

    // Layer A (preflight or runtime refusal on denied-path escape symlink):
    let escape_sym_pkg = loaded_pkg(
      "com.test.live-os.escape-symlink-guard",
      json!({
        "jfx_version": "1.0",
        "package_id": "com.test.live-os.escape-symlink-guard",
        "version": "1.0.0",
        "metadata": { "name": "Escape Symlink Guard", "platform": ["windows", "macos", "linux"] },
        "execution": {
          "steps": [
            { "step": 1, "op": format!("READ_FILE_CONTENT '{}'", escape_link.display()), "on_fail": "ABORT" }
          ]
        },
        "rollback": { "steps": [] }
      }),
    );
    match execute_wire_package_gated(&escape_sym_pkg, &ExecutionGates::none(), false).await {
      Err(ExecutorError::PreflightFailed(_)) => {}
      Ok(out) => {
        assert_eq!(out.status, ExecutionStatus::Failed);
        let msg = out.error.as_deref().unwrap_or("").to_ascii_lowercase();
        assert!(
          msg.contains("symlink") || msg.contains("reparse") || msg.contains("denied"),
          "expected symlink/denied refusal, got: {:?}",
          out.error
        );
      }
      Err(other) => panic!("unexpected escape symlink error: {other:?}"),
    }

    let _ = std::fs::remove_file(&local_link);
    let _ = std::fs::remove_file(&escape_link);
  }

  // Exercise real persisted manual Undo and verify byte-identical SHA-256 restore!
  let undo_report = file_undo::manual_undo(&base_dir, &handle, false, || async {
    Err("system snapshot intentionally bypassed in Tier 2 test".to_string())
  })
  .await
  .expect("manual Undo must restore file backup cleanly");
  guard.handle = None; // Consumed on success (Drop still cleans `.justfixit-backups` session)
  assert!(
    matches!(undo_report.method, file_undo::UndoMethod::FileBackup(_)),
    "expected FileBackup undo method, got {:?}",
    undo_report.method
  );

  let after_undo_tree = snapshot_tree_hashes(tmp.path());
  assert_eq!(
    after_undo_tree, before_tree,
    "directory tree after manual Undo must be SHA-256 byte-identical to pre-fix state"
  );
}

#[tokio::test]
async fn live_forced_mid_fix_verify_failure_executes_rollback_steps_and_restores_files() {
  if !live_os_enabled() {
    eprintln!("skipping Tier 2 live OS test (set JFX_LIVE_OS_TEST=1 to run)");
    return;
  }

  let home = dirs::home_dir().expect("home directory must exist");
  let tmp = tempfile::Builder::new()
    .prefix(".jfx-live-os-rb-")
    .tempdir_in(&home)
    .expect("create isolated tempdir inside home");
  let _backup_guard = BackupSessionByMarkerGuard {
    backups_root: home.join(".justfixit-backups"),
    marker_dir_name: tmp
      .path()
      .file_name()
      .unwrap()
      .to_string_lossy()
      .into_owned(),
  };

  let target_cfg = tmp.path().join("target.conf");
  std::fs::write(&target_cfg, "state=before\n").unwrap();
  let rollback_marker = tmp.path().join("rollback_step_ran");
  let missing_file = tmp.path().join("definitely_absent_marker.txt");

  let pkg = loaded_pkg(
    "com.test.live-os.mid-fix-rollback",
    json!({
      "jfx_version": "1.0",
      "package_id": "com.test.live-os.mid-fix-rollback",
      "version": "1.0.0",
      "metadata": { "name": "Live Mid-Fix Rollback", "platform": ["windows", "macos", "linux"] },
      "execution": {
        "steps": [
          { "step": 1, "op": format!("MODIFY_CONFIG '{}' 'state' 'mutated'", target_cfg.display()) },
          { "step": 2, "op": "LOG 'mutated' -> $phase" },
          {
            "step": 3,
            "op": format!("VERIFY CHECK_FILE exists '{}' == true", missing_file.display()),
            "on_fail": "ROLLBACK"
          }
        ]
      },
      "rollback": {
        "steps": [
          { "step": 1, "op": format!("CREATE_DIRECTORY '{}'", rollback_marker.display()) }
        ]
      }
    }),
  );

  let outcome = execute_wire_package_gated(&pkg, &ExecutionGates::none(), false)
    .await
    .expect("mid-fix rollback run should return RolledBack outcome");
  assert_eq!(
    outcome.status,
    ExecutionStatus::RolledBack,
    "expected RolledBack, got {:?} (err={:?})",
    outcome.status,
    outcome.error
  );
  assert!(outcome.rolled_back);
  assert!(
    rollback_marker.is_dir(),
    "plan.rollback_steps must execute on mid-fix failure"
  );
  let restored = std::fs::read_to_string(&target_cfg).unwrap();
  assert_eq!(
    restored, "state=before\n",
    "target.conf must be automatically restored on rollback"
  );
}

#[tokio::test]
async fn live_native_os_diagnostics_and_protected_guards() {
  if !live_os_enabled() {
    eprintln!("skipping Tier 2 live OS test (set JFX_LIVE_OS_TEST=1 to run)");
    return;
  }

  let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
    .await
    .expect("bind ephemeral localhost TCP port");
  let port = listener.local_addr().unwrap().port();

  #[cfg(windows)]
  let steps = json!([
    { "step": 1, "op": "CHECK_DISK space 'C:' 0" },
    { "step": 2, "op": format!("CHECK_PORT {port}") },
    { "step": 3, "op": "CHECK_DNS resolves 'localhost'" },
    { "step": 4, "op": "CHECK_SERVICE status 'Dnscache'" },
    { "step": 5, "op": "CHECK_SERVICE status 'EventLog'" },
    { "step": 6, "op": "LIST_INSTALLED_SOFTWARE -> $apps" },
    { "step": 7, "op": "VERIFY $apps != ''" }
  ]);
  #[cfg(target_os = "macos")]
  let steps = json!([
    { "step": 1, "op": "CHECK_DISK space '/' 0" },
    { "step": 2, "op": format!("CHECK_PORT {port}") },
    { "step": 3, "op": "CHECK_DNS resolves 'localhost'" },
    { "step": 4, "op": "CHECK_PROCESS running 'launchd'" },
    { "step": 5, "op": "LIST_INSTALLED_SOFTWARE -> $apps" },
    { "step": 6, "op": "VERIFY $apps != ''" }
  ]);
  #[cfg(all(not(windows), not(target_os = "macos")))]
  let steps = json!([
    { "step": 1, "op": "CHECK_DISK space '/' 0" },
    { "step": 2, "op": format!("CHECK_PORT {port}") },
    { "step": 3, "op": "CHECK_DNS resolves 'localhost'" }
  ]);

  let diag_pkg = loaded_pkg(
    "com.test.live-os.diagnostics",
    json!({
      "jfx_version": "1.0",
      "package_id": "com.test.live-os.diagnostics",
      "version": "1.0.0",
      "metadata": { "name": "Live OS Diagnostics", "platform": ["windows", "macos", "linux"] },
      "execution": { "steps": steps },
      "rollback": { "steps": [] }
    }),
  );

  let outcome = execute_wire_package_gated(&diag_pkg, &ExecutionGates::none(), false)
    .await
    .expect("live OS diagnostic package should execute");
  assert_eq!(
    outcome.status,
    ExecutionStatus::Success,
    "live diagnostics failed: {:?}",
    outcome.error
  );
  drop(listener);

  // Confirm protected processes & services are strictly blocked in preflight
  // (using dry_run = true for zero blast radius even if a guard ever regressed).
  for blocked in [
    "KILL_PROCESS 'csrss.exe'",
    "KILL_PROCESS 'lsass.exe'",
    "STOP_SERVICE 'RpcSs'",
    "DISABLE_SERVICE 'WinDefend'",
  ] {
    let pkg = loaded_pkg(
      "com.test.live-os.blocked",
      json!({
        "jfx_version": "1.0",
        "package_id": "com.test.live-os.blocked",
        "version": "1.0.0",
        "metadata": { "name": "Blocked Guard", "platform": ["windows", "macos", "linux"] },
        "execution": { "steps": [{ "step": 1, "op": blocked }] },
        "rollback": { "steps": [] }
      }),
    );
    let err = execute_wire_package_gated(&pkg, &ExecutionGates::none(), true)
      .await
      .expect_err(&format!(
        "protected operation must fail preflight: {blocked}"
      ));
    assert!(
      matches!(err, ExecutorError::PreflightFailed(_)),
      "expected PreflightFailed for {blocked}, got {err:?}"
    );
  }
}

#[cfg(windows)]
#[tokio::test]
async fn live_windows_registry_mutation_verify_and_persisted_manual_undo() {
  if !live_os_enabled() {
    eprintln!("skipping Tier 2 live Windows registry test (set JFX_LIVE_OS_TEST=1 to run)");
    return;
  }

  use winreg::RegKey;
  use winreg::enums::HKEY_CURRENT_USER;

  struct RegCleanupGuard {
    subkey: String,
  }
  impl Drop for RegCleanupGuard {
    fn drop(&mut self) {
      let hkcu = RegKey::predef(HKEY_CURRENT_USER);
      let _ = hkcu.delete_subkey_all(&self.subkey);
      // Remove empty parent key only if no concurrent runs remain underneath.
      let _ = hkcu.delete_subkey(r"Software\JustFixItLiveTest");
    }
  }

  let run_id = uuid::Uuid::new_v4().simple().to_string();
  let subkey_rel = format!(r"Software\JustFixItLiveTest\{run_id}");
  let full_key = format!(r"HKCU\{subkey_rel}");
  let _reg_guard = RegCleanupGuard {
    subkey: subkey_rel.clone(),
  };

  let home = dirs::home_dir().expect("home dir");
  let base_dir = home.join(".justfixit");

  // ── Phase A: Auto-rollback of SET_REGISTRY on mid-fix VERIFY failure ──
  {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (key, _) = hkcu
      .create_subkey(&subkey_rel)
      .expect("create isolated HKCU test key");
    key.set_value("Mode", &1u32).expect("seed initial Mode=1");
  }

  let auto_rb_pkg = loaded_pkg(
    "com.test.live-os.winreg-auto-rb",
    json!({
      "jfx_version": "1.0",
      "package_id": "com.test.live-os.winreg-auto-rb",
      "version": "1.0.0",
      "metadata": { "name": "Live WinReg Auto Rollback", "platform": ["windows"] },
      "execution": {
        "steps": [
          { "step": 1, "op": format!(r"SET_REGISTRY '{full_key}\Mode' 'REG_DWORD' '2'") },
          { "step": 2, "op": r"VERIFY CHECK_FILE exists 'C:\Users\Public\definitely_absent_jfx_999.txt' == true", "on_fail": "ROLLBACK" }
        ]
      },
      "rollback": { "steps": [] }
    }),
  );
  let rb_out = execute_wire_package_gated(&auto_rb_pkg, &ExecutionGates::none(), false)
    .await
    .expect("winreg auto-rollback run");
  assert_eq!(rb_out.status, ExecutionStatus::RolledBack);

  let mode_after_rb: u32 = RegKey::predef(HKEY_CURRENT_USER)
    .open_subkey(&subkey_rel)
    .expect("test key still present")
    .get_value("Mode")
    .expect("Mode restored");
  assert_eq!(
    mode_after_rb, 1,
    "auto-rollback must restore HKCU Mode back to 1"
  );

  // ── Phase B: Successful SET_REGISTRY + READ_REGISTRY + VERIFY + persisted manual Undo ──
  let live_reg_pkg = loaded_pkg(
    "com.test.live-os.winreg-manual-undo",
    json!({
      "jfx_version": "1.0",
      "package_id": "com.test.live-os.winreg-manual-undo",
      "version": "1.0.0",
      "metadata": { "name": "Live WinReg Manual Undo", "platform": ["windows"] },
      "execution": {
        "steps": [
          { "step": 1, "op": format!(r"SET_REGISTRY '{full_key}\Counter' 'REG_DWORD' '42'") },
          { "step": 2, "op": format!(r"CHECK_REGISTRY exists '{full_key}\Counter'") },
          { "step": 3, "op": format!(r"READ_REGISTRY '{full_key}\Counter' -> $counter") },
          { "step": 4, "op": "VERIFY $counter == 42" }
        ]
      },
      "rollback": { "steps": [] },
      "verification": {
        "success_criteria": [format!(r"CHECK_REGISTRY exists '{full_key}\Counter' == true")]
      }
    }),
  );

  let ok_out = execute_wire_package_gated(&live_reg_pkg, &ExecutionGates::none(), false)
    .await
    .expect("live winreg set+verify run");
  assert_eq!(
    ok_out.status,
    ExecutionStatus::Success,
    "live winreg package failed: {:?}",
    ok_out.error
  );
  let undo_handle = ok_out
    .undo_handle
    .clone()
    .expect("successful registry-mutating Wire JFX run must return persisted undo_handle");
  let mut undo_guard = UndoCleanupGuard::from_handle(base_dir.clone(), Some(undo_handle.clone()));

  // Independently verify real Windows registry value via `reg.exe query`.
  let reg_out = std::process::Command::new("reg.exe")
    .args(["query", &full_key, "/v", "Counter"])
    .output()
    .expect("spawn reg.exe query");
  assert!(
    reg_out.status.success(),
    "reg.exe query failed: {}",
    String::from_utf8_lossy(&reg_out.stderr)
  );
  let reg_stdout = String::from_utf8_lossy(&reg_out.stdout);
  assert!(
    reg_stdout.contains("0x2a"),
    "expected reg.exe query to show 0x2a (42), got: {reg_stdout}"
  );

  // Execute persisted manual Undo and verify `Counter` is removed!
  let undo_report = file_undo::manual_undo(&base_dir, &undo_handle, false, || async { Ok(()) })
    .await
    .expect("persisted manual Undo must revert Windows registry mutation");
  undo_guard.handle = None;
  assert_eq!(
    undo_report.registry_reverted, 1,
    "expected 1 registry mutation reverted"
  );

  let reg_after = std::process::Command::new("reg.exe")
    .args(["query", &full_key, "/v", "Counter"])
    .output()
    .expect("spawn reg.exe query after undo");
  assert!(
    !reg_after.status.success(),
    "Counter value must be absent after persisted manual Undo (got: {})",
    String::from_utf8_lossy(&reg_after.stdout)
  );

  // ── Phase C: Live DELETE_REGISTRY on a leaf value + manual Undo restoration ──
  {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (key, _) = hkcu.create_subkey(&subkey_rel).unwrap();
    key.set_value("TempVal", &"hello").unwrap();
  }
  let del_pkg = loaded_pkg(
    "com.test.live-os.winreg-delete",
    json!({
      "jfx_version": "1.0",
      "package_id": "com.test.live-os.winreg-delete",
      "version": "1.0.0",
      "metadata": { "name": "Live WinReg Delete", "platform": ["windows"] },
      "execution": {
        "steps": [
          { "step": 1, "op": format!(r"DELETE_REGISTRY '{full_key}\TempVal'") }
        ]
      },
      "rollback": { "steps": [] }
    }),
  );
  let del_out = execute_wire_package_gated(&del_pkg, &ExecutionGates::none(), false)
    .await
    .expect("live winreg delete");
  assert_eq!(del_out.status, ExecutionStatus::Success);
  let del_handle = del_out
    .undo_handle
    .clone()
    .expect("DELETE_REGISTRY must return persisted undo_handle");
  let mut del_guard = UndoCleanupGuard::from_handle(base_dir.clone(), Some(del_handle.clone()));

  let temp_exists: Result<String, _> = RegKey::predef(HKEY_CURRENT_USER)
    .open_subkey(&subkey_rel)
    .unwrap()
    .get_value("TempVal");
  assert!(
    temp_exists.is_err(),
    "TempVal must be deleted by DELETE_REGISTRY"
  );

  // Verify persisted manual Undo restores the deleted registry value!
  let del_undo = file_undo::manual_undo(&base_dir, &del_handle, false, || async { Ok(()) })
    .await
    .expect("manual Undo must restore deleted TempVal");
  del_guard.handle = None;
  assert_eq!(del_undo.registry_reverted, 1);
  let restored_val: String = RegKey::predef(HKEY_CURRENT_USER)
    .open_subkey(&subkey_rel)
    .unwrap()
    .get_value("TempVal")
    .expect("TempVal must be restored after manual Undo");
  assert_eq!(restored_val, "hello");
}

#[cfg(windows)]
#[tokio::test]
async fn live_windows_flush_dns_unprivileged_and_non_stoppable_service_fast_fail() {
  if !live_os_enabled() {
    eprintln!("skipping Tier 2 live Windows DNS/SCM test (set JFX_LIVE_OS_TEST=1 to run)");
    return;
  }

  let start = std::time::Instant::now();
  let dns_pkg = loaded_pkg(
    "com.test.live-os.win-dns-and-dnscache",
    json!({
      "jfx_version": "1.0",
      "package_id": "com.test.live-os.win-dns-and-dnscache",
      "version": "1.0.0",
      "metadata": { "name": "Live Windows FLUSH_DNS & Dnscache Guard", "platform": ["windows"] },
      "execution": {
        "steps": [
          { "step": 1, "op": "FLUSH_DNS", "on_fail": "ROLLBACK", "timeout_seconds": 15 },
          { "step": 2, "op": "RESTART_SERVICE 'Dnscache'", "on_fail": "LOG_WARNING", "timeout_seconds": 15 },
          { "step": 3, "op": "CHECK_SERVICE status 'Dnscache'", "on_fail": "ABORT", "timeout_seconds": 10 }
        ]
      },
      "rollback": { "steps": [] }
    }),
  );

  let out = execute_wire_package_gated(&dns_pkg, &ExecutionGates::none(), false)
    .await
    .expect("live Windows FLUSH_DNS + non-stoppable Dnscache guard run");
  let elapsed = start.elapsed();

  assert_eq!(
    out.status,
    ExecutionStatus::Success,
    "FLUSH_DNS must succeed unprivileged and non-stoppable Dnscache must fail fast under LOG_WARNING: {out:?}"
  );
  assert!(
    elapsed < std::time::Duration::from_secs(25),
    "FLUSH_DNS + Dnscache guard took {elapsed:?} (must fail fast without hanging on UAC)"
  );
}

#[cfg(windows)]
#[tokio::test]
async fn live_windows_verify_read_registry_value_readback_passes_on_match_and_rolls_back_on_mismatch()
 {
  if !live_os_enabled() {
    eprintln!(
      "skipping Tier 2 live Windows READ_REGISTRY readback test (set JFX_LIVE_OS_TEST=1 to run)"
    );
    return;
  }

  use winreg::RegKey;
  use winreg::enums::HKEY_CURRENT_USER;

  struct RegCleanupGuard {
    subkey: String,
  }
  impl Drop for RegCleanupGuard {
    fn drop(&mut self) {
      let hkcu = RegKey::predef(HKEY_CURRENT_USER);
      let _ = hkcu.delete_subkey_all(&self.subkey);
      let _ = hkcu.delete_subkey(r"Software\JustFixItLiveTest");
    }
  }

  let run_id = uuid::Uuid::new_v4().simple().to_string();
  let subkey_rel = format!(r"Software\JustFixItLiveTest\readback_{run_id}");
  let full_key = format!(r"HKCU\{subkey_rel}");
  let _reg_guard = RegCleanupGuard {
    subkey: subkey_rel.clone(),
  };

  let home = dirs::home_dir().expect("home dir");
  let base_dir = home.join(".justfixit");

  // Phase 1: Write REG_DWORD = 1 and assert exact readback via inline VERIFY + success_criteria.
  let match_pkg = loaded_pkg(
    "com.test.live-os.winreg-readback-match",
    json!({
      "jfx_version": "1.0",
      "package_id": "com.test.live-os.winreg-readback-match",
      "version": "1.0.0",
      "metadata": { "name": "Live WinReg Exact Readback Match", "platform": ["windows"] },
      "execution": {
        "steps": [
          { "step": 1, "op": format!(r"SET_REGISTRY '{full_key}\Flag' 'REG_DWORD' '1'"), "on_fail": "ROLLBACK" },
          { "step": 2, "op": format!(r"VERIFY READ_REGISTRY '{full_key}\Flag' == '1' ON_FAIL ROLLBACK"), "on_fail": "ROLLBACK" }
        ]
      },
      "rollback": { "steps": [] },
      "verification": {
        "success_criteria": [format!(r"READ_REGISTRY '{full_key}\Flag' == '1'")]
      }
    }),
  );

  let ok_out = execute_wire_package_gated(&match_pkg, &ExecutionGates::none(), false)
    .await
    .expect("live winreg exact readback match run");
  let _undo_guard = UndoCleanupGuard::from_handle(base_dir.clone(), ok_out.undo_handle.clone());
  assert_eq!(
    ok_out.status,
    ExecutionStatus::Success,
    "exact REG_DWORD readback match must succeed: {ok_out:?}"
  );

  // Phase 2: Overwrite with REG_DWORD = 2 but assert '0' -> VERIFY must fail closed and roll back to 1.
  let mismatch_pkg = loaded_pkg(
    "com.test.live-os.winreg-readback-mismatch",
    json!({
      "jfx_version": "1.0",
      "package_id": "com.test.live-os.winreg-readback-mismatch",
      "version": "1.0.0",
      "metadata": { "name": "Live WinReg Exact Readback Mismatch", "platform": ["windows"] },
      "execution": {
        "steps": [
          { "step": 1, "op": format!(r"SET_REGISTRY '{full_key}\Flag' 'REG_DWORD' '2'"), "on_fail": "ROLLBACK" },
          { "step": 2, "op": format!(r"VERIFY READ_REGISTRY '{full_key}\Flag' == '0' ON_FAIL ROLLBACK"), "on_fail": "ROLLBACK" }
        ]
      },
      "rollback": { "steps": [] }
    }),
  );

  let rb_out = execute_wire_package_gated(&mismatch_pkg, &ExecutionGates::none(), false)
    .await
    .expect("live winreg exact readback mismatch run");
  assert_eq!(
    rb_out.status,
    ExecutionStatus::RolledBack,
    "REG_DWORD readback mismatch must trigger rollback fail-closed: {rb_out:?}"
  );

  let restored_flag: u32 = RegKey::predef(HKEY_CURRENT_USER)
    .open_subkey(&subkey_rel)
    .expect("test key still present after rollback")
    .get_value("Flag")
    .expect("Flag restored to prior value");
  assert_eq!(
    restored_flag, 1,
    "rollback after READ_REGISTRY mismatch must restore prior REG_DWORD value (1)"
  );
}
