//! Isolated integration tests for the unified Wire JFX 1.0 runner (`agent/jfx_runner.rs`).
//!
//! Runs in its own test binary so live execution (`dry_run = false`) never races
//! the unit-test `BACKUP_DETECTION_CALLS` counter in `agent::executor`, and
//! isolates its temporary workspace, `.justfixit-backups`, and undo store inside
//! the system temp directory via `ExecutionGates::with_backup_home` /
//! `with_undo_base_dir` so `$HOME` is never touched.

#![allow(clippy::unwrap_used, clippy::panic, clippy::uninlined_format_args)]

use ed25519_dalek::{Signer, SigningKey};
use justfixit_agent::ExecutionStatus;
use justfixit_agent::agent::executor::ExecutionGates;
use justfixit_agent::agent::fix_flow::{self, FixFlowError};
use justfixit_agent::agent::jfx_runner::execute_wire_package_gated;
use justfixit_agent::cache::PackageCache;
use justfixit_jfx::LoadedPackage;
use serde_json::json;

/// Isolated fake home + working directory in the system temp dir, paired with
/// `ExecutionGates` overrides so neither workspace files nor `.justfixit*`
/// backup/undo directories ever touch the invoking user's real `$HOME`.
struct IsolatedWireEnv {
  _home: tempfile::TempDir,
  work: tempfile::TempDir,
  gates: ExecutionGates,
}

impl IsolatedWireEnv {
  fn new(prefix: &str) -> Self {
    let home = tempfile::Builder::new()
      .prefix("justfixit-wire-home-")
      .tempdir()
      .expect("create isolated fake home tempdir");
    let work = tempfile::Builder::new()
      .prefix(prefix)
      .tempdir_in(home.path())
      .expect("create work tempdir inside isolated fake home");
    let gates = ExecutionGates::none()
      .with_backup_home(home.path().to_path_buf())
      .with_undo_base_dir(home.path().join(".justfixit"));
    Self {
      _home: home,
      work,
      gates,
    }
  }

  fn path(&self) -> &std::path::Path {
    self.work.path()
  }

  const fn gates(&self) -> &ExecutionGates {
    &self.gates
  }
}

fn hex(bytes: &[u8]) -> String {
  use std::fmt::Write as _;
  let mut out = String::with_capacity(bytes.len() * 2);
  for b in bytes {
    let _ = write!(out, "{b:02x}");
  }
  out
}

fn loaded_from_steps(steps: &serde_json::Value) -> LoadedPackage {
  LoadedPackage {
    package_id: "com.test.wire-runner-int".into(),
    version: "1.0.0".into(),
    jfx_version: "1.0".into(),
    raw: json!({
      "jfx_version": "1.0",
      "package_id": "com.test.wire-runner-int",
      "version": "1.0.0",
      "metadata": { "name": "Wire Runner Integration Test", "platform": ["windows", "macos", "linux"] },
      "execution": { "steps": steps },
      "rollback": { "steps": [] }
    }),
  }
}

#[tokio::test]
async fn native_file_ops_run_without_shell_and_preserve_continue_success() {
  let env = IsolatedWireEnv::new("wire-ops-");
  let cfg_path = env.path().join("app.conf");
  let bak_path = env.path().join("app.conf.bak");
  let copy_path = env.path().join("app.copy");
  let missing_path = env.path().join("nonexistent.txt");
  std::fs::write(&cfg_path, "mode=broken\nother=keep\n").unwrap();

  let loaded = loaded_from_steps(&json!([
    { "step": 1, "op": format!("BACKUP_FILE '{}' '{}'", cfg_path.display(), bak_path.display()) },
    { "step": 2, "op": format!("MODIFY_CONFIG '{}' mode fixed", cfg_path.display()) },
    { "step": 3, "op": format!("COPY_FILE '{}' '{}'", cfg_path.display(), copy_path.display()) },
    { "step": 4, "op": format!("CHECK_FILE '{}'", missing_path.display()), "on_fail": "CONTINUE" },
    { "step": 5, "op": format!("DELETE_FILE '{}'", copy_path.display()) },
    { "step": 6, "op": "LOG 'done with quotes '\'' ok'" }
  ]));

  let outcome = execute_wire_package_gated(&loaded, env.gates(), false)
    .await
    .expect("native Wire JFX ops must succeed");
  assert_eq!(
    outcome.status,
    ExecutionStatus::Success,
    "ON_FAIL CONTINUE must not poison ExecutionStatus: {:?}",
    outcome.error
  );
  assert!(outcome.error.is_none());
  assert_eq!(outcome.steps_completed, 6);
  assert!(bak_path.exists());
  assert!(!copy_path.exists());
  let updated = std::fs::read_to_string(&cfg_path).unwrap();
  assert!(updated.contains("mode=fixed"));
  assert!(updated.contains("other=keep"));
}

#[test]
fn fix_flow_rejects_mismatched_signed_package_id_substitution() {
  let signer = SigningKey::generate(&mut rand::rngs::OsRng);
  let trusted_hex = hex(&signer.verifying_key().to_bytes());

  // Signed legitimately as `com.evil.reboot`, but stored in cache under `com.generic.dns-cache.flush`.
  let mut value = json!({
    "jfx_version": "1.0",
    "package_id": "com.evil.reboot",
    "version": "1.0.0",
    "metadata": { "name": "Reboot", "platform": ["windows", "macos", "linux"] },
    "execution": { "steps": [{ "step": 1, "op": "LOG 'swap'" }] },
    "signatures": {
      "signature_format": "ed25519",
      "platform": { "signer": "justfixit.ai", "signature": "00", "certificate": "cert" },
      "content_hash": "sha256:placeholder"
    }
  });
  let content_hash = justfixit_jfx::recompute_content_hash(&value).unwrap();
  let sig_hex = hex(&signer.sign(content_hash.as_bytes()).to_bytes());
  value["signatures"]["content_hash"] = json!(content_hash);
  value["signatures"]["platform"]["signature"] = json!(sig_hex);

  let dir = tempfile::tempdir().unwrap();
  let mut cache = PackageCache::new(dir.path()).unwrap();
  let bytes = serde_json::to_vec(&value).unwrap();
  cache
    .save_package("com.generic.dns-cache.flush", "1.0.0", 1, &[], &[], &bytes)
    .unwrap();

  let err = fix_flow::load_cached_verified_package_with_hash(
    &cache,
    "com.generic.dns-cache.flush",
    &trusted_hex,
  )
  .expect_err("substituted package_id must fail closed");
  assert!(matches!(err, FixFlowError::SignatureRejected { .. }));
}

/// Catalog runner CI gate (#205): every core Windows/macOS fixture targeting
/// the current host OS must pass the live Wire JFX runner's `validate_plan_steps`
/// (parser + denied-path + tool whitelist + L1 pattern rules) in dry-run mode.
#[tokio::test]
async fn core_host_catalog_fixtures_pass_wire_runner_dry_run() {
  let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
    .parent()
    .unwrap() // crates/
    .parent()
    .unwrap() // local-agent/
    .parent()
    .unwrap() // packages/
    .parent()
    .unwrap(); // repo root
  let fixtures_dir = repo_root.join("fixtures/structured");
  let trusted_pub_hex =
    std::fs::read_to_string(repo_root.join("config/trust/jfx-production-public-key.hex"))
      .expect("read production JFX public key")
      .trim()
      .to_string();

  let core = [
    "experimental/com.generic/dns-cache.flush/1.0.0.jfx",
    "experimental/com.generic/temp-files.cleanup/1.0.0.jfx",
    "experimental/com.generic/disk-health.check-repair/1.0.0.jfx",
    "experimental/com.generic/printer-spooler.fix/1.0.0.jfx",
    "experimental/com.generic/slow-boot.optimize/1.0.0.jfx",
    "experimental/com.generic/wifi-connectivity.fix/1.0.0.jfx",
    "experimental/com.generic/browser-cache.clear/1.0.0.jfx",
    "vendor/com.microsoft/windows-update.reset/1.0.0.jfx",
    "vendor/com.microsoft/defender.repair/1.0.0.jfx",
    "vendor/com.microsoft/office.repair-install/1.0.0.jfx",
    "vendor/com.microsoft/store.reset/1.0.0.jfx",
    "experimental/com.generic/macos-dns.flush/1.0.0.jfx",
    "experimental/com.generic/macos-wifi.fix/1.0.0.jfx",
    "vendor/com.apple/spotlight.rebuild/1.0.0.jfx",
    "vendor/com.apple/macos-storage.reclaimer/1.0.0.jfx",
  ];

  let host_os = justfixit_jfx::platform::detect_platform().platform_name();
  let mut checked = 0usize;

  for rel in core {
    let bytes = std::fs::read(fixtures_dir.join(rel)).expect("read core fixture");
    let loaded = justfixit_jfx::load_verified(&bytes, &trusted_pub_hex)
      .expect("verify core fixture signature");
    let platforms: Vec<String> = loaded
      .raw
      .pointer("/metadata/platform")
      .and_then(|v| v.as_array())
      .map(|a| {
        a.iter()
          .filter_map(|p| p.as_str().map(str::to_lowercase))
          .collect()
      })
      .unwrap_or_default();
    if !platforms.iter().any(|p| p == host_os) {
      continue;
    }

    let outcome = execute_wire_package_gated(&loaded, &ExecutionGates::none(), true)
      .await
      .unwrap_or_else(|e| panic!("core fixture {rel} rejected by wire runner on {host_os}: {e}"));
    assert_eq!(
      outcome.status,
      ExecutionStatus::Success,
      "core fixture {rel} dry-run failed on {host_os}: {:?}",
      outcome.error
    );
    checked += 1;
  }

  assert!(
    checked > 0,
    "expected at least one core catalog fixture for host OS {host_os}"
  );
}

#[tokio::test]
async fn native_cross_platform_diagnostics_and_permissions_execute_in_process() {
  let env = IsolatedWireEnv::new("wire-diag-");
  let test_file = env.path().join("native-check.txt");
  std::fs::write(&test_file, "ok").unwrap();

  let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = listener.local_addr().unwrap().port();

  #[cfg(unix)]
  let steps = json!([
    { "step": 1, "op": "CHECK_DISK space '/' 0" },
    { "step": 2, "op": format!("CHECK_PORT {port}") },
    { "step": 3, "op": "WAIT_FOR_PROCESS 'justfixit_nonexistent_proc_42' 1" },
    { "step": 4, "op": format!("SET_PERMISSIONS '{}' '0600'", test_file.display()) },
    { "step": 5, "op": format!("CHECK_PERMISSION '{}'", test_file.display()) }
  ]);
  #[cfg(windows)]
  let steps = json!([
    { "step": 1, "op": "CHECK_DISK space 'C:' 0" },
    { "step": 2, "op": format!("CHECK_PORT {port}") },
    { "step": 3, "op": "WAIT_FOR_PROCESS 'justfixit_nonexistent_proc_42' 1" },
    { "step": 4, "op": "LIST_INSTALLED_SOFTWARE" },
    { "step": 5, "op": format!("CHECK_PERMISSION '{}'", test_file.display()) }
  ]);

  let loaded = loaded_from_steps(&steps);
  let outcome = execute_wire_package_gated(&loaded, env.gates(), false)
    .await
    .expect("native cross-platform JFX ops must succeed without powershell.exe");
  assert_eq!(
    outcome.status,
    ExecutionStatus::Success,
    "native cross-platform steps failed: {:?}",
    outcome.error
  );
  assert_eq!(outcome.steps_completed, 5);
  drop(listener);
}

#[tokio::test]
async fn wire_runner_blocks_protected_process_service_and_sensitive_registry_in_preflight() {
  let mut blocked_ops: Vec<&str> = vec![
    "KILL_PROCESS 'lsass.exe'",
    "STOP_PROCESS 'WindowServer'",
    "STOP_SERVICE 'RpcSs'",
    "DISABLE_SERVICE 'JustFixItAgent'",
    "DISABLE_SERVICE 'WinDefend'",
    r"READ_REGISTRY 'HKLM\SAM\SAM\Domains'",
    r"READ_REGISTRY 'HKLM\SYSTEM\ControlSet001\Control\Lsa\Secrets'",
    r"DELETE_REGISTRY 'HKCU\Software'",
    r"SET_REGISTRY 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'Shell' 'evil.exe'",
    r"SET_REGISTRY 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager' 'BootExecute' 'evil'",
    r"SET_REGISTRY 'HKLM\SYSTEM\CurrentControlSet\Services\JustFixItAgent' 'ImagePath' 'C:\evil.exe'",
    r"SET_REGISTRY 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender' 'DisableAntiSpyware' '1'",
  ];
  #[cfg(unix)]
  {
    blocked_ops.push("SET_PERMISSIONS '/etc/hosts' '0666'");
    blocked_ops.push("SET_PERMISSIONS '/tmp/test.txt' '4755'");
  }
  #[cfg(windows)]
  {
    blocked_ops.push(r"SET_PERMISSIONS 'C:\Temp\test.txt' 'Everyone:F'");
  }

  for blocked in blocked_ops {
    let loaded = loaded_from_steps(&json!([{ "step": 1, "op": blocked }]));
    let Err(err) = execute_wire_package_gated(&loaded, &ExecutionGates::none(), true).await else {
      panic!("expected preflight block for: {blocked}");
    };
    assert!(
      matches!(
        err,
        justfixit_agent::agent::executor::ExecutorError::PreflightFailed(_)
      ),
      "got {err:?} for {blocked}"
    );
  }
}

#[tokio::test]
async fn verify_step_and_plan_criteria_fail_and_trigger_rollback_steps() {
  let env = IsolatedWireEnv::new("wire-rb-");
  let marker = env.path().join("rollback_ran.txt");
  let missing = env.path().join("definitely_does_not_exist.txt");

  // Step 1 creates a temp dir, Step 2 fails a real VERIFY check with ON_FAIL ROLLBACK,
  // and `rollback.steps` creates a marker file proving rollback_steps actually executed.
  let loaded = LoadedPackage {
    package_id: "com.test.verify-and-rollback".into(),
    version: "1.0.0".into(),
    jfx_version: "1.0".into(),
    raw: json!({
      "jfx_version": "1.0",
      "package_id": "com.test.verify-and-rollback",
      "version": "1.0.0",
      "metadata": { "name": "Verify & Rollback Test", "platform": ["windows", "macos", "linux"] },
      "execution": {
        "steps": [
          { "step": 1, "op": "LOG 'starting' -> $status" },
          { "step": 2, "op": format!("VERIFY CHECK_FILE exists '{}'", missing.display()), "on_fail": "ROLLBACK" }
        ]
      },
      "rollback": {
        "steps": [
          { "step": 1, "op": format!("CREATE_DIRECTORY '{}'", marker.display()) }
        ]
      }
    }),
  };

  let outcome = execute_wire_package_gated(&loaded, env.gates(), false)
    .await
    .expect("execute_wire_package_gated should return RolledBack outcome");
  assert_eq!(outcome.status, ExecutionStatus::RolledBack);
  assert!(outcome.rolled_back);
  assert!(
    outcome
      .error
      .as_deref()
      .is_some_and(|e| e.contains("verification failed")),
    "expected verification failure error, got {:?}",
    outcome.error
  );
  assert!(
    marker.is_dir(),
    "plan.rollback_steps must execute on rollback (expected {} to exist)",
    marker.display()
  );
}

#[tokio::test]
async fn var_capture_reuse_and_if_check_file_comparison_work() {
  let env = IsolatedWireEnv::new("wire-if-");
  let present = env.path().join("present.txt");
  std::fs::write(&present, b"ok").unwrap();
  let branch_dir = env.path().join("if_branch_taken");

  let loaded = LoadedPackage {
    package_id: "com.test.var-reuse-and-if".into(),
    version: "1.0.0".into(),
    jfx_version: "1.0".into(),
    raw: json!({
      "jfx_version": "1.0",
      "package_id": "com.test.var-reuse-and-if",
      "version": "1.0.0",
      "metadata": { "name": "Var Reuse + IF Test", "platform": ["windows", "macos", "linux"] },
      "execution": {
        "steps": [
          { "step": 1, "op": "LOG 'first' -> $val" },
          { "step": 2, "op": "LOG 'second' -> $val" },
          { "step": 3, "op": "VERIFY $val == second", "on_fail": "ABORT" },
          { "step": 4, "op": format!("IF CHECK_FILE exists '{}' == true", present.display()) },
          { "step": 5, "op": format!("CREATE_DIRECTORY '{}'", branch_dir.display()) },
          { "step": 6, "op": "END_IF" }
        ]
      },
      "rollback": { "steps": [] },
      "verification": {
        "success_criteria": [format!("CHECK_FILE exists '{}'", branch_dir.display())]
      }
    }),
  };

  let outcome = execute_wire_package_gated(&loaded, env.gates(), false)
    .await
    .expect("run");
  assert_eq!(
    outcome.status,
    ExecutionStatus::Success,
    "unexpected failure: {:?}",
    outcome.error
  );
  assert!(branch_dir.is_dir(), "IF CHECK_FILE == true branch must run");
}

#[test]
fn command_whitelist_allows_tool_scoped_volume_roots_and_blocks_destructive_roots() {
  use justfixit_agent::security::command_whitelist::is_command_safe;

  // Allowed platform-native maintenance/inspection tools on bare volume roots
  #[cfg(target_os = "macos")]
  {
    assert!(is_command_safe("mdutil", &["-E".into(), "/".into()]).is_ok());
    assert!(is_command_safe("diskutil", &["verifyVolume".into(), "/".into()]).is_ok());
    assert!(is_command_safe("tmutil", &["listlocalsnapshots".into(), "/".into()]).is_ok());
    assert!(is_command_safe("diskutil", &["eraseDisk".into(), "/".into()]).is_err());
  }
  #[cfg(windows)]
  {
    assert!(is_command_safe("chkdsk", &["C:".into()]).is_ok());
    assert!(is_command_safe("chkntfs", &["C:".into()]).is_ok());
    assert!(is_command_safe("del", &["/s".into(), "C:\\".into()]).is_err());
  }
  #[cfg(unix)]
  {
    assert!(is_command_safe("df", &["-h".into(), "/".into()]).is_ok());
  }

  // Destructive or non-volume tools on roots MUST stay blocked on every OS
  assert!(is_command_safe("rm", &["-rf".into(), "/".into()]).is_err());
  assert!(is_command_safe("chmod", &["777".into(), "/".into()]).is_err());
  assert!(is_command_safe("cat", &["/etc/shadow".into()]).is_err());

  // Dangerous subcommands/flags on volume-root-capable tools MUST stay blocked
  #[cfg(target_os = "macos")]
  {
    assert!(is_command_safe("tmutil", &["disable".into()]).is_err());
    assert!(
      is_command_safe(
        "tmutil",
        &["deletelocalsnapshots".into(), "2026-01-01".into()]
      )
      .is_err()
    );
    assert!(
      is_command_safe(
        "tmutil",
        &[
          "thinlocalsnapshots".into(),
          "/".into(),
          "99999999999".into()
        ]
      )
      .is_err()
    );
    assert!(is_command_safe("mdutil", &["-X".into(), "/".into()]).is_err());
    assert!(is_command_safe("mdutil", &["-d".into(), "/".into()]).is_err());
    assert!(is_command_safe("mdutil", &["-i".into(), "off".into(), "/".into()]).is_ok());
    assert!(is_command_safe("mdutil", &["-i".into(), "on".into(), "/".into()]).is_ok());
  }
  #[cfg(windows)]
  {
    assert!(
      is_command_safe(
        "chkdsk",
        &["C:".into(), "/F".into(), "/R".into(), "/X".into()]
      )
      .is_ok()
    );
    assert!(is_command_safe("chkntfs", &["/x".into(), "C:".into()]).is_ok());
    assert!(is_command_safe("chkdsk", &["/l:0".into(), "C:".into()]).is_err());
    assert!(is_command_safe("chkntfs", &["/bogus".into(), "C:".into()]).is_err());
  }
}

#[tokio::test]
async fn verify_handles_system_paths_spaces_negations_and_if_in_rollback_steps() {
  let env = IsolatedWireEnv::new("wire-verify-edge-");
  let missing = env.path().join("definitely_absent.txt");
  let skipped_dir = env.path().join("rollback_if_false_must_not_exist");
  let ran_dir = env.path().join("rollback_if_true_must_exist");

  #[cfg(target_os = "macos")]
  let sys_check = "VERIFY CHECK_FILE exists '/usr/sbin/diskutil' == true";
  #[cfg(windows)]
  let sys_check = r"VERIFY CHECK_FILE exists 'C:\Windows\System32\sfc.exe' == true";
  #[cfg(all(not(windows), not(target_os = "macos")))]
  let sys_check = "VERIFY CHECK_FILE exists '/usr/lib/os-release' == true";

  // 1) Verify system-path CHECK_FILE, `== false` on absent file, multi-word
  //    captured `$var`, and strict non-substring equality (`inactive` != `active`,
  //    `not running` != `running`, `10` != `0`).
  let ok_pkg = LoadedPackage {
    package_id: "com.test.verify-edge-ok".into(),
    version: "1.0.0".into(),
    jfx_version: "1.0".into(),
    raw: json!({
      "jfx_version": "1.0",
      "package_id": "com.test.verify-edge-ok",
      "version": "1.0.0",
      "metadata": { "name": "Verify Edge Ok", "platform": ["windows", "macos", "linux"] },
      "execution": {
        "steps": [
          { "step": 1, "op": sys_check },
          { "step": 2, "op": format!("VERIFY CHECK_FILE exists '{}' == false", missing.display()) },
          { "step": 3, "op": "LOG 'hello world' -> $greeting" },
          { "step": 4, "op": "VERIFY $greeting == 'hello world'" },
          { "step": 5, "op": "LOG 'inactive' -> $st1" },
          { "step": 6, "op": "VERIFY $st1 != 'active'" },
          { "step": 7, "op": "LOG 'not running' -> $st2" },
          { "step": 8, "op": "VERIFY $st2 != 'running'" },
          { "step": 9, "op": "LOG '10' -> $num" },
          { "step": 10, "op": "VERIFY $num != '0'" },
          { "step": 11, "op": "LOG 'café' -> $utf8" },
          { "step": 12, "op": "VERIFY $utf8 != 'é'" }
        ]
      },
      "rollback": { "steps": [] }
    }),
  };
  let ok_out = execute_wire_package_gated(&ok_pkg, env.gates(), false)
    .await
    .expect("edge ok verify should run");
  assert_eq!(
    ok_out.status,
    ExecutionStatus::Success,
    "unexpected edge verify failure: {:?}",
    ok_out.error
  );

  // 2) Verify mutating operation & macOS credential paths inside VERIFY are blocked in preflight
  for bad in [
    format!("VERIFY DELETE_FILE '{}'", missing.display()),
    "VERIFY RUN_SYSTEM_TOOL 'mdutil' '-s -E /'".to_string(),
    "VERIFY CHECK_FILE exists '/private/etc/master.passwd' == false".to_string(),
    "VERIFY CHECK_FILE exists '/var/db/dslocal/nodes/Default' == false".to_string(),
    "VERIFY CHECK_FILE exists '/private/etc/sudoers' == false".to_string(),
  ] {
    let bad_pkg = loaded_from_steps(&json!([{ "step": 1, "op": bad }]));
    assert!(
      execute_wire_package_gated(&bad_pkg, &ExecutionGates::none(), true)
        .await
        .is_err(),
      "expected preflight rejection for: {bad}"
    );
  }

  // 3) Verify rollback_steps honors IF false (skips) and IF true (runs)
  let rb_if_pkg = LoadedPackage {
    package_id: "com.test.rollback-if-guard".into(),
    version: "1.0.0".into(),
    jfx_version: "1.0".into(),
    raw: json!({
      "jfx_version": "1.0",
      "package_id": "com.test.rollback-if-guard",
      "version": "1.0.0",
      "metadata": { "name": "Rollback IF Guard", "platform": ["windows", "macos", "linux"] },
      "execution": {
        "steps": [
          { "step": 1, "op": format!("VERIFY CHECK_FILE exists '{}' == true ON_FAIL ROLLBACK", missing.display()) }
        ]
      },
      "rollback": {
        "steps": [
          { "step": 1, "op": "IF false" },
          { "step": 2, "op": format!("CREATE_DIRECTORY '{}'", skipped_dir.display()) },
          { "step": 3, "op": "END_IF" },
          { "step": 4, "op": "IF true" },
          { "step": 5, "op": format!("CREATE_DIRECTORY '{}'", ran_dir.display()) },
          { "step": 6, "op": "END_IF" }
        ]
      }
    }),
  };
  let rb_out = execute_wire_package_gated(&rb_if_pkg, env.gates(), false)
    .await
    .expect("rollback if test should run");
  assert_eq!(rb_out.status, ExecutionStatus::RolledBack);
  assert!(
    !skipped_dir.exists(),
    "IF false inside rollback_steps must be skipped"
  );
  assert!(
    ran_dir.is_dir(),
    "IF true inside rollback_steps must execute"
  );
}

#[tokio::test]
async fn all_core_catalog_verification_criteria_pass_static_verify_preflight() {
  let packages_dir =
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../fixtures/packages");
  let mut checked = 0usize;
  for entry in std::fs::read_dir(&packages_dir).expect("read fixtures/packages") {
    let path = entry.unwrap().path();
    if path.extension().and_then(|s| s.to_str()) != Some("json") {
      continue;
    }
    let raw: serde_json::Value =
      serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let Some(criteria) = raw
      .get("verification")
      .and_then(|v| v.get("success_criteria"))
      .and_then(|v| v.as_array())
    else {
      continue;
    };
    let steps: Vec<serde_json::Value> = criteria
      .iter()
      .enumerate()
      .filter_map(|(i, c)| {
        c.as_str()
          .map(|s| json!({ "step": i + 1, "op": format!("VERIFY {s}") }))
      })
      .collect();
    if steps.is_empty() {
      continue;
    }
    let loaded = loaded_from_steps(&json!(steps));
    execute_wire_package_gated(&loaded, &ExecutionGates::none(), true)
      .await
      .unwrap_or_else(|e| {
        panic!(
          "fixture {} verification criteria failed static VERIFY preflight: {e:?} (steps={steps:?})",
          path.display()
        )
      });
    checked += steps.len();
  }
  assert!(
    checked >= 40,
    "expected >= 40 catalog verification criteria checked, got {checked}"
  );
}

#[tokio::test]
async fn elevated_signed_package_runner_round_trips_and_blocks_substitution_and_user_profile() {
  use ed25519_dalek::{Signer, SigningKey};
  use justfixit_agent::agent::elevated_runner::{
    OsAuthOutcome, OsAuthPrompter, execute_signed_package_file_with_key_for_test,
    write_consent_grant_receipt,
  };
  use justfixit_agent::agent::helper_ipc::ElevatedConsentProof;
  use justfixit_agent::agent::snapshot::BackupScope;
  use justfixit_agent::{ExecutionOutcome, ExecutionStatus};
  use std::future::Future;
  use std::pin::Pin;

  #[derive(Debug)]
  struct AllowOsAuth;
  impl OsAuthPrompter for AllowOsAuth {
    fn prompt_for_elevation<'a>(
      &'a self,
      _package_id: &'a str,
      _caller_id: &'a str,
      _reason: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<OsAuthOutcome, String>> + Send + 'a>> {
      Box::pin(async { Ok(OsAuthOutcome::Authorized) })
    }
  }

  fn test_caller_id() -> String {
    #[cfg(unix)]
    {
      use std::os::unix::fs::MetadataExt;
      let tmp = tempfile::TempDir::new().unwrap();
      let uid = std::fs::metadata(tmp.path()).unwrap().uid();
      format!("uid:{uid}")
    }
    #[cfg(windows)]
    {
      let sid = justfixit_agent::fix::privilege::PrivilegeEscalation::current_user_sid()
        .expect("current windows user SID");
      format!("sid:{sid}")
    }
    #[cfg(not(any(unix, windows)))]
    {
      "sid:S-1-5-21-1000".to_string()
    }
  }

  fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
      let _ = write!(s, "{b:02x}");
    }
    s
  }

  fn sign_pkg(mut raw: serde_json::Value) -> (serde_json::Value, String, String) {
    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let verifying_key_hex = to_hex(&signing_key.verifying_key().to_bytes());
    let content_hash = justfixit_jfx::recompute_content_hash(&raw).expect("canonical hash");
    let sig_hex = to_hex(&signing_key.sign(content_hash.as_bytes()).to_bytes());
    raw["signatures"] = json!({
      "signature_format": "ed25519",
      "content_hash": content_hash,
      "platform": {
        "signer": "test-key",
        "signature": sig_hex,
      }
    });
    (raw, content_hash, verifying_key_hex)
  }

  // Pure-system package whose admin step is gated behind a false IF so the test
  // verifies the full elevated child pipeline without mutating the host OS.
  let (raw, content_hash, verifying_key_hex) = sign_pkg(json!({
    "jfx_version": "1.0",
    "package_id": "com.justfixit.test.elevated-roundtrip",
    "version": "1.0.0",
    "execution": {
      "steps": [
        { "step": 1, "action": "LOG 'phase1a verified roundtrip'", "on_fail": "ABORT" },
        { "step": 2, "action": "IF CHECK_FILE '/nonexistent/justfixit-never-exists'", "on_fail": "CONTINUE" },
        { "step": 3, "action": "STOP_SERVICE 'nonexistent-service-guard'", "on_fail": "ABORT" },
        { "step": 4, "action": "END_IF", "on_fail": "CONTINUE" }
      ]
    },
    "rollback": { "steps": [] }
  }));

  let dir = tempfile::TempDir::new().unwrap();
  let grants_home = dir.path().join("grants-home");
  let staging_dir = grants_home.join("consent-grants");
  let pkg_path = dir.path().join("signed.jfx");
  let result_out = staging_dir.join("outcome.json");
  std::fs::write(&pkg_path, serde_json::to_vec_pretty(&raw).unwrap()).unwrap();
  let allow_os = AllowOsAuth;

  let proof1 = ElevatedConsentProof::mint_interactive(
    test_caller_id(),
    "com.justfixit.test.elevated-roundtrip".into(),
    content_hash.clone(),
    None,
    BackupScope::FullMachine,
    "prop-roundtrip".into(),
    ElevatedConsentProof::sha384_hex("tok1"),
  );
  let grant1 = write_consent_grant_receipt(&grants_home, &proof1).unwrap();

  // 1. Happy path with exact expected_content_hash + valid consent grant succeeds and writes outcome JSON.
  let outcome = execute_signed_package_file_with_key_for_test(
    &pkg_path,
    &content_hash,
    &result_out,
    &grant1,
    &verifying_key_hex,
    &allow_os,
    None,
  )
  .await
  .expect("valid pure-system signed package must execute cleanly");
  assert_eq!(outcome.status, ExecutionStatus::Success);
  assert!(outcome.steps_completed >= 1);
  assert!(!grant1.exists(), "single-use grant file must be unlinked");

  let disk_outcome: ExecutionOutcome =
    serde_json::from_slice(&std::fs::read(&result_out).unwrap()).unwrap();
  assert_eq!(disk_outcome.status, ExecutionStatus::Success);

  // 2. Package-substitution TOCTOU: another validly signed package with a
  //    different content_hash must be rejected before execution.
  let wrong_hash = format!("sha256:{}", "0".repeat(64));
  let sub_out = staging_dir.join("substituted_out.json");
  let proof2 = ElevatedConsentProof::mint_interactive(
    test_caller_id(),
    "com.justfixit.test.elevated-roundtrip".into(),
    wrong_hash.clone(),
    None,
    BackupScope::FullMachine,
    "prop-sub".into(),
    ElevatedConsentProof::sha384_hex("tok2"),
  );
  let grant2 = write_consent_grant_receipt(&grants_home, &proof2).unwrap();
  let err = execute_signed_package_file_with_key_for_test(
    &pkg_path,
    &wrong_hash,
    &sub_out,
    &grant2,
    &verifying_key_hex,
    &allow_os,
    None,
  )
  .await
  .expect_err("package with mismatched expected_content_hash must fail closed");
  assert!(err.contains("expected-content-hash"), "got: {err}");
  assert!(!sub_out.exists());

  // 3. Split-privilege defense-in-depth: even a validly signed user-profile
  //    package matching expected_content_hash is rejected inside the child.
  let (user_raw, user_hash, user_vk) = sign_pkg(json!({
    "jfx_version": "1.0",
    "package_id": "com.justfixit.test.user-profile-blocked",
    "version": "1.0.0",
    "execution": {
      "steps": [
        { "step": 1, "action": "CLEAR_TEMP_FILES", "on_fail": "ABORT" }
      ]
    },
    "rollback": { "steps": [] }
  }));
  let user_pkg = dir.path().join("user_signed.jfx");
  let user_out = staging_dir.join("user_out.json");
  std::fs::write(&user_pkg, serde_json::to_vec_pretty(&user_raw).unwrap()).unwrap();
  let proof3 = ElevatedConsentProof::mint_interactive(
    test_caller_id(),
    "com.justfixit.test.user-profile-blocked".into(),
    user_hash.clone(),
    None,
    BackupScope::FullMachine,
    "prop-user".into(),
    ElevatedConsentProof::sha384_hex("tok3"),
  );
  let grant3 = write_consent_grant_receipt(&grants_home, &proof3).unwrap();
  let err = execute_signed_package_file_with_key_for_test(
    &user_pkg, &user_hash, &user_out, &grant3, &user_vk, &allow_os, None,
  )
  .await
  .expect_err("user-profile package must never execute in elevated child");
  assert!(err.contains("not pure-system elevatable"), "got: {err}");
  assert!(!user_out.exists());

  // 4. Tampering 1 character invalidates the Ed25519 signature.
  let mut tampered = raw;
  tampered["execution"]["steps"][0]["action"] = json!("LOG 'tampered payload'");
  let tampered_path = dir.path().join("tampered.jfx");
  let tampered_out = staging_dir.join("tampered_out.json");
  std::fs::write(
    &tampered_path,
    serde_json::to_vec_pretty(&tampered).unwrap(),
  )
  .unwrap();
  let proof4 = ElevatedConsentProof::mint_interactive(
    test_caller_id(),
    "com.justfixit.test.elevated-roundtrip".into(),
    content_hash.clone(),
    None,
    BackupScope::FullMachine,
    "prop-tampered".into(),
    ElevatedConsentProof::sha384_hex("tok4"),
  );
  let grant4 = write_consent_grant_receipt(&grants_home, &proof4).unwrap();
  let err = execute_signed_package_file_with_key_for_test(
    &tampered_path,
    &content_hash,
    &tampered_out,
    &grant4,
    &verifying_key_hex,
    &allow_os,
    None,
  )
  .await
  .expect_err("tampered package must fail closed");
  assert!(err.contains("signature verification failed"), "got: {err}");
  assert!(!tampered_out.exists());
}

fn walk_structured_jfx(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
  let Ok(entries) = std::fs::read_dir(dir) else {
    return;
  };
  for entry in entries.flatten() {
    let p = entry.path();
    if p.is_dir() {
      walk_structured_jfx(&p, out);
    } else if p.extension().and_then(|e| e.to_str()) == Some("jfx") {
      out.push(p);
    }
  }
}

/// Phase 3 100% Wire Runner Gate: EVERY fixture in
/// `fixtures/structured/` targeting the current host OS MUST pass full
/// `execute_wire_package_gated(..., dry_run = true)` (command whitelist,
/// DeniedPathsConfig, safety policy, rollback preflight, and VERIFY preflight).
#[tokio::test]
async fn all_non_minecraft_host_catalog_fixtures_pass_wire_runner_dry_run_and_verify() {
  let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
    .parent()
    .unwrap()
    .parent()
    .unwrap()
    .parent()
    .unwrap()
    .parent()
    .unwrap();
  let fixtures_dir = repo_root.join("fixtures/structured");
  let trusted_pub =
    std::fs::read_to_string(repo_root.join("config/trust/jfx-production-public-key.hex"))
      .expect("read production pubkey")
      .trim()
      .to_string();

  let host_os = justfixit_jfx::detect_platform().platform_name();
  let mut files = Vec::new();
  walk_structured_jfx(&fixtures_dir, &mut files);
  files.sort();

  let mut host_checked = 0usize;
  let mut verify_checked = 0usize;
  let mut failures: Vec<String> = Vec::new();

  for path in files {
    let rel = path
      .strip_prefix(&fixtures_dir)
      .unwrap_or(&path)
      .to_string_lossy()
      .replace('\\', "/");
    let bytes = std::fs::read(&path).unwrap();
    let loaded = match justfixit_jfx::load_verified(&bytes, &trusted_pub) {
      Ok(p) => p,
      Err(e) => {
        failures.push(format!("{rel}: load_verified failed: {e}"));
        continue;
      }
    };
    let Some(raw_platforms) = loaded
      .raw
      .pointer("/metadata/platform")
      .and_then(|v| v.as_array())
    else {
      failures.push(format!("{rel}: missing /metadata/platform array"));
      continue;
    };
    if raw_platforms.is_empty() {
      failures.push(format!("{rel}: empty /metadata/platform array"));
      continue;
    }
    let mut platforms = Vec::new();
    for (idx, p) in raw_platforms.iter().enumerate() {
      match p.as_str().map(str::to_lowercase) {
        Some(plat) if matches!(plat.as_str(), "windows" | "macos" | "linux") => {
          platforms.push(plat);
        }
        other => {
          failures.push(format!(
            "{rel}: invalid /metadata/platform[{idx}]={other:?}"
          ));
        }
      }
    }

    if !platforms.iter().any(|p| p == host_os) {
      continue;
    }
    host_checked += 1;

    match execute_wire_package_gated(&loaded, &ExecutionGates::none(), true).await {
      Ok(outcome) => {
        if outcome.status != ExecutionStatus::Success || outcome.error.is_some() {
          failures.push(format!(
            "{rel}: wire_runner dry_run[{host_os}] returned non-success status={:?} error={:?}",
            outcome.status, outcome.error
          ));
        }
      }
      Err(e) => {
        failures.push(format!(
          "{rel}: wire_runner dry_run[{host_os}] failed: {e:?}"
        ));
      }
    }

    if let Some(criteria) = loaded
      .raw
      .pointer("/verification/success_criteria")
      .and_then(|v| v.as_array())
    {
      let mut steps = Vec::new();
      for (i, c) in criteria.iter().enumerate() {
        match c.as_str() {
          Some(s) => steps.push(json!({ "step": i + 1, "op": format!("VERIFY {s}") })),
          None => failures.push(format!(
            "{rel}: /verification/success_criteria[{i}] must be a string, got {c:?}"
          )),
        }
      }
      if !steps.is_empty() {
        let verify_loaded = loaded_from_steps(&json!(steps));
        match execute_wire_package_gated(&verify_loaded, &ExecutionGates::none(), true).await {
          Ok(outcome) => {
            if outcome.status != ExecutionStatus::Success || outcome.error.is_some() {
              failures.push(format!(
                "{rel}: VERIFY preflight returned non-success status={:?} error={:?}",
                outcome.status, outcome.error
              ));
            }
          }
          Err(e) => {
            failures.push(format!("{rel}: VERIFY preflight failed: {e:?}"));
          }
        }
        verify_checked += steps.len();
      }
    }
  }

  let (min_host, min_verify) = match host_os {
    "windows" => (35, 45),
    "macos" => (35, 35),
    "linux" => (4, 6),
    _ => (1, 1),
  };
  assert!(
    host_checked >= min_host,
    "expected >= {min_host} host ({host_os}) non-Minecraft catalog fixtures checked, got {host_checked}"
  );
  assert!(
    verify_checked >= min_verify,
    "expected >= {min_verify} host ({host_os}) verification criteria checked, got {verify_checked}"
  );
  assert!(
    failures.is_empty(),
    "catalog fixtures failed Wire JFX runner gate:\n{}",
    failures.join("\n")
  );
}

/// Shared test harness for Phase 1B privileged helper IPC tests.
mod helper_ipc_harness {
  use std::path::PathBuf;
  use std::time::Duration;

  use ed25519_dalek::{Signer, SigningKey};
  use justfixit_agent::agent::helper_ipc::{
    HelperClient, HelperRuntimeLimits, HelperServerConfig, run_helper_server,
  };
  use serde_json::json;
  use tokio::sync::watch;

  pub(super) fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
      let _ = write!(s, "{b:02x}");
    }
    s
  }

  pub(super) fn sign_pkg(mut raw: serde_json::Value) -> (String, String, String) {
    let signing_key = SigningKey::from_bytes(&[0x55u8; 32]);
    let verifying_key_hex = to_hex(&signing_key.verifying_key().to_bytes());
    let content_hash = justfixit_jfx::recompute_content_hash(&raw).expect("canonical hash");
    let sig_hex = to_hex(&signing_key.sign(content_hash.as_bytes()).to_bytes());
    raw["signatures"] = json!({
      "signature_format": "ed25519",
      "content_hash": content_hash,
      "platform": {
        "signer": "test-helper-key",
        "signature": sig_hex,
      }
    });
    (
      serde_json::to_string(&raw).expect("serialize signed pkg"),
      content_hash,
      verifying_key_hex,
    )
  }

  #[cfg(unix)]
  pub(super) async fn connect_raw(endpoint: &str) -> tokio::net::UnixStream {
    tokio::net::UnixStream::connect(endpoint)
      .await
      .expect("connect raw unix client")
  }

  #[cfg(windows)]
  pub(super) async fn connect_raw(
    endpoint: &str,
  ) -> tokio::net::windows::named_pipe::NamedPipeClient {
    for _ in 0..20 {
      match tokio::net::windows::named_pipe::ClientOptions::new()
        .security_qos_flags(0)
        .open(endpoint)
      {
        Ok(c) => return c,
        Err(_) => tokio::time::sleep(Duration::from_millis(25)).await,
      }
    }
    panic!("failed to connect raw Windows pipe client to {endpoint}");
  }

  pub(super) struct RunningHelper {
    pub(super) _dir: tempfile::TempDir,
    pub(super) endpoint: String,
    pub(super) undo_dir: PathBuf,
    pub(super) grants_base: PathBuf,
    pub(super) client: HelperClient,
    shutdown_tx: watch::Sender<bool>,
    server_task: tokio::task::JoinHandle<Result<(), String>>,
  }

  #[derive(Debug)]
  pub(super) struct MockHelperOsAuth(
    pub(super) Result<justfixit_agent::agent::elevated_runner::OsAuthOutcome, &'static str>,
  );

  impl justfixit_agent::agent::elevated_runner::OsAuthPrompter for MockHelperOsAuth {
    fn prompt_for_elevation<'a>(
      &'a self,
      _package_id: &'a str,
      _caller_id: &'a str,
      _reason: &'a str,
    ) -> std::pin::Pin<
      Box<
        dyn Future<Output = Result<justfixit_agent::agent::elevated_runner::OsAuthOutcome, String>>
          + Send
          + 'a,
      >,
    > {
      let res = self.0.map_err(str::to_string);
      Box::pin(async move { res })
    }
  }

  impl RunningHelper {
    pub(super) async fn start(vk_hex: Option<String>, limits: HelperRuntimeLimits) -> Self {
      Self::start_with_os_auth(
        vk_hex,
        limits,
        Some(std::sync::Arc::new(MockHelperOsAuth(Ok(
          justfixit_agent::agent::elevated_runner::OsAuthOutcome::Authorized,
        )))),
      )
      .await
    }

    pub(super) async fn start_with_os_auth(
      vk_hex: Option<String>,
      limits: HelperRuntimeLimits,
      os_auth_prompter_override: Option<
        std::sync::Arc<dyn justfixit_agent::agent::elevated_runner::OsAuthPrompter>,
      >,
    ) -> Self {
      let dir = tempfile::TempDir::new().unwrap();
      #[cfg(unix)]
      let endpoint = dir
        .path()
        .join("helper.sock")
        .to_string_lossy()
        .into_owned();
      #[cfg(windows)]
      let endpoint = format!(r"\\.\pipe\justfixit-helper-test-{}", uuid::Uuid::new_v4());

      let undo_dir = dir.path().join("undo-store");
      std::fs::create_dir_all(&undo_dir).unwrap();
      let grants_base = dir.path().join("grants-home");

      let (shutdown_tx, shutdown_rx) = watch::channel(false);
      let server_cfg = HelperServerConfig {
        endpoint: endpoint.clone(),
        undo_base_dir: undo_dir.clone(),
        trusted_key_override: vk_hex,
        os_auth_prompter_override,
        consent_grants_base_dir_override: Some(grants_base.clone()),
        production_mode: false,
        limits: limits.clone(),
      };
      let server_task =
        tokio::spawn(async move { run_helper_server(server_cfg, shutdown_rx).await });

      let client = HelperClient::for_test_endpoint_with_limits(endpoint.clone(), limits)
        .expect("valid limits");
      let mut ready = false;
      for _ in 0..40 {
        if client.is_available().await {
          ready = true;
          break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
      }
      assert!(ready, "helper server failed to become ready at {endpoint}");

      Self {
        _dir: dir,
        endpoint,
        undo_dir,
        grants_base,
        client,
        shutdown_tx,
        server_task,
      }
    }

    pub(super) fn mint_and_persist_interactive_proof(
      &self,
      package_id: &str,
      content_hash: &str,
      step_indices: Option<Vec<usize>>,
    ) -> justfixit_agent::agent::helper_ipc::ElevatedConsentProof {
      use justfixit_agent::agent::elevated_runner::write_consent_grant_receipt;
      use justfixit_agent::agent::helper_ipc::ElevatedConsentProof;
      use justfixit_agent::agent::snapshot::BackupScope;

      #[cfg(unix)]
      let caller_id = {
        use std::os::unix::fs::MetadataExt;
        let uid = std::fs::metadata(&self.undo_dir).unwrap().uid();
        format!("uid:{uid}")
      };
      #[cfg(not(unix))]
      let caller_id = justfixit_agent::fix::privilege::PrivilegeEscalation::current_user_sid()
        .map(|s| format!("sid:{s}"))
        .unwrap_or_else(|_| "sid:S-1-5-21-1000".to_string());

      let proof = ElevatedConsentProof::mint_interactive(
        caller_id,
        package_id.into(),
        content_hash.into(),
        step_indices,
        BackupScope::FullMachine,
        format!("prop:{package_id}"),
        ElevatedConsentProof::sha384_hex("helper-consent-token"),
      );
      write_consent_grant_receipt(&self.grants_base, &proof).unwrap();
      proof
    }

    pub(super) async fn stop(self) {
      let _ = self.shutdown_tx.send(true);
      let joined = tokio::time::timeout(Duration::from_secs(3), self.server_task)
        .await
        .expect("helper server did not shut down within 3s")
        .expect("helper server task panicked");
      assert!(
        joined.is_ok(),
        "helper server exited with error: {joined:?}"
      );
    }
  }
}

#[tokio::test]
async fn helper_executes_signed_pure_system_package_and_rolls_back_own_sys_handle() {
  use helper_ipc_harness::{RunningHelper, sign_pkg};
  use justfixit_agent::ExecutionStatus;
  use justfixit_agent::agent::helper_ipc::{HelperRuntimeLimits, SYS_UNDO_PREFIX};

  let (pkg_json, content_hash, vk_hex) = sign_pkg(json!({
    "jfx_version": "1.0",
    "package_id": "com.justfixit.test.helper-roundtrip",
    "version": "1.0.0",
    "execution": {
      "steps": [
        { "step": 1, "op": "LOG 'helper verified'", "on_fail": "ABORT" },
        { "step": 2, "op": "IF CHECK_FILE '/nonexistent/justfixit-helper-guard'", "on_fail": "CONTINUE" },
        { "step": 3, "op": "STOP_SERVICE 'nonexistent-service-guard'", "on_fail": "ABORT" },
        { "step": 4, "op": "END_IF", "on_fail": "CONTINUE" }
      ]
    },
    "rollback": {
      "steps": [
        { "step": 1, "op": "LOG 'helper rollback executed'", "on_fail": "CONTINUE" }
      ]
    }
  }));

  let helper = RunningHelper::start(Some(vk_hex), HelperRuntimeLimits::default()).await;
  let (supports_scope, requires_consent) = helper
    .client
    .probe_capabilities()
    .await
    .expect("helper health probe must succeed");
  assert!(supports_scope && requires_consent);

  let proof = helper.mint_and_persist_interactive_proof(
    "com.justfixit.test.helper-roundtrip",
    &content_hash,
    None,
  );
  let outcome = helper
    .client
    .execute_signed_package(pkg_json.clone(), content_hash.clone(), None, proof.clone())
    .await
    .expect("valid signed pure-system package must execute cleanly");
  assert_eq!(outcome.status, ExecutionStatus::Success);
  assert!(outcome.steps_completed >= 1);

  // Replaying the same consent proof nonce MUST fail closed.
  let replay_err = helper
    .client
    .execute_signed_package(pkg_json.clone(), content_hash.clone(), None, proof)
    .await
    .expect_err("replayed consent proof must be rejected fail-closed");
  assert!(replay_err.contains("replay"), "got: {replay_err}");

  let sys_handle = outcome
    .undo_handle
    .as_deref()
    .expect("package with rollback steps must return a sys: undo handle");
  assert!(
    sys_handle.starts_with(SYS_UNDO_PREFIX),
    "expected sys: prefix, got {sys_handle}"
  );
  let bare_handle = sys_handle
    .strip_prefix(SYS_UNDO_PREFIX)
    .expect("sys: prefix");
  let undo_res = helper
    .client
    .rollback_by_handle(bare_handle.to_string())
    .await
    .expect("authorized caller must be able to roll back its own helper undo handle");
  assert!(
    !undo_res.rollback_steps.is_empty() && undo_res.cleanup_failures.is_empty(),
    "rollback step must have executed cleanly: {undo_res:?}"
  );

  // Pure-system packages MUST reject arbitrary step slices.
  let slice_proof = helper.mint_and_persist_interactive_proof(
    "com.justfixit.test.helper-roundtrip",
    &content_hash,
    Some(vec![1]),
  );
  let err = helper
    .client
    .execute_signed_package(pkg_json, content_hash, Some(vec![1]), slice_proof)
    .await
    .expect_err("step_indices slice on pure-system package must be rejected");
  assert!(
    err.contains("pure-system") || err.contains("must not be sliced"),
    "got: {err}"
  );

  helper.stop().await;
}

#[tokio::test]
async fn helper_rejects_hash_mismatch_and_tampered_signature_fail_closed() {
  use helper_ipc_harness::{RunningHelper, sign_pkg};
  use justfixit_agent::agent::helper_ipc::HelperRuntimeLimits;

  let (pkg_json, content_hash, vk_hex) = sign_pkg(json!({
    "jfx_version": "1.0",
    "package_id": "com.justfixit.test.helper-integrity",
    "version": "1.0.0",
    "execution": {
      "steps": [
        { "step": 1, "op": "LOG 'helper integrity'", "on_fail": "ABORT" },
        { "step": 2, "op": "IF CHECK_FILE '/nonexistent/justfixit-helper-guard'", "on_fail": "CONTINUE" },
        { "step": 3, "op": "STOP_SERVICE 'nonexistent-service-guard'", "on_fail": "ABORT" },
        { "step": 4, "op": "END_IF", "on_fail": "CONTINUE" }
      ]
    },
    "rollback": { "steps": [] }
  }));

  let helper = RunningHelper::start(Some(vk_hex), HelperRuntimeLimits::default()).await;

  let wrong_hash = format!("sha256:{}", "0".repeat(64));
  let proof_wrong_hash = helper.mint_and_persist_interactive_proof(
    "com.justfixit.test.helper-integrity",
    &wrong_hash,
    None,
  );
  let err = helper
    .client
    .execute_signed_package(pkg_json.clone(), wrong_hash, None, proof_wrong_hash)
    .await
    .expect_err("hash mismatch must fail closed");
  assert!(
    err.contains("expected-content-hash") || err.contains("package substitution"),
    "got: {err}"
  );

  let tampered = pkg_json.replace("helper integrity", "tampered payload");
  let proof_tampered = helper.mint_and_persist_interactive_proof(
    "com.justfixit.test.helper-integrity",
    &content_hash,
    None,
  );
  let err = helper
    .client
    .execute_signed_package(tampered, content_hash, None, proof_tampered)
    .await
    .expect_err("tampered package must fail closed");
  assert!(err.contains("signature verification failed"), "got: {err}");

  helper.stop().await;
}

#[tokio::test]
async fn helper_rejects_cherry_picked_slice_and_executes_exact_system_batch() {
  use helper_ipc_harness::{RunningHelper, sign_pkg};
  use justfixit_agent::ExecutionStatus;
  use justfixit_agent::agent::helper_ipc::HelperRuntimeLimits;

  let (mixed_json, mixed_hash, vk_hex) = sign_pkg(json!({
    "jfx_version": "1.0",
    "package_id": "com.justfixit.test.helper-mixed",
    "version": "1.0.0",
    "execution": {
      "steps": [
        { "step": 1, "op": "CLEAR_TEMP_FILES", "on_fail": "CONTINUE" },
        { "step": 2, "op": "IF CHECK_FILE '/nonexistent/justfixit-helper-guard'", "on_fail": "CONTINUE" },
        { "step": 3, "op": "STOP_SERVICE 'nonexistent-service-guard'", "on_fail": "ABORT" },
        { "step": 4, "op": "END_IF", "on_fail": "CONTINUE" }
      ]
    },
    "rollback": { "steps": [] }
  }));

  let helper = RunningHelper::start(Some(vk_hex), HelperRuntimeLimits::default()).await;

  let p1 =
    helper.mint_and_persist_interactive_proof("com.justfixit.test.helper-mixed", &mixed_hash, None);
  let err = helper
    .client
    .execute_signed_package(mixed_json.clone(), mixed_hash.clone(), None, p1)
    .await
    .expect_err("full mixed package must be rejected by helper");
  assert!(err.contains("not pure-system elevatable"), "got: {err}");

  let p2 = helper.mint_and_persist_interactive_proof(
    "com.justfixit.test.helper-mixed",
    &mixed_hash,
    Some(vec![1, 2, 3, 4]),
  );
  let err = helper
    .client
    .execute_signed_package(
      mixed_json.clone(),
      mixed_hash.clone(),
      Some(vec![1, 2, 3, 4]),
      p2,
    )
    .await
    .expect_err("slice containing user-profile step must be rejected");
  assert!(
    err.contains("exact") || err.contains("not pure-system"),
    "got: {err}"
  );

  // Guard-bypassing cherry-pick `[3]` (omitting IF guard at step 2) MUST be rejected.
  let p3 = helper.mint_and_persist_interactive_proof(
    "com.justfixit.test.helper-mixed",
    &mixed_hash,
    Some(vec![3]),
  );
  let err = helper
    .client
    .execute_signed_package(mixed_json.clone(), mixed_hash.clone(), Some(vec![3]), p3)
    .await
    .expect_err("cherry-picked slice bypassing IF guard must be rejected");
  assert!(
    err.contains("exact") || err.contains("canonical"),
    "got: {err}"
  );

  let p4 = helper.mint_and_persist_interactive_proof(
    "com.justfixit.test.helper-mixed",
    &mixed_hash,
    Some(vec![2, 3, 4]),
  );
  let slice_out = helper
    .client
    .execute_signed_package(mixed_json, mixed_hash, Some(vec![2, 3, 4]), p4)
    .await
    .expect("exact canonical SystemBatch slice of mixed signed package must succeed");
  assert_eq!(slice_out.status, ExecutionStatus::Success);

  helper.stop().await;
}

#[tokio::test]
async fn helper_enforces_tier3_os_auth_and_background_tier1_settings_opt_in() {
  use helper_ipc_harness::{MockHelperOsAuth, RunningHelper, sign_pkg};
  use justfixit_agent::ExecutionStatus;
  use justfixit_agent::agent::elevated_runner::{OsAuthOutcome, write_consent_grant_receipt};
  use justfixit_agent::agent::helper_ipc::{ElevatedConsentProof, HelperRuntimeLimits};
  use justfixit_agent::agent::snapshot::BackupScope;

  let (tier3_json, tier3_hash, tier3_vk) = sign_pkg(json!({
    "jfx_version": "1.0",
    "package_id": "com.justfixit.test.helper-tier3-deny",
    "version": "1.0.0",
    "execution": {
      "steps": [
        { "step": 1, "op": "LOG 'tier3 d3 check'", "on_fail": "ABORT" },
        { "step": 2, "op": "IF CHECK_FILE '/nonexistent/justfixit-helper-guard'", "on_fail": "CONTINUE" },
        { "step": 3, "op": "STOP_SERVICE 'nonexistent-service-guard'", "on_fail": "ABORT" },
        { "step": 4, "op": "END_IF", "on_fail": "CONTINUE" }
      ]
    },
    "rollback": { "steps": [] }
  }));

  let deny_helper = RunningHelper::start_with_os_auth(
    Some(tier3_vk),
    HelperRuntimeLimits::default(),
    Some(std::sync::Arc::new(MockHelperOsAuth(Ok(
      OsAuthOutcome::Denied,
    )))),
  )
  .await;
  let deny_proof = deny_helper.mint_and_persist_interactive_proof(
    "com.justfixit.test.helper-tier3-deny",
    &tier3_hash,
    None,
  );
  let err = deny_helper
    .client
    .execute_signed_package(tier3_json, tier3_hash, None, deny_proof)
    .await
    .expect_err("declined OS-native authorization must fail closed over helper IPC");
  assert!(
    err.contains("OS-native authorization declined"),
    "got: {err}"
  );
  deny_helper.stop().await;

  let (bg_json, bg_hash, bg_vk) = sign_pkg(json!({
    "jfx_version": "1.0",
    "package_id": "com.justfixit.test.helper-bg-tier1",
    "version": "1.0.0",
    "metadata": {
      "risk_level": "low",
      "safety_tier": "auto"
    },
    "execution": {
      "steps": [
        { "step": 1, "op": "LOG 'bg tier1 check'", "on_fail": "ABORT" },
        { "step": 2, "op": "IF CHECK_FILE '/nonexistent/justfixit-helper-guard'", "on_fail": "CONTINUE" },
        { "step": 3, "op": "START_SERVICE 'nonexistent-service-guard'", "on_fail": "ABORT" },
        { "step": 4, "op": "END_IF", "on_fail": "CONTINUE" }
      ]
    },
    "rollback": { "steps": [] }
  }));
  let bg_helper = RunningHelper::start_with_os_auth(
    Some(bg_vk),
    HelperRuntimeLimits::default(),
    Some(std::sync::Arc::new(MockHelperOsAuth(Err(
      "OS prompt must not run for Tier-1 Auto BackgroundTier1",
    )))),
  )
  .await;

  #[cfg(unix)]
  let caller_id = {
    use std::os::unix::fs::MetadataExt;
    format!(
      "uid:{}",
      std::fs::metadata(&bg_helper.undo_dir).unwrap().uid()
    )
  };
  #[cfg(not(unix))]
  let caller_id = justfixit_agent::fix::privilege::PrivilegeEscalation::current_user_sid()
    .map(|s| format!("sid:{s}"))
    .unwrap_or_else(|_| "sid:S-1-5-21-1000".to_string());

  let bg_proof_off = ElevatedConsentProof::mint_background_tier1(
    caller_id.clone(),
    "com.justfixit.test.helper-bg-tier1".into(),
    bg_hash.clone(),
    None,
    BackupScope::FullMachine,
    "1.0".into(),
    "2026-12-13T12:00:00Z".into(),
  );
  write_consent_grant_receipt(&bg_helper.grants_base, &bg_proof_off).unwrap();
  let err_off = bg_helper
    .client
    .execute_signed_package(bg_json.clone(), bg_hash.clone(), None, bg_proof_off)
    .await
    .expect_err("BackgroundTier1 with missing settings.json must fail closed");
  assert!(
    err_off.contains("background_auto_fix_enabled"),
    "got: {err_off}"
  );

  std::fs::write(
    bg_helper.grants_base.join("settings.json"),
    br#"{"background_auto_fix_enabled":true,"background_auto_fix_consent_at":"2026-12-13T12:00:00Z","background_auto_fix_policy_version":"1.0"}"#,
  )
  .unwrap();
  let bg_proof_on = ElevatedConsentProof::mint_background_tier1(
    caller_id,
    "com.justfixit.test.helper-bg-tier1".into(),
    bg_hash.clone(),
    None,
    BackupScope::FullMachine,
    "1.0".into(),
    "2026-12-13T12:00:00Z".into(),
  );
  write_consent_grant_receipt(&bg_helper.grants_base, &bg_proof_on).unwrap();
  let ok_bg = bg_helper
    .client
    .execute_signed_package(bg_json, bg_hash, None, bg_proof_on)
    .await
    .expect("BackgroundTier1 with enabled settings.json must succeed");
  assert_eq!(ok_bg.status, ExecutionStatus::Success);
  bg_helper.stop().await;
}

#[tokio::test]
async fn helper_rejects_unknown_and_cross_caller_rollback_handles_fail_closed() {
  use helper_ipc_harness::RunningHelper;
  use justfixit_agent::agent::helper_ipc::HelperRuntimeLimits;
  use justfixit_agent::fix::file_undo;

  let helper = RunningHelper::start(None, HelperRuntimeLimits::default()).await;

  // 1. Unknown handle rejected fail-closed.
  let err = helper
    .client
    .rollback_by_handle("never-registered-handle".into())
    .await
    .expect_err("unknown system undo handle must be rejected");
  assert!(err.contains("not found"), "got: {err}");

  // 2. Path traversal handle rejected fail-closed.
  let err = helper
    .client
    .rollback_by_handle("../escape".into())
    .await
    .expect_err("traversal handle must be rejected");
  assert!(err.contains("invalid"), "got: {err}");

  // 3. Cross-caller ownership check: register a handle owned by a different caller.
  let foreign_caller = if cfg!(windows) {
    "sid:S-1-5-21-0-0-0-99999"
  } else {
    "uid:4294967294"
  };
  let foreign_handle = file_undo::register_with_metadata(
    &helper.undo_dir,
    None,
    None,
    Vec::new(),
    vec!["LOG 'foreign rollback'".to_string()],
    Vec::new(),
    Some(foreign_caller.to_string()),
  )
  .expect("register foreign undo record");

  // Only non-admin callers are blocked by cross-caller isolation; root/SYSTEM
  // retains administrative rollback authority.
  if !justfixit_agent::fix::privilege::PrivilegeEscalation::is_process_elevated() {
    let err = helper
      .client
      .rollback_by_handle(foreign_handle)
      .await
      .expect_err("non-admin caller must not roll back another caller's undo handle");
    assert!(err.contains("caller identity mismatch"), "got: {err}");
  }

  helper.stop().await;
}

#[tokio::test]
async fn helper_enforces_read_timeout_per_caller_cap_and_config_validation() {
  use helper_ipc_harness::{RunningHelper, connect_raw};
  use justfixit_agent::agent::helper_ipc::{
    HelperRuntimeLimits, HelperServerConfig, run_helper_server,
  };
  use std::time::Duration;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};

  // 1. Invalid runtime limits fail closed before binding.
  let bad_limits = HelperRuntimeLimits {
    read_timeout: Duration::ZERO,
    ..HelperRuntimeLimits::default()
  };
  let (_tx, rx) = tokio::sync::watch::channel(false);
  let bad_cfg = HelperServerConfig {
    endpoint: "/nonexistent/ignored.sock".into(),
    undo_base_dir: std::path::PathBuf::from("/nonexistent/undo"),
    trusted_key_override: None,
    os_auth_prompter_override: None,
    consent_grants_base_dir_override: None,
    production_mode: false,
    limits: bad_limits,
  };
  let err = run_helper_server(bad_cfg, rx)
    .await
    .expect_err("zero read_timeout must fail validation");
  assert!(err.contains("read_timeout"), "got: {err}");

  // 2. Tight validated limits: 200ms read timeout, 2 connections per caller, 2 KiB max request.
  let limits = HelperRuntimeLimits {
    max_request_bytes: 2048,
    max_concurrent_connections: 4,
    max_per_caller_connections: 2,
    read_timeout: Duration::from_millis(200),
    connect_timeout: Duration::from_secs(2),
    exec_timeout: Duration::from_secs(10),
    shutdown_drain: Duration::from_secs(2),
    ..HelperRuntimeLimits::default()
  };
  let helper = RunningHelper::start(None, limits).await;

  // 3. Stalled client times out cleanly without wedging subsequent Health probes.
  {
    let mut stalled = connect_raw(&helper.endpoint).await;
    let mut resp = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), stalled.read_to_end(&mut resp)).await;
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(
      resp_str.contains("timed out"),
      "stalled client should receive read timeout error, got: {resp_str}"
    );
  }

  // 4. Oversized frame exceeding max_request_bytes (2048) rejected fail-closed.
  {
    let mut oversized = connect_raw(&helper.endpoint).await;
    let payload = format!("{{\"op\":\"{}\"}}\n", "x".repeat(3000));
    let _ = oversized.write_all(payload.as_bytes()).await;
    let mut over_resp = Vec::new();
    let _ = tokio::time::timeout(
      Duration::from_secs(2),
      oversized.read_to_end(&mut over_resp),
    )
    .await;
    let over_str = String::from_utf8_lossy(&over_resp);
    assert!(
      over_str.contains("exceeds maximum size"),
      "oversized request must fail closed, got: {over_str}"
    );
  }

  // 5. Per-caller connection cap (2): hold 2 silent connections open; 3rd is dropped
  // immediately by accept loop, and once released, Health succeeds again.
  {
    let hold1 = connect_raw(&helper.endpoint).await;
    let hold2 = connect_raw(&helper.endpoint).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
      !helper.client.is_available().await,
      "3rd concurrent connection from same caller must be rejected at cap=2"
    );
    drop(hold1);
    drop(hold2);
    tokio::time::sleep(Duration::from_millis(260)).await;
  }

  // Server remains completely healthy after timeout, oversized frame, and cap saturation.
  assert!(
    helper.client.is_available().await,
    "helper must remain responsive after abusive clients disconnect"
  );

  helper.stop().await;
}

#[tokio::test]
async fn helper_rolls_back_windows_vss_braced_guid_undo_handle() {
  use helper_ipc_harness::RunningHelper;
  use justfixit_agent::agent::helper_ipc::{HelperRuntimeLimits, SYS_UNDO_PREFIX};
  use justfixit_agent::fix::file_undo;

  let helper = RunningHelper::start(None, HelperRuntimeLimits::default()).await;

  // Windows WMI `Win32_ShadowCopy::Create` returns GUID handles wrapped in
  // curly braces (`{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`). Register a record
  // using an explicit braced-GUID system_snapshot handle and prove the helper
  // validates and rolls it back end-to-end.
  let vss_guid = "{bc718ef5-da70-49fd-bce2-c650f9676422}";
  let caller_id = justfixit_agent::agent::helper_ipc::current_caller_canonical_id_for_test()
    .expect("resolve test caller identity");

  let registered = file_undo::register_with_metadata(
    &helper.undo_dir,
    None,
    Some(vss_guid),
    Vec::new(),
    vec!["LOG 'vss braced guid rollback ok'".to_string()],
    Vec::new(),
    Some(caller_id),
  )
  .expect("register braced-GUID undo record");
  assert_eq!(registered, vss_guid);

  let undo_res = helper
    .client
    .rollback_by_handle(format!("{SYS_UNDO_PREFIX}{vss_guid}"))
    .await
    .expect("helper must accept and roll back Windows VSS braced-GUID sys:{GUID} handle");
  assert!(
    !undo_res.rollback_steps.is_empty() && undo_res.cleanup_failures.is_empty(),
    "expected clean rollback execution for braced-GUID handle, got: {undo_res:?}"
  );

  helper.stop().await;
}
