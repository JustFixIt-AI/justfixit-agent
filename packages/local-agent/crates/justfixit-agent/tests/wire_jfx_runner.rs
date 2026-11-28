//! Isolated integration tests for the unified Wire JFX 1.0 runner (`agent/jfx_runner.rs`).
//!
//! Runs in its own test binary so live execution (`dry_run = false`) never races
//! the unit-test `BACKUP_DETECTION_CALLS` counter in `agent::executor`, and
//! creates its temporary workspace inside `$HOME` so `FileBackup` confinement
//! passes on macOS, Windows, and Linux CI alike.

#![allow(clippy::unwrap_used, clippy::panic, clippy::uninlined_format_args)]

use ed25519_dalek::{Signer, SigningKey};
use justfixit_agent::ExecutionStatus;
use justfixit_agent::agent::executor::ExecutionGates;
use justfixit_agent::agent::fix_flow::{self, FixFlowError};
use justfixit_agent::agent::jfx_runner::execute_wire_package_gated;
use justfixit_agent::cache::PackageCache;
use justfixit_jfx::LoadedPackage;
use serde_json::json;

fn home_tempdir() -> tempfile::TempDir {
  let home = dirs::home_dir().expect("home dir must exist");
  tempfile::Builder::new()
    .prefix(".justfixit-wire-test-")
    .tempdir_in(home)
    .expect("create tempdir in home")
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
  let dir = home_tempdir();
  let cfg_path = dir.path().join("app.conf");
  let bak_path = dir.path().join("app.conf.bak");
  let copy_path = dir.path().join("app.copy");
  let missing_path = dir.path().join("nonexistent.txt");
  std::fs::write(&cfg_path, "mode=broken\nother=keep\n").unwrap();

  let loaded = loaded_from_steps(&json!([
    { "step": 1, "op": format!("BACKUP_FILE '{}' '{}'", cfg_path.display(), bak_path.display()) },
    { "step": 2, "op": format!("MODIFY_CONFIG '{}' mode fixed", cfg_path.display()) },
    { "step": 3, "op": format!("COPY_FILE '{}' '{}'", cfg_path.display(), copy_path.display()) },
    { "step": 4, "op": format!("CHECK_FILE '{}'", missing_path.display()), "on_fail": "CONTINUE" },
    { "step": 5, "op": format!("DELETE_FILE '{}'", copy_path.display()) },
    { "step": 6, "op": "LOG 'done with quotes '\'' ok'" }
  ]));

  let outcome = execute_wire_package_gated(&loaded, &ExecutionGates::none(), false)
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
  let dir = home_tempdir();
  let test_file = dir.path().join("native-check.txt");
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
  let outcome = execute_wire_package_gated(&loaded, &ExecutionGates::none(), false)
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
