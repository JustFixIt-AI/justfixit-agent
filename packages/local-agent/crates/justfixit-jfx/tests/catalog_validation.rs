//! Catalog CI gate (#205): validates every core Windows and macOS catalog
//! `.jfx` fixture (every package referenced by Windows and macOS scanners plus
//! core generic/vendor packages) through `load_from_bytes`,
//! `validator::validate_package`, `JfxExecutionPlan::from_raw`, platform-specific
//! `preflight` (both `WindowsTranslator` and `MacosTranslator` on every OS), and
//! host-OS `dry_run_package`.

#![allow(clippy::unwrap_used, clippy::print_stderr)]

use std::fs;
use std::path::Path;

use justfixit_jfx::dry_run::dry_run_package;
use justfixit_jfx::interpreter::JfxExecutionPlan;
use justfixit_jfx::load_verified;
use justfixit_jfx::platform::macos::MacosTranslator;
use justfixit_jfx::platform::windows::WindowsTranslator;
use justfixit_jfx::platform::{PlatformTranslator, detect_platform};
use justfixit_jfx::preflight::preflight;
use justfixit_jfx::validator::validate_package;

/// Core Windows and macOS catalog packages (Windows first, macOS second).
/// Every scanner-emitted `fix_package_id` for Windows and macOS MUST be listed here.
const CORE_CATALOG_FIXTURES: &[&str] = &[
  // Windows core (scanner-mapped + vendor)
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
  // macOS core (scanner-mapped + vendor)
  "experimental/com.generic/macos-dns.flush/1.0.0.jfx",
  "experimental/com.generic/macos-wifi.fix/1.0.0.jfx",
  "vendor/com.apple/spotlight.rebuild/1.0.0.jfx",
  "vendor/com.apple/macos-storage.reclaimer/1.0.0.jfx",
];

#[test]
fn core_windows_and_macos_catalog_fixtures_validate_and_dry_run() {
  let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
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
    fs::read_to_string(repo_root.join("config/trust/jfx-production-public-key.hex"))
      .expect("read production JFX public key")
      .trim()
      .to_string();

  let win_translator = WindowsTranslator;
  let mac_translator = MacosTranslator;
  let host_os = detect_platform().platform_name();

  let mut failures: Vec<(String, Vec<String>)> = Vec::new();

  for rel in CORE_CATALOG_FIXTURES {
    let path = fixtures_dir.join(rel);
    let mut errs = Vec::new();

    let bytes = match fs::read(&path) {
      Ok(b) => b,
      Err(e) => {
        failures.push(((*rel).to_string(), vec![format!("read failed: {e}")]));
        continue;
      }
    };

    let loaded = match load_verified(&bytes, &trusted_pub_hex) {
      Ok(p) => p,
      Err(e) => {
        failures.push(((*rel).to_string(), vec![format!("load_verified: {e}")]));
        continue;
      }
    };

    match validate_package(&loaded.raw) {
      Ok(res) if !res.is_valid => {
        for err in res.errors {
          errs.push(format!("validate_package: {err}"));
        }
      }
      Err(e) => errs.push(format!("validate_package error: {e}")),
      Ok(_) => {}
    }

    match JfxExecutionPlan::from_raw(&loaded.raw) {
      Ok(plan) => {
        if plan.steps.is_empty() {
          errs.push("JfxExecutionPlan has 0 steps".into());
        }
      }
      Err(e) => errs.push(format!("JfxExecutionPlan::from_raw: {e}")),
    }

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

    for plat in &platforms {
      let translator: &dyn PlatformTranslator = match plat.as_str() {
        "windows" => &win_translator,
        "macos" => &mac_translator,
        _ => continue,
      };
      let report = preflight(&loaded, translator);
      if !report.passed {
        for e in report.errors {
          errs.push(format!("preflight[{plat}]: {}: {}", e.code, e.message));
        }
      }
    }

    // Dry-run translates using the current host OS translator, so assert zero
    // validation errors for every package targeting the current host OS.
    if platforms.iter().any(|p| p == host_os) {
      let dry = dry_run_package(&loaded);
      if !dry.valid || !dry.validation_errors.is_empty() {
        for e in dry.validation_errors {
          errs.push(format!("dry_run[{host_os}]: {e}"));
        }
      }
    }

    if !errs.is_empty() {
      failures.push(((*rel).to_string(), errs));
    }
  }

  if !failures.is_empty() {
    for (rel, errs) in &failures {
      eprintln!("FAILED {rel}:");
      for e in errs {
        eprintln!("  - {e}");
      }
    }
    panic!(
      "{} of {} core catalog fixtures failed validation",
      failures.len(),
      CORE_CATALOG_FIXTURES.len()
    );
  }
}

#[test]
fn stat_only_checks_block_credential_symlinks_traversals_and_hives() {
  let make_pkg = |op: &str| {
    serde_json::json!({
      "jfx_version": "1.0",
      "package_id": "com.test.stat-check",
      "version": "1.0.0",
      "metadata": {
        "name": "Stat Check",
        "description": "Security regression test",
        "platform": ["macos", "windows"],
        "category": "security",
        "risk_level": "low"
      },
      "execution": {
        "steps": [{ "step": 1, "op": op, "on_fail": "LOG_WARNING" }]
      },
      "rollback": {
        "steps": [{ "step": 1, "op": "LOG 'done'", "on_fail": "CONTINUE" }]
      },
      "verification": {
        "success_criteria": ["CHECK_DISK space / 1 == true"]
      }
    })
  };

  for bad_op in [
    "CHECK_FILE exists '/etc/shadow'",
    "CHECK_FILE exists '/etc/./sudoers.d/admin'",
    "CHECK_FILE exists '../../etc/./shadow'",
    "CHECK_FILE exists 'D:/Windows/System32/config/SAM'",
    "CHECK_FILE exists '//localhost/c$/Windows/System32/config/SAM'",
    "CHECK_FILE exists '~/.ssh/id_rsa'",
    "VERIFY CHECK_DNS example.com == $(id)",
  ] {
    let res = validate_package(&make_pkg(bad_op)).unwrap();
    assert!(!res.is_valid, "expected `{bad_op}` to be rejected");
  }

  #[cfg(unix)]
  {
    let tmp = tempfile::TempDir::new().unwrap();
    let link = tmp.path().join("shadow_link");
    std::os::unix::fs::symlink("/etc/shadow", &link).unwrap();
    let op = format!("CHECK_FILE exists '{}'", link.display());
    let res = validate_package(&make_pkg(&op)).unwrap();
    assert!(
      !res.is_valid,
      "symlink to /etc/shadow must be rejected for CHECK_FILE"
    );
  }

  // ON_FAIL LOG_WARNING must parse and validate cleanly
  let ok_res = validate_package(&make_pkg("FLUSH_DNS ON_FAIL LOG_WARNING")).unwrap();
  assert!(
    ok_res.is_valid,
    "expected ON_FAIL LOG_WARNING to validate: {:?}",
    ok_res.errors
  );
}
