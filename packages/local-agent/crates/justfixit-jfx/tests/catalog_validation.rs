//! Catalog CI gate (#205): validates every core Windows and macOS catalog
//! `.jfx` fixture (every package referenced by Windows and macOS scanners plus
//! core generic/vendor packages) through `load_from_bytes`,
//! `validator::validate_package`, `JfxExecutionPlan::from_raw`, platform-specific
//! `preflight` (both `WindowsTranslator` and `MacosTranslator` on every OS), and
//! host-OS `dry_run_package`.

#![allow(clippy::unwrap_used, clippy::print_stderr)]

use std::fs;
use std::path::Path;

use justfixit_jfx::dry_run::{dry_run_package, dry_run_with_translator};
use justfixit_jfx::interpreter::JfxExecutionPlan;
use justfixit_jfx::parser::parse_operation;
use justfixit_jfx::platform::linux::LinuxTranslator;
use justfixit_jfx::platform::macos::MacosTranslator;
use justfixit_jfx::platform::windows::WindowsTranslator;
use justfixit_jfx::platform::{PlatformTranslator, detect_platform};
use justfixit_jfx::preflight::preflight;
use justfixit_jfx::validator::validate_package;
use justfixit_jfx::{
  HybridPublicKeyV2, LoaderError, SignatureVerificationPolicy, load_verified,
  load_verified_hybrid_v2, load_verified_with_policy,
};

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
  "vendor/com.microsoft/office.repair-install/1.0.0.jfx",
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

fn walk_jfx_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
  let Ok(entries) = fs::read_dir(dir) else {
    return;
  };
  for entry in entries.flatten() {
    let p = entry.path();
    if p.is_dir() {
      walk_jfx_files(&p, out);
    } else if p.extension().and_then(|e| e.to_str()) == Some("jfx") {
      out.push(p);
    }
  }
}

/// Rejects catalog operations that violate shipped-catalog safety invariants:
/// - `RUN_COMMAND` (arbitrary shell commands are forbidden in shipped catalog fixtures)
/// - `STOP_SERVICE` / `RESTART_SERVICE` on Windows `Dnscache` (non-stoppable protected service,
///   Win32 1052; fixtures must use `START_SERVICE 'Dnscache'` + `FLUSH_DNS`).
fn check_forbidden_catalog_op(section: &str, idx: usize, op_text: &str, errs: &mut Vec<String>) {
  if op_text
    .split_whitespace()
    .any(|w| w.eq_ignore_ascii_case("RUN_COMMAND"))
  {
    errs.push(format!("{section}[{idx}]: forbidden `RUN_COMMAND` op"));
  }
  // Windows `Dnscache` is a non-stoppable protected service (Win32 1052);
  // packages must use `START_SERVICE 'Dnscache'` + `FLUSH_DNS`, never STOP/RESTART.
  // Raw `RUN_SYSTEM_TOOL 'launchctl'` (quoted, unquoted, or path-qualified) is
  // forbidden in favor of typed JFX service ops.
  let is_launchctl_tool = |raw_tool: &str| {
    let trimmed = raw_tool.trim().trim_matches(|c| c == '\'' || c == '"');
    let base = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    let stripped = base
      .strip_suffix(".exe")
      .or_else(|| base.strip_suffix(".EXE"))
      .unwrap_or(base);
    stripped.eq_ignore_ascii_case("launchctl")
  };
  if let Ok(parsed_op) = parse_operation(op_text) {
    if matches!(
      &parsed_op.operation,
      justfixit_jfx::operations::JfxOperation::StopService { name }
        | justfixit_jfx::operations::JfxOperation::RestartService { name }
        if name.trim().eq_ignore_ascii_case("Dnscache")
    ) {
      errs.push(format!(
        "{section}[{idx}]: non-stoppable Windows service `Dnscache` cannot be stopped/restarted; use `START_SERVICE 'Dnscache'` + `FLUSH_DNS`"
      ));
    }
    if let justfixit_jfx::operations::JfxOperation::RunSystemTool { tool, .. } =
      &parsed_op.operation
      && is_launchctl_tool(tool)
    {
      errs.push(format!(
        "{section}[{idx}]: raw `RUN_SYSTEM_TOOL 'launchctl'` forbidden; use typed JFX service ops"
      ));
    }
  } else {
    // Fail-closed fallback for malformed or lowercase `run_system_tool` strings
    // that fail `parse_operation` (e.g., lowercase op name or excess unquoted args).
    let mut tokens = op_text.split_whitespace();
    if tokens
      .next()
      .is_some_and(|op| op.eq_ignore_ascii_case("RUN_SYSTEM_TOOL"))
      && tokens.next().is_some_and(is_launchctl_tool)
    {
      errs.push(format!(
        "{section}[{idx}]: raw `RUN_SYSTEM_TOOL 'launchctl'` forbidden; use typed JFX service ops"
      ));
    }
  }
}

/// Phase 3 100% Catalog Gate: validates EVERY `.jfx` fixture in
/// `fixtures/structured/` for Ed25519 signature integrity, canonical JFX 1.0
/// syntax (zero legacy `params`/`args` step objects, zero `RUN_COMMAND`, zero
/// `STOP_SERVICE`/`RESTART_SERVICE` on non-stoppable `Dnscache` across all
/// sections), non-empty valid platform declarations, `validate_package`,
/// `JfxExecutionPlan::from_raw`, platform-specific `preflight`,
/// `dry_run_with_translator`, and rollback translation across every declared
/// platform (Windows/macOS/Linux) on every host OS.
#[test]
fn all_non_minecraft_structured_catalog_fixtures_validate_and_preflight() {
  let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
    .parent()
    .unwrap()
    .parent()
    .unwrap()
    .parent()
    .unwrap()
    .parent()
    .unwrap();
  let fixtures_dir = repo_root.join("fixtures/structured");
  let trusted_pub_hex =
    fs::read_to_string(repo_root.join("config/trust/jfx-production-public-key.hex"))
      .expect("read production JFX public key")
      .trim()
      .to_string();

  let mut all_files = Vec::new();
  walk_jfx_files(&fixtures_dir, &mut all_files);
  all_files.sort();

  let win_translator = WindowsTranslator;
  let mac_translator = MacosTranslator;
  let linux_translator = LinuxTranslator;

  let mut checked = 0usize;
  let mut failures: Vec<(String, Vec<String>)> = Vec::new();

  for path in all_files {
    let rel = path
      .strip_prefix(&fixtures_dir)
      .unwrap_or(&path)
      .to_string_lossy()
      .replace('\\', "/");
    checked += 1;
    let mut errs = Vec::new();

    let bytes = match fs::read(&path) {
      Ok(b) => b,
      Err(e) => {
        failures.push((rel, vec![format!("read failed: {e}")]));
        continue;
      }
    };

    let loaded = match load_verified(&bytes, &trusted_pub_hex) {
      Ok(p) => p,
      Err(e) => {
        failures.push((rel, vec![format!("load_verified: {e}")]));
        continue;
      }
    };

    // Enforce zero legacy `params`/`args` schemas, zero `RUN_COMMAND`, and zero
    // `STOP_SERVICE`/`RESTART_SERVICE` on non-stoppable `Dnscache` across every section.
    for section in [
      "/execution/steps",
      "/rollback/steps",
      "/execution/pre_flight",
      "/execution/post_flight",
      "/verification/success_criteria",
      "/verification/verification_steps",
      "/diagnostics/detection_rules",
      "/prerequisites",
    ] {
      if let Some(items) = loaded.raw.pointer(section).and_then(|v| v.as_array()) {
        for (idx, item) in items.iter().enumerate() {
          if item.get("params").is_some() {
            errs.push(format!(
              "{section}[{idx}]: legacy `params` schema forbidden"
            ));
          }
          if item.get("args").is_some() {
            errs.push(format!(
              "{section}[{idx}]: legacy `args` object schema forbidden"
            ));
          }
          if let Some(s) = item.as_str() {
            check_forbidden_catalog_op(section, idx, s, &mut errs);
          } else {
            for field in ["action", "op"] {
              if let Some(s) = item.get(field).and_then(|v| v.as_str()) {
                check_forbidden_catalog_op(section, idx, s, &mut errs);
              }
            }
          }
        }
      }
    }

    match validate_package(&loaded.raw) {
      Ok(res) if !res.is_valid => {
        for err in res.errors {
          errs.push(format!("validate_package: {err}"));
        }
      }
      Err(e) => errs.push(format!("validate_package error: {e}")),
      Ok(_) => {}
    }

    let parsed_plan = match JfxExecutionPlan::from_raw(&loaded.raw) {
      Ok(plan) => {
        if plan.steps.is_empty() {
          errs.push("JfxExecutionPlan has 0 steps".into());
        }
        Some(plan)
      }
      Err(e) => {
        errs.push(format!("JfxExecutionPlan::from_raw: {e}"));
        None
      }
    };

    let Some(raw_platforms) = loaded
      .raw
      .pointer("/metadata/platform")
      .and_then(|v| v.as_array())
    else {
      errs.push("missing /metadata/platform array".into());
      failures.push((rel, errs));
      continue;
    };
    if raw_platforms.is_empty() {
      errs.push("/metadata/platform array must not be empty".into());
    }

    let mut platforms = Vec::new();
    for (idx, p) in raw_platforms.iter().enumerate() {
      match p.as_str().map(str::to_lowercase) {
        Some(plat) if matches!(plat.as_str(), "windows" | "macos" | "linux") => {
          platforms.push(plat);
        }
        Some(unknown) => {
          errs.push(format!(
            "/metadata/platform[{idx}]: unknown platform `{unknown}`"
          ));
        }
        None => {
          errs.push(format!(
            "/metadata/platform[{idx}]: non-string platform entry"
          ));
        }
      }
    }

    for plat in &platforms {
      let translator: &dyn PlatformTranslator = match plat.as_str() {
        "windows" => &win_translator,
        "macos" => &mac_translator,
        "linux" => &linux_translator,
        _ => continue,
      };
      let report = preflight(&loaded, translator);
      if !report.passed {
        for e in report.errors {
          errs.push(format!("preflight[{plat}]: {}: {}", e.code, e.message));
        }
      }
      let dry = dry_run_with_translator(&loaded, translator);
      if !dry.valid || !dry.validation_errors.is_empty() {
        for e in dry.validation_errors {
          errs.push(format!("dry_run[{plat}]: {e}"));
        }
      }
      if let Some(plan) = &parsed_plan {
        for rb in &plan.rollback_steps {
          match parse_operation(&rb.op) {
            Ok(parsed) => {
              if let Err(e) = translator.translate(&parsed.operation) {
                errs.push(format!(
                  "rollback[{plat}] step {}: translate error — {e}",
                  rb.step
                ));
              }
            }
            Err(e) => {
              errs.push(format!(
                "rollback[{plat}] step {}: parse error — {e}",
                rb.step
              ));
            }
          }
        }
      }
    }

    if !errs.is_empty() {
      failures.push((rel, errs));
    }
  }

  assert!(
    checked >= 133,
    "expected >= 133 structured catalog fixtures, checked {checked}"
  );

  if !failures.is_empty() {
    for (rel, errs) in &failures {
      eprintln!("FAILED {rel}:");
      for e in errs {
        eprintln!("  - {e}");
      }
    }
    panic!(
      "{} of {} non-Minecraft structured catalog fixtures failed validation",
      failures.len(),
      checked
    );
  }
}

#[test]
fn check_forbidden_catalog_op_rejects_run_command_and_dnscache_stop_restart_and_allows_safe_ops() {
  for forbidden in [
    "RUN_COMMAND 'ipconfig /flushdns'",
    "run_command 'echo hi'",
    "STOP_SERVICE 'Dnscache'",
    "RESTART_SERVICE 'Dnscache'",
    "RESTART_SERVICE \"dnscache\"",
    "STOP_SERVICE DNSCACHE",
    "RESTART_SERVICE ' Dnscache '",
    "RESTART_SERVICE 'Dnscache' ON_FAIL LOG_WARNING",
    "RUN_SYSTEM_TOOL 'launchctl' 'kickstart -k system/com.apple.audio.coreaudiod'",
    "RUN_SYSTEM_TOOL launchctl kickstart -k system/com.apple.alf",
    "RUN_SYSTEM_TOOL 'LaunchCtl' 'list'",
    "RUN_SYSTEM_TOOL '/bin/launchctl' 'list'",
    "RUN_SYSTEM_TOOL /bin/launchctl list",
    "run_system_tool 'launchctl' 'list'",
  ] {
    let mut errs = Vec::new();
    check_forbidden_catalog_op("/rollback/steps", 0, forbidden, &mut errs);
    assert!(
      !errs.is_empty(),
      "expected forbidden op `{forbidden}` to be rejected"
    );
  }

  for allowed in [
    "START_SERVICE 'Dnscache'",
    "START_SERVICE 'Dnscache' ON_FAIL LOG_WARNING",
    "FLUSH_DNS",
    "RESTART_SERVICE 'Spooler'",
    "STOP_SERVICE 'wuauserv'",
  ] {
    let mut errs = Vec::new();
    check_forbidden_catalog_op("/execution/steps", 0, allowed, &mut errs);
    assert!(
      errs.is_empty(),
      "expected safe op `{allowed}` to pass, got: {errs:?}"
    );
  }
}

// regression: every OSS-exported developer fixture under
/// `fixtures/packages/*.json` must verify against `fixtures/dev-trusted-pubkey.hex`,
/// must never attempt to stop or restart non-stoppable `Dnscache` or Tamper-Protected
/// Defender services (`WinDefend`, `WdNisSvc`), and must never invoke raw
/// `RUN_SYSTEM_TOOL 'launchctl'` (use typed service ops instead).
#[test]
fn dev_fixtures_packages_verify_and_forbid_dnscache_or_defender_service_restarts() {
  let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
    .parent()
    .expect("crates dir")
    .parent()
    .expect("local-agent dir")
    .parent()
    .expect("packages dir")
    .parent()
    .expect("repo root");
  let packages_dir = repo_root.join("fixtures/packages");
  let dev_pub_hex = fs::read_to_string(repo_root.join("fixtures/dev-trusted-pubkey.hex"))
    .expect("read fixtures/dev-trusted-pubkey.hex")
    .trim()
    .to_string();

  let mut files: Vec<std::path::PathBuf> = fs::read_dir(&packages_dir)
    .expect("read fixtures/packages")
    .filter_map(|e| e.ok().map(|e| e.path()))
    .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
    .collect();
  files.sort();
  assert!(
    !files.is_empty(),
    "expected at least one fixture under fixtures/packages"
  );

  let mut failures = Vec::new();
  // Verify permanently quarantined dev fixtures are still rejected fail-closed with PackageRevoked.
  // Quarantined fixtures are excluded from OSS export snapshots; skip gracefully there.
  if repo_root.join("fixtures/quarantined").is_dir() {
    for quarantined_rel in [
      "fixtures/quarantined/packages/com.apple.permissions.reset.json",
      "fixtures/quarantined/packages/com.justfixit.macos.performance.disable-login-items.json",
    ] {
      let q_bytes = fs::read(repo_root.join(quarantined_rel))
        .unwrap_or_else(|e| panic!("read {quarantined_rel}: {e}"));
      match load_verified(&q_bytes, &dev_pub_hex) {
        Err(LoaderError::PackageRevoked { .. }) => {}
        other => {
          failures.push(format!(
            "{quarantined_rel}: expected LoaderError::PackageRevoked, got: {other:?}"
          ));
        }
      }
    }
  }
  // Every remaining dev fixture in `fixtures/packages/` must pass `load_verified` cleanly.
  for path in &files {
    let name = path
      .file_name()
      .map(|n| n.to_string_lossy().into_owned())
      .unwrap_or_default();
    let bytes = fs::read(path).unwrap_or_else(|e| panic!("read {name}: {e}"));
    let loaded = match load_verified(&bytes, &dev_pub_hex) {
      Ok(p) => p,
      Err(e) => {
        failures.push(format!("{name}: load_verified failed: {e}"));
        continue;
      }
    };

    // Regression: every dev fixture must pass full Rust schema + semantic validation
    // (valid category enum, zero wildcard DELETE_FILE paths, only whitelisted RUN_SYSTEM_TOOL)
    // AND translate cleanly on every declared `metadata.platform` via PlatformTranslator.
    match validate_package(&loaded.raw) {
      Ok(res) if res.is_valid => {}
      Ok(res) => {
        for err in res.errors {
          failures.push(format!("{name}: validator error {err}"));
        }
      }
      Err(e) => {
        failures.push(format!("{name}: validator failed: {e}"));
      }
    }

    let declared_platforms: Vec<String> = loaded
      .raw
      .pointer("/metadata/platform")
      .and_then(|v| v.as_array())
      .map(|arr| {
        arr
          .iter()
          .filter_map(|p| p.as_str().map(str::to_ascii_lowercase))
          .collect()
      })
      .unwrap_or_default();

    for section in [
      "/execution/pre_flight",
      "/execution/steps",
      "/execution/post_flight",
      "/rollback/steps",
    ] {
      let Some(items) = loaded.raw.pointer(section).and_then(|v| v.as_array()) else {
        continue;
      };
      for (idx, item) in items.iter().enumerate() {
        let Some(op_text) = item
          .as_str()
          .or_else(|| item.get("op").and_then(|v| v.as_str()))
          .or_else(|| item.get("action").and_then(|v| v.as_str()))
        else {
          continue;
        };
        if let Ok(parsed_op) = parse_operation(op_text) {
          for plat in &declared_platforms {
            let translate_res = match plat.as_str() {
              "windows" => WindowsTranslator.translate(&parsed_op.operation),
              "macos" => MacosTranslator.translate(&parsed_op.operation),
              "linux" => LinuxTranslator.translate(&parsed_op.operation),
              _ => continue,
            };
            if let Err(e) = translate_res {
              failures.push(format!(
                "{name}: {section}[{idx}] failed {plat} translation for `{op_text}`: {e}"
              ));
            }
          }
        }
      }
    }

    for section in [
      "/execution/pre_flight",
      "/execution/steps",
      "/execution/post_flight",
      "/rollback/steps",
      "/diagnostics/detection_rules",
      "/prerequisites",
      "/verification/success_criteria",
    ] {
      let Some(items) = loaded.raw.pointer(section).and_then(|v| v.as_array()) else {
        continue;
      };
      for (idx, item) in items.iter().enumerate() {
        let texts: Vec<&str> = if let Some(s) = item.as_str() {
          vec![s]
        } else {
          ["action", "op"]
            .into_iter()
            .filter_map(|k| item.get(k).and_then(|v| v.as_str()))
            .collect()
        };
        for op_text in texts {
          let mut errs = Vec::new();
          check_forbidden_catalog_op(section, idx, op_text, &mut errs);
          for e in errs {
            failures.push(format!("{name}: {e}"));
          }
          if let Ok(parsed_op) = parse_operation(op_text)
            && matches!(
              &parsed_op.operation,
              justfixit_jfx::operations::JfxOperation::StopService { name: svc }
                | justfixit_jfx::operations::JfxOperation::RestartService { name: svc }
                if svc.trim().eq_ignore_ascii_case("WinDefend")
                  || svc.trim().eq_ignore_ascii_case("WdNisSvc")
            )
          {
            failures.push(format!(
              "{name}: {section}[{idx}]: protected Defender service cannot be stopped/restarted; use START_SERVICE + MpCmdRun.exe"
            ));
          }
        }
      }
    }
  }

  assert!(
    failures.is_empty(),
    "fixtures/packages validation failed:\n{}",
    failures.join("\n")
  );
}

#[test]
fn all_quarantined_fixtures_rejected_by_load_verified_as_package_revoked() {
  let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
    .parent()
    .expect("crates dir")
    .parent()
    .expect("local-agent dir")
    .parent()
    .expect("packages dir")
    .parent()
    .expect("repo root");
  let quarantined_dir = repo_root.join("fixtures/quarantined");
  if !quarantined_dir.is_dir() {
    // Quarantined fixtures are excluded from OSS export snapshots; skip gracefully there.
    return;
  }

  let prod_pub_hex =
    fs::read_to_string(repo_root.join("config/trust/jfx-production-public-key.hex"))
      .expect("read production JFX public key")
      .trim()
      .to_string();

  let mut files = Vec::new();
  walk_jfx_files(&quarantined_dir, &mut files);
  files.sort();
  assert_eq!(
    files.len(),
    22,
    "expected all 22 quarantined fixtures under fixtures/quarantined/"
  );

  let empty_v2_keys: [HybridPublicKeyV2; 0] = [];
  for path in files {
    let rel = path
      .strip_prefix(&quarantined_dir)
      .unwrap_or(&path)
      .to_string_lossy()
      .into_owned();
    let bytes = fs::read(&path).unwrap_or_else(|e| panic!("read {rel}: {e}"));

    // 1. `load_verified` MUST fail closed with `LoaderError::PackageRevoked`.
    let err = load_verified(&bytes, &prod_pub_hex)
      .expect_err(&format!("{rel}: load_verified must reject revoked package"));
    assert!(
      matches!(err, LoaderError::PackageRevoked { .. }),
      "{rel}: expected LoaderError::PackageRevoked from load_verified, got {err:?}"
    );

    // 2. `load_verified_with_policy` MUST also fail closed with `LoaderError::PackageRevoked`.
    let err_policy = load_verified_with_policy(
      &bytes,
      std::slice::from_ref(&prod_pub_hex),
      &empty_v2_keys,
      SignatureVerificationPolicy::DualTransition {
        require_v2_when_present: true,
      },
    )
    .expect_err(&format!(
      "{rel}: load_verified_with_policy must reject revoked package"
    ));
    assert!(
      matches!(err_policy, LoaderError::PackageRevoked { .. }),
      "{rel}: expected LoaderError::PackageRevoked from load_verified_with_policy, got {err_policy:?}"
    );

    // 3. `load_verified_hybrid_v2` MUST also fail closed with `LoaderError::PackageRevoked`.
    let err_v2 = load_verified_hybrid_v2(&bytes, &empty_v2_keys).expect_err(&format!(
      "{rel}: load_verified_hybrid_v2 must reject revoked package"
    ));
    assert!(
      matches!(err_v2, LoaderError::PackageRevoked { .. }),
      "{rel}: expected LoaderError::PackageRevoked from load_verified_hybrid_v2, got {err_v2:?}"
    );
  }
}
