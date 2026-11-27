//! Pre-flight validation tests.
//! Written BEFORE implementation — tests define the expected behavior.

use justfixit_jfx::platform::detect_platform;
use justfixit_jfx::{LoadedPackage, preflight};

// A "valid" package must declare the host platform, otherwise preflight
// correctly fails with PLATFORM_MISMATCH on non-macOS hosts (Windows CI).
fn make_package(steps_json: &str) -> LoadedPackage {
  make_package_with_platform(steps_json, detect_platform().platform_name())
}

fn make_package_with_platform(steps_json: &str, platform: &str) -> LoadedPackage {
  let raw: serde_json::Value = serde_json::from_str(&format!(
    r#"{{"package_id":"test","version":"1.0.0","jfx_version":"1.0",
            "name":"test","author":"test",
            "metadata":{{"platform":["{platform}"]}},
            "execution":{{"steps":{steps_json}}},
            "rollback":{{"steps":[]}}}}"#
  ))
  .expect("valid JSON");
  LoadedPackage {
    package_id: "test".into(),
    version: "1.0.0".into(),
    jfx_version: "1.0".into(),
    raw,
  }
}

// -- Step completeness --

#[test]
fn preflight_rejects_empty_action() {
  let pkg = make_package(r#"[{"step":1,"action":"","on_fail":"ABORT"}]"#);
  let report = preflight(&pkg, detect_platform().as_ref());
  assert!(!report.passed);
  assert!(report.errors.iter().any(|e| e.code == "EMPTY_ACTION"));
}

#[test]
fn preflight_rejects_missing_on_fail() {
  let pkg = make_package(r#"[{"step":1,"action":"LOG hello"}]"#);
  let report = preflight(&pkg, detect_platform().as_ref());
  assert!(!report.passed);
  assert!(report.errors.iter().any(|e| e.code == "MISSING_ON_FAIL"));
}

// -- Placeholder detection --

#[test]
fn preflight_rejects_placeholder_in_action() {
  let pkg = make_package(r#"[{"step":1,"action":"EXECUTE {{COMMAND}}","on_fail":"ABORT"}]"#);
  let report = preflight(&pkg, detect_platform().as_ref());
  assert!(!report.passed);
  assert!(
    report
      .errors
      .iter()
      .any(|e| e.code == "PLACEHOLDER_DETECTED")
  );
}

#[test]
fn preflight_rejects_todo_in_action() {
  let pkg = make_package(r#"[{"step":1,"action":"TODO fix this","on_fail":"ABORT"}]"#);
  let report = preflight(&pkg, detect_platform().as_ref());
  assert!(!report.passed);
  assert!(
    report
      .errors
      .iter()
      .any(|e| e.code == "PLACEHOLDER_DETECTED")
  );
}

#[test]
fn preflight_rejects_changeme() {
  let pkg = make_package(r#"[{"step":1,"action":"WRITE_FILE /tmp/x CHANGEME","on_fail":"ABORT"}]"#);
  let report = preflight(&pkg, detect_platform().as_ref());
  assert!(!report.passed);
  assert!(
    report
      .errors
      .iter()
      .any(|e| e.code == "PLACEHOLDER_DETECTED")
  );
}

// -- Platform match --

#[test]
fn preflight_rejects_wrong_platform() {
  let pkg = make_package_with_platform(
    r#"[{"step":1,"action":"LOG hello","on_fail":"CONTINUE"}]"#,
    "windows",
  );
  let report = preflight(&pkg, detect_platform().as_ref());
  // On macOS CI, a windows package should fail
  if cfg!(target_os = "macos") {
    assert!(!report.passed);
    assert!(report.errors.iter().any(|e| e.code == "PLATFORM_MISMATCH"));
  }
}

// -- Rollback coverage --

#[test]
fn preflight_warns_destructive_without_rollback() {
  let pkg =
    make_package(r#"[{"step":1,"action":"DELETE_FILE /tmp/important.txt","on_fail":"ABORT"}]"#);
  let report = preflight(&pkg, detect_platform().as_ref());
  assert!(report.warnings.iter().any(|w| w.code == "MISSING_ROLLBACK"));
}

// -- Valid packages pass --

#[test]
fn preflight_passes_valid_package() {
  let pkg = make_package(r#"[{"step":1,"action":"LOG hello world","on_fail":"CONTINUE"}]"#);
  let report = preflight(&pkg, detect_platform().as_ref());
  assert!(report.passed);
  assert!(report.errors.is_empty());
}

#[test]
fn preflight_passes_flush_dns() {
  let pkg = make_package(r#"[{"step":1,"action":"FLUSH_DNS","on_fail":"CONTINUE"}]"#);
  let report = preflight(&pkg, detect_platform().as_ref());
  assert!(report.passed);
}

// -- Platform confusion (adversarial) --

#[test]
fn preflight_rejects_windows_pkg_with_macos_commands() {
  // A package declaring "windows" but using launchctl (macOS)
  let pkg = make_package_with_platform(
    r#"[{"step":1,"action":"RUN_SYSTEM_TOOL launchctl unload /System/Library","on_fail":"ABORT"}]"#,
    "windows",
  );
  let report = preflight(&pkg, detect_platform().as_ref());
  assert!(
    report
      .errors
      .iter()
      .any(|e| e.code == "PLATFORM_COMMAND_MISMATCH"),
    "expected PLATFORM_COMMAND_MISMATCH, errors: {:?}",
    report.errors
  );
}

#[test]
fn preflight_rejects_macos_pkg_with_windows_commands() {
  let pkg = make_package_with_platform(
    r#"[{"step":1,"action":"RUN_SYSTEM_TOOL netsh advfirewall set","on_fail":"ABORT"}]"#,
    "macos",
  );
  let report = preflight(&pkg, detect_platform().as_ref());
  assert!(
    report
      .errors
      .iter()
      .any(|e| e.code == "PLATFORM_COMMAND_MISMATCH"),
    "expected PLATFORM_COMMAND_MISMATCH, errors: {:?}",
    report.errors
  );
}

#[test]
fn preflight_rejects_windows_pkg_with_linux_commands() {
  let pkg = make_package_with_platform(
    r#"[{"step":1,"action":"RUN_SYSTEM_TOOL systemctl restart cups","on_fail":"ABORT"}]"#,
    "windows",
  );
  let report = preflight(&pkg, detect_platform().as_ref());
  assert!(
    report
      .errors
      .iter()
      .any(|e| e.code == "PLATFORM_COMMAND_MISMATCH"),
    "expected PLATFORM_COMMAND_MISMATCH, errors: {:?}",
    report.errors
  );
}

#[test]
fn preflight_rejects_linux_pkg_with_macos_commands() {
  let pkg = make_package_with_platform(
    r#"[{"step":1,"action":"RUN_SYSTEM_TOOL defaults write com.apple.test key val","on_fail":"ABORT"}]"#,
    "linux",
  );
  let report = preflight(&pkg, detect_platform().as_ref());
  assert!(
    report
      .errors
      .iter()
      .any(|e| e.code == "PLATFORM_COMMAND_MISMATCH"),
    "expected PLATFORM_COMMAND_MISMATCH, errors: {:?}",
    report.errors
  );
}

#[test]
fn preflight_allows_correct_platform_commands() {
  // macOS package using macOS commands — should pass
  let pkg = make_package(r#"[{"step":1,"action":"LOG running repair","on_fail":"CONTINUE"}]"#);
  let report = preflight(&pkg, detect_platform().as_ref());
  assert!(
    !report
      .errors
      .iter()
      .any(|e| e.code == "PLATFORM_COMMAND_MISMATCH")
  );
}

#[test]
fn preflight_allows_cross_platform_any_commands() {
  // cross-platform package — should not flag any commands
  let pkg = make_package_with_platform(
    r#"[{"step":1,"action":"RUN_SYSTEM_TOOL launchctl list","on_fail":"ABORT"}]"#,
    "cross-platform",
  );
  let report = preflight(&pkg, detect_platform().as_ref());
  assert!(
    !report
      .errors
      .iter()
      .any(|e| e.code == "PLATFORM_COMMAND_MISMATCH")
  );
}
