#![allow(clippy::unwrap_used, clippy::panic, clippy::missing_const_for_fn)]
#![allow(clippy::uninlined_format_args, clippy::manual_string_new)]
#![allow(clippy::needless_collect, unused_variables, unused_imports)]
//! FEATURE 7: JFX dry-run mode.
//!
//! Loads JFX packages, runs dry-run, and verifies it produces human-readable
//! plans with correct commands, risk levels, and estimated durations WITHOUT
//! executing anything.

use justfixit_jfx::LoadedPackage;
use justfixit_jfx::dry_run::{DryRunRiskLevel, dry_run_with_translator};
use justfixit_jfx::platform::macos::MacosTranslator;

fn make_package(json_str: &str) -> LoadedPackage {
  let value: serde_json::Value = serde_json::from_str(json_str).unwrap();
  let obj = value.as_object().unwrap();
  LoadedPackage {
    package_id: obj
      .get("package_id")
      .and_then(|v| v.as_str())
      .unwrap_or("test-pkg")
      .to_string(),
    version: obj
      .get("version")
      .and_then(|v| v.as_str())
      .unwrap_or("1.0.0")
      .to_string(),
    jfx_version: obj
      .get("jfx_version")
      .and_then(|v| v.as_str())
      .unwrap_or("1.0")
      .to_string(),
    raw: value,
  }
}

// ---------------------------------------------------------------------------
// Basic dry-run produces a plan
// ---------------------------------------------------------------------------

#[test]
fn dry_run_produces_plan() {
  let pkg = make_package(
    r#"{
        "package_id": "dns-flush",
        "version": "1.0.0",
        "jfx_version": "1.0",
        "execution": {
            "steps": [
                {"step": 1, "action": "FLUSH_DNS", "on_fail": "ABORT"},
                {"step": 2, "action": "RESTART_SERVICE com.apple.mDNSResponder", "on_fail": "ROLLBACK"}
            ]
        }
    }"#,
  );

  let result = dry_run_with_translator(&pkg, &MacosTranslator);
  assert!(!result.plan.is_empty(), "Plan should have steps");
  assert_eq!(result.plan.len(), 2);
}

// ---------------------------------------------------------------------------
// Steps have correct metadata
// ---------------------------------------------------------------------------

#[test]
fn dry_run_step_has_operation_name() {
  let pkg = make_package(
    r#"{
        "package_id": "test",
        "version": "1.0.0",
        "jfx_version": "1.0",
        "execution": {
            "steps": [
                {"step": 1, "action": "FLUSH_DNS", "on_fail": "ABORT"}
            ]
        }
    }"#,
  );

  let result = dry_run_with_translator(&pkg, &MacosTranslator);
  assert_eq!(result.plan[0].operation_name, "FLUSH_DNS");
}

#[test]
fn dry_run_step_has_description() {
  let pkg = make_package(
    r#"{
        "package_id": "test",
        "version": "1.0.0",
        "jfx_version": "1.0",
        "execution": {
            "steps": [
                {"step": 1, "action": "KILL_PROCESS Safari", "on_fail": "CONTINUE"}
            ]
        }
    }"#,
  );

  let result = dry_run_with_translator(&pkg, &MacosTranslator);
  assert!(!result.plan[0].description.is_empty());
}

#[test]
fn dry_run_step_has_command_preview() {
  let pkg = make_package(
    r#"{
        "package_id": "test",
        "version": "1.0.0",
        "jfx_version": "1.0",
        "execution": {
            "steps": [
                {"step": 1, "action": "FLUSH_DNS", "on_fail": "ABORT"}
            ]
        }
    }"#,
  );

  let result = dry_run_with_translator(&pkg, &MacosTranslator);
  assert!(
    result.plan[0].command_preview.is_some(),
    "Should have command preview"
  );
  let preview = result.plan[0].command_preview.as_ref().unwrap();
  assert!(
    preview.contains("dscacheutil"),
    "macOS FLUSH_DNS should show dscacheutil command, got: {preview}"
  );
}

// ---------------------------------------------------------------------------
// Risk levels are correct
// ---------------------------------------------------------------------------

#[test]
fn dry_run_diagnostic_ops_low_risk() {
  let pkg = make_package(
    r#"{
        "package_id": "test",
        "version": "1.0.0",
        "jfx_version": "1.0",
        "execution": {
            "steps": [
                {"step": 1, "action": "CHECK_NETWORK", "on_fail": "CONTINUE"},
                {"step": 2, "action": "CHECK_DNS google.com", "on_fail": "CONTINUE"}
            ]
        }
    }"#,
  );

  let result = dry_run_with_translator(&pkg, &MacosTranslator);
  for step in &result.plan {
    assert_eq!(
      step.risk_level,
      DryRunRiskLevel::Low,
      "Diagnostic ops should be low risk"
    );
  }
}

#[test]
fn dry_run_service_ops_medium_risk() {
  let pkg = make_package(
    r#"{
        "package_id": "test",
        "version": "1.0.0",
        "jfx_version": "1.0",
        "execution": {
            "steps": [
                {"step": 1, "action": "RESTART_SERVICE nginx", "on_fail": "ROLLBACK"}
            ]
        }
    }"#,
  );

  let result = dry_run_with_translator(&pkg, &MacosTranslator);
  assert_eq!(result.plan[0].risk_level, DryRunRiskLevel::Medium);
}

#[test]
fn dry_run_install_ops_high_risk() {
  let pkg = make_package(
    r#"{
        "package_id": "test",
        "version": "1.0.0",
        "jfx_version": "1.0",
        "execution": {
            "steps": [
                {"step": 1, "action": "INSTALL_PACKAGE wget", "on_fail": "ROLLBACK"}
            ]
        }
    }"#,
  );

  let result = dry_run_with_translator(&pkg, &MacosTranslator);
  assert_eq!(result.plan[0].risk_level, DryRunRiskLevel::High);
}

#[test]
fn dry_run_reboot_critical_risk() {
  let pkg = make_package(
    r#"{
        "package_id": "test",
        "version": "1.0.0",
        "jfx_version": "1.0",
        "execution": {
            "steps": [
                {"step": 1, "action": "REBOOT", "on_fail": "ABORT"}
            ]
        }
    }"#,
  );

  let result = dry_run_with_translator(&pkg, &MacosTranslator);
  assert_eq!(result.plan[0].risk_level, DryRunRiskLevel::Critical);
}

// ---------------------------------------------------------------------------
// Aggregate risk and duration
// ---------------------------------------------------------------------------

#[test]
fn dry_run_aggregate_risk_score() {
  let pkg = make_package(
    r#"{
        "package_id": "test",
        "version": "1.0.0",
        "jfx_version": "1.0",
        "execution": {
            "steps": [
                {"step": 1, "action": "FLUSH_DNS", "on_fail": "ABORT"},
                {"step": 2, "action": "RESTART_SERVICE nginx", "on_fail": "ROLLBACK"},
                {"step": 3, "action": "INSTALL_PACKAGE wget", "on_fail": "ROLLBACK"}
            ]
        }
    }"#,
  );

  let result = dry_run_with_translator(&pkg, &MacosTranslator);
  assert!(
    result.risk_score > 0,
    "Risk score should be > 0 for non-trivial package"
  );
  assert!(
    result.estimated_duration_seconds > 0,
    "Duration should be > 0"
  );
}

// ---------------------------------------------------------------------------
// Estimated duration for wait operations
// ---------------------------------------------------------------------------

#[test]
fn dry_run_wait_duration() {
  let pkg = make_package(
    r#"{
        "package_id": "test",
        "version": "1.0.0",
        "jfx_version": "1.0",
        "execution": {
            "steps": [
                {"step": 1, "action": "WAIT 10", "on_fail": "CONTINUE"}
            ]
        }
    }"#,
  );

  let result = dry_run_with_translator(&pkg, &MacosTranslator);
  assert!(
    result.estimated_duration_seconds >= 10,
    "WAIT 10 should contribute at least 10s"
  );
}

// ---------------------------------------------------------------------------
// Admin requirements
// ---------------------------------------------------------------------------

#[test]
fn dry_run_service_requires_admin() {
  let pkg = make_package(
    r#"{
        "package_id": "test",
        "version": "1.0.0",
        "jfx_version": "1.0",
        "execution": {
            "steps": [
                {"step": 1, "action": "RESTART_SERVICE sshd", "on_fail": "ROLLBACK"}
            ]
        }
    }"#,
  );

  let result = dry_run_with_translator(&pkg, &MacosTranslator);
  assert!(result.requires_admin, "Service operations require admin");
  assert!(result.plan[0].requires_admin, "Service step requires admin");
}
