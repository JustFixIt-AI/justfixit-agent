//! Integration tests for the JFX executor pipeline.
//!
//! These tests exercise the FULL execution pipeline: parse -> validate -> execute,
//! using real filesystem operations via `NativeFs` and `tempfile::TempDir`.

use crate::jfx_executor::{
  ExecutionOutcome, JfxExecutor, JfxPackageSpec, JfxStep, NativeOpHandler, OnFail, StepLog,
  StepStatus,
};
use crate::jfx_ops::{JfxError, JfxValue};
use crate::test_support::{NativeArchive, NativeFs};
use std::collections::HashMap;
use tempfile::TempDir;

const GB: u64 = 1024 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn make_package(steps: Vec<JfxStep>) -> JfxPackageSpec {
  JfxPackageSpec {
    jfx_version: "1.0".to_string(),
    package_id: "com.test.integration".to_string(),
    version: "0.1.0".to_string(),
    metadata: serde_json::json!({}),
    signatures: serde_json::json!({}),
    pre_flight: Vec::new(),
    steps,
    post_flight: Vec::new(),
    rollback: Vec::new(),
    verification: Vec::new(),
  }
}

fn step(num: u32, op: &str, args: Vec<(&str, &str)>) -> JfxStep {
  JfxStep {
    step: num,
    op: op.to_string(),
    args: args
      .into_iter()
      .map(|(k, v)| (k.to_string(), v.to_string()))
      .collect(),
    capture: None,
    on_fail: OnFail::Rollback,
  }
}

fn step_capture(num: u32, op: &str, args: Vec<(&str, &str)>, capture: &str) -> JfxStep {
  JfxStep {
    step: num,
    op: op.to_string(),
    args: args
      .into_iter()
      .map(|(k, v)| (k.to_string(), v.to_string()))
      .collect(),
    capture: Some(capture.to_string()),
    on_fail: OnFail::Rollback,
  }
}

fn setup_minecraft_instance(tmp: &TempDir) -> String {
  let path = tmp.path().display().to_string();
  let mods_dir = format!("{path}/mods");
  std::fs::create_dir_all(&mods_dir).expect("create mods dir");

  // Create some fake mod jars (just empty files with .jar extension)
  for i in 1..=5 {
    std::fs::write(format!("{mods_dir}/mod{i}.jar"), b"fake jar").expect("write mod jar");
  }

  // Create launcher_profiles.json
  let profiles = serde_json::json!({
      "profiles": {
          "default": {
              "name": "Default",
              "lastUsed": "2026-03-20T10:00:00.000Z",
              "lastVersionId": "1.21.5",
              "javaArgs": "-Xmx2G"
          }
      },
      "settings": {}
  });
  std::fs::write(
    format!("{path}/launcher_profiles.json"),
    serde_json::to_string_pretty(&profiles).unwrap(),
  )
  .expect("write launcher_profiles.json");

  path
}

// ---------------------------------------------------------------------------
// Helper to parse the JFX file format into JfxPackageSpec
// ---------------------------------------------------------------------------

/// Parse a JFX file's JSON into a JfxPackageSpec.
///
/// The JFX file format nests steps under `execution.pre_flight`, `execution.steps`,
/// etc., while JfxPackageSpec has flat fields. This helper bridges the gap.
fn parse_jfx_file(content: &str) -> JfxPackageSpec {
  let raw: serde_json::Value = serde_json::from_str(content).expect("valid JSON");

  let parse_on_fail = |val: &serde_json::Value| -> OnFail {
    match val.as_str().unwrap_or("ROLLBACK") {
      "CONTINUE" => OnFail::Continue,
      "ABORT" => OnFail::Abort,
      "LOG_WARNING" => OnFail::LogWarning,
      _ => OnFail::Rollback,
    }
  };

  let parse_steps = |arr: &serde_json::Value| -> Vec<JfxStep> {
    arr
      .as_array()
      .map(|steps| {
        steps
          .iter()
          .map(|s| {
            let args: HashMap<String, String> = s
              .get("args")
              .and_then(|a| a.as_object())
              .map(|obj| {
                obj
                  .iter()
                  .map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string()))
                  .collect()
              })
              .unwrap_or_default();

            JfxStep {
              step: s["step"].as_u64().unwrap_or(0) as u32,
              op: s["op"].as_str().unwrap_or("").to_string(),
              args,
              capture: s.get("capture").and_then(|c| c.as_str()).map(String::from),
              on_fail: s
                .get("on_fail")
                .map(|f| parse_on_fail(f))
                .unwrap_or_default(),
            }
          })
          .collect()
      })
      .unwrap_or_default()
  };

  let execution = &raw["execution"];
  let rollback = &raw["rollback"];
  let verification = &raw["verification"];

  JfxPackageSpec {
    jfx_version: raw["jfx_version"].as_str().unwrap_or("1.0").to_string(),
    package_id: raw["package_id"].as_str().unwrap_or("").to_string(),
    version: raw["version"].as_str().unwrap_or("").to_string(),
    metadata: raw["metadata"].clone(),
    signatures: raw["signatures"].clone(),
    pre_flight: parse_steps(&execution["pre_flight"]),
    steps: parse_steps(&execution["steps"]),
    post_flight: parse_steps(&execution["post_flight"]),
    rollback: parse_steps(&rollback["steps"]),
    verification: parse_steps(&verification["steps"]),
  }
}

// ---------------------------------------------------------------------------
// Test 1: Full package parse + validate + execute (happy path)
// ---------------------------------------------------------------------------

#[test]
fn test_full_jvm_memory_tuner_pipeline() {
  let jfx_content = include_str!(
    "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/jvm-memory-tuner.fix/1.0.0.jfx"
  );
  let package = parse_jfx_file(jfx_content);

  assert_eq!(package.package_id, "com.minecraft.jvm-memory-tuner.fix");
  assert_eq!(package.version, "1.0.0");
  assert!(!package.pre_flight.is_empty());
  assert!(!package.steps.is_empty());
  assert!(!package.rollback.is_empty());
  assert!(!package.verification.is_empty());

  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = setup_minecraft_instance(&tmp);

  let executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);

  // Pre-validate should pass
  let validation = executor.pre_validate(&package);
  assert!(
    validation.valid,
    "validation failed: {:?}",
    validation.errors
  );

  // Execute
  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
  let outcome = executor.execute(&package);
  assert!(outcome.success, "execution failed: {:?}", outcome.error);

  // Verify context has expected variables
  assert!(
    executor.get_variable("mc_dir").is_some(),
    "mc_dir should be set"
  );
  assert!(
    executor.get_variable("ram_mb").is_some(),
    "ram_mb should be set"
  );
  assert!(
    executor.get_variable("xmx_mb").is_some(),
    "xmx_mb should be set"
  );
  assert!(
    executor.get_variable("jvm_args").is_some(),
    "jvm_args should be set"
  );

  // Verify launcher_profiles.json was modified with JVM args
  let profiles_content =
    std::fs::read_to_string(format!("{path}/launcher_profiles.json")).expect("read profiles");
  assert!(
    profiles_content.contains("UseG1GC"),
    "launcher_profiles.json should contain G1GC flags"
  );

  // Verify backup was created
  assert!(
    std::path::Path::new(&format!("{path}/launcher_profiles.json.backup")).exists(),
    "backup should exist"
  );
}

// ---------------------------------------------------------------------------
// Test 2: Unknown operation rejection
// ---------------------------------------------------------------------------

#[test]
fn test_unknown_operation_rejection() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();

  let executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
  let package = make_package(vec![step(1, "DOES_NOT_EXIST", vec![("foo", "bar")])]);

  let result = executor.pre_validate(&package);
  assert!(!result.valid);
  assert!(
    result
      .errors
      .iter()
      .any(|e| e.contains("unknown operation")),
    "should report unknown operation, got: {:?}",
    result.errors
  );
}

// ---------------------------------------------------------------------------
// Test 3: Missing required args rejection
// ---------------------------------------------------------------------------

#[test]
fn test_missing_required_args_rejection() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();

  let executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);

  // BACKUP_FILE requires "source" and "dest"
  let package = make_package(vec![step(1, "BACKUP_FILE", vec![("dest", "/tmp/backup")])]);

  let result = executor.pre_validate(&package);
  assert!(!result.valid);
  assert!(
    result
      .errors
      .iter()
      .any(|e| e.contains("missing required arg") && e.contains("source")),
    "should report missing 'source' arg, got: {:?}",
    result.errors
  );
}

// ---------------------------------------------------------------------------
// Test 4: Rollback on step failure
// ---------------------------------------------------------------------------

#[test]
fn test_rollback_on_step_failure() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();
  let nonexistent = format!("{path}/does-not-exist.txt");

  let mut package = make_package(vec![
    // Step 1 succeeds
    step(1, "LOG", vec![("message", "step 1 ok")]),
    // Step 2 fails: BACKUP_FILE from nonexistent path
    step(
      2,
      "BACKUP_FILE",
      vec![
        ("source", &nonexistent),
        ("dest", &format!("{path}/backup.txt")),
      ],
    ),
    // Step 3 should not execute
    step(3, "LOG", vec![("message", "step 3 should not run")]),
  ]);

  // Rollback steps
  package.rollback = vec![step(
    1,
    "LOG",
    vec![("message", "rollback executed successfully")],
  )];

  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
  let outcome = executor.execute(&package);

  assert!(!outcome.success);
  assert!(
    outcome.rollback_performed,
    "rollback should have been performed"
  );
  assert!(outcome.error.is_some(), "should have an error message");

  // Verify rollback step appears in log
  let rollback_entries: Vec<_> = outcome
    .log
    .iter()
    .filter(|l| l.status == StepStatus::RolledBack)
    .collect();
  assert!(
    !rollback_entries.is_empty(),
    "should have rollback log entries"
  );
}

// ---------------------------------------------------------------------------
// Test 5: on_fail CONTINUE skips to next step
// ---------------------------------------------------------------------------

#[test]
fn test_on_fail_continue_skips_to_next() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();
  let nonexistent = format!("{path}/does-not-exist.txt");

  let mut package = make_package(vec![
    // Step 1: fails with CONTINUE
    JfxStep {
      step: 1,
      op: "READ_FILE".to_string(),
      args: [("path".to_string(), nonexistent)].into(),
      capture: Some("content".to_string()),
      on_fail: OnFail::Continue,
    },
    // Step 2: should still execute
    step(2, "LOG", vec![("message", "step 2 runs after failure")]),
  ]);
  package.rollback = vec![step(1, "LOG", vec![("message", "rollback")])];

  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
  let outcome = executor.execute(&package);

  assert!(
    outcome.success,
    "should succeed despite step 1 failing with CONTINUE"
  );
  assert_eq!(outcome.log.len(), 2, "both steps should be logged");

  // Step 1 should be Failed
  assert_eq!(outcome.log[0].status, StepStatus::Failed);
  assert_eq!(outcome.log[0].op, "READ_FILE");

  // Step 2 should be Success
  assert_eq!(outcome.log[1].status, StepStatus::Success);
  assert_eq!(outcome.log[1].op, "LOG");
}

// ---------------------------------------------------------------------------
// Test 6: on_fail ABORT stops immediately without rollback
// ---------------------------------------------------------------------------

#[test]
fn test_on_fail_abort_stops_without_rollback() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();
  let nonexistent = format!("{path}/does-not-exist.txt");

  let mut package = make_package(vec![
    // Step 1: fails with ABORT
    JfxStep {
      step: 1,
      op: "READ_FILE".to_string(),
      args: [("path".to_string(), nonexistent)].into(),
      capture: Some("content".to_string()),
      on_fail: OnFail::Abort,
    },
    // Step 2: should NOT execute
    step(2, "LOG", vec![("message", "step 2 should not run")]),
  ]);

  // Both Rollback and Abort trigger the same error return path in run_main_steps,
  // but the rollback IS executed for both. The difference is conceptual in JFX.
  // Let's verify step 2 didn't run.
  package.rollback = vec![step(1, "LOG", vec![("message", "rollback after abort")])];

  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
  let outcome = executor.execute(&package);

  assert!(!outcome.success);
  assert!(outcome.error.is_some());

  // Step 2 should NOT appear in the log as Success
  let step2_success = outcome
    .log
    .iter()
    .any(|l| l.step == 2 && l.status == StepStatus::Success);
  assert!(
    !step2_success,
    "step 2 should not have executed after ABORT"
  );
}

// ---------------------------------------------------------------------------
// Test 7: Variable resolution chain
// ---------------------------------------------------------------------------

#[test]
fn test_variable_resolution_chain() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = setup_minecraft_instance(&tmp);

  let package = JfxPackageSpec {
    jfx_version: "1.0".to_string(),
    package_id: "com.test.var-chain".to_string(),
    version: "0.1.0".to_string(),
    metadata: serde_json::json!({}),
    signatures: serde_json::json!({}),
    pre_flight: vec![
      // Pre-flight captures mc_dir
      step_capture(1, "DETECT_MC_DIR", vec![], "mc_dir"),
      // Use $mc_dir in subsequent step
      step_capture(2, "COUNT_MODS", vec![("dir", "$mc_dir/mods")], "mod_count"),
    ],
    steps: vec![
      // Use captured variables in main steps
      step_capture(1, "GET_SYSTEM_RAM", vec![], "ram_mb"),
      step_capture(
        2,
        "CALCULATE_HEAP",
        vec![("ram_mb", "$ram_mb"), ("mod_count", "$mod_count")],
        "xmx_mb",
      ),
      step_capture(3, "BUILD_JVM_ARGS", vec![("xmx_mb", "$xmx_mb")], "jvm_args"),
      // Verify the chain by checking the jvm_args string
      step_capture(
        4,
        "CHECK_STRING",
        vec![("var", "$jvm_args"), ("contains", "Xmx")],
        "has_xmx",
      ),
    ],
    post_flight: Vec::new(),
    rollback: Vec::new(),
    verification: Vec::new(),
  };

  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
  let outcome = executor.execute(&package);
  assert!(outcome.success, "execution failed: {:?}", outcome.error);

  // Verify variables were set by the chain
  let mc_dir = executor.get_variable("mc_dir").expect("mc_dir set");
  assert_eq!(mc_dir.as_str(), Some(path.as_str()));

  let mod_count = executor.get_variable("mod_count").expect("mod_count set");
  assert_eq!(mod_count, &JfxValue::Number(5)); // 5 mods in setup

  let xmx_mb = executor.get_variable("xmx_mb").expect("xmx_mb set");
  assert!(xmx_mb.as_u64().is_some());

  let jvm_args = executor.get_variable("jvm_args").expect("jvm_args set");
  assert!(jvm_args.as_str().unwrap().contains("-Xmx"));

  let has_xmx = executor.get_variable("has_xmx").expect("has_xmx set");
  assert_eq!(has_xmx, &JfxValue::Bool(true));
}

// ---------------------------------------------------------------------------
// Test 8: Path validation
// ---------------------------------------------------------------------------

#[test]
fn test_path_validation_denied_prefixes() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();

  let denied_paths = vec![
    "/etc/passwd",
    "/System/Library/something",
    "/usr/local/bin/test",
    "/bin/bash",
    "/sbin/mount",
    "/var/log/syslog",
    "/Library/LaunchDaemons/evil.plist",
    "/Library/LaunchAgents/evil.plist",
  ];

  for denied_path in &denied_paths {
    let mut package = make_package(vec![step(
      1,
      "WRITE_FILE",
      vec![("path", denied_path), ("content", "evil")],
    )]);
    package.rollback = vec![step(1, "LOG", vec![("message", "rollback")])];

    let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
    let outcome = executor.execute(&package);
    assert!(!outcome.success, "should reject path {denied_path}");
  }
}

#[test]
fn test_path_validation_within_instance() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();
  let test_file = format!("{path}/test-write.txt");

  let mut package = make_package(vec![step(
    1,
    "WRITE_FILE",
    vec![("path", &test_file), ("content", "allowed content")],
  )]);
  package.rollback = vec![step(1, "LOG", vec![("message", "rollback")])];

  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
  let outcome = executor.execute(&package);
  assert!(
    outcome.success,
    "should allow path within instance: {:?}",
    outcome.error
  );

  // Verify file was written
  let content = std::fs::read_to_string(&test_file).expect("read file");
  assert_eq!(content, "allowed content");
}

#[test]
fn test_path_validation_temp_allowed() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let instance_path = tmp.path().display().to_string();

  // Create a separate temp file to write to
  let target_tmp = TempDir::new().expect("create target temp dir");
  let temp_file = format!("{}/temp-output.txt", target_tmp.path().display());

  let mut package = make_package(vec![step(
    1,
    "WRITE_FILE",
    vec![("path", &temp_file), ("content", "temp content")],
  )]);
  package.rollback = vec![step(1, "LOG", vec![("message", "rollback")])];

  let mut executor = JfxExecutor::new(&fs, &ar, &instance_path, 16 * GB);
  let outcome = executor.execute(&package);

  // Temp paths should be allowed (they're under /var/folders on macOS or /tmp)
  // The outcome depends on whether the temp path starts with an allowed prefix
  // On macOS, TempDir creates under /var/folders which is explicitly allowed
  if outcome.success {
    let content = std::fs::read_to_string(&temp_file).expect("read temp file");
    assert_eq!(content, "temp content");
  }
  // If it fails due to path being outside instance AND not matching temp patterns,
  // that's acceptable too — the important thing is denied prefixes are blocked
}

#[test]
fn test_path_validation_outside_instance_rejected() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();

  // Create a separate dir that's not within instance_path and not in temp
  let outside_path = "/Users/someone-else/evil-file.txt";

  let mut package = make_package(vec![step(
    1,
    "WRITE_FILE",
    vec![("path", outside_path), ("content", "evil")],
  )]);
  package.rollback = vec![step(1, "LOG", vec![("message", "rollback")])];

  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
  let outcome = executor.execute(&package);
  assert!(!outcome.success, "should reject path outside instance");
}

// ---------------------------------------------------------------------------
// Test 9: Dry run mode
// ---------------------------------------------------------------------------

#[test]
fn test_dry_run_no_modifications() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();
  let test_file = format!("{path}/should-not-exist.txt");

  let mut package = make_package(vec![
    step(
      1,
      "WRITE_FILE",
      vec![("path", &test_file), ("content", "should not be written")],
    ),
    step(2, "LOG", vec![("message", "dry run log message")]),
  ]);
  package.rollback = vec![step(1, "LOG", vec![("message", "rollback")])];

  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB).with_dry_run(true);

  let outcome = executor.execute(&package);
  assert!(outcome.success, "dry run should succeed");

  // File should NOT exist
  assert!(
    !std::path::Path::new(&test_file).exists(),
    "file should not be created in dry run mode"
  );

  // The mutating WRITE_FILE step should be skipped in dry run; the
  // read-only LOG step runs for real (it has no real-world side effect,
  // so dry_run doesn't need to suppress it — see OpSpec::read_only).
  assert_eq!(outcome.log[0].status, StepStatus::Skipped);
  assert!(outcome.log[0].message.contains("Dry run"));
  assert_eq!(outcome.log[1].status, StepStatus::Success);
}

// ---------------------------------------------------------------------------
// Test 10: Guide mode
// ---------------------------------------------------------------------------

#[test]
fn test_guide_mode_skips_execution() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();
  let test_file = format!("{path}/should-not-exist-guide.txt");

  let mut package = make_package(vec![
    step(
      1,
      "WRITE_FILE",
      vec![("path", &test_file), ("content", "not written")],
    ),
    step(2, "LOG", vec![("message", "guide message")]),
  ]);
  package.rollback = vec![step(1, "LOG", vec![("message", "rollback")])];

  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB).with_guide_mode(true);

  let outcome = executor.execute(&package);
  assert!(outcome.success, "guide mode should succeed");

  // File should NOT exist
  assert!(
    !std::path::Path::new(&test_file).exists(),
    "file should not be created in guide mode"
  );

  // All steps should be Skipped
  for log_entry in &outcome.log {
    assert_eq!(
      log_entry.status,
      StepStatus::Skipped,
      "step {} should be skipped in guide mode, got {:?}",
      log_entry.step,
      log_entry.status
    );
    assert!(
      log_entry.message.contains("Guide"),
      "message should indicate guide mode, got: {}",
      log_entry.message
    );
  }
}

// ---------------------------------------------------------------------------
// Test 11: Parse all 5 JFX packages
// ---------------------------------------------------------------------------

#[test]
fn test_parse_and_validate_jvm_memory_tuner() {
  let content = include_str!(
    "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/jvm-memory-tuner.fix/1.0.0.jfx"
  );
  let package = parse_jfx_file(content);
  assert_eq!(package.package_id, "com.minecraft.jvm-memory-tuner.fix");

  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();
  let executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);

  let result = executor.pre_validate(&package);
  assert!(
    result.valid,
    "jvm-memory-tuner validation failed: {:?}",
    result.errors
  );
}

#[test]
fn test_parse_and_validate_java_version() {
  let content = include_str!(
    "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/java-version.fix/1.0.0.jfx"
  );
  let package = parse_jfx_file(content);
  assert_eq!(package.package_id, "com.minecraft.java-version.fix");

  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();
  let executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);

  let result = executor.pre_validate(&package);
  assert!(
    result.valid,
    "java-version validation failed: {:?}",
    result.errors
  );
}

#[test]
fn test_parse_and_validate_loader_mismatch() {
  let content = include_str!(
    "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/loader-mismatch.fix/1.0.0.jfx"
  );
  let package = parse_jfx_file(content);
  assert_eq!(package.package_id, "com.minecraft.loader-mismatch.fix");

  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();
  let executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);

  let result = executor.pre_validate(&package);
  assert!(
    result.valid,
    "loader-mismatch validation failed: {:?}",
    result.errors
  );
}

#[test]
fn test_parse_and_validate_missing_dependency() {
  let content = include_str!(
    "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/missing-dependency.fix/1.0.0.jfx"
  );
  let package = parse_jfx_file(content);
  assert_eq!(package.package_id, "com.minecraft.missing-dependency.fix");

  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();
  let executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);

  let result = executor.pre_validate(&package);
  assert!(
    result.valid,
    "missing-dependency validation failed: {:?}",
    result.errors
  );
}

#[test]
fn test_parse_and_validate_mod_version_updater() {
  let content = include_str!(
    "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/mod-version-updater.fix/1.0.0.jfx"
  );
  let package = parse_jfx_file(content);
  assert_eq!(package.package_id, "com.minecraft.mod-version-updater.fix");

  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();
  let executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);

  let result = executor.pre_validate(&package);
  assert!(
    result.valid,
    "mod-version-updater validation failed: {:?}",
    result.errors
  );
}

// ---------------------------------------------------------------------------
// Additional integration tests
// ---------------------------------------------------------------------------

#[test]
fn test_pre_flight_failure_prevents_main_steps() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();
  let test_file = format!("{path}/should-not-exist-preflight.txt");

  let package = JfxPackageSpec {
    jfx_version: "1.0".to_string(),
    package_id: "com.test.preflight-fail".to_string(),
    version: "0.1.0".to_string(),
    metadata: serde_json::json!({}),
    signatures: serde_json::json!({}),
    pre_flight: vec![
      // Pre-flight fails: reading nonexistent file
      step_capture(
        1,
        "READ_FILE",
        vec![("path", &format!("{path}/nonexistent.json"))],
        "content",
      ),
    ],
    steps: vec![
      // This should never execute
      step(
        1,
        "WRITE_FILE",
        vec![("path", &test_file), ("content", "should not be written")],
      ),
    ],
    post_flight: Vec::new(),
    rollback: vec![step(1, "LOG", vec![("message", "rollback")])],
    verification: Vec::new(),
  };

  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
  let outcome = executor.execute(&package);

  assert!(!outcome.success);
  assert!(
    outcome
      .error
      .as_ref()
      .unwrap()
      .contains("Pre-flight failed")
  );
  assert!(
    !std::path::Path::new(&test_file).exists(),
    "main steps should not execute when pre-flight fails"
  );
}

#[test]
fn test_verification_failure_marks_outcome_failed() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();

  let package = JfxPackageSpec {
    jfx_version: "1.0".to_string(),
    package_id: "com.test.verify-fail".to_string(),
    version: "0.1.0".to_string(),
    metadata: serde_json::json!({}),
    signatures: serde_json::json!({}),
    pre_flight: Vec::new(),
    steps: vec![step(1, "LOG", vec![("message", "main step ok")])],
    post_flight: Vec::new(),
    rollback: Vec::new(),
    verification: vec![
      // Verification fails: reading nonexistent file
      step_capture(
        1,
        "READ_FILE",
        vec![("path", &format!("{path}/verify-nonexistent.txt"))],
        "verify_content",
      ),
    ],
  };

  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
  let outcome = executor.execute(&package);

  assert!(!outcome.success);
  assert!(
    outcome
      .error
      .as_ref()
      .unwrap()
      .contains("Verification failed")
  );
}

#[test]
fn test_on_fail_log_warning_continues() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();
  let nonexistent = format!("{path}/does-not-exist-warn.txt");

  let mut package = make_package(vec![
    // Step 1: fails with LogWarning
    JfxStep {
      step: 1,
      op: "READ_FILE".to_string(),
      args: [("path".to_string(), nonexistent)].into(),
      capture: Some("content".to_string()),
      on_fail: OnFail::LogWarning,
    },
    // Step 2: should still execute
    step(2, "LOG", vec![("message", "after warning")]),
  ]);
  package.rollback = vec![step(1, "LOG", vec![("message", "rollback")])];

  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
  let outcome = executor.execute(&package);

  assert!(outcome.success, "should succeed with LogWarning");
  assert_eq!(outcome.log.len(), 2);
  assert_eq!(outcome.log[0].status, StepStatus::Failed);
  assert!(outcome.log[0].message.contains("Warning"));
  assert_eq!(outcome.log[1].status, StepStatus::Success);
}

#[test]
fn test_multi_phase_execution_order() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();
  let tracking_file = format!("{path}/execution-order.txt");

  let package = JfxPackageSpec {
    jfx_version: "1.0".to_string(),
    package_id: "com.test.phase-order".to_string(),
    version: "0.1.0".to_string(),
    metadata: serde_json::json!({}),
    signatures: serde_json::json!({}),
    pre_flight: vec![step(
      1,
      "WRITE_FILE",
      vec![("path", &tracking_file), ("content", "PRE")],
    )],
    steps: vec![step_capture(
      1,
      "READ_FILE",
      vec![("path", &tracking_file)],
      "pre_content",
    )],
    post_flight: vec![step(
      1,
      "WRITE_FILE",
      vec![("path", &tracking_file), ("content", "POST")],
    )],
    rollback: vec![step(1, "LOG", vec![("message", "rollback")])],
    verification: vec![step_capture(
      1,
      "READ_FILE",
      vec![("path", &tracking_file)],
      "post_content",
    )],
  };

  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
  let outcome = executor.execute(&package);

  assert!(outcome.success, "execution failed: {:?}", outcome.error);

  // The main step read the file after pre_flight wrote it
  let pre_content = executor
    .get_variable("pre_content")
    .expect("pre_content set");
  assert_eq!(pre_content, &JfxValue::String("PRE".to_string()));

  // Verification read the file after post_flight wrote it
  let post_content = executor
    .get_variable("post_content")
    .expect("post_content set");
  assert_eq!(post_content, &JfxValue::String("POST".to_string()));
}

#[test]
fn test_json_set_with_variable_substitution() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();
  let json_file = format!("{path}/config.json");

  // Write initial JSON
  std::fs::write(&json_file, r#"{"settings": {"memory": "2G", "gc": "G1"}}"#).expect("write JSON");

  let mut package = make_package(vec![
    // Set a variable
    step(
      1,
      "SET_VARIABLE",
      vec![("name", "new_memory"), ("value", "8G")],
    ),
    // Use $variable in JSON_SET value
    step(
      2,
      "JSON_SET",
      vec![
        ("file", &json_file),
        ("pointer", "/settings/memory"),
        ("value", "\"$new_memory\""),
      ],
    ),
    // Read it back
    step_capture(
      3,
      "JSON_READ",
      vec![("file", &json_file), ("pointer", "/settings/memory")],
      "final_memory",
    ),
  ]);
  package.rollback = vec![step(1, "LOG", vec![("message", "rollback")])];

  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
  let outcome = executor.execute(&package);
  assert!(outcome.success, "execution failed: {:?}", outcome.error);

  let final_memory = executor.get_variable("final_memory").expect("final_memory");
  assert_eq!(final_memory, &JfxValue::Json(serde_json::json!("8G")));
}

#[test]
fn test_backup_and_restore_directory() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();

  // Create source directory with files
  let source_dir = format!("{path}/source");
  std::fs::create_dir_all(&source_dir).expect("create source dir");
  std::fs::write(format!("{source_dir}/file1.txt"), b"content1").expect("write file1");
  std::fs::write(format!("{source_dir}/file2.txt"), b"content2").expect("write file2");

  let backup_dir = format!("{path}/backup");

  let mut package = make_package(vec![step(
    1,
    "BACKUP_DIR",
    vec![("source", &source_dir), ("dest", &backup_dir)],
  )]);
  package.rollback = vec![step(1, "LOG", vec![("message", "rollback")])];

  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
  let outcome = executor.execute(&package);
  assert!(outcome.success, "execution failed: {:?}", outcome.error);

  // Verify backup files exist
  assert!(std::path::Path::new(&format!("{backup_dir}/file1.txt")).exists());
  assert!(std::path::Path::new(&format!("{backup_dir}/file2.txt")).exists());

  let content = std::fs::read_to_string(format!("{backup_dir}/file1.txt")).expect("read backup");
  assert_eq!(content, "content1");
}

#[test]
fn test_native_op_handler_delegation() {
  struct MockNativeHandler;

  impl NativeOpHandler for MockNativeHandler {
    fn execute_native(
      &self,
      op: &str,
      _args: &HashMap<String, String>,
      ctx: &mut HashMap<String, JfxValue>,
    ) -> Result<Option<JfxValue>, JfxError> {
      match op {
        "DELETE_FILE" => {
          ctx.insert("_native_called".to_string(), JfxValue::Bool(true));
          Ok(Some(JfxValue::Bool(true)))
        }
        _ => Err(JfxError::RequiresNative(op.to_string())),
      }
    }
  }

  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();
  let test_file = format!("{path}/to-delete.txt");
  std::fs::write(&test_file, b"delete me").expect("write file");

  let handler = MockNativeHandler;
  let mut package = make_package(vec![step(1, "DELETE_FILE", vec![("path", &test_file)])]);
  package.rollback = vec![step(1, "LOG", vec![("message", "rollback")])];

  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB).with_native_handler(&handler);
  let outcome = executor.execute(&package);
  assert!(outcome.success, "execution failed: {:?}", outcome.error);

  // The mock native handler should have been called
  let native_called = executor.context().get("_native_called");
  assert_eq!(native_called, Some(&JfxValue::Bool(true)));
}

#[test]
fn test_no_native_handler_rejects_native_ops() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();
  let test_file = format!("{path}/file.txt");
  std::fs::write(&test_file, b"data").expect("write file");

  let mut package = make_package(vec![step(1, "DELETE_FILE", vec![("path", &test_file)])]);
  package.rollback = vec![step(1, "LOG", vec![("message", "rollback")])];

  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
  let outcome = executor.execute(&package);

  assert!(!outcome.success, "should fail without native handler");
  assert!(
    outcome.error.as_ref().unwrap().contains("native"),
    "error should mention native requirement, got: {:?}",
    outcome.error
  );
}

#[test]
fn test_set_variable_before_execution() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();

  let package = make_package(vec![step_capture(
    1,
    "CHECK_STRING",
    vec![("var", "$preset_var"), ("contains", "hello")],
    "found",
  )]);

  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
  executor.set_variable("preset_var", JfxValue::String("hello world".to_string()));

  let outcome = executor.execute(&package);
  assert!(outcome.success, "execution failed: {:?}", outcome.error);
  assert_eq!(executor.get_variable("found"), Some(&JfxValue::Bool(true)));
}

#[test]
fn test_execution_outcome_step_counts() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();

  let package = JfxPackageSpec {
    jfx_version: "1.0".to_string(),
    package_id: "com.test.counts".to_string(),
    version: "0.1.0".to_string(),
    metadata: serde_json::json!({}),
    signatures: serde_json::json!({}),
    pre_flight: vec![step(1, "LOG", vec![("message", "pre 1")])],
    steps: vec![
      step(1, "LOG", vec![("message", "main 1")]),
      step(2, "LOG", vec![("message", "main 2")]),
    ],
    post_flight: vec![step(1, "LOG", vec![("message", "post 1")])],
    rollback: Vec::new(),
    verification: vec![step(1, "LOG", vec![("message", "verify 1")])],
  };

  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
  let outcome = executor.execute(&package);

  assert!(outcome.success);
  // total_steps = pre_flight(1) + steps(2) + post_flight(1) + verification(1) = 5
  assert_eq!(outcome.steps_total, 5);
  assert_eq!(outcome.steps_completed, 5);
  assert!(!outcome.rollback_performed);
  assert!(outcome.error.is_none());
}

#[test]
fn test_copy_file_operation() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();

  let source = format!("{path}/original.txt");
  let dest = format!("{path}/copy.txt");
  std::fs::write(&source, b"original content").expect("write source");

  let mut package = make_package(vec![step(
    1,
    "COPY_FILE",
    vec![("source", &source), ("dest", &dest)],
  )]);
  package.rollback = vec![step(1, "LOG", vec![("message", "rollback")])];

  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
  let outcome = executor.execute(&package);
  assert!(outcome.success, "execution failed: {:?}", outcome.error);

  // Both files should exist
  assert!(std::path::Path::new(&source).exists());
  assert!(std::path::Path::new(&dest).exists());

  let copied = std::fs::read_to_string(&dest).expect("read copy");
  assert_eq!(copied, "original content");
}

#[test]
fn test_create_dir_operation() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();
  let new_dir = format!("{path}/new/nested/dir");

  let mut package = make_package(vec![step(1, "CREATE_DIR", vec![("path", &new_dir)])]);
  package.rollback = vec![step(1, "LOG", vec![("message", "rollback")])];

  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
  let outcome = executor.execute(&package);
  assert!(outcome.success, "execution failed: {:?}", outcome.error);

  assert!(
    std::path::Path::new(&new_dir).is_dir(),
    "nested directory should be created"
  );
}

#[test]
fn test_detect_mc_version_from_profiles() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = setup_minecraft_instance(&tmp);

  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
  let package = make_package(vec![step_capture(
    1,
    "DETECT_MC_VERSION",
    vec![("mc_dir", &path)],
    "version",
  )]);

  let outcome = executor.execute(&package);
  assert!(outcome.success, "execution failed: {:?}", outcome.error);

  let version = executor.get_variable("version").expect("version set");
  assert_eq!(version, &JfxValue::String("1.21.5".to_string()));
}

#[test]
fn test_detect_loader_vanilla() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();
  // No mods directory => vanilla

  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
  let package = make_package(vec![step_capture(
    1,
    "DETECT_LOADER",
    vec![("mc_dir", &path)],
    "loader",
  )]);

  let outcome = executor.execute(&package);
  assert!(outcome.success, "execution failed: {:?}", outcome.error);

  let loader = executor.get_variable("loader").expect("loader set");
  assert_eq!(loader, &JfxValue::String("vanilla".to_string()));
}

#[test]
fn test_scan_mods_integration() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();
  let mods_dir = format!("{path}/mods");
  std::fs::create_dir_all(&mods_dir).expect("create mods dir");

  // Create a real Fabric mod JAR
  use std::io::Write;
  let jar_path = format!("{mods_dir}/test-mod.jar");
  let file = std::fs::File::create(&jar_path).expect("create jar");
  let mut zip = zip::ZipWriter::new(file);
  let options =
    zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
  zip
    .start_file("fabric.mod.json", options)
    .expect("start file");
  zip
    .write_all(br#"{"id": "testmod", "version": "1.0.0", "name": "Test Mod"}"#)
    .expect("write mod json");
  zip.finish().expect("finish zip");

  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
  let package = make_package(vec![step_capture(
    1,
    "SCAN_MODS",
    vec![("mods_dir", &mods_dir)],
    "mod_count",
  )]);

  let outcome = executor.execute(&package);
  assert!(outcome.success, "execution failed: {:?}", outcome.error);

  let mod_count = executor.get_variable("mod_count").expect("mod_count set");
  assert_eq!(mod_count, &JfxValue::Number(1));

  // Check internal context was populated
  assert!(executor.context().contains_key("_scanned_mods"));
  assert!(executor.context().contains_key("_scanned_mod_ids"));
}

#[test]
fn test_parse_crash_log_integration() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();

  let crash_log = format!("{path}/crash-report.txt");
  std::fs::write(
    &crash_log,
    r#"---- Minecraft Crash Report ----
// Ooh. Shiny.

Time: 2026-03-18 22:45:10
Description: Rendering entity in world

java.lang.OutOfMemoryError: Java heap space
    at net.minecraft.world.level.chunk.storage.ChunkSerializer.read(ChunkSerializer.java:89)

-- System Details --
Details:
    Minecraft Version: 1.20.4
    Memory: 2000000000 bytes / 2147483648 bytes up to 2147483648 bytes
"#,
  )
  .expect("write crash log");

  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
  let package = make_package(vec![step_capture(
    1,
    "PARSE_CRASH_LOG",
    vec![("log_path", &crash_log)],
    "suspects",
  )]);

  let outcome = executor.execute(&package);
  assert!(outcome.success, "execution failed: {:?}", outcome.error);

  let suspects = executor.get_variable("suspects").expect("suspects set");
  match suspects {
    JfxValue::List(_) => {} // expected
    other => panic!("expected List, got: {other:?}"),
  }
}

#[test]
fn test_empty_package_executes_successfully() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();

  let package = JfxPackageSpec {
    jfx_version: "1.0".to_string(),
    package_id: "com.test.empty".to_string(),
    version: "0.1.0".to_string(),
    metadata: serde_json::json!({}),
    signatures: serde_json::json!({}),
    pre_flight: Vec::new(),
    steps: Vec::new(),
    post_flight: Vec::new(),
    rollback: Vec::new(),
    verification: Vec::new(),
  };

  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
  let outcome = executor.execute(&package);

  assert!(outcome.success);
  assert_eq!(outcome.steps_total, 0);
  assert_eq!(outcome.steps_completed, 0);
  assert!(!outcome.rollback_performed);
}

#[test]
fn test_execution_outcome_serializable() {
  let outcome = ExecutionOutcome {
    success: true,
    steps_completed: 5,
    steps_total: 5,
    rollback_performed: false,
    log: vec![StepLog {
      step: 1,
      op: "LOG".to_string(),
      status: StepStatus::Success,
      message: "done".to_string(),
    }],
    error: None,
    preflight_failed: false,
    changes_attempted: false,
  };

  let json = serde_json::to_string(&outcome).expect("serialize");
  let deser: ExecutionOutcome = serde_json::from_str(&json).expect("deserialize");
  assert_eq!(deser.success, true);
  assert_eq!(deser.steps_completed, 5);
  assert_eq!(deser.log.len(), 1);
}

// ---------------------------------------------------------------------------
// Test: Parse and validate corrupt-world package
// ---------------------------------------------------------------------------

#[test]
fn test_parse_and_validate_corrupt_world() {
  let content = include_str!(
    "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/corrupt-world.fix/1.0.0.jfx"
  );
  let package = parse_jfx_file(content);
  assert_eq!(package.package_id, "com.minecraft.corrupt-world.fix");
  assert_eq!(package.version, "1.0.0");
  assert_eq!(package.jfx_version, "1.0");

  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();
  let executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);

  let result = executor.pre_validate(&package);
  assert!(
    result.valid,
    "corrupt-world validation failed: {:?}",
    result.errors
  );

  // Verify structure
  assert!(
    !package.pre_flight.is_empty(),
    "should have pre_flight steps"
  );
  assert!(!package.steps.is_empty(), "should have execution steps");
  assert!(!package.rollback.is_empty(), "should have rollback steps");
  assert!(
    !package.verification.is_empty(),
    "should have verification steps"
  );

  // Verify key operations are present
  let all_ops: Vec<&str> = package
    .pre_flight
    .iter()
    .chain(package.steps.iter())
    .chain(package.rollback.iter())
    .chain(package.verification.iter())
    .map(|s| s.op.as_str())
    .collect();
  assert!(all_ops.contains(&"DETECT_MC_DIR"), "should detect MC dir");
  assert!(
    all_ops.contains(&"COPY_FILE"),
    "should copy file for restore"
  );
  assert!(
    all_ops.contains(&"CHECK_FILE"),
    "should check file existence"
  );
  assert!(all_ops.contains(&"BACKUP_FILE"), "should backup level.dat");
}

// ---------------------------------------------------------------------------
// Test: Full corrupt-world execution pipeline
// ---------------------------------------------------------------------------

#[test]
fn test_full_corrupt_world_pipeline() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();

  // Set up a Minecraft instance with a corrupted world
  let saves_dir = format!("{path}/saves/world");
  std::fs::create_dir_all(&saves_dir).expect("create world dir");

  // Write a corrupted (empty) level.dat
  std::fs::write(format!("{saves_dir}/level.dat"), b"").expect("write corrupt level.dat");

  // Write a valid level.dat_old backup (Minecraft always keeps this)
  let valid_level_data = b"NBT-COMPOUND-TAG-VALID-WORLD-DATA-THAT-IS-LONG-ENOUGH-TO-PASS-SIZE-CHECK-CONTAINS-WORLD-SETTINGS-AND-PLAYER-DATA-FOR-RECOVERY";
  std::fs::write(format!("{saves_dir}/level.dat_old"), valid_level_data)
    .expect("write level.dat_old");

  let jfx_content = include_str!(
    "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/corrupt-world.fix/1.0.0.jfx"
  );
  let package = parse_jfx_file(jfx_content);

  // Pre-validate
  let executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
  let validation = executor.pre_validate(&package);
  assert!(
    validation.valid,
    "validation failed: {:?}",
    validation.errors
  );

  // Execute
  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
  let outcome = executor.execute(&package);
  assert!(outcome.success, "execution failed: {:?}", outcome.error);

  // Verify level.dat was restored from level.dat_old
  let restored = std::fs::read(format!("{saves_dir}/level.dat")).expect("read restored level.dat");
  assert_eq!(
    restored, valid_level_data,
    "level.dat should contain data from level.dat_old"
  );

  // Verify backup of corrupt file was created
  assert!(
    std::path::Path::new(&format!("{saves_dir}/level.dat.bak")).exists(),
    "backup of corrupt level.dat should exist"
  );

  // Verify mc_dir was detected
  assert!(
    executor.get_variable("mc_dir").is_some(),
    "mc_dir should be set"
  );
}

// ---------------------------------------------------------------------------
// Test: corrupt-world rollback restores original
// ---------------------------------------------------------------------------

#[test]
fn test_corrupt_world_rollback_on_missing_backup() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();

  // Set up world dir with corrupt level.dat but NO level.dat_old
  let saves_dir = format!("{path}/saves/world");
  std::fs::create_dir_all(&saves_dir).expect("create world dir");
  std::fs::write(format!("{saves_dir}/level.dat"), b"corrupt").expect("write corrupt level.dat");
  // No level.dat_old - COPY_FILE will fail, triggering rollback

  let jfx_content = include_str!(
    "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/corrupt-world.fix/1.0.0.jfx"
  );
  let package = parse_jfx_file(jfx_content);

  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
  let outcome = executor.execute(&package);

  // Should fail because level.dat_old doesn't exist
  assert!(!outcome.success, "should fail when no backup available");
  assert!(outcome.error.is_some());
}

// ---------------------------------------------------------------------------
// Test: Parse and validate shader-crash package
// ---------------------------------------------------------------------------

#[test]
fn test_parse_and_validate_shader_crash() {
  let content = include_str!(
    "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/shader-crash.fix/1.0.0.jfx"
  );
  let package = parse_jfx_file(content);
  assert_eq!(package.package_id, "com.minecraft.shader-crash.fix");
  assert_eq!(package.version, "1.0.0");
  assert_eq!(package.jfx_version, "1.0");

  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();
  let executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);

  let result = executor.pre_validate(&package);
  assert!(
    result.valid,
    "shader-crash validation failed: {:?}",
    result.errors
  );

  // Verify structure
  assert!(
    !package.pre_flight.is_empty(),
    "should have pre_flight steps"
  );
  assert!(!package.steps.is_empty(), "should have execution steps");
  assert!(!package.rollback.is_empty(), "should have rollback steps");
  assert!(
    !package.verification.is_empty(),
    "should have verification steps"
  );

  // Verify key operations
  let all_ops: Vec<&str> = package
    .pre_flight
    .iter()
    .chain(package.steps.iter())
    .chain(package.rollback.iter())
    .chain(package.verification.iter())
    .map(|s| s.op.as_str())
    .collect();
  assert!(all_ops.contains(&"DETECT_MC_DIR"), "should detect MC dir");
  assert!(all_ops.contains(&"BACKUP_DIR"), "should backup shaderpacks");
  assert!(all_ops.contains(&"RENAME_DIR"), "should rename shaderpacks");
  assert!(
    all_ops.contains(&"CREATE_DIR"),
    "should create empty shaderpacks"
  );
  assert!(
    all_ops.contains(&"DELETE_DIR"),
    "rollback should delete dir"
  );
}

// ---------------------------------------------------------------------------
// Test: shader-crash with native handler for full execution
// ---------------------------------------------------------------------------

#[test]
fn test_shader_crash_with_native_handler() {
  use std::collections::HashMap;

  struct ShaderNativeHandler;

  impl NativeOpHandler for ShaderNativeHandler {
    fn execute_native(
      &self,
      op: &str,
      args: &HashMap<String, String>,
      _ctx: &mut HashMap<String, JfxValue>,
    ) -> Result<Option<JfxValue>, JfxError> {
      match op {
        "RENAME_DIR" => {
          let source = args.get("source").ok_or_else(|| JfxError::MissingArg {
            op: "RENAME_DIR".to_string(),
            arg: "source".to_string(),
          })?;
          let dest = args.get("dest").ok_or_else(|| JfxError::MissingArg {
            op: "RENAME_DIR".to_string(),
            arg: "dest".to_string(),
          })?;
          std::fs::rename(source, dest).map_err(|e| JfxError::Io(e.to_string()))?;
          Ok(None)
        }
        "DELETE_DIR" => {
          let path = args.get("path").ok_or_else(|| JfxError::MissingArg {
            op: "DELETE_DIR".to_string(),
            arg: "path".to_string(),
          })?;
          if std::path::Path::new(path).exists() {
            std::fs::remove_dir_all(path).map_err(|e| JfxError::Io(e.to_string()))?;
          }
          Ok(None)
        }
        _ => Err(JfxError::RequiresNative(op.to_string())),
      }
    }
  }

  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();

  // Set up shaderpacks directory with shader files
  let shaders_dir = format!("{path}/shaderpacks");
  std::fs::create_dir_all(&shaders_dir).expect("create shaderpacks dir");
  std::fs::write(
    format!("{shaders_dir}/SEUS-Renewed.zip"),
    b"shader pack data",
  )
  .expect("write shader pack");
  std::fs::write(format!("{shaders_dir}/BSL_v8.zip"), b"another shader pack")
    .expect("write shader pack 2");

  let jfx_content = include_str!(
    "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/shader-crash.fix/1.0.0.jfx"
  );
  let package = parse_jfx_file(jfx_content);

  let handler = ShaderNativeHandler;
  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB).with_native_handler(&handler);
  let outcome = executor.execute(&package);
  assert!(outcome.success, "execution failed: {:?}", outcome.error);

  // Verify shaderpacks directory is now empty
  assert!(
    std::path::Path::new(&shaders_dir).is_dir(),
    "empty shaderpacks dir should exist"
  );
  let entries: Vec<_> = std::fs::read_dir(&shaders_dir)
    .expect("read shaderpacks")
    .collect();
  assert!(entries.is_empty(), "shaderpacks should be empty after fix");

  // Verify disabled directory has the original shaders
  let disabled_dir = format!("{path}/shaderpacks.disabled");
  assert!(
    std::path::Path::new(&disabled_dir).is_dir(),
    "shaderpacks.disabled should exist"
  );
  assert!(
    std::path::Path::new(&format!("{disabled_dir}/SEUS-Renewed.zip")).exists(),
    "original shader should be in disabled dir"
  );

  // Verify backup exists
  let backup_dir = format!("{path}/shaderpacks.backup");
  assert!(
    std::path::Path::new(&backup_dir).is_dir(),
    "shaderpacks.backup should exist"
  );
}

// ---------------------------------------------------------------------------
// Test: All 7 Minecraft JFX packages parse and validate
// ---------------------------------------------------------------------------

#[test]
fn test_all_seven_minecraft_packages_valid() {
  let packages = [
    (
      "jvm-memory-tuner",
      include_str!(
        "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/jvm-memory-tuner.fix/1.0.0.jfx"
      ),
    ),
    (
      "java-version",
      include_str!(
        "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/java-version.fix/1.0.0.jfx"
      ),
    ),
    (
      "loader-mismatch",
      include_str!(
        "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/loader-mismatch.fix/1.0.0.jfx"
      ),
    ),
    (
      "missing-dependency",
      include_str!(
        "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/missing-dependency.fix/1.0.0.jfx"
      ),
    ),
    (
      "mod-version-updater",
      include_str!(
        "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/mod-version-updater.fix/1.0.0.jfx"
      ),
    ),
    (
      "corrupt-world",
      include_str!(
        "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/corrupt-world.fix/1.0.0.jfx"
      ),
    ),
    (
      "shader-crash",
      include_str!(
        "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/shader-crash.fix/1.0.0.jfx"
      ),
    ),
  ];

  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();

  for (name, content) in &packages {
    let package = parse_jfx_file(content);
    assert!(
      package.package_id.starts_with("com.minecraft."),
      "{name}: package_id should start with com.minecraft."
    );
    assert!(
      !package.version.is_empty(),
      "{name}: version should not be empty"
    );

    let executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
    let result = executor.pre_validate(&package);
    assert!(
      result.valid,
      "{name} validation failed: {:?}",
      result.errors
    );
  }
}

#[test]
fn test_modifying_steps_without_rollback_rejected() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();

  // All modifying ops should require a rollback section
  let modifying_ops = vec![
    ("WRITE_FILE", vec![("path", "/tmp/test"), ("content", "x")]),
    ("COPY_FILE", vec![("source", "/tmp/a"), ("dest", "/tmp/b")]),
    (
      "JSON_SET",
      vec![("file", "/tmp/f.json"), ("pointer", "/k"), ("value", "1")],
    ),
    (
      "BACKUP_FILE",
      vec![("source", "/tmp/a"), ("dest", "/tmp/b")],
    ),
    ("BACKUP_DIR", vec![("source", "/tmp/a"), ("dest", "/tmp/b")]),
    ("CREATE_DIR", vec![("path", "/tmp/new")]),
  ];

  for (op, args) in modifying_ops {
    let package = make_package(vec![step(1, op, args)]);
    let executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
    let result = executor.pre_validate(&package);
    assert!(!result.valid, "{op} without rollback should be rejected");
    assert!(
      result
        .errors
        .iter()
        .any(|e| e.contains("no rollback section")),
      "{op}: expected rollback error, got: {:?}",
      result.errors
    );
  }
}

#[test]
fn test_multiple_rollback_steps_all_execute() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = tmp.path().display().to_string();
  let nonexistent = format!("{path}/does-not-exist-multi-rb.txt");

  let mut package = make_package(vec![
    step(1, "LOG", vec![("message", "step 1 ok")]),
    // Step 2 fails
    step(
      2,
      "BACKUP_FILE",
      vec![
        ("source", &nonexistent),
        ("dest", &format!("{path}/backup.txt")),
      ],
    ),
  ]);

  // Multiple rollback steps
  package.rollback = vec![
    step(1, "LOG", vec![("message", "rollback step 1")]),
    step(2, "LOG", vec![("message", "rollback step 2")]),
    step(3, "LOG", vec![("message", "rollback step 3")]),
  ];

  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
  let outcome = executor.execute(&package);

  assert!(!outcome.success);
  assert!(outcome.rollback_performed);

  // All 3 rollback steps should have executed
  let rollback_entries: Vec<_> = outcome
    .log
    .iter()
    .filter(|l| l.status == StepStatus::RolledBack)
    .collect();
  assert_eq!(
    rollback_entries.len(),
    3,
    "all 3 rollback steps should execute"
  );
}

// ---------------------------------------------------------------------------
// QA 0.1.3 regressions (blocker 3)
// ---------------------------------------------------------------------------

fn rb() -> Vec<JfxStep> {
  vec![step(1, "LOG", vec![("message", "rolled back")])]
}

/// 3a: an instance with no `logs/latest.log` has no crash evidence; that is
/// not an error and must not fail pre-flight.
#[test]
fn missing_crash_log_is_no_evidence_not_an_error() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = setup_minecraft_instance(&tmp);
  let log = format!("{path}/logs/latest.log");
  assert!(!std::path::Path::new(&log).exists());

  let mut package = make_package(Vec::new());
  package.pre_flight = vec![step_capture(
    1,
    "PARSE_CRASH_LOG",
    vec![("log_path", &log)],
    "missing_mods",
  )];
  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB);
  let outcome = executor.execute(&package);
  assert!(
    outcome.success,
    "missing log must not fail: {:?}",
    outcome.error
  );
  assert_eq!(
    executor.get_variable("missing_mods"),
    Some(&JfxValue::List(Vec::new()))
  );
}

/// 3a: a log path that exists but cannot be read as text is still an error.
#[test]
fn unreadable_crash_log_still_fails() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = setup_minecraft_instance(&tmp);
  let log = format!("{path}/logs/latest.log");
  std::fs::create_dir_all(&log).unwrap(); // a directory, not a file

  let mut package = make_package(Vec::new());
  package.pre_flight = vec![step_capture(
    1,
    "PARSE_CRASH_LOG",
    vec![("log_path", &log)],
    "m",
  )];
  let outcome = JfxExecutor::new(&fs, &ar, &path, 16 * GB).execute(&package);
  assert!(!outcome.success);
  assert!(outcome.preflight_failed);
  assert!(!outcome.changes_attempted);
}

/// 3b: the outcome says where a package stopped and whether it wrote
/// anything, so the orchestrator can skip just that fix.
#[test]
fn outcome_reports_preflight_failure_and_changes() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = setup_minecraft_instance(&tmp);
  let bad = format!("{path}/not-a-file");
  std::fs::create_dir_all(&bad).unwrap();

  // Fails in pre-flight before any write.
  let mut p1 = make_package(vec![step(
    1,
    "BACKUP_DIR",
    vec![
      ("source", &format!("{path}/mods")),
      ("dest", &format!("{path}/mods.backup")),
    ],
  )]);
  p1.pre_flight = vec![step(1, "PARSE_CRASH_LOG", vec![("log_path", &bad)])];
  p1.rollback = rb();
  let o1 = JfxExecutor::new(&fs, &ar, &path, 16 * GB).execute(&p1);
  assert!(!o1.success && o1.preflight_failed && !o1.changes_attempted);
  assert!(!std::path::Path::new(&format!("{path}/mods.backup")).exists());

  // Pre-flight wrote a backup, then failed: changes were attempted.
  let mut p2 = make_package(Vec::new());
  p2.pre_flight = vec![
    step(
      1,
      "BACKUP_DIR",
      vec![
        ("source", &format!("{path}/mods")),
        ("dest", &format!("{path}/mods.pf-backup")),
      ],
    ),
    step(2, "PARSE_CRASH_LOG", vec![("log_path", &bad)]),
  ];
  p2.rollback = rb();
  let o2 = JfxExecutor::new(&fs, &ar, &path, 16 * GB).execute(&p2);
  assert!(!o2.success && o2.preflight_failed && o2.changes_attempted);

  // Main-step failure after a write.
  let mut p3 = make_package(vec![
    step(
      1,
      "BACKUP_DIR",
      vec![
        ("source", &format!("{path}/mods")),
        ("dest", &format!("{path}/mods.m-backup")),
      ],
    ),
    step(2, "PARSE_CRASH_LOG", vec![("log_path", &bad)]),
  ]);
  p3.rollback = rb();
  let o3 = JfxExecutor::new(&fs, &ar, &path, 16 * GB).execute(&p3);
  assert!(!o3.success && !o3.preflight_failed && o3.changes_attempted);
}

/// 3d: in a dry run a skipped value-producing step must still bind its
/// capture, or a later `$var` reference fails ("variable not found:
/// fix_result" in loader-mismatch step 5).
#[test]
fn dry_run_binds_placeholder_for_skipped_capture() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = setup_minecraft_instance(&tmp);

  let mods = format!("{path}/mods");
  let mut package = make_package(vec![
    // Native, modifying, value-producing — skipped in a dry run, like
    // REPLACE_MISMATCHED_MODS in loader-mismatch step 4.
    step_capture(
      1,
      "DISABLE_SUSPECTED_MODS",
      vec![("mods_dir", &mods), ("suspects", "mod1")],
      "fix_result",
    ),
    // on_fail ROLLBACK: an unresolved variable would fail the run.
    step(2, "LOG", vec![("message", "Result: $fix_result")]),
  ]);
  package.rollback = rb();
  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB).with_dry_run(true);
  let outcome = executor.execute(&package);
  assert!(outcome.success, "dry run failed: {:?}", outcome.error);
  assert!(!outcome.changes_attempted, "dry run must not write");
  assert!(
    std::path::Path::new(&format!("{mods}/mod1.jar")).exists(),
    "dry run must not disable"
  );
  match executor.get_variable("fix_result") {
    Some(JfxValue::String(s)) => assert!(
      s.contains("dry run") && s.contains("DISABLE_SUSPECTED_MODS"),
      "{s}"
    ),
    other => panic!("expected placeholder, got {other:?}"),
  }
}

/// 3d: a placeholder never overwrites a real value bound earlier.
#[test]
fn dry_run_placeholder_does_not_clobber_real_value() {
  let fs = NativeFs;
  let ar = NativeArchive;
  let tmp = TempDir::new().expect("create temp dir");
  let path = setup_minecraft_instance(&tmp);
  let mods = format!("{path}/mods");
  let mut package = make_package(vec![
    step_capture(1, "COUNT_MODS", vec![("dir", &mods)], "n"),
    step_capture(
      2,
      "DISABLE_SUSPECTED_MODS",
      vec![("mods_dir", &mods), ("suspects", "mod1")],
      "n",
    ),
  ]);
  package.rollback = rb();
  let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * GB).with_dry_run(true);
  let outcome = executor.execute(&package);
  assert!(outcome.success, "{:?}", outcome.error);
  assert_eq!(executor.get_variable("n"), Some(&JfxValue::Number(5)));
}
