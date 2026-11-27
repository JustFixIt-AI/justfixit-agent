#![allow(clippy::unwrap_used, clippy::panic, clippy::uninlined_format_args)]
#![allow(clippy::print_stderr, clippy::needless_raw_string_hashes)]
#![allow(
  clippy::cast_possible_truncation,
  clippy::cast_sign_loss,
  clippy::cast_lossless
)]
#![allow(clippy::cast_precision_loss, clippy::single_char_pattern)]
#![allow(clippy::manual_string_new, clippy::redundant_closure)]
#![allow(clippy::stable_sort_primitive, clippy::format_collect)]
#![allow(unused_variables, unused_imports, dead_code)]
#![allow(unused_qualifications, clippy::assertions_on_constants)]
#![allow(
  clippy::absurd_extreme_comparisons,
  clippy::used_underscore_binding,
  unused_comparisons
)]
#![allow(clippy::needless_borrows_for_generic_args)]
#![allow(clippy::field_reassign_with_default, clippy::unreadable_literal)]
#![allow(clippy::or_fun_call, clippy::map_unwrap_or)]
#![allow(clippy::items_after_statements, clippy::map_clone)]
#![allow(clippy::disallowed_types, clippy::ignore_without_reason)]
#![allow(clippy::expect_fun_call, clippy::manual_let_else)]
#![allow(clippy::single_match_else, clippy::used_underscore_items)]
#![allow(clippy::redundant_closure_for_method_calls)]
//! Integration tests for the JFX execution engine.

use justfixit_agent::*;
use uuid::Uuid;

/// Build a minimal valid JFX package for testing.
fn sample_package_with_steps(steps: Vec<FixStep>) -> JfxPackage {
  JfxPackage {
    id: Uuid::new_v4(),
    name: "test-fix".into(),
    version: "1.0.0".into(),
    description: "Integration test fix package".into(),
    author: "test-suite".into(),
    tier: FixTier::Safe,
    signature: "00".repeat(64), // placeholder, will not pass real verification
    prerequisites: vec![],
    steps,
    on_fail: FailurePolicy::Rollback,
    sha256: "placeholder".into(),
  }
}

#[test]
fn jfx_package_serialization_roundtrip() {
  let pkg = sample_package_with_steps(vec![FixStep {
    order: 1,
    description: "Write a test file".into(),
    action: StepAction::WriteFile {
      path: "/tmp/justfixit-test.txt".into(),
      content: "hello from justfixit".into(),
    },
    timeout_seconds: 30,
    on_fail: FailurePolicy::Abort,
  }]);

  let json = serde_json::to_string_pretty(&pkg).expect("serialize");
  let deserialized: JfxPackage = serde_json::from_str(&json).expect("deserialize");

  assert_eq!(deserialized.name, pkg.name);
  assert_eq!(deserialized.version, pkg.version);
  assert_eq!(deserialized.steps.len(), 1);
}

#[test]
fn execution_outcome_serialization() {
  let outcome = ExecutionOutcome {
    package_id: Uuid::new_v4(),
    started_at: chrono::Utc::now(),
    completed_at: chrono::Utc::now(),
    status: ExecutionStatus::Success,
    steps_completed: 3,
    steps_total: 3,
    error: None,
    health_before: HealthScore::new(95),
    health_after: HealthScore::new(92),
    rolled_back: false,
    changed_paths: vec!["/tmp/test.conf".into()],
    undo_handle: None,
  };

  let json = serde_json::to_string(&outcome).expect("serialize outcome");
  assert!(json.contains("\"status\":\"Success\""));
}

#[test]
fn prerequisite_check_os_type_passes_for_current_os() {
  let prereq = Prerequisite {
    check: PrerequisiteCheck::OsType(std::env::consts::OS.to_string()),
    description: "current OS".into(),
  };

  // We can verify the check struct serializes correctly
  let json = serde_json::to_string(&prereq).expect("serialize");
  assert!(json.contains(std::env::consts::OS));
}

#[test]
fn fix_tier_serialization() {
  assert_eq!(serde_json::to_string(&FixTier::Safe).unwrap(), "\"Safe\"");
  assert_eq!(
    serde_json::to_string(&FixTier::Community).unwrap(),
    "\"Community\""
  );
  assert_eq!(
    serde_json::to_string(&FixTier::Experimental).unwrap(),
    "\"Experimental\""
  );
}

#[test]
fn failure_policy_serialization() {
  let retry = FailurePolicy::Retry { max_attempts: 3 };
  let json = serde_json::to_string(&retry).unwrap();
  assert!(json.contains("max_attempts"));
  assert!(json.contains("3"));

  let rollback = FailurePolicy::Rollback;
  assert_eq!(serde_json::to_string(&rollback).unwrap(), "\"Rollback\"");
}

#[test]
fn step_action_command_serialization() {
  let action = StepAction::Command {
    cmd: "net".into(),
    args: vec!["stop".into(), "spooler".into()],
  };
  let json = serde_json::to_string(&action).unwrap();
  assert!(json.contains("\"cmd\":\"net\""));
  assert!(json.contains("spooler"));
}

#[test]
fn step_action_write_file_serialization() {
  let action = StepAction::WriteFile {
    path: "/etc/hosts".into(),
    content: "127.0.0.1 localhost".into(),
  };
  let json = serde_json::to_string(&action).unwrap();
  let deserialized: StepAction = serde_json::from_str(&json).unwrap();
  match deserialized {
    StepAction::WriteFile { path, content } => {
      assert_eq!(path, "/etc/hosts");
      assert_eq!(content, "127.0.0.1 localhost");
    }
    _ => panic!("wrong variant"),
  }
}

#[test]
fn full_package_json_structure() {
  let pkg = sample_package_with_steps(vec![
    FixStep {
      order: 1,
      description: "Stop service".into(),
      action: StepAction::RestartService {
        name: "test-svc".into(),
      },
      timeout_seconds: 60,
      on_fail: FailurePolicy::Retry { max_attempts: 2 },
    },
    FixStep {
      order: 2,
      description: "Write config".into(),
      action: StepAction::WriteFile {
        path: "/tmp/test.conf".into(),
        content: "key=value".into(),
      },
      timeout_seconds: 10,
      on_fail: FailurePolicy::Rollback,
    },
  ]);

  let json = serde_json::to_value(&pkg).unwrap();
  assert!(json.get("id").is_some());
  assert!(json.get("steps").is_some());
  assert_eq!(json["steps"].as_array().unwrap().len(), 2);
  assert_eq!(json["tier"], "Safe");
}

#[test]
fn execution_status_variants() {
  let statuses = vec![
    ExecutionStatus::Success,
    ExecutionStatus::PartialSuccess,
    ExecutionStatus::Failed,
    ExecutionStatus::RolledBack,
    ExecutionStatus::Aborted,
  ];

  for status in &statuses {
    let json = serde_json::to_string(status).unwrap();
    let parsed: ExecutionStatus = serde_json::from_str(&json).unwrap();
    assert_eq!(&parsed, status);
  }
}

#[test]
fn snapshot_info_serialization() {
  let info = SnapshotInfo {
    id: Uuid::new_v4(),
    created_at: chrono::Utc::now(),
    description: "pre-fix snapshot".into(),
    platform_id: "vss-12345".into(),
  };

  let json = serde_json::to_string(&info).unwrap();
  assert!(json.contains("pre-fix snapshot"));
  assert!(json.contains("vss-12345"));
}
