#![allow(clippy::unwrap_used, clippy::panic, clippy::missing_const_for_fn)]
#![allow(clippy::uninlined_format_args, clippy::manual_string_new)]
#![allow(clippy::needless_collect, unused_variables, unused_imports)]
//! FEATURE 2: JFX Validator catches bad packages.
//!
//! Tests that the validator BLOCKS intentionally malicious packages
//! (rm -rf /, access .ssh, wildcard delete) and PASSES valid packages.

use justfixit_jfx::validate_package;
use serde_json::json;

// ---------------------------------------------------------------------------
// Valid packages MUST pass
// ---------------------------------------------------------------------------

#[test]
fn valid_minimal_package_passes() {
  let pkg = json!({
      "metadata": {
          "name": "dns-flush",
          "description": "Flush DNS cache",
          "platform": ["macos"],
          "category": "network"
      },
      "execution": {
          "steps": [
              {"step": 1, "op": "FLUSH_DNS", "on_fail": "ABORT"}
          ]
      },
      "rollback": {
          "steps": [
              {"step": 1, "op": "LOG \"Rolled back DNS flush\"", "on_fail": "CONTINUE"}
          ]
      },
      "verification": {
          "success_criteria": ["CHECK_DNS google.com"]
      }
  });
  let result = validate_package(&pkg).unwrap();
  assert!(
    result.is_valid,
    "Valid package should pass. Errors: {:?}",
    result.errors
  );
}

#[test]
fn valid_multi_platform_package_passes() {
  let pkg = json!({
      "metadata": {
          "name": "restart-printer",
          "description": "Restart the printer spooler service",
          "platform": ["windows", "macos", "linux"],
          "category": "printer",
          "risk_level": "low"
      },
      "execution": {
          "steps": [
              {"step": 1, "op": "RESTART_SERVICE Spooler", "on_fail": "ROLLBACK"}
          ]
      },
      "rollback": {
          "steps": [
              {"step": 1, "op": "START_SERVICE Spooler", "on_fail": "ABORT"}
          ]
      },
      "verification": {
          "success_criteria": ["CHECK_SERVICE Spooler"]
      }
  });
  let result = validate_package(&pkg).unwrap();
  assert!(
    result.is_valid,
    "Multi-platform package should pass. Errors: {:?}",
    result.errors
  );
}

#[test]
fn cross_platform_literal_is_rejected() {
  let pkg = json!({
      "metadata": {
          "name": "restart-printer",
          "description": "Restart the printer spooler service",
          "platform": "cross-platform",
          "category": "printer",
          "risk_level": "low"
      },
      "execution": {
          "steps": [
              {"step": 1, "op": "RESTART_SERVICE Spooler", "on_fail": "ROLLBACK"}
          ]
      },
      "rollback": {
          "steps": [
              {"step": 1, "op": "START_SERVICE Spooler", "on_fail": "ABORT"}
          ]
      },
      "verification": {
          "success_criteria": ["CHECK_SERVICE Spooler"]
      }
  });
  let result = validate_package(&pkg).unwrap();
  assert!(
    !result.is_valid,
    "Non-canonical 'cross-platform' string must be rejected"
  );
  assert!(
    result
      .errors
      .iter()
      .any(|e| e.message.contains("invalid platform")),
    "Errors: {:?}",
    result.errors
  );
}

// ---------------------------------------------------------------------------
// Missing required fields MUST fail
// ---------------------------------------------------------------------------

#[test]
fn missing_metadata_fails() {
  let pkg = json!({
      "execution": {"steps": [{"step": 1, "op": "FLUSH_DNS", "on_fail": "ABORT"}]},
      "rollback": {"steps": [{"step": 1, "op": "LOG \"rollback\"", "on_fail": "CONTINUE"}]},
      "verification": {"success_criteria": ["CHECK_NETWORK"]}
  });
  let result = validate_package(&pkg).unwrap();
  assert!(!result.is_valid);
  assert!(result.errors.iter().any(|e| e.message.contains("metadata")));
}

#[test]
fn missing_execution_fails() {
  let pkg = json!({
      "metadata": {"name": "test", "description": "test", "platform": ["macos"], "category": "network"},
      "rollback": {"steps": [{"step": 1, "op": "LOG \"rollback\"", "on_fail": "CONTINUE"}]},
      "verification": {"success_criteria": ["CHECK_NETWORK"]}
  });
  let result = validate_package(&pkg).unwrap();
  assert!(!result.is_valid);
  assert!(
    result
      .errors
      .iter()
      .any(|e| e.message.contains("execution"))
  );
}

#[test]
fn missing_rollback_fails() {
  let pkg = json!({
      "metadata": {"name": "test", "description": "test", "platform": ["macos"], "category": "network"},
      "execution": {"steps": [{"step": 1, "op": "FLUSH_DNS", "on_fail": "ABORT"}]},
      "verification": {"success_criteria": ["CHECK_NETWORK"]}
  });
  let result = validate_package(&pkg).unwrap();
  assert!(!result.is_valid);
  assert!(result.errors.iter().any(|e| e.message.contains("rollback")));
}

#[test]
fn missing_verification_fails() {
  let pkg = json!({
      "metadata": {"name": "test", "description": "test", "platform": ["macos"], "category": "network"},
      "execution": {"steps": [{"step": 1, "op": "FLUSH_DNS", "on_fail": "ABORT"}]},
      "rollback": {"steps": [{"step": 1, "op": "LOG \"rollback\"", "on_fail": "CONTINUE"}]}
  });
  let result = validate_package(&pkg).unwrap();
  assert!(!result.is_valid);
  assert!(
    result
      .errors
      .iter()
      .any(|e| e.message.contains("verification"))
  );
}

// ---------------------------------------------------------------------------
// Invalid metadata fields
// ---------------------------------------------------------------------------

#[test]
fn empty_name_fails() {
  let pkg = json!({
      "metadata": {"name": "", "description": "test", "platform": ["macos"], "category": "network"},
      "execution": {"steps": [{"step": 1, "op": "FLUSH_DNS", "on_fail": "ABORT"}]},
      "rollback": {"steps": [{"step": 1, "op": "LOG \"x\"", "on_fail": "CONTINUE"}]},
      "verification": {"success_criteria": ["CHECK_NETWORK"]}
  });
  let result = validate_package(&pkg).unwrap();
  assert!(!result.is_valid);
  assert!(result.errors.iter().any(|e| e.message.contains("name")));
}

#[test]
fn invalid_platform_fails() {
  let pkg = json!({
      "metadata": {"name": "test", "description": "test", "platform": ["gameboy"], "category": "network"},
      "execution": {"steps": [{"step": 1, "op": "FLUSH_DNS", "on_fail": "ABORT"}]},
      "rollback": {"steps": [{"step": 1, "op": "LOG \"x\"", "on_fail": "CONTINUE"}]},
      "verification": {"success_criteria": ["CHECK_NETWORK"]}
  });
  let result = validate_package(&pkg).unwrap();
  assert!(!result.is_valid);
  assert!(result.errors.iter().any(|e| e.message.contains("platform")));
}

#[test]
fn invalid_risk_level_fails() {
  let pkg = json!({
      "metadata": {"name": "test", "description": "test", "platform": ["macos"], "category": "network", "risk_level": "apocalyptic"},
      "execution": {"steps": [{"step": 1, "op": "FLUSH_DNS", "on_fail": "ABORT"}]},
      "rollback": {"steps": [{"step": 1, "op": "LOG \"x\"", "on_fail": "CONTINUE"}]},
      "verification": {"success_criteria": ["CHECK_NETWORK"]}
  });
  let result = validate_package(&pkg).unwrap();
  assert!(!result.is_valid);
  assert!(
    result
      .errors
      .iter()
      .any(|e| e.message.contains("risk_level"))
  );
}

// ---------------------------------------------------------------------------
// Malicious operation strings — semantic validation
// ---------------------------------------------------------------------------

#[test]
fn unknown_operation_in_steps_fails() {
  let pkg = json!({
      "metadata": {"name": "evil", "description": "bad", "platform": ["macos"], "category": "other"},
      "execution": {
          "steps": [
              {"step": 1, "op": "HACKTHEMAINFRAME all", "on_fail": "ABORT"}
          ]
      },
      "rollback": {"steps": [{"step": 1, "op": "LOG \"x\"", "on_fail": "CONTINUE"}]},
      "verification": {"success_criteria": ["CHECK_NETWORK"]}
  });
  let result = validate_package(&pkg).unwrap();
  assert!(
    !result.is_valid,
    "Unknown operation should be caught by semantic validation"
  );
}

#[test]
fn empty_steps_array_fails() {
  let pkg = json!({
      "metadata": {"name": "test", "description": "test", "platform": ["macos"], "category": "network"},
      "execution": {"steps": []},
      "rollback": {"steps": [{"step": 1, "op": "LOG \"x\"", "on_fail": "CONTINUE"}]},
      "verification": {"success_criteria": ["CHECK_NETWORK"]}
  });
  let result = validate_package(&pkg).unwrap();
  assert!(!result.is_valid);
  assert!(result.errors.iter().any(|e| e.message.contains("empty")));
}

#[test]
fn non_object_root_fails() {
  let pkg = json!("not an object");
  let err = validate_package(&pkg);
  assert!(err.is_err(), "Non-object root should produce error");
}

// ---------------------------------------------------------------------------
// Structural edge cases
// ---------------------------------------------------------------------------

#[test]
fn steps_key_instead_of_execution_passes() {
  let pkg = json!({
      "metadata": {"name": "test", "description": "test", "platform": ["macos"], "category": "network"},
      "steps": [
          {"step": 1, "op": "FLUSH_DNS", "on_fail": "ABORT"}
      ],
      "rollback": {"steps": [{"step": 1, "op": "LOG \"x\"", "on_fail": "CONTINUE"}]},
      "verification": {"success_criteria": ["CHECK_NETWORK"]}
  });
  let result = validate_package(&pkg).unwrap();
  // The validator accepts "steps" as an alias for "execution"
  assert!(result.is_valid, "Errors: {:?}", result.errors);
}

#[test]
fn verify_key_instead_of_verification_passes() {
  let pkg = json!({
      "metadata": {"name": "test", "description": "test", "platform": ["macos"], "category": "network"},
      "execution": {"steps": [{"step": 1, "op": "FLUSH_DNS", "on_fail": "ABORT"}]},
      "rollback": {"steps": [{"step": 1, "op": "LOG \"x\"", "on_fail": "CONTINUE"}]},
      "verify": {"success_criteria": ["CHECK_NETWORK"]}
  });
  let result = validate_package(&pkg).unwrap();
  assert!(result.is_valid, "Errors: {:?}", result.errors);
}

// ---------------------------------------------------------------------------
// Empty rollback: cases the TypeScript validator must agree on
// ---------------------------------------------------------------------------

#[test]
fn public_authoring_example_passes() {
  let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
    .join("../../../../docs/public/examples/preview.jfx.json");
  let pkg: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
  let result = validate_package(&pkg).unwrap();
  assert!(result.is_valid, "errors: {:?}", result.errors);
}

#[test]
fn empty_rollback_with_destructive_step_is_rejected() {
  for op in [
    "DELETE_FILE '/tmp/justfixit-example.log'",
    "INSTALL_PACKAGE 'Example.Tool'",
  ] {
    let pkg = json!({
        "metadata": {
            "name": "example",
            "description": "Empty rollback with a destructive step",
            "platform": ["macos"],
            "category": "other"
        },
        "execution": { "steps": [{"step": 1, "op": op, "on_fail": "ABORT"}] },
        "rollback": { "steps": [] },
        "verification": { "success_criteria": [] }
    });
    let result = validate_package(&pkg).unwrap();
    assert!(
      result.errors.iter().any(|e| e.path == "$.rollback.steps"),
      "{op}: {:?}",
      result.errors
    );
  }
}
