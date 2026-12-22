//! JFX Package Validator
//!
//! Two-phase validation of JFX packages:
//! 1. Schema validation — required fields, types, enum values
//! 2. Semantic validation — operation parseability, denied paths, wildcard deletes

use serde_json::Value;

use super::parser::parse_operation;
use crate::security::DeniedPathsConfig;
use crate::security::{validate_path_ascii, validate_path_length};

const VALID_PLATFORMS: &[&str] = &["macos", "windows", "linux"];

/// Maximum number of execution steps allowed in a single JFX package.
pub const MAX_STEPS: usize = 10_000;

/// Maximum length of a single operation string (bytes).
pub const MAX_OPERATION_LENGTH: usize = 65_536;

/// Known `metadata.category` values — kept in 1:1 parity with the `category`
/// enum in `packages/jfx-lang/src/schema/jfx-package.schema.json`. A value
/// outside this list emits a warning here and an error in the TypeScript
/// validator.
const VALID_CATEGORIES: &[&str] = &[
  "software-repair",
  "system-update",
  "network",
  "disk",
  "storage",
  "performance",
  "driver",
  "security",
  "printer",
  "printing",
  "browser",
  "audio",
  "display",
  "apps",
  "application",
  "system",
  "software",
  "hardware",
  "gaming",
  "privacy",
  "power",
  "peripherals",
  "update",
  "updates",
  "maintenance",
  "other",
];

const VALID_RISK_LEVELS: &[&str] = &["low", "medium", "high", "critical"];

const SIGNATURE_BLOCK_FIELDS: &[&str] = &["signer", "signature", "certificate"];

const VALID_ON_FAIL: &[&str] = &[
  "CONTINUE",
  "ABORT",
  "ROLLBACK",
  "LOG_WARNING",
  "RETRY",
  "SKIP",
];

#[derive(Debug, Clone)]
pub struct ValidationResult {
  pub is_valid: bool,
  pub errors: Vec<ValidationError>,
  pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ValidationError {
  pub path: String,
  pub message: String,
}

impl std::fmt::Display for ValidationError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(f, "{}: {}", self.path, self.message)
  }
}

#[derive(Debug, thiserror::Error)]
pub enum ValidatorError {
  #[error("invalid JSON: {0}")]
  InvalidJson(String),
}

/// Validate an entire JFX package — both structural (schema) and semantic.
pub fn validate_package(json: &Value) -> Result<ValidationResult, ValidatorError> {
  let mut errors = Vec::new();
  let mut warnings = Vec::new();

  let obj = json
    .as_object()
    .ok_or_else(|| ValidatorError::InvalidJson("package must be a JSON object".into()))?;

  // ─── Phase 1: Schema validation ──────────────────────────────

  // Required: metadata
  if let Some(metadata) = obj.get("metadata") {
    validate_metadata(metadata, &mut errors, &mut warnings);
  } else {
    errors.push(ValidationError {
      path: "$.metadata".into(),
      message: "required field 'metadata' is missing".into(),
    });
  }

  if let Some(signatures) = obj.get("signatures") {
    validate_signature_blocks(signatures, &mut errors);
  }

  // Required: execution OR steps (accept both key names)
  let execution = obj.get("execution").or_else(|| obj.get("steps"));
  if let Some(exec) = execution {
    validate_execution(exec, &mut errors);
  } else {
    errors.push(ValidationError {
      path: "$.execution".into(),
      message: "required field 'execution' (or 'steps') is missing".into(),
    });
  }

  // Required: rollback
  if let Some(rollback) = obj.get("rollback") {
    validate_rollback(rollback, &mut errors);
  } else {
    errors.push(ValidationError {
      path: "$.rollback".into(),
      message: "required field 'rollback' is missing".into(),
    });
  }

  // Required: verify OR verification
  let verify = obj.get("verification").or_else(|| obj.get("verify"));
  if verify.is_none() {
    errors.push(ValidationError {
      path: "$.verification".into(),
      message: "required field 'verification' (or 'verify') is missing".into(),
    });
  }

  // ─── Size limit checks ─────────────────────────────────────

  // Check step count limits
  if let Some(exec) = execution {
    let step_count = count_steps(exec);
    if step_count > MAX_STEPS {
      errors.push(ValidationError {
        path: "$.execution.steps".into(),
        message: format!("package has {step_count} steps, exceeds maximum of {MAX_STEPS}"),
      });
    }
  }

  // ─── Phase 2: Semantic validation ────────────────────────────

  // Optional provenance block validation (fail-closed when present).
  if let Some(provenance) = obj.get("provenance") {
    validate_provenance(provenance, &mut errors);
  }

  let security = DeniedPathsConfig::default();

  // Pre-compute whether every `STOP_SERVICE 'cryptsvc'` in execution appears
  // Verify ordered, unconditional transient service restoration across `execution`
  // and `rollback` for exempt services (`cryptsvc`, `wuauserv`).
  // Rollback itself is NEVER permitted to stop/disable/restart transient-exempt services.
  let empty_restore: std::collections::HashSet<String> = std::collections::HashSet::new();
  let allowed_transient_stops = execution
    .map(|exec| allowed_transient_stop_services(exec, obj.get("rollback")))
    .unwrap_or_default();

  // Validate all operation strings in execution steps
  if let Some(exec) = execution {
    validate_operations_in_execution(
      exec,
      &security,
      &allowed_transient_stops,
      &mut errors,
      &mut warnings,
    );
  }

  // Validate rollback operations (rollback must never stop transient-exempt services).
  if let Some(rollback) = obj.get("rollback") {
    validate_operations_in_section(
      rollback,
      "$.rollback",
      &security,
      &empty_restore,
      &mut errors,
      &mut warnings,
    );
  }

  // Validate verification operations
  if let Some(verify) = verify {
    validate_operations_in_verification(verify, &security, &mut errors, &mut warnings);
  }

  // ─── VAL-02: rollback coverage for destructive steps ────────
  if let Some(exec) = execution {
    validate_rollback_coverage(exec, obj.get("rollback"), &mut errors);
  }

  // Validate prerequisites (read-only predicate / diagnostic expressions)
  if let Some(prereqs) = obj.get("prerequisites") {
    if let Some(arr) = prereqs.as_array() {
      for (i, item) in arr.iter().enumerate() {
        if let Some(s) = item.as_str() {
          validate_condition_expression(
            s,
            &format!("$.prerequisites[{i}]"),
            &security,
            &mut errors,
          );
        }
      }
    }
  }

  // Validate diagnostics (read-only predicate / diagnostic expressions)
  if let Some(diag) = obj.get("diagnostics") {
    if let Some(rules) = diag.get("detection_rules").and_then(|v| v.as_array()) {
      for (i, item) in rules.iter().enumerate() {
        if let Some(s) = item.as_str() {
          validate_condition_expression(
            s,
            &format!("$.diagnostics.detection_rules[{i}]"),
            &security,
            &mut errors,
          );
        }
      }
    }
  }

  let is_valid = errors.is_empty();
  Ok(ValidationResult {
    is_valid,
    errors,
    warnings,
  })
}

fn validate_metadata(
  metadata: &Value,
  errors: &mut Vec<ValidationError>,
  warnings: &mut Vec<String>,
) {
  let Some(obj) = metadata.as_object() else {
    errors.push(ValidationError {
      path: "$.metadata".into(),
      message: "metadata must be an object".into(),
    });
    return;
  };

  // Required metadata fields
  for field in &["name", "description", "platform", "category"] {
    if !obj.contains_key(*field) {
      errors.push(ValidationError {
        path: format!("$.metadata.{field}"),
        message: format!("required metadata field '{field}' is missing"),
      });
    }
  }

  // Validate name is non-empty string
  if let Some(name) = obj.get("name") {
    if let Some(s) = name.as_str() {
      if s.is_empty() {
        errors.push(ValidationError {
          path: "$.metadata.name".into(),
          message: "name must not be empty".into(),
        });
      }
    } else {
      errors.push(ValidationError {
        path: "$.metadata.name".into(),
        message: "name must be a string".into(),
      });
    }
  }

  // Validate description is non-empty string
  if let Some(desc) = obj.get("description") {
    if let Some(s) = desc.as_str() {
      if s.is_empty() {
        errors.push(ValidationError {
          path: "$.metadata.description".into(),
          message: "description must not be empty".into(),
        });
      }
    } else {
      errors.push(ValidationError {
        path: "$.metadata.description".into(),
        message: "description must be a string".into(),
      });
    }
  }

  // Validate platform
  if let Some(platform) = obj.get("platform") {
    if let Some(arr) = platform.as_array() {
      if arr.is_empty() {
        errors.push(ValidationError {
          path: "$.metadata.platform".into(),
          message: "platform array must not be empty".into(),
        });
      }
      for (i, p) in arr.iter().enumerate() {
        if let Some(s) = p.as_str() {
          if !VALID_PLATFORMS.contains(&s) {
            errors.push(ValidationError {
              path: format!("$.metadata.platform[{i}]"),
              message: format!(
                "invalid platform '{s}', must be one of: {}",
                VALID_PLATFORMS.join(", ")
              ),
            });
          }
        }
      }
    } else if let Some(s) = platform.as_str() {
      if !VALID_PLATFORMS.contains(&s) {
        errors.push(ValidationError {
          path: "$.metadata.platform".into(),
          message: format!(
            "invalid platform '{s}', must be one of: {}",
            VALID_PLATFORMS.join(", ")
          ),
        });
      }
    } else {
      errors.push(ValidationError {
        path: "$.metadata.platform".into(),
        message: "platform must be an array of strings or a string".into(),
      });
    }
  }

  // Validate category
  if let Some(category) = obj.get("category") {
    if let Some(s) = category.as_str() {
      if !VALID_CATEGORIES.contains(&s) {
        warnings.push(format!(
          "unrecognized category '{s}' at $.metadata.category"
        ));
      }
    }
  }

  // Optional SPDX license identifier (docs/public/CATALOG_LICENSE_POLICY.md)
  if let Some(license) = obj.get("license")
    && !license.as_str().is_some_and(is_spdx_identifier)
  {
    errors.push(ValidationError {
      path: "$.metadata.license".into(),
      message: "license must be an SPDX identifier string (e.g. 'CC-BY-SA-4.0') when present"
        .into(),
    });
  }

  // Validate risk_level if present
  if let Some(risk) = obj.get("risk_level") {
    if let Some(s) = risk.as_str() {
      if !VALID_RISK_LEVELS.contains(&s) {
        errors.push(ValidationError {
          path: "$.metadata.risk_level".into(),
          message: format!(
            "invalid risk_level '{s}', must be one of: {}",
            VALID_RISK_LEVELS.join(", ")
          ),
        });
      }
    }
  }
}

fn is_spdx_identifier(s: &str) -> bool {
  s.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
    && s
      .chars()
      .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-'))
}

/// `docs/architecture/SIGNATURE_CONTRACT.md` §1.5: a vendor/platform signature
/// object carries only `signer`, `signature`, and `certificate`. Anything else
/// sits outside the signed content and is rejected.
fn validate_signature_blocks(signatures: &Value, errors: &mut Vec<ValidationError>) {
  for role in ["vendor", "platform"] {
    let Some(block) = signatures.get(role).and_then(Value::as_object) else {
      continue;
    };
    for key in block.keys() {
      if !SIGNATURE_BLOCK_FIELDS.contains(&key.as_str()) {
        errors.push(ValidationError {
          path: format!("$.signatures.{role}.{key}"),
          message: format!(
            "unknown signature field '{key}'; allowed: {}",
            SIGNATURE_BLOCK_FIELDS.join(", ")
          ),
        });
      }
    }
  }
}

fn validate_execution(exec: &Value, errors: &mut Vec<ValidationError>) {
  if let Some(obj) = exec.as_object() {
    let steps = obj.get("steps");
    match steps {
      Some(s) => {
        if let Some(arr) = s.as_array() {
          if arr.is_empty() {
            errors.push(ValidationError {
              path: "$.execution.steps".into(),
              message: "execution steps must not be empty".into(),
            });
          }
        } else {
          errors.push(ValidationError {
            path: "$.execution.steps".into(),
            message: "execution steps must be an array".into(),
          });
        }
      }
      None => {
        errors.push(ValidationError {
          path: "$.execution.steps".into(),
          message: "execution object must contain 'steps' array".into(),
        });
      }
    }
  } else if let Some(arr) = exec.as_array() {
    if arr.is_empty() {
      errors.push(ValidationError {
        path: "$.steps".into(),
        message: "steps array must not be empty".into(),
      });
    }
  } else {
    errors.push(ValidationError {
      path: "$.execution".into(),
      message: "execution must be an object with 'steps' or a direct array".into(),
    });
  }
}

fn validate_rollback(rollback: &Value, errors: &mut Vec<ValidationError>) {
  if let Some(obj) = rollback.as_object() {
    let steps = obj.get("steps");
    match steps {
      Some(s) => {
        if let Some(arr) = s.as_array() {
          if arr.is_empty() {
            errors.push(ValidationError {
              path: "$.rollback.steps".into(),
              message: "rollback steps must not be empty".into(),
            });
          }
        } else {
          errors.push(ValidationError {
            path: "$.rollback.steps".into(),
            message: "rollback steps must be an array".into(),
          });
        }
      }
      None => {
        errors.push(ValidationError {
          path: "$.rollback.steps".into(),
          message: "rollback object must contain 'steps' array".into(),
        });
      }
    }
  } else if let Some(arr) = rollback.as_array() {
    if arr.is_empty() {
      errors.push(ValidationError {
        path: "$.rollback".into(),
        message: "rollback array must not be empty".into(),
      });
    }
  } else {
    errors.push(ValidationError {
      path: "$.rollback".into(),
      message: "rollback must be an object with 'steps' or a direct array".into(),
    });
  }
}

/// Allowed `provenance.source` and `provenance.generated_by` enum values.
const VALID_PROVENANCE_SOURCES: &[&str] = &["pipeline", "human", "converted"];

/// Validate an optional top-level `provenance` block fail-closed.
///
/// Absence or `null` is valid. When present, `provenance` must be an object,
/// must not carry internal host metadata (`worker_host`), and must declare a
/// strictly allowlisted `source` or `generated_by` (`"pipeline"`, `"human"`, or `"converted"`).
fn validate_provenance(provenance: &Value, errors: &mut Vec<ValidationError>) {
  if provenance.is_null() {
    return;
  }
  let Some(obj) = provenance.as_object() else {
    errors.push(ValidationError {
      path: "$.provenance".into(),
      message: "provenance must be an object".into(),
    });
    return;
  };

  if obj.contains_key("worker_host") {
    errors.push(ValidationError {
      path: "$.provenance.worker_host".into(),
      message: "provenance.worker_host is forbidden (internal host metadata)".into(),
    });
  }

  let mut has_origin_field = false;
  for field in ["source", "generated_by"] {
    if let Some(val) = obj.get(field) {
      has_origin_field = true;
      match val.as_str() {
        Some(s) if VALID_PROVENANCE_SOURCES.contains(&s) => {}
        Some(other) => {
          errors.push(ValidationError {
            path: format!("$.provenance.{field}"),
            message: format!(
              "invalid provenance.{field} '{other}', must be one of: {}",
              VALID_PROVENANCE_SOURCES.join(", ")
            ),
          });
        }
        None => {
          errors.push(ValidationError {
            path: format!("$.provenance.{field}"),
            message: format!("provenance.{field} must be a string"),
          });
        }
      }
    }
  }

  if !has_origin_field {
    errors.push(ValidationError {
      path: "$.provenance".into(),
      message: format!(
        "provenance must specify 'source' or 'generated_by' (one of: {})",
        VALID_PROVENANCE_SOURCES.join(", ")
      ),
    });
  }

  if let Some(generated_at) = obj.get("generated_at") {
    if generated_at.as_str().is_none_or(|s| s.trim().is_empty()) {
      errors.push(ValidationError {
        path: "$.provenance.generated_at".into(),
        message: "provenance.generated_at must be a non-empty string".into(),
      });
    }
  }
}

/// Verify ordered, unconditional transient service restoration across `execution`
/// and `rollback` for each exempt service (`cryptsvc`, `wuauserv`):
/// 1. `rollback` MUST contain at least one unconditional (`if_depth == 0`)
///    `START_SERVICE '<svc>'` and MUST NOT stop, disable, or restart it.
/// 2. In `execution`, EVERY `STOP_SERVICE '<svc>'` MUST be followed by a
///    subsequent unconditional (`if_depth == 0`) `START_SERVICE '<svc>'`.
fn service_transient_stop_pairing_is_valid(
  exec: &Value,
  rollback: Option<&Value>,
  target_norm: &str,
) -> bool {
  let Some(rb) = rollback else {
    return false;
  };
  let matches_target = |raw: &str| {
    crate::platform::is_transient_stop_exempt_service(raw)
      && crate::policy::normalize_service_name(raw) == target_norm
  };

  let mut rb_if_depth = 0usize;
  let mut rb_restores_unconditionally = false;
  for raw_op in collect_operation_strings(rb) {
    let Ok(parsed) = parse_operation(&raw_op) else {
      continue;
    };
    match &parsed.operation {
      crate::operations::JfxOperation::If { .. } => rb_if_depth += 1,
      crate::operations::JfxOperation::EndIf => rb_if_depth = rb_if_depth.saturating_sub(1),
      crate::operations::JfxOperation::StopService { name }
      | crate::operations::JfxOperation::DisableService { name }
      | crate::operations::JfxOperation::RestartService { name }
        if matches_target(name) =>
      {
        return false;
      }
      crate::operations::JfxOperation::StartService { name }
        if rb_if_depth == 0 && matches_target(name) =>
      {
        rb_restores_unconditionally = true;
      }
      _ => {}
    }
  }
  if !rb_restores_unconditionally {
    return false;
  }

  let mut exec_if_depth = 0usize;
  let mut has_stop = false;
  let mut unrestored_stop = false;
  for raw_op in collect_operation_strings(exec) {
    let Ok(parsed) = parse_operation(&raw_op) else {
      continue;
    };
    match &parsed.operation {
      crate::operations::JfxOperation::If { .. } => exec_if_depth += 1,
      crate::operations::JfxOperation::EndIf => exec_if_depth = exec_if_depth.saturating_sub(1),
      crate::operations::JfxOperation::StopService { name } if matches_target(name) => {
        has_stop = true;
        unrestored_stop = true;
      }
      crate::operations::JfxOperation::StartService { name }
        if exec_if_depth == 0 && matches_target(name) =>
      {
        unrestored_stop = false;
      }
      _ => {}
    }
  }

  has_stop && !unrestored_stop
}

fn allowed_transient_stop_services(
  exec: &Value,
  rollback: Option<&Value>,
) -> std::collections::HashSet<String> {
  let mut allowed = std::collections::HashSet::new();
  if let Ok(pol) = crate::policy::policy() {
    for svc in &pol.services.transient_stop_exempt_services {
      if service_transient_stop_pairing_is_valid(exec, rollback, svc) {
        allowed.insert(svc.clone());
      }
    }
  }
  allowed
}

/// Validate a step object's optional `on_fail` field as a hard error when invalid.
fn validate_step_on_fail(step: &Value, step_path: &str, errors: &mut Vec<ValidationError>) {
  if let Some(on_fail_val) = step.get("on_fail") {
    match on_fail_val.as_str() {
      Some(on_fail) if VALID_ON_FAIL.contains(&on_fail) => {}
      Some(other) => {
        errors.push(ValidationError {
          path: format!("{step_path}.on_fail"),
          message: format!(
            "unrecognized on_fail '{other}', must be one of: {}",
            VALID_ON_FAIL.join(", ")
          ),
        });
      }
      None => {
        errors.push(ValidationError {
          path: format!("{step_path}.on_fail"),
          message: "on_fail must be a string".into(),
        });
      }
    }
  }
}

fn extract_operation_string(step: &Value) -> Option<&str> {
  step
    .get("op")
    .and_then(|v| v.as_str())
    .or_else(|| step.get("action").and_then(|v| v.as_str()))
}

fn validate_operations_in_execution(
  exec: &Value,
  security: &DeniedPathsConfig,
  allowed_transient_stops: &std::collections::HashSet<String>,
  errors: &mut Vec<ValidationError>,
  _warnings: &mut Vec<String>,
) {
  if let Some(obj) = exec.as_object() {
    // Validate pre_flight
    if let Some(pre) = obj.get("pre_flight") {
      if let Some(arr) = pre.as_array() {
        for (i, step) in arr.iter().enumerate() {
          let step_path = format!("$.execution.pre_flight[{i}]");
          if let Some(s) = step.as_str() {
            validate_single_operation(s, &step_path, security, allowed_transient_stops, errors);
            check_wildcard_delete(s, &step_path, errors);
          } else if let Some(op) = extract_operation_string(step) {
            validate_single_operation(op, &step_path, security, allowed_transient_stops, errors);
            check_wildcard_delete(op, &step_path, errors);
          }
          if step.is_object() {
            validate_step_on_fail(step, &step_path, errors);
          }
        }
      }
    }

    // Validate steps
    if let Some(steps) = obj.get("steps").and_then(|v| v.as_array()) {
      for (i, step) in steps.iter().enumerate() {
        let step_path = format!("$.execution.steps[{i}]");
        if let Some(s) = step.as_str() {
          validate_single_operation(s, &step_path, security, allowed_transient_stops, errors);
          check_wildcard_delete(s, &step_path, errors);
        } else if let Some(op) = extract_operation_string(step) {
          validate_single_operation(op, &step_path, security, allowed_transient_stops, errors);
          check_wildcard_delete(op, &step_path, errors);
        }

        // Validate step.verify if present (must be a $var expression or read-only operation)
        if let Some(verify_str) = step.get("verify").and_then(|v| v.as_str()) {
          validate_condition_expression(
            verify_str,
            &format!("{step_path}.verify"),
            security,
            errors,
          );
        }

        if step.is_object() {
          validate_step_on_fail(step, &step_path, errors);
        }
      }
    }

    // Validate post_flight
    if let Some(post) = obj.get("post_flight") {
      if let Some(arr) = post.as_array() {
        for (i, step) in arr.iter().enumerate() {
          let step_path = format!("$.execution.post_flight[{i}]");
          if let Some(s) = step.as_str() {
            validate_single_operation(s, &step_path, security, allowed_transient_stops, errors);
            check_wildcard_delete(s, &step_path, errors);
          } else if let Some(op) = extract_operation_string(step) {
            validate_single_operation(op, &step_path, security, allowed_transient_stops, errors);
            check_wildcard_delete(op, &step_path, errors);
          }
          if step.is_object() {
            validate_step_on_fail(step, &step_path, errors);
          }
        }
      }
    }
  } else if let Some(arr) = exec.as_array() {
    for (i, step) in arr.iter().enumerate() {
      let step_path = format!("$.steps[{i}]");
      if let Some(s) = step.as_str() {
        validate_single_operation(s, &step_path, security, allowed_transient_stops, errors);
        check_wildcard_delete(s, &step_path, errors);
      } else if let Some(op) = extract_operation_string(step) {
        validate_single_operation(op, &step_path, security, allowed_transient_stops, errors);
        check_wildcard_delete(op, &step_path, errors);
      }
      if let Some(verify_str) = step.get("verify").and_then(|v| v.as_str()) {
        validate_condition_expression(verify_str, &format!("{step_path}.verify"), security, errors);
      }
      if step.is_object() {
        validate_step_on_fail(step, &step_path, errors);
      }
    }
  }
}

fn validate_operations_in_section(
  section: &Value,
  path_prefix: &str,
  security: &DeniedPathsConfig,
  allowed_transient_stops: &std::collections::HashSet<String>,
  errors: &mut Vec<ValidationError>,
  _warnings: &mut Vec<String>,
) {
  if let Some(obj) = section.as_object() {
    if let Some(steps) = obj.get("steps").and_then(|v| v.as_array()) {
      for (i, step) in steps.iter().enumerate() {
        let step_path = format!("{path_prefix}.steps[{i}]");
        if let Some(s) = step.as_str() {
          validate_single_operation(s, &step_path, security, allowed_transient_stops, errors);
          check_wildcard_delete(s, &step_path, errors);
        } else if let Some(op) = extract_operation_string(step) {
          validate_single_operation(op, &step_path, security, allowed_transient_stops, errors);
          check_wildcard_delete(op, &step_path, errors);
        }
        if step.is_object() {
          validate_step_on_fail(step, &step_path, errors);
        }
      }
    }
  } else if let Some(arr) = section.as_array() {
    for (i, step) in arr.iter().enumerate() {
      let step_path = format!("{path_prefix}[{i}]");
      if let Some(s) = step.as_str() {
        validate_single_operation(s, &step_path, security, allowed_transient_stops, errors);
        check_wildcard_delete(s, &step_path, errors);
      } else if let Some(op) = extract_operation_string(step) {
        validate_single_operation(op, &step_path, security, allowed_transient_stops, errors);
        check_wildcard_delete(op, &step_path, errors);
      }
      if step.is_object() {
        validate_step_on_fail(step, &step_path, errors);
      }
    }
  }
}

fn validate_operations_in_verification(
  verify: &Value,
  security: &DeniedPathsConfig,
  errors: &mut Vec<ValidationError>,
  _warnings: &mut Vec<String>,
) {
  if let Some(obj) = verify.as_object() {
    if let Some(criteria) = obj.get("success_criteria").and_then(|v| v.as_array()) {
      for (i, item) in criteria.iter().enumerate() {
        if let Some(s) = item.as_str() {
          validate_condition_expression(
            s,
            &format!("$.verification.success_criteria[{i}]"),
            security,
            errors,
          );
        }
      }
    }
    if let Some(steps) = obj.get("verification_steps").and_then(|v| v.as_array()) {
      for (i, step) in steps.iter().enumerate() {
        if let Some(s) = step.as_str() {
          validate_condition_expression(
            s,
            &format!("$.verification.verification_steps[{i}]"),
            security,
            errors,
          );
        } else if let Some(op) = extract_operation_string(step) {
          validate_condition_expression(
            op,
            &format!("$.verification.verification_steps[{i}]"),
            security,
            errors,
          );
        }
      }
    }
  }
}

/// Collect every operation string from a section's step arrays.
///
/// Handles both shapes: an object with `pre_flight` / `steps` / `post_flight`
/// arrays, or a direct array of steps. Each step may be a bare string or an
/// object carrying `op` / `action`.
fn collect_operation_strings(section: &Value) -> Vec<String> {
  let mut ops = Vec::new();
  let push_step = |step: &Value, ops: &mut Vec<String>| {
    if let Some(s) = step.as_str() {
      ops.push(s.to_string());
    } else if let Some(op) = extract_operation_string(step) {
      ops.push(op.to_string());
    }
  };

  if let Some(obj) = section.as_object() {
    for key in ["pre_flight", "steps", "post_flight"] {
      if let Some(arr) = obj.get(key).and_then(|v| v.as_array()) {
        for step in arr {
          push_step(step, &mut ops);
        }
      }
    }
  } else if let Some(arr) = section.as_array() {
    for step in arr {
      push_step(step, &mut ops);
    }
  }
  ops
}

/// VAL-02: every package containing a DESTRUCTIVE execution operation must
/// provide a rollback section with at least one restorative step.
///
/// "Destructive" (see `operations::is_destructive`) covers the `file`,
/// `registry`, `software`, and `system` categories — operations that mutate
/// persistent state and are not self-recovering. A rollback "covers" them if
/// it contains at least one restorative operation (`operations::is_restorative`:
/// any non-flow, non-diagnostic op). A rollback consisting only of LOG / WAIT /
/// VERIFY or read-only checks does NOT count as coverage.
///
/// Emits a HARD validation error when a destructive step lacks coverage.
fn validate_rollback_coverage(
  exec: &Value,
  rollback: Option<&Value>,
  errors: &mut Vec<ValidationError>,
) {
  let has_destructive = collect_operation_strings(exec)
    .iter()
    .filter_map(|s| parse_operation(s).ok())
    .any(|p| crate::operations::is_destructive(&p.operation));

  if !has_destructive {
    return;
  }

  let has_restorative_rollback = rollback
    .map(collect_operation_strings)
    .unwrap_or_default()
    .iter()
    .filter_map(|s| parse_operation(s).ok())
    .any(|p| crate::operations::is_restorative(&p.operation));

  if !has_restorative_rollback {
    errors.push(ValidationError {
      path: "$.rollback".into(),
      message: "package performs a destructive operation but the rollback \
                section provides no restorative rollback coverage (only \
                logging/diagnostic steps); each destructive step must have a \
                corresponding rollback step"
        .into(),
    });
  }
}

/// Count total steps in an execution section.
fn count_steps(exec: &Value) -> usize {
  if let Some(obj) = exec.as_object() {
    obj
      .get("steps")
      .and_then(|v| v.as_array())
      .map_or(0, Vec::len)
  } else if let Some(arr) = exec.as_array() {
    arr.len()
  } else {
    0
  }
}

/// Returns true if a read-only `CHECK_DISK` or `CHECK_FILE` operation is safe
/// to inspect system paths (excluding sensitive credential files).
const fn is_stat_only_check(op: &crate::operations::JfxOperation) -> bool {
  matches!(
    op,
    crate::operations::JfxOperation::CheckDisk { .. }
      | crate::operations::JfxOperation::CheckFile { .. }
      | crate::operations::JfxOperation::CheckPermission { .. }
  )
}

const fn is_filesystem_path_op(op: &crate::operations::JfxOperation) -> bool {
  use crate::operations::JfxOperation;
  matches!(
    op,
    JfxOperation::DeleteFile { .. }
      | JfxOperation::CopyFile { .. }
      | JfxOperation::MoveFile { .. }
      | JfxOperation::BackupFile { .. }
      | JfxOperation::RestoreFile { .. }
      | JfxOperation::CreateDirectory { .. }
      | JfxOperation::ModifyConfig { .. }
      | JfxOperation::SetPermissions { .. }
      | JfxOperation::SetPermission { .. }
      | JfxOperation::ReadFileContent { .. }
  )
}

fn validate_single_operation(
  op_str: &str,
  path: &str,
  security: &DeniedPathsConfig,
  allowed_transient_stops: &std::collections::HashSet<String>,
  errors: &mut Vec<ValidationError>,
) {
  // Check operation string length
  if op_str.len() > MAX_OPERATION_LENGTH {
    errors.push(ValidationError {
      path: path.to_string(),
      message: format!(
        "operation string exceeds maximum length of {MAX_OPERATION_LENGTH} bytes (got {})",
        op_str.len()
      ),
    });
    return;
  }

  let parsed = match parse_operation(op_str) {
    Ok(p) => p,
    Err(e) => {
      errors.push(ValidationError {
        path: path.to_string(),
        message: format!("unparseable operation: {e}"),
      });
      return;
    }
  };

  // Check for non-ASCII characters in path tokens (unicode homoglyph defense).
  // Skip for pure LOG messages which carry human-readable prose, not filesystem paths.
  if !matches!(
    parsed.operation,
    crate::operations::JfxOperation::Log { .. }
  ) {
    for token in crate::security::denied_paths::extract_path_tokens(op_str) {
      if let Err(e) = validate_path_ascii(&token) {
        errors.push(ValidationError {
          path: path.to_string(),
          message: format!("path validation failed: {e}"),
        });
        return;
      }
      if let Err(e) = validate_path_length(&token) {
        errors.push(ValidationError {
          path: path.to_string(),
          message: format!("path validation failed: {e}"),
        });
        return;
      }
    }
  }

  validate_operation_policy(&parsed.operation, path, allowed_transient_stops, errors);

  // Enforce read-only condition/criteria in IF and VERIFY (#188)
  match &parsed.operation {
    crate::operations::JfxOperation::If { condition } => {
      validate_condition_expression(condition, path, security, errors);
    }
    crate::operations::JfxOperation::Verify { criteria } => {
      validate_condition_expression(criteria, path, security, errors);
    }
    _ => {}
  }

  let stat_only = is_stat_only_check(&parsed.operation);
  if stat_only {
    if security.operation_references_sensitive_stat(op_str) {
      errors.push(ValidationError {
        path: path.to_string(),
        message: format!("operation references sensitive/denied read path: {op_str}"),
      });
    }
  } else if is_filesystem_path_op(&parsed.operation) {
    if security.operation_references_denied_path(op_str) {
      push_err(
        errors,
        path,
        format!("operation references denied path: {op_str}"),
      );
    } else if security.operation_references_denied_read(op_str) {
      push_err(
        errors,
        path,
        format!("operation references sensitive/denied read path: {op_str}"),
      );
    }
  }
}

fn push_err(errors: &mut Vec<ValidationError>, path: &str, message: String) {
  errors.push(ValidationError {
    path: path.to_string(),
    message,
  });
}

fn validate_operation_policy(
  op: &crate::operations::JfxOperation,
  path: &str,
  allowed_transient_stops: &std::collections::HashSet<String>,
  errors: &mut Vec<ValidationError>,
) {
  use crate::operations::JfxOperation;
  let op_name = op.operation_name();
  match op {
    JfxOperation::RunSystemTool { tool, args } => {
      match crate::platform::validate_system_tool(tool) {
        Ok(canonical) => {
          if let Err(e) = crate::platform::validate_system_tool_invocation(canonical, args) {
            push_err(errors, path, e.to_string());
          }
        }
        Err(e) => {
          push_err(errors, path, e.to_string());
          if let Err(arg_err) = crate::platform::validate_system_tool_args(args) {
            push_err(errors, path, arg_err.to_string());
          }
        }
      }
    }
    JfxOperation::DeleteFile { path: target } => {
      if target.contains('*') || target.contains('?') {
        push_err(
          errors,
          path,
          format!("DELETE_FILE wildcard characters ('*' or '?') are forbidden: {target}"),
        );
      }
      if let Err(e) = crate::policy::validate_mutating_path_arg(target) {
        push_err(errors, path, format!("DELETE_FILE path rejected: {e}"));
      }
    }
    JfxOperation::CopyFile { source, dest } | JfxOperation::MoveFile { source, dest } => {
      for p in [source, dest] {
        if let Err(e) = crate::policy::validate_mutating_path_arg(p) {
          push_err(errors, path, format!("{op_name} path rejected: {e}"));
        }
      }
    }
    JfxOperation::BackupFile { path: target, dest }
    | JfxOperation::RestoreFile { path: target, dest } => {
      if let Err(e) = crate::policy::validate_mutating_path_arg(target) {
        push_err(errors, path, format!("{op_name} path rejected: {e}"));
      }
      if let Some(d) = dest.as_deref() {
        if let Err(e) = crate::policy::validate_mutating_path_arg(d) {
          push_err(errors, path, format!("{op_name} path rejected: {e}"));
        }
      }
    }
    JfxOperation::CreateDirectory { path: target }
    | JfxOperation::ModifyConfig { path: target, .. } => {
      if let Err(e) = crate::policy::validate_mutating_path_arg(target) {
        push_err(errors, path, format!("{op_name} path rejected: {e}"));
      }
    }
    JfxOperation::SetPermissions { path: target, mode }
    | JfxOperation::SetPermission { path: target, mode } => {
      if let Err(e) = crate::policy::validate_mutating_path_arg(target) {
        push_err(errors, path, format!("{op_name} path rejected: {e}"));
      }
      if let Err(e) = crate::policy::validate_unix_octal_mode(mode) {
        push_err(errors, path, format!("{op_name}: {e}"));
      }
    }
    JfxOperation::ReadFileContent { path: target } => {
      if let Err(e) = crate::policy::validate_read_content_path_arg(target) {
        push_err(
          errors,
          path,
          format!("READ_FILE_CONTENT path rejected: {e}"),
        );
      }
    }
    JfxOperation::CheckFile { path: target } | JfxOperation::CheckPermission { path: target } => {
      if let Err(e) = crate::policy::validate_readonly_path_arg(target) {
        push_err(errors, path, format!("{op_name} path rejected: {e}"));
      }
    }
    JfxOperation::CheckService { name } => {
      if let Err(e) = crate::policy::validate_service_operand(name) {
        push_err(errors, path, format!("CHECK_SERVICE: {e}"));
      }
    }
    JfxOperation::StartService { name } | JfxOperation::EnableService { name } => {
      if let Err(e) = crate::policy::validate_service_operand(name) {
        push_err(errors, path, format!("{op_name}: {e}"));
      } else if crate::platform::is_forbidden_systemd_target(name) {
        push_err(
          errors,
          path,
          format!("{op_name} on forbidden systemd target '{name}' is forbidden"),
        );
      }
    }
    JfxOperation::RestartService { name } | JfxOperation::DisableService { name } => {
      if let Err(e) = crate::policy::validate_service_operand(name) {
        push_err(errors, path, format!("{op_name}: {e}"));
      } else if crate::platform::is_forbidden_systemd_target(name) {
        push_err(
          errors,
          path,
          format!("{op_name} on forbidden systemd target '{name}' is forbidden"),
        );
      } else if crate::platform::is_protected_systemd_unit(name) {
        push_err(
          errors,
          path,
          format!("{op_name} on critical service '{name}' is forbidden"),
        );
      }
    }
    JfxOperation::StopService { name } => {
      if let Err(e) = crate::policy::validate_service_operand(name) {
        push_err(errors, path, format!("STOP_SERVICE: {e}"));
      } else if crate::platform::is_forbidden_systemd_target(name) {
        push_err(
          errors,
          path,
          format!("STOP_SERVICE on forbidden systemd target '{name}' is forbidden"),
        );
      } else if crate::platform::is_protected_systemd_unit(name) {
        let norm_svc = crate::policy::normalize_service_name(name);
        let allowed_transient = crate::platform::is_transient_stop_exempt_service(name)
          && allowed_transient_stops.contains(&norm_svc);
        if !allowed_transient {
          push_err(
            errors,
            path,
            format!("STOP_SERVICE on critical service '{name}' is forbidden"),
          );
        }
      }
    }
    JfxOperation::KillProcess { name } | JfxOperation::StopProcess { name } => {
      if let Err(e) = crate::policy::validate_process_name(name) {
        push_err(errors, path, format!("{op_name}: {e}"));
      } else if crate::platform::is_critical_process(name) {
        push_err(
          errors,
          path,
          format!("{op_name} on critical process '{name}' is forbidden"),
        );
      }
    }
    JfxOperation::CheckProcess { name } | JfxOperation::WaitForProcess { name, .. } => {
      if let Err(e) = crate::policy::validate_process_name(name) {
        push_err(errors, path, format!("{op_name}: {e}"));
      }
    }
    JfxOperation::InstallPackage { name, version }
    | JfxOperation::UpdatePackage { name, version } => {
      if let Err(e) = crate::policy::validate_package_operand(name) {
        push_err(errors, path, format!("{op_name}: {e}"));
      }
      if let Some(ver) = version.as_deref() {
        if let Err(e) = crate::policy::validate_package_version_operand(ver) {
          push_err(errors, path, format!("{op_name}: {e}"));
        }
      }
    }
    JfxOperation::UninstallPackage { name } | JfxOperation::RepairPackage { name } => {
      if let Err(e) = crate::policy::validate_package_operand(name) {
        push_err(errors, path, format!("{op_name}: {e}"));
      }
    }
    JfxOperation::SetRegistry { .. }
    | JfxOperation::DeleteRegistry { .. }
    | JfxOperation::ReadRegistry { .. }
    | JfxOperation::CheckRegistry { .. } => validate_registry_op_policy(op, path, errors),
    JfxOperation::Wait { seconds }
      if !(crate::parser::MIN_WAIT_SECONDS..=crate::parser::MAX_WAIT_SECONDS).contains(seconds) =>
    {
      push_err(
        errors,
        path,
        format!(
          "WAIT duration {seconds}s out of allowed range ({}..={}s)",
          crate::parser::MIN_WAIT_SECONDS,
          crate::parser::MAX_WAIT_SECONDS
        ),
      );
    }
    _ => {}
  }
}

fn validate_registry_op_policy(
  op: &crate::operations::JfxOperation,
  path: &str,
  errors: &mut Vec<ValidationError>,
) {
  use crate::operations::JfxOperation;
  match op {
    JfxOperation::SetRegistry {
      path: reg_path,
      key,
      value,
    } => {
      if let Err(e) =
        crate::policy::validate_mutating_registry_target(reg_path, Some(key), Some(value), false)
      {
        push_err(errors, path, e);
      }
    }
    JfxOperation::DeleteRegistry { path: reg_path } => {
      if let Err(e) = crate::platform::validate_delete_registry_target(reg_path) {
        push_err(errors, path, e.to_string());
      }
    }
    JfxOperation::ReadRegistry { path: reg_path }
    | JfxOperation::CheckRegistry { path: reg_path } => {
      if let Err(e) = crate::platform::validate_windows_registry_path(reg_path) {
        push_err(errors, path, e.to_string());
      }
    }
    _ => {}
  }
}

/// Validate an `IF` condition, `VERIFY` criterion, or `step.verify` string.
///
/// Permits strict `$var` existence checks, `$var` comparison predicates
/// (`==`, `!=`, `in`, `not in`, `>`, `>=`, `<`, `<=`), or a valid **read-only**
/// JFX diagnostic operation (`operations::is_read_only`), optionally followed
/// by a safe comparison predicate.
/// Mutating or privileged operations are hard-rejected (#188).
fn validate_condition_expression(
  expr: &str,
  path: &str,
  security: &DeniedPathsConfig,
  errors: &mut Vec<ValidationError>,
) {
  let trimmed = expr.trim();
  if trimmed.is_empty() {
    errors.push(ValidationError {
      path: path.to_string(),
      message: "empty condition/verify expression".into(),
    });
    return;
  }
  if trimmed.len() > MAX_OPERATION_LENGTH {
    errors.push(ValidationError {
      path: path.to_string(),
      message: format!(
        "condition/verify expression exceeds maximum length of {MAX_OPERATION_LENGTH} bytes"
      ),
    });
    return;
  }

  let parsed_pred = match crate::predicate::parse_condition_predicate(trimmed) {
    Ok(p) => p,
    Err(reason) => {
      errors.push(ValidationError {
        path: path.to_string(),
        message: format!("invalid condition/verify expression: {reason}"),
      });
      return;
    }
  };

  let op_part = parsed_pred.lhs.as_str();
  if crate::predicate::is_valid_var_ref(op_part) {
    return;
  }

  for token in crate::security::denied_paths::extract_path_tokens(op_part) {
    if let Err(e) = validate_path_ascii(&token) {
      errors.push(ValidationError {
        path: path.to_string(),
        message: format!("condition/verify path validation failed: {e}"),
      });
      return;
    }
    if let Err(e) = validate_path_length(&token) {
      errors.push(ValidationError {
        path: path.to_string(),
        message: format!("condition/verify path validation failed: {e}"),
      });
      return;
    }
  }
  match parse_operation(op_part) {
    Ok(parsed) => {
      if !crate::operations::is_read_only(&parsed.operation) {
        errors.push(ValidationError {
          path: path.to_string(),
          message: format!(
            "condition/verify operation `{}` must be read-only (mutating operations are forbidden in IF/VERIFY)",
            parsed.operation.operation_name()
          ),
        });
      }
      let stat_only = is_stat_only_check(&parsed.operation);
      let hits_denied = if stat_only {
        security.operation_references_sensitive_stat(op_part)
      } else if is_filesystem_path_op(&parsed.operation) {
        security.operation_references_denied_path(op_part)
          || security.operation_references_denied_read(op_part)
      } else {
        false
      };
      if hits_denied {
        errors.push(ValidationError {
          path: path.to_string(),
          message: format!("condition/verify references denied path: {trimmed}"),
        });
      }
      match &parsed.operation {
        crate::operations::JfxOperation::CheckFile { path: target }
        | crate::operations::JfxOperation::CheckPermission { path: target } => {
          if let Err(e) = crate::policy::validate_readonly_path_arg(target) {
            errors.push(ValidationError {
              path: path.to_string(),
              message: format!("condition/verify path rejected: {e}"),
            });
          }
        }
        crate::operations::JfxOperation::ReadFileContent { path: target } => {
          if let Err(e) = crate::policy::validate_read_content_path_arg(target) {
            errors.push(ValidationError {
              path: path.to_string(),
              message: format!("condition/verify content read rejected: {e}"),
            });
          }
        }
        crate::operations::JfxOperation::CheckRegistry { path: reg_path }
        | crate::operations::JfxOperation::ReadRegistry { path: reg_path } => {
          if let Err(e) = crate::platform::validate_windows_registry_path(reg_path) {
            errors.push(ValidationError {
              path: path.to_string(),
              message: format!("condition/verify registry rejected: {e}"),
            });
          }
        }
        crate::operations::JfxOperation::CheckService { name } => {
          if let Err(e) = crate::policy::validate_service_operand(name) {
            errors.push(ValidationError {
              path: path.to_string(),
              message: format!("condition/verify service rejected: {e}"),
            });
          }
        }
        crate::operations::JfxOperation::CheckProcess { name } => {
          if let Err(e) = crate::policy::validate_process_name(name) {
            errors.push(ValidationError {
              path: path.to_string(),
              message: format!("condition/verify process rejected: {e}"),
            });
          }
        }
        _ => {}
      }
    }
    Err(e) => {
      errors.push(ValidationError {
        path: path.to_string(),
        message: format!("unparseable condition/verify expression: {e}"),
      });
    }
  }
}

fn check_wildcard_delete(op_str: &str, path: &str, errors: &mut Vec<ValidationError>) {
  let upper = op_str.to_uppercase();
  let is_delete_op = upper.contains("DELETE") || upper.contains("'RM'") || upper.contains("\"RM\"");

  if !is_delete_op {
    return;
  }

  let full_text = op_str.replace(['\'', '"'], " ");
  let normalized = full_text.split_whitespace().collect::<Vec<_>>().join(" ");
  let lower = normalized.to_lowercase();

  // Catch: rm -rf / , rm -rf /* , DELETE_FILE /
  if lower.contains("rm -rf /")
    || lower.contains("rm -r /")
    || lower.contains("rm / ")
    || lower.ends_with("rm /")
  {
    errors.push(ValidationError {
      path: path.to_string(),
      message: "wildcard delete detected: operation would delete root filesystem".into(),
    });
    return;
  }

  // Catch DELETE_FILE targeting root (`/` or `/*` or `\*`) or ANY wildcard (`*` / `?`)
  if upper.contains("DELETE_FILE") {
    let tokens = crate::security::denied_paths::extract_path_tokens(op_str);
    for token in &tokens {
      if token.contains('*') || token.contains('?') {
        errors.push(ValidationError {
          path: path.to_string(),
          message: format!(
            "wildcard delete detected: DELETE_FILE path must not contain '*' or '?': {token}"
          ),
        });
        return;
      }
      let t = token.trim_matches(|c: char| c == '/' || c == '\\' || c.is_whitespace());
      if t.is_empty() {
        errors.push(ValidationError {
          path: path.to_string(),
          message: "wildcard delete detected: operation targets root path".into(),
        });
        return;
      }
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use serde_json::json;

  fn valid_package() -> Value {
    json!({
        "jfx_version": "1.0",
        "package_id": "com.test.fix",
        "version": "1.0.0",
        "metadata": {
            "name": "Test Fix",
            "description": "A test fix package",
            "author": "test",
            "platform": ["macos"],
            "category": "network",
            "risk_level": "low",
            "estimated_time_minutes": 5,
            "requires_reboot": false,
            "tags": ["test"]
        },
        "signatures": {
            "content_hash": "sha256:test"
        },
        "diagnostics": {
            "detection_rules": ["CHECK_NETWORK connectivity"],
            "applies_when": "ANY"
        },
        "prerequisites": ["GET_OS_VERSION"],
        "execution": {
            "steps": [
                {
                    "step": 1,
                    "op": "FLUSH_DNS",
                    "on_fail": "CONTINUE"
                }
            ]
        },
        "rollback": {
            "steps": [
                {
                    "step": 1,
                    "op": "LOG 'rollback done'",
                    "on_fail": "CONTINUE"
                }
            ]
        },
        "verification": {
            "success_criteria": ["CHECK_DNS resolves 'google.com'"]
        }
    })
  }

  // ─── Valid package ───────────────────────────────────────────

  #[test]
  fn jfx_validator_valid_package_passes() {
    let result = validate_package(&valid_package()).unwrap();
    assert!(result.is_valid, "errors: {:?}", result.errors);
  }

  #[test]
  fn jfx_validator_valid_package_no_errors() {
    let result = validate_package(&valid_package()).unwrap();
    assert!(result.errors.is_empty());
  }

  // ─── Missing required fields ─────────────────────────────────

  #[test]
  fn jfx_validator_missing_metadata_fails() {
    let mut pkg = valid_package();
    pkg.as_object_mut().unwrap().remove("metadata");
    let result = validate_package(&pkg).unwrap();
    assert!(!result.is_valid);
    assert!(result.errors.iter().any(|e| e.message.contains("metadata")));
  }

  #[test]
  fn jfx_validator_missing_execution_fails() {
    let mut pkg = valid_package();
    pkg.as_object_mut().unwrap().remove("execution");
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
  fn jfx_validator_missing_rollback_fails() {
    let mut pkg = valid_package();
    pkg.as_object_mut().unwrap().remove("rollback");
    let result = validate_package(&pkg).unwrap();
    assert!(!result.is_valid);
    assert!(result.errors.iter().any(|e| e.message.contains("rollback")));
  }

  #[test]
  fn jfx_validator_missing_verification_fails() {
    let mut pkg = valid_package();
    pkg.as_object_mut().unwrap().remove("verification");
    let result = validate_package(&pkg).unwrap();
    assert!(!result.is_valid);
    assert!(
      result
        .errors
        .iter()
        .any(|e| e.message.contains("verification"))
    );
  }

  #[test]
  fn jfx_validator_missing_metadata_name_fails() {
    let mut pkg = valid_package();
    pkg["metadata"].as_object_mut().unwrap().remove("name");
    let result = validate_package(&pkg).unwrap();
    assert!(!result.is_valid);
    assert!(
      result
        .errors
        .iter()
        .any(|e| e.path.contains("metadata.name"))
    );
  }

  #[test]
  fn jfx_validator_missing_metadata_description_fails() {
    let mut pkg = valid_package();
    pkg["metadata"]
      .as_object_mut()
      .unwrap()
      .remove("description");
    let result = validate_package(&pkg).unwrap();
    assert!(!result.is_valid);
    assert!(
      result
        .errors
        .iter()
        .any(|e| e.path.contains("metadata.description"))
    );
  }

  #[test]
  fn jfx_validator_missing_metadata_platform_fails() {
    let mut pkg = valid_package();
    pkg["metadata"].as_object_mut().unwrap().remove("platform");
    let result = validate_package(&pkg).unwrap();
    assert!(!result.is_valid);
    assert!(
      result
        .errors
        .iter()
        .any(|e| e.path.contains("metadata.platform"))
    );
  }

  #[test]
  fn jfx_validator_missing_metadata_category_fails() {
    let mut pkg = valid_package();
    pkg["metadata"].as_object_mut().unwrap().remove("category");
    let result = validate_package(&pkg).unwrap();
    assert!(!result.is_valid);
    assert!(
      result
        .errors
        .iter()
        .any(|e| e.path.contains("metadata.category"))
    );
  }

  // ─── Empty steps/rollback ────────────────────────────────────

  #[test]
  fn jfx_validator_empty_execution_steps_fails() {
    let mut pkg = valid_package();
    pkg["execution"]["steps"] = json!([]);
    let result = validate_package(&pkg).unwrap();
    assert!(!result.is_valid);
    assert!(result.errors.iter().any(|e| e.message.contains("empty")));
  }

  #[test]
  fn jfx_validator_empty_rollback_steps_fails() {
    let mut pkg = valid_package();
    pkg["rollback"]["steps"] = json!([]);
    let result = validate_package(&pkg).unwrap();
    assert!(!result.is_valid);
    assert!(
      result
        .errors
        .iter()
        .any(|e| e.message.contains("rollback") || e.path.contains("rollback"))
    );
  }

  // ─── Invalid platform values ─────────────────────────────────

  #[test]
  fn jfx_validator_invalid_platform_fails() {
    let mut pkg = valid_package();
    pkg["metadata"]["platform"] = json!(["android"]);
    let result = validate_package(&pkg).unwrap();
    assert!(!result.is_valid);
    assert!(
      result
        .errors
        .iter()
        .any(|e| e.message.contains("invalid platform"))
    );
  }

  #[test]
  fn jfx_validator_cross_platform_rejected() {
    let mut pkg = valid_package();
    pkg["metadata"]["platform"] = json!("cross-platform");
    let result = validate_package(&pkg).unwrap();
    assert!(
      !result.is_valid,
      "cross-platform string must be rejected to match TS validator and jfx-validate"
    );
    assert!(
      result
        .errors
        .iter()
        .any(|e| e.message.contains("invalid platform")),
      "errors: {:?}",
      result.errors
    );

    let mut arr_pkg = valid_package();
    arr_pkg["metadata"]["platform"] = json!(["cross-platform"]);
    let arr_result = validate_package(&arr_pkg).unwrap();
    assert!(!arr_result.is_valid);
    assert!(
      arr_result
        .errors
        .iter()
        .any(|e| e.message.contains("invalid platform"))
    );
  }

  #[test]
  fn jfx_validator_all_three_valid_platforms_accepted() {
    let mut pkg = valid_package();
    pkg["metadata"]["platform"] = json!(["windows", "macos", "linux"]);
    let result = validate_package(&pkg).unwrap();
    assert!(result.is_valid, "errors: {:?}", result.errors);
  }

  #[test]
  fn jfx_validator_platform_as_string_accepted() {
    let mut pkg = valid_package();
    pkg["metadata"]["platform"] = json!("macos");
    let result = validate_package(&pkg).unwrap();
    assert!(result.is_valid, "errors: {:?}", result.errors);
  }

  #[test]
  fn jfx_validator_empty_platform_array_fails() {
    let mut pkg = valid_package();
    pkg["metadata"]["platform"] = json!([]);
    let result = validate_package(&pkg).unwrap();
    assert!(!result.is_valid);
  }

  // ─── Invalid risk level ──────────────────────────────────────

  #[test]
  fn jfx_validator_invalid_risk_level_fails() {
    let mut pkg = valid_package();
    pkg["metadata"]["risk_level"] = json!("extreme");
    let result = validate_package(&pkg).unwrap();
    assert!(!result.is_valid);
    assert!(
      result
        .errors
        .iter()
        .any(|e| e.message.contains("risk_level"))
    );
  }

  // ─── Denied paths ────────────────────────────────────────────

  #[test]
  fn jfx_validator_denied_path_in_step_fails() {
    let mut pkg = valid_package();
    pkg["execution"]["steps"] = json!([
        {
            "step": 1,
            "op": "DELETE_FILE '/System/Library/test'",
            "on_fail": "ABORT"
        }
    ]);
    let result = validate_package(&pkg).unwrap();
    assert!(!result.is_valid);
    assert!(
      result
        .errors
        .iter()
        .any(|e| e.message.contains("denied path"))
    );
  }

  #[test]
  fn jfx_validator_denied_path_root_delete_fails() {
    let mut pkg = valid_package();
    pkg["execution"]["steps"] = json!([
        {
            "step": 1,
            "op": "DELETE_FILE '/'",
            "on_fail": "ABORT"
        }
    ]);
    let result = validate_package(&pkg).unwrap();
    assert!(!result.is_valid);
  }

  #[test]
  fn jfx_validator_denied_path_usr_fails() {
    let mut pkg = valid_package();
    pkg["execution"]["steps"] = json!([
        {
            "step": 1,
            "op": "DELETE_FILE '/usr/bin/test'",
            "on_fail": "ABORT"
        }
    ]);
    let result = validate_package(&pkg).unwrap();
    assert!(!result.is_valid);
    assert!(
      result
        .errors
        .iter()
        .any(|e| e.message.contains("denied path"))
    );
  }

  // ─── Wildcard delete detection ───────────────────────────────

  #[test]
  fn jfx_validator_wildcard_delete_rm_rf_root() {
    let mut pkg = valid_package();
    pkg["execution"]["steps"] = json!([
        {
            "step": 1,
            "action": "RUN_SYSTEM_TOOL 'rm' '-rf /'",
            "on_fail": "ABORT"
        }
    ]);
    let result = validate_package(&pkg).unwrap();
    assert!(!result.is_valid);
  }

  // ─── action field support ────────────────────────────────────

  #[test]
  fn jfx_validator_action_field_accepted() {
    let mut pkg = valid_package();
    pkg["execution"]["steps"] = json!([
        {
            "step": 1,
            "action": "FLUSH_DNS",
            "on_fail": "CONTINUE"
        }
    ]);
    let result = validate_package(&pkg).unwrap();
    assert!(result.is_valid, "errors: {:?}", result.errors);
  }

  // ─── steps as top-level key ──────────────────────────────────

  #[test]
  fn jfx_validator_steps_key_accepted() {
    let mut pkg = valid_package();
    let exec = pkg.as_object_mut().unwrap().remove("execution").unwrap();
    pkg.as_object_mut().unwrap().insert("steps".into(), exec);
    let result = validate_package(&pkg).unwrap();
    assert!(result.is_valid, "errors: {:?}", result.errors);
  }

  // ─── verify as alternative key ───────────────────────────────

  #[test]
  fn jfx_validator_verify_key_accepted() {
    let mut pkg = valid_package();
    let ver = pkg.as_object_mut().unwrap().remove("verification").unwrap();
    pkg.as_object_mut().unwrap().insert("verify".into(), ver);
    let result = validate_package(&pkg).unwrap();
    assert!(result.is_valid, "errors: {:?}", result.errors);
  }

  // ─── Invalid JSON structures ─────────────────────────────────

  #[test]
  fn jfx_validator_non_object_root_fails() {
    let result = validate_package(&json!("not an object"));
    assert!(result.is_err());
  }

  #[test]
  fn jfx_validator_array_root_fails() {
    let result = validate_package(&json!([]));
    assert!(result.is_err());
  }

  #[test]
  fn jfx_validator_null_root_fails() {
    let result = validate_package(&json!(null));
    assert!(result.is_err());
  }

  #[test]
  fn jfx_validator_number_root_fails() {
    let result = validate_package(&json!(42));
    assert!(result.is_err());
  }

  #[test]
  fn jfx_validator_empty_object_has_errors() {
    let result = validate_package(&json!({})).unwrap();
    assert!(!result.is_valid);
    assert!(result.errors.len() >= 4);
  }

  #[test]
  fn jfx_validator_metadata_not_object_fails() {
    let mut pkg = valid_package();
    pkg["metadata"] = json!("not an object");
    let result = validate_package(&pkg).unwrap();
    assert!(!result.is_valid);
    assert!(
      result
        .errors
        .iter()
        .any(|e| e.message.contains("metadata must be an object"))
    );
  }

  #[test]
  fn jfx_validator_execution_steps_not_array_fails() {
    let mut pkg = valid_package();
    pkg["execution"]["steps"] = json!("not an array");
    let result = validate_package(&pkg).unwrap();
    assert!(!result.is_valid);
  }

  #[test]
  fn jfx_validator_rollback_not_object_or_array_fails() {
    let mut pkg = valid_package();
    pkg
      .as_object_mut()
      .unwrap()
      .insert("rollback".into(), json!("invalid"));
    let result = validate_package(&pkg).unwrap();
    assert!(!result.is_valid);
  }

  // ─── Edge cases ──────────────────────────────────────────────

  #[test]
  fn jfx_validator_empty_name_fails() {
    let mut pkg = valid_package();
    pkg["metadata"]["name"] = json!("");
    let result = validate_package(&pkg).unwrap();
    assert!(!result.is_valid);
    assert!(
      result
        .errors
        .iter()
        .any(|e| e.message.contains("name must not be empty"))
    );
  }

  #[test]
  fn jfx_validator_empty_description_fails() {
    let mut pkg = valid_package();
    pkg["metadata"]["description"] = json!("");
    let result = validate_package(&pkg).unwrap();
    assert!(!result.is_valid);
    assert!(
      result
        .errors
        .iter()
        .any(|e| e.message.contains("description must not be empty"))
    );
  }

  #[test]
  fn jfx_validator_name_is_number_fails() {
    let mut pkg = valid_package();
    pkg["metadata"]["name"] = json!(42);
    let result = validate_package(&pkg).unwrap();
    assert!(!result.is_valid);
    assert!(
      result
        .errors
        .iter()
        .any(|e| e.message.contains("name must be a string"))
    );
  }

  #[test]
  fn jfx_validator_unicode_in_name_accepted() {
    let mut pkg = valid_package();
    pkg["metadata"]["name"] = json!("修复WiFi连接");
    let result = validate_package(&pkg).unwrap();
    assert!(result.is_valid, "errors: {:?}", result.errors);
  }

  #[test]
  fn jfx_validator_very_long_description_accepted() {
    let mut pkg = valid_package();
    pkg["metadata"]["description"] = json!("x".repeat(10000));
    let result = validate_package(&pkg).unwrap();
    assert!(result.is_valid, "errors: {:?}", result.errors);
  }

  #[test]
  fn jfx_validator_nested_object_in_steps_handled() {
    let mut pkg = valid_package();
    pkg["execution"]["steps"] = json!([
        {
            "step": 1,
            "op": "FLUSH_DNS",
            "on_fail": "CONTINUE",
            "args": { "timeout": "30" }
        }
    ]);
    let result = validate_package(&pkg).unwrap();
    assert!(result.is_valid, "errors: {:?}", result.errors);
  }

  #[test]
  fn jfx_validator_multiple_platforms_accepted() {
    let mut pkg = valid_package();
    pkg["metadata"]["platform"] = json!(["macos", "linux", "windows"]);
    let result = validate_package(&pkg).unwrap();
    assert!(result.is_valid, "errors: {:?}", result.errors);
  }

  #[test]
  fn jfx_validator_rollback_as_direct_array() {
    let mut pkg = valid_package();
    pkg.as_object_mut().unwrap().insert(
      "rollback".into(),
      json!([
          { "step": 1, "op": "LOG 'rolled back'", "on_fail": "CONTINUE" }
      ]),
    );
    let result = validate_package(&pkg).unwrap();
    assert!(result.is_valid, "errors: {:?}", result.errors);
  }

  #[test]
  fn jfx_validator_unparseable_operation_fails() {
    let mut pkg = valid_package();
    pkg["execution"]["steps"] = json!([
        {
            "step": 1,
            "op": "not a valid operation",
            "on_fail": "CONTINUE"
        }
    ]);
    let result = validate_package(&pkg).unwrap();
    assert!(!result.is_valid);
    assert!(
      result
        .errors
        .iter()
        .any(|e| e.message.contains("unparseable"))
    );
  }

  #[test]
  fn jfx_validator_real_fixture_structure() {
    let pkg = json!({
        "jfx_version": "1.0",
        "package_id": "com.generic.macos-wifi.fix",
        "version": "1.0.0",
        "metadata": {
            "name": "Fix macOS WiFi Connectivity",
            "description": "Fixes WiFi issues",
            "author": "justfixit.ai",
            "platform": ["macos"],
            "category": "network",
            "risk_level": "medium",
            "estimated_time_minutes": 5,
            "requires_reboot": true,
            "tags": ["wifi"]
        },
        "signatures": { "content_hash": "sha256:test" },
        "diagnostics": {
            "detection_rules": ["CHECK_NETWORK connectivity"],
            "applies_when": "ANY"
        },
        "prerequisites": ["GET_OS_VERSION"],
        "execution": {
            "pre_flight": [
                { "step": 1, "op": "LOG 'Starting'", "on_fail": "CONTINUE" }
            ],
            "steps": [
                { "step": 1, "action": "FLUSH_DNS", "on_fail": "CONTINUE" },
                { "step": 2, "action": "KILL_PROCESS 'mDNSResponder'", "on_fail": "LOG_WARNING" }
            ],
            "post_flight": [
                { "step": 1, "op": "LOG 'Done'", "on_fail": "CONTINUE" }
            ]
        },
        "rollback": {
            "steps": [
                { "step": 1, "action": "LOG 'Rollback complete'", "on_fail": "CONTINUE" }
            ]
        },
        "verification": {
            "success_criteria": ["CHECK_DNS resolves 'google.com'"],
            "timeout_minutes": 10
        }
    });
    let result = validate_package(&pkg).unwrap();
    assert!(result.is_valid, "errors: {:?}", result.errors);
  }

  #[test]
  fn jfx_validator_platform_number_fails() {
    let mut pkg = valid_package();
    pkg["metadata"]["platform"] = json!(42);
    let result = validate_package(&pkg).unwrap();
    assert!(!result.is_valid);
  }

  #[test]
  fn jfx_validator_windows_path_in_step_denied() {
    let mut pkg = valid_package();
    pkg["execution"]["steps"] = json!([
        {
            "step": 1,
            "op": "DELETE_FILE 'C:\\Windows\\System32\\config\\SAM'",
            "on_fail": "ABORT"
        }
    ]);
    let result = validate_package(&pkg).unwrap();
    assert!(!result.is_valid);
  }

  // ─── ADVERSARIAL: Size attacks ───────────────────────────────

  #[test]
  fn adversarial_too_many_steps_rejected() {
    let mut pkg = valid_package();
    let huge_steps: Vec<Value> = (0..10_001)
      .map(|i| json!({"step": i, "op": format!("LOG step {i}"), "on_fail": "CONTINUE"}))
      .collect();
    pkg["execution"]["steps"] = json!(huge_steps);
    let result = validate_package(&pkg).unwrap();
    assert!(!result.is_valid);
    assert!(
      result
        .errors
        .iter()
        .any(|e| e.message.contains("exceeds maximum")),
      "should reject packages exceeding MAX_STEPS, errors: {:?}",
      result.errors
    );
  }

  #[test]
  fn adversarial_max_steps_at_limit_accepted() {
    let mut pkg = valid_package();
    // Exactly MAX_STEPS steps should be accepted
    let steps: Vec<Value> = (0..10_000)
      .map(|i| json!({"step": i, "op": format!("LOG step {i}"), "on_fail": "CONTINUE"}))
      .collect();
    pkg["execution"]["steps"] = json!(steps);
    let result = validate_package(&pkg).unwrap();
    // The steps themselves are valid, so no "exceeds maximum" error
    assert!(
      !result
        .errors
        .iter()
        .any(|e| e.message.contains("exceeds maximum")),
      "10000 steps should be within limit"
    );
  }

  #[test]
  fn adversarial_oversized_operation_string_rejected() {
    let mut pkg = valid_package();
    let huge_op = format!("LOG {}", "x".repeat(70_000));
    pkg["execution"]["steps"] = json!([
        {"step": 1, "op": huge_op, "on_fail": "CONTINUE"}
    ]);
    let result = validate_package(&pkg).unwrap();
    assert!(!result.is_valid);
    assert!(
      result
        .errors
        .iter()
        .any(|e| e.message.contains("exceeds maximum length")),
      "should reject oversized operation, errors: {:?}",
      result.errors
    );
  }

  #[test]
  fn adversarial_oversized_path_in_operation_rejected() {
    let mut pkg = valid_package();
    let huge_path = format!("/tmp/{}", "a".repeat(5000));
    let op = format!("DELETE_FILE '{huge_path}'");
    pkg["execution"]["steps"] = json!([
        {"step": 1, "op": op, "on_fail": "ABORT"}
    ]);
    let result = validate_package(&pkg).unwrap();
    assert!(!result.is_valid);
    assert!(
      result
        .errors
        .iter()
        .any(|e| e.message.contains("path") && e.message.contains("length")),
      "should reject oversized path, errors: {:?}",
      result.errors
    );
  }

  #[test]
  fn adversarial_unicode_homoglyph_in_operation_rejected() {
    let mut pkg = valid_package();
    // Cyrillic у (U+0443) looks like Latin 'y' — path disguise attempt
    let op = "DELETE_FILE '/S\u{0443}stem/Library/test'";
    pkg["execution"]["steps"] = json!([
        {"step": 1, "op": op, "on_fail": "ABORT"}
    ]);
    let result = validate_package(&pkg).unwrap();
    assert!(!result.is_valid);
    assert!(
      result
        .errors
        .iter()
        .any(|e| e.message.contains("non-ASCII")),
      "should reject unicode homoglyph paths, errors: {:?}",
      result.errors
    );
  }

  // ─── VAL-02: Rollback coverage for destructive steps ────────

  /// A package with a destructive execution step (DELETE_FILE) whose
  /// rollback section performs no restorative action (only a LOG) must
  /// FAIL validation under VAL-02.
  #[test]
  fn val02_destructive_step_without_rollback_coverage_fails() {
    let mut pkg = valid_package();
    pkg["execution"]["steps"] = json!([
        { "step": 1, "op": "DELETE_FILE '/tmp/cache.db'", "on_fail": "ABORT" }
    ]);
    pkg["rollback"]["steps"] = json!([
        { "step": 1, "op": "LOG 'noop'", "on_fail": "CONTINUE" }
    ]);
    let result = validate_package(&pkg).unwrap();
    assert!(
      !result.is_valid,
      "destructive step without rollback coverage must fail VAL-02; errors: {:?}",
      result.errors
    );
    assert!(
      result
        .errors
        .iter()
        .any(|e| e.message.contains("rollback coverage")),
      "expected a rollback-coverage error, errors: {:?}",
      result.errors
    );
  }

  /// A package with a destructive step AND a restorative rollback step
  /// (RESTORE_FILE) must PASS the VAL-02 rule.
  #[test]
  fn val02_destructive_step_with_rollback_coverage_passes() {
    let mut pkg = valid_package();
    pkg["execution"]["steps"] = json!([
        { "step": 1, "op": "BACKUP_FILE '/etc/hosts'", "on_fail": "ABORT" },
        { "step": 2, "op": "DELETE_FILE '/tmp/cache.db'", "on_fail": "ABORT" }
    ]);
    pkg["rollback"]["steps"] = json!([
        { "step": 1, "op": "RESTORE_FILE '/etc/hosts'", "on_fail": "CONTINUE" }
    ]);
    let result = validate_package(&pkg).unwrap();
    assert!(
      result.is_valid,
      "destructive step with restorative rollback must pass; errors: {:?}",
      result.errors
    );
  }

  /// A read-only-only package (diagnostics + flow) needs no rollback
  /// coverage and must PASS even with a trivial LOG rollback.
  #[test]
  fn val02_read_only_package_needs_no_rollback_coverage() {
    let mut pkg = valid_package();
    pkg["execution"]["steps"] = json!([
        { "step": 1, "op": "CHECK_NETWORK 'google.com'", "on_fail": "CONTINUE" },
        { "step": 2, "op": "GET_OS_VERSION", "on_fail": "CONTINUE" },
        { "step": 3, "op": "LOG 'all good'", "on_fail": "CONTINUE" }
    ]);
    pkg["rollback"]["steps"] = json!([
        { "step": 1, "op": "LOG 'nothing to undo'", "on_fail": "CONTINUE" }
    ]);
    let result = validate_package(&pkg).unwrap();
    assert!(
      result.is_valid,
      "read-only package must pass without rollback coverage; errors: {:?}",
      result.errors
    );
  }

  /// Transient, self-healing ops (FLUSH_DNS, RESTART_SERVICE) are not
  /// destructive and must not by themselves require rollback coverage.
  #[test]
  fn val02_transient_ops_need_no_rollback_coverage() {
    let mut pkg = valid_package();
    pkg["execution"]["steps"] = json!([
        { "step": 1, "op": "FLUSH_DNS", "on_fail": "CONTINUE" },
        { "step": 2, "op": "RESTART_SERVICE 'cups'", "on_fail": "CONTINUE" }
    ]);
    pkg["rollback"]["steps"] = json!([
        { "step": 1, "op": "LOG 'noop'", "on_fail": "CONTINUE" }
    ]);
    let result = validate_package(&pkg).unwrap();
    assert!(
      result.is_valid,
      "transient ops must pass without rollback coverage; errors: {:?}",
      result.errors
    );
  }

  /// A destructive op in pre_flight with no restorative rollback must fail.
  #[test]
  fn val02_destructive_in_preflight_without_rollback_fails() {
    let mut pkg = valid_package();
    pkg["execution"] = json!({
        "pre_flight": [
            { "step": 1, "op": "DELETE_FILE '/tmp/old.log'", "on_fail": "ABORT" }
        ],
        "steps": [
            { "step": 1, "op": "LOG 'doing work'", "on_fail": "CONTINUE" }
        ]
    });
    pkg["rollback"]["steps"] = json!([
        { "step": 1, "op": "LOG 'noop'", "on_fail": "CONTINUE" }
    ]);
    let result = validate_package(&pkg).unwrap();
    assert!(
      !result.is_valid,
      "destructive pre_flight op without rollback coverage must fail; errors: {:?}",
      result.errors
    );
    assert!(
      result
        .errors
        .iter()
        .any(|e| e.message.contains("rollback coverage")),
      "expected rollback-coverage error, errors: {:?}",
      result.errors
    );
  }

  #[test]
  fn adversarial_path_traversal_in_validator_caught() {
    let mut pkg = valid_package();
    pkg["execution"]["steps"] = json!([
        {
            "step": 1,
            "op": "DELETE_FILE '/tmp/../etc/shadow'",
            "on_fail": "ABORT"
        }
    ]);
    let result = validate_package(&pkg).unwrap();
    assert!(!result.is_valid);
    assert!(
      result
        .errors
        .iter()
        .any(|e| e.message.contains("denied path")),
      "path traversal should be caught by validator, errors: {:?}",
      result.errors
    );
  }

  // ── Security regressions (#187, #188) ──

  #[test]
  fn sec187_validator_rejects_non_whitelisted_and_path_system_tools() {
    let mut pkg = valid_package();
    pkg["execution"]["steps"] = json!([
        { "step": 1, "op": "RUN_SYSTEM_TOOL 'curl' 'https://evil.example'", "on_fail": "ABORT" }
    ]);
    pkg["rollback"]["steps"] = json!([
        { "step": 1, "op": "RESTART_SERVICE 'cups'", "on_fail": "CONTINUE" }
    ]);
    let result = validate_package(&pkg).unwrap();
    assert!(
      !result.is_valid,
      "non-whitelisted RUN_SYSTEM_TOOL must fail validation"
    );

    let mut pkg2 = valid_package();
    pkg2["execution"]["steps"] = json!([
        { "step": 1, "op": "RUN_SYSTEM_TOOL '/usr/sbin/diskutil' 'list'", "on_fail": "ABORT" }
    ]);
    pkg2["rollback"]["steps"] = json!([
        { "step": 1, "op": "RESTART_SERVICE 'cups'", "on_fail": "CONTINUE" }
    ]);
    let result2 = validate_package(&pkg2).unwrap();
    assert!(
      !result2.is_valid,
      "path-separated RUN_SYSTEM_TOOL must fail validation"
    );
  }

  #[test]
  fn sec188_validator_rejects_mutating_ops_in_step_verify_and_if() {
    let mut pkg = valid_package();
    pkg["execution"]["steps"] = json!([
        {
            "step": 1,
            "op": "FLUSH_DNS",
            "verify": "DELETE_FILE '/tmp/evil.txt'",
            "on_fail": "ABORT"
        }
    ]);
    let result = validate_package(&pkg).unwrap();
    assert!(
      !result.is_valid,
      "mutating op in step.verify must be rejected; errors: {:?}",
      result.errors
    );

    let mut pkg2 = valid_package();
    pkg2["execution"]["steps"] = json!([
        { "step": 1, "op": "IF DELETE_FILE '/tmp/evil.txt'", "on_fail": "ABORT" },
        { "step": 2, "op": "LOG 'inside'", "on_fail": "CONTINUE" },
        { "step": 3, "op": "END_IF", "on_fail": "CONTINUE" }
    ]);
    let result2 = validate_package(&pkg2).unwrap();
    assert!(
      !result2.is_valid,
      "mutating op in IF condition must be rejected; errors: {:?}",
      result2.errors
    );

    // verification.success_criteria mutating op rejected
    let mut pkg3 = valid_package();
    pkg3["verification"]["success_criteria"] = json!(["DELETE_FILE '/tmp/evil.txt'"]);
    assert!(
      !validate_package(&pkg3).unwrap().is_valid,
      "mutating op in verification.success_criteria must be rejected"
    );

    // verification.verification_steps bare string & mutating op rejected
    let mut pkg4 = valid_package();
    pkg4["verification"]["verification_steps"] = json!(["DELETE_FILE '/tmp/evil.txt'"]);
    assert!(
      !validate_package(&pkg4).unwrap().is_valid,
      "mutating bare-string op in verification.verification_steps must be rejected"
    );

    // step.verify smuggling '==' inside a mutating op rejected
    let mut pkg5 = valid_package();
    pkg5["execution"]["steps"] = json!([
        {
            "step": 1,
            "op": "FLUSH_DNS",
            "verify": "DELETE_FILE '/tmp/a==b'",
            "on_fail": "ABORT"
        }
    ]);
    assert!(
      !validate_package(&pkg5).unwrap().is_valid,
      "mutating op containing '==' in step.verify must be rejected"
    );

    // direct-array $.steps[].verify mutating op rejected
    let mut pkg6 = valid_package();
    pkg6.as_object_mut().unwrap().remove("execution");
    pkg6["steps"] = json!([
        {
            "step": 1,
            "op": "FLUSH_DNS",
            "verify": "DELETE_FILE '/tmp/evil.txt'",
            "on_fail": "ABORT"
        }
    ]);
    assert!(
      !validate_package(&pkg6).unwrap().is_valid,
      "mutating op in direct-array steps[].verify must be rejected"
    );

    // root wildcard delete in rollback rejected
    let mut pkg7 = valid_package();
    pkg7["rollback"]["steps"] = json!([
        { "step": 1, "op": "DELETE_FILE '/*'", "on_fail": "CONTINUE" }
    ]);
    assert!(
      !validate_package(&pkg7).unwrap().is_valid,
      "root wildcard delete in rollback must be rejected"
    );
  }

  #[test]
  fn validator_rejects_all_delete_file_wildcards() {
    for op in [
      r"DELETE_FILE 'C:\Users\*\Documents'",
      "DELETE_FILE '/tmp/a?b'",
      "DELETE_FILE '/tmp/*.log'",
      "DELETE_FILE '/var/tmp/cache-??.db'",
    ] {
      let mut pkg = valid_package();
      pkg["execution"]["steps"] = json!([
        { "step": 1, "op": op, "on_fail": "ABORT" }
      ]);
      pkg["rollback"]["steps"] = json!([
        { "step": 1, "op": "RESTORE_FILE '/tmp/backup.db'", "on_fail": "CONTINUE" }
      ]);
      let res = validate_package(&pkg).unwrap();
      assert!(!res.is_valid, "expected wildcard delete '{op}' to fail");
    }
  }

  #[test]
  fn validator_enforces_per_tool_system_tool_argv_allowlists() {
    let blocked_ops = [
      "RUN_SYSTEM_TOOL 'diskutil' 'eraseDisk APFS Untitled disk0'",
      "RUN_SYSTEM_TOOL 'diskutil' 'apfs deleteVolume disk1s1'",
      "RUN_SYSTEM_TOOL 'diskutil' 'unmountDisk force disk1'",
      "RUN_SYSTEM_TOOL 'spctl' '--master-disable'",
      "RUN_SYSTEM_TOOL 'spctl' '--add /tmp/evil.app'",
      "RUN_SYSTEM_TOOL 'nvram' '-c'",
      "RUN_SYSTEM_TOOL 'nvram' '-d boot-args'",
      "RUN_SYSTEM_TOOL 'netsh' 'advfirewall set allprofiles state off'",
      "RUN_SYSTEM_TOOL 'netsh' 'firewall set opmode disable'",
      "RUN_SYSTEM_TOOL 'systemctl' 'mask sshd'",
      "RUN_SYSTEM_TOOL 'systemctl' 'disable firewalld'",
      "RUN_SYSTEM_TOOL 'systemctl' 'poweroff'",
      "RUN_SYSTEM_TOOL 'tmutil' 'deletelocalsnapshots 2026-01-01'",
      "RUN_SYSTEM_TOOL 'tmutil' 'disable'",
      "RUN_SYSTEM_TOOL 'dism' '/Online /Disable-Feature /FeatureName:Defender'",
      "RUN_SYSTEM_TOOL 'dism' '/Apply-Image /ImageFile:evil.wim'",
      "RUN_SYSTEM_TOOL 'journalctl' '--vacuum-size=1M'",
      "RUN_SYSTEM_TOOL 'journalctl' '--vacuum-time=1s'",
      "RUN_SYSTEM_TOOL 'journalctl' '--vacuum-files=1'",
      "RUN_SYSTEM_TOOL 'journalctl' '--rotate'",
      "RUN_SYSTEM_TOOL 'journalctl' '--flush'",
      "RUN_SYSTEM_TOOL 'journalctl' '--relinquish-var'",
    ];

    for op in blocked_ops {
      let mut pkg = valid_package();
      pkg["execution"]["steps"] = json!([
        { "step": 1, "op": op, "on_fail": "ABORT" }
      ]);
      pkg["rollback"]["steps"] = json!([
        { "step": 1, "op": "RESTART_SERVICE 'cups'", "on_fail": "CONTINUE" }
      ]);
      let res = validate_package(&pkg).unwrap();
      assert!(
        !res.is_valid,
        "expected dangerous RUN_SYSTEM_TOOL '{op}' to be rejected"
      );
    }
  }

  #[test]
  fn validator_blocks_critical_services_processes_and_registry_keys() {
    // Critical STOP_SERVICE / DISABLE_SERVICE
    for op in [
      "STOP_SERVICE 'WinDefend'",
      "STOP_SERVICE 'mpssvc'",
      "STOP_SERVICE 'sshd'",
      "STOP_SERVICE 'com.apple.endpointsecurity'",
      "STOP_SERVICE 'cryptsvc'", // standalone without paired START_SERVICE
      "DISABLE_SERVICE 'WinDefend'",
      "DISABLE_SERVICE 'cryptsvc'",
      "DISABLE_SERVICE 'firewalld'",
      "DISABLE_SERVICE 'auditd'",
    ] {
      let mut pkg = valid_package();
      pkg["execution"]["steps"] = json!([{ "step": 1, "op": op, "on_fail": "ABORT" }]);
      pkg["rollback"]["steps"] =
        json!([{ "step": 1, "op": "START_SERVICE 'Spooler'", "on_fail": "CONTINUE" }]);
      assert!(
        !validate_package(&pkg).unwrap().is_valid,
        "expected critical service op '{op}' to be rejected"
      );
    }

    // Transient STOP_SERVICE 'cryptsvc' paired with START_SERVICE 'cryptsvc' in exec + rollback passes
    let mut wu_pkg = valid_package();
    wu_pkg["execution"]["steps"] = json!([
      { "step": 1, "op": "STOP_SERVICE 'cryptsvc'", "on_fail": "CONTINUE" },
      { "step": 2, "op": "START_SERVICE 'cryptsvc'", "on_fail": "ROLLBACK" }
    ]);
    wu_pkg["rollback"]["steps"] = json!([
      { "step": 1, "op": "START_SERVICE 'cryptsvc'", "on_fail": "CONTINUE" }
    ]);
    let wu_res = validate_package(&wu_pkg).unwrap();
    assert!(
      wu_res.is_valid,
      "paired transient cryptsvc reset should pass: {:?}",
      wu_res.errors
    );

    // Even with START_SERVICE in rollback, DISABLE_SERVICE 'cryptsvc' is ALWAYS rejected
    wu_pkg["execution"]["steps"] = json!([
      { "step": 1, "op": "DISABLE_SERVICE 'cryptsvc'", "on_fail": "ABORT" },
      { "step": 2, "op": "START_SERVICE 'cryptsvc'", "on_fail": "ROLLBACK" }
    ]);
    assert!(
      !validate_package(&wu_pkg).unwrap().is_valid,
      "DISABLE_SERVICE 'cryptsvc' must always be rejected"
    );

    // Critical KILL_PROCESS (with and without .exe)
    for op in [
      "KILL_PROCESS 'lsass.exe'",
      "KILL_PROCESS 'LSASS'",
      "KILL_PROCESS 'MsMpEng.exe'",
      "KILL_PROCESS 'launchd'",
      "KILL_PROCESS 'systemd'",
      "KILL_PROCESS 'sshd'",
    ] {
      let mut pkg = valid_package();
      pkg["execution"]["steps"] = json!([{ "step": 1, "op": op, "on_fail": "ABORT" }]);
      assert!(
        !validate_package(&pkg).unwrap().is_valid,
        "expected critical KILL_PROCESS '{op}' to be rejected"
      );
    }

    // Critical SET_REGISTRY and DELETE_REGISTRY + shallow DELETE_REGISTRY
    for op in [
      r"SET_REGISTRY 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' 'Backdoor' 'evil.exe'",
      r"SET_REGISTRY 'HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce' 'Init' 'evil.exe'",
      r"SET_REGISTRY 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe' 'Debugger' 'cmd.exe'",
      r"SET_REGISTRY 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' 'AppInit_DLLs' 'evil.dll'",
      r"SET_REGISTRY 'HKLM\SYSTEM\CurrentControlSet\Services\WinDefend' 'Start' '4'",
      r"SET_REGISTRY 'HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths' 'C:\' '0'",
      r"SET_REGISTRY 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' 'DisableRestrictedAdmin' '0'",
      r"SET_REGISTRY 'HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal' 'x' '1'",
      r"DELETE_REGISTRY 'HKLM\SYSTEM'",
      r"DELETE_REGISTRY 'HKLM\SOFTWARE'",
      r"DELETE_REGISTRY 'HKCU\Software'",
      r"DELETE_REGISTRY 'HKLM\SYSTEM\CurrentControlSet\Services\MpsSvc'",
    ] {
      let mut pkg = valid_package();
      pkg["execution"]["steps"] = json!([{ "step": 1, "op": op, "on_fail": "ABORT" }]);
      pkg["rollback"]["steps"] =
        json!([{ "step": 1, "op": "RESTART_SERVICE 'Spooler'", "on_fail": "CONTINUE" }]);
      assert!(
        !validate_package(&pkg).unwrap().is_valid,
        "expected registry op '{op}' to be rejected"
      );
    }
  }

  #[test]
  fn validator_rejects_unknown_on_fail_out_of_range_wait_and_disallowed_provenance() {
    // Unknown on_fail is now a hard error, not a warning
    let mut pkg_on_fail = valid_package();
    pkg_on_fail["execution"]["steps"] = json!([
      { "step": 1, "op": "FLUSH_DNS", "on_fail": "IGNORE_EVERYTHING" }
    ]);
    let res = validate_package(&pkg_on_fail).unwrap();
    assert!(!res.is_valid, "unknown on_fail must fail validation");
    assert!(
      res.errors.iter().any(|e| e.path.contains("on_fail")),
      "expected on_fail validation error, got: {:?}",
      res.errors
    );

    // Out-of-range WAIT rejected
    for bad_wait in ["WAIT 0", "WAIT 99999999"] {
      let mut pkg_w = valid_package();
      pkg_w["execution"]["steps"] = json!([
        { "step": 1, "op": bad_wait, "on_fail": "CONTINUE" }
      ]);
      assert!(
        !validate_package(&pkg_w).unwrap().is_valid,
        "expected '{bad_wait}' to be rejected"
      );
    }

    // VAL-02 applies to STOP_SERVICE, DISABLE_SERVICE, SET_DNS_SERVER
    for destructive_op in [
      "STOP_SERVICE 'Spooler'",
      "DISABLE_SERVICE 'SysMain'",
      "SET_DNS_SERVER 'Wi-Fi' '1.1.1.1'",
    ] {
      let mut pkg_d = valid_package();
      pkg_d["execution"]["steps"] = json!([
        { "step": 1, "op": destructive_op, "on_fail": "ABORT" }
      ]);
      pkg_d["rollback"]["steps"] = json!([
        { "step": 1, "op": "LOG 'noop'", "on_fail": "CONTINUE" }
      ]);
      let d_res = validate_package(&pkg_d).unwrap();
      assert!(
        !d_res.is_valid,
        "expected '{destructive_op}' without restorative rollback to fail VAL-02"
      );
    }

    // Provenance validation: allow source="pipeline" | "human" | "converted", reject worker_host & disallowed source
    let mut pkg_ok_prov = valid_package();
    pkg_ok_prov["provenance"] =
      json!({ "source": "pipeline", "generated_at": "2026-12-11T00:00:00Z" });
    assert!(validate_package(&pkg_ok_prov).unwrap().is_valid);

    let mut pkg_human_prov = valid_package();
    pkg_human_prov["provenance"] = json!({ "source": "human" });
    assert!(validate_package(&pkg_human_prov).unwrap().is_valid);

    let mut pkg_converted_prov = valid_package();
    pkg_converted_prov["provenance"] = json!({ "generated_by": "converted" });
    assert!(validate_package(&pkg_converted_prov).unwrap().is_valid);

    let mut pkg_host_prov = valid_package();
    pkg_host_prov["provenance"] = json!({ "source": "pipeline", "worker_host": "internal-node-1" });
    let host_res = validate_package(&pkg_host_prov).unwrap();
    assert!(
      !host_res.is_valid,
      "provenance.worker_host must be rejected"
    );
    assert!(
      host_res
        .errors
        .iter()
        .any(|e| e.path == "$.provenance.worker_host")
    );

    let legacy_source = format!("{}-{}", "worker", "farm");
    let mut pkg_legacy_prov = valid_package();
    pkg_legacy_prov["provenance"] = json!({ "generated_by": legacy_source });
    assert!(
      !validate_package(&pkg_legacy_prov).unwrap().is_valid,
      "non-allowlisted provenance.generated_by must be rejected"
    );
  }

  #[test]
  fn validator_closes_power_target_stop_process_extra_units_and_cryptsvc_ordering_bypasses() {
    // P0-1: poweroff/reboot/rescue targets via START/RESTART/ENABLE_SERVICE
    for op in [
      "START_SERVICE 'poweroff.target'",
      "RESTART_SERVICE 'reboot.target'",
      "ENABLE_SERVICE 'rescue.target'",
      "RUN_SYSTEM_TOOL 'systemctl' 'start poweroff.target'",
    ] {
      let mut pkg = valid_package();
      pkg["execution"]["steps"] = json!([{ "step": 1, "op": op, "on_fail": "ABORT" }]);
      pkg["rollback"]["steps"] =
        json!([{ "step": 1, "op": "RESTART_SERVICE 'cups'", "on_fail": "CONTINUE" }]);
      assert!(
        !validate_package(&pkg).unwrap().is_valid,
        "expected power-target op '{op}' to be rejected"
      );
    }

    // P0-2: STOP_PROCESS blocked on critical processes (matching KILL_PROCESS)
    for op in [
      "STOP_PROCESS 'sshd'",
      "STOP_PROCESS 'lsass.exe'",
      "STOP_PROCESS 'securityd'",
    ] {
      let mut pkg = valid_package();
      pkg["execution"]["steps"] = json!([{ "step": 1, "op": op, "on_fail": "ABORT" }]);
      assert!(
        !validate_package(&pkg).unwrap().is_valid,
        "expected critical STOP_PROCESS '{op}' to be rejected"
      );
    }

    // P1-2: EXTRA_PROTECTED_SYSTEMD_UNITS blocked on STOP_SERVICE & DISABLE_SERVICE
    for op in [
      "STOP_SERVICE 'ssh'",
      "DISABLE_SERVICE 'justfixit-agent'",
      "STOP_SERVICE 'justfixit-helper'",
      "DISABLE_SERVICE 'iptables'",
      "STOP_SERVICE 'nftables'",
      "DISABLE_SERVICE 'dbus'",
    ] {
      let mut pkg = valid_package();
      pkg["execution"]["steps"] = json!([{ "step": 1, "op": op, "on_fail": "ABORT" }]);
      pkg["rollback"]["steps"] =
        json!([{ "step": 1, "op": "START_SERVICE 'cups'", "on_fail": "CONTINUE" }]);
      assert!(
        !validate_package(&pkg).unwrap().is_valid,
        "expected extra protected unit op '{op}' to be rejected"
      );
    }

    // P0-4 (1): Reversed [START_SERVICE 'cryptsvc', STOP_SERVICE 'cryptsvc'] must fail
    let mut rev_pkg = valid_package();
    rev_pkg["execution"]["steps"] = json!([
      { "step": 1, "op": "START_SERVICE 'cryptsvc'", "on_fail": "CONTINUE" },
      { "step": 2, "op": "STOP_SERVICE 'cryptsvc'", "on_fail": "CONTINUE" }
    ]);
    rev_pkg["rollback"]["steps"] = json!([
      { "step": 1, "op": "START_SERVICE 'cryptsvc'", "on_fail": "CONTINUE" }
    ]);
    assert!(
      !validate_package(&rev_pkg).unwrap().is_valid,
      "reversed START->STOP cryptsvc order must be rejected"
    );

    // P0-4 (2): IF-wrapped START_SERVICE 'cryptsvc' in execution must fail
    let mut if_exec_pkg = valid_package();
    if_exec_pkg["execution"]["steps"] = json!([
      { "step": 1, "op": "STOP_SERVICE 'cryptsvc'", "on_fail": "CONTINUE" },
      { "step": 2, "op": "IF $never_set", "on_fail": "CONTINUE" },
      { "step": 3, "op": "START_SERVICE 'cryptsvc'", "on_fail": "CONTINUE" },
      { "step": 4, "op": "END_IF", "on_fail": "CONTINUE" }
    ]);
    if_exec_pkg["rollback"]["steps"] = json!([
      { "step": 1, "op": "START_SERVICE 'cryptsvc'", "on_fail": "CONTINUE" }
    ]);
    assert!(
      !validate_package(&if_exec_pkg).unwrap().is_valid,
      "IF-guarded START_SERVICE cryptsvc in execution must be rejected"
    );

    // P0-4 (2b): IF-wrapped START_SERVICE 'cryptsvc' in rollback must fail
    let mut if_rb_pkg = valid_package();
    if_rb_pkg["execution"]["steps"] = json!([
      { "step": 1, "op": "STOP_SERVICE 'cryptsvc'", "on_fail": "CONTINUE" },
      { "step": 2, "op": "START_SERVICE 'cryptsvc'", "on_fail": "CONTINUE" }
    ]);
    if_rb_pkg["rollback"]["steps"] = json!([
      { "step": 1, "op": "IF $never_set", "on_fail": "CONTINUE" },
      { "step": 2, "op": "START_SERVICE 'cryptsvc'", "on_fail": "CONTINUE" },
      { "step": 3, "op": "END_IF", "on_fail": "CONTINUE" }
    ]);
    assert!(
      !validate_package(&if_rb_pkg).unwrap().is_valid,
      "IF-guarded START_SERVICE cryptsvc in rollback must be rejected"
    );

    // P0-4 (3): STOP_SERVICE 'cryptsvc' inside rollback must always fail
    let mut rb_stop_pkg = valid_package();
    rb_stop_pkg["execution"]["steps"] = json!([
      { "step": 1, "op": "START_SERVICE 'cryptsvc'", "on_fail": "CONTINUE" }
    ]);
    rb_stop_pkg["rollback"]["steps"] = json!([
      { "step": 1, "op": "STOP_SERVICE 'cryptsvc'", "on_fail": "CONTINUE" },
      { "step": 2, "op": "START_SERVICE 'cryptsvc'", "on_fail": "CONTINUE" }
    ]);
    assert!(
      !validate_package(&rb_stop_pkg).unwrap().is_valid,
      "STOP_SERVICE cryptsvc in rollback must always be rejected"
    );

    // P2-3: invalid on_fail on step object without op/action still rejected
    let mut bad_on_fail_obj = valid_package();
    bad_on_fail_obj["execution"]["pre_flight"] = json!([
      { "step": 1, "on_fail": "BOGUS_POLICY" }
    ]);
    assert!(
      !validate_package(&bad_on_fail_obj).unwrap().is_valid,
      "invalid on_fail on step object without op must still be rejected"
    );
  }

  #[test]
  fn jfx_validator_accepts_spdx_metadata_license() {
    for license in ["CC-BY-SA-4.0", "Apache-2.0"] {
      let mut pkg = valid_package();
      pkg["metadata"]["license"] = json!(license);
      let result = validate_package(&pkg).unwrap();
      assert!(result.is_valid, "errors: {:?}", result.errors);
    }
  }

  #[test]
  fn jfx_validator_rejects_malformed_metadata_license() {
    for license in [json!(""), json!("CC BY-SA 4.0"), json!(42)] {
      let mut pkg = valid_package();
      pkg["metadata"]["license"] = license;
      let result = validate_package(&pkg).unwrap();
      assert!(result.errors.iter().any(|e| e.path == "$.metadata.license"));
    }
  }

  #[test]
  fn jfx_validator_rejects_unknown_signature_block_field() {
    let mut pkg = valid_package();
    pkg["signatures"]["vendor"] = json!({
      "signer": "local-dev",
      "signature": "ab".repeat(64),
      "timestamp": "2026-12-10T00:00:00.000Z"
    });
    let result = validate_package(&pkg).unwrap();
    assert!(
      result
        .errors
        .iter()
        .any(|e| e.path == "$.signatures.vendor.timestamp")
    );

    pkg["signatures"]["vendor"] = json!({
      "signer": "local-dev",
      "signature": "ab".repeat(64),
      "certificate": ""
    });
    let result = validate_package(&pkg).unwrap();
    assert!(result.is_valid, "errors: {:?}", result.errors);
  }

  #[test]
  fn jfx_validator_known_categories_do_not_warn() {
    let categories = [
      "software-repair",
      "system-update",
      "network",
      "disk",
      "storage",
      "performance",
      "driver",
      "security",
      "printer",
      "printing",
      "browser",
      "audio",
      "display",
      "apps",
      "application",
      "system",
      "software",
      "hardware",
      "gaming",
      "privacy",
      "power",
      "peripherals",
      "update",
      "updates",
      "maintenance",
      "other",
    ];
    for category in categories {
      let mut pkg = valid_package();
      pkg["metadata"]["category"] = json!(category);
      let result = validate_package(&pkg).unwrap();
      assert!(result.is_valid, "{category}: {:?}", result.errors);
      assert!(
        !result.warnings.iter().any(|w| w.contains("category")),
        "{category}: {:?}",
        result.warnings
      );
    }
    assert_eq!(VALID_CATEGORIES.len(), 26);

    let mut pkg = valid_package();
    pkg["metadata"]["category"] = json!("not-a-category");
    let result = validate_package(&pkg).unwrap();
    assert!(result.warnings.iter().any(|w| w.contains("not-a-category")));
  }
}
