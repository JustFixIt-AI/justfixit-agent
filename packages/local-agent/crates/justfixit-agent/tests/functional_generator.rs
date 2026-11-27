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
//! FEATURE 9: JFX Generator produces valid packages.
//!
//! Tests that JfxGenerator builds correct LLM prompts with GBNF grammar
//! and validates well-formed/malformed JFX output.

use justfixit_agent::hardware::HardwareTier;
use justfixit_agent::jfx::{JfxGenerator, JfxGeneratorConfig};

// ---------------------------------------------------------------------------
// Grammar is available
// ---------------------------------------------------------------------------

#[test]
fn grammar_is_embedded() {
  let grammar = JfxGenerator::grammar();
  assert!(
    !grammar.is_empty(),
    "GBNF grammar should be embedded at compile time"
  );
  assert!(
    grammar.contains("root"),
    "Grammar should have a 'root' rule"
  );
}

// ---------------------------------------------------------------------------
// build_request includes grammar
// ---------------------------------------------------------------------------

#[test]
fn build_request_includes_grammar() {
  let generator = JfxGenerator::new(JfxGeneratorConfig::default());
  let request = generator.build_request(
    "Printer not printing, spooler service stopped",
    "windows",
    "printer",
    HardwareTier::Standard,
  );

  assert!(request.grammar.is_some(), "Request should include grammar");
  let grammar = request.grammar.unwrap();
  assert!(grammar.contains("root"), "Grammar should have root rule");

  assert!(request.grammar_root.is_some());
  assert_eq!(request.grammar_root.unwrap(), "root");
}

#[test]
fn build_request_has_system_prompt() {
  let generator = JfxGenerator::new(JfxGeneratorConfig::default());
  let request = generator.build_request(
    "DNS not resolving",
    "macos",
    "network",
    HardwareTier::Comfortable,
  );

  assert!(
    request.system.is_some(),
    "Request should have system prompt"
  );
  let system = request.system.unwrap();
  assert!(!system.is_empty());
}

#[test]
fn build_request_has_user_message() {
  let generator = JfxGenerator::new(JfxGeneratorConfig::default());
  let request = generator.build_request(
    "Slow disk performance",
    "linux",
    "performance",
    HardwareTier::Standard,
  );

  assert!(!request.messages.is_empty());
  let user_msg = &request.messages[0];
  assert!(user_msg.content.contains("Slow disk performance"));
}

#[test]
fn build_request_respects_config() {
  let config = JfxGeneratorConfig {
    max_tokens: 2048,
    temperature: 0.5,
    max_retries: 5,
  };
  let generator = JfxGenerator::new(config);
  let request = generator.build_request("test", "macos", "other", HardwareTier::Constrained);

  assert_eq!(request.max_tokens, 2048);
  assert!((request.temperature - 0.5).abs() < f32::EPSILON);
}

// ---------------------------------------------------------------------------
// validate_output — valid JFX
// ---------------------------------------------------------------------------

#[test]
fn validate_output_valid() {
  let valid = r#"{
        "metadata": {
            "name": "Fix Print Spooler",
            "description": "Restart the Windows print spooler service",
            "author": "justfixit.ai",
            "platform": ["windows"],
            "category": "printer",
            "risk_level": "low",
            "estimated_time_minutes": 2,
            "requires_reboot": false,
            "tags": ["printer"]
        },
        "diagnose": {
            "conditions": ["CHECK_SERVICE status Spooler"]
        },
        "steps": [
            {"step": 1, "action": "STOP_SERVICE Spooler"},
            {"step": 2, "action": "CLEAR_TEMP_FILES"},
            {"step": 3, "action": "START_SERVICE Spooler"}
        ],
        "rollback": [
            {"step": 1, "action": "START_SERVICE Spooler"}
        ],
        "verify": {
            "criteria": ["CHECK_SERVICE status Spooler == running"]
        }
    }"#;

  let result = JfxGenerator::validate_output(valid);
  assert!(result.is_ok(), "Valid JFX should pass: {:?}", result.err());
}

// ---------------------------------------------------------------------------
// validate_output — invalid JSON
// ---------------------------------------------------------------------------

#[test]
fn validate_output_invalid_json() {
  let result = JfxGenerator::validate_output("not valid json {{{");
  assert!(result.is_err());
  let err = result.unwrap_err().to_string();
  assert!(err.contains("JSON"), "Error should mention JSON: {err}");
}

// ---------------------------------------------------------------------------
// validate_output — missing required keys
// ---------------------------------------------------------------------------

#[test]
fn validate_output_missing_metadata() {
  let result = JfxGenerator::validate_output(
    r#"{
        "diagnose": {},
        "steps": [{"step": 1, "action": "FLUSH_DNS"}],
        "rollback": [{"step": 1, "action": "LOG ok"}],
        "verify": {"criteria": ["ok"]}
    }"#,
  );
  assert!(result.is_err());
  assert!(result.unwrap_err().to_string().contains("metadata"));
}

#[test]
fn validate_output_missing_steps() {
  let result = JfxGenerator::validate_output(
    r#"{
        "metadata": {"name": "test"},
        "diagnose": {},
        "rollback": [{"step": 1, "action": "LOG ok"}],
        "verify": {"criteria": ["ok"]}
    }"#,
  );
  assert!(result.is_err());
  assert!(result.unwrap_err().to_string().contains("steps"));
}

#[test]
fn validate_output_missing_rollback() {
  let result = JfxGenerator::validate_output(
    r#"{
        "metadata": {"name": "test"},
        "diagnose": {},
        "steps": [{"step": 1, "action": "FLUSH_DNS"}],
        "verify": {"criteria": ["ok"]}
    }"#,
  );
  assert!(result.is_err());
  assert!(result.unwrap_err().to_string().contains("rollback"));
}

#[test]
fn validate_output_missing_verify() {
  let result = JfxGenerator::validate_output(
    r#"{
        "metadata": {"name": "test"},
        "diagnose": {},
        "steps": [{"step": 1, "action": "FLUSH_DNS"}],
        "rollback": [{"step": 1, "action": "LOG ok"}]
    }"#,
  );
  assert!(result.is_err());
  assert!(result.unwrap_err().to_string().contains("verify"));
}

#[test]
fn validate_output_missing_diagnose() {
  let result = JfxGenerator::validate_output(
    r#"{
        "metadata": {"name": "test"},
        "steps": [{"step": 1, "action": "FLUSH_DNS"}],
        "rollback": [{"step": 1, "action": "LOG ok"}],
        "verify": {"criteria": ["ok"]}
    }"#,
  );
  assert!(result.is_err());
  assert!(result.unwrap_err().to_string().contains("diagnose"));
}

// ---------------------------------------------------------------------------
// validate_output — empty arrays
// ---------------------------------------------------------------------------

#[test]
fn validate_output_empty_rollback() {
  let result = JfxGenerator::validate_output(
    r#"{
        "metadata": {"name": "test"},
        "diagnose": {},
        "steps": [{"step": 1, "action": "FLUSH_DNS"}],
        "rollback": [],
        "verify": {"criteria": ["ok"]}
    }"#,
  );
  assert!(result.is_err(), "Empty rollback should fail");
}

#[test]
fn validate_output_empty_steps() {
  let result = JfxGenerator::validate_output(
    r#"{
        "metadata": {"name": "test"},
        "diagnose": {},
        "steps": [],
        "rollback": [{"step": 1, "action": "LOG ok"}],
        "verify": {"criteria": ["ok"]}
    }"#,
  );
  assert!(result.is_err(), "Empty steps should fail");
}

// ---------------------------------------------------------------------------
// validate_output — not an object
// ---------------------------------------------------------------------------

#[test]
fn validate_output_array_root() {
  let result = JfxGenerator::validate_output("[1, 2, 3]");
  assert!(result.is_err());
  assert!(result.unwrap_err().to_string().contains("object"));
}

// ---------------------------------------------------------------------------
// Whitespace tolerance
// ---------------------------------------------------------------------------

#[test]
fn validate_output_trims_whitespace() {
  let result = JfxGenerator::validate_output(&format!(
    "  \n  {} \n  ",
    r#"{"metadata":{"name":"t"},"diagnose":{},"steps":[{"step":1,"action":"FLUSH_DNS"}],"rollback":[{"step":1,"action":"LOG ok"}],"verify":{"criteria":["ok"]}}"#
  ));
  assert!(result.is_ok(), "Should handle leading/trailing whitespace");
}
