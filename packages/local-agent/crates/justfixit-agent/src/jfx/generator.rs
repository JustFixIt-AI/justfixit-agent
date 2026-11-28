//! JFX package generator using grammar-constrained LLM output.

use super::JfxError;
use super::prompts;
use crate::hardware::HardwareTier;
use crate::llm::{CompletionRequest, Message, MessageRole, RepairPhase};
use serde::{Deserialize, Serialize};

/// The JFX GBNF grammar, embedded at compile time from the jfx-lang package.
const JFX_GRAMMAR: &str = include_str!("../../../../../jfx-lang/grammar/jfx.gbnf");

/// Configuration for JFX generation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JfxGeneratorConfig {
  /// Maximum tokens for the generated JFX package.
  pub max_tokens: u32,
  /// Temperature for generation (lower = more deterministic).
  pub temperature: f32,
  /// Maximum retry attempts on validation failure.
  pub max_retries: u32,
}

impl Default for JfxGeneratorConfig {
  fn default() -> Self {
    Self {
      max_tokens: 4096,
      temperature: 0.1,
      max_retries: 2,
    }
  }
}

/// Generates valid JFX packages from diagnostic context.
pub struct JfxGenerator {
  config: JfxGeneratorConfig,
}

impl JfxGenerator {
  pub fn new(config: JfxGeneratorConfig) -> Self {
    Self { config }
  }

  /// Returns the embedded JFX GBNF grammar string.
  pub fn grammar() -> &'static str {
    JFX_GRAMMAR
  }

  /// Build a `CompletionRequest` for JFX generation with grammar constraint.
  pub fn build_request(
    &self,
    problem_description: &str,
    platform: &str,
    category: &str,
    tier: HardwareTier,
  ) -> CompletionRequest {
    let system = prompts::system_prompt();
    let user = prompts::user_prompt(problem_description, platform, category);

    CompletionRequest {
      system: Some(system),
      messages: vec![Message {
        role: MessageRole::User,
        content: user,
      }],
      max_tokens: self.config.max_tokens,
      temperature: self.config.temperature,
      phase: RepairPhase::Diagnose,
      tier,
      grammar: Some(JFX_GRAMMAR.to_string()),
      grammar_root: Some("root".to_string()),
    }
  }

  /// Validate that LLM output is a valid JFX package.
  ///
  /// Accepts both canonical Wire JFX 1.0 (`execution.steps`, `rollback.steps`,
  /// `verification.success_criteria`) and legacy generator shape (`steps`,
  /// `rollback`, `verify`), normalizing legacy outputs into Wire JFX 1.0 shape.
  pub fn validate_output(output: &str) -> Result<serde_json::Value, JfxError> {
    let trimmed = output.trim();
    let cleaned = if let Some(rest) = trimmed.strip_prefix("```") {
      let rest = rest.strip_prefix("json").unwrap_or(rest).trim_start();
      rest.strip_suffix("```").unwrap_or(rest).trim()
    } else {
      trimmed
    };

    let mut value: serde_json::Value = serde_json::from_str(cleaned)
      .map_err(|e| JfxError::ValidationFailed(format!("invalid JSON: {e}")))?;

    let obj = value
      .as_object_mut()
      .ok_or_else(|| JfxError::ValidationFailed("expected JSON object".into()))?;

    if !obj.contains_key("metadata") {
      return Err(JfxError::ValidationFailed(
        "missing required key: metadata".into(),
      ));
    }

    let is_wire = obj.contains_key("execution") || obj.contains_key("verification");
    if is_wire {
      if !obj.contains_key("execution") {
        return Err(JfxError::ValidationFailed(
          "missing required key: execution".into(),
        ));
      }
      if !obj.contains_key("rollback") {
        return Err(JfxError::ValidationFailed(
          "missing required key: rollback".into(),
        ));
      }
      if !obj.contains_key("verification") && !obj.contains_key("verify") {
        return Err(JfxError::ValidationFailed(
          "missing required key: verification".into(),
        ));
      }

      let exec_steps = obj
        .get("execution")
        .and_then(|e| e.get("steps"))
        .and_then(|v| v.as_array())
        .ok_or_else(|| JfxError::ValidationFailed("execution.steps must be an array".into()))?;
      if exec_steps.is_empty() {
        return Err(JfxError::ValidationFailed(
          "execution.steps must not be empty".into(),
        ));
      }

      let rb_steps = obj
        .get("rollback")
        .and_then(|r| {
          r.get("steps")
            .and_then(|v| v.as_array())
            .or_else(|| r.as_array())
        })
        .ok_or_else(|| JfxError::ValidationFailed("rollback steps must be an array".into()))?;
      if rb_steps.is_empty() {
        return Err(JfxError::ValidationFailed(
          "rollback array must not be empty".into(),
        ));
      }

      return Ok(value);
    }

    for key in &["metadata", "diagnose", "steps", "rollback", "verify"] {
      if !obj.contains_key(*key) {
        return Err(JfxError::ValidationFailed(format!(
          "missing required key: {key}"
        )));
      }
    }

    let rollback = obj
      .get("rollback")
      .and_then(|v| v.as_array())
      .ok_or_else(|| JfxError::ValidationFailed("rollback must be an array".into()))?;
    if rollback.is_empty() {
      return Err(JfxError::ValidationFailed(
        "rollback array must not be empty".into(),
      ));
    }

    let steps = obj
      .get("steps")
      .and_then(|v| v.as_array())
      .ok_or_else(|| JfxError::ValidationFailed("steps must be an array".into()))?;
    if steps.is_empty() {
      return Err(JfxError::ValidationFailed(
        "steps array must not be empty".into(),
      ));
    }

    Ok(value)
  }

  /// Returns the generator configuration.
  pub fn config(&self) -> &JfxGeneratorConfig {
    &self.config
  }

  /// Normalize a validated generator output (either legacy GBNF `steps`/`action`/
  /// `rollback`/`verify` or Wire JFX 1.0 `execution`/`rollback`/`verification`)
  /// into canonical Wire JFX 1.0 JSON so downstream validation and
  /// `jfx_runner::execute_wire_package_gated` work uniformly (#204).
  pub fn normalize_to_wire_jfx(value: &serde_json::Value) -> serde_json::Value {
    let Some(obj) = value.as_object() else {
      return value.clone();
    };
    if obj.get("execution").is_some() {
      return value.clone();
    }

    let map_steps = |arr: &[serde_json::Value], default_on_fail: &str| -> Vec<serde_json::Value> {
      arr
        .iter()
        .enumerate()
        .filter_map(|(idx, s)| {
          let s_obj = s.as_object()?;
          let op = s_obj
            .get("op")
            .or_else(|| s_obj.get("action"))
            .and_then(|v| v.as_str())?
            .to_string();
          let step_num = s_obj
            .get("step")
            .and_then(|v| v.as_u64())
            .unwrap_or((idx + 1) as u64);
          let on_fail = s_obj
            .get("on_fail")
            .and_then(|v| v.as_str())
            .unwrap_or(default_on_fail);
          Some(serde_json::json!({
            "step": step_num,
            "op": op,
            "on_fail": on_fail,
          }))
        })
        .collect()
    };

    let exec_steps = obj
      .get("steps")
      .and_then(|v| v.as_array())
      .map(|a| map_steps(a, "ROLLBACK"))
      .unwrap_or_default();
    let rb_steps = obj
      .get("rollback")
      .and_then(|r| {
        r.get("steps")
          .and_then(|v| v.as_array())
          .or_else(|| r.as_array())
      })
      .map(|a| map_steps(a, "CONTINUE"))
      .unwrap_or_default();
    let verify_obj = obj
      .get("verification")
      .or_else(|| obj.get("verify"))
      .cloned()
      .unwrap_or_else(|| serde_json::json!({}));

    serde_json::json!({
      "jfx_version": "1.0",
      "package_id": "ai.justfixit.candidate.local",
      "version": "0.1.0",
      "metadata": obj.get("metadata").cloned().unwrap_or_else(|| serde_json::json!({})),
      "execution": { "steps": exec_steps },
      "rollback": { "steps": rb_steps },
      "verification": verify_obj,
    })
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  const VALID_JFX: &str = r#"{
  "metadata": {
    "name": "Fix Print Spooler",
    "description": "Restart the Windows print spooler service",
    "author": "justfixit.ai",
    "platform": ["windows"],
    "category": "printer",
    "risk_level": "low",
    "estimated_time_minutes": 2,
    "requires_reboot": false,
    "tags": ["printer", "spooler"]
  },
  "diagnose": {
    "conditions": ["CHECK_SERVICE status Spooler"]
  },
  "steps": [
    {
      "step": 1,
      "action": "STOP_SERVICE Spooler",
      "description": "Stop the print spooler service"
    },
    {
      "step": 2,
      "action": "CLEAR_TEMP_FILES",
      "description": "Clear temporary print files"
    },
    {
      "step": 3,
      "action": "START_SERVICE Spooler",
      "description": "Start the print spooler service"
    }
  ],
  "rollback": [
    {
      "step": 1,
      "action": "START_SERVICE Spooler",
      "description": "Ensure spooler is running"
    }
  ],
  "verify": {
    "success_criteria": ["CHECK_SERVICE status Spooler"],
    "timeout_minutes": 1
  }
}"#;

  #[test]
  fn grammar_embeds_correctly() {
    let grammar = JfxGenerator::grammar();
    assert!(!grammar.is_empty());
    assert!(grammar.contains("root ::="));
  }

  #[test]
  fn grammar_contains_jfx_operations() {
    let grammar = JfxGenerator::grammar();
    assert!(grammar.contains("RESTART_SERVICE"));
    assert!(grammar.contains("DELETE_FILE"));
    assert!(grammar.contains("STOP_SERVICE"));
    assert!(grammar.contains("CHECK_SERVICE"));
    assert!(grammar.contains("CLEAR_TEMP_FILES"));
  }

  #[test]
  fn default_config_values() {
    let cfg = JfxGeneratorConfig::default();
    assert_eq!(cfg.max_tokens, 4096);
    assert!((cfg.temperature - 0.1).abs() < f32::EPSILON);
    assert_eq!(cfg.max_retries, 2);
  }

  #[test]
  fn config_serialization_roundtrip() {
    let cfg = JfxGeneratorConfig {
      max_tokens: 2048,
      temperature: 0.3,
      max_retries: 5,
    };
    let json = serde_json::to_string(&cfg).unwrap();
    let deserialized: JfxGeneratorConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(deserialized.max_tokens, 2048);
    assert!((deserialized.temperature - 0.3).abs() < f32::EPSILON);
    assert_eq!(deserialized.max_retries, 5);
  }

  #[test]
  fn validate_valid_jfx() {
    let result = JfxGenerator::validate_output(VALID_JFX);
    assert!(result.is_ok());
    let value = result.unwrap();
    assert!(value.get("metadata").is_some());
    assert!(value.get("steps").is_some());
    assert!(value.get("rollback").is_some());
  }

  #[test]
  fn validate_missing_rollback_fails() {
    let json = r#"{"metadata": {}, "diagnose": {}, "steps": [{"a":1}], "verify": {}}"#;
    let result = JfxGenerator::validate_output(json);
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("missing required key: rollback"));
  }

  #[test]
  fn validate_empty_rollback_fails() {
    let json =
      r#"{"metadata": {}, "diagnose": {}, "steps": [{"a":1}], "rollback": [], "verify": {}}"#;
    let result = JfxGenerator::validate_output(json);
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("rollback array must not be empty"));
  }

  #[test]
  fn validate_empty_steps_fails() {
    let json =
      r#"{"metadata": {}, "diagnose": {}, "steps": [], "rollback": [{"a":1}], "verify": {}}"#;
    let result = JfxGenerator::validate_output(json);
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("steps array must not be empty"));
  }

  #[test]
  fn validate_invalid_json_fails() {
    let result = JfxGenerator::validate_output("not json at all {{{");
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("invalid JSON"));
  }

  #[test]
  fn validate_non_object_fails() {
    let result = JfxGenerator::validate_output(r#"[1, 2, 3]"#);
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("expected JSON object"));

    let result2 = JfxGenerator::validate_output(r#""hello""#);
    assert!(result2.is_err());
  }

  #[test]
  fn build_request_includes_grammar() {
    let generator = JfxGenerator::new(JfxGeneratorConfig::default());
    let req = generator.build_request(
      "Printer not working",
      "windows",
      "printer",
      HardwareTier::Standard,
    );
    assert!(req.grammar.is_some());
    assert!(req.grammar.as_ref().unwrap().contains("root ::="));
    assert_eq!(req.grammar_root, Some("root".to_string()));
  }

  #[test]
  fn build_request_prompt_includes_problem() {
    let generator = JfxGenerator::new(JfxGeneratorConfig::default());
    let req = generator.build_request(
      "Blue screen after Windows update",
      "windows",
      "system-update",
      HardwareTier::Comfortable,
    );
    assert_eq!(req.messages.len(), 1);
    assert!(
      req.messages[0]
        .content
        .contains("Blue screen after Windows update")
    );
    assert!(req.messages[0].content.contains("windows"));
    assert!(req.system.is_some());
  }
}
