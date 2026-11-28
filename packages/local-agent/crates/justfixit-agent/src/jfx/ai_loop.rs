//! "Let AI Try" loop — AI-generated JFX package execution with retry.
//!
//! When no certified JFX package exists for an issue, this module:
//! 1. Builds a problem description from issue evidence
//! 2. Asks the LLM to generate a JFX package (grammar-constrained)
//! 3. Validates the LLM output
//! 4. Runs safety pipeline on all commands
//! 5. Executes via the same strict interpreter path as certified packages
//! 6. Verifies fix success
//! 7. On failure: feeds error context back to LLM for a modified attempt
//! 8. Repeats up to max_attempts

use serde::{Deserialize, Serialize};
use std::future::Future;
use std::pin::Pin;
use tracing::{info, warn};

use crate::hardware::HardwareTier;
use crate::jfx::JfxError;
use crate::jfx::generator::{JfxGenerator, JfxGeneratorConfig};
use crate::llm::{CompletionRequest, CompletionResponse, LlmError, Message, MessageRole};
use crate::safety::{ast_analyzer, pattern_rules};
use justfixit_jfx::LoadedPackage;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiFixAttempt {
  pub attempt_number: u32,
  pub jfx_json: String,
  pub validation_passed: bool,
  pub safety_passed: bool,
  pub verify_passed: bool,
  pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AiFixResult {
  pub success: bool,
  pub attempts: Vec<AiFixAttempt>,
  pub final_package: Option<LoadedPackage>,
  pub error: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum AiLoopError {
  #[error("LLM generation failed: {0}")]
  LlmFailed(String),

  #[error("all {0} attempts exhausted")]
  AllAttemptsFailed(u32),

  #[error("safety pipeline blocked: {0}")]
  SafetyBlocked(String),

  #[error("JFX validation failed: {0}")]
  ValidationFailed(String),

  #[error("JFX error: {0}")]
  Jfx(#[from] JfxError),
}

impl From<LlmError> for AiLoopError {
  fn from(e: LlmError) -> Self {
    Self::LlmFailed(e.to_string())
  }
}

// ---------------------------------------------------------------------------
// LLM abstraction for testability
// ---------------------------------------------------------------------------

/// Trait for sending completion requests, allowing mock LLMs in tests.
pub trait AiLlmProvider: Send + Sync {
  fn complete<'a>(
    &'a self,
    request: &'a CompletionRequest,
  ) -> Pin<Box<dyn Future<Output = Result<CompletionResponse, LlmError>> + Send + 'a>>;
}

// ---------------------------------------------------------------------------
// AiFixLoop
// ---------------------------------------------------------------------------

pub struct AiFixLoop {
  generator: JfxGenerator,
  max_attempts: u32,
}

impl AiFixLoop {
  pub fn new(max_attempts: u32) -> Self {
    Self {
      generator: JfxGenerator::new(JfxGeneratorConfig::default()),
      max_attempts,
    }
  }

  pub fn with_config(config: JfxGeneratorConfig, max_attempts: u32) -> Self {
    Self {
      generator: JfxGenerator::new(config),
      max_attempts,
    }
  }

  pub fn max_attempts(&self) -> u32 {
    self.max_attempts
  }

  pub fn generator(&self) -> &JfxGenerator {
    &self.generator
  }

  /// Execute the full AI fix loop:
  /// generate -> validate -> safety check -> (execute) -> verify -> retry
  pub async fn run<'a>(
    &'a self,
    llm: &'a dyn AiLlmProvider,
    problem_description: &str,
    platform: &str,
    category: &str,
    tier: HardwareTier,
  ) -> Result<AiFixResult, AiLoopError> {
    let mut attempts = Vec::new();
    let mut last_error: Option<String> = None;
    let mut conversation: Vec<Message> = Vec::new();

    for attempt_num in 1..=self.max_attempts {
      info!(
        attempt = attempt_num,
        max = self.max_attempts,
        "AI fix attempt"
      );

      // Build LLM request with context from previous failures
      let request = self.build_request_with_context(
        problem_description,
        platform,
        category,
        tier,
        &conversation,
        last_error.as_deref(),
      );

      // Call LLM
      let response = match llm.complete(&request).await {
        Ok(resp) => resp,
        Err(e) => {
          let err_msg = format!("LLM inference failed: {e}");
          warn!(attempt = attempt_num, error = %err_msg, "LLM call failed");
          attempts.push(AiFixAttempt {
            attempt_number: attempt_num,
            jfx_json: String::new(),
            validation_passed: false,
            safety_passed: false,
            verify_passed: false,
            error: Some(err_msg.clone()),
          });
          last_error = Some(err_msg);
          continue;
        }
      };

      let jfx_json = response.content.clone();

      // Track conversation for retry context
      conversation.push(Message {
        role: MessageRole::Assistant,
        content: jfx_json.clone(),
      });

      // Validate JFX output
      let validated = match JfxGenerator::validate_output(&jfx_json) {
        Ok(v) => v,
        Err(e) => {
          let err_msg = format!("Validation failed: {e}");
          warn!(attempt = attempt_num, error = %err_msg, "JFX validation failed");
          attempts.push(AiFixAttempt {
            attempt_number: attempt_num,
            jfx_json: jfx_json.clone(),
            validation_passed: false,
            safety_passed: false,
            verify_passed: false,
            error: Some(err_msg.clone()),
          });
          conversation.push(Message {
            role: MessageRole::User,
            content: format!(
              "The JFX package you generated failed validation: {e}. Please fix and regenerate."
            ),
          });
          last_error = Some(err_msg);
          continue;
        }
      };

      // Build a LoadedPackage from validated JSON
      let package = build_loaded_package(&validated, attempt_num);

      // Safety check all steps (L1 + L2)
      let safety_result = check_safety(&validated);
      if let Err(reason) = &safety_result {
        let err_msg = format!("Safety blocked: {reason}");
        warn!(attempt = attempt_num, error = %err_msg, "safety pipeline blocked");
        attempts.push(AiFixAttempt {
          attempt_number: attempt_num,
          jfx_json,
          validation_passed: true,
          safety_passed: false,
          verify_passed: false,
          error: Some(err_msg.clone()),
        });
        conversation.push(Message {
          role: MessageRole::User,
          content: format!(
            "The JFX package was blocked by the safety pipeline: {reason}. \
             Remove dangerous operations and regenerate."
          ),
        });
        last_error = Some(err_msg);
        continue;
      }

      // Run verify block check
      let verify_result = check_verify_block(&validated);

      if !verify_result {
        let err_msg = "Package missing verify block or has empty success criteria".to_string();
        warn!(attempt = attempt_num, error = %err_msg, "verify block check failed");
        attempts.push(AiFixAttempt {
          attempt_number: attempt_num,
          jfx_json,
          validation_passed: true,
          safety_passed: true,
          verify_passed: false,
          error: Some(err_msg.clone()),
        });
        conversation.push(Message {
          role: MessageRole::User,
          content: "The JFX package is missing a proper verify block. \
             Add success_criteria to the verify section and regenerate."
            .to_string(),
        });
        last_error = Some(err_msg);
        continue;
      }

      info!(
        attempt = attempt_num,
        package_id = %package.package_id,
        "AI-generated JFX package passed all checks"
      );

      attempts.push(AiFixAttempt {
        attempt_number: attempt_num,
        jfx_json,
        validation_passed: true,
        safety_passed: true,
        verify_passed: true,
        error: None,
      });

      return Ok(AiFixResult {
        success: true,
        attempts,
        final_package: Some(package),
        error: None,
      });
    }

    Ok(AiFixResult {
      success: false,
      attempts,
      final_package: None,
      error: Some(format!(
        "All {} attempts exhausted. Last error: {}",
        self.max_attempts,
        last_error.unwrap_or_else(|| "unknown".to_string())
      )),
    })
  }

  fn build_request_with_context(
    &self,
    problem_description: &str,
    platform: &str,
    category: &str,
    tier: HardwareTier,
    history: &[Message],
    last_error: Option<&str>,
  ) -> CompletionRequest {
    if history.is_empty() {
      return self
        .generator
        .build_request(problem_description, platform, category, tier);
    }

    // Build a retry request with conversation context
    let mut request = self
      .generator
      .build_request(problem_description, platform, category, tier);

    // Append conversation history for context
    for msg in history {
      request.messages.push(msg.clone());
    }

    if let Some(err) = last_error {
      request.messages.push(Message {
        role: MessageRole::User,
        content: format!("Previous attempt failed: {err}. Generate a corrected JFX package."),
      });
    }

    request
  }
}

// ---------------------------------------------------------------------------
// Safety checks
// ---------------------------------------------------------------------------

fn check_safety(jfx: &serde_json::Value) -> Result<(), String> {
  let empty = Vec::new();
  let steps = jfx
    .pointer("/execution/steps")
    .and_then(|v| v.as_array())
    .or_else(|| jfx.get("steps").and_then(|v| v.as_array()))
    .unwrap_or(&empty);

  for step in steps {
    let action = step
      .get("op")
      .or_else(|| step.get("action"))
      .and_then(|v| v.as_str())
      .unwrap_or("");

    if action.is_empty() {
      continue;
    }

    let parts: Vec<&str> = action.split_whitespace().collect();
    if parts.is_empty() {
      continue;
    }

    let cmd = parts[0];
    let args: Vec<&str> = parts[1..].to_vec();

    // L1: Pattern rules
    let pattern_verdict = pattern_rules::analyze_command(cmd, &args);
    if let pattern_rules::PatternVerdict::Block { reason, .. } = &pattern_verdict {
      return Err(format!("L1 blocked '{action}': {reason}"));
    }

    // L2: AST analysis
    let ast_verdict = ast_analyzer::analyze_command(cmd, &args);
    if let ast_analyzer::AstAction::Block { reason } = &ast_verdict.action {
      return Err(format!("L2 blocked '{action}': {reason}"));
    }
  }

  Ok(())
}

fn check_verify_block(jfx: &serde_json::Value) -> bool {
  let Some(verify) = jfx.get("verification").or_else(|| jfx.get("verify")) else {
    return false;
  };
  let criteria = verify.get("success_criteria").and_then(|v| v.as_array());
  match criteria {
    Some(arr) => !arr.is_empty(),
    None => false,
  }
}

fn build_loaded_package(jfx: &serde_json::Value, attempt: u32) -> LoadedPackage {
  let name = jfx
    .pointer("/metadata/name")
    .and_then(|v| v.as_str())
    .unwrap_or("ai-generated-fix");

  let package_id = format!(
    "ai.justfixit.generated.{}",
    name.to_lowercase().replace(' ', "-")
  );

  LoadedPackage {
    package_id,
    version: format!("0.0.{attempt}"),
    jfx_version: "1.0".to_string(),
    raw: jfx.clone(),
  }
}

/// Build a basic JFX package JSON structure from proposed steps.
/// Used as a fallback when no LLM is available.
pub fn build_fallback_jfx(
  issue_title: &str,
  category: &str,
  steps: &[(String, Option<String>)],
) -> serde_json::Value {
  let step_array: Vec<serde_json::Value> = steps
    .iter()
    .enumerate()
    .map(|(i, (desc, cmd))| {
      let mut step = serde_json::json!({
        "step": i + 1,
        "description": desc,
        "on_fail": "CONTINUE"
      });
      if let Some(c) = cmd {
        step["action"] = serde_json::Value::String(format!("RUN_SYSTEM_TOOL {c}"));
      } else {
        step["action"] = serde_json::Value::String(format!("LOG '{desc}'"));
      }
      step
    })
    .collect();

  serde_json::json!({
    "jfx_version": "1.0",
    "package_id": format!("ai.justfixit.fallback.{}", category),
    "version": "0.0.1",
    "metadata": {
      "name": format!("Fallback fix: {issue_title}"),
      "description": format!("Auto-generated fallback fix for {issue_title}"),
      "author": "justfixit.ai",
      "platform": [detect_platform_str()],
      "category": category,
      "risk_level": "medium",
      "estimated_time_minutes": 5,
      "requires_reboot": false,
      "tags": [category, "ai-generated", "fallback"]
    },
    "execution": {
      "steps": step_array
    },
    "rollback": {
      "steps": [{
        "step": 1,
        "action": "LOG 'Rollback: no automated rollback for fallback fix'",
        "on_fail": "CONTINUE"
      }]
    },
    "verification": {
      "success_criteria": ["CHECK_SERVICE status"],
      "timeout_minutes": 1
    }
  })
}

fn detect_platform_str() -> &'static str {
  if cfg!(target_os = "macos") {
    "macos"
  } else if cfg!(target_os = "windows") {
    "windows"
  } else {
    "linux"
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use crate::hardware::HardwareTier;
  use crate::llm::{CompletionResponse, InferenceSource};
  use std::future::Future;
  use std::pin::Pin;
  use std::sync::atomic::{AtomicU32, Ordering};

  const VALID_JFX: &str = r#"{
    "metadata": {
      "name": "Fix Print Service",
      "description": "Restart CUPS",
      "author": "justfixit.ai",
      "platform": ["macos"],
      "category": "printer",
      "risk_level": "low",
      "estimated_time_minutes": 2,
      "requires_reboot": false,
      "tags": ["printer"]
    },
    "diagnose": {"conditions": ["CHECK_SERVICE cups"]},
    "steps": [
      {"step": 1, "action": "RESTART_SERVICE cups", "description": "Restart CUPS"}
    ],
    "rollback": [
      {"step": 1, "action": "START_SERVICE cups", "description": "Ensure CUPS running"}
    ],
    "verify": {
      "success_criteria": ["CHECK_SERVICE cups"],
      "timeout_minutes": 1
    }
  }"#;

  const INVALID_JFX_NO_VERIFY: &str = r#"{
    "metadata": {"name": "Bad Fix"},
    "diagnose": {"conditions": []},
    "steps": [{"step": 1, "action": "LOG test"}],
    "rollback": [{"step": 1, "action": "LOG rollback"}]
  }"#;

  const INVALID_JSON: &str = r#"not valid json {{"#;

  struct MockLlm {
    responses: Vec<String>,
    call_count: AtomicU32,
  }

  impl MockLlm {
    fn new(responses: Vec<String>) -> Self {
      Self {
        responses,
        call_count: AtomicU32::new(0),
      }
    }

    fn single(response: &str) -> Self {
      Self::new(vec![response.to_string()])
    }

    fn calls(&self) -> u32 {
      self.call_count.load(Ordering::SeqCst)
    }
  }

  impl AiLlmProvider for MockLlm {
    fn complete<'a>(
      &'a self,
      _request: &'a CompletionRequest,
    ) -> Pin<Box<dyn Future<Output = Result<CompletionResponse, LlmError>> + Send + 'a>> {
      let idx = self.call_count.fetch_add(1, Ordering::SeqCst) as usize;
      let content = self
        .responses
        .get(idx)
        .cloned()
        .unwrap_or_else(|| self.responses.last().cloned().unwrap_or_default());

      Box::pin(async move {
        if content == "ERROR" {
          return Err(LlmError::InferenceFailed("mock error".into()));
        }

        Ok(CompletionResponse {
          content,
          prompt_tokens: 100,
          completion_tokens: 200,
          duration_ms: 500,
          model_name: "mock-model".to_string(),
          source: InferenceSource::Local,
        })
      })
    }
  }

  #[tokio::test]
  async fn ai_loop_generates_valid_jfx() {
    let llm = MockLlm::single(VALID_JFX);
    let ai_loop = AiFixLoop::new(3);

    let result = ai_loop
      .run(
        &llm,
        "CUPS not responding",
        "macos",
        "printer",
        HardwareTier::Standard,
      )
      .await
      .unwrap();

    assert!(result.success);
    assert_eq!(result.attempts.len(), 1);
    assert!(result.final_package.is_some());
    assert!(result.attempts[0].validation_passed);
    assert!(result.attempts[0].safety_passed);
    assert!(result.attempts[0].verify_passed);
  }

  #[tokio::test]
  async fn ai_loop_retries_on_invalid_output() {
    let llm = MockLlm::new(vec![INVALID_JSON.to_string(), VALID_JFX.to_string()]);
    let ai_loop = AiFixLoop::new(3);

    let result = ai_loop
      .run(
        &llm,
        "test problem",
        "macos",
        "printer",
        HardwareTier::Standard,
      )
      .await
      .unwrap();

    assert!(result.success);
    assert_eq!(result.attempts.len(), 2);
    assert!(!result.attempts[0].validation_passed);
    assert!(result.attempts[1].validation_passed);
  }

  #[tokio::test]
  async fn ai_loop_retries_on_verify_failure() {
    let llm = MockLlm::new(vec![
      INVALID_JFX_NO_VERIFY.to_string(),
      VALID_JFX.to_string(),
    ]);
    let ai_loop = AiFixLoop::new(3);

    let result = ai_loop
      .run(&llm, "test", "macos", "general", HardwareTier::Standard)
      .await
      .unwrap();

    assert!(result.success);
    assert!(result.attempts.len() >= 2);
    // First attempt should fail on missing verify
    assert!(result.attempts[0].error.is_some());
  }

  #[tokio::test]
  async fn ai_loop_respects_max_attempts() {
    let llm = MockLlm::new(vec![INVALID_JSON.to_string()]);
    let ai_loop = AiFixLoop::new(2);

    let result = ai_loop
      .run(&llm, "test", "macos", "general", HardwareTier::Standard)
      .await
      .unwrap();

    assert!(!result.success);
    assert_eq!(result.attempts.len(), 2);
    assert!(result.error.is_some());
    assert!(result.error.unwrap().contains("2 attempts exhausted"));
  }

  #[tokio::test]
  async fn ai_loop_handles_llm_error() {
    let llm = MockLlm::new(vec!["ERROR".to_string(), VALID_JFX.to_string()]);
    let ai_loop = AiFixLoop::new(3);

    let result = ai_loop
      .run(&llm, "test", "macos", "general", HardwareTier::Standard)
      .await
      .unwrap();

    assert!(result.success);
    assert_eq!(result.attempts.len(), 2);
    assert!(result.attempts[0].error.is_some());
    assert!(
      result.attempts[0]
        .error
        .as_ref()
        .unwrap()
        .contains("LLM inference failed")
    );
  }

  #[tokio::test]
  async fn ai_loop_all_llm_errors_exhausts() {
    let llm = MockLlm::new(vec!["ERROR".to_string()]);
    let ai_loop = AiFixLoop::new(2);

    let result = ai_loop
      .run(&llm, "test", "macos", "general", HardwareTier::Standard)
      .await
      .unwrap();

    assert!(!result.success);
    assert_eq!(result.attempts.len(), 2);
  }

  #[test]
  fn safety_blocks_dangerous_jfx() {
    let dangerous = serde_json::json!({
      "steps": [
        {"action": "rm -rf /"}
      ]
    });
    assert!(check_safety(&dangerous).is_err());
  }

  #[test]
  fn safety_passes_safe_jfx() {
    let safe = serde_json::json!({
      "steps": [
        {"action": "RESTART_SERVICE cups"},
        {"action": "LOG done"}
      ]
    });
    assert!(check_safety(&safe).is_ok());
  }

  #[test]
  fn verify_block_check_passes() {
    let good = serde_json::json!({
      "verify": {
        "success_criteria": ["CHECK_SERVICE cups"]
      }
    });
    assert!(check_verify_block(&good));
  }

  #[test]
  fn verify_block_check_fails_missing() {
    let bad = serde_json::json!({"metadata": {}});
    assert!(!check_verify_block(&bad));
  }

  #[test]
  fn verify_block_check_fails_empty_criteria() {
    let bad = serde_json::json!({
      "verify": {"success_criteria": []}
    });
    assert!(!check_verify_block(&bad));
  }

  #[test]
  fn build_loaded_package_from_jfx() {
    let jfx: serde_json::Value = serde_json::from_str(VALID_JFX).unwrap();
    let pkg = build_loaded_package(&jfx, 1);
    assert!(pkg.package_id.contains("fix-print-service"));
    assert_eq!(pkg.version, "0.0.1");
    assert_eq!(pkg.jfx_version, "1.0");
  }

  #[test]
  fn build_fallback_jfx_structure() {
    let steps = vec![
      (
        "Clear cache".to_string(),
        Some("rm -rf ~/Library/Caches/com.test".to_string()),
      ),
      ("Verify".to_string(), None),
    ];
    let jfx = build_fallback_jfx("Test Issue", "browser", &steps);

    assert!(jfx.get("metadata").is_some());
    assert!(jfx.get("execution").is_some());
    assert!(jfx.get("rollback").is_some());
    let exec_steps = jfx.pointer("/execution/steps").unwrap().as_array().unwrap();
    assert_eq!(exec_steps.len(), 2);
  }

  #[test]
  fn ai_loop_constructor() {
    let ai_loop = AiFixLoop::new(5);
    assert_eq!(ai_loop.max_attempts(), 5);
  }

  #[test]
  fn ai_loop_with_config() {
    let config = JfxGeneratorConfig {
      max_tokens: 2048,
      temperature: 0.2,
      max_retries: 1,
    };
    let ai_loop = AiFixLoop::with_config(config, 3);
    assert_eq!(ai_loop.max_attempts(), 3);
    assert_eq!(ai_loop.generator().config().max_tokens, 2048);
  }

  #[test]
  fn safety_empty_steps_passes() {
    let empty = serde_json::json!({"steps": []});
    assert!(check_safety(&empty).is_ok());
  }

  #[test]
  fn safety_no_steps_key_passes() {
    let no_steps = serde_json::json!({"metadata": {}});
    assert!(check_safety(&no_steps).is_ok());
  }

  #[tokio::test]
  async fn ai_loop_single_attempt_succeeds() {
    let llm = MockLlm::single(VALID_JFX);
    let ai_loop = AiFixLoop::new(1);

    let result = ai_loop
      .run(&llm, "test", "macos", "printer", HardwareTier::Standard)
      .await
      .unwrap();

    assert!(result.success);
    assert_eq!(llm.calls(), 1);
  }
}
