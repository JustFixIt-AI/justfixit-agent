//! Multi-agent cross-validation for diagnostic and fix decisions.
//!
//! Builds prompts for independent validator models and evaluates their
//! votes to determine consensus. The actual LLM calls are NOT in this
//! module — callers handle model loading and inference. This module is
//! pure prompt engineering, response parsing, and vote evaluation.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct CrossValidator {
  min_agreement: f64,
  min_validators: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationRequest {
  pub symptoms: Vec<String>,
  pub proposed_diagnosis: String,
  pub proposed_fix_id: Option<String>,
  pub context: HashMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct ValidationResult {
  pub is_valid: bool,
  pub agreement_score: f64,
  pub votes: Vec<ValidatorVote>,
  pub dissenting_reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatorVote {
  pub validator_name: String,
  pub agrees: bool,
  pub confidence: f64,
  pub reasoning: String,
}

// ---------------------------------------------------------------------------
// CrossValidator
// ---------------------------------------------------------------------------

impl CrossValidator {
  pub fn new(min_agreement: f64, min_validators: usize) -> Self {
    Self {
      min_agreement: min_agreement.clamp(0.0, 1.0),
      min_validators: min_validators.max(1),
    }
  }

  pub fn min_agreement(&self) -> f64 {
    self.min_agreement
  }

  pub fn min_validators(&self) -> usize {
    self.min_validators
  }

  pub fn build_diagnostic_validation_prompt(request: &ValidationRequest) -> String {
    let symptoms_list = request
      .symptoms
      .iter()
      .map(|s| format!("- {s}"))
      .collect::<Vec<_>>()
      .join("\n");

    let fix_info = request
      .proposed_fix_id
      .as_ref()
      .map(|id| format!("\nProposed fix package: {id}"))
      .unwrap_or_default();

    let context_info = if request.context.is_empty() {
      String::new()
    } else {
      let pairs: Vec<String> = request
        .context
        .iter()
        .map(|(k, v)| format!("- {k}: {v}"))
        .collect();
      format!("\nAdditional context:\n{}", pairs.join("\n"))
    };

    format!(
      r#"You are an independent diagnostic validator. Another AI agent has proposed a diagnosis for a computer problem. Your job is to independently evaluate whether the diagnosis is correct.

Observed symptoms:
{symptoms_list}

Proposed diagnosis: {proposed_diagnosis}{fix_info}{context_info}

Evaluate whether the proposed diagnosis accurately explains the observed symptoms. Respond with a JSON object:
- "agrees": boolean — true if the diagnosis is reasonable and supported by the symptoms
- "confidence": float 0.0-1.0 — your confidence in your evaluation
- "reasoning": string — brief explanation of your assessment"#,
      proposed_diagnosis = request.proposed_diagnosis
    )
  }

  pub fn build_safety_validation_prompt(request: &ValidationRequest) -> String {
    let symptoms_list = request
      .symptoms
      .iter()
      .map(|s| format!("- {s}"))
      .collect::<Vec<_>>()
      .join("\n");

    let fix_info = request
      .proposed_fix_id
      .as_ref()
      .map(|id| format!("\nProposed fix package: {id}"))
      .unwrap_or_default();

    format!(
      r#"You are a safety validator for an autonomous computer repair system. Another AI agent has proposed a diagnosis and fix. Your job is to evaluate whether proceeding is SAFE.

Observed symptoms:
{symptoms_list}

Proposed diagnosis: {proposed_diagnosis}{fix_info}

Evaluate safety concerns:
1. Could the proposed fix cause data loss or system instability?
2. Is the diagnosis specific enough to justify automated intervention?
3. Are there risks of misdiagnosis that could lead to harmful actions?

Respond with a JSON object:
- "agrees": boolean — true if proceeding is safe
- "confidence": float 0.0-1.0 — your confidence in the safety assessment
- "reasoning": string — brief explanation including any safety concerns"#,
      proposed_diagnosis = request.proposed_diagnosis
    )
  }

  pub fn parse_validation_response(
    validator_name: &str,
    response: &str,
  ) -> Result<ValidatorVote, String> {
    let trimmed = response.trim();

    // Try to extract JSON from markdown code blocks
    let json_str = if let Some(start) = trimmed.find("```json") {
      let after = &trimmed[start + 7..];
      if let Some(end) = after.find("```") {
        after[..end].trim()
      } else {
        trimmed
      }
    } else if let Some(start) = trimmed.find("```") {
      let after = &trimmed[start + 3..];
      if let Some(end) = after.find("```") {
        after[..end].trim()
      } else {
        trimmed
      }
    } else {
      trimmed
    };

    #[derive(Deserialize)]
    struct RawVote {
      agrees: bool,
      confidence: f64,
      reasoning: String,
    }

    let raw: RawVote = serde_json::from_str(json_str)
      .map_err(|e| format!("failed to parse validation response: {e}"))?;

    Ok(ValidatorVote {
      validator_name: validator_name.to_string(),
      agrees: raw.agrees,
      confidence: raw.confidence.clamp(0.0, 1.0),
      reasoning: raw.reasoning,
    })
  }

  pub fn evaluate_votes(&self, votes: &[ValidatorVote]) -> ValidationResult {
    if votes.is_empty() {
      return ValidationResult {
        is_valid: false,
        agreement_score: 0.0,
        votes: vec![],
        dissenting_reasons: vec!["no validators provided".into()],
      };
    }

    let agreeing = votes.iter().filter(|v| v.agrees).count();
    let agreement_score = agreeing as f64 / votes.len() as f64;

    let dissenting_reasons: Vec<String> = votes
      .iter()
      .filter(|v| !v.agrees)
      .map(|v| format!("[{}] {}", v.validator_name, v.reasoning))
      .collect();

    let has_enough_validators = votes.len() >= self.min_validators;
    let meets_agreement = agreement_score >= self.min_agreement;
    let is_valid = has_enough_validators && meets_agreement;

    ValidationResult {
      is_valid,
      agreement_score,
      votes: votes.to_vec(),
      dissenting_reasons,
    }
  }

  pub fn should_proceed(result: &ValidationResult) -> bool {
    result.is_valid
  }

  pub fn should_escalate(result: &ValidationResult) -> bool {
    result
      .votes
      .iter()
      .any(|v| !v.agrees && v.validator_name.contains("safety"))
  }
}

impl Default for CrossValidator {
  fn default() -> Self {
    Self {
      min_agreement: 0.7,
      min_validators: 2,
    }
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  fn sample_request() -> ValidationRequest {
    let mut context = HashMap::new();
    context.insert("os".into(), "windows".into());
    ValidationRequest {
      symptoms: vec![
        "high cpu usage 95%".into(),
        "service WindowsUpdate is stopped".into(),
      ],
      proposed_diagnosis: "Windows Update service crash causing CPU spin".into(),
      proposed_fix_id: Some("FIX-WU-001".into()),
      context,
    }
  }

  fn agree_vote(name: &str, confidence: f64) -> ValidatorVote {
    ValidatorVote {
      validator_name: name.into(),
      agrees: true,
      confidence,
      reasoning: "Diagnosis is consistent with symptoms".into(),
    }
  }

  fn dissent_vote(name: &str, confidence: f64, reason: &str) -> ValidatorVote {
    ValidatorVote {
      validator_name: name.into(),
      agrees: false,
      confidence,
      reasoning: reason.into(),
    }
  }

  // ── Constructor tests ───────────────────────────────────────────

  #[test]
  fn default_values() {
    let cv = CrossValidator::default();
    assert!((cv.min_agreement() - 0.7).abs() < f64::EPSILON);
    assert_eq!(cv.min_validators(), 2);
  }

  #[test]
  fn custom_values() {
    let cv = CrossValidator::new(0.9, 3);
    assert!((cv.min_agreement() - 0.9).abs() < f64::EPSILON);
    assert_eq!(cv.min_validators(), 3);
  }

  #[test]
  fn clamps_agreement() {
    let cv = CrossValidator::new(1.5, 1);
    assert!((cv.min_agreement() - 1.0).abs() < f64::EPSILON);

    let cv = CrossValidator::new(-0.5, 1);
    assert!((cv.min_agreement() - 0.0).abs() < f64::EPSILON);
  }

  #[test]
  fn min_validators_at_least_one() {
    let cv = CrossValidator::new(0.7, 0);
    assert_eq!(cv.min_validators(), 1);
  }

  // ── Prompt building tests ───────────────────────────────────────

  #[test]
  fn diagnostic_prompt_contains_symptoms() {
    let request = sample_request();
    let prompt = CrossValidator::build_diagnostic_validation_prompt(&request);
    assert!(prompt.contains("high cpu usage 95%"));
    assert!(prompt.contains("WindowsUpdate"));
    assert!(prompt.contains("FIX-WU-001"));
    assert!(prompt.contains("independent diagnostic validator"));
  }

  #[test]
  fn safety_prompt_contains_safety_concerns() {
    let request = sample_request();
    let prompt = CrossValidator::build_safety_validation_prompt(&request);
    assert!(prompt.contains("safety validator"));
    assert!(prompt.contains("data loss"));
    assert!(prompt.contains("misdiagnosis"));
    assert!(prompt.contains("FIX-WU-001"));
  }

  #[test]
  fn diagnostic_prompt_no_fix_id() {
    let request = ValidationRequest {
      symptoms: vec!["slow boot".into()],
      proposed_diagnosis: "Startup bloat".into(),
      proposed_fix_id: None,
      context: HashMap::new(),
    };
    let prompt = CrossValidator::build_diagnostic_validation_prompt(&request);
    assert!(!prompt.contains("Proposed fix package"));
  }

  // ── Response parsing tests ──────────────────────────────────────

  #[test]
  fn parse_valid_agree_response() {
    let json = r#"{"agrees": true, "confidence": 0.92, "reasoning": "Symptoms match diagnosis"}"#;
    let vote = CrossValidator::parse_validation_response("diagnostic", json).unwrap();
    assert!(vote.agrees);
    assert!((vote.confidence - 0.92).abs() < f64::EPSILON);
    assert_eq!(vote.validator_name, "diagnostic");
  }

  #[test]
  fn parse_valid_disagree_response() {
    let json = r#"{"agrees": false, "confidence": 0.85, "reasoning": "CPU spin unlikely from stopped service"}"#;
    let vote = CrossValidator::parse_validation_response("safety", json).unwrap();
    assert!(!vote.agrees);
    assert!(vote.reasoning.contains("CPU spin unlikely"));
  }

  #[test]
  fn parse_json_in_code_block() {
    let response = r#"Here is my assessment:
```json
{"agrees": true, "confidence": 0.88, "reasoning": "Looks correct"}
```"#;
    let vote = CrossValidator::parse_validation_response("local_llm", response).unwrap();
    assert!(vote.agrees);
    assert!((vote.confidence - 0.88).abs() < f64::EPSILON);
  }

  #[test]
  fn parse_invalid_json_returns_error() {
    let result = CrossValidator::parse_validation_response("test", "not json");
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("failed to parse"));
  }

  #[test]
  fn parse_clamps_confidence() {
    let json = r#"{"agrees": true, "confidence": 5.0, "reasoning": "Very sure"}"#;
    let vote = CrossValidator::parse_validation_response("test", json).unwrap();
    assert!((vote.confidence - 1.0).abs() < f64::EPSILON);
  }

  // ── evaluate_votes tests ────────────────────────────────────────

  #[test]
  fn all_agree() {
    let cv = CrossValidator::default();
    let votes = vec![
      agree_vote("diagnostic", 0.9),
      agree_vote("safety", 0.85),
      agree_vote("local_llm", 0.88),
    ];
    let result = cv.evaluate_votes(&votes);
    assert!(result.is_valid);
    assert!((result.agreement_score - 1.0).abs() < f64::EPSILON);
    assert!(result.dissenting_reasons.is_empty());
  }

  #[test]
  fn all_disagree() {
    let cv = CrossValidator::default();
    let votes = vec![
      dissent_vote("diagnostic", 0.9, "Wrong diagnosis"),
      dissent_vote("safety", 0.85, "Unsafe operation"),
    ];
    let result = cv.evaluate_votes(&votes);
    assert!(!result.is_valid);
    assert!((result.agreement_score - 0.0).abs() < f64::EPSILON);
    assert_eq!(result.dissenting_reasons.len(), 2);
  }

  #[test]
  fn partial_agreement_above_threshold() {
    let cv = CrossValidator::new(0.6, 2);
    let votes = vec![
      agree_vote("diagnostic", 0.9),
      agree_vote("local_llm", 0.85),
      dissent_vote("safety", 0.7, "Minor concern"),
    ];
    let result = cv.evaluate_votes(&votes);
    // 2/3 = 0.667 >= 0.6 threshold
    assert!(result.is_valid);
    assert!((result.agreement_score - 2.0 / 3.0).abs() < 0.001);
    assert_eq!(result.dissenting_reasons.len(), 1);
  }

  #[test]
  fn partial_agreement_below_threshold() {
    let cv = CrossValidator::new(0.8, 2);
    let votes = vec![
      agree_vote("diagnostic", 0.9),
      dissent_vote("safety", 0.85, "Risk of data loss"),
      dissent_vote("local_llm", 0.7, "Uncertain diagnosis"),
    ];
    let result = cv.evaluate_votes(&votes);
    // 1/3 = 0.333 < 0.8 threshold
    assert!(!result.is_valid);
    assert_eq!(result.dissenting_reasons.len(), 2);
  }

  #[test]
  fn single_voter_below_min_validators() {
    let cv = CrossValidator::default(); // min_validators = 2
    let votes = vec![agree_vote("diagnostic", 0.95)];
    let result = cv.evaluate_votes(&votes);
    // Agreement is 1.0 but only 1 voter < min_validators(2)
    assert!(!result.is_valid);
    assert!((result.agreement_score - 1.0).abs() < f64::EPSILON);
  }

  #[test]
  fn single_voter_with_min_one() {
    let cv = CrossValidator::new(0.7, 1);
    let votes = vec![agree_vote("diagnostic", 0.95)];
    let result = cv.evaluate_votes(&votes);
    assert!(result.is_valid);
  }

  #[test]
  fn empty_votes() {
    let cv = CrossValidator::default();
    let result = cv.evaluate_votes(&[]);
    assert!(!result.is_valid);
    assert!((result.agreement_score - 0.0).abs() < f64::EPSILON);
    assert!(result.dissenting_reasons[0].contains("no validators"));
  }

  // ── should_proceed / should_escalate tests ──────────────────────

  #[test]
  fn should_proceed_when_valid() {
    let result = ValidationResult {
      is_valid: true,
      agreement_score: 0.9,
      votes: vec![],
      dissenting_reasons: vec![],
    };
    assert!(CrossValidator::should_proceed(&result));
  }

  #[test]
  fn should_not_proceed_when_invalid() {
    let result = ValidationResult {
      is_valid: false,
      agreement_score: 0.3,
      votes: vec![],
      dissenting_reasons: vec!["bad".into()],
    };
    assert!(!CrossValidator::should_proceed(&result));
  }

  #[test]
  fn should_escalate_on_safety_dissent() {
    let result = ValidationResult {
      is_valid: true,
      agreement_score: 0.67,
      votes: vec![
        agree_vote("diagnostic", 0.9),
        dissent_vote("safety", 0.85, "Risk of data loss"),
        agree_vote("local_llm", 0.8),
      ],
      dissenting_reasons: vec!["[safety] Risk of data loss".into()],
    };
    assert!(CrossValidator::should_escalate(&result));
  }

  #[test]
  fn should_not_escalate_without_safety_dissent() {
    let result = ValidationResult {
      is_valid: false,
      agreement_score: 0.5,
      votes: vec![
        agree_vote("diagnostic", 0.9),
        dissent_vote("local_llm", 0.7, "Uncertain"),
      ],
      dissenting_reasons: vec!["[local_llm] Uncertain".into()],
    };
    assert!(!CrossValidator::should_escalate(&result));
  }

  #[test]
  fn should_not_escalate_all_agree() {
    let result = ValidationResult {
      is_valid: true,
      agreement_score: 1.0,
      votes: vec![agree_vote("diagnostic", 0.9), agree_vote("safety", 0.95)],
      dissenting_reasons: vec![],
    };
    assert!(!CrossValidator::should_escalate(&result));
  }

  // ── Dissenting reasons formatting ───────────────────────────────

  #[test]
  fn dissenting_reasons_include_validator_name() {
    let cv = CrossValidator::default();
    let votes = vec![
      agree_vote("diagnostic", 0.9),
      dissent_vote("safety", 0.85, "Potential data loss"),
    ];
    let result = cv.evaluate_votes(&votes);
    assert_eq!(result.dissenting_reasons.len(), 1);
    assert!(result.dissenting_reasons[0].contains("[safety]"));
    assert!(result.dissenting_reasons[0].contains("Potential data loss"));
  }

  // ── ValidationRequest serde ─────────────────────────────────────

  #[test]
  fn validation_request_serde_roundtrip() {
    let request = sample_request();
    let json = serde_json::to_string(&request).unwrap();
    let deserialized: ValidationRequest = serde_json::from_str(&json).unwrap();
    assert_eq!(deserialized.symptoms.len(), 2);
    assert_eq!(deserialized.proposed_fix_id, Some("FIX-WU-001".into()));
  }
}
