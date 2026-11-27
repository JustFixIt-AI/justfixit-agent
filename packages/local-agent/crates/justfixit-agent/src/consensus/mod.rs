//! Diagnosis consensus module.
//!
//! Implements weighted majority voting across N independent LLM diagnosis
//! results. When multiple LLMs diagnose the same system symptoms, this module
//! determines the agreed-upon root cause via threshold-based quorum.
//!
//! Pattern inspired by Ruflo (claude-flow) consensus (MIT license).
//! https://github.com/ruvnet/claude-flow

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// A single diagnosis from one LLM provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmDiagnosis {
  /// Identifier for the LLM that produced this diagnosis (e.g., "qwen-0.8b", "claude-opus").
  pub provider: String,
  /// The root cause category (e.g., "malware", "disk_full", "dns_misconfigured").
  pub root_cause: String,
  /// Free-text explanation.
  pub explanation: String,
  /// Confidence score from 0.0 to 1.0.
  pub confidence: f64,
  /// Optional severity 1-10.
  pub severity: Option<u8>,
}

/// Quorum policy for consensus.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct QuorumPolicy {
  /// Minimum number of agreeing diagnoses required (e.g., 2 for 2-of-3).
  pub min_agree: usize,
  /// Minimum combined weighted confidence for the winning group.
  pub min_combined_confidence: f64,
}

impl Default for QuorumPolicy {
  fn default() -> Self {
    Self {
      min_agree: 2,
      min_combined_confidence: 0.5,
    }
  }
}

/// The consensus result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsensusResult {
  /// Whether consensus was reached.
  pub reached: bool,
  /// The agreed root cause (if consensus reached).
  pub root_cause: Option<String>,
  /// Combined confidence: weighted average of agreeing diagnoses.
  pub combined_confidence: f64,
  /// Number of agreeing diagnoses.
  pub agree_count: usize,
  /// Total number of diagnoses submitted.
  pub total_count: usize,
  /// The agreeing diagnoses.
  pub agreeing: Vec<LlmDiagnosis>,
  /// Diagnoses that disagreed with the majority.
  pub dissenting: Vec<LlmDiagnosis>,
}

// ---------------------------------------------------------------------------
// DiagnosisConsensus
// ---------------------------------------------------------------------------

/// Weighted majority voting across N LLM diagnosis results.
///
/// ```
/// use justfixit_agent::consensus::{DiagnosisConsensus, LlmDiagnosis, QuorumPolicy};
///
/// let policy = QuorumPolicy { min_agree: 2, min_combined_confidence: 0.5 };
/// let mut consensus = DiagnosisConsensus::new(policy);
///
/// consensus.add(LlmDiagnosis {
///     provider: "llm-a".into(),
///     root_cause: "malware".into(),
///     explanation: "Adware detected".into(),
///     confidence: 0.9,
///     severity: Some(8),
/// });
/// consensus.add(LlmDiagnosis {
///     provider: "llm-b".into(),
///     root_cause: "malware".into(),
///     explanation: "Suspicious LaunchAgent".into(),
///     confidence: 0.8,
///     severity: Some(7),
/// });
///
/// let result = consensus.evaluate();
/// assert!(result.reached);
/// ```
pub struct DiagnosisConsensus {
  policy: QuorumPolicy,
  diagnoses: Vec<LlmDiagnosis>,
}

impl DiagnosisConsensus {
  pub fn new(policy: QuorumPolicy) -> Self {
    Self {
      policy,
      diagnoses: Vec::new(),
    }
  }

  /// Add a diagnosis result from one LLM.
  pub fn add(&mut self, diagnosis: LlmDiagnosis) {
    self.diagnoses.push(diagnosis);
  }

  /// Add multiple diagnoses at once.
  pub fn add_all(&mut self, diagnoses: impl IntoIterator<Item = LlmDiagnosis>) {
    self.diagnoses.extend(diagnoses);
  }

  /// How many diagnoses have been submitted.
  pub fn count(&self) -> usize {
    self.diagnoses.len()
  }

  /// Evaluate consensus using weighted majority voting.
  ///
  /// Groups diagnoses by `root_cause`, computes weighted confidence per group,
  /// then checks whether the top group meets the quorum policy.
  pub fn evaluate(&self) -> ConsensusResult {
    if self.diagnoses.is_empty() {
      return ConsensusResult {
        reached: false,
        root_cause: None,
        combined_confidence: 0.0,
        agree_count: 0,
        total_count: 0,
        agreeing: Vec::new(),
        dissenting: Vec::new(),
      };
    }

    // Group by root_cause
    let mut groups: HashMap<&str, Vec<&LlmDiagnosis>> = HashMap::new();
    for d in &self.diagnoses {
      groups.entry(d.root_cause.as_str()).or_default().push(d);
    }

    // Find the group with the highest weighted confidence sum
    let mut best_cause: Option<&str> = None;
    let mut best_weighted: f64 = 0.0;
    let mut best_count: usize = 0;

    for (cause, members) in &groups {
      let weighted_sum: f64 = members.iter().map(|d| d.confidence.clamp(0.0, 1.0)).sum();
      let count = members.len();

      // Prefer higher weighted sum; tie-break on count
      if weighted_sum > best_weighted || (weighted_sum == best_weighted && count > best_count) {
        best_cause = Some(cause);
        best_weighted = weighted_sum;
        best_count = count;
      }
    }

    let winning_cause = match best_cause {
      Some(c) => c,
      None => {
        return ConsensusResult {
          reached: false,
          root_cause: None,
          combined_confidence: 0.0,
          agree_count: 0,
          total_count: self.diagnoses.len(),
          agreeing: Vec::new(),
          dissenting: self.diagnoses.clone(),
        };
      }
    };

    let agreeing: Vec<LlmDiagnosis> = self
      .diagnoses
      .iter()
      .filter(|d| d.root_cause == winning_cause)
      .cloned()
      .collect();

    let dissenting: Vec<LlmDiagnosis> = self
      .diagnoses
      .iter()
      .filter(|d| d.root_cause != winning_cause)
      .cloned()
      .collect();

    // Combined confidence = weighted average of agreeing diagnoses
    let combined_confidence = if agreeing.is_empty() {
      0.0
    } else {
      let sum: f64 = agreeing.iter().map(|d| d.confidence.clamp(0.0, 1.0)).sum();
      sum / agreeing.len() as f64
    };

    let reached = agreeing.len() >= self.policy.min_agree
      && combined_confidence >= self.policy.min_combined_confidence;

    ConsensusResult {
      reached,
      root_cause: if reached {
        Some(winning_cause.to_string())
      } else {
        None
      },
      combined_confidence,
      agree_count: agreeing.len(),
      total_count: self.diagnoses.len(),
      agreeing,
      dissenting,
    }
  }

  /// Reset all diagnoses, keeping the same policy.
  pub fn reset(&mut self) {
    self.diagnoses.clear();
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  fn make_diagnosis(provider: &str, root_cause: &str, confidence: f64) -> LlmDiagnosis {
    LlmDiagnosis {
      provider: provider.into(),
      root_cause: root_cause.into(),
      explanation: format!("{provider} says {root_cause}"),
      confidence,
      severity: Some(5),
    }
  }

  #[test]
  fn empty_diagnoses_no_consensus() {
    let c = DiagnosisConsensus::new(QuorumPolicy::default());
    let r = c.evaluate();
    assert!(!r.reached);
    assert!(r.root_cause.is_none());
    assert_eq!(r.total_count, 0);
  }

  #[test]
  fn single_diagnosis_below_quorum() {
    let mut c = DiagnosisConsensus::new(QuorumPolicy {
      min_agree: 2,
      min_combined_confidence: 0.5,
    });
    c.add(make_diagnosis("llm-a", "malware", 0.95));
    let r = c.evaluate();
    assert!(!r.reached);
    assert_eq!(r.agree_count, 1);
    assert_eq!(r.total_count, 1);
  }

  #[test]
  fn two_of_three_consensus() {
    let mut c = DiagnosisConsensus::new(QuorumPolicy {
      min_agree: 2,
      min_combined_confidence: 0.5,
    });
    c.add(make_diagnosis("llm-a", "malware", 0.9));
    c.add(make_diagnosis("llm-b", "malware", 0.8));
    c.add(make_diagnosis("llm-c", "disk_full", 0.7));

    let r = c.evaluate();
    assert!(r.reached);
    assert_eq!(r.root_cause.as_deref(), Some("malware"));
    assert_eq!(r.agree_count, 2);
    assert_eq!(r.dissenting.len(), 1);
    assert_eq!(r.dissenting[0].root_cause, "disk_full");
  }

  #[test]
  fn three_of_five_consensus() {
    let mut c = DiagnosisConsensus::new(QuorumPolicy {
      min_agree: 3,
      min_combined_confidence: 0.5,
    });
    c.add(make_diagnosis("a", "dns", 0.8));
    c.add(make_diagnosis("b", "dns", 0.7));
    c.add(make_diagnosis("c", "dns", 0.6));
    c.add(make_diagnosis("d", "malware", 0.9));
    c.add(make_diagnosis("e", "disk_full", 0.5));

    let r = c.evaluate();
    assert!(r.reached);
    assert_eq!(r.root_cause.as_deref(), Some("dns"));
    assert_eq!(r.agree_count, 3);
    assert_eq!(r.dissenting.len(), 2);
  }

  #[test]
  fn no_majority_when_all_disagree() {
    let mut c = DiagnosisConsensus::new(QuorumPolicy {
      min_agree: 2,
      min_combined_confidence: 0.5,
    });
    c.add(make_diagnosis("a", "malware", 0.9));
    c.add(make_diagnosis("b", "dns", 0.8));
    c.add(make_diagnosis("c", "disk_full", 0.7));

    let r = c.evaluate();
    assert!(!r.reached);
    assert!(r.root_cause.is_none());
  }

  #[test]
  fn weighted_voting_picks_higher_confidence_group() {
    let mut c = DiagnosisConsensus::new(QuorumPolicy {
      min_agree: 2,
      min_combined_confidence: 0.5,
    });
    // Two low-confidence "dns" vs two high-confidence "malware"
    c.add(make_diagnosis("a", "dns", 0.3));
    c.add(make_diagnosis("b", "dns", 0.2));
    c.add(make_diagnosis("c", "malware", 0.95));
    c.add(make_diagnosis("d", "malware", 0.9));

    let r = c.evaluate();
    assert!(r.reached);
    assert_eq!(r.root_cause.as_deref(), Some("malware"));
  }

  #[test]
  fn combined_confidence_below_threshold() {
    let mut c = DiagnosisConsensus::new(QuorumPolicy {
      min_agree: 2,
      min_combined_confidence: 0.7,
    });
    c.add(make_diagnosis("a", "malware", 0.3));
    c.add(make_diagnosis("b", "malware", 0.2));

    let r = c.evaluate();
    assert!(!r.reached);
    // avg = 0.25, below 0.7
    assert!(r.combined_confidence < 0.7);
  }

  #[test]
  fn confidence_clamped_to_zero_one() {
    let mut c = DiagnosisConsensus::new(QuorumPolicy {
      min_agree: 2,
      min_combined_confidence: 0.5,
    });
    c.add(LlmDiagnosis {
      provider: "a".into(),
      root_cause: "bug".into(),
      explanation: "".into(),
      confidence: 1.5, // over 1.0
      severity: None,
    });
    c.add(LlmDiagnosis {
      provider: "b".into(),
      root_cause: "bug".into(),
      explanation: "".into(),
      confidence: -0.2, // negative
      severity: None,
    });

    let r = c.evaluate();
    assert!(r.reached);
    // Clamped: 1.0 + 0.0 = 1.0, avg = 0.5
    assert!((r.combined_confidence - 0.5).abs() < f64::EPSILON);
  }

  #[test]
  fn add_all_works() {
    let mut c = DiagnosisConsensus::new(QuorumPolicy::default());
    let batch = vec![
      make_diagnosis("a", "malware", 0.8),
      make_diagnosis("b", "malware", 0.7),
    ];
    c.add_all(batch);
    assert_eq!(c.count(), 2);
    let r = c.evaluate();
    assert!(r.reached);
  }

  #[test]
  fn reset_clears_state() {
    let mut c = DiagnosisConsensus::new(QuorumPolicy::default());
    c.add(make_diagnosis("a", "x", 0.9));
    assert_eq!(c.count(), 1);
    c.reset();
    assert_eq!(c.count(), 0);
    let r = c.evaluate();
    assert!(!r.reached);
  }

  #[test]
  fn unanimous_consensus() {
    let mut c = DiagnosisConsensus::new(QuorumPolicy {
      min_agree: 3,
      min_combined_confidence: 0.5,
    });
    c.add(make_diagnosis("a", "malware", 0.95));
    c.add(make_diagnosis("b", "malware", 0.90));
    c.add(make_diagnosis("c", "malware", 0.85));

    let r = c.evaluate();
    assert!(r.reached);
    assert_eq!(r.agree_count, 3);
    assert!(r.dissenting.is_empty());
    assert!(r.combined_confidence > 0.89);
  }

  #[test]
  fn dissenting_opinions_preserved() {
    let mut c = DiagnosisConsensus::new(QuorumPolicy {
      min_agree: 2,
      min_combined_confidence: 0.5,
    });
    c.add(make_diagnosis("a", "malware", 0.9));
    c.add(make_diagnosis("b", "malware", 0.8));
    c.add(make_diagnosis("c", "dns", 0.95));
    c.add(make_diagnosis("d", "disk_full", 0.4));

    let r = c.evaluate();
    assert!(r.reached);
    assert_eq!(r.dissenting.len(), 2);
    let dissent_causes: Vec<&str> = r.dissenting.iter().map(|d| d.root_cause.as_str()).collect();
    assert!(dissent_causes.contains(&"dns"));
    assert!(dissent_causes.contains(&"disk_full"));
  }

  #[test]
  fn default_quorum_policy() {
    let p = QuorumPolicy::default();
    assert_eq!(p.min_agree, 2);
    assert!((p.min_combined_confidence - 0.5).abs() < f64::EPSILON);
  }
}
