//! Routing types: strategy enum and decision struct.

use serde::{Deserialize, Serialize};
use std::fmt;

/// The routing strategy that was used to reach a diagnosis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteStrategy {
  SignatureMatch,
  LocalLlm,
  CloudEscalation,
}

impl fmt::Display for RouteStrategy {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::SignatureMatch => write!(f, "signature_match"),
      Self::LocalLlm => write!(f, "local_llm"),
      Self::CloudEscalation => write!(f, "cloud_escalation"),
    }
  }
}

/// Result of a diagnostic routing decision.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteDecision {
  /// Which strategy produced this result.
  pub strategy: RouteStrategy,
  /// Problem diagnosis description.
  pub diagnosis: String,
  /// Confidence score (0.0 - 1.0).
  pub confidence: f32,
  /// Matched fix package ID (if available from signature match).
  pub fix_package_id: Option<String>,
  /// Time taken for this routing decision in milliseconds.
  pub latency_ms: u64,
  /// Model or source that produced the diagnosis.
  pub source: String,
  /// RAG context that was injected into the LLM prompt (if RAG was available).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub rag_context: Option<String>,
  /// RAG confidence score for Phase 11 safety tier input (D-11).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub rag_confidence: Option<f32>,
  /// Optional Wire JFX 1.0 candidate plan returned by cloud AI escalation when
  /// no certified package matched (#204).
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub candidate_jfx_plan: Option<serde_json::Value>,
}
