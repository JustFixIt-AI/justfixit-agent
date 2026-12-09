//! Local LLM provider abstraction and model management.
//!
//! This module defines the `LlmProvider` trait that all local inference
//! backends must implement, plus the `ModelManager` that orchestrates
//! phase-aware model loading/unloading and the `MemoryGuard` that
//! monitors memory pressure.
//!
//! Provider implementations:
//!   - `ollama`: HTTP client to local Ollama server
//!   - (future) `gguf`: Embedded GGUF inference via llama-cpp-2 or mistral.rs

pub mod gguf;
pub mod memory_guard;
pub mod model_manager;
pub mod ollama;
pub mod on_device_router;
pub mod providers;

pub use on_device_router::{
  AgentInferencePolicy, LocalModelCatalog, LocalModelSpec, LocalRuntimeBackend,
  OnDeviceRouterConfig, OnDeviceTriageRouter, TriageCategory, TriageClassification,
  TriageRouteOutcome, VerifiedLocalArtifact, build_model_artifact_signing_payload,
  parse_and_validate_triage_output, verify_local_model_artifact,
};

use crate::hardware::HardwareTier;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::pin::Pin;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum LlmError {
  #[error("model not loaded: {0}")]
  NotLoaded(String),

  #[error("model load failed: {0}")]
  LoadFailed(String),

  #[error("inference failed: {0}")]
  InferenceFailed(String),

  #[error("inference timed out after {0}s")]
  Timeout(u64),

  #[error("memory pressure: {0}")]
  MemoryPressure(String),

  #[error("cloud fallback required: {0}")]
  CloudFallbackRequired(String),

  #[error("provider unavailable: {0}")]
  Unavailable(String),

  #[error("model unload failed: {0}")]
  UnloadFailed(String),

  #[error("integrity check failed for {path}: expected {expected}, got {actual}")]
  IntegrityFailed {
    path: String,
    expected: String,
    actual: String,
  },
}

// ---------------------------------------------------------------------------
// Repair phases
// ---------------------------------------------------------------------------

/// Phases of the repair loop. Each phase may require a different model
/// (or no model at all). The `ModelManager` uses this to decide what
/// to load/unload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepairPhase {
  /// Background monitoring — embeddings only for pattern matching.
  Idle,
  /// Quick classification: is this a known problem?
  Triage,
  /// Full diagnostic reasoning.
  Diagnose,
  /// 3-layer safety pipeline, Layer 3 (LLM semantic analysis).
  SafetyCheck,
  /// JFX execution — no model needed. Memory relief window.
  Execution,
  /// Post-fix health verification.
  Verification,
}

impl std::fmt::Display for RepairPhase {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Idle => write!(f, "idle"),
      Self::Triage => write!(f, "triage"),
      Self::Diagnose => write!(f, "diagnose"),
      Self::SafetyCheck => write!(f, "safety_check"),
      Self::Execution => write!(f, "execution"),
      Self::Verification => write!(f, "verification"),
    }
  }
}

// ---------------------------------------------------------------------------
// Model role
// ---------------------------------------------------------------------------

/// The role a model plays in the repair pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ModelRole {
  /// Primary diagnostic / reasoning model.
  Primary,
  /// Safety analysis model (Layer 3 of safety pipeline).
  Safety,
  /// Multimodal model (screenshot analysis).
  Multimodal,
}

impl std::fmt::Display for ModelRole {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Primary => write!(f, "primary"),
      Self::Safety => write!(f, "safety"),
      Self::Multimodal => write!(f, "multimodal"),
    }
  }
}

// ---------------------------------------------------------------------------
// Completion types
// ---------------------------------------------------------------------------

/// A request to the local LLM.
#[derive(Debug, Clone)]
pub struct CompletionRequest {
  /// System prompt (context, instructions).
  pub system: Option<String>,
  /// User/assistant message history.
  pub messages: Vec<Message>,
  /// Maximum tokens to generate.
  pub max_tokens: u32,
  /// Sampling temperature (0.0 = deterministic, 1.0 = creative).
  pub temperature: f32,
  /// Which repair phase this request is for (affects routing).
  pub phase: RepairPhase,
  /// Hardware tier of the current machine (affects token limits).
  pub tier: HardwareTier,
  /// Optional GBNF grammar to constrain output.
  pub grammar: Option<String>,
  /// Root rule name in the grammar (default: "root").
  pub grammar_root: Option<String>,
}

/// A single message in the conversation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
  pub role: MessageRole,
  pub content: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MessageRole {
  System,
  User,
  Assistant,
}

/// Response from local LLM inference.
#[derive(Debug, Clone)]
pub struct CompletionResponse {
  /// Generated text.
  pub content: String,
  /// Tokens consumed from input.
  pub prompt_tokens: u32,
  /// Tokens generated.
  pub completion_tokens: u32,
  /// Generation time in milliseconds.
  pub duration_ms: u64,
  /// Which model produced this response.
  pub model_name: String,
  /// Whether this came from local or cloud.
  pub source: InferenceSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InferenceSource {
  Local,
  Cloud,
}

// ---------------------------------------------------------------------------
// LlmProvider trait
// ---------------------------------------------------------------------------

/// Trait that all local LLM inference backends must implement.
///
/// Providers manage model lifecycle (load/unload) and inference.
/// The `ModelManager` orchestrates which provider to use based on
/// hardware tier and repair phase.
pub trait LlmProvider: Send + Sync {
  /// Load a model into memory. The `model_tag` is provider-specific
  /// (e.g., an Ollama tag like "phi4-mini:3.8b-q4_K_M" or a GGUF path).
  fn load(
    &self,
    model_tag: &str,
  ) -> Pin<Box<dyn Future<Output = Result<(), LlmError>> + Send + '_>>;

  /// Unload the currently loaded model, freeing memory.
  fn unload(&self) -> Pin<Box<dyn Future<Output = Result<(), LlmError>> + Send + '_>>;

  /// Run inference on the loaded model.
  fn complete(
    &self,
    request: &CompletionRequest,
  ) -> Pin<Box<dyn Future<Output = Result<CompletionResponse, LlmError>> + Send + '_>>;

  /// Estimated memory usage in bytes of the currently loaded model.
  /// Returns 0 if no model is loaded.
  fn memory_bytes(&self) -> u64;

  /// Whether a model is currently loaded and ready for inference.
  fn is_loaded(&self) -> bool;

  /// The name of the currently loaded model (for logging).
  fn loaded_model_name(&self) -> Option<String>;

  /// Check if the provider backend is available (e.g., Ollama is running).
  fn is_available(&self) -> Pin<Box<dyn Future<Output = bool> + Send + '_>>;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn repair_phase_display() {
    assert_eq!(RepairPhase::Idle.to_string(), "idle");
    assert_eq!(RepairPhase::Execution.to_string(), "execution");
    assert_eq!(RepairPhase::SafetyCheck.to_string(), "safety_check");
  }

  #[test]
  fn model_role_display() {
    assert_eq!(ModelRole::Primary.to_string(), "primary");
    assert_eq!(ModelRole::Safety.to_string(), "safety");
    assert_eq!(ModelRole::Multimodal.to_string(), "multimodal");
  }

  #[test]
  fn completion_request_builder() {
    let req = CompletionRequest {
      system: Some("You are a diagnostic agent.".into()),
      messages: vec![Message {
        role: MessageRole::User,
        content: "My printer isn't working.".into(),
      }],
      max_tokens: 2048,
      temperature: 0.1,
      phase: RepairPhase::Diagnose,
      tier: HardwareTier::Standard,
      grammar: None,
      grammar_root: None,
    };
    assert_eq!(req.max_tokens, 2048);
    assert_eq!(req.phase, RepairPhase::Diagnose);
  }

  #[test]
  fn message_serialization() {
    let msg = Message {
      role: MessageRole::User,
      content: "test".into(),
    };
    let json = serde_json::to_string(&msg).unwrap();
    assert!(json.contains("\"role\":\"user\""));
    assert!(json.contains("\"content\":\"test\""));
  }

  #[test]
  fn inference_source_equality() {
    assert_eq!(InferenceSource::Local, InferenceSource::Local);
    assert_ne!(InferenceSource::Local, InferenceSource::Cloud);
  }
}
