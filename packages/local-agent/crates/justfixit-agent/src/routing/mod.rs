//! 3-stage diagnostic routing: signature match -> local LLM -> cloud escalation.
//!
//! The `DiagnosticRouter` implements the hybrid routing strategy that
//! maximizes local resolution (fast, private, offline) while falling
//! back to cloud when needed.
//!
//! Stage 1 -- Signature Match: Fast vector search in local problem DB.
//!   If similarity >= threshold, return immediately (the "45% fast path").
//!
//! Stage 2 -- Local LLM: Run full diagnostic reasoning on-device.
//!   Parse confidence from structured output. If >= threshold, return.
//!
//! Stage 3 -- Cloud Escalation: Send to repair-api for multi-model
//!   consensus diagnosis. Only if cloud_enabled in config.

pub mod cloud_router;
pub mod config;
pub mod live;
pub mod model_router;
pub mod rag_provider;
pub mod traits;
pub mod types;

pub use cloud_router::CloudRouter;
pub use config::RoutingConfig;
pub use live::{
  CloudRepairApi, HybridLocalInference, LocalAiLlmProvider, OllamaInference,
  clear_cloud_auth_token, set_cloud_auth_token,
};
pub use model_router::{ModelRouter, ModelRouterConfig, ModelSelection};
pub use rag_provider::{RagProvider, RagSymptomMatcher, SqliteRagProvider};
pub use traits::{
  CloudDiagnosis, CloudDiagnostics, LlmDiagnosis, LocalInference, MatchResult, SymptomMatcher,
};
pub use types::{RouteDecision, RouteStrategy};

use std::time::Instant;
use tracing::{debug, info, warn};

// ---------------------------------------------------------------------------
// Routing errors
// ---------------------------------------------------------------------------

/// Errors from diagnostic routing.
#[derive(Debug, thiserror::Error)]
pub enum RoutingError {
  /// Signature matching failed.
  #[error("signature routing error: {0}")]
  SignatureError(String),
  /// Local LLM inference failed.
  #[error("LLM routing error: {0}")]
  LlmError(String),
  /// Cloud API call failed.
  #[error("cloud routing error: {0}")]
  CloudError(String),
  /// All three routing stages failed.
  #[error(
    "all routing stages failed: sig={signature_error:?} llm={llm_error:?} cloud={cloud_error:?}"
  )]
  AllStagesFailed {
    signature_error: Option<String>,
    llm_error: Option<String>,
    cloud_error: Option<String>,
  },
  /// Configuration error.
  #[error("routing config error: {0}")]
  ConfigError(String),
}

// ---------------------------------------------------------------------------
// Diagnostic router
// ---------------------------------------------------------------------------

/// 3-stage diagnostic router: RAG -> signature DB -> local LLM -> cloud escalation.
///
/// When a RAG provider is configured, the router queries the corpus
/// before any routing stage. RAG context is injected into the LLM
/// prompt and carried on the `RouteDecision` for downstream consumers
/// (e.g., Phase 11 safety tiers via D-11).
///
/// Each stage is tried in order. The first stage that returns a result
/// above its confidence threshold wins. If all stages fail, an
/// `AllStagesFailed` error is returned with details from each stage.
pub struct DiagnosticRouter {
  config: RoutingConfig,
  matcher: Box<dyn SymptomMatcher>,
  llm: Box<dyn LocalInference>,
  cloud: Option<Box<dyn CloudDiagnostics>>,
  rag: Option<Box<dyn RagProvider>>,
}

impl DiagnosticRouter {
  pub fn new(
    config: RoutingConfig,
    matcher: Box<dyn SymptomMatcher>,
    llm: Box<dyn LocalInference>,
    cloud: Option<Box<dyn CloudDiagnostics>>,
  ) -> Self {
    Self {
      config,
      matcher,
      llm,
      cloud,
      rag: None,
    }
  }

  /// Create a router with an optional RAG provider for corpus-augmented routing.
  pub fn with_rag(
    config: RoutingConfig,
    matcher: Box<dyn SymptomMatcher>,
    llm: Box<dyn LocalInference>,
    cloud: Option<Box<dyn CloudDiagnostics>>,
    rag: Option<Box<dyn RagProvider>>,
  ) -> Self {
    Self {
      config,
      matcher,
      llm,
      cloud,
      rag,
    }
  }

  /// Route a diagnostic request through the RAG-augmented cascade.
  ///
  /// Flow: RAG query (optional) -> signature match -> local LLM -> cloud.
  pub async fn route(
    &self,
    symptoms: &[String],
    platform: &str,
  ) -> Result<RouteDecision, RoutingError> {
    let route_start = Instant::now();
    // ── RAG pre-fetch (before all stages) ──────────────────────
    let rag_ctx = if let Some(ref rag) = self.rag {
      match rag.retrieve_context(symptoms, platform, 5).await {
        Ok(ctx) if !ctx.is_empty() => {
          info!(
            results = ctx.results.len(),
            rag_confidence = ctx.rag_confidence,
            "RAG context retrieved"
          );
          Some(ctx)
        }
        Ok(_) => {
          debug!("RAG returned no results");
          None
        }
        Err(e) => {
          warn!(error = %e, "RAG retrieval failed, continuing without");
          None
        }
      }
    } else {
      None
    };

    let rag_context_str = rag_ctx.as_ref().map(|c| c.format_for_prompt());
    let rag_confidence_val = rag_ctx.as_ref().map(|c| c.rag_confidence);

    // ── SRCH-02: JFX package index direct match (before the LLM) ──
    // If the JFX index returned a high-confidence executable package match,
    // short-circuit and return it WITHOUT invoking the local LLM. This is the
    // certified-fix repository fast path: error-code / symptom direct lookup.
    if let Some(ref ctx) = rag_ctx {
      if ctx.rag_confidence >= self.config.rag_match_threshold {
        if let Some((fix_package_id, snippet)) = ctx.top_package_match() {
          info!(
            fix_package_id = %fix_package_id,
            rag_confidence = ctx.rag_confidence,
            "JFX index match (SRCH-02): returning before LLM"
          );
          return Ok(RouteDecision {
            strategy: RouteStrategy::SignatureMatch,
            diagnosis: snippet,
            confidence: ctx.rag_confidence,
            fix_package_id: Some(fix_package_id),
            latency_ms: route_start.elapsed().as_millis() as u64,
            source: "jfx-index".to_string(),
            rag_context: rag_context_str,
            rag_confidence: rag_confidence_val,
            candidate_jfx_plan: None,
          });
        }
      }
    }

    let mut signature_error = None;

    // Stage 1: Signature match
    let start = Instant::now();
    match self.matcher.find_match(symptoms, platform).await {
      Ok(Some(m)) if m.confidence >= self.config.signature_threshold => {
        info!(
            signature_id = %m.signature_id,
            confidence = m.confidence,
            similarity = m.similarity,
            "stage 1: signature match found"
        );
        return Ok(RouteDecision {
          strategy: RouteStrategy::SignatureMatch,
          diagnosis: m.description,
          confidence: m.confidence,
          fix_package_id: m.fix_package_id,
          latency_ms: start.elapsed().as_millis() as u64,
          source: format!("signature:{}", m.signature_id),
          rag_context: rag_context_str,
          rag_confidence: rag_confidence_val,
          candidate_jfx_plan: None,
        });
      }
      Ok(Some(m)) => {
        debug!(
          confidence = m.confidence,
          threshold = self.config.signature_threshold,
          "stage 1: match below threshold"
        );
      }
      Ok(None) => {
        debug!("stage 1: no signature match");
      }
      Err(e) => {
        warn!(error = %e, "stage 1: signature match error");
        signature_error = Some(e);
      }
    }

    // Stage 2: Local LLM (with RAG context enrichment)
    // Build enriched symptoms by prepending RAG context if available.
    let enriched_symptoms: Vec<String> = if let Some(ref ctx_str) = rag_context_str {
      let mut enriched = vec![ctx_str.clone()];
      enriched.extend(symptoms.iter().cloned());
      enriched
    } else {
      symptoms.to_vec()
    };

    let start = Instant::now();
    let llm_error = match self.llm.diagnose(&enriched_symptoms, platform).await {
      Ok(diag) if diag.confidence >= self.config.llm_confidence_threshold => {
        info!(
            confidence = diag.confidence,
            model = %diag.model_name,
            "stage 2: local LLM diagnosis"
        );
        return Ok(RouteDecision {
          strategy: RouteStrategy::LocalLlm,
          diagnosis: diag.description,
          confidence: diag.confidence,
          fix_package_id: None,
          latency_ms: start.elapsed().as_millis() as u64,
          source: format!("local:{}", diag.model_name),
          rag_context: rag_context_str,
          rag_confidence: rag_confidence_val,
          candidate_jfx_plan: None,
        });
      }
      Ok(diag) => {
        debug!(
          confidence = diag.confidence,
          threshold = self.config.llm_confidence_threshold,
          "stage 2: LLM below threshold"
        );
        Some(format!(
          "confidence {} below threshold {}",
          diag.confidence, self.config.llm_confidence_threshold
        ))
      }
      Err(e) => {
        warn!(error = %e, "stage 2: local LLM error");
        Some(e)
      }
    };

    // Stage 3: Cloud escalation (privacy egress boundary + local_only gate)
    let cloud_error = if !self.config.cloud_enabled {
      debug!("stage 3: cloud escalation disabled");
      Some("cloud escalation disabled in config".to_string())
    } else if crate::privacy::is_local_only_active() {
      debug!("stage 3: cloud escalation disabled in local_only mode");
      Some("cloud escalation disabled in local_only mode".to_string())
    } else if let Some(ref cloud) = self.cloud {
      let transmittable = crate::privacy::egress_filter::sanitize_symptoms_for_cloud(
        symptoms,
        crate::privacy::manifest::manifest(),
      );
      if transmittable.is_empty() {
        warn!("stage 3: all symptoms stripped by privacy egress filter; skipping cloud escalation");
        Some(
          "cloud escalation skipped: no transmittable symptoms after privacy egress filtering"
            .to_string(),
        )
      } else {
        let start = Instant::now();
        match cloud.diagnose(&transmittable, platform).await {
          Ok(diag) => {
            info!(confidence = diag.confidence, "stage 3: cloud diagnosis");
            return Ok(RouteDecision {
              strategy: RouteStrategy::CloudEscalation,
              diagnosis: diag.description,
              confidence: diag.confidence,
              fix_package_id: diag.fix_package_id,
              latency_ms: start.elapsed().as_millis() as u64,
              source: "cloud:repair-api".to_string(),
              rag_context: rag_context_str,
              rag_confidence: rag_confidence_val,
              candidate_jfx_plan: diag.candidate_jfx_plan,
            });
          }
          Err(e) => {
            warn!(error = %e, "stage 3: cloud escalation error");
            Some(e)
          }
        }
      }
    } else {
      Some("no cloud client configured".to_string())
    };

    Err(RoutingError::AllStagesFailed {
      signature_error,
      llm_error,
      cloud_error,
    })
  }

  /// Returns the router configuration.
  pub fn config(&self) -> &RoutingConfig {
    &self.config
  }
}

// ---------------------------------------------------------------------------
// Confidence extraction helper
// ---------------------------------------------------------------------------

/// Extract a confidence score from LLM text output.
///
/// Tries multiple patterns:
/// 1. JSON object with "confidence" key
/// 2. "confidence: 0.XX" in text
/// 3. "confidence 0.XX" in text
pub fn extract_confidence(text: &str) -> Option<f32> {
  // Try JSON parse first
  if let Ok(value) = serde_json::from_str::<serde_json::Value>(text) {
    if let Some(c) = value.get("confidence").and_then(|v| v.as_f64()) {
      let c = c as f32;
      if (0.0..=1.0).contains(&c) {
        return Some(c);
      }
    }
  }

  // Try text patterns (slice `lower`, NOT `text`, because `to_lowercase()` can
  // expand Unicode byte lengths — e.g. Turkish `İ` -> `i\u{0307}` — causing a
  // byte-boundary panic if an index into `lower` is applied to `text`, #198).
  let lower = text.to_lowercase();
  for pattern in &["confidence:", "confidence "] {
    if let Some(idx) = lower.find(pattern) {
      let after = &lower[idx + pattern.len()..];
      let num_str: String = after
        .trim()
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
      if let Ok(v) = num_str.parse::<f32>() {
        if (0.0..=1.0).contains(&v) {
          return Some(v);
        }
      }
    }
  }

  None
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use std::future::Future;
  use std::pin::Pin;

  // ── Mock implementations ──────────────────────────────────────────

  struct MockMatcher {
    result: Option<MatchResult>,
    error: Option<String>,
  }

  impl SymptomMatcher for MockMatcher {
    fn find_match<'a>(
      &'a self,
      _symptoms: &'a [String],
      _platform: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<MatchResult>, String>> + Send + 'a>> {
      let result = self.result.clone();
      let error = self.error.clone();
      Box::pin(async move {
        if let Some(e) = error {
          Err(e)
        } else {
          Ok(result)
        }
      })
    }
  }

  struct MockLlm {
    result: Option<LlmDiagnosis>,
    error: Option<String>,
  }

  impl LocalInference for MockLlm {
    fn diagnose<'a>(
      &'a self,
      _symptoms: &'a [String],
      _platform: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<LlmDiagnosis, String>> + Send + 'a>> {
      let result = self.result.clone();
      let error = self.error.clone();
      Box::pin(async move {
        if let Some(e) = error {
          Err(e)
        } else {
          result.ok_or_else(|| "no LLM result configured".to_string())
        }
      })
    }
  }

  struct MockCloud {
    result: Option<CloudDiagnosis>,
    error: Option<String>,
  }

  impl CloudDiagnostics for MockCloud {
    fn diagnose<'a>(
      &'a self,
      _symptoms: &'a crate::privacy::egress_filter::TransmittableSymptoms,
      _platform: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<CloudDiagnosis, String>> + Send + 'a>> {
      let result = self.result.clone();
      let error = self.error.clone();
      Box::pin(async move {
        if let Some(e) = error {
          Err(e)
        } else {
          result.ok_or_else(|| "no cloud result configured".to_string())
        }
      })
    }
  }

  fn test_symptoms() -> Vec<String> {
    vec![
      "blue screen after Windows update".to_string(),
      "BSOD IRQL_NOT_LESS_OR_EQUAL".to_string(),
    ]
  }

  // ── Router tests ──────────────────────────────────────────────────

  #[tokio::test]
  async fn signature_match_above_threshold() {
    let router = DiagnosticRouter::new(
      RoutingConfig::default(),
      Box::new(MockMatcher {
        result: Some(MatchResult {
          signature_id: "SIG-001".to_string(),
          description: "Windows Update BSOD — driver conflict".to_string(),
          confidence: 0.90,
          fix_package_id: Some("FIX-WU-001".to_string()),
          similarity: 0.92,
        }),
        error: None,
      }),
      Box::new(MockLlm {
        result: None,
        error: Some("should not be called".to_string()),
      }),
      None,
    );

    let decision = router.route(&test_symptoms(), "windows").await.unwrap();
    assert_eq!(decision.strategy, RouteStrategy::SignatureMatch);
    assert!((decision.confidence - 0.90).abs() < f32::EPSILON);
    assert_eq!(decision.fix_package_id, Some("FIX-WU-001".to_string()));
    assert!(decision.source.contains("SIG-001"));
  }

  #[tokio::test]
  async fn signature_match_below_threshold_falls_through() {
    let router = DiagnosticRouter::new(
      RoutingConfig::default(),
      Box::new(MockMatcher {
        result: Some(MatchResult {
          signature_id: "SIG-002".to_string(),
          description: "Possible driver conflict".to_string(),
          confidence: 0.50,
          fix_package_id: None,
          similarity: 0.55,
        }),
        error: None,
      }),
      Box::new(MockLlm {
        result: Some(LlmDiagnosis {
          description: "Driver incompatibility after KB5034441".to_string(),
          confidence: 0.80,
          model_name: "qwen3.5-small-4b".to_string(),
        }),
        error: None,
      }),
      None,
    );

    let decision = router.route(&test_symptoms(), "windows").await.unwrap();
    assert_eq!(decision.strategy, RouteStrategy::LocalLlm);
    assert!((decision.confidence - 0.80).abs() < f32::EPSILON);
    assert!(decision.source.contains("qwen3.5-small-4b"));
  }

  #[tokio::test]
  async fn no_match_falls_to_llm() {
    let router = DiagnosticRouter::new(
      RoutingConfig::default(),
      Box::new(MockMatcher {
        result: None,
        error: None,
      }),
      Box::new(MockLlm {
        result: Some(LlmDiagnosis {
          description: "Kernel panic from corrupted ntfs.sys".to_string(),
          confidence: 0.80,
          model_name: "qwen3.5-small-9b".to_string(),
        }),
        error: None,
      }),
      None,
    );

    let decision = router.route(&test_symptoms(), "windows").await.unwrap();
    assert_eq!(decision.strategy, RouteStrategy::LocalLlm);
    assert!((decision.confidence - 0.80).abs() < f32::EPSILON);
  }

  #[tokio::test]
  async fn llm_below_threshold_falls_to_cloud() {
    let router = DiagnosticRouter::new(
      RoutingConfig::default(),
      Box::new(MockMatcher {
        result: None,
        error: None,
      }),
      Box::new(MockLlm {
        result: Some(LlmDiagnosis {
          description: "Unclear issue".to_string(),
          confidence: 0.30,
          model_name: "qwen3.5-small-0.8b".to_string(),
        }),
        error: None,
      }),
      Some(Box::new(MockCloud {
        result: Some(CloudDiagnosis {
          description: "Multi-model consensus: driver rollback needed".to_string(),
          confidence: 0.95,
          fix_package_id: Some("FIX-DR-042".to_string()),
          candidate_jfx_plan: None,
        }),
        error: None,
      })),
    );

    let decision = router.route(&test_symptoms(), "windows").await.unwrap();
    assert_eq!(decision.strategy, RouteStrategy::CloudEscalation);
    assert!((decision.confidence - 0.95).abs() < f32::EPSILON);
    assert_eq!(decision.fix_package_id, Some("FIX-DR-042".to_string()));
    assert_eq!(decision.source, "cloud:repair-api");
  }

  #[tokio::test]
  async fn all_stages_fail() {
    let router = DiagnosticRouter::new(
      RoutingConfig::default(),
      Box::new(MockMatcher {
        result: None,
        error: Some("embedding model not loaded".to_string()),
      }),
      Box::new(MockLlm {
        result: None,
        error: Some("model OOM".to_string()),
      }),
      Some(Box::new(MockCloud {
        result: None,
        error: Some("network timeout".to_string()),
      })),
    );

    let err = router.route(&test_symptoms(), "windows").await.unwrap_err();
    match err {
      RoutingError::AllStagesFailed {
        signature_error,
        llm_error,
        cloud_error,
      } => {
        assert_eq!(
          signature_error,
          Some("embedding model not loaded".to_string())
        );
        assert_eq!(llm_error, Some("model OOM".to_string()));
        assert_eq!(cloud_error, Some("network timeout".to_string()));
      }
      other => panic!("expected AllStagesFailed, got: {other}"),
    }
  }

  #[tokio::test]
  async fn cloud_disabled_skips_stage_3() {
    let config = RoutingConfig {
      cloud_enabled: false,
      ..RoutingConfig::default()
    };
    let router = DiagnosticRouter::new(
      config,
      Box::new(MockMatcher {
        result: None,
        error: None,
      }),
      Box::new(MockLlm {
        result: None,
        error: Some("LLM unavailable".to_string()),
      }),
      Some(Box::new(MockCloud {
        result: Some(CloudDiagnosis {
          description: "should not be reached".to_string(),
          confidence: 0.99,
          fix_package_id: None,
          candidate_jfx_plan: None,
        }),
        error: None,
      })),
    );

    let err = router.route(&test_symptoms(), "windows").await.unwrap_err();
    match err {
      RoutingError::AllStagesFailed { cloud_error, .. } => {
        assert_eq!(
          cloud_error,
          Some("cloud escalation disabled in config".to_string())
        );
      }
      other => panic!("expected AllStagesFailed, got: {other}"),
    }
  }

  #[test]
  fn route_strategy_serialization() {
    let json = serde_json::to_string(&RouteStrategy::SignatureMatch).unwrap();
    assert_eq!(json, "\"signature_match\"");

    let json = serde_json::to_string(&RouteStrategy::LocalLlm).unwrap();
    assert_eq!(json, "\"local_llm\"");

    let json = serde_json::to_string(&RouteStrategy::CloudEscalation).unwrap();
    assert_eq!(json, "\"cloud_escalation\"");

    // Roundtrip
    let deserialized: RouteStrategy = serde_json::from_str("\"local_llm\"").unwrap();
    assert_eq!(deserialized, RouteStrategy::LocalLlm);
  }

  #[tokio::test]
  async fn route_decision_captures_latency() {
    let router = DiagnosticRouter::new(
      RoutingConfig::default(),
      Box::new(MockMatcher {
        result: Some(MatchResult {
          signature_id: "SIG-003".to_string(),
          description: "Known issue".to_string(),
          confidence: 0.85,
          fix_package_id: None,
          similarity: 0.88,
        }),
        error: None,
      }),
      Box::new(MockLlm {
        result: None,
        error: None,
      }),
      None,
    );

    let decision = router.route(&test_symptoms(), "windows").await.unwrap();
    // Latency should be captured (>= 0, not necessarily > 0 since mocks are instant)
    // But the field should exist and be a valid number
    assert!(decision.latency_ms < 10_000); // sanity: less than 10s
  }

  // ── Error display tests ───────────────────────────────────────────

  #[test]
  fn routing_error_display() {
    let e = RoutingError::SignatureError("db locked".to_string());
    assert_eq!(e.to_string(), "signature routing error: db locked");

    let e = RoutingError::LlmError("OOM".to_string());
    assert_eq!(e.to_string(), "LLM routing error: OOM");

    let e = RoutingError::CloudError("timeout".to_string());
    assert_eq!(e.to_string(), "cloud routing error: timeout");

    let e = RoutingError::ConfigError("missing threshold".to_string());
    assert_eq!(e.to_string(), "routing config error: missing threshold");

    let e = RoutingError::AllStagesFailed {
      signature_error: Some("sig fail".to_string()),
      llm_error: None,
      cloud_error: Some("net fail".to_string()),
    };
    let display = e.to_string();
    assert!(display.contains("all routing stages failed"));
    assert!(display.contains("sig fail"));
    assert!(display.contains("net fail"));
  }

  #[test]
  fn routing_error_is_send_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<RoutingError>();
  }

  // ── Route strategy display ────────────────────────────────────────

  #[test]
  fn route_strategy_display() {
    assert_eq!(RouteStrategy::SignatureMatch.to_string(), "signature_match");
    assert_eq!(RouteStrategy::LocalLlm.to_string(), "local_llm");
    assert_eq!(
      RouteStrategy::CloudEscalation.to_string(),
      "cloud_escalation"
    );
  }

  // ── extract_confidence tests ──────────────────────────────────────

  #[test]
  fn extract_from_json() {
    let text = r#"{"confidence": 0.85, "diagnosis": "driver conflict"}"#;
    assert!((extract_confidence(text).unwrap() - 0.85).abs() < 0.001);
  }

  #[test]
  fn extract_from_text_colon() {
    let text = "The confidence: 0.92 is high for this diagnosis";
    assert!((extract_confidence(text).unwrap() - 0.92).abs() < 0.001);
  }

  #[test]
  fn extract_from_text_space() {
    let text = "confidence 0.75";
    assert!((extract_confidence(text).unwrap() - 0.75).abs() < 0.001);
  }

  #[test]
  fn extract_out_of_range() {
    let text = "confidence: 5.0";
    assert!(extract_confidence(text).is_none());
  }

  #[test]
  fn extract_garbage() {
    assert!(extract_confidence("hello world").is_none());
  }

  #[test]
  fn extract_empty() {
    assert!(extract_confidence("").is_none());
  }

  #[test]
  fn extract_json_out_of_range() {
    let text = r#"{"confidence": 1.5}"#;
    assert!(extract_confidence(text).is_none());
  }

  #[test]
  fn extract_json_zero() {
    let text = r#"{"confidence": 0.0}"#;
    assert!((extract_confidence(text).unwrap() - 0.0).abs() < f32::EPSILON);
  }

  #[test]
  fn extract_json_one() {
    let text = r#"{"confidence": 1.0}"#;
    assert!((extract_confidence(text).unwrap() - 1.0).abs() < f32::EPSILON);
  }

  #[test]
  fn extract_confidence_handles_multibyte_lowercase_expansion() {
    // Turkish dotted I (U+0130, 2 bytes) expands to 3 bytes on to_lowercase() (#198).
    let text = "\u{0130}\u{0130}\u{0130} confidence: 0.88";
    let parsed = extract_confidence(text).expect("must not panic and must parse confidence");
    assert!((parsed - 0.88).abs() < 0.001);
  }

  // ── Router config accessor ────────────────────────────────────────

  #[test]
  fn router_config_accessor() {
    let config = RoutingConfig {
      signature_threshold: 0.88,
      ..RoutingConfig::default()
    };
    let router = DiagnosticRouter::new(
      config,
      Box::new(MockMatcher {
        result: None,
        error: None,
      }),
      Box::new(MockLlm {
        result: None,
        error: None,
      }),
      None,
    );
    assert!((router.config().signature_threshold - 0.88).abs() < f32::EPSILON);
  }

  // ── RAG integration tests ────────────────────────────────────────

  use crate::routing::rag_provider::MockRagProvider;
  use justfixit_rag::{DocType, SearchResult as RagSearchResult};

  fn mock_rag_results() -> Vec<RagSearchResult> {
    vec![
      RagSearchResult {
        doc_type: DocType::Fix,
        doc_id: "fix-dns".into(),
        snippet: "Flush DNS Cache — clears resolver cache".into(),
        bm25_rank: -15.0,
        metadata: serde_json::json!({
          "id": "fix-dns",
          "fix_id": "fix-dns",
        }),
      },
      RagSearchResult {
        doc_type: DocType::Outcome,
        doc_id: "out-001".into(),
        snippet: "DNS not resolving — success".into(),
        bm25_rank: -10.0,
        metadata: serde_json::json!({
          "id": "out-001",
          "fix_id": "fix-dns",
        }),
      },
    ]
  }

  #[tokio::test]
  async fn rag_context_included_in_signature_match_decision() {
    let router = DiagnosticRouter::with_rag(
      RoutingConfig::default(),
      Box::new(MockMatcher {
        result: Some(MatchResult {
          signature_id: "SIG-RAG-001".to_string(),
          description: "DNS issue".to_string(),
          confidence: 0.90,
          fix_package_id: Some("FIX-DNS".to_string()),
          similarity: 0.92,
        }),
        error: None,
      }),
      Box::new(MockLlm {
        result: None,
        error: Some("should not be called".to_string()),
      }),
      None,
      Some(Box::new(MockRagProvider {
        results: mock_rag_results(),
      })),
    );

    let decision = router.route(&test_symptoms(), "macos").await.unwrap();
    assert_eq!(decision.strategy, RouteStrategy::SignatureMatch);
    assert!(decision.rag_context.is_some());
    assert!(
      decision
        .rag_context
        .as_ref()
        .unwrap()
        .contains("RAG CONTEXT")
    );
    assert!(decision.rag_confidence.is_some());
    assert!(decision.rag_confidence.unwrap() > 0.0);
  }

  /// RAG results that are present (so context is injected) but NOT a directly
  /// executable package match — only `Outcome`/`Research` docs. These enrich
  /// the LLM prompt but do not trigger the SRCH-02 index short-circuit.
  fn mock_rag_context_only_results() -> Vec<RagSearchResult> {
    vec![
      RagSearchResult {
        doc_type: DocType::Outcome,
        doc_id: "out-001".into(),
        snippet: "DNS not resolving — success".into(),
        bm25_rank: -15.0,
        metadata: serde_json::json!({"id": "out-001", "fix_id": "fix-dns"}),
      },
      RagSearchResult {
        doc_type: DocType::Research,
        doc_id: "res-001".into(),
        snippet: "macOS Sonoma mDNSResponder cache corruption".into(),
        bm25_rank: -8.0,
        metadata: serde_json::json!({"id": "res-001"}),
      },
    ]
  }

  #[tokio::test]
  async fn rag_context_included_in_llm_decision() {
    // Context-only RAG results (Outcome/Research) — must NOT short-circuit
    // (SRCH-02 only fires on executable Fix/Signature matches), so the router
    // falls through to the LLM with the RAG context injected.
    let router = DiagnosticRouter::with_rag(
      RoutingConfig::default(),
      Box::new(MockMatcher {
        result: None,
        error: None,
      }),
      Box::new(MockLlm {
        result: Some(LlmDiagnosis {
          description: "DNS cache corruption".to_string(),
          confidence: 0.85,
          model_name: "test-model".to_string(),
        }),
        error: None,
      }),
      None,
      Some(Box::new(MockRagProvider {
        results: mock_rag_context_only_results(),
      })),
    );

    let decision = router.route(&test_symptoms(), "macos").await.unwrap();
    assert_eq!(decision.strategy, RouteStrategy::LocalLlm);
    assert!(decision.rag_context.is_some());
    assert!(decision.rag_confidence.is_some());
  }

  #[tokio::test]
  async fn router_without_rag_has_none_fields() {
    let router = DiagnosticRouter::new(
      RoutingConfig::default(),
      Box::new(MockMatcher {
        result: Some(MatchResult {
          signature_id: "SIG-NORAG".to_string(),
          description: "Test".to_string(),
          confidence: 0.90,
          fix_package_id: None,
          similarity: 0.92,
        }),
        error: None,
      }),
      Box::new(MockLlm {
        result: None,
        error: None,
      }),
      None,
    );

    let decision = router.route(&test_symptoms(), "windows").await.unwrap();
    assert!(decision.rag_context.is_none());
    assert!(decision.rag_confidence.is_none());
  }

  #[tokio::test]
  async fn rag_failure_does_not_block_routing() {
    // RAG provider that would return results, but we use empty mock
    // to simulate "no results" scenario — routing still works
    let router = DiagnosticRouter::with_rag(
      RoutingConfig::default(),
      Box::new(MockMatcher {
        result: Some(MatchResult {
          signature_id: "SIG-RAGFAIL".to_string(),
          description: "Known issue".to_string(),
          confidence: 0.90,
          fix_package_id: Some("FIX-001".to_string()),
          similarity: 0.88,
        }),
        error: None,
      }),
      Box::new(MockLlm {
        result: None,
        error: None,
      }),
      None,
      Some(Box::new(MockRagProvider { results: vec![] })),
    );

    let decision = router.route(&test_symptoms(), "windows").await.unwrap();
    assert_eq!(decision.strategy, RouteStrategy::SignatureMatch);
    // Empty RAG results → no context injected
    assert!(decision.rag_context.is_none());
    assert!(decision.rag_confidence.is_none());
  }

  #[tokio::test]
  async fn rag_context_format_contains_fix_references() {
    let router = DiagnosticRouter::with_rag(
      RoutingConfig::default(),
      Box::new(MockMatcher {
        result: None,
        error: None,
      }),
      Box::new(MockLlm {
        result: Some(LlmDiagnosis {
          description: "DNS problem".to_string(),
          confidence: 0.80,
          model_name: "test".to_string(),
        }),
        error: None,
      }),
      None,
      Some(Box::new(MockRagProvider {
        results: mock_rag_results(),
      })),
    );

    let decision = router.route(&test_symptoms(), "macos").await.unwrap();
    let ctx = decision.rag_context.unwrap();
    assert!(ctx.contains("[Fix]"));
    assert!(ctx.contains("[Outcome]"));
    assert!(ctx.contains("fix-dns"));
    assert!(ctx.contains("--- END RAG CONTEXT ---"));
  }

  // ── SRCH-02: JFX index consulted BEFORE the LLM ──────────────────

  /// LLM mock that records whether it was invoked. A correctly-wired JFX index
  /// short-circuit must NOT call it.
  struct RecordingLlm {
    called: std::sync::Arc<std::sync::atomic::AtomicBool>,
  }

  impl LocalInference for RecordingLlm {
    fn diagnose<'a>(
      &'a self,
      _symptoms: &'a [String],
      _platform: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<LlmDiagnosis, String>> + Send + 'a>> {
      self.called.store(true, std::sync::atomic::Ordering::SeqCst);
      Box::pin(async {
        Ok(LlmDiagnosis {
          description: "LLM was invoked".to_string(),
          confidence: 0.99,
          model_name: "llm-should-not-run".to_string(),
        })
      })
    }
  }

  /// A confident JFX index signature match for the requested problem.
  fn jfx_index_signature_match() -> Vec<RagSearchResult> {
    vec![RagSearchResult {
      doc_type: DocType::Signature,
      doc_id: "sig:com.generic.dns-cache.flush:windows".into(),
      snippet: "Flush DNS Cache — resolves DNS lookup failures".into(),
      bm25_rank: -18.0, // |18|/20 = 0.9 confidence, above rag_match_threshold
      metadata: serde_json::json!({
        "id": "sig:com.generic.dns-cache.flush:windows",
        "error_code": "com.generic.dns-cache.flush",
        "fix_package_id": "com.generic.dns-cache.flush",
        "platform": "windows",
        "category": "network",
      }),
    }]
  }

  #[tokio::test]
  async fn jfx_index_match_returns_before_llm() {
    let called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let router = DiagnosticRouter::with_rag(
      RoutingConfig::default(),
      Box::new(MockMatcher {
        result: None,
        error: None,
      }),
      Box::new(RecordingLlm {
        called: called.clone(),
      }),
      None,
      Some(Box::new(MockRagProvider {
        results: jfx_index_signature_match(),
      })),
    );

    let decision = router.route(&test_symptoms(), "windows").await.unwrap();

    assert_eq!(
      decision.strategy,
      RouteStrategy::SignatureMatch,
      "should resolve from the JFX index"
    );
    assert_eq!(
      decision.fix_package_id,
      Some("com.generic.dns-cache.flush".to_string()),
      "should return the indexed fix package id"
    );
    assert_eq!(decision.source, "jfx-index");
    assert!(
      !called.load(std::sync::atomic::Ordering::SeqCst),
      "LLM must NOT be invoked when the JFX index has a confident match"
    );
  }

  #[tokio::test]
  async fn no_jfx_index_match_falls_through_to_llm() {
    let called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let router = DiagnosticRouter::with_rag(
      RoutingConfig::default(),
      Box::new(MockMatcher {
        result: None,
        error: None,
      }),
      Box::new(RecordingLlm {
        called: called.clone(),
      }),
      None,
      // Empty index → no match → must fall through to the LLM.
      Some(Box::new(MockRagProvider { results: vec![] })),
    );

    let decision = router.route(&test_symptoms(), "windows").await.unwrap();

    assert_eq!(decision.strategy, RouteStrategy::LocalLlm);
    assert!(
      called.load(std::sync::atomic::Ordering::SeqCst),
      "LLM must be invoked when the JFX index has no match"
    );
  }

  #[tokio::test]
  async fn low_confidence_jfx_match_does_not_short_circuit() {
    // A weak index match (low BM25 magnitude → low confidence) must fall
    // through to the LLM rather than short-circuiting.
    let called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let weak = vec![RagSearchResult {
      doc_type: DocType::Signature,
      doc_id: "sig-weak".into(),
      snippet: "weak".into(),
      bm25_rank: -2.0, // |2|/20 = 0.1 confidence, below 0.5 threshold
      metadata: serde_json::json!({"fix_package_id": "com.generic.weak"}),
    }];
    let router = DiagnosticRouter::with_rag(
      RoutingConfig::default(),
      Box::new(MockMatcher {
        result: None,
        error: None,
      }),
      Box::new(RecordingLlm {
        called: called.clone(),
      }),
      None,
      Some(Box::new(MockRagProvider { results: weak })),
    );

    let decision = router.route(&test_symptoms(), "windows").await.unwrap();
    assert_eq!(decision.strategy, RouteStrategy::LocalLlm);
    assert!(called.load(std::sync::atomic::Ordering::SeqCst));
  }

  /// SRCH-01 + SRCH-02 end-to-end: build a real `SqliteRagProvider` over the
  /// committed JFX package fixtures and confirm a matching problem resolves
  /// from the index WITHOUT touching the LLM.
  #[tokio::test]
  async fn real_jfx_index_resolves_dns_problem_before_llm() {
    use crate::routing::rag_provider::SqliteRagProvider;
    use justfixit_rag::{CorpusBuilder, index_jfx_packages};

    let packages_dir =
      std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../fixtures/packages");
    let corpus = CorpusBuilder::open_in_memory().expect("open corpus");
    let count = index_jfx_packages(&corpus, &packages_dir).expect("index");
    assert!(count >= 35, "fixtures should index >= 35 signatures");

    let called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let router = DiagnosticRouter::with_rag(
      RoutingConfig::default(),
      Box::new(MockMatcher {
        result: None,
        error: None,
      }),
      Box::new(RecordingLlm {
        called: called.clone(),
      }),
      None,
      Some(Box::new(SqliteRagProvider::new(corpus))),
    );

    let symptoms = vec![
      "DNS not resolving".to_string(),
      "websites fail to load flush dns cache".to_string(),
    ];
    let decision = router.route(&symptoms, "windows").await.unwrap();

    assert_eq!(decision.strategy, RouteStrategy::SignatureMatch);
    assert_eq!(decision.source, "jfx-index");
    assert!(
      decision
        .fix_package_id
        .as_deref()
        .is_some_and(|id| id.contains("dns")),
      "expected a DNS fix package, got {:?}",
      decision.fix_package_id
    );
    assert!(
      !called.load(std::sync::atomic::Ordering::SeqCst),
      "real JFX index match must not invoke the LLM"
    );
  }

  #[tokio::test]
  async fn stage3_cloud_escalation_sanitizes_symptoms_and_drops_local_only() {
    use std::sync::{Arc, Mutex};

    struct CapturingCloud(Arc<Mutex<Vec<String>>>);
    impl CloudDiagnostics for CapturingCloud {
      fn diagnose<'a>(
        &'a self,
        symptoms: &'a crate::privacy::egress_filter::TransmittableSymptoms,
        _platform: &'a str,
      ) -> Pin<Box<dyn Future<Output = Result<CloudDiagnosis, String>> + Send + 'a>> {
        let recorded = symptoms.as_slice().to_vec();
        let slot = Arc::clone(&self.0);
        Box::pin(async move {
          *slot.lock().unwrap() = recorded;
          Ok(CloudDiagnosis {
            description: "Cloud ok".into(),
            confidence: 0.9,
            fix_package_id: None,
            candidate_jfx_plan: None,
          })
        })
      }
    }

    let captured = Arc::new(Mutex::new(Vec::new()));
    let router = DiagnosticRouter::new(
      RoutingConfig::default(),
      Box::new(MockMatcher {
        result: None,
        error: None,
      }),
      Box::new(MockLlm {
        result: None,
        error: Some("local unavailable".into()),
      }),
      Some(Box::new(CapturingCloud(Arc::clone(&captured)))),
    );

    let symptoms = vec![
      "local_only: https://personal-site.example".to_string(),
      "browser.notification_origins=https://secret.top".to_string(),
      "chrome:notification_spam_origin (browser: Chrome, profile: Work Profile, origin https://evil.top)".to_string(),
    ];
    let decision = router.route(&symptoms, "macos").await.unwrap();
    assert_eq!(decision.strategy, RouteStrategy::CloudEscalation);

    let sent = captured.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    assert!(!sent[0].contains("personal-site.example"));
    assert!(!sent[0].contains("secret.top"));
    assert!(!sent[0].contains("Work Profile"));
    assert!(!sent[0].contains("evil.top"));
    assert!(sent[0].contains("profile: [redacted]"));
    assert!(sent[0].contains("[origin-redacted]"));

    // All-local_only symptoms must not call cloud at all.
    let captured_empty = Arc::new(Mutex::new(Vec::new()));
    let router_only_local = DiagnosticRouter::new(
      RoutingConfig::default(),
      Box::new(MockMatcher {
        result: None,
        error: None,
      }),
      Box::new(MockLlm {
        result: None,
        error: Some("local unavailable".into()),
      }),
      Some(Box::new(CapturingCloud(Arc::clone(&captured_empty)))),
    );
    let err = router_only_local
      .route(&["local_only: private".into()], "macos")
      .await
      .unwrap_err();
    match err {
      RoutingError::AllStagesFailed { cloud_error, .. } => {
        assert!(
          cloud_error
            .as_deref()
            .unwrap_or("")
            .contains("no transmittable symptoms"),
          "{cloud_error:?}"
        );
      }
      other => panic!("expected AllStagesFailed, got {other}"),
    }
    assert!(captured_empty.lock().unwrap().is_empty());
  }
}
