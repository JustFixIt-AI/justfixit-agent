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
//! Integration tests for offline LLM diagnosis.
//!
//! Proves that the local agent can diagnose "printer not printing" without
//! internet access, using only the local LLM infrastructure.
//!
//! Two test levels:
//!   Level 1 (mock-based): Always runs. Uses MockLlmProvider wired through
//!           DiagnosticRouter with cloud disabled.
//!   Level 2 (real model): Gated by `JUSTFIXIT_LOCAL_MODEL_PATH` env var.
//!           Uses real GgufProvider with actual model inference.

use std::future::Future;
use std::pin::Pin;

use justfixit_agent::routing::{
  CloudDiagnosis, CloudDiagnostics, DiagnosticRouter, LlmDiagnosis, LocalInference, MatchResult,
  RouteStrategy, RoutingConfig, SymptomMatcher,
};
use justfixit_agent::signatures::seed_default_signatures;

// ---------------------------------------------------------------------------
// Mock implementations
// ---------------------------------------------------------------------------

/// Mock symptom matcher that searches seed signatures by keyword overlap.
struct SeedSignatureMatcher {
  signatures: Vec<justfixit_agent::signatures::ProblemSignature>,
}

impl SeedSignatureMatcher {
  fn new() -> Self {
    Self {
      signatures: seed_default_signatures(),
    }
  }
}

impl SymptomMatcher for SeedSignatureMatcher {
  fn find_match<'a>(
    &'a self,
    symptoms: &'a [String],
    platform: &'a str,
  ) -> Pin<Box<dyn Future<Output = Result<Option<MatchResult>, String>> + Send + 'a>> {
    Box::pin(async move {
      let symptom_text = symptoms.join(" ").to_lowercase();
      let mut best: Option<(f32, &justfixit_agent::signatures::ProblemSignature)> = None;

      for sig in &self.signatures {
        if sig.platform != "all" && sig.platform != platform {
          continue;
        }
        let mut matches = 0u32;
        for kw in &sig.symptoms {
          let kw_lower = kw.to_lowercase();
          let kw_words: Vec<&str> = kw_lower.split_whitespace().collect();
          let matching_words = kw_words
            .iter()
            .filter(|w| symptom_text.contains(*w))
            .count();
          if matching_words > kw_words.len() / 2 {
            matches += 1;
          }
        }
        let similarity = matches as f32 / sig.symptoms.len() as f32;
        if let Some((best_sim, _)) = &best {
          if similarity > *best_sim {
            best = Some((similarity, sig));
          }
        } else if similarity > 0.0 {
          best = Some((similarity, sig));
        }
      }

      Ok(best.map(|(similarity, sig)| MatchResult {
        signature_id: sig.id.clone(),
        description: sig.description.clone(),
        confidence: sig.confidence * similarity,
        fix_package_id: Some(sig.fix_package_id.clone()),
        similarity,
      }))
    })
  }
}

/// Mock LLM that returns realistic diagnostic JSON for printer problems.
struct MockLlmProvider {
  model_name: String,
}

impl MockLlmProvider {
  fn new(model_name: &str) -> Self {
    Self {
      model_name: model_name.to_string(),
    }
  }

  fn diagnose_printer() -> LlmDiagnosis {
    LlmDiagnosis {
      description: "Print spooler service is stuck or stopped. The print queue has \
                          accumulated jobs that cannot be processed. Recommended fix: restart \
                          the print spooler service and clear the print queue."
        .to_string(),
      confidence: 0.88,
      model_name: "mock-qwen3.5-small-4b".to_string(),
    }
  }

  fn diagnose_generic(symptoms: &[String]) -> LlmDiagnosis {
    let joined = symptoms.join(", ");
    LlmDiagnosis {
      description: format!(
        "Diagnostic analysis of reported symptoms: {joined}. \
                 Further investigation recommended."
      ),
      confidence: 0.55,
      model_name: "mock-qwen3.5-small-4b".to_string(),
    }
  }
}

impl LocalInference for MockLlmProvider {
  fn diagnose<'a>(
    &'a self,
    symptoms: &'a [String],
    _platform: &'a str,
  ) -> Pin<Box<dyn Future<Output = Result<LlmDiagnosis, String>> + Send + 'a>> {
    Box::pin(async move {
      if symptoms.is_empty() {
        return Err("no symptoms provided".to_string());
      }

      let text = symptoms.join(" ").to_lowercase();
      let mut diag = if text.contains("printer") || text.contains("print") {
        Self::diagnose_printer()
      } else {
        Self::diagnose_generic(symptoms)
      };
      diag.model_name.clone_from(&self.model_name);
      Ok(diag)
    })
  }
}

/// Cloud provider that always fails (simulates offline).
struct OfflineCloudProvider;

impl CloudDiagnostics for OfflineCloudProvider {
  fn diagnose<'a>(
    &'a self,
    _symptoms: &'a justfixit_agent::privacy::egress_filter::TransmittableSymptoms,
    _platform: &'a str,
  ) -> Pin<Box<dyn Future<Output = Result<CloudDiagnosis, String>> + Send + 'a>> {
    Box::pin(async { Err("network unreachable: offline mode".to_string()) })
  }
}

/// Matcher that always returns no match.
struct EmptyMatcher;

impl SymptomMatcher for EmptyMatcher {
  fn find_match<'a>(
    &'a self,
    _symptoms: &'a [String],
    _platform: &'a str,
  ) -> Pin<Box<dyn Future<Output = Result<Option<MatchResult>, String>> + Send + 'a>> {
    Box::pin(async { Ok(None) })
  }
}

/// LLM that always errors (for testing fallback).
struct BrokenLlm;

impl LocalInference for BrokenLlm {
  fn diagnose<'a>(
    &'a self,
    _symptoms: &'a [String],
    _platform: &'a str,
  ) -> Pin<Box<dyn Future<Output = Result<LlmDiagnosis, String>> + Send + 'a>> {
    Box::pin(async { Err("model OOM: not enough memory".to_string()) })
  }
}

// ---------------------------------------------------------------------------
// Helper: build an offline router
// ---------------------------------------------------------------------------

fn offline_router() -> DiagnosticRouter {
  DiagnosticRouter::new(
    RoutingConfig {
      cloud_enabled: false,
      ..RoutingConfig::default()
    },
    Box::new(SeedSignatureMatcher::new()),
    Box::new(MockLlmProvider::new("mock-qwen3.5-small-4b")),
    None, // no cloud provider at all
  )
}

fn printer_symptoms() -> Vec<String> {
  vec![
    "printer not printing".to_string(),
    "print job queued but nothing happens".to_string(),
  ]
}

// ===========================================================================
// Level 1: Mock-based integration tests (always run)
// ===========================================================================

#[tokio::test]
async fn offline_diagnosis_returns_valid_result() {
  let router = offline_router();
  let decision = router
    .route(&printer_symptoms(), "windows")
    .await
    .expect("offline diagnosis should succeed");

  assert!(!decision.diagnosis.is_empty());
  assert!(decision.confidence > 0.0);
  assert!(decision.confidence <= 1.0);
  assert!(decision.latency_ms < 5_000);
}

#[tokio::test]
async fn offline_diagnosis_uses_local_strategy() {
  let router = offline_router();
  let decision = router
    .route(&printer_symptoms(), "windows")
    .await
    .expect("should succeed");

  assert!(
    decision.strategy == RouteStrategy::SignatureMatch
      || decision.strategy == RouteStrategy::LocalLlm,
    "strategy should be local, got: {:?}",
    decision.strategy
  );
  assert_ne!(
    decision.strategy,
    RouteStrategy::CloudEscalation,
    "must NOT use cloud in offline mode"
  );
}

#[tokio::test]
async fn signature_matching_finds_printer_signatures() {
  let matcher = SeedSignatureMatcher::new();
  let result = matcher
    .find_match(&printer_symptoms(), "windows")
    .await
    .expect("matcher should not error");

  let m = result.expect("should find a printer signature match");
  assert!(
    m.signature_id.contains("printer"),
    "should match printer signature, got: {}",
    m.signature_id
  );
  assert!(m.confidence > 0.0);
  assert!(m.similarity > 0.0);
  assert!(m.fix_package_id.is_some());
}

#[tokio::test]
async fn router_falls_back_when_cloud_unavailable() {
  let router = DiagnosticRouter::new(
    RoutingConfig {
      cloud_enabled: true,
      ..RoutingConfig::default()
    },
    Box::new(EmptyMatcher),
    Box::new(MockLlmProvider::new("mock-local")),
    Some(Box::new(OfflineCloudProvider)),
  );

  let decision = router
    .route(&printer_symptoms(), "windows")
    .await
    .expect("should fall back to local LLM");

  assert_eq!(decision.strategy, RouteStrategy::LocalLlm);
  assert!(decision.diagnosis.contains("spooler"));
}

#[tokio::test]
async fn mock_provider_receives_correct_symptoms() {
  let router = DiagnosticRouter::new(
    RoutingConfig {
      cloud_enabled: false,
      ..RoutingConfig::default()
    },
    Box::new(EmptyMatcher),
    Box::new(MockLlmProvider::new("mock-local")),
    None,
  );

  let decision = router
    .route(&printer_symptoms(), "windows")
    .await
    .expect("should succeed via LLM");

  assert_eq!(decision.strategy, RouteStrategy::LocalLlm);
  assert!(
    decision.diagnosis.contains("spooler") || decision.diagnosis.contains("print"),
    "diagnosis should mention printer: {}",
    decision.diagnosis
  );
}

#[tokio::test]
async fn result_contains_fix_recommendations() {
  let router = offline_router();
  let decision = router
    .route(&printer_symptoms(), "windows")
    .await
    .expect("should succeed");

  // Either signature match returns a fix_package_id, or the LLM diagnosis
  // contains fix language
  let has_fix_id = decision.fix_package_id.is_some();
  let has_fix_text = decision.diagnosis.to_lowercase().contains("fix")
    || decision.diagnosis.to_lowercase().contains("restart")
    || decision.diagnosis.to_lowercase().contains("repair")
    || decision.diagnosis.to_lowercase().contains("clear");
  assert!(
    has_fix_id || has_fix_text,
    "result should contain fix recommendation: {:?}",
    decision
  );
}

#[tokio::test]
async fn router_respects_local_first_strategy() {
  // High signature threshold forces fall-through to LLM
  let router = DiagnosticRouter::new(
    RoutingConfig {
      signature_threshold: 0.99, // nearly impossible to match
      llm_confidence_threshold: 0.50,
      cloud_enabled: false,
      ..RoutingConfig::default()
    },
    Box::new(SeedSignatureMatcher::new()),
    Box::new(MockLlmProvider::new("mock-local")),
    None,
  );

  let decision = router
    .route(&printer_symptoms(), "windows")
    .await
    .expect("should succeed via local LLM");

  assert_eq!(
    decision.strategy,
    RouteStrategy::LocalLlm,
    "should use local LLM when signature threshold is very high"
  );
}

#[tokio::test]
async fn multiple_symptom_inputs_produce_different_diagnoses() {
  let router = DiagnosticRouter::new(
    RoutingConfig {
      cloud_enabled: false,
      signature_threshold: 0.99, // force LLM path
      llm_confidence_threshold: 0.10,
      ..RoutingConfig::default()
    },
    Box::new(EmptyMatcher),
    Box::new(MockLlmProvider::new("mock-local")),
    None,
  );

  let printer_decision = router
    .route(&printer_symptoms(), "windows")
    .await
    .expect("printer diagnosis should succeed");

  let wifi_symptoms = vec![
    "wifi not connecting".to_string(),
    "no internet access".to_string(),
  ];
  let wifi_decision = router
    .route(&wifi_symptoms, "windows")
    .await
    .expect("wifi diagnosis should succeed");

  assert_ne!(
    printer_decision.diagnosis, wifi_decision.diagnosis,
    "different symptoms should produce different diagnoses"
  );
}

#[tokio::test]
async fn empty_symptoms_handled_gracefully() {
  let router = DiagnosticRouter::new(
    RoutingConfig {
      cloud_enabled: false,
      ..RoutingConfig::default()
    },
    Box::new(EmptyMatcher),
    Box::new(MockLlmProvider::new("mock-local")),
    None,
  );

  let result = router.route(&[], "windows").await;
  // Empty symptoms should either return an error or a low-confidence result.
  // The mock LLM returns an error for empty symptoms.
  assert!(
    result.is_err(),
    "empty symptoms should result in all-stages-failed"
  );
}

#[tokio::test]
async fn router_timeout_when_all_local_fail() {
  // Both matcher and LLM fail, cloud disabled -> AllStagesFailed
  let router = DiagnosticRouter::new(
    RoutingConfig {
      cloud_enabled: false,
      ..RoutingConfig::default()
    },
    Box::new(EmptyMatcher),
    Box::new(BrokenLlm),
    None,
  );

  let err = router
    .route(&printer_symptoms(), "windows")
    .await
    .expect_err("should fail when all local stages fail");

  let err_msg = err.to_string();
  assert!(
    err_msg.contains("all routing stages failed"),
    "error should indicate all stages failed: {err_msg}"
  );
}

#[tokio::test]
async fn full_pipeline_symptoms_to_jfx_recommendation() {
  let router = offline_router();
  let symptoms = vec![
    "printer not printing".to_string(),
    "print spooler stuck".to_string(),
    "print queue not clearing".to_string(),
  ];

  let decision = router
    .route(&symptoms, "windows")
    .await
    .expect("full pipeline should succeed");

  // Verify the pipeline produced a complete result
  assert!(
    !decision.diagnosis.is_empty(),
    "diagnosis should not be empty"
  );
  assert!(decision.confidence > 0.5, "confidence should be reasonable");
  assert!(decision.latency_ms < 5_000, "should be fast (no network)");
  assert!(
    !decision.source.is_empty(),
    "source should identify the provider"
  );

  // If signature match hit, we should have a JFX package ID
  if decision.strategy == RouteStrategy::SignatureMatch {
    assert!(
      decision.fix_package_id.is_some(),
      "signature match should include fix_package_id"
    );
    let pkg_id = decision.fix_package_id.as_ref().unwrap();
    assert!(
      pkg_id.starts_with("jfx-fix-"),
      "fix package ID should follow naming convention: {pkg_id}"
    );
  }
}

#[tokio::test]
async fn signature_match_returns_correct_fix_package() {
  let matcher = SeedSignatureMatcher::new();
  let result = matcher
    .find_match(&printer_symptoms(), "windows")
    .await
    .expect("matcher should not error")
    .expect("should find a match");

  assert_eq!(
    result.fix_package_id,
    Some("jfx-fix-printer-spooler-v1".to_string()),
    "printer symptoms should map to printer spooler fix package"
  );
}

#[tokio::test]
async fn signature_matcher_filters_by_platform() {
  let matcher = SeedSignatureMatcher::new();

  // Windows-specific signatures should work on "windows"
  let windows_result = matcher
    .find_match(
      &[
        "windows update stuck".to_string(),
        "update failed".to_string(),
      ],
      "windows",
    )
    .await
    .expect("should not error");
  assert!(
    windows_result.is_some(),
    "windows update signature should match on windows platform"
  );

  // Platform "all" signatures should match on any platform
  let macos_result = matcher
    .find_match(
      &["wifi not connecting".to_string(), "no internet".to_string()],
      "macos",
    )
    .await
    .expect("should not error");
  assert!(
    macos_result.is_some(),
    "platform=all signatures should match on macos"
  );
}

#[tokio::test]
async fn cloud_is_never_called_when_disabled() {
  // Cloud provider that would panic if called
  struct PanicCloud;
  impl CloudDiagnostics for PanicCloud {
    fn diagnose<'a>(
      &'a self,
      _symptoms: &'a justfixit_agent::privacy::egress_filter::TransmittableSymptoms,
      _platform: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<CloudDiagnosis, String>> + Send + 'a>> {
      Box::pin(async { panic!("cloud should never be called in offline mode") })
    }
  }

  let router = DiagnosticRouter::new(
    RoutingConfig {
      cloud_enabled: false,
      ..RoutingConfig::default()
    },
    Box::new(SeedSignatureMatcher::new()),
    Box::new(MockLlmProvider::new("mock-local")),
    Some(Box::new(PanicCloud)),
  );

  // This should succeed without touching cloud
  let decision = router
    .route(&printer_symptoms(), "windows")
    .await
    .expect("should succeed without cloud");

  assert_ne!(decision.strategy, RouteStrategy::CloudEscalation);
}

#[tokio::test]
async fn diagnosis_source_identifies_local_provider() {
  let router = DiagnosticRouter::new(
    RoutingConfig {
      cloud_enabled: false,
      signature_threshold: 0.99,
      llm_confidence_threshold: 0.10,
      ..RoutingConfig::default()
    },
    Box::new(EmptyMatcher),
    Box::new(MockLlmProvider::new("qwen3.5-small-4b-q4")),
    None,
  );

  let decision = router
    .route(&printer_symptoms(), "windows")
    .await
    .expect("should succeed");

  assert!(
    decision.source.contains("local:"),
    "source should start with 'local:': {}",
    decision.source
  );
  assert!(
    decision.source.contains("qwen3.5-small-4b-q4"),
    "source should contain model name: {}",
    decision.source
  );
}

// ===========================================================================
// Level 2: Real model tests (gated by env var)
// ===========================================================================

#[tokio::test]
#[ignore] // Run with: cargo test -- --ignored
async fn real_model_diagnoses_printer_problem() {
  let model_path = match std::env::var("JUSTFIXIT_LOCAL_MODEL_PATH") {
    Ok(p) => p,
    Err(_) => {
      eprintln!(
        "JUSTFIXIT_LOCAL_MODEL_PATH not set — skipping real model test. \
                 Set it to a GGUF model file to enable."
      );
      return;
    }
  };

  use justfixit_agent::hardware::HardwareTier;
  use justfixit_agent::llm::gguf::GgufProvider;
  use justfixit_agent::llm::{CompletionRequest, LlmProvider, Message, MessageRole, RepairPhase};
  use std::path::PathBuf;

  let model_dir = std::path::Path::new(&model_path)
    .parent()
    .unwrap_or(std::path::Path::new("."));
  let model_filename = std::path::Path::new(&model_path)
    .file_name()
    .unwrap()
    .to_str()
    .unwrap();

  let provider = GgufProvider::new(PathBuf::from(model_dir), 4096, -1);
  provider
    .load(model_filename)
    .await
    .expect("should load real GGUF model");

  assert!(provider.is_loaded());
  assert!(provider.memory_bytes() > 0);

  let request = CompletionRequest {
    system: Some(
      "You are a computer repair diagnostic agent. Analyze the symptoms and \
             provide a diagnosis in JSON format with fields: diagnosis, confidence (0-1), \
             recommended_fix."
        .to_string(),
    ),
    messages: vec![Message {
      role: MessageRole::User,
      content: "My printer is not printing. Print jobs are queued but nothing \
                      comes out. The printer shows as online."
        .to_string(),
    }],
    max_tokens: 512,
    temperature: 0.1,
    phase: RepairPhase::Diagnose,
    tier: HardwareTier::Standard,
    grammar: None,
    grammar_root: None,
  };

  let response = provider
    .complete(&request)
    .await
    .expect("inference should succeed");

  assert!(!response.content.is_empty(), "response should not be empty");
  assert!(response.prompt_tokens > 0);
  assert!(response.completion_tokens > 0);
  assert!(response.duration_ms > 0);
  assert_eq!(
    response.source,
    justfixit_agent::llm::InferenceSource::Local
  );

  let content_lower = response.content.to_lowercase();
  assert!(
    content_lower.contains("print")
      || content_lower.contains("spooler")
      || content_lower.contains("queue"),
    "response should mention printer-related concepts: {}",
    response.content
  );

  provider.unload().await.expect("should unload cleanly");
  assert!(!provider.is_loaded());
}
