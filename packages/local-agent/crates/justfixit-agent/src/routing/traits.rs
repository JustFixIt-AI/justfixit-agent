//! Trait abstractions for diagnostic routing testability.

use std::future::Future;
use std::pin::Pin;

/// Result from a symptom match.
#[derive(Debug, Clone)]
pub struct MatchResult {
  pub signature_id: String,
  pub description: String,
  pub confidence: f32,
  pub fix_package_id: Option<String>,
  pub similarity: f32,
}

/// Abstraction over signature matching for testability.
pub trait SymptomMatcher: Send + Sync {
  fn find_match<'a>(
    &'a self,
    symptoms: &'a [String],
    platform: &'a str,
  ) -> Pin<Box<dyn Future<Output = Result<Option<MatchResult>, String>> + Send + 'a>>;
}

/// Result from local LLM diagnosis.
#[derive(Debug, Clone)]
pub struct LlmDiagnosis {
  pub description: String,
  pub confidence: f32,
  pub model_name: String,
}

/// Abstraction over local LLM inference for testability.
pub trait LocalInference: Send + Sync {
  fn diagnose<'a>(
    &'a self,
    symptoms: &'a [String],
    platform: &'a str,
  ) -> Pin<Box<dyn Future<Output = Result<LlmDiagnosis, String>> + Send + 'a>>;
}

/// Result from cloud diagnosis.
#[derive(Debug, Clone)]
pub struct CloudDiagnosis {
  pub description: String,
  pub confidence: f32,
  pub fix_package_id: Option<String>,
}

/// Abstraction over cloud API for testability.
pub trait CloudDiagnostics: Send + Sync {
  fn diagnose<'a>(
    &'a self,
    symptoms: &'a [String],
    platform: &'a str,
  ) -> Pin<Box<dyn Future<Output = Result<CloudDiagnosis, String>> + Send + 'a>>;
}
