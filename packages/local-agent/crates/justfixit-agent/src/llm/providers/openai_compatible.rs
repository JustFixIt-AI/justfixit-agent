//! OpenAI-compatible cloud LLM provider.
//!
//! Most cloud providers (DeepSeek, Groq, Cerebras, xAI, and Google via
//! AI Studio) expose an OpenAI-compatible `/v1/chat/completions` endpoint.
//! This module provides a single `OpenAiCompatibleProvider` that works for
//! all of them, configured by `CloudProviderConfig`.
//!
//! Anthropic uses a different API shape but we wrap it into the same
//! interface via a small adapter in `complete()`.

use crate::security::http_bounds::{
  DEFAULT_MAX_ERROR_BODY_BYTES, DEFAULT_MAX_LLM_RESPONSE_BYTES, read_error_snippet_bounded,
  read_json_bounded,
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

// ---------------------------------------------------------------------------
// Provider identity
// ---------------------------------------------------------------------------

/// Supported cloud providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
  Local,
  Cerebras,
  Groq,
  DeepSeek,
  Google,
  Xai,
  OpenRouter,
  Anthropic,
}

impl std::fmt::Display for ProviderKind {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Local => write!(f, "local"),
      Self::Cerebras => write!(f, "cerebras"),
      Self::Groq => write!(f, "groq"),
      Self::DeepSeek => write!(f, "deepseek"),
      Self::Google => write!(f, "google"),
      Self::Xai => write!(f, "xai"),
      Self::OpenRouter => write!(f, "openrouter"),
      Self::Anthropic => write!(f, "anthropic"),
    }
  }
}

// ---------------------------------------------------------------------------
// Task type for routing
// ---------------------------------------------------------------------------

/// Task categories that determine provider selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudTaskType {
  /// Quick classification: is this even a problem?
  Triage,
  /// Full diagnostic reasoning.
  Diagnosis,
  /// Generate a JFX fix package (structured output).
  JfxGeneration,
  /// Safety pipeline Layer 3 (LLM semantic analysis).
  SafetyL3,
  /// Complex multi-step diagnosis requiring highest quality.
  ComplexDiagnosis,
}

impl std::fmt::Display for CloudTaskType {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Triage => write!(f, "triage"),
      Self::Diagnosis => write!(f, "diagnosis"),
      Self::JfxGeneration => write!(f, "jfx_generation"),
      Self::SafetyL3 => write!(f, "safety_l3"),
      Self::ComplexDiagnosis => write!(f, "complex_diagnosis"),
    }
  }
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

/// Configuration for a single cloud provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudProviderConfig {
  pub kind: ProviderKind,
  pub base_url: String,
  pub model: String,
  pub api_key_env: String,
  /// Cost per million input tokens (USD).
  pub input_cost_per_mtok: f64,
  /// Cost per million output tokens (USD).
  pub output_cost_per_mtok: f64,
  /// Request timeout in seconds.
  #[serde(default = "default_timeout")]
  pub timeout_secs: u64,
  /// Task types this provider is suitable for.
  pub supported_tasks: Vec<CloudTaskType>,
  /// Priority (lower = tried first). Providers are sorted by priority.
  #[serde(default)]
  pub priority: u32,
}

fn default_timeout() -> u64 {
  30
}

// ---------------------------------------------------------------------------
// Cost tracking
// ---------------------------------------------------------------------------

/// A record of a single provider invocation for cost tracking.
#[derive(Debug, Clone, Serialize)]
pub struct CostRecord {
  pub provider: ProviderKind,
  pub model: String,
  pub input_tokens: u32,
  pub output_tokens: u32,
  pub estimated_cost_usd: f64,
  pub latency_ms: u64,
  pub task: CloudTaskType,
  pub success: bool,
}

// ---------------------------------------------------------------------------
// Provider
// ---------------------------------------------------------------------------

/// An OpenAI-compatible cloud LLM provider.
///
/// Handles the HTTP call to `/v1/chat/completions` (or Anthropic's
/// `/v1/messages`). Tracks cumulative cost.
pub struct OpenAiCompatibleProvider {
  config: CloudProviderConfig,
  client: reqwest::Client,
  api_key: Option<SecretString>,
  total_cost_micro_usd: AtomicU64,
  total_requests: AtomicU64,
  max_response_bytes: usize,
}

impl OpenAiCompatibleProvider {
  /// Create a new provider. Reads the API key from the environment
  /// variable specified in `config.api_key_env`. If the key is not
  /// set, the provider reports itself as unavailable.
  pub fn new(config: CloudProviderConfig) -> Self {
    let api_key = std::env::var(&config.api_key_env)
      .ok()
      .filter(|k| !k.is_empty())
      .map(SecretString::from);

    let client = crate::security::tls::hardened_http_client_builder()
      .expect("hardened TLS config should not fail")
      .timeout(Duration::from_secs(config.timeout_secs))
      .build()
      .expect("HTTP client build should not fail");

    if api_key.is_some() {
      debug!(provider = %config.kind, model = %config.model, "cloud provider initialized");
    } else {
      debug!(
          provider = %config.kind,
          env = %config.api_key_env,
          "cloud provider skipped (no API key)"
      );
    }

    Self {
      config,
      client,
      api_key,
      total_cost_micro_usd: AtomicU64::new(0),
      total_requests: AtomicU64::new(0),
      max_response_bytes: DEFAULT_MAX_LLM_RESPONSE_BYTES,
    }
  }

  /// Create a provider with an explicit API key (bypasses env lookup).
  /// Useful for testing and programmatic construction.
  pub fn new_with_key(config: CloudProviderConfig, key: Option<String>) -> Self {
    let api_key = key.filter(|k| !k.is_empty()).map(SecretString::from);

    let client = crate::security::tls::hardened_http_client_builder()
      .expect("hardened TLS config should not fail")
      .timeout(Duration::from_secs(config.timeout_secs))
      .build()
      .expect("HTTP client build should not fail");

    Self {
      config,
      client,
      api_key,
      total_cost_micro_usd: AtomicU64::new(0),
      total_requests: AtomicU64::new(0),
      max_response_bytes: DEFAULT_MAX_LLM_RESPONSE_BYTES,
    }
  }

  /// Override the maximum HTTP response body ceiling (test helper).
  #[cfg(test)]
  pub(crate) fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
    self.max_response_bytes = max_bytes;
    self
  }

  /// Whether this provider has an API key configured.
  pub fn is_available(&self) -> bool {
    self.api_key.is_some()
  }

  /// Provider kind.
  pub fn kind(&self) -> ProviderKind {
    self.config.kind
  }

  /// Model identifier.
  pub fn model(&self) -> &str {
    &self.config.model
  }

  /// Which tasks this provider supports.
  pub fn supported_tasks(&self) -> &[CloudTaskType] {
    &self.config.supported_tasks
  }

  /// Priority (lower = tried first).
  pub fn priority(&self) -> u32 {
    self.config.priority
  }

  /// Total estimated cost in USD across all requests.
  pub fn total_cost_usd(&self) -> f64 {
    self.total_cost_micro_usd.load(Ordering::Relaxed) as f64 / 1_000_000.0
  }

  /// Total number of requests made.
  pub fn total_requests(&self) -> u64 {
    self.total_requests.load(Ordering::Relaxed)
  }

  /// Send a chat completion request and return the response text.
  pub async fn complete(
    &self,
    system_prompt: &str,
    user_message: &str,
    task: CloudTaskType,
  ) -> Result<CompletionResult, String> {
    let api_key = self
      .api_key
      .as_ref()
      .ok_or_else(|| format!("{}: no API key configured", self.config.kind))?;

    let start = Instant::now();

    let result = if self.config.kind == ProviderKind::Anthropic {
      self
        .complete_anthropic(api_key, system_prompt, user_message)
        .await
    } else {
      self
        .complete_openai(api_key, system_prompt, user_message)
        .await
    };

    let latency_ms = start.elapsed().as_millis() as u64;

    match result {
      Ok(mut r) => {
        r.latency_ms = latency_ms;
        r.cost = self.estimate_cost(r.input_tokens, r.output_tokens);

        let cost_micro = (r.cost * 1_000_000.0) as u64;
        self
          .total_cost_micro_usd
          .fetch_add(cost_micro, Ordering::Relaxed);
        self.total_requests.fetch_add(1, Ordering::Relaxed);

        info!(
            provider = %self.config.kind,
            model = %self.config.model,
            task = %task,
            input_tokens = r.input_tokens,
            output_tokens = r.output_tokens,
            cost_usd = r.cost,
            latency_ms,
            "cloud completion"
        );

        Ok(r)
      }
      Err(e) => {
        warn!(
            provider = %self.config.kind,
            model = %self.config.model,
            task = %task,
            latency_ms,
            error = %e,
            "cloud completion failed"
        );
        Err(e)
      }
    }
  }

  /// OpenAI-compatible /v1/chat/completions call.
  async fn complete_openai(
    &self,
    api_key: &SecretString,
    system_prompt: &str,
    user_message: &str,
  ) -> Result<CompletionResult, String> {
    let url = format!("{}/v1/chat/completions", self.config.base_url);
    let body = serde_json::json!({
        "model": self.config.model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_message}
        ],
        "max_tokens": 2048,
        "temperature": 0.1
    });

    let resp = self
      .client
      .post(&url)
      .header("Content-Type", "application/json")
      .bearer_auth(api_key.expose_secret())
      .json(&body)
      .send()
      .await
      .map_err(|e| format!("{} request failed: {e}", self.config.kind))?;

    if !resp.status().is_success() {
      let status = resp.status();
      let text = read_error_snippet_bounded(resp, DEFAULT_MAX_ERROR_BODY_BYTES).await;
      return Err(format!(
        "{} API returned {status}: {text}",
        self.config.kind
      ));
    }

    let json: serde_json::Value = read_json_bounded(resp, self.max_response_bytes)
      .await
      .map_err(|e| format!("{} response parse error: {e}", self.config.kind))?;

    let content = json["choices"][0]["message"]["content"]
      .as_str()
      .unwrap_or("")
      .to_string();

    let input_tokens = json["usage"]["prompt_tokens"].as_u64().unwrap_or(0) as u32;
    let output_tokens = json["usage"]["completion_tokens"].as_u64().unwrap_or(0) as u32;

    Ok(CompletionResult {
      content,
      input_tokens,
      output_tokens,
      model: json["model"]
        .as_str()
        .unwrap_or(&self.config.model)
        .to_string(),
      latency_ms: 0,
      cost: 0.0,
    })
  }

  /// Anthropic /v1/messages call.
  async fn complete_anthropic(
    &self,
    api_key: &SecretString,
    system_prompt: &str,
    user_message: &str,
  ) -> Result<CompletionResult, String> {
    let url = format!("{}/v1/messages", self.config.base_url);
    let body = serde_json::json!({
        "model": self.config.model,
        "max_tokens": 2048,
        "system": system_prompt,
        "messages": [
            {"role": "user", "content": user_message}
        ]
    });

    let resp = self
      .client
      .post(&url)
      .header("Content-Type", "application/json")
      .header("x-api-key", api_key.expose_secret())
      .header("anthropic-version", "2023-06-01")
      .json(&body)
      .send()
      .await
      .map_err(|e| format!("anthropic request failed: {e}"))?;

    if !resp.status().is_success() {
      let status = resp.status();
      let text = read_error_snippet_bounded(resp, DEFAULT_MAX_ERROR_BODY_BYTES).await;
      return Err(format!("anthropic API returned {status}: {text}"));
    }

    let json: serde_json::Value = read_json_bounded(resp, self.max_response_bytes)
      .await
      .map_err(|e| format!("anthropic response parse error: {e}"))?;

    let content = json["content"][0]["text"]
      .as_str()
      .unwrap_or("")
      .to_string();

    let input_tokens = json["usage"]["input_tokens"].as_u64().unwrap_or(0) as u32;
    let output_tokens = json["usage"]["output_tokens"].as_u64().unwrap_or(0) as u32;

    Ok(CompletionResult {
      content,
      input_tokens,
      output_tokens,
      model: json["model"]
        .as_str()
        .unwrap_or(&self.config.model)
        .to_string(),
      latency_ms: 0,
      cost: 0.0,
    })
  }

  fn estimate_cost(&self, input_tokens: u32, output_tokens: u32) -> f64 {
    let input_cost = (input_tokens as f64 / 1_000_000.0) * self.config.input_cost_per_mtok;
    let output_cost = (output_tokens as f64 / 1_000_000.0) * self.config.output_cost_per_mtok;
    ((input_cost + output_cost) * 1_000_000.0).round() / 1_000_000.0
  }
}

/// Result from a cloud completion.
#[derive(Debug, Clone)]
pub struct CompletionResult {
  pub content: String,
  pub input_tokens: u32,
  pub output_tokens: u32,
  pub model: String,
  pub latency_ms: u64,
  pub cost: f64,
}

// ---------------------------------------------------------------------------
// Default provider configs (the 7-provider priority chain)
// ---------------------------------------------------------------------------

/// Build the default set of cloud provider configs.
/// Priority order: cheapest capable first.
///
/// 1. Cerebras   — free tier, blazing fast
/// 2. Groq       — free tier (6K req/day), Llama 4 Scout
/// 3. DeepSeek   — $0.28/MTok input, great JSON
/// 4. Google     — free tier, Gemini Flash
/// 5. xAI        — $0.20/MTok input, 2M context
/// 6. OpenRouter — meta-provider, 200+ models, last fallback before Claude
/// 7. Anthropic  — $3/MTok, safety-critical only
pub fn default_cloud_configs() -> Vec<CloudProviderConfig> {
  vec![
    CloudProviderConfig {
      kind: ProviderKind::Cerebras,
      base_url: "https://api.cerebras.ai".to_string(),
      model: "qwen-3-32b".to_string(),
      api_key_env: "CEREBRAS_API_KEY".to_string(),
      input_cost_per_mtok: 0.0,
      output_cost_per_mtok: 0.0,
      timeout_secs: 30,
      supported_tasks: vec![CloudTaskType::Triage, CloudTaskType::Diagnosis],
      priority: 10,
    },
    CloudProviderConfig {
      kind: ProviderKind::Groq,
      base_url: "https://api.groq.com/openai".to_string(),
      model: "meta-llama/llama-4-scout-17b-16e-instruct".to_string(),
      api_key_env: "GROQ_API_KEY".to_string(),
      input_cost_per_mtok: 0.11,
      output_cost_per_mtok: 0.34,
      timeout_secs: 30,
      supported_tasks: vec![
        CloudTaskType::Triage,
        CloudTaskType::Diagnosis,
        CloudTaskType::SafetyL3,
      ],
      priority: 20,
    },
    CloudProviderConfig {
      kind: ProviderKind::DeepSeek,
      base_url: "https://api.deepseek.com".to_string(),
      model: "deepseek-chat".to_string(),
      api_key_env: "DEEPSEEK_API_KEY".to_string(),
      input_cost_per_mtok: 0.28,
      output_cost_per_mtok: 1.10,
      timeout_secs: 60,
      supported_tasks: vec![
        CloudTaskType::Diagnosis,
        CloudTaskType::JfxGeneration,
        CloudTaskType::SafetyL3,
      ],
      priority: 30,
    },
    CloudProviderConfig {
      kind: ProviderKind::Google,
      base_url: "https://generativelanguage.googleapis.com/v1beta/openai".to_string(),
      model: "gemini-2.0-flash".to_string(),
      api_key_env: "GOOGLE_AI_KEY".to_string(),
      input_cost_per_mtok: 0.0,
      output_cost_per_mtok: 0.0,
      timeout_secs: 30,
      supported_tasks: vec![
        CloudTaskType::Triage,
        CloudTaskType::Diagnosis,
        CloudTaskType::JfxGeneration,
      ],
      priority: 40,
    },
    CloudProviderConfig {
      kind: ProviderKind::Xai,
      base_url: "https://api.x.ai".to_string(),
      model: "grok-3-mini-fast".to_string(),
      api_key_env: "XAI_API_KEY".to_string(),
      input_cost_per_mtok: 0.20,
      output_cost_per_mtok: 1.00,
      timeout_secs: 60,
      supported_tasks: vec![
        CloudTaskType::Diagnosis,
        CloudTaskType::JfxGeneration,
        CloudTaskType::ComplexDiagnosis,
      ],
      priority: 50,
    },
    CloudProviderConfig {
      kind: ProviderKind::OpenRouter,
      base_url: "https://openrouter.ai/api".to_string(),
      model: "deepseek/deepseek-chat".to_string(),
      api_key_env: "OPENROUTER_API_KEY".to_string(),
      input_cost_per_mtok: 0.28,
      output_cost_per_mtok: 1.10,
      timeout_secs: 60,
      supported_tasks: vec![
        CloudTaskType::Triage,
        CloudTaskType::Diagnosis,
        CloudTaskType::JfxGeneration,
        CloudTaskType::SafetyL3,
        CloudTaskType::ComplexDiagnosis,
      ],
      priority: 90,
    },
    CloudProviderConfig {
      kind: ProviderKind::Anthropic,
      base_url: "https://api.anthropic.com".to_string(),
      model: "claude-sonnet-4-6".to_string(),
      api_key_env: "ANTHROPIC_API_KEY".to_string(),
      input_cost_per_mtok: 3.00,
      output_cost_per_mtok: 15.00,
      timeout_secs: 60,
      supported_tasks: vec![CloudTaskType::SafetyL3, CloudTaskType::ComplexDiagnosis],
      priority: 100,
    },
  ]
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn provider_kind_display() {
    assert_eq!(ProviderKind::DeepSeek.to_string(), "deepseek");
    assert_eq!(ProviderKind::Groq.to_string(), "groq");
    assert_eq!(ProviderKind::Cerebras.to_string(), "cerebras");
    assert_eq!(ProviderKind::Google.to_string(), "google");
    assert_eq!(ProviderKind::Xai.to_string(), "xai");
    assert_eq!(ProviderKind::OpenRouter.to_string(), "openrouter");
    assert_eq!(ProviderKind::Anthropic.to_string(), "anthropic");
    assert_eq!(ProviderKind::Local.to_string(), "local");
  }

  #[test]
  fn cloud_task_type_display() {
    assert_eq!(CloudTaskType::Triage.to_string(), "triage");
    assert_eq!(CloudTaskType::Diagnosis.to_string(), "diagnosis");
    assert_eq!(CloudTaskType::JfxGeneration.to_string(), "jfx_generation");
    assert_eq!(CloudTaskType::SafetyL3.to_string(), "safety_l3");
    assert_eq!(
      CloudTaskType::ComplexDiagnosis.to_string(),
      "complex_diagnosis"
    );
  }

  #[test]
  fn default_configs_has_all_providers() {
    let configs = default_cloud_configs();
    assert_eq!(configs.len(), 7);

    let kinds: Vec<ProviderKind> = configs.iter().map(|c| c.kind).collect();
    assert!(kinds.contains(&ProviderKind::Cerebras));
    assert!(kinds.contains(&ProviderKind::Groq));
    assert!(kinds.contains(&ProviderKind::DeepSeek));
    assert!(kinds.contains(&ProviderKind::Google));
    assert!(kinds.contains(&ProviderKind::Xai));
    assert!(kinds.contains(&ProviderKind::OpenRouter));
    assert!(kinds.contains(&ProviderKind::Anthropic));
  }

  #[test]
  fn default_configs_sorted_by_priority() {
    let configs = default_cloud_configs();
    for window in configs.windows(2) {
      assert!(
        window[0].priority <= window[1].priority,
        "{} (priority {}) should come before {} (priority {})",
        window[0].kind,
        window[0].priority,
        window[1].kind,
        window[1].priority,
      );
    }
  }

  #[test]
  fn anthropic_is_most_expensive() {
    let configs = default_cloud_configs();
    let anthropic = configs
      .iter()
      .find(|c| c.kind == ProviderKind::Anthropic)
      .unwrap();
    for c in &configs {
      if c.kind != ProviderKind::Anthropic {
        assert!(
          c.input_cost_per_mtok <= anthropic.input_cost_per_mtok,
          "{} should be cheaper than Anthropic",
          c.kind,
        );
      }
    }
  }

  #[test]
  fn cerebras_is_free() {
    let configs = default_cloud_configs();
    let cerebras = configs
      .iter()
      .find(|c| c.kind == ProviderKind::Cerebras)
      .unwrap();
    assert_eq!(cerebras.input_cost_per_mtok, 0.0);
    assert_eq!(cerebras.output_cost_per_mtok, 0.0);
  }

  #[test]
  fn provider_without_key_is_unavailable() {
    let config = CloudProviderConfig {
      kind: ProviderKind::DeepSeek,
      base_url: "https://api.deepseek.com".to_string(),
      model: "deepseek-chat".to_string(),
      api_key_env: "NONEXISTENT_KEY_FOR_TEST_12345".to_string(),
      input_cost_per_mtok: 0.28,
      output_cost_per_mtok: 1.10,
      timeout_secs: 30,
      supported_tasks: vec![CloudTaskType::Diagnosis],
      priority: 30,
    };
    let provider = OpenAiCompatibleProvider::new(config);
    assert!(!provider.is_available());
  }

  #[test]
  fn cost_estimation() {
    let config = CloudProviderConfig {
      kind: ProviderKind::DeepSeek,
      base_url: "https://api.deepseek.com".to_string(),
      model: "deepseek-chat".to_string(),
      api_key_env: "NONEXISTENT_KEY_FOR_TEST_12345".to_string(),
      input_cost_per_mtok: 1.0,
      output_cost_per_mtok: 2.0,
      timeout_secs: 30,
      supported_tasks: vec![CloudTaskType::Diagnosis],
      priority: 30,
    };
    let provider = OpenAiCompatibleProvider::new(config);

    // 1000 input tokens at $1/MTok = $0.001
    // 500 output tokens at $2/MTok = $0.001
    let cost = provider.estimate_cost(1000, 500);
    assert!((cost - 0.002).abs() < 0.0001, "cost was {cost}");
  }

  #[test]
  fn new_provider_has_zero_cost() {
    let config = CloudProviderConfig {
      kind: ProviderKind::Groq,
      base_url: "https://api.groq.com/openai".to_string(),
      model: "llama-4-scout".to_string(),
      api_key_env: "NONEXISTENT_KEY_FOR_TEST_12345".to_string(),
      input_cost_per_mtok: 0.0,
      output_cost_per_mtok: 0.0,
      timeout_secs: 30,
      supported_tasks: vec![CloudTaskType::Triage],
      priority: 20,
    };
    let provider = OpenAiCompatibleProvider::new(config);
    assert_eq!(provider.total_cost_usd(), 0.0);
    assert_eq!(provider.total_requests(), 0);
  }

  #[test]
  fn safety_l3_only_on_select_providers() {
    let configs = default_cloud_configs();
    let safety_providers: Vec<ProviderKind> = configs
      .iter()
      .filter(|c| c.supported_tasks.contains(&CloudTaskType::SafetyL3))
      .map(|c| c.kind)
      .collect();

    assert!(safety_providers.contains(&ProviderKind::Groq));
    assert!(safety_providers.contains(&ProviderKind::DeepSeek));
    assert!(safety_providers.contains(&ProviderKind::OpenRouter));
    assert!(safety_providers.contains(&ProviderKind::Anthropic));
    // Cerebras and Google should NOT be in safety-critical path
    assert!(!safety_providers.contains(&ProviderKind::Cerebras));
  }

  #[test]
  fn complex_diagnosis_only_high_quality() {
    let configs = default_cloud_configs();
    let complex_providers: Vec<ProviderKind> = configs
      .iter()
      .filter(|c| c.supported_tasks.contains(&CloudTaskType::ComplexDiagnosis))
      .map(|c| c.kind)
      .collect();

    assert!(complex_providers.contains(&ProviderKind::Anthropic));
    assert!(complex_providers.contains(&ProviderKind::Xai));
    assert!(complex_providers.contains(&ProviderKind::OpenRouter));
    // Free tiers should NOT be used for complex diagnosis
    assert!(!complex_providers.contains(&ProviderKind::Cerebras));
  }

  #[test]
  fn provider_config_serialization_roundtrip() {
    let config = CloudProviderConfig {
      kind: ProviderKind::DeepSeek,
      base_url: "https://api.deepseek.com".to_string(),
      model: "deepseek-chat".to_string(),
      api_key_env: "DEEPSEEK_API_KEY".to_string(),
      input_cost_per_mtok: 0.28,
      output_cost_per_mtok: 1.10,
      timeout_secs: 60,
      supported_tasks: vec![CloudTaskType::Diagnosis, CloudTaskType::JfxGeneration],
      priority: 30,
    };
    let json = serde_json::to_string(&config).unwrap();
    let parsed: CloudProviderConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.kind, ProviderKind::DeepSeek);
    assert_eq!(parsed.model, "deepseek-chat");
    assert_eq!(parsed.priority, 30);
    assert_eq!(parsed.supported_tasks.len(), 2);
  }

  #[tokio::test]
  async fn openai_and_anthropic_paths_enforce_bounded_http_response_reads() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let ok_openai = r#"{"model":"test-model","choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":5,"completion_tokens":2}}"#;
    let exact_limit = ok_openai.len();

    // 1. Exact at-limit OpenAI response succeeds
    let listener1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr1 = listener1.local_addr().unwrap();
    let ok_owned = ok_openai.to_string();
    let srv1 = tokio::spawn(async move {
      let (mut stream, _) = listener1.accept().await.unwrap();
      let mut buf = [0u8; 4096];
      let _ = stream.read(&mut buf).await;
      let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        ok_owned.len(),
        ok_owned
      );
      let _ = stream.write_all(resp.as_bytes()).await;
    });

    let cfg1 = CloudProviderConfig {
      kind: ProviderKind::DeepSeek,
      base_url: format!("http://{addr1}"),
      model: "test-model".into(),
      api_key_env: "UNUSED".into(),
      input_cost_per_mtok: 0.0,
      output_cost_per_mtok: 0.0,
      timeout_secs: 5,
      supported_tasks: vec![CloudTaskType::Diagnosis],
      priority: 1,
    };
    let p1 = OpenAiCompatibleProvider::new_with_key(cfg1, Some("test-token".into()))
      .with_max_response_bytes(exact_limit);
    let res = p1
      .complete("sys", "user", CloudTaskType::Diagnosis)
      .await
      .unwrap();
    assert_eq!(res.content, "ok");
    srv1.await.unwrap();

    // 2. Oversized chunked Anthropic response rejected fail-closed without buffering
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let srv2 = tokio::spawn(async move {
      let (mut stream, _) = listener2.accept().await.unwrap();
      let mut buf = [0u8; 4096];
      let _ = stream.read(&mut buf).await;
      let headers = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
      if stream.write_all(headers.as_bytes()).await.is_err() {
        return;
      }
      let big_body = format!(
        r#"{{"model":"claude","content":[{{"text":"{}"}}],"usage":{{"input_tokens":1,"output_tokens":1}}}}"#,
        "x".repeat(512)
      );
      let frame = format!("{:x}\r\n{big_body}\r\n0\r\n\r\n", big_body.len());
      let _ = stream.write_all(frame.as_bytes()).await;
    });

    let cfg2 = CloudProviderConfig {
      kind: ProviderKind::Anthropic,
      base_url: format!("http://{addr2}"),
      model: "claude".into(),
      api_key_env: "UNUSED".into(),
      input_cost_per_mtok: 0.0,
      output_cost_per_mtok: 0.0,
      timeout_secs: 5,
      supported_tasks: vec![CloudTaskType::Diagnosis],
      priority: 1,
    };
    let p2 = OpenAiCompatibleProvider::new_with_key(cfg2, Some("test-token".into()))
      .with_max_response_bytes(128);
    let err = p2
      .complete("sys", "user", CloudTaskType::Diagnosis)
      .await
      .unwrap_err();
    assert!(
      err.contains("exceeded maximum allowed size"),
      "expected bounded size rejection, got: {err}"
    );
    let _ = srv2.await;
  }
}
