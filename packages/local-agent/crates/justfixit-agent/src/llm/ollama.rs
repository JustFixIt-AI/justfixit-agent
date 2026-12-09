//! Ollama HTTP provider.
//!
//! Implements `LlmProvider` by communicating with a local Ollama server
//! over its REST API (default: `http://127.0.0.1:11434`).
//!
//! This is the simplest provider to validate the trait design. It delegates
//! model management (download, quantization, GPU offloading) to Ollama.
//!
//! Future providers (embedded GGUF via `llama-cpp-2` or `mistral.rs`) will
//! give us tighter control over memory and lifecycle.

use super::{
  CompletionRequest, CompletionResponse, InferenceSource, LlmError, LlmProvider, MessageRole,
};
use crate::hardware;
use crate::security::http_bounds::{
  DEFAULT_MAX_ERROR_BODY_BYTES, DEFAULT_MAX_LLM_RESPONSE_BYTES, read_error_snippet_bounded,
  read_json_bounded,
};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

// ---------------------------------------------------------------------------
// Ollama API types
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct OllamaGenerateRequest {
  model: String,
  prompt: String,
  #[serde(skip_serializing_if = "Option::is_none")]
  system: Option<String>,
  stream: bool,
  options: OllamaOptions,
}

#[derive(Serialize)]
struct OllamaOptions {
  #[serde(skip_serializing_if = "Option::is_none")]
  num_predict: Option<u32>,
  temperature: f32,
}

#[derive(Deserialize)]
struct OllamaGenerateResponse {
  response: String,
  #[serde(default)]
  prompt_eval_count: Option<u32>,
  #[serde(default)]
  eval_count: Option<u32>,
  #[serde(default)]
  #[allow(dead_code)]
  total_duration: Option<u64>,
}

#[derive(Serialize)]
struct OllamaPullRequest {
  name: String,
  stream: bool,
}

#[derive(Deserialize)]
struct OllamaTagsResponse {
  #[serde(default)]
  models: Vec<OllamaModelInfo>,
}

#[derive(Deserialize)]
struct OllamaModelInfo {
  name: String,
  size: u64,
}

// OllamaDeleteRequest intentionally omitted — we use keep_alive=0
// to evict from memory without deleting from disk.

// ---------------------------------------------------------------------------
// OllamaProvider
// ---------------------------------------------------------------------------

/// HTTP-based LLM provider backed by a local Ollama server.
pub struct OllamaProvider {
  client: Client,
  base_url: String,
  loaded_model: Mutex<Option<String>>,
  loaded_memory_bytes: AtomicU64,
  is_loaded: AtomicBool,
  request_timeout: Duration,
  max_response_bytes: usize,
}

impl OllamaProvider {
  /// Create a new OllamaProvider using config from hardware_tiers.toml.
  pub fn from_config() -> Self {
    let cfg = hardware::config();
    Self::new(
      &cfg.ollama.base_url,
      Duration::from_secs(cfg.ollama.connect_timeout_secs),
      Duration::from_secs(cfg.ollama.request_timeout_secs),
    )
  }

  /// Create a new OllamaProvider with explicit settings.
  pub fn new(base_url: &str, connect_timeout: Duration, request_timeout: Duration) -> Self {
    let client = crate::security::tls::hardened_http_client_builder()
      .expect("hardened TLS config should not fail")
      .connect_timeout(connect_timeout)
      .timeout(request_timeout)
      .pool_max_idle_per_host(10)
      .pool_idle_timeout(Duration::from_secs(90))
      .build()
      .expect("HTTP client build should not fail");

    Self {
      client,
      base_url: base_url.trim_end_matches('/').to_string(),
      loaded_model: Mutex::new(None),
      loaded_memory_bytes: AtomicU64::new(0),
      is_loaded: AtomicBool::new(false),
      request_timeout,
      max_response_bytes: DEFAULT_MAX_LLM_RESPONSE_BYTES,
    }
  }

  /// Override the maximum HTTP response body ceiling (test helper).
  #[cfg(test)]
  pub(crate) fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
    self.max_response_bytes = max_bytes;
    self
  }

  /// List models currently available in Ollama.
  pub async fn list_models(&self) -> Result<Vec<(String, u64)>, LlmError> {
    let url = format!("{}/api/tags", self.base_url);
    let resp =
      self.client.get(&url).send().await.map_err(|e| {
        LlmError::Unavailable(format!("failed to list models: {}", e.without_url()))
      })?;

    if !resp.status().is_success() {
      let status = resp.status();
      let body = read_error_snippet_bounded(resp, DEFAULT_MAX_ERROR_BODY_BYTES).await;
      return Err(LlmError::Unavailable(format!(
        "failed to list models ({status}): {body}"
      )));
    }

    let tags: OllamaTagsResponse = read_json_bounded(resp, self.max_response_bytes)
      .await
      .map_err(|e| LlmError::Unavailable(format!("failed to parse tags: {e}")))?;

    Ok(tags.models.into_iter().map(|m| (m.name, m.size)).collect())
  }
}

impl LlmProvider for OllamaProvider {
  fn load(
    &self,
    model_tag: &str,
  ) -> Pin<Box<dyn Future<Output = Result<(), LlmError>> + Send + '_>> {
    let tag = model_tag.to_string();
    Box::pin(async move {
      info!(model = %tag, "loading model via Ollama");

      // Check if model is already available locally before pulling
      let already_local = match self.list_models().await {
        Ok(models) => {
          let base = tag.split(':').next().unwrap_or(&tag);
          models
            .iter()
            .any(|(name, _)| name == &tag || name.starts_with(base))
        }
        Err(_) => false,
      };

      if !already_local {
        // Pull the model (downloads if not present)
        let pull_req = OllamaPullRequest {
          name: tag.clone(),
          stream: false,
        };

        let url = format!("{}/api/pull", self.base_url);
        let resp = self
          .client
          .post(&url)
          .json(&pull_req)
          .timeout(Duration::from_secs(3600))
          .send()
          .await
          .map_err(|e| LlmError::LoadFailed(format!("pull request failed: {}", e)))?;

        if !resp.status().is_success() {
          let status = resp.status();
          let body = read_error_snippet_bounded(resp, DEFAULT_MAX_ERROR_BODY_BYTES).await;
          return Err(LlmError::LoadFailed(format!(
            "pull failed with {}: {}",
            status, body
          )));
        }
      } else {
        debug!(model = %tag, "model already available locally, skipping pull");
      }

      // Warm the model by sending a minimal generate request.
      // This forces Ollama to actually load it into memory.
      let warm_req = OllamaGenerateRequest {
        model: tag.clone(),
        prompt: "hi".to_string(),
        system: None,
        stream: false,
        options: OllamaOptions {
          num_predict: Some(1),
          temperature: 0.0,
        },
      };

      let gen_url = format!("{}/api/generate", self.base_url);
      let warm_resp = self
        .client
        .post(&gen_url)
        .json(&warm_req)
        .send()
        .await
        .map_err(|e| LlmError::LoadFailed(format!("warmup failed: {}", e)))?;

      if !warm_resp.status().is_success() {
        let body = read_error_snippet_bounded(warm_resp, DEFAULT_MAX_ERROR_BODY_BYTES).await;
        return Err(LlmError::LoadFailed(format!(
          "warmup generate failed: {}",
          body
        )));
      }

      // Query model size from tags
      let models = self.list_models().await.unwrap_or_default();
      let size = models
        .iter()
        .find(|(name, _)| {
          name == &tag || name.starts_with(&format!("{}:", tag.split(':').next().unwrap_or("")))
        })
        .map(|(_, s)| *s)
        .unwrap_or(0);

      // Update state
      {
        let mut loaded = self.loaded_model.lock().expect("lock poisoned");
        *loaded = Some(tag.clone());
      }
      self.loaded_memory_bytes.store(size, Ordering::Release);
      self.is_loaded.store(true, Ordering::Release);

      info!(model = %tag, size_mb = size / 1_048_576, "model loaded");
      Ok(())
    })
  }

  fn unload(&self) -> Pin<Box<dyn Future<Output = Result<(), LlmError>> + Send + '_>> {
    Box::pin(async move {
      let model_tag = {
        let loaded = self.loaded_model.lock().expect("lock poisoned");
        loaded.clone()
      };

      if let Some(tag) = model_tag {
        info!(model = %tag, "unloading model from Ollama");

        // Ollama unloads models via DELETE /api/delete, but that removes the
        // model from disk. Instead, we send a generate with keep_alive=0 to
        // evict from memory while keeping on disk.
        let unload_req = serde_json::json!({
            "model": tag,
            "keep_alive": 0
        });

        let url = format!("{}/api/generate", self.base_url);
        let resp = self.client.post(&url).json(&unload_req).send().await;

        match resp {
          Ok(r) if r.status().is_success() => {
            debug!(model = %tag, "model unloaded from memory");
          }
          Ok(r) => {
            warn!(
                model = %tag,
                status = %r.status(),
                "model unload returned non-success status"
            );
          }
          Err(e) => {
            // Non-fatal: model may already be unloaded
            warn!(model = %tag, error = %e, "model unload request failed");
          }
        }
      }

      // Clear state regardless (defensive)
      {
        let mut loaded = self.loaded_model.lock().expect("lock poisoned");
        *loaded = None;
      }
      self.loaded_memory_bytes.store(0, Ordering::Release);
      self.is_loaded.store(false, Ordering::Release);

      Ok(())
    })
  }

  fn complete(
    &self,
    request: &CompletionRequest,
  ) -> Pin<Box<dyn Future<Output = Result<CompletionResponse, LlmError>> + Send + '_>> {
    let model_tag = {
      let loaded = self.loaded_model.lock().expect("lock poisoned");
      loaded.clone()
    };
    let req = request.clone();

    Box::pin(async move {
      let tag = model_tag.ok_or_else(|| LlmError::NotLoaded("no model loaded".into()))?;

      // Build the prompt from messages
      let prompt = req
        .messages
        .iter()
        .map(|m| match m.role {
          MessageRole::User => format!("User: {}", m.content),
          MessageRole::Assistant => format!("Assistant: {}", m.content),
          MessageRole::System => format!("System: {}", m.content),
        })
        .collect::<Vec<_>>()
        .join("\n");

      let gen_req = OllamaGenerateRequest {
        model: tag.clone(),
        prompt,
        system: req.system.clone(),
        stream: false,
        options: OllamaOptions {
          num_predict: Some(req.max_tokens),
          temperature: req.temperature,
        },
      };

      let url = format!("{}/api/generate", self.base_url);
      let start = Instant::now();

      let resp = self
        .client
        .post(&url)
        .json(&gen_req)
        .timeout(self.request_timeout)
        .send()
        .await
        .map_err(|e| {
          if e.is_timeout() {
            LlmError::Timeout(self.request_timeout.as_secs())
          } else {
            LlmError::InferenceFailed(format!("request failed: {}", e))
          }
        })?;

      if !resp.status().is_success() {
        let body = read_error_snippet_bounded(resp, DEFAULT_MAX_ERROR_BODY_BYTES).await;
        return Err(LlmError::InferenceFailed(format!(
          "generate failed: {}",
          body
        )));
      }

      let gen_resp: OllamaGenerateResponse = read_json_bounded(resp, self.max_response_bytes)
        .await
        .map_err(|e| LlmError::InferenceFailed(format!("parse failed: {e}")))?;

      let duration_ms = start.elapsed().as_millis() as u64;

      Ok(CompletionResponse {
        content: gen_resp.response,
        prompt_tokens: gen_resp.prompt_eval_count.unwrap_or(0),
        completion_tokens: gen_resp.eval_count.unwrap_or(0),
        duration_ms,
        model_name: tag,
        source: InferenceSource::Local,
      })
    })
  }

  fn memory_bytes(&self) -> u64 {
    self.loaded_memory_bytes.load(Ordering::Acquire)
  }

  fn is_loaded(&self) -> bool {
    self.is_loaded.load(Ordering::Acquire)
  }

  fn loaded_model_name(&self) -> Option<String> {
    self.loaded_model.lock().expect("lock poisoned").clone()
  }

  fn is_available(&self) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
    Box::pin(async move {
      let url = format!("{}/api/tags", self.base_url);
      match self.client.get(&url).send().await {
        Ok(resp) => resp.status().is_success(),
        Err(_) => false,
      }
    })
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn provider_initial_state() {
    let provider = OllamaProvider::new(
      "http://127.0.0.1:11434",
      Duration::from_secs(5),
      Duration::from_secs(30),
    );
    assert!(!provider.is_loaded());
    assert_eq!(provider.memory_bytes(), 0);
    assert!(provider.loaded_model_name().is_none());
  }

  #[test]
  fn provider_from_config() {
    let provider = OllamaProvider::from_config();
    assert!(!provider.is_loaded());
    assert!(provider.base_url.starts_with("http"));
  }

  #[tokio::test]
  async fn is_available_returns_false_when_no_server() {
    // Use a port that's almost certainly not running Ollama
    let provider = OllamaProvider::new(
      "http://127.0.0.1:19999",
      Duration::from_millis(100),
      Duration::from_millis(100),
    );
    assert!(!provider.is_available().await);
  }

  #[tokio::test]
  async fn unload_when_nothing_loaded() {
    let provider = OllamaProvider::new(
      "http://127.0.0.1:19999",
      Duration::from_millis(100),
      Duration::from_millis(100),
    );
    // Unload with nothing loaded should succeed (no-op)
    let result = provider.unload().await;
    assert!(result.is_ok());
    assert!(!provider.is_loaded());
  }

  #[tokio::test]
  async fn complete_without_model_returns_not_loaded() {
    let provider = OllamaProvider::new(
      "http://127.0.0.1:19999",
      Duration::from_millis(100),
      Duration::from_millis(100),
    );
    let req = CompletionRequest {
      system: None,
      messages: vec![],
      max_tokens: 100,
      temperature: 0.0,
      phase: crate::llm::RepairPhase::Diagnose,
      tier: crate::hardware::HardwareTier::Standard,
      grammar: None,
      grammar_root: None,
    };
    let result = provider.complete(&req).await;
    assert!(result.is_err());
    match result.unwrap_err() {
      LlmError::NotLoaded(_) => {} // expected
      other => panic!("expected NotLoaded, got: {:?}", other),
    }
  }

  #[tokio::test]
  async fn list_models_rejects_oversized_chunked_response_and_accepts_at_limit() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let ok_body = r#"{"models":[{"name":"phi4:latest","size":1234}]}"#;
    let exact_limit = ok_body.len();

    // 1. At-limit response succeeds
    let listener_ok = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_ok = listener_ok.local_addr().unwrap();
    let ok_owned = ok_body.to_string();
    let srv_ok = tokio::spawn(async move {
      let (mut stream, _) = listener_ok.accept().await.unwrap();
      let mut req_buf = [0u8; 2048];
      let _ = stream.read(&mut req_buf).await;
      let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        ok_owned.len(),
        ok_owned
      );
      let _ = stream.write_all(resp.as_bytes()).await;
    });

    let provider_ok = OllamaProvider::new(
      &format!("http://{addr_ok}"),
      Duration::from_secs(2),
      Duration::from_secs(2),
    )
    .with_max_response_bytes(exact_limit);
    let models = provider_ok.list_models().await.unwrap();
    assert_eq!(models, vec![("phi4:latest".to_string(), 1234)]);
    srv_ok.await.unwrap();

    // 2. Oversized chunked response fails closed without buffering full stream
    let listener_big = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_big = listener_big.local_addr().unwrap();
    let srv_big = tokio::spawn(async move {
      let (mut stream, _) = listener_big.accept().await.unwrap();
      let mut req_buf = [0u8; 2048];
      let _ = stream.read(&mut req_buf).await;
      let headers = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
      if stream.write_all(headers.as_bytes()).await.is_err() {
        return;
      }
      let chunk = "{\"models\":[{\"name\":\"".to_string() + &"a".repeat(256) + "\",\"size\":1}]}";
      let frame = format!("{:x}\r\n{chunk}\r\n0\r\n\r\n", chunk.len());
      let _ = stream.write_all(frame.as_bytes()).await;
    });

    let provider_big = OllamaProvider::new(
      &format!("http://{addr_big}"),
      Duration::from_secs(2),
      Duration::from_secs(2),
    )
    .with_max_response_bytes(exact_limit);
    let err = provider_big.list_models().await.unwrap_err();
    assert!(
      err.to_string().contains("exceeded maximum allowed size"),
      "expected bounded size rejection, got: {err}"
    );
    let _ = srv_big.await;
  }
}
