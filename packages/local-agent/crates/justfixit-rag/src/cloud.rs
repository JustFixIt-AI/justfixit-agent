use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

use crate::context::RagContext;
use crate::error::{RagError, Result};
use crate::fts::SearchResult;
use crate::types::DocType;

const MAX_CLOUD_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

fn is_safe_gcp_segment(s: &str) -> bool {
  !s.is_empty()
    && s.len() <= 128
    && s != "."
    && s != ".."
    && s
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    && !s.contains("..")
}

async fn read_response_bounded(mut resp: reqwest::Response, max_bytes: usize) -> Result<Vec<u8>> {
  if let Some(len) = resp.content_length()
    && len > max_bytes as u64
  {
    return Err(RagError::CloudApi(format!(
      "Cloud response too large ({len} bytes > {max_bytes})"
    )));
  }
  let mut buf = Vec::new();
  while let Some(chunk) = resp
    .chunk()
    .await
    .map_err(|e| RagError::CloudApi(e.without_url().to_string()))?
  {
    if buf.len().saturating_add(chunk.len()) > max_bytes {
      return Err(RagError::CloudApi(format!(
        "Cloud response exceeded {max_bytes} byte limit"
      )));
    }
    buf.extend_from_slice(&chunk);
  }
  Ok(buf)
}

#[derive(Clone, Serialize, Deserialize)]
pub struct CloudRagConfig {
  pub project_id: String,
  pub region: String,
  pub corpus_id: String,
  pub api_key: Option<String>,
  pub enabled: bool,
}

impl std::fmt::Debug for CloudRagConfig {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("CloudRagConfig")
      .field("project_id", &self.project_id)
      .field("region", &self.region)
      .field("corpus_id", &self.corpus_id)
      .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
      .field("enabled", &self.enabled)
      .finish()
  }
}

impl Default for CloudRagConfig {
  fn default() -> Self {
    Self {
      project_id: String::new(),
      region: "us-central1".into(),
      corpus_id: String::new(),
      api_key: None,
      enabled: false,
    }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudChunk {
  pub text: String,
  pub source: String,
  pub relevance_score: f32,
  pub metadata: serde_json::Value,
}

#[derive(Debug)]
pub struct CloudRagClient {
  config: CloudRagConfig,
  client: reqwest::Client,
}

impl CloudRagClient {
  pub fn new(config: CloudRagConfig) -> Self {
    let builder = crate::tls::hardened_http_client_builder()
      .expect("hardened TLS config should not fail")
      .connect_timeout(std::time::Duration::from_secs(10))
      .timeout(std::time::Duration::from_secs(30))
      .redirect(reqwest::redirect::Policy::none())
      .https_only(true);
    let client = builder
      .build()
      .expect("CloudRagClient HTTP client build should not fail");
    Self { config, client }
  }

  fn validate_vertex_coords(&self) -> Result<()> {
    if !is_safe_gcp_segment(&self.config.region)
      || !is_safe_gcp_segment(&self.config.project_id)
      || !is_safe_gcp_segment(&self.config.corpus_id)
    {
      return Err(RagError::CloudApi(
        "Invalid Vertex AI region, project_id, or corpus_id".into(),
      ));
    }
    Ok(())
  }

  #[must_use]
  pub const fn is_enabled(&self) -> bool {
    self.config.enabled
  }

  #[must_use]
  pub const fn config(&self) -> &CloudRagConfig {
    &self.config
  }

  /// Query Vertex AI RAG Engine for relevant documents.
  /// Per D-02: subscribers only. Returns top-k chunks with relevance scores.
  pub async fn search(&self, query: &str, limit: usize) -> Result<Vec<CloudChunk>> {
    if !self.config.enabled {
      return Err(RagError::CloudDisabled);
    }
    self.validate_vertex_coords()?;

    let url = format!(
      "https://{region}-aiplatform.googleapis.com/v1beta1/projects/{project}/locations/{region}/ragCorpora/{corpus}:search",
      region = self.config.region,
      project = self.config.project_id,
      corpus = self.config.corpus_id,
    );

    let body = serde_json::json!({
        "query": {
            "text": query,
            "similarityTopK": limit,
        }
    });

    debug!(
      limit,
      query_len = query.len(),
      "Querying Vertex AI RAG Engine"
    );

    let mut request = self.client.post(&url).json(&body);

    if let Some(ref key) = self.config.api_key {
      request = request.bearer_auth(key);
    }

    let response = request
      .send()
      .await
      .map_err(|e| RagError::CloudApi(e.without_url().to_string()))?;

    if !response.status().is_success() {
      let status = response.status();
      let raw = read_response_bounded(response, 4096)
        .await
        .unwrap_or_default();
      let body_text: String = String::from_utf8_lossy(&raw).chars().take(200).collect();
      warn!(status = %status, "Vertex AI RAG Engine error");
      return Err(RagError::CloudApi(format!(
        "Vertex AI returned {status}: {body_text}"
      )));
    }

    let raw = read_response_bounded(response, MAX_CLOUD_RESPONSE_BYTES).await?;
    let result: VertexSearchResponse =
      serde_json::from_slice(&raw).map_err(|e| RagError::CloudApi(e.to_string()))?;
    Ok(result.into_chunks())
  }

  /// Upload a document to the cloud corpus (for real-time updates per D-22).
  pub async fn upload_document(&self, doc: &serde_json::Value) -> Result<String> {
    if !self.config.enabled {
      return Err(RagError::CloudDisabled);
    }
    self.validate_vertex_coords()?;

    let url = format!(
      "https://{region}-aiplatform.googleapis.com/v1beta1/projects/{project}/locations/{region}/ragCorpora/{corpus}/ragFiles:upload",
      region = self.config.region,
      project = self.config.project_id,
      corpus = self.config.corpus_id,
    );

    let mut request = self.client.post(&url).json(doc);

    if let Some(ref key) = self.config.api_key {
      request = request.bearer_auth(key);
    }

    let response = request
      .send()
      .await
      .map_err(|e| RagError::CloudApi(e.without_url().to_string()))?;

    if !response.status().is_success() {
      let status = response.status();
      let raw = read_response_bounded(response, 4096)
        .await
        .unwrap_or_default();
      let body_text: String = String::from_utf8_lossy(&raw).chars().take(200).collect();
      return Err(RagError::CloudApi(format!(
        "Upload failed {status}: {body_text}"
      )));
    }

    let raw = read_response_bounded(response, MAX_CLOUD_RESPONSE_BYTES).await?;
    let result: serde_json::Value =
      serde_json::from_slice(&raw).map_err(|e| RagError::CloudApi(e.to_string()))?;
    let file_id = result
      .get("ragFile")
      .and_then(|rf| rf.get("name"))
      .and_then(serde_json::Value::as_str)
      .unwrap_or("unknown")
      .to_string();

    Ok(file_id)
  }

  /// Check if cloud is available and authenticated.
  pub async fn health_check(&self) -> Result<bool> {
    if !self.config.enabled {
      return Err(RagError::CloudDisabled);
    }
    self.validate_vertex_coords()?;

    let url = format!(
      "https://{region}-aiplatform.googleapis.com/v1beta1/projects/{project}/locations/{region}/ragCorpora/{corpus}",
      region = self.config.region,
      project = self.config.project_id,
      corpus = self.config.corpus_id,
    );

    let mut request = self.client.get(&url);

    if let Some(ref key) = self.config.api_key {
      request = request.bearer_auth(key);
    }

    let response = request
      .send()
      .await
      .map_err(|e| RagError::CloudApi(e.without_url().to_string()))?;
    Ok(response.status().is_success())
  }
}

/// Vertex AI RAG Engine search response (v1beta1 API).
#[derive(Debug, Deserialize)]
struct VertexSearchResponse {
  #[serde(default)]
  contexts: Option<VertexContexts>,
}

#[derive(Debug, Deserialize)]
struct VertexContexts {
  #[serde(default)]
  contexts: Vec<VertexContext>,
}

#[derive(Debug, Deserialize)]
struct VertexContext {
  #[serde(default, rename = "sourceUri")]
  source_uri: String,
  #[serde(default)]
  text: String,
  #[serde(default)]
  score: f32,
}

impl VertexSearchResponse {
  fn into_chunks(self) -> Vec<CloudChunk> {
    let Some(contexts) = self.contexts else {
      return Vec::new();
    };
    contexts
      .contexts
      .into_iter()
      .map(|ctx| CloudChunk {
        text: ctx.text,
        source: ctx.source_uri,
        relevance_score: ctx.score,
        metadata: serde_json::json!({}),
      })
      .collect()
  }
}

/// Implement `RagProvider` trait (from justfixit-agent) so `CloudRagClient`
/// can be used as a drop-in alternative to `SqliteRagProvider`.
///
/// Note: The trait is defined in `justfixit-agent`, not here. This module
/// provides the conversion method that the agent crate can call.
impl CloudRagClient {
  /// Convert cloud search results into a `RagContext` compatible with the local RAG system.
  pub async fn retrieve_as_rag_context(
    &self,
    symptoms: &[String],
    _platform: &str,
    limit: usize,
  ) -> std::result::Result<RagContext, String> {
    let query = symptoms.join(" ");
    let chunks = self
      .search(&query, limit)
      .await
      .map_err(|e| format!("Cloud RAG search failed: {e}"))?;

    let results: Vec<SearchResult> = chunks
      .iter()
      .enumerate()
      .map(|(i, chunk)| SearchResult {
        doc_type: DocType::Research,
        doc_id: format!("cloud-{i}"),
        snippet: chunk.text.chars().take(200).collect(),
        bm25_rank: -f64::from(chunk.relevance_score).mul_add(20.0, 0.0),
        metadata: chunk.metadata.clone(),
      })
      .collect();

    Ok(RagContext::from_results(results, symptoms.to_vec()))
  }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // test code: unwrap_err on guaranteed-error results
mod tests {
  use super::*;

  fn disabled_config() -> CloudRagConfig {
    CloudRagConfig {
      project_id: "test-project".into(),
      region: "us-central1".into(),
      corpus_id: "test-corpus".into(),
      api_key: Some("test-key".into()),
      enabled: false,
    }
  }

  fn enabled_config() -> CloudRagConfig {
    CloudRagConfig {
      project_id: "test-project".into(),
      region: "us-central1".into(),
      corpus_id: "test-corpus".into(),
      api_key: Some("test-key".into()),
      enabled: true,
    }
  }

  #[test]
  fn cloud_client_creation() {
    let client = CloudRagClient::new(disabled_config());
    assert!(!client.is_enabled());
    assert_eq!(client.config().project_id, "test-project");
  }

  #[test]
  fn cloud_config_default() {
    let config = CloudRagConfig::default();
    assert!(!config.enabled);
    assert_eq!(config.region, "us-central1");
    assert!(config.project_id.is_empty());
  }

  #[tokio::test]
  async fn cloud_search_disabled_returns_error() {
    let client = CloudRagClient::new(disabled_config());
    let result = client.search("test query", 5).await;
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(
      matches!(err, RagError::CloudDisabled),
      "Expected CloudDisabled, got: {err:?}"
    );
  }

  #[tokio::test]
  async fn cloud_upload_disabled_returns_error() {
    let client = CloudRagClient::new(disabled_config());
    let doc = serde_json::json!({"test": "doc"});
    let result = client.upload_document(&doc).await;
    assert!(matches!(result, Err(RagError::CloudDisabled)));
  }

  #[tokio::test]
  async fn cloud_health_check_disabled_returns_error() {
    let client = CloudRagClient::new(disabled_config());
    let result = client.health_check().await;
    assert!(matches!(result, Err(RagError::CloudDisabled)));
  }

  #[tokio::test]
  async fn cloud_retrieve_as_rag_context_disabled() {
    let client = CloudRagClient::new(disabled_config());
    let result = client
      .retrieve_as_rag_context(&["test".into()], "macos", 5)
      .await;
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("Cloud RAG search failed"));
  }

  #[test]
  fn vertex_response_parses_empty() {
    let response: VertexSearchResponse = serde_json::from_str("{}").expect("parse");
    assert!(response.into_chunks().is_empty());
  }

  #[test]
  fn vertex_response_parses_chunks() {
    let json = r#"{
            "contexts": {
                "contexts": [
                    {
                        "sourceUri": "gs://bucket/doc.txt",
                        "text": "Fix for DNS resolution failure on macOS",
                        "score": 0.95
                    },
                    {
                        "sourceUri": "gs://bucket/doc2.txt",
                        "text": "Clear browser cache to resolve loading issues",
                        "score": 0.82
                    }
                ]
            }
        }"#;
    let response: VertexSearchResponse = serde_json::from_str(json).expect("parse");
    let chunks = response.into_chunks();
    assert_eq!(chunks.len(), 2);
    assert_eq!(chunks[0].source, "gs://bucket/doc.txt");
    assert!((chunks[0].relevance_score - 0.95).abs() < f32::EPSILON);
    assert!(chunks[1].text.contains("browser cache"));
  }

  #[test]
  fn enabled_config_reports_enabled() {
    let client = CloudRagClient::new(enabled_config());
    assert!(client.is_enabled());
  }
}
