use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use crate::error::{RagError, Result};
use crate::types::DocType;
use crate::vec;

/// SRCH-03: A synchronous text→vector embedder used to populate package
/// embeddings and to embed a query for the semantic stage of hybrid search.
///
/// Kept synchronous (and object-safe) so it can be invoked from inside the
/// `DiagnosticRouter`'s RAG stage while holding the corpus mutex. Production
/// wiring is optional — when no embedder is configured the router degrades to
/// FTS5-only search. Tests provide a deterministic in-memory implementation so
/// semantic search is hermetic (no Ollama / network).
pub trait Embedder: Send + Sync {
  /// Embed `text` into a fixed-dimension vector. The dimension MUST match
  /// the vector tables (768) so results can be stored and searched.
  fn embed(&self, text: &str) -> Result<Vec<f32>>;

  /// The dimensionality of vectors this embedder produces.
  fn dimensions(&self) -> usize {
    768
  }
}

#[derive(Debug, Serialize)]
struct OllamaEmbedRequest {
  model: String,
  prompt: String,
}

#[derive(Debug, Deserialize)]
struct OllamaEmbedResponse {
  embedding: Vec<f32>,
}

#[derive(Debug, Clone)]
pub struct OllamaEmbedder {
  client: reqwest::Client,
  base_url: String,
  model: String,
}

impl OllamaEmbedder {
  #[must_use]
  pub fn new(base_url: &str, model: &str) -> Self {
    let client = crate::tls::hardened_http_client_builder()
      .expect("hardened TLS config should not fail")
      .connect_timeout(std::time::Duration::from_secs(10))
      .timeout(std::time::Duration::from_secs(30))
      .build()
      .expect("OllamaEmbedder HTTP client build should not fail");
    Self {
      client,
      base_url: base_url.trim_end_matches('/').to_string(),
      model: model.to_string(),
    }
  }

  #[must_use]
  pub fn default_nomic() -> Self {
    Self::new("http://localhost:11434", "nomic-embed-text")
  }

  pub async fn embed(&self, text: &str) -> Result<Vec<f32>> {
    let request = OllamaEmbedRequest {
      model: self.model.clone(),
      prompt: text.to_string(),
    };

    let response = self
      .client
      .post(format!("{}/api/embeddings", self.base_url))
      .json(&request)
      .send()
      .await?;

    if !response.status().is_success() {
      let status = response.status();
      let body = response.text().await.unwrap_or_default();
      return Err(RagError::Embedding(format!(
        "Ollama API error {status}: {body}"
      )));
    }

    let body: OllamaEmbedResponse = response.json().await?;

    if body.embedding.is_empty() {
      return Err(RagError::Embedding(
        "Ollama returned empty embedding".to_string(),
      ));
    }

    Ok(body.embedding)
  }

  pub async fn embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
    let mut results = Vec::with_capacity(texts.len());
    for text in texts {
      results.push(self.embed(text).await?);
    }
    Ok(results)
  }

  #[must_use]
  pub const fn dimensions(&self) -> usize {
    768
  }
}

#[derive(Debug)]
pub struct PrecomputedEmbedder;

impl PrecomputedEmbedder {
  pub fn get_embedding(
    conn: &Connection,
    doc_type: DocType,
    doc_id: &str,
  ) -> Result<Option<Vec<f32>>> {
    vec::get_precomputed_embedding(conn, doc_type, doc_id)
  }

  pub fn has_embeddings(conn: &Connection) -> bool {
    let count: i64 = conn
      .query_row("SELECT COUNT(*) FROM embeddings_meta", [], |row| row.get(0))
      .unwrap_or(0);
    count > 0
  }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // test code: in-memory DB ops and test embedding math
#[allow(clippy::cast_precision_loss)] // intentional: test seed values fit safely in f32
mod tests {
  use super::*;

  #[test]
  fn ollama_embedder_default_config() {
    let embedder = OllamaEmbedder::default_nomic();
    assert_eq!(embedder.base_url, "http://localhost:11434");
    assert_eq!(embedder.model, "nomic-embed-text");
    assert_eq!(embedder.dimensions(), 768);
  }

  #[test]
  fn ollama_embedder_custom_config() {
    let embedder = OllamaEmbedder::new("http://custom:8080/", "mxbai-embed-large");
    assert_eq!(embedder.base_url, "http://custom:8080");
    assert_eq!(embedder.model, "mxbai-embed-large");
  }

  #[test]
  fn precomputed_embedder_returns_stored_embedding() {
    vec::init_vec_extension();
    let conn = Connection::open_in_memory().unwrap();
    vec::create_vec_tables(&conn).unwrap();

    let emb: Vec<f32> = (0..768).map(|i| (i as f32 * 0.01).sin()).collect();
    vec::insert_embedding(&conn, DocType::Fix, "fix-precomp", &emb).unwrap();

    let result = PrecomputedEmbedder::get_embedding(&conn, DocType::Fix, "fix-precomp")
      .unwrap()
      .expect("should find precomputed embedding");
    assert_eq!(result.len(), 768);
  }

  #[test]
  fn precomputed_embedder_returns_none_for_missing() {
    vec::init_vec_extension();
    let conn = Connection::open_in_memory().unwrap();
    vec::create_vec_tables(&conn).unwrap();

    let result = PrecomputedEmbedder::get_embedding(&conn, DocType::Fix, "nonexistent").unwrap();
    assert!(result.is_none());
  }

  #[test]
  fn has_embeddings_false_when_empty() {
    vec::init_vec_extension();
    let conn = Connection::open_in_memory().unwrap();
    vec::create_vec_tables(&conn).unwrap();

    assert!(!PrecomputedEmbedder::has_embeddings(&conn));
  }

  #[test]
  fn has_embeddings_true_after_insert() {
    vec::init_vec_extension();
    let conn = Connection::open_in_memory().unwrap();
    vec::create_vec_tables(&conn).unwrap();

    let emb: Vec<f32> = (0..768).map(|i| (i as f32 * 0.01).sin()).collect();
    vec::insert_embedding(&conn, DocType::Fix, "fix-has", &emb).unwrap();

    assert!(PrecomputedEmbedder::has_embeddings(&conn));
  }
}
