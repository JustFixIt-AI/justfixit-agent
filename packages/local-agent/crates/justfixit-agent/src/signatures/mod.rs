//! Problem signature matching via local embeddings and vector search.
//!
//! This module implements the "45% fast path" — a local embedding-based
//! problem signature database that resolves common problems without
//! calling an LLM. Symptoms are embedded using BGE-small-en-v1.5 via
//! fastembed, then matched against a LanceDB vector store of known
//! problem signatures.
//!
//! # Architecture
//!
//! ```text
//! symptoms text → FastEmbedProvider → [f32; 384] → ProblemDb (LanceDB)
//!                                                      ↓
//!                                              ProblemMatch { signature, similarity }
//! ```
//!
//! The `SignatureMatcher` orchestrates the full pipeline: embed the
//! symptom text, search the database, and return the best match if it
//! exceeds the confidence threshold.

pub mod embedding;
pub mod matcher;
pub mod problem_db;
pub mod seed;

// Re-export key types at module level for convenience.
pub use embedding::{EmbeddingProvider, FastEmbedProvider};
pub use matcher::{MatcherConfig, SignatureMatcher};
pub use problem_db::{ProblemDb, ProblemMatch, ProblemSignature};
pub use seed::seed_default_signatures;

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

/// Errors that can occur during signature matching operations.
#[derive(Debug, thiserror::Error)]
pub enum SignatureError {
  /// Failed to load the embedding model.
  #[error("embedding load error: {0}")]
  EmbeddingLoad(String),
  /// Failed to generate embeddings from text.
  #[error("embedding generation error: {0}")]
  EmbeddingGenerate(String),
  /// Failed to open or connect to the vector database.
  #[error("database open error: {0}")]
  DatabaseOpen(String),
  /// Failed to execute a database query.
  #[error("database query error: {0}")]
  DatabaseQuery(String),
  /// Failed to insert records into the database.
  #[error("database insert error: {0}")]
  DatabaseInsert(String),
  /// Failed to serialize or deserialize data.
  #[error("serialization error: {0}")]
  Serialization(String),
}

#[cfg(feature = "local-ml")]
impl From<fastembed::Error> for SignatureError {
  fn from(err: fastembed::Error) -> Self {
    Self::EmbeddingGenerate(err.to_string())
  }
}

#[cfg(feature = "local-ml")]
impl From<lancedb::Error> for SignatureError {
  fn from(err: lancedb::Error) -> Self {
    // Classify lance errors into our categories based on context.
    // All lance errors come through as lancedb::Error; we map to the
    // most likely category. Callers that need finer control should use
    // the explicit variant constructors.
    Self::DatabaseQuery(err.to_string())
  }
}

impl From<serde_json::Error> for SignatureError {
  fn from(err: serde_json::Error) -> Self {
    Self::Serialization(err.to_string())
  }
}

#[cfg(feature = "local-ml")]
impl From<arrow_schema::ArrowError> for SignatureError {
  fn from(err: arrow_schema::ArrowError) -> Self {
    Self::DatabaseInsert(format!("arrow error: {}", err))
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn error_display_formatting() {
    let e = SignatureError::EmbeddingLoad("model not found".into());
    assert_eq!(e.to_string(), "embedding load error: model not found");

    let e = SignatureError::DatabaseQuery("connection refused".into());
    assert_eq!(e.to_string(), "database query error: connection refused");
  }

  #[test]
  fn error_is_send_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    // SignatureError contains only Strings, so it is Send + Sync.
    assert_send_sync::<SignatureError>();
  }
}
