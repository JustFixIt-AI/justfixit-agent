use thiserror::Error;

#[derive(Error, Debug)]
pub enum RagError {
  #[error("database error: {0}")]
  Database(#[from] rusqlite::Error),

  #[error("schema error: {0}")]
  Schema(String),

  #[error("index error: {0}")]
  Index(String),

  #[error("query error: {0}")]
  Query(String),

  #[error("I/O error: {0}")]
  Io(#[from] std::io::Error),

  #[error("serialization error: {0}")]
  Serialization(#[from] serde_json::Error),

  #[error("embedding error: {0}")]
  Embedding(String),

  #[error("HTTP error: {0}")]
  Http(#[from] reqwest::Error),

  #[error("cloud RAG disabled (subscriber-only feature)")]
  CloudDisabled,

  #[error("cloud API error: {0}")]
  CloudApi(String),

  #[error("sync error: {0}")]
  Sync(String),
}

pub type Result<T> = std::result::Result<T, RagError>;
