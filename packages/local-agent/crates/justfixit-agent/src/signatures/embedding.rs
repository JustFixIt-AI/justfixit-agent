//! Embedding provider trait and fastembed implementation.
//!
//! Defines a provider-agnostic `EmbeddingProvider` trait for generating
//! vector embeddings from text. The default implementation uses
//! fastembed with the BGE-small-en-v1.5 model (384 dimensions, ~300 MB).

use super::SignatureError;
use std::path::PathBuf;
#[cfg(feature = "local-ml")]
use tracing::debug;
use tracing::instrument;

// ---------------------------------------------------------------------------
// Trait
// ---------------------------------------------------------------------------

/// Provider-agnostic trait for generating text embeddings.
///
/// Implementations must be `Send + Sync` so they can be shared across
/// async tasks. The embedding methods are synchronous because the
/// underlying ONNX inference is CPU-bound (not I/O-bound).
pub trait EmbeddingProvider: Send + Sync {
  /// Embed multiple texts in a single batch.
  ///
  /// Returns a vector of embeddings, one per input text. Each embedding
  /// is a `Vec<f32>` of length `self.dimensions()`.
  fn embed_texts(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>, SignatureError>;

  /// Embed a single text string. Convenience wrapper around `embed_texts`.
  fn embed_text(&self, text: &str) -> Result<Vec<f32>, SignatureError> {
    let results = self.embed_texts(&[text])?;
    results
      .into_iter()
      .next()
      .ok_or_else(|| SignatureError::EmbeddingGenerate("empty embedding result".into()))
  }

  /// The number of dimensions in each embedding vector.
  fn dimensions(&self) -> usize;

  /// Human-readable model name for logging and diagnostics.
  fn model_name(&self) -> &str;

  /// Estimated memory footprint of the loaded model in bytes.
  fn memory_bytes(&self) -> u64;
}

// ---------------------------------------------------------------------------
// FastEmbed implementation
// ---------------------------------------------------------------------------

/// BGE-small-en-v1.5 embedding provider backed by fastembed.
///
/// This model produces 384-dimensional embeddings and requires ~300 MB
/// of memory. It runs entirely on CPU via ONNX Runtime.
pub struct FastEmbedProvider {
  #[cfg(feature = "local-ml")]
  model: fastembed::TextEmbedding,
  cache_dir: PathBuf,
}

impl FastEmbedProvider {
  /// The number of dimensions produced by BGE-small-en-v1.5.
  pub const DIMENSIONS: usize = 384;

  /// Approximate memory usage in bytes (~300 MB).
  pub const MEMORY_BYTES: u64 = 300 * 1024 * 1024;

  /// Create a new `FastEmbedProvider`, downloading the model if needed.
  ///
  /// # Arguments
  ///
  /// * `cache_dir` - Directory where model files are cached on disk.
  ///
  /// # Errors
  ///
  /// Returns `SignatureError::EmbeddingLoad` if the model cannot be
  /// loaded (e.g., download failure, corrupt cache, OOM).
  #[instrument(skip_all, fields(cache_dir = %cache_dir.display()))]
  pub fn new(cache_dir: PathBuf) -> Result<Self, SignatureError> {
    #[cfg(not(feature = "local-ml"))]
    {
      let _ = cache_dir;
      Err(SignatureError::EmbeddingLoad(
        "fastembed requires the `local-ml` Cargo feature".into(),
      ))
    }

    #[cfg(feature = "local-ml")]
    {
      debug!(model = "BGE-small-en-v1.5", "loading embedding model");

      let options = fastembed::InitOptions::new(fastembed::EmbeddingModel::BGESmallENV15)
        .with_cache_dir(cache_dir.clone())
        .with_show_download_progress(true);

      let model = fastembed::TextEmbedding::try_new(options)
        .map_err(|e| SignatureError::EmbeddingLoad(e.to_string()))?;

      debug!("embedding model loaded successfully");

      Ok(Self { model, cache_dir })
    }
  }

  /// Returns the cache directory where model files are stored.
  pub fn cache_dir(&self) -> &PathBuf {
    &self.cache_dir
  }
}

impl EmbeddingProvider for FastEmbedProvider {
  #[instrument(skip_all, fields(count = texts.len()))]
  fn embed_texts(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>, SignatureError> {
    #[cfg(not(feature = "local-ml"))]
    {
      let _ = texts;
      Err(SignatureError::EmbeddingGenerate(
        "fastembed requires the `local-ml` Cargo feature".into(),
      ))
    }

    #[cfg(feature = "local-ml")]
    {
      if texts.is_empty() {
        return Ok(Vec::new());
      }
      debug!(count = texts.len(), "generating embeddings");

      // fastembed::TextEmbedding::embed takes Vec<S> where S: AsRef<str>
      let owned: Vec<&str> = texts.to_vec();
      let embeddings = self.model.embed(owned, None)?;

      debug!(
        count = embeddings.len(),
        dims = embeddings.first().map_or(0, |e| e.len()),
        "embeddings generated"
      );

      Ok(embeddings)
    }
  }

  fn dimensions(&self) -> usize {
    Self::DIMENSIONS
  }

  fn model_name(&self) -> &str {
    "BGE-small-en-v1.5"
  }

  fn memory_bytes(&self) -> u64 {
    Self::MEMORY_BYTES
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn dimensions_constant() {
    assert_eq!(FastEmbedProvider::DIMENSIONS, 384);
  }

  #[test]
  fn memory_bytes_constant() {
    // ~300 MB
    assert!(FastEmbedProvider::MEMORY_BYTES > 200 * 1024 * 1024);
    assert!(FastEmbedProvider::MEMORY_BYTES < 500 * 1024 * 1024);
  }
}
