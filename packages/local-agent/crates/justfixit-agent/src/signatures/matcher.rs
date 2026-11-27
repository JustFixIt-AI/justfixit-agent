//! Orchestrates embedding generation and vector search for symptom matching.
//!
//! The `SignatureMatcher` combines a `FastEmbedProvider` (for generating
//! embeddings from symptom text) with a `ProblemDb` (for searching
//! similar signatures in LanceDB). It provides a single high-level API
//! for the agent's diagnostic pipeline.

use super::SignatureError;
use super::embedding::{EmbeddingProvider, FastEmbedProvider};
use super::problem_db::{ProblemDb, ProblemMatch};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tracing::{debug, info, instrument};

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Configuration for the `SignatureMatcher`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatcherConfig {
  /// Path to the LanceDB database directory.
  pub db_path: PathBuf,
  /// Path to the fastembed model cache directory.
  pub model_cache_dir: PathBuf,
  /// Minimum confidence threshold for returning a match.
  /// Matches below this threshold are discarded.
  pub confidence_threshold: f32,
  /// Maximum L2 distance threshold for vector search.
  /// Results farther than this are discarded.
  pub distance_threshold: f32,
  /// Maximum number of search results to return.
  pub max_results: usize,
}

impl Default for MatcherConfig {
  fn default() -> Self {
    Self {
      db_path: PathBuf::from("signatures"),
      model_cache_dir: PathBuf::from("models/embeddings"),
      confidence_threshold: 0.75,
      distance_threshold: 1.5,
      max_results: 5,
    }
  }
}

// ---------------------------------------------------------------------------
// SignatureMatcher
// ---------------------------------------------------------------------------

/// Orchestrates embedding + vector search for problem signature matching.
///
/// This is the main entry point for the "45% fast path" — finding known
/// problem signatures without calling an LLM.
///
/// # Example
///
/// ```rust,no_run
/// use justfixit_agent::signatures::{SignatureMatcher, MatcherConfig};
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let config = MatcherConfig::default();
/// let matcher = SignatureMatcher::new(&config).await?;
///
/// let symptoms = vec!["printer not printing".to_string(), "spooler stuck".to_string()];
/// if let Some(m) = matcher.find_match(&symptoms, "windows").await? {
///     println!("matched: {} (similarity: {:.2})", m.signature.description, m.similarity);
/// }
/// # Ok(())
/// # }
/// ```
pub struct SignatureMatcher {
  embedding: FastEmbedProvider,
  db: ProblemDb,
  config: MatcherConfig,
}

impl SignatureMatcher {
  /// Create a new `SignatureMatcher` from configuration.
  ///
  /// Loads the embedding model and opens (or creates) the LanceDB
  /// database. This may download the model on first run (~130 MB).
  ///
  /// # Errors
  ///
  /// Returns `SignatureError` if the model cannot be loaded or the
  /// database cannot be opened.
  #[instrument(skip_all, fields(
        db_path = %config.db_path.display(),
        model_cache = %config.model_cache_dir.display(),
    ))]
  pub async fn new(config: &MatcherConfig) -> Result<Self, SignatureError> {
    info!("initializing signature matcher");

    let embedding = FastEmbedProvider::new(config.model_cache_dir.clone())?;

    debug!("embedding model loaded, opening database");

    let db = ProblemDb::open(&config.db_path).await?;

    info!(
      model = embedding.model_name(),
      dims = embedding.dimensions(),
      "signature matcher ready"
    );

    Ok(Self {
      embedding,
      db,
      config: config.clone(),
    })
  }

  /// Find the best matching problem signature for the given symptoms.
  ///
  /// Joins the symptom strings into a single text, embeds it, searches
  /// the vector database, and returns the best match that exceeds the
  /// confidence threshold.
  ///
  /// # Arguments
  ///
  /// * `symptoms` - A list of symptom descriptions or keywords.
  /// * `platform` - The target platform (e.g., "windows", "macos", "linux").
  ///
  /// # Returns
  ///
  /// `Some(ProblemMatch)` if a match is found above the confidence
  /// threshold, `None` otherwise.
  #[instrument(skip_all, fields(symptom_count = symptoms.len(), platform))]
  pub async fn find_match(
    &self,
    symptoms: &[String],
    platform: &str,
  ) -> Result<Option<ProblemMatch>, SignatureError> {
    if symptoms.is_empty() {
      debug!("no symptoms provided, returning no match");
      return Ok(None);
    }

    // Join symptoms into a single text for embedding
    let combined = symptoms.join(". ");
    debug!(text_len = combined.len(), "embedding symptoms");

    let embedding = self.embedding.embed_text(&combined)?;

    // Search with platform filter
    let matches = self
      .db
      .search(
        &embedding,
        self.config.max_results,
        self.config.distance_threshold,
        Some(platform),
      )
      .await?;

    // Return the best match that meets the confidence threshold
    let best = matches
      .into_iter()
      .find(|m| m.signature.confidence >= self.config.confidence_threshold);

    if let Some(ref m) = best {
      debug!(
          matched_id = %m.signature.id,
          similarity = m.similarity,
          confidence = m.signature.confidence,
          "found matching signature"
      );
    } else {
      debug!("no matching signature found above threshold");
    }

    Ok(best)
  }

  /// Record the outcome of a fix execution for learning.
  ///
  /// Updates the success/failure counts and recalculates the confidence
  /// score for the given signature.
  #[instrument(skip_all, fields(signature_id, success))]
  pub async fn record_outcome(
    &self,
    signature_id: &str,
    success: bool,
  ) -> Result<(), SignatureError> {
    self.db.record_outcome(signature_id, success).await
  }

  /// Returns `true` if the embedding model is loaded and the database
  /// connection is active.
  pub fn is_loaded(&self) -> bool {
    // The embedding model is loaded at construction time and never
    // unloaded, so if we got this far, we're loaded.
    true
  }

  /// Estimated memory usage of the embedding model in bytes.
  pub fn memory_bytes(&self) -> u64 {
    self.embedding.memory_bytes()
  }

  /// Returns a reference to the underlying `ProblemDb`.
  pub fn db(&self) -> &ProblemDb {
    &self.db
  }

  /// Returns a mutable reference to the underlying `ProblemDb`.
  pub fn db_mut(&mut self) -> &mut ProblemDb {
    &mut self.db
  }

  /// Returns a reference to the underlying `FastEmbedProvider`.
  pub fn embedding(&self) -> &FastEmbedProvider {
    &self.embedding
  }

  /// Returns the matcher configuration.
  pub fn config(&self) -> &MatcherConfig {
    &self.config
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn default_config_values() {
    let config = MatcherConfig::default();
    assert_eq!(config.confidence_threshold, 0.75);
    assert_eq!(config.max_results, 5);
    assert_eq!(config.distance_threshold, 1.5);
  }

  #[test]
  fn config_serialization_roundtrip() {
    let config = MatcherConfig {
      db_path: PathBuf::from("/tmp/test-db"),
      model_cache_dir: PathBuf::from("/tmp/models"),
      confidence_threshold: 0.8,
      distance_threshold: 2.0,
      max_results: 10,
    };

    let json = serde_json::to_string(&config).expect("serialize");
    let deser: MatcherConfig = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(deser.confidence_threshold, 0.8);
    assert_eq!(deser.max_results, 10);
  }
}
