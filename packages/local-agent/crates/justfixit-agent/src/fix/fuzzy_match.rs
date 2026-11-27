//! AI-powered fuzzy matching for JFX fix packages.
//!
//! When a scan finds an issue that doesn't exactly match a JFX-Fix package
//! signature, this module uses the existing embedding infrastructure and
//! keyword similarity to rank which packages are most likely to help.
//!
//! # Strategy
//!
//! 1. **Embedding similarity** (primary) — embed the issue description and
//!    compare against all fix package descriptions in the vector DB.
//! 2. **Keyword overlap** (secondary) — Jaccard similarity between issue
//!    keywords and package symptom keywords as a tiebreaker.
//! 3. **Category boost** — packages matching the issue category get a
//!    configurable score boost.
//!
//! Results are ranked by a weighted composite score and filtered by a
//! minimum threshold before being returned.

use serde::{Deserialize, Serialize};
use tracing::{debug, instrument};

use crate::signatures::SignatureMatcher;
use crate::signatures::embedding::EmbeddingProvider;

/// Configuration for fuzzy fix matching.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzyMatchConfig {
  /// Weight for embedding similarity (0.0-1.0).
  pub embedding_weight: f32,
  /// Weight for keyword overlap (0.0-1.0).
  pub keyword_weight: f32,
  /// Bonus score for matching category (0.0-1.0).
  pub category_boost: f32,
  /// Minimum composite score to include in results.
  pub min_score: f32,
  /// Maximum number of results to return.
  pub max_results: usize,
  /// Relaxed distance threshold for fuzzy search (wider than exact match).
  pub distance_threshold: f32,
}

impl Default for FuzzyMatchConfig {
  fn default() -> Self {
    Self {
      embedding_weight: 0.7,
      keyword_weight: 0.2,
      category_boost: 0.1,
      min_score: 0.3,
      max_results: 5,
      distance_threshold: 3.0,
    }
  }
}

/// A fuzzy match result with composite scoring.
#[derive(Debug, Clone, Serialize)]
pub struct FuzzyMatchResult {
  /// The matched fix package ID.
  pub fix_package_id: String,
  /// Human-readable description of the matched problem.
  pub description: String,
  /// The problem signature ID.
  pub signature_id: String,
  /// Embedding-based similarity score (0.0-1.0).
  pub embedding_score: f32,
  /// Keyword overlap score (0.0-1.0).
  pub keyword_score: f32,
  /// Whether the category matched.
  pub category_matched: bool,
  /// Final weighted composite score.
  pub composite_score: f32,
  /// Original confidence from historical outcomes.
  pub historical_confidence: f32,
}

/// Compute Jaccard similarity between two sets of lowercase keywords.
fn keyword_similarity(issue_keywords: &[String], package_symptoms: &[String]) -> f32 {
  if issue_keywords.is_empty() || package_symptoms.is_empty() {
    return 0.0;
  }

  let issue_words: Vec<String> = issue_keywords
    .iter()
    .flat_map(|k| {
      k.to_lowercase()
        .split_whitespace()
        .map(String::from)
        .collect::<Vec<_>>()
    })
    .collect();
  let issue_set: std::collections::HashSet<&str> = issue_words.iter().map(|s| s.as_str()).collect();

  let package_words: Vec<String> = package_symptoms
    .iter()
    .flat_map(|s| {
      s.to_lowercase()
        .split_whitespace()
        .map(String::from)
        .collect::<Vec<_>>()
    })
    .collect();
  let package_set: std::collections::HashSet<&str> =
    package_words.iter().map(|s| s.as_str()).collect();

  let intersection = issue_set.intersection(&package_set).count() as f32;
  let union = issue_set.union(&package_set).count() as f32;

  if union == 0.0 {
    0.0
  } else {
    intersection / union
  }
}

/// Find the best fuzzy matches for an issue against the signature database.
///
/// Uses a relaxed distance threshold and composite scoring to find packages
/// that might help even when there's no exact signature match.
///
/// # Arguments
///
/// * `matcher` - The signature matcher with loaded embeddings and DB.
/// * `issue_description` - Free-text description of the issue.
/// * `issue_keywords` - Keywords extracted from the issue (title, evidence).
/// * `issue_category` - The issue's category (e.g., "network", "malware").
/// * `platform` - Target platform.
/// * `config` - Fuzzy matching configuration.
#[instrument(skip_all, fields(category = issue_category, keyword_count = issue_keywords.len()))]
pub async fn find_fuzzy_matches(
  matcher: &SignatureMatcher,
  issue_description: &str,
  issue_keywords: &[String],
  issue_category: &str,
  platform: &str,
  config: &FuzzyMatchConfig,
) -> Result<Vec<FuzzyMatchResult>, crate::signatures::SignatureError> {
  debug!(
    desc_len = issue_description.len(),
    "starting fuzzy match search"
  );

  // Embed the issue description
  let embedding = matcher.embedding().embed_text(issue_description)?;

  // Search with relaxed threshold
  let candidates = matcher
    .db()
    .search(
      &embedding,
      config.max_results * 2,
      config.distance_threshold,
      Some(platform),
    )
    .await?;

  debug!(candidates = candidates.len(), "got fuzzy match candidates");

  let mut results: Vec<FuzzyMatchResult> = candidates
    .into_iter()
    .map(|m| {
      let keyword_score = keyword_similarity(issue_keywords, &m.signature.symptoms);
      let category_matched = m.signature.category.eq_ignore_ascii_case(issue_category);
      let category_bonus = if category_matched {
        config.category_boost
      } else {
        0.0
      };

      let composite_score = (m.similarity * config.embedding_weight)
        + (keyword_score * config.keyword_weight)
        + category_bonus;

      FuzzyMatchResult {
        fix_package_id: m.signature.fix_package_id.clone(),
        description: m.signature.description.clone(),
        signature_id: m.signature.id.clone(),
        embedding_score: m.similarity,
        keyword_score,
        category_matched,
        composite_score,
        historical_confidence: m.signature.confidence,
      }
    })
    .filter(|r| r.composite_score >= config.min_score)
    .collect();

  // Sort by composite score descending
  results.sort_by(|a, b| {
    b.composite_score
      .partial_cmp(&a.composite_score)
      .unwrap_or(std::cmp::Ordering::Equal)
  });
  results.truncate(config.max_results);

  debug!(
    results = results.len(),
    top_score = results.first().map_or(0.0, |r| r.composite_score),
    "fuzzy match complete"
  );

  Ok(results)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn keyword_similarity_identical() {
    let a = vec!["slow computer".into(), "high cpu".into()];
    let b = vec!["slow computer".into(), "high cpu".into()];
    let score = keyword_similarity(&a, &b);
    assert!((score - 1.0).abs() < f32::EPSILON);
  }

  #[test]
  fn keyword_similarity_partial() {
    let a = vec!["slow computer".into()];
    let b = vec!["slow network".into()];
    // "slow" overlaps, "computer" and "network" don't
    let score = keyword_similarity(&a, &b);
    assert!(score > 0.0);
    assert!(score < 1.0);
  }

  #[test]
  fn keyword_similarity_none() {
    let a = vec!["printer jam".into()];
    let b = vec!["wifi dropped".into()];
    let score = keyword_similarity(&a, &b);
    assert!((score - 0.0).abs() < f32::EPSILON);
  }

  #[test]
  fn keyword_similarity_empty() {
    assert_eq!(keyword_similarity(&[], &["test".into()]), 0.0);
    assert_eq!(keyword_similarity(&["test".into()], &[]), 0.0);
  }

  #[test]
  fn default_config() {
    let config = FuzzyMatchConfig::default();
    assert!(
      (config.embedding_weight + config.keyword_weight + config.category_boost - 1.0).abs()
        < f32::EPSILON
    );
    assert_eq!(config.max_results, 5);
  }
}
