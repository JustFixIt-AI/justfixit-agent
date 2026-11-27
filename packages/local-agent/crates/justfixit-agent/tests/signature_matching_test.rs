#![allow(clippy::unwrap_used, clippy::panic, clippy::uninlined_format_args)]
#![allow(clippy::print_stderr, clippy::needless_raw_string_hashes)]
#![allow(
  clippy::cast_possible_truncation,
  clippy::cast_sign_loss,
  clippy::cast_lossless
)]
#![allow(clippy::cast_precision_loss, clippy::single_char_pattern)]
#![allow(clippy::manual_string_new, clippy::redundant_closure)]
#![allow(clippy::stable_sort_primitive, clippy::format_collect)]
#![allow(unused_variables, unused_imports, dead_code)]
#![allow(unused_qualifications, clippy::assertions_on_constants)]
#![allow(
  clippy::absurd_extreme_comparisons,
  clippy::used_underscore_binding,
  unused_comparisons
)]
#![allow(clippy::needless_borrows_for_generic_args)]
#![allow(clippy::field_reassign_with_default, clippy::unreadable_literal)]
#![allow(clippy::or_fun_call, clippy::map_unwrap_or)]
#![allow(clippy::items_after_statements, clippy::map_clone)]
#![allow(clippy::disallowed_types, clippy::ignore_without_reason)]
#![allow(clippy::expect_fun_call, clippy::manual_let_else)]
#![allow(clippy::single_match_else, clippy::used_underscore_items)]
#![allow(clippy::redundant_closure_for_method_calls)]
//! Integration tests for the problem signature matching system.
//!
//! These tests exercise the full pipeline: fastembed model loading,
//! LanceDB table creation, vector search, and outcome recording.
//!
//! NOTE: The fastembed model (~130 MB) will be downloaded on first run.
//! Tests use `tempfile` for isolated database directories.

use justfixit_agent::signatures::embedding::{EmbeddingProvider, FastEmbedProvider};
use justfixit_agent::signatures::problem_db::{ProblemDb, ProblemSignature};
use justfixit_agent::signatures::seed::seed_default_signatures;
use justfixit_agent::signatures::{MatcherConfig, SignatureMatcher};
use std::path::PathBuf;
use std::sync::OnceLock;
use tempfile::TempDir;

/// Shared fastembed model cache directory.
///
/// Uses a stable path under the system temp dir so the model is cached
/// across test runs and not re-downloaded each time.
fn get_cache_dir() -> PathBuf {
  static DIR: OnceLock<PathBuf> = OnceLock::new();
  DIR
    .get_or_init(|| {
      let dir = std::env::temp_dir().join("justfixit-test-fastembed-cache");
      std::fs::create_dir_all(&dir).expect("create cache dir");
      dir
    })
    .clone()
}

/// Shared embedding provider instance.
///
/// fastembed's TextEmbedding is Send + Sync, so we can safely share a
/// single instance across parallel test threads. This avoids the race
/// condition where multiple threads try to load the ONNX model files
/// from the cache directory simultaneously.
///
/// Returns `None` when the ONNX model file is not available (e.g., CI
/// environments or fresh clones without the ~130 MB model cached).
fn try_get_provider() -> Option<&'static FastEmbedProvider> {
  static PROVIDER: OnceLock<Option<FastEmbedProvider>> = OnceLock::new();
  PROVIDER
    .get_or_init(|| match FastEmbedProvider::new(get_cache_dir()) {
      Ok(p) => Some(p),
      Err(e) => {
        eprintln!("ONNX embedding model not available, skipping embedding tests: {e}");
        None
      }
    })
    .as_ref()
}

/// Returns a reference to the shared embedding provider, or skips the
/// current test (via early return) when the ONNX model is not cached.
macro_rules! require_provider {
  () => {
    match try_get_provider() {
      Some(p) => p,
      None => {
        eprintln!("skipping test: ONNX embedding model not available (download ~130 MB model with a test run that has network access)");
        return;
      }
    }
  };
}

/// Async variant of `require_provider!` for `#[tokio::test]` functions.
macro_rules! require_provider_async {
  () => {
    match try_get_provider() {
      Some(p) => p,
      None => {
        eprintln!("skipping test: ONNX embedding model not available (download ~130 MB model with a test run that has network access)");
        return;
      }
    }
  };
}

// ---------------------------------------------------------------------------
// Embedding tests
// ---------------------------------------------------------------------------

#[test]
fn fastembed_loads_and_reports_dimensions() {
  let provider = require_provider!();

  assert_eq!(provider.dimensions(), 384);
  assert_eq!(provider.model_name(), "BGE-small-en-v1.5");
  assert!(provider.memory_bytes() > 0);
}

#[test]
fn fastembed_generates_correct_dimension_embeddings() {
  let provider = require_provider!();

  let embedding = provider
    .embed_text("my printer is not working")
    .expect("embed");
  assert_eq!(embedding.len(), 384, "embedding should be 384-dimensional");

  // Verify it's not all zeros
  let sum: f32 = embedding.iter().sum();
  assert!(sum.abs() > 0.01, "embedding should not be all zeros");
}

#[test]
fn fastembed_batch_embeddings() {
  let provider = require_provider!();

  let texts = &["printer not working", "wifi disconnected", "disk full"];
  let embeddings = provider.embed_texts(texts).expect("batch embed");

  assert_eq!(embeddings.len(), 3, "should have 3 embeddings");
  for emb in &embeddings {
    assert_eq!(emb.len(), 384, "each embedding should be 384-d");
  }

  // Different texts should produce different embeddings
  assert_ne!(
    embeddings[0], embeddings[1],
    "different texts should differ"
  );
  assert_ne!(
    embeddings[1], embeddings[2],
    "different texts should differ"
  );
}

#[test]
fn fastembed_empty_input() {
  let provider = require_provider!();

  let result = provider.embed_texts(&[]).expect("empty batch");
  assert!(result.is_empty(), "empty input should produce empty output");
}

#[test]
fn fastembed_similar_texts_closer_than_different() {
  let provider = require_provider!();

  let printer1 = provider.embed_text("printer not printing").expect("embed");
  let printer2 = provider
    .embed_text("print spooler stuck cannot print")
    .expect("embed");
  let wifi = provider
    .embed_text("wifi network connection failed")
    .expect("embed");

  let sim_printers = cosine_similarity(&printer1, &printer2);
  let sim_printer_wifi = cosine_similarity(&printer1, &wifi);

  assert!(
    sim_printers > sim_printer_wifi,
    "similar topics should be closer: printers={:.3}, printer-wifi={:.3}",
    sim_printers,
    sim_printer_wifi
  );
}

// ---------------------------------------------------------------------------
// LanceDB tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn lancedb_creates_table_and_inserts() {
  let tmp = TempDir::new().expect("tmp dir");

  let mut db = ProblemDb::open(tmp.path()).await.expect("open db");

  let sig = ProblemSignature {
    id: "test-001".into(),
    description: "Test problem".into(),
    symptoms: vec!["test symptom".into()],
    fix_package_id: "fix-001".into(),
    platform: "all".into(),
    category: "test".into(),
    success_count: 10,
    failure_count: 2,
    confidence: 0.83,
  };

  let embedding = vec![0.1_f32; 384];
  db.insert(&sig, &embedding).await.expect("insert");

  let count = db.count().await;
  assert_eq!(count, 1, "should have 1 row after insert");
}

#[tokio::test]
async fn lancedb_search_returns_similar_problems() {
  let tmp = TempDir::new().expect("tmp dir");
  let provider = require_provider_async!();

  let mut db = ProblemDb::open(tmp.path()).await.expect("open db");

  // Insert a printer problem
  let sig = ProblemSignature {
    id: "printer-001".into(),
    description: "Printer not printing".into(),
    symptoms: vec!["printer not printing".into(), "print spooler stuck".into()],
    fix_package_id: "fix-printer-v1".into(),
    platform: "all".into(),
    category: "printer".into(),
    success_count: 100,
    failure_count: 5,
    confidence: 0.95,
  };

  let emb = provider
    .embed_text("printer not printing print spooler stuck")
    .expect("embed");
  db.insert(&sig, &emb).await.expect("insert");

  // Insert a wifi problem
  let wifi_sig = ProblemSignature {
    id: "wifi-001".into(),
    description: "WiFi not connecting".into(),
    symptoms: vec!["wifi not connecting".into(), "no internet".into()],
    fix_package_id: "fix-wifi-v1".into(),
    platform: "all".into(),
    category: "network".into(),
    success_count: 80,
    failure_count: 10,
    confidence: 0.89,
  };

  let wifi_emb = provider
    .embed_text("wifi not connecting no internet")
    .expect("embed");
  db.insert(&wifi_sig, &wifi_emb).await.expect("insert");

  // Search for a printer-related query
  let query_emb = provider
    .embed_text("my printer is stuck and won't print anything")
    .expect("embed");

  let results = db.search(&query_emb, 5, 2.0, None).await.expect("search");

  assert!(!results.is_empty(), "should find at least one match");
  assert_eq!(
    results[0].signature.id, "printer-001",
    "first result should be the printer problem"
  );
}

#[tokio::test]
async fn lancedb_search_filters_by_platform() {
  let tmp = TempDir::new().expect("tmp dir");
  let provider = require_provider_async!();

  let mut db = ProblemDb::open(tmp.path()).await.expect("open db");

  // Insert a Windows-only problem
  let win_sig = ProblemSignature {
    id: "win-001".into(),
    description: "Windows Update stuck".into(),
    symptoms: vec!["windows update stuck".into()],
    fix_package_id: "fix-winupdate-v1".into(),
    platform: "windows".into(),
    category: "update".into(),
    success_count: 50,
    failure_count: 5,
    confidence: 0.91,
  };

  let emb = provider.embed_text("windows update stuck").expect("embed");
  db.insert(&win_sig, &emb).await.expect("insert");

  // Search from macOS — should NOT match windows-only with platform filter
  let query_emb = provider
    .embed_text("update stuck not installing")
    .expect("embed");

  let results = db
    .search(&query_emb, 5, 2.0, Some("macos"))
    .await
    .expect("search");

  // Platform filter: "platform = 'macos' OR platform = 'all'"
  // The windows-only signature should be excluded
  for result in &results {
    assert_ne!(
      result.signature.platform, "windows",
      "should not return windows-only results for macos search"
    );
  }
}

#[tokio::test]
async fn lancedb_record_outcome_updates_counts() {
  let tmp = TempDir::new().expect("tmp dir");
  let provider = require_provider_async!();

  let mut db = ProblemDb::open(tmp.path()).await.expect("open db");

  let sig = ProblemSignature {
    id: "outcome-001".into(),
    description: "Test outcome tracking".into(),
    symptoms: vec!["test symptom".into()],
    fix_package_id: "fix-test-v1".into(),
    platform: "all".into(),
    category: "test".into(),
    success_count: 10,
    failure_count: 2,
    confidence: 0.83,
  };

  let emb = provider.embed_text("test symptom").expect("embed");
  db.insert(&sig, &emb).await.expect("insert");

  // Record a success
  db.record_outcome("outcome-001", true)
    .await
    .expect("record success");

  // Record a failure
  db.record_outcome("outcome-001", false)
    .await
    .expect("record failure");

  // Verify the row still exists (we can search for it)
  let results = db.search(&emb, 1, 2.0, None).await.expect("search");
  assert_eq!(results.len(), 1, "should still have one result");

  // After recording success (10->11) and failure (2->3):
  // New counts: success=11, failure=3, confidence=11/14 ~= 0.786
  let matched = &results[0].signature;
  assert_eq!(matched.success_count, 11, "success count should be 11");
  assert_eq!(matched.failure_count, 3, "failure count should be 3");
  let expected_conf = 11.0 / 14.0;
  assert!(
    (matched.confidence - expected_conf).abs() < 0.01,
    "confidence should be ~{:.3}, got {:.3}",
    expected_conf,
    matched.confidence
  );
}

#[tokio::test]
async fn lancedb_empty_db_returns_no_matches() {
  let tmp = TempDir::new().expect("tmp dir");
  let db = ProblemDb::open(tmp.path()).await.expect("open db");

  let query = vec![0.5_f32; 384];
  let results = db.search(&query, 5, 2.0, None).await.expect("search");

  assert!(
    results.is_empty(),
    "empty database should return no matches"
  );
}

#[tokio::test]
async fn lancedb_distance_threshold_filters_results() {
  let tmp = TempDir::new().expect("tmp dir");
  let provider = require_provider_async!();

  let mut db = ProblemDb::open(tmp.path()).await.expect("open db");

  let sig = ProblemSignature {
    id: "threshold-001".into(),
    description: "Threshold test for printer".into(),
    symptoms: vec!["printer not printing".into()],
    fix_package_id: "fix-test".into(),
    platform: "all".into(),
    category: "test".into(),
    success_count: 10,
    failure_count: 0,
    confidence: 1.0,
  };

  // Use real embeddings from the model
  let embedding = provider.embed_text("printer not printing").expect("embed");
  db.insert(&sig, &embedding).await.expect("insert");

  // Search with a semantically different query
  let far_query = provider
    .embed_text("quantum physics gravitational waves")
    .expect("embed far");

  let results_loose = db
    .search(&far_query, 5, 100.0, None)
    .await
    .expect("search loose");
  let results_tight = db
    .search(&far_query, 5, 0.001, None)
    .await
    .expect("search tight");

  assert!(
    !results_loose.is_empty(),
    "loose threshold should find results"
  );
  assert!(
    results_tight.is_empty(),
    "tight threshold should filter far-away results"
  );
}

// ---------------------------------------------------------------------------
// Batch insert tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn lancedb_batch_insert() {
  let tmp = TempDir::new().expect("tmp dir");
  let provider = require_provider_async!();

  let mut db = ProblemDb::open(tmp.path()).await.expect("open db");

  let sigs = vec![
    ProblemSignature {
      id: "batch-001".into(),
      description: "Batch problem 1".into(),
      symptoms: vec!["batch symptom one".into()],
      fix_package_id: "fix-batch-1".into(),
      platform: "all".into(),
      category: "test".into(),
      success_count: 5,
      failure_count: 1,
      confidence: 0.83,
    },
    ProblemSignature {
      id: "batch-002".into(),
      description: "Batch problem 2".into(),
      symptoms: vec!["batch symptom two".into()],
      fix_package_id: "fix-batch-2".into(),
      platform: "all".into(),
      category: "test".into(),
      success_count: 8,
      failure_count: 2,
      confidence: 0.80,
    },
  ];

  let embeddings = provider
    .embed_texts(&["batch symptom one", "batch symptom two"])
    .expect("batch embed");

  db.insert_batch(&sigs, &embeddings)
    .await
    .expect("batch insert");

  let count = db.count().await;
  assert_eq!(count, 2, "should have 2 rows after batch insert");
}

// ---------------------------------------------------------------------------
// Seed data tests
// ---------------------------------------------------------------------------

#[test]
fn seed_default_signatures_produces_valid_data() {
  let sigs = seed_default_signatures();

  assert_eq!(sigs.len(), 20, "should have 20 default signatures");

  for sig in &sigs {
    assert!(!sig.id.is_empty());
    assert!(!sig.description.is_empty());
    assert!(!sig.symptoms.is_empty());
    assert!(!sig.fix_package_id.is_empty());
    assert!(
      ["windows", "macos", "linux", "all"].contains(&sig.platform.as_str()),
      "invalid platform: {}",
      sig.platform
    );
    assert!(sig.confidence >= 0.0 && sig.confidence <= 1.0);
  }
}

#[test]
fn seed_signatures_have_unique_ids() {
  let sigs = seed_default_signatures();
  let mut ids: Vec<&str> = sigs.iter().map(|s| s.id.as_str()).collect();
  let original_len = ids.len();
  ids.sort();
  ids.dedup();
  assert_eq!(ids.len(), original_len, "all IDs must be unique");
}

// ---------------------------------------------------------------------------
// SignatureMatcher integration tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn matcher_find_match_returns_best_result() {
  let tmp = TempDir::new().expect("tmp dir");
  let cache_dir = get_cache_dir();

  let config = MatcherConfig {
    db_path: tmp.path().join("db"),
    model_cache_dir: cache_dir,
    confidence_threshold: 0.5,
    distance_threshold: 2.0,
    max_results: 5,
  };

  let mut matcher = match SignatureMatcher::new(&config).await {
    Ok(m) => m,
    Err(e) => {
      eprintln!("skipping test: ONNX embedding model not available: {e}");
      return;
    }
  };

  // Seed the database with a few signatures
  let sigs = seed_default_signatures();
  let symptom_texts: Vec<String> = sigs.iter().map(|s| s.symptoms.join(". ")).collect();
  let symptom_refs: Vec<&str> = symptom_texts.iter().map(|s| s.as_str()).collect();

  let embeddings = matcher
    .embedding()
    .embed_texts(&symptom_refs)
    .expect("embed seeds");

  matcher
    .db_mut()
    .insert_batch(&sigs, &embeddings)
    .await
    .expect("seed db");

  // Search for a printer problem
  let symptoms = vec![
    "my printer is stuck".to_string(),
    "nothing is printing".to_string(),
  ];

  let result = matcher
    .find_match(&symptoms, "windows")
    .await
    .expect("find match");

  assert!(result.is_some(), "should find a match for printer symptoms");
  let m = result.unwrap();
  assert!(
    m.signature.category == "printer" || m.signature.description.contains("rinter"),
    "should match a printer-related problem, got: {}",
    m.signature.description
  );
}

#[tokio::test]
async fn matcher_returns_none_for_empty_symptoms() {
  let tmp = TempDir::new().expect("tmp dir");
  let cache_dir = get_cache_dir();

  let config = MatcherConfig {
    db_path: tmp.path().join("db"),
    model_cache_dir: cache_dir,
    confidence_threshold: 0.5,
    distance_threshold: 2.0,
    max_results: 5,
  };

  let matcher = match SignatureMatcher::new(&config).await {
    Ok(m) => m,
    Err(e) => {
      eprintln!("skipping test: ONNX embedding model not available: {e}");
      return;
    }
  };

  let result = matcher
    .find_match(&[], "windows")
    .await
    .expect("find match");

  assert!(result.is_none(), "empty symptoms should return no match");
}

#[tokio::test]
async fn matcher_is_loaded_after_init() {
  let tmp = TempDir::new().expect("tmp dir");
  let cache_dir = get_cache_dir();

  let config = MatcherConfig {
    db_path: tmp.path().join("db"),
    model_cache_dir: cache_dir,
    confidence_threshold: 0.75,
    distance_threshold: 1.5,
    max_results: 5,
  };

  let matcher = match SignatureMatcher::new(&config).await {
    Ok(m) => m,
    Err(e) => {
      eprintln!("skipping test: ONNX embedding model not available: {e}");
      return;
    }
  };

  assert!(matcher.is_loaded());
  assert!(matcher.memory_bytes() > 0);
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Compute cosine similarity between two vectors.
fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
  let dot: f32 = a.iter().zip(b.iter()).map(|(x, y)| x * y).sum();
  let norm_a: f32 = a.iter().map(|x| x * x).sum::<f32>().sqrt();
  let norm_b: f32 = b.iter().map(|x| x * x).sum::<f32>().sqrt();
  if norm_a == 0.0 || norm_b == 0.0 {
    return 0.0;
  }
  dot / (norm_a * norm_b)
}
