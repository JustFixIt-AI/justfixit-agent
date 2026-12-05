use indexmap::IndexMap;
use rusqlite::Connection;

use crate::error::Result;
use crate::fts::{FtsSearcher, SearchQuery, SearchResult};
use crate::types::DocType;
use crate::vec::{self, VecResult};

#[derive(Debug, Clone)]
pub struct FusionConfig {
  pub alpha: f32,
  pub beta: f32,
  pub type_weights: IndexMap<DocType, f32>,
  pub rrf_k: f32,
  pub limit: usize,
}

impl Default for FusionConfig {
  fn default() -> Self {
    let mut type_weights = IndexMap::new();
    type_weights.insert(DocType::Fix, 1.0);
    type_weights.insert(DocType::Signature, 0.9);
    type_weights.insert(DocType::Outcome, 0.8);
    type_weights.insert(DocType::TrainingPair, 0.7);
    type_weights.insert(DocType::VersionMapping, 0.6);
    type_weights.insert(DocType::Research, 0.3);
    Self {
      alpha: 0.4,
      beta: 0.6,
      type_weights,
      rrf_k: 60.0,
      limit: 10,
    }
  }
}

#[derive(Debug, Clone)]
pub struct HybridResult {
  pub doc_type: DocType,
  pub doc_id: String,
  pub snippet: String,
  pub bm25_score: Option<f64>,
  pub vec_score: Option<f32>,
  pub fused_score: f64,
  pub type_weight: f32,
  pub metadata: serde_json::Value,
}

#[derive(Debug)]
pub struct HybridSearcher<'a> {
  conn: &'a Connection,
  vec_available: bool,
  config: FusionConfig,
}

impl<'a> HybridSearcher<'a> {
  #[must_use]
  pub fn new(conn: &'a Connection, vec_available: bool) -> Self {
    Self {
      conn,
      vec_available,
      config: FusionConfig::default(),
    }
  }

  #[must_use]
  pub const fn with_config(
    conn: &'a Connection,
    vec_available: bool,
    config: FusionConfig,
  ) -> Self {
    Self {
      conn,
      vec_available,
      config,
    }
  }

  pub fn search(
    &self,
    query: &str,
    query_embedding: Option<&[f32]>,
    platform: Option<&str>,
    limit: usize,
  ) -> Result<Vec<HybridResult>> {
    let fts = FtsSearcher::new(self.conn);

    let bm25_results = if query.is_empty() {
      Vec::new()
    } else {
      let sq = SearchQuery {
        query: query.to_string(),
        doc_types: None,
        platform: platform.map(String::from),
        arch: None,
        os_version: None,
        limit: limit * 2,
      };
      fts.search(&sq)?
    };

    // Oversample vector candidates (4x) before post-filtering by platform so
    // multi-OS corpora do not starve recall for the target platform.
    let vec_limit = limit.saturating_mul(4);
    let vec_results = if self.vec_available {
      if let Some(emb) = query_embedding {
        vec::search_similar_all(self.conn, emb, vec_limit)?
      } else {
        Vec::new()
      }
    } else {
      Vec::new()
    };

    let mut fused = self.fuse_results(&bm25_results, &vec_results, vec_limit);
    self.enrich_vec_only_metadata(&mut fused);
    if let Some(target_platform) = platform {
      fused.retain(|r| platform_matches(r, target_platform));
    }
    fused.truncate(limit);
    Ok(fused)
  }

  /// SRCH-03: A result that came ONLY from the vector stage carries no FTS
  /// metadata (the fuser only copies metadata from BM25 hits). Backfill it by
  /// looking up the document row directly by id, so semantic-only matches
  /// still expose `fix_package_id` and a snippet to the router.
  fn enrich_vec_only_metadata(&self, results: &mut [HybridResult]) {
    for r in results.iter_mut() {
      if !r.metadata.is_null() && !r.snippet.is_empty() {
        continue;
      }
      if let Some((snippet, metadata)) = fetch_doc_row(self.conn, r.doc_type, &r.doc_id) {
        if r.snippet.is_empty() {
          r.snippet = snippet;
        }
        if r.metadata.is_null() {
          r.metadata = metadata;
        }
      }
    }
  }

  pub fn search_for_diagnosis(
    &self,
    symptoms: &[String],
    query_embedding: Option<&[f32]>,
    platform: &str,
  ) -> Result<Vec<HybridResult>> {
    if symptoms.is_empty() {
      return Ok(Vec::new());
    }
    let strict_query = crate::fts::build_safe_fts5_query(symptoms);
    let fts = FtsSearcher::new(self.conn);
    let mut bm25_results = if strict_query.is_empty() {
      Vec::new()
    } else {
      fts.search(&SearchQuery {
        query: strict_query,
        doc_types: None,
        platform: Some(platform.to_string()),
        arch: None,
        os_version: None,
        limit: self.config.limit * 2,
      })?
    };
    if bm25_results.is_empty() {
      let relaxed_query = crate::fts::build_relaxed_fts5_query(symptoms);
      if !relaxed_query.is_empty() {
        bm25_results = fts.search(&SearchQuery {
          query: relaxed_query,
          doc_types: None,
          platform: Some(platform.to_string()),
          arch: None,
          os_version: None,
          limit: self.config.limit * 2,
        })?;
      }
    }

    let vec_limit = self.config.limit.saturating_mul(4);
    let vec_results = if self.vec_available {
      if let Some(emb) = query_embedding {
        vec::search_similar_all(self.conn, emb, vec_limit)?
      } else {
        Vec::new()
      }
    } else {
      Vec::new()
    };

    let mut fused = self.fuse_results(&bm25_results, &vec_results, vec_limit);
    self.enrich_vec_only_metadata(&mut fused);
    fused.retain(|r| platform_matches(r, platform));
    fused.truncate(self.config.limit);
    Ok(fused)
  }

  fn fuse_results(
    &self,
    bm25_results: &[SearchResult],
    vec_results: &[VecResult],
    limit: usize,
  ) -> Vec<HybridResult> {
    let mut doc_map: IndexMap<(DocType, String), HybridEntry> = IndexMap::new();

    for (rank, result) in bm25_results.iter().enumerate() {
      let key = (result.doc_type, result.doc_id.clone());
      let entry = doc_map.entry(key).or_insert_with(|| HybridEntry {
        doc_type: result.doc_type,
        doc_id: result.doc_id.clone(),
        snippet: result.snippet.clone(),
        bm25_rank: None,
        vec_rank: None,
        bm25_score: None,
        vec_score: None,
        metadata: result.metadata.clone(),
      });
      entry.bm25_rank = Some(rank);
      entry.bm25_score = Some(result.bm25_rank);
    }

    for (rank, result) in vec_results.iter().enumerate() {
      let key = (result.doc_type, result.doc_id.clone());
      let entry = doc_map.entry(key).or_insert_with(|| HybridEntry {
        doc_type: result.doc_type,
        doc_id: result.doc_id.clone(),
        snippet: String::new(),
        bm25_rank: None,
        vec_rank: None,
        bm25_score: None,
        vec_score: None,
        metadata: serde_json::Value::Null,
      });
      entry.vec_rank = Some(rank);
      entry.vec_score = Some(result.distance);
    }

    let mut results: Vec<HybridResult> = doc_map
      .into_values()
      .map(|entry| {
        let type_weight = self
          .config
          .type_weights
          .get(&entry.doc_type)
          .copied()
          .unwrap_or(0.5);

        let k = f64::from(self.config.rrf_k);
        let alpha = f64::from(self.config.alpha);
        let beta = f64::from(self.config.beta);

        #[allow(clippy::cast_precision_loss)]
        let bm25_rrf = entry.bm25_rank.map_or(0.0, |r| 1.0 / (k + r as f64 + 1.0));

        #[allow(clippy::cast_precision_loss)]
        let vec_rrf = entry.vec_rank.map_or(0.0, |r| 1.0 / (k + r as f64 + 1.0));

        let fused_score = f64::from(type_weight) * alpha.mul_add(bm25_rrf, beta * vec_rrf);

        HybridResult {
          doc_type: entry.doc_type,
          doc_id: entry.doc_id,
          snippet: entry.snippet,
          bm25_score: entry.bm25_score,
          vec_score: entry.vec_score,
          fused_score,
          type_weight,
          metadata: entry.metadata,
        }
      })
      .collect();

    results.sort_by(|a, b| {
      b.fused_score
        .partial_cmp(&a.fused_score)
        .unwrap_or(std::cmp::Ordering::Equal)
    });
    results.truncate(limit);
    results
  }
}

/// Filter vector-only hits by platform so macOS packages never leak into
/// Windows queries (or vice versa) after metadata backfill.
fn platform_matches(result: &HybridResult, target_platform: &str) -> bool {
  if !matches!(result.doc_type, DocType::Fix | DocType::Signature) {
    return true;
  }
  let doc_plat = result
    .metadata
    .get("platform")
    .and_then(|v| v.as_str())
    .unwrap_or("");
  doc_plat.is_empty()
    || doc_plat.eq_ignore_ascii_case("all")
    || doc_plat.eq_ignore_ascii_case("cross-platform")
    || doc_plat.eq_ignore_ascii_case(target_platform)
}

/// Read a single FTS document row by its `id` column and return
/// `(snippet, metadata)` mirroring the shape `FtsSearcher` produces. Used to
/// backfill metadata for vector-only hits (SRCH-03).
fn fetch_doc_row(
  conn: &Connection,
  doc_type: DocType,
  doc_id: &str,
) -> Option<(String, serde_json::Value)> {
  let table = doc_type.table_name();
  let sql = format!("SELECT * FROM {table} WHERE id = ?1 LIMIT 1");
  let mut stmt = conn.prepare(&sql).ok()?;
  let column_names: Vec<String> = (0..stmt.column_count())
    .map(|i| stmt.column_name(i).unwrap_or("").to_string())
    .collect();

  stmt
    .query_row(rusqlite::params![doc_id], |row| {
      let mut map = serde_json::Map::new();
      for (i, name) in column_names.iter().enumerate() {
        let value: String = row.get::<_, String>(i).unwrap_or_default();
        map.insert(name.clone(), serde_json::Value::String(value));
      }
      let snippet = map
        .get("description")
        .or_else(|| map.get("problem"))
        .or_else(|| map.get("content_text"))
        .or_else(|| map.get("symptoms"))
        .or_else(|| map.get("title"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .chars()
        .take(200)
        .collect::<String>();
      Ok((snippet, serde_json::Value::Object(map)))
    })
    .ok()
}

struct HybridEntry {
  doc_type: DocType,
  doc_id: String,
  snippet: String,
  bm25_rank: Option<usize>,
  vec_rank: Option<usize>,
  bm25_score: Option<f64>,
  vec_score: Option<f32>,
  metadata: serde_json::Value,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // test code: in-memory DB inserts that cannot fail
#[allow(clippy::suboptimal_flops)] // intentional: test embedding seed formula
mod tests {
  use super::*;
  use crate::corpus::CorpusBuilder;
  use crate::types::*;
  use crate::vec;

  fn setup_hybrid_db() -> CorpusBuilder {
    vec::init_vec_extension();
    let corpus = CorpusBuilder::open_in_memory().expect("open");
    vec::create_vec_tables(corpus.connection()).expect("create vec tables");

    corpus
      .insert_fix(&FixDocument {
        id: "fix-startup".into(),
        name: "Optimize Startup Programs".into(),
        description:
          "Disable unnecessary startup programs to improve boot time and reduce system slowness"
            .into(),
        category: "performance".into(),
        platform: "windows".into(),
        detection: "msconfig".into(),
        steps: "Open Task Manager > Startup tab > Disable non-essential programs".into(),
        risk_level: "low".into(),
        rollback: "Re-enable programs in Task Manager".into(),
      })
      .expect("insert fix");

    corpus
      .insert_fix(&FixDocument {
        id: "fix-dns".into(),
        name: "Flush DNS Cache".into(),
        description: "Clear DNS resolver cache to fix name resolution failures".into(),
        category: "network".into(),
        platform: "windows".into(),
        detection: "nslookup".into(),
        steps: "ipconfig /flushdns".into(),
        risk_level: "low".into(),
        rollback: "DNS rebuilds automatically".into(),
      })
      .expect("insert fix");

    corpus
      .insert_fix(&FixDocument {
        id: "fix-disk".into(),
        name: "Disk Cleanup".into(),
        description: "Remove temporary files and free disk space to improve performance".into(),
        category: "performance".into(),
        platform: "windows".into(),
        detection: "dir /s %temp%".into(),
        steps: "Run Disk Cleanup utility".into(),
        risk_level: "low".into(),
        rollback: "Files are already deleted".into(),
      })
      .expect("insert fix");

    corpus
      .insert_training_pair(&TrainingPairDocument {
        id: "tp-slow".into(),
        problem: "My computer is running very slow and takes forever to start".into(),
        fix_id: "fix-startup".into(),
        symptoms: "slow boot, slow startup, computer sluggish".into(),
        resolution: "Disabled 15 startup programs, boot time improved from 5min to 45sec".into(),
      })
      .expect("insert tp");

    corpus
      .insert_signature(&SignatureDocument {
        id: "sig-slow-boot".into(),
        error_code: "PERF_SLOW_BOOT".into(),
        symptoms: "Slow boot time, high startup program count".into(),
        fix_package_id: "fix-startup".into(),
        platform: "windows".into(),
        category: "performance".into(),
        frequency: 200,
        arch: "all".into(),
        os_version: None,
      })
      .expect("insert sig");

    corpus
      .insert_research(&ResearchDocument {
        id: "research-startup".into(),
        title: "Windows Startup Optimization Best Practices".into(),
        content:
          "Reducing startup programs is the most effective way to improve boot time on Windows PCs"
            .into(),
        date: "2026-03-01".into(),
        category: "performance".into(),
        source_file: "docs/research/startup_optimization.md".into(),
      })
      .expect("insert research");

    let conn = corpus.connection();

    let slow_computer_emb = make_semantic_embedding(1.0);
    let startup_emb = make_semantic_embedding(1.05);
    let dns_emb = make_semantic_embedding(5.0);
    let disk_emb = make_semantic_embedding(2.0);
    let research_emb = make_semantic_embedding(1.1);

    vec::insert_embedding(conn, DocType::Fix, "fix-startup", &startup_emb).unwrap();
    vec::insert_embedding(conn, DocType::Fix, "fix-dns", &dns_emb).unwrap();
    vec::insert_embedding(conn, DocType::Fix, "fix-disk", &disk_emb).unwrap();
    vec::insert_embedding(conn, DocType::TrainingPair, "tp-slow", &slow_computer_emb).unwrap();
    vec::insert_embedding(conn, DocType::Signature, "sig-slow-boot", &startup_emb).unwrap();
    vec::insert_embedding(conn, DocType::Research, "research-startup", &research_emb).unwrap();

    corpus
  }

  #[allow(clippy::cast_precision_loss)]
  fn make_semantic_embedding(seed: f32) -> Vec<f32> {
    (0..768).map(|i| (seed + i as f32 * 0.001).sin()).collect()
  }

  #[test]
  fn hybrid_combines_bm25_and_vector_results() {
    let corpus = setup_hybrid_db();
    let searcher = HybridSearcher::new(corpus.connection(), true);

    let query_emb = make_semantic_embedding(1.0);
    let results = searcher
      .search("slow startup", Some(&query_emb), None, 10)
      .expect("search");

    assert!(!results.is_empty(), "hybrid search should return results");

    let has_bm25 = results.iter().any(|r| r.bm25_score.is_some());
    let has_vec = results.iter().any(|r| r.vec_score.is_some());
    assert!(has_bm25 || has_vec, "should have at least one score source");
  }

  #[test]
  fn rrf_produces_merged_ranked_list() {
    let corpus = setup_hybrid_db();
    let searcher = HybridSearcher::new(corpus.connection(), true);

    let query_emb = make_semantic_embedding(1.0);
    let results = searcher
      .search("slow startup programs", Some(&query_emb), None, 10)
      .expect("search");

    assert!(results.len() > 1, "should have multiple results");
    for pair in results.windows(2) {
      assert!(
        pair[0].fused_score >= pair[1].fused_score,
        "results should be ordered by fused score descending: {} >= {}",
        pair[0].fused_score,
        pair[1].fused_score
      );
    }
  }

  #[test]
  fn per_type_weights_applied() {
    let corpus = setup_hybrid_db();
    let searcher = HybridSearcher::new(corpus.connection(), true);

    let query_emb = make_semantic_embedding(1.0);
    let results = searcher
      .search("startup", Some(&query_emb), None, 20)
      .expect("search");

    for result in &results {
      let expected_weight = match result.doc_type {
        DocType::Fix => 1.0,
        DocType::Signature => 0.9,
        DocType::Outcome => 0.8,
        DocType::TrainingPair => 0.7,
        DocType::VersionMapping => 0.6,
        DocType::Research => 0.3,
      };
      assert!(
        (result.type_weight - expected_weight).abs() < f32::EPSILON,
        "type weight for {:?} should be {expected_weight}, got {}",
        result.doc_type,
        result.type_weight
      );
    }
  }

  #[test]
  fn bm25_only_fallback_when_no_embeddings() {
    let corpus = setup_hybrid_db();
    let searcher = HybridSearcher::new(corpus.connection(), true);

    let results = searcher
      .search("DNS flush", None, None, 10)
      .expect("search");

    assert!(!results.is_empty(), "BM25-only should still return results");
    for result in &results {
      assert!(result.bm25_score.is_some(), "should have BM25 score");
      assert!(result.vec_score.is_none(), "should not have vector score");
    }
  }

  #[test]
  fn vector_only_mode_when_query_empty() {
    let corpus = setup_hybrid_db();
    let searcher = HybridSearcher::new(corpus.connection(), true);

    let query_emb = make_semantic_embedding(1.0);
    let results = searcher
      .search("", Some(&query_emb), None, 10)
      .expect("search");

    assert!(!results.is_empty(), "vector-only should return results");
    for result in &results {
      assert!(result.bm25_score.is_none(), "should not have BM25 score");
      assert!(result.vec_score.is_some(), "should have vector score");
    }
  }

  #[test]
  fn semantic_match_slow_computer_finds_startup_fix() {
    let corpus = setup_hybrid_db();
    let searcher = HybridSearcher::new(corpus.connection(), true);

    let slow_query_emb = make_semantic_embedding(1.02);
    let results = searcher
      .search("my computer is slow", Some(&slow_query_emb), None, 5)
      .expect("search");

    assert!(!results.is_empty());
    let found_startup = results
      .iter()
      .any(|r| r.doc_id == "fix-startup" || r.doc_id == "tp-slow");
    assert!(
      found_startup,
      "semantic search should find startup fix for 'slow computer' query, got: {:?}",
      results.iter().map(|r| &r.doc_id).collect::<Vec<_>>()
    );
  }

  #[test]
  fn fusion_config_tunable() {
    let corpus = setup_hybrid_db();

    let config = FusionConfig {
      alpha: 0.9,
      beta: 0.1,
      ..FusionConfig::default()
    };
    let searcher = HybridSearcher::with_config(corpus.connection(), true, config);

    let query_emb = make_semantic_embedding(1.0);
    let results = searcher
      .search("startup", Some(&query_emb), None, 10)
      .expect("search");

    assert!(!results.is_empty(), "custom config should still work");
  }

  #[test]
  fn vec_unavailable_degrades_to_bm25() {
    let corpus = setup_hybrid_db();
    let searcher = HybridSearcher::new(corpus.connection(), false);

    let query_emb = make_semantic_embedding(1.0);
    let results = searcher
      .search("startup", Some(&query_emb), None, 10)
      .expect("search");

    assert!(!results.is_empty(), "should degrade to BM25");
    for result in &results {
      assert!(
        result.vec_score.is_none(),
        "should not have vec score when vec unavailable"
      );
    }
  }

  #[test]
  fn search_for_diagnosis_convenience() {
    let corpus = setup_hybrid_db();
    let searcher = HybridSearcher::new(corpus.connection(), true);

    let query_emb = make_semantic_embedding(1.0);
    let results = searcher
      .search_for_diagnosis(
        &["slow boot".to_string(), "computer sluggish".to_string()],
        Some(&query_emb),
        "windows",
      )
      .expect("search");

    assert!(
      !results.is_empty(),
      "diagnosis search should return results"
    );
  }

  #[test]
  fn empty_symptoms_returns_empty() {
    let corpus = setup_hybrid_db();
    let searcher = HybridSearcher::new(corpus.connection(), true);

    let results = searcher
      .search_for_diagnosis(&[], None, "windows")
      .expect("search");

    assert!(results.is_empty());
  }

  #[test]
  fn search_for_diagnosis_blocks_fts5_injection() {
    let corpus = setup_hybrid_db();
    let searcher = HybridSearcher::new(corpus.connection(), true);
    let query_emb = make_semantic_embedding(1.0);
    let malicious = vec![
      "slow boot".to_string(),
      "C:\\Windows\\System32:foo \"unterminated".to_string(),
      "NEAR/3 (description:secret*) NOT".to_string(),
    ];
    let results = searcher
      .search_for_diagnosis(&malicious, Some(&query_emb), "windows")
      .expect("malicious symptoms must not fail FTS5 in hybrid search");
    assert!(!results.is_empty());
  }
}
