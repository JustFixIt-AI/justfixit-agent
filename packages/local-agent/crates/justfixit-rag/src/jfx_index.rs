//! SRCH-01: Index JFX package manifests' problem signatures into FTS5.
//!
//! JFX packages (the certified-fix repository) carry the problem they fix in
//! their `metadata` (name, description, category, platform, tags) and
//! `diagnostics.detection_rules`. This module parses those manifests and
//! populates the `signatures_fts` table so the `DiagnosticRouter` can do an
//! error-code / symptom direct lookup against the local package index BEFORE
//! falling back to LLM diagnosis (SRCH-02).

use std::path::Path;

use serde::Deserialize;
use tracing::{info, warn};

use crate::corpus::CorpusBuilder;
use crate::embed::Embedder;
use crate::error::{RagError, Result};
use crate::types::{DocType, SignatureDocument};
use crate::vec;

/// Minimal view over a JFX package manifest — only the fields needed to derive
/// a problem signature. Extra manifest fields (execution, rollback, etc.) are
/// ignored.
#[derive(Debug, Clone, Deserialize)]
pub struct JfxPackageManifest {
  pub package_id: String,
  #[serde(default)]
  pub metadata: JfxMetadata,
  #[serde(default)]
  pub diagnostics: JfxDiagnostics,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct JfxMetadata {
  #[serde(default)]
  pub name: String,
  #[serde(default)]
  pub description: String,
  #[serde(default)]
  pub category: String,
  #[serde(default)]
  pub platform: Vec<String>,
  #[serde(default)]
  pub tags: Vec<String>,
  /// SRCH-04: CPU architectures this package targets (e.g. `["x86_64", "aarch64"]`).
  /// Empty means "all" — universal package, matches every agent architecture.
  /// Mirrors the semantics of `cache/version.rs::targets_platform`.
  #[serde(default)]
  pub arch: Vec<String>,
  /// SRCH-04: OS-version constraint (e.g. ">=13.0", ">=10.0,<12.0").
  /// `None` / absent means unconstrained — matches any OS version.
  #[serde(default)]
  pub os_version: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct JfxDiagnostics {
  #[serde(default)]
  pub detection_rules: Vec<String>,
}

impl JfxPackageManifest {
  /// Convert this manifest into one `SignatureDocument` per platform.
  ///
  /// The FTS5 signature row carries:
  /// - `error_code`: the package id (the stable, directly-lookupable key)
  /// - `symptoms`: name + description + tags + detection rules (the searchable
  ///   problem signature)
  /// - `fix_package_id`: the package id (what the router returns to execute)
  /// - `platform` / `category`: filterable facets
  ///
  /// Packages with no platform listed produce a single `any`-platform row so
  /// they remain discoverable.
  #[must_use]
  pub fn to_signatures(&self) -> Vec<SignatureDocument> {
    let symptoms = self.symptom_text();
    let platforms: Vec<String> = if self.metadata.platform.is_empty() {
      vec!["any".to_string()]
    } else {
      self.metadata.platform.clone()
    };

    // SRCH-04: arch — empty list means "all" (universal, backward compatible).
    // When multiple arches are listed, emit one arch string joined with "," so
    // the FTS filter can match on individual tokens. A package targeting
    // ["x86_64","aarch64"] is stored as "x86_64,aarch64"; the WHERE filter
    // uses LIKE '%arch%' OR arch='all'. For the common single-arch case the
    // value is just "x86_64" or "aarch64" with no join needed.
    let arch = if self.metadata.arch.is_empty() {
      "all".to_string()
    } else if self.metadata.arch.len() == 1 {
      self.metadata.arch[0].clone()
    } else {
      self.metadata.arch.join(",")
    };

    let os_version = self.metadata.os_version.clone();

    platforms
      .into_iter()
      .map(|platform| SignatureDocument {
        id: format!("sig:{}:{platform}", self.package_id),
        error_code: self.package_id.clone(),
        symptoms: symptoms.clone(),
        fix_package_id: self.package_id.clone(),
        platform,
        category: self.metadata.category.clone(),
        frequency: 0,
        arch: arch.clone(),
        os_version: os_version.clone(),
      })
      .collect()
  }

  fn symptom_text(&self) -> String {
    let mut parts: Vec<String> = Vec::new();
    if !self.metadata.name.is_empty() {
      parts.push(self.metadata.name.clone());
    }
    if !self.metadata.description.is_empty() {
      parts.push(self.metadata.description.clone());
    }
    if !self.metadata.category.is_empty() {
      parts.push(self.metadata.category.clone());
    }
    if !self.metadata.tags.is_empty() {
      parts.push(self.metadata.tags.join(" "));
    }
    if !self.diagnostics.detection_rules.is_empty() {
      parts.push(self.diagnostics.detection_rules.join(" "));
    }
    parts.join(" ")
  }
}

/// Parse a single JFX package manifest from a file.
pub fn parse_manifest(path: &Path) -> Result<JfxPackageManifest> {
  let content = std::fs::read_to_string(path)?;
  let manifest: JfxPackageManifest = serde_json::from_str(&content)?;
  if manifest.package_id.is_empty() {
    return Err(RagError::Index(format!(
      "manifest {} has no package_id",
      path.display()
    )));
  }
  Ok(manifest)
}

/// True if `path` is a JFX package manifest file (`.jfx`, or a package `.json`).
///
/// Skips CDN/bootstrap index files that live next to packages in the cache:
/// `catalog.json` (agent/CDN package index) and `manifest.json` (desktop
/// bootstrap manifest). Those are **different artifacts** from JFX package
/// manifests — the website `packages/website/src/data/catalog.json` schema is
/// also unrelated and must never be migrated into JFX `package_id` rows.
/// Indexing them previously warned as "malformed JFX manifest" (missing
/// `package_id`). Committed fixtures under `fixtures/packages/*.json` still
/// qualify (basename is the package id, not catalog/manifest).
fn is_manifest_file(path: &Path) -> bool {
  let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
    return false;
  };
  if name == "catalog.json" || name == "manifest.json" {
    return false;
  }
  path
    .extension()
    .and_then(|e| e.to_str())
    .is_some_and(|e| e == "json" || e == "jfx")
}

/// SRCH-01: Index the problem signatures of every JFX package manifest found
/// under `packages_dir` (recursively) into the corpus `signatures_fts` table.
///
/// Recurses into subdirectories so it works against both the flat fixtures
/// layout (`fixtures/packages/*.json`) and the runtime package-cache layout
/// (`cache/<tier>/<domain>/<pkg>/<version>.jfx`). Returns the number of
/// signature rows inserted. Malformed manifests are logged and skipped rather
/// than aborting the whole build, so one bad package can't take down the index.
pub fn index_jfx_packages(corpus: &CorpusBuilder, packages_dir: &Path) -> Result<usize> {
  let mut inserted = 0;
  index_dir_recursive(corpus, packages_dir, &mut inserted)?;
  info!(inserted, dir = %packages_dir.display(), "indexed JFX problem signatures");
  Ok(inserted)
}

/// SRCH-03: Populate the sqlite-vec `signatures_vec` table with one embedding
/// per JFX package problem signature.
///
/// The vector is computed from the SAME manifest text that SRCH-01 indexes into
/// FTS5 (name + description + tags + detection rules).
///
/// The doc_id of each embedding matches the FTS signature row id
/// (`sig:<package_id>:<platform>`) so the hybrid searcher fuses the lexical and
/// semantic hits for the same package. Requires the vec tables to already exist
/// (`vec::create_vec_tables`). Returns the number of embeddings inserted.
pub fn index_jfx_embeddings(
  corpus: &CorpusBuilder,
  packages_dir: &Path,
  embedder: &dyn Embedder,
) -> Result<usize> {
  let mut inserted = 0;
  embed_dir_recursive(corpus, packages_dir, embedder, &mut inserted)?;
  info!(inserted, dir = %packages_dir.display(), "embedded JFX problem signatures");
  Ok(inserted)
}

fn embed_dir_recursive(
  corpus: &CorpusBuilder,
  dir: &Path,
  embedder: &dyn Embedder,
  inserted: &mut usize,
) -> Result<()> {
  for entry in std::fs::read_dir(dir)?.flatten() {
    let path = entry.path();
    if path.is_dir() {
      embed_dir_recursive(corpus, &path, embedder, inserted)?;
      continue;
    }
    if !is_manifest_file(&path) {
      continue;
    }
    match parse_manifest(&path) {
      Ok(manifest) => {
        let text = manifest.symptom_text();
        if text.is_empty() {
          continue;
        }
        let embedding = embedder.embed(&text)?;
        for sig in manifest.to_signatures() {
          vec::insert_embedding(corpus.connection(), DocType::Signature, &sig.id, &embedding)?;
          *inserted += 1;
        }
      }
      Err(e) => {
        warn!(path = %path.display(), error = %e, "skipping malformed JFX manifest for embedding");
      }
    }
  }
  Ok(())
}

fn index_dir_recursive(corpus: &CorpusBuilder, dir: &Path, inserted: &mut usize) -> Result<()> {
  for entry in std::fs::read_dir(dir)?.flatten() {
    let path = entry.path();
    if path.is_dir() {
      index_dir_recursive(corpus, &path, inserted)?;
      continue;
    }
    if !is_manifest_file(&path) {
      continue;
    }
    match parse_manifest(&path) {
      Ok(manifest) => {
        for sig in manifest.to_signatures() {
          corpus.insert_signature(&sig)?;
          *inserted += 1;
        }
      }
      Err(e) => {
        warn!(path = %path.display(), error = %e, "skipping malformed JFX manifest");
      }
    }
  }
  Ok(())
}

/// SRCH-01: Build (or rebuild) an on-disk FTS5 JFX index at `db_path` from the
/// committed JFX package manifests in `packages_dir`.
///
/// This is the real, callable entry point the agent uses on startup to ensure
/// the local package index exists before routing. It rebuilds from scratch so
/// the index always reflects the current package set.
///
/// Delegates to `build_jfx_index_with_embedder` with `None` for backward
/// compatibility — FTS5-only, no vector tables created.
pub fn build_jfx_index(db_path: &Path, packages_dir: &Path) -> Result<usize> {
  build_jfx_index_with_embedder(db_path, packages_dir, None)
}

/// SRCH-03: Build (or rebuild) an on-disk JFX index at `db_path` with an
/// optional semantic stage.
///
/// When `embedder` is `Some`, this function:
/// 1. Rebuilds the FTS5 signatures (same as `build_jfx_index`).
/// 2. Initialises the sqlite-vec extension and creates the `signatures_vec`
///    virtual table.
/// 3. Calls `index_jfx_embeddings` to populate one 768-dim embedding per
///    signature row, with doc_ids aligned to the FTS row ids so the hybrid
///    searcher can fuse lexical and vector hits.
///
/// When `embedder` is `None`, only the FTS5 index is built (identical to
/// calling `build_jfx_index` directly). The caller in the agent decides the
/// fallback: embedding failure when an embedder IS supplied propagates as an
/// error so the caller can degrade gracefully. Returns the FTS signature count.
pub fn build_jfx_index_with_embedder(
  db_path: &Path,
  packages_dir: &Path,
  embedder: Option<&dyn Embedder>,
) -> Result<usize> {
  // sqlite3_auto_extension only applies to connections opened AFTER
  // registration — it must run before CorpusBuilder::open, not after.
  // Registering it here (before the connection exists) previously happened
  // after `open()`, so the vec0 module was never loaded into this specific
  // connection and every real (non-test) call hit "no such module: vec0".
  if embedder.is_some() {
    vec::init_vec_extension();
  }

  let corpus = CorpusBuilder::open(db_path)?;
  corpus.rebuild()?;
  let fts_count = index_jfx_packages(&corpus, packages_dir)?;

  if let Some(emb) = embedder {
    vec::create_vec_tables(corpus.connection())?;
    index_jfx_embeddings(&corpus, packages_dir, emb)?;
  }

  Ok(fts_count)
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::fts::{FtsSearcher, SearchQuery};
  use crate::hybrid::HybridSearcher;
  use crate::types::DocType;
  use crate::vec;

  /// Path to the committed JFX package fixtures, relative to this crate.
  fn fixtures_packages_dir() -> std::path::PathBuf {
    use std::path::Path;
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../fixtures/packages")
  }

  /// SRCH-03: deterministic embedder over the manifest text — same text yields
  /// the same vector, so a vector built from a package's symptom text is an
  /// exact (distance-0) neighbour of a query embedded from the same text.
  struct IdentityEmbedder;
  impl Embedder for IdentityEmbedder {
    #[allow(clippy::cast_precision_loss)]
    fn embed(&self, text: &str) -> Result<Vec<f32>> {
      let seed = (text.len() % 97) as f32;
      Ok(
        (0..768)
          .map(|i| (i as f32).mul_add(0.0001, seed).sin())
          .collect(),
      )
    }
  }

  #[test]
  fn index_jfx_embeddings_populates_signature_vectors() {
    vec::init_vec_extension();
    let corpus = CorpusBuilder::open_in_memory().expect("open");
    vec::create_vec_tables(corpus.connection()).expect("vec tables");
    index_jfx_packages(&corpus, &fixtures_packages_dir()).expect("index fts");

    let embedded =
      index_jfx_embeddings(&corpus, &fixtures_packages_dir(), &IdentityEmbedder).expect("embed");
    assert!(
      embedded >= 35,
      "expected at least 35 embeddings, got {embedded}"
    );

    // The embedding doc_ids must align with the FTS signature row ids so the
    // hybrid searcher fuses them. A hybrid search with a query embedding should
    // therefore return at least one result carrying a vector score.
    let searcher = HybridSearcher::new(corpus.connection(), true);
    let q_emb = IdentityEmbedder.embed("anything").expect("embed query");
    let results = searcher
      .search("dns", Some(&q_emb), None, 10)
      .expect("hybrid search");
    assert!(!results.is_empty(), "hybrid search should return results");
    assert!(
      results.iter().any(|r| r.vec_score.is_some()),
      "at least one result should carry a vector score from the JFX embeddings"
    );
  }

  #[test]
  fn fixtures_dir_exists() {
    let dir = fixtures_packages_dir();
    assert!(
      dir.is_dir(),
      "expected JFX package fixtures at {}",
      dir.display()
    );
  }

  #[test]
  fn index_skips_catalog_and_manifest_json_without_treating_as_jfx() {
    let tmp = tempfile::TempDir::new().expect("temp dir");
    // Non-JFX index files that previously warned as malformed (no package_id).
    std::fs::write(
      tmp.path().join("catalog.json"),
      r#"{"schema_version":1,"packages":{}}"#,
    )
    .expect("write catalog.json");
    std::fs::write(
      tmp.path().join("manifest.json"),
      r#"{"schema_version":1,"version":"0.1.2"}"#,
    )
    .expect("write manifest.json");
    // A real package sibling should still index.
    std::fs::write(
      tmp.path().join("com.test.skip-siblings.jfx"),
      r#"{
        "package_id": "com.test.skip-siblings",
        "metadata": {
          "name": "Skip siblings",
          "description": "Proves catalog/manifest JSON are ignored",
          "category": "test",
          "platform": ["macos"],
          "tags": ["test"]
        },
        "diagnostics": { "detection_rules": [] }
      }"#,
    )
    .expect("write package jfx");

    let corpus = CorpusBuilder::open_in_memory().expect("open");
    let inserted = index_jfx_packages(&corpus, tmp.path()).expect("index");
    assert_eq!(
      inserted, 1,
      "only the .jfx package should be indexed; catalog.json/manifest.json must be skipped"
    );
    assert!(
      !is_manifest_file(&tmp.path().join("catalog.json")),
      "catalog.json must not be treated as a JFX package manifest"
    );
    assert!(
      !is_manifest_file(&tmp.path().join("manifest.json")),
      "manifest.json must not be treated as a JFX package manifest"
    );
    assert!(is_manifest_file(
      &tmp.path().join("com.test.skip-siblings.jfx")
    ));
  }

  #[test]
  fn manifest_to_signature_carries_problem_signature() {
    let manifest = JfxPackageManifest {
      package_id: "com.generic.dns-cache.flush".into(),
      metadata: JfxMetadata {
        name: "Flush DNS Cache".into(),
        description: "Flushes the DNS resolver cache so websites resolve".into(),
        category: "network".into(),
        platform: vec!["windows".into(), "macos".into()],
        tags: vec!["dns".into(), "flush".into(), "connectivity".into()],
        arch: vec![],
        os_version: None,
      },
      diagnostics: JfxDiagnostics {
        detection_rules: vec!["CHECK_DNS resolves 'www.google.com' == false".into()],
      },
    };
    let sigs = manifest.to_signatures();
    assert_eq!(sigs.len(), 2, "one signature per platform");
    assert_eq!(sigs[0].error_code, "com.generic.dns-cache.flush");
    assert_eq!(sigs[0].fix_package_id, "com.generic.dns-cache.flush");
    assert!(sigs[0].symptoms.contains("dns"));
    assert!(sigs[0].symptoms.contains("CHECK_DNS"));
    assert_eq!(sigs[0].platform, "windows");
    assert_eq!(sigs[1].platform, "macos");
  }

  #[test]
  fn index_jfx_packages_populates_signatures() {
    let corpus = CorpusBuilder::open_in_memory().expect("open");
    let count = index_jfx_packages(&corpus, &fixtures_packages_dir()).expect("index");
    assert!(
      count >= 35,
      "expected at least 35 signature rows, got {count}"
    );

    let stats = corpus.corpus_stats().expect("stats");
    assert_eq!(
      stats.signatures, count as u64,
      "all inserted rows should be signatures"
    );
  }

  #[test]
  fn indexed_signatures_are_searchable_by_symptom() {
    let corpus = CorpusBuilder::open_in_memory().expect("open");
    index_jfx_packages(&corpus, &fixtures_packages_dir()).expect("index");

    let searcher = FtsSearcher::new(corpus.connection());
    let query = SearchQuery {
      query: "DNS flush".into(),
      doc_types: Some(vec![DocType::Signature]),
      platform: None,
      arch: None,
      os_version: None,
      limit: 10,
    };
    let results = searcher.search(&query).expect("search");
    assert!(
      !results.is_empty(),
      "DNS flush symptom should match an indexed JFX signature"
    );
    let has_dns_package = results.iter().any(|r| {
      r.metadata
        .get("fix_package_id")
        .and_then(|v| v.as_str())
        .is_some_and(|s| s.contains("dns"))
    });
    assert!(
      has_dns_package,
      "top results should include a dns fix package"
    );
  }

  #[test]
  fn index_contains_expected_package_id_as_error_code() {
    let corpus = CorpusBuilder::open_in_memory().expect("open");
    index_jfx_packages(&corpus, &fixtures_packages_dir()).expect("index");

    // SRCH-01: direct error-code lookup — query the index for the package id.
    let searcher = FtsSearcher::new(corpus.connection());
    let query = SearchQuery {
      query: "\"com.generic.dns-cache.flush\"".into(),
      doc_types: Some(vec![DocType::Signature]),
      platform: None,
      arch: None,
      os_version: None,
      limit: 5,
    };
    let results = searcher.search(&query).expect("search");
    assert!(
      results.iter().any(|r| {
        r.metadata.get("error_code").and_then(|v| v.as_str()) == Some("com.generic.dns-cache.flush")
      }),
      "indexed signatures should be directly lookupable by package id error_code"
    );
  }

  #[test]
  fn build_jfx_index_on_disk_round_trips() {
    let tmp = tempfile::TempDir::new().expect("temp dir");
    let db_path = tmp.path().join("jfx-index.db");
    let count = build_jfx_index(&db_path, &fixtures_packages_dir()).expect("build");
    assert!(count >= 35);
    assert!(db_path.exists(), "on-disk index db should be created");

    // Reopen and confirm the signatures persisted.
    let reopened = CorpusBuilder::open(&db_path).expect("reopen");
    let stats = reopened.corpus_stats().expect("stats");
    assert_eq!(stats.signatures, count as u64);
  }

  #[test]
  fn build_jfx_index_is_idempotent() {
    let tmp = tempfile::TempDir::new().expect("temp dir");
    let db_path = tmp.path().join("jfx-index.db");
    let first = build_jfx_index(&db_path, &fixtures_packages_dir()).expect("build 1");
    let second = build_jfx_index(&db_path, &fixtures_packages_dir()).expect("build 2");
    assert_eq!(first, second, "rebuild should be idempotent");
    let reopened = CorpusBuilder::open(&db_path).expect("reopen");
    assert_eq!(
      reopened.corpus_stats().expect("stats").signatures,
      second as u64
    );
  }

  // ── SRCH-04: arch + os_version on JfxMetadata / SignatureDocument ──────────

  /// SRCH-04: a manifest with `metadata.arch = ["x86_64"]` produces a
  /// SignatureDocument with arch "x86_64".
  #[test]
  fn manifest_with_arch_list_produces_arch_in_signature() {
    let manifest = JfxPackageManifest {
      package_id: "com.test.arch-specific".into(),
      metadata: JfxMetadata {
        name: "Arch Test".into(),
        description: "Only for x86_64".into(),
        category: "test".into(),
        platform: vec!["linux".into()],
        tags: vec![],
        arch: vec!["x86_64".into()],
        os_version: None,
      },
      diagnostics: JfxDiagnostics {
        detection_rules: vec![],
      },
    };
    let sigs = manifest.to_signatures();
    assert_eq!(sigs.len(), 1);
    assert_eq!(sigs[0].arch, "x86_64", "arch must be x86_64");
  }

  /// SRCH-04: a manifest with NO arch field produces arch "all" (backward compat).
  #[test]
  fn manifest_without_arch_defaults_to_all() {
    let manifest = JfxPackageManifest {
      package_id: "com.test.no-arch".into(),
      metadata: JfxMetadata {
        name: "No Arch".into(),
        description: "Universal package".into(),
        category: "test".into(),
        platform: vec!["macos".into()],
        tags: vec![],
        arch: vec![],
        os_version: None,
      },
      diagnostics: JfxDiagnostics {
        detection_rules: vec![],
      },
    };
    let sigs = manifest.to_signatures();
    assert_eq!(sigs.len(), 1);
    assert_eq!(sigs[0].arch, "all", "absent arch must default to 'all'");
  }

  /// SRCH-04: a manifest with os_version round-trips into the signature record.
  #[test]
  fn manifest_os_version_round_trips() {
    let manifest = JfxPackageManifest {
      package_id: "com.test.versioned".into(),
      metadata: JfxMetadata {
        name: "Versioned".into(),
        description: "Requires macOS 13+".into(),
        category: "test".into(),
        platform: vec!["macos".into()],
        tags: vec![],
        arch: vec![],
        os_version: Some(">=13.0".into()),
      },
      diagnostics: JfxDiagnostics {
        detection_rules: vec![],
      },
    };
    let sigs = manifest.to_signatures();
    assert_eq!(sigs.len(), 1);
    assert_eq!(
      sigs[0].os_version.as_deref(),
      Some(">=13.0"),
      "os_version must round-trip"
    );
  }

  /// SRCH-04: a manifest with no os_version leaves os_version None/empty in the
  /// signature (unconstrained — matches every agent).
  #[test]
  fn manifest_without_os_version_is_unconstrained() {
    let manifest = JfxPackageManifest {
      package_id: "com.test.no-os-ver".into(),
      metadata: JfxMetadata {
        name: "Unconstrained".into(),
        description: "Works on any OS version".into(),
        category: "test".into(),
        platform: vec!["windows".into()],
        tags: vec![],
        arch: vec![],
        os_version: None,
      },
      diagnostics: JfxDiagnostics {
        detection_rules: vec![],
      },
    };
    let sigs = manifest.to_signatures();
    assert_eq!(sigs.len(), 1);
    assert!(
      sigs[0].os_version.is_none(),
      "absent os_version must be None (unconstrained)"
    );
  }

  /// SRCH-04: signatures_fts schema must contain arch + os_version columns.
  #[test]
  fn signatures_fts_schema_contains_arch_and_os_version() {
    use crate::schema::create_tables;
    let conn = rusqlite::Connection::open_in_memory().expect("open");
    create_tables(&conn).expect("create tables");
    let sql: String = conn
      .query_row(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='signatures_fts'",
        [],
        |row| row.get(0),
      )
      .expect("get schema");
    assert!(
      sql.contains("arch"),
      "signatures_fts schema must contain 'arch'; got: {sql}"
    );
    assert!(
      sql.contains("os_version"),
      "signatures_fts schema must contain 'os_version'; got: {sql}"
    );
  }

  // ── SRCH-03: build_jfx_index_with_embedder ──────────────────────────────

  /// SRCH-03: build the index with a deterministic embedder; assert vec tables
  /// are populated (>=35) AND a hybrid search with a query embedding returns a
  /// result carrying a vector score — proving the semantic stage is wired.
  #[test]
  fn build_jfx_index_with_embedder_populates_vectors() {
    vec::init_vec_extension();
    let tmp = tempfile::TempDir::new().expect("temp dir");
    let db_path = tmp.path().join("jfx-index-semantic.db");

    let count =
      build_jfx_index_with_embedder(&db_path, &fixtures_packages_dir(), Some(&IdentityEmbedder))
        .expect("build with embedder");
    assert!(
      count >= 35,
      "expected at least 35 FTS signature rows, got {count}"
    );

    // Vec tables must be populated — open the corpus and run a hybrid search.
    let corpus = CorpusBuilder::open(&db_path).expect("reopen");
    let searcher = HybridSearcher::new(corpus.connection(), true);
    let q_emb = IdentityEmbedder.embed("dns network").expect("embed query");
    let results = searcher
      .search("dns", Some(&q_emb), None, 10)
      .expect("hybrid search");
    assert!(
      !results.is_empty(),
      "hybrid search should return results after build_jfx_index_with_embedder"
    );
    assert!(
      results.iter().any(|r| r.vec_score.is_some()),
      "at least one result must carry a vector score (semantic stage is live)"
    );
  }

  /// SRCH-03: build the index with NO embedder (None); assert FTS signature rows
  /// are still inserted and no error is returned — FTS5-only path must still work.
  #[test]
  fn build_jfx_index_with_embedder_fts_only_when_none() {
    let tmp = tempfile::TempDir::new().expect("temp dir");
    let db_path = tmp.path().join("jfx-index-fts-only.db");

    let count = build_jfx_index_with_embedder(&db_path, &fixtures_packages_dir(), None)
      .expect("build without embedder should succeed");
    assert!(
      count >= 35,
      "expected at least 35 FTS signature rows with no embedder, got {count}"
    );

    // FTS rows must be searchable.
    let corpus = CorpusBuilder::open(&db_path).expect("reopen");
    let stats = corpus.corpus_stats().expect("stats");
    assert_eq!(
      stats.signatures, count as u64,
      "all rows must be signatures"
    );
  }
}
