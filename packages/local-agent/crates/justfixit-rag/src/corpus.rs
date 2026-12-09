use std::path::Path;

use rusqlite::Connection;

use crate::error::Result;
use crate::schema;
use crate::types::{
  CorpusStats, FixDocument, OutcomeDocument, ResearchDocument, SignatureDocument,
  TrainingPairDocument, VersionMappingDocument,
};

#[derive(Debug)]
pub struct CorpusBuilder {
  conn: Connection,
}

impl CorpusBuilder {
  pub fn open(path: &Path) -> Result<Self> {
    let conn = Connection::open(path)?;
    conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;")?;
    schema::create_tables(&conn)?;
    Ok(Self { conn })
  }

  /// Open an existing corpus database strictly read-only (never creating a
  /// missing file or initializing a truncated 0-byte file), verify SQLite
  /// structural integrity via `PRAGMA quick_check(1)`, and verify the expected
  /// FTS5 corpus tables via [`Self::corpus_stats`].
  pub fn verify_readonly_integrity(path: &Path) -> Result<CorpusStats> {
    let flags =
      rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)?;
    let check: String = conn.query_row("PRAGMA quick_check(1)", [], |r| r.get(0))?;
    if !check.eq_ignore_ascii_case("ok") {
      return Err(crate::error::RagError::Index(format!(
        "SQLite integrity check failed: {check}"
      )));
    }
    let builder = Self { conn };
    builder.corpus_stats()
  }

  /// Flush all WAL frames into the main SQLite database file and switch it to
  /// `journal_mode=DELETE` so the database is a clean single-file artifact with
  /// no `-wal`/`-shm` sidecars before atomic rename or read-only inspection.
  pub fn checkpoint_and_finalize_single_file(path: &Path) -> Result<()> {
    let conn = Connection::open(path)?;
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode=DELETE;")?;
    Ok(())
  }

  pub fn open_in_memory() -> Result<Self> {
    let conn = Connection::open_in_memory()?;
    schema::create_tables(&conn)?;
    Ok(Self { conn })
  }

  #[must_use]
  pub const fn connection(&self) -> &Connection {
    &self.conn
  }

  pub fn insert_fix(&self, doc: &FixDocument) -> Result<()> {
    self.conn.execute(
            "INSERT INTO fixes_fts (id, name, description, category, platform, steps) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![doc.id, doc.name, doc.description, doc.category, doc.platform, doc.steps],
        )?;
    self.upsert_meta("fix", &doc.id)?;
    Ok(())
  }

  pub fn insert_outcome(&self, doc: &OutcomeDocument) -> Result<()> {
    let success_text = if doc.success { "success" } else { "failure" };
    self.conn.execute(
            "INSERT INTO outcomes_fts (id, problem, fix_id, model, success_text, chain_metadata) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![doc.id, doc.problem, doc.fix_id, doc.model, success_text, doc.chain_metadata],
        )?;
    self.upsert_meta("outcome", &doc.id)?;
    Ok(())
  }

  pub fn insert_training_pair(&self, doc: &TrainingPairDocument) -> Result<()> {
    self.conn.execute(
      "INSERT INTO training_pairs_fts (id, problem, symptoms, resolution) VALUES (?1, ?2, ?3, ?4)",
      rusqlite::params![doc.id, doc.problem, doc.symptoms, doc.resolution],
    )?;
    self.upsert_meta("training_pair", &doc.id)?;
    Ok(())
  }

  pub fn insert_signature(&self, doc: &SignatureDocument) -> Result<()> {
    self.conn.execute(
            "INSERT INTO signatures_fts (id, error_code, symptoms, fix_package_id, platform, category, arch, os_version) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            rusqlite::params![
                doc.id, doc.error_code, doc.symptoms, doc.fix_package_id,
                doc.platform, doc.category, doc.arch,
                doc.os_version.as_deref().unwrap_or("")
            ],
        )?;
    self.upsert_meta("signature", &doc.id)?;
    Ok(())
  }

  pub fn insert_version_mapping(&self, doc: &VersionMappingDocument) -> Result<()> {
    self.conn.execute(
            "INSERT INTO version_mappings_fts (id, app_name, version, known_conflicts, fix_ids) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![doc.id, doc.app_name, doc.version, doc.known_conflicts, doc.fix_ids],
        )?;
    self.upsert_meta("version_mapping", &doc.id)?;
    Ok(())
  }

  pub fn insert_research(&self, doc: &ResearchDocument) -> Result<()> {
    self.conn.execute(
            "INSERT INTO research_fts (id, title, content_text, category, source_file) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![doc.id, doc.title, doc.content, doc.category, doc.source_file],
        )?;
    self.upsert_meta("research", &doc.id)?;
    Ok(())
  }

  pub fn corpus_stats(&self) -> Result<CorpusStats> {
    let count = |table: &str| -> Result<u64> {
      let query = format!("SELECT COUNT(*) FROM {table}");
      let c: u64 = self.conn.query_row(&query, [], |row| row.get(0))?;
      Ok(c)
    };

    Ok(CorpusStats {
      fixes: count("fixes_fts")?,
      outcomes: count("outcomes_fts")?,
      training_pairs: count("training_pairs_fts")?,
      signatures: count("signatures_fts")?,
      version_mappings: count("version_mappings_fts")?,
      research: count("research_fts")?,
    })
  }

  pub fn rebuild(&self) -> Result<()> {
    schema::drop_fts_tables(&self.conn)?;
    schema::create_tables(&self.conn)?;
    Ok(())
  }

  fn upsert_meta(&self, doc_type: &str, doc_id: &str) -> Result<()> {
    self.conn.execute(
            "INSERT OR REPLACE INTO corpus_meta (doc_type, doc_id, inserted_at) VALUES (?1, ?2, datetime('now'))",
            rusqlite::params![doc_type, doc_id],
        )?;
    Ok(())
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn sample_fix() -> FixDocument {
    FixDocument {
      id: "com.justfixit.macos.network.flush-dns".into(),
      name: "Flush DNS Cache".into(),
      description: "Clears the DNS resolver cache to fix DNS lookup failures".into(),
      category: "network".into(),
      platform: "macos".into(),
      detection: "dig example.com".into(),
      steps: "sudo dscacheutil -flushcache && sudo killall -HUP mDNSResponder".into(),
      risk_level: "low".into(),
      rollback: "DNS cache rebuilds automatically".into(),
    }
  }

  fn sample_outcome() -> OutcomeDocument {
    OutcomeDocument {
      id: "outcome-001".into(),
      problem: "DNS not resolving".into(),
      fix_id: "com.justfixit.macos.network.flush-dns".into(),
      model: "gemma4".into(),
      success: true,
      duration_secs: 2.5,
      timestamp: "2026-04-01T12:00:00Z".into(),
      chain_metadata: String::new(),
    }
  }

  fn sample_training_pair() -> TrainingPairDocument {
    TrainingPairDocument {
      id: "tp-001".into(),
      problem: "Websites not loading but internet connected".into(),
      fix_id: "com.justfixit.macos.network.flush-dns".into(),
      symptoms: "DNS failure, ERR_NAME_NOT_RESOLVED, slow browsing".into(),
      resolution: "Flushed DNS cache, resolved immediately".into(),
    }
  }

  fn sample_signature() -> SignatureDocument {
    SignatureDocument {
      id: "sig-001".into(),
      error_code: "ERR_NAME_NOT_RESOLVED".into(),
      symptoms: "DNS failure, cannot resolve hostnames".into(),
      fix_package_id: "com.justfixit.macos.network.flush-dns".into(),
      platform: "macos".into(),
      category: "network".into(),
      frequency: 150,
      arch: "all".into(),
      os_version: None,
    }
  }

  fn sample_version_mapping() -> VersionMappingDocument {
    VersionMappingDocument {
      id: "vm-001".into(),
      app_name: "Safari".into(),
      version: "17.2".into(),
      known_conflicts: "DNS cache corruption after update".into(),
      fix_ids: "com.justfixit.macos.network.flush-dns".into(),
    }
  }

  fn sample_research() -> ResearchDocument {
    ResearchDocument {
            id: "research-001".into(),
            title: "DNS Resolution Failures on macOS Sonoma".into(),
            content: "macOS Sonoma introduced changes to mDNSResponder that can cause DNS cache corruption after system sleep. The recommended fix is to flush the DNS cache.".into(),
            date: "2026-03-15".into(),
            category: "network".into(),
            source_file: "docs/research/dns_sonoma.md".into(),
        }
  }

  #[test]
  fn insert_fix_and_search() {
    let corpus = CorpusBuilder::open_in_memory().expect("open");
    corpus.insert_fix(&sample_fix()).expect("insert fix");

    let count: u64 = corpus
      .connection()
      .query_row("SELECT COUNT(*) FROM fixes_fts", [], |row| row.get(0))
      .expect("count");
    assert_eq!(count, 1);
  }

  #[test]
  fn insert_outcome() {
    let corpus = CorpusBuilder::open_in_memory().expect("open");
    corpus
      .insert_outcome(&sample_outcome())
      .expect("insert outcome");

    let stats = corpus.corpus_stats().expect("stats");
    assert_eq!(stats.outcomes, 1);
  }

  #[test]
  fn insert_training_pair() {
    let corpus = CorpusBuilder::open_in_memory().expect("open");
    corpus
      .insert_training_pair(&sample_training_pair())
      .expect("insert");

    let stats = corpus.corpus_stats().expect("stats");
    assert_eq!(stats.training_pairs, 1);
  }

  #[test]
  fn insert_signature() {
    let corpus = CorpusBuilder::open_in_memory().expect("open");
    corpus
      .insert_signature(&sample_signature())
      .expect("insert");

    let stats = corpus.corpus_stats().expect("stats");
    assert_eq!(stats.signatures, 1);
  }

  #[test]
  fn insert_version_mapping() {
    let corpus = CorpusBuilder::open_in_memory().expect("open");
    corpus
      .insert_version_mapping(&sample_version_mapping())
      .expect("insert");

    let stats = corpus.corpus_stats().expect("stats");
    assert_eq!(stats.version_mappings, 1);
  }

  #[test]
  fn insert_research() {
    let corpus = CorpusBuilder::open_in_memory().expect("open");
    corpus.insert_research(&sample_research()).expect("insert");

    let stats = corpus.corpus_stats().expect("stats");
    assert_eq!(stats.research, 1);
  }

  #[test]
  fn corpus_stats_counts_all_types() {
    let corpus = CorpusBuilder::open_in_memory().expect("open");
    corpus.insert_fix(&sample_fix()).expect("insert fix");
    corpus
      .insert_outcome(&sample_outcome())
      .expect("insert outcome");
    corpus
      .insert_training_pair(&sample_training_pair())
      .expect("insert tp");
    corpus
      .insert_signature(&sample_signature())
      .expect("insert sig");
    corpus
      .insert_version_mapping(&sample_version_mapping())
      .expect("insert vm");
    corpus
      .insert_research(&sample_research())
      .expect("insert research");

    let stats = corpus.corpus_stats().expect("stats");
    assert_eq!(stats.fixes, 1);
    assert_eq!(stats.outcomes, 1);
    assert_eq!(stats.training_pairs, 1);
    assert_eq!(stats.signatures, 1);
    assert_eq!(stats.version_mappings, 1);
    assert_eq!(stats.research, 1);
    assert_eq!(stats.total(), 6);
  }

  #[test]
  fn rebuild_clears_and_recreates() {
    let corpus = CorpusBuilder::open_in_memory().expect("open");
    corpus.insert_fix(&sample_fix()).expect("insert");
    corpus.insert_research(&sample_research()).expect("insert");

    let stats = corpus.corpus_stats().expect("stats");
    assert_eq!(stats.total(), 2);

    corpus.rebuild().expect("rebuild");

    let stats = corpus.corpus_stats().expect("stats");
    assert_eq!(stats.total(), 0);

    // Can insert again after rebuild
    corpus
      .insert_fix(&sample_fix())
      .expect("insert after rebuild");
    let stats = corpus.corpus_stats().expect("stats");
    assert_eq!(stats.fixes, 1);
  }

  #[test]
  fn fix_appears_in_fts5_search() {
    let corpus = CorpusBuilder::open_in_memory().expect("open");
    corpus.insert_fix(&sample_fix()).expect("insert");

    let id: String = corpus
      .connection()
      .query_row(
        "SELECT id FROM fixes_fts WHERE fixes_fts MATCH ?1 ORDER BY rank",
        rusqlite::params!["DNS"],
        |row| row.get(0),
      )
      .expect("search");
    assert_eq!(id, "com.justfixit.macos.network.flush-dns");
  }
}
