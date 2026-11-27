use rusqlite::Connection;

use crate::error::Result;

#[derive(Debug, Clone)]
pub struct FixScore {
  pub fix_id: String,
  pub success_count: u32,
  pub failure_count: u32,
  pub success_rate: f32,
  pub last_outcome_at: Option<String>,
  pub boost_factor: f32,
}

#[derive(Debug)]
pub struct LearningEngine<'a> {
  conn: &'a Connection,
}

impl<'a> LearningEngine<'a> {
  #[must_use]
  pub const fn new(conn: &'a Connection) -> Self {
    Self { conn }
  }

  pub fn fix_success_rate(&self, fix_id: &str) -> Result<FixScore> {
    let success_count: u32 = self
      .conn
      .query_row(
        "SELECT COUNT(*) FROM outcomes_fts WHERE fix_id = ?1 AND success_text = 'success'",
        rusqlite::params![fix_id],
        |row| row.get(0),
      )
      .unwrap_or(0);

    let failure_count: u32 = self
      .conn
      .query_row(
        "SELECT COUNT(*) FROM outcomes_fts WHERE fix_id = ?1 AND success_text = 'failure'",
        rusqlite::params![fix_id],
        |row| row.get(0),
      )
      .unwrap_or(0);

    let total = success_count + failure_count;

    let last_outcome_at: Option<String> = self
            .conn
            .query_row(
                "SELECT MAX(inserted_at) FROM corpus_meta WHERE doc_type = 'outcome' AND doc_id IN (SELECT id FROM outcomes_fts WHERE fix_id = ?1)",
                rusqlite::params![fix_id],
                |row| row.get(0),
            )
            .unwrap_or(None);

    let (success_rate, boost_factor) = if total == 0 {
      (0.0, 0.5)
    } else {
      #[allow(clippy::cast_precision_loss)]
      let rate = success_count as f32 / total as f32;

      let staleness_penalty = last_outcome_at
        .as_deref()
        .and_then(calculate_staleness_penalty)
        .unwrap_or(0.0);

      let boost = rate * (1.0 - staleness_penalty);
      (rate, boost)
    };

    Ok(FixScore {
      fix_id: fix_id.to_string(),
      success_count,
      failure_count,
      success_rate,
      last_outcome_at,
      boost_factor,
    })
  }

  pub fn apply_outcome_weights(&self, results: &mut [crate::fts::SearchResult]) -> Result<()> {
    for result in results.iter_mut() {
      let score = self.fix_success_rate(&result.doc_id)?;

      let demotion = self.get_demotion_factor(&result.doc_id);

      #[allow(clippy::cast_possible_truncation)]
      let combined = f64::from(score.boost_factor) * demotion;
      // BM25 rank is negative (more negative = better). Multiply by
      // combined factor: high factor keeps the score strongly negative
      // (good), low factor pushes it toward zero (bad).
      result.bm25_rank *= combined;
    }

    results.sort_by(|a, b| {
      a.bm25_rank
        .partial_cmp(&b.bm25_rank)
        .unwrap_or(std::cmp::Ordering::Equal)
    });

    Ok(())
  }

  pub fn find_stale_fixes(&self, stale_days: u32, min_success_rate: f32) -> Result<Vec<String>> {
    let mut stmt = self
      .conn
      .prepare("SELECT DISTINCT fix_id FROM outcomes_fts")?;

    let fix_ids: Vec<String> = stmt
      .query_map([], |row| row.get(0))?
      .filter_map(std::result::Result::ok)
      .collect();

    let mut stale = Vec::new();

    for fix_id in &fix_ids {
      let score = self.fix_success_rate(fix_id)?;

      if score.success_rate >= min_success_rate {
        continue;
      }

      let is_old = score
        .last_outcome_at
        .as_deref()
        .is_none_or(|ts| days_since(ts).unwrap_or(0) >= stale_days);

      if is_old {
        stale.push(fix_id.clone());
      }
    }

    Ok(stale)
  }

  pub fn demote_stale_fixes(&self, fix_ids: &[String], demotion_factor: f32) -> Result<u32> {
    let mut count = 0u32;

    for fix_id in fix_ids {
      // Upsert a demotion tracking row for this fix_id
      self.conn.execute(
                "INSERT OR REPLACE INTO corpus_meta (doc_type, doc_id, inserted_at, demotion_factor) VALUES ('fix_demotion', ?1, datetime('now'), ?2)",
                rusqlite::params![fix_id, f64::from(demotion_factor)],
            )?;
      count += 1;
    }

    Ok(count)
  }

  pub fn get_demotion_factor(&self, fix_id: &str) -> f64 {
    self
      .conn
      .query_row(
        "SELECT demotion_factor FROM corpus_meta WHERE doc_type = 'fix_demotion' AND doc_id = ?1",
        rusqlite::params![fix_id],
        |row| row.get(0),
      )
      .unwrap_or(1.0)
  }
}

fn calculate_staleness_penalty(timestamp: &str) -> Option<f32> {
  let days = days_since(timestamp)?;
  #[allow(clippy::cast_precision_loss)]
  let penalty = (days as f32 / 365.0).min(1.0) * 0.3;
  Some(penalty)
}

fn days_since(timestamp: &str) -> Option<u32> {
  // Parse ISO 8601 date from the timestamp (YYYY-MM-DD or full datetime)
  let date_part = &timestamp[..10.min(timestamp.len())];
  let parts: Vec<&str> = date_part.split('-').collect();
  if parts.len() < 3 {
    return None;
  }
  let year: i64 = parts[0].parse().ok()?;
  let month: i64 = parts[1].parse().ok()?;
  let day: i64 = parts[2].parse().ok()?;

  // Julian Day Number approximation
  let jdn = |y: i64, m: i64, d: i64| -> i64 {
    let a = (14 - m) / 12;
    let y2 = y + 4800 - a;
    let m2 = m + 12 * a - 3;
    d + (153 * m2 + 2) / 5 + 365 * y2 + y2 / 4 - y2 / 100 + y2 / 400 - 32045
  };

  let then = jdn(year, month, day);

  // Current date: use SQLite's datetime for consistency isn't available here,
  // so use system time.
  let now = std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .ok()?;
  let now_days = now.as_secs() / 86400;
  // Unix epoch is JDN 2440588
  #[allow(clippy::cast_possible_wrap)]
  let now_jdn = now_days as i64 + 2_440_588;

  let diff = now_jdn - then;
  if diff < 0 {
    return Some(0);
  }
  #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
  Some(diff as u32)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // test code: position assertions on known-present items
#[allow(clippy::items_after_statements)] // use inside test body for local clarity
mod tests {
  use super::*;
  use crate::corpus::CorpusBuilder;
  use crate::types::OutcomeDocument;

  fn corpus_with_outcomes() -> CorpusBuilder {
    let corpus = CorpusBuilder::open_in_memory().expect("open");

    for i in 0..10 {
      corpus
        .insert_outcome(&OutcomeDocument {
          id: format!("out-success-{i}"),
          problem: "DNS not resolving".into(),
          fix_id: "fix-dns".into(),
          model: "gemma4".into(),
          success: true,
          duration_secs: 2.0,
          timestamp: "2026-04-01T12:00:00Z".into(),
          chain_metadata: String::new(),
        })
        .expect("insert");
    }

    for i in 0..8 {
      corpus
        .insert_outcome(&OutcomeDocument {
          id: format!("out-fail-{i}"),
          problem: "Slow boot".into(),
          fix_id: "fix-boot".into(),
          model: "gemma4".into(),
          success: false,
          duration_secs: 5.0,
          timestamp: "2026-04-01T12:00:00Z".into(),
          chain_metadata: String::new(),
        })
        .expect("insert");
    }
    for i in 0..2 {
      corpus
        .insert_outcome(&OutcomeDocument {
          id: format!("out-boot-success-{i}"),
          problem: "Slow boot".into(),
          fix_id: "fix-boot".into(),
          model: "gemma4".into(),
          success: true,
          duration_secs: 3.0,
          timestamp: "2026-04-01T12:00:00Z".into(),
          chain_metadata: String::new(),
        })
        .expect("insert");
    }

    corpus
  }

  #[test]
  fn fix_with_all_successes_gets_boost_1_0() {
    let corpus = corpus_with_outcomes();
    let engine = LearningEngine::new(corpus.connection());
    let score = engine.fix_success_rate("fix-dns").expect("score");
    assert_eq!(score.success_count, 10);
    assert_eq!(score.failure_count, 0);
    assert!((score.success_rate - 1.0).abs() < 0.01);
    assert!(
      score.boost_factor >= 0.7,
      "high success should have boost >= 0.7"
    );
  }

  #[test]
  fn fix_with_mostly_failures_gets_demotion() {
    let corpus = corpus_with_outcomes();
    let engine = LearningEngine::new(corpus.connection());
    let score = engine.fix_success_rate("fix-boot").expect("score");
    assert_eq!(score.success_count, 2);
    assert_eq!(score.failure_count, 8);
    assert!(
      score.boost_factor < 0.5,
      "low success rate should have boost < 0.5"
    );
  }

  #[test]
  fn fix_with_no_outcomes_gets_neutral() {
    let corpus = corpus_with_outcomes();
    let engine = LearningEngine::new(corpus.connection());
    let score = engine.fix_success_rate("fix-nonexistent").expect("score");
    assert_eq!(score.success_count, 0);
    assert_eq!(score.failure_count, 0);
    assert!(
      (score.boost_factor - 0.5).abs() < 0.01,
      "no outcomes should give neutral 0.5"
    );
  }

  #[test]
  fn stale_fix_identified() {
    let corpus = CorpusBuilder::open_in_memory().expect("open");
    corpus
      .insert_outcome(&OutcomeDocument {
        id: "out-old".into(),
        problem: "Old problem".into(),
        fix_id: "fix-old".into(),
        model: "gemma4".into(),
        success: false,
        duration_secs: 1.0,
        timestamp: "2025-01-01T00:00:00Z".into(),
        chain_metadata: String::new(),
      })
      .expect("insert");

    // Backdate the inserted_at to simulate an old outcome
    corpus
      .connection()
      .execute(
        "UPDATE corpus_meta SET inserted_at = '2025-01-01T00:00:00Z' WHERE doc_id = 'out-old'",
        [],
      )
      .expect("backdate");

    let engine = LearningEngine::new(corpus.connection());
    let stale = engine.find_stale_fixes(90, 0.5).expect("find stale");
    assert!(
      stale.contains(&"fix-old".to_string()),
      "old failed fix should be stale"
    );
  }

  #[test]
  fn demote_stale_fixes_updates_meta() {
    let corpus = CorpusBuilder::open_in_memory().expect("open");
    corpus
      .insert_outcome(&OutcomeDocument {
        id: "out-stale".into(),
        problem: "Stale problem".into(),
        fix_id: "fix-stale".into(),
        model: "gemma4".into(),
        success: false,
        duration_secs: 1.0,
        timestamp: "2025-01-01T00:00:00Z".into(),
        chain_metadata: String::new(),
      })
      .expect("insert");

    let engine = LearningEngine::new(corpus.connection());
    let demoted = engine
      .demote_stale_fixes(&["fix-stale".to_string()], 0.2)
      .expect("demote");
    assert_eq!(demoted, 1);

    let factor: f64 = corpus
      .connection()
      .query_row(
        "SELECT demotion_factor FROM corpus_meta WHERE doc_type = 'fix_demotion' AND doc_id = ?1",
        rusqlite::params!["fix-stale"],
        |row| row.get(0),
      )
      .expect("query demotion");
    assert!((factor - 0.2).abs() < 0.01);
  }

  #[test]
  fn outcome_weighted_rank_adjusts_results() {
    let corpus = corpus_with_outcomes();

    // Insert fixes so search can find them
    corpus
      .insert_fix(&crate::types::FixDocument {
        id: "fix-dns".into(),
        name: "Flush DNS".into(),
        description: "Flush DNS cache to resolve lookup failures".into(),
        category: "network".into(),
        platform: "macos".into(),
        detection: "dig".into(),
        steps: "sudo dscacheutil -flushcache".into(),
        risk_level: "low".into(),
        rollback: "auto".into(),
      })
      .expect("insert fix");

    corpus
      .insert_fix(&crate::types::FixDocument {
        id: "fix-boot".into(),
        name: "Reset SMC".into(),
        description: "Reset SMC for slow boot".into(),
        category: "performance".into(),
        platform: "macos".into(),
        detection: "systemsetup".into(),
        steps: "hold power".into(),
        risk_level: "medium".into(),
        rollback: "safe".into(),
      })
      .expect("insert fix");

    use crate::fts::{FtsSearcher, SearchQuery};
    let searcher = FtsSearcher::new(corpus.connection());
    let query = SearchQuery {
      query: "DNS OR boot".into(),
      doc_types: Some(vec![crate::types::DocType::Fix]),
      platform: None,
      arch: None,
      os_version: None,
      limit: 10,
    };
    let mut results = searcher.search(&query).expect("search");
    assert!(results.len() >= 2, "need at least 2 results");

    let engine = LearningEngine::new(corpus.connection());
    engine
      .apply_outcome_weights(&mut results)
      .expect("apply weights");

    // fix-dns has 100% success, fix-boot has 20% -- dns should rank better
    let dns_idx = results.iter().position(|r| r.doc_id == "fix-dns");
    let boot_idx = results.iter().position(|r| r.doc_id == "fix-boot");
    assert!(
      dns_idx.unwrap() < boot_idx.unwrap(),
      "fix-dns (100% success) should rank before fix-boot (20% success)"
    );
  }
}
