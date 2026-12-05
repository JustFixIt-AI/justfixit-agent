use rusqlite::Connection;

use crate::error::{RagError, Result};
use crate::types::DocType;

#[derive(Debug, Clone)]
pub struct SearchResult {
  pub doc_type: DocType,
  pub doc_id: String,
  pub snippet: String,
  pub bm25_rank: f64,
  pub metadata: serde_json::Value,
}

#[derive(Debug, Clone)]
pub struct SearchQuery {
  pub query: String,
  pub doc_types: Option<Vec<DocType>>,
  pub platform: Option<String>,
  /// SRCH-04: CPU architecture of the querying agent (e.g. "x86_64", "aarch64").
  /// When `Some`, signatures whose `arch` does not match AND is not "all" are
  /// excluded. When `None`, no arch filtering is applied (backward compatible).
  pub arch: Option<String>,
  /// SRCH-04: OS version of the querying agent (e.g. "13.4").
  /// When `Some`, signatures with an `os_version` constraint that does not
  /// cover this version are excluded. When `None`, no OS-version filtering.
  pub os_version: Option<String>,
  pub limit: usize,
}

impl Default for SearchQuery {
  fn default() -> Self {
    Self {
      query: String::new(),
      doc_types: None,
      platform: None,
      arch: None,
      os_version: None,
      limit: 10,
    }
  }
}

#[derive(Debug)]
pub struct FtsSearcher<'a> {
  conn: &'a Connection,
}

impl<'a> FtsSearcher<'a> {
  #[must_use]
  pub const fn new(conn: &'a Connection) -> Self {
    Self { conn }
  }

  pub fn search(&self, query: &SearchQuery) -> Result<Vec<SearchResult>> {
    if query.query.is_empty() {
      return Ok(Vec::new());
    }

    let types = query.doc_types.as_deref().unwrap_or(&DocType::ALL);

    let mut all_results = Vec::new();

    for &doc_type in types {
      match self.search_single_table(doc_type, query) {
        Ok(results) => all_results.extend(results),
        Err(RagError::Database(ref e)) if e.to_string().contains("no such table") => {}
        Err(e) => return Err(e),
      }
    }

    // FTS5 rank is negative; lower (more negative) = better match
    all_results.sort_by(|a, b| {
      a.bm25_rank
        .partial_cmp(&b.bm25_rank)
        .unwrap_or(std::cmp::Ordering::Equal)
    });

    all_results.truncate(query.limit);
    Ok(all_results)
  }

  pub fn search_for_diagnosis(
    &self,
    symptoms: &[String],
    platform: &str,
    limit: usize,
  ) -> Result<Vec<SearchResult>> {
    self.search_for_diagnosis_with_arch(symptoms, platform, None, None, limit)
  }

  /// SRCH-04: diagnosis search with optional arch + os_version filtering.
  pub fn search_for_diagnosis_with_arch(
    &self,
    symptoms: &[String],
    platform: &str,
    arch: Option<&str>,
    os_version: Option<&str>,
    limit: usize,
  ) -> Result<Vec<SearchResult>> {
    if symptoms.is_empty() {
      return Ok(Vec::new());
    }

    let query_text = build_safe_fts5_query(symptoms);
    if query_text.is_empty() {
      return Ok(Vec::new());
    }
    let query = SearchQuery {
      query: query_text,
      doc_types: None,
      platform: Some(platform.to_string()),
      arch: arch.map(String::from),
      os_version: os_version.map(String::from),
      limit,
    };
    let strict_hits = self.search(&query)?;
    if !strict_hits.is_empty() {
      return Ok(strict_hits);
    }

    // Real scanner evidence strings are full sentences (e.g., "DNS lookups
    // failing on interface en0 after sleep") where requiring ALL words in a
    // single symptom to co-occur in one package doc yields 0 hits. Fall back
    // to a quoted stop-word-filtered OR query so BM25 ranks packages sharing
    // the strongest domain tokens (while still returning 0 hits for lexically
    // disjoint queries).
    let relaxed_text = build_relaxed_fts5_query(symptoms);
    if relaxed_text.is_empty() {
      return Ok(Vec::new());
    }
    let relaxed_query = SearchQuery {
      query: relaxed_text,
      ..query
    };
    self.search(&relaxed_query)
  }

  fn search_single_table(
    &self,
    doc_type: DocType,
    query: &SearchQuery,
  ) -> Result<Vec<SearchResult>> {
    let table = doc_type.table_name();
    let has_platform = matches!(doc_type, DocType::Fix | DocType::Signature);
    // SRCH-04: arch + os_version filters only apply to Signature rows (the
    // only doc type that carries those facets).
    let is_signature = matches!(doc_type, DocType::Signature);

    let filter_platform = has_platform && query.platform.is_some();
    let filter_arch = is_signature && query.arch.is_some();
    let filter_os = is_signature && query.os_version.is_some();

    // Build the WHERE clause dynamically so we only add clauses for the
    // filters that are actually set. Param positions shift accordingly.
    // ?1 = FTS match query (always), subsequent ?N = optional filter values.
    let mut conditions = vec![format!("{table} MATCH ?1")];
    let mut param_idx: usize = 2;

    if filter_platform {
      conditions.push(format!("platform = ?{param_idx}"));
      param_idx += 1;
    }
    // SRCH-04 arch filter: match arch='all' (universal) OR the specific arch.
    // Multi-arch packages store values joined with ',' (e.g. "x86_64,aarch64");
    // use LIKE to match individual tokens within the joined string.
    if filter_arch {
      conditions.push(format!(
        "(arch = 'all' OR arch = ?{param_idx} OR arch LIKE ?{} OR arch LIKE ?{} OR arch LIKE ?{})",
        param_idx + 1,
        param_idx + 2,
        param_idx + 3,
      ));
      param_idx += 4;
    }
    // SRCH-04 os_version filter: applied post-query in Rust (version range
    // semantics are too rich for plain FTS5 MATCH). The SQL query returns all
    // arch-matching rows; we then filter by os_version range in Rust below.
    // (No SQL param added for os_version here.)
    let _ = filter_os; // evaluated in Rust after fetch

    let limit_param = param_idx;
    let sql = format!(
      "SELECT *, rank FROM {table} WHERE {} ORDER BY rank LIMIT ?{limit_param}",
      conditions.join(" AND ")
    );

    let mut stmt = self.conn.prepare(&sql)?;

    let column_count = stmt.column_count();
    let column_names: Vec<String> = (0..column_count)
      .map(|i| stmt.column_name(i).expect("column name").to_string())
      .collect();

    // Build the params list dynamically to match the SQL above.
    let limit_val = i64::try_from(query.limit).unwrap_or(i64::MAX);
    // We use rusqlite's dynamic params via a Vec<Box<dyn rusqlite::ToSql>>.
    let mut params: Vec<Box<dyn rusqlite::ToSql>> = vec![Box::new(query.query.clone())];

    if filter_platform {
      params.push(Box::new(query.platform.clone().unwrap_or_default()));
    }
    if filter_arch {
      let arch = query.arch.clone().unwrap_or_default();
      // Four params for the arch condition:
      // ?N   = exact match e.g. "x86_64"
      // ?N+1 = LIKE prefix  "%x86_64%"  (for ",x86_64" in a comma-list)
      // Actually: we do `arch = ?N` (exact, handles single-arch stored as plain string),
      // and `arch LIKE ?N+1` ("%,x86_64"), `arch LIKE ?N+2` ("x86_64,%"), `arch LIKE ?N+3` ("%,x86_64,%")
      // to handle multi-arch comma-joined values.
      let like_start = format!("{arch},%");
      let like_end = format!("%,{arch}");
      let like_mid = format!("%,{arch},%");
      params.push(Box::new(arch));
      params.push(Box::new(like_start));
      params.push(Box::new(like_end));
      params.push(Box::new(like_mid));
    }
    params.push(Box::new(limit_val));

    let params_refs: Vec<&dyn rusqlite::ToSql> = params.iter().map(AsRef::as_ref).collect();

    let rows: Vec<SearchResult> = stmt
      .query_map(params_refs.as_slice(), |row| {
        Ok(build_result(row, &column_names, doc_type))
      })?
      .filter_map(std::result::Result::ok)
      .collect();

    // SRCH-04: post-fetch os_version filter (applied in Rust because FTS5
    // MATCH is full-text search, not relational range comparison).
    let rows = if filter_os {
      let agent_os_ver = query.os_version.as_deref().unwrap_or("");
      rows
        .into_iter()
        .filter(|r| {
          let constraint = r
            .metadata
            .get("os_version")
            .and_then(|v| v.as_str())
            .unwrap_or("");
          os_version_matches(constraint, agent_os_ver)
        })
        .collect()
    } else {
      rows
    };

    Ok(rows)
  }
}

/// Build a safe FTS5 MATCH expression from raw untrusted symptom strings (#198).
///
/// Extracts alphanumeric/safe tokens within each symptom and quotes each as an
/// FTS5 string literal (joined by space = implicit AND within a symptom, and
/// `OR` across symptoms, preserving original `symptoms.join(" OR ")` semantics).
/// FTS5 operators (`NEAR`, `NOT`, `AND`, `OR`), column filters (`col:`),
/// prefix wildcards (`*`), and unbalanced quotes cannot inject syntax or trigger
/// SQLite FTS5 parse errors.
#[must_use]
pub fn build_safe_fts5_query(symptoms: &[String]) -> String {
  let mut clauses: Vec<String> = Vec::new();
  let mut total_terms = 0usize;
  for symptom in symptoms {
    let mut words: Vec<String> = Vec::new();
    for raw_word in symptom.split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-') {
      let word = raw_word.trim_matches('-');
      if word.is_empty() {
        continue;
      }
      // Always quote as an FTS5 string literal (escaping any `"` defensively)
      // and cap individual token length to prevent multi-MB single-token queries.
      let bounded: String = word.chars().take(128).collect();
      let escaped = bounded.replace('"', "\"\"");
      let quoted = format!("\"{escaped}\"");
      if !words.contains(&quoted) {
        words.push(quoted);
        total_terms += 1;
      }
      if total_terms >= 64 {
        break;
      }
    }
    if !words.is_empty() {
      if words.len() == 1 {
        clauses.push(words.remove(0));
      } else {
        clauses.push(format!("({})", words.join(" ")));
      }
    }
    if total_terms >= 64 {
      break;
    }
  }
  clauses.join(" OR ")
}

/// Build a safe relaxed FTS5 MATCH query joining meaningful tokens with `OR`.
///
/// Drops common stop words so natural-language scanner evidence sentences match
/// relevant JFX packages ranked by BM25. Every token is strictly quoted as an
/// FTS5 string literal (immune to FTS5 operator/column injection).
#[must_use]
pub fn build_relaxed_fts5_query(symptoms: &[String]) -> String {
  const STOP_WORDS: &[&str] = &[
    "the", "and", "for", "with", "not", "are", "was", "were", "has", "have", "had", "from", "this",
    "that", "your", "into", "out", "can", "cant", "cannot", "does", "dont", "after", "before",
    "when", "while", "still", "very", "too", "some", "any", "all", "its", "but", "you", "our",
    "fail", "failed", "failing", "error", "errors", "issue", "issues", "problem", "problems",
    "keep", "keeps", "won", "wont", "will", "please", "help", "working", "work", "stopped",
    "broken", "computer", "laptop", "machine", "system", "device", "windows", "macos", "linux",
  ];
  let mut terms: Vec<String> = Vec::new();
  let mut inspected: usize = 0;
  for symptom in symptoms {
    for raw_word in symptom.split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-') {
      inspected += 1;
      if inspected > 512 {
        break;
      }
      let word = raw_word.trim_matches('-');
      if word.len() < 3 {
        continue;
      }
      let lower = word.to_ascii_lowercase();
      if STOP_WORDS.contains(&lower.as_str()) {
        continue;
      }
      let bounded: String = word.chars().take(128).collect();
      let escaped = bounded.replace('"', "\"\"");
      let quoted = format!("\"{escaped}\"");
      if !terms.contains(&quoted) {
        terms.push(quoted);
      }
      // Expand common tech hyphenation variants so FTS5 unicode61 tokenizing
      // "Wi-Fi" as ("wi" "fi") still matches "wifi" (and vice versa).
      if lower == "wifi" {
        let hyphenated = "(\"wi\" \"fi\")".to_string();
        if !terms.contains(&hyphenated) {
          terms.push(hyphenated);
        }
      } else if lower == "wi-fi" {
        let joined = "\"wifi\"".to_string();
        if !terms.contains(&joined) {
          terms.push(joined);
        }
      }
      if terms.len() >= 32 {
        break;
      }
    }
    if terms.len() >= 32 || inspected > 512 {
      break;
    }
  }
  terms.join(" OR ")
}

/// SRCH-04: True if `agent_version` satisfies the stored `constraint`.
///
/// Constraint grammar (subset, matches what manifests are expected to use):
/// - `""` or absent → unconstrained, always matches.
/// - `">=X.Y"` → agent version must be >= X.Y.
/// - `">=X.Y,<Z.W"` → agent version must be in [X.Y, Z.W).
/// - `"<X.Y"` → agent version must be < X.Y.
///
/// Versions are compared as `(major, minor)` tuples. Any unparseable version
/// string is treated as a non-match so unknown constraints never accidentally
/// allow execution on an incompatible agent.
fn os_version_matches(constraint: &str, agent_version: &str) -> bool {
  if constraint.is_empty() {
    return true; // unconstrained — always matches
  }
  let Some(av) = parse_ver(agent_version) else {
    return false; // unparseable agent version → exclude
  };
  // Split on ',' for compound constraints like ">=13.0,<15.0".
  for part in constraint.split(',') {
    let part = part.trim();
    if let Some(min) = part.strip_prefix(">=") {
      let Some(bound) = parse_ver(min) else {
        return false;
      };
      if av < bound {
        return false;
      }
    } else if let Some(min) = part.strip_prefix('>') {
      let Some(bound) = parse_ver(min) else {
        return false;
      };
      if av <= bound {
        return false;
      }
    } else if let Some(max) = part.strip_prefix("<=") {
      let Some(bound) = parse_ver(max) else {
        return false;
      };
      if av > bound {
        return false;
      }
    } else if let Some(max) = part.strip_prefix('<') {
      let Some(bound) = parse_ver(max) else {
        return false;
      };
      if av >= bound {
        return false;
      }
    } else {
      // Exact match (e.g. "13.0").
      let Some(exact) = parse_ver(part) else {
        return false;
      };
      if av != exact {
        return false;
      }
    }
  }
  true
}

/// Parse a version string of the form "major" or "major.minor[.patch...]" into
/// a `(u32, u32)` tuple for comparison. Only major+minor are used.
fn parse_ver(s: &str) -> Option<(u32, u32)> {
  let mut parts = s.trim().splitn(3, '.');
  let major: u32 = parts.next()?.trim().parse().ok()?;
  let minor: u32 = parts.next().unwrap_or("0").trim().parse().ok()?;
  Some((major, minor))
}

fn build_result(
  row: &rusqlite::Row<'_>,
  column_names: &[String],
  doc_type: DocType,
) -> SearchResult {
  let mut map = serde_json::Map::new();
  let mut doc_id = String::new();
  let mut rank = 0.0_f64;

  for (i, name) in column_names.iter().enumerate() {
    if name == "rank" {
      rank = row.get::<_, f64>(i).unwrap_or(0.0);
      continue;
    }
    if name == "id" {
      doc_id = row.get::<_, String>(i).unwrap_or_default();
    }
    let value: String = row.get::<_, String>(i).unwrap_or_default();
    map.insert(name.clone(), serde_json::Value::String(value));
  }

  let raw_snippet = map
    .get("description")
    .or_else(|| map.get("problem"))
    .or_else(|| map.get("content_text"))
    .or_else(|| map.get("symptoms"))
    .or_else(|| map.get("title"))
    .and_then(|v| v.as_str())
    .unwrap_or("");
  let snippet = truncate_snippet_on_word_boundary(raw_snippet, 240);

  SearchResult {
    doc_type,
    doc_id,
    snippet,
    bm25_rank: rank,
    metadata: serde_json::Value::Object(map),
  }
}

/// Truncate a snippet cleanly on a word boundary so UI previews never chop
/// mid-word (e.g. `"DNS reso"`). Appends `"…"` only when text was shortened.
fn truncate_snippet_on_word_boundary(text: &str, max_chars: usize) -> String {
  let trimmed = text.trim();
  if trimmed.chars().count() <= max_chars {
    return trimmed.to_string();
  }
  let prefix: String = trimmed.chars().take(max_chars).collect();
  let next_is_ws = trimmed
    .chars()
    .nth(max_chars)
    .is_some_and(char::is_whitespace);
  let cut = if next_is_ws {
    prefix.as_str()
  } else {
    prefix
      .rfind(char::is_whitespace)
      .filter(|&idx| idx > prefix.len() / 2)
      .map_or(prefix.as_str(), |idx| &prefix[..idx])
  };
  let clean = cut.trim_end_matches(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ':'));
  format!("{clean}…")
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::corpus::CorpusBuilder;
  use crate::types::*;

  fn populated_corpus() -> CorpusBuilder {
    let corpus = CorpusBuilder::open_in_memory().expect("open");

    corpus
      .insert_fix(&FixDocument {
        id: "fix-dns".into(),
        name: "Flush DNS Cache".into(),
        description: "Clears DNS resolver cache to fix DNS lookup failures".into(),
        category: "network".into(),
        platform: "macos".into(),
        detection: "dig example.com".into(),
        steps: "sudo dscacheutil -flushcache".into(),
        risk_level: "low".into(),
        rollback: "DNS rebuilds automatically".into(),
      })
      .expect("insert fix");

    corpus
      .insert_fix(&FixDocument {
        id: "fix-boot".into(),
        name: "Reset SMC for Slow Boot".into(),
        description: "Resets System Management Controller to fix slow boot times".into(),
        category: "performance".into(),
        platform: "macos".into(),
        detection: "systemsetup -getcomputersleep".into(),
        steps: "shutdown and hold power button for 10 seconds".into(),
        risk_level: "medium".into(),
        rollback: "SMC resets are safe".into(),
      })
      .expect("insert fix");

    corpus
      .insert_fix(&FixDocument {
        id: "fix-win-dns".into(),
        name: "Flush DNS Windows".into(),
        description: "Clears DNS cache on Windows to resolve lookup failures".into(),
        category: "network".into(),
        platform: "windows".into(),
        detection: "nslookup example.com".into(),
        steps: "ipconfig /flushdns".into(),
        risk_level: "low".into(),
        rollback: "DNS rebuilds automatically".into(),
      })
      .expect("insert fix");

    corpus
      .insert_training_pair(&TrainingPairDocument {
        id: "tp-boot".into(),
        problem: "Mac takes 5 minutes to boot up, very slow boot".into(),
        fix_id: "fix-boot".into(),
        symptoms: "slow boot, long startup, boot time".into(),
        resolution: "Reset SMC, boot time reduced to 30 seconds".into(),
      })
      .expect("insert tp");

    corpus
      .insert_outcome(&OutcomeDocument {
        id: "out-001".into(),
        problem: "DNS not resolving".into(),
        fix_id: "fix-dns".into(),
        model: "gemma4".into(),
        success: true,
        duration_secs: 2.5,
        timestamp: "2026-04-01T00:00:00Z".into(),
        chain_metadata: String::new(),
      })
      .expect("insert outcome");

    corpus
      .insert_signature(&SignatureDocument {
        id: "sig-dns".into(),
        error_code: "ERR_NAME_NOT_RESOLVED".into(),
        symptoms: "DNS failure, cannot resolve hostnames".into(),
        fix_package_id: "fix-dns".into(),
        platform: "macos".into(),
        category: "network".into(),
        frequency: 150,
        arch: "all".into(),
        os_version: None,
      })
      .expect("insert sig");

    corpus
      .insert_version_mapping(&VersionMappingDocument {
        id: "vm-safari".into(),
        app_name: "Safari".into(),
        version: "17.2".into(),
        known_conflicts: "DNS cache corruption after update".into(),
        fix_ids: "fix-dns".into(),
      })
      .expect("insert vm");

    corpus
      .insert_research(&ResearchDocument {
        id: "research-dns".into(),
        title: "DNS Resolution Failures on macOS Sonoma".into(),
        content: "macOS Sonoma mDNSResponder DNS cache corruption after sleep".into(),
        date: "2026-03-15".into(),
        category: "network".into(),
        source_file: "docs/research/dns_sonoma.md".into(),
      })
      .expect("insert research");

    corpus
  }

  #[test]
  fn snippet_truncation_respects_word_boundaries() {
    let short = "Flushes DNS cache cleanly.";
    assert_eq!(truncate_snippet_on_word_boundary(short, 240), short);

    let long = "Flushes the Windows DNS resolver cache and resets the DNS client service. This resolves issues where websites fail to load despite having an active internet connection, DNS resolution errors, or stale DNS entries causing incorrect website routing.";
    let truncated = truncate_snippet_on_word_boundary(long, 120);
    assert!(truncated.ends_with('…'));
    assert!(
      !truncated.ends_with("reso…") && !truncated.contains("despit…"),
      "must not chop mid-word: {truncated}"
    );
    assert!(truncated.chars().count() <= 121);

    // Exact word-boundary length preserves the final complete word.
    assert_eq!(
      truncate_snippet_on_word_boundary("one two three four", 13),
      "one two three…"
    );
    // Multi-byte UTF-8 input never panics and stays cleanly on char boundaries.
    let utf8 = "ネットワーク接続とDNSキャッシュをリセットして問題を修復します — 完了";
    let utf8_trunc = truncate_snippet_on_word_boundary(utf8, 12);
    assert!(utf8_trunc.ends_with('…'));
  }

  #[test]
  fn search_dns_returns_fix_documents() {
    let corpus = populated_corpus();
    let searcher = FtsSearcher::new(corpus.connection());
    let query = SearchQuery {
      query: "DNS flush".into(),
      doc_types: Some(vec![DocType::Fix]),
      platform: None,
      arch: None,
      os_version: None,
      limit: 10,
    };
    let results = searcher.search(&query).expect("search");
    assert!(!results.is_empty(), "should find DNS fix documents");
    assert!(results.iter().all(|r| matches!(r.doc_type, DocType::Fix)));
    assert!(results[0].bm25_rank < 0.0, "BM25 rank should be negative");
  }

  #[test]
  fn search_slow_boot_returns_training_pairs() {
    let corpus = populated_corpus();
    let searcher = FtsSearcher::new(corpus.connection());
    let query = SearchQuery {
      query: "slow boot".into(),
      doc_types: Some(vec![DocType::TrainingPair]),
      platform: None,
      arch: None,
      os_version: None,
      limit: 10,
    };
    let results = searcher.search(&query).expect("search");
    assert!(!results.is_empty(), "should find slow boot training pair");
    assert_eq!(results[0].doc_id, "tp-boot");
  }

  #[test]
  fn search_with_platform_filter() {
    let corpus = populated_corpus();
    let searcher = FtsSearcher::new(corpus.connection());
    let query = SearchQuery {
      query: "DNS".into(),
      doc_types: Some(vec![DocType::Fix]),
      platform: Some("macos".into()),
      arch: None,
      os_version: None,
      limit: 10,
    };
    let results = searcher.search(&query).expect("search");
    assert!(!results.is_empty());
    for r in &results {
      let platform = r
        .metadata
        .get("platform")
        .and_then(|v| v.as_str())
        .unwrap_or("");
      assert_eq!(platform, "macos");
    }
  }

  #[test]
  fn search_with_doc_type_filter() {
    let corpus = populated_corpus();
    let searcher = FtsSearcher::new(corpus.connection());
    let query = SearchQuery {
      query: "DNS".into(),
      doc_types: Some(vec![DocType::Research]),
      platform: None,
      arch: None,
      os_version: None,
      limit: 10,
    };
    let results = searcher.search(&query).expect("search");
    assert!(!results.is_empty());
    assert!(
      results
        .iter()
        .all(|r| matches!(r.doc_type, DocType::Research))
    );
  }

  #[test]
  fn search_results_ordered_by_bm25_rank() {
    let corpus = populated_corpus();
    let searcher = FtsSearcher::new(corpus.connection());
    let query = SearchQuery {
      query: "DNS".into(),
      doc_types: None,
      platform: None,
      arch: None,
      os_version: None,
      limit: 20,
    };
    let results = searcher.search(&query).expect("search");
    assert!(results.len() > 1, "need multiple results to test ordering");
    for pair in results.windows(2) {
      assert!(
        pair[0].bm25_rank <= pair[1].bm25_rank,
        "results should be ordered by rank ascending (best first)"
      );
    }
  }

  #[test]
  fn search_with_limit() {
    let corpus = populated_corpus();
    let searcher = FtsSearcher::new(corpus.connection());
    let query = SearchQuery {
      query: "DNS".into(),
      doc_types: None,
      platform: None,
      arch: None,
      os_version: None,
      limit: 3,
    };
    let results = searcher.search(&query).expect("search");
    assert!(results.len() <= 3, "should respect limit");
  }

  #[test]
  fn search_empty_corpus_returns_empty() {
    let corpus = CorpusBuilder::open_in_memory().expect("open");
    let searcher = FtsSearcher::new(corpus.connection());
    let query = SearchQuery {
      query: "DNS".into(),
      doc_types: None,
      platform: None,
      arch: None,
      os_version: None,
      limit: 10,
    };
    let results = searcher.search(&query).expect("search");
    assert!(results.is_empty());
  }

  #[test]
  fn search_all_types_merges_results() {
    let corpus = populated_corpus();
    let searcher = FtsSearcher::new(corpus.connection());
    let query = SearchQuery {
      query: "DNS".into(),
      doc_types: None,
      platform: None,
      arch: None,
      os_version: None,
      limit: 20,
    };
    let results = searcher.search(&query).expect("search");

    let types: std::collections::HashSet<_> = results.iter().map(|r| r.doc_type).collect();
    assert!(
      types.len() > 1,
      "search across all types should return multiple doc types, got: {types:?}"
    );
  }

  #[test]
  fn search_for_diagnosis_convenience() {
    let corpus = populated_corpus();
    let searcher = FtsSearcher::new(corpus.connection());
    let results = searcher
      .search_for_diagnosis(
        &["DNS failure".to_string(), "cannot resolve".to_string()],
        "macos",
        10,
      )
      .expect("search");
    assert!(!results.is_empty(), "diagnosis search should find results");
  }

  #[test]
  fn search_empty_query_returns_empty() {
    let corpus = populated_corpus();
    let searcher = FtsSearcher::new(corpus.connection());
    let query = SearchQuery {
      query: String::new(),
      doc_types: None,
      platform: None,
      arch: None,
      os_version: None,
      limit: 10,
    };
    let results = searcher.search(&query).expect("search");
    assert!(results.is_empty());
  }

  #[test]
  fn search_for_diagnosis_empty_symptoms_returns_empty() {
    let corpus = populated_corpus();
    let searcher = FtsSearcher::new(corpus.connection());
    let results = searcher
      .search_for_diagnosis(&[], "macos", 10)
      .expect("search");
    assert!(results.is_empty());
  }

  // ── SRCH-04: arch + os_version resolution filter ─────────────────────────

  fn corpus_with_arch_signatures() -> CorpusBuilder {
    use crate::types::SignatureDocument;

    let corpus = CorpusBuilder::open_in_memory().expect("open");

    // x86_64-only package.
    corpus
      .insert_signature(&SignatureDocument {
        id: "sig-x86-only".into(),
        error_code: "ERR_X86".into(),
        symptoms: "x86 only problem".into(),
        fix_package_id: "pkg-x86-only".into(),
        platform: "linux".into(),
        category: "test".into(),
        frequency: 0,
        arch: "x86_64".into(),
        os_version: None,
      })
      .expect("insert x86 sig");

    // Universal package (arch = "all").
    corpus
      .insert_signature(&SignatureDocument {
        id: "sig-universal".into(),
        error_code: "ERR_UNIVERSAL".into(),
        symptoms: "universal problem".into(),
        fix_package_id: "pkg-universal".into(),
        platform: "linux".into(),
        category: "test".into(),
        frequency: 0,
        arch: "all".into(),
        os_version: None,
      })
      .expect("insert universal sig");

    // Package with an os_version constraint.
    corpus
      .insert_signature(&SignatureDocument {
        id: "sig-os-ver".into(),
        error_code: "ERR_VERSIONED".into(),
        symptoms: "versioned problem".into(),
        fix_package_id: "pkg-versioned".into(),
        platform: "macos".into(),
        category: "test".into(),
        frequency: 0,
        arch: "all".into(),
        os_version: Some(">=13.0".into()),
      })
      .expect("insert versioned sig");

    corpus
  }

  /// SRCH-04: querying with arch=aarch64 EXCLUDES the x86_64-only package
  /// and returns the `all` package.
  #[test]
  fn arch_filter_excludes_x86_only_for_aarch64_query() {
    let corpus = corpus_with_arch_signatures();
    let searcher = FtsSearcher::new(corpus.connection());
    let query = SearchQuery {
      query: "problem".into(),
      doc_types: Some(vec![DocType::Signature]),
      platform: Some("linux".into()),
      arch: Some("aarch64".into()),
      os_version: None,
      limit: 10,
    };
    let results = searcher.search(&query).expect("search");
    let ids: Vec<&str> = results.iter().map(|r| r.doc_id.as_str()).collect();
    assert!(
      !ids.contains(&"sig-x86-only"),
      "x86_64-only package must be EXCLUDED for aarch64 query; got: {ids:?}"
    );
    assert!(
      ids.contains(&"sig-universal"),
      "'all' package must still match for aarch64 query; got: {ids:?}"
    );
  }

  /// SRCH-04: querying with arch=x86_64 returns the x86_64 package.
  #[test]
  fn arch_filter_includes_x86_for_x86_query() {
    let corpus = corpus_with_arch_signatures();
    let searcher = FtsSearcher::new(corpus.connection());
    let query = SearchQuery {
      query: "problem".into(),
      doc_types: Some(vec![DocType::Signature]),
      platform: Some("linux".into()),
      arch: Some("x86_64".into()),
      os_version: None,
      limit: 10,
    };
    let results = searcher.search(&query).expect("search");
    let ids: Vec<&str> = results.iter().map(|r| r.doc_id.as_str()).collect();
    assert!(
      ids.contains(&"sig-x86-only"),
      "x86_64 package must be included for x86_64 query; got: {ids:?}"
    );
  }

  /// SRCH-04: no arch filter (arch = None) returns both x86_64 and `all`
  /// packages (backward compatible — unconstrained query).
  #[test]
  fn no_arch_filter_returns_all_signatures() {
    let corpus = corpus_with_arch_signatures();
    let searcher = FtsSearcher::new(corpus.connection());
    let query = SearchQuery {
      query: "problem".into(),
      doc_types: Some(vec![DocType::Signature]),
      platform: None,
      arch: None,
      os_version: None,
      limit: 10,
    };
    let results = searcher.search(&query).expect("search");
    assert!(
      results.len() >= 2,
      "no arch filter must return all signatures; got: {results:?}"
    );
  }

  /// SRCH-04: os_version constraint excludes a package when the agent's OS
  /// version is outside the constraint range.
  #[test]
  fn os_version_filter_excludes_constrained_package_for_old_os() {
    let corpus = corpus_with_arch_signatures();
    let searcher = FtsSearcher::new(corpus.connection());
    let query = SearchQuery {
      query: "versioned".into(),
      doc_types: Some(vec![DocType::Signature]),
      platform: Some("macos".into()),
      arch: None,
      // Simulating macOS 12 — below >=13.0 constraint
      os_version: Some("12.6".into()),
      limit: 10,
    };
    let results = searcher.search(&query).expect("search");
    let ids: Vec<&str> = results.iter().map(|r| r.doc_id.as_str()).collect();
    assert!(
      !ids.contains(&"sig-os-ver"),
      "versioned package (>=13.0) must be EXCLUDED for OS 12.6; got: {ids:?}"
    );
  }

  /// SRCH-04: os_version unconstrained (None in the index) always matches
  /// any agent OS version.
  #[test]
  fn os_version_unconstrained_always_matches() {
    let corpus = corpus_with_arch_signatures();
    let searcher = FtsSearcher::new(corpus.connection());
    let query = SearchQuery {
      query: "universal".into(),
      doc_types: Some(vec![DocType::Signature]),
      platform: None,
      arch: None,
      os_version: Some("12.0".into()),
      limit: 10,
    };
    let results = searcher.search(&query).expect("search");
    let ids: Vec<&str> = results.iter().map(|r| r.doc_id.as_str()).collect();
    assert!(
      ids.contains(&"sig-universal"),
      "unconstrained package must always match; got: {ids:?}"
    );
  }

  #[test]
  fn search_for_diagnosis_blocks_fts5_injection() {
    let corpus = populated_corpus();
    let searcher = FtsSearcher::new(corpus.connection());
    let malicious = vec![
      "DNS".to_string(),
      "DNS\" OR \"1\"=\"1".to_string(),
      "NEAR/3 (description:secret*)".to_string(),
      "NOT \"unterminated".to_string(),
    ];
    let safe_query = build_safe_fts5_query(&malicious);
    assert!(safe_query.contains("\"DNS\""));
    assert!(safe_query.contains("\"NOT\""));
    assert!(!safe_query.contains(':'));
    assert!(!safe_query.contains('*'));

    // Must execute cleanly against SQLite FTS5 without syntax error.
    let results = searcher
      .search_for_diagnosis(&malicious, "macos", 10)
      .expect("malicious symptoms must not trigger FTS5 parse error");
    assert!(!results.is_empty(), "quoted DNS term should still match");
  }

  #[test]
  fn relaxed_fts5_query_filters_stop_words_caps_terms_and_blocks_injection() {
    let malicious =
      vec!["the DNS lookups are failing with NEAR/3 description:secret* \"OR\" 1=1".to_string()];
    let relaxed = build_relaxed_fts5_query(&malicious);
    assert!(relaxed.contains("\"DNS\""));
    assert!(relaxed.contains("\"lookups\""));
    assert!(!relaxed.contains("\"the\""));
    assert!(!relaxed.contains("\"failing\""));
    assert!(!relaxed.contains(':'));
    assert!(!relaxed.contains('*'));

    // Cap at 32 unique terms even on huge inputs
    let huge = vec![
      (0..100)
        .map(|i| format!("token{i:03}"))
        .collect::<Vec<_>>()
        .join(" "),
    ];
    let capped = build_relaxed_fts5_query(&huge);
    assert_eq!(capped.split(" OR ").count(), 32);

    // Relaxed fallback finds DNS package for a natural-language sentence where strict AND returns 0
    let corpus = populated_corpus();
    let searcher = FtsSearcher::new(corpus.connection());
    let sentence = vec![
      "websites stopped loading after sleep because DNS resolver cache seems stale".to_string(),
    ];
    let hits = searcher
      .search_for_diagnosis(&sentence, "macos", 5)
      .expect("relaxed fallback must succeed");
    assert!(
      !hits.is_empty(),
      "relaxed FTS5 fallback should match DNS fix"
    );
  }
}
