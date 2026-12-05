use crate::fts::SearchResult;
use crate::types::DocType;

/// RAG context assembled from corpus search results, ready for LLM injection.
#[derive(Debug, Clone)]
pub struct RagContext {
  pub results: Vec<SearchResult>,
  pub query_symptoms: Vec<String>,
  pub rag_confidence: f32,
}

impl RagContext {
  /// Build a `RagContext` from search results.
  ///
  /// `rag_confidence` is computed as the normalized average of BM25 ranks,
  /// clamped to [0.0, 1.0]. A higher value means the corpus had better matches.
  pub fn from_results(results: Vec<SearchResult>, query_symptoms: Vec<String>) -> Self {
    let rag_confidence = Self::compute_confidence(&results);
    Self {
      results,
      query_symptoms,
      rag_confidence,
    }
  }

  /// Format RAG context into an LLM-ready prompt section.
  ///
  /// Output is clearly delimited with markers (T-10-04 mitigation) so the
  /// LLM treats it as reference material, not instructions.
  pub fn format_for_prompt(&self) -> String {
    use std::fmt::Write;

    if self.results.is_empty() {
      return String::new();
    }

    let mut out = String::from("--- RAG CONTEXT (reference only) ---\n");
    out.push_str("Relevant prior fixes and outcomes from the local corpus:\n\n");

    for (i, result) in self.results.iter().enumerate() {
      let label = match result.doc_type {
        DocType::Fix => "Fix",
        DocType::Outcome => "Outcome",
        DocType::TrainingPair => "Training",
        DocType::Signature => "Signature",
        DocType::VersionMapping => "Version",
        DocType::Research => "Research",
      };

      let fix_id = result
        .metadata
        .get("fix_id")
        .or_else(|| result.metadata.get("fix_package_id"))
        .and_then(|v| v.as_str())
        .unwrap_or("");

      let fix_suffix = if fix_id.is_empty() {
        String::new()
      } else {
        format!(" (fix: {fix_id})")
      };

      let _ = writeln!(
        out,
        "{}. [{}] {}{}",
        i + 1,
        label,
        result.snippet,
        fix_suffix
      );
    }

    out.push_str("\n--- END RAG CONTEXT ---");
    out
  }

  /// Returns true if no results were found.
  pub fn is_empty(&self) -> bool {
    self.results.is_empty()
  }

  /// Return the fix_id from the top-ranked result, if available.
  pub fn top_fix_id(&self) -> Option<&str> {
    self.results.first().and_then(|r| {
      r.metadata
        .get("fix_id")
        .or_else(|| r.metadata.get("fix_package_id"))
        .or_else(|| r.metadata.get("id"))
        .and_then(|v| v.as_str())
    })
  }

  /// Return the top result as a directly-executable JFX package match, if the
  /// best result is a `Fix` or `Signature` document carrying a fix package id.
  ///
  /// Used by the `DiagnosticRouter` (SRCH-02) to short-circuit to the JFX
  /// package index BEFORE invoking the LLM. Returns `(fix_package_id, snippet)`.
  /// Outcome/Research/etc. results are intentionally excluded — they inform the
  /// LLM prompt but are not themselves executable fixes.
  pub fn top_package_match(&self) -> Option<(String, String)> {
    let top = self.results.first()?;
    if !matches!(top.doc_type, DocType::Fix | DocType::Signature) {
      return None;
    }
    let pkg = top
      .metadata
      .get("fix_package_id")
      .or_else(|| top.metadata.get("id"))
      .and_then(|v| v.as_str())
      .filter(|s| !s.is_empty())?;
    Some((pkg.to_string(), top.snippet.clone()))
  }

  /// Compute a confidence score from the top-ranked result's BM25 / calibrated
  /// vector score so lower-ranked non-Fix docs (e.g. an unrelated `Outcome` or
  /// `Research` doc at rank #3) cannot inflate Stage-0 confidence for `results[0]`.
  ///
  /// FTS5 BM25 ranks are negative (more negative = better match).
  /// We normalize the top rank into a 0.0-1.0 range:
  /// `confidence = min(1.0, |top_rank| / 20.0)`.
  fn compute_confidence(results: &[SearchResult]) -> f32 {
    let Some(top) = results.first() else {
      return 0.0;
    };

    // bm25_rank is negative; more negative = better
    let magnitude = top.bm25_rank.abs();
    #[allow(clippy::cast_possible_truncation)]
    {
      (magnitude / 20.0).min(1.0) as f32
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::fts::SearchResult;
  use crate::types::DocType;

  fn sample_results() -> Vec<SearchResult> {
    vec![
      SearchResult {
        doc_type: DocType::Fix,
        doc_id: "fix-dns".into(),
        snippet: "Flush DNS Cache — clears resolver cache".into(),
        bm25_rank: -15.0,
        metadata: serde_json::json!({
          "id": "fix-dns",
          "name": "Flush DNS Cache",
          "fix_id": "fix-dns",
        }),
      },
      SearchResult {
        doc_type: DocType::Outcome,
        doc_id: "out-001".into(),
        snippet: "DNS not resolving — fixed by flush".into(),
        bm25_rank: -10.0,
        metadata: serde_json::json!({
          "id": "out-001",
          "fix_id": "fix-dns",
          "success_text": "success",
        }),
      },
    ]
  }

  #[test]
  fn format_for_prompt_produces_delimited_text() {
    let ctx = RagContext::from_results(sample_results(), vec!["DNS failure".into()]);
    let prompt = ctx.format_for_prompt();
    assert!(prompt.contains("--- RAG CONTEXT (reference only) ---"));
    assert!(prompt.contains("--- END RAG CONTEXT ---"));
    assert!(prompt.contains("[Fix]"));
    assert!(prompt.contains("[Outcome]"));
    assert!(prompt.contains("fix-dns"));
  }

  #[test]
  fn format_for_prompt_empty_returns_empty() {
    let ctx = RagContext::from_results(vec![], vec![]);
    assert!(ctx.format_for_prompt().is_empty());
  }

  #[test]
  fn is_empty_with_no_results() {
    let ctx = RagContext::from_results(vec![], vec![]);
    assert!(ctx.is_empty());
  }

  #[test]
  fn is_empty_with_results() {
    let ctx = RagContext::from_results(sample_results(), vec![]);
    assert!(!ctx.is_empty());
  }

  #[test]
  fn top_fix_id_returns_first_result_fix() {
    let ctx = RagContext::from_results(sample_results(), vec![]);
    assert_eq!(ctx.top_fix_id(), Some("fix-dns"));
  }

  #[test]
  fn top_fix_id_empty_returns_none() {
    let ctx = RagContext::from_results(vec![], vec![]);
    assert!(ctx.top_fix_id().is_none());
  }

  #[test]
  fn confidence_scales_with_bm25_rank() {
    let results = vec![SearchResult {
      doc_type: DocType::Fix,
      doc_id: "fix-1".into(),
      snippet: "test".into(),
      bm25_rank: -20.0,
      metadata: serde_json::json!({}),
    }];
    let ctx = RagContext::from_results(results, vec![]);
    assert!((ctx.rag_confidence - 1.0).abs() < f32::EPSILON);
  }

  #[test]
  fn confidence_zero_for_empty() {
    let ctx = RagContext::from_results(vec![], vec![]);
    assert!((ctx.rag_confidence - 0.0).abs() < f32::EPSILON);
  }

  #[test]
  fn top_package_match_for_signature_doc() {
    let results = vec![SearchResult {
      doc_type: DocType::Signature,
      doc_id: "sig:com.generic.dns-cache.flush:windows".into(),
      snippet: "Flush DNS Cache".into(),
      bm25_rank: -18.0,
      metadata: serde_json::json!({
        "id": "sig:com.generic.dns-cache.flush:windows",
        "fix_package_id": "com.generic.dns-cache.flush",
        "error_code": "com.generic.dns-cache.flush",
      }),
    }];
    let ctx = RagContext::from_results(results, vec![]);
    let m = ctx.top_package_match().expect("should match signature");
    assert_eq!(m.0, "com.generic.dns-cache.flush");
  }

  #[test]
  fn top_package_match_none_for_outcome_doc() {
    let results = vec![SearchResult {
      doc_type: DocType::Outcome,
      doc_id: "out-1".into(),
      snippet: "x".into(),
      bm25_rank: -18.0,
      metadata: serde_json::json!({"fix_id": "fix-dns"}),
    }];
    let ctx = RagContext::from_results(results, vec![]);
    assert!(
      ctx.top_package_match().is_none(),
      "outcome docs are not directly executable matches"
    );
  }

  #[test]
  fn top_package_match_none_when_empty() {
    let ctx = RagContext::from_results(vec![], vec![]);
    assert!(ctx.top_package_match().is_none());
  }
}
