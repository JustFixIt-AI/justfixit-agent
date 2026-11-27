use std::path::{Path, PathBuf};

use tracing::info;

use crate::corpus::CorpusBuilder;
use crate::error::Result;
use crate::types::{CorpusStats, FixDocument, ResearchDocument, TrainingPairDocument};

#[derive(Debug, Clone, Default)]
pub struct CorpusSources {
  pub fixes_dir: Option<PathBuf>,
  pub research_dir: Option<PathBuf>,
  pub outcomes_file: Option<PathBuf>,
  pub training_pairs_file: Option<PathBuf>,
}

pub fn build_corpus_from_sources(db_path: &Path, sources: &CorpusSources) -> Result<CorpusStats> {
  let builder = CorpusBuilder::open(db_path)?;
  builder.rebuild()?;

  if let Some(ref fixes_dir) = sources.fixes_dir {
    let count = load_fixes_from_dir(&builder, fixes_dir)?;
    info!(count, "Loaded fixes");
  }

  if let Some(ref research_dir) = sources.research_dir {
    let count = load_research_from_dir(&builder, research_dir)?;
    info!(count, "Loaded research documents");
  }

  if let Some(ref training_file) = sources.training_pairs_file {
    let count = load_training_pairs(&builder, training_file)?;
    info!(count, "Loaded training pairs");
  }

  builder.corpus_stats()
}

fn load_fixes_from_dir(builder: &CorpusBuilder, dir: &Path) -> Result<usize> {
  let mut count = 0;
  let entries = std::fs::read_dir(dir)?;

  for entry in entries.flatten() {
    let path = entry.path();
    if path.extension().is_some_and(|e| e == "json") {
      let content = std::fs::read_to_string(&path)?;
      if let Ok(fix) = serde_json::from_str::<FixDocument>(&content) {
        builder.insert_fix(&fix)?;
        count += 1;
      }
    }
  }

  Ok(count)
}

fn load_research_from_dir(builder: &CorpusBuilder, dir: &Path) -> Result<usize> {
  let mut count = 0;
  let entries = std::fs::read_dir(dir)?;

  for entry in entries.flatten() {
    let path = entry.path();
    if path.extension().is_some_and(|e| e == "md") {
      let content = std::fs::read_to_string(&path)?;
      let title = content.lines().find(|l| l.starts_with("# ")).map_or_else(
        || {
          path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default()
        },
        |l| l.trim_start_matches("# ").to_string(),
      );

      let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();

      let id = format!("research-{}", sha256_short(&file_name));
      let truncated: String = content.chars().take(8192).collect();

      let doc = ResearchDocument {
        id,
        title,
        content: truncated,
        date: String::new(),
        category: "research".into(),
        source_file: file_name,
      };
      builder.insert_research(&doc)?;
      count += 1;
    }
  }

  Ok(count)
}

fn load_training_pairs(builder: &CorpusBuilder, file: &Path) -> Result<usize> {
  let content = std::fs::read_to_string(file)?;
  let pairs: Vec<TrainingPairDocument> = serde_json::from_str(&content)?;
  let count = pairs.len();

  for pair in &pairs {
    builder.insert_training_pair(pair)?;
  }

  Ok(count)
}

fn sha256_short(input: &str) -> String {
  use std::collections::hash_map::DefaultHasher;
  use std::hash::{Hash, Hasher};
  let mut hasher = DefaultHasher::new();
  input.hash(&mut hasher);
  format!("{:012x}", hasher.finish())
}

#[cfg(test)]
mod tests {
  use super::*;
  use tempfile::TempDir;

  #[test]
  fn build_empty_sources_returns_zero_stats() {
    let tmp = TempDir::new().expect("temp dir");
    let db_path = tmp.path().join("test-corpus.db");
    let sources = CorpusSources::default();

    let stats = build_corpus_from_sources(&db_path, &sources).expect("build");
    assert_eq!(stats.total(), 0);
  }

  #[test]
  fn build_with_research_dir() {
    let tmp = TempDir::new().expect("temp dir");
    let db_path = tmp.path().join("test-corpus.db");
    let research_dir = tmp.path().join("research");
    std::fs::create_dir_all(&research_dir).expect("create dir");

    std::fs::write(
      research_dir.join("test-article.md"),
      "# Test Article\n\nSome research content about DNS issues.",
    )
    .expect("write");

    let sources = CorpusSources {
      research_dir: Some(research_dir),
      ..Default::default()
    };

    let stats = build_corpus_from_sources(&db_path, &sources).expect("build");
    assert_eq!(stats.research, 1);
  }

  #[test]
  fn build_with_fixes_dir() {
    let tmp = TempDir::new().expect("temp dir");
    let db_path = tmp.path().join("test-corpus.db");
    let fixes_dir = tmp.path().join("fixes");
    std::fs::create_dir_all(&fixes_dir).expect("create dir");

    let fix = serde_json::json!({
        "id": "com.justfixit.test.flush-dns",
        "name": "Flush DNS",
        "description": "Flush DNS cache",
        "category": "network",
        "platform": "macos",
        "detection": "dig example.com",
        "steps": "sudo dscacheutil -flushcache",
        "risk_level": "low",
        "rollback": "DNS rebuilds automatically"
    });

    std::fs::write(
      fixes_dir.join("flush-dns.json"),
      serde_json::to_string_pretty(&fix).expect("serialize"),
    )
    .expect("write");

    let sources = CorpusSources {
      fixes_dir: Some(fixes_dir),
      ..Default::default()
    };

    let stats = build_corpus_from_sources(&db_path, &sources).expect("build");
    assert_eq!(stats.fixes, 1);
  }

  #[test]
  fn build_is_idempotent() {
    let tmp = TempDir::new().expect("temp dir");
    let db_path = tmp.path().join("test-corpus.db");
    let research_dir = tmp.path().join("research");
    std::fs::create_dir_all(&research_dir).expect("create dir");
    std::fs::write(
      research_dir.join("article.md"),
      "# Article\n\nContent here.",
    )
    .expect("write");

    let sources = CorpusSources {
      research_dir: Some(research_dir),
      ..Default::default()
    };

    let stats1 = build_corpus_from_sources(&db_path, &sources).expect("build 1");
    let stats2 = build_corpus_from_sources(&db_path, &sources).expect("build 2");
    assert_eq!(stats1.total(), stats2.total());
  }
}
