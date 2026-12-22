//! Tier 1 Zero-Mock Routing, Catalog, Scanner-Integrity & Hybrid RAG Golden Suite.
//!
//! Runs against the REAL signed JFX catalog (`fixtures/packages/**/*.json`) indexed
//! into SQLite FTS5 + sqlite-vec with zero mock routing tables:
//! 1. Every `fix_package_id` emitted by built-in scanner checks MUST exist in `fixtures/packages/`.
//! 2. Realistic Windows and macOS natural-language user prompts MUST route JFX-first
//!    to platform-compatible catalog packages.
//! 3. Hybrid RAG MUST filter vector-only hits by platform (no cross-OS leakage) AND
//!    score high-cosine semantic hits above the routing threshold.
//! 4. Unrelated/gibberish prompts MUST NOT false-match catalog packages.

#![allow(clippy::unwrap_used, clippy::panic, clippy::uninlined_format_args)]

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use justfixit_agent::routing::{RagProvider, SqliteRagProvider};
use justfixit_rag::{
  CorpusBuilder, DocType, Embedder, FixDocument, build_jfx_index, vec as rag_vec,
};

fn repo_root() -> PathBuf {
  Path::new(env!("CARGO_MANIFEST_DIR"))
    .join("../../../..")
    .canonicalize()
    .expect("resolve repo root")
}

fn fixtures_packages_dir() -> PathBuf {
  repo_root().join("fixtures/packages")
}

fn fixtures_structured_dir() -> PathBuf {
  repo_root().join("fixtures/structured")
}

fn walk_files(dir: &Path, out: &mut Vec<PathBuf>) {
  let Ok(entries) = std::fs::read_dir(dir) else {
    return;
  };
  for entry in entries.flatten() {
    let path = entry.path();
    if path.is_dir() {
      walk_files(&path, out);
    } else if path.is_file() {
      out.push(path);
    }
  }
}

fn collect_catalog_package_ids(dirs: &[&Path]) -> HashSet<String> {
  let mut ids = HashSet::new();
  let mut files = Vec::new();
  for dir in dirs {
    walk_files(dir, &mut files);
  }
  for path in files {
    let ext = path.extension().and_then(|s| s.to_str());
    if !matches!(ext, Some("json" | "jfx")) {
      continue;
    }
    if let Ok(raw) = std::fs::read_to_string(&path)
      && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
      && let Some(pid) = val.get("package_id").and_then(|v| v.as_str())
    {
      ids.insert(pid.to_string());
    }
  }
  ids
}

fn extract_scanner_fix_package_ids(checks_dir: &Path) -> Vec<(String, String)> {
  let mut found = Vec::new();
  let mut files = Vec::new();
  walk_files(checks_dir, &mut files);
  for path in files {
    if path.extension().and_then(|s| s.to_str()) != Some("rs") {
      continue;
    }
    let Ok(src) = std::fs::read_to_string(&path) else {
      continue;
    };
    // Only inspect production code above `#[cfg(test)]`
    let prod = src.split("#[cfg(test)]").next().unwrap_or(&src);
    let file_label = path
      .file_name()
      .map(|n| n.to_string_lossy().into_owned())
      .unwrap_or_default();
    for line in prod.lines() {
      if let Some(idx) = line.find("fix_package_id:") {
        let tail = &line[idx..];
        if let Some(start) = tail.find('"') {
          let rest = &tail[start + 1..];
          if let Some(end) = rest.find('"') {
            let pid = &rest[..end];
            if pid.contains('.') {
              found.push((file_label.clone(), pid.to_string()));
            }
          }
        }
      }
    }
  }
  found
}

#[test]
fn scanner_referenced_packages_exist_in_catalog() {
  let packages_dir = fixtures_packages_dir();
  let structured_dir = fixtures_structured_dir();
  let catalog_ids = collect_catalog_package_ids(&[&packages_dir, &structured_dir]);
  assert!(
    catalog_ids.len() >= 134,
    "expected full signed OS JFX catalog (>=134 packages across fixtures/packages + fixtures/structured), found {}",
    catalog_ids.len()
  );

  let checks_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/scanner/checks");
  let scanner_refs = extract_scanner_fix_package_ids(&checks_dir);
  assert!(
    !scanner_refs.is_empty(),
    "expected built-in scanner checks to reference catalog fix_package_ids"
  );

  let mut missing = Vec::new();
  for (file, pid) in &scanner_refs {
    if !catalog_ids.contains(pid) {
      missing.push(format!("{file} -> {pid}"));
    }
  }
  assert!(
    missing.is_empty(),
    "scanner checks reference non-existent catalog packages: {missing:?}"
  );
}

#[tokio::test]
async fn windows_and_macos_golden_prompts_route_jfx_first() {
  let packages_dir = fixtures_packages_dir();
  let tmp = tempfile::tempdir().unwrap();
  let db_path = tmp.path().join("jfx_golden.sqlite");

  let indexed = build_jfx_index(&db_path, &packages_dir).expect("build_jfx_index must succeed");
  assert!(
    indexed >= 30,
    "expected >=30 indexed catalog signatures, got {indexed}"
  );

  let corpus = CorpusBuilder::open(&db_path).expect("open built index");
  let provider = SqliteRagProvider::new(corpus);

  // Realistic user prompts -> (platform, prompt, expected substring in top-3 package IDs)
  let golden_cases: &[(&str, &str, &[&str])] = &[
    // Windows primary prompts
    (
      "windows",
      "my wifi keeps disconnecting",
      &["wifi", "network", "dns"],
    ),
    (
      "windows",
      "DNS lookup failing websites not loading",
      &["dns", "network"],
    ),
    (
      "windows",
      "printer spooler stuck jobs won't print",
      &["printer", "spooler"],
    ),
    (
      "windows",
      "Windows Update stuck downloading failing",
      &["windows-update", "update"],
    ),
    (
      "windows",
      "Windows Defender antivirus not starting",
      &["defender", "security", "malware"],
    ),
    (
      "windows",
      "disk space full temporary files cleanup",
      &["disk", "temp", "storage", "cleanup"],
    ),
    (
      "windows",
      "chrome browser cache slow freezing",
      &["chrome", "browser"],
    ),
    (
      "windows",
      "slow boot startup programs lagging",
      &["startup", "boot", "performance", "slow"],
    ),
    (
      "windows",
      "Microsoft Office Word Excel repair install",
      &["office"],
    ),
    (
      "windows",
      "Microsoft Store apps won't open download reset",
      &["store"],
    ),
    (
      "windows",
      "check disk health corrupted drive chkdsk repair",
      &["disk-health", "disk"],
    ),
    (
      "windows",
      "scan for malware suspicious virus threat",
      &["malware", "defender"],
    ),
    // macOS core prompts
    ("macos", "macOS DNS cache not resolving websites", &["dns"]),
    (
      "macos",
      "macOS wifi keeps dropping disconnecting",
      &["wifi", "network"],
    ),
    (
      "macos",
      "Spotlight search not finding files rebuild index",
      &["spotlight"],
    ),
    (
      "macos",
      "macOS disk storage almost full reclaim space",
      &["storage", "disk", "cleanup", "cache"],
    ),
    (
      "macos",
      "Safari browser slow clear cache",
      &["safari", "browser"],
    ),
    (
      "macos",
      "macOS bluetooth mouse keeps disconnecting",
      &["bluetooth"],
    ),
    (
      "macos",
      "macOS audio coreaudio no sound",
      &["audio", "sound"],
    ),
    (
      "macos",
      "macOS Mail app search broken rebuild index",
      &["mail"],
    ),
    (
      "macos",
      "macOS firewall blocking connections reset",
      &["firewall"],
    ),
    (
      "macos",
      "macOS memory RAM pressure purge clear",
      &["ram", "memory"],
    ),
    (
      "macos",
      "macOS Gatekeeper quarantine app cannot be opened",
      &["quarantine", "gatekeeper"],
    ),
    (
      "macos",
      "macOS Launchpad icons missing reset",
      &["launchpad"],
    ),
  ];

  let mut failures = Vec::new();
  for (platform, prompt, expected_keywords) in golden_cases {
    let symptoms = vec![(*prompt).to_string()];
    let ctx = provider
      .retrieve_context(&symptoms, platform, 5)
      .await
      .expect("retrieve_context should succeed");

    let top_ids: Vec<String> = ctx
      .results
      .iter()
      .take(3)
      .filter_map(|r| {
        r.metadata
          .get("fix_package_id")
          .or_else(|| r.metadata.get("id"))
          .and_then(|v| v.as_str())
          .map(String::from)
      })
      .collect();

    let matched = top_ids.iter().any(|id| {
      let lower = id.to_ascii_lowercase();
      expected_keywords.iter().any(|kw| lower.contains(kw))
    });

    if !matched {
      failures.push(format!(
        "[{platform}] prompt={prompt:?} expected one of {expected_keywords:?}, got top_ids={top_ids:?} (conf={:.3})",
        ctx.rag_confidence
      ));
    }
  }

  assert!(
    failures.is_empty(),
    "Golden JFX-first routing failures ({}/{}):\n{}",
    failures.len(),
    golden_cases.len(),
    failures.join("\n")
  );
}

#[tokio::test]
async fn unrelated_gibberish_prompts_do_not_false_match() {
  let packages_dir = fixtures_packages_dir();
  let tmp = tempfile::tempdir().unwrap();
  let db_path = tmp.path().join("jfx_neg.sqlite");

  build_jfx_index(&db_path, &packages_dir).expect("build_jfx_index");
  let provider = SqliteRagProvider::new(CorpusBuilder::open(&db_path).expect("open"));

  for prompt in [
    "zxqjvkpw mnbvcxz lkjhgfdsa",
    "quantum flamingo bicycle recipe",
    "purple elephant trampoline orchestra",
  ] {
    let ctx = provider
      .retrieve_context(&[prompt.to_string()], "windows", 5)
      .await
      .expect("retrieve_context");
    assert!(
      ctx.is_empty() || ctx.rag_confidence < 0.5,
      "gibberish prompt {prompt:?} must not trigger high-confidence match (got {} hits, conf={})",
      ctx.results.len(),
      ctx.rag_confidence
    );
  }
}

/// Deterministic unit-normalized concept embedder (zero network) for testing
/// Hybrid RAG platform isolation and L2-to-cosine confidence calibration.
struct ConceptEmbedder;

impl ConceptEmbedder {
  fn normalize(mut v: Vec<f32>) -> Vec<f32> {
    let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm > 0.0 {
      for x in &mut v {
        *x /= norm;
      }
    }
    v
  }

  /// Construct a unit vector in the (e0, e1) plane at exact angle `theta` from e0
  /// so `cos_sim(e0, vec_at_cosine(c)) == c` and L2 distance `d = sqrt(2*(1-c))`.
  fn vec_at_cosine(cos_target: f32) -> Vec<f32> {
    let c = cos_target.clamp(-1.0, 1.0);
    let s = (1.0 - c * c).max(0.0).sqrt();
    let mut v = vec![0.0_f32; 768];
    v[0] = c;
    v[1] = s;
    Self::normalize(v)
  }
}

impl Embedder for ConceptEmbedder {
  fn embed(&self, text: &str) -> justfixit_rag::Result<Vec<f32>> {
    let lower = text.to_ascii_lowercase();
    if lower.contains("exact_frozen") || lower.contains("frozen") {
      Ok(Self::vec_at_cosine(1.0))
    } else if lower.contains("near_beachball") {
      // Strong non-identical semantic match (cos_sim = 0.92, L2 d ≈ 0.40)
      Ok(Self::vec_at_cosine(0.92))
    } else {
      // Anisotropic unrelated embedding (cos_sim = 0.62, L2 d ≈ 0.87)
      Ok(Self::vec_at_cosine(0.62))
    }
  }
}

#[tokio::test]
async fn hybrid_rag_filters_platform_and_calibrates_l2_vector_confidence() {
  rag_vec::init_vec_extension();
  let corpus = CorpusBuilder::open_in_memory().expect("open in-memory");
  rag_vec::create_vec_tables(corpus.connection()).expect("create vec tables");

  // Insert a macOS-only fix and a Windows fix sharing the same semantic vector
  let mac_fix = FixDocument {
    id: "com.apple.spotlight.rebuild".into(),
    name: "Rebuild macOS Spotlight Index".into(),
    description: "Rebuilds Spotlight index when Finder search is frozen".into(),
    category: "performance".into(),
    platform: "macos".into(),
    detection: "mdutil".into(),
    steps: "mdutil -E /".into(),
    risk_level: "low".into(),
    rollback: String::new(),
  };
  let win_fix = FixDocument {
    id: "com.microsoft.search-index.rebuild".into(),
    name: "Rebuild Windows Search Index".into(),
    description: "Rebuilds Windows Search index when search is frozen".into(),
    category: "performance".into(),
    platform: "windows".into(),
    detection: "WSearch".into(),
    steps: "RESTART_SERVICE WSearch".into(),
    risk_level: "low".into(),
    rollback: String::new(),
  };
  corpus.insert_fix(&mac_fix).expect("insert mac");
  corpus.insert_fix(&win_fix).expect("insert win");

  let emb = ConceptEmbedder.embed("frozen").unwrap();
  rag_vec::insert_embedding(
    corpus.connection(),
    DocType::Fix,
    "com.apple.spotlight.rebuild",
    &emb,
  )
  .unwrap();
  rag_vec::insert_embedding(
    corpus.connection(),
    DocType::Fix,
    "com.microsoft.search-index.rebuild",
    &emb,
  )
  .unwrap();

  let provider = SqliteRagProvider::with_embedder(corpus, Box::new(ConceptEmbedder), true);

  // 1) Exact semantic vector with ZERO lexical overlap on Windows:
  //    - Must NOT leak macOS-only `com.apple.spotlight.rebuild`
  //    - Must return Windows fix with high confidence (>= 0.85)
  let exact_ctx = provider
    .retrieve_context(&["exact_frozen".to_string()], "windows", 5)
    .await
    .expect("exact hybrid query");
  assert!(!exact_ctx.results.is_empty());
  assert!(
    exact_ctx
      .results
      .iter()
      .all(|r| r.doc_id != "com.apple.spotlight.rebuild"),
    "macOS fix must NOT leak into Windows hybrid results: {:?}",
    exact_ctx.results
  );
  assert_eq!(
    exact_ctx.results[0].doc_id,
    "com.microsoft.search-index.rebuild"
  );
  assert!(
    exact_ctx.rag_confidence >= 0.85,
    "exact vector match should produce rag_confidence >= 0.85, got {}",
    exact_ctx.rag_confidence
  );

  // 2) Strong NON-IDENTICAL near-vector (cos_sim = 0.92, L2 d ≈ 0.40):
  //    Must still reach >= 0.75 confidence and isolate platform.
  let near_ctx = provider
    .retrieve_context(&["near_beachball".to_string()], "windows", 5)
    .await
    .expect("near hybrid query");
  assert!(!near_ctx.results.is_empty());
  assert_eq!(
    near_ctx.results[0].doc_id,
    "com.microsoft.search-index.rebuild"
  );
  assert!(
    near_ctx.rag_confidence >= 0.75,
    "near-vector (cos_sim=0.92) should reach rag_confidence >= 0.75, got {}",
    near_ctx.rag_confidence
  );

  // 3) Noisy unrelated embedding (cos_sim = 0.62, below 0.65 noise floor):
  //    Must stay strictly below the 0.50 routing match threshold!
  let noisy_ctx = provider
    .retrieve_context(&["unrelated_noise_query".to_string()], "windows", 5)
    .await
    .expect("noisy hybrid query");
  assert!(
    noisy_ctx.rag_confidence < 0.50,
    "noisy unrelated embedding (cos_sim=0.62) must stay < 0.50, got {}",
    noisy_ctx.rag_confidence
  );
}
