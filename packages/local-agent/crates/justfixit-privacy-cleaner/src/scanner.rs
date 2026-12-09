//! Pure-Rust malware & persistence scanner (`SCAN` phase, zero GPL crates).
//!
//! Per OD-1 (`docs/plans/2026-05-25-privacy-cleaner.md` §4.1 & §10):
//! - Never links `libclamav` (GPL-v2 incompatible).
//! - Built-in EICAR standard test detection + SHA-256 known-bad hash corpus.
//! - Extensible [`MalwareRuleEngine`] trait ready for YARA-X rule packs.
//! - Persistence diffing (`diff_persistence_dir`) returns content SHA-256
//!   hashes only, never raw file paths or names.

use crate::fs_guard::{
  is_real_dir, read_regular_file_bounded, verify_contained_no_symlinks,
  verify_no_symlinks_on_existing_ancestors,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Hard cap on any single persistence file read during hashing (16 MiB).
const MAX_PERSISTENCE_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Standard EICAR antivirus test string (harmless industry-standard fixture).
pub const EICAR_TEST_SIGNATURE: &[u8] =
  b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

/// Severity of a malware/PUP match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FindingSeverity {
  Low,
  Medium,
  High,
  Critical,
}

/// Counts-safe finding metadata exposed to the UI (rule name + severity only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanFinding {
  pub rule_id: String,
  pub severity: FindingSeverity,
  /// SHA-256 digest of the matched file contents (never file name or path).
  pub content_sha256: String,
}

/// Internal match pairing the public finding with the path to quarantine.
#[derive(Debug, Clone)]
pub struct InternalScanMatch {
  pub finding: ScanFinding,
  pub path: PathBuf,
}

/// Summary of a `SCAN` pass.
#[derive(Debug, Clone)]
pub struct ScanReport {
  pub files_scanned: u64,
  pub findings: Vec<ScanFinding>,
  pub(crate) matches: Vec<InternalScanMatch>,
}

impl ScanReport {
  pub fn is_clean(&self) -> bool {
    self.findings.is_empty()
  }

  /// Paths flagged for encrypted quarantine (internal agent use only).
  pub fn flagged_paths(&self) -> Vec<&Path> {
    self.matches.iter().map(|m| m.path.as_path()).collect()
  }
}

/// Pluggable rule engine trait (allows dropping in compiled YARA-X rules
/// without coupling the core privacy cleaner to a specific rule compiler).
pub trait MalwareRuleEngine: Send + Sync {
  fn scan_bytes(&self, data: &[u8], sha256_hex: &str) -> Option<(String, FindingSeverity)>;
}

/// Pure-Rust scanner combining EICAR detection, a SHA-256 known-bad hash
/// corpus, and optional custom [`MalwareRuleEngine`] implementations.
pub struct Scanner {
  known_bad_hashes: BTreeMap<String, (String, FindingSeverity)>,
  extra_engines: Vec<Box<dyn MalwareRuleEngine>>,
  max_file_bytes: u64,
}

impl std::fmt::Debug for Scanner {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("Scanner")
      .field("known_bad_hash_count", &self.known_bad_hashes.len())
      .field("extra_engine_count", &self.extra_engines.len())
      .field("max_file_bytes", &self.max_file_bytes)
      .finish()
  }
}

impl Default for Scanner {
  fn default() -> Self {
    Self::new()
  }
}

impl Scanner {
  /// Create a scanner with EICAR detection enabled and a 50 MiB per-file cap.
  pub fn new() -> Self {
    Self {
      known_bad_hashes: BTreeMap::new(),
      extra_engines: Vec::new(),
      max_file_bytes: 50 * 1024 * 1024,
    }
  }

  /// Register a known-bad SHA-256 hex digest with rule ID and severity.
  pub fn add_bad_hash(
    &mut self,
    sha256_hex: impl Into<String>,
    rule_id: impl Into<String>,
    severity: FindingSeverity,
  ) {
    self.known_bad_hashes.insert(
      sha256_hex.into().trim().to_ascii_lowercase(),
      (rule_id.into(), severity),
    );
  }

  /// Attach an external rule engine (e.g., YARA-X rule bundle).
  pub fn add_rule_engine(&mut self, engine: Box<dyn MalwareRuleEngine>) {
    self.extra_engines.push(engine);
  }

  /// Scan an explicit list of candidate files.
  pub fn scan_paths<I, P>(&self, paths: I) -> ScanReport
  where
    I: IntoIterator<Item = P>,
    P: AsRef<Path>,
  {
    let mut files_scanned = 0u64;
    let mut findings = Vec::new();
    let mut found_matches = Vec::new();

    for p in paths {
      let path = p.as_ref();
      if verify_no_symlinks_on_existing_ancestors(path).is_err() {
        continue;
      }
      let Ok(bytes) = read_regular_file_bounded(path, self.max_file_bytes) else {
        continue;
      };
      files_scanned = files_scanned.saturating_add(1);

      let digest = sha256_hex(&bytes);
      let rule_hit = self.match_bytes(&bytes, &digest);

      if let Some((rule_id, severity)) = rule_hit {
        let finding = ScanFinding {
          rule_id,
          severity,
          content_sha256: digest,
        };
        found_matches.push(InternalScanMatch {
          finding: finding.clone(),
          path: path.to_path_buf(),
        });
        findings.push(finding);
      }
    }

    ScanReport {
      files_scanned,
      findings,
      matches: found_matches,
    }
  }

  fn match_bytes(&self, bytes: &[u8], digest: &str) -> Option<(String, FindingSeverity)> {
    // 1. EICAR smoke-test signature
    if bytes
      .windows(EICAR_TEST_SIGNATURE.len())
      .any(|w| w == EICAR_TEST_SIGNATURE)
    {
      return Some((
        "EICAR-Standard-Test-File".to_string(),
        FindingSeverity::High,
      ));
    }

    // 2. Known-bad SHA-256 hash corpus
    if let Some((rule_id, severity)) = self.known_bad_hashes.get(digest) {
      return Some((rule_id.clone(), *severity));
    }

    // 3. Pluggable rule engines (e.g., YARA-X)
    for engine in &self.extra_engines {
      if let Some(hit) = engine.scan_bytes(bytes, digest) {
        return Some(hit);
      }
    }

    None
  }
}

/// Content-hash-only diff of a persistence directory (e.g. LaunchAgents or
/// Windows Startup) against a pre-window baseline. Never returns raw paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceDiff {
  pub added_hashes: Vec<String>,
  pub removed_hashes: Vec<String>,
}

/// Snapshot a persistence directory into a set of content SHA-256 hashes.
///
/// Rejects symlinks on `dir`, its ancestors, and any child entries, and reads
/// each regular file via `O_NOFOLLOW` with a 16 MiB cap (`BUG-030`).
pub fn snapshot_persistence_hashes(dir: &Path) -> BTreeSet<String> {
  let mut hashes = BTreeSet::new();
  if verify_no_symlinks_on_existing_ancestors(dir).is_err() || !is_real_dir(dir) {
    return hashes;
  }
  let Ok(entries) = std::fs::read_dir(dir) else {
    return hashes;
  };
  for entry in entries.flatten() {
    let path = entry.path();
    if verify_contained_no_symlinks(dir, &path).is_ok()
      && let Ok(bytes) = read_regular_file_bounded(&path, MAX_PERSISTENCE_FILE_BYTES)
    {
      hashes.insert(sha256_hex(&bytes));
    }
  }
  hashes
}

/// Diff two content-hash snapshots (`baseline` vs `current`).
pub fn diff_persistence_hashes(
  baseline: &BTreeSet<String>,
  current: &BTreeSet<String>,
) -> PersistenceDiff {
  PersistenceDiff {
    added_hashes: current.difference(baseline).cloned().collect(),
    removed_hashes: baseline.difference(current).cloned().collect(),
  }
}

/// Compute lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
  let mut hasher = Sha256::new();
  hasher.update(bytes);
  hex::encode(hasher.finalize())
}
