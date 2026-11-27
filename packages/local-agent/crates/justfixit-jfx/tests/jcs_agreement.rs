//! SPIKE: cross-language RFC 8785 (JCS) content-hash agreement.
//!
//! Proves the Rust `recompute_content_hash` reproduces, byte-for-byte, the
//! `signatures.content_hash` produced by the single TypeScript helper
//! `computeContentHash` (`packages/jfx-lang/src/signature-contract.ts`), which
//! uses the npm `canonicalize@2.1.0` (RFC 8785 JCS) package.
//!
//! Covers `fixtures/signing/golden-vector.json` plus every
//! `fixtures/packages/*.json`. If any committed hash diverges, the test fails
//! and prints expected-vs-actual for each file so the divergence pattern is
//! visible — we DO NOT mutate committed hashes or weaken assertions.

// Spike test prints per-fixture results under --nocapture.
#![allow(clippy::print_stdout)]

use std::fs;
use std::path::PathBuf;

use justfixit_jfx::recompute_content_hash;

fn repo_root() -> PathBuf {
  // crate dir = <root>/packages/local-agent/crates/justfixit-jfx
  PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../..")
}

fn committed_content_hash(v: &serde_json::Value) -> Option<String> {
  v.get("signatures")?
    .get("content_hash")?
    .as_str()
    .map(str::to_string)
}

fn fixture_files() -> Vec<PathBuf> {
  let mut files = vec![repo_root().join("fixtures/signing/golden-vector.json")];
  let pkg_dir = repo_root().join("fixtures/packages");
  let mut pkgs: Vec<PathBuf> = fs::read_dir(&pkg_dir)
    .expect("read fixtures/packages dir")
    .filter_map(|e| e.ok().map(|e| e.path()))
    .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
    .collect();
  pkgs.sort();
  files.extend(pkgs);
  files
}

#[test]
fn rust_jcs_reproduces_ts_content_hash_for_all_fixtures() {
  let files = fixture_files();
  assert!(!files.is_empty(), "no fixtures discovered");

  let mut mismatches: Vec<String> = Vec::new();
  let mut checked = 0usize;

  for path in &files {
    let bytes = fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let value: serde_json::Value =
      serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));

    let Some(expected) = committed_content_hash(&value) else {
      panic!("{} has no signatures.content_hash", path.display());
    };

    let actual = recompute_content_hash(&value)
      .unwrap_or_else(|e| panic!("recompute {}: {e}", path.display()));

    checked += 1;

    if actual == expected {
      println!("OK  {}  {actual}", path.display());
    } else {
      mismatches.push(format!(
        "  {}\n    expected (TS committed): {expected}\n    actual   (Rust JCS)    : {actual}",
        path.display()
      ));
    }
  }

  println!(
    "\nChecked {checked} fixtures, {} mismatch(es)",
    mismatches.len()
  );

  assert!(
    mismatches.is_empty(),
    "cross-language JCS content_hash agreement FAILED for {}/{} fixtures:\n{}",
    mismatches.len(),
    checked,
    mismatches.join("\n")
  );
}
