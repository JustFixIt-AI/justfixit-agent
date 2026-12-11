//! Cross-language RFC 8785 (JCS) content-hash agreement.
//!
//! Proves the Rust `recompute_content_hash` reproduces, byte-for-byte, the
//! `signatures.content_hash` produced by the single TypeScript helper
//! `computeContentHash` (`packages/jfx-lang/src/signature-contract.ts`), which
//! uses the npm `canonicalize@2.1.0` (RFC 8785 JCS) package.
//!
//! Covers `fixtures/signing/golden-vector.json`, every `fixtures/packages/*.json`,
//! every `fixtures/structured/**/*.jfx`, RFC 8785 §3.2.3 UTF-16 astral-plane key
//! ordering, and IEEE 754 safe-integer fail-closed rejection.

// Prints per-fixture results under --nocapture.
#![allow(clippy::print_stdout)]

use std::fs;
use std::path::PathBuf;

use justfixit_jfx::{canonicalize_value, recompute_content_hash};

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

  let structured_dir = repo_root().join("fixtures/structured");
  let mut structured: Vec<PathBuf> = walkdir::WalkDir::new(&structured_dir)
    .into_iter()
    .filter_map(Result::ok)
    .map(walkdir::DirEntry::into_path)
    .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("jfx"))
    .collect();
  structured.sort();
  files.extend(structured);
  files
}

#[test]
fn rust_jcs_reproduces_ts_content_hash_for_all_fixtures() {
  let files = fixture_files();
  assert!(
    files.len() >= 150,
    "expected golden vector + packages + structured fixtures, discovered {}",
    files.len()
  );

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

#[test]
fn rust_jcs_matches_ts_utf16_astral_key_order_sha256() {
  // RFC 8785 §3.2.3: U+10000 (UTF-16 surrogate pair 0xD800, 0xDC00) MUST sort
  // before U+FFFF (UTF-16 0xFFFF), matching JavaScript/TypeScript `canonicalize`.
  let val = serde_json::json!({
    "\u{10000}": 1,
    "\u{ffff}": 2,
    "a": 3
  });
  let canon = canonicalize_value(&val).expect("canonicalize astral keys");
  assert_eq!(canon, "{\"a\":3,\"\u{10000}\":1,\"\u{ffff}\":2}");
  assert_eq!(
    recompute_content_hash(&val).expect("hash astral keys"),
    "sha256:fe13f01b100da846fe864aa07d9df7cfe9ec8499fd0638967cbfdb33fef91321"
  );
}

#[test]
fn rust_jcs_rejects_unsafe_integers_fail_closed() {
  for raw in [
    r#"{"id": 9007199254740993}"#,
    r#"{"id": -9007199254740993}"#,
    r#"{"nested": [9007199254740993]}"#,
  ] {
    let val: serde_json::Value = serde_json::from_str(raw).expect("parse json");
    assert!(
      recompute_content_hash(&val).is_err(),
      "expected unsafe integer in {raw} to fail closed"
    );
  }
}
