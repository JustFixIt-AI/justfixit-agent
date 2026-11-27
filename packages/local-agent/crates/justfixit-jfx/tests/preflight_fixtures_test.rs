//! Validate all existing .jfx fixtures pass preflight.
//! Fixtures are the source of truth — if a fixture fails, the check is wrong.

#![allow(clippy::unwrap_used)] // test code: unwraps on known-good path traversal
#![allow(clippy::redundant_closure_for_method_calls)] // auto-fix would degrade readability here
#![allow(clippy::print_stderr)] // eprintln! used for test diagnostic output (progress/skip/fail)

use justfixit_jfx::platform::detect_platform;
use justfixit_jfx::{load_from_bytes, preflight::preflight};
use std::fs;
use std::path::Path;

#[test]
fn all_existing_fixtures_pass_preflight() {
  let fixtures_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent().unwrap()  // crates/
        .parent().unwrap()  // local-agent/
        .parent().unwrap()  // packages/
        .parent().unwrap()  // repo root
        .join("fixtures/structured");

  let translator = detect_platform();
  let mut total = 0;
  let mut failed = Vec::new();

  for entry in walkdir::WalkDir::new(&fixtures_dir)
    .into_iter()
    .filter_map(|e| e.ok())
    .filter(|e| e.path().extension().is_some_and(|ext| ext == "jfx"))
  {
    let bytes = fs::read(entry.path()).expect("read fixture");
    let pkg = match load_from_bytes(&bytes) {
      Ok(p) => p,
      Err(e) => {
        // Skip fixtures that can't load (different issue)
        eprintln!("SKIP {}: {e}", entry.path().display());
        continue;
      }
    };

    // Only validate fixtures that target the current platform (or are universal)
    let platforms: Vec<String> = pkg
      .raw
      .pointer("/metadata/platform")
      .and_then(|v| {
        if let Some(arr) = v.as_array() {
          Some(
            arr
              .iter()
              .filter_map(|p| p.as_str().map(str::to_lowercase))
              .collect(),
          )
        } else {
          v.as_str().map(|s| vec![s.to_lowercase()])
        }
      })
      .unwrap_or_default();

    let current = translator.platform_name();
    if !platforms.is_empty() && !platforms.iter().any(|p| p == current) {
      // Skip cross-platform fixtures (platform mismatch is expected)
      eprintln!(
        "SKIP {}: targets {:?}, running on {current}",
        entry.path().display(),
        platforms
      );
      continue;
    }

    let report = preflight(&pkg, translator.as_ref());
    total += 1;
    if !report.passed {
      failed.push((
        entry.path().display().to_string(),
        report
          .errors
          .iter()
          .map(|e| format!("{}: {}", e.code, e.message))
          .collect::<Vec<_>>(),
      ));
    }
  }

  if !failed.is_empty() {
    for (path, errs) in &failed {
      eprintln!("FAILED: {path}");
      for e in errs {
        eprintln!("  - {e}");
      }
    }
    panic!("{} of {total} fixtures failed preflight", failed.len());
  }

  assert!(total > 0, "No fixtures found — check path");
  eprintln!("{total} fixtures passed preflight");
}
