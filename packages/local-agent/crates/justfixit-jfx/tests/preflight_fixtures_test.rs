//! Validate all non-Minecraft `.jfx` fixtures under `fixtures/structured/`
//! pass `load_from_bytes` and `preflight` on EVERY declared target platform
//! (`WindowsTranslator`, `MacosTranslator`, `LinuxTranslator`) — never silently
//! skipping load errors or non-host platforms.

#![allow(clippy::unwrap_used)] // test code: unwraps on known-good path traversal
#![allow(clippy::redundant_closure_for_method_calls)] // auto-fix would degrade readability here
#![allow(clippy::print_stderr)] // eprintln! used for test diagnostic output

use justfixit_jfx::platform::{
  PlatformTranslator, linux::LinuxTranslator, macos::MacosTranslator, windows::WindowsTranslator,
};
use justfixit_jfx::{load_from_bytes, preflight::preflight};
use std::fs;
use std::path::Path;

/// Explicit allowlist of legacy Minecraft-engine DSL packs executed by the
/// dedicated native Minecraft runtime rather than the standard JFX 1.0 schema.
fn is_legacy_minecraft_dsl_pack(rel: &str) -> bool {
  rel.starts_with("experimental/com.minecraft/")
    || rel.starts_with("community/io.justfixit.gaming/minecraft-")
}

#[test]
fn all_existing_fixtures_pass_preflight() {
  let fixtures_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
    .parent()
    .unwrap() // crates/
    .parent()
    .unwrap() // local-agent/
    .parent()
    .unwrap() // packages/
    .parent()
    .unwrap() // repo root
    .join("fixtures/structured");

  let win_translator = WindowsTranslator;
  let mac_translator = MacosTranslator;
  let linux_translator = LinuxTranslator;

  let mut total = 0usize;
  let mut skipped_minecraft = 0usize;
  let mut failed: Vec<(String, Vec<String>)> = Vec::new();

  let mut entries: Vec<_> = walkdir::WalkDir::new(&fixtures_dir)
    .into_iter()
    .filter_map(|e| e.ok())
    .filter(|e| e.path().extension().is_some_and(|ext| ext == "jfx"))
    .collect();
  entries.sort_by(|a, b| a.path().cmp(b.path()));

  for entry in entries {
    let rel = entry
      .path()
      .strip_prefix(&fixtures_dir)
      .unwrap_or_else(|_| entry.path())
      .to_string_lossy()
      .replace('\\', "/");

    if is_legacy_minecraft_dsl_pack(&rel) {
      skipped_minecraft += 1;
      continue;
    }

    let bytes = fs::read(entry.path()).expect("read fixture");
    let pkg = match load_from_bytes(&bytes) {
      Ok(p) => p,
      Err(e) => {
        failed.push((rel, vec![format!("load_from_bytes failed: {e}")]));
        continue;
      }
    };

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

    if platforms.is_empty() {
      failed.push((rel, vec!["missing /metadata/platform declaration".into()]));
      continue;
    }

    total += 1;
    let mut pkg_errs = Vec::new();
    for plat in &platforms {
      let translator: &dyn PlatformTranslator = match plat.as_str() {
        "windows" => &win_translator,
        "macos" => &mac_translator,
        "linux" => &linux_translator,
        other => {
          pkg_errs.push(format!("unsupported platform '{other}'"));
          continue;
        }
      };

      let report = preflight(&pkg, translator);
      if !report.passed {
        for e in report.errors {
          pkg_errs.push(format!("[{plat}] {}: {}", e.code, e.message));
        }
      }
    }

    if !pkg_errs.is_empty() {
      failed.push((rel, pkg_errs));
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

  assert!(
    total >= 135,
    "expected >= 135 non-Minecraft structured fixtures to be preflighted, got {total}"
  );
  eprintln!(
    "{total} non-Minecraft fixtures passed cross-platform preflight ({skipped_minecraft} Minecraft DSL packs skipped)"
  );
}
