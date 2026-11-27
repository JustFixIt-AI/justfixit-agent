#![allow(clippy::unwrap_used, clippy::panic, clippy::uninlined_format_args)]
#![allow(clippy::print_stderr, clippy::needless_raw_string_hashes)]
#![allow(
  clippy::cast_possible_truncation,
  clippy::cast_sign_loss,
  clippy::cast_lossless
)]
#![allow(clippy::cast_precision_loss, clippy::single_char_pattern)]
#![allow(clippy::manual_string_new, clippy::redundant_closure)]
#![allow(clippy::stable_sort_primitive, clippy::format_collect)]
#![allow(unused_variables, unused_imports, dead_code)]
#![allow(unused_qualifications, clippy::assertions_on_constants)]
#![allow(
  clippy::absurd_extreme_comparisons,
  clippy::used_underscore_binding,
  unused_comparisons
)]
#![allow(clippy::needless_borrows_for_generic_args)]
#![allow(clippy::field_reassign_with_default, clippy::unreadable_literal)]
#![allow(clippy::or_fun_call, clippy::map_unwrap_or)]
#![allow(clippy::items_after_statements, clippy::map_clone)]
#![allow(clippy::disallowed_types, clippy::ignore_without_reason)]
#![allow(clippy::expect_fun_call, clippy::manual_let_else)]
#![allow(clippy::single_match_else, clippy::used_underscore_items)]
#![allow(clippy::redundant_closure_for_method_calls)]
//! Integration tests for JFX package loading and execution.
//!
//! These tests verify the full path: load from disk → validate → execute
//! (dry-run mode, since we don't want tests actually restarting services).

use justfixit_agent::agent::executor;
use justfixit_agent::agent::loader;
use justfixit_agent::*;
use std::path::Path;

const FIXTURES_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

// ---------------------------------------------------------------------------
// Loader tests
// ---------------------------------------------------------------------------

#[test]
fn test_load_printer_spooler_fix() {
  let path = Path::new(FIXTURES_DIR).join("printer-spooler-fix.json");
  let pkg = loader::load_package(&path).expect("should load valid package");

  assert_eq!(pkg.name, "printer-spooler-restart");
  assert_eq!(pkg.version, "1.0.0");
  assert_eq!(pkg.steps.len(), 2);
  assert_eq!(pkg.prerequisites.len(), 2);
  assert_eq!(pkg.tier, FixTier::Safe);
}

#[test]
fn test_load_dns_flush_fix() {
  let path = Path::new(FIXTURES_DIR).join("dns-flush-fix.json");
  let pkg = loader::load_package(&path).expect("should load valid package");

  assert_eq!(pkg.name, "dns-cache-flush");
  assert_eq!(pkg.steps.len(), 2);
}

#[test]
fn test_invalid_package_no_steps_rejected() {
  let path = Path::new(FIXTURES_DIR).join("invalid-no-steps.json");
  let result = loader::load_package(&path);

  assert!(result.is_err());
  let err = result.unwrap_err().to_string();
  assert!(
    err.contains("no steps"),
    "error should mention steps: {}",
    err
  );
}

#[test]
fn test_missing_file_rejected() {
  let path = Path::new(FIXTURES_DIR).join("nonexistent.json");
  let result = loader::load_package(&path);

  assert!(result.is_err());
  assert!(matches!(
    result.unwrap_err(),
    loader::LoadError::NotFound(_)
  ));
}

#[test]
fn test_load_packages_from_fixtures_dir() {
  let path = Path::new(FIXTURES_DIR);
  let packages = loader::load_packages_from_dir(path).expect("should read dir");

  // Should load 2 valid packages, skip 1 invalid
  assert_eq!(
    packages.len(),
    2,
    "expected 2 valid packages, got {}: {:?}",
    packages.len(),
    packages.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>()
  );
}

// ---------------------------------------------------------------------------
// Disk space check
// ---------------------------------------------------------------------------

#[test]
fn test_disk_space_check_passes_on_dev_machine() {
  // Any dev machine should have at least 100MB free
  let prereqs = vec![Prerequisite {
    check: PrerequisiteCheck::MinDiskSpaceMb(100),
    description: "100MB free".into(),
  }];

  // We can't call check_prerequisites directly (it's private in executor),
  // but we can verify the disk enumeration it uses works
  let disks = justfixit_agent::platform::disks::list_disks();
  let root_available = disks
    .iter()
    .find(|d| d.mount_point == "/")
    // Windows has no "/" mount point; fall back to any disk (mirrors the
    // executor's check_prerequisites fallback).
    .or_else(|| disks.first())
    .map(|d| d.available_bytes / (1024 * 1024));

  assert!(
    root_available.unwrap_or(0) > 100,
    "dev machine should have >100MB free"
  );
  let _ = prereqs; // used for documentation
}

// ---------------------------------------------------------------------------
// Dry-run execution (via execute_fix_from_file)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_dry_run_from_file_fails_signature() {
  // Dry run still verifies signature — our test fixtures have fake signatures
  // so this should fail at signature verification
  let path = Path::new(FIXTURES_DIR).join("printer-spooler-fix.json");
  let fake_key = [0u8; 32];

  let result = justfixit_agent::agent::execute_fix_from_file(
    &path, &fake_key, true, // dry_run
  )
  .await;

  // Should fail because signature is fake
  assert!(result.is_err());
  let err = result.unwrap_err().to_string();
  assert!(
    err.contains("signature") || err.contains("Signature"),
    "should fail on signature: {}",
    err
  );
}

#[tokio::test]
async fn test_execute_fix_from_nonexistent_file() {
  let path = Path::new("/nonexistent/package.json");
  let fake_key = [0u8; 32];

  let result = justfixit_agent::agent::execute_fix_from_file(path, &fake_key, true).await;

  assert!(result.is_err());
  let err = result.unwrap_err().to_string();
  assert!(
    err.contains("not found") || err.contains("prerequisite"),
    "should report file not found: {}",
    err
  );
}

// ---------------------------------------------------------------------------
// Package serialization round-trip
// ---------------------------------------------------------------------------

#[test]
fn test_package_roundtrip_serialization() {
  let path = Path::new(FIXTURES_DIR).join("printer-spooler-fix.json");
  let pkg = loader::load_package(&path).unwrap();

  // Serialize back to JSON and reload
  let json = serde_json::to_string_pretty(&pkg).unwrap();
  let reloaded: JfxPackage = serde_json::from_str(&json).unwrap();

  assert_eq!(pkg.name, reloaded.name);
  assert_eq!(pkg.version, reloaded.version);
  assert_eq!(pkg.steps.len(), reloaded.steps.len());
}
