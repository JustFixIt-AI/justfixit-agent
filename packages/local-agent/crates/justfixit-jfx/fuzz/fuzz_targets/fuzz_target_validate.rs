#![no_main]
//! Adversarial fuzz target for the JFX package validator (VAL-04).
//!
//! Feeds arbitrary bytes to the loader/validator pipeline. Two layers are
//! exercised:
//!   1. `load_from_bytes` — JSON parsing + structural extraction.
//!   2. `validate_package` — full schema + semantic validation, but only
//!      when the bytes happen to parse as JSON (so the validator sees
//!      semi-structured, possibly hostile, values).
//!
//! Neither layer may panic on untrusted input — they must return `Err` (or
//! a `ValidationResult` with errors). A panic is a real bug to fix.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  // Layer 1: loader over raw bytes (handles non-UTF8, truncated JSON, etc.).
  let _ = justfixit_jfx::load_from_bytes(data);

  // Layer 2: if the bytes parse as JSON at all, run the validator directly
  // so it receives arbitrary semi-structured input (wrong types, deep
  // nesting, huge arrays, hostile operation strings, ...).
  if let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) {
    let _ = justfixit_jfx::validate_package(&value);
  }
});
