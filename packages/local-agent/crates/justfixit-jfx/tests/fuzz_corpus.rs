//! VAL-04: stable (no-nightly) regression harness for the cargo-fuzz corpus.
//!
//! Replays every seed input under `fuzz/corpus/<target>/` through the same
//! entry points the libfuzzer targets exercise, asserting the parser,
//! loader, and validator return gracefully (Ok/Err/ValidationResult) and
//! NEVER panic on untrusted input. This runs under plain `cargo test` so the
//! no-panic guarantee is enforced in CI without nightly or cargo-fuzz.
//!
//! Run: `cargo test -p justfixit-jfx fuzz_corpus`

use std::fs;
use std::path::PathBuf;

fn corpus_dir(target: &str) -> PathBuf {
  PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    .join("fuzz")
    .join("corpus")
    .join(target)
}

fn read_corpus(target: &str) -> Vec<(String, Vec<u8>)> {
  let dir = corpus_dir(target);
  let mut entries: Vec<(String, Vec<u8>)> = fs::read_dir(&dir)
    .unwrap_or_else(|e| panic!("missing corpus dir {}: {e}", dir.display()))
    .filter_map(Result::ok)
    .filter(|e| e.path().is_file())
    .map(|e| {
      let name = e.file_name().to_string_lossy().into_owned();
      let bytes = fs::read(e.path()).expect("read corpus file");
      (name, bytes)
    })
    .collect();
  entries.sort_by(|a, b| a.0.cmp(&b.0));
  entries
}

/// Mirror of `fuzz_targets/fuzz_target_parse.rs`: arbitrary bytes -> parser.
fn drive_parse(data: &[u8]) {
  let line = String::from_utf8_lossy(data);
  let _ = justfixit_jfx::parse_operation(&line);
}

/// Mirror of `fuzz_targets/fuzz_target_validate.rs`: bytes -> loader, then
/// JSON-parseable bytes -> validator.
fn drive_validate(data: &[u8]) {
  let _ = justfixit_jfx::load_from_bytes(data);
  if let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) {
    let _ = justfixit_jfx::validate_package(&value);
  }
}

#[test]
fn fuzz_corpus_parse_target_never_panics() {
  let corpus = read_corpus("fuzz_target_parse");
  assert!(!corpus.is_empty(), "parse corpus must contain seed inputs");
  for (_name, bytes) in &corpus {
    // If any input panics, the test process aborts and libtest names the test.
    drive_parse(bytes);
    // Also feed the seed cross-wise to the validator: hardening, no panic.
    drive_validate(bytes);
  }
}

#[test]
fn fuzz_corpus_validate_target_never_panics() {
  let corpus = read_corpus("fuzz_target_validate");
  assert!(
    !corpus.is_empty(),
    "validate corpus must contain seed inputs"
  );
  for (_name, bytes) in &corpus {
    drive_validate(bytes);
    drive_parse(bytes);
  }
}

/// Targeted no-panic checks for adversarial shapes that are easy to get
/// wrong (deep nesting, non-UTF8, huge strings, type confusion) without
/// relying on on-disk corpus files.
#[test]
fn fuzz_inline_adversarial_inputs_never_panic() {
  // Deeply nested JSON arrays — serde_json's recursion limit should reject
  // this with Err rather than overflowing the stack.
  let deep = format!("{}{}", "[".repeat(20_000), "]".repeat(20_000));
  drive_validate(deep.as_bytes());

  // Non-UTF8 bytes.
  drive_parse(&[0xff, 0xfe, 0x00, 0x01, 0x80, 0x80]);
  drive_validate(&[0xff, 0xfe, 0x00, 0x01, 0x80, 0x80]);

  // Huge operation string.
  let huge = format!("LOG {}", "x".repeat(200_000));
  drive_parse(huge.as_bytes());

  // Truncated / partial JSON.
  for s in ["{", "[", "{\"a\":", "\"unterminated", "{\"metadata\":"] {
    drive_validate(s.as_bytes());
  }

  // Type-confused package fields.
  let confused =
    br#"{"metadata":{"name":42,"description":[],"platform":{},"category":true},"execution":99}"#;
  drive_validate(confused);
}
