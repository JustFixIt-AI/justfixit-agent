#![no_main]
//! Adversarial fuzz target for the JFX operation parser (VAL-04).
//!
//! Feeds arbitrary bytes — interpreted as a UTF-8 (lossy) string — to
//! `parse_operation`. The parser must NEVER panic on untrusted input: it
//! must return `Ok` or `Err`. A panic here is a real bug to fix.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  // Non-UTF8 input is expected; feed it through lossily so the parser sees
  // arbitrary (possibly malformed) strings without us pre-filtering bytes.
  let line = String::from_utf8_lossy(data);
  let _ = justfixit_jfx::parse_operation(&line);
});
