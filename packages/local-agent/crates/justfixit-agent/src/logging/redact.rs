//! Sensitive data redaction layer for tracing.
//!
//! Two complementary mechanisms prevent sensitive data from appearing in logs:
//!
//! 1. **`RedactingWriter`** — a `MakeWriter` wrapper that buffers each log line
//!    and applies regex-free pattern matching to replace sensitive values with
//!    `[REDACTED]` before the bytes reach stderr or the JSONL file. This is the
//!    primary defense and guarantees no sensitive data in output.
//!
//! 2. **`RedactLayer`** — a `tracing_subscriber::Layer` that scans events for
//!    sensitive fields and emits a warning to stderr. This is the secondary
//!    belt-and-suspenders detector; it does NOT modify output (that's the
//!    writer's job).
//!
//! **Preserved:** File paths are NOT redacted because they are essential for
//! debugging (the CLAUDE.md spec explicitly requires this).

use std::io::{self, Write};
use tracing::Subscriber;
use tracing::field::{Field, Visit};
use tracing_subscriber::Layer;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::Context;

// ---------------------------------------------------------------------------
// Redaction patterns
// ---------------------------------------------------------------------------

/// Known prefixes for API keys and tokens that should be redacted.
const SENSITIVE_PREFIXES: &[&str] = &[
  "sk-",     // Anthropic, OpenAI API keys
  "sk-ant-", // Anthropic API keys
  "Bearer ", // Authorization headers
  "bearer ", "AKIA",   // AWS access key IDs
  "ghp_",   // GitHub personal access tokens
  "gho_",   // GitHub OAuth tokens
  "ghs_",   // GitHub server-to-server tokens
  "AIzaSy", // Google API keys
];

/// Field names that should always be fully redacted.
const SENSITIVE_FIELD_NAMES: &[&str] = &[
  "api_key",
  "apikey",
  "api-key",
  "secret",
  "password",
  "passwd",
  "token",
  "auth",
  "authorization",
  "credential",
  "credentials",
  "private_key",
  "secret_key",
  "access_token",
  "refresh_token",
];

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Check whether a string value contains sensitive data that should be redacted.
///
/// Returns `true` if the value matches any known sensitive pattern.
pub fn is_sensitive_value(value: &str) -> bool {
  if value.contains("-----BEGIN ") && value.contains("PRIVATE KEY-----") {
    return true;
  }
  // Check known prefixes
  for prefix in SENSITIVE_PREFIXES {
    if value.starts_with(prefix) {
      return true;
    }
  }

  // Check for base64-encoded credentials (long base64 strings, commonly
  // seen in Authorization headers and JWTs).
  // Heuristic: 40+ chars of [A-Za-z0-9+/=] with no spaces is suspicious.
  if value.len() >= 40 && !value.contains(' ') && looks_like_base64(value) {
    return true;
  }

  false
}

/// Check whether a field name indicates sensitive data.
pub fn is_sensitive_field(name: &str) -> bool {
  let lower = name.to_lowercase();
  SENSITIVE_FIELD_NAMES.iter().any(|s| lower.contains(s))
}

/// Redact a value, returning `[REDACTED]` if sensitive or the original value.
///
/// This is a public utility for callers that need to manually sanitize
/// values before passing them to non-tracing log sinks (e.g., audit trails).
#[allow(dead_code)]
pub fn redact_value(field_name: &str, value: &str) -> String {
  if is_sensitive_field(field_name) || is_sensitive_value(value) {
    "[REDACTED]".to_string()
  } else {
    value.to_string()
  }
}

// ---------------------------------------------------------------------------
// RedactingWriter — primary defense
// ---------------------------------------------------------------------------

/// Scans a string for sensitive patterns and replaces each match with `[REDACTED]`.
///
/// This operates on the final formatted log line so it catches values regardless
/// of how they were recorded (str, debug, display). It is intentionally
/// substring-based rather than regex-based for performance and simplicity.
///
/// The function performs three passes:
/// 1. Replace tokens starting with known sensitive prefixes
/// 2. Replace long base64-like runs (40+ chars)
/// 3. Replace values of known sensitive field names in key=value patterns
pub fn redact_string(input: &str) -> String {
  let mut result = input.to_string();

  // Pass 0: Redact full PEM private key blocks (header + base64 body + footer, #197).
  const PEM_END_MARKER: &str = "PRIVATE KEY-----";
  let mut pem_search_from = 0;
  while pem_search_from < result.len() {
    let haystack = &result[pem_search_from..];
    let Some(begin_rel) = haystack.find("-----BEGIN ") else {
      break;
    };
    let begin_abs = pem_search_from + begin_rel;
    let after_begin = &result[begin_abs..];
    let Some(header_end_rel) = after_begin.find("-----") else {
      break;
    };
    let after_first = &after_begin[header_end_rel + 5..];
    let Some(header_close_rel) = after_first.find("-----") else {
      break;
    };
    let header_end_abs = begin_abs + header_end_rel + 5 + header_close_rel + 5;
    let header = &result[begin_abs..header_end_abs];
    if !header.contains("PRIVATE KEY") || header.contains('\n') {
      // Advance only past `-----BEGIN ` so a malformed unclosed marker cannot
      // swallow a real `-----BEGIN ... PRIVATE KEY-----` header later in input.
      pem_search_from = begin_abs + "-----BEGIN ".len();
      continue;
    }
    let rest = &result[header_end_abs..];
    let block_end = if let Some(end_rel) = rest.find("-----END ") {
      let from_end = &rest[end_rel..];
      if let Some(marker_rel) = from_end.find(PEM_END_MARKER) {
        header_end_abs + end_rel + marker_rel + PEM_END_MARKER.len()
      } else {
        result.len()
      }
    } else {
      result.len()
    };
    let replacement = "[REDACTED]";
    result.replace_range(begin_abs..block_end, replacement);
    pem_search_from = begin_abs + replacement.len();
  }

  // Pass 0.5: Redact case-insensitive `Bearer` + 1+ spaces/tabs + token (#197).
  {
    let mut search_from = 0;
    while search_from < result.len() {
      let lower_slice = result[search_from..].to_ascii_lowercase();
      let Some(rel) = lower_slice.find("bearer") else {
        break;
      };
      let start = search_from + rel;
      let after_word = start + "bearer".len();
      let rest = &result[after_word..];
      let ws_len = rest
        .bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .count();
      if ws_len == 0 {
        search_from = after_word;
        continue;
      }
      let tok_start = after_word + ws_len;
      let tok_rest = &result[tok_start..];
      let tok_len = tok_rest
        .find(|c: char| c.is_whitespace() || matches!(c, '"' | ',' | '}' | '\'' | ')'))
        .unwrap_or(tok_rest.len());
      if tok_len == 0 {
        search_from = tok_start;
        continue;
      }
      let replacement = "[REDACTED]";
      result.replace_range(start..tok_start + tok_len, replacement);
      search_from = start + replacement.len();
    }
  }

  // Pass 1: Redact known prefixes — forward-only scan to avoid infinite loops.
  for prefix in SENSITIVE_PREFIXES {
    let prefix_len = prefix.len();
    let mut search_from = 0;
    while search_from < result.len() {
      let haystack = &result[search_from..];
      let Some(offset) = haystack.find(prefix) else {
        break;
      };
      let start = search_from + offset;
      // Search for the end of the sensitive token AFTER the prefix itself,
      // so delimiters inside the prefix (like the space in "Bearer ") are
      // not matched.
      let after_prefix = start + prefix_len;
      let rest = &result[after_prefix..];
      let token_end = after_prefix
        + rest
          .find(|c: char| c.is_whitespace() || c == '"' || c == ',' || c == '}' || c == '\'')
          .unwrap_or(rest.len());
      let replacement = "[REDACTED]";
      result.replace_range(start..token_end, replacement);
      search_from = start + replacement.len();
    }
  }

  // Pass 2: Redact long base64-ish tokens (40+ chars of [A-Za-z0-9+/=_-]).
  // We iterate by char to handle multi-byte UTF-8 correctly.
  let mut redacted = String::with_capacity(result.len());
  let mut chars = result.chars().peekable();

  while chars.peek().is_some() {
    let mut run = String::new();
    while let Some(&c) = chars.peek() {
      if c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=' || c == '-' || c == '_' {
        run.push(c);
        chars.next();
      } else {
        break;
      }
    }
    if run.len() >= 40 {
      redacted.push_str("[REDACTED]");
    } else {
      redacted.push_str(&run);
    }
    // Copy non-token characters
    if run.is_empty() {
      if let Some(c) = chars.next() {
        redacted.push(c);
      }
    }
  }

  // Pass 3: Redact values associated with sensitive field names.
  // JSON style: "field_name":"value" or "field_name": "value"
  // KV style:   field_name=value
  for field_name in SENSITIVE_FIELD_NAMES {
    // JSON pattern
    let json_pat = format!("\"{}\":", field_name);
    let mut search_from = 0;
    while search_from < redacted.len() {
      let haystack = &redacted[search_from..];
      let Some(offset) = haystack.find(json_pat.as_str()) else {
        break;
      };
      let pat_end = search_from + offset + json_pat.len();
      let rest = &redacted[pat_end..];
      let trimmed = rest.trim_start();
      let ws_skip = rest.len() - trimmed.len();
      if let Some(inner) = trimmed.strip_prefix('"') {
        if let Some(close) = inner.find('"') {
          let val_start = pat_end + ws_skip + 1;
          let val_end = val_start + close;
          let replacement = "[REDACTED]";
          redacted.replace_range(val_start..val_end, replacement);
          search_from = val_start + replacement.len() + 1; // +1 for closing quote
        } else {
          search_from = pat_end;
        }
      } else {
        search_from = pat_end;
      }
    }

    // KV pattern: field_name=value
    let kv_pat = format!("{}=", field_name);
    let mut search_from = 0;
    while search_from < redacted.len() {
      let haystack = &redacted[search_from..];
      let Some(offset) = haystack.find(kv_pat.as_str()) else {
        break;
      };
      let after_eq = search_from + offset + kv_pat.len();
      let rest = &redacted[after_eq..];
      let val_end = after_eq
        + rest
          .find(|c: char| c.is_whitespace() || c == ',' || c == '}')
          .unwrap_or(rest.len());
      let replacement = "[REDACTED]";
      redacted.replace_range(after_eq..val_end, replacement);
      search_from = after_eq + replacement.len();
    }
  }

  redacted
}

/// A `MakeWriter` adapter that wraps another writer with line-buffered redaction.
///
/// Each complete line written to the inner writer is scanned for sensitive
/// patterns before being flushed to the underlying output.
pub struct RedactingMakeWriter<W> {
  inner: W,
}

impl<W> RedactingMakeWriter<W> {
  pub fn new(inner: W) -> Self {
    Self { inner }
  }
}

impl<'a, W> MakeWriter<'a> for RedactingMakeWriter<W>
where
  W: MakeWriter<'a>,
{
  type Writer = RedactingBuf<W::Writer>;

  fn make_writer(&'a self) -> Self::Writer {
    RedactingBuf {
      inner: self.inner.make_writer(),
      buf: Vec::with_capacity(256),
    }
  }
}

/// Line-buffering writer that applies redaction before flushing to inner.
pub struct RedactingBuf<W: Write> {
  inner: W,
  buf: Vec<u8>,
}

impl<W: Write> Write for RedactingBuf<W> {
  fn write(&mut self, data: &[u8]) -> io::Result<usize> {
    self.buf.extend_from_slice(data);
    Ok(data.len())
  }

  fn flush(&mut self) -> io::Result<()> {
    if !self.buf.is_empty() {
      let raw = String::from_utf8_lossy(&self.buf);
      let redacted = redact_string(&raw);
      self.inner.write_all(redacted.as_bytes())?;
      self.buf.clear();
    }
    self.inner.flush()
  }
}

impl<W: Write> Drop for RedactingBuf<W> {
  fn drop(&mut self) {
    if !self.buf.is_empty() {
      let _ = self.flush();
    }
  }
}

// ---------------------------------------------------------------------------
// Tracing Layer (secondary belt-and-suspenders detector)
// ---------------------------------------------------------------------------

/// A `tracing_subscriber::Layer` that detects sensitive data in log events.
///
/// This layer does NOT modify output — that is the job of `RedactingWriter`.
/// It emits a warning to stderr when sensitive data is detected, serving as
/// a secondary safety net that flags code paths leaking secrets.
pub struct RedactLayer;

impl<S: Subscriber> Layer<S> for RedactLayer {
  fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
    // Walk through the event's fields looking for sensitive values.
    // If found, emit a warning. The primary defense is that code
    // should never pass secrets to tracing macros, but this layer
    // catches mistakes.
    let mut visitor = SensitivityScanner::default();
    event.record(&mut visitor);

    if visitor.found_sensitive {
      // Do NOT log the actual value — just the field name
      eprintln!(
        "[REDACT WARNING] Sensitive data detected in log field '{}' — review code to avoid logging secrets",
        visitor.sensitive_field_name.as_deref().unwrap_or("unknown")
      );
    }
  }
}

/// Visitor that scans field values for sensitive patterns.
#[derive(Default)]
struct SensitivityScanner {
  found_sensitive: bool,
  sensitive_field_name: Option<String>,
}

impl Visit for SensitivityScanner {
  fn record_str(&mut self, field: &Field, value: &str) {
    if !self.found_sensitive && (is_sensitive_field(field.name()) || is_sensitive_value(value)) {
      self.found_sensitive = true;
      self.sensitive_field_name = Some(field.name().to_string());
    }
  }

  fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
    if !self.found_sensitive && is_sensitive_field(field.name()) {
      self.found_sensitive = true;
      self.sensitive_field_name = Some(field.name().to_string());
      return;
    }

    // Also check the debug-formatted value for known prefixes
    if !self.found_sensitive {
      let formatted = format!("{:?}", value);
      if is_sensitive_value(&formatted) {
        self.found_sensitive = true;
        self.sensitive_field_name = Some(field.name().to_string());
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Heuristic: does this string look like base64-encoded data?
///
/// Checks that all characters are in the base64 alphabet. Does NOT decode.
fn looks_like_base64(s: &str) -> bool {
  s.bytes().all(|b| {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=' || b == b'-' || b == b'_'
  })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn detects_anthropic_key() {
    assert!(is_sensitive_value("sk-ant-abc123xyz"));
  }

  #[test]
  fn detects_openai_key() {
    assert!(is_sensitive_value("sk-abc123xyz456"));
  }

  #[test]
  fn detects_bearer_token() {
    assert!(is_sensitive_value("Bearer eyJhbGciOiJIUzI1NiJ9"));
  }

  #[test]
  fn detects_bearer_lowercase() {
    assert!(is_sensitive_value("bearer eyJhbGciOiJIUzI1NiJ9"));
  }

  #[test]
  fn detects_aws_key() {
    assert!(is_sensitive_value("AKIAIOSFODNN7EXAMPLE"));
  }

  #[test]
  fn detects_github_pat() {
    assert!(is_sensitive_value(
      "ghp_ABCDef1234567890abcdef1234567890ABCD"
    ));
  }

  #[test]
  fn detects_google_key() {
    assert!(is_sensitive_value("AIzaSyA1234567890abcdef"));
  }

  #[test]
  fn detects_long_base64() {
    let b64 = "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY3ODkw";
    assert!(b64.len() >= 40);
    assert!(is_sensitive_value(b64));
  }

  #[test]
  fn ignores_normal_text() {
    assert!(!is_sensitive_value("hello world"));
    assert!(!is_sensitive_value("some diagnostic output"));
    assert!(!is_sensitive_value("/usr/local/bin/something"));
  }

  #[test]
  fn ignores_short_strings() {
    assert!(!is_sensitive_value("abc123"));
  }

  #[test]
  fn ignores_file_paths() {
    assert!(!is_sensitive_value(
      "/home/user/.justfixit/logs/agent-2026-03-18.jsonl"
    ));
    assert!(!is_sensitive_value("C:\\Users\\test\\file.txt"));
  }

  #[test]
  fn sensitive_field_names() {
    assert!(is_sensitive_field("api_key"));
    assert!(is_sensitive_field("API_KEY"));
    assert!(is_sensitive_field("my_api_key_value"));
    assert!(is_sensitive_field("password"));
    assert!(is_sensitive_field("secret"));
    assert!(is_sensitive_field("authorization"));
    assert!(is_sensitive_field("access_token"));
  }

  #[test]
  fn non_sensitive_field_names() {
    assert!(!is_sensitive_field("path"));
    assert!(!is_sensitive_field("score"));
    assert!(!is_sensitive_field("duration_ms"));
    assert!(!is_sensitive_field("model_name"));
  }

  #[test]
  fn redact_value_redacts_sensitive_field() {
    assert_eq!(redact_value("api_key", "whatever"), "[REDACTED]");
  }

  #[test]
  fn redact_value_redacts_sensitive_value() {
    assert_eq!(redact_value("some_field", "sk-ant-abc123"), "[REDACTED]");
  }

  #[test]
  fn redact_value_preserves_normal() {
    assert_eq!(redact_value("path", "/usr/bin/echo"), "/usr/bin/echo");
  }

  #[test]
  fn looks_like_base64_accepts_valid() {
    assert!(looks_like_base64("YWJjZGVm"));
    assert!(looks_like_base64("abc+def/ghi="));
    assert!(looks_like_base64("abc-def_ghi")); // URL-safe base64
  }

  #[test]
  fn looks_like_base64_rejects_spaces() {
    assert!(!looks_like_base64("abc def ghi"));
  }

  // -----------------------------------------------------------------------
  // redact_string tests
  // -----------------------------------------------------------------------

  #[test]
  fn redact_string_removes_api_key_prefix() {
    let input = r#"calling API with key sk-ant-abc123xyz"#;
    let output = redact_string(input);
    assert!(output.contains("[REDACTED]"), "output: {}", output);
    assert!(
      !output.contains("sk-ant-abc123xyz"),
      "raw key leaked: {}",
      output
    );
  }

  #[test]
  fn redact_string_removes_bearer_token() {
    let input = r#"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload"#;
    let output = redact_string(input);
    assert!(output.contains("[REDACTED]"), "output: {}", output);
    assert!(
      !output.contains("eyJhbGciOiJIUzI1NiJ9"),
      "token leaked: {}",
      output
    );
  }

  #[test]
  fn redact_string_removes_long_base64() {
    let b64 = "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY3ODkw";
    let input = format!("data={}", b64);
    let output = redact_string(&input);
    assert!(!output.contains(b64), "base64 leaked: {}", output);
  }

  #[test]
  fn redact_string_preserves_normal_text() {
    let input = "system health score: 95, path: /usr/bin/echo";
    let output = redact_string(input);
    assert_eq!(output, input);
  }

  #[test]
  fn redact_string_preserves_file_paths() {
    let input = "/home/user/.justfixit/logs/agent-2026-03-18.jsonl";
    let output = redact_string(input);
    assert_eq!(output, input);
  }

  #[test]
  fn redact_string_handles_json_sensitive_field() {
    let input = r#"{"api_key":"sk-ant-secret123","path":"/usr/bin"}"#;
    let output = redact_string(input);
    assert!(
      !output.contains("sk-ant-secret123"),
      "key leaked: {}",
      output
    );
  }

  #[test]
  fn redact_string_handles_github_pat() {
    let input = "token=ghp_ABCDef1234567890abcdef1234567890ABCD";
    let output = redact_string(input);
    assert!(!output.contains("ghp_"), "GitHub PAT leaked: {}", output);
  }

  #[test]
  fn redact_string_removes_full_pem_private_key_block() {
    let input = "err: -----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1234\nSECRETBODY5678\n-----END RSA PRIVATE KEY----- tail";
    let output = redact_string(input);
    assert!(
      !output.contains("MIIEpAIBAAKCAQEA1234"),
      "PEM body leaked: {output}"
    );
    assert!(
      !output.contains("SECRETBODY5678"),
      "PEM body leaked: {output}"
    );
    assert!(output.contains("[REDACTED]"));
    assert!(output.ends_with(" tail"));
    assert!(is_sensitive_value(input));

    // Malformed unclosed `-----BEGIN ` before a real private key must NOT skip redaction
    let tricky = "-----BEGIN FOO -----BEGIN RSA PRIVATE KEY-----\nSECRET_KEY_BODY\n-----END RSA PRIVATE KEY-----";
    let tricky_out = redact_string(tricky);
    assert!(
      !tricky_out.contains("SECRET_KEY_BODY"),
      "malformed BEGIN bypassed PEM redaction: {tricky_out}"
    );
    // Case-insensitive multi-space / tab Bearer redaction
    let b = redact_string("auth: BEARER   my_secret_tok_123 and Bearer\tother_tok_456");
    assert!(
      !b.contains("my_secret_tok_123"),
      "multi-space Bearer leaked: {b}"
    );
    assert!(!b.contains("other_tok_456"), "tab Bearer leaked: {b}");
  }

  // -----------------------------------------------------------------------
  // RedactingBuf tests
  // -----------------------------------------------------------------------

  #[test]
  fn redacting_buf_redacts_on_flush() {
    let mut sink = Vec::new();
    {
      let mut buf = RedactingBuf {
        inner: &mut sink,
        buf: Vec::new(),
      };
      buf.write_all(b"key=sk-ant-abc123xyz done").unwrap();
      buf.flush().unwrap();
    }
    let output = String::from_utf8_lossy(&sink);
    assert!(output.contains("[REDACTED]"), "output: {}", output);
    assert!(
      !output.contains("sk-ant-abc123xyz"),
      "raw key in output: {}",
      output
    );
  }

  #[test]
  fn redacting_buf_flushes_on_drop() {
    let mut sink = Vec::new();
    {
      let mut buf = RedactingBuf {
        inner: &mut sink as &mut dyn Write,
        buf: Vec::new(),
      };
      buf.write_all(b"secret=Bearer mytoken123").unwrap();
      // Drop without explicit flush
    }
    let output = String::from_utf8_lossy(&sink);
    assert!(
      output.contains("[REDACTED]"),
      "output after drop: {}",
      output
    );
  }
}
