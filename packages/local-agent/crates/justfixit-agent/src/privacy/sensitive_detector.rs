//! Secrets detection — regex-based scanning for accidental secret exposure.
//!
//! Detects API keys, private keys, bearer tokens, and other credentials in
//! text before it leaves the local agent (logs, telemetry, AI prompts).
//!
//! Pattern inspired by Ruflo (claude-flow) secrets gate (MIT license).
//! https://github.com/ruvnet/claude-flow

use regex::Regex;
use std::sync::LazyLock;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// A detected secret in text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretMatch {
  /// What kind of secret was found.
  pub kind: SecretKind,
  /// Byte offset of the match start.
  pub start: usize,
  /// Byte offset of the match end.
  pub end: usize,
  /// The matched text (may be truncated for display).
  pub matched: String,
}

/// Categories of secrets we detect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecretKind {
  AwsAccessKey,
  AwsSecretKey,
  OpenAiKey,
  AnthropicKey,
  GitHubPat,
  GitHubAppToken,
  NpmToken,
  BearerToken,
  PrivateKey,
  GenericApiKey,
  SlackToken,
  StripeKey,
  GoogleApiKey,
  HighEntropyString,
}

// ---------------------------------------------------------------------------
// Pattern definitions
// ---------------------------------------------------------------------------

struct SecretPattern {
  kind: SecretKind,
  regex: Regex,
}

/// Static secret-detection patterns compiled lazily on first use.
///
/// Every entry is verified at test time by `all_static_secret_patterns_compile`
/// so invalid regexes fail CI while runtime compilation never calls `.unwrap()`.
const RAW_SECRET_PATTERNS: &[(SecretKind, &str)] = &[
  // AWS Access Key ID (always starts with AKIA)
  (SecretKind::AwsAccessKey, r"AKIA[0-9A-Z]{16}"),
  // AWS Secret Access Key (40-char base64ish after known prefixes)
  (
    SecretKind::AwsSecretKey,
    r"(?i)(?:aws_secret_access_key|aws_secret)\s*[=:]\s*[A-Za-z0-9/+=]{40}",
  ),
  // OpenAI API key (sk-...)
  (SecretKind::OpenAiKey, r"sk-[A-Za-z0-9_-]{20,}"),
  // Anthropic API key (sk-ant-...)
  (SecretKind::AnthropicKey, r"sk-ant-[A-Za-z0-9_-]{20,}"),
  // GitHub PAT (ghp_, gho_, ghu_, ghs_, ghr_)
  (SecretKind::GitHubPat, r"gh[pousr]_[A-Za-z0-9_]{36,}"),
  // GitHub App token (ghs_)
  (SecretKind::GitHubAppToken, r"ghs_[A-Za-z0-9_]{36,}"),
  // npm token
  (SecretKind::NpmToken, r"npm_[A-Za-z0-9]{36,}"),
  // Bearer tokens in headers
  (
    SecretKind::BearerToken,
    r"(?i)bearer\s+[A-Za-z0-9_.=/-]{20,}",
  ),
  // PEM private keys (full block: header, base64 body, and footer if present, #197)
  (
    SecretKind::PrivateKey,
    r"(?s)-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|ENCRYPTED\s+|ED25519\s+|PKCS8\s+|PGP\s+)?PRIVATE\s+KEY-----[\s\S]*?(?:-----END\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|ENCRYPTED\s+|ED25519\s+|PKCS8\s+|PGP\s+)?PRIVATE\s+KEY-----|$)",
  ),
  // Slack tokens (xoxb-, xoxp-, xoxs-, xoxa-)
  (
    SecretKind::SlackToken,
    r"xox[bpsa]-[0-9]+-[0-9]+-[A-Za-z0-9]+",
  ),
  // Stripe keys (sk_live_, sk_test_, pk_live_, pk_test_)
  (
    SecretKind::StripeKey,
    r"[sp]k_(?:live|test)_[A-Za-z0-9]{20,}",
  ),
  // Google API key (AIza...)
  (SecretKind::GoogleApiKey, r"AIza[A-Za-z0-9_-]{35}"),
  // Generic API key patterns (key=..., api_key=..., apikey=...)
  (
    SecretKind::GenericApiKey,
    r#"(?i)(?:api[_-]?key|api[_-]?secret|access[_-]?token)\s*[=:]\s*"?[A-Za-z0-9_/+=.-]{20,}"#,
  ),
];

/// Assignment / quoted value pattern for high-entropy fallback scanning.
const HIGH_ENTROPY_ASSIGNMENT_PATTERN: &str = r#"[=:"]\s*([A-Za-z0-9+/=_-]{20,})"#;

struct DetectorState {
  patterns: Vec<SecretPattern>,
  high_entropy_re: Regex,
}

/// Compile all static secret-detection patterns and the high-entropy fallback
/// pattern fail-closed: if any pattern fails to compile, returns `Err` rather
/// than silently dropping patterns.
fn compile_detector_state(
  raw: &[(SecretKind, &str)],
  high_entropy_expr: &str,
) -> Result<DetectorState, String> {
  let mut patterns = Vec::with_capacity(raw.len());
  for &(kind, expr) in raw {
    let regex = Regex::new(expr).map_err(|err| {
      tracing::error!(pattern = ?kind, error = %err, "failed to compile static secret regex; failing closed");
      format!("failed to compile static secret regex {kind:?}: {err}")
    })?;
    patterns.push(SecretPattern { kind, regex });
  }
  let high_entropy_re = Regex::new(high_entropy_expr).map_err(|err| {
    tracing::error!(pattern = "HighEntropyAssignment", error = %err, "failed to compile high-entropy regex; failing closed");
    format!("failed to compile high-entropy regex: {err}")
  })?;
  Ok(DetectorState {
    patterns,
    high_entropy_re,
  })
}

/// Compiled secret-detection regexes initialized once on first scan.
static DETECTOR: LazyLock<Result<DetectorState, String>> =
  LazyLock::new(|| compile_detector_state(RAW_SECRET_PATTERNS, HIGH_ENTROPY_ASSIGNMENT_PATTERN));

// High-entropy detection: Shannon entropy threshold for 20+ char strings
const ENTROPY_THRESHOLD: f64 = 4.5;
const MIN_ENTROPY_LENGTH: usize = 20;

/// Merge overlapping or adjacent half-open `[start, end)` byte intervals so a
/// second overlapping secret match extending past an earlier match can never be
/// skipped during redaction.
fn merge_intervals(spans: &[(usize, usize)]) -> Vec<(usize, usize)> {
  if spans.is_empty() {
    return Vec::new();
  }
  let mut sorted = spans.to_vec();
  sorted.sort_unstable_by_key(|&(start, end)| (start, end));

  let mut merged: Vec<(usize, usize)> = Vec::with_capacity(sorted.len());
  for (start, end) in sorted {
    if start >= end {
      continue;
    }
    if let Some(last) = merged.last_mut()
      && start <= last.1
    {
      last.1 = last.1.max(end);
      continue;
    }
    merged.push((start, end));
  }
  merged
}

fn detect_secrets_with(text: &str, state: Result<&DetectorState, &str>) -> Vec<SecretMatch> {
  let Ok(detector) = state else {
    // Fail closed if detector initialization failed: treat non-empty input as
    // a single full-span secret match so nothing leaks unredacted.
    if text.is_empty() {
      return Vec::new();
    }
    return vec![SecretMatch {
      kind: SecretKind::GenericApiKey,
      start: 0,
      end: text.len(),
      matched: "[REDACTED]".to_string(),
    }];
  };

  let mut matches = Vec::new();

  for pattern in &detector.patterns {
    for m in pattern.regex.find_iter(text) {
      // For Anthropic key, skip if also matched by the more general OpenAI pattern
      // (sk-ant- is more specific than sk-)
      if pattern.kind == SecretKind::OpenAiKey && m.as_str().starts_with("sk-ant-") {
        continue;
      }

      matches.push(SecretMatch {
        kind: pattern.kind,
        start: m.start(),
        end: m.end(),
        matched: m.as_str().to_string(),
      });
    }
  }

  // High-entropy string detection for unrecognized patterns
  detect_high_entropy_with(&detector.high_entropy_re, text, &mut matches);

  // Sort by (start, end); keep all matches (different kinds may overlap)
  matches.sort_by_key(|m| (m.start, m.end));

  matches
}

fn redact_secrets_with(text: &str, state: Result<&DetectorState, &str>) -> String {
  if state.is_err() {
    return if text.is_empty() {
      String::new()
    } else {
      "[REDACTED]".to_string()
    };
  }

  let matches = detect_secrets_with(text, state);
  if matches.is_empty() {
    return text.to_string();
  }

  let spans: Vec<(usize, usize)> = matches.iter().map(|m| (m.start, m.end)).collect();
  let merged = merge_intervals(&spans);

  let mut result = String::with_capacity(text.len());
  let mut last_end = 0;
  for (start, end) in merged {
    result.push_str(&text[last_end..start]);
    result.push_str("[REDACTED]");
    last_end = end;
  }
  result.push_str(&text[last_end..]);

  result
}

fn contains_secrets_with(text: &str, state: Result<&DetectorState, &str>) -> bool {
  let Ok(detector) = state else {
    // Fail closed if pattern initialization failed.
    return true;
  };
  for pattern in &detector.patterns {
    if pattern.regex.is_match(text) {
      return true;
    }
  }
  false
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Scan text for potential secrets. Returns all matches.
///
/// Fails closed if regex initialization ever failed (treating any non-empty
/// input as a full-span match).
pub fn detect_secrets(text: &str) -> Vec<SecretMatch> {
  detect_secrets_with(text, DETECTOR.as_ref().map_err(String::as_str))
}

/// Redact all detected secrets in text, replacing merged `[start, end)` secret
/// spans with `[REDACTED]`.
///
/// Fails closed if detector initialization ever failed, returning `"[REDACTED]"`
/// for any non-empty input.
pub fn redact_secrets(text: &str) -> String {
  redact_secrets_with(text, DETECTOR.as_ref().map_err(String::as_str))
}

/// Check if text contains any secrets. Cheaper than `detect_secrets` when
/// you only need a boolean. Fails closed (`true`) if detector init failed.
pub fn contains_secrets(text: &str) -> bool {
  contains_secrets_with(text, DETECTOR.as_ref().map_err(String::as_str))
}

// ---------------------------------------------------------------------------
// High-entropy detection
// ---------------------------------------------------------------------------

fn detect_high_entropy_with(assignment_re: &Regex, text: &str, matches: &mut Vec<SecretMatch>) {
  for cap in assignment_re.find_iter(text) {
    let candidate = cap.as_str();
    // Strip the leading delimiter
    let value =
      candidate.trim_start_matches(|c: char| c == '=' || c == ':' || c == '"' || c.is_whitespace());

    if value.len() >= MIN_ENTROPY_LENGTH && shannon_entropy(value) >= ENTROPY_THRESHOLD {
      // Make sure this range isn't already covered by a pattern match
      let already_covered = matches
        .iter()
        .any(|m| m.start <= cap.start() && m.end >= cap.end());
      if !already_covered {
        matches.push(SecretMatch {
          kind: SecretKind::HighEntropyString,
          start: cap.start(),
          end: cap.end(),
          matched: value.to_string(),
        });
      }
    }
  }
}

fn shannon_entropy(s: &str) -> f64 {
  let mut freq = [0u32; 256];
  for &b in s.as_bytes() {
    freq[b as usize] += 1;
  }
  let len = s.len() as f64;
  let mut entropy = 0.0;
  for &count in &freq {
    if count > 0 {
      let p = count as f64 / len;
      entropy -= p * p.log2();
    }
  }
  entropy
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn detects_aws_access_key() {
    let text = "my key is AKIAIOSFODNN7EXAMPLE";
    let matches = detect_secrets(text);
    assert!(
      matches.iter().any(|m| m.kind == SecretKind::AwsAccessKey),
      "should detect AWS access key"
    );
  }

  #[test]
  fn detects_aws_secret_key() {
    let text = "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY1";
    let matches = detect_secrets(text);
    assert!(
      matches.iter().any(|m| m.kind == SecretKind::AwsSecretKey),
      "should detect AWS secret key"
    );
  }

  #[test]
  fn detects_openai_key() {
    let text = "OPENAI_API_KEY=sk-abc123def456ghi789jkl012mno345pqr678";
    let matches = detect_secrets(text);
    assert!(
      matches.iter().any(|m| m.kind == SecretKind::OpenAiKey),
      "should detect OpenAI key"
    );
  }

  #[test]
  fn detects_anthropic_key() {
    let text = "key: sk-ant-api03-abcdef123456789012345678901234567890";
    let matches = detect_secrets(text);
    assert!(
      matches.iter().any(|m| m.kind == SecretKind::AnthropicKey),
      "should detect Anthropic key"
    );
  }

  #[test]
  fn detects_github_pat() {
    let text = "token=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij12";
    let matches = detect_secrets(text);
    assert!(
      matches.iter().any(|m| m.kind == SecretKind::GitHubPat),
      "should detect GitHub PAT"
    );
  }

  #[test]
  fn detects_npm_token() {
    let text = "//registry.npmjs.org/:_authToken=npm_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij12";
    let matches = detect_secrets(text);
    assert!(
      matches.iter().any(|m| m.kind == SecretKind::NpmToken),
      "should detect npm token"
    );
  }

  #[test]
  fn detects_bearer_token() {
    let text = "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ";
    let matches = detect_secrets(text);
    assert!(
      matches.iter().any(|m| m.kind == SecretKind::BearerToken),
      "should detect bearer token"
    );
  }

  #[test]
  fn detects_private_key() {
    let text = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----";
    let matches = detect_secrets(text);
    assert!(
      matches.iter().any(|m| m.kind == SecretKind::PrivateKey),
      "should detect private key"
    );
    let redacted = redact_secrets(text);
    assert!(
      !redacted.contains("MIIEpAIBAAKCAQEA"),
      "PEM body must be redacted: {redacted}"
    );
    assert_eq!(redacted, "[REDACTED]");
  }

  #[test]
  fn detects_ec_private_key() {
    let text = "-----BEGIN EC PRIVATE KEY-----";
    let matches = detect_secrets(text);
    assert!(
      matches.iter().any(|m| m.kind == SecretKind::PrivateKey),
      "should detect EC private key"
    );
  }

  #[test]
  fn detects_openssh_private_key() {
    let text = "-----BEGIN OPENSSH PRIVATE KEY-----";
    let matches = detect_secrets(text);
    assert!(
      matches.iter().any(|m| m.kind == SecretKind::PrivateKey),
      "should detect OpenSSH private key"
    );
  }

  #[test]
  fn detects_stripe_key() {
    let text = ["STRIPE_KEY=sk_live_", "abcdefghijklmnopqrstuvwxyz"].concat();
    let matches = detect_secrets(&text);
    assert!(
      matches.iter().any(|m| m.kind == SecretKind::StripeKey),
      "should detect Stripe key"
    );
  }

  #[test]
  fn detects_slack_token() {
    let text = [
      "SLACK_TOKEN=xoxb-",
      "123456789012-123456789012-abcdefghijklmnop",
    ]
    .concat();
    let matches = detect_secrets(&text);
    assert!(
      matches.iter().any(|m| m.kind == SecretKind::SlackToken),
      "should detect Slack token"
    );
  }

  #[test]
  fn detects_google_api_key() {
    let text = ["GOOGLE_API=AIza", "SyB-abcdefghijklmnopqrstuvwxyz12345"].concat();
    let matches = detect_secrets(&text);
    assert!(
      matches.iter().any(|m| m.kind == SecretKind::GoogleApiKey),
      "should detect Google API key"
    );
  }

  #[test]
  fn detects_generic_api_key() {
    let text = r#"api_key="AbCdEfGhIjKlMnOpQrStUvWxYz123456""#;
    let matches = detect_secrets(text);
    assert!(
      matches.iter().any(|m| m.kind == SecretKind::GenericApiKey),
      "should detect generic API key, got: {:?}",
      matches
    );
  }

  #[test]
  fn redact_replaces_secrets() {
    let text = "My AWS key is AKIAIOSFODNN7EXAMPLE and that's it.";
    let redacted = redact_secrets(text);
    assert!(!redacted.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(redacted.contains("[REDACTED]"));
    assert!(redacted.contains("My AWS key is "));
    assert!(redacted.contains(" and that's it."));
  }

  #[test]
  fn redact_multiple_secrets() {
    let text = "key1=AKIAIOSFODNN7EXAMPLE key2=sk-ant-api03-abcdef123456789012345678901234567890";
    let redacted = redact_secrets(text);
    assert!(!redacted.contains("AKIA"));
    assert!(!redacted.contains("sk-ant-"));
    // Should have two [REDACTED] markers
    assert!(redacted.matches("[REDACTED]").count() >= 2);
  }

  #[test]
  fn no_false_positive_on_normal_text() {
    let text = "Hello, the disk is 80% full. Please clean up /tmp. CPU is at 25%.";
    let matches = detect_secrets(text);
    assert!(
      matches.is_empty(),
      "normal text should not trigger secret detection, got: {:?}",
      matches
    );
  }

  #[test]
  fn redact_returns_unchanged_when_no_secrets() {
    let text = "Just a normal log line with no secrets.";
    assert_eq!(redact_secrets(text), text);
  }

  #[test]
  fn contains_secrets_fast_check() {
    assert!(contains_secrets("key=AKIAIOSFODNN7EXAMPLE"));
    assert!(!contains_secrets("normal text here"));
  }

  #[test]
  fn shannon_entropy_low_for_repetitive() {
    assert!(shannon_entropy("aaaaaaaaaaaaaaaaaaaaaaaaa") < 1.0);
  }

  #[test]
  fn shannon_entropy_high_for_random() {
    // A string with many distinct chars
    assert!(shannon_entropy("aB3$cD7!eF9@gH1#iJ5%kL8^") > 4.0);
  }

  #[test]
  fn all_static_secret_patterns_compile() {
    let detector = DETECTOR
      .as_ref()
      .expect("every static secret-detection regex must compile cleanly");
    assert_eq!(
      detector.patterns.len(),
      RAW_SECRET_PATTERNS.len(),
      "every static secret-detection regex must compile cleanly"
    );
  }

  #[test]
  fn merge_intervals_merges_overlapping_and_adjacent_spans() {
    assert_eq!(
      merge_intervals(&[(10, 20), (15, 35)]),
      vec![(10, 35)],
      "partially overlapping tail must be merged"
    );
    assert_eq!(
      merge_intervals(&[(5, 30), (10, 20)]),
      vec![(5, 30)],
      "nested span must be absorbed"
    );
    assert_eq!(
      merge_intervals(&[(0, 5), (5, 10), (12, 15)]),
      vec![(0, 10), (12, 15)]
    );
    assert_eq!(merge_intervals(&[]), Vec::<(usize, usize)>::new());
  }

  #[test]
  fn redact_overlapping_secret_spans_never_leaks_tail() {
    // `Bearer ...` matches `[7..38)` while `ghp_...` starts inside `[34..78)`:
    // merging intervals prevents `[38..78)` of the GitHub PAT from leaking.
    let text =
      "header Bearer prefix_token_value_1234567890ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij12 tail";
    let redacted = redact_secrets(text);
    assert!(!redacted.contains("prefix_token_value"), "{redacted}");
    assert!(!redacted.contains("ghp_"), "{redacted}");
    assert!(
      !redacted.contains("ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
      "{redacted}"
    );
    assert!(redacted.starts_with("header [REDACTED]"));
    assert!(redacted.ends_with(" tail"));
  }

  #[test]
  fn pattern_init_failure_fails_closed_by_redacting_entire_input() {
    let err = compile_detector_state(
      &[(SecretKind::AwsAccessKey, r"(unclosed[")],
      HIGH_ENTROPY_ASSIGNMENT_PATTERN,
    )
    .err()
    .expect("invalid regex must fail compilation rather than silently dropping");

    let state = Err(err.as_str());
    assert_eq!(
      redact_secrets_with("normal text and sk-secret123", state),
      "[REDACTED]"
    );
    assert_eq!(redact_secrets_with("", state), "");
    assert!(contains_secrets_with("any text", state));
    assert_eq!(detect_secrets_with("secret", state).len(), 1);
  }
}
