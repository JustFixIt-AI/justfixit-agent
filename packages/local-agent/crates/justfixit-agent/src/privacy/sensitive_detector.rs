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

static PATTERNS: LazyLock<Vec<SecretPattern>> = LazyLock::new(|| {
  vec![
    // AWS Access Key ID (always starts with AKIA)
    SecretPattern {
      kind: SecretKind::AwsAccessKey,
      regex: Regex::new(r"AKIA[0-9A-Z]{16}").unwrap(),
    },
    // AWS Secret Access Key (40-char base64ish after known prefixes)
    SecretPattern {
      kind: SecretKind::AwsSecretKey,
      regex: Regex::new(r"(?i)(?:aws_secret_access_key|aws_secret)\s*[=:]\s*[A-Za-z0-9/+=]{40}")
        .unwrap(),
    },
    // OpenAI API key (sk-...)
    SecretPattern {
      kind: SecretKind::OpenAiKey,
      regex: Regex::new(r"sk-[A-Za-z0-9_-]{20,}").unwrap(),
    },
    // Anthropic API key (sk-ant-...)
    SecretPattern {
      kind: SecretKind::AnthropicKey,
      regex: Regex::new(r"sk-ant-[A-Za-z0-9_-]{20,}").unwrap(),
    },
    // GitHub PAT (ghp_, gho_, ghu_, ghs_, ghr_)
    SecretPattern {
      kind: SecretKind::GitHubPat,
      regex: Regex::new(r"gh[pousr]_[A-Za-z0-9_]{36,}").unwrap(),
    },
    // GitHub App token (ghs_)
    SecretPattern {
      kind: SecretKind::GitHubAppToken,
      regex: Regex::new(r"ghs_[A-Za-z0-9_]{36,}").unwrap(),
    },
    // npm token
    SecretPattern {
      kind: SecretKind::NpmToken,
      regex: Regex::new(r"npm_[A-Za-z0-9]{36,}").unwrap(),
    },
    // Bearer tokens in headers
    SecretPattern {
      kind: SecretKind::BearerToken,
      regex: Regex::new(r"(?i)bearer\s+[A-Za-z0-9_.=/-]{20,}").unwrap(),
    },
    // PEM private keys (full block: header, base64 body, and footer if present, #197)
    SecretPattern {
      kind: SecretKind::PrivateKey,
      regex: Regex::new(
        r"(?s)-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|ENCRYPTED\s+|ED25519\s+|PKCS8\s+|PGP\s+)?PRIVATE\s+KEY-----[\s\S]*?(?:-----END\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|ENCRYPTED\s+|ED25519\s+|PKCS8\s+|PGP\s+)?PRIVATE\s+KEY-----|$)",
      )
      .unwrap(),
    },
    // Slack tokens (xoxb-, xoxp-, xoxs-, xoxa-)
    SecretPattern {
      kind: SecretKind::SlackToken,
      regex: Regex::new(r"xox[bpsa]-[0-9]+-[0-9]+-[A-Za-z0-9]+").unwrap(),
    },
    // Stripe keys (sk_live_, sk_test_, pk_live_, pk_test_)
    SecretPattern {
      kind: SecretKind::StripeKey,
      regex: Regex::new(r"[sp]k_(?:live|test)_[A-Za-z0-9]{20,}").unwrap(),
    },
    // Google API key (AIza...)
    SecretPattern {
      kind: SecretKind::GoogleApiKey,
      regex: Regex::new(r"AIza[A-Za-z0-9_-]{35}").unwrap(),
    },
    // Generic API key patterns (key=..., api_key=..., apikey=...)
    SecretPattern {
      kind: SecretKind::GenericApiKey,
      regex: Regex::new(
        r#"(?i)(?:api[_-]?key|api[_-]?secret|access[_-]?token)\s*[=:]\s*"?[A-Za-z0-9_/+=.-]{20,}"#,
      )
      .unwrap(),
    },
  ]
});

// High-entropy detection: Shannon entropy threshold for 20+ char strings
const ENTROPY_THRESHOLD: f64 = 4.5;
const MIN_ENTROPY_LENGTH: usize = 20;

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Scan text for potential secrets. Returns all matches.
pub fn detect_secrets(text: &str) -> Vec<SecretMatch> {
  let mut matches = Vec::new();

  for pattern in PATTERNS.iter() {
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
  detect_high_entropy(text, &mut matches);

  // Sort by position; keep all matches (different kinds may overlap)
  matches.sort_by_key(|m| m.start);

  matches
}

/// Redact all detected secrets in text, replacing with [REDACTED].
pub fn redact_secrets(text: &str) -> String {
  let matches = detect_secrets(text);
  if matches.is_empty() {
    return text.to_string();
  }

  let mut result = String::with_capacity(text.len());
  let mut last_end = 0;

  for m in &matches {
    if m.start >= last_end {
      result.push_str(&text[last_end..m.start]);
      result.push_str("[REDACTED]");
      last_end = m.end;
    }
  }
  result.push_str(&text[last_end..]);

  result
}

/// Check if text contains any secrets. Cheaper than `detect_secrets` when
/// you only need a boolean.
pub fn contains_secrets(text: &str) -> bool {
  for pattern in PATTERNS.iter() {
    if pattern.regex.is_match(text) {
      return true;
    }
  }
  false
}

// ---------------------------------------------------------------------------
// High-entropy detection
// ---------------------------------------------------------------------------

fn detect_high_entropy(text: &str, matches: &mut Vec<SecretMatch>) {
  // Look for quoted strings or assignment values that look high-entropy
  let assignment_re: &Regex = {
    static RE: LazyLock<Regex> =
      LazyLock::new(|| Regex::new(r#"[=:"]\s*([A-Za-z0-9+/=_-]{20,})"#).unwrap());
    &RE
  };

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
    let text = "STRIPE_KEY=sk_live_abcdefghijklmnopqrstuvwxyz";
    let matches = detect_secrets(text);
    assert!(
      matches.iter().any(|m| m.kind == SecretKind::StripeKey),
      "should detect Stripe key"
    );
  }

  #[test]
  fn detects_slack_token() {
    let text = "SLACK_TOKEN=xoxb-123456789012-123456789012-abcdefghijklmnop";
    let matches = detect_secrets(text);
    assert!(
      matches.iter().any(|m| m.kind == SecretKind::SlackToken),
      "should detect Slack token"
    );
  }

  #[test]
  fn detects_google_api_key() {
    let text = "GOOGLE_API=AIzaSyB-abcdefghijklmnopqrstuvwxyz12345";
    let matches = detect_secrets(text);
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
}
