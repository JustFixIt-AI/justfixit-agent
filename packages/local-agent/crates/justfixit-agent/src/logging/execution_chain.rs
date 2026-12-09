//! Tamper-evident `SHA-384` execution telemetry hash chain (`FEAT-021`,
//! byte-for-byte aligned with `FEAT-019`'s `repair-api`
//! `packages/repair-api/src/services/execution-telemetry.ts`).
//!
//! Cryptographic & privacy invariants:
//! - Every entry links to the prior entry's `entry_hash` (`prev_hash`), starting
//!   from the 96-hex-char genesis hash (`"0".repeat(96)`).
//! - Entry digests are computed as
//!   `SHA-384(canonical_sorted_key_json(entry_without_entry_hash))`, producing
//!   byte-identical hashes with `repair-api::computeExecutionEntryHash`.
//! - Digests and chain links are verified in constant time (`subtle::ConstantTimeEq`),
//!   and empty chains fail closed (`verify_chain(&[]) == false`).
//! - Action names, state delta keys, and state delta string values are scrubbed
//!   of emails, SSNs, user home directories (macOS/Linux/Windows), IPv4, IPv6,
//!   MAC addresses, Windows SIDs, bearer tokens, JWTs, API keys, PEM blocks, and
//!   URL credentials/queries before hashing.

use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::LazyLock;
use subtle::ConstantTimeEq;

// ---------------------------------------------------------------------------
// Validated bounds (matching repair-api EXECUTION_TELEMETRY_LIMITS)
// ---------------------------------------------------------------------------

/// Length in lowercase hex characters of a `SHA-384` digest (48 bytes = 96 hex).
pub const GENESIS_HASH_HEX_LEN: usize = 96;

/// Maximum entries allowed in a single [`ExecutionHashChain`] (matches `maxStepsPerExecution`).
pub const MAX_CHAIN_ENTRIES: usize = 200;

/// Maximum keys permitted in `ExecutionLogEntry::state_delta` (matches `maxStateDeltaKeys`).
pub const MAX_STATE_DELTA_KEYS: usize = 32;

/// Maximum characters permitted in a `state_delta` string value or key
/// (matches `maxStateDeltaStringLength`).
pub const MAX_STATE_DELTA_STRING_CHARS: usize = 256;

/// Maximum characters permitted in `ExecutionLogEntry::action` (matches `maxActionLength`).
pub const MAX_ACTION_CHARS: usize = 128;

/// Maximum characters permitted in `ExecutionHashChain::execution_id`
/// (matches `maxExecutionIdLength`).
pub const MAX_EXECUTION_ID_CHARS: usize = 128;

/// Maximum step duration in milliseconds (24 hours, matches `maxDurationMs`).
pub const MAX_DURATION_MS: u64 = 86_400_000;

static EMAIL_REGEX: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,63}\b").expect("valid email regex")
});

static SSN_REGEX: LazyLock<Regex> =
  LazyLock::new(|| Regex::new(r"\b\d{3}-\d{2}-\d{4}\b").expect("valid SSN regex"));

static MACOS_HOME_REGEX: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(r#"(?i)/users/[^/\s"'`,;)}\]]+"#).expect("valid macOS home path regex")
});

static LINUX_HOME_REGEX: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(r#"(?i)/home/[^/\s"'`,;)}\]]+"#).expect("valid Linux home path regex")
});

static WINDOWS_HOME_BACKSLASH_REGEX: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(r#"(?i)([A-Z]):\\users\\[^\\\s"'`,;)}\]]+"#)
    .expect("valid Windows backslash home path regex")
});

static WINDOWS_HOME_SLASH_REGEX: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(r#"(?i)([A-Z]):/users/[^/\s"'`,;)}\]]+"#)
    .expect("valid Windows forward-slash home path regex")
});

static WINDOWS_SID_REGEX: LazyLock<Regex> =
  LazyLock::new(|| Regex::new(r"\bS-1-\d+(?:-\d+){2,}\b").expect("valid Windows SID regex"));

static MAC_ADDR_REGEX: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b").expect("valid MAC address regex")
});

static IPV4_REGEX: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
    .expect("valid IPv4 regex")
});

// Matches full IPv6 (8 groups) or compressed IPv6 containing `::` (avoiding
// false positives on RFC-3339 `HH:MM:SS` times).
static IPV6_REGEX: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(
    r"(?i)\b(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}\b|(?:[0-9a-f]{1,4}:){1,7}:[0-9a-f:]*|::(?:[0-9a-f]{1,4}:){0,6}[0-9a-f]{1,4}\b",
  )
  .expect("valid IPv6 regex")
});

static EXTRA_SECRET_REGEX: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(
    r"(?i)\b(?:bearer\s+[A-Za-z0-9._-]{8,}|(?:jfx_|sk_(?:live|test)_|gh[pousr]_|AIza)[A-Za-z0-9_-]{8,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b",
  )
  .expect("valid extra secret regex")
});

// ---------------------------------------------------------------------------
// Types & Errors
// ---------------------------------------------------------------------------

/// Errors produced when building or hashing an [`ExecutionHashChain`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ExecutionChainError {
  /// The chain has reached [`MAX_CHAIN_ENTRIES`].
  #[error("execution hash chain reached maximum length ({MAX_CHAIN_ENTRIES} entries)")]
  ChainFull,
  /// A field violated validation bounds or contained a non-finite float.
  #[error("invalid execution chain entry field: {0}")]
  InvalidField(String),
}

/// Canonical step execution outcome matching `repair-api::ExecutionStepResult`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionStepResult {
  Success,
  Failure,
  Skipped,
  RolledBack,
}

impl ExecutionStepResult {
  const fn as_str(self) -> &'static str {
    match self {
      Self::Success => "success",
      Self::Failure => "failure",
      Self::Skipped => "skipped",
      Self::RolledBack => "rolled_back",
    }
  }
}

/// Scalar value allowed inside `ExecutionLogEntry::state_delta`
/// (matching `repair-api::StateDeltaValue = string | number | boolean`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(untagged)]
pub enum StateDeltaValue {
  Bool(bool),
  Int(i64),
  Float(f64),
  String(String),
}

/// A single tamper-evident execution step record chained via `SHA-384`,
/// wire-compatible with `repair-api::ExecutionLogEntry`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExecutionLogEntry {
  /// Strictly increasing step number (1-based when produced by [`ExecutionHashChain`]).
  pub step: u32,
  /// PII-scrubbed operation or action identifier.
  pub action: String,
  /// Step outcome (`"success" | "failure" | "skipped" | "rolled_back"`).
  pub result: ExecutionStepResult,
  /// Step execution duration in milliseconds (`<= MAX_DURATION_MS`).
  pub duration_ms: u64,
  /// Optional PII-scrubbed structured state delta map (omitted when `None`).
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub state_delta: Option<BTreeMap<String, StateDeltaValue>>,
  /// RFC-3339 / ISO-8601 UTC timestamp when the step was recorded.
  pub timestamp: String,
  /// Lowercase 96-hex `SHA-384` hash of the preceding entry (`"0".repeat(96)` for genesis).
  pub prev_hash: String,
  /// Lowercase 96-hex `SHA-384` hash of the sorted-key canonical JSON entry.
  pub entry_hash: String,
}

/// Tamper-evident `SHA-384` hash chain for fix execution telemetry.
#[derive(Debug, Clone)]
pub struct ExecutionHashChain {
  execution_id: String,
  entries: Vec<ExecutionLogEntry>,
  head_hash: String,
}

// ---------------------------------------------------------------------------
// Public helpers
// ---------------------------------------------------------------------------

/// Canonical genesis `prev_hash` (`96` ASCII `'0'` characters, matching `SHA-384`).
pub fn genesis_hash() -> String {
  "0".repeat(GENESIS_HASH_HEX_LEN)
}

/// Scrub secrets, bearer tokens, JWTs, API keys, URL credentials/queries,
/// emails, SSNs, user home directories (macOS/Linux/Windows), Windows SIDs,
/// MAC addresses, IPv4, and IPv6 addresses from telemetry text.
pub fn scrub_execution_text(input: &str) -> String {
  let s1 = crate::logging::scrub_sentry_text(input);
  let s2 = EXTRA_SECRET_REGEX.replace_all(&s1, "[REDACTED]");
  let s3 = EMAIL_REGEX.replace_all(&s2, "[REDACTED_EMAIL]");
  let s4 = SSN_REGEX.replace_all(&s3, "[REDACTED_SSN]");
  let s5 = MACOS_HOME_REGEX.replace_all(&s4, "/Users/[REDACTED_USER]");
  let s6 = LINUX_HOME_REGEX.replace_all(&s5, "/home/[REDACTED_USER]");
  let s7 = WINDOWS_HOME_BACKSLASH_REGEX.replace_all(&s6, r"$1:\Users\[REDACTED_USER]");
  let s8 = WINDOWS_HOME_SLASH_REGEX.replace_all(&s7, "$1:/Users/[REDACTED_USER]");
  let s9 = WINDOWS_SID_REGEX.replace_all(&s8, "[REDACTED_SID]");
  let s10 = MAC_ADDR_REGEX.replace_all(&s9, "[REDACTED_MAC]");
  let s11 = IPV4_REGEX.replace_all(&s10, "[REDACTED_IP]");
  IPV6_REGEX.replace_all(&s11, "[REDACTED_IP]").into_owned()
}

pub(crate) fn truncate_chars(s: &str, max_chars: usize) -> String {
  if s.chars().count() <= max_chars {
    return s.to_string();
  }
  s.chars().take(max_chars).collect()
}

fn encode_lower_hex(bytes: &[u8]) -> String {
  let mut out = String::with_capacity(bytes.len() * 2);
  for byte in bytes {
    let _ = write!(&mut out, "{byte:02x}");
  }
  out
}

fn is_valid_sha384_hex(s: &str) -> bool {
  s.len() == GENESIS_HASH_HEX_LEN
    && s
      .bytes()
      .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Serialize a [`StateDeltaValue`] identically to JavaScript `JSON.stringify`.
fn serialize_state_delta_value(val: &StateDeltaValue) -> Result<String, ExecutionChainError> {
  match val {
    StateDeltaValue::Bool(b) => Ok(if *b { "true" } else { "false" }.to_string()),
    StateDeltaValue::Int(n) => Ok(n.to_string()),
    StateDeltaValue::Float(f) => {
      if !f.is_finite() {
        return Err(ExecutionChainError::InvalidField(
          "state_delta float must be finite".into(),
        ));
      }
      // Match JavaScript `JSON.stringify`: whole floats like `1.0` or `-0.0`
      // format without a `.0` suffix.
      if *f == 0.0 {
        return Ok("0".to_string());
      }
      if f.fract() == 0.0 && f.abs() < 9_007_199_254_740_992.0 {
        #[allow(clippy::cast_possible_truncation)]
        return Ok(format!("{}", *f as i64));
      }
      serde_json::to_string(f)
        .map_err(|e| ExecutionChainError::InvalidField(format!("invalid float: {e}")))
    }
    StateDeltaValue::String(s) => serde_json::to_string(s)
      .map_err(|e| ExecutionChainError::InvalidField(format!("invalid string: {e}"))),
  }
}

/// Serialize an entry (without `entry_hash`) into deterministic sorted-key
/// canonical JSON matching `repair-api::canonicalJson` byte-for-byte.
///
/// Keys are always emitted in lexicographical order:
/// `action`, `duration_ms`, `prev_hash`, `result`, [`state_delta`,] `step`, `timestamp`.
pub fn canonical_entry_json(
  step: u32,
  action: &str,
  result: ExecutionStepResult,
  duration_ms: u64,
  state_delta: Option<&BTreeMap<String, StateDeltaValue>>,
  timestamp: &str,
  prev_hash: &str,
) -> Result<String, ExecutionChainError> {
  let action_json = serde_json::to_string(action)
    .map_err(|e| ExecutionChainError::InvalidField(format!("invalid action JSON: {e}")))?;
  let prev_json = serde_json::to_string(prev_hash)
    .map_err(|e| ExecutionChainError::InvalidField(format!("invalid prev_hash JSON: {e}")))?;
  let result_json = serde_json::to_string(result.as_str())
    .map_err(|e| ExecutionChainError::InvalidField(format!("invalid result JSON: {e}")))?;
  let ts_json = serde_json::to_string(timestamp)
    .map_err(|e| ExecutionChainError::InvalidField(format!("invalid timestamp JSON: {e}")))?;

  let mut out = String::with_capacity(256);
  out.push('{');
  let _ = write!(&mut out, "\"action\":{action_json},");
  let _ = write!(&mut out, "\"duration_ms\":{duration_ms},");
  let _ = write!(&mut out, "\"prev_hash\":{prev_json},");
  let _ = write!(&mut out, "\"result\":{result_json},");
  if let Some(delta) = state_delta {
    out.push_str("\"state_delta\":{");
    for (idx, (k, v)) in delta.iter().enumerate() {
      if idx > 0 {
        out.push(',');
      }
      let k_json = serde_json::to_string(k)
        .map_err(|e| ExecutionChainError::InvalidField(format!("invalid delta key JSON: {e}")))?;
      let v_json = serialize_state_delta_value(v)?;
      let _ = write!(&mut out, "{k_json}:{v_json}");
    }
    out.push_str("},");
  }
  let _ = write!(&mut out, "\"step\":{step},");
  let _ = write!(&mut out, "\"timestamp\":{ts_json}");
  out.push('}');
  Ok(out)
}

/// Compute the deterministic `SHA-384` lowercase hex digest matching
/// `repair-api::computeExecutionEntryHash` byte-for-byte.
pub fn compute_entry_hash(
  step: u32,
  action: &str,
  result: ExecutionStepResult,
  duration_ms: u64,
  state_delta: Option<&BTreeMap<String, StateDeltaValue>>,
  timestamp: &str,
  prev_hash: &str,
) -> Result<String, ExecutionChainError> {
  let canonical = canonical_entry_json(
    step,
    action,
    result,
    duration_ms,
    state_delta,
    timestamp,
    prev_hash,
  )?;
  let digest = Sha384::digest(canonical.as_bytes());
  Ok(encode_lower_hex(&digest))
}

fn scrub_state_delta(
  raw: BTreeMap<String, StateDeltaValue>,
) -> Result<BTreeMap<String, StateDeltaValue>, ExecutionChainError> {
  if raw.len() > MAX_STATE_DELTA_KEYS {
    return Err(ExecutionChainError::InvalidField(format!(
      "state_delta exceeds maximum of {MAX_STATE_DELTA_KEYS} keys"
    )));
  }
  let mut out = BTreeMap::new();
  for (k, v) in raw {
    let clean_key = truncate_chars(
      &scrub_execution_text(k.trim()),
      MAX_STATE_DELTA_STRING_CHARS,
    );
    if clean_key.is_empty() {
      return Err(ExecutionChainError::InvalidField(
        "state_delta key must not be empty".into(),
      ));
    }
    let clean_val = match v {
      StateDeltaValue::Bool(b) => StateDeltaValue::Bool(b),
      StateDeltaValue::Int(n) => StateDeltaValue::Int(n),
      StateDeltaValue::Float(f) => {
        if !f.is_finite() {
          return Err(ExecutionChainError::InvalidField(
            "state_delta float must be finite".into(),
          ));
        }
        StateDeltaValue::Float(f)
      }
      StateDeltaValue::String(s) => StateDeltaValue::String(truncate_chars(
        &scrub_execution_text(&s),
        MAX_STATE_DELTA_STRING_CHARS,
      )),
    };
    out.insert(clean_key, clean_val);
  }
  Ok(out)
}

// ---------------------------------------------------------------------------
// ExecutionHashChain implementation
// ---------------------------------------------------------------------------

impl ExecutionHashChain {
  /// Create a new empty execution hash chain anchored at [`genesis_hash`].
  pub fn new(execution_id: impl Into<String>) -> Self {
    let scrubbed_id = truncate_chars(
      &scrub_execution_text(&execution_id.into()),
      MAX_EXECUTION_ID_CHARS,
    );
    Self {
      execution_id: scrubbed_id,
      entries: Vec::new(),
      head_hash: genesis_hash(),
    }
  }

  /// Return the scrubbed execution identifier for this chain.
  pub fn execution_id(&self) -> &str {
    &self.execution_id
  }

  /// Return the current head `SHA-384` hex hash (or [`genesis_hash`] when empty).
  pub fn head_hash(&self) -> &str {
    &self.head_hash
  }

  /// Return all recorded execution log entries in order.
  pub fn entries(&self) -> &[ExecutionLogEntry] {
    &self.entries
  }

  /// Return the number of recorded steps.
  pub fn len(&self) -> usize {
    self.entries.len()
  }

  /// Return `true` when no steps have been recorded yet.
  pub fn is_empty(&self) -> bool {
    self.entries.is_empty()
  }

  /// Append a step timestamped with the current UTC clock (`Utc::now().to_rfc3339()`).
  pub fn append_step(
    &mut self,
    action: &str,
    result: ExecutionStepResult,
    duration_ms: u64,
    state_delta: Option<BTreeMap<String, StateDeltaValue>>,
  ) -> Result<&ExecutionLogEntry, ExecutionChainError> {
    self.append_step_at(
      action,
      result,
      duration_ms,
      state_delta,
      Utc::now().to_rfc3339(),
    )
  }

  /// Append a step with an explicit RFC-3339 timestamp (enables deterministic
  /// hashing in tests and cross-language verification).
  pub fn append_step_at(
    &mut self,
    action: &str,
    result: ExecutionStepResult,
    duration_ms: u64,
    state_delta: Option<BTreeMap<String, StateDeltaValue>>,
    timestamp: impl Into<String>,
  ) -> Result<&ExecutionLogEntry, ExecutionChainError> {
    if self.entries.len() >= MAX_CHAIN_ENTRIES {
      return Err(ExecutionChainError::ChainFull);
    }
    if duration_ms > MAX_DURATION_MS {
      return Err(ExecutionChainError::InvalidField(format!(
        "duration_ms exceeds maximum ({MAX_DURATION_MS} ms)"
      )));
    }

    let clean_action = truncate_chars(&scrub_execution_text(action.trim()), MAX_ACTION_CHARS);
    if clean_action.is_empty() {
      return Err(ExecutionChainError::InvalidField(
        "action must not be empty".into(),
      ));
    }

    let timestamp = timestamp.into();
    let clean_ts = timestamp.trim();
    if clean_ts.is_empty() || chrono::DateTime::parse_from_rfc3339(clean_ts).is_err() {
      return Err(ExecutionChainError::InvalidField(
        "timestamp must be a valid RFC-3339 string".into(),
      ));
    }

    let clean_delta = match state_delta {
      Some(map) => Some(scrub_state_delta(map)?),
      None => None,
    };

    // 1-based strictly increasing step numbers matching repair-api.
    #[allow(clippy::cast_possible_truncation)]
    let step = (self.entries.len() as u32) + 1;
    let prev_hash = self.head_hash.clone();
    let entry_hash = compute_entry_hash(
      step,
      &clean_action,
      result,
      duration_ms,
      clean_delta.as_ref(),
      clean_ts,
      &prev_hash,
    )?;

    let entry = ExecutionLogEntry {
      step,
      action: clean_action,
      result,
      duration_ms,
      state_delta: clean_delta,
      timestamp: clean_ts.to_string(),
      prev_hash,
      entry_hash: entry_hash.clone(),
    };
    self.head_hash = entry_hash;
    self.entries.push(entry);
    Ok(self.entries.last().expect("entry just pushed"))
  }

  /// Verify a complete `SHA-384` execution log hash chain from genesis.
  ///
  /// Fails closed (`false`) on:
  /// - empty chains (`entries.is_empty()`)
  /// - chains exceeding [`MAX_CHAIN_ENTRIES`] (`200`)
  /// - non-increasing `step` numbers or out-of-bounds `duration_ms`
  /// - malformed `prev_hash` / `entry_hash` hex strings
  /// - broken `prev_hash` links or mismatched `SHA-384` canonical JSON digests
  ///   (checked in constant time via `subtle::ConstantTimeEq`).
  pub fn verify_chain(entries: &[ExecutionLogEntry]) -> bool {
    if entries.is_empty() || entries.len() > MAX_CHAIN_ENTRIES {
      return false;
    }

    let mut expected_prev = genesis_hash();
    let mut last_step: Option<u32> = None;

    for entry in entries {
      if last_step.is_some_and(|prev| entry.step <= prev) {
        return false;
      }
      last_step = Some(entry.step);

      if entry.duration_ms > MAX_DURATION_MS {
        return false;
      }
      if let Some(ref delta) = entry.state_delta
        && delta.len() > MAX_STATE_DELTA_KEYS
      {
        return false;
      }
      if !is_valid_sha384_hex(&entry.prev_hash) || !is_valid_sha384_hex(&entry.entry_hash) {
        return false;
      }
      if !bool::from(entry.prev_hash.as_bytes().ct_eq(expected_prev.as_bytes())) {
        return false;
      }

      let Ok(expected_hash) = compute_entry_hash(
        entry.step,
        &entry.action,
        entry.result,
        entry.duration_ms,
        entry.state_delta.as_ref(),
        &entry.timestamp,
        &entry.prev_hash,
      ) else {
        return false;
      };
      if !bool::from(entry.entry_hash.as_bytes().ct_eq(expected_hash.as_bytes())) {
        return false;
      }
      expected_prev.clone_from(&entry.entry_hash);
    }

    true
  }

  /// Verify this chain's internal entries and `head_hash` consistency.
  /// Returns `false` when the chain is empty (matching `verify_chain(&[])`).
  pub fn verify(&self) -> bool {
    if !Self::verify_chain(&self.entries) {
      return false;
    }
    let Some(last) = self.entries.last() else {
      return false;
    };
    bool::from(self.head_hash.as_bytes().ct_eq(last.entry_hash.as_bytes()))
  }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn matches_repair_api_nodejs_sha384_golden_vectors_byte_for_byte() {
    // Golden SHA-384 vectors computed with Node.js `crypto.createHash("sha384")`
    // using `packages/repair-api/src/services/execution-telemetry.ts::computeExecutionEntryHash`.
    const EXPECTED_HASH_1: &str = "c068dc7f092a344f9697264d5ff99f47034cf06bb445a0cc2de10673b8bce83ec4cf8ae142f5aa39025550270e87cdc3";
    const EXPECTED_HASH_2: &str = "e17d55d5f79ce4c952e7855bfa41828e702c5d672fea85044be1c5786b0c768c13916486915c00b717cda43c3b6444c4";

    let mut chain = ExecutionHashChain::new("exec-golden-001");
    let mut delta = BTreeMap::new();
    delta.insert("zebra".into(), StateDeltaValue::Bool(true));
    delta.insert("alpha".into(), StateDeltaValue::String("flushed".into()));
    delta.insert("count".into(), StateDeltaValue::Int(3));
    delta.insert("ratio".into(), StateDeltaValue::Float(1.5));

    let e1 = chain
      .append_step_at(
        "FLUSH_DNS",
        ExecutionStepResult::Success,
        42,
        Some(delta),
        "2026-12-06T12:00:00Z",
      )
      .unwrap()
      .clone();
    assert_eq!(e1.step, 1);
    assert_eq!(e1.prev_hash, "0".repeat(96));
    assert_eq!(e1.entry_hash, EXPECTED_HASH_1);

    let e2 = chain
      .append_step_at(
        "RESTART_SERVICE",
        ExecutionStepResult::RolledBack,
        135,
        None,
        "2026-12-06T12:00:01Z",
      )
      .unwrap()
      .clone();
    assert_eq!(e2.step, 2);
    assert_eq!(e2.prev_hash, EXPECTED_HASH_1);
    assert_eq!(e2.entry_hash, EXPECTED_HASH_2);

    assert_eq!(chain.head_hash(), EXPECTED_HASH_2);
    assert!(ExecutionHashChain::verify_chain(chain.entries()));
    assert!(chain.verify());
  }

  #[test]
  fn empty_chain_fails_closed() {
    let chain = ExecutionHashChain::new("exec-empty");
    assert!(chain.is_empty());
    assert!(!ExecutionHashChain::verify_chain(&[]));
    assert!(!chain.verify());
  }

  #[test]
  fn detects_tampering_across_step_action_result_duration_delta_and_order() {
    let mut chain = ExecutionHashChain::new("exec-tamper");
    let mut d1 = BTreeMap::new();
    d1.insert("key".into(), StateDeltaValue::String("v1".into()));
    chain
      .append_step_at(
        "STEP_1",
        ExecutionStepResult::Success,
        10,
        Some(d1),
        "2026-12-06T12:00:00Z",
      )
      .unwrap();
    chain
      .append_step_at(
        "STEP_2",
        ExecutionStepResult::Skipped,
        20,
        None,
        "2026-12-06T12:00:01Z",
      )
      .unwrap();
    chain
      .append_step_at(
        "STEP_3",
        ExecutionStepResult::Failure,
        30,
        None,
        "2026-12-06T12:00:02Z",
      )
      .unwrap();

    let baseline = chain.entries().to_vec();
    assert!(ExecutionHashChain::verify_chain(&baseline));

    let mut mod_action = baseline.clone();
    mod_action[1].action = "STEP_2_TAMPERED".into();
    assert!(!ExecutionHashChain::verify_chain(&mod_action));

    let mut mod_result = baseline.clone();
    mod_result[0].result = ExecutionStepResult::Failure;
    assert!(!ExecutionHashChain::verify_chain(&mod_result));

    let mut mod_dur = baseline.clone();
    mod_dur[2].duration_ms = 31;
    assert!(!ExecutionHashChain::verify_chain(&mod_dur));

    let mut mod_delta = baseline.clone();
    mod_delta[0].state_delta = Some(BTreeMap::from([(
      "key".into(),
      StateDeltaValue::String("v2".into()),
    )]));
    assert!(!ExecutionHashChain::verify_chain(&mod_delta));

    let mut reordered = baseline.clone();
    reordered.swap(0, 1);
    assert!(!ExecutionHashChain::verify_chain(&reordered));

    let mut dropped = baseline.clone();
    dropped.remove(1);
    assert!(!ExecutionHashChain::verify_chain(&dropped));

    let mut bad_genesis = baseline.clone();
    bad_genesis[0].prev_hash = "f".repeat(96);
    assert!(!ExecutionHashChain::verify_chain(&bad_genesis));
  }

  #[test]
  fn scrubs_all_pii_and_credential_classes_from_action_and_state_delta() {
    let mut chain = ExecutionHashChain::new("exec-pii");
    let mut delta = BTreeMap::new();
    delta.insert(
      "summary".into(),
      StateDeltaValue::String(
        "user alice@example.com ssn 123-45-6789 ip 192.168.1.44 v6 2001:db8::1 mac aa:bb:cc:dd:ee:ff sid S-1-5-21-100-200-1001"
          .into(),
      ),
    );
    delta.insert(
      "paths".into(),
      StateDeltaValue::String(
        concat!(
          "/Users/alice/Library /home/bob/.config ",
          r"C:\Users\charlie\AppData ",
          "D:/Users/dana/docs Bearer eyJhbGciOiJIUzI1NiJ9.abcdefghij.klmnopqrst jfx_secret12345678"
        )
        .into(),
      ),
    );

    let entry = chain
      .append_step_at(
        "CLEAN_FOR_alice@example.com",
        ExecutionStepResult::Success,
        55,
        Some(delta),
        "2026-12-06T12:00:00Z",
      )
      .unwrap();

    assert!(!entry.action.contains("alice@example.com"));
    let stored = entry.state_delta.as_ref().unwrap();
    let StateDeltaValue::String(summary) = &stored["summary"] else {
      panic!("expected string summary");
    };
    let StateDeltaValue::String(paths) = &stored["paths"] else {
      panic!("expected string paths");
    };

    for leaked in [
      "alice@example.com",
      "123-45-6789",
      "192.168.1.44",
      "2001:db8::1",
      "aa:bb:cc:dd:ee:ff",
      "S-1-5-21-100-200-1001",
    ] {
      assert!(!summary.contains(leaked), "{leaked} leaked in {summary}");
    }
    for leaked in [
      "/Users/alice",
      "/home/bob",
      r"C:\Users\charlie",
      "D:/Users/dana",
      "eyJhbGciOiJIUzI1NiJ9",
      "jfx_secret12345678",
    ] {
      assert!(!paths.contains(leaked), "{leaked} leaked in {paths}");
    }
    assert!(chain.verify());
  }

  #[test]
  fn enforces_max_chain_entries_and_rejects_invalid_inputs() {
    let mut chain = ExecutionHashChain::new("exec-bounds");
    for _ in 0..MAX_CHAIN_ENTRIES {
      chain
        .append_step_at(
          "PING",
          ExecutionStepResult::Success,
          1,
          None,
          "2026-12-06T12:00:00Z",
        )
        .unwrap();
    }
    assert_eq!(
      chain.append_step_at(
        "OVERFLOW",
        ExecutionStepResult::Success,
        1,
        None,
        "2026-12-06T12:00:01Z",
      ),
      Err(ExecutionChainError::ChainFull)
    );
    assert!(chain.verify());

    let mut bad_chain = ExecutionHashChain::new("exec-bad");
    assert!(
      bad_chain
        .append_step_at(
          "BAD_FLOAT",
          ExecutionStepResult::Success,
          1,
          Some(BTreeMap::from([(
            "x".into(),
            StateDeltaValue::Float(f64::NAN)
          )])),
          "2026-12-06T12:00:00Z",
        )
        .is_err()
    );
    assert!(
      bad_chain
        .append_step_at(
          "BAD_TS",
          ExecutionStepResult::Success,
          1,
          None,
          "not-a-timestamp",
        )
        .is_err()
    );
  }
}
