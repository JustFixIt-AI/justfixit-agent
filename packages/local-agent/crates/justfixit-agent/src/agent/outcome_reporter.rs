//! Anonymized outcome reporter — sends fix execution results to the cloud
//! learning pipeline without any PII.
//!
//! Privacy guarantees (enforced structurally):
//! - `problem_signature_hash` and `fix_package_hash` are SHA-256 hex digests
//! - No file paths, hostnames, usernames, IPs, or MAC addresses
//! - `os_family` is coarse-grained ("macos" / "windows" / "linux")
//! - `installation_id` is a random UUID stored at `~/.justfixit/installation_id`
//! - Reporting is OFF by default — must be explicitly opted in via env var

use crate::{ExecutionOutcome, ExecutionStatus};
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use tracing::{debug, info, warn};
// error import available when needed for future error-path reporting

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// Coarse OS family — no version, no build, no kernel string.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum OsFamily {
  Macos,
  Windows,
  Linux,
}

impl OsFamily {
  pub fn current() -> Self {
    match std::env::consts::OS {
      "macos" => Self::Macos,
      "windows" => Self::Windows,
      _ => Self::Linux,
    }
  }
}

/// Outcome code aligned with the cloud API's expected values.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum OutcomeCode {
  Success,
  Failure,
  Rollback,
  Timeout,
  Skipped,
}

impl OutcomeCode {
  pub fn from_execution_status(status: &ExecutionStatus, rolled_back: bool) -> Self {
    if rolled_back {
      return Self::Rollback;
    }
    match status {
      ExecutionStatus::Success => Self::Success,
      ExecutionStatus::PartialSuccess => Self::Success,
      ExecutionStatus::Failed => Self::Failure,
      ExecutionStatus::RolledBack => Self::Rollback,
      ExecutionStatus::Aborted => Self::Skipped,
    }
  }
}

/// Anonymized outcome record — no PII, no file paths, no hostnames.
/// Every field is either a hash, a coarse enum, or a numeric metric.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct OutcomeRecord {
  pub problem_signature_hash: String,
  pub fix_package_hash: String,
  pub outcome_code: OutcomeCode,
  pub duration_ms: u64,
  pub health_delta_score: f64,
  pub agent_version: String,
  pub os_family: OsFamily,
  pub timestamp: String,
  pub installation_id: String,
}

/// The reporter that sends anonymized outcomes to the cloud API.
pub struct OutcomeReporter {
  api_url: String,
  api_key: Option<SecretString>,
  installation_id: String,
  enabled: bool,
  client: reqwest::Client,
}

fn build_outcome_http_client() -> reqwest::Client {
  let builder = reqwest::Client::builder()
    .pool_max_idle_per_host(10)
    .pool_idle_timeout(std::time::Duration::from_secs(90))
    .connect_timeout(std::time::Duration::from_secs(10))
    .timeout(std::time::Duration::from_secs(30))
    .redirect(reqwest::redirect::Policy::none());
  #[cfg(not(any(debug_assertions, test)))]
  let builder = builder.https_only(true);
  builder
    .build()
    .expect("reqwest client build should not fail")
}

// ---------------------------------------------------------------------------
// Implementation
// ---------------------------------------------------------------------------

impl OutcomeReporter {
  /// Create a reporter from environment variables.
  ///
  /// | Env var | Default | Purpose |
  /// |---------|---------|---------|
  /// | `JUSTFIXIT_API_URL` | `https://api.justfixit.ai` | Cloud API base URL |
  /// | `JUSTFIXIT_API_KEY` | (none) | Bearer token for auth |
  /// | `JUSTFIXIT_FEEDBACK_ENABLED` | `false` | Kill switch — OFF by default |
  pub fn from_env() -> Self {
    let api_url =
      std::env::var("JUSTFIXIT_API_URL").unwrap_or_else(|_| "https://api.justfixit.ai".into());
    let api_key = std::env::var("JUSTFIXIT_API_KEY")
      .ok()
      .map(SecretString::from);
    let enabled = crate::logging::otel::is_telemetry_enabled()
      && std::env::var("JUSTFIXIT_FEEDBACK_ENABLED")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);

    let base_dir = dirs::home_dir()
      .unwrap_or_else(|| PathBuf::from("."))
      .join(".justfixit");
    let installation_id = get_or_create_installation_id(&base_dir);

    info!(
        enabled,
        api_url = %api_url,
        has_key = api_key.is_some(),
        "outcome reporter initialized"
    );

    Self {
      api_url,
      api_key,
      installation_id,
      enabled,
      client: build_outcome_http_client(),
    }
  }

  /// Create a reporter with explicit configuration (for testing).
  pub fn new(
    api_url: String,
    api_key: Option<String>,
    installation_id: String,
    enabled: bool,
  ) -> Self {
    Self {
      api_url,
      api_key: api_key.map(SecretString::from),
      installation_id,
      enabled,
      client: build_outcome_http_client(),
    }
  }

  /// Build an anonymized outcome record from execution results.
  pub fn build_outcome(
    &self,
    fix_result: &ExecutionOutcome,
    health_before: f64,
    health_after: f64,
    problem_sig: &str,
    fix_package_content: &str,
  ) -> OutcomeRecord {
    let duration_ms = (fix_result.completed_at - fix_result.started_at)
      .num_milliseconds()
      .max(0) as u64;

    OutcomeRecord {
      problem_signature_hash: hash_identifier(problem_sig),
      fix_package_hash: hash_identifier(fix_package_content),
      outcome_code: OutcomeCode::from_execution_status(&fix_result.status, fix_result.rolled_back),
      duration_ms,
      health_delta_score: health_after - health_before,
      agent_version: env!("CARGO_PKG_VERSION").to_string(),
      os_family: OsFamily::current(),
      timestamp: chrono::Utc::now().to_rfc3339(),
      installation_id: self.installation_id.clone(),
    }
  }

  /// Send an outcome record to the cloud API.
  ///
  /// Errors are logged but never propagated — the agent must not crash
  /// because telemetry reporting failed.
  pub async fn report(&self, outcome: OutcomeRecord) -> Result<(), ReportError> {
    if !self.enabled {
      debug!("outcome reporting disabled, skipping");
      return Ok(());
    }

    let url = format!("{}/api/v1/outcomes", self.api_url);
    debug!(url = %url, "sending outcome report");

    let mut req = self
      .client
      .post(&url)
      .json(&outcome)
      .timeout(std::time::Duration::from_secs(10));

    if let Some(key) = &self.api_key {
      req = req.bearer_auth(key.expose_secret());
    }

    match req.send().await {
      Ok(resp) => {
        let status = resp.status();
        if status.is_success() {
          info!("outcome reported successfully");
          Ok(())
        } else {
          let body = resp.text().await.unwrap_or_default();
          warn!(
              status = status.as_u16(),
              body = %body,
              "outcome report rejected by API"
          );
          Err(ReportError::ApiRejected {
            status: status.as_u16(),
            body,
          })
        }
      }
      Err(e) => {
        let safe_err = e.without_url().to_string();
        warn!(error = %safe_err, "failed to send outcome report (non-fatal)");
        Err(ReportError::Network(safe_err))
      }
    }
  }

  pub fn is_enabled(&self) -> bool {
    self.enabled
  }

  pub fn installation_id(&self) -> &str {
    &self.installation_id
  }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum ReportError {
  #[error("network error: {0}")]
  Network(String),

  #[error("API rejected with status {status}: {body}")]
  ApiRejected { status: u16, body: String },
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// SHA-256 hex digest of a string value.
pub fn hash_identifier(value: &str) -> String {
  let mut hasher = Sha256::new();
  hasher.update(value.as_bytes());
  format!("{:x}", hasher.finalize())
}

/// Read or create a persistent installation ID.
///
/// The ID is a random UUID stored at `{base_dir}/installation_id`.
/// On first run, the directory and file are created. On subsequent runs,
/// the existing ID is returned. If anything fails, a fresh UUID is
/// generated (will not persist, but the agent keeps running).
pub fn get_or_create_installation_id(base_dir: &Path) -> String {
  let id_path = base_dir.join("installation_id");

  // Try to read existing
  if let Ok(contents) = std::fs::read_to_string(&id_path) {
    let trimmed = contents.trim().to_string();
    if uuid::Uuid::parse_str(&trimmed).is_ok() {
      debug!(id = %trimmed, "loaded existing installation ID");
      return trimmed;
    }
    warn!("existing installation_id file is corrupt, regenerating");
  }

  // Generate new
  let new_id = uuid::Uuid::new_v4().to_string();

  // Best-effort persist
  if let Err(e) = std::fs::create_dir_all(base_dir) {
    warn!(error = %e, "could not create justfixit config dir");
    return new_id;
  }
  if let Err(e) = std::fs::write(&id_path, &new_id) {
    warn!(error = %e, "could not write installation_id file");
    return new_id;
  }

  info!(id = %new_id, path = %id_path.display(), "created new installation ID");
  new_id
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use crate::{ExecutionOutcome, ExecutionStatus, HealthScore};
  use chrono::Utc;

  fn sample_outcome() -> ExecutionOutcome {
    ExecutionOutcome {
      package_id: uuid::Uuid::new_v4(),
      started_at: Utc::now() - chrono::Duration::seconds(30),
      completed_at: Utc::now(),
      status: ExecutionStatus::Success,
      steps_completed: 3,
      steps_total: 3,
      error: None,
      health_before: HealthScore::new(60),
      health_after: HealthScore::new(85),
      rolled_back: false,
      changed_paths: vec![],
      undo_handle: None,
    }
  }

  #[test]
  fn hash_identifier_produces_valid_sha256() {
    let hash = hash_identifier("test-value");
    assert_eq!(hash.len(), 64, "SHA-256 hex digest must be 64 chars");
    assert!(
      hash.chars().all(|c| c.is_ascii_hexdigit()),
      "must be valid hex"
    );
  }

  #[test]
  fn hash_identifier_is_deterministic() {
    let a = hash_identifier("same-input");
    let b = hash_identifier("same-input");
    assert_eq!(a, b);
  }

  #[test]
  fn hash_identifier_differs_for_different_inputs() {
    let a = hash_identifier("input-a");
    let b = hash_identifier("input-b");
    assert_ne!(a, b);
  }

  #[test]
  fn get_or_create_installation_id_creates_and_reuses() {
    let tmp = tempfile::TempDir::new().unwrap();
    let base = tmp.path().join(".justfixit");

    let first = get_or_create_installation_id(&base);
    assert!(uuid::Uuid::parse_str(&first).is_ok(), "must be valid UUID");

    let second = get_or_create_installation_id(&base);
    assert_eq!(first, second, "must return same ID on second call");
  }

  #[test]
  fn get_or_create_installation_id_handles_corrupt_file() {
    let tmp = tempfile::TempDir::new().unwrap();
    let base = tmp.path().join(".justfixit");
    std::fs::create_dir_all(&base).unwrap();
    std::fs::write(base.join("installation_id"), "not-a-uuid").unwrap();

    let id = get_or_create_installation_id(&base);
    assert!(
      uuid::Uuid::parse_str(&id).is_ok(),
      "must regenerate a valid UUID"
    );
  }

  #[test]
  fn build_outcome_hashes_identifiers() {
    let reporter = OutcomeReporter::new("http://localhost".into(), None, "test-id".into(), false);
    let fix_result = sample_outcome();
    let record =
      reporter.build_outcome(&fix_result, 60.0, 85.0, "dns-corruption", "fix-pkg-content");

    assert_eq!(record.problem_signature_hash.len(), 64);
    assert_eq!(record.fix_package_hash.len(), 64);
    assert_ne!(
      record.problem_signature_hash, record.fix_package_hash,
      "different inputs must produce different hashes"
    );
    assert_eq!(
      record.problem_signature_hash,
      hash_identifier("dns-corruption")
    );
    assert_eq!(record.fix_package_hash, hash_identifier("fix-pkg-content"));
  }

  #[test]
  fn build_outcome_contains_no_pii() {
    let reporter = OutcomeReporter::new("http://localhost".into(), None, "test-id".into(), false);
    let fix_result = sample_outcome();
    let record = reporter.build_outcome(
      &fix_result,
      60.0,
      85.0,
      "/Users/alice/dns-corruption",
      "fix-pkg-content",
    );

    let json = serde_json::to_string(&record).unwrap();
    assert!(
      !json.contains("/Users/alice"),
      "must not contain file paths"
    );
    assert!(
      !json.contains("hostname"),
      "must not contain hostname field"
    );
    assert!(!json.contains("192.168"), "must not contain IP addresses");

    // os_family must be coarse
    let os_str = serde_json::to_string(&record.os_family).unwrap();
    assert!(
      os_str == "\"macos\"" || os_str == "\"windows\"" || os_str == "\"linux\"",
      "os_family must be one of macos/windows/linux, got {}",
      os_str
    );
  }

  #[test]
  fn build_outcome_computes_health_delta() {
    let reporter = OutcomeReporter::new("http://localhost".into(), None, "test-id".into(), false);
    let fix_result = sample_outcome();
    let record = reporter.build_outcome(&fix_result, 60.0, 85.0, "sig", "pkg");

    assert!(
      (record.health_delta_score - 25.0).abs() < f64::EPSILON,
      "health_delta_score should be 25.0"
    );
  }

  #[test]
  fn build_outcome_maps_rollback_status() {
    let reporter = OutcomeReporter::new("http://localhost".into(), None, "test-id".into(), false);
    let mut fix_result = sample_outcome();
    fix_result.rolled_back = true;
    fix_result.status = ExecutionStatus::RolledBack;

    let record = reporter.build_outcome(&fix_result, 60.0, 55.0, "sig", "pkg");
    assert_eq!(record.outcome_code, OutcomeCode::Rollback);
  }

  #[test]
  fn disabled_reporter_is_noop() {
    let reporter = OutcomeReporter::new("http://localhost".into(), None, "test-id".into(), false);
    assert!(!reporter.is_enabled());
  }

  #[test]
  fn outcome_record_serialization_roundtrip() {
    let record = OutcomeRecord {
      problem_signature_hash: hash_identifier("problem"),
      fix_package_hash: hash_identifier("fix"),
      outcome_code: OutcomeCode::Success,
      duration_ms: 1500,
      health_delta_score: 10.5,
      agent_version: "0.1.0".into(),
      os_family: OsFamily::Macos,
      timestamp: "2026-03-19T12:00:00Z".into(),
      installation_id: uuid::Uuid::new_v4().to_string(),
    };

    let json = serde_json::to_string(&record).unwrap();
    let roundtrip: OutcomeRecord = serde_json::from_str(&json).unwrap();

    assert_eq!(
      roundtrip.problem_signature_hash,
      record.problem_signature_hash
    );
    assert_eq!(roundtrip.fix_package_hash, record.fix_package_hash);
    assert_eq!(roundtrip.outcome_code, record.outcome_code);
    assert_eq!(roundtrip.duration_ms, record.duration_ms);
    assert_eq!(roundtrip.installation_id, record.installation_id);
  }

  #[tokio::test]
  async fn report_handles_network_error_gracefully() {
    let reporter = OutcomeReporter::new(
      "http://127.0.0.1:1".into(), // unreachable port
      None,
      "test-id".into(),
      true, // enabled
    );

    let record = OutcomeRecord {
      problem_signature_hash: hash_identifier("problem"),
      fix_package_hash: hash_identifier("fix"),
      outcome_code: OutcomeCode::Success,
      duration_ms: 100,
      health_delta_score: 5.0,
      agent_version: "0.1.0".into(),
      os_family: OsFamily::Linux,
      timestamp: "2026-03-19T12:00:00Z".into(),
      installation_id: "test-install-id".into(),
    };

    let result = reporter.report(record).await;
    assert!(result.is_err(), "should return error, not panic");
    assert!(
      matches!(result.unwrap_err(), ReportError::Network(_)),
      "should be a network error"
    );
  }

  #[tokio::test]
  async fn report_skips_when_disabled() {
    let reporter = OutcomeReporter::new(
      "http://127.0.0.1:1".into(),
      None,
      "test-id".into(),
      false, // disabled
    );

    let record = OutcomeRecord {
      problem_signature_hash: hash_identifier("problem"),
      fix_package_hash: hash_identifier("fix"),
      outcome_code: OutcomeCode::Success,
      duration_ms: 100,
      health_delta_score: 5.0,
      agent_version: "0.1.0".into(),
      os_family: OsFamily::Linux,
      timestamp: "2026-03-19T12:00:00Z".into(),
      installation_id: "test-install-id".into(),
    };

    let result = reporter.report(record).await;
    assert!(result.is_ok(), "disabled reporter should succeed (no-op)");
  }
}
