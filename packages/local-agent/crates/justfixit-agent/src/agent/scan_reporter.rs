//! Anonymized scan results reporter — sends aggregate scan data to the cloud
//! learning pipeline without any PII.
//!
//! Similar to `OutcomeReporter` but for scan results (not fix outcomes).
//! Helps us understand which problems are most common across the user base.
//!
//! Privacy guarantees (enforced structurally):
//! - `installation_id` is a hashed UUID (never raw)
//! - `os_family` is coarse-grained ("macos" / "windows" / "linux")
//! - Only issue CATEGORIES are sent — no file paths, error details, or evidence
//! - Issue count and scan duration are numeric aggregates
//! - **OFF by default** — must be explicitly opted in via env var or config

use crate::agent::outcome_reporter::{OsFamily, get_or_create_installation_id, hash_identifier};
use crate::scanner::{Issue, ScanResult};
use secrecy::{ExposeSecret, SecretString};
use std::collections::HashMap;
use std::path::PathBuf;
use tracing::{debug, info, warn};

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// Anonymized scan report — no PII, no file paths, no error details.
/// Only aggregate metrics and category counts.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ScanReport {
  /// Hashed installation ID (SHA-256 of UUID, not the UUID itself).
  pub installation_id_hash: String,
  /// Coarse OS family.
  pub os_family: OsFamily,
  /// Agent version.
  pub agent_version: String,
  /// UTC timestamp (ISO 8601).
  pub timestamp: String,
  /// Total number of issues found.
  pub issue_count: usize,
  /// Scan duration in milliseconds.
  pub scan_duration_ms: u64,
  /// Issue categories found with their counts (e.g., {"browser": 2, "malware": 1}).
  /// Only category names — no descriptions or evidence.
  pub categories: HashMap<String, usize>,
  /// Severity distribution: count of issues at each severity level.
  /// Key: severity (0=critical, 1=warning, 2=info), Value: count.
  pub severity_counts: HashMap<u8, usize>,
  /// Number of native checks run.
  pub checks_run: usize,
}

/// The reporter that sends anonymized scan results to the cloud API.
pub struct ScanReporter {
  api_url: String,
  api_key: Option<SecretString>,
  installation_id: String,
  enabled: bool,
  client: reqwest::Client,
}

fn build_scan_http_client() -> reqwest::Client {
  let builder = crate::security::tls::hardened_http_client_builder()
    .expect("hardened TLS config should initialize")
    .timeout(std::time::Duration::from_secs(15))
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

impl ScanReporter {
  /// Create a reporter from environment variables.
  ///
  /// | Env var | Default | Purpose |
  /// |---------|---------|---------|
  /// | `JUSTFIXIT_API_URL` | `https://api.justfixit.ai` | Cloud API base URL |
  /// | `JUSTFIXIT_API_KEY` | (none) | Bearer token for auth |
  /// | `JUSTFIXIT_SCAN_REPORTING_ENABLED` | `false` | Kill switch — OFF by default |
  pub fn from_env() -> Self {
    let api_url =
      std::env::var("JUSTFIXIT_API_URL").unwrap_or_else(|_| "https://api.justfixit.ai".into());
    let api_key = std::env::var("JUSTFIXIT_API_KEY")
      .ok()
      .map(SecretString::from);
    let enabled = crate::logging::otel::is_telemetry_enabled()
      && std::env::var("JUSTFIXIT_SCAN_REPORTING_ENABLED")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);

    let base_dir = dirs::home_dir()
      .unwrap_or_else(|| PathBuf::from("."))
      .join(".justfixit");
    let installation_id = get_or_create_installation_id(&base_dir);

    info!(
        enabled,
        api_url = %api_url,
        "scan reporter initialized"
    );

    Self {
      api_url,
      api_key,
      installation_id,
      enabled,
      client: build_scan_http_client(),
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
      client: build_scan_http_client(),
    }
  }

  /// Build an anonymized scan report from scan results.
  pub fn build_report(&self, scan_result: &ScanResult) -> ScanReport {
    let mut categories: HashMap<String, usize> = HashMap::new();
    let mut severity_counts: HashMap<u8, usize> = HashMap::new();

    for issue in &scan_result.issues {
      *categories.entry(issue.category.clone()).or_insert(0) += 1;
      *severity_counts.entry(issue.severity).or_insert(0) += 1;
    }

    ScanReport {
      installation_id_hash: hash_identifier(&self.installation_id),
      os_family: OsFamily::current(),
      agent_version: env!("CARGO_PKG_VERSION").to_string(),
      timestamp: chrono::Utc::now().to_rfc3339(),
      issue_count: scan_result.issues_found,
      scan_duration_ms: scan_result.scan_duration_ms,
      categories,
      severity_counts,
      checks_run: scan_result.checks_run.len(),
    }
  }

  /// Send a scan report to the cloud API.
  ///
  /// Errors are logged but never propagated — the agent must not crash
  /// because telemetry reporting failed.
  pub async fn report(&self, scan_report: ScanReport) -> Result<(), ScanReportError> {
    if !self.enabled {
      debug!("scan reporting disabled, skipping");
      return Ok(());
    }

    let url = format!("{}/api/v1/scan-reports", self.api_url);
    debug!(url = %url, "sending scan report");

    let mut req = self
      .client
      .post(&url)
      .json(&scan_report)
      .timeout(std::time::Duration::from_secs(10));

    if let Some(key) = &self.api_key {
      req = req.bearer_auth(key.expose_secret());
    }

    match req.send().await {
      Ok(resp) => {
        let status = resp.status();
        if status.is_success() {
          info!(
            issues = scan_report.issue_count,
            duration_ms = scan_report.scan_duration_ms,
            "scan report sent successfully"
          );
          Ok(())
        } else {
          let body = resp.text().await.unwrap_or_default();
          warn!(
              status = status.as_u16(),
              body = %body,
              "scan report rejected by API"
          );
          Err(ScanReportError::ApiRejected {
            status: status.as_u16(),
            body,
          })
        }
      }
      Err(e) => {
        let safe_err = e.without_url().to_string();
        warn!(error = %safe_err, "failed to send scan report (non-fatal)");
        Err(ScanReportError::Network(safe_err))
      }
    }
  }

  pub fn is_enabled(&self) -> bool {
    self.enabled
  }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum ScanReportError {
  #[error("network error: {0}")]
  Network(String),

  #[error("API rejected with status {status}: {body}")]
  ApiRejected { status: u16, body: String },
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use crate::scanner::{CheckStatusEntry, Issue, ScanResult};

  fn sample_scan_result() -> ScanResult {
    ScanResult {
      diagnostic_id: "test-diag-001".to_string(),
      issues_found: 3,
      issues: vec![
        Issue {
          id: "issue-1".to_string(),
          title: "High CPU usage".to_string(),
          description: "kernel_task at 400%".to_string(),
          severity: 1,
          category: "performance".to_string(),
          fix_package_id: None,
          evidence: vec!["/usr/bin/kernel_task".to_string()],
          local_details: Vec::new(),
        },
        Issue {
          id: "issue-2".to_string(),
          title: "Suspicious launch agent".to_string(),
          description: "com.vsearch.daemon.plist found".to_string(),
          severity: 0,
          category: "malware".to_string(),
          fix_package_id: Some("FIX-MAL-001".to_string()),
          evidence: vec!["/Library/LaunchAgents/com.vsearch.daemon.plist".to_string()],
          local_details: Vec::new(),
        },
        Issue {
          id: "issue-3".to_string(),
          title: "Browser extension risk".to_string(),
          description: "Unknown extension with broad permissions".to_string(),
          severity: 2,
          category: "browser".to_string(),
          fix_package_id: None,
          evidence: vec![],
          local_details: Vec::new(),
        },
      ],
      checks_run: vec![
        CheckStatusEntry {
          name: "crash_reports".to_string(),
          status: "ran".to_string(),
          issues_found: 1,
          error: None,
        },
        CheckStatusEntry {
          name: "malware_indicators".to_string(),
          status: "ran".to_string(),
          issues_found: 1,
          error: None,
        },
        CheckStatusEntry {
          name: "browser_extensions".to_string(),
          status: "ran".to_string(),
          issues_found: 1,
          error: None,
        },
      ],
      scan_duration_ms: 1500,
    }
  }

  #[test]
  fn build_report_anonymizes_data() {
    let reporter = ScanReporter::new(
      "http://localhost".into(),
      None,
      "test-install-id".into(),
      false,
    );
    let scan = sample_scan_result();
    let report = reporter.build_report(&scan);

    // installation_id must be hashed (64 hex chars = SHA-256)
    assert_eq!(report.installation_id_hash.len(), 64);
    assert_ne!(report.installation_id_hash, "test-install-id");
    assert_eq!(
      report.installation_id_hash,
      hash_identifier("test-install-id")
    );

    // No file paths or evidence in the report
    let json = serde_json::to_string(&report).unwrap();
    assert!(!json.contains("/usr/bin/kernel_task"));
    assert!(!json.contains("com.vsearch.daemon.plist"));
    assert!(!json.contains("/Library/LaunchAgents"));
    assert!(!json.contains("issue-1"));
    assert!(!json.contains("High CPU usage"));
  }

  #[test]
  fn build_report_counts_categories() {
    let reporter = ScanReporter::new("http://localhost".into(), None, "id".into(), false);
    let scan = sample_scan_result();
    let report = reporter.build_report(&scan);

    assert_eq!(report.categories.len(), 3);
    assert_eq!(report.categories.get("performance"), Some(&1));
    assert_eq!(report.categories.get("malware"), Some(&1));
    assert_eq!(report.categories.get("browser"), Some(&1));
  }

  #[test]
  fn build_report_counts_severities() {
    let reporter = ScanReporter::new("http://localhost".into(), None, "id".into(), false);
    let scan = sample_scan_result();
    let report = reporter.build_report(&scan);

    assert_eq!(report.severity_counts.get(&0), Some(&1)); // critical
    assert_eq!(report.severity_counts.get(&1), Some(&1)); // warning
    assert_eq!(report.severity_counts.get(&2), Some(&1)); // info
  }

  #[test]
  fn build_report_captures_metrics() {
    let reporter = ScanReporter::new("http://localhost".into(), None, "id".into(), false);
    let scan = sample_scan_result();
    let report = reporter.build_report(&scan);

    assert_eq!(report.issue_count, 3);
    assert_eq!(report.scan_duration_ms, 1500);
    assert_eq!(report.checks_run, 3);
    assert_eq!(report.agent_version, env!("CARGO_PKG_VERSION"));
  }

  #[test]
  fn report_serialization_roundtrip() {
    let reporter = ScanReporter::new("http://localhost".into(), None, "id".into(), false);
    let scan = sample_scan_result();
    let report = reporter.build_report(&scan);

    let json = serde_json::to_string(&report).unwrap();
    let roundtrip: ScanReport = serde_json::from_str(&json).unwrap();

    assert_eq!(roundtrip.issue_count, report.issue_count);
    assert_eq!(roundtrip.scan_duration_ms, report.scan_duration_ms);
    assert_eq!(roundtrip.categories.len(), report.categories.len());
    assert_eq!(roundtrip.installation_id_hash, report.installation_id_hash);
  }

  #[test]
  fn empty_scan_produces_valid_report() {
    let reporter = ScanReporter::new("http://localhost".into(), None, "id".into(), false);
    let scan = ScanResult {
      diagnostic_id: "empty".to_string(),
      issues_found: 0,
      issues: vec![],
      checks_run: vec![CheckStatusEntry {
        name: "crash_reports".to_string(),
        status: "ran".to_string(),
        issues_found: 0,
        error: None,
      }],
      scan_duration_ms: 200,
    };
    let report = reporter.build_report(&scan);

    assert_eq!(report.issue_count, 0);
    assert!(report.categories.is_empty());
    assert!(report.severity_counts.is_empty());
  }

  #[test]
  fn disabled_reporter_is_noop() {
    let reporter = ScanReporter::new("http://localhost".into(), None, "id".into(), false);
    assert!(!reporter.is_enabled());
  }

  #[tokio::test]
  async fn report_skips_when_disabled() {
    let reporter = ScanReporter::new("http://127.0.0.1:1".into(), None, "id".into(), false);
    let scan = sample_scan_result();
    let report = reporter.build_report(&scan);
    let result = reporter.report(report).await;
    assert!(result.is_ok());
  }

  #[tokio::test]
  async fn report_handles_network_error() {
    let reporter = ScanReporter::new(
      "http://127.0.0.1:1".into(),
      None,
      "id".into(),
      true, // enabled
    );
    let scan = sample_scan_result();
    let report = reporter.build_report(&scan);
    let result = reporter.report(report).await;
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), ScanReportError::Network(_)));
  }

  #[test]
  fn os_family_is_coarse() {
    let reporter = ScanReporter::new("http://localhost".into(), None, "id".into(), false);
    let scan = sample_scan_result();
    let report = reporter.build_report(&scan);

    let os_str = serde_json::to_string(&report.os_family).unwrap();
    assert!(
      os_str == "\"macos\"" || os_str == "\"windows\"" || os_str == "\"linux\"",
      "os_family must be coarse, got {}",
      os_str,
    );
  }
}
