//! Scan engine — runs native checks and returns issues found.
//!
//! The core "Scan for Issues" flow:
//! 1. Run all native check modules (crash reports, log errors, etc.)
//! 2. Each check looks for REAL breakage (not opinions)
//! 3. Return issues sorted by severity with fix package references

use super::checks;
use super::jfx_scanner;
use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use tracing::info;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ScanCategory {
  All,
  Crashes,
  Errors,
  Browser,
  Startup,
  Performance,
  Network,
  Malware,
}

impl ScanCategory {
  pub fn from_str(s: &str) -> Self {
    match s.to_lowercase().as_str() {
      "crashes" | "stability" => Self::Crashes,
      "errors" | "logs" => Self::Errors,
      "browser" => Self::Browser,
      "startup" | "unwanted" => Self::Startup,
      "performance" | "slow" => Self::Performance,
      "network" | "wifi" | "internet" | "dns" => Self::Network,
      "malware" | "security" | "virus" => Self::Malware,
      _ => Self::All,
    }
  }

  pub fn as_str(&self) -> &str {
    match self {
      Self::All => "all",
      Self::Crashes => "crashes",
      Self::Errors => "errors",
      Self::Browser => "browser",
      Self::Startup => "startup",
      Self::Performance => "performance",
      Self::Network => "network",
      Self::Malware => "malware",
    }
  }
}

/// A detected issue — something that is actually broken.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Issue {
  pub id: String,
  pub title: String,
  pub description: String,
  /// 0 = critical, 1 = warning, 2 = info
  pub severity: u8,
  pub category: String,
  /// JFX package ID that can fix this, if known
  pub fix_package_id: Option<String>,
  /// Evidence strings (file paths, error messages, etc.)
  pub evidence: Vec<String>,
}

/// Per-check outcome as reported in a `ScanResult`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CheckStatusEntry {
  pub name: String,
  pub status: String,
  pub issues_found: usize,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub error: Option<String>,
}

/// Result of a scan run.
#[derive(Debug, Clone, Serialize)]
pub struct ScanResult {
  pub diagnostic_id: String,
  pub issues_found: usize,
  pub issues: Vec<Issue>,
  pub checks_run: Vec<CheckStatusEntry>,
  pub scan_duration_ms: u64,
}

/// Summary of the most recent scan that classified the unified log.
#[derive(Debug, Clone, Serialize)]
pub struct LastScan {
  pub finished_at: String,
  pub log_entries: usize,
  pub claims: Vec<LogClaim>,
  pub healthy_noisy: Vec<NoisyProcess>,
  pub issues: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct LogClaim {
  pub package_id: String,
  pub severity: String,
  pub entries: usize,
  pub clusters: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct NoisyProcess {
  pub process: String,
  pub entries: usize,
  pub top_template: String,
}

static LAST_SCAN: Mutex<Option<LastScan>> = Mutex::new(None);

/// The last scan that classified the log, for `knowledge_status`.
pub fn last_scan() -> Option<LastScan> {
  LAST_SCAN.lock().ok().and_then(|g| g.clone())
}

#[cfg(target_os = "macos")]
fn log_summary(issues: usize) -> Option<LastScan> {
  let c = checks::log_errors::last_classification()?;
  Some(LastScan {
    finished_at: chrono::Utc::now().to_rfc3339(),
    log_entries: c.total_entries,
    claims: c
      .claims
      .into_iter()
      .map(|claim| LogClaim {
        package_id: claim.package_id,
        severity: claim.level,
        entries: claim.entries,
        clusters: claim.clusters,
      })
      .collect(),
    healthy_noisy: c
      .healthy_noisy
      .into_iter()
      .map(|n| NoisyProcess {
        process: n.process,
        entries: n.entries,
        top_template: n.top_template,
      })
      .collect(),
    issues,
  })
}

#[cfg(not(target_os = "macos"))]
fn log_summary(_issues: usize) -> Option<LastScan> {
  None
}

pub struct ScanEngine;

impl ScanEngine {
  /// Run a full scan — all check modules.
  pub fn scan(category: Option<ScanCategory>) -> ScanResult {
    let start = std::time::Instant::now();
    let diagnostic_id = uuid::Uuid::new_v4().to_string();

    let cat = category.unwrap_or(ScanCategory::All);
    let packages = jfx_scanner::all_packages(&jfx_scanner::diagnostics_dir());
    info!(
      scan_type = cat.as_str(),
      jfx_packages_loaded = packages.len(),
      "scan started"
    );

    let outcomes = match cat {
      ScanCategory::All => checks::run_all_outcomes(),
      _ => checks::run_category_outcomes(cat.as_str()),
    };

    let mut issues: Vec<Issue> = Vec::new();
    let mut checks_run: Vec<CheckStatusEntry> = Vec::new();
    for outcome in outcomes {
      let (status, error) = match &outcome.status {
        checks::CheckStatus::Ran => ("ran", None),
        checks::CheckStatus::Unsupported => ("unsupported", None),
        checks::CheckStatus::Error(e) => ("error", Some(e.clone())),
      };
      checks_run.push(CheckStatusEntry {
        name: outcome.name.to_string(),
        status: status.to_string(),
        issues_found: outcome.issues.len(),
        error,
      });
      issues.extend(outcome.issues);
    }

    let log_classified = checks_run
      .iter()
      .any(|c| c.name == "log_errors" && c.status == "ran");

    // Run JFX-Diagnostic packages and merge results
    let jfx_issues = jfx_scanner::run_packages(&packages);
    let jfx_count = jfx_issues.len();
    issues.extend(jfx_issues);

    // De-duplicate: if a JFX diagnostic and a native check found the same
    // category issue, keep both — they provide complementary evidence.
    // Sort by severity: critical first.
    issues.sort_by_key(|a| a.severity);

    if jfx_count > 0 {
      checks_run.push(CheckStatusEntry {
        name: "jfx_diagnostics".into(),
        status: "ran".into(),
        issues_found: jfx_count,
        error: None,
      });
    }

    let duration = start.elapsed().as_millis() as u64;
    let summary = log_classified.then(|| log_summary(issues.len())).flatten();
    info!(
      scan_type = cat.as_str(),
      jfx_packages_loaded = packages.len(),
      log_entries = summary.as_ref().map_or(0, |s| s.log_entries),
      claims = summary.as_ref().map_or(0, |s| s.claims.len()),
      healthy_noisy = summary.as_ref().map_or(0, |s| s.healthy_noisy.len()),
      issues_found = issues.len(),
      duration_ms = duration,
      "scan completed"
    );
    if let (Some(summary), Ok(mut last)) = (summary, LAST_SCAN.lock()) {
      *last = Some(summary);
    }

    ScanResult {
      diagnostic_id,
      issues_found: issues.len(),
      issues,
      checks_run,
      scan_duration_ms: duration,
    }
  }
}

#[cfg(test)]
mod status_tests {
  use super::*;

  #[test]
  fn scan_reports_per_check_status() {
    let result = ScanEngine::scan(Some(ScanCategory::All));
    assert!(!result.checks_run.is_empty());
    for entry in &result.checks_run {
      assert!(
        ["ran", "unsupported", "error"].contains(&entry.status.as_str()),
        "unexpected status {}",
        entry.status
      );
    }
  }

  #[test]
  fn non_native_platform_checks_report_unsupported() {
    let result = ScanEngine::scan(Some(ScanCategory::All));
    // On every platform at least one check must NOT silently claim success:
    // macOS: all 6 run; Windows/Linux: unported checks must say unsupported.
    #[cfg(not(target_os = "macos"))]
    assert!(
      result.checks_run.iter().any(|e| e.status == "unsupported"),
      "non-macOS scan must mark unported checks unsupported, got {:?}",
      result.checks_run
    );
    #[cfg(target_os = "macos")]
    assert!(result.checks_run.iter().all(|e| e.status == "ran"));
  }
}
