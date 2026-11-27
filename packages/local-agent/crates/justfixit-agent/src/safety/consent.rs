//! Per-fix consent dialog data and risk classification.
//!
//! Before every fix execution, the agent builds a consent record that
//! describes what the fix does, what it affects, and what risks are involved.
//! The user must click "Fix It" before execution proceeds. The consent
//! timestamp is recorded in the immutable audit trail.

use crate::safety::audit_log::{AuditEntry, AuditEventType, AuditLog, AuditLogError};
use crate::safety::backup_detection::BackupStatus;
use crate::safety::encryption_detection::EncryptionStatus;
use crate::safety::running_apps::RunningApp;
use crate::{JfxPackage, StepAction};
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum RiskLevel {
  Low,
  Medium,
  High,
  Critical,
}

impl std::fmt::Display for RiskLevel {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Low => write!(f, "Low"),
      Self::Medium => write!(f, "Medium"),
      Self::High => write!(f, "High"),
      Self::Critical => write!(f, "Critical"),
    }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ConsentMethod {
  ButtonClick,
  McpElicitation,
  AutoApproved,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsentRecord {
  pub fix_package_id: String,
  pub fix_version: String,
  pub risk_level: RiskLevel,
  pub risk_disclosure: String,
  pub affected_areas: Vec<String>,
  pub requires_restart: bool,
  pub estimated_duration: Duration,
  pub consented: bool,
  pub consent_timestamp: Option<String>,
  pub consent_method: ConsentMethod,
  pub backup_offered: bool,
}

pub fn classify_risk(fix: &JfxPackage) -> RiskLevel {
  let mut max_risk = RiskLevel::Low;

  for step in &fix.steps {
    let step_risk = match &step.action {
      StepAction::RestartService { .. } => RiskLevel::Low,
      StepAction::DeletePath { path } => {
        if is_temp_path(path) {
          RiskLevel::Low
        } else if is_system_path(path) {
          RiskLevel::High
        } else {
          RiskLevel::Medium
        }
      }
      StepAction::Command { cmd, args } => classify_command_risk(cmd, args),
      StepAction::WriteFile { path, .. } => {
        if is_system_path(path) {
          RiskLevel::High
        } else if is_boot_path(path) {
          RiskLevel::Critical
        } else {
          RiskLevel::Medium
        }
      }
      StepAction::RegistrySet { key, .. } => {
        if is_system_registry_key(key) {
          RiskLevel::High
        } else {
          RiskLevel::Medium
        }
      }
    };

    if step_risk > max_risk {
      max_risk = step_risk;
    }
  }

  max_risk
}

pub fn build_risk_disclosure(
  fix: &JfxPackage,
  encryption: &EncryptionStatus,
  running_apps: &[RunningApp],
  backup_status: &BackupStatus,
) -> String {
  let risk = classify_risk(fix);
  let mut parts = Vec::new();

  parts.push(format!(
    "Fix: \"{}\" v{}\nRisk Level: {}",
    fix.name, fix.version, risk
  ));

  parts.push(format!("Description: {}", fix.description));

  parts.push(format!(
    "This fix will perform {} step(s) on your system.",
    fix.steps.len()
  ));

  if encryption.boot_volume_encrypted {
    let enc_type = encryption
      .encryption_type
      .as_deref()
      .unwrap_or("disk encryption");
    parts.push(format!(
      "WARNING: Your boot volume is protected by {}. \
             Please ensure you have your recovery key available.",
      enc_type
    ));
  }

  let at_risk_apps: Vec<&str> = running_apps
    .iter()
    .filter(|a| a.has_unsaved_work)
    .map(|a| a.name.as_str())
    .collect();

  if !at_risk_apps.is_empty() {
    parts.push(format!(
      "The following apps may have unsaved work: {}. \
             Please save your work before continuing.",
      at_risk_apps.join(", ")
    ));
  }

  if !backup_status.has_any_backup && risk >= RiskLevel::High {
    parts.push(
      "WARNING: No backup detected. We strongly recommend backing up your \
             system before applying this fix. justfixit.AI can help \u{2014} see \
             Settings > Backup."
        .into(),
    );
  }

  parts.join("\n\n")
}

pub fn build_consent_request(
  fix: &JfxPackage,
  encryption: &EncryptionStatus,
  running_apps: &[RunningApp],
  backup_status: &BackupStatus,
) -> ConsentRecord {
  let risk_level = classify_risk(fix);
  let risk_disclosure = build_risk_disclosure(fix, encryption, running_apps, backup_status);
  let affected_areas = extract_affected_areas(fix);
  let requires_restart = fix.steps.iter().any(|s| {
        matches!(&s.action, StepAction::RestartService { .. })
            || matches!(&s.action, StepAction::Command { cmd, .. } if cmd.contains("reboot") || cmd.contains("shutdown"))
    });
  let estimated_duration =
    Duration::from_secs(fix.steps.iter().map(|s| s.timeout_seconds).sum::<u64>());

  // All tiers require explicit user consent per CLAUDE.md rule #4
  let consent_method = ConsentMethod::ButtonClick;

  let backup_offered = risk_level == RiskLevel::Critical && !backup_status.has_any_backup;

  ConsentRecord {
    fix_package_id: fix.id.to_string(),
    fix_version: fix.version.clone(),
    risk_level,
    risk_disclosure,
    affected_areas,
    requires_restart,
    estimated_duration,
    consented: false,
    consent_timestamp: None,
    consent_method,
    backup_offered,
  }
}

pub fn record_consent(record: &ConsentRecord, audit: &AuditLog) -> Result<(), AuditLogError> {
  let now = chrono::Utc::now().to_rfc3339();
  let entry = AuditEntry {
    timestamp: now.clone(),
    event_type: AuditEventType::UserConsented,
    fix_package_id: Some(record.fix_package_id.clone()),
    fix_version: Some(record.fix_version.clone()),
    description: format!(
      "User consented to fix via {:?} (risk: {})",
      record.consent_method, record.risk_level
    ),
    health_score_before: None,
    health_score_after: None,
    outcome: None,
    user_consented: true,
    consent_timestamp: Some(now),
  };
  audit.append(&entry)
}

fn extract_affected_areas(fix: &JfxPackage) -> Vec<String> {
  let mut areas = Vec::new();
  for step in &fix.steps {
    match &step.action {
      StepAction::RestartService { name } => {
        areas.push(format!("service:{}", name));
      }
      StepAction::WriteFile { path, .. } | StepAction::DeletePath { path } => {
        areas.push(format!("path:{}", path));
      }
      StepAction::Command { cmd, .. } => {
        areas.push(format!("command:{}", cmd));
      }
      StepAction::RegistrySet { key, .. } => {
        areas.push(format!("registry:{}", key));
      }
    }
  }
  areas.dedup();
  areas
}

fn is_temp_path(path: &str) -> bool {
  let lower = path.to_lowercase();
  lower.starts_with("/tmp")
    || lower.starts_with("/var/tmp")
    || lower.contains("/temp/")
    || lower.contains("\\temp\\")
    || lower.contains("/cache")
    || lower.contains("\\cache")
}

fn is_system_path(path: &str) -> bool {
  let lower = path.to_lowercase();
  lower.starts_with("/system")
    || lower.starts_with("/library")
    || lower.starts_with("/etc")
    || lower.starts_with("c:\\windows")
    || lower.starts_with("c:\\program files")
}

fn is_boot_path(path: &str) -> bool {
  let lower = path.to_lowercase();
  lower.starts_with("/boot")
    || lower.contains("boot/efi")
    || lower.starts_with("c:\\boot")
    || lower.contains("efi/boot")
}

fn is_system_registry_key(key: &str) -> bool {
  let lower = key.to_lowercase();
  lower.contains("hklm\\system")
    || lower.contains("hklm\\software\\microsoft\\windows\\currentversion\\run")
    || lower.contains("hklm\\software\\policies")
}

fn classify_command_risk(cmd: &str, _args: &[String]) -> RiskLevel {
  let lower = cmd.to_lowercase();
  if lower.contains("reboot")
    || lower.contains("shutdown")
    || lower.contains("bcdboot")
    || lower.contains("diskpart")
    || lower.contains("fdisk")
  {
    RiskLevel::Critical
  } else if lower.contains("networksetup") || lower.contains("netsh") || lower.contains("ifconfig")
  {
    RiskLevel::High
  } else if lower.contains("install")
    || lower.contains("apt")
    || lower.contains("brew")
    || lower.contains("choco")
  {
    RiskLevel::Medium
  } else {
    RiskLevel::Low
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::safety::backup_detection::BackupStatus;
  use crate::safety::running_apps::AppCategory;
  use crate::{FailurePolicy, FixStep, FixTier};
  use tempfile::TempDir;

  fn sample_fix(steps: Vec<FixStep>) -> JfxPackage {
    JfxPackage {
      id: uuid::Uuid::new_v4(),
      name: "Test Fix".into(),
      version: "1.0.0".into(),
      description: "A test fix".into(),
      author: "test".into(),
      tier: FixTier::Community,
      signature: "deadbeef".repeat(8),
      prerequisites: vec![],
      steps,
      on_fail: FailurePolicy::Rollback,
      // SECURITY: Test-only hash. Real packages must have verified SHA-256.
      sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
    }
  }

  fn step_with_action(action: StepAction) -> FixStep {
    FixStep {
      order: 1,
      description: "test step".into(),
      action,
      timeout_seconds: 10,
      on_fail: FailurePolicy::Abort,
    }
  }

  #[test]
  fn classify_risk_restart_service_is_low() {
    let fix = sample_fix(vec![step_with_action(StepAction::RestartService {
      name: "spooler".into(),
    })]);
    assert_eq!(classify_risk(&fix), RiskLevel::Low);
  }

  #[test]
  fn classify_risk_delete_temp_is_low() {
    let fix = sample_fix(vec![step_with_action(StepAction::DeletePath {
      path: "/tmp/cache/old".into(),
    })]);
    assert_eq!(classify_risk(&fix), RiskLevel::Low);
  }

  #[test]
  fn classify_risk_install_command_is_medium() {
    let fix = sample_fix(vec![step_with_action(StepAction::Command {
      cmd: "brew".into(),
      args: vec!["install".into(), "wget".into()],
    })]);
    assert_eq!(classify_risk(&fix), RiskLevel::Medium);
  }

  #[test]
  fn classify_risk_system_file_write_is_high() {
    let fix = sample_fix(vec![step_with_action(StepAction::WriteFile {
      path: "/etc/hosts".into(),
      content: "127.0.0.1 localhost".into(),
    })]);
    assert_eq!(classify_risk(&fix), RiskLevel::High);
  }

  #[test]
  fn classify_risk_reboot_command_is_critical() {
    let fix = sample_fix(vec![step_with_action(StepAction::Command {
      cmd: "reboot".into(),
      args: vec![],
    })]);
    assert_eq!(classify_risk(&fix), RiskLevel::Critical);
  }

  #[test]
  fn classify_risk_system_registry_is_high() {
    let fix = sample_fix(vec![step_with_action(StepAction::RegistrySet {
      key: "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Spooler".into(),
      value_name: "Start".into(),
      value: "2".into(),
    })]);
    assert_eq!(classify_risk(&fix), RiskLevel::High);
  }

  #[test]
  fn classify_risk_takes_highest_from_steps() {
    let fix = sample_fix(vec![
      step_with_action(StepAction::RestartService {
        name: "spooler".into(),
      }),
      step_with_action(StepAction::Command {
        cmd: "reboot".into(),
        args: vec![],
      }),
    ]);
    assert_eq!(classify_risk(&fix), RiskLevel::Critical);
  }

  #[test]
  fn build_risk_disclosure_includes_encryption_warning() {
    let fix = sample_fix(vec![step_with_action(StepAction::RestartService {
      name: "test".into(),
    })]);
    let encryption = EncryptionStatus {
      is_encrypted: true,
      encryption_type: Some("FileVault".into()),
      boot_volume_encrypted: true,
      details: "enabled".into(),
    };
    let text = build_risk_disclosure(&fix, &encryption, &[], &BackupStatus::default());
    assert!(text.contains("FileVault"));
    assert!(text.contains("recovery key"));
  }

  #[test]
  fn build_risk_disclosure_mentions_running_apps() {
    let fix = sample_fix(vec![step_with_action(StepAction::RestartService {
      name: "test".into(),
    })]);
    let apps = vec![RunningApp {
      name: "Microsoft Word".into(),
      pid: 123,
      has_unsaved_work: true,
      category: AppCategory::Document,
    }];
    let text = build_risk_disclosure(
      &fix,
      &EncryptionStatus::default(),
      &apps,
      &BackupStatus::default(),
    );
    assert!(text.contains("Microsoft Word"));
    assert!(text.contains("unsaved work"));
  }

  #[test]
  fn build_consent_request_button_click_for_safe_tier() {
    // All tiers require explicit user consent per CLAUDE.md rule #4
    let mut fix = sample_fix(vec![step_with_action(StepAction::RestartService {
      name: "test".into(),
    })]);
    fix.tier = FixTier::Safe;
    let record = build_consent_request(
      &fix,
      &EncryptionStatus::default(),
      &[],
      &BackupStatus::default(),
    );
    assert_eq!(record.consent_method, ConsentMethod::ButtonClick);
  }

  #[test]
  fn build_consent_request_button_click_for_community() {
    let fix = sample_fix(vec![step_with_action(StepAction::RestartService {
      name: "test".into(),
    })]);
    let record = build_consent_request(
      &fix,
      &EncryptionStatus::default(),
      &[],
      &BackupStatus::default(),
    );
    assert_eq!(record.consent_method, ConsentMethod::ButtonClick);
  }

  #[test]
  fn record_consent_writes_to_audit_log() {
    let dir = TempDir::new().unwrap();
    let audit = AuditLog::new(dir.path()).unwrap();
    let record = ConsentRecord {
      fix_package_id: "pkg-001".into(),
      fix_version: "1.0.0".into(),
      risk_level: RiskLevel::Low,
      risk_disclosure: "test".into(),
      affected_areas: vec!["service:spooler".into()],
      requires_restart: false,
      estimated_duration: Duration::from_secs(10),
      consented: true,
      consent_timestamp: Some("2026-03-19T14:32:05Z".into()),
      consent_method: ConsentMethod::ButtonClick,
      backup_offered: false,
    };

    record_consent(&record, &audit).unwrap();

    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    let entries = audit.entries_for_date(&today).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].event_type, AuditEventType::UserConsented);
    assert!(entries[0].user_consented);
  }

  #[test]
  fn backup_warning_in_disclosure_when_no_backup_and_high_risk() {
    let fix = sample_fix(vec![step_with_action(StepAction::WriteFile {
      path: "/etc/hosts".into(),
      content: "127.0.0.1 localhost".into(),
    })]);
    assert_eq!(classify_risk(&fix), RiskLevel::High);
    let no_backup = BackupStatus::default(); // has_any_backup = false
    let text = build_risk_disclosure(&fix, &EncryptionStatus::default(), &[], &no_backup);
    assert!(
      text.contains("No backup detected"),
      "expected backup warning in disclosure, got: {text}"
    );
  }

  #[test]
  fn no_backup_warning_when_backup_exists() {
    let fix = sample_fix(vec![step_with_action(StepAction::WriteFile {
      path: "/etc/hosts".into(),
      content: "127.0.0.1 localhost".into(),
    })]);
    let with_backup = BackupStatus {
      has_any_backup: true,
      ..Default::default()
    };
    let text = build_risk_disclosure(&fix, &EncryptionStatus::default(), &[], &with_backup);
    assert!(
      !text.contains("No backup detected"),
      "should NOT show backup warning when backup exists"
    );
  }

  #[test]
  fn backup_offered_true_when_critical_and_no_backup() {
    let fix = sample_fix(vec![step_with_action(StepAction::Command {
      cmd: "reboot".into(),
      args: vec![],
    })]);
    assert_eq!(classify_risk(&fix), RiskLevel::Critical);
    let no_backup = BackupStatus::default();
    let record = build_consent_request(&fix, &EncryptionStatus::default(), &[], &no_backup);
    assert!(
      record.backup_offered,
      "backup_offered should be true for Critical risk with no backup"
    );
  }

  #[test]
  fn backup_offered_false_when_backup_exists() {
    let fix = sample_fix(vec![step_with_action(StepAction::Command {
      cmd: "reboot".into(),
      args: vec![],
    })]);
    let with_backup = BackupStatus {
      has_any_backup: true,
      ..Default::default()
    };
    let record = build_consent_request(&fix, &EncryptionStatus::default(), &[], &with_backup);
    assert!(
      !record.backup_offered,
      "backup_offered should be false when backup exists"
    );
  }
}
