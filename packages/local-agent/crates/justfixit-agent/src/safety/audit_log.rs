//! Human-readable audit log for fix execution lifecycle.
//!
//! Every fix execution produces an immutable audit trail: timestamps, consent
//! records, snapshot events, execution outcomes, and health score deltas.
//! Stored as JSONL (one JSON object per line) in `~/.justfixit/audit/YYYY-MM-DD.jsonl`.
//! Exportable as plain-text reports readable by non-technical users.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use tracing::{debug, info};

#[derive(Debug, thiserror::Error)]
pub enum AuditLogError {
  #[error("I/O error: {0}")]
  Io(#[from] std::io::Error),

  #[error("JSON serialization error: {0}")]
  Json(#[from] serde_json::Error),

  #[error("invalid date format: {0}")]
  InvalidDate(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum AuditEventType {
  FixRequested,
  UserConsented,
  SnapshotCreated,
  FixExecutionStarted,
  FixExecutionCompleted,
  FixExecutionFailed,
  RollbackInitiated,
  RollbackCompleted,
  KillSwitchActivated,
  SafetyBlocked,
}

impl std::fmt::Display for AuditEventType {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::FixRequested => write!(f, "Fix Requested"),
      Self::UserConsented => write!(f, "User Consented"),
      Self::SnapshotCreated => write!(f, "System Snapshot Created"),
      Self::FixExecutionStarted => write!(f, "Fix Started"),
      Self::FixExecutionCompleted => write!(f, "Fix Completed"),
      Self::FixExecutionFailed => write!(f, "Fix Failed"),
      Self::RollbackInitiated => write!(f, "Rollback Initiated"),
      Self::RollbackCompleted => write!(f, "Rollback Completed"),
      Self::KillSwitchActivated => write!(f, "Kill Switch Activated"),
      Self::SafetyBlocked => write!(f, "Safety Blocked"),
    }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
  pub timestamp: String,
  pub event_type: AuditEventType,
  pub fix_package_id: Option<String>,
  pub fix_version: Option<String>,
  pub description: String,
  pub health_score_before: Option<f64>,
  pub health_score_after: Option<f64>,
  pub outcome: Option<String>,
  pub user_consented: bool,
  pub consent_timestamp: Option<String>,
}

impl AuditEntry {
  fn to_text_line(&self) -> String {
    let ts = &self.timestamp;
    let display_ts: String = ts.chars().take(19).collect::<String>().replace('T', " ");

    let mut line = format!("[{} UTC] {}", display_ts, self.event_type);

    match self.event_type {
      AuditEventType::FixRequested => {
        line.push_str(&format!(": \"{}\"", self.description));
        if let Some(ref v) = self.fix_version {
          line.push_str(&format!(" v{}", v));
        }
      }
      AuditEventType::UserConsented => {
        line.push_str(" (clicked \"Fix It\" button)");
      }
      AuditEventType::SnapshotCreated => {
        line.push_str(" (restore point saved)");
      }
      AuditEventType::FixExecutionStarted => {
        line.push_str(&format!(": Running \"{}\"", self.description));
      }
      AuditEventType::FixExecutionCompleted => {
        if let (Some(before), Some(after)) = (self.health_score_before, self.health_score_after) {
          line.push_str(&format!(
            ": Success (health: {} -> {})",
            before as u32, after as u32
          ));
        } else {
          line.push_str(": Success");
        }
      }
      AuditEventType::FixExecutionFailed => {
        if let Some(ref outcome) = self.outcome {
          line.push_str(&format!(": {}", outcome));
        }
      }
      AuditEventType::RollbackInitiated => {
        line.push_str(": Restoring system to previous state");
      }
      AuditEventType::RollbackCompleted => {
        line.push_str(": System restored successfully");
      }
      AuditEventType::KillSwitchActivated => {
        line.push_str(&format!(
          ": All fix execution halted ({})",
          self.description
        ));
      }
      AuditEventType::SafetyBlocked => {
        line.push_str(&format!(": {}", self.description));
      }
    }

    line
  }
}

pub struct AuditLog {
  log_dir: PathBuf,
}

const MAX_AUDIT_EXPORT_DAYS: i64 = 3660;
const MAX_AUDIT_FILE_BYTES: u64 = 32 * 1024 * 1024;

fn ensure_private_audit_dir(dir: &Path) -> std::io::Result<()> {
  #[cfg(unix)]
  {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder.create(dir)?;
    let meta = std::fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
      return Err(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "audit log directory is not a regular directory",
      ));
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
  }
  #[cfg(not(unix))]
  {
    std::fs::create_dir_all(dir)?;
  }
  Ok(())
}

fn open_private_audit_append(path: &Path) -> std::io::Result<std::fs::File> {
  if let Ok(meta) = std::fs::symlink_metadata(path) {
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
      return Err(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "refusing to append to symlink or non-regular audit log file",
      ));
    }
  }
  let mut opts = std::fs::OpenOptions::new();
  opts.create(true).append(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
  }
  let file = opts.open(path)?;
  let fd_meta = file.metadata()?;
  if !fd_meta.file_type().is_file() {
    return Err(std::io::Error::new(
      std::io::ErrorKind::InvalidInput,
      "audit log target is not a regular file",
    ));
  }
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
  }
  Ok(file)
}

fn read_private_audit_file(path: &Path) -> std::io::Result<Option<String>> {
  use std::io::Read;
  let meta = match std::fs::symlink_metadata(path) {
    Ok(m) => m,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
    Err(e) => return Err(e),
  };
  if meta.file_type().is_symlink() || !meta.file_type().is_file() {
    return Err(std::io::Error::new(
      std::io::ErrorKind::InvalidInput,
      "refusing to read symlink or non-regular audit log file",
    ));
  }
  let mut opts = std::fs::OpenOptions::new();
  opts.read(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.custom_flags(libc::O_NOFOLLOW);
  }
  let file = opts.open(path)?;
  let fd_meta = file.metadata()?;
  if !fd_meta.file_type().is_file() {
    return Err(std::io::Error::new(
      std::io::ErrorKind::InvalidInput,
      "audit log target is not a regular file",
    ));
  }
  if fd_meta.len() > MAX_AUDIT_FILE_BYTES {
    return Err(std::io::Error::new(
      std::io::ErrorKind::InvalidData,
      "audit log file exceeds maximum allowed size",
    ));
  }
  let mut buf = Vec::new();
  file.take(MAX_AUDIT_FILE_BYTES + 1).read_to_end(&mut buf)?;
  if buf.len() as u64 > MAX_AUDIT_FILE_BYTES {
    return Err(std::io::Error::new(
      std::io::ErrorKind::InvalidData,
      "audit log file exceeds maximum allowed size",
    ));
  }
  let text =
    String::from_utf8(buf).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
  Ok(Some(text))
}

fn validate_date_str(date: &str) -> Result<chrono::NaiveDate, AuditLogError> {
  if date.len() != 10 || !date.is_ascii() {
    return Err(AuditLogError::InvalidDate(date.to_string()));
  }
  let bytes = date.as_bytes();
  if bytes[4] != b'-' || bytes[7] != b'-' {
    return Err(AuditLogError::InvalidDate(date.to_string()));
  }
  if !bytes[..4].iter().all(u8::is_ascii_digit)
    || !bytes[5..7].iter().all(u8::is_ascii_digit)
    || !bytes[8..10].iter().all(u8::is_ascii_digit)
  {
    return Err(AuditLogError::InvalidDate(date.to_string()));
  }
  chrono::NaiveDate::parse_from_str(date, "%Y-%m-%d")
    .map_err(|_| AuditLogError::InvalidDate(date.to_string()))
}

impl AuditLog {
  pub fn new(base_dir: &Path) -> Result<Self, AuditLogError> {
    let log_dir = base_dir.join("audit");
    ensure_private_audit_dir(&log_dir)?;
    debug!(dir = %log_dir.display(), "audit log directory ready");
    Ok(Self { log_dir })
  }

  pub fn append(&self, entry: &AuditEntry) -> Result<(), AuditLogError> {
    let date = extract_date(&entry.timestamp)
      .ok_or_else(|| AuditLogError::InvalidDate(entry.timestamp.clone()))?;

    let file_path = self.log_dir.join(format!("{}.jsonl", date));
    let mut json_line = serde_json::to_string(entry)?;
    json_line.push('\n');

    use std::io::Write;
    let mut file = open_private_audit_append(&file_path)?;
    file.write_all(json_line.as_bytes())?;

    info!(
        event = %entry.event_type,
        file = %file_path.display(),
        "audit entry appended"
    );
    Ok(())
  }

  pub fn entries_for_date(&self, date: &str) -> Result<Vec<AuditEntry>, AuditLogError> {
    validate_date_str(date)?;
    let file_path = self.log_dir.join(format!("{}.jsonl", date));
    let Some(content) = read_private_audit_file(&file_path)? else {
      return Ok(vec![]);
    };

    let mut entries = Vec::new();
    for line in content.lines() {
      if line.trim().is_empty() {
        continue;
      }
      let entry: AuditEntry = serde_json::from_str(line)?;
      entries.push(entry);
    }
    Ok(entries)
  }

  pub fn export_text(&self, date: &str) -> Result<String, AuditLogError> {
    validate_date_str(date)?;
    let entries = self.entries_for_date(date)?;
    if entries.is_empty() {
      return Ok(format!("No audit entries for {}.", date));
    }

    let mut lines = Vec::with_capacity(entries.len() + 2);
    lines.push(format!("Audit Report for {}", date));
    lines.push("=".repeat(40));
    for entry in &entries {
      lines.push(entry.to_text_line());
    }
    Ok(lines.join("\n"))
  }

  pub fn export_all_text(&self, from: &str, to: &str) -> Result<String, AuditLogError> {
    let from_date = validate_date_str(from)?;
    let to_date = validate_date_str(to)?;
    if from_date > to_date {
      return Err(AuditLogError::InvalidDate(format!("{from}..{to}")));
    }
    let span_days = (to_date - from_date).num_days();
    if span_days > MAX_AUDIT_EXPORT_DAYS {
      return Err(AuditLogError::InvalidDate(format!(
        "date range exceeds {MAX_AUDIT_EXPORT_DAYS} days"
      )));
    }

    let mut sections = Vec::new();
    let mut current = from_date;

    while current <= to_date {
      let current_str = current.format("%Y-%m-%d").to_string();
      let entries = self.entries_for_date(&current_str)?;
      if !entries.is_empty() {
        let text = self.export_text(&current_str)?;
        sections.push(text);
      }

      let Some(next) = current.succ_opt() else {
        break;
      };
      current = next;
    }

    if sections.is_empty() {
      Ok(format!("No audit entries from {} to {}.", from, to))
    } else {
      Ok(sections.join("\n\n"))
    }
  }
}

fn extract_date(timestamp: &str) -> Option<String> {
  let prefix: String = timestamp.chars().take(10).collect();
  if validate_date_str(&prefix).is_ok() {
    Some(prefix)
  } else {
    None
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use tempfile::TempDir;

  fn make_entry(event_type: AuditEventType, desc: &str) -> AuditEntry {
    AuditEntry {
      timestamp: "2026-03-19T14:32:01Z".into(),
      event_type,
      fix_package_id: Some("pkg-001".into()),
      fix_version: Some("1.0.0".into()),
      description: desc.into(),
      health_score_before: Some(72.0),
      health_score_after: Some(95.0),
      outcome: None,
      user_consented: true,
      consent_timestamp: Some("2026-03-19T14:32:05Z".into()),
    }
  }

  #[test]
  fn append_and_read_roundtrip() {
    let dir = TempDir::new().unwrap();
    let log = AuditLog::new(dir.path()).unwrap();
    let entry = make_entry(AuditEventType::FixRequested, "Printer Spooler Reset");
    log.append(&entry).unwrap();

    let entries = log.entries_for_date("2026-03-19").unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].event_type, AuditEventType::FixRequested);
    assert_eq!(entries[0].description, "Printer Spooler Reset");
    assert_eq!(entries[0].fix_package_id, Some("pkg-001".into()));
  }

  #[test]
  fn multiple_entries_same_date() {
    let dir = TempDir::new().unwrap();
    let log = AuditLog::new(dir.path()).unwrap();

    log
      .append(&make_entry(
        AuditEventType::FixRequested,
        "Printer Spooler Reset",
      ))
      .unwrap();
    log
      .append(&make_entry(AuditEventType::UserConsented, "consent"))
      .unwrap();
    log
      .append(&make_entry(AuditEventType::SnapshotCreated, "snapshot"))
      .unwrap();

    let entries = log.entries_for_date("2026-03-19").unwrap();
    assert_eq!(entries.len(), 3);
  }

  #[test]
  fn empty_date_returns_empty() {
    let dir = TempDir::new().unwrap();
    let log = AuditLog::new(dir.path()).unwrap();
    let entries = log.entries_for_date("2025-01-01").unwrap();
    assert!(entries.is_empty());
  }

  #[test]
  fn export_text_formatting() {
    let dir = TempDir::new().unwrap();
    let log = AuditLog::new(dir.path()).unwrap();

    log
      .append(&make_entry(
        AuditEventType::FixRequested,
        "Printer Spooler Reset",
      ))
      .unwrap();
    log
      .append(&make_entry(AuditEventType::UserConsented, "consent"))
      .unwrap();
    log
      .append(&make_entry(AuditEventType::FixExecutionCompleted, "done"))
      .unwrap();

    let text = log.export_text("2026-03-19").unwrap();
    assert!(text.contains("Audit Report for 2026-03-19"));
    assert!(text.contains("Fix Requested"));
    assert!(text.contains("Printer Spooler Reset"));
    assert!(text.contains("User Consented"));
    assert!(text.contains("health: 72 -> 95"));
  }

  #[test]
  fn export_text_empty_date() {
    let dir = TempDir::new().unwrap();
    let log = AuditLog::new(dir.path()).unwrap();
    let text = log.export_text("2025-01-01").unwrap();
    assert!(text.contains("No audit entries"));
  }

  #[test]
  fn export_all_text_date_range() {
    let dir = TempDir::new().unwrap();
    let log = AuditLog::new(dir.path()).unwrap();

    let mut entry1 = make_entry(AuditEventType::FixRequested, "Fix A");
    entry1.timestamp = "2026-03-18T10:00:00Z".into();
    log.append(&entry1).unwrap();

    let mut entry2 = make_entry(AuditEventType::FixRequested, "Fix B");
    entry2.timestamp = "2026-03-20T10:00:00Z".into();
    log.append(&entry2).unwrap();

    let text = log.export_all_text("2026-03-18", "2026-03-20").unwrap();
    assert!(text.contains("Fix A"));
    assert!(text.contains("Fix B"));
    assert!(text.contains("2026-03-18"));
    assert!(text.contains("2026-03-20"));
  }

  #[test]
  fn export_all_text_empty_range() {
    let dir = TempDir::new().unwrap();
    let log = AuditLog::new(dir.path()).unwrap();
    let text = log.export_all_text("2025-06-01", "2025-06-03").unwrap();
    assert!(text.contains("No audit entries"));
  }

  #[test]
  fn text_line_fix_failed_shows_outcome() {
    let mut entry = make_entry(AuditEventType::FixExecutionFailed, "broken");
    entry.outcome = Some("service crashed".into());
    let line = entry.to_text_line();
    assert!(line.contains("Fix Failed"));
    assert!(line.contains("service crashed"));
  }

  #[test]
  fn text_line_kill_switch() {
    let entry = make_entry(AuditEventType::KillSwitchActivated, "failure rate too high");
    let line = entry.to_text_line();
    assert!(line.contains("Kill Switch Activated"));
    assert!(line.contains("failure rate too high"));
  }

  #[test]
  fn extract_date_from_iso8601() {
    assert_eq!(
      extract_date("2026-03-19T14:32:01Z"),
      Some("2026-03-19".into())
    );
    assert_eq!(extract_date("bad"), None);
    assert_eq!(extract_date("../..-../x"), None);
  }

  #[test]
  fn rejects_path_traversal_and_non_ascii_dates() {
    let dir = TempDir::new().unwrap();
    let log = AuditLog::new(dir.path()).unwrap();
    assert!(matches!(
      log.entries_for_date("../../etc/passwd"),
      Err(AuditLogError::InvalidDate(_))
    ));
    assert!(matches!(
      log.export_text("2026-03-19/../../evil"),
      Err(AuditLogError::InvalidDate(_))
    ));
    assert!(matches!(
      log.export_all_text("2026-03-20", "2026-03-18"),
      Err(AuditLogError::InvalidDate(_))
    ));
    let mut entry = make_entry(AuditEventType::FixRequested, "emoji");
    entry.timestamp = "🔥🔥🔥2026-03-19T14:32:01Z".into();
    // Must not panic on non-ASCII char boundary when formatting
    let _ = entry.to_text_line();
    // Must reject invalid timestamp on append
    assert!(matches!(
      log.append(&entry),
      Err(AuditLogError::InvalidDate(_))
    ));
  }
}
