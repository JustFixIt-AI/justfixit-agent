//! Scan engine — runs native checks and returns issues found.
//!
//! The core "Scan for Issues" flow:
//! 1. Run all native check modules (crash reports, log errors, etc.)
//! 2. Each check looks for REAL breakage (not opinions)
//! 3. Return issues sorted by severity with fix package references

use super::checks;
use super::jfx_scanner;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tracing::{info, warn};

/// Check name recorded for issues raised by JFX-Diagnostic packages, which
/// run on every scan regardless of category.
pub const JFX_DIAGNOSTICS_CHECK: &str = "jfx_diagnostics";

/// Check name recorded for issues raised by the cross-platform persistence,
/// scheduled task, hosts-file, and macOS LaunchAgent/CodeSign auditor.
pub const PERSISTENCE_AUDIT_CHECK: &str = checks::persistence_audit::CHECK_NAME;

const ISSUE_ORIGINS_FILENAME: &str = "issue-origins.json";
const MAX_ISSUE_ORIGINS: usize = 4096;
const MAX_ISSUE_ORIGINS_FILE_BYTES: u64 = 1024 * 1024;

struct IssueOriginStore {
  hydrated: bool,
  map: BTreeMap<String, String>,
}

impl IssueOriginStore {
  const fn new() -> Self {
    Self {
      hydrated: false,
      map: BTreeMap::new(),
    }
  }
}

static ISSUE_ORIGINS: Mutex<IssueOriginStore> = Mutex::new(IssueOriginStore::new());

fn default_issue_origins_path() -> Option<PathBuf> {
  if cfg!(test) {
    return None;
  }
  dirs::home_dir().map(|h| h.join(".justfixit").join(ISSUE_ORIGINS_FILENAME))
}

#[cfg(windows)]
fn is_windows_reparse_point(meta: &std::fs::Metadata) -> bool {
  use std::os::windows::fs::MetadataExt;
  const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
  meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

/// Read persisted `issue-origins.json` fail-closed (`O_NOFOLLOW`, owner and
/// `0o600` permission check on Unix, reparse-point check on Windows, bounded size).
///
/// Returns `Ok(empty)` if the file or its parent directory does not yet exist.
/// Returns `Err` on symlink/permission/ownership/size/JSON validation failures so
/// callers fall back fail-closed to `Verification::Pending`.
pub fn load_issue_origins_from(path: &Path) -> Result<BTreeMap<String, String>, String> {
  let Some(parent) = path.parent() else {
    return Err("issue origins path has no parent directory".into());
  };
  match std::fs::symlink_metadata(parent) {
    Ok(meta) => {
      if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("refusing symlink or non-directory parent for issue origins".into());
      }
      #[cfg(windows)]
      {
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        use windows::Win32::Foundation::HANDLE;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        // FILE_READ_ATTRIBUTES (0x0080) | READ_CONTROL (0x20000)
        const READ_ATTRS_AND_CONTROL: u32 = 0x0002_0080;
        if is_windows_reparse_point(&meta) {
          return Err("refusing NTFS reparse point parent for issue origins".into());
        }
        let dir_handle = std::fs::OpenOptions::new()
          .access_mode(READ_ATTRS_AND_CONTROL)
          .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
          .open(parent)
          .map_err(|e| format!("failed opening issue origins parent: {e}"))?;
        let dir_meta = dir_handle
          .metadata()
          .map_err(|e| format!("failed inspecting issue origins parent handle: {e}"))?;
        if is_windows_reparse_point(&dir_meta) {
          return Err("refusing NTFS reparse point parent handle for issue origins".into());
        }
        crate::comms::ipc_server::verify_windows_handle_owner_and_dacl(HANDLE(
          dir_handle.as_raw_handle(),
        ))
        .map_err(|e| format!("unsafe issue origins parent ownership/ACL: {e}"))?;
      }
      #[cfg(unix)]
      {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != crate::comms::ipc_server::current_euid() {
          return Err("refusing issue origins directory owned by another user".into());
        }
        if (meta.mode() & 0o022) != 0 {
          return Err("refusing group/world-writable issue origins directory".into());
        }
      }
    }
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
    Err(e) => return Err(format!("failed inspecting issue origins parent: {e}")),
  }

  match std::fs::symlink_metadata(path) {
    Ok(meta) => {
      if meta.file_type().is_symlink() {
        return Err("refusing symlink for issue origins file".into());
      }
      #[cfg(windows)]
      if is_windows_reparse_point(&meta) {
        return Err("refusing NTFS reparse point for issue origins file".into());
      }
    }
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
    Err(e) => return Err(format!("failed inspecting issue origins file: {e}")),
  }

  let mut opts = std::fs::OpenOptions::new();
  opts.read(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
  }
  #[cfg(windows)]
  {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
  }

  let file = match opts.open(path) {
    Ok(f) => f,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
    Err(e) => return Err(format!("failed opening issue origins file: {e}")),
  };

  let meta = file
    .metadata()
    .map_err(|e| format!("failed reading issue origins metadata: {e}"))?;
  if !meta.file_type().is_file() {
    return Err("refusing non-regular issue origins file".into());
  }
  #[cfg(windows)]
  {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    if is_windows_reparse_point(&meta) {
      return Err("refusing NTFS reparse point handle for issue origins file".into());
    }
    crate::comms::ipc_server::verify_windows_handle_owner_and_dacl(HANDLE(file.as_raw_handle()))
      .map_err(|e| format!("unsafe issue origins file ownership/ACL: {e}"))?;
  }
  #[cfg(unix)]
  {
    use std::os::unix::fs::MetadataExt;
    if meta.uid() != crate::comms::ipc_server::current_euid() {
      return Err("refusing issue origins file owned by another user".into());
    }
    if (meta.mode() & 0o077) != 0 {
      return Err("refusing issue origins file with group/other permissions".into());
    }
  }
  if meta.len() > MAX_ISSUE_ORIGINS_FILE_BYTES {
    return Err(format!(
      "issue origins file exceeds {MAX_ISSUE_ORIGINS_FILE_BYTES} bytes"
    ));
  }

  let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
  file
    .take(MAX_ISSUE_ORIGINS_FILE_BYTES + 1)
    .read_to_end(&mut buf)
    .map_err(|e| format!("failed reading issue origins file: {e}"))?;
  if buf.len() as u64 > MAX_ISSUE_ORIGINS_FILE_BYTES {
    return Err(format!(
      "issue origins file grew past {MAX_ISSUE_ORIGINS_FILE_BYTES} bytes"
    ));
  }

  let parsed: BTreeMap<String, String> =
    serde_json::from_slice(&buf).map_err(|e| format!("invalid issue origins JSON: {e}"))?;
  if parsed.len() > MAX_ISSUE_ORIGINS {
    return Err(format!(
      "issue origins entry count {} exceeds limit {MAX_ISSUE_ORIGINS}",
      parsed.len()
    ));
  }
  if parsed
    .iter()
    .any(|(k, v)| k.trim().is_empty() || v.trim().is_empty())
  {
    return Err("issue origins file contains empty key or check name".into());
  }
  Ok(parsed)
}

/// Atomically persist `origins` (bounded to `MAX_ISSUE_ORIGINS`) with `0o600`
/// permissions and symlink/owner hardening.
pub fn persist_issue_origins_to(
  path: &Path,
  origins: &BTreeMap<String, String>,
) -> Result<(), String> {
  use std::io::Write as _;

  let parent = path
    .parent()
    .ok_or_else(|| "issue origins path has no parent directory".to_string())?;
  crate::comms::ipc_server::ensure_private_dir(parent)
    .map_err(|e| format!("failed hardening issue origins directory: {e}"))?;

  match std::fs::symlink_metadata(path) {
    Ok(meta) => {
      if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("refusing to overwrite symlink or non-regular issue origins path".into());
      }
      #[cfg(windows)]
      if is_windows_reparse_point(&meta) {
        return Err("refusing to overwrite NTFS reparse point issue origins path".into());
      }
    }
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
    Err(e) => return Err(format!("failed checking issue origins target path: {e}")),
  }

  let bounded: BTreeMap<&str, &str> = origins
    .iter()
    .take(MAX_ISSUE_ORIGINS)
    .map(|(k, v)| (k.as_str(), v.as_str()))
    .collect();
  let encoded =
    serde_json::to_vec(&bounded).map_err(|e| format!("failed serializing issue origins: {e}"))?;

  let tmp_name = format!(
    ".issue-origins-{}-{}.tmp",
    std::process::id(),
    uuid::Uuid::new_v4().simple()
  );
  let tmp_path = parent.join(tmp_name);
  let mut opts = std::fs::OpenOptions::new();
  opts.write(true).create_new(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
  }
  let mut file = opts
    .open(&tmp_path)
    .map_err(|e| format!("failed creating temp issue origins file: {e}"))?;
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    if let Err(e) = file.set_permissions(std::fs::Permissions::from_mode(0o600)) {
      drop(file);
      let _ = std::fs::remove_file(&tmp_path);
      return Err(format!(
        "failed enforcing 0600 on issue origins temp file: {e}"
      ));
    }
  }
  if let Err(e) = file.write_all(&encoded).and_then(|()| file.sync_all()) {
    drop(file);
    let _ = std::fs::remove_file(&tmp_path);
    return Err(format!("failed writing temp issue origins file: {e}"));
  }
  drop(file);
  #[cfg(windows)]
  if let Err(e) = crate::comms::ipc_server::apply_windows_owner_only_dacl(&tmp_path, false, false) {
    let _ = std::fs::remove_file(&tmp_path);
    return Err(format!(
      "failed hardening Windows ACL on issue origins temp file: {e}"
    ));
  }
  if let Err(e) = std::fs::rename(&tmp_path, path) {
    let _ = std::fs::remove_file(&tmp_path);
    return Err(format!("failed renaming temp issue origins file: {e}"));
  }
  Ok(())
}

fn hydrate_store_from_path(store: &mut IssueOriginStore, path: &Path) {
  if store.hydrated {
    return;
  }
  store.hydrated = true;
  match load_issue_origins_from(path) {
    Ok(disk_map) => {
      for (k, v) in disk_map {
        if store.map.len() >= MAX_ISSUE_ORIGINS && !store.map.contains_key(&k) {
          break;
        }
        store.map.entry(k).or_insert(v);
      }
    }
    Err(e) => {
      warn!(
        path = %path.display(),
        error = %e,
        "failed loading persisted issue origins; falling back fail-closed"
      );
    }
  }
}

/// Remember which check raised `issue_id` so post-fix verification can tell
/// whether a re-scan actually re-ran that check.
pub fn record_issue_origin(issue_id: &str, check: &str) {
  if let Ok(mut store) = ISSUE_ORIGINS.lock() {
    if let Some(path) = default_issue_origins_path() {
      hydrate_store_from_path(&mut store, &path);
    }
    if store.map.len() >= MAX_ISSUE_ORIGINS && !store.map.contains_key(issue_id) {
      store.map.clear();
    }
    store.map.insert(issue_id.to_string(), check.to_string());
  }
}

/// The check that raised `issue_id` in a scan run by this or a prior process, if any.
pub fn issue_origin(issue_id: &str) -> Option<String> {
  ISSUE_ORIGINS.lock().ok().and_then(|mut store| {
    if let Some(path) = default_issue_origins_path() {
      hydrate_store_from_path(&mut store, &path);
    }
    store.map.get(issue_id).cloned()
  })
}

/// Look up `issue_id`'s originating check strictly from `path` (failing closed
/// to `None` on any read/permission/parse error).
pub fn issue_origin_from_path(path: &Path, issue_id: &str) -> Option<String> {
  match load_issue_origins_from(path) {
    Ok(map) => map.get(issue_id).cloned(),
    Err(e) => {
      warn!(
        path = %path.display(),
        issue_id,
        error = %e,
        "failed loading persisted issue origins; falling back fail-closed"
      );
      None
    }
  }
}

fn persist_current_issue_origins() {
  let Some(path) = default_issue_origins_path() else {
    return;
  };
  let snapshot = match ISSUE_ORIGINS.lock() {
    Ok(mut store) => {
      hydrate_store_from_path(&mut store, &path);
      store.map.clone()
    }
    Err(_) => return,
  };
  if let Err(e) = persist_issue_origins_to(&path, &snapshot) {
    warn!(
      path = %path.display(),
      error = %e,
      "best-effort persistence of issue origins failed"
    );
  }
}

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
  Hardware,
  Malware,
  Cleaner,
}

impl ScanCategory {
  pub fn from_str(s: &str) -> Self {
    match s.to_lowercase().as_str() {
      "crashes" | "stability" => Self::Crashes,
      "errors" | "logs" => Self::Errors,
      "browser" | "popups" | "notifications" => Self::Browser,
      "startup" | "unwanted" | "autoruns" => Self::Startup,
      "performance" | "slow" => Self::Performance,
      "network" | "wifi" | "internet" | "dns" => Self::Network,
      "hardware" | "peripherals" | "bluetooth" | "audio" | "sound" | "display" | "graphics"
      | "gpu" => Self::Hardware,
      "malware" | "security" | "virus" | "persistence" => Self::Malware,
      "cleaner" | "pup" | "bloatware" | "junk" | "storage" => Self::Cleaner,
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
      Self::Hardware => "hardware",
      Self::Malware => "malware",
      Self::Cleaner => "cleaner",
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
  /// Local-only diagnostic details for local UI display only (NEVER sent to cloud routing).
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub local_details: Vec<String>,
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
      for issue in &outcome.issues {
        record_issue_origin(&issue.id, outcome.name);
      }
      issues.extend(outcome.issues);
    }

    let log_classified = checks_run
      .iter()
      .any(|c| c.name == "log_errors" && c.status == "ran");

    // Run JFX-Diagnostic packages and merge results
    let jfx_issues = jfx_scanner::run_packages(&packages);
    let jfx_count = jfx_issues.len();
    for issue in &jfx_issues {
      record_issue_origin(&issue.id, JFX_DIAGNOSTICS_CHECK);
    }
    issues.extend(jfx_issues);

    // De-duplicate: if a JFX diagnostic and a native check found the same
    // category issue, keep both — they provide complementary evidence.
    // Sort by severity: critical first.
    issues.sort_by_key(|a| a.severity);

    if !packages.is_empty() {
      checks_run.push(CheckStatusEntry {
        name: JFX_DIAGNOSTICS_CHECK.into(),
        status: "ran".into(),
        issues_found: jfx_count,
        error: None,
      });
    }
    persist_current_issue_origins();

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
mod origin_tests {
  use super::*;

  #[test]
  fn issue_origin_returns_the_recorded_check() {
    assert_eq!(issue_origin("origin-never-scanned"), None);
    record_issue_origin("origin-spooler", "process_health");
    assert_eq!(
      issue_origin("origin-spooler").as_deref(),
      Some("process_health")
    );
    record_issue_origin("origin-spooler", JFX_DIAGNOSTICS_CHECK);
    assert_eq!(
      issue_origin("origin-spooler").as_deref(),
      Some(JFX_DIAGNOSTICS_CHECK)
    );
  }

  #[test]
  fn persist_and_load_issue_origins_roundtrips_with_private_perms_and_bounds() {
    let dir = tempfile::TempDir::new().unwrap();
    let origins_path = dir.path().join("state").join(ISSUE_ORIGINS_FILENAME);

    let mut map = BTreeMap::new();
    map.insert(
      "win-spooler-stopped".to_string(),
      "process_health".to_string(),
    );
    map.insert(
      "jfxd-example".to_string(),
      JFX_DIAGNOSTICS_CHECK.to_string(),
    );

    persist_issue_origins_to(&origins_path, &map).unwrap();
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      let parent_mode = std::fs::metadata(origins_path.parent().unwrap())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
      assert_eq!(parent_mode, 0o700);
      let file_mode = std::fs::metadata(&origins_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
      assert_eq!(file_mode, 0o600);
    }

    let loaded = load_issue_origins_from(&origins_path).unwrap();
    assert_eq!(loaded, map);
    assert_eq!(
      issue_origin_from_path(&origins_path, "win-spooler-stopped").as_deref(),
      Some("process_health")
    );

    // Over-limit maps are truncated to MAX_ISSUE_ORIGINS on persist.
    let mut oversized = BTreeMap::new();
    for idx in 0..(MAX_ISSUE_ORIGINS + 25) {
      oversized.insert(format!("issue-{idx:05}"), "process_health".to_string());
    }
    persist_issue_origins_to(&origins_path, &oversized).unwrap();
    let reloaded = load_issue_origins_from(&origins_path).unwrap();
    assert_eq!(reloaded.len(), MAX_ISSUE_ORIGINS);
  }

  #[test]
  fn load_issue_origins_fails_closed_on_corrupt_json_excess_entries_bad_perms_and_symlinks() {
    let dir = tempfile::TempDir::new().unwrap();
    let state_dir = dir.path().join("state");

    // Missing parent directory and missing file in a hardened directory -> empty map (not error).
    assert!(
      load_issue_origins_from(&state_dir.join(ISSUE_ORIGINS_FILENAME))
        .unwrap()
        .is_empty()
    );
    crate::comms::ipc_server::ensure_private_dir(&state_dir).unwrap();
    let origins_path = state_dir.join(ISSUE_ORIGINS_FILENAME);
    assert!(load_issue_origins_from(&origins_path).unwrap().is_empty());

    // Corrupt JSON -> Err containing "JSON" and issue_origin_from_path returns None (Pending fallback).
    std::fs::write(&origins_path, b"{not valid json").unwrap();
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      std::fs::set_permissions(&origins_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let json_err = load_issue_origins_from(&origins_path).unwrap_err();
    assert!(json_err.contains("JSON"), "unexpected error: {json_err}");
    assert_eq!(issue_origin_from_path(&origins_path, "any-id"), None);

    // Tampered file exceeding MAX_ISSUE_ORIGINS -> Err containing "exceeds limit" (fail-closed).
    let mut too_many = BTreeMap::new();
    for idx in 0..=MAX_ISSUE_ORIGINS {
      too_many.insert(format!("finding-{idx:05}"), "process_health".to_string());
    }
    std::fs::write(&origins_path, serde_json::to_vec(&too_many).unwrap()).unwrap();
    let limit_err = load_issue_origins_from(&origins_path).unwrap_err();
    assert!(
      limit_err.contains("exceeds limit"),
      "unexpected error: {limit_err}"
    );
    assert_eq!(issue_origin_from_path(&origins_path, "finding-00000"), None);

    // Unix: group/world-readable file (0644), writable parent (0777), and symlinks must be rejected fail-closed.
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      let mut valid = BTreeMap::new();
      valid.insert(
        "win-spooler-stopped".to_string(),
        "process_health".to_string(),
      );
      persist_issue_origins_to(&origins_path, &valid).unwrap();
      std::fs::set_permissions(&origins_path, std::fs::Permissions::from_mode(0o644)).unwrap();
      let mode_err = load_issue_origins_from(&origins_path).unwrap_err();
      assert!(
        mode_err.contains("group/other permissions"),
        "unexpected error: {mode_err}"
      );
      assert_eq!(
        issue_origin_from_path(&origins_path, "win-spooler-stopped"),
        None
      );

      let writable_parent_dir = dir.path().join("writable-parent");
      std::fs::create_dir_all(&writable_parent_dir).unwrap();
      let writable_parent_file = writable_parent_dir.join(ISSUE_ORIGINS_FILENAME);
      persist_issue_origins_to(&writable_parent_file, &valid).unwrap();
      std::fs::set_permissions(&writable_parent_dir, std::fs::Permissions::from_mode(0o777))
        .unwrap();
      let parent_err = load_issue_origins_from(&writable_parent_file).unwrap_err();
      assert!(
        parent_err.contains("group/world-writable"),
        "unexpected error: {parent_err}"
      );
      std::fs::set_permissions(&writable_parent_dir, std::fs::Permissions::from_mode(0o700))
        .unwrap();

      let real_target = state_dir.join("real-target.json");
      persist_issue_origins_to(&real_target, &valid).unwrap();
      let link_path = state_dir.join("symlink-origins.json");
      std::os::unix::fs::symlink(&real_target, &link_path).unwrap();
      assert!(
        load_issue_origins_from(&link_path)
          .unwrap_err()
          .contains("symlink")
      );
      assert!(
        persist_issue_origins_to(&link_path, &valid)
          .unwrap_err()
          .contains("symlink")
      );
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
    assert!(
      result
        .checks_run
        .iter()
        .any(|e| e.name == PERSISTENCE_AUDIT_CHECK && e.status == "ran"),
      "persistence_audit check must run on every platform, got {:?}",
      result.checks_run
    );
  }

  #[test]
  fn hardware_category_scan_runs_hardware_peripherals_check() {
    assert_eq!(ScanCategory::from_str("bluetooth"), ScanCategory::Hardware);
    assert_eq!(ScanCategory::from_str("audio"), ScanCategory::Hardware);
    assert_eq!(ScanCategory::from_str("display"), ScanCategory::Hardware);
    assert_eq!(ScanCategory::from_str("hardware"), ScanCategory::Hardware);

    let result = ScanEngine::scan(Some(ScanCategory::Hardware));
    assert!(
      result
        .checks_run
        .iter()
        .any(|e| e.name == "hardware_peripherals" && e.status == "ran"),
      "expected hardware_peripherals check to run, got {:?}",
      result.checks_run
    );
  }

  #[test]
  fn browser_category_runs_browser_notifications_check() {
    let result = ScanEngine::scan(Some(ScanCategory::Browser));
    assert!(
      result
        .checks_run
        .iter()
        .any(|e| e.name == "browser_notifications" && e.status == "ran"),
      "browser scan must run browser_notifications check, got {:?}",
      result.checks_run
    );
    assert_eq!(ScanCategory::from_str("popups"), ScanCategory::Browser);
    assert_eq!(
      ScanCategory::from_str("notifications"),
      ScanCategory::Browser
    );
  }

  #[test]
  fn browser_category_runs_browser_extensions_and_windows_shortcut_hijack() {
    let result = ScanEngine::scan(Some(ScanCategory::Browser));
    assert!(
      result
        .checks_run
        .iter()
        .any(|e| e.name == "browser_extensions" && e.status == "ran"),
      "browser category must run browser_extensions, got {:?}",
      result.checks_run
    );
    #[cfg(target_os = "windows")]
    assert!(
      result
        .checks_run
        .iter()
        .any(|e| e.name == "shortcut_hijack" && e.status == "ran"),
      "Windows browser category must run shortcut_hijack, got {:?}",
      result.checks_run
    );
  }

  #[cfg(target_os = "linux")]
  #[test]
  fn linux_network_category_runs_linux_health_check() {
    let result = ScanEngine::scan(Some(ScanCategory::Network));
    assert!(
      result
        .checks_run
        .iter()
        .any(|e| e.name == checks::linux_health::CHECK_NAME && e.status == "ran"),
      "Linux network scan must run linux_health check, got {:?}",
      result.checks_run
    );
  }
}
