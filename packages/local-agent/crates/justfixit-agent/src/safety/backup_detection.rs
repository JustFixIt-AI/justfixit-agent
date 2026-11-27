//! Backup detection for pre-fix safety checks.
//!
//! Before executing any fix, the agent checks whether the user has an active
//! backup solution. If no backup is detected, the consent dialog includes a
//! prominent warning. This protects users who have no external restore path
//! if a fix and its snapshot both fail.

use tracing::{debug, info, warn};

#[derive(Debug, Clone)]
pub struct BackupInfo {
  pub name: String,
  pub last_backup: Option<String>,
  pub is_current: bool,
  pub destination: String,
}

#[derive(Debug, Clone, Default)]
pub struct BackupStatus {
  pub has_any_backup: bool,
  pub time_machine: Option<BackupInfo>,
  pub icloud: Option<BackupInfo>,
  pub windows_backup: Option<BackupInfo>,
  pub file_history: Option<BackupInfo>,
  pub third_party: Vec<BackupInfo>,
}

#[derive(Debug, thiserror::Error)]
pub enum BackupDetectionError {
  #[error("command execution failed: {0}")]
  CommandFailed(String),

  #[error("unsupported platform")]
  UnsupportedPlatform,
}

pub fn detect_backup_status() -> Result<BackupStatus, BackupDetectionError> {
  #[cfg(target_os = "macos")]
  {
    detect_backup_status_macos()
  }
  #[cfg(target_os = "windows")]
  {
    detect_backup_status_windows()
  }
  #[cfg(target_os = "linux")]
  {
    detect_backup_status_linux()
  }
  #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
  {
    Err(BackupDetectionError::UnsupportedPlatform)
  }
}

#[cfg(target_os = "macos")]
fn detect_backup_status_macos() -> Result<BackupStatus, BackupDetectionError> {
  let tm = detect_time_machine()?;
  let icloud = detect_icloud_backup()?;

  let has_any = tm.is_some() || icloud.is_some();

  Ok(BackupStatus {
    has_any_backup: has_any,
    time_machine: tm,
    icloud,
    ..Default::default()
  })
}

#[cfg(target_os = "windows")]
fn detect_backup_status_windows() -> Result<BackupStatus, BackupDetectionError> {
  info!("Windows backup detection: scanning for backup providers");

  let mut status = BackupStatus::default();
  let mut third_party = Vec::new();

  // Windows Backup (wbadmin)
  match run_command("wbadmin", &["get", "versions"]) {
    Ok(output) => {
      if let Some(info) = parse_wbadmin_output(&output) {
        info!(name = %info.name, is_current = info.is_current, "Windows Backup detected");
        status.windows_backup = Some(info);
      }
    }
    Err(e) => debug!("wbadmin not available: {e}"),
  }

  // File History (fhmanagew or registry fallback)
  match run_command("fhmanagew.exe", &["-status"]) {
    Ok(output) => {
      if let Some(info) = parse_fhmanagew_output(&output) {
        info!(name = %info.name, is_current = info.is_current, "File History detected");
        status.file_history = Some(info);
      }
    }
    Err(_) => {
      match run_command(
        "reg",
        &["query", r"HKLM\SYSTEM\CurrentControlSet\Services\fhsvc"],
      ) {
        Ok(output) => {
          if let Some(info) = parse_fh_registry_output(&output) {
            info!(name = %info.name, "File History service detected via registry");
            status.file_history = Some(info);
          }
        }
        Err(e) => debug!("File History registry check failed: {e}"),
      }
    }
  }

  // VSS Shadow Copies
  match run_command("vssadmin", &["list", "shadows"]) {
    Ok(output) => {
      let count = parse_vssadmin_shadow_count(&output);
      if count > 0 {
        info!(shadow_count = count, "VSS shadow copies detected");
        if status.windows_backup.is_none() {
          let latest = parse_vssadmin_latest_date(&output);
          let is_current = latest.as_ref().map(|ts| is_within_24h(ts)).unwrap_or(false);
          third_party.push(BackupInfo {
            name: "VSS Shadow Copies".into(),
            last_backup: latest,
            is_current,
            destination: "Local Disk".into(),
          });
        }
      }
    }
    Err(e) => debug!("vssadmin not available: {e}"),
  }

  // Process-based detection (OneDrive, Google Drive, Dropbox, Backblaze)
  let process_providers = detect_backup_processes_windows();
  third_party.extend(process_providers);

  // OneDrive folder path via registry
  match run_command(
    "reg",
    &[
      "query",
      r"HKCU\Software\Microsoft\OneDrive",
      "/v",
      "UserFolder",
    ],
  ) {
    Ok(output) => {
      if let Some(folder) = parse_onedrive_registry_output(&output) {
        if let Some(existing) = third_party.iter_mut().find(|p| p.name == "OneDrive") {
          existing.destination = folder;
        } else {
          third_party.push(BackupInfo {
            name: "OneDrive".into(),
            last_backup: None,
            is_current: false,
            destination: folder,
          });
        }
      }
    }
    Err(e) => debug!("OneDrive registry check failed: {e}"),
  }

  status.third_party = third_party;
  status.has_any_backup = status.windows_backup.is_some()
    || status.file_history.is_some()
    || !status.third_party.is_empty();

  Ok(status)
}

#[cfg(target_os = "windows")]
fn detect_backup_processes_windows() -> Vec<BackupInfo> {
  let mut sys = sysinfo::System::new();
  sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
  detect_backup_processes_from_list(
    &sys
      .processes()
      .values()
      .map(|p| p.name().to_string_lossy().to_string())
      .collect::<Vec<_>>(),
  )
}

#[cfg(target_os = "windows")]
fn run_command(cmd: &str, args: &[&str]) -> Result<String, BackupDetectionError> {
  let output = std::process::Command::new(cmd).args(args).output();
  match output {
    Ok(o) => {
      let stdout = String::from_utf8_lossy(&o.stdout).to_string();
      if !o.status.success() {
        let stderr = String::from_utf8_lossy(&o.stderr).to_string();
        debug!(cmd = cmd, stderr = %stderr, "command returned non-zero exit");
      }
      Ok(stdout)
    }
    Err(e) => {
      if e.kind() == std::io::ErrorKind::NotFound {
        debug!(cmd = cmd, "command not found — skipping");
      }
      Err(BackupDetectionError::CommandFailed(format!("{cmd}: {e}")))
    }
  }
}

#[cfg(target_os = "linux")]
fn detect_backup_status_linux() -> Result<BackupStatus, BackupDetectionError> {
  info!("Linux backup detection: scanning for backup providers");

  let mut third_party = Vec::new();

  // 1. Timeshift — system restore for Linux
  if std::path::Path::new("/etc/timeshift/timeshift.json").exists() {
    info!("Timeshift configuration detected");
    third_party.push(BackupInfo {
      name: "Timeshift".into(),
      last_backup: None,
      is_current: false,
      destination: "Local Disk".into(),
    });
  }

  // 2. BorgBackup
  if let Some(info) = detect_borg() {
    info!(name = %info.name, "BorgBackup detected");
    third_party.push(info);
  }

  // 3. Restic
  if binary_exists("restic") {
    info!("Restic binary detected");
    third_party.push(BackupInfo {
      name: "Restic".into(),
      last_backup: None,
      is_current: false,
      destination: "Unknown".into(),
    });
  }

  // 4. Rclone
  if let Some(info) = detect_rclone() {
    info!(name = %info.name, "Rclone detected");
    third_party.push(info);
  }

  // 5. Btrfs/Snapper
  if let Some(info) = detect_snapper() {
    info!(name = %info.name, "Snapper/Btrfs snapshots detected");
    third_party.push(info);
  }

  // 6. Deja Dup
  if detect_deja_dup() {
    info!("Deja Dup detected");
    third_party.push(BackupInfo {
      name: "Deja Dup".into(),
      last_backup: None,
      is_current: false,
      destination: "Unknown".into(),
    });
  }

  // 7. rsync + cron
  if detect_rsync_cron() {
    info!("rsync cron job detected");
    third_party.push(BackupInfo {
      name: "rsync (cron)".into(),
      last_backup: None,
      is_current: false,
      destination: "Unknown".into(),
    });
  }

  let has_any = !third_party.is_empty();
  Ok(BackupStatus {
    has_any_backup: has_any,
    third_party,
    ..Default::default()
  })
}

#[cfg(target_os = "linux")]
fn binary_exists(name: &str) -> bool {
  std::process::Command::new("which")
    .arg(name)
    .output()
    .map(|o| o.status.success())
    .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn detect_borg() -> Option<BackupInfo> {
  if !binary_exists("borg") {
    return None;
  }

  let last_backup = if std::env::var("BORG_REPO").is_ok() {
    match std::process::Command::new("borg")
      .args(["list", "--last", "1"])
      .output()
    {
      Ok(o) if o.status.success() => {
        let stdout = String::from_utf8_lossy(&o.stdout).to_string();
        parse_borg_list_output(&stdout).and_then(|i| i.last_backup)
      }
      _ => None,
    }
  } else {
    None
  };

  let is_current = last_backup
    .as_ref()
    .map(|ts| is_within_24h(ts))
    .unwrap_or(false);

  Some(BackupInfo {
    name: "BorgBackup".into(),
    last_backup,
    is_current,
    destination: std::env::var("BORG_REPO").unwrap_or_else(|_| "Unknown".into()),
  })
}

#[cfg(target_os = "linux")]
fn detect_rclone() -> Option<BackupInfo> {
  if !binary_exists("rclone") {
    return None;
  }

  match std::process::Command::new("rclone")
    .arg("listremotes")
    .output()
  {
    Ok(o) if o.status.success() => {
      let stdout = String::from_utf8_lossy(&o.stdout).to_string();
      let remotes = parse_rclone_remotes_output(&stdout);
      if remotes.is_empty() {
        return None;
      }
      Some(BackupInfo {
        name: "Rclone".into(),
        last_backup: None,
        is_current: false,
        destination: remotes.join(", "),
      })
    }
    _ => None,
  }
}

#[cfg(target_os = "linux")]
fn detect_snapper() -> Option<BackupInfo> {
  if !binary_exists("snapper") {
    return None;
  }

  match std::process::Command::new("snapper").arg("list").output() {
    Ok(o) if o.status.success() => {
      let stdout = String::from_utf8_lossy(&o.stdout).to_string();
      parse_snapper_list_output(&stdout)
    }
    _ => {
      // snapper exists but list failed (no config, permissions, etc.)
      Some(BackupInfo {
        name: "Snapper (Btrfs)".into(),
        last_backup: None,
        is_current: false,
        destination: "Btrfs".into(),
      })
    }
  }
}

#[cfg(target_os = "linux")]
fn detect_deja_dup() -> bool {
  if binary_exists("deja-dup") {
    return true;
  }

  // Check for deja-dup data directories under /home
  if let Ok(entries) = std::fs::read_dir("/home") {
    for entry in entries.flatten() {
      let deja_path = entry.path().join(".local/share/deja-dup");
      if deja_path.exists() {
        return true;
      }
    }
  }
  false
}

#[cfg(target_os = "linux")]
fn detect_rsync_cron() -> bool {
  match std::process::Command::new("crontab").arg("-l").output() {
    Ok(o) if o.status.success() => {
      let stdout = String::from_utf8_lossy(&o.stdout).to_string();
      crontab_has_rsync(&stdout)
    }
    _ => false,
  }
}

// --- Parsing functions (pub, not behind cfg gates, testable on any platform) ---

/// Parse output of `borg list --last 1`.
///
/// Borg list output format:
/// ```text
/// archive-name                         Thu, 2026-03-20 09:30:00 [abc123...]
/// ```
pub fn parse_borg_list_output(output: &str) -> Option<BackupInfo> {
  let line = output.trim().lines().last()?.trim();
  if line.is_empty() {
    return None;
  }

  // Borg list format: "name  <whitespace>  Day, YYYY-MM-DD HH:MM:SS [hash]"
  // Find the date pattern: YYYY-MM-DD HH:MM:SS
  let last_backup = extract_borg_timestamp(line);
  let is_current = last_backup
    .as_ref()
    .map(|ts| is_within_24h(ts))
    .unwrap_or(false);

  Some(BackupInfo {
    name: "BorgBackup".into(),
    last_backup,
    is_current,
    destination: "Borg Repository".into(),
  })
}

/// Extract an ISO timestamp from borg list output line.
/// Looks for pattern: YYYY-MM-DD HH:MM:SS
fn extract_borg_timestamp(line: &str) -> Option<String> {
  // Scan for a YYYY-MM-DD HH:MM:SS pattern
  let chars: Vec<char> = line.chars().collect();
  for i in 0..chars.len().saturating_sub(18) {
    if chars[i..i + 4].iter().all(|c| c.is_ascii_digit())
      && chars[i + 4] == '-'
      && chars[i + 5..i + 7].iter().all(|c| c.is_ascii_digit())
      && chars[i + 7] == '-'
      && chars[i + 8..i + 10].iter().all(|c| c.is_ascii_digit())
      && chars[i + 10] == ' '
      && chars[i + 11..i + 13].iter().all(|c| c.is_ascii_digit())
      && chars[i + 13] == ':'
      && chars[i + 14..i + 16].iter().all(|c| c.is_ascii_digit())
      && chars[i + 16] == ':'
      && chars[i + 17..i + 19].iter().all(|c| c.is_ascii_digit())
    {
      let date_str: String = chars[i..i + 19].iter().collect();
      return Some(date_str.replace(' ', "T") + "Z");
    }
  }
  None
}

/// Parse output of `snapper list`.
///
/// Snapper list output (table format):
/// ```text
///  # | Type   | Pre # | Date                     | User | Used Space | Cleanup  | Description | Userdata
/// ---+--------+-------+--------------------------+------+------------+----------+-------------+---------
///  0 | single |     0 |                          | root |            |          | current     |
///  1 | single |     0 | Thu 20 Mar 2026 09:30:00 | root |  16.00 KiB | timeline |             |
///  2 | pre    |     0 | Thu 20 Mar 2026 10:00:00 | root | 128.00 KiB | number   | zypp(dnf)   |
/// ```
pub fn parse_snapper_list_output(output: &str) -> Option<BackupInfo> {
  let lines: Vec<&str> = output.trim().lines().collect();

  // Need at least header + separator + current(0) + one snapshot
  // Find last non-empty data line that has a snapshot number > 0
  let mut last_date: Option<String> = None;
  let mut snapshot_count = 0u32;

  for line in &lines {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('-') {
      continue;
    }

    let cols: Vec<&str> = trimmed.split('|').collect();
    if cols.len() < 4 {
      continue;
    }

    let num = cols[0].trim();
    // Skip header row and snapshot 0 (current)
    if num == "#" || num == "0" {
      continue;
    }

    // Must be a valid snapshot number
    if num.parse::<u32>().is_err() {
      continue;
    }

    snapshot_count += 1;
    let date_col = cols[3].trim();
    if !date_col.is_empty() {
      last_date = Some(date_col.to_string());
    }
  }

  if snapshot_count == 0 {
    return None;
  }

  let last_backup = last_date.and_then(|d| parse_snapper_date(&d));
  let is_current = last_backup
    .as_ref()
    .map(|ts| is_within_24h(ts))
    .unwrap_or(false);

  Some(BackupInfo {
    name: "Snapper (Btrfs)".into(),
    last_backup,
    is_current,
    destination: "Btrfs".into(),
  })
}

/// Parse a snapper date string like "Thu 20 Mar 2026 09:30:00" into ISO format.
fn parse_snapper_date(date_str: &str) -> Option<String> {
  // Format: "Day DD Mon YYYY HH:MM:SS" — e.g. "Thu 20 Mar 2026 09:30:00"
  let parts: Vec<&str> = date_str.split_whitespace().collect();
  if parts.len() < 5 {
    return None;
  }

  let day = parts[1];
  let month_str = parts[2];
  let year = parts[3];
  let time = parts[4];

  let month = match month_str {
    "Jan" => "01",
    "Feb" => "02",
    "Mar" => "03",
    "Apr" => "04",
    "May" => "05",
    "Jun" => "06",
    "Jul" => "07",
    "Aug" => "08",
    "Sep" => "09",
    "Oct" => "10",
    "Nov" => "11",
    "Dec" => "12",
    _ => return None,
  };

  Some(format!("{year}-{month}-{day:0>2}T{time}Z"))
}

/// Parse output of `rclone listremotes`.
///
/// Each line is a remote name ending with colon:
/// ```text
/// gdrive:
/// s3-backup:
/// ```
pub fn parse_rclone_remotes_output(output: &str) -> Vec<String> {
  output
    .lines()
    .map(|l| l.trim())
    .filter(|l| !l.is_empty())
    .map(|l| l.trim_end_matches(':').to_string())
    .collect()
}

/// Check if crontab output contains rsync backup patterns.
///
/// Looks for lines containing "rsync" that are not commented out.
pub fn crontab_has_rsync(output: &str) -> bool {
  output.lines().any(|line| {
    let trimmed = line.trim();
    !trimmed.starts_with('#') && trimmed.contains("rsync")
  })
}

// --- Windows parsing functions (pub, not behind cfg gates, testable on any platform) ---

/// Parse `wbadmin get versions` output.
///
/// Example output:
/// ```text
/// wbadmin 1.0 - Backup command-line tool
/// (C) Copyright Microsoft Corporation.
///
/// Backup time: 3/19/2026 2:30 PM
/// Backup location: E:
/// Version identifier: 03/19/2026-14:30
/// Can recover: Volume(s), File(s), Application(s), Bare Metal Recovery, System State
/// ```
pub fn parse_wbadmin_output(output: &str) -> Option<BackupInfo> {
  let last_backup = parse_wbadmin_backup_date(output);
  if last_backup.is_none()
    && !output.contains("Backup time")
    && !output.contains("Version identifier")
  {
    return None;
  }

  let is_current = last_backup
    .as_ref()
    .map(|ts| is_within_24h(ts))
    .unwrap_or(false);

  let destination = output
    .lines()
    .find(|l| {
      let t = l.trim();
      t.starts_with("Backup location:") || t.starts_with("Backup target:")
    })
    .map(|l| {
      l.split_once(':')
        .map(|(_, v)| v.trim().to_string())
        .unwrap_or_else(|| "Unknown".into())
    })
    .unwrap_or_else(|| "Unknown".into());

  Some(BackupInfo {
    name: "Windows Backup".into(),
    last_backup,
    is_current,
    destination,
  })
}

/// Extract the latest backup date from wbadmin output.
///
/// Looks for lines like:
///   `Backup time: 3/19/2026 2:30 PM`
///   `Version identifier: 03/19/2026-14:30`
pub fn parse_wbadmin_backup_date(output: &str) -> Option<String> {
  let mut latest: Option<String> = None;

  for line in output.lines() {
    let trimmed = line.trim();
    if let Some(date_str) = trimmed.strip_prefix("Backup time:") {
      if let Some(ts) = parse_windows_date_value(date_str.trim()) {
        latest = Some(ts);
      }
    } else if let Some(ver_str) = trimmed.strip_prefix("Version identifier:") {
      if let Some(ts) = parse_wbadmin_version_id(ver_str.trim()) {
        latest = Some(ts);
      }
    }
  }

  latest
}

/// Parse date from "3/19/2026 2:30 PM" or "03/19/2026 14:30" format.
pub fn parse_windows_date_value(date_str: &str) -> Option<String> {
  // Try MM/DD/YYYY h:mm AM/PM
  if let Ok(dt) = chrono::NaiveDateTime::parse_from_str(date_str, "%m/%d/%Y %I:%M %p") {
    return Some(format!("{}Z", dt.format("%Y-%m-%dT%H:%M:%S")));
  }
  // Try MM/DD/YYYY HH:MM (24-hour)
  if let Ok(dt) = chrono::NaiveDateTime::parse_from_str(date_str, "%m/%d/%Y %H:%M") {
    return Some(format!("{}Z", dt.format("%Y-%m-%dT%H:%M:%S")));
  }
  // Try MM/DD/YYYY h:mm:ss AM/PM
  if let Ok(dt) = chrono::NaiveDateTime::parse_from_str(date_str, "%m/%d/%Y %I:%M:%S %p") {
    return Some(format!("{}Z", dt.format("%Y-%m-%dT%H:%M:%S")));
  }
  None
}

/// Parse version identifier like "03/19/2026-14:30"
pub fn parse_wbadmin_version_id(ver_str: &str) -> Option<String> {
  if let Ok(dt) = chrono::NaiveDateTime::parse_from_str(ver_str, "%m/%d/%Y-%H:%M") {
    return Some(format!("{}Z", dt.format("%Y-%m-%dT%H:%M:%S")));
  }
  None
}

/// Parse `vssadmin list shadows` output and count shadow copies.
///
/// Example output:
/// ```text
/// vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool
///
/// Contents of shadow copy set ID: {abc-123}
///    Contained 1 shadow copies at creation time: 3/19/2026 2:15:30 PM
///       Shadow Copy ID: {def-456}
///          Shadow copy creation time: 3/19/2026 2:15:30 PM
/// ```
pub fn parse_vssadmin_shadow_count(output: &str) -> usize {
  output
    .lines()
    .filter(|l| {
      let t = l.trim();
      t.starts_with("Shadow Copy ID:") || t.starts_with("Shadow copy ID:")
    })
    .count()
}

/// Extract the latest shadow copy creation date from vssadmin output.
pub fn parse_vssadmin_latest_date(output: &str) -> Option<String> {
  let mut latest: Option<String> = None;

  for line in output.lines() {
    let trimmed = line.trim();
    // Handle both "Shadow copy creation time:" and "Shadow Copy Creation Time:"
    let lower = trimmed.to_lowercase();
    if let Some(pos) = lower.find("shadow copy creation time:") {
      let prefix_len = "shadow copy creation time:".len();
      let date_str = &trimmed[pos + prefix_len..].trim();
      if let Some(ts) = parse_windows_date_value(date_str) {
        latest = Some(ts);
      }
    }
  }

  latest
}

/// Parse `fhmanagew.exe -status` output.
///
/// Example output:
/// ```text
/// File History is on
/// Last backup: 3/19/2026 1:45 PM
/// Default save location: D:\FileHistory
/// ```
pub fn parse_fhmanagew_output(output: &str) -> Option<BackupInfo> {
  let enabled = output.lines().any(|l| {
    let t = l.trim().to_lowercase();
    t.contains("file history is on") || t.contains("status: on")
  });

  if !enabled {
    return None;
  }

  let last_backup = output
    .lines()
    .find(|l| l.trim().to_lowercase().starts_with("last backup"))
    .and_then(|l| {
      // "Last backup: 3/19/2026 1:45 PM" — split on first colon
      let idx = l.find(':')?;
      let date_part = l[idx + 1..].trim();
      parse_windows_date_value(date_part)
    });

  let is_current = last_backup
    .as_ref()
    .map(|ts| is_within_24h(ts))
    .unwrap_or(false);

  let destination = output
    .lines()
    .find(|l| {
      let t = l.trim().to_lowercase();
      t.starts_with("default save location") || t.starts_with("save location")
    })
    .and_then(|l| {
      let idx = l.find(':')?;
      Some(l[idx + 1..].trim().to_string())
    })
    .unwrap_or_else(|| "Unknown".into());

  Some(BackupInfo {
    name: "File History".into(),
    last_backup,
    is_current,
    destination,
  })
}

/// Parse registry output for File History service existence.
pub fn parse_fh_registry_output(output: &str) -> Option<BackupInfo> {
  if output.contains("fhsvc") || output.contains("ImagePath") || output.contains("Start") {
    Some(BackupInfo {
      name: "File History".into(),
      last_backup: None,
      is_current: false,
      destination: "Unknown (service installed)".into(),
    })
  } else {
    None
  }
}

/// Parse OneDrive registry output to extract UserFolder path.
///
/// Example output:
/// ```text
/// HKEY_CURRENT_USER\Software\Microsoft\OneDrive
///     UserFolder    REG_SZ    C:\Users\John\OneDrive
/// ```
pub fn parse_onedrive_registry_output(output: &str) -> Option<String> {
  for line in output.lines() {
    let trimmed = line.trim();
    if trimmed.contains("UserFolder") && trimmed.contains("REG_SZ") {
      let parts: Vec<&str> = trimmed.split("REG_SZ").collect();
      if parts.len() == 2 {
        return Some(parts[1].trim().to_string());
      }
    }
  }
  None
}

/// Detect backup-related processes from a list of process names.
/// Separated from the sysinfo call so it can be tested on any platform.
pub fn detect_backup_processes_from_list(process_names: &[String]) -> Vec<BackupInfo> {
  let mut providers = Vec::new();

  let targets = [
    ("OneDrive.exe", "OneDrive", "OneDrive Cloud"),
    ("OneDrive", "OneDrive", "OneDrive Cloud"),
    ("GoogleDriveFS.exe", "Google Drive", "Google Drive Cloud"),
    ("GoogleDriveFS", "Google Drive", "Google Drive Cloud"),
    ("Dropbox.exe", "Dropbox", "Dropbox Cloud"),
    ("Dropbox", "Dropbox", "Dropbox Cloud"),
    ("bztransmit.exe", "Backblaze", "Backblaze Cloud"),
    ("bztransmit", "Backblaze", "Backblaze Cloud"),
  ];

  for (exe_name, display_name, destination) in &targets {
    let found = process_names
      .iter()
      .any(|p| p.eq_ignore_ascii_case(exe_name));
    if found
      && !providers
        .iter()
        .any(|p: &BackupInfo| p.name == *display_name)
    {
      info!(process = exe_name, "backup provider process detected");
      providers.push(BackupInfo {
        name: display_name.to_string(),
        last_backup: None,
        is_current: true, // process running = actively syncing
        destination: destination.to_string(),
      });
    }
  }

  providers
}

pub fn detect_time_machine() -> Result<Option<BackupInfo>, BackupDetectionError> {
  let output = std::process::Command::new("tmutil")
    .arg("latestbackup")
    .output();

  match output {
    Ok(o) => {
      let stdout = String::from_utf8_lossy(&o.stdout).trim().to_string();

      if !o.status.success() || stdout.is_empty() {
        debug!("tmutil returned no backup or failed");
        return Ok(None);
      }

      let info = parse_tmutil_output(&stdout);
      info!(
          name = %info.name,
          is_current = info.is_current,
          "Time Machine backup detected"
      );
      Ok(Some(info))
    }
    Err(e) => {
      if e.kind() == std::io::ErrorKind::NotFound {
        debug!("tmutil not found — Time Machine not available");
        Ok(None)
      } else {
        Err(BackupDetectionError::CommandFailed(e.to_string()))
      }
    }
  }
}

pub fn parse_tmutil_output(output: &str) -> BackupInfo {
  let trimmed = output.trim();

  let last_backup = extract_timestamp_from_path(trimmed);
  let is_current = last_backup
    .as_ref()
    .map(|ts| is_within_24h(ts))
    .unwrap_or(false);

  let destination = if trimmed.contains("/Volumes/") {
    let vol = trimmed
      .split("/Volumes/")
      .nth(1)
      .and_then(|s| s.split('/').next())
      .unwrap_or("External Drive");
    format!("External Drive ({})", vol)
  } else {
    "Local Disk".into()
  };

  BackupInfo {
    name: "Time Machine".into(),
    last_backup,
    is_current,
    destination,
  }
}

pub fn detect_icloud_backup() -> Result<Option<BackupInfo>, BackupDetectionError> {
  let home = dirs::home_dir()
    .ok_or_else(|| BackupDetectionError::CommandFailed("cannot determine home directory".into()))?;

  let mobile_docs = home.join("Library/Mobile Documents");
  if mobile_docs.exists() {
    debug!("iCloud Mobile Documents directory found");
    Ok(Some(BackupInfo {
      name: "iCloud".into(),
      last_backup: None,
      is_current: false,
      destination: "iCloud".into(),
    }))
  } else {
    Ok(None)
  }
}

pub fn backup_warning(status: &BackupStatus) -> Option<String> {
  if status.has_any_backup {
    if !is_adequately_backed_up(status) {
      return Some(
        "WARNING: Your last backup is more than 24 hours old. \
                 We recommend running a fresh backup before applying this fix. \
                 A system snapshot will still be created as a safety net."
          .into(),
      );
    }
    return None;
  }

  warn!("no backup solution detected on this system");
  Some(
    "WARNING: No backup solution was detected on your computer. \
         If this fix causes unexpected problems and the system snapshot fails, \
         you may lose data. We strongly recommend setting up Time Machine or \
         another backup solution before proceeding."
      .into(),
  )
}

pub fn is_adequately_backed_up(status: &BackupStatus) -> bool {
  if let Some(ref tm) = status.time_machine {
    if tm.is_current {
      return true;
    }
  }
  if let Some(ref wb) = status.windows_backup {
    if wb.is_current {
      return true;
    }
  }
  if let Some(ref fh) = status.file_history {
    if fh.is_current {
      return true;
    }
  }
  for tp in &status.third_party {
    if tp.is_current {
      return true;
    }
  }
  false
}

fn extract_timestamp_from_path(path: &str) -> Option<String> {
  // Time Machine paths look like:
  // /Volumes/Backup/Backups.backupdb/Mac/2026-03-19-143201/...
  // The date segment is YYYY-MM-DD-HHMMSS (19 chars with 3 dashes)
  for segment in path.split('/') {
    if segment.len() < 17 {
      continue;
    }
    // Check pattern: DDDD-DD-DD-DDDDDD
    let chars: Vec<char> = segment.chars().collect();
    if chars.len() >= 17
      && chars[0..4].iter().all(|c| c.is_ascii_digit())
      && chars[4] == '-'
      && chars[5..7].iter().all(|c| c.is_ascii_digit())
      && chars[7] == '-'
      && chars[8..10].iter().all(|c| c.is_ascii_digit())
      && chars[10] == '-'
      && chars[11..17].iter().all(|c| c.is_ascii_digit())
    {
      return Some(format!(
        "{}-{}-{}T{}:{}:{}Z",
        &segment[..4],
        &segment[5..7],
        &segment[8..10],
        &segment[11..13],
        &segment[13..15],
        &segment[15..17],
      ));
    }
  }

  None
}

fn is_within_24h(timestamp: &str) -> bool {
  let parsed = chrono::DateTime::parse_from_rfc3339(timestamp).or_else(|_| {
    chrono::DateTime::parse_from_rfc3339(&format!("{}+00:00", timestamp.trim_end_matches('Z')))
  });

  match parsed {
    Ok(dt) => {
      let now = chrono::Utc::now();
      let diff = now.signed_duration_since(dt);
      diff.num_hours() < 24 && diff.num_hours() >= 0
    }
    Err(_) => false,
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn parse_tmutil_output_with_volume_path() {
    let output = "/Volumes/Backup/Backups.backupdb/MyMac/2026-03-19-143201/Macintosh HD";
    let info = parse_tmutil_output(output);
    assert_eq!(info.name, "Time Machine");
    assert!(info.last_backup.is_some());
    assert!(info.destination.contains("Backup"));
  }

  #[test]
  fn parse_tmutil_output_extracts_timestamp() {
    let output = "/Volumes/Backup/Backups.backupdb/MyMac/2026-03-19-143201/Macintosh HD";
    let info = parse_tmutil_output(output);
    let ts = info.last_backup.unwrap();
    assert!(ts.starts_with("2026-03-19"));
    assert!(ts.contains("14:32:01"));
  }

  #[test]
  fn parse_tmutil_output_local_path() {
    let output = "/Library/Backups/2026-03-19-100000/data";
    let info = parse_tmutil_output(output);
    assert_eq!(info.destination, "Local Disk");
  }

  #[test]
  fn no_backup_detected_generates_warning() {
    let status = BackupStatus::default();
    let warning = backup_warning(&status);
    assert!(warning.is_some());
    assert!(warning.unwrap().contains("No backup solution"));
  }

  #[test]
  fn current_backup_no_warning() {
    let status = BackupStatus {
      has_any_backup: true,
      time_machine: Some(BackupInfo {
        name: "Time Machine".into(),
        last_backup: Some(chrono::Utc::now().to_rfc3339()),
        is_current: true,
        destination: "External Drive".into(),
      }),
      ..Default::default()
    };
    assert!(backup_warning(&status).is_none());
  }

  #[test]
  fn stale_backup_generates_stale_warning() {
    let status = BackupStatus {
      has_any_backup: true,
      time_machine: Some(BackupInfo {
        name: "Time Machine".into(),
        last_backup: Some("2020-01-01T00:00:00Z".into()),
        is_current: false,
        destination: "External Drive".into(),
      }),
      ..Default::default()
    };
    let warning = backup_warning(&status);
    assert!(warning.is_some());
    assert!(warning.unwrap().contains("more than 24 hours old"));
  }

  #[test]
  fn is_adequately_backed_up_true_with_current_tm() {
    let status = BackupStatus {
      has_any_backup: true,
      time_machine: Some(BackupInfo {
        name: "Time Machine".into(),
        last_backup: None,
        is_current: true,
        destination: "External".into(),
      }),
      ..Default::default()
    };
    assert!(is_adequately_backed_up(&status));
  }

  #[test]
  fn is_adequately_backed_up_false_with_stale() {
    let status = BackupStatus {
      has_any_backup: true,
      time_machine: Some(BackupInfo {
        name: "Time Machine".into(),
        last_backup: None,
        is_current: false,
        destination: "External".into(),
      }),
      ..Default::default()
    };
    assert!(!is_adequately_backed_up(&status));
  }

  #[test]
  fn is_adequately_backed_up_true_with_current_third_party() {
    let status = BackupStatus {
      has_any_backup: true,
      third_party: vec![BackupInfo {
        name: "Backblaze".into(),
        last_backup: None,
        is_current: true,
        destination: "Cloud".into(),
      }],
      ..Default::default()
    };
    assert!(is_adequately_backed_up(&status));
  }

  #[test]
  fn is_within_24h_recent() {
    let recent = chrono::Utc::now().to_rfc3339();
    assert!(is_within_24h(&recent));
  }

  #[test]
  fn is_within_24h_old() {
    assert!(!is_within_24h("2020-01-01T00:00:00Z"));
  }

  // --- Windows parsing function tests (run on any platform) ---

  #[test]
  fn parse_wbadmin_output_extracts_date() {
    let output = "\
wbadmin 1.0 - Backup command-line tool
(C) Copyright Microsoft Corporation.

Backup time: 3/19/2026 2:30 PM
Backup location: E:
Version identifier: 03/19/2026-14:30
Can recover: Volume(s), File(s), Application(s), Bare Metal Recovery, System State
";
    let info = parse_wbadmin_output(output).unwrap();
    assert_eq!(info.name, "Windows Backup");
    assert!(info.last_backup.is_some());
    let ts = info.last_backup.unwrap();
    assert!(ts.starts_with("2026-03-19"));
    assert_eq!(info.destination, "E:");
  }

  #[test]
  fn parse_wbadmin_output_empty_returns_none() {
    assert!(parse_wbadmin_output("").is_none());
    assert!(parse_wbadmin_output("No backups found.").is_none());
  }

  #[test]
  fn parse_wbadmin_output_multiple_versions_takes_latest() {
    let output = "\
Backup time: 3/18/2026 10:00 AM
Backup location: E:
Version identifier: 03/18/2026-10:00

Backup time: 3/19/2026 2:30 PM
Backup location: E:
Version identifier: 03/19/2026-14:30
";
    let info = parse_wbadmin_output(output).unwrap();
    let ts = info.last_backup.unwrap();
    assert!(
      ts.contains("2026-03-19"),
      "should take the latest date, got: {ts}"
    );
  }

  #[test]
  fn parse_wbadmin_version_id_parses_correctly() {
    let ts = parse_wbadmin_version_id("03/19/2026-14:30").unwrap();
    assert_eq!(ts, "2026-03-19T14:30:00Z");
  }

  #[test]
  fn parse_wbadmin_version_id_invalid() {
    assert!(parse_wbadmin_version_id("not-a-date").is_none());
  }

  #[test]
  fn parse_windows_date_12h_format() {
    let ts = parse_windows_date_value("3/19/2026 2:30 PM").unwrap();
    assert_eq!(ts, "2026-03-19T14:30:00Z");
  }

  #[test]
  fn parse_windows_date_24h_format() {
    let ts = parse_windows_date_value("03/19/2026 14:30").unwrap();
    assert_eq!(ts, "2026-03-19T14:30:00Z");
  }

  #[test]
  fn parse_windows_date_12h_with_seconds() {
    let ts = parse_windows_date_value("3/19/2026 2:15:30 PM").unwrap();
    assert_eq!(ts, "2026-03-19T14:15:30Z");
  }

  #[test]
  fn parse_windows_date_invalid() {
    assert!(parse_windows_date_value("not a date").is_none());
    assert!(parse_windows_date_value("").is_none());
  }

  #[test]
  fn parse_vssadmin_shadow_count_multiple() {
    let output = "\
vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool

Contents of shadow copy set ID: {abc-123}
   Contained 1 shadow copies at creation time: 3/19/2026 2:15:30 PM
      Shadow Copy ID: {def-456}
         Shadow copy creation time: 3/19/2026 2:15:30 PM

Contents of shadow copy set ID: {ghi-789}
   Contained 1 shadow copies at creation time: 3/18/2026 10:00:00 AM
      Shadow Copy ID: {jkl-012}
         Shadow copy creation time: 3/18/2026 10:00:00 AM
";
    assert_eq!(parse_vssadmin_shadow_count(output), 2);
  }

  #[test]
  fn parse_vssadmin_shadow_count_none() {
    let output = "vssadmin 1.1 - Volume Shadow Copy Service\nNo items found.";
    assert_eq!(parse_vssadmin_shadow_count(output), 0);
  }

  #[test]
  fn parse_vssadmin_shadow_count_empty() {
    assert_eq!(parse_vssadmin_shadow_count(""), 0);
  }

  #[test]
  fn parse_vssadmin_latest_date_extracts_most_recent() {
    let output = "\
      Shadow Copy ID: {aaa}
         Shadow copy creation time: 3/18/2026 10:00:00 AM

      Shadow Copy ID: {bbb}
         Shadow copy creation time: 3/19/2026 2:15:30 PM
";
    let ts = parse_vssadmin_latest_date(output).unwrap();
    assert!(
      ts.contains("2026-03-19"),
      "should find latest date, got: {ts}"
    );
    assert!(ts.contains("14:15:30"));
  }

  #[test]
  fn parse_vssadmin_latest_date_empty() {
    assert!(parse_vssadmin_latest_date("").is_none());
  }

  #[test]
  fn parse_fhmanagew_output_enabled() {
    let output = "\
File History is on
Last backup: 3/19/2026 1:45 PM
Default save location: D:\\FileHistory
";
    let info = parse_fhmanagew_output(output).unwrap();
    assert_eq!(info.name, "File History");
    assert!(info.last_backup.is_some());
    let ts = info.last_backup.unwrap();
    assert!(ts.starts_with("2026-03-19"));
    assert_eq!(info.destination, "D:\\FileHistory");
  }

  #[test]
  fn parse_fhmanagew_output_disabled() {
    let output = "File History is off\n";
    assert!(parse_fhmanagew_output(output).is_none());
  }

  #[test]
  fn parse_fhmanagew_output_empty() {
    assert!(parse_fhmanagew_output("").is_none());
  }

  #[test]
  fn parse_fh_registry_output_present() {
    let output = "\
HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\fhsvc
    Description    REG_SZ    File History Service
    ImagePath      REG_EXPAND_SZ    %SystemRoot%\\System32\\svchost.exe -k LocalSystemNetworkRestricted
    Start          REG_DWORD    0x3
";
    let info = parse_fh_registry_output(output).unwrap();
    assert_eq!(info.name, "File History");
    assert!(info.destination.contains("service installed"));
  }

  #[test]
  fn parse_fh_registry_output_absent() {
    assert!(parse_fh_registry_output("").is_none());
    assert!(
      parse_fh_registry_output("ERROR: The system was unable to find the specified registry key")
        .is_none()
    );
  }

  #[test]
  fn parse_onedrive_registry_extracts_path() {
    let output = "\
HKEY_CURRENT_USER\\Software\\Microsoft\\OneDrive
    UserFolder    REG_SZ    C:\\Users\\John\\OneDrive
";
    let folder = parse_onedrive_registry_output(output).unwrap();
    assert_eq!(folder, "C:\\Users\\John\\OneDrive");
  }

  #[test]
  fn parse_onedrive_registry_no_key() {
    assert!(parse_onedrive_registry_output("").is_none());
    assert!(parse_onedrive_registry_output("ERROR: not found").is_none());
  }

  #[test]
  fn detect_backup_processes_finds_onedrive() {
    let procs = vec![
      "explorer.exe".into(),
      "OneDrive.exe".into(),
      "svchost.exe".into(),
    ];
    let found = detect_backup_processes_from_list(&procs);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].name, "OneDrive");
    assert!(found[0].is_current);
  }

  #[test]
  fn detect_backup_processes_finds_multiple() {
    let procs = vec![
      "OneDrive.exe".into(),
      "GoogleDriveFS.exe".into(),
      "Dropbox.exe".into(),
      "bztransmit.exe".into(),
    ];
    let found = detect_backup_processes_from_list(&procs);
    assert_eq!(found.len(), 4);
    let names: Vec<&str> = found.iter().map(|p| p.name.as_str()).collect();
    assert!(names.contains(&"OneDrive"));
    assert!(names.contains(&"Google Drive"));
    assert!(names.contains(&"Dropbox"));
    assert!(names.contains(&"Backblaze"));
  }

  #[test]
  fn detect_backup_processes_case_insensitive() {
    let procs = vec!["onedrive.exe".into()];
    let found = detect_backup_processes_from_list(&procs);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].name, "OneDrive");
  }

  #[test]
  fn detect_backup_processes_no_duplicates() {
    // Both "OneDrive.exe" and "OneDrive" match — should only produce one entry
    let procs = vec!["OneDrive.exe".into(), "OneDrive".into()];
    let found = detect_backup_processes_from_list(&procs);
    assert_eq!(found.len(), 1);
  }

  #[test]
  fn detect_backup_processes_empty_list() {
    let found = detect_backup_processes_from_list(&[]);
    assert!(found.is_empty());
  }

  #[test]
  fn detect_backup_processes_no_matches() {
    let procs = vec![
      "explorer.exe".into(),
      "chrome.exe".into(),
      "notepad.exe".into(),
    ];
    let found = detect_backup_processes_from_list(&procs);
    assert!(found.is_empty());
  }

  // --- Linux parsing function tests (run on any platform) ---

  #[test]
  fn parse_borg_list_typical_output() {
    let output = "home-2026-03-20T09:30:00            Thu, 2026-03-20 09:30:00 [abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890]\n";
    let info = parse_borg_list_output(output).unwrap();
    assert_eq!(info.name, "BorgBackup");
    assert_eq!(info.last_backup, Some("2026-03-20T09:30:00Z".into()));
  }

  #[test]
  fn parse_borg_list_empty_output() {
    assert!(parse_borg_list_output("").is_none());
    assert!(parse_borg_list_output("   \n  ").is_none());
  }

  #[test]
  fn parse_borg_list_no_timestamp() {
    let output = "some-archive-without-date\n";
    let info = parse_borg_list_output(output).unwrap();
    assert_eq!(info.name, "BorgBackup");
    assert!(info.last_backup.is_none());
  }

  #[test]
  fn parse_borg_list_multiple_archives() {
    let output = "\
old-backup                          Mon, 2026-01-01 08:00:00 [aaa...]
recent-backup                       Thu, 2026-03-20 14:00:00 [bbb...]
";
    let info = parse_borg_list_output(output).unwrap();
    // Should parse the last line
    assert_eq!(info.last_backup, Some("2026-03-20T14:00:00Z".into()));
  }

  #[test]
  fn parse_snapper_list_with_snapshots() {
    let output = "\
 # | Type   | Pre # | Date                            | User | Used Space | Cleanup  | Description | Userdata
---+--------+-------+---------------------------------+------+------------+----------+-------------+---------
 0 | single |     0 |                                 | root |            |          | current     |
 1 | single |     0 | Thu 20 Mar 2026 09:30:00 | root |  16.00 KiB | timeline |             |
 2 | pre    |     0 | Thu 20 Mar 2026 10:00:00 | root | 128.00 KiB | number   | zypp(dnf)   |
";
    let info = parse_snapper_list_output(output).unwrap();
    assert_eq!(info.name, "Snapper (Btrfs)");
    assert!(info.last_backup.is_some());
    let ts = info.last_backup.unwrap();
    assert!(ts.starts_with("2026-03-20"));
  }

  #[test]
  fn parse_snapper_list_no_snapshots() {
    let output = "\
 # | Type   | Pre # | Date | User | Used Space | Cleanup | Description | Userdata
---+--------+-------+------+------+------------+---------+-------------+---------
 0 | single |     0 |      | root |            |         | current     |
";
    assert!(parse_snapper_list_output(output).is_none());
  }

  #[test]
  fn parse_snapper_list_empty_output() {
    assert!(parse_snapper_list_output("").is_none());
  }

  #[test]
  fn parse_rclone_remotes_typical() {
    let output = "gdrive:\ns3-backup:\nonedrive:\n";
    let remotes = parse_rclone_remotes_output(output);
    assert_eq!(remotes, vec!["gdrive", "s3-backup", "onedrive"]);
  }

  #[test]
  fn parse_rclone_remotes_empty() {
    let remotes = parse_rclone_remotes_output("");
    assert!(remotes.is_empty());
  }

  #[test]
  fn parse_rclone_remotes_single() {
    let remotes = parse_rclone_remotes_output("my-backup:\n");
    assert_eq!(remotes, vec!["my-backup"]);
  }

  #[test]
  fn parse_rclone_remotes_with_whitespace() {
    let output = "  gdrive:  \n  \n  s3:\n";
    let remotes = parse_rclone_remotes_output(output);
    assert_eq!(remotes, vec!["gdrive", "s3"]);
  }

  #[test]
  fn crontab_has_rsync_positive() {
    let output = "0 2 * * * rsync -avz /home/user/ /mnt/backup/\n30 3 * * * /usr/bin/cleanup.sh\n";
    assert!(crontab_has_rsync(output));
  }

  #[test]
  fn crontab_has_rsync_negative() {
    let output = "0 2 * * * /usr/bin/backup.sh\n30 3 * * * apt update\n";
    assert!(!crontab_has_rsync(output));
  }

  #[test]
  fn crontab_has_rsync_commented_out() {
    let output = "# 0 2 * * * rsync -avz /home/ /backup/\n30 3 * * * cleanup\n";
    assert!(!crontab_has_rsync(output));
  }

  #[test]
  fn crontab_has_rsync_empty() {
    assert!(!crontab_has_rsync(""));
  }
}
