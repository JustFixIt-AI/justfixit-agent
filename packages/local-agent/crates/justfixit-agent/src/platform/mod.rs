//! Platform abstraction layer.
//!
//! Provides a uniform API for platform-specific operations:
//!   - Service management (list, start, stop, restart)
//!   - Snapshot creation/rollback (VSS, APFS, LVM)
//!   - Registry access (Windows only)
//!   - Volume enumeration (`disks`)
//!
//! Each platform module is compile-gated with `#[cfg(target_os = "...")]`.
//! On unsupported platforms, stub implementations are used.

#[cfg(target_os = "windows")]
pub mod windows;

pub mod disks;

// Platform-neutral VSS rollback orchestration (FIX-G). Always compiled so its
// logic is unit-testable on non-Windows hosts; only invoked on Windows.
pub mod vss_rollback;

#[cfg(target_os = "macos")]
pub mod macos;

#[cfg(target_os = "linux")]
pub mod linux;

use crate::ServiceInfo;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum PlatformError {
  #[error("operation not supported on this platform")]
  Unsupported,

  #[error("command execution failed: {0}")]
  CommandFailed(String),

  #[error("snapshot operation failed: {0}")]
  SnapshotFailed(String),

  #[error("service operation failed: {0}")]
  ServiceFailed(String),
}

/// The useful text from a failed command, for error messages. Takes BOTH
/// streams: `vssadmin` writes its errors (e.g. "You don't have the correct
/// permissions to run this command") to STDOUT, so a stderr-only message was
/// empty. Drops the vssadmin banner, joins lines, caps the length, and falls
/// back to the exit code when there is no output at all.
pub fn command_failure_detail(exit_code: Option<i32>, stdout: &[u8], stderr: &[u8]) -> String {
  let mut parts: Vec<String> = Vec::new();
  for stream in [stderr, stdout] {
    for line in String::from_utf8_lossy(stream).lines() {
      let line = line.trim();
      let lower = line.to_ascii_lowercase();
      if line.is_empty()
        || (lower.starts_with("vssadmin ") && lower.contains("command-line tool"))
        || lower.starts_with("(c) copyright")
      {
        continue;
      }
      parts.push(line.to_string());
    }
  }
  let code = exit_code.map_or_else(|| "no exit code".to_string(), |c| format!("exit code {c}"));
  if parts.is_empty() {
    return format!("{code}, no output");
  }
  let mut text = parts.join(" ");
  if text.chars().count() > 500 {
    text = text.chars().take(500).collect::<String>() + "…";
  }
  format!("{text} ({code})")
}

// ---------------------------------------------------------------------------
// Service management — cross-platform dispatch
// ---------------------------------------------------------------------------

/// List services on the current platform.
pub fn list_services() -> Vec<ServiceInfo> {
  #[cfg(target_os = "windows")]
  {
    windows::list_services()
  }
  #[cfg(target_os = "macos")]
  {
    macos::list_services()
  }
  #[cfg(target_os = "linux")]
  {
    linux::list_services()
  }
  #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
  {
    debug!("service listing not supported on this platform");
    vec![]
  }
}

/// Check if a named service is running.
pub fn is_service_running(name: &str) -> bool {
  #[cfg(target_os = "windows")]
  {
    windows::is_service_running(name)
  }
  #[cfg(target_os = "macos")]
  {
    macos::is_service_running(name)
  }
  #[cfg(target_os = "linux")]
  {
    linux::is_service_running(name)
  }
  #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
  {
    let _ = name;
    false
  }
}

/// Restart a named service.
pub async fn restart_service(name: &str) -> Result<(), PlatformError> {
  #[cfg(target_os = "windows")]
  {
    windows::restart_service(name).await
  }
  #[cfg(target_os = "macos")]
  {
    macos::restart_service(name).await
  }
  #[cfg(target_os = "linux")]
  {
    linux::restart_service(name).await
  }
  #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
  {
    let _ = name;
    Err(PlatformError::Unsupported)
  }
}

// ---------------------------------------------------------------------------
// Snapshot management — cross-platform dispatch
// ---------------------------------------------------------------------------

/// Create a system snapshot. Returns a platform-specific snapshot identifier.
pub async fn create_snapshot(description: &str) -> Result<String, PlatformError> {
  #[cfg(target_os = "windows")]
  {
    windows::create_snapshot(description).await
  }
  #[cfg(target_os = "macos")]
  {
    macos::create_snapshot(description).await
  }
  #[cfg(target_os = "linux")]
  {
    linux::create_snapshot(description).await
  }
  #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
  {
    let _ = description;
    Err(PlatformError::Unsupported)
  }
}

/// Roll back to a previously created snapshot by its platform ID.
///
/// `changed_paths` lists the absolute file paths modified during fix execution.
/// On macOS (APFS), these are used for targeted file-level rollback.
/// On Windows (VSS) and Linux (LVM), the platform performs full-volume rollback
/// and the parameter is ignored.
pub async fn rollback_snapshot(
  platform_id: &str,
  changed_paths: &[String],
) -> Result<(), PlatformError> {
  #[cfg(target_os = "windows")]
  {
    // FIX-G: propagate changed_paths (previously dropped) so VSS performs a
    // real file-level restore instead of logging a false success.
    windows::rollback_snapshot_paths(platform_id, changed_paths).await
  }
  #[cfg(target_os = "macos")]
  {
    macos::rollback_snapshot_paths(platform_id, changed_paths).await
  }
  #[cfg(target_os = "linux")]
  {
    let _ = changed_paths; // LVM does full-volume rollback
    linux::rollback_snapshot(platform_id).await
  }
  #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
  {
    let _ = (platform_id, changed_paths);
    Err(PlatformError::Unsupported)
  }
}

/// Delete a snapshot that is no longer needed.
pub async fn delete_snapshot(platform_id: &str) -> Result<(), PlatformError> {
  #[cfg(target_os = "windows")]
  {
    windows::delete_snapshot(platform_id).await
  }
  #[cfg(target_os = "macos")]
  {
    macos::delete_snapshot(platform_id).await
  }
  #[cfg(target_os = "linux")]
  {
    linux::delete_snapshot(platform_id).await
  }
  #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
  {
    let _ = platform_id;
    Err(PlatformError::Unsupported)
  }
}

#[cfg(test)]
mod tests {
  use super::command_failure_detail;

  #[test]
  fn failure_detail_reads_stdout_when_stderr_is_empty() {
    // What vssadmin prints for a non-elevated user: banner + error, all on STDOUT.
    let stdout = b"vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool\r\n(C) Copyright 2001-2013 Microsoft Corp.\r\n\r\nError: You don't have the correct permissions to run this command.  Please run this utility from a command\r\nwindow that has elevated administrator privileges.\r\n";
    let d = command_failure_detail(Some(2), stdout, b"");
    assert!(
      d.starts_with("Error: You don't have the correct permissions"),
      "{d}"
    );
    assert!(d.contains("elevated administrator privileges"), "{d}");
    assert!(d.ends_with("(exit code 2)"), "{d}");
    assert!(
      !d.contains("Copyright") && !d.contains("command-line tool"),
      "{d}"
    );
  }

  #[test]
  fn failure_detail_keeps_stderr_first_and_reports_silence() {
    assert_eq!(
      command_failure_detail(Some(1), b"out", b"err"),
      "err out (exit code 1)"
    );
    assert_eq!(
      command_failure_detail(None, b"", b"  \n"),
      "no exit code, no output"
    );
    let long = vec![b'x'; 900];
    assert!(command_failure_detail(Some(1), &long, b"").chars().count() < 520);
  }
}
