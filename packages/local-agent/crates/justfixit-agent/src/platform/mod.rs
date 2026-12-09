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

// Compiled on all platforms so pure Linux mount/snapshot/systemctl parsers,
// validation rules, and command argv builders are unit-tested on macOS and
// Windows; live Linux runtime execution inside `linux` is gated on
// `#[cfg(target_os = "linux")]`.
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
// Windows registry validation — platform-neutral for cross-platform tests
// ---------------------------------------------------------------------------

/// Recognized local Windows registry hive prefixes.
const ALLOWED_WINDOWS_REGISTRY_HIVES: &[&str] = &[
  "HKCU\\",
  "HKLM\\",
  "HKCR\\",
  "HKU\\",
  "HKCC\\",
  "HKEY_CURRENT_USER\\",
  "HKEY_LOCAL_MACHINE\\",
  "HKEY_CLASSES_ROOT\\",
  "HKEY_USERS\\",
  "HKEY_CURRENT_CONFIG\\",
];

/// Machine-wide Windows registry hives that require administrator elevation.
const ADMIN_WINDOWS_REGISTRY_HIVES: &[&str] = &[
  "HKLM\\",
  "HKEY_LOCAL_MACHINE\\",
  "HKCR\\",
  "HKEY_CLASSES_ROOT\\",
  "HKU\\",
  "HKEY_USERS\\",
  "HKCC\\",
  "HKEY_CURRENT_CONFIG\\",
];

/// Sensitive Windows security registry subtrees forbidden for mutation.
const DENIED_WINDOWS_REGISTRY_PREFIXES: &[&str] = &[
  "HKLM\\SAM",
  "HKLM\\SECURITY",
  "HKEY_LOCAL_MACHINE\\SAM",
  "HKEY_LOCAL_MACHINE\\SECURITY",
];

/// Maximum permitted Windows registry key path length.
const MAX_REGISTRY_KEY_LEN: usize = 512;

/// Maximum permitted Windows registry value name length.
const MAX_REGISTRY_VALUE_NAME_LEN: usize = 256;

/// Strictly validate a local Windows registry key path and value name before
/// passing them to `reg.exe` (BUG-027).
///
/// Enforces:
/// - Local hive allowlist (`HKCU\`, `HKLM\`, `HKCR\`, `HKU\`, `HKCC\` and long forms)
///   with a non-empty subkey.
/// - Denylist blocking `HKLM\SAM`, `HKLM\SECURITY`, `HKEY_LOCAL_MACHINE\SAM`,
///   and `HKEY_LOCAL_MACHINE\SECURITY` (exact match or any descendant subkey).
/// - Rejects remote paths (`\\`), path traversal (`..`), ASCII/Unicode control
///   characters (`< 0x20` / `\0` / `0x7f`), leading/trailing whitespace, and
///   leading `/` or `-` option flags on both `key` and `value_name`.
pub fn validate_registry_key_and_value(key: &str, value_name: &str) -> Result<(), PlatformError> {
  if key.is_empty()
    || key.trim() != key
    || key.len() > MAX_REGISTRY_KEY_LEN
    || key.starts_with('/')
    || key.starts_with('-')
    || key.contains("\\\\")
    || key.contains("..")
    || key
      .chars()
      .any(|c| c < '\x20' || c == '\x7f' || c.is_control())
  {
    return Err(PlatformError::CommandFailed(format!(
      "invalid Windows registry key: '{key}'"
    )));
  }

  let upper = key.to_ascii_uppercase();
  let Some(hive) = ALLOWED_WINDOWS_REGISTRY_HIVES
    .iter()
    .find(|h| upper.starts_with(*h))
  else {
    return Err(PlatformError::CommandFailed(format!(
      "unsupported or non-local Windows registry hive: '{key}'"
    )));
  };

  let subkey = key[hive.len()..].trim().trim_matches('\\');
  if subkey.is_empty() {
    return Err(PlatformError::CommandFailed(format!(
      "Windows registry key must include a non-empty subkey: '{key}'"
    )));
  }

  if DENIED_WINDOWS_REGISTRY_PREFIXES.iter().any(|denied| {
    upper == *denied
      || upper
        .strip_prefix(denied)
        .is_some_and(|rest| rest.starts_with('\\'))
  }) {
    return Err(PlatformError::CommandFailed(format!(
      "denied sensitive Windows registry subtree: '{key}'"
    )));
  }

  if value_name.is_empty()
    || value_name.trim() != value_name
    || value_name.len() > MAX_REGISTRY_VALUE_NAME_LEN
    || value_name.starts_with('/')
    || value_name.starts_with('-')
    || value_name.contains("\\\\")
    || value_name.contains("..")
    || value_name
      .chars()
      .any(|c| c < '\x20' || c == '\x7f' || c.is_control())
  {
    return Err(PlatformError::CommandFailed(format!(
      "invalid Windows registry value name: '{value_name}'"
    )));
  }

  Ok(())
}

/// Returns `true` when a Windows registry key path targets a machine-wide hive
/// (`HKLM`, `HKCR`, `HKU`, `HKCC`, or their long forms) requiring administrator
/// elevation. Only `HKCU` / `HKEY_CURRENT_USER` runs unelevated.
pub fn windows_registry_key_requires_admin(key: &str) -> bool {
  let upper = key.trim().to_ascii_uppercase();
  ADMIN_WINDOWS_REGISTRY_HIVES
    .iter()
    .any(|h| upper.starts_with(*h))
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
    linux::rollback_snapshot_paths(platform_id, changed_paths).await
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

  #[test]
  fn bug027_validate_registry_key_and_value_enforces_local_hives_and_denylist() {
    use super::{validate_registry_key_and_value, windows_registry_key_requires_admin};

    // Valid local hives pass
    for key in [
      r"HKCU\Software\Example\Settings",
      r"HKEY_CURRENT_USER\Software\Example",
      r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
      r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\FileSystem",
      r"HKCR\.txt",
      r"HKEY_CLASSES_ROOT\txtfile\shell",
      r"HKU\.DEFAULT\Software\Example",
      r"HKEY_USERS\.DEFAULT\Software\Example",
      r"HKCC\System\CurrentControlSet\Control",
      r"HKEY_CURRENT_CONFIG\Software\Fonts",
      r"HKLM\SAMPLE\SafeKey",
    ] {
      assert!(
        validate_registry_key_and_value(key, "Enabled").is_ok(),
        "expected valid registry key {key}"
      );
    }

    // Machine-wide hives (including HKCR/HKU/HKCC and long forms) require admin; HKCU does not
    assert!(!windows_registry_key_requires_admin(
      r"HKCU\Software\Example"
    ));
    assert!(!windows_registry_key_requires_admin(
      r"HKEY_CURRENT_USER\Software\Example"
    ));
    for admin_key in [
      r"HKLM\SOFTWARE\Example",
      r"HKEY_LOCAL_MACHINE\SOFTWARE\Example",
      r"HKCR\.txt",
      r"HKEY_CLASSES_ROOT\.txt",
      r"HKU\.DEFAULT\Software\Example",
      r"HKEY_USERS\.DEFAULT\Software\Example",
      r"HKCC\System\Example",
      r"HKEY_CURRENT_CONFIG\System\Example",
    ] {
      assert!(
        windows_registry_key_requires_admin(admin_key),
        "expected admin required for {admin_key}"
      );
    }

    // Blocked keys: sensitive hives, remote UNC paths, traversal, flags, control chars, bare hives
    for (bad_key, bad_val) in [
      (r"HKLM\SAM", "v"),
      (r"HKLM\SAM\Domains\Account", "v"),
      (r"HKLM\SECURITY", "v"),
      (r"HKLM\SECURITY\Policy\Secrets", "v"),
      (r"HKEY_LOCAL_MACHINE\SAM\Domains", "v"),
      (r"HKEY_LOCAL_MACHINE\SECURITY\Policy", "v"),
      (r"\\remote-host\HKLM\Software\App", "v"),
      (r"HKLM\\SOFTWARE\App", "v"),
      (r"HKCU\Software\..\SAM", "v"),
      (r"/f", "v"),
      (r"-flag", "v"),
      ("HKCU\\Software\\App\0evil", "v"),
      ("HKCU\\Software\\App\nLine2", "v"),
      (r"HKLM\", "v"),
      (r"Software\NoHive", "v"),
      (r"HKCU\Software\App", ""),
      (r"HKCU\Software\App", "/f"),
      (r"HKCU\Software\App", "-v"),
      (r"HKCU\Software\App", "bad..name"),
      (r"HKCU\Software\App", "bad\0name"),
    ] {
      assert!(
        validate_registry_key_and_value(bad_key, bad_val).is_err(),
        "expected rejection for key={bad_key:?} value_name={bad_val:?}"
      );
    }
  }
}
