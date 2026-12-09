use serde::Serialize;

/// Live cross-platform OS permission and privilege readiness status.
///
/// Reports macOS TCC grants (`full_disk_access`, `automation`/`accessibility`)
/// alongside cross-platform elevation readiness (`helper_installed`,
/// `is_elevated`, `can_elevate`, `missing_privileges`) so the desktop client
/// can inform users and request every needed privilege before running fixes.
/// All probes fail closed — never assume granted on an inconclusive probe.
#[derive(Debug, Serialize, Clone)]
pub struct PermissionStatus {
  pub platform: String,
  pub full_disk_access: bool,
  pub automation: bool,
  pub accessibility: bool,
  pub helper_installed: bool,
  pub is_elevated: bool,
  pub can_elevate: bool,
  pub missing_privileges: Vec<String>,
}

/// Checks Full Disk Access by attempting a non-prompting read of a
/// TCC-protected path. Reading `~/Library/Application Support/com.apple.TCC/TCC.db`
/// without Full Disk Access returns a permission error at the OS level (no
/// dialog is shown for a failed read — FDA is enforced silently, unlike
/// Automation) so this is a safe, side-effect-free status probe. Fails
/// closed: any error (missing home dir, permission denied, file absent)
/// resolves to `false`.
#[cfg(target_os = "macos")]
fn check_full_disk_access() -> bool {
  let Some(home) = dirs::home_dir() else {
    return false;
  };
  let tcc_db = home
    .join("Library")
    .join("Application Support")
    .join("com.apple.TCC")
    .join("TCC.db");
  std::fs::File::open(tcc_db).is_ok()
}

#[cfg(not(target_os = "macos"))]
fn check_full_disk_access() -> bool {
  // macOS TCC Full Disk Access does not exist on Windows/Linux; report true so
  // non-macOS UI never displays a permanent macOS permissions warning banner.
  true
}

// Automation/Accessibility status probe (D-03's "No Analog Found" surface —
// 34-PATTERNS.md confirms no existing code in this codebase queries live TCC
// grant status). `AXIsProcessTrusted()` (ApplicationServices framework) is
// the standard macOS API apps use to check Accessibility trust WITHOUT
// prompting — unlike `AXIsProcessTrustedWithOptions` called with the prompt
// option, a bare `AXIsProcessTrusted()` call never shows a dialog, matching
// the UI-SPEC's fail-closed/non-prompting requirement. It's a pure function
// (no arguments, no allocations, no side effects) so the `unsafe` FFI call
// below is sound. This is used as the status signal for the combined
// "Automation & Accessibility" permission item; it does not require adding
// any new crate dependency — framework linking is native to rustc on Apple
// targets.
#[cfg(target_os = "macos")]
#[link(name = "ApplicationServices", kind = "framework")]
extern "C" {
  // macOS `Boolean` is `unsigned char` (`u8`), NOT Rust `bool` (which has UB
  // for values other than 0/1) (#198).
  fn AXIsProcessTrusted() -> u8;
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)] // ApplicationServices FFI (AXIsProcessTrusted) — no safe wrapper exists
fn check_automation() -> bool {
  // Safety: AXIsProcessTrusted() takes no arguments, performs no allocation,
  // and returns macOS `Boolean` (`unsigned char`, non-zero = true) without prompting.
  unsafe { AXIsProcessTrusted() != 0 }
}

#[cfg(not(target_os = "macos"))]
fn check_automation() -> bool {
  // macOS TCC Automation/Accessibility does not exist on Windows/Linux.
  true
}

fn host_platform() -> &'static str {
  if cfg!(target_os = "macos") {
    "macos"
  } else if cfg!(target_os = "windows") {
    "windows"
  } else {
    "linux"
  }
}

/// Fail-closed probe for whether the privileged helper daemon/service socket or
/// named pipe is currently present and listening.
fn check_helper_installed() -> bool {
  #[cfg(target_os = "macos")]
  {
    unix_helper_socket_listening(std::path::Path::new("/var/run/justfixit/helper.sock"))
  }
  #[cfg(target_os = "windows")]
  {
    use windows::core::w;
    use windows::Win32::System::Pipes::WaitNamedPipeW;
    // WaitNamedPipeW with 1ms timeout returns true iff an active server instance
    // is listening on the pipe without opening/disrupting a client session.
    #[allow(unsafe_code)]
    // SAFETY: static null-terminated UTF-16 pipe name literal.
    unsafe {
      WaitNamedPipeW(w!(r"\\.\pipe\justfixit-helper-system"), 1).as_bool()
    }
  }
  #[cfg(target_os = "linux")]
  {
    unix_helper_socket_listening(std::path::Path::new("/run/justfixit/helper.sock"))
  }
  #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
  {
    false
  }
}

#[cfg(unix)]
fn unix_helper_socket_listening(path: &std::path::Path) -> bool {
  let Ok(meta) = std::fs::symlink_metadata(path) else {
    return false;
  };
  if meta.file_type().is_symlink() {
    return false;
  }
  std::os::unix::net::UnixStream::connect(path).is_ok()
}

/// Fail-closed check for whether the desktop process already runs elevated.
fn check_is_elevated() -> bool {
  #[cfg(unix)]
  {
    #[allow(unsafe_code)]
    // SAFETY: `geteuid` is a thread-safe POSIX syscall with no preconditions.
    unsafe {
      libc::geteuid() == 0
    }
  }
  #[cfg(windows)]
  {
    use std::ffi::c_void;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
      GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
      fn drop(&mut self) {
        if !self.0.is_invalid() {
          #[allow(unsafe_code)]
          // SAFETY: owned token handle from `OpenProcessToken`.
          let _ = unsafe { CloseHandle(self.0) };
        }
      }
    }

    let mut token = HANDLE::default();
    #[allow(unsafe_code)]
    // SAFETY: `GetCurrentProcess()` returns a valid pseudo-handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
      return false;
    }
    let _guard = HandleGuard(token);

    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned_len: u32 = 0;
    #[allow(unsafe_code)]
    // SAFETY: `elevation` is properly aligned and sized for `TOKEN_ELEVATION`.
    let ok = unsafe {
      GetTokenInformation(
        token,
        TokenElevation,
        Some((&mut elevation as *mut TOKEN_ELEVATION).cast::<c_void>()),
        std::mem::size_of::<TOKEN_ELEVATION>() as u32,
        &mut returned_len,
      )
    };
    ok.is_ok() && elevation.TokenIsElevated != 0
  }
  #[cfg(not(any(unix, windows)))]
  {
    false
  }
}

/// Fail-closed check for whether on-demand OS administrator elevation is available
/// on this machine when the background helper daemon is not installed.
fn check_can_elevate(is_elevated: bool, helper_installed: bool) -> bool {
  if is_elevated || helper_installed {
    return true;
  }
  #[cfg(target_os = "macos")]
  {
    std::path::Path::new("/usr/bin/osascript").is_file()
  }
  #[cfg(target_os = "windows")]
  {
    true
  }
  #[cfg(target_os = "linux")]
  {
    std::path::Path::new("/usr/bin/pkexec").is_file()
      || std::path::Path::new("/bin/pkexec").is_file()
  }
  #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
  {
    false
  }
}

/// Live, fail-closed permission and privilege status for onboarding's permission
/// step, Settings, and pre-fix readiness banners (D-03/D-04/D-08, BUG-019). Any
/// probe uncertainty resolves to `false` ("Not granted") — this command is never
/// allowed to report a permission as granted unless the probe positively confirmed it.
#[tauri::command]
pub async fn get_permission_status() -> Result<PermissionStatus, String> {
  let platform = host_platform().to_string();
  let full_disk_access = check_full_disk_access();
  let accessibility = check_automation();
  let helper_installed = check_helper_installed();
  let is_elevated = check_is_elevated();
  let can_elevate = check_can_elevate(is_elevated, helper_installed);

  let mut missing_privileges = Vec::new();
  if platform == "macos" {
    if !full_disk_access {
      missing_privileges.push("Full Disk Access".to_string());
    }
    if !accessibility {
      missing_privileges.push("Accessibility".to_string());
    }
  }
  if !can_elevate {
    let label = if platform == "linux" {
      "Administrator Elevation (PolicyKit/pkexec)"
    } else {
      "Administrator Elevation"
    };
    missing_privileges.push(label.to_string());
  }

  Ok(PermissionStatus {
    platform,
    full_disk_access,
    automation: accessibility,
    accessibility,
    helper_installed,
    is_elevated,
    can_elevate,
    missing_privileges,
  })
}

/// Deep-links to the correct System Settings privacy pane for a permission
/// (D-05). `pane` is matched against a FIXED allowlist — never concatenated
/// into a URL or passed through to `open::that` — so a compromised or buggy
/// frontend cannot use this command to open an arbitrary URL (T-34-09).
#[tauri::command]
pub async fn open_system_settings(pane: String) -> Result<(), String> {
  #[cfg(not(target_os = "macos"))]
  {
    let _ = pane;
    Err("macOS System Settings privacy panes are only available on macOS".into())
  }
  #[cfg(target_os = "macos")]
  {
    let url = match pane.as_str() {
      "full_disk_access" => {
        "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"
      }
      // "automation" is the frontend's key for this permission item, but the status probe
      // (check_automation, above) actually checks Accessibility trust via AXIsProcessTrusted(),
      // not Automation/AppleEvents trust — so this deep-link must point at the Accessibility
      // pane, not Automation, or the user lands on an unrelated screen (Terminal/Finder/etc.
      // Automation toggles) with no way to grant what this app actually checks.
      "automation" | "accessibility" => {
        "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"
      }
      _ => return Err(format!("Unknown permission pane: {pane}")),
    };
    open::that(url).map_err(|e| format!("Failed to open System Settings: {e}"))
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn open_system_settings_rejects_unknown_pane() {
    let result = open_system_settings("../../etc/passwd".to_string()).await;
    assert!(
      result.is_err(),
      "an unrecognized pane key must be rejected, never passed to a URL"
    );
  }

  #[tokio::test]
  async fn open_system_settings_rejects_empty_pane() {
    let result = open_system_settings(String::new()).await;
    assert!(result.is_err());
  }

  #[test]
  fn permission_status_serializes_all_cross_platform_fields() {
    let status = PermissionStatus {
      platform: "macos".to_string(),
      full_disk_access: false,
      automation: false,
      accessibility: false,
      helper_installed: false,
      is_elevated: false,
      can_elevate: true,
      missing_privileges: vec!["Full Disk Access".to_string()],
    };
    let value = serde_json::to_value(status).expect("serialize PermissionStatus");
    assert_eq!(
      value.get("platform").and_then(serde_json::Value::as_str),
      Some("macos")
    );
    assert_eq!(
      value
        .get("full_disk_access")
        .and_then(serde_json::Value::as_bool),
      Some(false)
    );
    assert_eq!(
      value.get("automation").and_then(serde_json::Value::as_bool),
      Some(false)
    );
    assert_eq!(
      value
        .get("accessibility")
        .and_then(serde_json::Value::as_bool),
      Some(false)
    );
    assert_eq!(
      value
        .get("helper_installed")
        .and_then(serde_json::Value::as_bool),
      Some(false)
    );
    assert_eq!(
      value
        .get("can_elevate")
        .and_then(serde_json::Value::as_bool),
      Some(true)
    );
    assert_eq!(
      value
        .get("missing_privileges")
        .and_then(serde_json::Value::as_array)
        .map(Vec::len),
      Some(1)
    );
  }
}
