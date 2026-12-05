use serde::Serialize;

/// Live macOS TCC grant status for the two permissions the agent needs
/// (D-03): Full Disk Access (safety backups + scanning protected paths) and
/// Automation/Accessibility (applying fixes to other apps/settings via
/// AppleEvents/Accessibility APIs). Both fields fail closed — see
/// `get_permission_status` — never assume granted on an inconclusive probe.
#[derive(Debug, Serialize, Clone, Copy)]
pub struct PermissionStatus {
  pub full_disk_access: bool,
  pub automation: bool,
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

/// Live, fail-closed permission status for onboarding's permission step and
/// the Settings reminder banner/account badge (D-03/D-04/D-08). Any probe
/// uncertainty resolves to `false` ("Not granted") — this command is never
/// allowed to report a permission as granted unless the probe positively
/// confirmed it.
#[tauri::command]
pub async fn get_permission_status() -> Result<PermissionStatus, String> {
  Ok(PermissionStatus {
    full_disk_access: check_full_disk_access(),
    automation: check_automation(),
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
  fn permission_status_serializes_both_fields() {
    let status = PermissionStatus {
      full_disk_access: false,
      automation: false,
    };
    let value = serde_json::to_value(status).expect("serialize PermissionStatus");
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
  }
}
