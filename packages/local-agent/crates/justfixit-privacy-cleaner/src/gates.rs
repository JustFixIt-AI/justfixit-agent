//! Fail-closed anti-misuse gates for `justfixit-privacy-cleaner`.
//!
//! Enforces every guard specified in §3.7 of `docs/plans/2026-05-25-privacy-cleaner.md`:
//! 1. Local-only trigger (`Trigger::LocalUserUi` — compile-time enforced).
//! 2. MDM / corporate enrollment lock.
//! 3. Parental controls / Screen Time / Microsoft Family Safety lock.
//! 4. Compliance SKU lock (server-side license flag).
//! 5. Rolling rate limit (max 3 cleanup runs per hour).
//!
//! Security invariants (`BUG-031`):
//! - macOS checks user-readable `/usr/bin/profiles list` (instead of root-only
//!   `profiles show -all`), `/Library/Managed Preferences`, and Screen Time /
//!   Family Controls preference plists, failing closed on any unreadable or
//!   command-error state.
//! - Windows queries `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Parental Controls\Users`
//!   via pinned `C:\Windows\System32\reg.exe`, failing closed on unexpected errors.
//! - Linux / unsupported platforms fail closed (`mdm_enrolled: true`,
//!   `parental_controls_active: true`) rather than assuming an unmanaged host.

use crate::types::Trigger;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::Mutex;

/// Maximum cleanup executions allowed per rolling 60-minute window.
pub const MAX_CLEANUPS_PER_HOUR: usize = 3;

/// Typed reason why privacy cleanup is locked or disabled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum BlockedReason {
  #[error("privacy cleanup is disabled on MDM-managed devices")]
  MdmEnrolled,
  #[error("privacy cleanup requires parent/admin approval when parental controls are active")]
  ParentalControlsActive,
  #[error("privacy cleanup is disabled by compliance SKU policy")]
  ComplianceSkuDisabled,
  #[error("rate limit exceeded: at most {MAX_CLEANUPS_PER_HOUR} cleanups per hour are permitted")]
  RateLimited,
}

/// Outcome of evaluating all pre-flight anti-misuse gates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateVerdict {
  Allowed,
  Disabled(BlockedReason),
}

/// Snapshot of device management / policy posture checked before a session.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceContext {
  pub mdm_enrolled: bool,
  pub parental_controls_active: bool,
  pub compliance_sku: bool,
}

/// Parse macOS `profiles status -type enrollment` output fail-closed.
///
/// Returns `true` (enrolled / locked) unless output explicitly confirms
/// `MDM enrollment: No` (and is non-empty).
pub fn parse_macos_mdm_enrollment(output: &str) -> bool {
  let trimmed = output.trim();
  if trimmed.is_empty() {
    return true; // fail-closed on empty/unreadable output
  }
  let lower = trimmed.to_ascii_lowercase();
  if lower.contains("mdm enrollment: yes") || lower.contains("enrolled via dep: yes") {
    return true;
  }
  !lower.contains("mdm enrollment: no")
}

/// Parse macOS user-readable `profiles list` output fail-closed for Screen Time
/// / parental content filters or application restrictions.
///
/// Fails closed (`true`) if output is empty or references Family Controls,
/// Screen Time, web content filters, or `com.apple.applicationaccess`.
pub fn parse_macos_parental_controls(output: &str) -> bool {
  let trimmed = output.trim();
  if trimmed.is_empty() {
    return true; // fail-closed on empty/unreadable output
  }
  let lower = trimmed.to_ascii_lowercase();
  lower.contains("com.apple.familycontrols")
    || lower.contains("com.apple.screentime")
    || lower.contains("com.apple.webcontent-filter")
    || lower.contains("com.apple.applicationaccess")
}

/// Parse Windows MDM / Group Policy enrollment markers (e.g., `dsregcmd /status`
/// or `Get-MdmEnrollmentStatus` output). Fails closed on empty output.
pub fn parse_windows_mdm_status(output: &str) -> bool {
  let trimmed = output.trim();
  if trimmed.is_empty() {
    return true; // fail-closed on empty/unreadable output
  }
  let lower = trimmed.to_ascii_lowercase();
  lower.contains("mdmurl :")
    || lower.contains("mdmurl:")
    || lower.contains("azureadjoined : yes")
    || lower.contains("domainjoined : yes")
    || lower.contains("enrollmentstate : enrolled")
}

/// Parse `reg.exe query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Parental Controls\Users"`
/// output fail-closed (`BUG-031`).
///
/// Returns `false` ONLY when:
/// - `exit_ok` is `true` and output is non-empty with zero user SID subkeys, OR
/// - `exit_ok` is `false` and `stderr`/`stdout` explicitly reports that the
///   registry key does not exist (`unable to find the specified registry key`).
///
/// Any unexpected error, permission denial, or empty output fails closed (`true`).
pub fn parse_windows_parental_controls_reg_output(
  exit_ok: bool,
  stdout: &str,
  stderr: &str,
) -> bool {
  if !exit_ok {
    let combined = format!("{stdout}\n{stderr}").to_ascii_lowercase();
    return !combined.contains("unable to find the specified registry key");
  }
  let trimmed = stdout.trim();
  if trimmed.is_empty() {
    return true; // fail-closed on empty stdout despite exit 0
  }
  let lower = trimmed.to_ascii_lowercase();
  lower.lines().any(|line| {
    let l = line.trim();
    l.contains(r"parental controls\users\s-1-")
      || l.starts_with(
        r"hkey_local_machine\software\microsoft\windows\currentversion\parental controls\users\",
      )
  })
}

#[cfg(any(target_os = "macos", test))]
fn is_macos_parental_pref_name(name: &str) -> bool {
  let lower = name.to_ascii_lowercase();
  lower.contains("familycontrols")
    || lower.contains("screentime")
    || lower.contains("webcontent-filter")
    || lower.contains("applicationaccess")
}

/// Inspect `/Library/Managed Preferences` and one level of per-user
/// subdirectories (`/Library/Managed Preferences/<username>/*.plist`) fail-closed.
#[cfg(any(target_os = "macos", test))]
fn check_macos_managed_prefs_fail_closed(dir: &std::path::Path) -> bool {
  match std::fs::read_dir(dir) {
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
    Err(_) => true, // fail-closed on unreadable / permission-denied directory
    Ok(entries) => {
      for entry_res in entries {
        let Ok(entry) = entry_res else {
          return true; // fail-closed on directory read error
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_macos_parental_pref_name(&name) {
          return true;
        }
        // MDM often places per-user restriction plists under
        // `/Library/Managed Preferences/<username>/`.
        let Ok(ft) = entry.file_type() else {
          return true;
        };
        if ft.is_dir() {
          match std::fs::read_dir(entry.path()) {
            Ok(sub_entries) => {
              for sub_res in sub_entries {
                let Ok(sub) = sub_res else {
                  return true;
                };
                let sub_name = sub.file_name().to_string_lossy().into_owned();
                if is_macos_parental_pref_name(&sub_name) {
                  return true;
                }
              }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return true, // fail-closed on unreadable per-user managed prefs
          }
        }
      }
      false
    }
  }
}

#[cfg(target_os = "macos")]
fn check_macos_parental_plists_fail_closed() -> bool {
  let mut candidates = vec![
    std::path::PathBuf::from("/Library/Preferences/com.apple.familycontrols.plist"),
    std::path::PathBuf::from("/Library/Preferences/com.apple.applicationaccess.plist"),
  ];
  if let Some(home) = dirs::home_dir() {
    candidates.push(home.join("Library/Preferences/com.apple.familycontrols.plist"));
    candidates.push(home.join("Library/Preferences/com.apple.applicationaccess.plist"));
  }
  for path in candidates {
    match std::fs::symlink_metadata(&path) {
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
      // Present plist or unreadable/permission-denied error both fail closed.
      Ok(_) | Err(_) => return true,
    }
  }
  false
}

/// Detect the current host's management posture using pinned OS binary paths.
///
/// Fails closed whenever a management or parental-controls indicator cannot be
/// queried or is unsupported on the host OS.
pub fn detect_device_context(compliance_sku: bool) -> DeviceContext {
  #[cfg(target_os = "macos")]
  {
    let mdm_enrolled = std::process::Command::new("/usr/bin/profiles")
      .args(["status", "-type", "enrollment"])
      .output()
      .map_or(true, |o| {
        if o.status.success() {
          parse_macos_mdm_enrollment(&String::from_utf8_lossy(&o.stdout))
        } else {
          true
        }
      });

    // Use user-readable `/usr/bin/profiles list` (non-root) and fail closed on
    // any spawn, exit, or unreadable state rather than root-only `profiles show -all`.
    let profiles_parental = std::process::Command::new("/usr/bin/profiles")
      .arg("list")
      .output()
      .map_or(true, |o| {
        if o.status.success() {
          parse_macos_parental_controls(&String::from_utf8_lossy(&o.stdout))
        } else {
          true
        }
      });

    let managed_prefs_parental =
      check_macos_managed_prefs_fail_closed(std::path::Path::new("/Library/Managed Preferences"));
    let plist_parental = check_macos_parental_plists_fail_closed();
    let parental_controls_active = profiles_parental || managed_prefs_parental || plist_parental;

    DeviceContext {
      mdm_enrolled,
      parental_controls_active,
      compliance_sku,
    }
  }

  #[cfg(target_os = "windows")]
  {
    let mdm_enrolled = std::process::Command::new(r"C:\Windows\System32\dsregcmd.exe")
      .arg("/status")
      .output()
      .map_or(true, |o| {
        if o.status.success() {
          parse_windows_mdm_status(&String::from_utf8_lossy(&o.stdout))
        } else {
          true
        }
      });

    let parental_controls_active = std::process::Command::new(r"C:\Windows\System32\reg.exe")
      .args([
        "query",
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Parental Controls\Users",
      ])
      .output()
      .map_or(true, |o| {
        parse_windows_parental_controls_reg_output(
          o.status.success(),
          &String::from_utf8_lossy(&o.stdout),
          &String::from_utf8_lossy(&o.stderr),
        )
      });

    DeviceContext {
      mdm_enrolled,
      parental_controls_active,
      compliance_sku,
    }
  }

  #[cfg(not(any(target_os = "macos", target_os = "windows")))]
  {
    // Fail closed on platforms without native MDM / parental-controls probes
    // so unmanaged status is never assumed blindly (BUG-031).
    DeviceContext {
      mdm_enrolled: true,
      parental_controls_active: true,
      compliance_sku,
    }
  }
}

/// Rolling 1-hour rate limiter preventing tight-loop cleanup abuse.
#[derive(Debug, Default)]
pub struct RateLimiter {
  timestamps: Mutex<VecDeque<DateTime<Utc>>>,
}

impl RateLimiter {
  pub fn new() -> Self {
    Self::default()
  }

  /// Check whether a new cleanup attempt at `now` is within the hourly cap.
  /// If allowed, records `now` atomically.
  pub fn check_and_record(&self, now: DateTime<Utc>) -> Result<(), BlockedReason> {
    let mut guard = self
      .timestamps
      .lock()
      .unwrap_or_else(std::sync::PoisonError::into_inner);
    let cutoff = now - Duration::hours(1);
    while guard.front().is_some_and(|&ts| ts <= cutoff) {
      guard.pop_front();
    }
    if guard.len() >= MAX_CLEANUPS_PER_HOUR {
      return Err(BlockedReason::RateLimited);
    }
    guard.push_back(now);
    drop(guard);
    Ok(())
  }
}

/// Evaluates all pre-flight anti-misuse gates in deterministic order.
#[derive(Debug)]
pub struct PreFlightGate;

impl PreFlightGate {
  /// Evaluate all guards fail-closed.
  ///
  /// Requiring `Trigger` by value ensures only local desktop UI callers can
  /// invoke this entry point.
  pub fn evaluate(
    trigger: Trigger,
    ctx: &DeviceContext,
    rate_limiter: &RateLimiter,
    now: DateTime<Utc>,
  ) -> GateVerdict {
    match trigger {
      Trigger::LocalUserUi => {}
    }

    if ctx.compliance_sku {
      return GateVerdict::Disabled(BlockedReason::ComplianceSkuDisabled);
    }
    if ctx.mdm_enrolled {
      return GateVerdict::Disabled(BlockedReason::MdmEnrolled);
    }
    if ctx.parental_controls_active {
      return GateVerdict::Disabled(BlockedReason::ParentalControlsActive);
    }
    if let Err(reason) = rate_limiter.check_and_record(now) {
      return GateVerdict::Disabled(reason);
    }

    GateVerdict::Allowed
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn macos_mdm_parser_fails_closed_and_detects_enrollment() {
    assert!(!parse_macos_mdm_enrollment(
      "Enrolled via DEP: No\nMDM enrollment: No\n"
    ));
    assert!(parse_macos_mdm_enrollment(
      "Enrolled via DEP: Yes\nMDM enrollment: Yes (User Approved)\n"
    ));
    assert!(parse_macos_mdm_enrollment(""));
  }

  #[test]
  fn macos_parental_parser_fails_closed_on_empty_and_detects_restrictions() {
    assert!(parse_macos_parental_controls(""));
    assert!(parse_macos_parental_controls("   \n"));
    assert!(!parse_macos_parental_controls(
      "There are no configuration profiles installed for user 'alice'\n"
    ));
    assert!(parse_macos_parental_controls(
      "profile[1] attribute: com.apple.familycontrols.contentfilter"
    ));
    assert!(parse_macos_parental_controls(
      "profile[1] payload: com.apple.applicationaccess"
    ));
    assert!(parse_macos_parental_controls(
      "profile[1] payload: com.apple.screentime"
    ));
  }

  #[test]
  fn macos_managed_prefs_check_detects_nested_per_user_restriction_plists() {
    let tmp = tempfile::tempdir().unwrap();
    let mp = tmp.path().join("Managed Preferences");
    assert!(!check_macos_managed_prefs_fail_closed(&mp));

    let user_dir = mp.join("alice");
    std::fs::create_dir_all(&user_dir).unwrap();
    std::fs::write(user_dir.join("com.example.benign.plist"), b"").unwrap();
    assert!(!check_macos_managed_prefs_fail_closed(&mp));

    std::fs::write(user_dir.join("com.apple.applicationaccess.plist"), b"").unwrap();
    assert!(check_macos_managed_prefs_fail_closed(&mp));
  }

  #[test]
  fn windows_parental_controls_parser_fails_closed_and_detects_users() {
    assert!(!parse_windows_parental_controls_reg_output(
      false,
      "",
      "ERROR: The system was unable to find the specified registry key or value.\r\n"
    ));
    assert!(parse_windows_parental_controls_reg_output(
      false,
      "",
      "ERROR: Access is denied.\r\n"
    ));
    assert!(parse_windows_parental_controls_reg_output(true, "", ""));
    assert!(!parse_windows_parental_controls_reg_output(
      true,
      "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Parental Controls\\Users\r\n",
      ""
    ));
    assert!(parse_windows_parental_controls_reg_output(
      true,
      "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Parental Controls\\Users\\S-1-5-21-1001\r\n",
      ""
    ));
  }

  #[test]
  fn rate_limiter_allows_three_per_hour_then_blocks_until_window_slides() {
    let limiter = RateLimiter::new();
    let t0 = Utc::now();
    assert!(limiter.check_and_record(t0).is_ok());
    assert!(limiter.check_and_record(t0 + Duration::minutes(10)).is_ok());
    assert!(limiter.check_and_record(t0 + Duration::minutes(20)).is_ok());
    assert_eq!(
      limiter.check_and_record(t0 + Duration::minutes(30)),
      Err(BlockedReason::RateLimited)
    );
    // Once first run ages past 60 minutes, a new run succeeds.
    assert!(limiter.check_and_record(t0 + Duration::minutes(61)).is_ok());
  }
}
