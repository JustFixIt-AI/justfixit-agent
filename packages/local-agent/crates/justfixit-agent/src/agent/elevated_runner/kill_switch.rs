//! Fail-closed machine-wide and caller-identity kill-switch enforcement for
//! Phase 1A one-shot elevated execution and Phase 1B privileged helper IPC.

#[cfg(unix)]
use std::path::Path;
#[cfg(any(unix, windows))]
use std::path::PathBuf;

#[cfg(windows)]
use crate::fix::privilege::PrivilegeEscalation;
use crate::safety::kill_switch::KillSwitch;

#[cfg(unix)]
use super::pinned_io::unix_pinned;

/// On Windows, resolve an OS-verified caller SID's profile directory from
/// `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\<sid>` so the
/// LocalSystem privileged helper enforces the calling user's own
/// `%USERPROFILE%\.justfixit\KILL_SWITCH` rather than only `systemprofile`.
#[cfg(windows)]
fn resolve_windows_profile_dir_for_sid(caller_sid: &str) -> Result<Option<PathBuf>, String> {
  // Built-in service accounts (`S-1-5-18`, `S-1-5-19`, `S-1-5-20`) do not carry
  // interactive desktop user kill switches beyond the machine-wide ProgramData switch.
  if matches!(caller_sid, "S-1-5-18" | "S-1-5-19" | "S-1-5-20") {
    return Ok(None);
  }
  use winreg::RegKey;
  use winreg::enums::HKEY_LOCAL_MACHINE;
  let key_path = format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{caller_sid}");
  let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
  let subkey = match hklm.open_subkey(&key_path) {
    Ok(k) => k,
    // Admin-only `ProfileList` has no entry for non-interactive service/test
    // accounts that never loaded a local Windows user profile.
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
    Err(e) => {
      return Err(format!(
        "cannot resolve ProfileList entry for caller SID '{caller_sid}': {e}"
      ));
    }
  };
  let raw_profile: String = subkey
    .get_value("ProfileImagePath")
    .map_err(|e| format!("cannot read ProfileImagePath for caller SID '{caller_sid}': {e}"))?;
  let trimmed = raw_profile.trim();
  if trimmed.is_empty() {
    return Err(format!(
      "empty ProfileImagePath for caller SID '{caller_sid}'"
    ));
  }
  let lower = trimmed.to_ascii_lowercase();
  let expanded = if lower.starts_with("%systemdrive%") {
    let rest = &trimmed["%systemdrive%".len()..];
    let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    format!("{sys_drive}{rest}")
  } else if lower.starts_with("%systemroot%") {
    let rest = &trimmed["%systemroot%".len()..];
    let sys_root = PrivilegeEscalation::verified_windows_root_dir()
      .map(|p| p.to_string_lossy().into_owned())
      .unwrap_or_else(|_| r"C:\Windows".to_string());
    format!("{sys_root}{rest}")
  } else {
    trimmed.to_string()
  };
  let path = PathBuf::from(&expanded);
  if !path.is_absolute() {
    return Err(format!(
      "non-absolute ProfileImagePath '{}' for caller SID '{caller_sid}'",
      path.display()
    ));
  }
  Ok(Some(path))
}

/// Enforce machine-wide kill switch PLUS caller-user kill switch PLUS process
/// home kill switch — ALWAYS fail-closed (never bypassable over unauthenticated
/// helper IPC).
pub(crate) fn check_helper_kill_switches(
  #[cfg(unix)] caller_uid: Option<libc::uid_t>,
  #[cfg(windows)] caller_sid: Option<&str>,
) -> Result<KillSwitch, String> {
  // 1. Machine-wide admin-controlled kill switch (ALWAYS fail-closed).
  #[cfg(windows)]
  {
    let program_data = PrivilegeEscalation::verified_windows_program_data_dir()?;
    let machine_ks = KillSwitch::new(&program_data.join("JustFixIt"));
    if machine_ks.is_active() {
      return Err("machine-wide kill switch is engaged; refusing privileged execution".into());
    }
    if let Some(sid) = caller_sid {
      if let Some(profile_dir) = resolve_windows_profile_dir_for_sid(sid)? {
        let caller_ks = KillSwitch::new(&profile_dir.join(".justfixit"));
        if caller_ks.is_active() {
          return Err("invoking user kill switch is engaged; refusing privileged execution".into());
        }
      }
    }
  }
  #[cfg(target_os = "macos")]
  {
    let machine_ks = KillSwitch::new(Path::new("/Library/Application Support/JustFixIt"));
    if machine_ks.is_active() {
      return Err("machine-wide kill switch is engaged; refusing privileged execution".into());
    }
  }
  #[cfg(all(unix, not(target_os = "macos")))]
  {
    let machine_ks = KillSwitch::new(Path::new("/etc/justfixit"));
    if machine_ks.is_active() {
      return Err("machine-wide kill switch is engaged; refusing privileged execution".into());
    }
  }

  // 2. Caller UID and effective UID passwd home kill switches on Unix (fail closed
  //    if `caller_uid` cannot be resolved in passwd!).
  #[cfg(unix)]
  {
    if let Some(uid) = caller_uid {
      let owner_home = unix_pinned::home_dir_for_uid(uid).ok_or_else(|| {
        format!(
          "cannot resolve passwd home directory for caller uid {uid}; refusing privileged execution"
        )
      })?;
      let owner_ks = KillSwitch::new(&owner_home.join(".justfixit"));
      if owner_ks.is_active() {
        return Err("invoking user kill switch is engaged; refusing privileged execution".into());
      }
    }
    #[allow(unsafe_code)]
    // SAFETY: `geteuid` is a thread-safe POSIX syscall with no preconditions.
    let euid = unsafe { libc::geteuid() };
    let euid_home = unix_pinned::home_dir_for_uid(euid).ok_or_else(|| {
      format!("cannot resolve passwd home directory for euid {euid}; refusing privileged execution")
    })?;
    let euid_ks = KillSwitch::new(&euid_home.join(".justfixit"));
    if euid_ks.is_active() {
      return Err("process user kill switch is engaged; refusing privileged execution".into());
    }
  }

  // 3. Current process home directory kill switch — fail closed if unavailable.
  let home = dirs::home_dir().ok_or_else(|| {
    "cannot resolve home directory to verify kill switch; refusing privileged execution".to_string()
  })?;
  let home_ks = KillSwitch::new(&home.join(".justfixit"));
  if home_ks.is_active() {
    return Err("local kill switch is engaged; refusing privileged execution".into());
  }
  Ok(home_ks)
}

/// Enforce BOTH the machine-wide kill switch AND user-level kill switches
/// (failing closed if no home directory can be resolved).
pub(super) fn check_elevated_kill_switches(
  #[cfg(unix)] staging_owner_uid: libc::uid_t,
) -> Result<KillSwitch, String> {
  #[cfg(unix)]
  {
    check_helper_kill_switches(Some(staging_owner_uid))
  }
  #[cfg(windows)]
  {
    check_helper_kill_switches(None)
  }
  #[cfg(not(any(unix, windows)))]
  {
    check_helper_kill_switches()
  }
}
