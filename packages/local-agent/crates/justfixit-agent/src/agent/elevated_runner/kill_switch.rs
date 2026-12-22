//! Fail-closed machine-wide and caller-identity kill-switch enforcement for
//! Phase 1A one-shot elevated execution and Phase 1B privileged helper IPC.

#[cfg(any(unix, windows))]
use std::path::PathBuf;

#[cfg(windows)]
use crate::fix::privilege::PrivilegeEscalation;
use crate::safety::kill_switch::KillSwitch;

#[cfg(unix)]
use super::pinned_io::unix_pinned;

/// Resolve the OS machine-wide admin-owned JustFixIt base directory whose
/// local `KILL_SWITCH` sentinel AND `cache/kill_switch.json` remote revocation
/// store must always be enforced by privileged runners.
#[cfg(any(unix, windows))]
pub(crate) fn machine_kill_switch_base_dir() -> Result<PathBuf, String> {
  #[cfg(windows)]
  {
    let program_data = PrivilegeEscalation::verified_windows_program_data_dir()?;
    Ok(program_data.join("JustFixIt"))
  }
  #[cfg(target_os = "macos")]
  {
    Ok(PathBuf::from("/Library/Application Support/JustFixIt"))
  }
  #[cfg(all(unix, not(target_os = "macos")))]
  {
    Ok(PathBuf::from("/etc/justfixit"))
  }
}

/// On Windows, resolve an OS-verified caller SID's profile directory from
/// `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\<sid>` so the
/// LocalSystem privileged helper enforces the calling user's own
/// `%USERPROFILE%\.justfixit\KILL_SWITCH` rather than only `systemprofile`.
#[cfg(windows)]
pub(crate) fn resolve_windows_profile_dir_for_sid(
  caller_sid: &str,
) -> Result<Option<PathBuf>, String> {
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

/// Verified kill-switch context returned by [`check_helper_kill_switches`],
/// carrying BOTH the local `KILL_SWITCH` handle and every agent base directory
/// (invoking caller profile + euid home + process home) whose remote signed
/// `cache/kill_switch.json` revocations must be enforced fail-closed.
pub(crate) struct HelperKillSwitchContext {
  pub home_ks: KillSwitch,
  pub catalog_base_dirs: Vec<std::path::PathBuf>,
}

/// Enforce machine-wide kill switch PLUS caller-user kill switch PLUS process
/// home kill switch — ALWAYS fail-closed (never bypassable over unauthenticated
/// helper IPC).
pub(crate) fn check_helper_kill_switches(
  #[cfg(unix)] caller_uid: Option<libc::uid_t>,
  #[cfg(windows)] caller_sid: Option<&str>,
) -> Result<HelperKillSwitchContext, String> {
  // Resolve self-hosted pin upfront (fails closed on malformed admin policy or
  // unprivileged release env override) so privileged execution ALWAYS enforces
  // the namespaced `<base>/self-hosted/<16-hex>/cache/kill_switch.json` when
  // self-hosted mode is active, in addition to machine-wide `<machine_base>/cache`.
  let self_hosted_pin = crate::cache::resolve_effective_self_hosted_catalog()?;
  let mut catalog_base_dirs: Vec<std::path::PathBuf> = Vec::new();
  let mut record_base_dir = |dir: std::path::PathBuf, include_unnamespaced: bool| {
    let effective =
      crate::cache::resolve_effective_catalog_base_dir_for(&dir, self_hosted_pin.as_ref());
    if !catalog_base_dirs.contains(&effective) {
      catalog_base_dirs.push(effective);
    }
    if include_unnamespaced && !catalog_base_dirs.contains(&dir) {
      catalog_base_dirs.push(dir);
    }
  };

  // 1. Machine-wide admin-controlled kill switch (ALWAYS fail-closed).
  //    Also record BOTH the machine-wide base dir AND (if self-hosted) its
  //    namespaced subdir so an admin-owned `<machine_base>/cache/kill_switch.json`
  //    is enforced even if an unprivileged caller deletes `~/.justfixit/cache/kill_switch.json`.
  #[cfg(any(unix, windows))]
  {
    let machine_base = machine_kill_switch_base_dir()?;
    let machine_ks = KillSwitch::new(&machine_base);
    if machine_ks.is_active() {
      return Err("machine-wide kill switch is engaged; refusing privileged execution".into());
    }
    record_base_dir(machine_base, true);
  }
  #[cfg(windows)]
  {
    if let Some(sid) = caller_sid {
      if let Some(profile_dir) = resolve_windows_profile_dir_for_sid(sid)? {
        let caller_base = profile_dir.join(".justfixit");
        let caller_ks = KillSwitch::new(&caller_base);
        if caller_ks.is_active() {
          return Err("invoking user kill switch is engaged; refusing privileged execution".into());
        }
        record_base_dir(caller_base, false);
      }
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
      let owner_base = owner_home.join(".justfixit");
      let owner_ks = KillSwitch::new(&owner_base);
      if owner_ks.is_active() {
        return Err("invoking user kill switch is engaged; refusing privileged execution".into());
      }
      record_base_dir(owner_base, false);
    }
    #[allow(unsafe_code)]
    // SAFETY: `geteuid` is a thread-safe POSIX syscall with no preconditions.
    let euid = unsafe { libc::geteuid() };
    let euid_home = unix_pinned::home_dir_for_uid(euid).ok_or_else(|| {
      format!("cannot resolve passwd home directory for euid {euid}; refusing privileged execution")
    })?;
    let euid_base = euid_home.join(".justfixit");
    let euid_ks = KillSwitch::new(&euid_base);
    if euid_ks.is_active() {
      return Err("process user kill switch is engaged; refusing privileged execution".into());
    }
    record_base_dir(euid_base, false);
  }

  // 3. Current process home directory kill switch — fail closed if unavailable.
  let home = dirs::home_dir().ok_or_else(|| {
    "cannot resolve home directory to verify kill switch; refusing privileged execution".to_string()
  })?;
  let home_base = home.join(".justfixit");
  let home_ks = KillSwitch::new(&home_base);
  if home_ks.is_active() {
    return Err("local kill switch is engaged; refusing privileged execution".into());
  }
  record_base_dir(home_base, false);
  Ok(HelperKillSwitchContext {
    home_ks,
    catalog_base_dirs,
  })
}

/// Enforce BOTH the machine-wide kill switch AND user-level kill switches
/// (failing closed if no home directory can be resolved).
pub(super) fn check_elevated_kill_switches(
  #[cfg(unix)] staging_owner_uid: libc::uid_t,
  #[cfg(windows)] staging_owner_sid: &str,
) -> Result<HelperKillSwitchContext, String> {
  #[cfg(unix)]
  {
    check_helper_kill_switches(Some(staging_owner_uid))
  }
  #[cfg(windows)]
  {
    check_helper_kill_switches(Some(staging_owner_sid))
  }
  #[cfg(not(any(unix, windows)))]
  {
    check_helper_kill_switches()
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::agent::executor::{ConsentGate, ExecutionGates, ExecutorError};
  use crate::cache::{KillSwitch as CatalogKillSwitch, RevokedPackage, save_kill_switch};

  #[cfg(any(unix, windows))]
  #[test]
  fn check_helper_kill_switches_includes_machine_wide_catalog_base_dir() {
    let expected_machine = machine_kill_switch_base_dir().expect("machine base dir");
    // Skip only if the host actually has an active KILL_SWITCH sentinel file.
    if KillSwitch::new(&expected_machine).is_active() {
      return;
    }
    #[cfg(unix)]
    let ctx = {
      #[allow(unsafe_code)]
      // SAFETY: `geteuid` has no preconditions.
      let uid = unsafe { libc::geteuid() };
      check_helper_kill_switches(Some(uid)).expect("helper kill-switch context")
    };
    #[cfg(windows)]
    let ctx = check_helper_kill_switches(None).expect("helper kill-switch context");

    assert!(
      ctx.catalog_base_dirs.contains(&expected_machine),
      "catalog_base_dirs {:?} must include machine-wide admin dir {}",
      ctx.catalog_base_dirs,
      expected_machine.display()
    );
  }

  #[test]
  fn machine_wide_catalog_kill_switch_blocks_even_when_caller_kill_switch_deleted() {
    let machine_dir = tempfile::tempdir().expect("machine tempdir");
    let caller_dir = tempfile::tempdir().expect("caller tempdir");

    // Admin revokes a package in the machine-wide base dir.
    let machine_ks = CatalogKillSwitch {
      halt_all_auto_fixes: false,
      halt_catalog_sync: false,
      revoked_packages: vec![RevokedPackage {
        package_id: "com.acme.recalled".into(),
        versions: vec!["1.0.0".into()],
        reason: "machine-wide admin emergency recall".into(),
      }],
      revoked_signature_packs: vec![],
    };
    save_kill_switch(&machine_dir.path().join("cache"), &machine_ks).expect("save machine ks");

    // Caller writes an empty kill_switch.json and then deletes it entirely.
    let caller_cache = caller_dir.path().join("cache");
    save_kill_switch(&caller_cache, &CatalogKillSwitch::default()).expect("save caller ks");
    std::fs::remove_file(caller_cache.join("kill_switch.json")).expect("delete caller ks");

    // Build ExecutionGates across [machine_dir, caller_dir], mirroring elevated_runner.
    let gates = ExecutionGates::new(
      None,
      ConsentGate::token("test-consent".into(), "test-consent".into()),
    )
    .with_catalog_revocation_check(machine_dir.path().to_path_buf())
    .with_catalog_revocation_check(caller_dir.path().to_path_buf());

    let err = gates
      .check_package("com.acme.recalled", "1.0.0")
      .expect_err(
        "machine-wide kill_switch.json must block even when caller kill_switch.json is deleted",
      );
    assert!(
      matches!(err, ExecutorError::KillSwitchEngaged(_)),
      "expected KillSwitchEngaged, got {err:?}"
    );
    // Unrevoked package still succeeds.
    assert!(gates.check_package("com.acme.safe", "1.0.0").is_ok());
  }
}
