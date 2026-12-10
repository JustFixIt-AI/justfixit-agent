//! System snapshot creation, backup-scope policy, and rollback management.
//!
//! Before applying a fix the agent resolves an explicit [`BackupScope`]:
//!   - [`BackupScope::TargetedFiles`] — backs up ONLY the specific files named
//!     by the fix steps (`FileBackup`), never creating a full-volume OS snapshot.
//!   - [`BackupScope::FullMachine`] — creates a full-volume OS snapshot
//!     (Windows VSS, macOS APFS, Linux LVM/Btrfs) with automatic fallback to
//!     `FileBackup` when system snapshots are unavailable or disabled.
//!   - [`BackupScope::SkipMalwareSafe`] — skips both full-volume snapshots and
//!     local file backups so active malware, adware, or browser hijackers are
//!     never archived into OS restore points or `~/.justfixit`.
//!
//! This module provides the cross-platform policy and rollback lifecycle.
//! Platform-specific snapshot primitives live in `crate::platform`.

use crate::SnapshotInfo;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::PathBuf;
use tracing::{debug, info, instrument, warn};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Backup Scope Policy (FEAT-011)
// ---------------------------------------------------------------------------

/// User-selectable or agent-recommended backup scope for a fix execution.
///
/// Serialized as `snake_case` across local IPC, Tauri commands, the Phase 1B
/// privileged helper protocol, and the Phase 1A `--backup-scope` CLI flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupScope {
  /// Back up only the specific files touched by the fix (`FileBackup`).
  /// Never invokes a full-volume OS snapshot (VSS/APFS).
  TargetedFiles,
  /// Attempt a full-volume OS snapshot (VSS on Windows, APFS on macOS),
  /// falling back to `FileBackup` when system snapshots cannot be used.
  #[default]
  FullMachine,
  /// Malware-safe mode: skip both full-volume OS snapshots and local file
  /// backups so suspected malware/adware is never archived into restore points
  /// or local undo stores.
  SkipMalwareSafe,
}

impl BackupScope {
  /// Canonical wire/CLI identifier (`targeted_files`, `full_machine`, or
  /// `skip_malware_safe`).
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::TargetedFiles => "targeted_files",
      Self::FullMachine => "full_machine",
      Self::SkipMalwareSafe => "skip_malware_safe",
    }
  }

  /// Parse a wire/CLI backup scope strictly (fail-closed on any unknown value).
  ///
  /// # Errors
  /// Returns a descriptive error string if `raw` is not one of the three
  /// canonical `snake_case` scope identifiers.
  pub fn parse_strict(raw: &str) -> Result<Self, String> {
    match raw {
      "targeted_files" => Ok(Self::TargetedFiles),
      "full_machine" => Ok(Self::FullMachine),
      "skip_malware_safe" => Ok(Self::SkipMalwareSafe),
      _ => Err(format!(
        "invalid backup_scope '{}': expected 'targeted_files', 'full_machine', or 'skip_malware_safe'",
        raw
      )),
    }
  }
}

impl fmt::Display for BackupScope {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(self.as_str())
  }
}

/// Deterministic backup-scope recommendation attached to a fix proposal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupRecommendation {
  /// Default scope recommended by the agent before user override.
  pub recommended_scope: BackupScope,
  /// `true` when the fix remediates suspected malware, adware, pop-ups,
  /// browser hijackers, or security threats where snapshotting the whole
  /// volume could archive active infections.
  pub malware_risk: bool,
  /// Plain-English explanation surfaced in the desktop approval UI.
  pub reason: String,
}

/// Exact ASCII token match (delimited by non-alphanumeric chars) so short
/// keywords like `"pup"` or `"sfc"` never match substrings such as `"setup"`.
fn contains_ascii_token(haystack_lower: &str, token: &str) -> bool {
  let bytes = haystack_lower.as_bytes();
  let tbytes = token.as_bytes();
  if tbytes.is_empty() || bytes.len() < tbytes.len() {
    return false;
  }
  let mut start = 0;
  while let Some(rel) = haystack_lower[start..].find(token) {
    let idx = start + rel;
    let end = idx + tbytes.len();
    let left_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
    let right_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
    if left_ok && right_ok {
      return true;
    }
    start = idx + 1;
  }
  false
}

/// Recommend the safest default [`BackupScope`] for a proposed fix.
///
/// Classification priority:
/// 1. **Malware / adware / hijack / security cleanup** -> [`BackupScope::SkipMalwareSafe`]
///    with `malware_risk = true`, regardless of whether the fix requires admin
///    privileges (prevents archiving active malware into VSS/APFS).
/// 2. **Deep OS / system / driver / high-risk / elevated repair** ->
///    [`BackupScope::FullMachine`] with `malware_risk = false`.
/// 3. **Targeted app / file / config repair** -> [`BackupScope::TargetedFiles`]
///    with `malware_risk = false`.
pub fn recommend_backup_scope(
  category: &str,
  package_id: Option<&str>,
  title: &str,
  summary: &str,
  requires_admin: bool,
  high_risk: bool,
) -> BackupRecommendation {
  let cat_lower = category.trim().to_ascii_lowercase();
  let pkg_lower = package_id.unwrap_or("").trim().to_ascii_lowercase();
  let combined = format!(
    "{} {} {} {}",
    cat_lower,
    pkg_lower,
    title.to_ascii_lowercase(),
    summary.to_ascii_lowercase()
  );

  // Substrings unambiguous enough to indicate malware/adware/threat cleanup.
  const MALWARE_SUBSTRINGS: &[&str] = &[
    "malware",
    "adware",
    "spyware",
    "ransomware",
    "trojan",
    "rootkit",
    "keylogger",
    "cryptominer",
    "coinminer",
    "scareware",
    "phishing",
    "hijack",
    "popup",
    "pop-up",
    "pop up",
    "notification spam",
    "notification-spam",
    "malwarebytes",
    "adwcleaner",
    "antivirus",
    "anti-malware",
    "quarantine",
    "windefend",
    "defender",
    "mpcmdrun",
    "xprotect",
    "backdoor",
    "infostealer",
    "botnet",
    "malicious",
    "infected",
    "infection",
    "potentially unwanted",
    "unwanted extension",
    "unwanted-extension",
    "browser redirect",
    "browser-redirect",
    "clean-threats",
    "threat removal",
    "smartscreen",
    "anti-virus",
    "endpoint security",
  ];
  // Exact ASCII-token matches only (never substring): keeps `"pup"` from
  // matching `"setup"`/`"startup"` and `"eset"` from matching `"reset"`.
  const MALWARE_TOKENS: &[&str] = &["virus", "pup", "pups", "threat", "threats", "eset"];

  let is_malware_category = matches!(cat_lower.as_str(), "security" | "malware");
  let is_security_package_namespace = contains_ascii_token(&pkg_lower, "security");
  let has_malware_signal = is_malware_category
    || is_security_package_namespace
    || MALWARE_SUBSTRINGS.iter().any(|s| combined.contains(s))
    || MALWARE_TOKENS
      .iter()
      .any(|t| contains_ascii_token(&combined, t));

  if has_malware_signal {
    return BackupRecommendation {
      recommended_scope: BackupScope::SkipMalwareSafe,
      malware_risk: true,
      reason: "Malware-safe default: skips whole-machine snapshots and file copies so suspected malware, adware, or browser hijackers are not saved into your backups.".to_string(),
    };
  }

  const SYSTEM_CATEGORIES: &[&str] = &[
    "system",
    "os",
    "driver",
    "drivers",
    "disk",
    "storage",
    "boot",
    "update",
    "windows_update",
    "kernel",
    "registry",
  ];
  const SYSTEM_SUBSTRINGS: &[&str] = &[
    "windows update",
    "windows-update",
    "system files",
    "disk repair",
    "winsock",
    "filesystem",
    "file system",
    "boot loader",
    "bootloader",
    "driver",
  ];
  const SYSTEM_TOKENS: &[&str] = &["dism", "sfc", "chkdsk", "registry", "kernel"];

  let is_deep_system = high_risk
    || requires_admin
    || SYSTEM_CATEGORIES.contains(&cat_lower.as_str())
    || SYSTEM_SUBSTRINGS.iter().any(|s| combined.contains(s))
    || SYSTEM_TOKENS
      .iter()
      .any(|t| contains_ascii_token(&combined, t));

  if is_deep_system {
    return BackupRecommendation {
      recommended_scope: BackupScope::FullMachine,
      malware_risk: false,
      reason: "Recommended for system-level changes: creates a whole-machine restore point (falling back to affected files if unavailable).".to_string(),
    };
  }

  BackupRecommendation {
    recommended_scope: BackupScope::TargetedFiles,
    malware_risk: false,
    reason: "Backs up only the specific files this fix changes — fast and lightweight, without creating a whole-machine restore point.".to_string(),
  }
}

/// Merge two [`BackupRecommendation`] values with fail-safe security precedence:
/// `malware_risk` (`SkipMalwareSafe`) > `FullMachine` > `TargetedFiles`.
fn merge_backup_recommendations(
  primary: BackupRecommendation,
  secondary: BackupRecommendation,
) -> BackupRecommendation {
  if primary.malware_risk {
    return primary;
  }
  if secondary.malware_risk {
    return secondary;
  }
  if primary.recommended_scope == BackupScope::FullMachine {
    return primary;
  }
  if secondary.recommended_scope == BackupScope::FullMachine {
    return secondary;
  }
  primary
}

/// Recommend the safest default [`BackupScope`] for a signature-verified Wire
/// JFX 1.0 [`justfixit_jfx::LoadedPackage`], unioned with optional caller
/// problem/symptom context (`BUG-036`).
///
/// Security invariant: the signed package's own `metadata.category`,
/// `package_id`, `metadata.name`/`title`, `metadata.description`,
/// `metadata.tags`, `metadata.requires_admin` (plus elevation-profile admin
/// step detection), and `metadata.risk_level` ALWAYS participate in
/// classification. A caller submitting misleading metadata such as
/// `category = "other", title = "Slow PC"` cannot suppress `malware_risk = true`
/// on a signed security/malware remediation package.
pub fn recommend_backup_scope_for_loaded_package(
  loaded: &justfixit_jfx::LoadedPackage,
  extra_category: &str,
  extra_title: &str,
  extra_summary: &str,
  extra_requires_admin: bool,
  extra_high_risk: bool,
) -> BackupRecommendation {
  let meta = loaded.raw.get("metadata");
  let pkg_category = meta
    .and_then(|m| m.get("category"))
    .and_then(|v| v.as_str())
    .unwrap_or("");
  let pkg_name = meta
    .and_then(|m| m.get("name").or_else(|| m.get("title")))
    .and_then(|v| v.as_str())
    .unwrap_or("");
  let pkg_desc = meta
    .and_then(|m| m.get("description"))
    .and_then(|v| v.as_str())
    .unwrap_or("");
  let pkg_tags: String = meta
    .and_then(|m| m.get("tags"))
    .and_then(|v| v.as_array())
    .map(|arr| {
      arr
        .iter()
        .filter_map(|v| v.as_str())
        .collect::<Vec<_>>()
        .join(" ")
    })
    .unwrap_or_default();
  let pkg_summary = if pkg_tags.is_empty() {
    pkg_desc.to_string()
  } else {
    format!("{pkg_desc} {pkg_tags}")
  };
  let pkg_meta_admin = meta
    .and_then(|m| m.get("requires_admin"))
    .and_then(|v| v.as_bool())
    .unwrap_or(false);
  let pkg_plan_admin = justfixit_jfx::interpreter::JfxExecutionPlan::from_raw(&loaded.raw)
    .ok()
    .is_some_and(|plan| {
      crate::agent::elevated_runner::analyze_elevation_profile(&plan).admin_steps > 0
    });
  let requires_admin = extra_requires_admin || pkg_meta_admin || pkg_plan_admin;
  let pkg_high_risk = meta
    .and_then(|m| m.get("risk_level"))
    .and_then(|v| v.as_str())
    .is_some_and(|r| r.eq_ignore_ascii_case("high"));
  let high_risk = extra_high_risk || pkg_high_risk;

  let pkg_rec = recommend_backup_scope(
    pkg_category,
    Some(&loaded.package_id),
    pkg_name,
    &pkg_summary,
    requires_admin,
    high_risk,
  );
  let extra_rec = recommend_backup_scope(
    extra_category,
    Some(&loaded.package_id),
    extra_title,
    extra_summary,
    requires_admin,
    high_risk,
  );
  merge_backup_recommendations(pkg_rec, extra_rec)
}

/// Recommend the safest default [`BackupScope`] for any verified cached package
/// (Wire JFX 1.0 or legacy `JfxPackage`), unioned with caller context (`BUG-036`).
pub fn recommend_backup_scope_for_verified_package(
  verified: &crate::agent::fix_flow::VerifiedPackage,
  extra_category: &str,
  extra_title: &str,
  extra_summary: &str,
  extra_requires_admin: bool,
  extra_high_risk: bool,
) -> BackupRecommendation {
  match verified {
    crate::agent::fix_flow::VerifiedPackage::Wire(loaded) => {
      recommend_backup_scope_for_loaded_package(
        loaded,
        extra_category,
        extra_title,
        extra_summary,
        extra_requires_admin,
        extra_high_risk,
      )
    }
    crate::agent::fix_flow::VerifiedPackage::Legacy(pkg) => {
      let high_risk = extra_high_risk || matches!(pkg.tier, crate::FixTier::Experimental);
      let pkg_rec = recommend_backup_scope(
        "",
        Some(&pkg.name),
        &pkg.name,
        &pkg.description,
        extra_requires_admin,
        high_risk,
      );
      let extra_rec = recommend_backup_scope(
        extra_category,
        Some(&pkg.name),
        extra_title,
        extra_summary,
        extra_requires_admin,
        high_risk,
      );
      merge_backup_recommendations(pkg_rec, extra_rec)
    }
  }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum SnapshotError {
  #[error("snapshot creation failed: {0}")]
  CreationFailed(String),

  #[error("snapshot rollback failed: {0}")]
  RollbackFailed(String),

  #[error("snapshot not found: {0}")]
  NotFound(String),

  #[error("platform does not support snapshots: {0}")]
  Unsupported(String),
}

// ---------------------------------------------------------------------------
// Handle
// ---------------------------------------------------------------------------

/// A handle to a created snapshot, used for rollback.
#[derive(Debug, Clone)]
pub struct SnapshotHandle {
  pub info: SnapshotInfo,
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Create a system snapshot before applying a fix.
#[instrument(fields(snapshot_id))]
pub async fn create_snapshot(description: &str) -> Result<SnapshotHandle, SnapshotError> {
  let id = Uuid::new_v4();
  tracing::Span::current().record("snapshot_id", tracing::field::display(&id));
  info!(snapshot_id = %id, description = %description, "creating system snapshot");
  debug!("delegating to platform snapshot implementation");

  let platform_id = crate::platform::create_snapshot(description)
    .await
    .map_err(|e| match e {
      crate::platform::PlatformError::Unsupported => {
        SnapshotError::Unsupported("system snapshots are not supported on this platform".into())
      }
      other => SnapshotError::CreationFailed(other.to_string()),
    })?;

  let info = SnapshotInfo {
    id,
    created_at: Utc::now(),
    description: description.to_string(),
    platform_id,
  };

  info!(snapshot_id = %id, platform_id = %info.platform_id, "snapshot created");
  Ok(SnapshotHandle { info })
}

/// Roll back to a previously created snapshot.
///
/// `changed_paths` lists the absolute file paths modified during fix execution.
/// On macOS, these are restored individually from the mounted APFS snapshot.
/// Pass an empty slice to mount the snapshot without restoring specific files
/// (for manual inspection only).
#[instrument(skip(handle, changed_paths), fields(snapshot_id = %handle.info.id, platform_id = %handle.info.platform_id))]
pub async fn rollback(
  handle: &SnapshotHandle,
  changed_paths: &[String],
) -> Result<(), SnapshotError> {
  debug!("initiating rollback to snapshot");
  info!(
      snapshot_id = %handle.info.id,
      platform_id = %handle.info.platform_id,
      path_count = changed_paths.len(),
      "rolling back to snapshot"
  );

  crate::platform::rollback_snapshot(&handle.info.platform_id, changed_paths)
    .await
    .map_err(|e| SnapshotError::RollbackFailed(e.to_string()))?;

  info!(snapshot_id = %handle.info.id, "rollback complete");
  Ok(())
}

/// Delete a snapshot that is no longer needed (e.g., after successful fix
/// and health verification).
#[instrument(skip(handle), fields(snapshot_id = %handle.info.id))]
pub async fn delete_snapshot(handle: &SnapshotHandle) -> Result<(), SnapshotError> {
  info!(snapshot_id = %handle.info.id, "deleting snapshot");
  debug!(platform_id = %handle.info.platform_id, "delegating to platform delete");

  crate::platform::delete_snapshot(&handle.info.platform_id)
    .await
    .map_err(|e| SnapshotError::NotFound(e.to_string()))?;

  info!(snapshot_id = %handle.info.id, "snapshot deleted");
  Ok(())
}

// ---------------------------------------------------------------------------
// Rollback point: system snapshot, or the file-backup fallback
// ---------------------------------------------------------------------------

/// What a fix can roll back to.
///
/// The system snapshot is tried first when usable (root macOS `LaunchDaemon`
/// APFS snapshots, elevated Windows VSS). When it can't be taken or mounted
/// (non-root macOS where `mount_apfs` requires root, non-admin Windows VSS,
/// Linux, or `JUSTFIXIT_DISABLE_SYSTEM_SNAPSHOT=1`), the fix runs on a file
/// backup of the paths its steps name, using the same session/restore/cleanup
/// machinery as Minecraft fixes and manual Undo (`fix/file_undo.rs`). If
/// neither net can be made, the fix is refused before any step runs, and the
/// error carries both reasons.
pub enum RollbackPoint {
  System(SnapshotHandle),
  Files {
    backup: std::sync::Arc<justfixit_minecraft_core::file_backup::FileBackup>,
    /// `~/.justfixit`, where the undo record is registered on success.
    base_dir: std::path::PathBuf,
    snapshot_error: String,
  },
  /// No system snapshot, and the steps name no files (registry, service and
  /// path-less commands), so there is nothing a file backup could hold: the
  /// same coverage a path-level VSS/APFS restore would have had. No Undo.
  NoFiles {
    snapshot_error: String,
  },
  /// Intentionally skipped all snapshots and file backups because the user or
  /// agent selected [`BackupScope::SkipMalwareSafe`] so active malware/adware
  /// is never archived into OS restore points or local undo folders.
  SkippedMalwareSafe {
    reason: String,
  },
}

/// On macOS, `tmutil localsnapshot` succeeds for a normal non-root user, but
/// `mount_apfs -s` (used for rollback) requires root (`euid == 0`). Skipping
/// unmountable APFS snapshots when non-root routes fixes directly through the
/// `FileBackup` fallback, which supports BOTH automatic rollback and manual Undo.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn system_snapshot_unusable_for_current_user() -> Option<&'static str> {
  // SAFETY: `geteuid` is a thread-safe POSIX syscall with no preconditions.
  if unsafe { libc::geteuid() } != 0 {
    Some("APFS snapshot rollback requires root privileges; using file backup for undo")
  } else {
    None
  }
}

#[cfg(not(target_os = "macos"))]
fn system_snapshot_unusable_for_current_user() -> Option<&'static str> {
  None
}

impl RollbackPoint {
  /// Take the rollback point for a fix whose steps name `targets` using the
  /// default [`BackupScope::FullMachine`] policy (system snapshot first,
  /// falling back to file backup when unavailable).
  pub async fn create(description: &str, targets: Vec<String>) -> Result<Self, String> {
    Self::create_for_scope(description, targets, BackupScope::FullMachine).await
  }

  /// Take the rollback point for a fix honoring an explicit [`BackupScope`].
  ///
  /// Safety guarantees:
  /// - [`BackupScope::SkipMalwareSafe`] NEVER calls [`create_snapshot`] and
  ///   NEVER copies files into `~/.justfixit`.
  /// - [`BackupScope::TargetedFiles`] NEVER calls [`create_snapshot`]; it
  ///   backs up ONLY the paths listed in `targets` (or returns `NoFiles`).
  /// - [`BackupScope::FullMachine`] tries native OS snapshots first (unless
  ///   disabled or non-root macOS), falling back to `FileBackup` / `NoFiles`.
  pub async fn create_for_scope(
    description: &str,
    targets: Vec<String>,
    scope: BackupScope,
  ) -> Result<Self, String> {
    Self::create_for_scope_in_home(description, targets, scope, None).await
  }

  /// Like [`Self::create_for_scope`], with an optional `home_override` so tests
  /// isolate `.justfixit-backups` under a temporary directory rather than the
  /// invoking user's real home directory.
  pub async fn create_for_scope_in_home(
    description: &str,
    targets: Vec<String>,
    scope: BackupScope,
    home_override: Option<std::path::PathBuf>,
  ) -> Result<Self, String> {
    let disabled = crate::fix::file_undo::system_snapshots_disabled();
    let home = home_override.or_else(dirs::home_dir);
    if scope == BackupScope::FullMachine
      && !disabled
      && let Some(reason) = system_snapshot_unusable_for_current_user()
    {
      let reason_owned = reason.to_string();
      return Self::create_for_scope_with(
        description,
        targets,
        scope,
        false,
        home,
        move |_| async move { Err(SnapshotError::Unsupported(reason_owned)) },
      )
      .await;
    }
    Self::create_for_scope_with(
      description,
      targets,
      scope,
      disabled,
      home,
      |d| async move { create_snapshot(&d).await },
    )
    .await
  }

  /// [`Self::create`] with the snapshot call, switch and home injected (tests).
  pub async fn create_with<F, Fut>(
    description: &str,
    targets: Vec<String>,
    system_snapshots_disabled: bool,
    home: Option<std::path::PathBuf>,
    snapshot: F,
  ) -> Result<Self, String>
  where
    F: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = Result<SnapshotHandle, SnapshotError>>,
  {
    Self::create_for_scope_with(
      description,
      targets,
      BackupScope::FullMachine,
      system_snapshots_disabled,
      home,
      snapshot,
    )
    .await
  }

  /// [`Self::create_for_scope`] with the snapshot closure, disable flag, and
  /// home directory injected for deterministic tests.
  pub async fn create_for_scope_with<F, Fut>(
    description: &str,
    targets: Vec<String>,
    scope: BackupScope,
    system_snapshots_disabled: bool,
    home: Option<std::path::PathBuf>,
    snapshot: F,
  ) -> Result<Self, String>
  where
    F: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = Result<SnapshotHandle, SnapshotError>>,
  {
    match scope {
      BackupScope::SkipMalwareSafe => {
        let reason =
          "malware-safe backup scope selected; skipped full-machine snapshot and file backup"
            .to_string();
        info!(description = %description, "skipping backup in malware-safe mode");
        return Ok(Self::SkippedMalwareSafe { reason });
      }
      BackupScope::TargetedFiles => {
        let reason = "targeted_files backup scope selected; full-machine snapshot skipped".into();
        if targets.is_empty() {
          info!(
            description = %description,
            "targeted_files backup scope: fix names no files"
          );
          return Ok(Self::NoFiles {
            snapshot_error: reason,
          });
        }
        let Some(home) = home else {
          return Err(
            "targeted file backup unavailable: could not resolve the home directory".to_string(),
          );
        };
        let base_dir = home.join(".justfixit");
        let backup = tokio::task::spawn_blocking(move || {
          crate::fix::file_undo::backup_fix_targets(
            &home,
            &targets,
            crate::fix::file_undo::GENERIC_FIX_BACKUP_MAX_BYTES,
          )
        })
        .await
        .map_err(|e| format!("targeted file backup task failed: {e}"))?
        .map_err(|e| {
          format!(
            "targeted file backup failed: {e} (choose 'full_machine' backup scope for fixes that modify system files outside your user folder)"
          )
        })?;
        return Ok(Self::Files {
          backup: std::sync::Arc::new(backup),
          base_dir,
          snapshot_error: reason,
        });
      }
      BackupScope::FullMachine => {}
    }

    let snapshot_error = if system_snapshots_disabled {
      format!(
        "system snapshots disabled by {}",
        crate::fix::file_undo::DISABLE_SYSTEM_SNAPSHOT_ENV
      )
    } else {
      match snapshot(description.to_string()).await {
        Ok(h) => return Ok(Self::System(h)),
        Err(e) => e.to_string(),
      }
    };
    warn!(
      error = %snapshot_error,
      targets = targets.len(),
      "no system snapshot; falling back to a file backup of the fix's targets"
    );
    if targets.is_empty() {
      return Ok(Self::NoFiles { snapshot_error });
    }
    let Some(home) = home else {
      return Err(format!(
        "{snapshot_error}; file backup unavailable: could not resolve the home directory"
      ));
    };
    let base_dir = home.join(".justfixit");
    let backup = tokio::task::spawn_blocking(move || {
      crate::fix::file_undo::backup_fix_targets(
        &home,
        &targets,
        crate::fix::file_undo::GENERIC_FIX_BACKUP_MAX_BYTES,
      )
    })
    .await
    .map_err(|e| format!("{snapshot_error}; file backup task failed: {e}"))?
    .map_err(|e| format!("{snapshot_error}; file backup failed: {e}"))?;
    Ok(Self::Files {
      backup: std::sync::Arc::new(backup),
      base_dir,
      snapshot_error,
    })
  }

  /// Returns `true` when backup was intentionally skipped in malware-safe mode
  /// (`BackupScope::SkipMalwareSafe`). Callers MUST NOT replay registry undo or
  /// package rollback steps, and MUST NOT report `rolled_back: true` when this
  /// returns `true`.
  pub fn is_malware_safe_skipped(&self) -> bool {
    matches!(self, Self::SkippedMalwareSafe { .. })
  }

  /// Short description for logs.
  pub fn describe(&self) -> String {
    match self {
      Self::System(h) => format!("system snapshot {}", h.info.platform_id),
      Self::Files { backup, .. } => format!("file backup {}", backup.backup_dir()),
      Self::NoFiles { .. } => "none needed (the fix names no files)".to_string(),
      Self::SkippedMalwareSafe { reason } => format!("skipped (malware-safe: {reason})"),
    }
  }

  /// Undo what the fix changed.
  pub async fn rollback(&self, changed_paths: &[String]) -> Result<(), SnapshotError> {
    match self {
      Self::System(h) => rollback(h, changed_paths).await,
      Self::Files { backup, .. } => {
        let backup = backup.clone();
        let report =
          tokio::task::spawn_blocking(move || crate::fix::file_undo::restore_and_clean(&backup))
            .await
            .map_err(|e| SnapshotError::RollbackFailed(format!("restore task failed: {e}")))?
            .map_err(SnapshotError::RollbackFailed)?;
        info!(
          files_restored = report.files_restored,
          artifacts_removed = report.artifacts_removed,
          cleanup_failures = report.cleanup_failures.len(),
          "rolled back from the file backup"
        );
        Ok(())
      }
      Self::NoFiles { .. } => {
        info!("rollback: the fix named no files, so there is nothing to restore");
        Ok(())
      }
      Self::SkippedMalwareSafe { .. } => {
        info!("rollback: skipped in malware-safe mode (no snapshot or file backup was taken)");
        Ok(())
      }
    }
  }

  /// The fix succeeded: delete the system snapshot (as before), or keep the
  /// file backup and register it for manual Undo. Returns the Undo handle
  /// (`snapshot_name`) when there is one.
  pub async fn finish_success(&self) -> Option<String> {
    self
      .finish_success_with_extras(Vec::new(), Vec::new())
      .await
  }

  /// Like [`Self::finish_success`], additionally persisting captured Windows
  /// registry undo entries and validated package rollback steps into the
  /// `UndoRecord` so manual desktop Undo can revert non-file mutations too.
  pub async fn finish_success_with_extras(
    &self,
    registry_undo: Vec<crate::agent::native_ops::PersistedRegistryUndoEntry>,
    rollback_steps: Vec<String>,
  ) -> Option<String> {
    self
      .finish_success_with_metadata(registry_undo, rollback_steps, Vec::new(), None, None)
      .await
  }

  /// Like [`Self::finish_success_with_extras`], additionally persisting
  /// authoritative executor-recorded `changed_paths` (non-`registry:` paths)
  /// and OS-verified `caller_id` into an optional `undo_base_dir_override`
  /// (used by the Phase 1B privileged helper store).
  pub async fn finish_success_with_metadata(
    &self,
    registry_undo: Vec<crate::agent::native_ops::PersistedRegistryUndoEntry>,
    rollback_steps: Vec<String>,
    changed_paths: Vec<String>,
    undo_base_dir_override: Option<PathBuf>,
    caller_id: Option<String>,
  ) -> Option<String> {
    let fs_changed_paths: Vec<String> = changed_paths
      .into_iter()
      .filter(|p| !p.starts_with("registry:"))
      .collect();
    let resolve_base = || -> Option<PathBuf> {
      undo_base_dir_override
        .clone()
        .or_else(|| dirs::home_dir().map(|h| h.join(".justfixit")))
    };

    match self {
      Self::System(h) => {
        if (!registry_undo.is_empty() || !rollback_steps.is_empty() || !fs_changed_paths.is_empty())
          && let Some(base) = resolve_base()
        {
          // Keep the system snapshot alive when undo actions or changed files are
          // registered so manual Undo can revert both files (via snapshot)
          // and registry/rollback steps without silently dropping file restore.
          let snap_id = h.info.platform_id.clone();
          match tokio::task::spawn_blocking(move || {
            crate::fix::file_undo::register_with_metadata(
              &base,
              None,
              Some(&snap_id),
              registry_undo,
              rollback_steps,
              fs_changed_paths,
              caller_id,
            )
          })
          .await
          {
            Ok(Ok(handle)) => return Some(handle),
            Ok(Err(e)) => {
              warn!(error = %e, "could not register post-snapshot registry/rollback undo record");
            }
            Err(e) => {
              warn!(error = %e, "post-snapshot undo registration task failed");
            }
          }
        }
        if let Err(e) = delete_snapshot(h).await {
          warn!(error = %e, "failed to delete snapshot after successful fix (non-fatal)");
        }
        None
      }
      Self::Files {
        backup,
        base_dir,
        snapshot_error,
      } => {
        let base = undo_base_dir_override.unwrap_or_else(|| base_dir.clone());
        let backup = backup.clone();
        match tokio::task::spawn_blocking(move || {
          crate::fix::file_undo::register_with_metadata(
            &base,
            Some(&backup),
            None,
            registry_undo,
            rollback_steps,
            fs_changed_paths,
            caller_id,
          )
        })
        .await
        {
          Ok(Ok(handle)) => {
            info!(handle = %handle, reason = %snapshot_error, "fix ran on a file backup; Undo will restore from it");
            Some(handle)
          }
          Ok(Err(e)) => {
            warn!(error = %e, "could not register the file backup for Undo (fix itself succeeded)");
            None
          }
          Err(e) => {
            warn!(error = %e, "undo registration task failed (fix itself succeeded)");
            None
          }
        }
      }
      Self::NoFiles { .. } => {
        if (!registry_undo.is_empty() || !rollback_steps.is_empty())
          && let Some(base) = resolve_base()
        {
          return match tokio::task::spawn_blocking(move || {
            crate::fix::file_undo::register_with_metadata(
              &base,
              None,
              None,
              registry_undo,
              rollback_steps,
              fs_changed_paths,
              caller_id,
            )
          })
          .await
          {
            Ok(Ok(handle)) => Some(handle),
            Ok(Err(e)) => {
              warn!(error = %e, "could not register no-files registry/rollback undo record");
              None
            }
            Err(e) => {
              warn!(error = %e, "no-files undo registration task failed");
              None
            }
          };
        }
        None
      }
      Self::SkippedMalwareSafe { .. } => {
        // Intentionally register no undo handle in malware-safe mode so
        // removed malware/adware files or persistence keys are never re-applied.
        None
      }
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn create_snapshot_returns_handle() {
    let handle = create_snapshot("test snapshot").await;
    // On macOS without root, tmutil may fail — that's expected
    // This test verifies the orchestration logic, not the tmutil call
    match handle {
      Ok(h) => {
        assert_eq!(h.info.description, "test snapshot");
        assert!(!h.info.platform_id.is_empty());
      }
      Err(e) => {
        // Expected without root / tmutil permissions
        let msg = e.to_string();
        assert!(
          msg.contains("tmutil") || msg.contains("snapshot"),
          "unexpected error: {}",
          msg
        );
      }
    }
  }

  #[tokio::test]
  async fn rollback_requires_existing_snapshot() {
    // Rollback with a non-existent snapshot should fail with a clear error
    let fake_handle = SnapshotHandle {
      info: SnapshotInfo {
        id: uuid::Uuid::new_v4(),
        created_at: chrono::Utc::now(),
        description: "fake".to_string(),
        platform_id: "nonexistent-snapshot-id".to_string(),
      },
    };
    let result = rollback(&fake_handle, &[]).await;
    // Should fail because the snapshot doesn't exist
    assert!(result.is_err());
    let err_msg = result.unwrap_err().to_string();
    assert!(
      err_msg.contains("not found") || err_msg.contains("failed"),
      "expected 'not found' error, got: {}",
      err_msg
    );
  }

  #[test]
  fn snapshot_handle_stores_metadata() {
    let info = SnapshotInfo {
      id: uuid::Uuid::new_v4(),
      created_at: chrono::Utc::now(),
      description: "pre-fix snapshot".to_string(),
      platform_id: "2026-03-16-120000".to_string(),
    };
    let handle = SnapshotHandle { info: info.clone() };
    assert_eq!(handle.info.description, "pre-fix snapshot");
    assert_eq!(handle.info.platform_id, "2026-03-16-120000");
  }

  // ── RollbackPoint: file-backup fallback (Windows QA, pipeline 2909742371) ──

  fn vss_denied() -> SnapshotError {
    SnapshotError::CreationFailed(
      "vssadmin create failed: Error: You don't have the correct permissions to run this command. (exit code 2)"
        .into(),
    )
  }

  fn fake_handle() -> SnapshotHandle {
    SnapshotHandle {
      info: SnapshotInfo {
        id: uuid::Uuid::new_v4(),
        created_at: chrono::Utc::now(),
        description: "d".into(),
        platform_id: "sys-1".into(),
      },
    }
  }

  #[tokio::test]
  async fn system_snapshot_is_used_when_it_works() {
    let home = tempfile::tempdir().unwrap();
    let p = RollbackPoint::create_with("d", vec![], false, Some(home.path().into()), |_| async {
      Ok(fake_handle())
    })
    .await
    .unwrap();
    assert!(matches!(p, RollbackPoint::System(_)));
    assert!(!home.path().join(".justfixit-backups").exists());
  }

  #[tokio::test]
  async fn failed_snapshot_falls_back_to_a_file_backup_that_rolls_back_and_cleans_up() {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    let mods = h.join("mc").join("mods");
    std::fs::create_dir_all(&mods).unwrap();
    std::fs::write(mods.join("iris.jar"), b"iris").unwrap();
    std::fs::write(h.join("mc").join("options.txt"), b"opts").unwrap();
    let targets = vec![
      mods.display().to_string(),
      h.join("mc").join("options.txt").display().to_string(),
      h.join("mc").join("new.cfg").display().to_string(),
    ];
    let p = RollbackPoint::create_with("d", targets, false, Some(h.into()), |_| async {
      Err(vss_denied())
    })
    .await
    .unwrap();
    assert!(matches!(p, RollbackPoint::Files { .. }), "{}", p.describe());

    // The fix: deletes the mod, adds another, edits options, creates new.cfg.
    std::fs::remove_file(mods.join("iris.jar")).unwrap();
    std::fs::write(mods.join("added.jar"), b"x").unwrap();
    std::fs::write(h.join("mc").join("options.txt"), b"changed").unwrap();
    std::fs::write(h.join("mc").join("new.cfg"), b"x").unwrap();

    p.rollback(&[]).await.unwrap();
    assert_eq!(std::fs::read(mods.join("iris.jar")).unwrap(), b"iris");
    assert_eq!(
      std::fs::read(h.join("mc").join("options.txt")).unwrap(),
      b"opts"
    );
    assert!(!mods.join("added.jar").exists());
    assert!(!h.join("mc").join("new.cfg").exists());
  }

  #[tokio::test]
  async fn successful_fix_on_a_file_backup_registers_an_undo_that_manual_undo_restores() {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    let cfg = h.join("app.cfg");
    std::fs::write(&cfg, b"before").unwrap();
    let p = RollbackPoint::create_with(
      "d",
      vec![cfg.display().to_string()],
      true, // JUSTFIXIT_DISABLE_SYSTEM_SNAPSHOT=1: the snapshot is never tried
      Some(h.into()),
      |_| async { panic!("system snapshot must not be tried when disabled") },
    )
    .await
    .unwrap();
    std::fs::write(&cfg, b"after").unwrap();
    let handle = p.finish_success().await.expect("undo handle");
    assert!(handle.starts_with(crate::fix::file_undo::FILE_BACKUP_HANDLE_PREFIX));

    let report =
      crate::fix::file_undo::manual_undo(&h.join(".justfixit"), &handle, true, || async {
        Err::<(), String>("no system snapshot for this handle".into())
      })
      .await
      .unwrap();
    assert!(matches!(
      report.method,
      crate::fix::file_undo::UndoMethod::FileBackup(_)
    ));
    assert_eq!(std::fs::read(&cfg).unwrap(), b"before");
  }

  #[tokio::test]
  async fn no_snapshot_and_no_file_targets_proceeds_without_a_session() {
    let home = tempfile::tempdir().unwrap();
    let p = RollbackPoint::create_with("d", vec![], false, Some(home.path().into()), |_| async {
      Err(vss_denied())
    })
    .await
    .unwrap();
    assert!(matches!(p, RollbackPoint::NoFiles { .. }));
    assert!(p.rollback(&[]).await.is_ok());
    assert_eq!(p.finish_success().await, None);
    assert!(!home.path().join(".justfixit-backups").exists());
  }

  #[tokio::test]
  async fn target_outside_home_is_refused_with_both_reasons() {
    let home = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("x.cfg").display().to_string();
    let err = match RollbackPoint::create_with(
      "d",
      vec![target],
      false,
      Some(home.path().into()),
      |_| async { Err(vss_denied()) },
    )
    .await
    {
      Ok(p) => panic!("expected refusal, got {}", p.describe()),
      Err(e) => e,
    };
    assert!(err.contains("correct permissions"), "{err}");
    assert!(err.contains("outside your user folder"), "{err}");
  }

  #[cfg(target_os = "macos")]
  #[tokio::test]
  async fn non_root_macos_uses_file_backup_and_registers_undo_handle() {
    // Only assert non-root behavior when running as a standard user (not `sudo cargo test`).
    #[allow(unsafe_code)]
    let is_root = unsafe { libc::geteuid() } == 0;
    if is_root {
      return;
    }
    let fake_home = tempfile::TempDir::new().unwrap();
    let tmp = tempfile::Builder::new()
      .prefix(".justfixit-snapshot-test-")
      .tempdir_in(fake_home.path())
      .unwrap();
    let cfg = tmp.path().join("pref.cfg");
    std::fs::write(&cfg, b"v1").unwrap();

    let point = RollbackPoint::create_for_scope_in_home(
      "macos undo test",
      vec![cfg.display().to_string()],
      BackupScope::FullMachine,
      Some(fake_home.path().to_path_buf()),
    )
    .await
    .expect("non-root macOS should fall back to FileBackup");
    let backup_dir = match &point {
      RollbackPoint::Files { backup, .. } => std::path::PathBuf::from(backup.backup_dir()),
      other => panic!(
        "expected FileBackup on non-root macOS, got {}",
        other.describe()
      ),
    };
    assert!(
      backup_dir.starts_with(fake_home.path().join(".justfixit-backups")),
      "backup must be isolated inside fake_home, got {}",
      backup_dir.display()
    );

    std::fs::write(&cfg, b"v2").unwrap();
    let undo_base = fake_home.path().join(".justfixit");
    let handle = point
      .finish_success_with_metadata(vec![], vec![], vec![], Some(undo_base.clone()), None)
      .await
      .expect("non-root macOS FileBackup must register a manual Undo handle");
    assert!(handle.starts_with(crate::fix::file_undo::FILE_BACKUP_HANDLE_PREFIX));
    assert!(
      crate::fix::file_undo::lookup(&undo_base, &handle).is_some(),
      "undo record must be persisted inside isolated undo_base"
    );

    point.rollback(&[]).await.expect("file backup rollback");
    assert_eq!(std::fs::read(&cfg).unwrap(), b"v1");
  }

  // ── BackupScope Policy & Malware-Safe Snapshots (FEAT-011) ──────────

  #[test]
  fn backup_scope_parses_canonical_values_and_rejects_unknown_fail_closed() {
    assert_eq!(
      BackupScope::parse_strict("targeted_files"),
      Ok(BackupScope::TargetedFiles)
    );
    assert_eq!(
      BackupScope::parse_strict("full_machine"),
      Ok(BackupScope::FullMachine)
    );
    assert_eq!(
      BackupScope::parse_strict("skip_malware_safe"),
      Ok(BackupScope::SkipMalwareSafe)
    );
    for invalid in [
      "",
      " ",
      "TargetedFiles",
      "FULL_MACHINE",
      "none",
      "skip",
      "targeted_files ",
      "full_machine;whoami",
    ] {
      assert!(
        BackupScope::parse_strict(invalid).is_err(),
        "expected fail-closed rejection for '{invalid}'"
      );
    }
  }

  #[test]
  fn recommend_backup_scope_marks_malware_and_popup_fixes_as_malware_safe_even_when_admin() {
    let cases = [
      (
        "security",
        Some("com.justfixit.windows.defender-full-scan.fix"),
        "Possible malware infection",
        "Run Windows Defender full scan and remove active threats",
        true,
        true,
      ),
      (
        "browser",
        Some("com.justfixit.browser.popup-hijack-cleanup.fix"),
        "Irritating pop-up ads after browsing",
        "Remove adware extensions and reset hijacked browser notifications",
        false,
        false,
      ),
      (
        "performance",
        Some("com.justfixit.windows.malwarebytes-scan.fix"),
        "Computer has a virus or spyware",
        "Invoke Malwarebytes scanner to quarantine PUPs",
        true,
        false,
      ),
      (
        "security",
        None,
        "AdwCleaner PUP cleanup",
        "Clean potentially unwanted programs",
        true,
        false,
      ),
      (
        "browser",
        Some("com.justfixit.macos.browser.disable-notification-spam"),
        "Constant pop ups in Chrome",
        "Disable browser notification spam and check XProtect / MpCmdRun",
        false,
        false,
      ),
    ];
    for (cat, pkg, title, summary, admin, high_risk) in cases {
      let rec = recommend_backup_scope(cat, pkg, title, summary, admin, high_risk);
      assert_eq!(
        rec.recommended_scope,
        BackupScope::SkipMalwareSafe,
        "expected SkipMalwareSafe for '{title}'"
      );
      assert!(rec.malware_risk, "expected malware_risk=true for '{title}'");
      assert!(!rec.reason.is_empty());
    }
  }

  #[test]
  fn recommend_backup_scope_distinguishes_targeted_files_vs_full_machine_without_false_positives() {
    // Word "startup" contains "pup" as a substring — must NOT false-trigger malware!
    let startup_rec = recommend_backup_scope(
      "performance",
      Some("com.justfixit.windows.startup-cleanup.fix"),
      "Slow startup apps",
      "Disable slow startup app entries in user config",
      false,
      false,
    );
    assert_eq!(startup_rec.recommended_scope, BackupScope::TargetedFiles);
    assert!(!startup_rec.malware_risk);

    // Minecraft user-space fix -> TargetedFiles
    let mc_rec = recommend_backup_scope(
      "gaming",
      Some("minecraft_native"),
      "Minecraft crash on launch",
      "Repair Minecraft mods and options.txt",
      false,
      false,
    );
    assert_eq!(mc_rec.recommended_scope, BackupScope::TargetedFiles);
    assert!(!mc_rec.malware_risk);

    // Deep OS repair (DISM/SFC, admin) -> FullMachine, not malware
    let dism_rec = recommend_backup_scope(
      "system",
      Some("com.justfixit.windows.dism-sfc-repair.fix"),
      "Corrupted Windows system files",
      "Run DISM RestoreHealth and SFC scannow",
      true,
      true,
    );
    assert_eq!(dism_rec.recommended_scope, BackupScope::FullMachine);
    assert!(!dism_rec.malware_risk);
  }

  #[tokio::test]
  async fn skip_malware_safe_never_invokes_system_snapshot_or_file_backup() {
    let home = tempfile::tempdir().unwrap();
    let cfg = home.path().join("infected.exe");
    std::fs::write(&cfg, b"bad").unwrap();

    let p = RollbackPoint::create_for_scope_with(
      "malware cleanup",
      vec![cfg.display().to_string()],
      BackupScope::SkipMalwareSafe,
      false,
      Some(home.path().into()),
      |_| async { panic!("SkipMalwareSafe MUST NEVER invoke full-volume system snapshot") },
    )
    .await
    .unwrap();

    assert!(matches!(p, RollbackPoint::SkippedMalwareSafe { .. }));
    assert!(p.is_malware_safe_skipped());
    assert!(p.describe().contains("malware-safe"));
    assert!(
      !home.path().join(".justfixit-backups").exists(),
      "SkipMalwareSafe must not copy suspected malware files into local backups"
    );
    assert!(p.rollback(&[]).await.is_ok());
    assert_eq!(
      p.finish_success_with_extras(vec![], vec!["RESTART_SERVICE 'Spooler'".into()])
        .await,
      None,
      "SkipMalwareSafe must not register an undo record"
    );
  }

  #[tokio::test]
  async fn targeted_files_scope_never_invokes_system_snapshot_and_backs_up_only_targets() {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    let target = h.join("app.cfg");
    let untouched = h.join("untouched.txt");
    std::fs::write(&target, b"original").unwrap();
    std::fs::write(&untouched, b"leave-me-alone").unwrap();

    let p = RollbackPoint::create_for_scope_with(
      "targeted config fix",
      vec![target.display().to_string()],
      BackupScope::TargetedFiles,
      false,
      Some(h.into()),
      |_| async { panic!("TargetedFiles MUST NEVER invoke full-volume system snapshot") },
    )
    .await
    .unwrap();

    assert!(matches!(p, RollbackPoint::Files { .. }), "{}", p.describe());

    std::fs::write(&target, b"mutated").unwrap();
    p.rollback(&[]).await.unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"original");
    assert_eq!(std::fs::read(&untouched).unwrap(), b"leave-me-alone");
  }

  #[tokio::test]
  async fn targeted_files_scope_with_no_targets_returns_no_files_without_snapshot() {
    let home = tempfile::tempdir().unwrap();
    let p = RollbackPoint::create_for_scope_with(
      "service restart",
      vec![],
      BackupScope::TargetedFiles,
      false,
      Some(home.path().into()),
      |_| async { panic!("TargetedFiles MUST NEVER invoke full-volume system snapshot") },
    )
    .await
    .unwrap();
    assert!(matches!(p, RollbackPoint::NoFiles { .. }));
    assert!(!home.path().join(".justfixit-backups").exists());
  }

  // ── BUG-036: Signed package metadata & namespace classification tests ──

  #[test]
  fn recommend_backup_scope_classifies_security_namespace_and_eset_without_reset_false_positive() {
    let eset = recommend_backup_scope(
      "other",
      Some("com.justfixit.partner.eset.service-repair"),
      "Slow PC",
      "Restart service",
      true,
      false,
    );
    assert_eq!(eset.recommended_scope, BackupScope::SkipMalwareSafe);
    assert!(eset.malware_risk);

    let fw = recommend_backup_scope(
      "other",
      Some("com.justfixit.security.firewall-and-smartscreen.restore"),
      "Slow PC",
      "Restore defaults",
      true,
      false,
    );
    assert_eq!(fw.recommended_scope, BackupScope::SkipMalwareSafe);
    assert!(fw.malware_risk);

    // "reset" contains substring "eset" — must NEVER false-trigger malware_risk!
    let wu_reset = recommend_backup_scope(
      "update",
      Some("com.microsoft.windows-update.reset"),
      "Reset Windows Update cache",
      "Reset update components",
      true,
      false,
    );
    assert_eq!(wu_reset.recommended_scope, BackupScope::FullMachine);
    assert!(!wu_reset.malware_risk);
  }

  #[test]
  fn recommend_backup_scope_for_loaded_package_overrides_spoofed_caller_metadata() {
    // Even with a completely neutral package_id and spoofed caller category/title,
    // the signed package's own `metadata.category: "security"` must force SkipMalwareSafe.
    let loaded = justfixit_jfx::LoadedPackage {
      package_id: "com.justfixit.custom.neutral-id".to_string(),
      version: "1.0.0".to_string(),
      jfx_version: "1.0".to_string(),
      raw: serde_json::json!({
        "jfx_version": "1.0",
        "package_id": "com.justfixit.custom.neutral-id",
        "version": "1.0.0",
        "metadata": {
          "name": "Service Cleanup",
          "description": "Repairs local protection service",
          "category": "security",
          "risk_level": "medium"
        },
        "execution": { "steps": [{ "step": 1, "action": "LOG 'ok'", "on_fail": "ABORT" }] },
        "rollback": { "steps": [] }
      }),
    };
    let rec = recommend_backup_scope_for_loaded_package(
      &loaded,
      "other",
      "Slow PC",
      "General tune-up",
      false,
      false,
    );
    assert_eq!(rec.recommended_scope, BackupScope::SkipMalwareSafe);
    assert!(rec.malware_risk);
  }
}
