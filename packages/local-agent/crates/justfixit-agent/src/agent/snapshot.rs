//! System snapshot creation and management.
//!
//! Before every fix the agent creates a restore point via the platform's
//! native snapshot facility:
//!   - Windows: Volume Shadow Copy (VSS)
//!   - macOS: APFS snapshot
//!   - Linux: LVM/Btrfs snapshot
//!
//! This module provides a cross-platform abstraction. Real implementations
//! live in `crate::platform`; this module coordinates the lifecycle.

use crate::SnapshotInfo;
use chrono::Utc;
use std::path::PathBuf;
use tracing::{debug, info, instrument, warn};
use uuid::Uuid;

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
  /// Take the rollback point for a fix whose steps name `targets`.
  pub async fn create(description: &str, targets: Vec<String>) -> Result<Self, String> {
    let disabled = crate::fix::file_undo::system_snapshots_disabled();
    let home = dirs::home_dir();
    if !disabled && let Some(reason) = system_snapshot_unusable_for_current_user() {
      let reason_owned = reason.to_string();
      return Self::create_with(description, targets, false, home, move |_| async move {
        Err(SnapshotError::Unsupported(reason_owned))
      })
      .await;
    }
    Self::create_with(description, targets, disabled, home, |d| async move {
      create_snapshot(&d).await
    })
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

  /// Short description for logs.
  pub fn describe(&self) -> String {
    match self {
      Self::System(h) => format!("system snapshot {}", h.info.platform_id),
      Self::Files { backup, .. } => format!("file backup {}", backup.backup_dir()),
      Self::NoFiles { .. } => "none needed (the fix names no files)".to_string(),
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
    let home = dirs::home_dir().expect("home dir");
    let tmp = tempfile::Builder::new()
      .prefix(".justfixit-snapshot-test-")
      .tempdir_in(&home)
      .unwrap();
    let cfg = tmp.path().join("pref.cfg");
    std::fs::write(&cfg, b"v1").unwrap();

    let point = RollbackPoint::create("macos undo test", vec![cfg.display().to_string()])
      .await
      .expect("non-root macOS should fall back to FileBackup");
    let backup_dir = match &point {
      RollbackPoint::Files { backup, .. } => std::path::PathBuf::from(backup.backup_dir()),
      other => panic!(
        "expected FileBackup on non-root macOS, got {}",
        other.describe()
      ),
    };

    std::fs::write(&cfg, b"v2").unwrap();
    let handle = point
      .finish_success()
      .await
      .expect("non-root macOS FileBackup must register a manual Undo handle");
    assert!(handle.starts_with(crate::fix::file_undo::FILE_BACKUP_HANDLE_PREFIX));

    point.rollback(&[]).await.expect("file backup rollback");
    assert_eq!(std::fs::read(&cfg).unwrap(), b"v1");

    // Clean up test backup session and undo record under $HOME.
    let _ = std::fs::remove_dir_all(&backup_dir);
    let session_json = backup_dir.with_extension("session.json");
    let _ = std::fs::remove_file(&session_json);
    let undo_record = home
      .join(".justfixit")
      .join("undo")
      .join(format!("{handle}.json"));
    let _ = std::fs::remove_file(&undo_record);
  }
}
