//! macOS-specific platform implementation.
//!
//! Provides:
//!   - Service management via `launchctl`
//!   - APFS snapshot creation and rollback via `tmutil`
//!
//! Compile-gated with `#[cfg(target_os = "macos")]` in `mod.rs`.
//!
//! # Privilege requirements
//!
//! `tmutil localsnapshot` and `tmutil deletelocalsnapshots` may work without
//! root on some macOS versions, but `mount_apfs -s` (used for rollback)
//! always requires root. In production the agent runs as a LaunchDaemon
//! with root privileges. For development testing, use `sudo cargo test`
//! to exercise snapshot rollback paths.

use super::PlatformError;
use crate::{ServiceInfo, ServiceStatus};
use tracing::{info, warn};

// ---------------------------------------------------------------------------
// Service management
// ---------------------------------------------------------------------------

/// List macOS services via `launchctl list`.
pub fn list_services() -> Vec<ServiceInfo> {
  let output = std::process::Command::new("launchctl").arg("list").output();

  match output {
    Ok(o) if o.status.success() => {
      let text = String::from_utf8_lossy(&o.stdout);
      parse_launchctl_output(&text)
    }
    Ok(o) => {
      warn!(status = %o.status, "launchctl list failed");
      vec![]
    }
    Err(e) => {
      warn!(error = %e, "failed to run launchctl");
      vec![]
    }
  }
}

/// Check if a macOS service (launch daemon/agent) is running.
pub fn is_service_running(name: &str) -> bool {
  let output = std::process::Command::new("launchctl")
    .args(["list", name])
    .output();

  match output {
    Ok(o) => o.status.success(),
    _ => false,
  }
}

/// Validate a macOS launchd service label before passing to `/bin/launchctl`.
fn validate_macos_service_name(name: &str) -> Result<(), PlatformError> {
  if name.is_empty()
    || name.len() > 256
    || name.starts_with('-')
    || name.starts_with('/')
    || name.starts_with('.')
    || name.contains("..")
    || !name
      .chars()
      .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
  {
    return Err(PlatformError::ServiceFailed(format!(
      "invalid macOS service name: '{name}'"
    )));
  }
  Ok(())
}

/// Restart a macOS service via elevated `/bin/launchctl kickstart -k system/<name>`.
///
/// Uses [`crate::fix::privilege::PrivilegeEscalation::execute_argv_with_admin`]
/// so non-root desktop fixes prompt natively via `osascript` instead of failing
/// with `EPERM`, while root LaunchDaemon runs execute directly.
pub async fn restart_service(name: &str) -> Result<(), PlatformError> {
  validate_macos_service_name(name)?;
  info!(service = %name, "restarting macOS service");

  let args = vec![
    "kickstart".to_string(),
    "-k".to_string(),
    format!("system/{name}"),
  ];
  crate::fix::privilege::PrivilegeEscalation::execute_argv_with_admin(
    "/bin/launchctl",
    &args,
    &format!("Restart macOS service {name}"),
  )
  .await
  .map_err(|e| {
    PlatformError::ServiceFailed(format!("launchctl kickstart failed for {name}: {e}"))
  })?;

  Ok(())
}

// ---------------------------------------------------------------------------
// APFS Snapshots
// ---------------------------------------------------------------------------

/// Absolute path to macOS `tmutil` binary (never rely on `PATH`).
const TMUTIL_BIN: &str = "/usr/bin/tmutil";

/// Create an APFS snapshot using `/usr/bin/tmutil localsnapshot`.
pub async fn create_snapshot(description: &str) -> Result<String, PlatformError> {
  info!(description = %description, "creating APFS snapshot");

  let output = tokio::process::Command::new(TMUTIL_BIN)
    .arg("localsnapshot")
    .output()
    .await
    .map_err(|e| PlatformError::SnapshotFailed(e.to_string()))?;

  if !output.status.success() {
    let stderr = String::from_utf8_lossy(&output.stderr);
    return Err(PlatformError::SnapshotFailed(format!(
      "tmutil localsnapshot failed: {}",
      stderr
    )));
  }

  // tmutil outputs something like "Created local snapshot with date: 2026-03-05-123456"
  let stdout = String::from_utf8_lossy(&output.stdout);
  let snapshot_id = parse_tmutil_snapshot_id(&stdout)
    .unwrap_or_else(|| format!("justfixit-{}", chrono::Utc::now().format("%Y%m%d%H%M%S")));

  info!(snapshot_id = %snapshot_id, "APFS snapshot created");
  Ok(snapshot_id)
}

/// Validate a macOS APFS snapshot identifier before passing it to `tmutil` or
/// constructing snapshot names. Rejects path traversal, slashes, whitespace,
/// control characters, leading dashes/dots, and overly long strings.
fn is_valid_platform_id(id: &str) -> bool {
  !id.is_empty()
    && id.len() <= 64
    && !id.starts_with('-')
    && !id.starts_with('.')
    && !id.contains("..")
    && id
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
}

/// Return `true` if a `tmutil listlocalsnapshots` line matches `platform_id`
/// exactly (either full `com.apple.TimeMachine.<date>.local` or the `<date>` part).
fn tm_snapshot_line_matches(line: &str, platform_id: &str) -> bool {
  let trimmed = line.trim();
  if !trimmed.starts_with("com.apple.TimeMachine.") {
    return false;
  }
  if trimmed == platform_id {
    return true;
  }
  let expected_full = format!("com.apple.TimeMachine.{platform_id}.local");
  trimmed == expected_full
}

/// Verify an APFS snapshot exists on the boot volume.
pub async fn verify_snapshot(platform_id: &str) -> Result<bool, PlatformError> {
  if !is_valid_platform_id(platform_id) {
    return Err(PlatformError::SnapshotFailed(format!(
      "invalid APFS snapshot identifier: {platform_id}"
    )));
  }
  info!(snapshot_id = %platform_id, "verifying APFS snapshot exists");

  let output = tokio::process::Command::new(TMUTIL_BIN)
    .args(["listlocalsnapshots", "/"])
    .output()
    .await
    .map_err(|e| PlatformError::SnapshotFailed(e.to_string()))?;

  if !output.status.success() {
    let stderr = String::from_utf8_lossy(&output.stderr);
    return Err(PlatformError::SnapshotFailed(format!(
      "tmutil listlocalsnapshots failed: {}",
      stderr
    )));
  }

  let stdout = String::from_utf8_lossy(&output.stdout);
  let found = stdout
    .lines()
    .any(|line| tm_snapshot_line_matches(line, platform_id));
  info!(snapshot_id = %platform_id, found = found, "snapshot verification complete");
  Ok(found)
}

/// List all local APFS snapshots on the boot volume.
pub async fn list_snapshots() -> Result<Vec<String>, PlatformError> {
  let output = tokio::process::Command::new(TMUTIL_BIN)
    .args(["listlocalsnapshots", "/"])
    .output()
    .await
    .map_err(|e| PlatformError::SnapshotFailed(e.to_string()))?;

  if !output.status.success() {
    let stderr = String::from_utf8_lossy(&output.stderr);
    return Err(PlatformError::SnapshotFailed(format!(
      "tmutil listlocalsnapshots failed: {}",
      stderr
    )));
  }

  let stdout = String::from_utf8_lossy(&output.stdout);
  let snapshots: Vec<String> = stdout
    .lines()
    .filter_map(|line| {
      // Real format: "com.apple.TimeMachine.2026-03-16-123456.local"
      // The listing also includes non-TM entries like
      // "com.apple.os.update-<hash>" — filter to TimeMachine only.
      let trimmed = line.trim();
      if trimmed.starts_with("com.apple.TimeMachine.") {
        Some(trimmed.to_string())
      } else {
        None
      }
    })
    .collect();

  Ok(snapshots)
}

/// Create a root-private (`0o700`) randomized mount point under `/var/run/justfixit-rollback`.
///
/// Avoids predictable `/tmp/justfixit-rollback-*` paths in world-writable `/tmp`,
/// preventing local symlink / pre-creation attacks when running as root (#192).
fn create_secure_mount_point() -> Result<String, PlatformError> {
  use rand::RngCore;
  use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
  use std::path::Path;

  const PARENT_DIR: &str = "/var/run/justfixit-rollback";
  let parent = Path::new(PARENT_DIR);
  match std::fs::symlink_metadata(parent) {
    Ok(meta) => {
      if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(PlatformError::SnapshotFailed(format!(
          "rollback parent {PARENT_DIR} is not a real directory"
        )));
      }
      if meta.uid() != 0 {
        return Err(PlatformError::SnapshotFailed(format!(
          "rollback parent {PARENT_DIR} is not owned by root"
        )));
      }
      std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).map_err(|err| {
        PlatformError::SnapshotFailed(format!("failed to chmod {PARENT_DIR} to 0700: {err}"))
      })?;
    }
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
      std::fs::DirBuilder::new()
        .mode(0o700)
        .create(parent)
        .map_err(|err| {
          PlatformError::SnapshotFailed(format!("failed to create {PARENT_DIR}: {err}"))
        })?;
    }
    Err(e) => {
      return Err(PlatformError::SnapshotFailed(format!(
        "failed to inspect {PARENT_DIR}: {e}"
      )));
    }
  }

  for _ in 0..16 {
    let mut buf = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    let suffix: String = buf.iter().map(|b| format!("{b:02x}")).collect();
    let candidate = parent.join(format!("mnt-{suffix}"));
    match std::fs::DirBuilder::new().mode(0o700).create(&candidate) {
      Ok(()) => return Ok(candidate.to_string_lossy().into_owned()),
      Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
      Err(e) => {
        return Err(PlatformError::SnapshotFailed(format!(
          "failed to create mount point {}: {e}",
          candidate.display()
        )));
      }
    }
  }

  Err(PlatformError::SnapshotFailed(
    "could not allocate a unique rollback mount point".into(),
  ))
}

/// Validate a live target path before restoring from a mounted APFS snapshot.
///
/// Rejects relative paths, control chars, trailing slashes (which make POSIX
/// `lstat` dereference symlinks), empty segments (`//`), `.`/`..` segments,
/// and case-folded protected system subtrees (#192).
fn validate_apfs_restore_target(path: &str) -> Result<(), PlatformError> {
  if !path.starts_with('/')
    || path.len() <= 1
    || path.ends_with('/')
    || path.contains("//")
    || path.chars().any(|c| c.is_control())
  {
    return Err(PlatformError::SnapshotFailed(format!(
      "unsafe APFS restore target path: {path}"
    )));
  }
  let segments: Vec<&str> = path[1..].split('/').collect();
  if segments.is_empty()
    || segments
      .iter()
      .any(|seg| seg.is_empty() || *seg == "." || *seg == "..")
  {
    return Err(PlatformError::SnapshotFailed(format!(
      "APFS restore target contains traversal or empty segment: {path}"
    )));
  }
  let lower_segments: Vec<String> = segments.iter().map(|s| s.to_ascii_lowercase()).collect();
  let protected_prefixes: &[&[&str]] = &[
    &["system"],
    &["etc"],
    &["private", "etc"],
    &["var", "run"],
    &["private", "var", "run"],
    &["usr"],
    &["bin"],
    &["sbin"],
    &["library", "launchdaemons"],
    &["library", "launchagents"],
  ];
  for prefix in protected_prefixes {
    if lower_segments.len() >= prefix.len()
      && prefix
        .iter()
        .enumerate()
        .all(|(i, p)| lower_segments[i] == *p)
    {
      return Err(PlatformError::SnapshotFailed(format!(
        "refusing to restore protected system path: {path}"
      )));
    }
  }
  Ok(())
}

/// Walk every component of a live macOS path from `/` down to `path` and reject
/// any symlink component (preventing ancestor-symlink root LPE on restore or
/// delete). Allows only the root-owned macOS OS firmlinks `/var` -> `private/var`
/// and `/tmp` -> `private/tmp` at depth 1 (#192).
fn verify_no_symlink_ancestors_live(path: &str) -> Result<(), PlatformError> {
  use std::os::unix::fs::MetadataExt;
  use std::path::PathBuf;

  let segments: Vec<&str> = path[1..].split('/').collect();
  let mut cursor = PathBuf::from("/");
  for (idx, seg) in segments.iter().enumerate() {
    cursor.push(seg);
    match std::fs::symlink_metadata(&cursor) {
      Ok(meta) => {
        if meta.file_type().is_symlink() {
          let is_macos_os_root_link = idx == 0
            && meta.uid() == 0
            && (seg.eq_ignore_ascii_case("var") || seg.eq_ignore_ascii_case("tmp"));
          if !is_macos_os_root_link {
            return Err(PlatformError::SnapshotFailed(format!(
              "refusing to traverse symlink component in live path: {}",
              cursor.display()
            )));
          }
        }
      }
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
      Err(e) => {
        return Err(PlatformError::SnapshotFailed(format!(
          "failed to inspect live path component {}: {e}",
          cursor.display()
        )));
      }
    }
  }
  Ok(())
}

/// Inspect `<mount_point><path>` walking every intermediate component strictly
/// inside `mount_point`, rejecting any symlink component inside the snapshot
/// (preventing root arbitrary file read via snapshot-embedded symlinks) (#192).
///
/// Returns `Ok(Some(meta))` if the snapshot entry exists as a non-symlink file
/// or directory, `Ok(None)` if it legitimately did not exist in the snapshot,
/// or `Err(...)` if any intermediate or leaf component is a symlink or escapes
/// `mount_point`.
fn inspect_snapshot_entry_confined(
  mount_point: &str,
  live_path: &str,
) -> Result<Option<std::fs::Metadata>, PlatformError> {
  use std::path::{Path, PathBuf};

  let mount_root = Path::new(mount_point);
  let canon_mount = std::fs::canonicalize(mount_root).map_err(|e| {
    PlatformError::SnapshotFailed(format!(
      "failed to canonicalize snapshot mount {mount_point}: {e}"
    ))
  })?;
  let segments: Vec<&str> = live_path[1..].split('/').collect();
  let mut cursor = PathBuf::from(mount_root);
  let mut leaf_meta = None;

  for (idx, seg) in segments.iter().enumerate() {
    cursor.push(seg);
    match std::fs::symlink_metadata(&cursor) {
      Ok(meta) => {
        if meta.file_type().is_symlink() {
          return Err(PlatformError::SnapshotFailed(format!(
            "refusing to traverse symlink inside snapshot: {}",
            cursor.display()
          )));
        }
        if idx + 1 == segments.len() {
          let canon_leaf = std::fs::canonicalize(&cursor).map_err(|e| {
            PlatformError::SnapshotFailed(format!(
              "failed to canonicalize snapshot entry {}: {e}",
              cursor.display()
            ))
          })?;
          if !canon_leaf.starts_with(&canon_mount) {
            return Err(PlatformError::SnapshotFailed(format!(
              "snapshot entry escapes mount root: {}",
              cursor.display()
            )));
          }
          leaf_meta = Some(meta);
        }
      }
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
      Err(e) => {
        return Err(PlatformError::SnapshotFailed(format!(
          "failed to inspect snapshot component {}: {e}",
          cursor.display()
        )));
      }
    }
  }
  Ok(leaf_meta)
}

/// Roll back to an APFS snapshot by mounting it read-only and restoring
/// changed files. This performs a targeted rollback of specific paths
/// rather than a full system restore (which would require a reboot).
///
/// Strategy:
/// 1. Mount the snapshot read-only at a root-private temporary mount point
/// 2. For each path in `changed_paths`, copy from snapshot back to live filesystem
/// 3. Unmount the snapshot
///
/// Requires root (for `/sbin/mount_apfs`). The agent runs as a LaunchDaemon
/// in production.
pub async fn rollback_snapshot_paths(
  platform_id: &str,
  changed_paths: &[String],
) -> Result<(), PlatformError> {
  if !is_valid_platform_id(platform_id) {
    return Err(PlatformError::SnapshotFailed(format!(
      "invalid APFS snapshot identifier: {platform_id}"
    )));
  }
  for path in changed_paths {
    validate_apfs_restore_target(path)?;
  }
  info!(
      snapshot_id = %platform_id,
      path_count = changed_paths.len(),
      "rolling back APFS snapshot"
  );

  // Step 1: Verify the snapshot exists
  let exists = verify_snapshot(platform_id).await?;
  if !exists {
    return Err(PlatformError::SnapshotFailed(format!(
      "snapshot {} not found — cannot rollback",
      platform_id
    )));
  }

  // Step 2: Find the APFS snapshot name for mounting
  let snapshot_name = find_apfs_snapshot_name(platform_id).await?;

  // Mounting a snapshot needs root. The 0.1.3 agent runs as the logged-in
  // user, where mount_apfs always fails ("Operation not permitted" on the
  // right volume, "Resource busy" on the wrong one) — say so plainly and let
  // the caller fall back to the instance backup instead of attempting it.
  let euid = effective_uid();
  if euid != 0 {
    return Err(PlatformError::SnapshotFailed(format!(
      "mounting APFS snapshot {snapshot_name} requires root (agent euid {euid}); \
       use the file-level backup instead"
    )));
  }

  // Step 3: Create a root-private randomized 0o700 mount point (never predictable /tmp)
  let mount_point = create_secure_mount_point()?;

  // Step 4: Mount the snapshot read-only
  let mount_result = tokio::process::Command::new("/sbin/mount_apfs")
    .args(mount_apfs_args(
      &snapshot_name,
      snapshot_source_volume(),
      &mount_point,
    ))
    .output()
    .await
    .map_err(|e| {
      let _ = std::fs::remove_dir(&mount_point);
      PlatformError::SnapshotFailed(format!("mount_apfs failed: {}", e))
    })?;

  if !mount_result.status.success() {
    let stderr = String::from_utf8_lossy(&mount_result.stderr);
    // Clean up mount point on failure
    let _ = tokio::fs::remove_dir(&mount_point).await;
    return Err(PlatformError::SnapshotFailed(format!(
      "mount_apfs -s {} failed: {}",
      snapshot_name, stderr
    )));
  }

  info!(mount_point = %mount_point, "snapshot mounted read-only");

  // Step 5: Restore changed files from snapshot
  let restore_result = if changed_paths.is_empty() {
    warn!(
      "no changed_paths provided — skipping file restore (snapshot mounted for manual inspection at {})",
      mount_point
    );
    Ok(())
  } else {
    restore_files_from_snapshot(&mount_point, changed_paths).await
  };

  // Step 6: Unmount the snapshot (always, even if restore failed)
  let unmount_result = tokio::process::Command::new("/sbin/umount")
    .arg(&mount_point)
    .output()
    .await;

  match unmount_result {
    Ok(o) if o.status.success() => {
      info!("snapshot unmounted successfully");
      let _ = tokio::fs::remove_dir(&mount_point).await;
    }
    Ok(o) => {
      let stderr = String::from_utf8_lossy(&o.stderr);
      warn!(error = %stderr, "failed to unmount snapshot — may need manual cleanup");
    }
    Err(e) => {
      warn!(error = %e, "failed to run umount — may need manual cleanup");
    }
  }

  restore_result
}

#[allow(unsafe_code)] // libc FFI for geteuid — std has no safe wrapper
fn effective_uid() -> u32 {
  // SAFETY: geteuid has no preconditions, touches no memory and cannot fail.
  unsafe { libc::geteuid() }
}

/// The volume Time Machine local snapshots belong to.
///
/// Since macOS 10.15 `/` is the sealed, read-only System volume; user data
/// (and the TM local snapshots taken by `tmutil localsnapshot`) live on the
/// Data volume, mounted at `/System/Volumes/Data` and firmlinked into `/`.
/// Passing `/` to `mount_apfs -s` asks for a snapshot of the wrong volume and
/// fails with "Resource busy" (QA 0.1.3, reproduced on macOS 26.6).
const APFS_DATA_VOLUME: &str = "/System/Volumes/Data";

fn snapshot_source_volume() -> &'static str {
  if std::path::Path::new(APFS_DATA_VOLUME).is_dir() {
    APFS_DATA_VOLUME
  } else {
    "/"
  }
}

fn mount_apfs_args<'a>(
  snapshot_name: &'a str,
  volume: &'a str,
  mount_point: &'a str,
) -> [&'a str; 6] {
  [
    "-s",
    snapshot_name,
    "-o",
    "rdonly,nobrowse",
    volume,
    mount_point,
  ]
}

/// Command that restores one path from the mounted snapshot.
///
/// A directory is synced with `--delete` so files the fix created inside it
/// go too (the old `cp -af snap/dir live/dir` nested the copy as
/// `live/dir/dir` when the target existed and never removed anything). The
/// `.justfixit-backups` session store is excluded on both sides: it is newer
/// than the snapshot by construction and is the user's retained history.
fn restore_command(
  snapshot_path: &str,
  live_path: &str,
  is_dir: bool,
) -> (&'static str, Vec<String>) {
  if is_dir {
    (
      "/usr/bin/rsync",
      vec![
        "-a".to_string(),
        "--delete".to_string(),
        "--no-specials".to_string(),
        "--no-devices".to_string(),
        "--exclude=.justfixit-backups".to_string(),
        "--".to_string(),
        format!("{}/", snapshot_path.trim_end_matches('/')),
        format!("{}/", live_path.trim_end_matches('/')),
      ],
    )
  } else {
    (
      "/bin/cp",
      vec![
        "-Ppf".to_string(),
        "--".to_string(),
        snapshot_path.to_string(),
        live_path.to_string(),
      ],
    )
  }
}

/// Find the full APFS snapshot name matching the given date/full ID.
async fn find_apfs_snapshot_name(platform_id: &str) -> Result<String, PlatformError> {
  if !is_valid_platform_id(platform_id) {
    return Err(PlatformError::SnapshotFailed(format!(
      "invalid APFS snapshot identifier: {platform_id}"
    )));
  }
  let output = tokio::process::Command::new(TMUTIL_BIN)
    .args(["listlocalsnapshots", "/"])
    .output()
    .await
    .map_err(|e| PlatformError::SnapshotFailed(e.to_string()))?;

  let stdout = String::from_utf8_lossy(&output.stdout);
  for line in stdout.lines() {
    if tm_snapshot_line_matches(line, platform_id) {
      return Ok(line.trim().to_string());
    }
  }

  Err(PlatformError::SnapshotFailed(format!(
    "no APFS snapshot found matching: {}",
    platform_id
  )))
}

/// Restore specific file paths from a mounted snapshot.
async fn restore_files_from_snapshot(
  mount_point: &str,
  changed_paths: &[String],
) -> Result<(), PlatformError> {
  use std::os::unix::fs::MetadataExt;
  let mut errors: Vec<String> = Vec::new();

  for path in changed_paths {
    if let Err(e) = validate_apfs_restore_target(path) {
      errors.push(e.to_string());
      continue;
    }

    // Walk every ancestor component of the live path to block symlink LPE (#192).
    if let Err(e) = verify_no_symlink_ancestors_live(path) {
      warn!(path = %path, error = %e, "refusing APFS rollback for unsafe live path");
      errors.push(e.to_string());
      continue;
    }

    // Walk every component inside the mounted snapshot to block snapshot-embedded
    // symlinks from escaping the mount point onto the live filesystem (#192).
    let snapshot_meta = match inspect_snapshot_entry_confined(mount_point, path) {
      Ok(m) => m,
      Err(e) => {
        warn!(path = %path, error = %e, "refusing APFS rollback for unsafe snapshot path");
        errors.push(e.to_string());
        continue;
      }
    };

    let snapshot_path = format!("{}{}", mount_point, path);

    if let Some(meta) = snapshot_meta {
      // Refuse to overwrite a hardlinked regular file in place as root (#192).
      if !meta.is_dir()
        && let Ok(live_meta) = tokio::fs::symlink_metadata(path).await
        && live_meta.file_type().is_file()
        && live_meta.nlink() > 1
      {
        let msg = format!("refusing to overwrite hardlinked target file: {path}");
        warn!("{}", msg);
        errors.push(msg);
        continue;
      }
      // Existed in snapshot — bring it back (directories in full, see
      // restore_command).
      info!(path = %path, is_dir = meta.is_dir(), "restoring from snapshot");
      let (program, args) = restore_command(&snapshot_path, path, meta.is_dir());
      let copy_result = tokio::process::Command::new(program)
        .args(&args)
        .output()
        .await;

      match copy_result {
        Ok(o) if o.status.success() => {
          info!(path = %path, "file restored successfully");
        }
        Ok(o) => {
          let stderr = String::from_utf8_lossy(&o.stderr);
          let msg = format!("failed to restore {}: {}", path, stderr);
          warn!("{}", msg);
          errors.push(msg);
        }
        Err(e) => {
          let msg = format!("failed to run {program} for {}: {}", path, e);
          warn!("{}", msg);
          errors.push(msg);
        }
      }
    } else {
      // File did NOT exist in snapshot — it was created by the fix, remove it
      // (ancestors already verified symlink-free above).
      info!(path = %path, "removing path created after snapshot");
      let rm_result = match tokio::fs::symlink_metadata(path).await {
        Ok(m) if m.file_type().is_symlink() => tokio::fs::remove_file(path).await,
        Ok(m) if m.is_dir() => tokio::fs::remove_dir_all(path).await,
        _ => tokio::fs::remove_file(path).await,
      };
      if let Err(e) = rm_result {
        // Not fatal — file may already be gone
        warn!(path = %path, error = %e, "failed to remove file (may not exist)");
      }
    }
  }

  if errors.is_empty() {
    info!(
      count = changed_paths.len(),
      "all files restored successfully"
    );
    Ok(())
  } else {
    Err(PlatformError::SnapshotFailed(format!(
      "partial rollback — {} of {} files failed: {}",
      errors.len(),
      changed_paths.len(),
      errors.join("; ")
    )))
  }
}

/// Delete an APFS snapshot via `/usr/bin/tmutil deletelocalsnapshots`.
pub async fn delete_snapshot(platform_id: &str) -> Result<(), PlatformError> {
  if !is_valid_platform_id(platform_id) {
    return Err(PlatformError::SnapshotFailed(format!(
      "invalid APFS snapshot identifier: {platform_id}"
    )));
  }
  info!(snapshot_id = %platform_id, "deleting APFS snapshot");

  let output = tokio::process::Command::new(TMUTIL_BIN)
    .args(["deletelocalsnapshots", platform_id])
    .output()
    .await
    .map_err(|e| PlatformError::SnapshotFailed(e.to_string()))?;

  if !output.status.success() {
    let stderr = String::from_utf8_lossy(&output.stderr);
    return Err(PlatformError::SnapshotFailed(format!(
      "tmutil delete failed: {}",
      stderr
    )));
  }

  Ok(())
}

// ---------------------------------------------------------------------------
// Parsers
// ---------------------------------------------------------------------------

/// Parse `launchctl list` output into ServiceInfo entries.
///
/// Format: PID\tStatus\tLabel
fn parse_launchctl_output(output: &str) -> Vec<ServiceInfo> {
  output
        .lines()
        .skip(1) // skip header
        .filter_map(|line| {
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() >= 3 {
                let pid = parts[0].trim();
                let label = parts[2].trim().to_string();
                let status = if pid == "-" {
                    ServiceStatus::Stopped
                } else {
                    ServiceStatus::Running
                };
                Some(ServiceInfo {
                    name: label,
                    status,
                })
            } else {
                None
            }
        })
        .collect()
}

/// Parse tmutil output to extract the snapshot date identifier.
fn parse_tmutil_snapshot_id(output: &str) -> Option<String> {
  // Example: "Created local snapshot with date: 2026-03-05-123456"
  for line in output.lines() {
    if let Some(rest) = line.strip_prefix("Created local snapshot with date:") {
      return Some(rest.trim().to_string());
    }
  }
  None
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  /// QA 0.1.3 blocker 3c: the snapshot must be mounted from the Data volume,
  /// not `/` (sealed System volume → "Resource busy").
  #[test]
  fn mount_apfs_uses_the_data_volume() {
    assert_eq!(snapshot_source_volume(), APFS_DATA_VOLUME);
    let args = mount_apfs_args(
      "com.apple.TimeMachine.2026-10-03-093133.local",
      APFS_DATA_VOLUME,
      "/tmp/m",
    );
    assert_eq!(
      args,
      [
        "-s",
        "com.apple.TimeMachine.2026-10-03-093133.local",
        "-o",
        "rdonly,nobrowse",
        "/System/Volumes/Data",
        "/tmp/m"
      ]
    );
  }

  /// Restoring a directory must replace its contents (removing what the fix
  /// added), not nest a copy inside it, and must keep the backup store.
  #[tokio::test]
  async fn snapshot_restore_of_a_directory_mirrors_it_without_nesting() {
    let mnt = tempfile::TempDir::new().unwrap();
    let live_parent = tempfile::TempDir::new().unwrap();
    let live = live_parent.path().join("instance");
    let live_s = live.display().to_string();
    // Snapshot view of the instance, as it would appear under the mount.
    let snap = std::path::PathBuf::from(format!("{}{}", mnt.path().display(), live_s));
    std::fs::create_dir_all(snap.join("mods")).unwrap();
    std::fs::write(snap.join("mods/create.jar"), b"orig").unwrap();
    // Live instance after a failed fix.
    std::fs::create_dir_all(live.join("mods.backup")).unwrap();
    std::fs::create_dir_all(live.join("mods")).unwrap();
    std::fs::write(live.join("mods/create.jar"), b"changed").unwrap();
    std::fs::write(live.join("launcher_profiles.json.backup"), b"{}").unwrap();
    std::fs::create_dir_all(live.join(".justfixit-backups/session")).unwrap();

    restore_files_from_snapshot(
      &mnt.path().display().to_string(),
      std::slice::from_ref(&live_s),
    )
    .await
    .unwrap();

    assert_eq!(
      std::fs::read(live.join("mods/create.jar")).unwrap(),
      b"orig"
    );
    assert!(!live.join("mods.backup").exists());
    assert!(!live.join("launcher_profiles.json.backup").exists());
    assert!(!live.join("instance").exists(), "copy must not nest");
    assert!(live.join(".justfixit-backups/session").exists());
  }

  #[test]
  fn parse_tmutil_snapshot_id_extracts_date() {
    let output = "Created local snapshot with date: 2026-03-18-115641\n";
    assert_eq!(
      parse_tmutil_snapshot_id(output),
      Some("2026-03-18-115641".to_string())
    );
  }

  #[test]
  fn parse_tmutil_snapshot_id_with_note_prefix() {
    // tmutil sometimes prints a NOTE line before the snapshot line
    let output = "NOTE: local snapshots are considered purgeable and may be removed at any time by deleted(8).\nCreated local snapshot with date: 2026-03-18-115641\n";
    assert_eq!(
      parse_tmutil_snapshot_id(output),
      Some("2026-03-18-115641".to_string())
    );
  }

  #[test]
  fn parse_tmutil_snapshot_id_empty_output() {
    assert_eq!(parse_tmutil_snapshot_id(""), None);
  }

  #[test]
  fn parse_tmutil_snapshot_id_unexpected_format() {
    assert_eq!(parse_tmutil_snapshot_id("something unexpected"), None);
  }

  /// Simulates the filtering logic from `list_snapshots` against real
  /// `tmutil listlocalsnapshots /` output captured from macOS 15 (Sequoia).
  #[test]
  fn list_snapshots_filters_os_update_entries() {
    let tmutil_output = "\
Snapshots for volume group containing disk /:
com.apple.TimeMachine.2026-03-17-143612.local
com.apple.TimeMachine.2026-03-18-062904.local
com.apple.os.update-CF9513BCD92B3766A60BDBD4D2EDBAE4750AF74781836A8C6C16E37CA65CAE0F
com.apple.os.update-MSUPrepareUpdate
";
    let snapshots: Vec<String> = tmutil_output
      .lines()
      .filter_map(|line| {
        let trimmed = line.trim();
        if trimmed.starts_with("com.apple.TimeMachine.") {
          Some(trimmed.to_string())
        } else {
          None
        }
      })
      .collect();

    assert_eq!(snapshots.len(), 2);
    assert_eq!(
      snapshots[0],
      "com.apple.TimeMachine.2026-03-17-143612.local"
    );
    assert_eq!(
      snapshots[1],
      "com.apple.TimeMachine.2026-03-18-062904.local"
    );
  }

  /// Verify that `verify_snapshot` logic does not false-positive on
  /// OS update snapshot hashes that coincidentally contain the date substring.
  #[test]
  fn verify_snapshot_rejects_os_update_match() {
    let tmutil_output = "\
Snapshots for volume group containing disk /:
com.apple.TimeMachine.2026-03-18-062904.local
com.apple.os.update-062904ABCDEF1234567890
";
    // Searching for "062904" — should match TimeMachine line, not os.update
    let found = tmutil_output.lines().any(|line| {
      let trimmed = line.trim();
      trimmed.starts_with("com.apple.TimeMachine.") && trimmed.contains("062904")
    });
    assert!(found);

    // But if we only had the os.update line, it should NOT match
    let tmutil_output_no_tm = "\
Snapshots for volume group containing disk /:
com.apple.os.update-062904ABCDEF1234567890
";
    let found_no_tm = tmutil_output_no_tm.lines().any(|line| {
      let trimmed = line.trim();
      trimmed.starts_with("com.apple.TimeMachine.") && trimmed.contains("062904")
    });
    assert!(!found_no_tm);
  }

  /// Verify find_apfs_snapshot_name logic returns full TM name only.
  #[test]
  fn find_snapshot_name_returns_full_tm_name() {
    let tmutil_output = "\
Snapshots for volume group containing disk /:
com.apple.TimeMachine.2026-03-18-062904.local
com.apple.os.update-CF9513BCD92B3766A60BDBD4D2EDBAE4750AF74781836A8C6C16E37CA65CAE0F
";
    let platform_id = "2026-03-18-062904";
    let found: Option<String> = tmutil_output.lines().find_map(|line| {
      let trimmed = line.trim();
      if trimmed.starts_with("com.apple.TimeMachine.") && trimmed.contains(platform_id) {
        Some(trimmed.to_string())
      } else {
        None
      }
    });
    assert_eq!(
      found,
      Some("com.apple.TimeMachine.2026-03-18-062904.local".to_string())
    );
  }

  #[test]
  fn parse_launchctl_output_parses_running() {
    let output = "PID\tStatus\tLabel\n123\t0\tcom.apple.Finder\n-\t0\tcom.apple.Spotlight\n";
    let services = parse_launchctl_output(output);
    assert_eq!(services.len(), 2);
    assert_eq!(services[0].name, "com.apple.Finder");
    assert_eq!(services[0].status, ServiceStatus::Running);
    assert_eq!(services[1].name, "com.apple.Spotlight");
    assert_eq!(services[1].status, ServiceStatus::Stopped);
  }

  #[test]
  fn parse_launchctl_output_empty() {
    let output = "PID\tStatus\tLabel\n";
    let services = parse_launchctl_output(output);
    assert!(services.is_empty());
  }

  // ── Security hardening (#192) regression tests ───────────────────

  #[test]
  fn platform_id_and_restore_target_validation() {
    assert!(is_valid_platform_id("2026-10-03-093133"));
    assert!(is_valid_platform_id(
      "com.apple.TimeMachine.2026-10-03-093133.local"
    ));
    assert!(!is_valid_platform_id(""));
    assert!(!is_valid_platform_id("../etc/passwd"));
    assert!(!is_valid_platform_id("2026-10-03;id"));
    assert!(!is_valid_platform_id("-option"));
    assert!(!is_valid_platform_id(".hidden"));

    assert!(tm_snapshot_line_matches(
      "com.apple.TimeMachine.2026-10-03-093133.local",
      "2026-10-03-093133"
    ));
    // Substring match must NOT pass
    assert!(!tm_snapshot_line_matches(
      "com.apple.TimeMachine.2026-10-03-093133.local",
      "2026"
    ));

    assert!(validate_apfs_restore_target("/Users/me/file.txt").is_ok());
    assert!(validate_apfs_restore_target("/Users/me/../etc/passwd").is_err());
    assert!(validate_apfs_restore_target("/").is_err());
    assert!(validate_apfs_restore_target("/etc").is_err());
    assert!(validate_apfs_restore_target("/etc/sudoers").is_err());
    assert!(validate_apfs_restore_target("/ETC/passwd").is_err());
    assert!(validate_apfs_restore_target("//etc").is_err());
    assert!(validate_apfs_restore_target("/private/etc/sudoers.d/pwn").is_err());
    assert!(validate_apfs_restore_target("/Library/LaunchDaemons/com.evil.plist").is_err());
    assert!(validate_apfs_restore_target("/Users/me/escape/").is_err());
    assert!(validate_apfs_restore_target("relative/path").is_err());

    // restore_command includes `--` delimiter before paths
    let (prog_dir, args_dir) = restore_command("/mnt/-evil", "/live/-evil", true);
    assert_eq!(prog_dir, "/usr/bin/rsync");
    assert!(args_dir.contains(&"--".to_string()));
    let (prog_file, args_file) = restore_command("/mnt/-evil", "/live/-evil", false);
    assert_eq!(prog_file, "/bin/cp");
    assert!(args_file.contains(&"--".to_string()));
  }

  #[tokio::test]
  async fn snapshot_restore_refuses_symlinks_and_ancestor_symlinks() {
    use std::os::unix::fs::symlink;
    let mnt = tempfile::TempDir::new().unwrap();
    let live_parent = tempfile::TempDir::new().unwrap();
    let outside = tempfile::TempDir::new().unwrap();
    let target = outside.path().join("victim.txt");
    std::fs::write(&target, b"victim").unwrap();

    // Case 1: leaf symlink
    let live_link = live_parent.path().join("link.txt");
    symlink(&target, &live_link).unwrap();
    let live_s = live_link.display().to_string();
    let snap = std::path::PathBuf::from(format!("{}{}", mnt.path().display(), live_s));
    std::fs::create_dir_all(snap.parent().unwrap()).unwrap();
    std::fs::write(&snap, b"overwrite").unwrap();

    let err = restore_files_from_snapshot(
      &mnt.path().display().to_string(),
      std::slice::from_ref(&live_s),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("symlink"), "{err}");
    assert_eq!(std::fs::read(&target).unwrap(), b"victim");

    // Case 2: intermediate ancestor symlink in live path
    let live_dir_link = live_parent.path().join("dir_link");
    symlink(outside.path(), &live_dir_link).unwrap();
    let nested_live = live_dir_link.join("victim.txt").display().to_string();
    let nested_snap = std::path::PathBuf::from(format!("{}{}", mnt.path().display(), nested_live));
    std::fs::create_dir_all(nested_snap.parent().unwrap()).unwrap();
    std::fs::write(&nested_snap, b"pwned").unwrap();
    let err2 = restore_files_from_snapshot(
      &mnt.path().display().to_string(),
      std::slice::from_ref(&nested_live),
    )
    .await
    .unwrap_err();
    assert!(err2.to_string().contains("symlink"), "{err2}");
    assert_eq!(std::fs::read(&target).unwrap(), b"victim");

    // Case 3: intermediate ancestor symlink inside mounted snapshot
    let real_live_dir = live_parent.path().join("real_dir");
    std::fs::create_dir_all(&real_live_dir).unwrap();
    let real_live_file = real_live_dir.join("victim.txt").display().to_string();
    let snap_dir_link = std::path::PathBuf::from(format!(
      "{}{}",
      mnt.path().display(),
      real_live_dir.display()
    ));
    std::fs::create_dir_all(snap_dir_link.parent().unwrap()).unwrap();
    symlink(outside.path(), &snap_dir_link).unwrap();
    let err3 = restore_files_from_snapshot(
      &mnt.path().display().to_string(),
      std::slice::from_ref(&real_live_file),
    )
    .await
    .unwrap_err();
    assert!(err3.to_string().contains("symlink"), "{err3}");
  }
}
