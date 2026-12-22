//! Undo for Minecraft fixes from the per-instance file backup, shared by
//! automatic rollback (`minecraft_apply_fix`) and manual Undo (`rollback_fix`).
//!
//! Why (QA 0.1.3, CI pipeline 2909545589): manual Undo only knew the system
//! snapshot. On macOS, mounting an APFS snapshot needs root, so the agent
//! (a normal user) can never do it. On non-admin Windows there is no VSS
//! snapshot at all, and `minecraft_apply_fix` returned no `snapshot_name`.
//! Undo therefore failed for every normal user and left `mods.backup/`,
//! `launcher_profiles.json.backup` and a filled `mods.jfx-safe-mode/` behind,
//! while automatic rollback already fell back to the file backup.
//!
//! Now every non-dry-run Minecraft apply registers an undo record under
//! `<base>/undo/` that points at the instance's backup session descriptor
//! (`<instance>/.justfixit-backups/<session>.session.json`, sha256-pinned). The
//! record's handle is returned as `snapshot_name`: the platform snapshot ID
//! when one was taken, otherwise `jfx-backup-<session>`. `rollback_fix` tries the
//! system snapshot first (when there is one and it isn't disabled), then
//! restores from the file backup with the SAME [`restore_and_clean`] that
//! automatic rollback uses. `.justfixit-backups` is kept as restore history.
//!
//! Test switch: `JUSTFIXIT_DISABLE_SYSTEM_SNAPSHOT=1` makes Minecraft applies
//! skip the system snapshot and makes Undo of a Minecraft fix go straight to
//! the file backup. It only selects between two nets that both exist: a
//! Minecraft apply never runs without its file backup (it aborts if the backup
//! fails). For AI and certified fixes it selects the file-backup fallback
//! below instead of the system snapshot.
//!
//! Generic fixes (Windows QA, CI pipeline 2909742371): the AI "Fix It" path
//! and certified fixes required a system snapshot before any step ran. On
//! Windows that is `vssadmin create shadow`, which needs elevation (and is
//! effectively Server-only), so every fix failed for a normal user with
//! nothing changed. When no system snapshot can be taken, the executor now
//! backs up exactly the paths the fix's steps name ([`backup_fix_targets`]):
//! the same set the VSS/APFS path-level restore would put back. The session
//! lives under `<home>/.justfixit-backups/`, rollback uses [`restore_and_clean`],
//! and a successful fix registers an undo record so manual Undo works too.
//!
//! Unique handles (issue #8): the session name, and so the `jfx-backup-`
//! handle, used to be the UTC second, so two instances applied in the same
//! second shared one handle and the second undo record overwrote the first.
//! Session names now carry microseconds and a random suffix
//! (`jfx-backup-2026-10-17_151203.482913-9f3c01aa`), and [`register`] never
//! overwrites a record that points at a different session: a colliding handle
//! (a reused platform snapshot ID, or a pre-#8 name) gets a unique one. Old
//! handles (`jfx-backup-2026-10-03_174803`) still look up and undo as before.

use justfixit_minecraft_core::file_backup::{CreatedPath, FileBackup};
use justfixit_minecraft_native::NativeFileSystem;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use tracing::{debug, info, warn};

/// Env var that turns off system snapshots for Minecraft fixes (tests/CI).
pub const DISABLE_SYSTEM_SNAPSHOT_ENV: &str = "JUSTFIXIT_DISABLE_SYSTEM_SNAPSHOT";

/// Prefix of the undo handle used when no system snapshot was taken.
pub const FILE_BACKUP_HANDLE_PREFIX: &str = "jfx-backup-";

/// Whether [`DISABLE_SYSTEM_SNAPSHOT_ENV`] is set to `1`.
pub fn system_snapshots_disabled() -> bool {
  system_snapshots_disabled_from(std::env::var(DISABLE_SYSTEM_SNAPSHOT_ENV).ok().as_deref())
}

/// Pure core of [`system_snapshots_disabled`]: only the exact value `1` counts.
pub fn system_snapshots_disabled_from(value: Option<&str>) -> bool {
  value.map(str::trim) == Some("1")
}

/// Upper bound on what the generic-fix file backup copies. A fix that names a
/// bigger tree is refused rather than run with a partial net.
pub const GENERIC_FIX_BACKUP_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Where `path` sits under `root`, as the suffix to append to `root` (starting
/// with a separator), or `None` when it is not strictly inside it. Component-
/// aware (`/home/a` does not contain `/home/ab`), refuses `..`, and compares
/// ASCII case-insensitively when `case_insensitive` (Windows paths).
pub fn suffix_under_root<'a>(path: &'a str, root: &str, case_insensitive: bool) -> Option<&'a str> {
  let is_sep = |c: char| c == '/' || (case_insensitive && c == '\\');
  let root = root.trim_end_matches(is_sep);
  if root.is_empty() || path.split(is_sep).any(|c| c == "..") {
    return None;
  }
  let head = path.get(..root.len())?;
  let tail = path.get(root.len()..)?;
  let same = if case_insensitive {
    head.len() == root.len()
      && head.bytes().zip(root.bytes()).all(|(a, b)| {
        let norm = |c: u8| {
          if c == b'\\' {
            b'/'
          } else {
            c.to_ascii_lowercase()
          }
        };
        norm(a) == norm(b)
      })
  } else {
    head == root
  };
  let inside = tail.starts_with(is_sep) && !tail.trim_start_matches(is_sep).is_empty();
  (same && inside).then_some(tail)
}

/// Maximum size of a `.session.json` descriptor read into memory (64 MiB).
const MAX_SESSION_JSON_BYTES: u64 = 64 * 1024 * 1024;

fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
  if meta.file_type().is_symlink() {
    return true;
  }
  #[cfg(windows)]
  {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
      return true;
    }
  }
  false
}

/// Verify that `target` (walking every existing component under `home` and
/// canonicalizing the deepest existing ancestor) contains no symlink/reparse
/// point and resolves strictly inside canonical `home`.
fn verify_target_confined_to_home(home: &Path, target: &Path) -> Result<(), String> {
  let canon_home = std::fs::canonicalize(home).map_err(|e| {
    format!(
      "could not canonicalize home directory {}: {e}",
      home.display()
    )
  })?;

  // Walk intermediate components relative to `home` so a symlinked directory
  // inside `$HOME` (e.g., `~/escape -> /etc`) is rejected before any backup/restore.
  let rel = target.strip_prefix(home).map_err(|_| {
    format!(
      "{} is outside your user folder, so no safety backup can be made for it",
      target.display()
    )
  })?;
  let mut cursor = home.to_path_buf();
  let mut missing = false;
  for comp in rel.components() {
    match comp {
      std::path::Component::Normal(seg) => {
        cursor.push(seg);
        if !missing {
          match std::fs::symlink_metadata(&cursor) {
            Ok(m) if is_symlink_or_reparse(&m) => {
              return Err(format!(
                "refusing to back up path through symlink: {}",
                cursor.display()
              ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => missing = true,
            Err(e) => return Err(format!("could not inspect {}: {e}", cursor.display())),
          }
        }
      }
      _ => {
        return Err(format!(
          "refusing to back up non-normal path component in {}",
          target.display()
        ));
      }
    }
  }

  // Canonicalize the deepest existing ancestor and confirm it sits inside canonical `home`.
  let mut probe = target;
  loop {
    match std::fs::canonicalize(probe) {
      Ok(canon_probe) => {
        if !canon_probe.starts_with(&canon_home) {
          return Err(format!(
            "{} resolves outside your user folder ({})",
            target.display(),
            canon_probe.display()
          ));
        }
        break;
      }
      Err(_) => match probe.parent() {
        Some(p) if !p.as_os_str().is_empty() => probe = p,
        _ => {
          return Err(format!(
            "could not resolve ancestor of {} within user folder",
            target.display()
          ));
        }
      },
    }
  }

  Ok(())
}

/// Back up the paths a generic fix names, as one file-backup session rooted
/// at `home` (sessions go to `<home>/.justfixit-backups/`):
/// a directory is backed up as a tree (so a rollback also removes what the
/// fix added inside it), a file is copied, and a path that does not exist yet
/// is recorded so a rollback removes it if the fix creates it.
///
/// Refuses (nothing has run yet) when a target is outside `home`, traverses a
/// symlink, or is `home` itself, or when the copy would exceed `max_bytes`.
pub fn backup_fix_targets(
  home: &Path,
  targets: &[String],
  max_bytes: u64,
) -> Result<FileBackup, String> {
  // Reject a symlinked/reparse home directory or pre-planted symlinked
  // `<home>/.justfixit-backups` root BEFORE creating any backup directory.
  //
  let home_meta = std::fs::symlink_metadata(home)
    .map_err(|e| format!("could not inspect user folder {}: {e}", home.display()))?;
  if is_symlink_or_reparse(&home_meta) || !home_meta.file_type().is_dir() {
    return Err(format!(
      "refusing to back up under symlinked or non-directory user folder: {}",
      home.display()
    ));
  }
  let backups_root = home.join(FileBackup::BACKUP_DIR_NAME);
  match std::fs::symlink_metadata(&backups_root) {
    Ok(m) if is_symlink_or_reparse(&m) => {
      return Err(format!(
        "refusing to back up into symlinked backup root: {}",
        backups_root.display()
      ));
    }
    Ok(m) if !m.file_type().is_dir() => {
      return Err(format!(
        "backup root exists and is not a directory: {}",
        backups_root.display()
      ));
    }
    Ok(_) => {}
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
    Err(e) => {
      return Err(format!(
        "could not inspect backup root {}: {e}",
        backups_root.display()
      ));
    }
  }

  let fs = NativeFileSystem;
  let root = home.to_string_lossy().into_owned();
  let case_insensitive = cfg!(windows);
  let mut resolved: Vec<String> = Vec::new();
  for t in targets {
    let suffix = suffix_under_root(t, &root, case_insensitive).ok_or_else(|| {
      format!("{t} is outside your user folder, so no safety backup can be made for it")
    })?;
    // Re-anchor on `root` so the backup keys match the session root exactly
    // (a Windows path may differ from the profile path in letter case or slash direction).
    let normalized_suffix = if case_insensitive {
      suffix.replace('/', "\\")
    } else {
      suffix.to_string()
    };
    let p = format!(
      "{}{}",
      root.trim_end_matches(['/', '\\']),
      normalized_suffix
    );
    verify_target_confined_to_home(home, Path::new(&p))?;
    if !resolved.contains(&p) {
      resolved.push(p);
    }
  }

  // `FileBackup::new` always makes a new, uniquely named session directory
  // (issue #8), so this fix never shares one with an earlier fix. (Before,
  // sessions were named by the second and this waited for the next second.)
  let mut backup = FileBackup::new(&root, &fs)?;

  // Enforce ONE cumulative byte budget across ALL `backup_file` and
  // `backup_tree` targets so `N` targets can never copy `N * max_bytes`
  //. On any error, clean up the newly created partial session dir.
  let mut remaining_bytes: u64 = max_bytes;
  let backup_res: Result<(), String> = (|| {
    for p in &resolved {
      match std::fs::symlink_metadata(p) {
        Ok(m) if is_symlink_or_reparse(&m) => {
          return Err(format!("refusing to back up symlink target: {p}"));
        }
        Ok(m) if m.file_type().is_dir() => {
          let (_, copied) = backup.backup_tree_tracked(p, &fs, remaining_bytes)?;
          remaining_bytes = remaining_bytes.saturating_sub(copied);
        }
        Ok(m) if m.file_type().is_file() => {
          if m.len() > remaining_bytes {
            return Err(format!(
              "backup target {p} ({} bytes) exceeds remaining {remaining_bytes}-byte backup limit (total cap {max_bytes} bytes)",
              m.len()
            ));
          }
          let (_, copied) = backup.backup_file_bounded(p, &fs, Some(remaining_bytes))?;
          remaining_bytes = remaining_bytes.saturating_sub(copied);
        }
        Ok(_) => {
          return Err(format!("refusing to back up non-regular target: {p}"));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => backup.record_absent(p)?,
        Err(e) => return Err(format!("could not read {p} to back it up: {e}")),
      }
    }
    Ok(())
  })();

  if let Err(err) = backup_res {
    // Best-effort cleanup of the newly created partial session directory so
    // aborted/oversized backups do not leave half-copied blobs on disk.
    let _ = std::fs::remove_dir_all(backup.backup_dir());
    return Err(err);
  }

  info!(
    targets = resolved.len(),
    files = backup.backed_up_files().len(),
    bytes_used = max_bytes.saturating_sub(remaining_bytes),
    session = %backup.backup_dir(),
    "file backup taken for a fix (no system snapshot)"
  );
  Ok(backup)
}

/// What a file-backup restore did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileRestoreReport {
  pub files_restored: usize,
  pub artifacts_removed: usize,
  pub cleanup_failures: Vec<String>,
}

/// Restore every backed-up file, then remove what the fix created
/// (`mods.backup/`, `*.backup`, `.jfx-prev-*`, files moved into
/// `mods.jfx-safe-mode/`). The `.justfixit-backups` session store is kept: it
/// is the user's retained restore history. Used by automatic rollback and by
/// manual Undo.
pub fn restore_and_clean(backup: &FileBackup) -> Result<FileRestoreReport, String> {
  let fs = NativeFileSystem;
  let files_restored = backup.restore_all(&fs)?;
  let created = backup.paths_created_since_backup(&fs)?;
  let (artifacts_removed, cleanup_failures) =
    remove_created_paths_confined(Some(Path::new(backup.instance_root())), &created);
  for f in &cleanup_failures {
    warn!(error = %f, "rollback cleanup: could not remove a fix artifact");
  }
  Ok(FileRestoreReport {
    files_restored,
    artifacts_removed,
    cleanup_failures,
  })
}

/// Verify every intermediate ancestor of `target` under `root` is a real
/// directory (not a symlink/reparse point) before removing `target` (#192).
fn verify_created_path_ancestors(root: &Path, target: &Path) -> Result<(), String> {
  let root_lossy = root.to_string_lossy();
  let clean_root = Path::new(root_lossy.trim_end_matches(['/', '\\']));
  if let Ok(m) = std::fs::symlink_metadata(clean_root)
    && is_symlink_or_reparse(&m)
  {
    return Err(format!(
      "refusing cleanup under symlinked root: {}",
      clean_root.display()
    ));
  }
  let rel = target.strip_prefix(clean_root).map_err(|_| {
    format!(
      "refusing cleanup of path outside backup root: {}",
      target.display()
    )
  })?;
  let comps: Vec<_> = rel.components().collect();
  if comps.is_empty() {
    return Err(format!(
      "refusing to remove backup root: {}",
      target.display()
    ));
  }
  let mut cursor = clean_root.to_path_buf();
  for comp in comps.iter().take(comps.len().saturating_sub(1)) {
    match comp {
      std::path::Component::Normal(seg) => {
        cursor.push(seg);
        match std::fs::symlink_metadata(&cursor) {
          Ok(m) if is_symlink_or_reparse(&m) => {
            return Err(format!(
              "refusing cleanup through symlinked ancestor: {}",
              cursor.display()
            ));
          }
          Ok(_) => {}
          Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
          Err(e) => return Err(format!("stat ancestor {}: {e}", cursor.display())),
        }
      }
      _ => {
        return Err(format!(
          "refusing cleanup of non-normal path: {}",
          target.display()
        ));
      }
    }
  }
  Ok(())
}

/// Remove paths a fix created, after the backup has been restored. Never
/// follows symlinks: a symlink is removed as a link, and `remove_dir_all`
/// does not traverse links. Returns (removed, failures).
pub fn remove_created_paths(created: &[CreatedPath]) -> (usize, Vec<String>) {
  remove_created_paths_confined(None, created)
}

fn remove_created_paths_confined(
  root: Option<&Path>,
  created: &[CreatedPath],
) -> (usize, Vec<String>) {
  let mut removed = 0usize;
  let mut failures = Vec::new();
  for c in created {
    let trimmed = c.path.trim_end_matches(['/', '\\']);
    let path = Path::new(trimmed);
    if let Some(r) = root
      && let Err(e) = verify_created_path_ancestors(r, path)
    {
      failures.push(e);
      continue;
    }
    let result = match std::fs::symlink_metadata(path) {
      Ok(m) if is_symlink_or_reparse(&m) => {
        // Never recurse into symlinks or Windows directory junctions; unlink the link itself.
        // On Windows, `FileType::is_dir()` is false for directory symlinks/junctions,
        // so check `FILE_ATTRIBUTE_DIRECTORY` directly via `MetadataExt` (#192).
        #[cfg(windows)]
        let r = {
          use std::os::windows::fs::MetadataExt;
          const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
          if m.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0 {
            std::fs::remove_dir(path)
          } else {
            std::fs::remove_file(path)
          }
        };
        #[cfg(not(windows))]
        let r = std::fs::remove_file(path);
        r
      }
      Ok(m) if m.file_type().is_dir() => std::fs::remove_dir_all(path),
      Ok(_) => std::fs::remove_file(path),
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
      Err(e) => Err(e),
    };
    match result {
      Ok(()) => {
        debug!(path = %c.path, "rollback cleanup: removed fix artifact");
        removed += 1;
      }
      Err(e) => failures.push(format!("{}: {e}", c.path)),
    }
  }
  (removed, failures)
}

/// Server-side record tying an undo handle to a backup session, persisted
/// Windows registry undo entries, authoritative changed filesystem paths,
/// caller identity, and/or validated package rollback steps.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UndoRecord {
  pub handle: String,
  pub instance_root: String,
  pub session_path: String,
  pub session_sha256: String,
  /// Platform snapshot ID, when one was taken for this apply.
  pub system_snapshot: Option<String>,
  /// Persisted native Windows registry undo entries captured during execution.
  #[serde(default)]
  pub registry_undo: Vec<crate::agent::native_ops::PersistedRegistryUndoEntry>,
  /// Validated JFX rollback step ops declared by the package.
  #[serde(default)]
  pub rollback_steps: Vec<String>,
  /// Authoritative filesystem paths mutated during execution (recorded by the
  /// executor itself — never caller-supplied during rollback).
  #[serde(default)]
  pub changed_paths: Vec<String>,
  /// OS-verified caller identity that initiated the fix (`uid:<n>` on Unix,
  /// `sid:<S-...>` on Windows) so multi-user hosts prevent cross-user rollback.
  #[serde(default)]
  pub caller_id: Option<String>,
  /// Ordered child undo handles for split-transaction mixed user+system fixes.
  /// When non-empty, manual Undo unwinds every child handle in reverse order.
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub child_handles: Vec<String>,
}

fn record_path(base_dir: &Path, handle: &str) -> PathBuf {
  let digest = format!("{:x}", Sha256::digest(handle.as_bytes()));
  base_dir
    .join("undo")
    .join(format!("{}.json", &digest[..32]))
}

fn read_regular_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
  use std::io::Read;
  let pre_meta =
    std::fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
  if is_symlink_or_reparse(&pre_meta) || !pre_meta.file_type().is_file() {
    return Err(format!(
      "refusing to read symlink or non-regular file {}",
      path.display()
    ));
  }
  let mut opts = std::fs::OpenOptions::new();
  opts.read(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
  }
  let file = opts
    .open(path)
    .map_err(|e| format!("open {}: {e}", path.display()))?;
  // Re-verify opened FD metadata (`fstat`) to eliminate stat-vs-open TOCTOU (#192).
  let fd_meta = file
    .metadata()
    .map_err(|e| format!("fstat {}: {e}", path.display()))?;
  if !fd_meta.file_type().is_file() {
    return Err(format!(
      "refusing to read non-regular file {}",
      path.display()
    ));
  }
  if fd_meta.len() > max_bytes {
    return Err(format!(
      "file {} exceeds size cap ({} > {max_bytes})",
      path.display(),
      fd_meta.len()
    ));
  }
  let mut bytes = Vec::with_capacity(fd_meta.len().min(max_bytes) as usize);
  file
    .take(max_bytes.saturating_add(1))
    .read_to_end(&mut bytes)
    .map_err(|e| format!("read {}: {e}", path.display()))?;
  if bytes.len() as u64 > max_bytes {
    return Err(format!(
      "file {} grew past size cap ({max_bytes} bytes)",
      path.display()
    ));
  }
  Ok(bytes)
}

#[cfg(test)]
fn sha256_file(path: &str) -> Result<String, String> {
  let bytes = read_regular_bounded(Path::new(path), MAX_SESSION_JSON_BYTES)?;
  Ok(format!("{:x}", Sha256::digest(&bytes)))
}

fn write_private_file(path: &Path, data: &[u8]) -> Result<(), String> {
  use std::io::Write;
  if let Some(parent) = path.parent() {
    #[cfg(unix)]
    {
      use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
      if !parent.exists() {
        std::fs::DirBuilder::new()
          .recursive(true)
          .mode(0o700)
          .create(parent)
          .map_err(|e| format!("create {}: {e}", parent.display()))?;
      }
      std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod {}: {e}", parent.display()))?;
    }
    #[cfg(not(unix))]
    {
      std::fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
  }
  if let Ok(m) = std::fs::symlink_metadata(path)
    && is_symlink_or_reparse(&m)
  {
    return Err(format!("refusing to overwrite symlink {}", path.display()));
  }
  let mut opts = std::fs::OpenOptions::new();
  opts.write(true).create(true).truncate(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
  }
  let mut f = opts
    .open(path)
    .map_err(|e| format!("open {}: {e}", path.display()))?;
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    f.set_permissions(std::fs::Permissions::from_mode(0o600))
      .map_err(|e| format!("chmod {}: {e}", path.display()))?;
  }
  f.write_all(data)
    .map_err(|e| format!("write {}: {e}", path.display()))?;
  Ok(())
}

/// Save the backup session and register an undo record for it. Returns the
/// handle to hand back as `snapshot_name`.
pub fn register(
  base_dir: &Path,
  backup: &FileBackup,
  system_snapshot: Option<&str>,
) -> Result<String, String> {
  register_with_extras(
    base_dir,
    Some(backup),
    system_snapshot,
    Vec::new(),
    Vec::new(),
  )
}

/// Register an undo record backed by an optional file backup plus optional
/// persisted Windows registry undo entries and/or JFX package rollback steps.
pub fn register_with_extras(
  base_dir: &Path,
  backup: Option<&FileBackup>,
  system_snapshot: Option<&str>,
  registry_undo: Vec<crate::agent::native_ops::PersistedRegistryUndoEntry>,
  rollback_steps: Vec<String>,
) -> Result<String, String> {
  register_with_metadata(
    base_dir,
    backup,
    system_snapshot,
    registry_undo,
    rollback_steps,
    Vec::new(),
    None,
  )
}

/// Register an undo record with authoritative executor-recorded `changed_paths`
/// and OS-verified `caller_id` (used by Phase 1B privileged helper).
pub fn register_with_metadata(
  base_dir: &Path,
  backup: Option<&FileBackup>,
  system_snapshot: Option<&str>,
  registry_undo: Vec<crate::agent::native_ops::PersistedRegistryUndoEntry>,
  rollback_steps: Vec<String>,
  changed_paths: Vec<String>,
  caller_id: Option<String>,
) -> Result<String, String> {
  let (instance_root, session_path, session_sha256, file_handle) = if let Some(backup) = backup {
    let fs = NativeFileSystem;
    // Hash the exact serialized bytes we wrote — never re-read from the
    // user-writable backup directory (eliminates write-then-hash TOCTOU) (#192).
    let (session_path, session_bytes) = backup.save_session_bytes(&fs)?;
    let session_sha256 = format!("{:x}", Sha256::digest(&session_bytes));
    let name = Path::new(backup.backup_dir())
      .file_name()
      .map(|n| n.to_string_lossy().into_owned())
      .unwrap_or_default();
    (
      backup.instance_root().to_string(),
      session_path,
      session_sha256,
      format!("{FILE_BACKUP_HANDLE_PREFIX}{name}"),
    )
  } else {
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    (
      String::new(),
      String::new(),
      String::new(),
      format!("{FILE_BACKUP_HANDLE_PREFIX}actions-{}", &suffix[..12]),
    )
  };
  // Never overwrite another apply's record (issue #8). A handle is taken when
  // a record for it points at a different session (or another actions-only record).
  let taken = |h: &str| {
    lookup(base_dir, h).is_some_and(|r| session_path.is_empty() || r.session_path != session_path)
  };
  let mut handle = match system_snapshot {
    Some(id) if !taken(id) => id.to_string(),
    Some(id) => {
      warn!(snapshot = %id, "system snapshot ID already has an undo record for another fix; using a file-backup handle");
      file_handle.clone()
    }
    None => file_handle.clone(),
  };
  let mut n = 2u32;
  while taken(&handle) {
    if n > 1000 {
      return Err(format!(
        "no free undo handle for backup session {session_path}"
      ));
    }
    handle = format!("{file_handle}-{n}");
    n += 1;
  }
  let record = UndoRecord {
    handle: handle.clone(),
    instance_root,
    session_sha256,
    session_path,
    system_snapshot: system_snapshot.map(String::from),
    registry_undo,
    rollback_steps,
    changed_paths,
    caller_id,
    child_handles: Vec::new(),
  };
  let path = record_path(base_dir, &handle);
  let json = serde_json::to_vec_pretty(&record).map_err(|e| e.to_string())?;
  write_private_file(&path, &json)?;
  info!(handle = %handle, session = %record.session_path, "undo record registered");
  Ok(handle)
}

/// Register a composite undo record chaining multiple split-transaction segment
/// handles (e.g. user-local + `sys:` system handles) so a single manual Undo
/// reverts EVERY completed segment in reverse order instead of dropping user handles.
pub fn register_composite(
  base_dir: &Path,
  child_handles: Vec<String>,
  changed_paths: Vec<String>,
) -> Result<String, String> {
  if child_handles.is_empty() {
    return Err("composite undo record requires at least one child handle".into());
  }
  let suffix = uuid::Uuid::new_v4().simple().to_string();
  let handle = format!("{FILE_BACKUP_HANDLE_PREFIX}split-{}", &suffix[..12]);
  let record = UndoRecord {
    handle: handle.clone(),
    instance_root: String::new(),
    session_sha256: String::new(),
    session_path: String::new(),
    system_snapshot: None,
    registry_undo: Vec::new(),
    rollback_steps: Vec::new(),
    changed_paths,
    caller_id: None,
    child_handles,
  };
  let path = record_path(base_dir, &handle);
  let json = serde_json::to_vec_pretty(&record).map_err(|e| e.to_string())?;
  write_private_file(&path, &json)?;
  info!(handle = %handle, segments = record.child_handles.len(), "composite undo record registered");
  Ok(handle)
}

/// Remove a consumed undo record file after all its child handles have been undone.
pub fn remove_record(base_dir: &Path, handle: &str) {
  let _ = std::fs::remove_file(record_path(base_dir, handle));
}

/// Update a composite undo record on disk to retain only the child handles that
/// have NOT yet been undone (used when a multi-segment rollback partially fails
/// so retrying Undo only replays the remaining failed segments).
pub fn update_composite_children(
  base_dir: &Path,
  handle: &str,
  remaining_children: Vec<String>,
) -> Result<(), String> {
  if remaining_children.is_empty() {
    remove_record(base_dir, handle);
    return Ok(());
  }
  let Some(mut record) = lookup(base_dir, handle) else {
    return Err(format!("composite undo record {handle} not found"));
  };
  record.child_handles = remaining_children;
  let path = record_path(base_dir, handle);
  let json = serde_json::to_vec_pretty(&record).map_err(|e| e.to_string())?;
  write_private_file(&path, &json)
}

/// Look up the undo record for a handle, if this agent registered one.
pub fn lookup(base_dir: &Path, handle: &str) -> Option<UndoRecord> {
  let bytes = read_regular_bounded(&record_path(base_dir, handle), 1024 * 1024).ok()?;
  let record: UndoRecord = serde_json::from_slice(&bytes).ok()?;
  (record.handle == handle).then_some(record)
}

/// Load the backup a record points at, after checking the descriptor is the
/// one that was registered and belongs to the recorded instance.
///
/// Reads the session descriptor ONCE, verifies its SHA-256 against the pinned
/// digest in constant time, and parses those exact bytes to prevent TOCTOU.
pub fn load_backup(record: &UndoRecord) -> Result<FileBackup, String> {
  use subtle::ConstantTimeEq;
  let bytes = read_regular_bounded(Path::new(&record.session_path), MAX_SESSION_JSON_BYTES)?;
  let actual = format!("{:x}", Sha256::digest(&bytes));
  if !bool::from(actual.as_bytes().ct_eq(record.session_sha256.as_bytes())) {
    return Err(format!(
      "backup session {} changed since the fix was applied; refusing to restore from it",
      record.session_path
    ));
  }
  let backup = FileBackup::load_session_from_bytes(&record.session_path, &bytes)?;
  if backup.instance_root() != record.instance_root {
    return Err("backup session belongs to a different instance".into());
  }
  Ok(backup)
}

/// How a manual Undo was carried out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UndoMethod {
  SystemSnapshot,
  FileBackup(FileRestoreReport),
  ActionsOnly,
}

/// Result of [`manual_undo`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoReport {
  pub method: UndoMethod,
  /// Why the system snapshot wasn't used, when the file backup was.
  pub snapshot_error: Option<String>,
  /// Number of persisted Windows registry undo entries reverted.
  pub registry_reverted: usize,
  /// Package-declared rollback steps for the IPC layer to execute.
  pub rollback_steps: Vec<String>,
}

/// Manual Undo core, with the system-snapshot rollback injected so tests can
/// make it fail.
///
/// Delegates to [`manual_undo_with_steps`] with a no-op rollback-step runner.
pub async fn manual_undo<F, Fut>(
  base_dir: &Path,
  handle: &str,
  use_system_snapshot: bool,
  snapshot_rollback: F,
) -> Result<UndoReport, String>
where
  F: FnOnce() -> Fut,
  Fut: std::future::Future<Output = Result<(), String>>,
{
  manual_undo_with_steps(
    base_dir,
    handle,
    use_system_snapshot,
    snapshot_rollback,
    |_| async { Ok(()) },
  )
  .await
}

/// Transactional Manual Undo core executing:
/// 1. Pre-validation of BOTH the SHA-256-pinned file backup AND persisted
///    Windows registry undo entries BEFORE mutating system state.
/// 2. System snapshot / file-backup restore AND Windows registry rollback
///    (inside `spawn_blocking`, without abandoning file restore if registry
///    rollback fails) AND package-declared `rollback_steps`.
/// 3. Deletion of the undo record ONLY after all phases succeed.
pub async fn manual_undo_with_steps<F, Fut, S, SFut>(
  base_dir: &Path,
  handle: &str,
  use_system_snapshot: bool,
  snapshot_rollback: F,
  run_rollback_steps: S,
) -> Result<UndoReport, String>
where
  F: FnOnce() -> Fut,
  Fut: std::future::Future<Output = Result<(), String>>,
  S: FnOnce(Vec<String>) -> SFut,
  SFut: std::future::Future<Output = Result<(), String>>,
{
  let Some(record) = lookup(base_dir, handle) else {
    return snapshot_rollback().await.map(|()| UndoReport {
      method: UndoMethod::SystemSnapshot,
      snapshot_error: None,
      registry_reverted: 0,
      rollback_steps: Vec::new(),
    });
  };

  // Phase 1: Validate BOTH backup integrity and registry undo entries BEFORE
  // mutating anything on disk or in the Windows registry.
  let mut reg_log_opt = if !record.registry_undo.is_empty() {
    Some(crate::agent::native_ops::RegistryUndoLog::from_persisted(
      &record.registry_undo,
    )?)
  } else {
    None
  };
  let preloaded_backup = if !record.session_path.is_empty() {
    let rec_clone = record.clone();
    Some(
      tokio::task::spawn_blocking(move || load_backup(&rec_clone))
        .await
        .map_err(|e| format!("backup load task failed: {e}"))??,
    )
  } else {
    None
  };

  let registry_reverted = record.registry_undo.len();
  let rollback_steps = record.rollback_steps.clone();
  let mut errors: Vec<String> = Vec::new();

  // Phase 2a: Restore files via system snapshot or preloaded file backup.
  let mut snapshot_error = None;
  let mut method_opt: Option<UndoMethod> = None;

  if record.system_snapshot.is_some() {
    if use_system_snapshot {
      match snapshot_rollback().await {
        Ok(()) => {
          method_opt = Some(UndoMethod::SystemSnapshot);
        }
        Err(e) => {
          warn!(handle = %handle, error = %e, "system snapshot undo failed; falling back to the file backup");
          snapshot_error = Some(e);
        }
      }
    } else {
      info!(handle = %handle, "system snapshots disabled ({DISABLE_SYSTEM_SNAPSHOT_ENV}); using the file backup");
      snapshot_error = Some(format!(
        "system snapshots disabled by {DISABLE_SYSTEM_SNAPSHOT_ENV}"
      ));
    }
  }

  if method_opt.is_none() {
    if let Some(backup) = preloaded_backup {
      match tokio::task::spawn_blocking(move || restore_and_clean(&backup)).await {
        Ok(Ok(report)) => {
          info!(
            handle = %handle,
            files_restored = report.files_restored,
            artifacts_removed = report.artifacts_removed,
            registry_reverted,
            "manual undo restored the instance from its file backup"
          );
          method_opt = Some(UndoMethod::FileBackup(report));
        }
        Ok(Err(e)) => errors.push(format!("file restore failed: {e}")),
        Err(e) => errors.push(format!("restore task failed: {e}")),
      }
    } else if record.system_snapshot.is_some() && snapshot_error.is_some() {
      // System snapshot failed (or disabled) and there is no file backup fallback.
      errors.push(format!(
        "system snapshot restore failed with no file backup fallback: {}",
        snapshot_error.as_deref().unwrap_or("unknown")
      ));
    } else {
      method_opt = Some(UndoMethod::ActionsOnly);
    }
  }

  // Phase 2b: Replay persisted Windows registry undo entries inside spawn_blocking
  // (never abandoning file restore even if registry rollback fails).
  if let Some(mut reg_log) = reg_log_opt.take() {
    match tokio::task::spawn_blocking(move || reg_log.rollback_all()).await {
      Ok(Ok(())) => {}
      Ok(Err(e)) => errors.push(format!("registry rollback failed: {e}")),
      Err(e) => errors.push(format!("registry rollback task failed: {e}")),
    }
  }

  // Phase 2c: Execute persisted package rollback steps BEFORE deleting undo record.
  if !rollback_steps.is_empty()
    && let Err(e) = run_rollback_steps(rollback_steps.clone()).await
  {
    errors.push(format!("rollback steps failed: {e}"));
  }

  if !errors.is_empty() {
    return Err(errors.join("; "));
  }

  // Phase 3: Consume the undo record ONLY after every phase succeeded.
  let _ = std::fs::remove_file(record_path(base_dir, handle));

  Ok(UndoReport {
    method: method_opt.unwrap_or(UndoMethod::ActionsOnly),
    snapshot_error,
    registry_reverted,
    rollback_steps,
  })
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::collections::BTreeMap;

  fn must_not_run(why: &str) -> Result<(), String> {
    panic!("{why}")
  }

  /// Every file under `root` (except the retained session store) with its bytes,
  /// plus every directory, so "byte-identical" also covers the tree's shape.
  fn tree(root: &Path) -> BTreeMap<String, Option<Vec<u8>>> {
    let mut out = BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
      for e in std::fs::read_dir(&dir).unwrap() {
        let e = e.unwrap();
        let p = e.path();
        let rel = p
          .strip_prefix(root)
          .unwrap()
          .to_string_lossy()
          .replace('\\', "/");
        if rel == FileBackup::BACKUP_DIR_NAME {
          continue;
        }
        if e.file_type().unwrap().is_dir() {
          out.insert(format!("{rel}/"), None);
          pending.push(p);
        } else {
          out.insert(rel, Some(std::fs::read(&p).unwrap()));
        }
      }
    }
    out
  }

  /// A small modded instance, backed up the way `minecraft_apply_fix` does it.
  fn instance() -> (tempfile::TempDir, FileBackup) {
    let tmp = tempfile::TempDir::new().unwrap();
    let root = tmp.path();
    std::fs::create_dir_all(root.join("mods")).unwrap();
    std::fs::write(root.join("mods").join("create.jar"), b"create-jar").unwrap();
    std::fs::write(root.join("mods").join("flywheel.jar"), b"flywheel-jar").unwrap();
    std::fs::create_dir_all(root.join("config")).unwrap();
    std::fs::write(root.join("config").join("create.toml"), b"a = 1\n").unwrap();
    std::fs::write(root.join("launcher_profiles.json"), b"{\"jvm\":\"-Xmx2G\"}").unwrap();
    let fs = NativeFileSystem;
    let root_s = root.display().to_string();
    let mut b = FileBackup::new(&root_s, &fs).unwrap();
    b.backup_tree(&root_s, &fs, u64::MAX).unwrap();
    (tmp, b)
  }

  /// What the Safe Mode / JVM / loader-mismatch fixes leave in an instance.
  fn apply_fixes(root: &Path) {
    std::fs::create_dir_all(root.join("mods.backup")).unwrap();
    std::fs::copy(
      root.join("mods").join("create.jar"),
      root.join("mods.backup").join("create.jar"),
    )
    .unwrap();
    std::fs::rename(root.join("mods"), root.join("mods.jfx-safe-mode")).unwrap();
    std::fs::create_dir_all(root.join("mods")).unwrap();
    std::fs::copy(
      root.join("launcher_profiles.json"),
      root.join("launcher_profiles.json.backup"),
    )
    .unwrap();
    std::fs::write(root.join("launcher_profiles.json"), b"{\"jvm\":\"-Xmx6G\"}").unwrap();
    std::fs::create_dir_all(root.join("mods.jfx-safe-mode.jfx-prev-20261003T174803Z")).unwrap();
  }

  fn assert_no_leftovers(root: &Path) {
    for leftover in [
      "mods.backup",
      "launcher_profiles.json.backup",
      "mods.jfx-safe-mode",
      "mods.jfx-safe-mode.jfx-prev-20261003T174803Z",
    ] {
      assert!(!root.join(leftover).exists(), "{leftover} left behind");
    }
    assert!(
      root.join(FileBackup::BACKUP_DIR_NAME).is_dir(),
      ".justfixit-backups is retained history"
    );
  }

  #[test]
  fn switch_only_accepts_exactly_one() {
    assert!(system_snapshots_disabled_from(Some("1")));
    assert!(system_snapshots_disabled_from(Some(" 1 ")));
    for v in [None, Some(""), Some("0"), Some("true"), Some("yes")] {
      assert!(!system_snapshots_disabled_from(v), "{v:?}");
    }
  }

  /// Manual Undo after a successful apply with no system snapshot (non-admin
  /// Windows, or the switch): byte-identical restore, leftovers removed.
  #[tokio::test]
  async fn manual_undo_without_snapshot_restores_byte_identically_and_cleans_up() {
    let base = tempfile::TempDir::new().unwrap();
    let (tmp, b) = instance();
    let before = tree(tmp.path());
    let handle = register(base.path(), &b, None).unwrap();
    assert!(handle.starts_with(FILE_BACKUP_HANDLE_PREFIX), "{handle}");

    apply_fixes(tmp.path());
    assert_ne!(tree(tmp.path()), before);

    let report = manual_undo(base.path(), &handle, true, || async {
      must_not_run("no system snapshot was taken, so it must not be tried")
    })
    .await
    .unwrap();
    let UndoMethod::FileBackup(r) = &report.method else {
      panic!("expected the file backup, got {report:?}")
    };
    assert_eq!(r.files_restored, 4);
    assert!(r.cleanup_failures.is_empty(), "{:?}", r.cleanup_failures);
    assert_eq!(report.snapshot_error, None);
    assert_eq!(
      tree(tmp.path()),
      before,
      "instance must be byte-identical to before the fix"
    );
    assert_no_leftovers(tmp.path());
    assert!(lookup(base.path(), &handle).is_none(), "record is consumed");
  }

  // ---- QA 0.1.3 issue #3: the user's own mods.backup / mods.jfx-safe-mode ----

  const USER_BACKUP: &[u8] = b"user's own notes called mods.backup";
  const USER_SAFE: &[u8] = b"user's own file called mods.jfx-safe-mode";

  /// Forge instance holding BOTH user files, backed up like minecraft_apply_fix.
  fn instance_with_user_files() -> (tempfile::TempDir, FileBackup) {
    let tmp = tempfile::TempDir::new().unwrap();
    let root = tmp.path();
    std::fs::create_dir_all(root.join("mods")).unwrap();
    std::fs::write(
      root.join("mods").join("create-1.20.1-0.5.1.f.jar"),
      b"create",
    )
    .unwrap();
    std::fs::write(root.join("mods").join("jei-1.20.1.jar"), b"jei").unwrap();
    std::fs::create_dir_all(root.join("versions").join("1.20.1-forge-47.2.0")).unwrap();
    std::fs::write(
      root.join("launcher_profiles.json"),
      r#"{"profiles":{"forge":{"name":"forge","type":"custom","lastVersionId":"1.20.1-forge-47.2.0"}}}"#,
    )
    .unwrap();
    std::fs::write(root.join("mods.backup"), USER_BACKUP).unwrap();
    std::fs::write(root.join("mods.jfx-safe-mode"), USER_SAFE).unwrap();
    let fs = NativeFileSystem;
    let root_s = root.display().to_string();
    let mut b = FileBackup::new(&root_s, &fs).unwrap();
    b.backup_tree(&root_s, &fs, u64::MAX).unwrap();
    (tmp, b)
  }

  /// The real loader-mismatch package, network step 4 swapped for `step4`.
  fn loader_mismatch_with(step4: serde_json::Value) -> String {
    let mut v: serde_json::Value =
      serde_json::from_str(justfixit_minecraft_native::repair::JFX_LOADER_MISMATCH).unwrap();
    let steps = v["execution"]["steps"].as_array_mut().unwrap();
    let i = steps.iter().position(|s| s["step"] == 4).unwrap();
    steps[i] = step4;
    v.to_string()
  }

  fn run_package(
    src: &str,
    root: &Path,
  ) -> justfixit_minecraft_core::jfx_executor::ExecutionOutcome {
    use justfixit_minecraft_core::jfx_executor::JfxExecutor;
    let pkg = justfixit_minecraft_native::repair::parse_jfx_package(src).unwrap();
    let (fs, ar) = (
      NativeFileSystem,
      justfixit_minecraft_native::NativeArchiveReader,
    );
    let handler = justfixit_minecraft_native::repair::MinecraftRepairOps::new(false);
    JfxExecutor::new(
      &fs,
      &ar,
      &root.display().to_string(),
      16 * 1024 * 1024 * 1024,
    )
    .with_native_handler(&handler)
    .execute(&pkg)
  }

  fn assert_user_files_intact(root: &Path) {
    assert_eq!(
      std::fs::read(root.join("mods.backup")).unwrap(),
      USER_BACKUP
    );
    assert_eq!(
      std::fs::read(root.join("mods.jfx-safe-mode")).unwrap(),
      USER_SAFE
    );
  }

  /// Both user files, loader-mismatch + Safe Mode succeed, then manual Undo:
  /// byte-identical, the user's files never touched, fix artifacts gone.
  #[tokio::test(flavor = "multi_thread")]
  async fn user_files_at_artifact_names_apply_then_manual_undo() {
    let base = tempfile::TempDir::new().unwrap();
    let (tmp, b) = instance_with_user_files();
    let before = tree(tmp.path());
    let handle = register(base.path(), &b, None).unwrap();

    let ok =
      serde_json::json!({"step": 4, "op": "LOG", "args": {"message": "ok"}, "on_fail": "ROLLBACK"});
    let o = run_package(&loader_mismatch_with(ok), tmp.path());
    assert!(o.success, "{:?} {:?}", o.error, o.log);
    let o = run_package(
      justfixit_minecraft_native::repair::JFX_MODS_SAFE_MODE,
      tmp.path(),
    );
    assert!(o.success, "{:?} {:?}", o.error, o.log);
    assert_user_files_intact(tmp.path());
    assert!(tmp.path().join("mods.backup.jfx-1").is_dir());
    assert!(tmp.path().join("mods.jfx-safe-mode.jfx-1").is_dir());

    let report = manual_undo(base.path(), &handle, false, || async {
      must_not_run("system snapshot disabled")
    })
    .await
    .unwrap();
    let UndoMethod::FileBackup(r) = &report.method else {
      panic!("expected the file backup, got {report:?}")
    };
    assert!(r.cleanup_failures.is_empty(), "{:?}", r.cleanup_failures);
    assert_eq!(tree(tmp.path()), before, "instance must be byte-identical");
    assert_user_files_intact(tmp.path());
  }

  /// Both user files, loader-mismatch fails mid-way: the run's auto-restore
  /// (same restore_and_clean) brings everything back byte-identically.
  #[test]
  fn user_files_at_artifact_names_failed_apply_then_auto_restore() {
    let (tmp, b) = instance_with_user_files();
    let before = tree(tmp.path());
    let fail = serde_json::json!({"step": 4, "op": "RENAME_DIR",
      "args": {"source": "$mc_dir/no-such-dir", "dest": "$mc_dir/no-such-dir.x"}, "on_fail": "ROLLBACK"});
    let o = run_package(&loader_mismatch_with(fail), tmp.path());
    assert!(!o.success);
    assert!(
      !o.error.clone().unwrap_or_default().contains("os error 17"),
      "{:?}",
      o.error
    );
    assert_user_files_intact(tmp.path());

    let r = restore_and_clean(&b).unwrap();
    assert!(r.cleanup_failures.is_empty(), "{:?}", r.cleanup_failures);
    assert_eq!(tree(tmp.path()), before, "instance must be byte-identical");
  }

  /// The exact broken state QA's build 80788ec2 left (a fix FOLDER at the
  /// user's mods.backup file, the user's file renamed to mods.jfx-safe-mode
  /// over their folder, mods/ empty): restore used to stop at os error 21.
  /// Now it restores byte-identically and keeps what was in the way.
  #[tokio::test]
  async fn undo_handles_file_vs_directory_swaps_without_losing_anything() {
    let base = tempfile::TempDir::new().unwrap();
    let tmp = tempfile::TempDir::new().unwrap();
    let root = tmp.path();
    std::fs::create_dir_all(root.join("mods")).unwrap();
    std::fs::write(root.join("mods").join("create.jar"), b"create").unwrap();
    std::fs::write(root.join("mods.backup"), USER_BACKUP).unwrap();
    std::fs::create_dir_all(root.join("mods.jfx-safe-mode")).unwrap();
    std::fs::write(
      root.join("mods.jfx-safe-mode").join("marker.txt"),
      b"marker",
    )
    .unwrap();
    let fs = NativeFileSystem;
    let root_s = root.display().to_string();
    let mut b = FileBackup::new(&root_s, &fs).unwrap();
    b.backup_tree(&root_s, &fs, u64::MAX).unwrap();
    let before = tree(root);
    let handle = register(base.path(), &b, None).unwrap();

    // What 80788ec2 left behind.
    std::fs::rename(root.join("mods.jfx-safe-mode"), root.join("prev")).unwrap();
    std::fs::rename(root.join("mods.backup"), root.join("mods.jfx-safe-mode")).unwrap();
    std::fs::create_dir_all(root.join("mods.backup")).unwrap();
    std::fs::rename(
      root.join("mods").join("create.jar"),
      root.join("mods.backup").join("create.jar"),
    )
    .unwrap();

    let report = manual_undo(base.path(), &handle, false, || async {
      must_not_run("disabled")
    })
    .await
    .unwrap();
    let UndoMethod::FileBackup(r) = &report.method else {
      panic!("expected the file backup, got {report:?}")
    };
    assert!(r.cleanup_failures.is_empty(), "{:?}", r.cleanup_failures);
    assert_eq!(tree(root), before, "instance must be byte-identical");
    // What was in the way was moved into the retained history, not deleted.
    let displaced = std::path::PathBuf::from(format!("{}.displaced", b.backup_dir()));
    assert!(displaced.join("mods.backup").join("create.jar").is_file());
    assert_eq!(
      std::fs::read(displaced.join("mods.jfx-safe-mode")).unwrap(),
      USER_BACKUP
    );
  }

  /// Fixture: both a system snapshot and a file backup exist, and the
  /// snapshot fails (mount_apfs needs root on macOS). Undo must fall back.
  #[tokio::test]
  async fn failing_snapshot_falls_back_to_the_file_backup() {
    let base = tempfile::TempDir::new().unwrap();
    let (tmp, b) = instance();
    let before = tree(tmp.path());
    let handle = register(base.path(), &b, Some("2026-10-03-104858")).unwrap();
    assert_eq!(handle, "2026-10-03-104858");
    apply_fixes(tmp.path());

    let tried = std::sync::atomic::AtomicBool::new(false);
    let report = manual_undo(base.path(), &handle, true, || async {
      tried.store(true, std::sync::atomic::Ordering::SeqCst);
      Err("mounting APFS snapshot requires root (agent euid 501)".to_string())
    })
    .await
    .unwrap();
    assert!(
      tried.load(std::sync::atomic::Ordering::SeqCst),
      "snapshot is tried first"
    );
    assert!(
      matches!(report.method, UndoMethod::FileBackup(_)),
      "{report:?}"
    );
    assert!(report.snapshot_error.unwrap().contains("requires root"));
    assert_eq!(tree(tmp.path()), before);
    assert_no_leftovers(tmp.path());
  }

  /// With the switch, a recorded snapshot isn't even tried.
  #[tokio::test]
  async fn disabled_switch_skips_the_snapshot() {
    let base = tempfile::TempDir::new().unwrap();
    let (tmp, b) = instance();
    let before = tree(tmp.path());
    let handle = register(base.path(), &b, Some("2026-10-03-104858")).unwrap();
    apply_fixes(tmp.path());
    let report = manual_undo(base.path(), &handle, false, || async {
      must_not_run("system snapshots are disabled")
    })
    .await
    .unwrap();
    assert!(matches!(report.method, UndoMethod::FileBackup(_)));
    assert_eq!(tree(tmp.path()), before);
  }

  /// A working snapshot is still preferred, and no file restore runs.
  #[tokio::test]
  async fn working_snapshot_is_preferred() {
    let base = tempfile::TempDir::new().unwrap();
    let (tmp, b) = instance();
    let handle = register(base.path(), &b, Some("vss-{1234}")).unwrap();
    apply_fixes(tmp.path());
    let report = manual_undo(base.path(), &handle, true, || async { Ok(()) })
      .await
      .unwrap();
    assert_eq!(report.method, UndoMethod::SystemSnapshot);
    assert!(
      tmp.path().join("mods.backup").exists(),
      "file backup not used"
    );
  }

  /// Not a Minecraft fix (no record): unchanged, snapshot only, and its
  /// failure is the result.
  #[tokio::test]
  async fn unregistered_handle_keeps_snapshot_only_behaviour() {
    let base = tempfile::TempDir::new().unwrap();
    let err = manual_undo(base.path(), "2026-01-01-000000", false, || async {
      Err("no such snapshot".to_string())
    })
    .await
    .unwrap_err();
    assert_eq!(err, "no such snapshot");
  }

  /// A descriptor edited after the apply is refused and nothing is restored.
  #[tokio::test]
  async fn tampered_session_is_refused() {
    let base = tempfile::TempDir::new().unwrap();
    let (tmp, b) = instance();
    let handle = register(base.path(), &b, None).unwrap();
    apply_fixes(tmp.path());
    let session = b.session_path();
    let mut text = std::fs::read_to_string(&session).unwrap();
    text.push(' ');
    std::fs::write(&session, text).unwrap();
    let err = manual_undo(base.path(), &handle, true, || async { Ok(()) })
      .await
      .unwrap_err();
    assert!(err.contains("changed since the fix was applied"), "{err}");
    assert!(tmp.path().join("mods.backup").exists(), "nothing restored");
  }

  /// Windows: no VSS snapshot without admin, so the handle is the file-backup
  /// one and Undo restores `\`-separated paths from the backup.
  #[cfg(windows)]
  #[tokio::test]
  async fn windows_non_admin_undo_uses_the_file_backup() {
    let base = tempfile::TempDir::new().unwrap();
    let (tmp, b) = instance();
    assert!(
      b.instance_root().contains('\\'),
      "Windows temp paths use backslashes"
    );
    let before = tree(tmp.path());
    let handle = register(base.path(), &b, None).unwrap();
    assert!(handle.starts_with(FILE_BACKUP_HANDLE_PREFIX));
    apply_fixes(tmp.path());
    let report = manual_undo(base.path(), &handle, true, || async {
      Err("vssadmin: access denied".to_string())
    })
    .await
    .unwrap();
    assert!(matches!(report.method, UndoMethod::FileBackup(_)));
    assert_eq!(tree(tmp.path()), before);
    assert_no_leftovers(tmp.path());
  }

  /// macOS: the agent isn't root, so the APFS path is refused and Undo
  /// still restores the instance.
  #[cfg(target_os = "macos")]
  #[tokio::test]
  async fn macos_non_root_undo_falls_back_from_apfs() {
    let base = tempfile::TempDir::new().unwrap();
    let (tmp, b) = instance();
    let before = tree(tmp.path());
    let handle = register(base.path(), &b, Some("2026-10-03-999999")).unwrap();
    apply_fixes(tmp.path());
    let changed = vec![b.instance_root().to_string()];
    let report = manual_undo(base.path(), &handle, true, || async move {
      crate::platform::rollback_snapshot("2026-10-03-999999", &changed)
        .await
        .map_err(|e| e.to_string())
    })
    .await
    .unwrap();
    assert!(
      matches!(report.method, UndoMethod::FileBackup(_)),
      "{report:?}"
    );
    assert_eq!(tree(tmp.path()), before);
    assert_no_leftovers(tmp.path());
  }

  #[test]
  fn suffix_under_root_is_component_aware_and_refuses_traversal() {
    assert_eq!(
      suffix_under_root("/home/a/x.cfg", "/home/a", false),
      Some("/x.cfg")
    );
    assert_eq!(
      suffix_under_root("/home/a/x.cfg", "/home/a/", false),
      Some("/x.cfg")
    );
    assert_eq!(suffix_under_root("/home/ab/x.cfg", "/home/a", false), None);
    assert_eq!(suffix_under_root("/home/a", "/home/a", false), None);
    assert_eq!(suffix_under_root("/home/a/../b/x", "/home/a", false), None);
    assert_eq!(suffix_under_root("/HOME/a/x", "/home/a", false), None);
    // Windows rules: either separator, ASCII case-insensitive.
    assert_eq!(
      suffix_under_root(r"c:\users\Bob\AppData\x.jar", r"C:\Users\bob", true),
      Some(r"\AppData\x.jar")
    );
    assert_eq!(
      suffix_under_root(r"C:\Users\bobby\x", r"C:\Users\bob", true),
      None
    );
    assert_eq!(suffix_under_root(r"D:\x", r"C:\Users\bob", true), None);
  }

  #[test]
  fn backup_fix_targets_refuses_home_itself() {
    let home = tempfile::tempdir().unwrap();
    let h = home.path().display().to_string();
    assert!(backup_fix_targets(home.path(), &[h], u64::MAX).is_err());
  }

  // ── Issue #8: unique undo handles ─────────────────────────────────────

  /// Instance `n`: one mod and a profile, backed up like `minecraft_apply_fix`.
  fn named_instance(n: u8) -> (tempfile::TempDir, FileBackup) {
    let tmp = tempfile::TempDir::new().unwrap();
    let root = tmp.path();
    std::fs::create_dir_all(root.join("mods")).unwrap();
    std::fs::write(root.join("mods").join(format!("mod-{n}.jar")), [n; 4]).unwrap();
    std::fs::write(
      root.join("launcher_profiles.json"),
      format!("{{\"i\":{n}}}"),
    )
    .unwrap();
    let fs = NativeFileSystem;
    let root_s = root.display().to_string();
    let mut b = FileBackup::new(&root_s, &fs).unwrap();
    b.backup_tree(&root_s, &fs, u64::MAX).unwrap();
    (tmp, b)
  }

  async fn undo_file_backup(base: &Path, handle: &str) -> FileRestoreReport {
    let report = manual_undo(base, handle, false, || async {
      must_not_run("system snapshots are disabled")
    })
    .await
    .unwrap();
    let UndoMethod::FileBackup(r) = report.method else {
      panic!("expected the file backup, got {report:?}")
    };
    r
  }

  /// Acceptance for issue #8: two instances applied back to back (the same
  /// second) get different handles, and each manual Undo restores only its
  /// own instance.
  #[tokio::test]
  async fn two_instances_applied_in_the_same_second_each_undo_only_their_own() {
    let base = tempfile::TempDir::new().unwrap();
    let (a, ba) = named_instance(1);
    let (b, bb) = named_instance(2);
    let (before_a, before_b) = (tree(a.path()), tree(b.path()));
    let ha = register(base.path(), &ba, None).unwrap();
    let hb = register(base.path(), &bb, None).unwrap();
    assert!(ha.starts_with(FILE_BACKUP_HANDLE_PREFIX), "{ha}");
    assert!(hb.starts_with(FILE_BACKUP_HANDLE_PREFIX), "{hb}");
    assert_ne!(ha, hb, "handles collided");
    assert_eq!(
      lookup(base.path(), &ha).unwrap().instance_root,
      ba.instance_root()
    );
    assert_eq!(
      lookup(base.path(), &hb).unwrap().instance_root,
      bb.instance_root()
    );

    apply_fixes_one(a.path());
    apply_fixes_one(b.path());
    let changed_b = tree(b.path());

    undo_file_backup(base.path(), &ha).await;
    assert_eq!(tree(a.path()), before_a, "A not restored");
    assert_eq!(tree(b.path()), changed_b, "undoing A touched B");

    undo_file_backup(base.path(), &hb).await;
    assert_eq!(tree(b.path()), before_b, "B not restored");
    assert_eq!(tree(a.path()), before_a);
  }

  /// A Safe Mode-style change to one small instance.
  fn apply_fixes_one(root: &Path) {
    std::fs::rename(root.join("mods"), root.join("mods.jfx-safe-mode")).unwrap();
    std::fs::create_dir_all(root.join("mods")).unwrap();
    std::fs::write(root.join("launcher_profiles.json"), b"{\"jvm\":\"-Xmx6G\"}").unwrap();
  }

  /// Two applies that got the same platform snapshot ID (APFS names local
  /// snapshots by the second too) must not share an undo record either.
  #[tokio::test]
  async fn a_reused_snapshot_id_gets_a_unique_handle_and_keeps_the_snapshot() {
    let base = tempfile::TempDir::new().unwrap();
    let (a, ba) = named_instance(1);
    let (b, bb) = named_instance(2);
    let before_b = tree(b.path());
    let snap = "com.apple.TimeMachine.2026-10-17-081203.local";
    let ha = register(base.path(), &ba, Some(snap)).unwrap();
    let hb = register(base.path(), &bb, Some(snap)).unwrap();
    assert_eq!(ha, snap);
    assert_ne!(ha, hb);
    assert!(hb.starts_with(FILE_BACKUP_HANDLE_PREFIX), "{hb}");
    let rb = lookup(base.path(), &hb).unwrap();
    assert_eq!(rb.system_snapshot.as_deref(), Some(snap));
    assert_eq!(rb.instance_root, bb.instance_root());
    assert_eq!(
      lookup(base.path(), &ha).unwrap().instance_root,
      ba.instance_root()
    );

    apply_fixes_one(a.path());
    apply_fixes_one(b.path());
    let changed_a = tree(a.path());
    let report = manual_undo(base.path(), &hb, true, || async {
      Err("mounting APFS snapshot requires root".to_string())
    })
    .await
    .unwrap();
    assert!(
      matches!(report.method, UndoMethod::FileBackup(_)),
      "{report:?}"
    );
    assert_eq!(tree(b.path()), before_b);
    assert_eq!(tree(a.path()), changed_a, "undoing B touched A");
  }

  /// Re-registering the same session keeps its handle (no `-2` suffix).
  #[test]
  fn registering_the_same_session_again_keeps_its_handle() {
    let base = tempfile::TempDir::new().unwrap();
    let (_a, ba) = named_instance(1);
    let h1 = register(base.path(), &ba, None).unwrap();
    let h2 = register(base.path(), &ba, None).unwrap();
    assert_eq!(h1, h2);
  }

  /// Backward compatibility: a record and session from before issue #8
  /// (`jfx-backup-2026-10-03_174803`, second-resolution name) still undo.
  #[tokio::test]
  async fn a_pre_issue8_handle_still_undoes() {
    let base = tempfile::TempDir::new().unwrap();
    let (a, ba) = named_instance(1);
    let before = tree(a.path());
    let fs = NativeFileSystem;
    let new_dir = ba.backup_dir().to_string();
    let new_name = Path::new(&new_dir)
      .file_name()
      .unwrap()
      .to_string_lossy()
      .into_owned();
    let legacy_name = "2026-10-03_174803";
    let legacy_dir = new_dir.replace(&new_name, legacy_name);
    let new_session = ba.save_session(&fs).unwrap();
    let json = std::fs::read_to_string(&new_session)
      .unwrap()
      .replace(&new_name, legacy_name);
    let legacy_session = format!("{legacy_dir}{}", FileBackup::SESSION_SUFFIX);
    std::fs::rename(&new_dir, &legacy_dir).unwrap();
    std::fs::remove_file(&new_session).unwrap();
    std::fs::write(&legacy_session, json).unwrap();
    let handle = format!("{FILE_BACKUP_HANDLE_PREFIX}{legacy_name}");
    let record = UndoRecord {
      handle: handle.clone(),
      instance_root: ba.instance_root().to_string(),
      session_sha256: sha256_file(&legacy_session).unwrap(),
      session_path: legacy_session,
      system_snapshot: None,
      registry_undo: Vec::new(),
      rollback_steps: Vec::new(),
      changed_paths: Vec::new(),
      caller_id: None,
      child_handles: Vec::new(),
    };
    let path = record_path(base.path(), &handle);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, serde_json::to_vec_pretty(&record).unwrap()).unwrap();

    apply_fixes_one(a.path());
    assert_ne!(tree(a.path()), before);
    undo_file_backup(base.path(), &handle).await;
    assert_eq!(tree(a.path()), before);
  }

  // ── Security hardening (#192) regression tests ───────────────────

  #[cfg(unix)]
  #[test]
  fn backup_fix_targets_rejects_symlink_escaping_home() {
    use std::os::unix::fs::symlink;
    let home = tempfile::TempDir::new().unwrap();
    let outside = tempfile::TempDir::new().unwrap();
    let secret = outside.path().join("secret.txt");
    std::fs::write(&secret, b"outside").unwrap();

    // Symlinked directory inside home pointing outside
    let escape_dir = home.path().join("escape");
    symlink(outside.path(), &escape_dir).unwrap();
    let escaped_target = escape_dir.join("secret.txt").display().to_string();
    let err = backup_fix_targets(home.path(), &[escaped_target], u64::MAX).unwrap_err();
    assert!(err.contains("symlink"), "expected symlink error: {err}");

    // Symlinked file inside home pointing outside
    let file_link = home.path().join("link.txt");
    symlink(&secret, &file_link).unwrap();
    let err =
      backup_fix_targets(home.path(), &[file_link.display().to_string()], u64::MAX).unwrap_err();
    assert!(err.contains("symlink"), "expected symlink error: {err}");
  }

  #[cfg(unix)]
  #[test]
  fn register_sets_private_permissions_on_undo_dir_and_record() {
    use std::os::unix::fs::PermissionsExt;
    let base = tempfile::TempDir::new().unwrap();
    let (_tmp, b) = instance();
    let handle = register(base.path(), &b, None).unwrap();
    let rec_path = record_path(base.path(), &handle);
    let rec_mode = std::fs::metadata(&rec_path).unwrap().permissions().mode() & 0o777;
    let dir_mode = std::fs::metadata(rec_path.parent().unwrap())
      .unwrap()
      .permissions()
      .mode()
      & 0o777;
    assert_eq!(rec_mode, 0o600);
    assert_eq!(dir_mode, 0o700);
  }

  #[test]
  fn register_composite_persists_child_handles_and_remove_record_cleans_up() {
    let base = tempfile::TempDir::new().unwrap();
    let (_a, ba) = named_instance(1);
    let (_b, bb) = named_instance(2);
    let child1 = register(base.path(), &ba, None).unwrap();
    let child2 = register(base.path(), &bb, None).unwrap();

    let composite = register_composite(
      base.path(),
      vec![child1.clone(), child2.clone()],
      vec![
        "/tmp/a".to_string(),
        "registry:HKCU\\Software\\Test".to_string(),
      ],
    )
    .unwrap();

    let loaded = lookup(base.path(), &composite).expect("composite record must be loadable");
    assert_eq!(loaded.child_handles, vec![child1.clone(), child2.clone()]);
    assert_eq!(loaded.changed_paths.len(), 2);

    // Partial failure pruning retains only remaining failed handles.
    update_composite_children(base.path(), &composite, vec![child1.clone()]).unwrap();
    let pruned = lookup(base.path(), &composite).expect("pruned composite record must exist");
    assert_eq!(pruned.child_handles, vec![child1]);

    // Updating with empty remaining children removes the composite record.
    update_composite_children(base.path(), &composite, Vec::new()).unwrap();
    assert!(
      lookup(base.path(), &composite).is_none(),
      "update_composite_children(empty) must delete composite undo record"
    );
  }

  // ── Backup permissions, symlinked root, and cumulative DoS cap ──

  #[cfg(unix)]
  #[test]
  fn bug037_backup_fix_targets_rejects_symlinked_backups_root() {
    use std::os::unix::fs::symlink;
    let home = tempfile::TempDir::new().unwrap();
    let outside = tempfile::TempDir::new().unwrap();
    let target = home.path().join("cfg.txt");
    std::fs::write(&target, b"hello").unwrap();

    symlink(
      outside.path(),
      home.path().join(FileBackup::BACKUP_DIR_NAME),
    )
    .unwrap();

    let err =
      backup_fix_targets(home.path(), &[target.display().to_string()], 1024 * 1024).unwrap_err();
    assert!(
      err.contains("symlinked backup root"),
      "expected symlinked backup root rejection, got: {err}"
    );
    assert!(
      std::fs::read_dir(outside.path()).unwrap().next().is_none(),
      "symlinked backup root target must remain untouched"
    );
  }

  #[cfg(unix)]
  #[test]
  fn bug037_backup_enforces_0700_0600_and_preserves_original_permissions_on_restore() {
    use std::os::unix::fs::PermissionsExt;

    let home = tempfile::TempDir::new().unwrap();
    let secret = home.path().join("private.key");
    let script = home.path().join("helper.sh");
    std::fs::write(&secret, b"super-secret-key").unwrap();
    std::fs::write(&script, b"#!/bin/sh\necho hi\n").unwrap();
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

    let backup = backup_fix_targets(
      home.path(),
      &[secret.display().to_string(), script.display().to_string()],
      1024 * 1024,
    )
    .unwrap();

    // Backup root and session dir must be strictly 0o700.
    let backups_root = home.path().join(FileBackup::BACKUP_DIR_NAME);
    assert_eq!(
      std::fs::metadata(&backups_root)
        .unwrap()
        .permissions()
        .mode()
        & 0o777,
      0o700
    );
    assert_eq!(
      std::fs::metadata(backup.backup_dir())
        .unwrap()
        .permissions()
        .mode()
        & 0o777,
      0o700
    );

    // Every staged backup blob must be strictly 0o600 (never world-readable 0o644/0o755).
    for f in backup.backed_up_files() {
      let blob_mode = std::fs::metadata(&f.backup).unwrap().permissions().mode() & 0o777;
      assert_eq!(
        blob_mode, 0o600,
        "backup blob {} must be 0o600, got {:o}",
        f.backup, blob_mode
      );
    }

    // Persist + reload session to prove `unix_mode` round-trips through `.session.json`.
    let fs = NativeFileSystem;
    let session_path = backup.save_session(&fs).unwrap();
    assert_eq!(
      std::fs::metadata(&session_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777,
      0o600,
      "session descriptor must be 0o600"
    );
    let reloaded = FileBackup::load_session(&session_path, &fs).unwrap();

    // Mutate both files AND alter their permissions before restoring.
    std::fs::write(&secret, b"corrupted").unwrap();
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::write(&script, b"corrupted").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o600)).unwrap();

    let report = restore_and_clean(&reloaded).unwrap();
    assert_eq!(report.files_restored, 2);

    // Both content AND original Unix permissions must be restored faithfully.
    assert_eq!(std::fs::read(&secret).unwrap(), b"super-secret-key");
    assert_eq!(
      std::fs::metadata(&secret).unwrap().permissions().mode() & 0o777,
      0o600,
      "restoring a 0o600 file must never widen permissions to 0o644"
    );
    assert_eq!(std::fs::read(&script).unwrap(), b"#!/bin/sh\necho hi\n");
    assert_eq!(
      std::fs::metadata(&script).unwrap().permissions().mode() & 0o777,
      0o755,
      "restoring a 0o755 file must preserve execute bits"
    );
  }

  #[test]
  fn bug037_backup_fix_targets_enforces_single_cumulative_cap_across_dirs_and_files() {
    let home = tempfile::TempDir::new().unwrap();
    let dir_a = home.path().join("dir_a");
    let dir_b = home.path().join("dir_b");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();
    std::fs::write(dir_a.join("a.bin"), vec![b'A'; 600]).unwrap();
    std::fs::write(dir_b.join("b.bin"), vec![b'B'; 600]).unwrap();

    let standalone_big = home.path().join("big.bin");
    std::fs::write(&standalone_big, vec![b'C'; 700]).unwrap();
    let standalone_small = home.path().join("small.bin");
    std::fs::write(&standalone_small, vec![b'D'; 300]).unwrap();

    // 1. Two directories totaling 1200 bytes exceed 1000-byte cumulative cap
    //    even though each directory individually is 600 <= 1000.
    let err = backup_fix_targets(
      home.path(),
      &[dir_a.display().to_string(), dir_b.display().to_string()],
      1000,
    )
    .unwrap_err();
    assert!(err.contains("backup limit"), "got: {err}");

    // 2. Single oversized file target is rejected by `max_bytes`.
    let err =
      backup_fix_targets(home.path(), &[standalone_big.display().to_string()], 500).unwrap_err();
    assert!(err.contains("backup limit"), "got: {err}");

    // 3. Directory (600) + standalone file (700) = 1300 > 1000 cumulative cap -> rejected.
    let err = backup_fix_targets(
      home.path(),
      &[
        dir_a.display().to_string(),
        standalone_big.display().to_string(),
      ],
      1000,
    )
    .unwrap_err();
    assert!(err.contains("backup limit"), "got: {err}");

    // 4. Directory (600) + standalone file (300) = 900 <= 1000 -> succeeds!
    let ok = backup_fix_targets(
      home.path(),
      &[
        dir_a.display().to_string(),
        standalone_small.display().to_string(),
      ],
      1000,
    )
    .expect("targets within cumulative cap must succeed");
    assert_eq!(ok.backed_up_files().len(), 2);
  }
}
