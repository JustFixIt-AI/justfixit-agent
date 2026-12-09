//! Counts-only, append-only SQLite audit log (`audit.db`).
//!
//! Records every privacy-cleaner phase (`MAP`, `SCAN`, `EXECUTE`, `VERIFY`,
//! `ROLLBACK`, `BLOCKED`) with timestamp, category bitmask, and integer counts
//! only — **never** file paths, file names, or URLs.
//!
//! Security invariants (`BUG-030`):
//! - Rejects symlinks on `path`, its parent, and existing ancestor components.
//! - Enforces `0o700` on the parent directory and owner-UID equality on Unix.
//! - Pre-creates `audit.db` with `O_NOFOLLOW` + `0o600` before `Connection::open`,
//!   propagating all permission errors fail-closed.
//! - Enforces `0o600` on SQLite `-wal` and `-shm` sidecars after enabling WAL
//!   mode and after writes.

use crate::fs_guard::{
  PathGuardError, ensure_private_dir, is_symlink_or_reparse,
  verify_no_symlinks_on_existing_ancestors,
};
use chrono::{DateTime, Utc};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Debug, thiserror::Error)]
pub enum AuditError {
  #[error("sqlite error: {0}")]
  Sqlite(#[from] rusqlite::Error),
  #[error("io error: {0}")]
  Io(#[from] std::io::Error),
  #[error("unsafe audit log path: {0}")]
  UnsafePath(#[from] PathGuardError),
  #[error("audit log lock poisoned")]
  LockPoisoned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuditAction {
  Map,
  Scan,
  Execute,
  Verify,
  Rollback,
  Blocked,
}

impl AuditAction {
  const fn as_str(self) -> &'static str {
    match self {
      Self::Map => "MAP",
      Self::Scan => "SCAN",
      Self::Execute => "EXECUTE",
      Self::Verify => "VERIFY",
      Self::Rollback => "ROLLBACK",
      Self::Blocked => "BLOCKED",
    }
  }

  fn from_str(s: &str) -> Self {
    match s {
      "MAP" => Self::Map,
      "SCAN" => Self::Scan,
      "EXECUTE" => Self::Execute,
      "VERIFY" => Self::Verify,
      "ROLLBACK" => Self::Rollback,
      _ => Self::Blocked,
    }
  }
}

/// Single counts-only audit log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
  pub session_id: String,
  pub timestamp: DateTime<Utc>,
  pub action: AuditAction,
  pub category_bitmask: u32,
  pub item_count: u64,
  pub quarantined_count: u64,
}

/// Durable SQLite audit log storing counts-only privacy-cleaner events.
pub struct AuditLog {
  conn: Mutex<Connection>,
  db_path: Option<PathBuf>,
}

impl std::fmt::Debug for AuditLog {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("AuditLog").finish_non_exhaustive()
  }
}

impl AuditLog {
  /// Open (or create) a hardened on-disk SQLite audit log at `path`.
  ///
  /// Fails closed if `path` or any existing ancestor is a symlink, if the
  /// parent directory or file is owned by another user on Unix, or if `0o700`/
  /// `0o600` permissions cannot be applied to the directory, database, or
  /// `-wal`/`-shm` sidecars.
  pub fn open(path: &Path) -> Result<Self, AuditError> {
    verify_no_symlinks_on_existing_ancestors(path)?;

    if let Some(parent) = path.parent()
      && !parent.as_os_str().is_empty()
    {
      ensure_private_dir(parent)?;
    }

    precreate_private_db_file(path)?;
    // Verify no pre-existing symlinked or foreign-owned SQLite sidecars
    // (-wal/-shm/-journal) exist before SQLite opens or replays them (BUG-030).
    verify_and_harden_sqlite_sidecars(path)?;

    let conn = Connection::open(path)?;
    let log = Self {
      conn: Mutex::new(conn),
      db_path: Some(path.to_path_buf()),
    };
    log.init_schema()?;
    log.harden_sidecars()?;
    Ok(log)
  }

  pub fn open_in_memory() -> Result<Self, AuditError> {
    let conn = Connection::open_in_memory()?;
    let log = Self {
      conn: Mutex::new(conn),
      db_path: None,
    };
    log.init_schema()?;
    Ok(log)
  }

  fn init_schema(&self) -> Result<(), AuditError> {
    let conn = self.conn.lock().map_err(|_| AuditError::LockPoisoned)?;
    let res = conn.execute_batch(
      "
      PRAGMA journal_mode = WAL;
      PRAGMA busy_timeout = 5000;
      CREATE TABLE IF NOT EXISTS privacy_audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        action TEXT NOT NULL,
        category_bitmask INTEGER NOT NULL,
        item_count INTEGER NOT NULL,
        quarantined_count INTEGER NOT NULL
      );
      ",
    );
    drop(conn);
    res?;
    Ok(())
  }

  fn harden_sidecars(&self) -> Result<(), AuditError> {
    if let Some(ref db_path) = self.db_path {
      verify_and_harden_sqlite_sidecars(db_path)?;
    }
    Ok(())
  }

  pub fn append(&self, entry: &AuditEntry) -> Result<(), AuditError> {
    let conn = self.conn.lock().map_err(|_| AuditError::LockPoisoned)?;
    let res = conn.execute(
      "INSERT INTO privacy_audit_log
       (session_id, timestamp, action, category_bitmask, item_count, quarantined_count)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
      params![
        entry.session_id,
        entry.timestamp.to_rfc3339(),
        entry.action.as_str(),
        i64::from(entry.category_bitmask),
        i64::try_from(entry.item_count).unwrap_or(i64::MAX),
        i64::try_from(entry.quarantined_count).unwrap_or(i64::MAX),
      ],
    );
    drop(conn);
    res?;
    self.harden_sidecars()?;
    Ok(())
  }

  /// Count persisted `EXECUTE` audit rows with `timestamp > since` so the
  /// 3-cleanups/hour anti-misuse rate limit survives process restarts.
  pub fn count_recent_executions(&self, since: DateTime<Utc>) -> Result<usize, AuditError> {
    let entries = self.list_entries()?;
    let count = entries
      .iter()
      .filter(|e| e.action == AuditAction::Execute && e.timestamp > since)
      .count();
    Ok(count)
  }

  pub fn list_entries(&self) -> Result<Vec<AuditEntry>, AuditError> {
    let conn = self.conn.lock().map_err(|_| AuditError::LockPoisoned)?;
    let mut stmt = conn.prepare(
      "SELECT session_id, timestamp, action, category_bitmask, item_count, quarantined_count
       FROM privacy_audit_log ORDER BY id ASC",
    )?;
    let rows = stmt.query_map([], |row| {
      let ts_raw: String = row.get(1)?;
      let timestamp = DateTime::parse_from_rfc3339(&ts_raw)
        .map_or_else(|_| Utc::now(), |dt| dt.with_timezone(&Utc));
      let action_str: String = row.get(2)?;
      Ok(AuditEntry {
        session_id: row.get(0)?,
        timestamp,
        action: AuditAction::from_str(&action_str),
        category_bitmask: u32::try_from(row.get::<_, i64>(3)?).unwrap_or(0),
        item_count: u64::try_from(row.get::<_, i64>(4)?).unwrap_or(0),
        quarantined_count: u64::try_from(row.get::<_, i64>(5)?).unwrap_or(0),
      })
    })?;

    let mut out = Vec::new();
    for r in rows {
      out.push(r?);
    }
    drop(stmt);
    drop(conn);
    Ok(out)
  }
}

fn precreate_private_db_file(path: &Path) -> Result<(), AuditError> {
  if let Ok(meta) = std::fs::symlink_metadata(path) {
    if is_symlink_or_reparse(&meta) {
      return Err(AuditError::UnsafePath(PathGuardError::SymlinkRejected));
    }
    if !meta.is_file() {
      return Err(AuditError::UnsafePath(PathGuardError::NotRegularFile));
    }
  }

  let mut opts = std::fs::OpenOptions::new();
  opts.create(true).write(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
  }
  let file = opts.open(path).map_err(|e| {
    #[cfg(unix)]
    if e.raw_os_error() == Some(libc::ELOOP) {
      return AuditError::UnsafePath(PathGuardError::SymlinkRejected);
    }
    AuditError::Io(e)
  })?;

  let fd_meta = file.metadata()?;
  if !fd_meta.is_file() {
    return Err(AuditError::UnsafePath(PathGuardError::NotRegularFile));
  }
  #[cfg(unix)]
  {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if fd_meta.uid() != crate::fs_guard::current_euid() {
      return Err(AuditError::UnsafePath(PathGuardError::OwnershipMismatch));
    }
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
  }
  drop(file);
  Ok(())
}

/// Verify and harden SQLite sidecar files (`-wal`, `-shm`, `-journal`) across
/// all platforms (`BUG-030`).
///
/// Rejects symlinks/reparse points and non-regular files on all OSes. On Unix,
/// opens each existing sidecar with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`,
/// verifies `fstat` regular-file type and effective-UID ownership, and applies
/// `0o600` permissions via descriptor-based `fchmod` (`File::set_permissions`).
fn verify_and_harden_sqlite_sidecars(db_path: &Path) -> Result<(), AuditError> {
  for suffix in ["-wal", "-shm", "-journal"] {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(suffix);
    let sidecar = PathBuf::from(os);

    let meta = match std::fs::symlink_metadata(&sidecar) {
      Ok(m) => m,
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
      Err(e) => return Err(AuditError::Io(e)),
    };
    if is_symlink_or_reparse(&meta) {
      return Err(AuditError::UnsafePath(PathGuardError::SymlinkRejected));
    }
    if !meta.is_file() {
      return Err(AuditError::UnsafePath(PathGuardError::NotRegularFile));
    }

    #[cfg(unix)]
    {
      use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
      let mut opts = std::fs::OpenOptions::new();
      opts
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
      let file = match opts.open(&sidecar) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
          return Err(AuditError::UnsafePath(PathGuardError::SymlinkRejected));
        }
        Err(e) => return Err(AuditError::Io(e)),
      };
      let fd_meta = file.metadata()?;
      if !fd_meta.is_file() {
        return Err(AuditError::UnsafePath(PathGuardError::NotRegularFile));
      }
      if fd_meta.uid() != crate::fs_guard::current_euid() {
        return Err(AuditError::UnsafePath(PathGuardError::OwnershipMismatch));
      }
      file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
  }
  Ok(())
}

#[cfg(all(test, unix))]
mod tests {
  use super::*;
  use std::os::unix::fs::{PermissionsExt, symlink};

  #[test]
  fn audit_log_enforces_0700_dir_0600_db_and_sidecars_and_rejects_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let audit_dir = tmp.path().join("state");
    let db_path = audit_dir.join("privacy-audit.db");

    let log = AuditLog::open(&db_path).unwrap();
    log
      .append(&AuditEntry {
        session_id: "sess-1".to_string(),
        timestamp: Utc::now(),
        action: AuditAction::Map,
        category_bitmask: 1,
        item_count: 2,
        quarantined_count: 0,
      })
      .unwrap();

    let dir_mode = std::fs::symlink_metadata(&audit_dir)
      .unwrap()
      .permissions()
      .mode()
      & 0o777;
    assert_eq!(dir_mode, 0o700);

    let db_mode = std::fs::symlink_metadata(&db_path)
      .unwrap()
      .permissions()
      .mode()
      & 0o777;
    assert_eq!(db_mode, 0o600);

    for suffix in ["-wal", "-shm"] {
      let mut os = db_path.as_os_str().to_os_string();
      os.push(suffix);
      let sidecar = PathBuf::from(os);
      if sidecar.exists() {
        let mode = std::fs::symlink_metadata(&sidecar)
          .unwrap()
          .permissions()
          .mode()
          & 0o777;
        assert_eq!(mode, 0o600, "sidecar {suffix} must be 0600");
      }
    }

    // Symlinked audit db path MUST be rejected
    let outside = tmp.path().join("other.db");
    std::fs::write(&outside, b"").unwrap();
    let link_db = audit_dir.join("link.db");
    symlink(&outside, &link_db).unwrap();
    assert!(matches!(
      AuditLog::open(&link_db),
      Err(AuditError::UnsafePath(PathGuardError::SymlinkRejected))
    ));

    // Symlinked parent directory MUST be rejected
    let real_parent = tmp.path().join("real-parent");
    std::fs::create_dir_all(&real_parent).unwrap();
    let link_parent = tmp.path().join("link-parent");
    symlink(&real_parent, &link_parent).unwrap();
    assert!(matches!(
      AuditLog::open(&link_parent.join("audit.db")),
      Err(AuditError::UnsafePath(PathGuardError::SymlinkRejected))
    ));
  }

  #[test]
  fn audit_log_open_rejects_preexisting_symlinked_wal_without_touching_target() {
    let tmp = tempfile::tempdir().unwrap();
    let audit_dir = tmp.path().join("state");
    std::fs::create_dir_all(&audit_dir).unwrap();
    let db_path = audit_dir.join("privacy-audit.db");

    let external = tmp.path().join("external-secret.bin");
    std::fs::write(&external, b"untouched-external-content").unwrap();

    for suffix in ["-wal", "-shm", "-journal"] {
      let mut os = db_path.as_os_str().to_os_string();
      os.push(suffix);
      let sidecar = PathBuf::from(os);
      symlink(&external, &sidecar).unwrap();

      assert!(
        matches!(
          AuditLog::open(&db_path),
          Err(AuditError::UnsafePath(PathGuardError::SymlinkRejected))
        ),
        "AuditLog::open must reject pre-existing symlinked {suffix} sidecar"
      );
      assert_eq!(
        std::fs::read(&external).unwrap(),
        b"untouched-external-content",
        "external target behind {suffix} symlink must remain untouched"
      );

      std::fs::remove_file(&sidecar).unwrap();
    }
  }
}
