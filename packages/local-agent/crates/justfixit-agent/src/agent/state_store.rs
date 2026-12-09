//! Durable SQLite state store for the autonomous repair orchestrator.
//!
//! Persists three classes of operational state across agent restarts
//! (see `docs/architecture/AGENT_ORCHESTRATION_ARCHITECTURE.md`):
//! 1. **Crash-recovery checkpoints** — active repair steps recorded before
//!    execution and marked complete afterward so an interrupted run can be
//!    detected and rolled back on next boot.
//! 2. **24-hour failed-signature suppression** — prevents the daemon from
//!    re-attempting a failing problem signature in a tight loop.
//! 3. **Per-package outcome ranking** — tracks successes, failures, and
//!    rollbacks per JFX package ID so the resolver prefers proven fixes.

use chrono::{DateTime, Duration, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;
use std::sync::Mutex;

/// Default suppression window for a failing problem signature (24 hours).
pub const DEFAULT_SUPPRESSION_HOURS: i64 = 24;

#[derive(Debug, thiserror::Error)]
pub enum StateStoreError {
  #[error("sqlite error: {0}")]
  Sqlite(#[from] rusqlite::Error),
  #[error("state store lock poisoned")]
  LockPoisoned,
  #[error("io error: {0}")]
  Io(#[from] std::io::Error),
}

/// Persisted checkpoint for an in-flight repair execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairCheckpoint {
  pub run_id: String,
  pub package_id: String,
  pub step_index: u32,
  pub snapshot_id: Option<String>,
  pub started_at: DateTime<Utc>,
  pub completed: bool,
}

/// Aggregated execution statistics for a single JFX package.
#[derive(Debug, Clone, PartialEq)]
pub struct PackageOutcomeStats {
  pub package_id: String,
  pub successes: u64,
  pub failures: u64,
  pub rollbacks: u64,
  pub last_executed_at: DateTime<Utc>,
}

impl PackageOutcomeStats {
  /// Laplace-smoothed success score in `[0.0, 1.0]` used to break ties among
  /// candidate packages (starts at `0.5` with zero runs, penalizes rollbacks).
  #[allow(clippy::cast_precision_loss)]
  pub fn ranking_score(&self) -> f64 {
    let effective_failures = self.failures.saturating_add(self.rollbacks);
    let total = self.successes.saturating_add(effective_failures);
    (self.successes as f64 + 1.0) / (total as f64 + 2.0)
  }
}

/// Thread-safe SQLite store backing crash recovery, suppression, and ranking.
pub struct StateStore {
  conn: Mutex<Connection>,
}

impl std::fmt::Debug for StateStore {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("StateStore").finish_non_exhaustive()
  }
}

/// Reject a symlink or non-regular file at `path` and, on Unix, pre-create it
/// atomically with `0o600` + `O_NOFOLLOW` and enforce `0o600` via `fchmod`.
fn prepare_private_db_file(path: &Path) -> std::io::Result<()> {
  if let Ok(meta) = std::fs::symlink_metadata(path) {
    if meta.file_type().is_symlink() || !meta.is_file() {
      return Err(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!(
          "refusing to open symlink or non-regular file for state store: {}",
          path.display()
        ),
      ));
    }
  }

  #[cfg(unix)]
  {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let file = std::fs::OpenOptions::new()
      .create(true)
      .write(true)
      .mode(0o600)
      .custom_flags(libc::O_NOFOLLOW)
      .open(path)?;
    let opened_meta = file.metadata()?;
    if !opened_meta.is_file() {
      return Err(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!("state store path is not a regular file: {}", path.display()),
      ));
    }
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
  }

  Ok(())
}

/// Ensure any SQLite WAL/SHM sidecar files alongside `db_path` are non-symlink
/// regular files with `0o600` permissions on Unix (propagating any error).
#[cfg(unix)]
fn harden_sqlite_sidecars(db_path: &Path) -> std::io::Result<()> {
  use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

  for suffix in ["-wal", "-shm"] {
    let mut sidecar_os = db_path.as_os_str().to_os_string();
    sidecar_os.push(suffix);
    let sidecar_path = std::path::PathBuf::from(sidecar_os);
    match std::fs::symlink_metadata(&sidecar_path) {
      Ok(meta) => {
        if meta.file_type().is_symlink() || !meta.is_file() {
          return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
              "refusing to use symlink or non-regular SQLite sidecar: {}",
              sidecar_path.display()
            ),
          ));
        }
        let file = std::fs::OpenOptions::new()
          .read(true)
          .custom_flags(libc::O_NOFOLLOW)
          .open(&sidecar_path)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
      }
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
      Err(e) => return Err(e),
    }
  }
  Ok(())
}

impl StateStore {
  /// Open (or create) a persistent SQLite state store at `path`.
  ///
  /// Enforces a private, owner-verified, non-symlink parent directory (`0o700`
  /// on Unix via [`crate::comms::ipc_server::ensure_private_dir`]), rejects
  /// symlinks on the database and WAL/SHM sidecar paths, pre-creates the
  /// database file with `0o600` + `O_NOFOLLOW` on Unix before SQLite opens it,
  /// and hardens `-wal`/`-shm` sidecars to `0o600` after WAL initialization.
  pub fn open(path: &Path) -> Result<Self, StateStoreError> {
    if let Some(parent) = path.parent() {
      if !parent.as_os_str().is_empty() {
        crate::comms::ipc_server::ensure_private_dir(parent)?;
      }
    }
    prepare_private_db_file(path)?;
    #[cfg(unix)]
    harden_sqlite_sidecars(path)?;

    let conn = Connection::open(path)?;
    let store = Self {
      conn: Mutex::new(conn),
    };
    store.init_schema()?;
    #[cfg(unix)]
    harden_sqlite_sidecars(path)?;
    Ok(store)
  }

  /// Open an ephemeral in-memory SQLite store (used in tests and stateless runs).
  pub fn open_in_memory() -> Result<Self, StateStoreError> {
    let conn = Connection::open_in_memory()?;
    let store = Self {
      conn: Mutex::new(conn),
    };
    store.init_schema()?;
    Ok(store)
  }

  fn init_schema(&self) -> Result<(), StateStoreError> {
    let conn = self
      .conn
      .lock()
      .map_err(|_| StateStoreError::LockPoisoned)?;
    conn.execute_batch(
      "
      PRAGMA journal_mode = WAL;
      PRAGMA busy_timeout = 5000;
      PRAGMA foreign_keys = ON;

      CREATE TABLE IF NOT EXISTS repair_checkpoints (
        run_id TEXT PRIMARY KEY,
        package_id TEXT NOT NULL,
        step_index INTEGER NOT NULL,
        snapshot_id TEXT,
        started_at TEXT NOT NULL,
        completed INTEGER NOT NULL DEFAULT 0
      );

      CREATE TABLE IF NOT EXISTS suppressed_signatures (
        signature_id TEXT PRIMARY KEY,
        reason TEXT NOT NULL,
        suppressed_until TEXT NOT NULL,
        failure_count INTEGER NOT NULL DEFAULT 1
      );

      CREATE TABLE IF NOT EXISTS package_outcomes (
        package_id TEXT PRIMARY KEY,
        successes INTEGER NOT NULL DEFAULT 0,
        failures INTEGER NOT NULL DEFAULT 0,
        rollbacks INTEGER NOT NULL DEFAULT 0,
        last_executed_at TEXT NOT NULL
      );
      ",
    )?;
    Ok(())
  }

  // ── Crash-recovery checkpoints ──────────────────────────────────────

  /// Upsert an in-flight checkpoint before executing step `step_index`.
  pub fn save_checkpoint(
    &self,
    run_id: &str,
    package_id: &str,
    step_index: u32,
    snapshot_id: Option<&str>,
  ) -> Result<(), StateStoreError> {
    let conn = self
      .conn
      .lock()
      .map_err(|_| StateStoreError::LockPoisoned)?;
    let now = Utc::now().to_rfc3339();
    conn.execute(
      "
      INSERT INTO repair_checkpoints (run_id, package_id, step_index, snapshot_id, started_at, completed)
      VALUES (?1, ?2, ?3, ?4, ?5, 0)
      ON CONFLICT(run_id) DO UPDATE SET
        step_index = excluded.step_index,
        snapshot_id = COALESCE(excluded.snapshot_id, repair_checkpoints.snapshot_id),
        completed = 0
      ",
      params![run_id, package_id, i64::from(step_index), snapshot_id, now],
    )?;
    Ok(())
  }

  /// Mark a repair run completed so it is no longer flagged for crash recovery.
  pub fn complete_checkpoint(&self, run_id: &str) -> Result<bool, StateStoreError> {
    let conn = self
      .conn
      .lock()
      .map_err(|_| StateStoreError::LockPoisoned)?;
    let updated = conn.execute(
      "UPDATE repair_checkpoints SET completed = 1 WHERE run_id = ?1",
      params![run_id],
    )?;
    Ok(updated > 0)
  }

  /// List all incomplete checkpoints left behind by a prior crash or hard kill.
  pub fn list_incomplete_checkpoints(&self) -> Result<Vec<RepairCheckpoint>, StateStoreError> {
    let conn = self
      .conn
      .lock()
      .map_err(|_| StateStoreError::LockPoisoned)?;
    let mut stmt = conn.prepare(
      "SELECT run_id, package_id, step_index, snapshot_id, started_at, completed
       FROM repair_checkpoints
       WHERE completed = 0
       ORDER BY started_at ASC",
    )?;

    let rows = stmt.query_map([], |row| {
      let started_raw: String = row.get(4)?;
      let started_at = DateTime::parse_from_rfc3339(&started_raw)
        .map_or_else(|_| Utc::now(), |dt| dt.with_timezone(&Utc));
      let step_raw: i64 = row.get(2)?;
      let step_index = u32::try_from(step_raw).unwrap_or(0);
      let completed_int: i64 = row.get(5)?;
      Ok(RepairCheckpoint {
        run_id: row.get(0)?,
        package_id: row.get(1)?,
        step_index,
        snapshot_id: row.get(3)?,
        started_at,
        completed: completed_int != 0,
      })
    })?;

    let mut out = Vec::new();
    for item in rows {
      out.push(item?);
    }
    Ok(out)
  }

  // ── 24-hour failed-signature suppression ────────────────────────────

  /// Suppress `signature_id` for `duration` from `now`.
  pub fn record_signature_failure(
    &self,
    signature_id: &str,
    reason: &str,
    now: DateTime<Utc>,
    duration: Duration,
  ) -> Result<(), StateStoreError> {
    let conn = self
      .conn
      .lock()
      .map_err(|_| StateStoreError::LockPoisoned)?;
    let until = (now + duration).to_rfc3339();
    conn.execute(
      "
      INSERT INTO suppressed_signatures (signature_id, reason, suppressed_until, failure_count)
      VALUES (?1, ?2, ?3, 1)
      ON CONFLICT(signature_id) DO UPDATE SET
        reason = excluded.reason,
        suppressed_until = excluded.suppressed_until,
        failure_count = suppressed_signatures.failure_count + 1
      ",
      params![signature_id, reason, until],
    )?;
    Ok(())
  }

  /// Convenience wrapper suppressing `signature_id` for the default 24 hours.
  pub fn suppress_signature_24h(
    &self,
    signature_id: &str,
    reason: &str,
  ) -> Result<(), StateStoreError> {
    self.record_signature_failure(
      signature_id,
      reason,
      Utc::now(),
      Duration::hours(DEFAULT_SUPPRESSION_HOURS),
    )
  }

  /// Return `true` when `signature_id` has an active suppression window at `now`.
  pub fn is_signature_suppressed(
    &self,
    signature_id: &str,
    now: DateTime<Utc>,
  ) -> Result<bool, StateStoreError> {
    let conn = self
      .conn
      .lock()
      .map_err(|_| StateStoreError::LockPoisoned)?;
    let until_raw: Option<String> = conn
      .query_row(
        "SELECT suppressed_until FROM suppressed_signatures WHERE signature_id = ?1",
        params![signature_id],
        |row| row.get(0),
      )
      .optional()?;

    let Some(until_str) = until_raw else {
      return Ok(false);
    };

    Ok(DateTime::parse_from_rfc3339(&until_str).is_ok_and(|dt| dt.with_timezone(&Utc) > now))
  }

  /// Prune expired signature suppression entries as of `now`.
  pub fn clear_expired_suppressions(&self, now: DateTime<Utc>) -> Result<usize, StateStoreError> {
    let conn = self
      .conn
      .lock()
      .map_err(|_| StateStoreError::LockPoisoned)?;
    let mut stmt =
      conn.prepare("SELECT signature_id, suppressed_until FROM suppressed_signatures")?;
    let rows = stmt.query_map([], |row| {
      Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;

    let mut expired = Vec::new();
    for row in rows {
      let (sig_id, until_str) = row?;
      let is_expired =
        DateTime::parse_from_rfc3339(&until_str).map_or(true, |dt| dt.with_timezone(&Utc) <= now);
      if is_expired {
        expired.push(sig_id);
      }
    }
    drop(stmt);

    let mut removed = 0usize;
    for sig_id in expired {
      removed += conn.execute(
        "DELETE FROM suppressed_signatures WHERE signature_id = ?1",
        params![sig_id],
      )?;
    }
    Ok(removed)
  }

  // ── Per-package outcome ranking ─────────────────────────────────────

  /// Record the outcome of executing `package_id`.
  pub fn record_package_outcome(
    &self,
    package_id: &str,
    succeeded: bool,
    rolled_back: bool,
  ) -> Result<(), StateStoreError> {
    let conn = self
      .conn
      .lock()
      .map_err(|_| StateStoreError::LockPoisoned)?;
    let now = Utc::now().to_rfc3339();
    let s_inc: i64 = i64::from(succeeded && !rolled_back);
    let f_inc: i64 = i64::from(!succeeded && !rolled_back);
    let r_inc: i64 = i64::from(rolled_back);

    conn.execute(
      "
      INSERT INTO package_outcomes (package_id, successes, failures, rollbacks, last_executed_at)
      VALUES (?1, ?2, ?3, ?4, ?5)
      ON CONFLICT(package_id) DO UPDATE SET
        successes = package_outcomes.successes + excluded.successes,
        failures = package_outcomes.failures + excluded.failures,
        rollbacks = package_outcomes.rollbacks + excluded.rollbacks,
        last_executed_at = excluded.last_executed_at
      ",
      params![package_id, s_inc, f_inc, r_inc, now],
    )?;
    Ok(())
  }

  /// Fetch stored outcome statistics for `package_id`, if any.
  pub fn package_outcome(
    &self,
    package_id: &str,
  ) -> Result<Option<PackageOutcomeStats>, StateStoreError> {
    let conn = self
      .conn
      .lock()
      .map_err(|_| StateStoreError::LockPoisoned)?;
    let row = conn
      .query_row(
        "SELECT package_id, successes, failures, rollbacks, last_executed_at
         FROM package_outcomes WHERE package_id = ?1",
        params![package_id],
        |r| {
          let ts: String = r.get(4)?;
          let last_executed_at = DateTime::parse_from_rfc3339(&ts)
            .map_or_else(|_| Utc::now(), |dt| dt.with_timezone(&Utc));
          Ok(PackageOutcomeStats {
            package_id: r.get(0)?,
            successes: u64::try_from(r.get::<_, i64>(1)?).unwrap_or(0),
            failures: u64::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
            rollbacks: u64::try_from(r.get::<_, i64>(3)?).unwrap_or(0),
            last_executed_at,
          })
        },
      )
      .optional()?;
    Ok(row)
  }

  /// Rank a set of candidate package IDs from highest to lowest smoothed success score.
  /// Unseen packages receive the neutral prior (`0.5`).
  pub fn rank_candidates(
    &self,
    package_ids: &[String],
  ) -> Result<Vec<(String, f64)>, StateStoreError> {
    let mut scored = Vec::with_capacity(package_ids.len());
    for pkg_id in package_ids {
      let score = self
        .package_outcome(pkg_id)?
        .map_or(0.5, |stats| stats.ranking_score());
      scored.push((pkg_id.clone(), score));
    }
    scored.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    Ok(scored)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn checkpoints_persist_across_reopen_and_clear_on_completion() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("orchestrator.db");

    {
      let store = StateStore::open(&db_path).unwrap();
      store
        .save_checkpoint("run-1", "com.justfixit.dns.flush", 0, Some("snap-1"))
        .unwrap();
      store
        .save_checkpoint("run-1", "com.justfixit.dns.flush", 2, None)
        .unwrap();
      store
        .save_checkpoint("run-2", "com.justfixit.wifi.reset", 1, Some("snap-2"))
        .unwrap();
      assert!(store.complete_checkpoint("run-2").unwrap());
    }

    // Reopen from disk to simulate post-crash restart
    let reopened = StateStore::open(&db_path).unwrap();
    let incomplete = reopened.list_incomplete_checkpoints().unwrap();
    assert_eq!(incomplete.len(), 1);
    assert_eq!(incomplete[0].run_id, "run-1");
    assert_eq!(incomplete[0].step_index, 2);
    assert_eq!(incomplete[0].snapshot_id.as_deref(), Some("snap-1"));
    assert!(!incomplete[0].completed);
  }

  #[test]
  fn signature_suppression_honors_24h_window_and_expiry() {
    let store = StateStore::open_in_memory().unwrap();
    let t0 = Utc::now();
    store
      .record_signature_failure("SIG-DISK-01", "rollback triggered", t0, Duration::hours(24))
      .unwrap();

    assert!(
      store
        .is_signature_suppressed("SIG-DISK-01", t0 + Duration::hours(12))
        .unwrap()
    );
    assert!(
      !store
        .is_signature_suppressed("SIG-DISK-01", t0 + Duration::hours(25))
        .unwrap()
    );
    assert!(!store.is_signature_suppressed("SIG-OTHER", t0).unwrap());

    let pruned = store
      .clear_expired_suppressions(t0 + Duration::hours(25))
      .unwrap();
    assert_eq!(pruned, 1);
  }

  #[test]
  fn package_outcome_ranking_prefers_proven_over_unseen_over_rolled_back() {
    let store = StateStore::open_in_memory().unwrap();

    for _ in 0..4 {
      store
        .record_package_outcome("pkg.proven", true, false)
        .unwrap();
    }
    store
      .record_package_outcome("pkg.flaky", false, true)
      .unwrap();
    store
      .record_package_outcome("pkg.flaky", false, false)
      .unwrap();

    let ranked = store
      .rank_candidates(&[
        "pkg.flaky".to_string(),
        "pkg.unseen".to_string(),
        "pkg.proven".to_string(),
      ])
      .unwrap();

    assert_eq!(ranked[0].0, "pkg.proven");
    assert_eq!(ranked[1].0, "pkg.unseen");
    assert_eq!(ranked[2].0, "pkg.flaky");
    assert!(ranked[0].1 > ranked[1].1);
    assert!(ranked[1].1 > ranked[2].1);
  }

  #[cfg(unix)]
  #[test]
  fn open_hardens_parent_dir_db_and_wal_sidecar_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("private-state");
    std::fs::create_dir(&state_dir).unwrap();
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

    let db_path = state_dir.join("orchestrator.db");
    let store = StateStore::open(&db_path).unwrap();
    store
      .save_checkpoint("run-perm", "com.justfixit.dns.flush", 0, None)
      .unwrap();

    let dir_mode = std::fs::symlink_metadata(&state_dir)
      .unwrap()
      .permissions()
      .mode()
      & 0o777;
    assert_eq!(dir_mode, 0o700, "parent dir must be tightened to 0700");

    let db_mode = std::fs::symlink_metadata(&db_path)
      .unwrap()
      .permissions()
      .mode()
      & 0o777;
    assert_eq!(db_mode, 0o600, "database file must be 0600");

    // Reopen while WAL/SHM sidecars are present and verify sidecar modes are 0600.
    let _reopened = StateStore::open(&db_path).unwrap();
    for suffix in ["-wal", "-shm"] {
      let mut sidecar_os = db_path.as_os_str().to_os_string();
      sidecar_os.push(suffix);
      let sidecar = std::path::PathBuf::from(sidecar_os);
      if let Ok(meta) = std::fs::symlink_metadata(&sidecar) {
        assert_eq!(
          meta.permissions().mode() & 0o777,
          0o600,
          "sidecar {} must be 0600",
          sidecar.display()
        );
      }
    }
  }

  #[cfg(unix)]
  #[test]
  fn open_rejects_symlink_db_parent_and_sidecar() {
    let tmp = tempfile::tempdir().unwrap();
    let real_target = tmp.path().join("target.db");
    std::fs::write(&real_target, b"").unwrap();

    // 1. Symlink at DB path is rejected.
    let symlink_db = tmp.path().join("link.db");
    std::os::unix::fs::symlink(&real_target, &symlink_db).unwrap();
    assert!(
      StateStore::open(&symlink_db).is_err(),
      "symlink database path must be rejected"
    );

    // 2. Symlink at parent directory is rejected.
    let real_dir = tmp.path().join("real-dir");
    std::fs::create_dir(&real_dir).unwrap();
    let link_dir = tmp.path().join("link-dir");
    std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
    assert!(
      StateStore::open(&link_dir.join("orchestrator.db")).is_err(),
      "symlink parent directory must be rejected"
    );

    // 3. Symlink at -wal sidecar is rejected before SQLite opens it.
    let sidecar_dir = tmp.path().join("sidecar-dir");
    std::fs::create_dir(&sidecar_dir).unwrap();
    let db_with_bad_wal = sidecar_dir.join("orchestrator.db");
    let wal_link = sidecar_dir.join("orchestrator.db-wal");
    std::os::unix::fs::symlink(&real_target, &wal_link).unwrap();
    assert!(
      StateStore::open(&db_with_bad_wal).is_err(),
      "symlink -wal sidecar must be rejected"
    );
  }
}
