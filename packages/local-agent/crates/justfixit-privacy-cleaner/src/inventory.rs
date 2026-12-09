//! Counts-only, time-windowed artifact inventory engine (`MAP` phase).
//!
//! Enumerates browser profiles (via Chromium `Local State` JSON rather than
//! hardcoding `Default`), locked browser SQLite databases (via URI
//! `mode=ro&nolock=1` with atomic temp-copy fallback so live browser DBs are
//! never corrupted), system caches, screenshots, downloads, and opt-in
//! LLM-chat / shell-history artifacts.
//!
//! Security invariants (`BUG-030`):
//! - Every directory enumeration and file/SQLite access verifies canonical
//!   containment under `home_dir` with zero symlinks on the entire ancestor
//!   chain via [`crate::fs_guard::verify_contained_no_symlinks`].
//! - Every browser SQLite connection enforces `PRAGMA trusted_schema = OFF;`
//!   immediately upon open and caps fallback DB copies at
//!   [`MAX_HISTORY_COPY_BYTES`] (128 MiB).
//! - `LlmChatHistory` scans ONLY explicit cache/session/history subdirectories
//!   ([`LLM_SAFE_SUBDIRS`]), never the root `Anthropic/Claude` or
//!   `OpenAI/ChatGPT` directories holding user configs and auth stores.

use crate::fs_guard::{
  is_real_dir, is_real_file, is_symlink_or_reparse, read_regular_file_bounded,
  verify_contained_no_symlinks, verify_no_symlinks_on_existing_ancestors,
};
use crate::types::{ArtifactCategory, CategoryCount, CountsOnlyReport, TimeWindow};
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OpenFlags};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Hard cap on browser SQLite DB bytes read by the locked-DB copy fallback (128 MiB).
pub const MAX_HISTORY_COPY_BYTES: u64 = 128 * 1024 * 1024;
/// Hard cap on Chromium `Local State` JSON read (16 MiB).
const MAX_LOCAL_STATE_BYTES: u64 = 16 * 1024 * 1024;
/// Hard cap on shell history file read (64 MiB).
const MAX_SHELL_HISTORY_BYTES: u64 = 64 * 1024 * 1024;

/// Explicit cache/session/history subdirectories safe to clean for LLM apps.
///
/// Never scan the app-support root directory, which holds user configuration
/// (`claude_desktop_config.json`, MCP server definitions, `Preferences`,
/// `Local State`) and authentication stores.
pub const LLM_SAFE_SUBDIRS: &[&str] = &[
  "Cache",
  "Code Cache",
  "GPUCache",
  "Session Storage",
  "IndexedDB",
  "Local Storage",
];

/// Supported browser families for SQLite profile inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserKind {
  Chromium,
  Safari,
  Firefox,
}

/// Statistics returned by reading a potentially locked browser SQLite DB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockedDbStats {
  pub matching_rows: u64,
  pub used_copy_fallback: bool,
}

/// How a discovered artifact target should be cleaned during `EXECUTE`.
///
/// Live browser SQLite databases and shell histories are NEVER deleted whole via
/// `remove_file` (which would destroy Firefox bookmarks in `places.sqlite` and
/// years of older history outside the selected time window).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetAction {
  /// Safe standalone artifact file (caches, session files, thumbnails, shortcuts, screenshots, downloads).
  DeleteFile,
  /// Time-windowed SQLite row pruning on a browser history DB (never deletes the DB file or Firefox bookmarks).
  PruneBrowserHistory { browser: BrowserKind },
  /// Time-windowed SQLite row pruning on a browser cookies or autofill DB (never deletes the DB file).
  PruneBrowserAuxDb {
    browser: BrowserKind,
    kind: AuxDbKind,
  },
  /// Time-windowed shell history pruning (preserves older timestamped entries outside the window).
  PruneShellHistory,
}

/// Secondary browser SQLite DB kind for safe row-level pruning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuxDbKind {
  Cookies,
  Autofill,
}

/// Internal target discovered during `MAP`.
///
/// Paths stay strictly inside agent memory and are never serialized to the UI.
#[derive(Debug, Clone)]
pub struct ArtifactTarget {
  pub category: ArtifactCategory,
  pub path: PathBuf,
  pub size_bytes: u64,
  pub path_hash: String,
  pub action: TargetAction,
}

/// Full internal plan produced by `MAP`, pairing the UI-safe counts report
/// with the internal targets needed for `SCAN` and `EXECUTE`.
#[derive(Debug, Clone)]
pub struct InventoryPlan {
  pub report: CountsOnlyReport,
  pub(crate) targets: Vec<ArtifactTarget>,
}

impl InventoryPlan {
  /// Number of internal targets discovered.
  pub fn target_count(&self) -> usize {
    self.targets.len()
  }

  /// Internal target paths for scanning/execution (never pass to UI!).
  pub fn target_paths(&self) -> Vec<&Path> {
    self.targets.iter().map(|t| t.path.as_path()).collect()
  }

  /// Target paths filtered to a selected category set.
  pub fn targets_for_categories<'a>(
    &'a self,
    selected: &BTreeSet<ArtifactCategory>,
  ) -> Vec<&'a ArtifactTarget> {
    self
      .targets
      .iter()
      .filter(|t| selected.contains(&t.category))
      .collect()
  }
}

/// Return `true` iff `key` is a safe single-segment Chromium profile directory name.
///
/// Rejects empty strings, `"."`, `".."`, path separators (`/` and `\`), Windows
/// drive/ADS colons (`:`), and all ASCII control characters.
fn is_safe_profile_key(key: &str) -> bool {
  !key.is_empty()
    && key != "."
    && key != ".."
    && !key.contains('/')
    && !key.contains('\\')
    && !key.contains(':')
    && !key.bytes().any(|b| b.is_ascii_control())
}

/// Enumerate profile directory names from a Chromium `Local State` JSON file.
///
/// Falls back to `["Default"]` if `Local State` is missing or unreadable, per
/// §3.2.1 (`R-17`: never miss `Profile 1`, `Profile 2`, etc.). Rejects symlinks
/// on `user_data_dir`, `Local State`, and every returned profile directory.
pub fn enumerate_chromium_profiles(user_data_dir: &Path) -> Vec<PathBuf> {
  if !is_real_dir(user_data_dir) {
    return Vec::new();
  }

  let local_state_path = user_data_dir.join("Local State");
  let mut names = Vec::new();

  if verify_contained_no_symlinks(user_data_dir, &local_state_path).is_ok()
    && let Ok(bytes) = read_regular_file_bounded(&local_state_path, MAX_LOCAL_STATE_BYTES)
    && let Ok(raw) = std::str::from_utf8(&bytes)
    && let Ok(val) = serde_json::from_str::<serde_json::Value>(raw)
    && let Some(cache) = val
      .pointer("/profile/info_cache")
      .and_then(serde_json::Value::as_object)
  {
    for key in cache.keys() {
      if is_safe_profile_key(key) {
        names.push(key.clone());
      }
    }
  }

  if names.is_empty() {
    names.push("Default".to_string());
  }
  names.sort();
  names.dedup();

  names
    .into_iter()
    .map(|n| user_data_dir.join(n))
    .filter(|p| verify_contained_no_symlinks(user_data_dir, p).is_ok() && is_real_dir(p))
    .collect()
}

/// Convert a Unix epoch timestamp to Chromium's WebKit microseconds epoch
/// (microseconds since 1601-01-01T00:00:00Z).
pub const fn unix_secs_to_chromium_micros(unix_secs: i64) -> i64 {
  const WEBKIT_OFFSET_SECS: i64 = 11_644_473_600;
  unix_secs
    .saturating_add(WEBKIT_OFFSET_SECS)
    .saturating_mul(1_000_000)
}

/// Convert a Unix epoch timestamp to Safari/CoreData seconds since 2001-01-01.
pub const fn unix_secs_to_mac_epoch(unix_secs: i64) -> f64 {
  const MAC_EPOCH_OFFSET_SECS: i64 = 978_307_200;
  #[allow(clippy::cast_precision_loss)]
  {
    unix_secs.saturating_sub(MAC_EPOCH_OFFSET_SECS) as f64
  }
}

fn encode_sqlite_uri_path(path: &Path) -> String {
  let raw = path.to_string_lossy();
  let mut out = String::with_capacity(raw.len());
  for ch in raw.chars() {
    match ch {
      '%' => out.push_str("%25"),
      '?' => out.push_str("%3F"),
      '#' => out.push_str("%23"),
      _ => out.push(ch),
    }
  }
  out
}

fn harden_browser_sqlite_conn(conn: &Connection) -> Result<(), rusqlite::Error> {
  // Prevent untrusted browser SQLite triggers/views/virtual-table schemas from
  // executing privileged SQLite extensions or side-effecting expressions.
  conn.execute_batch("PRAGMA trusted_schema = OFF;")
}

/// Reject any existing symlink, reparse point, or non-regular sibling SQLite
/// sidecar (`-wal`, `-shm`, `-journal`) before SQLite opens `db_path`.
fn reject_sqlite_sidecar_symlinks(db_path: &Path) -> Result<(), rusqlite::Error> {
  for suffix in ["-wal", "-shm", "-journal"] {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(suffix);
    let sidecar = PathBuf::from(os);
    match std::fs::symlink_metadata(&sidecar) {
      Ok(meta) => {
        if is_symlink_or_reparse(&meta) || !meta.is_file() {
          return Err(rusqlite::Error::InvalidPath(sidecar));
        }
      }
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
      Err(_) => return Err(rusqlite::Error::InvalidPath(sidecar)),
    }
  }
  Ok(())
}

/// Count matching browser history rows read-only without mutating the live DB.
///
/// Uses SQLite URI `mode=ro&nolock=1` with an atomic `0600` private copy
/// fallback (capped at [`MAX_HISTORY_COPY_BYTES`]) if WAL/locking blocks direct
/// reads. Rejects symlinks anywhere on the ancestor chain and enforces
/// `PRAGMA trusted_schema = OFF;`.
pub fn count_browser_history_rows(
  db_path: &Path,
  browser: BrowserKind,
  since: Option<DateTime<Utc>>,
) -> Result<LockedDbStats, rusqlite::Error> {
  if verify_no_symlinks_on_existing_ancestors(db_path).is_err() || !is_real_file(db_path) {
    return Err(rusqlite::Error::InvalidPath(db_path.to_path_buf()));
  }
  reject_sqlite_sidecar_symlinks(db_path)?;

  let uri = format!(
    "file:{}?mode=ro&nolock=1&immutable=0",
    encode_sqlite_uri_path(db_path)
  );

  let direct_flags =
    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI | OpenFlags::SQLITE_OPEN_NO_MUTEX;

  match Connection::open_with_flags(&uri, direct_flags) {
    Ok(conn) => {
      harden_browser_sqlite_conn(&conn)?;
      match query_history_count(&conn, browser, since) {
        Ok(matching_rows) => Ok(LockedDbStats {
          matching_rows,
          used_copy_fallback: false,
        }),
        Err(_) => copy_and_count_history_rows(db_path, browser, since),
      }
    }
    Err(_) => copy_and_count_history_rows(db_path, browser, since),
  }
}

fn copy_and_count_history_rows(
  db_path: &Path,
  browser: BrowserKind,
  since: Option<DateTime<Utc>>,
) -> Result<LockedDbStats, rusqlite::Error> {
  use std::io::Write;
  if verify_no_symlinks_on_existing_ancestors(db_path).is_err() {
    return Err(rusqlite::Error::InvalidPath(db_path.to_path_buf()));
  }
  let Ok(bytes) = read_regular_file_bounded(db_path, MAX_HISTORY_COPY_BYTES) else {
    return Err(rusqlite::Error::InvalidPath(db_path.to_path_buf()));
  };

  let tmp_name = format!("jfi-pc-{}.sqlite", uuid::Uuid::new_v4());
  let tmp_path = std::env::temp_dir().join(tmp_name);
  let mut opts = std::fs::OpenOptions::new();
  opts.write(true).create_new(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
  }
  let Ok(mut f) = opts.open(&tmp_path) else {
    return Err(rusqlite::Error::InvalidPath(db_path.to_path_buf()));
  };
  if f.write_all(&bytes).is_err() {
    drop(f);
    let _ = std::fs::remove_file(&tmp_path);
    return Err(rusqlite::Error::InvalidPath(db_path.to_path_buf()));
  }
  drop(f);
  let conn_res = Connection::open_with_flags(&tmp_path, OpenFlags::SQLITE_OPEN_READ_ONLY);
  let count_res = conn_res.and_then(|conn| {
    harden_browser_sqlite_conn(&conn)?;
    query_history_count(&conn, browser, since)
  });
  let _ = std::fs::remove_file(&tmp_path);

  count_res.map(|matching_rows| LockedDbStats {
    matching_rows,
    used_copy_fallback: true,
  })
}

/// Prune in-window rows from a browser history SQLite DB without deleting the
/// database file itself (preserving older history and Firefox bookmarks).
///
/// Rejects symlinks anywhere on the ancestor chain or leaf at execute time and
/// enforces `PRAGMA trusted_schema = OFF;`. Returns the number of deleted rows.
pub fn prune_browser_history_rows(
  db_path: &Path,
  browser: BrowserKind,
  since: Option<DateTime<Utc>>,
) -> Result<u64, rusqlite::Error> {
  if verify_no_symlinks_on_existing_ancestors(db_path).is_err() || !is_real_file(db_path) {
    return Err(rusqlite::Error::InvalidPath(db_path.to_path_buf()));
  }
  reject_sqlite_sidecar_symlinks(db_path)?;
  let conn = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
  harden_browser_sqlite_conn(&conn)?;
  let _ = conn.busy_timeout(std::time::Duration::from_millis(1000));
  let deleted = match (browser, since) {
    (BrowserKind::Chromium, Some(ts)) => conn.execute(
      "DELETE FROM urls WHERE last_visit_time >= ?1",
      [unix_secs_to_chromium_micros(ts.timestamp())],
    )?,
    (BrowserKind::Chromium, None) => conn.execute("DELETE FROM urls", [])?,
    (BrowserKind::Safari, Some(ts)) => conn.execute(
      "DELETE FROM history_visits WHERE visit_time >= ?1",
      [unix_secs_to_mac_epoch(ts.timestamp())],
    )?,
    (BrowserKind::Safari, None) => conn.execute("DELETE FROM history_visits", [])?,
    (BrowserKind::Firefox, Some(ts)) => conn.execute(
      "DELETE FROM moz_historyvisits WHERE visit_date >= ?1",
      [ts.timestamp().saturating_mul(1_000_000)],
    )?,
    (BrowserKind::Firefox, None) => conn.execute("DELETE FROM moz_historyvisits", [])?,
  };
  Ok(u64::try_from(deleted).unwrap_or(0))
}

/// Prune in-window rows from a browser cookies or autofill SQLite DB without
/// unlinking the live database file.
///
/// Rejects symlinks anywhere on the ancestor chain or leaf at execute time and
/// enforces `PRAGMA trusted_schema = OFF;`.
pub fn prune_browser_aux_db_rows(
  db_path: &Path,
  browser: BrowserKind,
  kind: AuxDbKind,
  since: Option<DateTime<Utc>>,
) -> Result<u64, rusqlite::Error> {
  if verify_no_symlinks_on_existing_ancestors(db_path).is_err() || !is_real_file(db_path) {
    return Err(rusqlite::Error::InvalidPath(db_path.to_path_buf()));
  }
  reject_sqlite_sidecar_symlinks(db_path)?;
  let conn = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
  harden_browser_sqlite_conn(&conn)?;
  let _ = conn.busy_timeout(std::time::Duration::from_millis(1000));
  let deleted = match (browser, kind, since) {
    (BrowserKind::Chromium, AuxDbKind::Cookies, Some(ts)) => conn.execute(
      "DELETE FROM cookies WHERE creation_utc >= ?1",
      [unix_secs_to_chromium_micros(ts.timestamp())],
    )?,
    (BrowserKind::Chromium, AuxDbKind::Cookies, None) => conn.execute("DELETE FROM cookies", [])?,
    (BrowserKind::Chromium, AuxDbKind::Autofill, Some(ts)) => conn.execute(
      "DELETE FROM autofill WHERE date_last_used >= ?1",
      [ts.timestamp()],
    )?,
    (BrowserKind::Chromium, AuxDbKind::Autofill, None) => {
      conn.execute("DELETE FROM autofill", [])?
    }
    (BrowserKind::Firefox, AuxDbKind::Cookies, Some(ts)) => conn.execute(
      "DELETE FROM moz_cookies WHERE creationTime >= ?1",
      [ts.timestamp().saturating_mul(1_000_000)],
    )?,
    (BrowserKind::Firefox, AuxDbKind::Cookies, None) => {
      conn.execute("DELETE FROM moz_cookies", [])?
    }
    (BrowserKind::Firefox, AuxDbKind::Autofill, Some(ts)) => conn.execute(
      "DELETE FROM moz_formhistory WHERE lastUsed >= ?1",
      [ts.timestamp().saturating_mul(1_000_000)],
    )?,
    (BrowserKind::Firefox, AuxDbKind::Autofill, None) => {
      conn.execute("DELETE FROM moz_formhistory", [])?
    }
    (BrowserKind::Safari, _, _) => 0,
  };
  Ok(u64::try_from(deleted).unwrap_or(0))
}

/// Prune shell history lines in place.
///
/// Rejects symlinks anywhere on the ancestor chain or leaf, reads with a
/// 64 MiB cap (`O_NOFOLLOW` on Unix), and writes back without following
/// symlinks. For `AllTime` truncates the file while preserving permissions;
/// for windowed modes filters out zsh extended-history entries
/// (`: <epoch>:0;...`) whose timestamp is `>= since` while keeping older
/// commands intact.
pub fn prune_shell_history_file(
  path: &Path,
  since: Option<DateTime<Utc>>,
) -> Result<u64, std::io::Error> {
  use std::io::Write;

  verify_no_symlinks_on_existing_ancestors(path)
    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
  let meta = std::fs::symlink_metadata(path)?;
  if is_symlink_or_reparse(&meta) || !meta.is_file() {
    return Err(std::io::Error::new(
      std::io::ErrorKind::InvalidInput,
      "refusing to prune symlink or non-regular shell history",
    ));
  }
  let bytes = read_regular_file_bounded(path, MAX_SHELL_HISTORY_BYTES)
    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
  let raw = String::from_utf8(bytes)
    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
  if raw.is_empty() {
    return Ok(0);
  }

  let (removed, replacement) = if let Some(cutoff) = since {
    let cutoff_ts = cutoff.timestamp();
    let mut kept = Vec::new();
    let mut removed = 0u64;
    for line in raw.lines() {
      let in_window = line
        .strip_prefix(": ")
        .and_then(|rest| rest.split(':').next())
        .and_then(|ts| ts.trim().parse::<i64>().ok())
        .is_some_and(|ts| ts >= cutoff_ts);
      if in_window {
        removed = removed.saturating_add(1);
      } else {
        kept.push(line);
      }
    }
    if removed == 0 {
      return Ok(0);
    }
    let mut out = kept.join("\n");
    if !out.is_empty() {
      out.push('\n');
    }
    (removed, out)
  } else {
    let lines = u64::try_from(raw.lines().count()).unwrap_or(0);
    (lines, String::new())
  };

  verify_no_symlinks_on_existing_ancestors(path)
    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
  let mut opts = std::fs::OpenOptions::new();
  opts.write(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
  }
  let mut file = opts.open(path)?;
  if !file.metadata()?.is_file() {
    return Err(std::io::Error::new(
      std::io::ErrorKind::InvalidInput,
      "shell history target is not a regular file",
    ));
  }
  file.set_len(0)?;
  file.write_all(replacement.as_bytes())?;
  file.sync_all()?;
  Ok(removed)
}

fn query_history_count(
  conn: &Connection,
  browser: BrowserKind,
  since: Option<DateTime<Utc>>,
) -> Result<u64, rusqlite::Error> {
  let count: i64 = match (browser, since) {
    (BrowserKind::Chromium, Some(ts)) => conn.query_row(
      "SELECT COUNT(*) FROM urls WHERE last_visit_time >= ?1",
      [unix_secs_to_chromium_micros(ts.timestamp())],
      |r| r.get(0),
    )?,
    (BrowserKind::Chromium, None) => {
      conn.query_row("SELECT COUNT(*) FROM urls", [], |r| r.get(0))?
    }
    (BrowserKind::Safari, Some(ts)) => conn.query_row(
      "SELECT COUNT(*) FROM history_visits WHERE visit_time >= ?1",
      [unix_secs_to_mac_epoch(ts.timestamp())],
      |r| r.get(0),
    )?,
    (BrowserKind::Safari, None) => {
      conn.query_row("SELECT COUNT(*) FROM history_visits", [], |r| r.get(0))?
    }
    (BrowserKind::Firefox, Some(ts)) => conn.query_row(
      "SELECT COUNT(*) FROM moz_historyvisits WHERE visit_date >= ?1",
      [ts.timestamp().saturating_mul(1_000_000)],
      |r| r.get(0),
    )?,
    (BrowserKind::Firefox, None) => {
      conn.query_row("SELECT COUNT(*) FROM moz_historyvisits", [], |r| r.get(0))?
    }
  };
  Ok(u64::try_from(count).unwrap_or(0))
}

/// Configurable root directory layout so tests can run hermetic seeded profiles
/// without ever touching the host user's real `$HOME`.
#[derive(Debug, Clone)]
pub struct InventoryEngine {
  home_dir: PathBuf,
}

impl InventoryEngine {
  /// Build an inventory engine anchored at a custom root directory (ideal for tests).
  pub const fn for_home(home_dir: PathBuf) -> Self {
    Self { home_dir }
  }

  /// Build an inventory engine anchored at the current user's `$HOME`.
  pub fn for_current_user() -> Option<Self> {
    dirs::home_dir().map(Self::for_home)
  }

  /// Return the root home directory enforced for canonical containment.
  pub fn home_dir(&self) -> &Path {
    &self.home_dir
  }

  /// Execute the `MAP` phase for `window` at timestamp `now`.
  ///
  /// Enumerates all 12 categories (respecting `include_opt_in` for LLM chat
  /// histories and shell histories) and returns an [`InventoryPlan`] whose
  /// public `report` contains strictly counts and byte totals.
  #[allow(clippy::too_many_lines)]
  pub fn map(&self, window: TimeWindow, now: DateTime<Utc>, include_opt_in: bool) -> InventoryPlan {
    let mut counts: BTreeMap<ArtifactCategory, CategoryCount> = ArtifactCategory::ALL
      .into_iter()
      .map(|c| (c, CategoryCount::default()))
      .collect();
    let mut targets = Vec::new();

    // Fail closed if home_dir itself is a symlink or missing directory.
    if verify_contained_no_symlinks(&self.home_dir, &self.home_dir).is_err() {
      return InventoryPlan {
        report: CountsOnlyReport {
          window,
          generated_at: now,
          categories: counts,
        },
        targets,
      };
    }

    // 1. Chromium-family browser profiles (macOS, Windows, Linux layouts)
    for user_data_dir in self.chromium_user_data_dirs() {
      if verify_contained_no_symlinks(&self.home_dir, &user_data_dir).is_err()
        || !is_real_dir(&user_data_dir)
      {
        continue;
      }
      for profile_dir in enumerate_chromium_profiles(&user_data_dir) {
        if verify_contained_no_symlinks(&self.home_dir, &profile_dir).is_err() {
          continue;
        }
        self.scan_browser_history_db(
          &profile_dir.join("History"),
          BrowserKind::Chromium,
          window,
          now,
          &mut counts,
          &mut targets,
        );
        self.scan_browser_aux_db(
          &profile_dir.join("Cookies"),
          BrowserKind::Chromium,
          AuxDbKind::Cookies,
          ArtifactCategory::BrowserCookies,
          window,
          now,
          &mut counts,
          &mut targets,
        );
        self.scan_browser_aux_db(
          &profile_dir.join("Web Data"),
          BrowserKind::Chromium,
          AuxDbKind::Autofill,
          ArtifactCategory::BrowserAutofill,
          window,
          now,
          &mut counts,
          &mut targets,
        );
        self.scan_dir_artifacts(
          &profile_dir.join("Cache"),
          ArtifactCategory::BrowserCache,
          window,
          now,
          3,
          &mut counts,
          &mut targets,
        );
        self.scan_dir_artifacts(
          &profile_dir.join("Sessions"),
          ArtifactCategory::BrowserSessions,
          window,
          now,
          2,
          &mut counts,
          &mut targets,
        );
      }
    }

    // 2. Safari (macOS layout)
    let safari_dir = self.home_dir.join("Library/Safari");
    if verify_contained_no_symlinks(&self.home_dir, &safari_dir).is_ok() && is_real_dir(&safari_dir)
    {
      self.scan_browser_history_db(
        &safari_dir.join("History.db"),
        BrowserKind::Safari,
        window,
        now,
        &mut counts,
        &mut targets,
      );
      self.scan_file_artifact(
        &safari_dir.join("Downloads.plist"),
        ArtifactCategory::BrowserDownloads,
        window,
        now,
        &mut counts,
        &mut targets,
      );
      self.scan_file_artifact(
        &safari_dir.join("LastSession.plist"),
        ArtifactCategory::BrowserSessions,
        window,
        now,
        &mut counts,
        &mut targets,
      );
    }

    // 3. Firefox profiles
    for ff_root in [
      self
        .home_dir
        .join("Library/Application Support/Firefox/Profiles"),
      self
        .home_dir
        .join("AppData/Roaming/Mozilla/Firefox/Profiles"),
      self.home_dir.join(".mozilla/firefox"),
    ] {
      if verify_contained_no_symlinks(&self.home_dir, &ff_root).is_err() || !is_real_dir(&ff_root) {
        continue;
      }
      if let Ok(entries) = std::fs::read_dir(&ff_root) {
        for entry in entries.flatten() {
          let p = entry.path();
          if verify_contained_no_symlinks(&self.home_dir, &p).is_err() || !is_real_dir(&p) {
            continue;
          }
          self.scan_browser_history_db(
            &p.join("places.sqlite"),
            BrowserKind::Firefox,
            window,
            now,
            &mut counts,
            &mut targets,
          );
          self.scan_browser_aux_db(
            &p.join("cookies.sqlite"),
            BrowserKind::Firefox,
            AuxDbKind::Cookies,
            ArtifactCategory::BrowserCookies,
            window,
            now,
            &mut counts,
            &mut targets,
          );
          self.scan_browser_aux_db(
            &p.join("formhistory.sqlite"),
            BrowserKind::Firefox,
            AuxDbKind::Autofill,
            ArtifactCategory::BrowserAutofill,
            window,
            now,
            &mut counts,
            &mut targets,
          );
          self.scan_dir_artifacts(
            &p.join("cache2"),
            ArtifactCategory::BrowserCache,
            window,
            now,
            3,
            &mut counts,
            &mut targets,
          );
        }
      }
    }

    // 4. Thumbnails, recent docs, screenshots, downloads
    for thumb_dir in [
      self
        .home_dir
        .join("Library/Caches/com.apple.QuickLook.thumbnailcache"),
      self
        .home_dir
        .join("AppData/Local/Microsoft/Windows/Explorer"),
      self.home_dir.join(".cache/thumbnails"),
    ] {
      self.scan_dir_artifacts(
        &thumb_dir,
        ArtifactCategory::Thumbnails,
        window,
        now,
        2,
        &mut counts,
        &mut targets,
      );
    }

    for recent_dir in [
      self
        .home_dir
        .join("Library/Application Support/com.apple.sharedfilelist"),
      self
        .home_dir
        .join("AppData/Roaming/Microsoft/Windows/Recent"),
    ] {
      self.scan_dir_artifacts(
        &recent_dir,
        ArtifactCategory::RecentDocuments,
        window,
        now,
        2,
        &mut counts,
        &mut targets,
      );
    }

    self.scan_dir_artifacts(
      &self.home_dir.join("Pictures/Screenshots"),
      ArtifactCategory::Screenshots,
      window,
      now,
      2,
      &mut counts,
      &mut targets,
    );
    self.scan_dir_artifacts(
      &self.home_dir.join("Downloads"),
      ArtifactCategory::Downloads,
      window,
      now,
      1,
      &mut counts,
      &mut targets,
    );

    // 5. Opt-in categories (OD-2 / OD-3: OFF by default unless opted in)
    if include_opt_in {
      // Strictly restrict LLM scanning to cache/session/history subdirectories so
      // app-support root configs (`claude_desktop_config.json`, MCP definitions,
      // `Preferences`, `Local State`, auth stores) are NEVER touched (BUG-030).
      for llm_root in [
        self
          .home_dir
          .join("Library/Application Support/Anthropic/Claude"),
        self
          .home_dir
          .join("Library/Application Support/OpenAI/ChatGPT"),
        self.home_dir.join("AppData/Roaming/Anthropic/Claude"),
        self.home_dir.join("AppData/Roaming/OpenAI/ChatGPT"),
      ] {
        if verify_contained_no_symlinks(&self.home_dir, &llm_root).is_err()
          || !is_real_dir(&llm_root)
        {
          continue;
        }
        for subdir in LLM_SAFE_SUBDIRS {
          self.scan_dir_artifacts(
            &llm_root.join(subdir),
            ArtifactCategory::LlmChatHistory,
            window,
            now,
            3,
            &mut counts,
            &mut targets,
          );
        }
      }

      for hist_file in [
        self.home_dir.join(".zsh_history"),
        self.home_dir.join(".bash_history"),
      ] {
        self.scan_file_artifact_with_action(
          &hist_file,
          ArtifactCategory::ShellHistory,
          TargetAction::PruneShellHistory,
          window,
          now,
          &mut counts,
          &mut targets,
        );
      }
    }

    InventoryPlan {
      report: CountsOnlyReport {
        window,
        generated_at: now,
        categories: counts,
      },
      targets,
    }
  }

  fn chromium_user_data_dirs(&self) -> Vec<PathBuf> {
    vec![
      self
        .home_dir
        .join("Library/Application Support/Google/Chrome"),
      self
        .home_dir
        .join("Library/Application Support/Microsoft Edge"),
      self
        .home_dir
        .join("Library/Application Support/BraveSoftware/Brave-Browser"),
      self.home_dir.join("AppData/Local/Google/Chrome/User Data"),
      self.home_dir.join("AppData/Local/Microsoft/Edge/User Data"),
      self
        .home_dir
        .join("AppData/Local/BraveSoftware/Brave-Browser/User Data"),
      self.home_dir.join(".config/google-chrome"),
      self.home_dir.join(".config/chromium"),
    ]
  }

  fn scan_browser_history_db(
    &self,
    path: &Path,
    browser: BrowserKind,
    window: TimeWindow,
    now: DateTime<Utc>,
    counts: &mut BTreeMap<ArtifactCategory, CategoryCount>,
    targets: &mut Vec<ArtifactTarget>,
  ) {
    if verify_contained_no_symlinks(&self.home_dir, path).is_err() {
      return;
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
      return;
    };
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
      return;
    }
    let since = window.start_time(now);
    let item_count = if let Ok(stats) = count_browser_history_rows(path, browser, since) {
      if stats.matching_rows == 0 {
        return;
      }
      stats.matching_rows
    } else {
      let mtime: DateTime<Utc> = meta.modified().map_or(now, DateTime::<Utc>::from);
      if !window.contains(mtime, now) {
        return;
      }
      1
    };
    let size = meta.len();
    let entry = counts.entry(ArtifactCategory::BrowserHistory).or_default();
    entry.item_count = entry.item_count.saturating_add(item_count);
    entry.total_bytes = entry.total_bytes.saturating_add(size);

    targets.push(ArtifactTarget {
      category: ArtifactCategory::BrowserHistory,
      path: path.to_path_buf(),
      size_bytes: size,
      path_hash: hash_path(path),
      action: TargetAction::PruneBrowserHistory { browser },
    });
  }

  #[allow(clippy::too_many_arguments)]
  fn scan_browser_aux_db(
    &self,
    path: &Path,
    browser: BrowserKind,
    kind: AuxDbKind,
    category: ArtifactCategory,
    window: TimeWindow,
    now: DateTime<Utc>,
    counts: &mut BTreeMap<ArtifactCategory, CategoryCount>,
    targets: &mut Vec<ArtifactTarget>,
  ) {
    self.scan_file_artifact_with_action(
      path,
      category,
      TargetAction::PruneBrowserAuxDb { browser, kind },
      window,
      now,
      counts,
      targets,
    );
  }

  fn scan_file_artifact(
    &self,
    path: &Path,
    category: ArtifactCategory,
    window: TimeWindow,
    now: DateTime<Utc>,
    counts: &mut BTreeMap<ArtifactCategory, CategoryCount>,
    targets: &mut Vec<ArtifactTarget>,
  ) {
    self.scan_file_artifact_with_action(
      path,
      category,
      TargetAction::DeleteFile,
      window,
      now,
      counts,
      targets,
    );
  }

  #[allow(clippy::too_many_arguments)]
  fn scan_file_artifact_with_action(
    &self,
    path: &Path,
    category: ArtifactCategory,
    action: TargetAction,
    window: TimeWindow,
    now: DateTime<Utc>,
    counts: &mut BTreeMap<ArtifactCategory, CategoryCount>,
    targets: &mut Vec<ArtifactTarget>,
  ) {
    if verify_contained_no_symlinks(&self.home_dir, path).is_err() {
      return;
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
      return;
    };
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
      return;
    }
    let mtime: DateTime<Utc> = meta.modified().map_or(now, DateTime::<Utc>::from);
    if !window.contains(mtime, now) {
      return;
    }

    let size = meta.len();
    let entry = counts.entry(category).or_default();
    entry.item_count = entry.item_count.saturating_add(1);
    entry.total_bytes = entry.total_bytes.saturating_add(size);

    targets.push(ArtifactTarget {
      category,
      path: path.to_path_buf(),
      size_bytes: size,
      path_hash: hash_path(path),
      action,
    });
  }

  #[allow(clippy::too_many_arguments)]
  fn scan_dir_artifacts(
    &self,
    dir: &Path,
    category: ArtifactCategory,
    window: TimeWindow,
    now: DateTime<Utc>,
    max_depth: u8,
    counts: &mut BTreeMap<ArtifactCategory, CategoryCount>,
    targets: &mut Vec<ArtifactTarget>,
  ) {
    if verify_contained_no_symlinks(&self.home_dir, dir).is_err() || !is_real_dir(dir) {
      return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
      return;
    };
    for entry in entries.flatten() {
      let path = entry.path();
      if verify_contained_no_symlinks(&self.home_dir, &path).is_err() {
        continue;
      }
      let Ok(meta) = std::fs::symlink_metadata(&path) else {
        continue;
      };
      if is_symlink_or_reparse(&meta) {
        continue;
      }
      if meta.is_file() {
        self.scan_file_artifact(&path, category, window, now, counts, targets);
      } else if meta.is_dir() && max_depth > 0 {
        self.scan_dir_artifacts(&path, category, window, now, max_depth - 1, counts, targets);
      }
    }
  }
}

/// Hash a path for internal deduplication/diffing without ever storing raw paths.
pub fn hash_path(path: &Path) -> String {
  let mut hasher = Sha256::new();
  hasher.update(path.to_string_lossy().as_bytes());
  hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn enumerate_chromium_profiles_rejects_traversal_colons_dots_and_control_chars() {
    let dir = tempfile::tempdir().unwrap();
    let chrome = dir.path().join("Chrome");
    std::fs::create_dir_all(chrome.join("Default")).unwrap();
    std::fs::create_dir_all(chrome.join("Profile 1")).unwrap();
    std::fs::write(
      chrome.join("Local State"),
      r#"{"profile":{"info_cache":{
        "Default":{},
        "Profile 1":{},
        ".":{},
        "..":{},
        "../outside":{},
        "a\\b":{},
        "C:evil":{},
        "ctrl\u0007name":{}
      }}}"#,
    )
    .unwrap();

    let profiles = enumerate_chromium_profiles(&chrome);
    let names: Vec<String> = profiles
      .iter()
      .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
      .collect();
    assert_eq!(names, vec!["Default", "Profile 1"]);
  }

  #[cfg(unix)]
  #[test]
  fn enumerate_chromium_profiles_rejects_symlinked_profile_directory() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let chrome = dir.path().join("Chrome");
    std::fs::create_dir_all(chrome.join("Default")).unwrap();
    symlink(outside.path(), chrome.join("Profile 1")).unwrap();
    std::fs::write(
      chrome.join("Local State"),
      r#"{"profile":{"info_cache":{"Default":{},"Profile 1":{}}}}"#,
    )
    .unwrap();

    let profiles = enumerate_chromium_profiles(&chrome);
    assert_eq!(profiles, vec![chrome.join("Default")]);
  }
}
