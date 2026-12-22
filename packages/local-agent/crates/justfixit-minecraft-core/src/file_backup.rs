//! File-level backup for Minecraft repairs.
//!
//! Before any modification to game files (mods/, config/, JVM args, etc.),
//! this module creates a timestamped backup copy. This is separate from
//! OS-level APFS/VSS snapshots — it's a lightweight, per-file safety net
//! that users can manually restore from if needed.
//!
//! Backup location: `<instance>/.justfixit-backups/<session>/`, where
//! `<session>` is `YYYY-MM-DD_HHMMSS.uuuuuu-<8 hex>` (UTC, microseconds, then
//! a per-session random suffix). Sessions made before issue #8 are named
//! `YYYY-MM-DD_HHMMSS` and still load and restore.

use crate::FileSystem;
use tracing::{info, warn};

/// A backup session for a single repair operation.
#[derive(Debug)]
pub struct FileBackup {
  backup_dir: String,
  instance_root: String,
  backed_up: Vec<BackedUpFile>,
  /// Root passed to [`Self::backup_tree`] and every directory (and other
  /// non-regular entry) found under it at backup time. Lets [`Self::paths_created_since_backup`] tell what a
  /// fix ADDED (a `mods.backup/`, a `*.backup` file, a `.jfx-prev-*` dir) from
  /// what was there before, so a rollback can put the tree back as it was
  /// rather than only re-copying the original files over it.
  tree_root: Option<String>,
  known_dirs: std::collections::HashSet<String>,
  /// More roots passed to [`Self::backup_tree`] after the first one. A
  /// Minecraft apply uses one root; a generic fix (Windows file-backup
  /// fallback, `fix/file_undo.rs`) can protect several targets.
  extra_tree_roots: Vec<String>,
  /// Paths that did not exist at backup time and that a fix may create
  /// ([`Self::record_absent`]). Reported by [`Self::paths_created_since_backup`]
  /// when they exist at restore time, so a rollback removes them.
  absent: Vec<String>,
}

/// A path that did not exist when the instance was backed up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedPath {
  pub path: String,
  pub is_dir: bool,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct BackedUpFile {
  pub original: String,
  pub backup: String,
  pub relative: String,
  /// SHA-256 hex digest of the backup blob captured at backup time, verified
  /// before restoring so tampered backup blobs are never written back over user files.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub sha256: Option<String>,
  /// Original Unix permission bits (`mode & 0o777`) captured at backup time so
  /// rollback/Undo preserves private permissions (e.g. `0o600`) instead of
  /// widening them to `0o644`.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub unix_mode: Option<u32>,
}

/// Summary returned after a backup session completes.
#[derive(Debug, Clone)]
pub struct BackupSummary {
  pub backup_dir: String,
  pub files_backed_up: usize,
  pub total_bytes: u64,
}

/// On-disk form of a [`FileBackup`], so a later manual Undo (`rollback_fix`)
/// can restore from the same session automatic rollback would have used.
/// Written NEXT TO the session directory as `<session>.session.json`, never
/// inside it, so it can't collide with a backed-up file of the same name.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct FileBackupSession {
  version: u32,
  backup_dir: String,
  instance_root: String,
  backed_up: Vec<BackedUpFile>,
  tree_root: Option<String>,
  known_dirs: Vec<String>,
  // Both optional and omitted when empty, so a Minecraft session descriptor is
  // byte-for-byte what it was before these fields existed.
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  extra_tree_roots: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  absent: Vec<String>,
}

impl FileBackup {
  /// Suffix of the session descriptor written by [`Self::save_session`].
  pub const SESSION_SUFFIX: &'static str = ".session.json";

  /// Path of the session descriptor for this backup.
  pub fn session_path(&self) -> String {
    format!("{}{}", self.backup_dir, Self::SESSION_SUFFIX)
  }

  /// Persist this session so it can be restored later with
  /// [`Self::load_session`]. Returns `(session_path, written_bytes)` so
  /// callers like `file_undo::register` can hash the exact serialized bytes
  /// without re-reading from disk (#192).
  pub fn save_session_bytes(&self, fs: &dyn FileSystem) -> Result<(String, Vec<u8>), String> {
    let mut known_dirs: Vec<String> = self.known_dirs.iter().cloned().collect();
    known_dirs.sort();
    let session = FileBackupSession {
      version: 1,
      backup_dir: self.backup_dir.clone(),
      instance_root: self.instance_root.clone(),
      backed_up: self.backed_up.clone(),
      tree_root: self.tree_root.clone(),
      known_dirs,
      extra_tree_roots: self.extra_tree_roots.clone(),
      absent: self.absent.clone(),
    };
    let json =
      serde_json::to_vec_pretty(&session).map_err(|e| format!("serialize backup session: {e}"))?;
    let path = self.session_path();
    fs.write_file(&path, &json)?;
    Ok((path, json))
  }

  /// Persist this session so it can be restored later with
  /// [`Self::load_session`]. Returns the descriptor path.
  pub fn save_session(&self, fs: &dyn FileSystem) -> Result<String, String> {
    self.save_session_bytes(fs).map(|(path, _)| path)
  }

  /// Load a session written by [`Self::save_session`].
  ///
  /// The descriptor drives a bulk copy back over user files, so it is checked
  /// before anything is trusted: the session directory must be
  /// `<instance>/.justfixit-backups/<name>`, every original (and the tree
  /// root and known dirs) must be under the instance root, every backup copy
  /// must be under the session directory, and no key may contain `..`.
  pub fn load_session(session_path: &str, fs: &dyn FileSystem) -> Result<Self, String> {
    if fs.is_symlink(session_path) {
      return Err(format!(
        "refusing to load symlinked backup session: {session_path}"
      ));
    }
    let bytes = fs
      .read_file(session_path)
      .ok_or_else(|| format!("backup session not found: {session_path}"))?;
    Self::load_session_from_bytes(session_path, &bytes)
  }

  /// Parse and validate a session descriptor from already-read (and optionally
  /// hash-verified) bytes, eliminating TOCTOU between digest verification and
  /// deserialization.
  pub fn load_session_from_bytes(session_path: &str, bytes: &[u8]) -> Result<Self, String> {
    let s: FileBackupSession = serde_json::from_slice(bytes)
      .map_err(|e| format!("invalid backup session {session_path}: {e}"))?;
    if s.version != 1 {
      return Err(format!("unsupported backup session version {}", s.version));
    }
    // Normalize separators (`\` vs `/`) so Windows `read_dir` paths match
    // sessions written with `/` separators while still enforcing exact instance ownership.
    let norm = |p: &str| p.replace('\\', "/").trim_end_matches('/').to_string();
    let norm_root = norm(&s.instance_root);
    let norm_backup_dir = norm(&s.backup_dir);
    let norm_session_path = norm(session_path);
    let expected_prefix = format!("{}/{}/", norm_root, Self::BACKUP_DIR_NAME);
    let session_name = norm_backup_dir.strip_prefix(&expected_prefix).unwrap_or("");
    if session_name.is_empty()
      || session_name.contains('/')
      || session_name == "."
      || session_name == ".."
      || format!("{}{}", norm_backup_dir, Self::SESSION_SUFFIX) != norm_session_path
    {
      return Err(format!(
        "backup session {session_path} does not belong to its instance"
      ));
    }
    let under = |p: &str, root: &str| -> bool {
      p == root
        || (Self::strip_instance_root(p, root).is_some()
          && !p.split(['/', '\\']).any(|c| c == ".."))
    };
    if let Some(t) = &s.tree_root {
      if !under(t, &s.instance_root) {
        return Err(format!(
          "backup session tree root outside the instance: {t}"
        ));
      }
    }
    for d in s.extra_tree_roots.iter().chain(&s.absent) {
      if d == &s.instance_root || !under(d, &s.instance_root) {
        return Err(format!(
          "backup session lists a path outside the instance: {d}"
        ));
      }
    }
    for d in &s.known_dirs {
      if !under(d, &s.instance_root) {
        return Err(format!(
          "backup session lists a directory outside the instance: {d}"
        ));
      }
    }
    for f in &s.backed_up {
      if f.original == s.instance_root
        || !under(&f.original, &s.instance_root)
        || !under(&f.backup, &s.backup_dir)
        || f.backup == s.backup_dir
        || f
          .relative
          .split(['/', '\\'])
          .any(|c| c == ".." || c == "." || c.is_empty())
      {
        return Err(format!(
          "backup session has an unsafe entry: {}",
          f.original
        ));
      }
    }
    Ok(Self {
      backup_dir: s.backup_dir,
      instance_root: s.instance_root,
      backed_up: s.backed_up,
      tree_root: s.tree_root,
      known_dirs: s.known_dirs.into_iter().collect(),
      extra_tree_roots: s.extra_tree_roots,
      absent: s.absent,
    })
  }

  /// Instance root this session belongs to.
  pub fn instance_root(&self) -> &str {
    &self.instance_root
  }

  /// Create a new backup session for the given Minecraft instance.
  ///
  /// The session directory is always new (issue #8). Its name used to be the
  /// UTC second (`2026-10-03_174803`), so two applies in the same second got
  /// the same session name and the same `jfx-backup-<name>` undo handle: one
  /// Undo record overwrote the other, and Undo could restore the wrong
  /// instance. The name now carries microseconds and a random suffix, and a
  /// name whose directory or descriptor already exists is never reused.
  pub fn new(instance_root: &str, fs: &dyn FileSystem) -> Result<Self, String> {
    if fs.is_symlink(instance_root) {
      return Err(format!(
        "refusing to create backup session under symlinked root: {instance_root}"
      ));
    }
    // Fail closed if `<root>/.justfixit-backups` already exists as a symlink or
    // non-directory BEFORE creating any directory inside it.
    let parent = format!("{}/{}", instance_root, Self::BACKUP_DIR_NAME);
    if fs.is_symlink(&parent) {
      return Err(format!(
        "refusing to create backup session under symlinked backup root: {parent}"
      ));
    }
    if fs.path_exists(&parent) && !fs.is_directory(&parent) {
      return Err(format!(
        "backup root exists and is not a directory: {parent}"
      ));
    }
    fs.ensure_private_dir(&parent)?;
    if fs.is_symlink(&parent) {
      return Err(format!(
        "refusing to create backup session under symlinked backup root: {parent}"
      ));
    }
    // The session directory is claimed with an atomic create (create_dir, not
    // check-then-create_dir_all), so two processes that pick the same name
    // cannot both own it: the loser sees AlreadyExists and picks again.
    let mut backup_dir = String::new();
    for _ in 0..16 {
      let candidate = format!("{}/{}", parent, session_name());
      if fs.path_exists(&format!("{candidate}{}", Self::SESSION_SUFFIX)) {
        continue;
      }
      if fs.create_dir_new(&candidate)? {
        backup_dir = candidate;
        break;
      }
    }
    if backup_dir.is_empty() {
      return Err(format!(
        "could not pick a new backup session name under {instance_root}/{}",
        Self::BACKUP_DIR_NAME
      ));
    }

    fs.ensure_private_dir(&backup_dir)?;

    info!(
        backup_dir = %backup_dir,
        "created Minecraft file backup session"
    );

    Ok(Self {
      backup_dir,
      instance_root: instance_root.to_string(),
      backed_up: Vec::new(),
      tree_root: None,
      known_dirs: std::collections::HashSet::new(),
      extra_tree_roots: Vec::new(),
      absent: Vec::new(),
    })
  }

  /// Back up a single file before modifying it.
  pub fn backup_file(&mut self, path: &str, fs: &dyn FileSystem) -> Result<String, String> {
    self
      .backup_file_bounded(path, fs, None)
      .map(|(dest, _)| dest)
  }

  /// Back up a single file while enforcing an optional hard byte cap
  /// (`max_bytes`), storing the backup blob privately (`0o600` on Unix) and
  /// recording the original file's Unix mode for faithful restoration.
  /// Returns `(backup_dest_path, bytes_copied)`.
  pub fn backup_file_bounded(
    &mut self,
    path: &str,
    fs: &dyn FileSystem,
    max_bytes: Option<u64>,
  ) -> Result<(String, u64), String> {
    if fs.is_symlink(path) {
      return Err(format!("refusing to back up symlink: {path}"));
    }
    if Self::strip_instance_root(path, &self.instance_root).is_some() {
      Self::verify_no_symlink_ancestors(&self.instance_root, path, true, fs)?;
    }
    if !fs.path_exists(path) {
      warn!(path = %path, "file does not exist, skipping backup");
      return Err(format!("file not found: {}", path));
    }
    if let Some(limit) = max_bytes
      && let Some(sz) = fs.file_size(path)
      && sz > limit
    {
      return Err(format!(
        "file {path} ({sz} bytes) exceeds remaining backup limit ({limit} bytes)"
      ));
    }

    // Canonical forward-slash relative key (matches the backup key
    // convention). Windows directory entries come back with `\` separators,
    // which previously broke parent-dir creation below (rfind('/')). The
    // `\` -> `/` translation is Windows-ONLY: on Unix, `\` is a legal
    // filename character, and translating it would corrupt the key (a file
    // named `weird\name.jar` would be backed up into a spurious `weird/`
    // subdirectory and collide with a real `weird/name.jar`).
    let relative = if let Some(stripped) = Self::strip_instance_root(path, &self.instance_root) {
      #[cfg(windows)]
      let rel = stripped.trim_start_matches(['/', '\\']).replace('\\', "/");
      #[cfg(not(windows))]
      let rel = stripped.trim_start_matches('/').to_string();
      rel
    } else {
      // Fall back to just the filename (on Unix, `\` is not a separator)
      #[cfg(windows)]
      let name = path.rsplit(['/', '\\']).next().unwrap_or(path).to_string();
      #[cfg(not(windows))]
      let name = path.rsplit('/').next().unwrap_or(path).to_string();
      name
    };

    // Defense-in-depth: the relative key is joined under backup_dir below
    // (and copied back over `original` on restore) — a `..` component would
    // write the "backup" OUTSIDE the session directory and restore over an
    // arbitrary sibling path. Inputs come from internal directory walks
    // today, but this is the per-file safety net for user game files, so
    // refuse traversal outright.
    if relative.is_empty() || relative.split('/').any(|component| component == "..") {
      return Err(format!(
        "refusing to back up path with unsafe relative key {relative:?}: {path}"
      ));
    }

    let dest = format!("{}/{}", self.backup_dir, relative);

    // Create private (0o700 on Unix) parent directories inside backup_dir.
    if let Some(last_slash) = dest.rfind('/') {
      let parent = &dest[..last_slash];
      fs.ensure_private_dir(parent)?;
    }
    Self::verify_no_symlink_ancestors(&self.backup_dir, &dest, true, fs)?;

    // Capture original Unix permission bits before copying; always store the
    // backup copy itself as `0o600` so private files are never world-readable.
    let unix_mode = fs.file_mode(path).map(|m| m & 0o777);
    let copied = fs.copy_file_verified_bounded(path, &dest, None, max_bytes, Some(0o600))?;
    let sha256 = fs.sha256_file(&dest)?;

    info!(
        original = %path,
        backup = %dest,
        bytes = copied,
        "backed up file"
    );

    self.backed_up.push(BackedUpFile {
      original: path.to_string(),
      backup: dest.clone(),
      relative,
      sha256: Some(sha256),
      unix_mode,
    });

    Ok((dest, copied))
  }

  /// Directory name holding backup sessions, skipped when recursing so a
  /// backup never copies previous backups into itself.
  pub const BACKUP_DIR_NAME: &'static str = ".justfixit-backups";

  /// Recursively back up a directory tree, refusing rather than half-covering.
  ///
  /// [`Self::backup_directory`] is deliberately SHALLOW — it takes only the
  /// top-level files of one directory, which is right when a caller is about to
  /// quarantine exactly that directory. It is the wrong tool for "protect this
  /// instance before a fix runs": a Minecraft instance keeps the things fixes
  /// actually touch (`mods/`, `config/`, `saves/`, `libraries/`) in
  /// subdirectories, so a shallow copy would capture `options.txt` and leave the
  /// rest bare — a rollback net that LOOKS present and is not. That failure mode
  /// is worse than refusing outright, so this exists as a separate method rather
  /// than as a flag on the shallow one.
  ///
  /// `max_bytes` bounds the copy. A heavily modded instance can be several GB,
  /// and silently skipping past the cap would reintroduce exactly the illusion
  /// this method exists to avoid — so exceeding it is an `Err`, and the caller
  /// is expected to surface that rather than proceed unprotected.
  pub fn backup_tree(
    &mut self,
    dir: &str,
    fs: &dyn FileSystem,
    max_bytes: u64,
  ) -> Result<usize, String> {
    self
      .backup_tree_tracked(dir, fs, max_bytes)
      .map(|(count, _)| count)
  }

  /// Like [`Self::backup_tree`], returning `(files_backed_up, total_bytes_copied)`
  /// so multi-target callers (`backup_fix_targets`) can enforce a single
  /// cumulative byte budget across all `backup_tree` and `backup_file` calls.
  ///
  pub fn backup_tree_tracked(
    &mut self,
    dir: &str,
    fs: &dyn FileSystem,
    max_bytes: u64,
  ) -> Result<(usize, u64), String> {
    let dir = dir.trim_end_matches(['/', '\\']);
    if dir.is_empty() {
      return Err("refusing to back up empty directory path".to_string());
    }
    if fs.is_symlink(dir) {
      return Err(format!("refusing to back up symlinked directory: {dir}"));
    }
    Self::verify_no_symlink_ancestors(&self.instance_root, dir, true, fs)?;
    if !fs.is_directory(dir) {
      return Err(format!("directory not found: {dir}"));
    }

    let mut total_bytes: u64 = 0;
    let mut count = 0usize;
    // Explicit stack rather than recursion: instance trees are user-controlled
    // and can nest arbitrarily deep, and a stack overflow here would abort the
    // process rather than fail the fix.
    let mut pending = vec![dir.to_string()];
    match self.tree_root.as_deref() {
      None => self.tree_root = Some(dir.to_string()),
      Some(first) if first == dir => {}
      Some(_) => {
        if !self.extra_tree_roots.iter().any(|r| r == dir) {
          self.extra_tree_roots.push(dir.to_string());
        }
      }
    }
    self.known_dirs.insert(dir.to_string());

    while let Some(current) = pending.pop() {
      let entries = fs.list_directory(&current)?;
      for entry in entries {
        if fs.is_symlink(&entry.path) {
          // Never follow symlinks or Windows reparse points during backup,
          // but remember their path so rollback cleanup won't delete a
          // pre-existing user symlink.
          warn!(path = %entry.path, "skipping symlink during backup_tree");
          self.known_dirs.insert(entry.path);
          continue;
        }
        if entry.is_dir {
          if entry.name == Self::BACKUP_DIR_NAME {
            continue;
          }
          self.known_dirs.insert(entry.path.clone());
          pending.push(entry.path);
          continue;
        }
        if !entry.is_file {
          // Not copyable (e.g. a dangling symlink) — but it WAS here, so a
          // rollback cleanup must not mistake it for something a fix created.
          self.known_dirs.insert(entry.path);
          continue;
        }

        let est_size = fs.file_size(&entry.path).unwrap_or(0);
        let projected = total_bytes.saturating_add(est_size);
        if projected > max_bytes {
          return Err(format!(
            "instance exceeds the {max_bytes}-byte backup limit (reached {projected} bytes at \
             {path}); refusing to run a fix with only a partial rollback net — re-run with \
             dry_run to preview, or raise the limit deliberately",
            path = entry.path
          ));
        }

        let remaining = max_bytes.saturating_sub(total_bytes);
        match self.backup_file_bounded(&entry.path, fs, Some(remaining)) {
          Ok((_, copied)) => {
            total_bytes = total_bytes.saturating_add(copied);
            if total_bytes > max_bytes {
              return Err(format!(
                "instance exceeds the {max_bytes}-byte backup limit (copied {total_bytes} bytes at \
                 {path}); refusing to run a fix with only a partial rollback net",
                path = entry.path
              ));
            }
            count += 1;
          }
          Err(e) => {
            // A file that vanished between listing and copying is survivable;
            // anything else (including streaming byte-cap exhaustion) is not,
            // because we would be reporting a net we do not have.
            if fs.path_exists(&entry.path) {
              return Err(format!("failed to back up {}: {e}", entry.path));
            }
            warn!(path = %entry.path, error = %e, "file disappeared during backup, skipping");
          }
        }
      }
    }

    info!(
      directory = %dir,
      files = count,
      bytes = total_bytes,
      "backed up instance tree"
    );
    Ok((count, total_bytes))
  }

  /// Back up an entire directory (e.g., `mods/` before quarantining).
  ///
  /// SHALLOW — top-level files only, no recursion. For protecting a whole
  /// instance ahead of a fix, use [`Self::backup_tree`].
  pub fn backup_directory(&mut self, dir: &str, fs: &dyn FileSystem) -> Result<usize, String> {
    if !fs.is_directory(dir) {
      return Err(format!("directory not found: {}", dir));
    }

    let entries = fs.list_directory(dir)?;
    let mut count = 0;

    for entry in entries {
      if entry.is_file {
        match self.backup_file(&entry.path, fs) {
          Ok(_) => count += 1,
          Err(e) => {
            warn!(
                path = %entry.path,
                error = %e,
                "failed to backup file, continuing"
            );
          }
        }
      }
    }

    info!(directory = %dir, files = count, "backed up directory");
    Ok(count)
  }

  /// Restore all backed-up files to their original locations.
  ///
  /// Type-safe: if a fix left a FOLDER where the user had a file (or a file
  /// where one of the original's parent folders was), copying over it fails
  /// with "Is a directory" (os error 21) / "Not a directory" — QA 0.1.3 issue
  /// #3, where that one error aborted the whole restore and left `mods/`
  /// empty. Such an entry did not exist at backup time, so it is moved aside
  /// (never deleted) into `<session>.displaced/` next to the session, which
  /// is retained history like the session itself, and the original goes back.
  /// One file failing no longer stops the others; failures are reported
  /// together at the end.
  pub fn restore_all(&self, fs: &dyn FileSystem) -> Result<usize, String> {
    let mut restored = 0;
    let mut failures: Vec<String> = Vec::new();
    for file in &self.backed_up {
      if !fs.path_exists(&file.backup) {
        warn!(
            backup = %file.backup,
            "backup file missing, cannot restore"
        );
        continue;
      }
      match self.restore_one(file, fs) {
        Ok(()) => {
          info!(
              backup = %file.backup,
              original = %file.original,
              "restored file from backup"
          );
          restored += 1;
        }
        Err(e) => {
          warn!(original = %file.original, error = %e, "could not restore file");
          failures.push(format!("{}: {e}", file.original));
        }
      }
    }
    if failures.is_empty() {
      Ok(restored)
    } else {
      Err(format!(
        "restored {restored} file(s), {} failed: {}",
        failures.len(),
        failures.join("; ")
      ))
    }
  }

  /// Walk every component between `root` and `target` (using case-insensitive
  /// prefix stripping on Windows via [`Self::strip_instance_root`]) and refuse
  /// if `root` itself or any walked component is a symlink/reparse point (#192).
  /// When `include_leaf` is `false`, only parent directories are checked (used
  /// for `absent` cleanup where a leaf symlink created by a fix should still be
  /// reported so cleanup can unlink the link itself safely).
  fn verify_no_symlink_ancestors(
    root: &str,
    target: &str,
    include_leaf: bool,
    fs: &dyn FileSystem,
  ) -> Result<(), String> {
    let clean_root = root.trim_end_matches(['/', '\\']);
    let clean_target = target.trim_end_matches(['/', '\\']);
    if fs.is_symlink(clean_root) {
      return Err(format!(
        "refusing operation under symlinked root: {clean_root}"
      ));
    }
    if clean_target == clean_root {
      return Ok(());
    }
    let rel = Self::strip_instance_root(clean_target, clean_root)
      .ok_or_else(|| format!("refusing operation on path outside root ({clean_root}): {target}"))?;
    #[cfg(windows)]
    let is_sep = |c: char| c == '/' || c == '\\';
    #[cfg(not(windows))]
    let is_sep = |c: char| c == '/';
    let parts: Vec<&str> = rel.split(is_sep).filter(|p| !p.is_empty()).collect();
    let check_len = if include_leaf {
      parts.len()
    } else {
      parts.len().saturating_sub(1)
    };
    let mut prefix = clean_root.to_string();
    for part in parts.iter().take(check_len) {
      prefix = format!("{prefix}/{part}");
      if fs.is_symlink(&prefix) {
        return Err(format!(
          "refusing operation through symlinked path component: {prefix}"
        ));
      }
    }
    Ok(())
  }

  fn restore_one(&self, file: &BackedUpFile, fs: &dyn FileSystem) -> Result<(), String> {
    // Verify neither root nor any ancestor of backup blob or restore target is
    // a symlink/reparse point (case-insensitive prefix matching on Windows) (#192).
    Self::verify_no_symlink_ancestors(&self.backup_dir, &file.backup, true, fs)?;
    Self::verify_no_symlink_ancestors(&self.instance_root, &file.original, true, fs)?;

    // Either separator counts on Windows; on Unix `\` is a filename
    // character, NOT a separator — treating it as one would create_dir_all a
    // junk directory.
    #[cfg(windows)]
    let is_sep = |c: char| c == '/' || c == '\\';
    #[cfg(not(windows))]
    let is_sep = |c: char| c == '/';
    // Displace any regular file blocking a parent directory between the
    // instance root and the file (using case-insensitive `strip_instance_root`).
    let clean_root = self.instance_root.trim_end_matches(['/', '\\']);
    let rel = Self::strip_instance_root(&file.original, clean_root).ok_or_else(|| {
      format!(
        "refusing to restore file outside instance root ({clean_root}): {}",
        file.original
      )
    })?;
    let mut prefix = clean_root.to_string();
    let parts: Vec<&str> = rel.split(is_sep).filter(|p| !p.is_empty()).collect();
    for part in parts.iter().take(parts.len().saturating_sub(1)) {
      prefix = format!("{prefix}/{part}");
      if fs.is_symlink(&prefix) {
        return Err(format!(
          "refusing to restore through symlinked parent directory: {prefix}"
        ));
      }
      if fs.path_exists(&prefix) && !fs.is_directory(&prefix) {
        self.displace(&prefix, fs)?;
      }
    }
    if let Some(last) = file.original.rfind(is_sep) {
      fs.create_dir_all(&file.original[..last])?;
    }
    if fs.is_directory(&file.original) {
      self.displace(&file.original, fs)?;
    }
    // Single-FD verified copy + pinned atomic rename eliminates hash-then-copy
    // TOCTOU, hardlink in-place clobber (#192), and permission widening
    // (preserves `file.unix_mode`, defaulting to `0o600` if absent).
    fs.copy_file_verified_bounded(
      &file.backup,
      &file.original,
      file.sha256.as_deref(),
      None,
      file.unix_mode.map(|m| m & 0o777),
    )
    .map(|_| ())
  }

  /// Move an entry that blocks a restore into `<session>.displaced/`.
  fn displace(&self, path: &str, fs: &dyn FileSystem) -> Result<(), String> {
    let store = format!("{}.displaced", self.backup_dir);
    if fs.is_symlink(&store) {
      return Err(format!(
        "refusing to displace into symlinked store: {store}"
      ));
    }
    fs.ensure_private_dir(&store)?;
    let rel = path
      .strip_prefix(&self.instance_root)
      .unwrap_or(path)
      .trim_start_matches(['/', '\\'])
      .replace(['/', '\\'], "__");
    let mut n = 0u32;
    let mut dest = format!("{store}/{rel}");
    while fs.path_exists(&dest) {
      n += 1;
      dest = format!("{store}/{rel}.{n}");
    }
    fs.rename(path, &dest)?;
    warn!(
      path = %path,
      moved_to = %dest,
      "restore: an entry the fix left in the way was moved aside (not deleted)"
    );
    Ok(())
  }

  /// Paths under the backed-up tree that did not exist at backup time.
  ///
  /// Only meaningful after [`Self::backup_tree`] (returns an empty list
  /// otherwise — a shallow backup cannot tell new from old). A new directory
  /// is reported once, not descended into. The session store
  /// ([`Self::BACKUP_DIR_NAME`]) is never reported: it is the retained,
  /// user-restorable history described in the module docs, not an artifact.
  ///
  /// Call this AFTER [`Self::restore_all`]: anything still unknown then was
  /// added by the fix and should go (QA 0.1.3 found `mods.backup/`,
  /// `launcher_profiles.json.backup`, a filled `mods.jfx-safe-mode/` and a
  /// `mods.jfx-safe-mode.jfx-prev-*` dir left behind after a "successful"
  /// rollback).
  pub fn paths_created_since_backup(
    &self,
    fs: &dyn FileSystem,
  ) -> Result<Vec<CreatedPath>, String> {
    let originals: std::collections::HashSet<&str> =
      self.backed_up.iter().map(|f| f.original.as_str()).collect();

    let mut created = Vec::new();
    for path in &self.absent {
      // Refuse if any ancestor between instance_root and `path` became a
      // symlink/reparse point after backup time (prevents cleanup deleting
      // files outside the instance) (#192).
      Self::verify_no_symlink_ancestors(&self.instance_root, path, false, fs)?;
      if fs.path_exists(path) || fs.is_directory(path) {
        created.push(CreatedPath {
          path: path.clone(),
          is_dir: !fs.is_symlink(path) && fs.is_directory(path),
        });
      }
    }
    for root in self.tree_root.iter().chain(&self.extra_tree_roots) {
      let clean_root = root.trim_end_matches(['/', '\\']);
      Self::verify_no_symlink_ancestors(&self.instance_root, clean_root, true, fs)?;
      // A root a fix deleted outright, and that held no files for the
      // restore to bring back, has nothing left to clean.
      if !fs.is_directory(clean_root) {
        continue;
      }
      self.collect_created(clean_root, &originals, fs, &mut created)?;
    }
    created.sort_by(|a, b| a.path.cmp(&b.path));
    created.dedup_by(|a, b| a.path == b.path);
    Ok(created)
  }

  /// Record a path that does not exist yet but that a fix may create, so a
  /// rollback removes it ([`Self::paths_created_since_backup`]). Must be
  /// under the instance root.
  pub fn record_absent(&mut self, path: &str) -> Result<(), String> {
    let inside = Self::strip_instance_root(path, &self.instance_root).is_some()
      && !path.split(['/', '\\']).any(|c| c == "..");
    if !inside {
      return Err(format!(
        "refusing to track a path outside the backup root: {path}"
      ));
    }
    if !self.absent.iter().any(|p| p == path) {
      self.absent.push(path.to_string());
    }
    Ok(())
  }

  fn collect_created(
    &self,
    root: &str,
    originals: &std::collections::HashSet<&str>,
    fs: &dyn FileSystem,
    created: &mut Vec<CreatedPath>,
  ) -> Result<(), String> {
    let mut pending = vec![root.to_string()];
    while let Some(current) = pending.pop() {
      for entry in fs.list_directory(&current)? {
        if fs.is_symlink(&entry.path) {
          // A symlink created by a fix must be unlinked as a link (never descended into).
          if !originals.contains(entry.path.as_str()) && !self.known_dirs.contains(&entry.path) {
            created.push(CreatedPath {
              path: entry.path,
              is_dir: false,
            });
          }
          continue;
        }
        if entry.is_dir {
          if entry.name == Self::BACKUP_DIR_NAME && current == root {
            continue;
          }
          if self.known_dirs.contains(&entry.path) {
            pending.push(entry.path);
          } else {
            created.push(CreatedPath {
              path: entry.path,
              is_dir: true,
            });
          }
        } else if !originals.contains(entry.path.as_str()) && !self.known_dirs.contains(&entry.path)
        {
          created.push(CreatedPath {
            path: entry.path,
            is_dir: false,
          });
        }
      }
    }
    Ok(())
  }

  /// Get a summary of this backup session.
  pub fn summary(&self, fs: &dyn FileSystem) -> BackupSummary {
    let total_bytes: u64 = self
      .backed_up
      .iter()
      .filter_map(|f| fs.file_size(&f.backup))
      .sum();

    BackupSummary {
      backup_dir: self.backup_dir.clone(),
      files_backed_up: self.backed_up.len(),
      total_bytes,
    }
  }

  pub fn backed_up_files(&self) -> &[BackedUpFile] {
    &self.backed_up
  }

  pub fn backup_dir(&self) -> &str {
    &self.backup_dir
  }

  /// Strip `instance_root` from `path`, requiring the match to end at a path
  /// component boundary — a raw prefix test would let `/mc-evil/f` match root
  /// `/mc` and yield a mangled `-evil/f` key. On Windows the comparison is
  /// case-insensitive (the filesystem is) and `\` counts as a separator.
  /// Returns the remainder including its leading separator, or `None` when
  /// `path` is not under the root.
  fn strip_instance_root<'a>(path: &'a str, root: &str) -> Option<&'a str> {
    #[cfg(windows)]
    let root = root.trim_end_matches(['/', '\\']);
    #[cfg(not(windows))]
    let root = root.trim_end_matches('/');
    if root.is_empty() {
      return None;
    }
    // .get() returns None on a non-char-boundary index -> treated as no-match
    let head = path.get(..root.len())?;
    let tail = path.get(root.len()..)?;
    #[cfg(windows)]
    let head_matches = head.eq_ignore_ascii_case(root);
    #[cfg(not(windows))]
    let head_matches = head == root;
    if !head_matches {
      return None;
    }
    #[cfg(windows)]
    let boundary = tail.starts_with(['/', '\\']);
    #[cfg(not(windows))]
    let boundary = tail.starts_with('/');
    boundary.then_some(tail)
  }
}

/// A new session name: `YYYY-MM-DD_HHMMSS.uuuuuu-<8 hex>` (issue #8).
fn session_name() -> String {
  let now = std::time::SystemTime::now()
    .duration_since(std::time::SystemTime::UNIX_EPOCH)
    .unwrap_or_default();
  format!(
    "{}.{:06}-{:08x}",
    utc_timestamp(now.as_secs()),
    now.subsec_micros(),
    session_suffix(now.as_nanos())
  )
}

/// 32 bits that differ between sessions: a process-wide counter and the
/// clock, hashed with std's randomly keyed hasher (different in every
/// process). The counter keeps two sessions in one process apart even on a
/// coarse clock; the random keys keep two processes apart.
fn session_suffix(nanos: u128) -> u32 {
  use std::hash::{BuildHasher, Hasher};
  use std::sync::atomic::{AtomicU64, Ordering};
  static COUNTER: AtomicU64 = AtomicU64::new(0);
  let mut h = std::collections::hash_map::RandomState::new().build_hasher();
  h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
  h.write_u128(nanos);
  let v = h.finish();
  // Fold the 64-bit hash to 32 bits (truncation intended).
  #[allow(clippy::cast_possible_truncation)]
  let folded = (v ^ (v >> 32)) as u32;
  folded
}

/// `YYYY-MM-DD_HHMMSS` (UTC) for `secs` since the Unix epoch.
fn utc_timestamp(secs: u64) -> String {
  let days = secs / 86400;
  let time_of_day = secs % 86400;

  let hours = time_of_day / 3600;
  let minutes = (time_of_day % 3600) / 60;
  let seconds = time_of_day % 60;

  let mut year = 1970u64;
  let mut remaining_days = days;
  loop {
    let days_in_year = if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) {
      366
    } else {
      365
    };
    if remaining_days < days_in_year {
      break;
    }
    remaining_days -= days_in_year;
    year += 1;
  }

  let days_in_months: [u64; 12] = if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) {
    [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
  } else {
    [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
  };

  let mut month = 1u64;
  for &d in &days_in_months {
    if remaining_days < d {
      break;
    }
    remaining_days -= d;
    month += 1;
  }
  let day = remaining_days + 1;

  format!(
    "{:04}-{:02}-{:02}_{:02}{:02}{:02}",
    year, month, day, hours, minutes, seconds
  )
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use crate::test_support::NativeFs;
  use tempfile::TempDir;

  #[test]
  fn test_create_backup_session() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().display().to_string();
    let backup = FileBackup::new(&root, &fs).unwrap();

    assert!(fs.path_exists(backup.backup_dir()));
    assert!(backup.backup_dir().contains(".justfixit-backups"));
    assert_eq!(backup.backed_up_files().len(), 0);
  }

  #[test]
  fn test_backup_single_file() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().display().to_string();
    let mods_dir = format!("{}/mods", root);
    std::fs::create_dir(&mods_dir).unwrap();
    std::fs::write(format!("{}/cool-mod.jar", mods_dir), b"fake jar content").unwrap();

    let mut backup = FileBackup::new(&root, &fs).unwrap();
    let result = backup.backup_file(&format!("{}/cool-mod.jar", mods_dir), &fs);

    assert!(result.is_ok());
    assert_eq!(backup.backed_up_files().len(), 1);
    assert!(fs.path_exists(&result.unwrap()));
  }

  #[test]
  fn test_backup_preserves_relative_path() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().display().to_string();
    let config_dir = format!("{}/config/subdir", root);
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::write(format!("{}/settings.json", config_dir), b"{}").unwrap();

    let mut backup = FileBackup::new(&root, &fs).unwrap();
    backup
      .backup_file(&format!("{}/settings.json", config_dir), &fs)
      .unwrap();

    let backed = &backup.backed_up_files()[0];
    assert!(backed.backup.ends_with("config/subdir/settings.json"));
  }

  /// `\` is a legal filename character on Unix — the Windows-only separator
  /// translation must NOT mangle it into a spurious subdirectory.
  #[cfg(unix)]
  #[test]
  fn test_backslash_filename_not_mangled_on_unix() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().display().to_string();
    let mods_dir = format!("{}/mods", root);
    std::fs::create_dir(&mods_dir).unwrap();
    let weird = format!(r"{}/weird\name.jar", mods_dir);
    std::fs::write(&weird, b"jar content").unwrap();

    let mut backup = FileBackup::new(&root, &fs).unwrap();
    let dest = backup.backup_file(&weird, &fs).unwrap();

    let backed = &backup.backed_up_files()[0];
    assert_eq!(backed.relative, r"mods/weird\name.jar");
    assert!(dest.ends_with(r"mods/weird\name.jar"), "dest: {dest}");
    assert!(fs.path_exists(&dest));

    // Restore must rewrite the original file, not a junk `weird/` directory.
    std::fs::write(&weird, b"modified").unwrap();
    assert_eq!(backup.restore_all(&fs).unwrap(), 1);
    assert_eq!(std::fs::read_to_string(&weird).unwrap(), "jar content");
  }

  #[test]
  fn test_backup_nonexistent_file_errors() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().display().to_string();
    let mut backup = FileBackup::new(&root, &fs).unwrap();

    let result = backup.backup_file(&format!("{}/does-not-exist.txt", root), &fs);
    assert!(result.is_err());
  }

  #[test]
  fn test_backup_rejects_parent_traversal() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let root_dir = tmp.path().join("instance");
    std::fs::create_dir(&root_dir).unwrap();
    let root = root_dir.display().to_string();
    // File OUTSIDE the instance, addressed via `..` through the root prefix:
    // dest would become {backup_dir}/../evil.txt without the guard.
    std::fs::write(tmp.path().join("evil.txt"), b"evil").unwrap();
    let sneaky = format!("{}/../evil.txt", root);

    let mut backup = FileBackup::new(&root, &fs).unwrap();
    let result = backup.backup_file(&sneaky, &fs);
    assert!(
      result.is_err(),
      "traversal path must be rejected: {result:?}"
    );
    assert_eq!(backup.backed_up_files().len(), 0);
  }

  #[test]
  fn test_prefix_match_requires_component_boundary() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let root_dir = tmp.path().join("mc");
    let evil_dir = tmp.path().join("mc-evil");
    std::fs::create_dir(&root_dir).unwrap();
    std::fs::create_dir(&evil_dir).unwrap();
    let root = root_dir.display().to_string();
    let outside = evil_dir.join("f.txt").display().to_string();
    std::fs::write(&outside, b"x").unwrap();

    let mut backup = FileBackup::new(&root, &fs).unwrap();
    backup.backup_file(&outside, &fs).unwrap();

    // `mc-evil` must NOT be treated as inside root `mc` (a raw prefix match
    // would yield the mangled key `-evil/f.txt`) — it falls back to the bare
    // filename instead.
    assert_eq!(backup.backed_up_files()[0].relative, "f.txt");
  }

  #[test]
  fn test_backup_directory() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().display().to_string();
    let mods_dir = format!("{}/mods", root);
    std::fs::create_dir(&mods_dir).unwrap();
    std::fs::write(format!("{}/mod1.jar", mods_dir), b"mod1").unwrap();
    std::fs::write(format!("{}/mod2.jar", mods_dir), b"mod2").unwrap();
    std::fs::write(format!("{}/mod3.jar", mods_dir), b"mod3").unwrap();

    let mut backup = FileBackup::new(&root, &fs).unwrap();
    let count = backup.backup_directory(&mods_dir, &fs).unwrap();

    assert_eq!(count, 3);
    assert_eq!(backup.backed_up_files().len(), 3);
  }

  /// The distinction that motivates `backup_tree` existing at all: the shallow
  /// method leaves `mods/` and `config/` — precisely what fixes touch —
  /// unprotected, which is a rollback net that looks present and is not.
  #[test]
  fn shallow_backup_misses_nested_files_but_backup_tree_catches_them() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().display().to_string();
    std::fs::create_dir(format!("{root}/mods")).unwrap();
    std::fs::create_dir_all(format!("{root}/config/deep")).unwrap();
    std::fs::write(format!("{root}/options.txt"), b"top-level").unwrap();
    std::fs::write(format!("{root}/mods/a.jar"), b"mod").unwrap();
    std::fs::write(format!("{root}/config/deep/x.toml"), b"cfg").unwrap();

    let mut shallow = FileBackup::new(&root, &fs).unwrap();
    let shallow_count = shallow.backup_directory(&root, &fs).unwrap();
    assert_eq!(shallow_count, 1, "shallow must see only options.txt");

    let mut deep = FileBackup::new(&root, &fs).unwrap();
    let deep_count = deep.backup_tree(&root, &fs, u64::MAX).unwrap();
    assert_eq!(
      deep_count, 3,
      "backup_tree must reach mods/ and config/deep/"
    );
  }

  #[test]
  fn backup_tree_refuses_when_the_instance_exceeds_the_limit() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().display().to_string();
    std::fs::create_dir(format!("{root}/mods")).unwrap();
    std::fs::write(format!("{root}/mods/big.jar"), vec![0u8; 4096]).unwrap();

    let mut backup = FileBackup::new(&root, &fs).unwrap();
    let err = backup
      .backup_tree(&root, &fs, 512)
      .expect_err("must refuse rather than back up part of the instance");

    assert!(err.contains("512"), "error should state the limit: {err}");
    assert!(
      err.contains("dry_run"),
      "error should tell the user what to do instead: {err}"
    );
  }

  #[test]
  fn backup_tree_does_not_copy_its_own_backup_directory() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().display().to_string();
    std::fs::write(format!("{root}/options.txt"), b"x").unwrap();

    // A previous session's backups are already on disk.
    let stale = format!("{root}/{}/2020-01-01", FileBackup::BACKUP_DIR_NAME);
    std::fs::create_dir_all(&stale).unwrap();
    std::fs::write(format!("{stale}/options.txt"), b"old").unwrap();

    let mut backup = FileBackup::new(&root, &fs).unwrap();
    let count = backup.backup_tree(&root, &fs, u64::MAX).unwrap();

    assert_eq!(count, 1, "must not re-copy prior backups into the new one");
  }

  /// A tree restore has to put nested files back where they came from, not
  /// flatten them into the instance root.
  #[test]
  fn backup_tree_then_restore_all_returns_nested_files() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().display().to_string();
    std::fs::create_dir(format!("{root}/mods")).unwrap();
    let nested = format!("{root}/mods/a.jar");
    std::fs::write(&nested, b"original").unwrap();

    let mut backup = FileBackup::new(&root, &fs).unwrap();
    backup.backup_tree(&root, &fs, u64::MAX).unwrap();

    // Simulate a fix corrupting the mod, then failing.
    std::fs::write(&nested, b"broken-by-fix").unwrap();
    backup.restore_all(&fs).unwrap();

    assert_eq!(std::fs::read(&nested).unwrap(), b"original");
  }

  /// QA 0.1.3: after a fallback rollback the original files came back
  /// byte-identical but the fix's own artifacts stayed. Reproduce that layout
  /// and check exactly the artifacts are reported — and nothing original.
  #[test]
  fn paths_created_since_backup_reports_only_fix_artifacts() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().display().to_string();
    std::fs::create_dir_all(format!("{root}/mods")).unwrap();
    std::fs::write(format!("{root}/mods/create.jar"), b"create").unwrap();
    std::fs::create_dir_all(format!("{root}/mods.jfx-safe-mode")).unwrap();
    std::fs::write(
      format!("{root}/mods.jfx-safe-mode/preexisting-marker.txt"),
      b"",
    )
    .unwrap();
    std::fs::create_dir_all(format!("{root}/config/empty-but-original")).unwrap();
    std::fs::write(format!("{root}/launcher_profiles.json"), b"{}").unwrap();

    let mut backup = FileBackup::new(&root, &fs).unwrap();
    backup.backup_tree(&root, &fs, u64::MAX).unwrap();

    // What the fix run left behind.
    std::fs::create_dir_all(format!("{root}/mods.backup")).unwrap();
    std::fs::write(format!("{root}/mods.backup/create.jar"), b"create").unwrap();
    std::fs::write(format!("{root}/launcher_profiles.json.backup"), b"{}").unwrap();
    std::fs::write(format!("{root}/mods.jfx-safe-mode/create.jar"), b"create").unwrap();
    std::fs::create_dir_all(format!("{root}/mods.jfx-safe-mode.jfx-prev-1759500000")).unwrap();

    backup.restore_all(&fs).unwrap();
    let created = backup.paths_created_since_backup(&fs).unwrap();
    let got: Vec<(String, bool)> = created
      .iter()
      .map(|c| (c.path.trim_start_matches(&root).to_string(), c.is_dir))
      .collect();
    assert_eq!(
      got,
      vec![
        ("/launcher_profiles.json.backup".to_string(), false),
        ("/mods.backup".to_string(), true),
        ("/mods.jfx-safe-mode.jfx-prev-1759500000".to_string(), true),
        ("/mods.jfx-safe-mode/create.jar".to_string(), false),
      ]
    );
    // The session store is retained history, never an artifact.
    assert!(
      created
        .iter()
        .all(|c| !c.path.contains(FileBackup::BACKUP_DIR_NAME))
    );
  }

  #[test]
  fn paths_created_since_backup_is_empty_without_a_tree_backup() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().display().to_string();
    std::fs::write(format!("{root}/new.txt"), b"x").unwrap();
    let backup = FileBackup::new(&root, &fs).unwrap();
    assert!(backup.paths_created_since_backup(&fs).unwrap().is_empty());
  }

  #[test]
  fn test_restore_all() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().display().to_string();
    let file_path = format!("{}/test.txt", root);
    std::fs::write(&file_path, b"original content").unwrap();

    let mut backup = FileBackup::new(&root, &fs).unwrap();
    backup.backup_file(&file_path, &fs).unwrap();

    std::fs::write(&file_path, b"modified content").unwrap();
    assert_eq!(
      std::fs::read_to_string(&file_path).unwrap(),
      "modified content"
    );

    let restored = backup.restore_all(&fs).unwrap();
    assert_eq!(restored, 1);
    assert_eq!(
      std::fs::read_to_string(&file_path).unwrap(),
      "original content"
    );
  }

  #[test]
  fn test_summary() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().display().to_string();
    std::fs::write(format!("{}/a.txt", root), b"hello world").unwrap();

    let mut backup = FileBackup::new(&root, &fs).unwrap();
    backup.backup_file(&format!("{}/a.txt", root), &fs).unwrap();

    let summary = backup.summary(&fs);
    assert_eq!(summary.files_backed_up, 1);
    assert_eq!(summary.total_bytes, 11);
  }

  #[test]
  fn test_utc_timestamp_format() {
    assert_eq!(utc_timestamp(0), "1970-01-01_000000");
    // 2026-10-03T17:48:03Z, the QA 0.1.3 apply.
    assert_eq!(utc_timestamp(1_791_049_683), "2026-10-03_174803");
  }

  /// Issue #8: `YYYY-MM-DD_HHMMSS.uuuuuu-<8 hex>`.
  #[test]
  fn session_name_has_microseconds_and_a_random_suffix() {
    let name = session_name();
    let re = regex::Regex::new(r"^\d{4}-\d{2}-\d{2}_\d{6}\.\d{6}-[0-9a-f]{8}$").unwrap();
    assert!(re.is_match(&name), "{name}");
  }

  /// Issue #8: many sessions for one instance within the same second all get
  /// their own directory (and so their own undo handle).
  #[test]
  fn sessions_created_in_the_same_second_never_share_a_directory() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().display().to_string();
    let mut dirs = std::collections::HashSet::new();
    for _ in 0..50 {
      let b = FileBackup::new(&root, &fs).unwrap();
      assert!(
        dirs.insert(b.backup_dir().to_string()),
        "reused {}",
        b.backup_dir()
      );
    }
    let suffixes: std::collections::HashSet<u32> = (0..200).map(|_| session_suffix(42)).collect();
    assert_eq!(
      suffixes.len(),
      200,
      "suffix collided for the same clock value"
    );
  }

  /// Issue #8: an existing session directory (or a descriptor whose directory
  /// was removed) is never reused.
  #[test]
  fn new_session_never_reuses_an_existing_name() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().display().to_string();
    let first = FileBackup::new(&root, &fs).unwrap();
    std::fs::write(first.session_path(), b"{}").unwrap();
    std::fs::remove_dir(first.backup_dir()).unwrap();
    let second = FileBackup::new(&root, &fs).unwrap();
    assert_ne!(first.backup_dir(), second.backup_dir());
  }

  #[test]
  fn test_backup_dir_not_exists_errors() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().display().to_string();
    let mut backup = FileBackup::new(&root, &fs).unwrap();
    let result = backup.backup_directory(&format!("{}/nonexistent", root), &fs);
    assert!(result.is_err());
  }

  /// Manual Undo (QA 0.1.3, CI pipeline 2909545589): a saved session reloads
  /// into a backup that restores and cleans exactly like the in-memory one.
  #[test]
  fn several_tree_roots_and_absent_paths_are_cleaned_and_survive_a_session_round_trip() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().display().to_string();
    std::fs::create_dir_all(format!("{root}/a")).unwrap();
    std::fs::write(format!("{root}/a/one.txt"), b"one").unwrap();
    std::fs::create_dir_all(format!("{root}/b")).unwrap();
    std::fs::write(format!("{root}/b/two.txt"), b"two").unwrap();

    let mut backup = FileBackup::new(&root, &fs).unwrap();
    backup
      .backup_tree(&format!("{root}/a"), &fs, u64::MAX)
      .unwrap();
    backup
      .backup_tree(&format!("{root}/b"), &fs, u64::MAX)
      .unwrap();
    backup.record_absent(&format!("{root}/new.cfg")).unwrap();
    assert!(backup.record_absent("/elsewhere/new.cfg").is_err());
    let session = backup.save_session(&fs).unwrap();
    let loaded = FileBackup::load_session(&session, &fs).unwrap();

    // The fix: deletes a/ entirely, adds a file in b/, edits two.txt, creates new.cfg.
    std::fs::remove_dir_all(format!("{root}/a")).unwrap();
    std::fs::write(format!("{root}/b/added.txt"), b"x").unwrap();
    std::fs::write(format!("{root}/b/two.txt"), b"changed").unwrap();
    std::fs::write(format!("{root}/new.cfg"), b"x").unwrap();

    assert_eq!(loaded.restore_all(&fs).unwrap(), 2);
    let created: Vec<String> = loaded
      .paths_created_since_backup(&fs)
      .unwrap()
      .into_iter()
      .map(|c| c.path.trim_start_matches(&root).to_string())
      .collect();
    assert_eq!(
      created,
      vec!["/b/added.txt".to_string(), "/new.cfg".to_string()]
    );
    assert_eq!(std::fs::read(format!("{root}/a/one.txt")).unwrap(), b"one");
    assert_eq!(std::fs::read(format!("{root}/b/two.txt")).unwrap(), b"two");
  }

  #[test]
  fn minecraft_session_descriptor_has_no_new_fields() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().display().to_string();
    std::fs::write(format!("{root}/options.txt"), b"x").unwrap();
    let mut backup = FileBackup::new(&root, &fs).unwrap();
    backup.backup_tree(&root, &fs, u64::MAX).unwrap();
    let json = std::fs::read_to_string(backup.save_session(&fs).unwrap()).unwrap();
    assert!(!json.contains("extra_tree_roots") && !json.contains("absent"));
  }

  #[test]
  fn saved_session_round_trips_and_restores_like_the_original() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().display().to_string();
    std::fs::create_dir_all(format!("{root}/mods")).unwrap();
    std::fs::write(format!("{root}/mods/create.jar"), b"create").unwrap();
    std::fs::write(format!("{root}/launcher_profiles.json"), b"{\"a\":1}").unwrap();

    let mut backup = FileBackup::new(&root, &fs).unwrap();
    backup.backup_tree(&root, &fs, u64::MAX).unwrap();
    let session = backup.save_session(&fs).unwrap();
    assert!(session.ends_with(FileBackup::SESSION_SUFFIX));
    assert!(
      !session.starts_with(&format!("{}/", backup.backup_dir())),
      "descriptor lives beside the session dir"
    );

    std::fs::rename(format!("{root}/mods"), format!("{root}/mods.jfx-safe-mode")).unwrap();
    std::fs::create_dir_all(format!("{root}/mods.backup")).unwrap();
    std::fs::write(format!("{root}/launcher_profiles.json"), b"changed").unwrap();
    std::fs::write(
      format!("{root}/launcher_profiles.json.backup"),
      b"{\"a\":1}",
    )
    .unwrap();

    let loaded = FileBackup::load_session(&session, &fs).unwrap();
    assert_eq!(loaded.instance_root(), root);
    assert_eq!(loaded.restore_all(&fs).unwrap(), 2);
    let created: Vec<String> = loaded
      .paths_created_since_backup(&fs)
      .unwrap()
      .into_iter()
      .map(|c| c.path.trim_start_matches(&root).to_string())
      .collect();
    assert_eq!(
      created,
      vec![
        "/launcher_profiles.json.backup",
        "/mods.backup",
        "/mods.jfx-safe-mode"
      ]
    );
    assert_eq!(
      std::fs::read(format!("{root}/mods/create.jar")).unwrap(),
      b"create"
    );
    assert_eq!(
      std::fs::read(format!("{root}/launcher_profiles.json")).unwrap(),
      b"{\"a\":1}"
    );
  }

  /// A tampered descriptor must not be able to aim the restore outside the
  /// instance or the session directory.
  #[test]
  fn load_session_rejects_entries_outside_the_instance() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().display().to_string();
    std::fs::write(format!("{root}/options.txt"), b"x").unwrap();
    let mut backup = FileBackup::new(&root, &fs).unwrap();
    backup.backup_tree(&root, &fs, u64::MAX).unwrap();
    let session = backup.save_session(&fs).unwrap();
    let original = std::fs::read_to_string(&session).unwrap();

    for (from, to) in [
      (format!("{root}/options.txt"), "/etc/passwd".to_string()),
      (
        format!("{root}/options.txt"),
        format!("{root}/../escape.txt"),
      ),
      (
        format!("\"tree_root\": \"{root}\""),
        "\"tree_root\": \"/\"".to_string(),
      ),
    ] {
      let tampered = original.replacen(&from, &to, 1);
      assert_ne!(tampered, original, "replacement {from} -> {to} must apply");
      std::fs::write(&session, &tampered).unwrap();
      assert!(
        FileBackup::load_session(&session, &fs).is_err(),
        "accepted {to}"
      );
    }
    std::fs::write(&session, &original).unwrap();
    assert!(FileBackup::load_session(&session, &fs).is_ok());
    // A descriptor copied to another name doesn't match its own session.
    let moved = format!("{root}/elsewhere.session.json");
    std::fs::copy(&session, &moved).unwrap();
    assert!(FileBackup::load_session(&moved, &fs).is_err());
  }

  // ── Security hardening (#192) regression tests ───────────────────

  #[test]
  fn restore_rejects_tampered_backup_blob_via_sha256_pin() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().display().to_string();
    let file_path = format!("{root}/options.txt");
    std::fs::write(&file_path, b"original-good").unwrap();

    let mut backup = FileBackup::new(&root, &fs).unwrap();
    let backup_blob = backup.backup_file(&file_path, &fs).unwrap();
    assert!(backup.backed_up_files()[0].sha256.is_some());

    // Tamper with the backup blob on disk
    std::fs::write(&backup_blob, b"attacker-payload").unwrap();
    std::fs::write(&file_path, b"modified-by-fix").unwrap();

    let err = backup.restore_all(&fs).unwrap_err();
    assert!(
      err.contains("SHA-256"),
      "tampered blob must fail SHA-256 verification: {err}"
    );
    // Original file was NOT overwritten with attacker payload
    assert_eq!(std::fs::read(&file_path).unwrap(), b"modified-by-fix");
  }

  #[cfg(unix)]
  #[test]
  fn backup_and_restore_refuse_symlinks_and_symlinked_parents() {
    use std::os::unix::fs::symlink;
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    let secret = outside.path().join("secret.txt");
    std::fs::write(&secret, b"top-secret").unwrap();

    let root = tmp.path().display().to_string();
    let mods = tmp.path().join("mods");
    std::fs::create_dir_all(&mods).unwrap();
    std::fs::write(mods.join("good.jar"), b"good").unwrap();
    // Symlink pointing outside the instance
    symlink(&secret, mods.join("evil-link.jar")).unwrap();

    let mut backup = FileBackup::new(&root, &fs).unwrap();
    // Direct symlink backup refused
    assert!(
      backup
        .backup_file(&mods.join("evil-link.jar").display().to_string(), &fs)
        .is_err()
    );
    // backup_tree skips symlinks without copying external secrets
    let count = backup.backup_tree(&root, &fs, u64::MAX).unwrap();
    assert_eq!(count, 1);
    assert!(
      backup
        .backed_up_files()
        .iter()
        .all(|f| !f.original.contains("evil-link"))
    );

    // Replace parent dir `mods` with a symlink to `outside` before restore
    std::fs::remove_dir_all(&mods).unwrap();
    symlink(outside.path(), &mods).unwrap();
    let err = backup.restore_all(&fs).unwrap_err();
    assert!(
      err.contains("symlink"),
      "restore through symlinked parent must fail: {err}"
    );
    assert!(!outside.path().join("good.jar").exists());
  }

  #[cfg(unix)]
  #[test]
  fn bug037_new_rejects_symlinked_backup_root_and_bounded_backup_enforces_cap() {
    use std::os::unix::fs::symlink;
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    let root = tmp.path().display().to_string();

    // Plant `<root>/.justfixit-backups` as a symlink pointing outside.
    symlink(outside.path(), tmp.path().join(FileBackup::BACKUP_DIR_NAME)).unwrap();
    let err = FileBackup::new(&root, &fs).unwrap_err();
    assert!(
      err.contains("symlinked backup root"),
      "expected symlinked backup root rejection, got: {err}"
    );
    assert!(
      std::fs::read_dir(outside.path()).unwrap().next().is_none(),
      "nothing must be created in symlink target"
    );

    // Clean symlink and verify backup_file_bounded enforces byte cap.
    std::fs::remove_file(tmp.path().join(FileBackup::BACKUP_DIR_NAME)).unwrap();
    let mut backup = FileBackup::new(&root, &fs).unwrap();
    let big = tmp.path().join("big.dat");
    std::fs::write(&big, vec![b'x'; 256]).unwrap();
    let err = backup
      .backup_file_bounded(&big.display().to_string(), &fs, Some(100))
      .unwrap_err();
    assert!(err.contains("exceeds"), "got: {err}");
    let (_, copied) = backup
      .backup_file_bounded(&big.display().to_string(), &fs, Some(256))
      .unwrap();
    assert_eq!(copied, 256);
  }

  #[test]
  fn load_session_from_bytes_accepts_windows_backslash_enumeration_paths() {
    let session = FileBackupSession {
      version: 1,
      backup_dir: "C:\\Users\\Player\\.minecraft/.justfixit-backups/20261214-120000".to_string(),
      instance_root: "C:\\Users\\Player\\.minecraft".to_string(),
      backed_up: Vec::new(),
      tree_root: None,
      known_dirs: Vec::new(),
      extra_tree_roots: Vec::new(),
      absent: Vec::new(),
    };
    let bytes = serde_json::to_vec(&session).unwrap();
    let loaded = FileBackup::load_session_from_bytes(
      "C:\\Users\\Player\\.minecraft\\.justfixit-backups\\20261214-120000.session.json",
      &bytes,
    )
    .expect("Windows backslash session path must match its instance backup_dir");
    assert_eq!(loaded.instance_root(), "C:\\Users\\Player\\.minecraft");
  }
}
