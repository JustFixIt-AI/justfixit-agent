//! Fail-closed filesystem containment and symlink guards (`BUG-030`).
//!
//! Enforces canonical root containment, symlink/reparse-point rejection,
//! Unix `O_DIRECTORY | O_NOFOLLOW` + `unlinkat` deletion, and owner/permission
//! checks for `justfixit-privacy-cleaner`.
//!
//! Security invariants enforced here:
//! - Every directory walk, file read, SQLite open, quarantine move, restore,
//!   and deletion verifies that neither `root` nor ANY ancestor or leaf
//!   component between `root` and `target` is a symbolic link or Windows
//!   reparse point, and that canonical containment within `root` holds.
//! - On Unix, file deletion walks from `root` to the immediate parent using
//!   `openat(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` and
//!   removes the target via `unlinkat(parent_fd, name, 0)` after verifying
//!   `fstatat(..., AT_SYMLINK_NOFOLLOW)` reports a regular file, eliminating
//!   directory-swap and leaf-swap TOCTOU races.
//! - Private storage directories (`0o700`) and files (`0o600`) reject symlinks,
//!   enforce effective-UID ownership on Unix, and propagate permission errors.

use std::fs::{self, Metadata, OpenOptions};
use std::io::{self, ErrorKind, Read};
use std::path::{Component, Path, PathBuf};

/// Typed failure reasons for fail-closed filesystem guard checks.
#[derive(Debug, thiserror::Error)]
pub enum PathGuardError {
  #[error("root directory must be an existing non-symlink directory")]
  InvalidRoot,
  #[error("refusing to traverse or operate on a symbolic link or reparse point")]
  SymlinkRejected,
  #[error("path escapes the authorized root directory")]
  OutsideRoot,
  #[error("refusing to access path owned by another user")]
  OwnershipMismatch,
  #[error("target is not a regular file")]
  NotRegularFile,
  #[error("file exceeds maximum allowed size of {limit_bytes} bytes")]
  FileTooLarge { limit_bytes: u64 },
  #[error("io error: {0}")]
  Io(#[from] io::Error),
}

/// Return `true` when `meta` represents a symbolic link (or a Windows reparse
/// point such as a directory junction).
pub fn is_symlink_or_reparse(meta: &Metadata) -> bool {
  if meta.file_type().is_symlink() {
    return true;
  }
  #[cfg(windows)]
  {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
      return true;
    }
  }
  false
}

/// Return `true` iff `path` exists as a real, non-symlink directory.
pub fn is_real_dir(path: &Path) -> bool {
  fs::symlink_metadata(path).is_ok_and(|meta| !is_symlink_or_reparse(&meta) && meta.is_dir())
}

/// Return `true` iff `path` exists as a real, non-symlink regular file.
pub fn is_real_file(path: &Path) -> bool {
  fs::symlink_metadata(path).is_ok_and(|meta| !is_symlink_or_reparse(&meta) && meta.is_file())
}

/// Return the current effective UID on Unix.
#[cfg(unix)]
#[allow(unsafe_code)]
pub fn current_euid() -> u32 {
  // SAFETY: `libc::geteuid` is an async-signal-safe, thread-safe POSIX syscall
  // with no pointer arguments or preconditions.
  unsafe { libc::geteuid() }
}

/// Verify that:
/// 1. `root` exists, is NOT a symlink/reparse point, and is a directory.
/// 2. `target` is lexically contained under `root` (with zero `..` traversal
///    components).
/// 3. EVERY existing ancestor component from `root` down to `target` (inclusive)
///    is verified via `symlink_metadata` to NOT be a symlink/reparse point.
/// 4. The deepest existing directory (and existing leaf, if present) has a
///    canonical path starting with `canonicalize(root)`.
///
/// Non-existent tail components are permitted (for example before `restore_file`
/// creates missing subdirectories), provided no existing ancestor is a symlink
/// and no remaining component attempts `..` traversal.
pub fn verify_contained_no_symlinks(root: &Path, target: &Path) -> Result<(), PathGuardError> {
  let root_meta = fs::symlink_metadata(root).map_err(|_| PathGuardError::InvalidRoot)?;
  if is_symlink_or_reparse(&root_meta) || !root_meta.is_dir() {
    return Err(PathGuardError::InvalidRoot);
  }
  let canonical_root = fs::canonicalize(root)?;

  let (base, rel) = if let Ok(r) = target.strip_prefix(root) {
    (root.to_path_buf(), r)
  } else if let Ok(r) = target.strip_prefix(&canonical_root) {
    (canonical_root.clone(), r)
  } else {
    return Err(PathGuardError::OutsideRoot);
  };

  let mut cursor = base.clone();
  let mut deepest_existing_dir = base;
  let mut last_existing: Option<PathBuf> = None;
  let mut missing_seen = false;

  for comp in rel.components() {
    match comp {
      Component::Normal(seg) => {
        cursor.push(seg);
        if missing_seen {
          continue;
        }
        match fs::symlink_metadata(&cursor) {
          Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
              return Err(PathGuardError::SymlinkRejected);
            }
            if meta.is_dir() {
              deepest_existing_dir.clone_from(&cursor);
            }
            last_existing = Some(cursor.clone());
          }
          Err(e) if e.kind() == ErrorKind::NotFound => {
            missing_seen = true;
          }
          Err(e) => return Err(PathGuardError::Io(e)),
        }
      }
      Component::CurDir => {}
      Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
        return Err(PathGuardError::OutsideRoot);
      }
    }
  }

  let canonical_dir = fs::canonicalize(&deepest_existing_dir)?;
  if !canonical_dir.starts_with(&canonical_root) {
    return Err(PathGuardError::OutsideRoot);
  }
  if let Some(existing_leaf) = last_existing {
    let canonical_leaf = fs::canonicalize(&existing_leaf)?;
    if !canonical_leaf.starts_with(&canonical_root) {
      return Err(PathGuardError::OutsideRoot);
    }
  }

  Ok(())
}

/// Walk every existing ancestor component of `target` from its root downward,
/// rejecting any symlink/reparse point or `..` traversal component.
///
/// On macOS, the three OS-owned top-level compatibility symlinks (`/var`,
/// `/tmp`, `/etc` pointing to `/private/*`) are permitted so standard temp and
/// system paths resolve cleanly while any user-writable or nested symlink
/// (grandparent, parent, or leaf) is strictly rejected.
pub fn verify_no_symlinks_on_existing_ancestors(target: &Path) -> Result<(), PathGuardError> {
  let mut cursor = PathBuf::new();
  let mut missing_seen = false;

  for comp in target.components() {
    match comp {
      Component::Prefix(prefix) => cursor.push(prefix.as_os_str()),
      Component::RootDir => cursor.push(comp.as_os_str()),
      Component::CurDir => {}
      Component::ParentDir => return Err(PathGuardError::OutsideRoot),
      Component::Normal(seg) => {
        cursor.push(seg);
        if missing_seen {
          continue;
        }
        match fs::symlink_metadata(&cursor) {
          Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
              if is_macos_os_root_symlink(&cursor) {
                continue;
              }
              return Err(PathGuardError::SymlinkRejected);
            }
          }
          Err(e) if e.kind() == ErrorKind::NotFound => {
            missing_seen = true;
          }
          Err(e) => return Err(PathGuardError::Io(e)),
        }
      }
    }
  }

  Ok(())
}

#[cfg(target_os = "macos")]
fn is_macos_os_root_symlink(path: &Path) -> bool {
  path == Path::new("/var") || path == Path::new("/tmp") || path == Path::new("/etc")
}

#[cfg(not(target_os = "macos"))]
const fn is_macos_os_root_symlink(_path: &Path) -> bool {
  false
}

/// Create `dir` (if absent) as a private `0o700` directory, rejecting symlinks
/// anywhere on its ancestor chain and verifying effective-UID ownership on Unix.
///
/// All permission errors are propagated fail-closed (never ignored).
pub fn ensure_private_dir(dir: &Path) -> Result<(), PathGuardError> {
  verify_no_symlinks_on_existing_ancestors(dir)?;

  #[cfg(unix)]
  {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    if fs::symlink_metadata(dir).is_err() {
      fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    }
    let meta = fs::symlink_metadata(dir)?;
    if is_symlink_or_reparse(&meta) {
      return Err(PathGuardError::SymlinkRejected);
    }
    if !meta.is_dir() {
      return Err(PathGuardError::InvalidRoot);
    }
    if meta.uid() != current_euid() {
      return Err(PathGuardError::OwnershipMismatch);
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
  }

  #[cfg(not(unix))]
  {
    if fs::symlink_metadata(dir).is_err() {
      fs::create_dir_all(dir)?;
    }
    let meta = fs::symlink_metadata(dir)?;
    if is_symlink_or_reparse(&meta) {
      return Err(PathGuardError::SymlinkRejected);
    }
    if !meta.is_dir() {
      return Err(PathGuardError::InvalidRoot);
    }
    Ok(())
  }
}

/// Read a regular, non-symlink file with a hard upper byte bound (`max_bytes`).
///
/// On Unix, opens with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` and verifies the
/// opened file descriptor metadata is a regular file before reading, closing
/// symlink-swap and FIFO-blocking vectors.
pub fn read_regular_file_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, PathGuardError> {
  let meta = fs::symlink_metadata(path)?;
  if is_symlink_or_reparse(&meta) {
    return Err(PathGuardError::SymlinkRejected);
  }
  if !meta.is_file() {
    return Err(PathGuardError::NotRegularFile);
  }
  if meta.len() > max_bytes {
    return Err(PathGuardError::FileTooLarge {
      limit_bytes: max_bytes,
    });
  }

  let mut opts = OpenOptions::new();
  opts.read(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
  }

  let file = opts.open(path).map_err(|e| {
    #[cfg(unix)]
    if e.raw_os_error() == Some(libc::ELOOP) {
      return PathGuardError::SymlinkRejected;
    }
    PathGuardError::Io(e)
  })?;

  let fd_meta = file.metadata()?;
  if !fd_meta.is_file() {
    return Err(PathGuardError::NotRegularFile);
  }
  if fd_meta.len() > max_bytes {
    return Err(PathGuardError::FileTooLarge {
      limit_bytes: max_bytes,
    });
  }

  let mut buf = Vec::new();
  file
    .take(max_bytes.saturating_add(1))
    .read_to_end(&mut buf)?;
  if (buf.len() as u64) > max_bytes {
    return Err(PathGuardError::FileTooLarge {
      limit_bytes: max_bytes,
    });
  }
  Ok(buf)
}

/// Remove a regular file contained under `root` without following any symlink
/// along the directory chain or on the target leaf.
///
/// On Unix, pins each directory descriptor from `root` to `target.parent()`
/// using `openat(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`,
/// verifies via `fstatat(..., AT_SYMLINK_NOFOLLOW)` that the target entry is a
/// regular file, and removes it with `unlinkat(parent_fd, name, 0)`.
pub fn unlink_file_no_follow(root: &Path, target: &Path) -> Result<(), PathGuardError> {
  verify_contained_no_symlinks(root, target)?;

  #[cfg(unix)]
  {
    unlink_file_no_follow_unix(root, target)
  }

  #[cfg(not(unix))]
  {
    let meta = fs::symlink_metadata(target)?;
    if is_symlink_or_reparse(&meta) {
      return Err(PathGuardError::SymlinkRejected);
    }
    if !meta.is_file() {
      return Err(PathGuardError::NotRegularFile);
    }
    fs::remove_file(target)?;
    Ok(())
  }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn unlink_file_no_follow_unix(root: &Path, target: &Path) -> Result<(), PathGuardError> {
  use std::ffi::CString;
  use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
  use std::os::unix::ffi::OsStrExt;

  let canonical_root = fs::canonicalize(root)?;
  let (open_root, rel) = if let Ok(r) = target.strip_prefix(root) {
    (root, r)
  } else if let Ok(r) = target.strip_prefix(&canonical_root) {
    (canonical_root.as_path(), r)
  } else {
    return Err(PathGuardError::OutsideRoot);
  };

  let mut parts: Vec<CString> = Vec::new();
  for comp in rel.components() {
    match comp {
      Component::Normal(seg) => {
        let cstr = CString::new(seg.as_bytes()).map_err(|_| PathGuardError::OutsideRoot)?;
        parts.push(cstr);
      }
      Component::CurDir => {}
      Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
        return Err(PathGuardError::OutsideRoot);
      }
    }
  }
  let Some(file_name) = parts.pop() else {
    return Err(PathGuardError::NotRegularFile);
  };

  let root_cstr =
    CString::new(open_root.as_os_str().as_bytes()).map_err(|_| PathGuardError::InvalidRoot)?;
  let dir_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

  // SAFETY: `root_cstr` is a valid NUL-terminated C string; `open` returns -1
  // on failure and a valid owned file descriptor on success.
  let raw_root_fd = unsafe { libc::open(root_cstr.as_ptr(), dir_flags) };
  if raw_root_fd < 0 {
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ELOOP) {
      return Err(PathGuardError::SymlinkRejected);
    }
    return Err(PathGuardError::Io(err));
  }
  // SAFETY: `raw_root_fd >= 0` is a freshly opened owned descriptor.
  let mut cur_dir = unsafe { OwnedFd::from_raw_fd(raw_root_fd) };

  for dir_part in &parts {
    // SAFETY: `cur_dir` is an open directory fd and `dir_part` is NUL-terminated.
    let next_fd = unsafe { libc::openat(cur_dir.as_raw_fd(), dir_part.as_ptr(), dir_flags) };
    if next_fd < 0 {
      let err = io::Error::last_os_error();
      if err.raw_os_error() == Some(libc::ELOOP) {
        return Err(PathGuardError::SymlinkRejected);
      }
      return Err(PathGuardError::Io(err));
    }
    // SAFETY: `next_fd >= 0` is a freshly opened owned descriptor; replacing
    // `cur_dir` drops and closes the previous descriptor automatically.
    cur_dir = unsafe { OwnedFd::from_raw_fd(next_fd) };
  }

  let mut stat_buf: libc::stat = {
    // SAFETY: `libc::stat` is a plain-old-data C struct valid when zero-initialized.
    unsafe { std::mem::zeroed() }
  };
  // SAFETY: `cur_dir` is an open directory fd, `file_name` is NUL-terminated,
  // and `stat_buf` is a valid writable `libc::stat`.
  let stat_rc = unsafe {
    libc::fstatat(
      cur_dir.as_raw_fd(),
      file_name.as_ptr(),
      &raw mut stat_buf,
      libc::AT_SYMLINK_NOFOLLOW,
    )
  };
  if stat_rc != 0 {
    return Err(PathGuardError::Io(io::Error::last_os_error()));
  }

  let file_type = stat_buf.st_mode & libc::S_IFMT;
  if file_type == libc::S_IFLNK {
    return Err(PathGuardError::SymlinkRejected);
  }
  if file_type != libc::S_IFREG {
    return Err(PathGuardError::NotRegularFile);
  }

  // SAFETY: `cur_dir` is the pinned parent directory fd and `file_name` is a
  // single NUL-terminated path segment verified not to be a directory/symlink.
  let unlink_rc = unsafe { libc::unlinkat(cur_dir.as_raw_fd(), file_name.as_ptr(), 0) };
  if unlink_rc != 0 {
    return Err(PathGuardError::Io(io::Error::last_os_error()));
  }

  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn verify_contained_accepts_real_paths_and_rejects_traversal_and_outside_root() {
    let root = tempfile::tempdir().unwrap();
    let nested = root.path().join("a/b");
    fs::create_dir_all(&nested).unwrap();
    let file = nested.join("ok.txt");
    fs::write(&file, b"hello").unwrap();

    assert!(verify_contained_no_symlinks(root.path(), &file).is_ok());
    assert!(verify_contained_no_symlinks(root.path(), &nested.join("future/sub/file.txt")).is_ok());

    // ParentDir traversal must fail closed even on non-existent tails
    let traversal = root.path().join("a/../../escape.txt");
    assert!(matches!(
      verify_contained_no_symlinks(root.path(), &traversal),
      Err(PathGuardError::OutsideRoot)
    ));

    let other = tempfile::tempdir().unwrap();
    assert!(matches!(
      verify_contained_no_symlinks(root.path(), &other.path().join("file.txt")),
      Err(PathGuardError::OutsideRoot)
    ));
  }

  #[cfg(unix)]
  #[test]
  fn verify_contained_and_unlink_reject_ancestor_and_leaf_symlinks() {
    use std::os::unix::fs::symlink;

    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("secret.txt");
    fs::write(&secret, b"do-not-delete").unwrap();

    // Symlinked directory ancestor
    let link_dir = root.path().join("Downloads");
    symlink(outside.path(), &link_dir).unwrap();
    assert!(matches!(
      verify_contained_no_symlinks(root.path(), &link_dir.join("secret.txt")),
      Err(PathGuardError::SymlinkRejected)
    ));
    assert!(matches!(
      unlink_file_no_follow(root.path(), &link_dir.join("secret.txt")),
      Err(PathGuardError::SymlinkRejected)
    ));
    assert!(secret.exists(), "external target must never be unlinked");

    // Symlinked root itself
    let root_link = outside.path().join("root-link");
    symlink(root.path(), &root_link).unwrap();
    assert!(matches!(
      verify_contained_no_symlinks(&root_link, &root_link.join("a")),
      Err(PathGuardError::InvalidRoot)
    ));

    // Symlinked leaf file inside real directory
    let real_dir = root.path().join("real");
    fs::create_dir_all(&real_dir).unwrap();
    let leaf_link = real_dir.join("leaf-link.txt");
    symlink(&secret, &leaf_link).unwrap();
    assert!(matches!(
      unlink_file_no_follow(root.path(), &leaf_link),
      Err(PathGuardError::SymlinkRejected)
    ));
    assert!(secret.exists());

    // Real file inside real directory succeeds via openat+unlinkat
    let real_file = real_dir.join("legit.txt");
    fs::write(&real_file, b"ok").unwrap();
    unlink_file_no_follow(root.path(), &real_file).unwrap();
    assert!(!real_file.exists());
  }

  #[test]
  fn read_regular_file_bounded_enforces_size_limit() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("sized.bin");
    fs::write(&file, vec![0xABu8; 64]).unwrap();

    assert_eq!(read_regular_file_bounded(&file, 64).unwrap().len(), 64);
    assert!(matches!(
      read_regular_file_bounded(&file, 63),
      Err(PathGuardError::FileTooLarge { limit_bytes: 63 })
    ));
  }
}
