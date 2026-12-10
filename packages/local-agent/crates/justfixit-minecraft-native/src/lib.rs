#![cfg_attr(not(test), deny(clippy::unwrap_used))]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::panic))]
#![cfg_attr(
  test,
  allow(clippy::needless_raw_string_hashes, clippy::items_after_test_module)
)]
#![cfg_attr(not(test), deny(clippy::panic))]
#![allow(clippy::collapsible_if)]
// Minecraft native crate is experimental — suppress pedantic lints until feature stabilizes
#![allow(clippy::uninlined_format_args)]
#![allow(clippy::missing_const_for_fn)]
#![allow(clippy::manual_let_else)]
#![allow(clippy::single_match_else)]
#![allow(clippy::redundant_closure_for_method_calls)]
#![allow(clippy::redundant_closure)]
#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::unused_self)]
#![allow(clippy::needless_pass_by_value)]
#![allow(clippy::if_not_else)]
#![allow(clippy::too_many_lines)]
#![allow(clippy::implicit_clone)]
#![allow(clippy::disallowed_types)]
#![allow(clippy::filter_map_next)]
#![allow(clippy::redundant_clone)]
// repair.rs moved verbatim from justfixit-minecraft binary (RC audit P0-1);
// the binary already allows these crate-wide. Mirroring here.
#![allow(clippy::case_sensitive_file_extension_comparisons)]
#![allow(clippy::or_fun_call)]
#![allow(clippy::match_same_arms)]
#![allow(clippy::unused_async)]
#![allow(clippy::format_collect)]
#![allow(missing_debug_implementations)]
//! Native I/O implementations for justfixit Minecraft diagnostics.
//!
//! Provides real filesystem and archive access backed by `std::fs` and `zip`,
//! plus platform-specific modules (instance detection, Java detection,
//! dependency resolution, Modrinth API client).

pub mod dep_resolver;
pub mod instance_detector;
pub mod java_detector;
pub mod modrinth_api;
pub mod repair;

use justfixit_minecraft_core::{ArchiveHandle, ArchiveReader, DirEntry, FileSystem};
#[cfg(not(unix))]
use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};

static HANDLE_COUNTER: AtomicU64 = AtomicU64::new(0);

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

pub struct NativeFileSystem;

#[cfg(unix)]
mod unix_pinned {
  use super::AtomicU64;
  use super::Ordering;
  use sha2::{Digest, Sha256};
  use std::ffi::CString;
  use std::fs::File;
  use std::io::{Read, Write};
  use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
  use std::os::unix::ffi::OsStrExt;
  use std::path::{Component, Path, PathBuf};

  /// On macOS, rewrite the standard firmlinked root aliases (`/var`, `/tmp`,
  /// `/etc`) to their real `/private/...` directories before performing strict
  /// `O_DIRECTORY | O_NOFOLLOW` component-by-component walking.
  #[cfg(target_os = "macos")]
  fn normalize_macos_firmlinks(dir: &Path) -> PathBuf {
    for (alias, real) in [
      ("/var", "/private/var"),
      ("/tmp", "/private/tmp"),
      ("/etc", "/private/etc"),
    ] {
      if dir == Path::new(alias) {
        return PathBuf::from(real);
      }
      if let Ok(rest) = dir.strip_prefix(alias) {
        return Path::new(real).join(rest);
      }
    }
    dir.to_path_buf()
  }

  #[cfg(not(target_os = "macos"))]
  fn normalize_macos_firmlinks(dir: &Path) -> PathBuf {
    dir.to_path_buf()
  }

  fn resolve_abs_clean(path: &Path, label: &str) -> Result<PathBuf, String> {
    if path.as_os_str().is_empty() {
      return Err(format!("{label} path must not be empty"));
    }
    if path.as_os_str().as_bytes().contains(&0) {
      return Err(format!("{label} path contains interior NUL"));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
      return Err(format!(
        "{label} refuses '..' path traversal component: {}",
        path.display()
      ));
    }
    let abs = if path.is_absolute() {
      path.to_path_buf()
    } else {
      std::env::current_dir()
        .map_err(|e| format!("cannot resolve current directory for {label}: {e}"))?
        .join(path)
    };
    Ok(normalize_macos_firmlinks(&abs))
  }

  /// Walk `dir` component-by-component from `/` using
  /// `openat(dirfd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` so
  /// NO intermediate symlink can redirect reads, writes, or renames (`BUG-037`).
  #[allow(unsafe_code)]
  pub(super) fn open_pinned_dir_no_symlink(
    dir: &Path,
    label: &str,
  ) -> Result<(OwnedFd, libc::stat), String> {
    let walk_path = resolve_abs_clean(dir, label)?;
    let root_c = CString::new("/").map_err(|e| format!("invalid root path: {e}"))?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

    // SAFETY: `root_c` is a valid NUL-terminated C string.
    let root_fd = unsafe { libc::open(root_c.as_ptr(), flags) };
    if root_fd < 0 {
      return Err(format!(
        "cannot open root directory for {label}: {}",
        std::io::Error::last_os_error()
      ));
    }
    // SAFETY: `root_fd` is a freshly opened valid file descriptor.
    let mut cur_fd = unsafe { OwnedFd::from_raw_fd(root_fd) };

    for comp in walk_path.components() {
      match comp {
        Component::RootDir | Component::CurDir => {}
        Component::Normal(seg) => {
          let seg_c = CString::new(seg.as_bytes())
            .map_err(|_| format!("{label} ancestor component contains interior NUL"))?;
          // SAFETY: `cur_fd` is a valid open directory fd and `seg_c` is NUL-terminated.
          let next_fd = unsafe { libc::openat(cur_fd.as_raw_fd(), seg_c.as_ptr(), flags) };
          if next_fd < 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!(
              "{label} refuses symlink or inaccessible ancestor '{}' ({err})",
              seg.to_string_lossy()
            ));
          }
          // SAFETY: `next_fd` is a freshly opened valid file descriptor.
          cur_fd = unsafe { OwnedFd::from_raw_fd(next_fd) };
        }
        _ => {
          return Err(format!(
            "{label} contains unsupported path component in '{}'",
            dir.display()
          ));
        }
      }
    }

    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `cur_fd` is open and `st` is valid writable memory for `libc::stat`.
    if unsafe { libc::fstat(cur_fd.as_raw_fd(), &raw mut st) } != 0 {
      return Err(format!(
        "fstat failed on pinned {label} dir: {}",
        std::io::Error::last_os_error()
      ));
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
      return Err(format!("{label} parent is not a directory"));
    }

    Ok((cur_fd, st))
  }

  /// Split `path` into `(pinned_parent_fd, parent_stat, leaf_cstring)`.
  pub(super) fn pin_parent_and_leaf(
    path: &Path,
    label: &str,
  ) -> Result<(OwnedFd, libc::stat, CString), String> {
    let abs = resolve_abs_clean(path, label)?;
    let parent = abs
      .parent()
      .ok_or_else(|| format!("{label} has no parent directory: {}", path.display()))?;
    let leaf = abs
      .file_name()
      .ok_or_else(|| format!("{label} has no file name: {}", path.display()))?;
    let leaf_c = CString::new(leaf.as_bytes())
      .map_err(|_| format!("{label} file name contains interior NUL"))?;
    let (dir_fd, dir_stat) = open_pinned_dir_no_symlink(parent, label)?;
    Ok((dir_fd, dir_stat, leaf_c))
  }

  /// Ensure `dir` exists without traversing any symlink ancestor or leaf,
  /// creating missing directories with `0o700` and enforcing `0o700` on every
  /// newly created directory plus the final leaf directory (`BUG-037`).
  #[allow(unsafe_code)]
  pub(super) fn ensure_private_dir_no_symlink(dir: &Path) -> Result<(), String> {
    let walk_path = resolve_abs_clean(dir, "private backup dir")?;
    let root_c = CString::new("/").map_err(|e| format!("invalid root path: {e}"))?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

    // SAFETY: `root_c` is a valid NUL-terminated C string.
    let root_fd = unsafe { libc::open(root_c.as_ptr(), flags) };
    if root_fd < 0 {
      return Err(format!(
        "cannot open root directory: {}",
        std::io::Error::last_os_error()
      ));
    }
    // SAFETY: `root_fd` is a freshly opened valid file descriptor.
    let mut cur_fd = unsafe { OwnedFd::from_raw_fd(root_fd) };
    let mut any_component = false;

    for comp in walk_path.components() {
      match comp {
        Component::RootDir | Component::CurDir => {}
        Component::Normal(seg) => {
          any_component = true;
          let seg_c = CString::new(seg.as_bytes())
            .map_err(|_| "directory component contains interior NUL".to_string())?;
          // SAFETY: `cur_fd` is a valid directory fd and `seg_c` is NUL-terminated.
          let mut next_fd = unsafe { libc::openat(cur_fd.as_raw_fd(), seg_c.as_ptr(), flags) };
          let mut created = false;
          if next_fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::NotFound {
              return Err(format!(
                "refusing symlink or inaccessible directory component '{}': {err}",
                seg.to_string_lossy()
              ));
            }
            // SAFETY: `cur_fd` is a valid directory fd and `seg_c` is NUL-terminated.
            let mk_rc = unsafe { libc::mkdirat(cur_fd.as_raw_fd(), seg_c.as_ptr(), 0o700) };
            if mk_rc != 0 {
              let mk_err = std::io::Error::last_os_error();
              if mk_err.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(format!(
                  "create private dir component '{}': {mk_err}",
                  seg.to_string_lossy()
                ));
              }
            } else {
              created = true;
            }
            // SAFETY: `cur_fd` is a valid directory fd and `seg_c` is NUL-terminated.
            next_fd = unsafe { libc::openat(cur_fd.as_raw_fd(), seg_c.as_ptr(), flags) };
            if next_fd < 0 {
              let open_err = std::io::Error::last_os_error();
              return Err(format!(
                "refusing symlink or inaccessible created dir '{}': {open_err}",
                seg.to_string_lossy()
              ));
            }
          }
          // SAFETY: `next_fd` is a freshly opened valid file descriptor.
          cur_fd = unsafe { OwnedFd::from_raw_fd(next_fd) };
          if created {
            // SAFETY: `cur_fd` is a valid open directory fd.
            if unsafe { libc::fchmod(cur_fd.as_raw_fd(), 0o700 as libc::mode_t) } != 0 {
              return Err(format!(
                "fchmod 0700 on created dir '{}': {}",
                seg.to_string_lossy(),
                std::io::Error::last_os_error()
              ));
            }
          }
        }
        _ => {
          return Err(format!("unsupported path component in '{}'", dir.display()));
        }
      }
    }

    if any_component {
      // Enforce 0o700 on the final pinned leaf directory even if it pre-existed
      // with looser permissions (never modifying pre-existing parent dirs like `$HOME`).
      // SAFETY: `cur_fd` is a valid open directory fd.
      if unsafe { libc::fchmod(cur_fd.as_raw_fd(), 0o700 as libc::mode_t) } != 0 {
        return Err(format!(
          "fchmod 0700 on '{}': {}",
          dir.display(),
          std::io::Error::last_os_error()
        ));
      }
    }
    Ok(())
  }

  /// Atomically create a brand-new `0o700` directory inside a pinned non-symlink
  /// parent directory (`Ok(true)` if created, `Ok(false)` if already exists).
  #[allow(unsafe_code)]
  pub(super) fn create_dir_new_private(path: &Path) -> Result<bool, String> {
    let (dir_fd, _dir_stat, leaf_c) = pin_parent_and_leaf(path, "backup session dir")?;
    // SAFETY: `dir_fd` is a valid open directory fd and `leaf_c` is NUL-terminated.
    let rc = unsafe { libc::mkdirat(dir_fd.as_raw_fd(), leaf_c.as_ptr(), 0o700) };
    if rc != 0 {
      let err = std::io::Error::last_os_error();
      if err.kind() == std::io::ErrorKind::AlreadyExists {
        return Ok(false);
      }
      return Err(format!("create {}: {err}", path.display()));
    }
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `dir_fd` is open and `leaf_c` is NUL-terminated.
    let created_fd = unsafe { libc::openat(dir_fd.as_raw_fd(), leaf_c.as_ptr(), flags) };
    if created_fd < 0 {
      return Err(format!(
        "refusing symlinked backup session dir {}: {}",
        path.display(),
        std::io::Error::last_os_error()
      ));
    }
    // SAFETY: `created_fd` is a freshly opened valid file descriptor.
    let created_owned = unsafe { OwnedFd::from_raw_fd(created_fd) };
    // SAFETY: `created_owned` is a valid open directory fd.
    if unsafe { libc::fchmod(created_owned.as_raw_fd(), 0o700 as libc::mode_t) } != 0 {
      return Err(format!(
        "fchmod 0700 on {}: {}",
        path.display(),
        std::io::Error::last_os_error()
      ));
    }
    Ok(true)
  }

  /// Return `Some(mode & 0o777)` for a regular non-symlink file via pinned
  /// `openat` + `fstatat(AT_SYMLINK_NOFOLLOW)`.
  #[allow(unsafe_code)]
  pub(super) fn file_mode_no_symlink(path: &Path) -> Option<u32> {
    let (dir_fd, _dir_stat, leaf_c) = pin_parent_and_leaf(path, "file mode").ok()?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `dir_fd` is open, `leaf_c` is NUL-terminated, `st` is valid writable stat.
    if unsafe {
      libc::fstatat(
        dir_fd.as_raw_fd(),
        leaf_c.as_ptr(),
        &raw mut st,
        libc::AT_SYMLINK_NOFOLLOW,
      )
    } != 0
    {
      return None;
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
      return None;
    }
    // `libc::mode_t` is `u16` on macOS and `u32` on Linux.
    #[allow(clippy::useless_conversion)]
    let mode = u32::from(st.st_mode) & 0o777;
    Some(mode)
  }

  #[allow(unsafe_code)]
  fn reject_symlink_leaf(dir_fd: &OwnedFd, leaf_c: &CString, display: &str) -> Result<(), String> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `dir_fd` is open, `leaf_c` is NUL-terminated, `st` is valid writable stat.
    let rc = unsafe {
      libc::fstatat(
        dir_fd.as_raw_fd(),
        leaf_c.as_ptr(),
        &raw mut st,
        libc::AT_SYMLINK_NOFOLLOW,
      )
    };
    if rc == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
      return Err(format!(
        "refusing to overwrite symlink destination: {display}"
      ));
    }
    Ok(())
  }

  /// Atomically write `content` to `path` with `0o600` permissions inside a
  /// pinned non-symlink parent directory using `openat` + `fchmod` + `renameat`.
  #[allow(unsafe_code)]
  pub(super) fn write_file_pinned(path: &Path, content: &[u8]) -> Result<(), String> {
    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
    let display = path.display().to_string();
    let (dir_fd, _dir_stat, leaf_c) = pin_parent_and_leaf(path, "write destination")?;
    reject_symlink_leaf(&dir_fd, &leaf_c, &display)?;

    let open_flags =
      libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    for _ in 0..16 {
      let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
      let tmp_name = format!(".jfx-write-{}-{seq}.tmp", std::process::id());
      let tmp_c =
        CString::new(tmp_name.as_bytes()).map_err(|_| "temp filename contains NUL".to_string())?;
      // SAFETY: `dir_fd` is open, `tmp_c` is NUL-terminated, mode passed as `c_uint`.
      let raw_fd = unsafe {
        libc::openat(
          dir_fd.as_raw_fd(),
          tmp_c.as_ptr(),
          open_flags,
          0o600 as libc::c_uint,
        )
      };
      if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::AlreadyExists {
          continue;
        }
        return Err(err.to_string());
      }
      // SAFETY: `raw_fd` is a freshly created valid file descriptor.
      let mut tmp_file = unsafe { File::from_raw_fd(raw_fd) };
      let write_res: Result<(), String> = (|| {
        // SAFETY: `tmp_file` is an open file descriptor.
        if unsafe { libc::fchmod(tmp_file.as_raw_fd(), 0o600 as libc::mode_t) } != 0 {
          return Err(format!(
            "fchmod 0600 on staging file for {display}: {}",
            std::io::Error::last_os_error()
          ));
        }
        tmp_file
          .write_all(content)
          .and_then(|()| tmp_file.sync_all())
          .map_err(|e| e.to_string())
      })();
      drop(tmp_file);
      if let Err(e) = write_res {
        // SAFETY: `dir_fd` is open and `tmp_c` is NUL-terminated.
        let _ = unsafe { libc::unlinkat(dir_fd.as_raw_fd(), tmp_c.as_ptr(), 0) };
        return Err(e);
      }
      if let Err(e) = reject_symlink_leaf(&dir_fd, &leaf_c, &display) {
        // SAFETY: `dir_fd` is open and `tmp_c` is NUL-terminated.
        let _ = unsafe { libc::unlinkat(dir_fd.as_raw_fd(), tmp_c.as_ptr(), 0) };
        return Err(e);
      }
      // SAFETY: `dir_fd` is open; both `tmp_c` and `leaf_c` are NUL-terminated.
      if unsafe {
        libc::renameat(
          dir_fd.as_raw_fd(),
          tmp_c.as_ptr(),
          dir_fd.as_raw_fd(),
          leaf_c.as_ptr(),
        )
      } != 0
      {
        let err = std::io::Error::last_os_error();
        // SAFETY: `dir_fd` is open and `tmp_c` is NUL-terminated.
        let _ = unsafe { libc::unlinkat(dir_fd.as_raw_fd(), tmp_c.as_ptr(), 0) };
        return Err(err.to_string());
      }
      return Ok(());
    }
    Err(format!(
      "could not allocate temporary file to write {display}"
    ))
  }

  /// Compute SHA-256 of a regular non-symlink file via pinned `openat` + `fstat`.
  #[allow(unsafe_code)]
  pub(super) fn sha256_file_pinned(path: &Path) -> Result<String, String> {
    let display = path.display().to_string();
    let (dir_fd, _dir_stat, leaf_c) = pin_parent_and_leaf(path, "hash target")?;
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    // SAFETY: `dir_fd` is open and `leaf_c` is NUL-terminated.
    let raw_fd = unsafe { libc::openat(dir_fd.as_raw_fd(), leaf_c.as_ptr(), flags) };
    if raw_fd < 0 {
      return Err(format!(
        "refusing to hash symlink or unreadable file {display}: {}",
        std::io::Error::last_os_error()
      ));
    }
    // SAFETY: `raw_fd` is a freshly opened valid file descriptor.
    let mut file = unsafe { File::from_raw_fd(raw_fd) };
    let fd_meta = file
      .metadata()
      .map_err(|e| format!("fstat {display}: {e}"))?;
    if !fd_meta.file_type().is_file() {
      return Err(format!("refusing to hash non-regular file: {display}"));
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8 * 1024];
    loop {
      let n = file
        .read(&mut buf)
        .map_err(|e| format!("read {display}: {e}"))?;
      if n == 0 {
        break;
      }
      hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
  }

  /// Zero-TOCTOU pinned copy (`openat` on both source and destination parents,
  /// `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` on source leaf, `fstat` regular check,
  /// `0o600` private staging file, streaming `take(limit + 1)` byte cap,
  /// optional SHA-256 verification, pre-rename `fchmod` permission preservation,
  /// and pinned `renameat`) (`BUG-037`).
  #[allow(unsafe_code)]
  pub(super) fn copy_file_verified_bounded_pinned(
    from: &Path,
    to: &Path,
    expected_sha256: Option<&str>,
    max_bytes: Option<u64>,
    unix_mode: Option<u32>,
  ) -> Result<u64, String> {
    static COPY_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
    let from_display = from.display().to_string();
    let to_display = to.display().to_string();

    // 1. Pin source ancestors and open leaf strictly without following symlinks
    //    or blocking on FIFOs.
    let (src_dir_fd, _src_dir_stat, src_leaf_c) = pin_parent_and_leaf(from, "backup source")?;
    let src_flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    // SAFETY: `src_dir_fd` is open and `src_leaf_c` is NUL-terminated.
    let src_raw_fd =
      unsafe { libc::openat(src_dir_fd.as_raw_fd(), src_leaf_c.as_ptr(), src_flags) };
    if src_raw_fd < 0 {
      return Err(format!(
        "refusing to copy symlink or unreadable file {from_display}: {}",
        std::io::Error::last_os_error()
      ));
    }
    // SAFETY: `src_raw_fd` is a freshly opened valid file descriptor.
    let mut src_file = unsafe { File::from_raw_fd(src_raw_fd) };
    let fd_meta = src_file
      .metadata()
      .map_err(|e| format!("fstat {from_display}: {e}"))?;
    if !fd_meta.file_type().is_file() {
      return Err(format!("refusing to copy non-regular file: {from_display}"));
    }
    if let Some(limit) = max_bytes
      && fd_meta.len() > limit
    {
      return Err(format!(
        "file {from_display} ({} bytes) exceeds backup size limit ({limit} bytes)",
        fd_meta.len()
      ));
    }

    // 2. Pin destination ancestors and reject symlink leaf.
    let (dst_dir_fd, _dst_dir_stat, dst_leaf_c) = pin_parent_and_leaf(to, "backup destination")?;
    reject_symlink_leaf(&dst_dir_fd, &dst_leaf_c, &to_display)?;

    // 3. Create staging temp file inside the pinned destination directory with `0o600`.
    let tmp_flags =
      libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let (tmp_c, mut tmp_file) = loop {
      let seq = COPY_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
      let tmp_name = format!(".jfx-restore-{}-{seq}.tmp", std::process::id());
      let candidate_c = CString::new(tmp_name.as_bytes())
        .map_err(|_| "staging filename contains NUL".to_string())?;
      // SAFETY: `dst_dir_fd` is open, `candidate_c` is NUL-terminated, mode passed as `c_uint`.
      let raw_fd = unsafe {
        libc::openat(
          dst_dir_fd.as_raw_fd(),
          candidate_c.as_ptr(),
          tmp_flags,
          0o600 as libc::c_uint,
        )
      };
      if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::AlreadyExists {
          continue;
        }
        return Err(format!("create staging file for {to_display}: {err}"));
      }
      // SAFETY: `raw_fd` is a freshly created valid file descriptor.
      break (candidate_c, unsafe { File::from_raw_fd(raw_fd) });
    };

    let cleanup_tmp = |dir_fd: &OwnedFd, tmp_c: &CString| {
      // SAFETY: `dir_fd` is open and `tmp_c` is NUL-terminated.
      let _ = unsafe { libc::unlinkat(dir_fd.as_raw_fd(), tmp_c.as_ptr(), 0) };
    };

    // Enforce `0o600` on the staging FD immediately (independent of process umask).
    // SAFETY: `tmp_file` is an open file descriptor.
    if unsafe { libc::fchmod(tmp_file.as_raw_fd(), 0o600 as libc::mode_t) } != 0 {
      let err = std::io::Error::last_os_error();
      drop(tmp_file);
      cleanup_tmp(&dst_dir_fd, &tmp_c);
      return Err(format!(
        "fchmod 0600 on staging file for {to_display}: {err}"
      ));
    }

    // 4. Stream bytes with hard `.take(limit + 1)` cap when `max_bytes` is set.
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8 * 1024];
    let mut bytes_copied: u64 = 0;
    let stream_res: Result<(), String> = if let Some(limit) = max_bytes {
      let mut reader = Read::by_ref(&mut src_file).take(limit.saturating_add(1));
      loop {
        match reader.read(&mut buf) {
          Ok(0) => break Ok(()),
          Ok(n) => {
            bytes_copied = bytes_copied.saturating_add(n as u64);
            if bytes_copied > limit {
              break Err(format!(
                "file {from_display} grew past backup size limit ({limit} bytes)"
              ));
            }
            hasher.update(&buf[..n]);
            if let Err(e) = tmp_file.write_all(&buf[..n]) {
              break Err(format!("write staging file for {to_display}: {e}"));
            }
          }
          Err(e) => break Err(format!("read {from_display}: {e}")),
        }
      }
    } else {
      loop {
        match src_file.read(&mut buf) {
          Ok(0) => break Ok(()),
          Ok(n) => {
            bytes_copied = bytes_copied.saturating_add(n as u64);
            hasher.update(&buf[..n]);
            if let Err(e) = tmp_file.write_all(&buf[..n]) {
              break Err(format!("write staging file for {to_display}: {e}"));
            }
          }
          Err(e) => break Err(format!("read {from_display}: {e}")),
        }
      }
    };
    if let Err(e) = stream_res {
      drop(tmp_file);
      cleanup_tmp(&dst_dir_fd, &tmp_c);
      return Err(e);
    }

    if let Some(expected) = expected_sha256 {
      let actual = format!("{:x}", hasher.finalize());
      if actual != expected {
        drop(tmp_file);
        cleanup_tmp(&dst_dir_fd, &tmp_c);
        return Err(format!(
          "backup blob {from_display} failed SHA-256 verification (expected {expected}, got {actual})"
        ));
      }
    }

    // 5. Apply requested destination permissions on the staging FD BEFORE
    //    `renameat` (backup copies pass `Some(0o600)`; restores pass the
    //    original recorded mode or `None` -> stays `0o600`, never widening).
    let target_mode = unix_mode.map_or(0o600, |m| m & 0o777);
    if target_mode != 0o600 {
      // SAFETY: `tmp_file` is an open file descriptor.
      if unsafe { libc::fchmod(tmp_file.as_raw_fd(), target_mode as libc::mode_t) } != 0 {
        let err = std::io::Error::last_os_error();
        drop(tmp_file);
        cleanup_tmp(&dst_dir_fd, &tmp_c);
        return Err(format!(
          "fchmod {target_mode:o} on staging file for {to_display}: {err}"
        ));
      }
    }

    if let Err(e) = tmp_file.sync_all() {
      drop(tmp_file);
      cleanup_tmp(&dst_dir_fd, &tmp_c);
      return Err(format!("sync staging file for {to_display}: {e}"));
    }
    drop(tmp_file);

    // 6. Re-verify destination leaf is not a symlink and commit atomically
    //    inside the pinned destination directory FD (`renameat`).
    if let Err(e) = reject_symlink_leaf(&dst_dir_fd, &dst_leaf_c, &to_display) {
      cleanup_tmp(&dst_dir_fd, &tmp_c);
      return Err(e);
    }
    // SAFETY: `dst_dir_fd` is open; both `tmp_c` and `dst_leaf_c` are NUL-terminated.
    if unsafe {
      libc::renameat(
        dst_dir_fd.as_raw_fd(),
        tmp_c.as_ptr(),
        dst_dir_fd.as_raw_fd(),
        dst_leaf_c.as_ptr(),
      )
    } != 0
    {
      let err = std::io::Error::last_os_error();
      cleanup_tmp(&dst_dir_fd, &tmp_c);
      return Err(format!("rename staged file to {to_display}: {err}"));
    }

    Ok(bytes_copied)
  }
}

#[cfg(not(unix))]
fn verify_no_symlink_ancestors_non_unix(path: &std::path::Path, label: &str) -> Result<(), String> {
  use std::path::{Component, PathBuf};
  let mut cursor = PathBuf::new();
  for comp in path.components() {
    match comp {
      Component::ParentDir => {
        return Err(format!(
          "{label} refuses '..' traversal component: {}",
          path.display()
        ));
      }
      Component::Prefix(_) | Component::RootDir => {
        cursor.push(comp.as_os_str());
      }
      other => {
        cursor.push(other.as_os_str());
        if let Ok(meta) = std::fs::symlink_metadata(&cursor)
          && is_symlink_or_reparse(&meta)
        {
          return Err(format!(
            "{label} refuses symlink/reparse ancestor: {}",
            cursor.display()
          ));
        }
      }
    }
  }
  Ok(())
}

impl FileSystem for NativeFileSystem {
  fn create_dir_new(&self, path: &str) -> Result<bool, String> {
    #[cfg(unix)]
    {
      unix_pinned::create_dir_new_private(std::path::Path::new(path))
    }
    #[cfg(not(unix))]
    {
      let p = std::path::Path::new(path);
      if let Some(parent) = p.parent() {
        verify_no_symlink_ancestors_non_unix(parent, "backup session dir")?;
      }
      match std::fs::create_dir(p) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(format!("create {path}: {e}")),
      }
    }
  }

  fn ensure_private_dir(&self, path: &str) -> Result<(), String> {
    #[cfg(unix)]
    {
      unix_pinned::ensure_private_dir_no_symlink(std::path::Path::new(path))
    }
    #[cfg(not(unix))]
    {
      let p = std::path::Path::new(path);
      verify_no_symlink_ancestors_non_unix(p, "private backup dir")?;
      std::fs::create_dir_all(p).map_err(|e| format!("create private dir {path}: {e}"))?;
      verify_no_symlink_ancestors_non_unix(p, "private backup dir")?;
      Ok(())
    }
  }

  fn file_mode(&self, path: &str) -> Option<u32> {
    #[cfg(unix)]
    {
      unix_pinned::file_mode_no_symlink(std::path::Path::new(path))
    }
    #[cfg(not(unix))]
    {
      let _ = path;
      None
    }
  }

  fn read_file(&self, path: &str) -> Option<Vec<u8>> {
    std::fs::read(path).ok()
  }

  fn read_file_text(&self, path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok()
  }

  fn list_directory(&self, path: &str) -> Result<Vec<DirEntry>, String> {
    let entries = std::fs::read_dir(path).map_err(|e| e.to_string())?;
    Ok(
      entries
        .flatten()
        .map(|e| {
          let p = e.path();
          let meta = std::fs::symlink_metadata(&p).ok();
          let is_link = meta.as_ref().is_some_and(is_symlink_or_reparse);
          DirEntry {
            name: e.file_name().to_string_lossy().to_string(),
            path: p.display().to_string(),
            is_file: !is_link && meta.as_ref().is_some_and(|m| m.file_type().is_file()),
            is_dir: !is_link && meta.as_ref().is_some_and(|m| m.file_type().is_dir()),
          }
        })
        .collect(),
    )
  }

  fn path_exists(&self, path: &str) -> bool {
    std::fs::symlink_metadata(path).is_ok()
  }

  fn is_directory(&self, path: &str) -> bool {
    std::fs::symlink_metadata(path)
      .is_ok_and(|m| !is_symlink_or_reparse(&m) && m.file_type().is_dir())
  }

  fn file_size(&self, path: &str) -> Option<u64> {
    std::fs::symlink_metadata(path)
      .ok()
      .filter(|m| !is_symlink_or_reparse(m) && m.file_type().is_file())
      .map(|m| m.len())
  }

  fn write_file(&self, path: &str, content: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
      unix_pinned::write_file_pinned(std::path::Path::new(path), content)
    }
    #[cfg(not(unix))]
    {
      use std::io::Write;
      static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
      let dst = std::path::Path::new(path);
      verify_no_symlink_ancestors_non_unix(dst, "write destination")?;
      if let Ok(meta) = std::fs::symlink_metadata(dst)
        && is_symlink_or_reparse(&meta)
      {
        return Err(format!("refusing to write through symlink: {path}"));
      }
      let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
      for _ in 0..16 {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".jfx-write-{}-{seq}.tmp", std::process::id()));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        match opts.open(&tmp) {
          Ok(mut f) => {
            if let Err(e) = f.write_all(content).and_then(|()| f.sync_all()) {
              drop(f);
              let _ = std::fs::remove_file(&tmp);
              return Err(e.to_string());
            }
            drop(f);
            if let Ok(meta) = std::fs::symlink_metadata(dst)
              && is_symlink_or_reparse(&meta)
            {
              let _ = std::fs::remove_file(&tmp);
              return Err(format!("refusing to overwrite symlink: {path}"));
            }
            if let Err(e) = std::fs::rename(&tmp, dst) {
              let _ = std::fs::remove_file(&tmp);
              return Err(e.to_string());
            }
            return Ok(());
          }
          Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
          Err(e) => return Err(e.to_string()),
        }
      }
      Err(format!("could not allocate temporary file to write {path}"))
    }
  }

  fn copy_file(&self, from: &str, to: &str) -> Result<(), String> {
    self
      .copy_file_verified_bounded(from, to, None, None, None)
      .map(|_| ())
  }

  fn copy_file_verified(
    &self,
    from: &str,
    to: &str,
    expected_sha256: Option<&str>,
  ) -> Result<(), String> {
    self
      .copy_file_verified_bounded(from, to, expected_sha256, None, None)
      .map(|_| ())
  }

  fn copy_file_verified_bounded(
    &self,
    from: &str,
    to: &str,
    expected_sha256: Option<&str>,
    max_bytes: Option<u64>,
    unix_mode: Option<u32>,
  ) -> Result<u64, String> {
    #[cfg(unix)]
    {
      unix_pinned::copy_file_verified_bounded_pinned(
        std::path::Path::new(from),
        std::path::Path::new(to),
        expected_sha256,
        max_bytes,
        unix_mode,
      )
    }
    #[cfg(not(unix))]
    {
      use sha2::{Digest, Sha256};
      use std::io::Write;
      static COPY_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
      let _ = unix_mode;

      let src_path = std::path::Path::new(from);
      let dst = std::path::Path::new(to);
      verify_no_symlink_ancestors_non_unix(src_path, "backup source")?;
      verify_no_symlink_ancestors_non_unix(dst, "backup destination")?;

      let src_meta = std::fs::symlink_metadata(src_path).map_err(|e| e.to_string())?;
      if is_symlink_or_reparse(&src_meta) || !src_meta.file_type().is_file() {
        return Err(format!(
          "refusing to copy symlink or non-regular file: {from}"
        ));
      }
      let mut src_file = std::fs::File::open(src_path).map_err(|e| format!("open {from}: {e}"))?;
      let fd_meta = src_file
        .metadata()
        .map_err(|e| format!("fstat {from}: {e}"))?;
      if !fd_meta.file_type().is_file() || is_symlink_or_reparse(&fd_meta) {
        return Err(format!("refusing to copy non-regular file: {from}"));
      }
      if let Some(limit) = max_bytes
        && fd_meta.len() > limit
      {
        return Err(format!(
          "file {from} ({} bytes) exceeds backup size limit ({limit} bytes)",
          fd_meta.len()
        ));
      }

      if let Ok(dst_meta) = std::fs::symlink_metadata(dst)
        && is_symlink_or_reparse(&dst_meta)
      {
        return Err(format!("refusing to overwrite symlink destination: {to}"));
      }
      let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));

      let (tmp_path, mut tmp_file) = loop {
        let seq = COPY_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".jfx-restore-{}-{seq}.tmp", std::process::id()));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        match opts.open(&candidate) {
          Ok(f) => break (candidate, f),
          Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
          Err(e) => return Err(format!("create staging file for {to}: {e}")),
        }
      };

      let mut hasher = Sha256::new();
      let mut buf = [0u8; 8 * 1024];
      let mut bytes_copied: u64 = 0;
      let stream_res: Result<(), String> = if let Some(limit) = max_bytes {
        let mut reader = Read::by_ref(&mut src_file).take(limit.saturating_add(1));
        loop {
          match reader.read(&mut buf) {
            Ok(0) => break Ok(()),
            Ok(n) => {
              bytes_copied = bytes_copied.saturating_add(n as u64);
              if bytes_copied > limit {
                break Err(format!(
                  "file {from} grew past backup size limit ({limit} bytes)"
                ));
              }
              hasher.update(&buf[..n]);
              if let Err(e) = tmp_file.write_all(&buf[..n]) {
                break Err(format!("write staging file for {to}: {e}"));
              }
            }
            Err(e) => break Err(format!("read {from}: {e}")),
          }
        }
      } else {
        loop {
          match src_file.read(&mut buf) {
            Ok(0) => break Ok(()),
            Ok(n) => {
              bytes_copied = bytes_copied.saturating_add(n as u64);
              hasher.update(&buf[..n]);
              if let Err(e) = tmp_file.write_all(&buf[..n]) {
                break Err(format!("write staging file for {to}: {e}"));
              }
            }
            Err(e) => break Err(format!("read {from}: {e}")),
          }
        }
      };
      if let Err(e) = stream_res {
        drop(tmp_file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
      }
      if let Some(expected) = expected_sha256 {
        let actual = format!("{:x}", hasher.finalize());
        if actual != expected {
          drop(tmp_file);
          let _ = std::fs::remove_file(&tmp_path);
          return Err(format!(
            "backup blob {from} failed SHA-256 verification (expected {expected}, got {actual})"
          ));
        }
      }
      if let Err(e) = tmp_file.sync_all() {
        drop(tmp_file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("sync staging file for {to}: {e}"));
      }
      drop(tmp_file);

      if let Ok(dst_meta) = std::fs::symlink_metadata(dst)
        && is_symlink_or_reparse(&dst_meta)
      {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("refusing to overwrite symlink destination: {to}"));
      }
      // Atomic rename replaces the directory entry instead of truncating any
      // hardlinked destination inode in place (#192).
      if let Err(e) = std::fs::rename(&tmp_path, dst) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("rename staged restore to {to}: {e}"));
      }
      Ok(bytes_copied)
    }
  }

  fn create_dir_all(&self, path: &str) -> Result<(), String> {
    std::fs::create_dir_all(path).map_err(|e| e.to_string())
  }

  fn rename(&self, from: &str, to: &str) -> Result<(), String> {
    std::fs::rename(from, to).map_err(|e| e.to_string())
  }

  fn is_symlink(&self, path: &str) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| is_symlink_or_reparse(&m))
  }

  fn sha256_file(&self, path: &str) -> Result<String, String> {
    #[cfg(unix)]
    {
      unix_pinned::sha256_file_pinned(std::path::Path::new(path))
    }
    #[cfg(not(unix))]
    {
      use sha2::{Digest, Sha256};
      let src_path = std::path::Path::new(path);
      verify_no_symlink_ancestors_non_unix(src_path, "hash target")?;
      let meta = std::fs::symlink_metadata(src_path).map_err(|e| format!("stat {path}: {e}"))?;
      if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
        return Err(format!(
          "refusing to hash symlink or non-regular file: {path}"
        ));
      }
      let mut file = std::fs::File::open(src_path).map_err(|e| format!("open {path}: {e}"))?;
      let fd_meta = file.metadata().map_err(|e| format!("fstat {path}: {e}"))?;
      if !fd_meta.file_type().is_file() || is_symlink_or_reparse(&fd_meta) {
        return Err(format!("refusing to hash non-regular file: {path}"));
      }
      let mut hasher = Sha256::new();
      let mut buf = [0u8; 8 * 1024];
      loop {
        let n = file
          .read(&mut buf)
          .map_err(|e| format!("read {path}: {e}"))?;
        if n == 0 {
          break;
        }
        hasher.update(&buf[..n]);
      }
      Ok(format!("{:x}", hasher.finalize()))
    }
  }
}

pub struct NativeArchiveReader;

impl ArchiveReader for NativeArchiveReader {
  fn open(&self, path: &str) -> Result<ArchiveHandle, String> {
    let f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    zip::ZipArchive::new(f).map_err(|e| e.to_string())?;
    Ok(ArchiveHandle {
      id: HANDLE_COUNTER.fetch_add(1, Ordering::Relaxed),
      path: path.to_string(),
    })
  }

  fn entries(&self, handle: &ArchiveHandle) -> Vec<String> {
    let Ok(f) = std::fs::File::open(&handle.path) else {
      return Vec::new();
    };
    let Ok(archive) = zip::ZipArchive::new(f) else {
      return Vec::new();
    };
    (0..archive.len())
      .filter_map(|i| {
        archive
          .name_for_index(i)
          .and_then(Result::ok)
          .map(std::borrow::Cow::into_owned)
      })
      .collect()
  }

  fn read_entry(&self, handle: &ArchiveHandle, name: &str) -> Option<Vec<u8>> {
    use std::io::Read;
    const MAX_ARCHIVE_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
    let f = std::fs::File::open(&handle.path).ok()?;
    let mut archive = zip::ZipArchive::new(f).ok()?;
    let entry = archive.by_name(name).ok()?;
    if entry.size() > MAX_ARCHIVE_ENTRY_BYTES {
      return None;
    }
    let mut buf = Vec::new();
    entry
      .take(MAX_ARCHIVE_ENTRY_BYTES.saturating_add(1))
      .read_to_end(&mut buf)
      .ok()?;
    if buf.len() as u64 > MAX_ARCHIVE_ENTRY_BYTES {
      return None;
    }
    Some(buf)
  }

  fn read_entry_text(&self, handle: &ArchiveHandle, name: &str) -> Option<String> {
    self
      .read_entry(handle, name)
      .and_then(|b| String::from_utf8(b).ok())
  }
}

#[cfg(test)]
mod bug037_tests {
  use super::*;
  use tempfile::TempDir;

  #[cfg(unix)]
  #[test]
  fn copy_file_verified_bounded_enforces_0600_default_and_preserves_requested_mode() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src.txt");
    std::fs::write(&src, b"sensitive-secret").unwrap();
    std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o644)).unwrap();

    let fs = NativeFileSystem;

    // 1. Explicit 0o600 (backup copy) creates strictly owner-only file.
    let dst_backup = tmp.path().join("backup.txt");
    let n = fs
      .copy_file_verified_bounded(
        &src.display().to_string(),
        &dst_backup.display().to_string(),
        None,
        Some(1024),
        Some(0o600),
      )
      .unwrap();
    assert_eq!(n, 16);
    let backup_mode = std::fs::metadata(&dst_backup).unwrap().permissions().mode() & 0o777;
    assert_eq!(backup_mode, 0o600);

    // 2. Omitted unix_mode (`None`) defaults to 0o600 (never widens to 0o644).
    let dst_default = tmp.path().join("default.txt");
    fs.copy_file_verified_bounded(
      &src.display().to_string(),
      &dst_default.display().to_string(),
      None,
      None,
      None,
    )
    .unwrap();
    let default_mode = std::fs::metadata(&dst_default)
      .unwrap()
      .permissions()
      .mode()
      & 0o777;
    assert_eq!(default_mode, 0o600);

    // 3. Explicit 0o755 (restoring executable script) preserves 0o755.
    let dst_exec = tmp.path().join("exec.sh");
    fs.copy_file_verified_bounded(
      &src.display().to_string(),
      &dst_exec.display().to_string(),
      None,
      None,
      Some(0o755),
    )
    .unwrap();
    let exec_mode = std::fs::metadata(&dst_exec).unwrap().permissions().mode() & 0o777;
    assert_eq!(exec_mode, 0o755);
  }

  #[cfg(unix)]
  #[test]
  fn ensure_private_dir_and_create_dir_new_enforce_0700_and_reject_symlinks() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let tmp = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    let fs = NativeFileSystem;

    // Pre-existing 0o755 backup dir is tightened to 0o700.
    let backups = tmp.path().join(".justfixit-backups");
    std::fs::create_dir(&backups).unwrap();
    std::fs::set_permissions(&backups, std::fs::Permissions::from_mode(0o755)).unwrap();
    fs.ensure_private_dir(&backups.display().to_string())
      .unwrap();
    assert_eq!(
      std::fs::metadata(&backups).unwrap().permissions().mode() & 0o777,
      0o700
    );

    // Newly created session dir gets 0o700.
    let session = backups.join("session-1");
    assert!(fs.create_dir_new(&session.display().to_string()).unwrap());
    assert_eq!(
      std::fs::metadata(&session).unwrap().permissions().mode() & 0o777,
      0o700
    );

    // Nested subdirectory created under session gets 0o700.
    let nested = session.join("a").join("b");
    fs.ensure_private_dir(&nested.display().to_string())
      .unwrap();
    assert_eq!(
      std::fs::metadata(session.join("a"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777,
      0o700
    );
    assert_eq!(
      std::fs::metadata(&nested).unwrap().permissions().mode() & 0o777,
      0o700
    );

    // Symlinked directory or symlinked ancestor must fail closed.
    let sym = tmp.path().join("sym-backups");
    symlink(outside.path(), &sym).unwrap();
    assert!(fs.ensure_private_dir(&sym.display().to_string()).is_err());
    assert!(
      fs.ensure_private_dir(&sym.join("child").display().to_string())
        .is_err()
    );
    assert!(
      fs.create_dir_new(&sym.join("new-sess").display().to_string())
        .is_err()
    );
    assert!(std::fs::read_dir(outside.path()).unwrap().next().is_none());
  }

  #[test]
  fn copy_file_verified_bounded_enforces_streaming_byte_cap() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("payload.bin");
    std::fs::write(&src, vec![b'A'; 1024]).unwrap();
    let dst = tmp.path().join("copied.bin");

    let fs = NativeFileSystem;
    let err = fs
      .copy_file_verified_bounded(
        &src.display().to_string(),
        &dst.display().to_string(),
        None,
        Some(512),
        Some(0o600),
      )
      .unwrap_err();
    assert!(err.contains("exceeds backup size limit"), "got: {err}");
    assert!(!dst.exists(), "rejected copy must not create destination");

    // Exact cap boundary succeeds and returns exact byte count.
    let copied = fs
      .copy_file_verified_bounded(
        &src.display().to_string(),
        &dst.display().to_string(),
        None,
        Some(1024),
        Some(0o600),
      )
      .unwrap();
    assert_eq!(copied, 1024);
    assert_eq!(std::fs::read(&dst).unwrap().len(), 1024);
  }

  #[cfg(unix)]
  #[test]
  fn copy_file_verified_bounded_rejects_leaf_and_intermediate_ancestor_symlinks() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    let secret = outside.path().join("secret.txt");
    std::fs::write(&secret, b"top-secret").unwrap();

    let fs = NativeFileSystem;

    // 1. Symlinked source leaf
    let link_src = tmp.path().join("link-src.txt");
    symlink(&secret, &link_src).unwrap();
    let dst1 = tmp.path().join("out1.txt");
    assert!(
      fs.copy_file_verified_bounded(
        &link_src.display().to_string(),
        &dst1.display().to_string(),
        None,
        None,
        Some(0o600),
      )
      .is_err()
    );
    assert!(!dst1.exists());

    // 2. Intermediate symlinked source ancestor directory (`sym_src -> outside`)
    let sym_src_dir = tmp.path().join("sym-src-dir");
    symlink(outside.path(), &sym_src_dir).unwrap();
    let via_sym_src = sym_src_dir.join("secret.txt");
    let dst2 = tmp.path().join("out2.txt");
    assert!(
      fs.copy_file_verified_bounded(
        &via_sym_src.display().to_string(),
        &dst2.display().to_string(),
        None,
        None,
        Some(0o600),
      )
      .is_err()
    );
    assert!(!dst2.exists());

    // 3. Intermediate symlinked destination ancestor directory (`sym_dst -> outside`)
    let real_src = tmp.path().join("real.txt");
    std::fs::write(&real_src, b"benign").unwrap();
    let sym_dst_dir = tmp.path().join("sym-dst-dir");
    symlink(outside.path(), &sym_dst_dir).unwrap();
    let via_sym_dst = sym_dst_dir.join("escaped.txt");
    assert!(
      fs.copy_file_verified_bounded(
        &real_src.display().to_string(),
        &via_sym_dst.display().to_string(),
        None,
        None,
        Some(0o600),
      )
      .is_err()
    );
    assert!(!outside.path().join("escaped.txt").exists());

    // 4. Symlinked destination leaf (`link_dst -> outside/secret.txt`)
    let link_dst = tmp.path().join("link-dst.txt");
    symlink(&secret, &link_dst).unwrap();
    assert!(
      fs.copy_file_verified_bounded(
        &real_src.display().to_string(),
        &link_dst.display().to_string(),
        None,
        None,
        Some(0o600),
      )
      .is_err()
    );
    assert_eq!(std::fs::read(&secret).unwrap(), b"top-secret");
  }
}
