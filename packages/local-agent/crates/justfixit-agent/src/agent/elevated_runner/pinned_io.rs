//! Zero-TOCTOU pinned-FD (Unix `openat`/`O_NOFOLLOW`) and reparse-safe handle
//! (Windows `FILE_FLAG_OPEN_REPARSE_POINT` + `GetFinalPathNameByHandleW`) I/O
//! primitives for elevated signed-package execution.
//!
//! Custom OS-pinned I/O is used directly via `libc` / `windows` rather than an
//! external capability-FS crate to keep the elevated process dependency graph
//! minimal and enforce exact `fchown` / `GetFinalPathNameByHandleW` invariants.

#[cfg(windows)]
use std::fs::OpenOptions;
use std::io::{Read, Write};
#[cfg(any(unix, windows))]
use std::path::PathBuf;
use std::path::{Component, Path};

#[cfg(any(unix, windows))]
use crate::fix::privilege::PrivilegeEscalation;

#[cfg(windows)]
fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
  use std::os::windows::fs::MetadataExt;
  const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
  meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

/// Basic syntactic path check (absolute, no `..`/`.` components, no control chars).
pub(crate) fn validate_absolute_path_syntax(path: &Path, label: &str) -> Result<(), String> {
  if !path.is_absolute() {
    return Err(format!(
      "{label} must be an absolute path: {}",
      path.display()
    ));
  }
  if path.to_string_lossy().chars().any(char::is_control) {
    return Err(format!("{label} contains forbidden control characters"));
  }
  if path
    .components()
    .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
  {
    return Err(format!(
      "{label} must not contain path traversal components: {}",
      path.display()
    ));
  }
  Ok(())
}

// ─── Unix Zero-TOCTOU Pinned-FD Directory & File Operations ─────────────────

#[cfg(unix)]
pub(crate) mod unix_pinned {
  use super::*;
  use std::ffi::CString;
  use std::fs::File;
  use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
  use std::os::unix::ffi::OsStrExt;

  /// On macOS, rewrite the standard firmlinked root prefixes (`/var`, `/tmp`,
  /// `/etc`) to their real `/private/...` directories before performing strict
  /// `O_NOFOLLOW` component-by-component directory walking.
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

  /// Walk `dir` component-by-component from `/` using
  /// `openat(dirfd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` so
  /// NO symlink anywhere in the ancestor chain can ever be followed (zero TOCTOU).
  /// Returns the pinned directory fd and its `fstat` metadata.
  #[allow(unsafe_code)]
  pub(crate) fn open_pinned_dir_no_symlink(
    dir: &Path,
    label: &str,
  ) -> Result<(OwnedFd, libc::stat), String> {
    validate_absolute_path_syntax(dir, label)?;
    let walk_path = normalize_macos_firmlinks(dir);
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
        Component::RootDir => continue,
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
    if unsafe { libc::fstat(cur_fd.as_raw_fd(), &mut st) } != 0 {
      return Err(format!(
        "fstat failed on pinned {label} parent dir: {}",
        std::io::Error::last_os_error()
      ));
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
      return Err(format!("{label} parent is not a directory"));
    }

    Ok((cur_fd, st))
  }

  /// Split `path` into `(pinned_parent_fd, parent_stat, leaf_cstring)`.
  pub(crate) fn pin_parent_and_leaf(
    path: &Path,
    label: &str,
  ) -> Result<(OwnedFd, libc::stat, CString), String> {
    validate_absolute_path_syntax(path, label)?;
    let parent = path
      .parent()
      .ok_or_else(|| format!("{label} has no parent directory: {}", path.display()))?;
    let leaf = path
      .file_name()
      .ok_or_else(|| format!("{label} has no file name: {}", path.display()))?;
    let leaf_c = CString::new(leaf.as_bytes())
      .map_err(|_| format!("{label} file name contains interior NUL"))?;
    let (dir_fd, dir_stat) = open_pinned_dir_no_symlink(parent, label)?;
    Ok((dir_fd, dir_stat, leaf_c))
  }

  /// Read a bounded regular file via pinned `openat(..., O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)`
  /// + post-open `fstat` verification (zero ancestor/leaf symlink or FIFO TOCTOU).
  pub(super) fn read_regular_file_bounded(
    path: &Path,
    max_bytes: u64,
    label: &str,
  ) -> Result<Vec<u8>, String> {
    read_caller_owned_regular_file_bounded(
      path,
      None,
      super::PinnedAccessPolicy::Standard,
      max_bytes,
      label,
    )
  }

  /// Read a bounded regular file via pinned `O_NOFOLLOW` `openat` + `fstat`,
  /// enforcing optional exact Unix owner UID and configured parent/file mode
  /// checks (`Private0600` = `0o077`, `NoGroupWorldWrite` = `0o022`).
  #[allow(unsafe_code)]
  pub(crate) fn read_caller_owned_regular_file_bounded(
    path: &Path,
    expected_owner: Option<libc::uid_t>,
    policy: super::PinnedAccessPolicy,
    max_bytes: u64,
    label: &str,
  ) -> Result<Vec<u8>, String> {
    let (dir_fd, dir_stat, leaf_c) = pin_parent_and_leaf(path, label)?;
    let forbidden_mode_mask: libc::mode_t = match policy {
      super::PinnedAccessPolicy::Standard => 0,
      super::PinnedAccessPolicy::NoGroupWorldWrite => 0o022,
      super::PinnedAccessPolicy::Private0600 => 0o077,
    };
    if forbidden_mode_mask != 0 && (dir_stat.st_mode & forbidden_mode_mask) != 0 {
      return Err(format!(
        "refusing {label} inside writable/non-private parent directory ({:#o}): {}",
        dir_stat.st_mode & 0o777,
        path.display()
      ));
    }
    if let Some(uid) = expected_owner
      && dir_stat.st_uid != uid
    {
      return Err(format!(
        "refusing {label} inside directory owned by uid {} (expected {uid}): {}",
        dir_stat.st_uid,
        path.display()
      ));
    }

    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    // SAFETY: `dir_fd` is a valid directory fd and `leaf_c` is NUL-terminated.
    let raw_fd = unsafe { libc::openat(dir_fd.as_raw_fd(), leaf_c.as_ptr(), flags) };
    if raw_fd < 0 {
      return Err(format!(
        "cannot open {label} '{}' (refusing symlinks/missing files): {}",
        path.display(),
        std::io::Error::last_os_error()
      ));
    }
    // SAFETY: `raw_fd` is a freshly opened valid file descriptor.
    let file = unsafe { File::from_raw_fd(raw_fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `file` is open and `st` is valid writable memory.
    if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } != 0 {
      return Err(format!(
        "cannot fstat {label} '{}': {}",
        path.display(),
        std::io::Error::last_os_error()
      ));
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
      return Err(format!(
        "refusing non-regular {label} (FIFO/device/directory): {}",
        path.display()
      ));
    }
    if let Some(uid) = expected_owner
      && st.st_uid != uid
    {
      return Err(format!(
        "refusing {label} '{}' owned by uid {} (expected {uid})",
        path.display(),
        st.st_uid
      ));
    }
    if forbidden_mode_mask != 0 && (st.st_mode & forbidden_mode_mask) != 0 {
      return Err(format!(
        "refusing {label} '{}' with unsafe permissions ({:#o})",
        path.display(),
        st.st_mode & 0o777
      ));
    }
    let file_len = u64::try_from(st.st_size).unwrap_or(u64::MAX);
    if file_len > max_bytes {
      return Err(format!(
        "{label} '{}' exceeds maximum size ({max_bytes} bytes)",
        path.display()
      ));
    }

    let mut buf = Vec::with_capacity(usize::try_from(file_len).unwrap_or(0));
    file
      .take(max_bytes + 1)
      .read_to_end(&mut buf)
      .map_err(|e| format!("failed reading {label} '{}': {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
      return Err(format!(
        "{label} '{}' grew past maximum size ({max_bytes} bytes)",
        path.display()
      ));
    }
    Ok(buf)
  }

  /// Open, verify (`O_NOFOLLOW`, regular file, owner UID, private `0600` mode),
  /// atomically unlink, and return the bounded contents of a single-use
  /// private consent receipt/grant file.
  #[allow(unsafe_code)]
  pub(crate) fn consume_pinned_private_file(
    path: &Path,
    expected_owner: Option<libc::uid_t>,
    max_bytes: u64,
    label: &str,
  ) -> Result<Vec<u8>, String> {
    let (dir_fd, dir_stat, leaf_c) = pin_parent_and_leaf(path, label)?;
    if (dir_stat.st_mode & 0o077) != 0 {
      return Err(format!(
        "refusing {label} inside non-private parent directory (group/world permissions set): {}",
        path.display()
      ));
    }
    if let Some(uid) = expected_owner
      && dir_stat.st_uid != uid
    {
      return Err(format!(
        "refusing {label} inside directory owned by uid {} (expected {uid}): {}",
        dir_stat.st_uid,
        path.display()
      ));
    }

    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    // SAFETY: `dir_fd` is a valid directory fd and `leaf_c` is NUL-terminated.
    let raw_fd = unsafe { libc::openat(dir_fd.as_raw_fd(), leaf_c.as_ptr(), flags) };
    if raw_fd < 0 {
      return Err(format!(
        "cannot open {label} '{}' (missing or symlinked): {}",
        path.display(),
        std::io::Error::last_os_error()
      ));
    }
    // SAFETY: `raw_fd` is a freshly opened valid file descriptor.
    let file = unsafe { File::from_raw_fd(raw_fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `file` is open and `st` is valid writable memory.
    if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } != 0 {
      return Err(format!(
        "cannot fstat {label} '{}': {}",
        path.display(),
        std::io::Error::last_os_error()
      ));
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
      return Err(format!(
        "refusing non-regular {label} (FIFO/device/directory): {}",
        path.display()
      ));
    }
    if let Some(uid) = expected_owner
      && st.st_uid != uid
    {
      return Err(format!(
        "refusing {label} '{}' owned by uid {} (expected {uid})",
        path.display(),
        st.st_uid
      ));
    }
    if (st.st_mode & 0o077) != 0 {
      return Err(format!(
        "refusing {label} '{}' with non-0600 permissions ({:#o})",
        path.display(),
        st.st_mode & 0o777
      ));
    }
    let file_len = u64::try_from(st.st_size).unwrap_or(u64::MAX);
    if file_len > max_bytes {
      // Unlink oversized caller-owned file so it cannot persist.
      // SAFETY: `dir_fd` and `leaf_c` are valid and owner was verified above.
      let _ = unsafe { libc::unlinkat(dir_fd.as_raw_fd(), leaf_c.as_ptr(), 0) };
      return Err(format!(
        "{label} '{}' exceeds maximum size ({max_bytes} bytes)",
        path.display()
      ));
    }

    // Atomically unlink via pinned `dir_fd` BEFORE reading so concurrent callers
    // racing on the same nonce file cannot both consume the single-use grant.
    // SAFETY: `dir_fd` is open and `leaf_c` is NUL-terminated.
    if unsafe { libc::unlinkat(dir_fd.as_raw_fd(), leaf_c.as_ptr(), 0) } != 0 {
      return Err(format!(
        "failed to atomically consume {label} '{}': {}",
        path.display(),
        std::io::Error::last_os_error()
      ));
    }

    let mut buf = Vec::with_capacity(usize::try_from(file_len).unwrap_or(0));
    file
      .take(max_bytes + 1)
      .read_to_end(&mut buf)
      .map_err(|e| format!("failed reading {label} '{}': {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
      return Err(format!(
        "{label} '{}' grew past maximum size ({max_bytes} bytes)",
        path.display()
      ));
    }
    Ok(buf)
  }

  /// Create and write a brand-new `0o600` file via pinned
  /// `openat(dirfd, leaf, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)`.
  ///
  /// When running as root (`geteuid() == 0`), transfers ownership via `fchown`
  /// ONLY using the **pinned `dir_fd`'s `fstat`** AND ONLY if the pinned parent
  /// directory is strictly private (`mode & 0o077 == 0`) and owned by a non-root
  /// UID — completely eliminating ancestor-swap and `fchown` race attacks.
  #[allow(unsafe_code)]
  pub(super) fn write_new_file_strict(
    path: &Path,
    bytes: &[u8],
    label: &str,
  ) -> Result<(), String> {
    let (dir_fd, dir_stat, leaf_c) = pin_parent_and_leaf(path, label)?;
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `dir_fd` is a valid directory fd, `leaf_c` is NUL-terminated, and
    // `0o600` is passed as `c_uint` for `O_CREAT`.
    let raw_fd = unsafe {
      libc::openat(
        dir_fd.as_raw_fd(),
        leaf_c.as_ptr(),
        flags,
        0o600 as libc::c_uint,
      )
    };
    if raw_fd < 0 {
      return Err(format!(
        "cannot create {label} '{}': {}",
        path.display(),
        std::io::Error::last_os_error()
      ));
    }
    // SAFETY: `raw_fd` is a freshly created valid file descriptor.
    let mut file = unsafe { File::from_raw_fd(raw_fd) };
    file
      .write_all(bytes)
      .and_then(|()| file.sync_all())
      .map_err(|e| format!("failed writing {label} '{}': {e}", path.display()))?;

    if PrivilegeEscalation::is_process_elevated()
      && dir_stat.st_uid != 0
      && (dir_stat.st_mode & 0o777) == 0o700
    {
      std::os::unix::fs::fchown(&file, Some(dir_stat.st_uid), Some(dir_stat.st_gid)).map_err(
        |e| {
          format!(
            "failed transferring ownership of {label} '{}' to pinned staging owner: {e}",
            path.display()
          )
        },
      )?;
    }

    Ok(())
  }

  /// Pre-validate `result_out` BEFORE executing a package: must end in `.json`,
  /// have a pinned non-symlink parent directory (strictly `0o700` when elevated
  /// as root), and must NOT already exist.
  #[allow(unsafe_code)]
  pub(in crate::agent::elevated_runner) fn prevalidate_result_out(
    path: &Path,
  ) -> Result<libc::uid_t, String> {
    if !path
      .to_string_lossy()
      .to_ascii_lowercase()
      .ends_with(".json")
    {
      return Err("result output path must end with .json".into());
    }
    let (dir_fd, dir_stat, leaf_c) = pin_parent_and_leaf(path, "result output")?;
    if PrivilegeEscalation::is_process_elevated() && (dir_stat.st_mode & 0o777) != 0o700 {
      return Err(
        "refusing to write elevated result output into a non-private (non-0700) directory".into(),
      );
    }
    let mut existing: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `dir_fd` is open, `leaf_c` is NUL-terminated, `existing` is valid writable stat.
    let rc = unsafe {
      libc::fstatat(
        dir_fd.as_raw_fd(),
        leaf_c.as_ptr(),
        &mut existing,
        libc::AT_SYMLINK_NOFOLLOW,
      )
    };
    if rc == 0 {
      return Err(format!(
        "refusing pre-existing result output path '{}'",
        path.display()
      ));
    }
    Ok(dir_stat.st_uid)
  }

  /// Resolve a Unix UID's authoritative home directory from the system passwd
  /// database (`getpwuid_r`), growing the buffer on `ERANGE` up to 64 KiB rather
  /// than trusting mutable `$HOME`.
  #[allow(unsafe_code)]
  pub(crate) fn home_dir_for_uid(uid: libc::uid_t) -> Option<PathBuf> {
    let mut cap = 4096usize;
    while cap <= 65_536 {
      let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
      let mut buf = vec![0u8; cap];
      let mut result: *mut libc::passwd = std::ptr::null_mut();
      // SAFETY: `pwd`, `buf`, and `result` are valid pointers for `getpwuid_r`.
      let rc = unsafe {
        libc::getpwuid_r(
          uid,
          &mut pwd,
          buf.as_mut_ptr().cast::<libc::c_char>(),
          buf.len(),
          &mut result,
        )
      };
      if rc == libc::ERANGE {
        cap = cap.saturating_mul(2);
        continue;
      }
      if rc != 0 || result.is_null() || pwd.pw_dir.is_null() {
        return None;
      }
      // SAFETY: `pwd.pw_dir` points into `buf` and is NUL-terminated.
      let cstr = unsafe { std::ffi::CStr::from_ptr(pwd.pw_dir) };
      let s = cstr.to_str().ok()?;
      return (!s.is_empty()).then(|| PathBuf::from(s));
    }
    None
  }
}

// ─── Windows Zero-TOCTOU Reparse-Safe Handle Operations ─────────────────────

#[cfg(windows)]
pub(super) mod windows_pinned {
  use super::*;
  use std::os::windows::fs::OpenOptionsExt;
  use std::os::windows::io::AsRawHandle;

  const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

  fn normalize_win_path(raw: &str) -> String {
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(raw);
    stripped.replace('/', "\\").to_ascii_lowercase()
  }

  /// Expand Windows 8.3 short path components (e.g. `C:\Users\RUNNER~1\...`)
  /// into their long forms via Win32 `GetLongPathNameW` WITHOUT resolving NTFS
  /// junctions or symlinks, so `GetFinalPathNameByHandleW(..., FILE_NAME_NORMALIZED)`
  /// comparisons work cleanly on short `%TEMP%` paths without weakening
  /// anti-redirection detection.
  #[allow(unsafe_code)]
  fn expand_windows_long_path(path: &Path) -> String {
    use windows::Win32::Storage::FileSystem::GetLongPathNameW;
    use windows::core::PCWSTR;

    let raw = path.to_string_lossy();
    let wide: Vec<u16> = raw.encode_utf16().chain(std::iter::once(0)).collect();
    let mut buf = vec![0u16; 1024];
    // SAFETY: `wide` is NUL-terminated and `buf` is valid writable memory.
    let len = unsafe { GetLongPathNameW(PCWSTR(wide.as_ptr()), Some(&mut buf)) };
    if len == 0 || (len as usize) >= buf.len() {
      raw.into_owned()
    } else {
      String::from_utf16_lossy(&buf[..len as usize])
    }
  }

  /// Query the kernel-resolved final path of an already-opened `File` handle
  /// via `GetFinalPathNameByHandleW` and assert it matches `expected_path`
  /// (catching any NTFS junction/symlink swap anywhere in the ancestor chain).
  #[allow(unsafe_code)]
  fn verify_handle_final_path(
    file: &std::fs::File,
    expected_path: &Path,
    label: &str,
  ) -> Result<(), String> {
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{FILE_NAME_NORMALIZED, GetFinalPathNameByHandleW};

    let meta = file
      .metadata()
      .map_err(|e| format!("cannot query handle metadata for {label}: {e}"))?;
    if !meta.file_type().is_file() || is_symlink_or_reparse(&meta) {
      return Err(format!(
        "refusing reparse point or non-regular handle for {label}: {}",
        expected_path.display()
      ));
    }

    let handle = HANDLE(file.as_raw_handle());
    let mut buf = vec![0u16; 1024];
    // SAFETY: `handle` is borrowed from live `file`; `buf` has valid writable length.
    let len = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, FILE_NAME_NORMALIZED) };
    if len == 0 || (len as usize) >= buf.len() {
      return Err(format!(
        "GetFinalPathNameByHandleW failed for {label} '{}'",
        expected_path.display()
      ));
    }
    let final_path = String::from_utf16_lossy(&buf[..len as usize]);
    let expected_norm = normalize_win_path(&expand_windows_long_path(expected_path));
    let final_norm = normalize_win_path(&final_path);
    if final_norm != expected_norm {
      return Err(format!(
        "{label} path redirection detected (expected '{expected_norm}', kernel resolved '{final_norm}')"
      ));
    }
    Ok(())
  }

  /// Mark an already-open Windows file handle for deletion on close via
  /// `SetFileInformationByHandle(FileDispositionInfo)` — completely avoiding
  /// path-based `remove_file(path)` re-resolution under active junction races.
  #[allow(unsafe_code)]
  fn mark_handle_delete_on_close(file: &std::fs::File, label: &str) -> Result<(), String> {
    use std::ffi::c_void;
    use windows::Win32::Foundation::{BOOLEAN, HANDLE};
    use windows::Win32::Storage::FileSystem::{
      FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle,
    };

    let info = FILE_DISPOSITION_INFO {
      DeleteFile: BOOLEAN(1),
    };
    let handle = HANDLE(file.as_raw_handle());
    // SAFETY: `handle` is borrowed from live `file` opened with `DELETE` access,
    // and `info` is a properly sized `FILE_DISPOSITION_INFO`.
    unsafe {
      SetFileInformationByHandle(
        handle,
        FileDispositionInfo,
        (&info as *const FILE_DISPOSITION_INFO).cast::<c_void>(),
        std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
      )
    }
    .map_err(|e| format!("failed marking {label} for atomic deletion on close: {e}"))
  }

  pub(super) fn read_regular_file_bounded(
    path: &Path,
    max_bytes: u64,
    label: &str,
  ) -> Result<Vec<u8>, String> {
    read_caller_owned_regular_file_bounded(
      path,
      None,
      super::PinnedAccessPolicy::Standard,
      max_bytes,
      label,
    )
  }

  pub(crate) fn read_caller_owned_regular_file_bounded(
    path: &Path,
    expected_owner_sid: Option<&str>,
    policy: super::PinnedAccessPolicy,
    max_bytes: u64,
    label: &str,
  ) -> Result<Vec<u8>, String> {
    validate_absolute_path_syntax(path, label)?;
    let Some(parent) = path.parent() else {
      return Err(format!(
        "{label} has no parent directory: {}",
        path.display()
      ));
    };
    if !PrivilegeEscalation::verify_non_reparse_directory_chain(parent) {
      return Err(format!(
        "{label} refuses symlink/reparse ancestor: {}",
        path.display()
      ));
    }

    use windows::Win32::Storage::FileSystem::FILE_GENERIC_READ;
    const READ_CONTROL_FLAG: u32 = 0x0002_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const READ_ATTRS_AND_CONTROL: u32 = 0x0002_0080;
    let verify_acl = expected_owner_sid.is_some() || policy != super::PinnedAccessPolicy::Standard;
    if verify_acl {
      let dir_handle = OpenOptions::new()
        .access_mode(READ_ATTRS_AND_CONTROL)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(parent)
        .map_err(|e| format!("cannot open {label} parent '{}': {e}", parent.display()))?;
      crate::comms::ipc_server::verify_windows_handle_owner_and_dacl_for_expected(
        windows::Win32::Foundation::HANDLE(dir_handle.as_raw_handle()),
        expected_owner_sid,
      )
      .map_err(|e| {
        format!(
          "unsafe {label} parent ownership/ACL '{}': {e}",
          parent.display()
        )
      })?;
    }

    let access = if verify_acl {
      FILE_GENERIC_READ.0 | READ_CONTROL_FLAG
    } else {
      FILE_GENERIC_READ.0
    };
    let file = OpenOptions::new()
      .access_mode(access)
      .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
      .open(path)
      .map_err(|e| format!("cannot open {label} '{}': {e}", path.display()))?;
    verify_handle_final_path(&file, path, label)?;
    if verify_acl {
      crate::comms::ipc_server::verify_windows_handle_owner_and_dacl_for_expected(
        windows::Win32::Foundation::HANDLE(file.as_raw_handle()),
        expected_owner_sid,
      )
      .map_err(|e| format!("refusing {label} '{}': {e}", path.display()))?;
    }

    let meta = file
      .metadata()
      .map_err(|e| format!("cannot stat {label} '{}': {e}", path.display()))?;
    if meta.len() > max_bytes {
      return Err(format!(
        "{label} '{}' exceeds maximum size ({max_bytes} bytes)",
        path.display()
      ));
    }

    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file
      .take(max_bytes + 1)
      .read_to_end(&mut buf)
      .map_err(|e| format!("failed reading {label} '{}': {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
      return Err(format!(
        "{label} '{}' grew past maximum size ({max_bytes} bytes)",
        path.display()
      ));
    }
    Ok(buf)
  }

  pub(crate) fn consume_pinned_private_file(
    path: &Path,
    expected_owner_sid: Option<&str>,
    max_bytes: u64,
    label: &str,
  ) -> Result<Vec<u8>, String> {
    validate_absolute_path_syntax(path, label)?;
    let Some(parent) = path.parent() else {
      return Err(format!(
        "{label} has no parent directory: {}",
        path.display()
      ));
    };
    if !PrivilegeEscalation::verify_non_reparse_directory_chain(parent) {
      return Err(format!(
        "{label} refuses symlink/reparse ancestor: {}",
        path.display()
      ));
    }

    use windows::Win32::Storage::FileSystem::{DELETE, FILE_GENERIC_READ};
    const READ_CONTROL_FLAG: u32 = 0x0002_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const READ_ATTRS_AND_CONTROL: u32 = 0x0002_0080;
    let dir_handle = OpenOptions::new()
      .access_mode(READ_ATTRS_AND_CONTROL)
      .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
      .open(parent)
      .map_err(|e| format!("cannot open {label} parent '{}': {e}", parent.display()))?;
    crate::comms::ipc_server::verify_windows_handle_owner_and_dacl_for_expected(
      windows::Win32::Foundation::HANDLE(dir_handle.as_raw_handle()),
      expected_owner_sid,
    )
    .map_err(|e| {
      format!(
        "unsafe {label} parent ownership/ACL '{}': {e}",
        parent.display()
      )
    })?;

    let file = OpenOptions::new()
      .access_mode(FILE_GENERIC_READ.0 | READ_CONTROL_FLAG | DELETE.0)
      .share_mode(0)
      .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
      .open(path)
      .map_err(|e| format!("cannot open {label} '{}': {e}", path.display()))?;
    verify_handle_final_path(&file, path, label)?;
    crate::comms::ipc_server::verify_windows_handle_owner_and_dacl_for_expected(
      windows::Win32::Foundation::HANDLE(file.as_raw_handle()),
      expected_owner_sid,
    )
    .map_err(|e| format!("refusing {label} '{}': {e}", path.display()))?;
    mark_handle_delete_on_close(&file, label)?;

    let meta = file
      .metadata()
      .map_err(|e| format!("cannot stat {label} '{}': {e}", path.display()))?;
    if meta.len() > max_bytes {
      return Err(format!(
        "{label} '{}' exceeds maximum size ({max_bytes} bytes)",
        path.display()
      ));
    }

    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file
      .take(max_bytes + 1)
      .read_to_end(&mut buf)
      .map_err(|e| format!("failed reading {label} '{}': {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
      return Err(format!(
        "{label} '{}' grew past maximum size ({max_bytes} bytes)",
        path.display()
      ));
    }
    Ok(buf)
  }

  pub(super) fn write_new_file_strict(
    path: &Path,
    bytes: &[u8],
    label: &str,
  ) -> Result<(), String> {
    validate_absolute_path_syntax(path, label)?;
    let Some(parent) = path.parent() else {
      return Err(format!(
        "{label} has no parent directory: {}",
        path.display()
      ));
    };
    if !PrivilegeEscalation::verify_non_reparse_directory_chain(parent) {
      return Err(format!(
        "{label} refuses symlink/reparse ancestor: {}",
        path.display()
      ));
    }

    use windows::Win32::Storage::FileSystem::{DELETE, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES};

    let mut file = OpenOptions::new()
      .create_new(true)
      .access_mode(FILE_GENERIC_WRITE.0 | FILE_READ_ATTRIBUTES.0 | DELETE.0)
      .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
      .open(path)
      .map_err(|e| format!("cannot create {label} '{}': {e}", path.display()))?;

    if let Err(err) = verify_handle_final_path(&file, path, label) {
      // Unlink strictly via the already-open handle (zero path re-resolution).
      let _ = mark_handle_delete_on_close(&file, label);
      return Err(err);
    }

    file
      .write_all(bytes)
      .and_then(|()| file.sync_all())
      .map_err(|e| format!("failed writing {label} '{}': {e}", path.display()))
  }

  /// Read the OS-authoritative owner SID string of an already-opened Windows
  /// directory/file handle via `GetSecurityInfo` + `ConvertSidToStringSidW`
  ///, mirroring Unix `staging_owner_uid` derivation.
  #[allow(unsafe_code)]
  fn read_handle_owner_sid(handle: windows::Win32::Foundation::HANDLE) -> Result<String, String> {
    use std::ffi::c_void;
    use windows::Win32::Foundation::{ERROR_SUCCESS, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
      ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT,
    };
    use windows::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};
    use windows::core::PWSTR;

    struct LocalFreeGuard(*mut c_void);
    impl Drop for LocalFreeGuard {
      fn drop(&mut self) {
        if !self.0.is_null() {
          // SAFETY: pointer was allocated by `GetSecurityInfo` or `ConvertSidToStringSidW`.
          let _ = unsafe { LocalFree(HLOCAL(self.0)) };
        }
      }
    }

    let mut owner_sid = PSID::default();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `handle` is an open Win32 directory handle with `READ_CONTROL` access.
    let err = unsafe {
      GetSecurityInfo(
        handle,
        SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION,
        Some(&mut owner_sid),
        None,
        None,
        None,
        Some(&mut sd),
      )
    };
    let _sd_guard = LocalFreeGuard(sd.0);
    if err != ERROR_SUCCESS {
      return Err(format!(
        "GetSecurityInfo failed on result output parent directory (error {})",
        err.0
      ));
    }

    let mut sid_wstr = PWSTR::null();
    // SAFETY: `owner_sid` points inside `sd`, kept alive by `_sd_guard`.
    unsafe { ConvertSidToStringSidW(owner_sid, &mut sid_wstr) }.map_err(|e| {
      format!("ConvertSidToStringSidW failed on result output parent directory: {e}")
    })?;
    let _sid_guard = LocalFreeGuard(sid_wstr.0.cast::<c_void>());
    // SAFETY: `sid_wstr` is a NUL-terminated UTF-16 string allocated by `ConvertSidToStringSidW`.
    unsafe { sid_wstr.to_string() }
      .map_err(|e| format!("invalid UTF-16 owner SID on result output parent directory: {e}"))
  }

  /// Verify that an already-opened directory handle is a non-reparse directory
  /// whose kernel-resolved final path matches `expected_dir`.
  #[allow(unsafe_code)]
  fn verify_dir_handle_final_path(
    dir_handle: &std::fs::File,
    expected_dir: &Path,
    label: &str,
  ) -> Result<(), String> {
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{FILE_NAME_NORMALIZED, GetFinalPathNameByHandleW};

    let meta = dir_handle.metadata().map_err(|e| {
      format!(
        "cannot stat {label} parent '{}': {e}",
        expected_dir.display()
      )
    })?;
    if !meta.file_type().is_dir() || is_symlink_or_reparse(&meta) {
      return Err(format!(
        "{label} parent '{}' is a reparse point or non-directory",
        expected_dir.display()
      ));
    }

    let handle = HANDLE(dir_handle.as_raw_handle());
    let mut buf = vec![0u16; 1024];
    // SAFETY: `handle` is borrowed from live `dir_handle`; `buf` has valid writable length.
    let len = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, FILE_NAME_NORMALIZED) };
    if len == 0 || (len as usize) >= buf.len() {
      return Err(format!(
        "GetFinalPathNameByHandleW failed for {label} parent '{}'",
        expected_dir.display()
      ));
    }
    let final_path = String::from_utf16_lossy(&buf[..len as usize]);
    let expected_norm = normalize_win_path(&expand_windows_long_path(expected_dir))
      .trim_end_matches('\\')
      .to_string();
    let final_norm = normalize_win_path(&final_path)
      .trim_end_matches('\\')
      .to_string();
    if final_norm != expected_norm {
      return Err(format!(
        "{label} parent path redirection detected (expected '{expected_norm}', kernel resolved '{final_norm}')"
      ));
    }
    Ok(())
  }

  /// Pre-validate `result_out` BEFORE executing a package on Windows and return
  /// the OS-authoritative owner SID string of the validated non-reparse staging
  /// parent directory handle.
  pub(in crate::agent::elevated_runner) fn prevalidate_result_out(
    path: &Path,
  ) -> Result<String, String> {
    validate_absolute_path_syntax(path, "result output")?;
    if !path
      .to_string_lossy()
      .to_ascii_lowercase()
      .ends_with(".json")
    {
      return Err("result output path must end with .json".into());
    }
    let Some(parent) = path.parent() else {
      return Err(format!(
        "result output has no parent directory: {}",
        path.display()
      ));
    };
    if !PrivilegeEscalation::verify_non_reparse_directory_chain(parent) {
      return Err(format!(
        "result output refuses symlink/reparse ancestor: {}",
        path.display()
      ));
    }

    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    // FILE_READ_ATTRIBUTES (0x0080) | READ_CONTROL (0x20000)
    const READ_ATTRS_AND_CONTROL: u32 = 0x0002_0080;
    let parent_dir = OpenOptions::new()
      .access_mode(READ_ATTRS_AND_CONTROL)
      .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
      .open(parent)
      .map_err(|e| {
        format!(
          "cannot open result output parent '{}': {e}",
          parent.display()
        )
      })?;
    verify_dir_handle_final_path(&parent_dir, parent, "result output")?;
    let raw_owner_sid = read_handle_owner_sid(windows::Win32::Foundation::HANDLE(
      parent_dir.as_raw_handle(),
    ))?;
    // Elevated Windows Administrators create directories with `TokenOwner`
    // set to `BUILTIN\Administrators` (`S-1-5-32-544`) while `TokenUser`
    // (used by `canonical_caller_id_current()` and private DACL ACEs) is the
    // real user SID (`S-1-5-21-...`). Standard non-admin users cannot create
    // objects owned by `S-1-5-32-544` or `S-1-5-18`.
    let owner_sid = if raw_owner_sid == "S-1-5-32-544" || raw_owner_sid == "S-1-5-18" {
      PrivilegeEscalation::current_user_sid().unwrap_or(raw_owner_sid)
    } else {
      raw_owner_sid
    };

    if std::fs::symlink_metadata(path).is_ok() {
      return Err(format!(
        "refusing pre-existing result output path '{}'",
        path.display()
      ));
    }
    Ok(owner_sid)
  }
}

pub(super) fn read_regular_file_bounded(
  path: &Path,
  max_bytes: u64,
  label: &str,
) -> Result<Vec<u8>, String> {
  #[cfg(unix)]
  {
    unix_pinned::read_regular_file_bounded(path, max_bytes, label)
  }
  #[cfg(windows)]
  {
    windows_pinned::read_regular_file_bounded(path, max_bytes, label)
  }
  #[cfg(not(any(unix, windows)))]
  {
    let _ = (path, max_bytes, label);
    Err("platform does not support pinned file reads".into())
  }
}

pub(crate) fn write_new_file_strict(path: &Path, bytes: &[u8], label: &str) -> Result<(), String> {
  #[cfg(unix)]
  {
    unix_pinned::write_new_file_strict(path, bytes, label)
  }
  #[cfg(windows)]
  {
    windows_pinned::write_new_file_strict(path, bytes, label)
  }
  #[cfg(not(any(unix, windows)))]
  {
    let _ = (path, bytes, label);
    Err("platform does not support pinned file writes".into())
  }
}

pub(crate) fn consume_pinned_private_file(
  path: &Path,
  #[cfg(unix)] expected_owner_uid: Option<libc::uid_t>,
  #[cfg(windows)] expected_owner_sid: Option<&str>,
  max_bytes: u64,
  label: &str,
) -> Result<Vec<u8>, String> {
  #[cfg(unix)]
  {
    unix_pinned::consume_pinned_private_file(path, expected_owner_uid, max_bytes, label)
  }
  #[cfg(windows)]
  {
    windows_pinned::consume_pinned_private_file(path, expected_owner_sid, max_bytes, label)
  }
  #[cfg(not(any(unix, windows)))]
  {
    let _ = (path, max_bytes, label);
    Err("platform does not support pinned private file consumption".into())
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PinnedAccessPolicy {
  Standard,
  NoGroupWorldWrite,
  #[allow(dead_code)]
  Private0600,
}

pub(crate) fn read_caller_owned_regular_file_bounded(
  path: &Path,
  #[cfg(unix)] expected_owner_uid: Option<libc::uid_t>,
  #[cfg(windows)] expected_owner_sid: Option<&str>,
  policy: PinnedAccessPolicy,
  max_bytes: u64,
  label: &str,
) -> Result<Vec<u8>, String> {
  #[cfg(unix)]
  {
    unix_pinned::read_caller_owned_regular_file_bounded(
      path,
      expected_owner_uid,
      policy,
      max_bytes,
      label,
    )
  }
  #[cfg(windows)]
  {
    windows_pinned::read_caller_owned_regular_file_bounded(
      path,
      expected_owner_sid,
      policy,
      max_bytes,
      label,
    )
  }
  #[cfg(not(any(unix, windows)))]
  {
    let _ = (path, policy, max_bytes, label);
    Err("platform does not support pinned file reads".into())
  }
}
