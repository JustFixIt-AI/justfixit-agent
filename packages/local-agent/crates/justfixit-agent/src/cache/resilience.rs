//! Endpoint content resilience primitives (ADR-018):
//!
//! 1. Anti-rollback sequence & `expires_at` freshness validation
//! 2. Staged rollout ring (`canary` -> `early_access` -> `production`) &
//!    deterministic SHA-256 percentage cohort bucketing with persistent device ID
//! 3. Signed remote kill-switch persistence & fail-closed offline enforcement
//! 4. Atomic A/B generation store (`slot-a` / `slot-b`) with crash-loop
//!    Last-Known-Good (LKG) automatic rollback & poison-sequence quarantine
//! 5. Signed, verify-before-decompress `.jfxsig.gz` signature pack loader with
//!    strict compressed & decompressed size bounds (gzip-bomb defense)

use super::catalog::{
  Catalog, CatalogSecurityError, KillSwitch, RolloutPolicy, RolloutRing, verify_catalog_signature,
  verify_domain_separated_signature,
};
use chrono::{DateTime, Utc};
use flate2::Compression;
use flate2::bufread::GzDecoder;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashSet};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

// ---------------------------------------------------------------------------
// Constants & Limits
// ---------------------------------------------------------------------------

/// Default consecutive unconfirmed boot failures before automatically reverting
/// from the active generation slot back to the Last-Known-Good (LKG) slot.
pub const DEFAULT_MAX_BOOT_FAILURES: u32 = 3;

/// Upper bound on `max_boot_failures` accepted from `CatalogPolicyConfig`.
pub const MAX_BOOT_FAILURES_LIMIT: u32 = 10;

/// Maximum additional rotation keys permitted in `CatalogPolicyConfig`.
const MAX_POLICY_ROTATION_KEYS: usize = 8;

/// Filename for the tamper-hardened machine catalog policy file.
pub const CATALOG_POLICY_FILE: &str = "catalog-policy.json";

/// Minimum continuous healthy uptime after a runtime A/B promotion before
/// `run_sync_loop` confirms the active generation as LKG without requiring
/// a daemon restart (10 minutes).
pub const DEFAULT_RUNTIME_CONFIRM_SOAK: std::time::Duration = std::time::Duration::from_secs(600);

/// Maximum quarantined sequences persisted in `generations/state.json`.
const MAX_QUARANTINED_SEQUENCES: usize = 64;

/// Maximum JSON state file size for `kill_switch.json`, `state.json`, `device-id` (1 MiB).
/// Maximum state/kill-switch/policy JSON file size read from disk (1 MiB).
pub(crate) const MAX_STATE_FILE_BYTES: u64 = 1024 * 1024;

/// Domain-separation prefix signed immediately ahead of raw compressed
/// `.jfxsig.gz` bytes so signature-pack signatures can never collide with
/// `catalog.json` or JFX packages under the shared Ed25519 root key.
pub const SIGPACK_SIG_DOMAIN: &[u8] = b"justfixit-sigpack-v1\n";

/// Maximum compressed bytes accepted for a `.jfxsig.gz` signature pack (4 MiB).
pub const MAX_COMPRESSED_PACK_BYTES: usize = 4 * 1024 * 1024;

/// Maximum decompressed bytes accepted for a `.jfxsig.gz` signature pack (16 MiB).
pub const MAX_DECOMPRESSED_PACK_BYTES: usize = 16 * 1024 * 1024;

/// Maximum rules permitted inside a single signature pack.
pub const MAX_SIGNATURE_RULES: usize = 10_000;

/// Filename for the persisted verified kill switch under `<base_dir>/cache/`.
pub const KILL_SWITCH_FILE: &str = "kill_switch.json";

/// Filename for the persistent per-endpoint cohort identifier under `<base_dir>/`.
pub const DEVICE_ID_FILE: &str = "device-id";

static RESILIENCE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------------
// Error Type
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum ResilienceError {
  #[error("IO error: {0}")]
  Io(#[from] std::io::Error),

  #[error("JSON error: {0}")]
  Json(#[from] serde_json::Error),

  #[error("catalog security error: {0}")]
  Security(#[from] CatalogSecurityError),

  #[error(
    "cannot overwrite LKG slot while active generation {active_slot:?} (seq {active_sequence}) is unconfirmed"
  )]
  UnconfirmedGeneration {
    active_slot: GenerationSlot,
    active_sequence: u64,
  },

  #[error("signature pack exceeds maximum compressed size ({actual} > {max})")]
  CompressedPackTooLarge { actual: usize, max: usize },

  #[error("signature pack exceeds maximum decompressed size (> {max} bytes)")]
  DecompressedPackTooLarge { max: usize },

  #[error("signature pack hash mismatch: expected {expected}, got {actual}")]
  PackHashMismatch { expected: String, actual: String },

  #[error("invalid signature pack schema: {0}")]
  InvalidPackSchema(String),

  #[error("refusing to traverse or write symlink at {0}")]
  SymlinkRejected(String),

  #[error("state file exceeds maximum allowed size ({max} bytes)")]
  StateFileTooLarge { max: u64 },

  #[error("invalid catalog policy configuration: {0}")]
  InvalidPolicy(String),
}

// ---------------------------------------------------------------------------
// 1. Freshness & Anti-Rollback Validation
// ---------------------------------------------------------------------------

/// Enforce monotonic anti-rollback sequence number, quarantine check, and
/// `expires_at` freshness deadline against `now`.
pub fn validate_catalog_freshness_and_sequence(
  catalog: &Catalog,
  last_accepted_sequence: u64,
  quarantined_sequences: &[u64],
  now: DateTime<Utc>,
) -> Result<(), CatalogSecurityError> {
  if catalog.sequence > 0 && quarantined_sequences.contains(&catalog.sequence) {
    return Err(CatalogSecurityError::QuarantinedSequence {
      sequence: catalog.sequence,
    });
  }

  if last_accepted_sequence > 0 && catalog.sequence < last_accepted_sequence {
    return Err(CatalogSecurityError::RollbackRejected {
      received: catalog.sequence,
      last_accepted: last_accepted_sequence,
    });
  }

  if let Some(expires_raw) = &catalog.expires_at {
    let parsed = DateTime::parse_from_rfc3339(expires_raw)
      .map_err(|e| CatalogSecurityError::InvalidExpiration(e.to_string()))?
      .with_timezone(&Utc);
    if now > parsed {
      return Err(CatalogSecurityError::CatalogExpired {
        expires_at: expires_raw.clone(),
      });
    }
  }

  Ok(())
}

// ---------------------------------------------------------------------------
// 2. Rollout Ring & Deterministic Cohort Bucketing
// ---------------------------------------------------------------------------

/// Compute a deterministic cohort bucket `0..100` for `(device_id, sequence)`.
pub fn cohort_bucket(device_id: &str, sequence: u64) -> u8 {
  let mut hasher = Sha256::new();
  hasher.update(device_id.as_bytes());
  hasher.update(b":");
  hasher.update(sequence.to_string().as_bytes());
  let digest = hasher.finalize();
  let sample = u16::from_be_bytes([digest[0], digest[1]]);
  (sample % 100) as u8
}

/// Returns `true` if an endpoint subscribed to `device_ring` with stable
/// identifier `device_id` is eligible to adopt a catalog with `policy` at
/// `sequence`.
///
/// Ring ordering: `Canary < EarlyAccess < Production`.
/// A `Production` device rejects `Canary` and `EarlyAccess` catalogs;
/// a `Canary` device accepts all rings.
pub fn should_accept_rollout(
  policy: &RolloutPolicy,
  device_ring: RolloutRing,
  device_id: &str,
  sequence: u64,
) -> bool {
  if policy.ring < device_ring {
    return false;
  }
  if policy.percentage == 0 {
    return false;
  }
  if policy.percentage >= 100 {
    return true;
  }
  cohort_bucket(device_id, sequence) < policy.percentage
}

/// Load or generate and persist a stable per-endpoint UUID under
/// `<base_dir>/device-id` so percentage rollouts bucket devices uniformly
/// instead of collapsing every machine onto one constant string.
pub fn load_or_create_device_id(base_dir: &Path) -> Result<String, ResilienceError> {
  ensure_safe_dir(base_dir)?;
  let path = base_dir.join(DEVICE_ID_FILE);
  if let Some(raw) = read_regular_file_if_present(base_dir, &path, 256)? {
    if let Ok(s) = std::str::from_utf8(&raw) {
      let trimmed = s.trim();
      if !trimmed.is_empty() {
        return Ok(trimmed.to_string());
      }
    }
  }
  let generated = uuid::Uuid::new_v4().to_string();
  atomic_write_checked(&path, format!("{generated}\n").as_bytes())?;
  Ok(generated)
}

// ---------------------------------------------------------------------------
// 3. Symlink-Safe Atomic File Helpers & Kill Switch Persistence
// ---------------------------------------------------------------------------

/// Returns `true` if `meta` represents a symlink (all platforms) or an NTFS
/// reparse point / junction on Windows (`FILE_ATTRIBUTE_REPARSE_POINT`).
fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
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

/// On macOS, rewrite Apple's SIP-protected top-level root symlinks (`/var`,
/// `/tmp`, `/etc`) to their canonical `/private/...` directories before strict
/// component-by-component ancestor validation (matches `elevated_runner::pinned_io`).
#[cfg(target_os = "macos")]
fn normalize_macos_firmlinks(path: &Path) -> PathBuf {
  for (alias, real) in [
    ("/var", "/private/var"),
    ("/tmp", "/private/tmp"),
    ("/etc", "/private/etc"),
  ] {
    if path == Path::new(alias) {
      return PathBuf::from(real);
    }
    if let Ok(rest) = path.strip_prefix(alias) {
      return Path::new(real).join(rest);
    }
  }
  path.to_path_buf()
}

#[cfg(not(target_os = "macos"))]
fn normalize_macos_firmlinks(path: &Path) -> PathBuf {
  path.to_path_buf()
}

/// Reject a symlink or Windows reparse point (including dangling symlinks!) via
/// `symlink_metadata`.
fn reject_if_symlink(path: &Path) -> Result<(), ResilienceError> {
  match std::fs::symlink_metadata(path) {
    Ok(meta) => {
      if is_symlink_or_reparse(&meta) {
        return Err(ResilienceError::SymlinkRejected(path.display().to_string()));
      }
      Ok(())
    }
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
    Err(e) => Err(ResilienceError::Io(e)),
  }
}

/// Walk every existing ancestor component of `norm_dir` (already normalized via
/// [`normalize_macos_firmlinks`]) from filesystem root down, rejecting `..`,
/// symlinks/reparse points, and non-directories.
///
/// Returns `Ok(true)` if the entire directory chain exists and is safe, or
/// `Ok(false)` if any component is absent (`NotFound`).
#[cfg(not(unix))]
fn validate_existing_dir_chain(norm_dir: &Path) -> Result<bool, ResilienceError> {
  let mut cur = PathBuf::new();
  for comp in norm_dir.components() {
    match comp {
      Component::Prefix(p) => {
        cur.push(p.as_os_str());
        continue;
      }
      Component::RootDir => {
        cur.push(comp.as_os_str());
        continue;
      }
      Component::CurDir => continue,
      Component::ParentDir => {
        return Err(ResilienceError::Io(std::io::Error::new(
          std::io::ErrorKind::InvalidInput,
          "parent directory traversal '..' rejected in state path",
        )));
      }
      Component::Normal(seg) => {
        cur.push(seg);
      }
    }
    match std::fs::symlink_metadata(&cur) {
      Ok(meta) => {
        if is_symlink_or_reparse(&meta) {
          return Err(ResilienceError::SymlinkRejected(cur.display().to_string()));
        }
        if !meta.file_type().is_dir() {
          return Err(ResilienceError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("expected directory at {}", cur.display()),
          )));
        }
      }
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
      Err(e) => return Err(ResilienceError::Io(e)),
    }
  }
  Ok(true)
}

/// Verify that `root` and every directory segment under `root` up to `dir`
/// are real non-reparse directories (never symlinks), creating missing child
/// segments one by one safely.
pub(crate) fn ensure_safe_dir_under(root: &Path, dir: &Path) -> Result<(), ResilienceError> {
  let norm_root = normalize_macos_firmlinks(root);
  let norm_dir = normalize_macos_firmlinks(dir);
  ensure_safe_dir(&norm_root)?;
  let rel = norm_dir.strip_prefix(&norm_root).map_err(|_| {
    ResilienceError::Io(std::io::Error::new(
      std::io::ErrorKind::InvalidInput,
      "target path escapes root directory",
    ))
  })?;
  let mut cur = norm_root;
  for comp in rel.components() {
    let Component::Normal(seg) = comp else {
      return Err(ResilienceError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "invalid non-normal component in path",
      )));
    };
    cur.push(seg);
    match std::fs::symlink_metadata(&cur) {
      Ok(meta) => {
        if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
          return Err(ResilienceError::SymlinkRejected(cur.display().to_string()));
        }
      }
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => match std::fs::create_dir(&cur) {
        Ok(()) => {}
        Err(ce) if ce.kind() == std::io::ErrorKind::AlreadyExists => {
          let meta = std::fs::symlink_metadata(&cur)?;
          if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
            return Err(ResilienceError::SymlinkRejected(cur.display().to_string()));
          }
        }
        Err(ce) => return Err(ResilienceError::Io(ce)),
      },
      Err(e) => return Err(ResilienceError::Io(e)),
    }
  }
  Ok(())
}

/// Ensure `dir` exists and that EVERY existing ancestor component as well as
/// `dir` itself is a real non-reparse directory (never a symlink/junction),
/// creating missing segments one by one safely.
pub(crate) fn ensure_safe_dir(dir: &Path) -> Result<(), ResilienceError> {
  let norm_dir = normalize_macos_firmlinks(dir);
  let mut cur = PathBuf::new();
  for comp in norm_dir.components() {
    match comp {
      Component::Prefix(p) => {
        cur.push(p.as_os_str());
        continue;
      }
      Component::RootDir => {
        cur.push(comp.as_os_str());
        continue;
      }
      Component::CurDir => continue,
      Component::ParentDir => {
        return Err(ResilienceError::Io(std::io::Error::new(
          std::io::ErrorKind::InvalidInput,
          "parent directory traversal '..' rejected in state path",
        )));
      }
      Component::Normal(seg) => {
        cur.push(seg);
      }
    }
    match std::fs::symlink_metadata(&cur) {
      Ok(meta) => {
        if is_symlink_or_reparse(&meta) {
          return Err(ResilienceError::SymlinkRejected(cur.display().to_string()));
        }
        if !meta.file_type().is_dir() {
          return Err(ResilienceError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("expected directory at {}", cur.display()),
          )));
        }
      }
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => match std::fs::create_dir(&cur) {
        Ok(()) => {}
        Err(ce) if ce.kind() == std::io::ErrorKind::AlreadyExists => {
          let meta = std::fs::symlink_metadata(&cur)?;
          if is_symlink_or_reparse(&meta) {
            return Err(ResilienceError::SymlinkRejected(cur.display().to_string()));
          }
          if !meta.file_type().is_dir() {
            return Err(ResilienceError::Io(std::io::Error::new(
              std::io::ErrorKind::InvalidInput,
              format!("expected directory at {}", cur.display()),
            )));
          }
        }
        Err(ce) => return Err(ResilienceError::Io(ce)),
      },
      Err(e) => return Err(ResilienceError::Io(e)),
    }
  }
  reject_if_symlink(&norm_dir)?;
  Ok(())
}

/// Zero-TOCTOU Unix pinned `openat` regular-file read.
///
/// Walks EVERY directory component from `/` using
/// `openat(dirfd, seg, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` and
/// opens the leaf via `openat(parent_fd, leaf, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)`
/// followed by `fstat` regular-file verification. Returns `Ok(None)` ONLY when
/// an ancestor or leaf truly does not exist (`ENOENT`); symlinks (including
/// dangling symlinks), FIFOs, devices, directories, and oversized files fail closed.
#[cfg(unix)]
#[allow(unsafe_code)]
fn read_regular_file_if_present_unix(
  root: &Path,
  path: &Path,
  max_bytes: u64,
) -> Result<Option<Vec<u8>>, ResilienceError> {
  use std::ffi::CString;
  use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
  use std::os::unix::ffi::OsStrExt;

  let cwd = if root.is_absolute() && path.is_absolute() {
    None
  } else {
    Some(std::env::current_dir()?)
  };
  let abs_root = match (&cwd, root.is_absolute()) {
    (_, true) => root.to_path_buf(),
    (Some(base), false) => base.join(root),
    (None, false) => unreachable!(),
  };
  let abs_path = match (&cwd, path.is_absolute()) {
    (_, true) => path.to_path_buf(),
    (Some(base), false) => base.join(path),
    (None, false) => unreachable!(),
  };

  let norm_root = normalize_macos_firmlinks(&abs_root);
  let norm_path = normalize_macos_firmlinks(&abs_path);

  // Reject `..` anywhere in the input paths and require `path` strictly within `root`.
  if norm_root
    .components()
    .any(|c| matches!(c, Component::ParentDir))
    || norm_path
      .components()
      .any(|c| matches!(c, Component::ParentDir))
  {
    return Err(ResilienceError::Io(std::io::Error::new(
      std::io::ErrorKind::InvalidInput,
      "parent directory traversal '..' rejected in state path",
    )));
  }

  let rel = norm_path.strip_prefix(&norm_root).map_err(|_| {
    ResilienceError::Io(std::io::Error::new(
      std::io::ErrorKind::InvalidInput,
      "target path escapes root directory",
    ))
  })?;
  let rel_comps: Vec<_> = rel.components().collect();
  if rel_comps.is_empty() {
    return Err(ResilienceError::Io(std::io::Error::new(
      std::io::ErrorKind::InvalidInput,
      "refusing to read directory as regular state file",
    )));
  }
  for comp in &rel_comps {
    if !matches!(comp, Component::Normal(_)) {
      return Err(ResilienceError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "invalid non-normal component in state path",
      )));
    }
  }

  let parent = norm_path.parent().ok_or_else(|| {
    ResilienceError::Io(std::io::Error::new(
      std::io::ErrorKind::InvalidInput,
      "state path has no parent directory",
    ))
  })?;
  let leaf = norm_path.file_name().ok_or_else(|| {
    ResilienceError::Io(std::io::Error::new(
      std::io::ErrorKind::InvalidInput,
      "state path has no file name",
    ))
  })?;
  let leaf_c = CString::new(leaf.as_bytes()).map_err(|_| {
    ResilienceError::Io(std::io::Error::new(
      std::io::ErrorKind::InvalidInput,
      "state file name contains interior NUL",
    ))
  })?;

  let root_c = CString::new("/").map_err(|_| {
    ResilienceError::Io(std::io::Error::new(
      std::io::ErrorKind::InvalidInput,
      "invalid root directory",
    ))
  })?;
  let dir_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
  // SAFETY: `root_c` is a valid NUL-terminated C string.
  let root_fd = unsafe { libc::open(root_c.as_ptr(), dir_flags) };
  if root_fd < 0 {
    return Err(ResilienceError::Io(std::io::Error::last_os_error()));
  }
  // SAFETY: `root_fd` is a freshly opened valid file descriptor.
  let mut cur_fd = unsafe { OwnedFd::from_raw_fd(root_fd) };
  let mut walked = PathBuf::from("/");

  for comp in parent.components() {
    match comp {
      Component::RootDir | Component::CurDir => continue,
      Component::Normal(seg) => {
        walked.push(seg);
        let seg_c = CString::new(seg.as_bytes()).map_err(|_| {
          ResilienceError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "state ancestor component contains interior NUL",
          ))
        })?;
        // SAFETY: `cur_fd` is a valid open directory fd and `seg_c` is NUL-terminated.
        let next_fd = unsafe { libc::openat(cur_fd.as_raw_fd(), seg_c.as_ptr(), dir_flags) };
        if next_fd < 0 {
          let err = std::io::Error::last_os_error();
          if err.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
          }
          if err.raw_os_error() == Some(libc::ELOOP) {
            return Err(ResilienceError::SymlinkRejected(
              walked.display().to_string(),
            ));
          }
          if err.raw_os_error() == Some(libc::ENOTDIR) {
            // Distinguish symlinked intermediate components (which some kernels
            // report as ENOTDIR with O_DIRECTORY | O_NOFOLLOW) from non-dirs.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: `cur_fd` is open, `seg_c` is NUL-terminated, `st` is writable.
            let rc = unsafe {
              libc::fstatat(
                cur_fd.as_raw_fd(),
                seg_c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
              )
            };
            if rc == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
              return Err(ResilienceError::SymlinkRejected(
                walked.display().to_string(),
              ));
            }
            return Err(ResilienceError::Io(std::io::Error::new(
              std::io::ErrorKind::InvalidInput,
              format!("expected directory at {}", walked.display()),
            )));
          }
          return Err(ResilienceError::Io(err));
        }
        // SAFETY: `next_fd` is a freshly opened valid file descriptor.
        cur_fd = unsafe { OwnedFd::from_raw_fd(next_fd) };
      }
      _ => {
        return Err(ResilienceError::Io(std::io::Error::new(
          std::io::ErrorKind::InvalidInput,
          "unsupported path component in state path",
        )));
      }
    }
  }

  let leaf_flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
  // SAFETY: `cur_fd` is a pinned open directory fd and `leaf_c` is NUL-terminated.
  let raw_fd = unsafe { libc::openat(cur_fd.as_raw_fd(), leaf_c.as_ptr(), leaf_flags) };
  if raw_fd < 0 {
    let err = std::io::Error::last_os_error();
    if err.kind() == std::io::ErrorKind::NotFound {
      return Ok(None);
    }
    if err.raw_os_error() == Some(libc::ELOOP) {
      return Err(ResilienceError::SymlinkRejected(
        norm_path.display().to_string(),
      ));
    }
    return Err(ResilienceError::Io(err));
  }
  // SAFETY: `raw_fd` is a freshly opened valid file descriptor.
  let file = unsafe { std::fs::File::from_raw_fd(raw_fd) };

  let meta = file.metadata()?;
  if !meta.file_type().is_file() {
    return Err(ResilienceError::Io(std::io::Error::new(
      std::io::ErrorKind::InvalidInput,
      "refusing to read non-regular state file",
    )));
  }
  if meta.len() > max_bytes {
    return Err(ResilienceError::StateFileTooLarge { max: max_bytes });
  }

  let mut buf = Vec::with_capacity(meta.len().min(max_bytes) as usize);
  let mut limited = file.take(max_bytes.saturating_add(1));
  limited.read_to_end(&mut buf)?;
  if (buf.len() as u64) > max_bytes {
    return Err(ResilienceError::StateFileTooLarge { max: max_bytes });
  }
  Ok(Some(buf))
}

/// Read a regular file safely with full ancestor symlink/reparse rejection
/// (including dangling symlinks), zero-TOCTOU pinned `openat` walking on Unix
/// (`O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` + leaf `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`),
/// `FILE_FLAG_OPEN_REPARSE_POINT` + handle attribute verification on Windows,
/// and a strict `max_bytes` cap.
///
/// Returns `Ok(None)` ONLY when the path (or an ancestor under/including `root`)
/// truly does not exist (`NotFound`). Dangling symlinks, reparse points, FIFOs,
/// non-regular files, path escapes, and oversized files all return `Err`.
pub(crate) fn read_regular_file_if_present(
  root: &Path,
  path: &Path,
  max_bytes: u64,
) -> Result<Option<Vec<u8>>, ResilienceError> {
  #[cfg(unix)]
  {
    read_regular_file_if_present_unix(root, path, max_bytes)
  }
  #[cfg(not(unix))]
  {
    let norm_root = normalize_macos_firmlinks(root);
    let norm_path = normalize_macos_firmlinks(path);

    // 1. Validate EVERY existing ancestor of `root` and `root` itself.
    if !validate_existing_dir_chain(&norm_root)? {
      return Ok(None);
    }

    // 2. Require `path` to stay strictly within `root` and walk every component
    //    from `root` to `path`, rejecting symlinks/reparse points and non-regular
    //    leaf files BEFORE calling `open()`.
    let rel = norm_path.strip_prefix(&norm_root).map_err(|_| {
      ResilienceError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "target path escapes root directory",
      ))
    })?;
    let comps: Vec<_> = rel.components().collect();
    if comps.is_empty() {
      return Err(ResilienceError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "refusing to read directory as regular state file",
      )));
    }

    let mut cur = norm_root;
    for (idx, comp) in comps.iter().enumerate() {
      let Component::Normal(seg) = comp else {
        return Err(ResilienceError::Io(std::io::Error::new(
          std::io::ErrorKind::InvalidInput,
          "invalid non-normal component in state path",
        )));
      };
      cur.push(seg);
      let is_leaf = idx + 1 == comps.len();
      match std::fs::symlink_metadata(&cur) {
        Ok(meta) => {
          if is_symlink_or_reparse(&meta) {
            return Err(ResilienceError::SymlinkRejected(cur.display().to_string()));
          }
          if !is_leaf && !meta.file_type().is_dir() {
            return Err(ResilienceError::Io(std::io::Error::new(
              std::io::ErrorKind::InvalidInput,
              format!("expected directory at {}", cur.display()),
            )));
          }
          if is_leaf && !meta.file_type().is_file() {
            return Err(ResilienceError::Io(std::io::Error::new(
              std::io::ErrorKind::InvalidInput,
              "refusing to read non-regular state file",
            )));
          }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(ResilienceError::Io(e)),
      }
    }

    // 3. Open with OS-enforced non-following flags so a race-swapped reparse point
    //    cannot redirect the read.
    let mut opts = std::fs::OpenOptions::new();
    #[cfg(not(windows))]
    opts.read(true);
    #[cfg(windows)]
    {
      use std::os::windows::fs::OpenOptionsExt;
      // FILE_GENERIC_READ (0x0012_0089) = STANDARD_RIGHTS_READ | FILE_READ_DATA
      // | FILE_READ_ATTRIBUTES | FILE_READ_EA | SYNCHRONIZE.
      const FILE_GENERIC_READ: u32 = 0x0012_0089;
      const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
      opts
        .access_mode(FILE_GENERIC_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = match opts.open(&norm_path) {
      Ok(f) => f,
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
      Err(e) => return Err(ResilienceError::Io(e)),
    };

    // 4. Re-verify the opened handle itself (closes TOCTOU between metadata & open).
    let meta = file.metadata()?;
    #[cfg(windows)]
    {
      use std::os::windows::fs::MetadataExt;
      const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
      if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(ResilienceError::SymlinkRejected(
          norm_path.display().to_string(),
        ));
      }
    }
    if !meta.file_type().is_file() {
      return Err(ResilienceError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "refusing to read non-regular state file",
      )));
    }
    if meta.len() > max_bytes {
      return Err(ResilienceError::StateFileTooLarge { max: max_bytes });
    }

    let mut buf = Vec::with_capacity(meta.len().min(max_bytes) as usize);
    let mut limited = file.take(max_bytes.saturating_add(1));
    limited.read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
      return Err(ResilienceError::StateFileTooLarge { max: max_bytes });
    }
    Ok(Some(buf))
  }
}

/// Atomically write `data` to `path` (`create_new` tmp -> `sync_all` -> `rename`),
/// refusing symlinks on parent directories and the target file.
pub(crate) fn atomic_write_checked(path: &Path, data: &[u8]) -> Result<(), ResilienceError> {
  if let Some(parent) = path.parent() {
    ensure_safe_dir(parent)?;
  }
  reject_if_symlink(path)?;

  let seq = RESILIENCE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
  let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("state");
  let tmp_path = path.with_file_name(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));

  let mut opts = std::fs::OpenOptions::new();
  opts.write(true).create_new(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(0o600);
  }
  let mut file = opts.open(&tmp_path)?;
  if let Err(e) = file.write_all(data).and_then(|()| file.sync_all()) {
    drop(file);
    let _ = std::fs::remove_file(&tmp_path);
    return Err(ResilienceError::Io(e));
  }
  drop(file);

  if let Err(e) = std::fs::rename(&tmp_path, path) {
    let _ = std::fs::remove_file(&tmp_path);
    return Err(ResilienceError::Io(e));
  }
  Ok(())
}

/// Persist the verified kill switch state under `<cache_dir>/kill_switch.json`.
pub fn save_kill_switch(cache_dir: &Path, ks: &KillSwitch) -> Result<(), ResilienceError> {
  let bytes = serde_json::to_vec_pretty(ks)?;
  atomic_write_checked(&cache_dir.join(KILL_SWITCH_FILE), &bytes)
}

/// Load the last verified kill switch state from `<cache_dir>/kill_switch.json`.
///
/// Returns `Ok(KillSwitch::default())` ONLY if the file genuinely does not
/// exist. Symlinks (including dangling symlinks), oversized files, I/O errors,
/// and corrupt JSON all return `Err` so callers fail closed.
pub fn load_kill_switch(cache_dir: &Path) -> Result<KillSwitch, ResilienceError> {
  let path = cache_dir.join(KILL_SWITCH_FILE);
  let Some(bytes) = read_regular_file_if_present(cache_dir, &path, MAX_STATE_FILE_BYTES)? else {
    return Ok(KillSwitch::default());
  };
  let ks: KillSwitch = serde_json::from_slice(&bytes)?;
  Ok(ks)
}

// ---------------------------------------------------------------------------
// 4. Atomic A/B Generations + Crash-Loop LKG Watchdog
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GenerationSlot {
  A,
  B,
}

impl GenerationSlot {
  pub fn other(self) -> Self {
    match self {
      Self::A => Self::B,
      Self::B => Self::A,
    }
  }

  pub fn dir_name(self) -> &'static str {
    match self {
      Self::A => "slot-a",
      Self::B => "slot-b",
    }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenerationState {
  pub active_slot: GenerationSlot,
  #[serde(default)]
  pub lkg_slot: Option<GenerationSlot>,
  #[serde(default)]
  pub active_sequence: u64,
  /// Highest cryptographically verified catalog sequence ever accepted
  /// (including `halt_catalog_sync: true` emergency kill-switch catalogs — P0-2).
  #[serde(default)]
  pub last_verified_sequence: u64,
  #[serde(default)]
  pub lkg_sequence: u64,
  #[serde(default)]
  pub pending_boot_count: u32,
  #[serde(default = "default_max_boot_failures")]
  pub max_boot_failures: u32,
  #[serde(default = "default_true")]
  pub last_known_good_confirmed: bool,
  #[serde(default)]
  pub quarantined_sequences: Vec<u64>,
  #[serde(default)]
  pub rollbacks: u64,
}

fn default_max_boot_failures() -> u32 {
  DEFAULT_MAX_BOOT_FAILURES
}

fn default_true() -> bool {
  true
}

impl Default for GenerationState {
  fn default() -> Self {
    Self {
      active_slot: GenerationSlot::A,
      lkg_slot: None,
      active_sequence: 0,
      last_verified_sequence: 0,
      lkg_sequence: 0,
      pending_boot_count: 0,
      max_boot_failures: DEFAULT_MAX_BOOT_FAILURES,
      last_known_good_confirmed: true,
      quarantined_sequences: Vec::new(),
      rollbacks: 0,
    }
  }
}

/// Outcome of the startup crash-loop watchdog check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupDecision {
  /// Continue booting with the currently active generation.
  ContinueActive { slot: GenerationSlot, sequence: u64 },
  /// Active generation exceeded `max_boot_failures`; automatically reverted to
  /// `to_slot` and quarantined `quarantined_sequence`.
  RolledBackToLkg {
    from_slot: GenerationSlot,
    to_slot: GenerationSlot,
    quarantined_sequence: u64,
    lkg_sequence: u64,
  },
}

/// Manages `<base_dir>/generations/{slot-a,slot-b,state.json}` with atomic A/B
/// slot promotion and automatic crash-loop rollback to Last-Known-Good (LKG).
pub struct GenerationStore {
  root_dir: PathBuf,
  state: GenerationState,
}

impl GenerationStore {
  /// Open or initialize the generation store under `<base_dir>/generations`.
  ///
  /// Fails closed on symlinks (including dangling symlinks on `state.json`),
  /// corrupt JSON, or oversized state files.
  pub fn open(base_dir: &Path) -> Result<Self, ResilienceError> {
    ensure_safe_dir(base_dir)?;
    let root_dir = base_dir.join("generations");
    ensure_safe_dir_under(base_dir, &root_dir)?;

    for slot in [GenerationSlot::A, GenerationSlot::B] {
      let slot_dir = root_dir.join(slot.dir_name());
      ensure_safe_dir_under(&root_dir, &slot_dir)?;
    }

    let state_path = root_dir.join("state.json");
    let state = match read_regular_file_if_present(&root_dir, &state_path, MAX_STATE_FILE_BYTES)? {
      Some(raw) => serde_json::from_slice(&raw)?,
      None => GenerationState::default(),
    };

    Ok(Self { root_dir, state })
  }

  pub fn state(&self) -> &GenerationState {
    &self.state
  }

  /// Highest monotonic anti-rollback watermark across active and kill-switch
  /// verified catalogs.
  pub fn anti_rollback_watermark(&self) -> u64 {
    self
      .state
      .active_sequence
      .max(self.state.last_verified_sequence)
  }

  pub fn active_slot(&self) -> GenerationSlot {
    self.state.active_slot
  }

  pub fn staging_slot(&self) -> GenerationSlot {
    self.state.active_slot.other()
  }

  pub fn active_dir(&self) -> PathBuf {
    self.root_dir.join(self.state.active_slot.dir_name())
  }

  /// Active generation's self-contained package cache directory
  /// (`<base_dir>/generations/slot-{a,b}/cache`).
  pub fn active_cache_dir(&self) -> PathBuf {
    self.active_dir().join("cache")
  }

  /// Active generation's self-contained FTS5 JFX index
  /// (`<base_dir>/generations/slot-{a,b}/jfx-index.db`).
  pub fn active_index_path(&self) -> PathBuf {
    self.active_dir().join("jfx-index.db")
  }

  /// Active generation's verified signature-pack directory
  /// (`<base_dir>/generations/slot-{a,b}/signature-packs`).
  pub fn active_signature_packs_dir(&self) -> PathBuf {
    self.active_dir().join("signature-packs")
  }

  /// Returns `true` when a promoted signed generation (`active_sequence > 0`)
  /// has materialized its self-contained `<active_dir>/cache/catalog.json`
  /// without symlinks.
  pub fn has_active_content_slot(&self) -> bool {
    if self.state.active_sequence == 0 {
      return false;
    }
    let cache_dir = self.active_cache_dir();
    let catalog_path = cache_dir.join("catalog.json");
    let dir_ok = std::fs::symlink_metadata(&cache_dir)
      .map(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
      .unwrap_or(false);
    let file_ok = std::fs::symlink_metadata(&catalog_path)
      .map(|m| !m.file_type().is_symlink() && m.file_type().is_file())
      .unwrap_or(false);
    dir_ok && file_ok
  }

  /// Configure `max_boot_failures` within validated bounds (`1..=MAX_BOOT_FAILURES_LIMIT`).
  pub fn set_max_boot_failures(&mut self, max_failures: u32) -> Result<(), ResilienceError> {
    if !(1..=MAX_BOOT_FAILURES_LIMIT).contains(&max_failures) {
      return Err(ResilienceError::InvalidPolicy(format!(
        "max_boot_failures must be between 1 and {MAX_BOOT_FAILURES_LIMIT}, got {max_failures}"
      )));
    }
    if self.state.max_boot_failures != max_failures {
      self.state.max_boot_failures = max_failures;
      self.persist_state()?;
    }
    Ok(())
  }

  pub fn staging_dir(&self) -> PathBuf {
    self.root_dir.join(self.staging_slot().dir_name())
  }

  pub fn slot_dir(&self, slot: GenerationSlot) -> PathBuf {
    self.root_dir.join(slot.dir_name())
  }

  pub fn is_quarantined(&self, sequence: u64) -> bool {
    sequence > 0 && self.state.quarantined_sequences.contains(&sequence)
  }

  /// Record the sequence of a cryptographically verified catalog immediately
  /// upon accepting its kill switch (even when `halt_catalog_sync: true` or
  /// before package downloads finish), preventing replay of older signed
  /// catalogs that would clear revocations (P0-2).
  pub fn record_verified_sequence(&mut self, sequence: u64) -> Result<(), ResilienceError> {
    if sequence > self.state.last_verified_sequence {
      self.state.last_verified_sequence = sequence;
      self.persist_state()?;
    }
    Ok(())
  }

  /// Clear and recreate the inactive staging slot so a new generation can be
  /// staged cleanly without touching the live active slot.
  ///
  /// Fails closed if the current active generation is not yet confirmed healthy
  /// so the Last-Known-Good (`lkg_slot`) can NEVER be overwritten before the
  /// active generation proves it can boot cleanly (P1-1).
  pub fn prepare_staging_slot(&self) -> Result<PathBuf, ResilienceError> {
    if !self.state.last_known_good_confirmed {
      return Err(ResilienceError::UnconfirmedGeneration {
        active_slot: self.state.active_slot,
        active_sequence: self.state.active_sequence,
      });
    }
    let dir = self.staging_dir();
    reject_if_symlink(&dir)?;
    if std::fs::symlink_metadata(&dir).is_ok() {
      std::fs::remove_dir_all(&dir)?;
    }
    ensure_safe_dir_under(&self.root_dir, &dir)?;
    Ok(dir)
  }

  /// Atomically promote the inactive staging slot to active, demoting the
  /// previous confirmed active slot to Last-Known-Good (LKG).
  ///
  /// Refuses promotion while `!last_known_good_confirmed` so `lkg_slot` is
  /// never overwritten or aliased to `active_slot` (P1-1).
  pub fn promote_staging(&mut self, new_sequence: u64) -> Result<GenerationSlot, ResilienceError> {
    if !self.state.last_known_good_confirmed {
      return Err(ResilienceError::UnconfirmedGeneration {
        active_slot: self.state.active_slot,
        active_sequence: self.state.active_sequence,
      });
    }
    let old_active = self.state.active_slot;
    let old_seq = self.state.active_sequence;
    let new_active = old_active.other();

    self.state.lkg_slot = Some(old_active);
    self.state.lkg_sequence = old_seq;
    self.state.active_slot = new_active;
    self.state.active_sequence = new_sequence;
    self.state.last_verified_sequence = self.state.last_verified_sequence.max(new_sequence);
    self.state.pending_boot_count = 0;
    self.state.last_known_good_confirmed = false;

    self.persist_state()?;
    Ok(new_active)
  }

  /// Call at the start of agent initialization.
  ///
  /// While the current generation is unconfirmed (`!last_known_good_confirmed`),
  /// increments `pending_boot_count`. Once it reaches `max_boot_failures` (default 3)
  /// and a Last-Known-Good slot exists, atomically rolls back to LKG and
  /// quarantines the failed sequence so sync will never re-download it.
  pub fn record_startup_attempt(&mut self) -> Result<StartupDecision, ResilienceError> {
    if self.state.last_known_good_confirmed {
      return Ok(StartupDecision::ContinueActive {
        slot: self.state.active_slot,
        sequence: self.state.active_sequence,
      });
    }

    self.state.pending_boot_count = self.state.pending_boot_count.saturating_add(1);
    let threshold = self.state.max_boot_failures.max(1);

    if self.state.pending_boot_count >= threshold {
      if let Some(lkg) = self.state.lkg_slot {
        let failed_slot = self.state.active_slot;
        let failed_seq = self.state.active_sequence;
        let restored_seq = self.state.lkg_sequence;

        self.state.active_slot = lkg;
        self.state.active_sequence = restored_seq;
        // Keep `last_verified_sequence` strictly monotonic (`>= failed_seq`) on
        // LKG rollback so historical signed catalogs in `restored_seq..failed_seq-1`
        // cannot be replayed (nor clear a newer kill switch), while any newer
        // fixed release (`> last_verified_sequence`) can supersede the rollback.
        self.state.pending_boot_count = 0;
        self.state.last_known_good_confirmed = true;
        self.state.rollbacks = self.state.rollbacks.saturating_add(1);

        if failed_seq > 0 && !self.state.quarantined_sequences.contains(&failed_seq) {
          self.state.quarantined_sequences.push(failed_seq);
          if self.state.quarantined_sequences.len() > MAX_QUARANTINED_SEQUENCES {
            let excess = self.state.quarantined_sequences.len() - MAX_QUARANTINED_SEQUENCES;
            self.state.quarantined_sequences.drain(0..excess);
          }
        }

        self.persist_state()?;
        return Ok(StartupDecision::RolledBackToLkg {
          from_slot: failed_slot,
          to_slot: lkg,
          quarantined_sequence: failed_seq,
          lkg_sequence: restored_seq,
        });
      }
    }

    self.persist_state()?;
    Ok(StartupDecision::ContinueActive {
      slot: self.state.active_slot,
      sequence: self.state.active_sequence,
    })
  }

  /// Mark the active generation as healthy after initialization succeeds,
  /// resetting the crash-loop counter and promoting it to confirmed LKG.
  pub fn confirm_healthy_boot(&mut self) -> Result<(), ResilienceError> {
    self.state.last_known_good_confirmed = true;
    self.state.pending_boot_count = 0;
    self.persist_state()
  }

  /// Verify that a promoted active generation (`active_sequence > 0`) has
  /// intact, non-symlink, non-empty `cache/`, `cache/catalog.json`, and
  /// `jfx-index.db` (plus non-symlink `-wal`/`-shm` sidecars) and passes a
  /// strict read-only SQLite `PRAGMA quick_check` + schema check and catalog
  /// parse check.
  ///
  /// When `active_sequence == 0` (no promoted generation yet), returns `Ok(())`.
  pub fn verify_active_slot_integrity(&self) -> Result<(), ResilienceError> {
    if self.state.active_sequence == 0 {
      return Ok(());
    }
    let active_dir = self.active_dir();
    reject_if_symlink(&active_dir)?;
    let active_cache = self.active_cache_dir();
    let cache_meta = std::fs::symlink_metadata(&active_cache).map_err(|e| {
      ResilienceError::InvalidPolicy(format!(
        "active generation cache dir {} missing or unreadable: {e}",
        active_cache.display()
      ))
    })?;
    if cache_meta.file_type().is_symlink() || !cache_meta.file_type().is_dir() {
      return Err(ResilienceError::SymlinkRejected(
        active_cache.display().to_string(),
      ));
    }

    let catalog_path = active_cache.join("catalog.json");
    let cat_meta = std::fs::symlink_metadata(&catalog_path).map_err(|e| {
      ResilienceError::InvalidPolicy(format!(
        "active generation catalog.json {} missing or unreadable: {e}",
        catalog_path.display()
      ))
    })?;
    if cat_meta.file_type().is_symlink() {
      return Err(ResilienceError::SymlinkRejected(
        catalog_path.display().to_string(),
      ));
    }
    if !cat_meta.file_type().is_file() || cat_meta.len() == 0 {
      return Err(ResilienceError::InvalidPolicy(format!(
        "active generation catalog.json {} is not a non-empty regular file",
        catalog_path.display()
      )));
    }
    Catalog::load(&catalog_path).map_err(|e| {
      ResilienceError::InvalidPolicy(format!(
        "active generation catalog.json failed validation: {e}"
      ))
    })?;

    let index_path = self.active_index_path();
    for sidecar in [
      active_dir.join("jfx-index.db-wal"),
      active_dir.join("jfx-index.db-shm"),
    ] {
      reject_if_symlink(&sidecar)?;
    }
    let idx_meta = std::fs::symlink_metadata(&index_path).map_err(|e| {
      ResilienceError::InvalidPolicy(format!(
        "active generation index {} missing or unreadable: {e}",
        index_path.display()
      ))
    })?;
    if idx_meta.file_type().is_symlink() {
      return Err(ResilienceError::SymlinkRejected(
        index_path.display().to_string(),
      ));
    }
    if !idx_meta.file_type().is_file() || idx_meta.len() == 0 {
      return Err(ResilienceError::InvalidPolicy(format!(
        "active generation index {} is empty or not a regular file",
        index_path.display()
      )));
    }
    justfixit_rag::CorpusBuilder::verify_readonly_integrity(&index_path).map_err(|e| {
      ResilienceError::InvalidPolicy(format!(
        "active generation FTS5 index failed read-only integrity check: {e}"
      ))
    })?;

    let sig_packs_dir = self.active_signature_packs_dir();
    let sig_meta = std::fs::symlink_metadata(&sig_packs_dir).map_err(|e| {
      ResilienceError::InvalidPolicy(format!(
        "active generation signature-packs dir {} missing or unreadable: {e}",
        sig_packs_dir.display()
      ))
    })?;
    if sig_meta.file_type().is_symlink() || !sig_meta.file_type().is_dir() {
      return Err(ResilienceError::SymlinkRejected(
        sig_packs_dir.display().to_string(),
      ));
    }
    for entry in std::fs::read_dir(&sig_packs_dir)? {
      let entry = entry?;
      reject_if_symlink(&entry.path())?;
    }

    Ok(())
  }

  fn persist_state(&self) -> Result<(), ResilienceError> {
    let bytes = serde_json::to_vec_pretty(&self.state)?;
    atomic_write_checked(&self.root_dir.join("state.json"), &bytes)
  }
}

/// Resolve the active package cache directory for `base_dir`:
/// - When `active_sequence > 0`, validates that `<active_slot>/cache` and
///   `<active_slot>/cache/catalog.json` are real non-symlink entries and
///   returns `<active_slot>/cache`. **Fails closed** (`Err`) if the promoted
///   active slot is missing, empty, or symlinked (never downgrades silently to
///   stale legacy `<base_dir>/cache`).
/// - When `active_sequence == 0` (before the first promoted generation),
///   returns `<base_dir>/cache` after rejecting symlinks.
pub fn resolve_active_cache_dir(base_dir: &Path) -> Result<PathBuf, ResilienceError> {
  let store = GenerationStore::open(base_dir)?;
  if store.state().active_sequence > 0 {
    let active_dir = store.active_dir();
    reject_if_symlink(&active_dir)?;
    let active_cache = store.active_cache_dir();
    let dir_meta = std::fs::symlink_metadata(&active_cache).map_err(|e| {
      ResilienceError::InvalidPolicy(format!(
        "promoted active slot cache {} missing or unreadable: {e}",
        active_cache.display()
      ))
    })?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
      return Err(ResilienceError::SymlinkRejected(
        active_cache.display().to_string(),
      ));
    }
    let catalog_path = active_cache.join("catalog.json");
    let cat_meta = std::fs::symlink_metadata(&catalog_path).map_err(|e| {
      ResilienceError::InvalidPolicy(format!(
        "promoted active slot catalog {} missing or unreadable: {e}",
        catalog_path.display()
      ))
    })?;
    if cat_meta.file_type().is_symlink() {
      return Err(ResilienceError::SymlinkRejected(
        catalog_path.display().to_string(),
      ));
    }
    if !cat_meta.file_type().is_file() || cat_meta.len() == 0 {
      return Err(ResilienceError::InvalidPolicy(format!(
        "promoted active slot catalog {} is empty or not a regular file",
        catalog_path.display()
      )));
    }
    return Ok(active_cache);
  }
  let legacy = base_dir.join("cache");
  reject_if_symlink(&legacy)?;
  Ok(legacy)
}

/// Resolve the active JFX FTS5 index path for `base_dir`:
/// - When `active_sequence > 0`, validates that `<active_slot>/jfx-index.db`
///   is a non-empty regular non-symlink file and that `-wal`/`-shm` sidecars
///   are not symlinks. **Fails closed** (`Err`) if broken or symlinked (never
///   downgrades silently to stale legacy `<base_dir>/jfx-index.db`).
/// - When `active_sequence == 0`, returns `<base_dir>/jfx-index.db` after
///   rejecting symlinks on the DB and WAL/SHM sidecars.
pub fn resolve_active_index_path(base_dir: &Path) -> Result<PathBuf, ResilienceError> {
  let store = GenerationStore::open(base_dir)?;
  if store.state().active_sequence > 0 {
    let active_dir = store.active_dir();
    reject_if_symlink(&active_dir)?;
    for sidecar in [
      active_dir.join("jfx-index.db-wal"),
      active_dir.join("jfx-index.db-shm"),
    ] {
      reject_if_symlink(&sidecar)?;
    }
    let slot_idx = store.active_index_path();
    let idx_meta = std::fs::symlink_metadata(&slot_idx).map_err(|e| {
      ResilienceError::InvalidPolicy(format!(
        "promoted active slot index {} missing or unreadable: {e}",
        slot_idx.display()
      ))
    })?;
    if idx_meta.file_type().is_symlink() {
      return Err(ResilienceError::SymlinkRejected(
        slot_idx.display().to_string(),
      ));
    }
    if !idx_meta.file_type().is_file() || idx_meta.len() == 0 {
      return Err(ResilienceError::InvalidPolicy(format!(
        "promoted active slot index {} is empty or not a regular file",
        slot_idx.display()
      )));
    }
    return Ok(slot_idx);
  }
  let legacy = base_dir.join("jfx-index.db");
  reject_if_symlink(&legacy)?;
  reject_if_symlink(&base_dir.join("jfx-index.db-wal"))?;
  reject_if_symlink(&base_dir.join("jfx-index.db-shm"))?;
  Ok(legacy)
}

/// Confirm a runtime-promoted active generation as LKG inside a long-running
/// daemon once it has soaked cleanly without startup failures (`pending_boot_count == 0`)
/// for at least `min_soak` and passes [`GenerationStore::verify_active_slot_integrity`].
///
/// Returns `Ok(true)` if the generation transitioned from unconfirmed to confirmed LKG,
/// or `Ok(false)` if already confirmed, still soaking, or awaiting startup confirmation.
pub fn confirm_runtime_soak_if_healthy(
  base_dir: &Path,
  elapsed_since_promotion: std::time::Duration,
  min_soak: std::time::Duration,
) -> Result<bool, ResilienceError> {
  let mut store = GenerationStore::open(base_dir)?;
  if store.state().last_known_good_confirmed
    || store.state().pending_boot_count > 0
    || elapsed_since_promotion < min_soak
  {
    return Ok(false);
  }
  store.verify_active_slot_integrity()?;
  store.confirm_healthy_boot()?;
  Ok(true)
}

// ---------------------------------------------------------------------------
// 4b. Tamper-Hardened Machine Catalog Policy Configuration (ADR-018 Phase 2)
// ---------------------------------------------------------------------------

/// Default `require_signed_catalog` policy for the current build profile:
/// - `true` in production release builds (`!debug_assertions && !test && !feature="dev"`)
/// - `false` in debug/test/dev builds unless explicitly enabled
pub const fn default_require_signed_catalog() -> bool {
  default_require_signed_catalog_for_release(!cfg!(any(debug_assertions, test, feature = "dev")))
}

/// Pure helper allowing deterministic unit tests to verify release-vs-dev defaults.
pub const fn default_require_signed_catalog_for_release(is_release_prod: bool) -> bool {
  is_release_prod
}

const fn default_policy_max_boot_failures() -> u32 {
  DEFAULT_MAX_BOOT_FAILURES
}

/// Typed, validated catalog resilience policy loaded from a root/admin-owned
/// machine configuration file (never untrusted user process environment vars).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogPolicyConfig {
  /// Target rollout ring for this endpoint (default: `RolloutRing::Production`).
  #[serde(default)]
  pub rollout_ring: RolloutRing,
  /// Require detached catalog signature verification (fail closed if absent).
  /// Defaults to `true` in production release builds.
  #[serde(default = "default_require_signed_catalog")]
  pub require_signed_catalog: bool,
  /// Maximum consecutive unconfirmed boot crashes before automatic LKG rollback (`1..=10`).
  #[serde(default = "default_policy_max_boot_failures")]
  pub max_boot_failures: u32,
  /// Optional additional Ed25519 verifying keys (64-char hex) for key rotation.
  #[serde(default)]
  pub rotation_public_keys: Vec<String>,
  /// Optional trusted hybrid v2 (`ML-DSA-87 + ECDSA P-384 / SHA-384`) public keys (`ADR-019`).
  #[serde(default)]
  pub hybrid_v2_public_keys: Vec<justfixit_jfx::HybridPublicKeyV2>,
  /// Optional explicit [`justfixit_jfx::SignatureVerificationPolicy`].
  ///
  /// When omitted (`None`), [`Self::effective_signature_policy`] defaults to
  /// `HybridV2Required` whenever `hybrid_v2_public_keys` is non-empty, and
  /// `DualTransition { require_v2_when_present: true }` otherwise.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub signature_policy: Option<justfixit_jfx::SignatureVerificationPolicy>,
  /// Optional administrator-pinned self-hosted catalog base URL (HTTPS-only in
  /// release builds, no embedded credentials). Must be paired with
  /// `self_hosted_public_key`.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub self_hosted_catalog_url: Option<String>,
  /// Optional administrator-pinned 64-char hex Ed25519 public key for
  /// `self_hosted_catalog_url`. Must be paired with `self_hosted_catalog_url`.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub self_hosted_public_key: Option<String>,
  /// Optional self-hosted Hybrid PQC v2 (`ML-DSA-87 + ECDSA P-384`) public keys
  /// used exclusively when `self_hosted_catalog_url` + `self_hosted_public_key`
  /// are configured. Kept isolated from official `hybrid_v2_public_keys`.
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub self_hosted_hybrid_v2_public_keys: Vec<justfixit_jfx::HybridPublicKeyV2>,
}

impl Default for CatalogPolicyConfig {
  fn default() -> Self {
    Self {
      rollout_ring: RolloutRing::Production,
      require_signed_catalog: default_require_signed_catalog(),
      max_boot_failures: DEFAULT_MAX_BOOT_FAILURES,
      rotation_public_keys: Vec::new(),
      hybrid_v2_public_keys: Vec::new(),
      signature_policy: None,
      self_hosted_catalog_url: None,
      self_hosted_public_key: None,
      self_hosted_hybrid_v2_public_keys: Vec::new(),
    }
  }
}

impl CatalogPolicyConfig {
  /// Strict fail-closed policy applied whenever the system policy file is
  /// unreadable, tampered with, world-writable, or fails validation.
  pub fn fail_closed_defaults() -> Self {
    Self {
      rollout_ring: RolloutRing::Production,
      require_signed_catalog: true,
      max_boot_failures: DEFAULT_MAX_BOOT_FAILURES,
      rotation_public_keys: Vec::new(),
      hybrid_v2_public_keys: Vec::new(),
      signature_policy: None,
      self_hosted_catalog_url: None,
      self_hosted_public_key: None,
      self_hosted_hybrid_v2_public_keys: Vec::new(),
    }
  }

  /// Validate and return the paired self-hosted catalog pin declared in this
  /// policy using explicit release/dev policy flags.
  pub fn self_hosted_catalog_config_with_policy(
    &self,
    allow_dev_http_loopback: bool,
    reject_demo_keys: bool,
  ) -> Result<Option<justfixit_jfx::SelfHostedCatalogConfig>, justfixit_jfx::SelfHostedCatalogError>
  {
    justfixit_jfx::validate_self_hosted_catalog_config_with_policy(
      self.self_hosted_catalog_url.as_deref(),
      self.self_hosted_public_key.as_deref(),
      allow_dev_http_loopback,
      reject_demo_keys,
    )
  }

  /// Validate and return the paired self-hosted catalog pin declared in this
  /// policy using the current build profile's release/debug rules.
  pub fn self_hosted_catalog_config(
    &self,
  ) -> Result<Option<justfixit_jfx::SelfHostedCatalogConfig>, justfixit_jfx::SelfHostedCatalogError>
  {
    let is_release_prod = !cfg!(any(debug_assertions, test));
    self.self_hosted_catalog_config_with_policy(!is_release_prod, is_release_prod)
  }

  /// Resolve the effective [`justfixit_jfx::SignatureVerificationPolicy`] for
  /// official catalog mode: uses explicit `signature_policy` when configured,
  /// otherwise defaults to `HybridV2Required` whenever `hybrid_v2_public_keys`
  /// is non-empty and `DualTransition { require_v2_when_present: true }` when empty.
  pub fn effective_signature_policy(&self) -> justfixit_jfx::SignatureVerificationPolicy {
    self.signature_policy.unwrap_or_else(|| {
      justfixit_jfx::SignatureVerificationPolicy::default_for_hybrid_keys(
        &self.hybrid_v2_public_keys,
      )
    })
  }

  /// Resolve the effective [`justfixit_jfx::SignatureVerificationPolicy`] for
  /// self-hosted catalog mode, isolated from official `hybrid_v2_public_keys`
  /// and official `signature_policy`.
  ///
  /// When `self_hosted_hybrid_v2_public_keys` is empty (standard Ed25519-only
  /// Cloud CE), returns `DualTransition { require_v2_when_present: true }`;
  /// when non-empty, returns `HybridV2Required`.
  pub fn effective_self_hosted_signature_policy(
    &self,
  ) -> justfixit_jfx::SignatureVerificationPolicy {
    justfixit_jfx::SignatureVerificationPolicy::default_for_hybrid_keys(
      &self.self_hosted_hybrid_v2_public_keys,
    )
  }

  /// Validate all bounds and cryptographic key syntax (fail-closed).
  pub fn validate(&self) -> Result<(), ResilienceError> {
    self.validate_with_release_policy(!cfg!(any(debug_assertions, test)))
  }

  /// Pure validation helper parameterized by `is_release_prod` for deterministic tests.
  pub fn validate_with_release_policy(&self, is_release_prod: bool) -> Result<(), ResilienceError> {
    if !(1..=MAX_BOOT_FAILURES_LIMIT).contains(&self.max_boot_failures) {
      return Err(ResilienceError::InvalidPolicy(format!(
        "max_boot_failures {} out of bounds (allowed 1..={MAX_BOOT_FAILURES_LIMIT})",
        self.max_boot_failures
      )));
    }
    if self.rotation_public_keys.len() > MAX_POLICY_ROTATION_KEYS {
      return Err(ResilienceError::InvalidPolicy(format!(
        "rotation_public_keys exceeds maximum of {MAX_POLICY_ROTATION_KEYS} keys"
      )));
    }
    for key in &self.rotation_public_keys {
      let trimmed = key.trim();
      if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ResilienceError::InvalidPolicy(
          "rotation_public_keys contains a non-64-hex Ed25519 key".into(),
        ));
      }
      let mut bytes = [0u8; 32];
      for (i, slot) in bytes.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16)
          .map_err(|_| ResilienceError::InvalidPolicy("invalid hex in rotation key".into()))?;
      }
      ed25519_dalek::VerifyingKey::from_bytes(&bytes).map_err(|e| {
        ResilienceError::InvalidPolicy(format!("invalid Ed25519 rotation key: {e}"))
      })?;
    }
    if self.hybrid_v2_public_keys.len() > MAX_POLICY_ROTATION_KEYS {
      return Err(ResilienceError::InvalidPolicy(format!(
        "hybrid_v2_public_keys exceeds maximum of {MAX_POLICY_ROTATION_KEYS} keys"
      )));
    }
    let mut seen_v2_ids = HashSet::with_capacity(self.hybrid_v2_public_keys.len());
    for key in &self.hybrid_v2_public_keys {
      justfixit_jfx::validate_hybrid_public_key_v2(key).map_err(|e| {
        ResilienceError::InvalidPolicy(format!("invalid hybrid v2 public key: {e}"))
      })?;
      if !seen_v2_ids.insert(key.key_id.as_str()) {
        return Err(ResilienceError::InvalidPolicy(format!(
          "duplicate hybrid_v2_public_keys key_id '{}'",
          key.key_id
        )));
      }
    }
    let self_hosted_cfg = self
      .self_hosted_catalog_config_with_policy(!is_release_prod, is_release_prod)
      .map_err(|e| {
        ResilienceError::InvalidPolicy(format!("invalid self-hosted catalog pin: {e}"))
      })?;
    if self.self_hosted_hybrid_v2_public_keys.len() > MAX_POLICY_ROTATION_KEYS {
      return Err(ResilienceError::InvalidPolicy(format!(
        "self_hosted_hybrid_v2_public_keys exceeds maximum of {MAX_POLICY_ROTATION_KEYS} keys"
      )));
    }
    if !self.self_hosted_hybrid_v2_public_keys.is_empty() && self_hosted_cfg.is_none() {
      return Err(ResilienceError::InvalidPolicy(
        "self_hosted_hybrid_v2_public_keys requires paired self_hosted_catalog_url and self_hosted_public_key"
          .into(),
      ));
    }
    let mut seen_sh_v2_ids = HashSet::with_capacity(self.self_hosted_hybrid_v2_public_keys.len());
    for key in &self.self_hosted_hybrid_v2_public_keys {
      justfixit_jfx::validate_hybrid_public_key_v2(key).map_err(|e| {
        ResilienceError::InvalidPolicy(format!("invalid self-hosted hybrid v2 public key: {e}"))
      })?;
      if !seen_sh_v2_ids.insert(key.key_id.as_str()) {
        return Err(ResilienceError::InvalidPolicy(format!(
          "duplicate self_hosted_hybrid_v2_public_keys key_id '{}'",
          key.key_id
        )));
      }
    }
    Ok(())
  }
}

/// Classified outcome of loading `catalog-policy.json` that distinguishes:
/// - **Untrusted path** (symlink/reparse point, wrong owner, group/world-writable,
///   or permissive Windows DACL) — ignored with a warning so an unprivileged user
///   cannot DoS agent or desktop startup by planting a file in `%ProgramData%` or
///   similar locations.
/// - **Trusted but malformed** (admin-owned & ACL-valid file that is oversized,
///   corrupt JSON, or carries half-configured/invalid fields) — callers MUST fail
///   closed and never silently downgrade an administrator's broken pin to official.
#[derive(Debug)]
pub enum SystemPolicyLoadOutcome {
  /// Policy file absent, or untrusted path ignored with warning (fail-closed defaults).
  DefaultOrUntrustedIgnored(CatalogPolicyConfig),
  /// Admin-owned, ACL-valid policy loaded and validated from disk.
  Loaded(CatalogPolicyConfig),
  /// Admin-owned, ACL-valid file failed size, JSON, or schema/pin validation.
  TrustedMalformed(ResilienceError),
}

impl SystemPolicyLoadOutcome {
  /// Extract the effective policy or the trusted-malformed error for fail-closed resolution.
  pub fn as_result(&self) -> Result<&CatalogPolicyConfig, &ResilienceError> {
    match self {
      Self::DefaultOrUntrustedIgnored(pol) | Self::Loaded(pol) => Ok(pol),
      Self::TrustedMalformed(err) => Err(err),
    }
  }
}

impl CatalogPolicyConfig {
  /// Canonical root/admin-owned, user-readable system policy path for the current OS.
  ///
  /// Intentionally separated from `helper_ipc`'s private `0o700`/SYSTEM-only undo
  /// directory (`JustFixIt`) so the unprivileged per-user agent can read
  /// admin-provisioned policy without conflicting with helper secret isolation:
  /// - Windows: `%ProgramData%\JustFixItPolicy\catalog-policy.json`
  /// - macOS: `/Library/Application Support/JustFixItPolicy/catalog-policy.json`
  /// - Linux/Unix: `/etc/justfixit/catalog-policy.json`
  pub fn system_policy_path() -> Result<PathBuf, ResilienceError> {
    #[cfg(windows)]
    {
      let program_data =
        crate::fix::privilege::PrivilegeEscalation::verified_windows_program_data_dir()
          .map_err(ResilienceError::InvalidPolicy)?;
      Ok(
        program_data
          .join("JustFixItPolicy")
          .join(CATALOG_POLICY_FILE),
      )
    }
    #[cfg(target_os = "macos")]
    {
      Ok(PathBuf::from("/Library/Application Support/JustFixItPolicy").join(CATALOG_POLICY_FILE))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
      Ok(PathBuf::from("/etc/justfixit").join(CATALOG_POLICY_FILE))
    }
    #[cfg(not(any(unix, windows)))]
    {
      Err(ResilienceError::InvalidPolicy(
        "unsupported platform for system catalog policy".into(),
      ))
    }
  }

  /// Load and validate the machine-wide tamper-hardened policy file.
  ///
  /// - Missing file -> returns `Ok(Self::default())` (`require_signed_catalog`
  ///   is `true` in production release builds).
  /// - On Unix, requires the file AND its parent directory to be root-owned
  ///   (`uid == 0`) and not group/world-writable (`mode & 0o022 == 0`).
  /// - On Windows, opens parent & file with `FILE_FLAG_OPEN_REPARSE_POINT` and
  ///   verifies via `GetSecurityInfo` that both are owned by `LocalSystem`
  ///   (`S-1-5-18`) or `BUILTIN\Administrators` (`S-1-5-32-544`) with a non-null
  ///   DACL granting write/modify/take-ownership ONLY to admin/SYSTEM SIDs.
  /// - Any symlink/reparse point, unsafe permissions/ACL, corrupt JSON, unknown
  ///   field, or out-of-bounds value returns `Err` so callers fail closed.
  pub fn load_system() -> Result<Self, ResilienceError> {
    let path = Self::system_policy_path()?;
    Self::load_from_path(&path, true)
  }

  /// Load and validate a `CatalogPolicyConfig` from an explicit `path`,
  /// classifying failures into untrusted-path errors (`is_untrusted = true`:
  /// ownership/ACL/mode/symlink/reparse) vs trusted-malformed errors
  /// (`is_untrusted = false`: oversized/corrupt JSON/invalid or half-configured
  /// fields on an admin-owned, ACL-valid file).
  fn load_from_path_classified(
    path: &Path,
    require_root_owned: bool,
  ) -> Result<Option<Self>, (bool, ResilienceError)> {
    // Reject symlinked / untrusted parent directory when present.
    if let Some(parent) = path.parent() {
      match std::fs::symlink_metadata(parent) {
        Ok(parent_meta) => {
          if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
            return Err((
              true,
              ResilienceError::SymlinkRejected(parent.display().to_string()),
            ));
          }
          #[cfg(unix)]
          {
            use std::os::unix::fs::MetadataExt;
            if require_root_owned && parent_meta.uid() != 0 {
              return Err((
                true,
                ResilienceError::InvalidPolicy(format!(
                  "policy directory {} must be root-owned (uid 0), got uid {}",
                  parent.display(),
                  parent_meta.uid()
                )),
              ));
            }
            if (parent_meta.mode() & 0o022) != 0 {
              return Err((
                true,
                ResilienceError::InvalidPolicy(format!(
                  "policy directory {} is group/world-writable (mode {:o})",
                  parent.display(),
                  parent_meta.mode() & 0o777
                )),
              ));
            }
          }
          #[cfg(windows)]
          {
            verify_windows_policy_handle_path(parent, true, require_root_owned)
              .map_err(|e| (true, e))?;
          }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err((true, ResilienceError::Io(e))),
      }
    }

    match std::fs::symlink_metadata(path) {
      Ok(meta) => {
        if meta.file_type().is_symlink() {
          return Err((
            true,
            ResilienceError::SymlinkRejected(path.display().to_string()),
          ));
        }
      }
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
      Err(e) => return Err((true, ResilienceError::Io(e))),
    }

    let mut opts = std::fs::OpenOptions::new();
    #[cfg(unix)]
    {
      use std::os::unix::fs::OpenOptionsExt;
      opts.read(true).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
      use std::os::windows::fs::OpenOptionsExt;
      // FILE_GENERIC_READ = STANDARD_RIGHTS_READ (READ_CONTROL) | FILE_READ_DATA
      // | FILE_READ_ATTRIBUTES | FILE_READ_EA | SYNCHRONIZE (required for sync ReadFile).
      const FILE_GENERIC_READ: u32 = 0x0012_0089;
      const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
      opts
        .access_mode(FILE_GENERIC_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(not(any(unix, windows)))]
    {
      opts.read(true);
    }
    let file = match opts.open(path) {
      Ok(f) => f,
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
      #[cfg(unix)]
      Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
        return Err((
          true,
          ResilienceError::SymlinkRejected(path.display().to_string()),
        ));
      }
      Err(e) => return Err((true, ResilienceError::Io(e))),
    };

    // Inspect metadata on the open handle (TOCTOU-free).
    let meta = file
      .metadata()
      .map_err(|e| (true, ResilienceError::Io(e)))?;
    if !meta.is_file() {
      return Err((
        true,
        ResilienceError::InvalidPolicy(format!(
          "policy path {} is not a regular file",
          path.display()
        )),
      ));
    }
    #[cfg(unix)]
    {
      use std::os::unix::fs::MetadataExt;
      if require_root_owned && meta.uid() != 0 {
        return Err((
          true,
          ResilienceError::InvalidPolicy(format!(
            "policy file {} must be root-owned (uid 0), got uid {}",
            path.display(),
            meta.uid()
          )),
        ));
      }
      if (meta.mode() & 0o022) != 0 {
        return Err((
          true,
          ResilienceError::InvalidPolicy(format!(
            "policy file {} is group/world-writable (mode {:o})",
            path.display(),
            meta.mode() & 0o777
          )),
        ));
      }
    }
    #[cfg(windows)]
    {
      use std::os::windows::fs::MetadataExt;
      use std::os::windows::io::AsRawHandle;
      const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
      if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err((
          true,
          ResilienceError::SymlinkRejected(path.display().to_string()),
        ));
      }
      if require_root_owned {
        verify_windows_admin_owned_handle(
          windows::Win32::Foundation::HANDLE(file.as_raw_handle()),
          path,
        )
        .map_err(|e| (true, e))?;
      }
    }
    #[cfg(not(any(unix, windows)))]
    let _ = require_root_owned;

    // From this point on, the file is verified admin-owned and ACL-safe:
    // size, JSON, and schema/self-hosted pin errors MUST fail closed.
    if meta.len() > MAX_STATE_FILE_BYTES {
      return Err((
        false,
        ResilienceError::StateFileTooLarge {
          max: MAX_STATE_FILE_BYTES,
        },
      ));
    }

    let mut buf = Vec::new();
    file
      .take(MAX_STATE_FILE_BYTES + 1)
      .read_to_end(&mut buf)
      .map_err(|e| (false, ResilienceError::Io(e)))?;
    if (buf.len() as u64) > MAX_STATE_FILE_BYTES {
      return Err((
        false,
        ResilienceError::StateFileTooLarge {
          max: MAX_STATE_FILE_BYTES,
        },
      ));
    }

    let policy: Self =
      serde_json::from_slice(&buf).map_err(|e| (false, ResilienceError::Json(e)))?;
    policy.validate().map_err(|e| (false, e))?;
    Ok(Some(policy))
  }

  /// Load and validate a `CatalogPolicyConfig` from an explicit `path`,
  /// ignoring untrusted paths (wrong owner/ACL/symlink/reparse) with a warning
  /// while failing closed on malformed/invalid admin-owned files.
  pub fn load_from_path_distinguished(
    path: &Path,
    require_root_owned: bool,
  ) -> SystemPolicyLoadOutcome {
    match Self::load_from_path_classified(path, require_root_owned) {
      Ok(Some(pol)) => SystemPolicyLoadOutcome::Loaded(pol),
      Ok(None) => SystemPolicyLoadOutcome::DefaultOrUntrustedIgnored(Self::default()),
      Err((true, e)) => {
        tracing::warn!(
          path = %path.display(),
          error = %e,
          "ignoring untrusted catalog-policy.json (ownership/ACL/reparse check failed)"
        );
        SystemPolicyLoadOutcome::DefaultOrUntrustedIgnored(Self::fail_closed_defaults())
      }
      Err((false, e)) => SystemPolicyLoadOutcome::TrustedMalformed(e),
    }
  }

  /// Load the system `catalog-policy.json` distinguishing untrusted paths
  /// (ignored with a warning) from malformed admin-owned files (fail closed).
  pub fn load_system_distinguished() -> SystemPolicyLoadOutcome {
    match Self::system_policy_path() {
      Ok(path) => Self::load_from_path_distinguished(&path, true),
      Err(e) => {
        tracing::warn!(error = %e, "unable to resolve system catalog-policy.json path; ignoring");
        SystemPolicyLoadOutcome::DefaultOrUntrustedIgnored(Self::fail_closed_defaults())
      }
    }
  }

  /// Load and validate a `CatalogPolicyConfig` from an explicit `path`.
  ///
  /// Exposed so tests can exercise ownership/mode/symlink/validation failure
  /// modes without writing to system directories.
  pub fn load_from_path(path: &Path, require_root_owned: bool) -> Result<Self, ResilienceError> {
    match Self::load_from_path_classified(path, require_root_owned) {
      Ok(Some(policy)) => Ok(policy),
      Ok(None) => Ok(Self::default()),
      Err((_, e)) => Err(e),
    }
  }
}

/// On Windows, open a directory/file with `FILE_FLAG_OPEN_REPARSE_POINT`,
/// reject reparse points on the open handle, and when `require_admin_owned` is
/// `true`, verify admin/SYSTEM ownership and non-writable DACL via `GetSecurityInfo`.
#[cfg(windows)]
#[allow(unsafe_code)]
fn verify_windows_policy_handle_path(
  path: &Path,
  is_dir: bool,
  require_admin_owned: bool,
) -> Result<(), ResilienceError> {
  use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
  use std::os::windows::io::AsRawHandle;

  const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
  const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
  const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
  // FILE_READ_ATTRIBUTES (0x0080) | READ_CONTROL (0x20000)
  const READ_ATTRS_AND_CONTROL: u32 = 0x0002_0080;

  let mut flags = FILE_FLAG_OPEN_REPARSE_POINT;
  if is_dir {
    flags |= FILE_FLAG_BACKUP_SEMANTICS;
  }
  let handle_file = std::fs::OpenOptions::new()
    .access_mode(READ_ATTRS_AND_CONTROL)
    .custom_flags(flags)
    .open(path)?;
  let handle_meta = handle_file.metadata()?;
  if (handle_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
    return Err(ResilienceError::SymlinkRejected(path.display().to_string()));
  }
  if require_admin_owned {
    verify_windows_admin_owned_handle(
      windows::Win32::Foundation::HANDLE(handle_file.as_raw_handle()),
      path,
    )?;
  }
  Ok(())
}

/// Verify on an already-opened Windows handle (TOCTOU-free) that:
/// 1. Owner SID is `LocalSystem` (`S-1-5-18`) or `BUILTIN\Administrators` (`S-1-5-32-544`).
/// 2. DACL is non-null (a NULL DACL grants Everyone Full Control -> fail closed).
/// 3. No `ACCESS_ALLOWED_ACE` grants write/append/delete/take-ownership/DACL-modify
///    rights to any SID outside `LocalSystem`, `BUILTIN\Administrators`, or `TrustedInstaller`.
#[cfg(windows)]
#[allow(unsafe_code)]
fn verify_windows_admin_owned_handle(
  handle: windows::Win32::Foundation::HANDLE,
  path: &Path,
) -> Result<(), ResilienceError> {
  use std::ffi::c_void;
  use windows::Win32::Foundation::{ERROR_SUCCESS, HLOCAL, LocalFree};
  use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT,
  };
  use windows::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
    DACL_SECURITY_INFORMATION, GetAce, GetAclInformation, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID,
  };

  const ACCESS_ALLOWED_ACE_TYPE_U8: u8 = 0;
  // Deny ACE types can only restrict access, never grant write permissions.
  const ACCESS_DENIED_ACE_TYPE_U8: u8 = 1;
  const ACCESS_DENIED_OBJECT_ACE_TYPE_U8: u8 = 6;
  const ACCESS_DENIED_CALLBACK_ACE_TYPE_U8: u8 = 10;
  const ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE_U8: u8 = 12;
  const TRUSTED_INSTALLER_SID: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
  // Any file/directory mutation or security-descriptor modification right.
  const WRITE_OR_MODIFY_MASK: u32 = 0x0002 /* FILE_WRITE_DATA / ADD_FILE */
    | 0x0004 /* FILE_APPEND_DATA / ADD_SUBDIRECTORY */
    | 0x0010 /* FILE_WRITE_EA */
    | 0x0040 /* FILE_DELETE_CHILD */
    | 0x0100 /* FILE_WRITE_ATTRIBUTES */
    | 0x0001_0000 /* DELETE */
    | 0x0004_0000 /* WRITE_DAC */
    | 0x0008_0000 /* WRITE_OWNER */
    | 0x1000_0000 /* GENERIC_ALL */
    | 0x4000_0000 /* GENERIC_WRITE */;

  struct LocalFreeGuard(*mut c_void);
  impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
      if !self.0.is_null() {
        // SAFETY: buffer allocated by Win32 security descriptor / SID API.
        let _ = unsafe { LocalFree(HLOCAL(self.0)) };
      }
    }
  }

  fn sid_to_string(sid: PSID) -> Result<String, ResilienceError> {
    let mut wstr = windows::core::PWSTR::null();
    // SAFETY: `sid` points into a live security descriptor or ACE buffer.
    unsafe { ConvertSidToStringSidW(sid, &mut wstr) }
      .map_err(|e| ResilienceError::InvalidPolicy(format!("ConvertSidToStringSidW failed: {e}")))?;
    let _guard = LocalFreeGuard(wstr.0.cast::<c_void>());
    // SAFETY: `wstr` is a NUL-terminated UTF-16 string allocated by ConvertSidToStringSidW.
    unsafe { wstr.to_string() }
      .map_err(|e| ResilienceError::InvalidPolicy(format!("invalid UTF-16 SID: {e}")))
  }

  let mut owner_sid = PSID::default();
  let mut dacl_ptr: *mut ACL = std::ptr::null_mut();
  let mut sd = PSECURITY_DESCRIPTOR::default();
  // SAFETY: `handle` is an open Win32 file/directory handle held by the caller.
  let err = unsafe {
    GetSecurityInfo(
      handle,
      SE_FILE_OBJECT,
      OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
      Some(&mut owner_sid),
      None,
      Some(&mut dacl_ptr),
      None,
      Some(&mut sd),
    )
  };
  let _sd_guard = LocalFreeGuard(sd.0);
  if err != ERROR_SUCCESS {
    return Err(ResilienceError::InvalidPolicy(format!(
      "GetSecurityInfo failed on {} (error {})",
      path.display(),
      err.0
    )));
  }

  let owner_str = sid_to_string(owner_sid)?;
  if owner_str != "S-1-5-18" && owner_str != "S-1-5-32-544" {
    return Err(ResilienceError::InvalidPolicy(format!(
      "Windows policy path {} must be owned by SYSTEM or Administrators, got SID {owner_str}",
      path.display()
    )));
  }

  if dacl_ptr.is_null() {
    return Err(ResilienceError::InvalidPolicy(format!(
      "Windows policy path {} has a NULL DACL (world-writable); failing closed",
      path.display()
    )));
  }

  let mut acl_info = ACL_SIZE_INFORMATION::default();
  let acl_info_len = u32::try_from(std::mem::size_of::<ACL_SIZE_INFORMATION>())
    .map_err(|_| ResilienceError::InvalidPolicy("ACL_SIZE_INFORMATION size overflow".into()))?;
  // SAFETY: `dacl_ptr` points into `sd`, kept alive by `_sd_guard`.
  unsafe {
    GetAclInformation(
      dacl_ptr,
      std::ptr::addr_of_mut!(acl_info).cast::<c_void>(),
      acl_info_len,
      AclSizeInformation,
    )
  }
  .map_err(|e| {
    ResilienceError::InvalidPolicy(format!(
      "GetAclInformation failed on {}: {e}",
      path.display()
    ))
  })?;

  for idx in 0..acl_info.AceCount {
    let mut ace_ptr: *mut c_void = std::ptr::null_mut();
    // SAFETY: `idx < acl_info.AceCount` and `dacl_ptr` is alive via `_sd_guard`.
    unsafe { GetAce(dacl_ptr, idx, &mut ace_ptr) }.map_err(|e| {
      ResilienceError::InvalidPolicy(format!("GetAce({idx}) failed on {}: {e}", path.display()))
    })?;
    if ace_ptr.is_null() {
      continue;
    }
    // SAFETY: Every ACE starts with `ACE_HEADER`.
    let header = unsafe { &*(ace_ptr.cast::<ACE_HEADER>()) };
    match header.AceType {
      ACCESS_ALLOWED_ACE_TYPE_U8 => {
        // SAFETY: `AceType == ACCESS_ALLOWED_ACE_TYPE` guarantees layout matches `ACCESS_ALLOWED_ACE`.
        let allow_ace = unsafe { &*(ace_ptr.cast::<ACCESS_ALLOWED_ACE>()) };
        if (allow_ace.Mask & WRITE_OR_MODIFY_MASK) != 0 {
          let ace_sid = PSID(
            std::ptr::addr_of!(allow_ace.SidStart)
              .cast_mut()
              .cast::<c_void>(),
          );
          let ace_sid_str = sid_to_string(ace_sid)?;
          if ace_sid_str != "S-1-5-18"
            && ace_sid_str != "S-1-5-32-544"
            && ace_sid_str != TRUSTED_INSTALLER_SID
          {
            return Err(ResilienceError::InvalidPolicy(format!(
              "Windows policy path {} grants write/modify access (mask 0x{:08x}) to non-admin SID {ace_sid_str}",
              path.display(),
              allow_ace.Mask
            )));
          }
        }
      }
      ACCESS_DENIED_ACE_TYPE_U8
      | ACCESS_DENIED_OBJECT_ACE_TYPE_U8
      | ACCESS_DENIED_CALLBACK_ACE_TYPE_U8
      | ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE_U8 => {
        // Explicit Deny ACEs cannot widen write permissions.
      }
      other => {
        // Fail closed on object/callback/compound/unknown ACE types rather than
        // silently skipping a non-standard Allow ACE.
        return Err(ResilienceError::InvalidPolicy(format!(
          "Windows policy path {} contains unsupported ACE type {other}; failing closed",
          path.display()
        )));
      }
    }
  }

  Ok(())
}

// ---------------------------------------------------------------------------
// 4c. Unified JFX Package Trust-Key Resolution & Multi-Key Verification
// ---------------------------------------------------------------------------

/// Combine an optional primary Ed25519 trust key with validated rotation keys,
/// trimming whitespace, dropping empty entries, and deduplicating case-insensitively.
pub fn collect_trusted_jfx_keys(primary: Option<&str>, rotation_keys: &[String]) -> Vec<String> {
  let mut keys: Vec<String> = Vec::new();
  let mut push_unique = |raw: &str| {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
      return;
    }
    if !keys.iter().any(|k| k.eq_ignore_ascii_case(trimmed)) {
      keys.push(trimmed.to_string());
    }
  };
  if let Some(p) = primary {
    push_unique(p);
  }
  for rot in rotation_keys {
    push_unique(rot);
  }
  keys
}

/// Compute the isolated catalog state/cache/generation base directory for a
/// self-hosted catalog URL:
/// `<base_dir>/self-hosted/<16-lowercase-hex-sha256-of-normalized-url>`.
///
/// Idempotent: if `base_dir` is already `<root>/self-hosted/<slug>`, returns
/// `base_dir` unchanged so layered callers never double-namespace.
///
/// Namespaces A/B generations (`generations/state.json`), anti-rollback sequence
/// watermarks, `kill_switch.json`, `catalog.etag`, and cached packages per
/// self-hosted origin so switching between the official catalog (sequence `N > 1`)
/// and a self-hosted Cloud CE catalog (`sequence: 1`), or between distinct
/// self-hosted URLs, never triggers false rollback rejections or cross-origin
/// cache contamination.
pub fn self_hosted_cache_base_dir(base_dir: &Path, normalized_catalog_url: &str) -> PathBuf {
  let digest = Sha256::digest(normalized_catalog_url.as_bytes());
  let slug: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
  if base_dir.file_name().and_then(|s| s.to_str()) == Some(slug.as_str())
    && base_dir
      .parent()
      .and_then(Path::file_name)
      .and_then(|s| s.to_str())
      == Some("self-hosted")
  {
    return base_dir.to_path_buf();
  }
  base_dir.join("self-hosted").join(slug)
}

/// Resolve the effective catalog state/cache/generation base directory for
/// `base_dir` given an explicit self-hosted pin.
///
/// - When `self_hosted` is `Some(cfg)`: returns `<base_dir>/self-hosted/<16-hex>`
///   (idempotent if already namespaced).
/// - When `self_hosted` is `None`: returns `base_dir.to_path_buf()`.
pub fn resolve_effective_catalog_base_dir_for(
  base_dir: &Path,
  self_hosted: Option<&justfixit_jfx::SelfHostedCatalogConfig>,
) -> PathBuf {
  match self_hosted {
    Some(cfg) => self_hosted_cache_base_dir(base_dir, &cfg.catalog_url),
    None => base_dir.to_path_buf(),
  }
}

/// Resolve the effective self-hosted catalog pin using the system
/// `catalog-policy.json` (ignoring untrusted paths, failing closed on malformed
/// admin-owned files) and the current process environment / build profile.
pub fn resolve_effective_self_hosted_catalog()
-> Result<Option<justfixit_jfx::SelfHostedCatalogConfig>, String> {
  let (env_url, env_key) = read_self_hosted_env_raw()?;
  let outcome = CatalogPolicyConfig::load_system_distinguished();
  resolve_effective_self_hosted_catalog_for(
    outcome.as_result(),
    env_url.as_deref(),
    env_key.as_deref(),
    !cfg!(any(debug_assertions, test)),
  )
}

/// Canonical runtime catalog base directory resolver for all readers
/// (`PackageCache::open_active`, `GenerationStore`, FTS5 index, `catalog.etag`,
/// `kill_switch.json`, startup watchdog, `CacheFixResolver`, `signature_eval`).
///
/// - When self-hosted pinning is active, returns `<base_dir>/self-hosted/<16-hex>`
///   so readers ALWAYS consume the namespaced self-hosted state written by
///   `SyncService::new_self_hosted` and NEVER fall back to an old official
///   generation in `<base_dir>`.
/// - When official mode is active, returns `base_dir.to_path_buf()`.
/// - When self-hosted config or an admin-owned `catalog-policy.json` is invalid,
///   returns `Err(...)` fail-closed.
pub fn resolve_effective_catalog_base_dir(base_dir: &Path) -> Result<PathBuf, String> {
  let effective = resolve_effective_self_hosted_catalog()?;
  Ok(resolve_effective_catalog_base_dir_for(
    base_dir,
    effective.as_ref(),
  ))
}

/// Policy-aware variant of [`resolve_effective_catalog_base_dir`] avoiding
/// redundant policy file reads when the caller already holds a validated
/// [`CatalogPolicyConfig`].
pub fn resolve_effective_catalog_base_dir_with_policy(
  base_dir: &Path,
  policy: &CatalogPolicyConfig,
) -> Result<PathBuf, String> {
  let effective = resolve_effective_self_hosted_catalog_with_policy(policy)?;
  Ok(resolve_effective_catalog_base_dir_for(
    base_dir,
    effective.as_ref(),
  ))
}

/// Read the raw `(JUSTFIXIT_SELF_HOSTED_CATALOG_URL, JUSTFIXIT_SELF_HOSTED_PUBLIC_KEY)`
/// process environment variables, failing closed on non-UTF-8 values.
fn read_self_hosted_env_raw() -> Result<(Option<String>, Option<String>), String> {
  let url = match std::env::var(justfixit_jfx::SELF_HOSTED_CATALOG_URL_ENV_VAR) {
    Ok(v) => Some(v),
    Err(std::env::VarError::NotPresent) => None,
    Err(std::env::VarError::NotUnicode(_)) => {
      return Err(format!(
        "{} is not valid UTF-8",
        justfixit_jfx::SELF_HOSTED_CATALOG_URL_ENV_VAR
      ));
    }
  };
  let key = match std::env::var(justfixit_jfx::SELF_HOSTED_PUBLIC_KEY_ENV_VAR) {
    Ok(v) => Some(v),
    Err(std::env::VarError::NotPresent) => None,
    Err(std::env::VarError::NotUnicode(_)) => {
      return Err(format!(
        "{} is not valid UTF-8",
        justfixit_jfx::SELF_HOSTED_PUBLIC_KEY_ENV_VAR
      ));
    }
  };
  Ok((url, key))
}

/// Resolve the effective self-hosted catalog pin, enforcing the release
/// privileged trust boundary:
///
/// - **Release builds (`is_release_prod == true`):**
///   - Unprivileged process environment variables (`JUSTFIXIT_SELF_HOSTED_*`)
///     MUST NEVER override or establish a trust anchor.
///   - The canonical release pin comes exclusively from the root/admin-owned,
///     ACL-validated `catalog-policy.json` (`self_hosted_catalog_url` +
///     `self_hosted_public_key`).
///   - If either `JUSTFIXIT_SELF_HOSTED_*` env var is set in a release build
///     and does not match an active admin-owned `catalog-policy.json` pin,
///     returns `Err(...)` directing administrators to configure
///     `catalog-policy.json` (fail-closed: never trusts unprivileged env and
///     never silently falls back to the official catalog).
/// - **Debug / test builds (`is_release_prod == false`):**
///   - Paired `JUSTFIXIT_SELF_HOSTED_CATALOG_URL` + `JUSTFIXIT_SELF_HOSTED_PUBLIC_KEY`
///     env vars are accepted as a dev convenience (still fail-closed if only one
///     is set or either is malformed), falling back to `policy` if env is unset.
pub fn resolve_effective_self_hosted_catalog_for(
  policy: Result<&CatalogPolicyConfig, &ResilienceError>,
  env_url: Option<&str>,
  env_key: Option<&str>,
  is_release_prod: bool,
) -> Result<Option<justfixit_jfx::SelfHostedCatalogConfig>, String> {
  let has_env = env_url.is_some() || env_key.is_some();

  let policy_pin = match policy {
    Ok(pol) => pol
      .self_hosted_catalog_config_with_policy(!is_release_prod, is_release_prod)
      .map_err(|e| format!("invalid self-hosted catalog pin in catalog-policy.json: {e}"))?,
    Err(policy_err) => {
      return Err(format!(
        "administrator-owned catalog-policy.json failed validation: {policy_err}"
      ));
    }
  };

  if is_release_prod {
    if has_env {
      let env_cfg = justfixit_jfx::validate_self_hosted_catalog_config_with_policy(
        env_url, env_key, false, true,
      )
      .map_err(|e| {
        format!(
          "invalid self-hosted environment variables in release build ({e}); configure self_hosted_catalog_url and self_hosted_public_key in administrator-owned catalog-policy.json"
        )
      })?;
      match (&policy_pin, &env_cfg) {
        (Some(pol_cfg), Some(e_cfg)) if pol_cfg == e_cfg => return Ok(Some(pol_cfg.clone())),
        _ => {
          return Err(
            "JUSTFIXIT_SELF_HOSTED_CATALOG_URL / JUSTFIXIT_SELF_HOSTED_PUBLIC_KEY environment variables are not trusted in release builds without a matching administrator-owned catalog-policy.json pin; configure self_hosted_catalog_url and self_hosted_public_key in catalog-policy.json (refusing fallback to official catalog)"
              .into(),
          );
        }
      }
    }
    return Ok(policy_pin);
  }

  // Debug / test builds: paired env vars are allowed as a dev convenience (fail-closed if invalid).
  if has_env {
    let env_cfg =
      justfixit_jfx::validate_self_hosted_catalog_config_with_policy(env_url, env_key, true, false)
        .map_err(|e| e.to_string())?;
    return Ok(env_cfg);
  }
  Ok(policy_pin)
}

/// Resolve the effective self-hosted catalog pin against an already-loaded
/// [`CatalogPolicyConfig`] and the current process environment / build profile.
pub fn resolve_effective_self_hosted_catalog_with_policy(
  policy: &CatalogPolicyConfig,
) -> Result<Option<justfixit_jfx::SelfHostedCatalogConfig>, String> {
  let (env_url, env_key) = read_self_hosted_env_raw()?;
  resolve_effective_self_hosted_catalog_for(
    Ok(policy),
    env_url.as_deref(),
    env_key.as_deref(),
    !cfg!(any(debug_assertions, test)),
  )
}

/// Pure core of [`resolve_all_trusted_jfx_keys`] for deterministic tests.
pub fn resolve_all_trusted_jfx_keys_for(
  policy: Result<&CatalogPolicyConfig, &ResilienceError>,
  primary_anchor: Option<&str>,
  env_url: Option<&str>,
  env_key: Option<&str>,
  is_release_prod: bool,
) -> Vec<String> {
  match resolve_effective_self_hosted_catalog_for(policy, env_url, env_key, is_release_prod) {
    Ok(Some(cfg)) => return vec![cfg.public_key_hex],
    Ok(None) => {}
    Err(e) => {
      tracing::error!(
        error = %e,
        "self-hosted catalog trust resolution failed closed; refusing official trust-key fallback"
      );
      return Vec::new();
    }
  }

  let rotation_keys: &[String] = match policy {
    Ok(pol) => &pol.rotation_public_keys,
    Err(e) => {
      tracing::warn!(
        error = %e,
        "system catalog-policy.json failed validation while resolving rotation keys; using primary trust anchor only"
      );
      &[]
    }
  };
  collect_trusted_jfx_keys(primary_anchor, rotation_keys)
}

/// Resolve all currently trusted Ed25519 verifying keys (64-char hex) for JFX
/// packages across both catalog sync and privileged execution paths
/// (`elevated_runner`, `helper_ipc`, `fix_flow`, `ipc_server`, `repair_loop`):
///
/// 1. When a valid self-hosted catalog pin is active (admin-owned
///    `catalog-policy.json` in release builds; paired dev env or policy in
///    debug/test): returns `[self_hosted_public_key]` exclusively (never mixes
///    in official primary or rotation keys).
/// 2. If self-hosted configuration is invalid or unprivileged env vars are set
///    in a release build without a matching admin-owned `catalog-policy.json`:
///    logs an error and fails closed with an empty list.
/// 3. Otherwise (standard official mode): returns the primary trust anchor from
///    [`justfixit_jfx::resolve_trusted_key`] plus validated `rotation_public_keys`
///    from [`CatalogPolicyConfig::load_system`].
pub fn resolve_all_trusted_jfx_keys() -> Vec<String> {
  let env_pair = match read_self_hosted_env_raw() {
    Ok(pair) => pair,
    Err(e) => {
      tracing::error!(
        error = %e,
        "invalid self-hosted environment variable encoding; failing closed"
      );
      return Vec::new();
    }
  };
  let policy = CatalogPolicyConfig::load_system_distinguished();
  let primary = justfixit_jfx::resolve_trusted_key();
  resolve_all_trusted_jfx_keys_for(
    policy.as_result(),
    primary.as_deref(),
    env_pair.0.as_deref(),
    env_pair.1.as_deref(),
    !cfg!(any(debug_assertions, test)),
  )
}

/// Pure core of [`resolve_hybrid_v2_trust_config`] for deterministic tests.
///
/// When a self-hosted catalog pin is active, isolates hybrid v2 trust strictly
/// to `policy.self_hosted_hybrid_v2_public_keys` (empty by default ->
/// `DualTransition { require_v2_when_present: true }`, zero official hybrid v2
/// keys and never inheriting official `HybridV2Required`).
pub fn resolve_hybrid_v2_trust_config_for(
  policy: Result<&CatalogPolicyConfig, &ResilienceError>,
  env_url: Option<&str>,
  env_key: Option<&str>,
  is_release_prod: bool,
) -> (
  Vec<justfixit_jfx::HybridPublicKeyV2>,
  justfixit_jfx::SignatureVerificationPolicy,
) {
  match resolve_effective_self_hosted_catalog_for(policy, env_url, env_key, is_release_prod) {
    Ok(Some(_)) => {
      let sh_keys = policy
        .map(|p| p.self_hosted_hybrid_v2_public_keys.clone())
        .unwrap_or_default();
      let sig_policy =
        justfixit_jfx::SignatureVerificationPolicy::default_for_hybrid_keys(&sh_keys);
      (sh_keys, sig_policy)
    }
    Err(e) => {
      tracing::error!(
        error = %e,
        "self-hosted catalog hybrid v2 trust resolution failed closed"
      );
      (
        Vec::new(),
        justfixit_jfx::SignatureVerificationPolicy::HybridV2Required,
      )
    }
    Ok(None) => match policy {
      Ok(pol) => (
        pol.hybrid_v2_public_keys.clone(),
        pol.effective_signature_policy(),
      ),
      Err(e) => {
        tracing::warn!(
          error = %e,
          "system catalog-policy.json failed validation while resolving hybrid v2 trust config; failing closed"
        );
        (
          Vec::new(),
          justfixit_jfx::SignatureVerificationPolicy::HybridV2Required,
        )
      }
    },
  }
}

/// Resolve trusted hybrid v2 (`ML-DSA-87 + ECDSA P-384`) public keys and the
/// active [`justfixit_jfx::SignatureVerificationPolicy`] from the tamper-hardened
/// system [`CatalogPolicyConfig::load_system`] (`ADR-019`).
///
/// When self-hosted catalog pinning is active, official `hybrid_v2_public_keys`
/// and official `HybridV2Required` are NEVER inherited — only explicitly
/// configured `self_hosted_hybrid_v2_public_keys` apply.
/// Fails closed if `catalog-policy.json` fails validation or release env vars
/// attempt an unprivileged self-hosted override.
pub fn resolve_hybrid_v2_trust_config() -> (
  Vec<justfixit_jfx::HybridPublicKeyV2>,
  justfixit_jfx::SignatureVerificationPolicy,
) {
  let env_pair = match read_self_hosted_env_raw() {
    Ok(pair) => pair,
    Err(e) => {
      tracing::error!(
        error = %e,
        "invalid self-hosted environment variable encoding while resolving hybrid v2 config; failing closed"
      );
      return (
        Vec::new(),
        justfixit_jfx::SignatureVerificationPolicy::HybridV2Required,
      );
    }
  };
  let policy = CatalogPolicyConfig::load_system_distinguished();
  resolve_hybrid_v2_trust_config_for(
    policy.as_result(),
    env_pair.0.as_deref(),
    env_pair.1.as_deref(),
    !cfg!(any(debug_assertions, test)),
  )
}

/// Verify and load a signed JFX package under an explicit
/// [`justfixit_jfx::SignatureVerificationPolicy`] (`ADR-019`).
///
/// Delegates to [`justfixit_jfx::load_verified_with_policy`], enforcing
/// `HybridDomain::Jfx` when hybrid v2 is required or present and failing closed
/// on any downgrade or cross-domain replay attempt.
pub fn load_verified_with_policy(
  bytes: &[u8],
  v1_keys: &[String],
  v2_keys: &[justfixit_jfx::HybridPublicKeyV2],
  policy: justfixit_jfx::SignatureVerificationPolicy,
) -> Result<justfixit_jfx::LoadedPackage, String> {
  justfixit_jfx::load_verified_with_policy(bytes, v1_keys, v2_keys, policy)
    .map_err(|e| e.to_string())
}

/// Verify and load a signed JFX package against trusted Ed25519 keys AND the
/// active system Hybrid v2 trust configuration (`resolve_hybrid_v2_trust_config`),
/// failing closed on missing keys, downgrade attempts, or cross-domain replay.
///
///
/// # Errors
/// Returns an `Err(String)` when no trusted key verifies `bytes` under the
/// active [`justfixit_jfx::SignatureVerificationPolicy`].
pub fn load_verified_with_trusted_keys(
  bytes: &[u8],
  keys: &[String],
) -> Result<justfixit_jfx::LoadedPackage, String> {
  let (v2_keys, policy) = resolve_hybrid_v2_trust_config();
  load_verified_with_policy(bytes, keys, &v2_keys, policy)
}

/// Load and merge the monotonic revocation floor for `base_dir`:
/// `compiled_floor ∪ verified <base_dir>/cache/revocations.json ∪ <base_dir>/cache/kill_switch.json`.
pub fn load_effective_revocations_for_base_dir(
  base_dir: &Path,
  v1_keys: &[String],
  v2_keys: &[justfixit_jfx::HybridPublicKeyV2],
  policy: justfixit_jfx::SignatureVerificationPolicy,
  min_sequence: Option<u64>,
  now_unix: Option<i64>,
) -> Result<justfixit_jfx::RevocationManifest, String> {
  let cache_dir = base_dir.join("cache");
  let base_manifest = justfixit_jfx::load_verified_revocations_from_cache_dir(
    &cache_dir,
    v1_keys,
    v2_keys,
    policy,
    min_sequence,
    now_unix,
  )
  .map_err(|e| format!("failed to load verified revocations: {e}"))?;
  let ks = load_kill_switch(&cache_dir)
    .map_err(|e| format!("failed to load kill_switch.json for revocation union: {e}"))?;
  let ks_packages: Vec<justfixit_jfx::KillSwitchRevokedPackage> = ks
    .revoked_packages
    .into_iter()
    .map(|r| justfixit_jfx::KillSwitchRevokedPackage {
      package_id: r.package_id,
      versions: r.versions,
      reason: r.reason,
    })
    .collect();
  Ok(base_manifest.merge_kill_switch_packages(&ks_packages))
}

// ---------------------------------------------------------------------------
// 5. Signed Verify-Before-Decompress Signature Packs (.jfxsig.gz)
// ---------------------------------------------------------------------------

/// Optional classification for a [`SignatureRule`] or [`ObservedIndicator`].
///
///
/// Domain and browser-origin rules always enforce DNS label-boundary matching
/// (rejecting prefix/suffix collisions such as `notevil.com` or
/// `evil.com.attacker.org` as well as filesystem paths like `/tmp/evil.com.txt`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndicatorKind {
  /// Generic text indicator matched with Unicode `.to_lowercase()` folding
  /// (or DNS label-boundary matching if the rule pattern itself is a hostname).
  Generic,
  /// DNS hostname / domain name (enforces DNS label-boundary matching).
  Domain,
  /// Browser origin or URL (e.g., `https://sub.evil.com:443/path`; enforces
  /// DNS label-boundary matching against the parsed authority host).
  BrowserOrigin,
  /// Running process name or command line.
  Process,
  /// Local filesystem path or startup/persistence path.
  FilePath,
  /// OS registry key/value or managed configuration policy.
  RegistryPolicy,
  /// OS service or scheduled task state marker.
  ServiceState,
}

/// A typed endpoint indicator observed during a live scan or diagnostic cycle.
///
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedIndicator {
  /// Semantic indicator class used for boundary-safe rule matching.
  pub kind: IndicatorKind,
  /// Raw observed indicator value (origin, hostname, path, service marker, etc.).
  pub value: String,
}

/// Single detection rule inside a signed [`SignaturePack`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureRule {
  pub id: String,
  pub category: String,
  pub severity: String,
  pub description: String,
  pub pattern: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub recommended_package_id: Option<String>,
  /// Optional explicit indicator class. Omitted when `None` for
  /// full wire-schema backward compatibility with `jfxsig-v1` packs.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub indicator_kind: Option<IndicatorKind>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignaturePack {
  pub schema_version: u32,
  pub pack_id: String,
  pub version: String,
  pub sequence: u64,
  pub rules: Vec<SignatureRule>,
}

/// Encode a `SignaturePack` into gzip-compressed `.jfxsig.gz` bytes.
pub fn encode_signature_pack(pack: &SignaturePack) -> Result<Vec<u8>, ResilienceError> {
  let json = serde_json::to_vec(pack)?;
  let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
  encoder.write_all(&json)?;
  let compressed = encoder.finish()?;
  Ok(compressed)
}

/// Verify a detached Ed25519 signature over `SIGPACK_SIG_DOMAIN || compressed_bytes`
/// using `VerifyingKey::verify_strict` across `trusted_pubkeys_hex`.
///
/// Separate from `verify_catalog_signature` (`CATALOG_SIG_DOMAIN`) so signatures
/// issued under a shared Ed25519 root key can never be replayed across artifact classes.
pub fn verify_signature_pack_signature(
  compressed_bytes: &[u8],
  sig_bytes: &[u8],
  trusted_pubkeys_hex: &[String],
) -> Result<String, CatalogSecurityError> {
  verify_domain_separated_signature(
    SIGPACK_SIG_DOMAIN,
    compressed_bytes,
    sig_bytes,
    trusted_pubkeys_hex,
  )
}

/// Map a [`justfixit_jfx::HybridV2Error`] onto [`CatalogSecurityError`].
fn map_hybrid_v2_security_err(err: justfixit_jfx::HybridV2Error) -> CatalogSecurityError {
  match err {
    justfixit_jfx::HybridV2Error::NoTrustedKeys => CatalogSecurityError::NoTrustedKeys,
    justfixit_jfx::HybridV2Error::InvalidEnvelope(msg)
    | justfixit_jfx::HybridV2Error::InvalidPublicKey(msg) => {
      CatalogSecurityError::InvalidSignatureFormat(msg)
    }
    _ => CatalogSecurityError::InvalidSignature,
  }
}

/// Verify a detached hybrid v2 (`ML-DSA-87 + ECDSA P-384 / SHA-384`) signature
/// sidecar (`catalog.json.sig.v2`) over `justfixit-catalog-v2\n || payload_bytes`
/// (`ADR-019` Phase 2).
///
/// Enforces mandatory conjunction (BOTH P-384 and ML-DSA-87 must verify) and
/// strict `<= 16 KiB` envelope bounds. Returns the matched trusted `key_id`.
pub fn verify_catalog_signature_v2(
  payload_bytes: &[u8],
  sig_v2_json: &[u8],
  trusted_keys: &[justfixit_jfx::HybridPublicKeyV2],
) -> Result<String, CatalogSecurityError> {
  let envelope =
    justfixit_jfx::parse_envelope_v2_json(sig_v2_json).map_err(map_hybrid_v2_security_err)?;
  justfixit_jfx::verify_hybrid_v2(
    justfixit_jfx::HybridDomain::Catalog,
    payload_bytes,
    &envelope,
    trusted_keys,
  )
  .map_err(map_hybrid_v2_security_err)
}

/// Verify a detached hybrid v2 (`ML-DSA-87 + ECDSA P-384 / SHA-384`) signature
/// sidecar (`<pack>.jfxsig.gz.sig.v2`) over `justfixit-sigpack-v2\n || compressed_bytes`
/// **before** any gzip decompression (`ADR-019` Phase 2).
///
/// Enforces mandatory conjunction (BOTH P-384 and ML-DSA-87 must verify) and
/// strict `<= 16 KiB` envelope bounds. Returns the matched trusted `key_id`.
pub fn verify_sigpack_signature_v2(
  compressed_bytes: &[u8],
  sig_v2_json: &[u8],
  trusted_keys: &[justfixit_jfx::HybridPublicKeyV2],
) -> Result<String, CatalogSecurityError> {
  let envelope =
    justfixit_jfx::parse_envelope_v2_json(sig_v2_json).map_err(map_hybrid_v2_security_err)?;
  justfixit_jfx::verify_hybrid_v2(
    justfixit_jfx::HybridDomain::Sigpack,
    compressed_bytes,
    &envelope,
    trusted_keys,
  )
  .map_err(map_hybrid_v2_security_err)
}

/// Verify a detached `catalog.json` signature (`catalog.json.sig` and/or
/// `catalog.json.sig.v2`) under an explicit [`justfixit_jfx::SignatureVerificationPolicy`]
/// (`ADR-019`).
///
/// - `HybridV2Required`: requires `sig_v2_json` and verifies `HybridDomain::Catalog`
///   against `v2_trusted_keys`. Legacy v1-only catalogs are rejected fail-closed.
/// - `DualTransition { require_v2_when_present }`:
///   - If `sig_v2_json` is present and `require_v2_when_present || !v2_trusted_keys.is_empty()`,
///     MUST verify `HybridDomain::Catalog` via hybrid v2 (never falls back to v1).
///   - Otherwise requires `sig_v1_bytes` and verifies v1 Ed25519 (`CATALOG_SIG_DOMAIN`).
pub fn verify_catalog_signature_with_policy(
  payload_bytes: &[u8],
  sig_v1_bytes: Option<&[u8]>,
  sig_v2_json: Option<&[u8]>,
  v1_trusted_pubkeys_hex: &[String],
  v2_trusted_keys: &[justfixit_jfx::HybridPublicKeyV2],
  policy: justfixit_jfx::SignatureVerificationPolicy,
) -> Result<String, CatalogSecurityError> {
  match policy {
    justfixit_jfx::SignatureVerificationPolicy::HybridV2Required => {
      let v2_json = sig_v2_json.ok_or_else(|| {
        CatalogSecurityError::InvalidSignatureFormat(
          "missing required catalog.json.sig.v2 under HybridV2Required policy".into(),
        )
      })?;
      verify_catalog_signature_v2(payload_bytes, v2_json, v2_trusted_keys)
    }
    justfixit_jfx::SignatureVerificationPolicy::DualTransition {
      require_v2_when_present,
    } => {
      if let Some(v2_json) = sig_v2_json
        && (require_v2_when_present || !v2_trusted_keys.is_empty())
      {
        return verify_catalog_signature_v2(payload_bytes, v2_json, v2_trusted_keys);
      }
      let v1_sig = sig_v1_bytes.ok_or_else(|| {
        CatalogSecurityError::InvalidSignatureFormat("missing catalog.json.sig".into())
      })?;
      verify_catalog_signature(payload_bytes, v1_sig, v1_trusted_pubkeys_hex)
    }
  }
}

/// Verify a detached `.jfxsig.gz` signature pack signature (`.sig` and/or `.sig.v2`)
/// under an explicit [`justfixit_jfx::SignatureVerificationPolicy`] BEFORE any gzip
/// decompression (`ADR-019`).
pub fn verify_sigpack_signature_with_policy(
  compressed_bytes: &[u8],
  sig_v1_bytes: Option<&[u8]>,
  sig_v2_json: Option<&[u8]>,
  v1_trusted_pubkeys_hex: &[String],
  v2_trusted_keys: &[justfixit_jfx::HybridPublicKeyV2],
  policy: justfixit_jfx::SignatureVerificationPolicy,
) -> Result<String, CatalogSecurityError> {
  match policy {
    justfixit_jfx::SignatureVerificationPolicy::HybridV2Required => {
      let v2_json = sig_v2_json.ok_or_else(|| {
        CatalogSecurityError::InvalidSignatureFormat(
          "missing required .jfxsig.gz.sig.v2 under HybridV2Required policy".into(),
        )
      })?;
      verify_sigpack_signature_v2(compressed_bytes, v2_json, v2_trusted_keys)
    }
    justfixit_jfx::SignatureVerificationPolicy::DualTransition {
      require_v2_when_present,
    } => {
      if let Some(v2_json) = sig_v2_json
        && (require_v2_when_present || !v2_trusted_keys.is_empty())
      {
        return verify_sigpack_signature_v2(compressed_bytes, v2_json, v2_trusted_keys);
      }
      let v1_sig = sig_v1_bytes.ok_or_else(|| {
        CatalogSecurityError::InvalidSignatureFormat("missing .jfxsig.gz.sig".into())
      })?;
      verify_signature_pack_signature(compressed_bytes, v1_sig, v1_trusted_pubkeys_hex)
    }
  }
}

/// Strictly verify and load a `.jfxsig.gz` signature pack under an explicit
/// [`justfixit_jfx::SignatureVerificationPolicy`] (verify BEFORE decompress).
#[allow(clippy::too_many_arguments)]
pub fn verify_and_load_signature_pack_with_policy(
  expected_pack_id: &str,
  expected_version: &str,
  expected_sha256: &str,
  compressed_bytes: &[u8],
  sig_v1_bytes: Option<&[u8]>,
  sig_v2_json: Option<&[u8]>,
  v1_trusted_pubkeys_hex: &[String],
  v2_trusted_keys: &[justfixit_jfx::HybridPublicKeyV2],
  policy: justfixit_jfx::SignatureVerificationPolicy,
) -> Result<SignaturePack, ResilienceError> {
  verify_compressed_pack_size_and_hash(expected_sha256, compressed_bytes)?;
  verify_sigpack_signature_with_policy(
    compressed_bytes,
    sig_v1_bytes,
    sig_v2_json,
    v1_trusted_pubkeys_hex,
    v2_trusted_keys,
    policy,
  )?;
  gunzip_and_validate_signature_pack(expected_pack_id, expected_version, compressed_bytes)
}

/// Strictly verify and load a `.jfxsig.gz` signature pack using a detached
/// hybrid v2 (`ML-DSA-87 + ECDSA P-384 / SHA-384`) `.sig.v2` envelope (`ADR-019` Phase 2).
///
/// Order of checks (fail-closed, zero untrusted decompression):
/// 1. Compressed size `<= MAX_COMPRESSED_PACK_BYTES` (4 MiB)
/// 2. Strict `sha256:<64-hex>` match on raw compressed bytes
/// 3. Hybrid v2 signature over `justfixit-sigpack-v2\n || compressed_bytes`
///    verified BEFORE decompressing a single byte
/// 4. Bounded gunzip (`<= MAX_DECOMPRESSED_PACK_BYTES`) + zero trailing garbage
/// 5. Strict schema & identity validation
pub fn verify_and_load_signature_pack_v2(
  expected_pack_id: &str,
  expected_version: &str,
  expected_sha256: &str,
  compressed_bytes: &[u8],
  sig_v2_json: &[u8],
  trusted_keys: &[justfixit_jfx::HybridPublicKeyV2],
) -> Result<SignaturePack, ResilienceError> {
  verify_compressed_pack_size_and_hash(expected_sha256, compressed_bytes)?;
  // Verify hybrid v2 signature BEFORE gunzipping a single byte.
  verify_sigpack_signature_v2(compressed_bytes, sig_v2_json, trusted_keys)?;
  gunzip_and_validate_signature_pack(expected_pack_id, expected_version, compressed_bytes)
}

fn verify_compressed_pack_size_and_hash(
  expected_sha256: &str,
  compressed_bytes: &[u8],
) -> Result<(), ResilienceError> {
  if compressed_bytes.len() > MAX_COMPRESSED_PACK_BYTES {
    return Err(ResilienceError::CompressedPackTooLarge {
      actual: compressed_bytes.len(),
      max: MAX_COMPRESSED_PACK_BYTES,
    });
  }
  let Some(want_hex) = expected_sha256.strip_prefix("sha256:") else {
    return Err(ResilienceError::InvalidPackSchema(
      "expected_sha256 must start with 'sha256:' prefix".into(),
    ));
  };
  if want_hex.len() != 64 || !want_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
    return Err(ResilienceError::InvalidPackSchema(
      "expected_sha256 must contain 64 hex characters after 'sha256:'".into(),
    ));
  }
  let actual_hex: String = Sha256::digest(compressed_bytes)
    .iter()
    .map(|b| format!("{b:02x}"))
    .collect();
  if !actual_hex.eq_ignore_ascii_case(want_hex) {
    return Err(ResilienceError::PackHashMismatch {
      expected: expected_sha256.to_string(),
      actual: format!("sha256:{actual_hex}"),
    });
  }
  Ok(())
}

fn gunzip_and_validate_signature_pack(
  expected_pack_id: &str,
  expected_version: &str,
  compressed_bytes: &[u8],
) -> Result<SignaturePack, ResilienceError> {
  let mut cursor = std::io::Cursor::new(compressed_bytes);
  let mut decoder = GzDecoder::new(&mut cursor);
  let mut decompressed = Vec::new();
  {
    let mut limited = (&mut decoder).take((MAX_DECOMPRESSED_PACK_BYTES + 1) as u64);
    limited.read_to_end(&mut decompressed)?;
  }
  if decompressed.len() > MAX_DECOMPRESSED_PACK_BYTES {
    return Err(ResilienceError::DecompressedPackTooLarge {
      max: MAX_DECOMPRESSED_PACK_BYTES,
    });
  }
  let consumed = decoder.into_inner().position() as usize;
  if consumed != compressed_bytes.len() {
    return Err(ResilienceError::InvalidPackSchema(format!(
      "unexpected trailing bytes after gzip member ({} trailing)",
      compressed_bytes.len().saturating_sub(consumed)
    )));
  }

  let pack: SignaturePack = serde_json::from_slice(&decompressed)?;
  if pack.schema_version != 1 {
    return Err(ResilienceError::InvalidPackSchema(format!(
      "unsupported schema_version {} (expected 1)",
      pack.schema_version
    )));
  }
  if pack.pack_id != expected_pack_id || pack.version != expected_version {
    return Err(ResilienceError::InvalidPackSchema(format!(
      "pack identity mismatch: expected {expected_pack_id}@{expected_version}, got {}@{}",
      pack.pack_id, pack.version
    )));
  }
  if pack.rules.len() > MAX_SIGNATURE_RULES {
    return Err(ResilienceError::InvalidPackSchema(format!(
      "rule count {} exceeds limit {MAX_SIGNATURE_RULES}",
      pack.rules.len()
    )));
  }
  let mut seen_ids = HashSet::with_capacity(pack.rules.len());
  for rule in &pack.rules {
    if rule.id.trim().is_empty()
      || rule.category.trim().is_empty()
      || rule.severity.trim().is_empty()
      || rule.pattern.trim().is_empty()
    {
      return Err(ResilienceError::InvalidPackSchema(
        "signature rule must have non-empty id, category, severity, and pattern".into(),
      ));
    }
    if !seen_ids.insert(rule.id.as_str()) {
      return Err(ResilienceError::InvalidPackSchema(format!(
        "duplicate signature rule id: {}",
        rule.id
      )));
    }
  }
  Ok(pack)
}

/// Strictly verify and load a `.jfxsig.gz` signature pack (ADR-018 Pillar 5).
///
/// Order of checks (fail-closed, zero untrusted decompression):
/// 1. Compressed size `<= MAX_COMPRESSED_PACK_BYTES` (4 MiB)
/// 2. Strict `sha256:<64-hex>` match on raw compressed bytes
/// 3. Detached Ed25519 signature over `SIGPACK_SIG_DOMAIN || compressed_bytes`
/// verifies against `trusted_pubkeys_hex` (`verify_strict`)
/// 4. Bounded gunzip with hard `MAX_DECOMPRESSED_PACK_BYTES` (16 MiB) cap and
///    zero trailing garbage bytes after the gzip member
/// 5. Strict schema validation (`schema_version == 1`, identity matches catalog,
///    rule count `<= MAX_SIGNATURE_RULES`, unique non-empty rule IDs, non-empty
///    category/severity/pattern)
pub fn verify_and_load_signature_pack(
  expected_pack_id: &str,
  expected_version: &str,
  expected_sha256: &str,
  compressed_bytes: &[u8],
  sig_bytes: &[u8],
  trusted_pubkeys_hex: &[String],
) -> Result<SignaturePack, ResilienceError> {
  // 1-2. Compressed size cap + strict `sha256:<64-hex>` check on raw compressed bytes
  verify_compressed_pack_size_and_hash(expected_sha256, compressed_bytes)?;

  // 3. Domain-separated detached Ed25519 signature check BEFORE decompressing a single byte
  verify_signature_pack_signature(compressed_bytes, sig_bytes, trusted_pubkeys_hex)?;

  // 4-5. Bounded gunzip + strict schema & identity validation
  gunzip_and_validate_signature_pack(expected_pack_id, expected_version, compressed_bytes)
}

/// On-disk metadata sidecar stored alongside each verified `.jfxsig.gz` pack
/// inside `<slot_dir>/signature-packs/<pack_id>.jfxsig.meta.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredSignaturePackMeta {
  pub pack_id: String,
  pub version: String,
  pub hash: String,
}

/// Validate a URL/filesystem-safe signature pack ID or version segment
/// (`^[A-Za-z0-9][A-Za-z0-9._-]*$`, no `".."`).
pub fn is_safe_pack_segment(seg: &str) -> bool {
  let bytes = seg.as_bytes();
  if bytes.is_empty() || bytes.len() > 128 || seg.contains("..") {
    return false;
  }
  bytes[0].is_ascii_alphanumeric()
    && bytes
      .iter()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Returns `true` if `ks.revoked_signature_packs` revokes `pack_id` (either
/// all versions via exact `pack_id`, or `pack_id@version`).
pub fn is_signature_pack_revoked(ks: &KillSwitch, pack_id: &str, version: Option<&str>) -> bool {
  ks.is_signature_pack_version_revoked(pack_id, version)
}

/// Cryptographically verified signature-pack bytes returned by
/// [`read_reusable_signature_pack`] / [`read_reusable_signature_pack_with_policy`]
/// so unchanged packs can be staged across A/B generations without redundant
/// decompression or re-verification.
///
/// Fields are private so callers cannot construct this type without passing
/// signature verification.
#[derive(Debug, Clone)]
pub struct VerifiedSignaturePackBytes {
  pack_id: String,
  version: String,
  hash: String,
  gz_bytes: Vec<u8>,
  sig_bytes: Option<Vec<u8>>,
  sig_v2_bytes: Option<Vec<u8>>,
}

impl VerifiedSignaturePackBytes {
  /// Byte length of the verified compressed `.jfxsig.gz` payload.
  pub fn compressed_len(&self) -> usize {
    self.gz_bytes.len()
  }
}

fn write_signature_pack_files(
  packs_dir: &Path,
  pack_id: &str,
  version: &str,
  expected_sha256: &str,
  compressed_bytes: &[u8],
  sig_bytes: Option<&[u8]>,
  sig_v2_bytes: Option<&[u8]>,
) -> Result<(), ResilienceError> {
  ensure_safe_dir(packs_dir)?;
  let gz_path = packs_dir.join(format!("{pack_id}.jfxsig.gz"));
  let sig_path = packs_dir.join(format!("{pack_id}.jfxsig.gz.sig"));
  let sig_v2_path = packs_dir.join(format!("{pack_id}.jfxsig.gz.sig.v2"));
  let meta_path = packs_dir.join(format!("{pack_id}.jfxsig.meta.json"));

  let meta = StoredSignaturePackMeta {
    pack_id: pack_id.to_string(),
    version: version.to_string(),
    hash: expected_sha256.to_string(),
  };
  let meta_bytes = serde_json::to_vec_pretty(&meta)?;

  atomic_write_checked(&gz_path, compressed_bytes)?;
  if let Some(sig) = sig_bytes {
    atomic_write_checked(&sig_path, sig)?;
  } else {
    reject_if_symlink(&sig_path)?;
    if std::fs::symlink_metadata(&sig_path).is_ok() {
      std::fs::remove_file(&sig_path)?;
    }
  }
  if let Some(sig_v2) = sig_v2_bytes {
    atomic_write_checked(&sig_v2_path, sig_v2)?;
  } else {
    reject_if_symlink(&sig_v2_path)?;
    if std::fs::symlink_metadata(&sig_v2_path).is_ok() {
      std::fs::remove_file(&sig_v2_path)?;
    }
  }
  atomic_write_checked(&meta_path, &meta_bytes)?;
  Ok(())
}

/// Verify a `.jfxsig.gz` signature pack (hash + detached Ed25519 + bounded
/// gunzip + strict schema) BEFORE writing `<pack_id>.jfxsig.gz`, `.sig`, and
/// `.meta.json` atomically into `packs_dir` (ADR-018 Phase 3).
pub fn save_verified_signature_pack(
  packs_dir: &Path,
  pack_id: &str,
  version: &str,
  expected_sha256: &str,
  compressed_bytes: &[u8],
  sig_bytes: &[u8],
  trusted_pubkeys_hex: &[String],
) -> Result<SignaturePack, ResilienceError> {
  save_verified_signature_pack_with_policy(
    packs_dir,
    pack_id,
    version,
    expected_sha256,
    compressed_bytes,
    Some(sig_bytes),
    None,
    trusted_pubkeys_hex,
    &[],
    justfixit_jfx::SignatureVerificationPolicy::DualTransition {
      require_v2_when_present: true,
    },
  )
}

/// Verify a `.jfxsig.gz` signature pack under an explicit
/// [`justfixit_jfx::SignatureVerificationPolicy`] BEFORE writing `<pack_id>.jfxsig.gz`,
/// optional `.sig`, optional `.sig.v2`, and `.meta.json` atomically into `packs_dir`.
#[allow(clippy::too_many_arguments)]
pub fn save_verified_signature_pack_with_policy(
  packs_dir: &Path,
  pack_id: &str,
  version: &str,
  expected_sha256: &str,
  compressed_bytes: &[u8],
  sig_v1_bytes: Option<&[u8]>,
  sig_v2_bytes: Option<&[u8]>,
  v1_trusted_pubkeys_hex: &[String],
  v2_trusted_keys: &[justfixit_jfx::HybridPublicKeyV2],
  policy: justfixit_jfx::SignatureVerificationPolicy,
) -> Result<SignaturePack, ResilienceError> {
  if !is_safe_pack_segment(pack_id) || !is_safe_pack_segment(version) {
    return Err(ResilienceError::InvalidPackSchema(format!(
      "unsafe signature pack identity: {pack_id}@{version}"
    )));
  }
  let verified = verify_and_load_signature_pack_with_policy(
    pack_id,
    version,
    expected_sha256,
    compressed_bytes,
    sig_v1_bytes,
    sig_v2_bytes,
    v1_trusted_pubkeys_hex,
    v2_trusted_keys,
    policy,
  )?;

  write_signature_pack_files(
    packs_dir,
    pack_id,
    version,
    expected_sha256,
    compressed_bytes,
    sig_v1_bytes,
    sig_v2_bytes,
  )?;
  Ok(verified)
}

/// Write a previously verified [`VerifiedSignaturePackBytes`] into `packs_dir`
/// without redundant re-verification.
pub fn save_reused_signature_pack(
  packs_dir: &Path,
  verified: &VerifiedSignaturePackBytes,
) -> Result<(), ResilienceError> {
  write_signature_pack_files(
    packs_dir,
    &verified.pack_id,
    &verified.version,
    &verified.hash,
    &verified.gz_bytes,
    verified.sig_bytes.as_deref(),
    verified.sig_v2_bytes.as_deref(),
  )
}

/// Try reading an already-verified [`VerifiedSignaturePackBytes`] for
/// `(pack_id, version, expected_sha256)` from `packs_dir` (used to reuse
/// unchanged packs across A/B promotions without re-downloading).
pub fn read_reusable_signature_pack(
  packs_dir: &Path,
  pack_id: &str,
  version: &str,
  expected_sha256: &str,
  trusted_pubkeys_hex: &[String],
) -> Option<VerifiedSignaturePackBytes> {
  read_reusable_signature_pack_with_policy(
    packs_dir,
    pack_id,
    version,
    expected_sha256,
    trusted_pubkeys_hex,
    &[],
    justfixit_jfx::SignatureVerificationPolicy::DualTransition {
      require_v2_when_present: true,
    },
  )
}

/// Policy-aware variant of [`read_reusable_signature_pack`] supporting `.sig.v2`
/// hybrid v2 sidecars (`ADR-019`).
#[allow(clippy::too_many_arguments)]
pub fn read_reusable_signature_pack_with_policy(
  packs_dir: &Path,
  pack_id: &str,
  version: &str,
  expected_sha256: &str,
  v1_trusted_pubkeys_hex: &[String],
  v2_trusted_keys: &[justfixit_jfx::HybridPublicKeyV2],
  policy: justfixit_jfx::SignatureVerificationPolicy,
) -> Option<VerifiedSignaturePackBytes> {
  if !is_safe_pack_segment(pack_id) || !is_safe_pack_segment(version) {
    return None;
  }
  let gz_path = packs_dir.join(format!("{pack_id}.jfxsig.gz"));
  let sig_path = packs_dir.join(format!("{pack_id}.jfxsig.gz.sig"));
  let sig_v2_path = packs_dir.join(format!("{pack_id}.jfxsig.gz.sig.v2"));
  let gz =
    read_regular_file_if_present(packs_dir, &gz_path, MAX_COMPRESSED_PACK_BYTES as u64).ok()??;
  let sig = read_regular_file_if_present(packs_dir, &sig_path, 1024).ok()?;
  let sig_v2 = read_regular_file_if_present(
    packs_dir,
    &sig_v2_path,
    justfixit_jfx::MAX_ENVELOPE_V2_HEADER_BYTES as u64,
  )
  .ok()?;
  verify_and_load_signature_pack_with_policy(
    pack_id,
    version,
    expected_sha256,
    &gz,
    sig.as_deref(),
    sig_v2.as_deref(),
    v1_trusted_pubkeys_hex,
    v2_trusted_keys,
    policy,
  )
  .ok()?;
  Some(VerifiedSignaturePackBytes {
    pack_id: pack_id.to_string(),
    version: version.to_string(),
    hash: expected_sha256.to_string(),
    gz_bytes: gz,
    sig_bytes: sig,
    sig_v2_bytes: sig_v2,
  })
}

/// Purge any signature packs in `packs_dir` revoked by `ks` (refusing symlinks
/// and corrupt metadata; cleaning orphaned `.jfxsig.gz` / `.jfxsig.gz.sig`
/// files as well). Returns the sorted list of purged `pack_id`s.
pub fn purge_revoked_signature_packs(
  packs_dir: &Path,
  ks: &KillSwitch,
) -> Result<Vec<String>, ResilienceError> {
  if ks.revoked_signature_packs.is_empty() {
    return Ok(Vec::new());
  }
  match std::fs::symlink_metadata(packs_dir) {
    Ok(meta) => {
      if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(ResilienceError::SymlinkRejected(
          packs_dir.display().to_string(),
        ));
      }
    }
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
    Err(e) => return Err(ResilienceError::Io(e)),
  }

  let mut pack_ids = BTreeSet::new();
  for entry in std::fs::read_dir(packs_dir)? {
    let entry = entry?;
    let path = entry.path();
    reject_if_symlink(&path)?;
    let Some(name) = entry.file_name().to_str().map(str::to_string) else {
      continue;
    };
    let stem = name
      .strip_suffix(".jfxsig.meta.json")
      .or_else(|| name.strip_suffix(".jfxsig.gz.sig.v2"))
      .or_else(|| name.strip_suffix(".jfxsig.gz.sig"))
      .or_else(|| name.strip_suffix(".jfxsig.gz"));
    if let Some(pack_id) = stem {
      if !is_safe_pack_segment(pack_id) {
        return Err(ResilienceError::InvalidPackSchema(format!(
          "unsafe signature pack filename in {}: {name}",
          packs_dir.display()
        )));
      }
      pack_ids.insert(pack_id.to_string());
    }
  }

  let mut purged = Vec::new();
  for pack_id in pack_ids {
    let meta_path = packs_dir.join(format!("{pack_id}.jfxsig.meta.json"));
    let version = match read_regular_file_if_present(packs_dir, &meta_path, MAX_STATE_FILE_BYTES)? {
      Some(raw) => {
        let meta: StoredSignaturePackMeta = serde_json::from_slice(&raw)?;
        if meta.pack_id != pack_id || !is_safe_pack_segment(&meta.version) {
          return Err(ResilienceError::InvalidPackSchema(format!(
            "corrupt or mismatched signature pack metadata for {pack_id}"
          )));
        }
        Some(meta.version)
      }
      None => {
        // If any version-pinned revocation targets this pack_id, an orphaned
        // payload lacking `.meta.json` cannot have its version verified: fail closed.
        let has_versioned_revocation = ks.revoked_signature_packs.iter().any(|e| {
          e.trim()
            .split_once('@')
            .is_some_and(|(rev_id, _)| rev_id == pack_id)
        });
        if has_versioned_revocation && !is_signature_pack_revoked(ks, &pack_id, None) {
          return Err(ResilienceError::InvalidPackSchema(format!(
            "orphaned signature pack files for {pack_id} missing metadata during versioned revocation"
          )));
        }
        None
      }
    };

    if is_signature_pack_revoked(ks, &pack_id, version.as_deref()) {
      for target in [
        packs_dir.join(format!("{pack_id}.jfxsig.gz")),
        packs_dir.join(format!("{pack_id}.jfxsig.gz.sig")),
        packs_dir.join(format!("{pack_id}.jfxsig.gz.sig.v2")),
        meta_path,
      ] {
        reject_if_symlink(&target)?;
        if std::fs::symlink_metadata(&target).is_ok() {
          std::fs::remove_file(&target)?;
        }
      }
      purged.push(pack_id);
    }
  }
  Ok(purged)
}

/// Load and cryptographically re-verify all active non-revoked `.jfxsig.gz`
/// signature packs for `base_dir` assuming the [`RolloutRing::Production`]
/// endpoint ring (ADR-018 Phase 3).
///
/// Delegates to [`load_active_signature_packs_for_ring`] with
/// [`RolloutRing::Production`].
pub fn load_active_signature_packs(
  base_dir: &Path,
  trusted_pubkeys_hex: &[String],
) -> Result<Vec<SignaturePack>, ResilienceError> {
  load_active_signature_packs_for_ring(base_dir, RolloutRing::Production, trusted_pubkeys_hex)
}

/// Load and cryptographically re-verify all active non-revoked `.jfxsig.gz`
/// signature packs for `base_dir` and `device_ring` (ADR-018 Phase 3 /
//).
///
/// # Parameters
/// - `base_dir`: Agent data root containing `generations/` and `cache/`.
/// - `device_ring`: Endpoint rollout ring used to determine which packs in the
///   signed active catalog are required to be present on disk (`entry.ring >= device_ring`).
/// - `trusted_pubkeys_hex`: Trusted Ed25519 public keys (primary + rotation).
///
/// # Security Invariants (Fail-Closed)
/// - Resolves `<active_slot>/signature-packs` once `active_sequence > 0`
///   (failing closed if missing/symlinked) and binds every loaded pack's
///   `(pack_id, version, hash)` to the Ed25519-verified `<active_slot>/catalog.json`
///   so an attacker cannot locally downgrade or substitute an older signed pack.
/// - **Pack completeness:** When `active_sequence > 0`, every
///   `(pack_id, entry)` in `catalog.signature_packs` where
///   `entry.ring >= device_ring` and not revoked by global `kill_switch.json`
///   MUST be present and verified on disk; missing packs fail closed with
///   [`ResilienceError::InvalidPackSchema`].
/// - Uses `<base_dir>/cache/signature-packs` before the first promoted generation.
/// - Evaluates revocations against the global `<base_dir>/cache/kill_switch.json`
///   so revoked packs stay disabled even after crash-loop LKG rollbacks.
/// - Fails closed on corrupt/symlinked `generations/state.json`, corrupt
///   `kill_switch.json`, orphaned `.jfxsig.gz`/`.sig` files without metadata,
///   symlinked pack files, or tampered/unsigned packs.
pub fn load_active_signature_packs_for_ring(
  base_dir: &Path,
  device_ring: RolloutRing,
  trusted_pubkeys_hex: &[String],
) -> Result<Vec<SignaturePack>, ResilienceError> {
  let (v2_keys, policy) = resolve_hybrid_v2_trust_config();
  load_active_signature_packs_with_policy(
    base_dir,
    device_ring,
    trusted_pubkeys_hex,
    &v2_keys,
    policy,
  )
}

/// Policy-aware loader for active non-revoked `.jfxsig.gz` signature packs
/// enforcing [`justfixit_jfx::SignatureVerificationPolicy`] across BOTH
/// `<active_slot>/catalog.json` (`HybridDomain::Catalog`) and each pack
/// (`HybridDomain::Sigpack`) (`ADR-019`).
pub fn load_active_signature_packs_with_policy(
  base_dir: &Path,
  device_ring: RolloutRing,
  v1_trusted_pubkeys_hex: &[String],
  v2_trusted_keys: &[justfixit_jfx::HybridPublicKeyV2],
  policy: justfixit_jfx::SignatureVerificationPolicy,
) -> Result<Vec<SignaturePack>, ResilienceError> {
  let store = GenerationStore::open(base_dir)?;
  let ks = load_kill_switch(&base_dir.join("cache"))?;

  let active_sequence = store.state().active_sequence;
  let (packs_dir, active_catalog) = if active_sequence > 0 {
    let active_dir = store.active_dir();
    reject_if_symlink(&active_dir)?;
    let cat_path = active_dir.join("catalog.json");
    let cat_sig_path = active_dir.join("catalog.json.sig");
    let cat_sig_v2_path = active_dir.join("catalog.json.sig.v2");
    let cat_raw = read_regular_file_if_present(&active_dir, &cat_path, 16 * 1024 * 1024)?
      .ok_or_else(|| {
        ResilienceError::InvalidPolicy(format!(
          "active generation catalog.json missing: {}",
          cat_path.display()
        ))
      })?;
    let cat_sig_v1 = read_regular_file_if_present(&active_dir, &cat_sig_path, 1024)?;
    let cat_sig_v2 = read_regular_file_if_present(
      &active_dir,
      &cat_sig_v2_path,
      justfixit_jfx::MAX_ENVELOPE_V2_HEADER_BYTES as u64,
    )?;
    verify_catalog_signature_with_policy(
      &cat_raw,
      cat_sig_v1.as_deref(),
      cat_sig_v2.as_deref(),
      v1_trusted_pubkeys_hex,
      v2_trusted_keys,
      policy,
    )?;
    let catalog: Catalog = serde_json::from_slice(&cat_raw)?;
    if catalog.sequence != active_sequence {
      return Err(ResilienceError::InvalidPolicy(format!(
        "active generation catalog sequence mismatch: state has {}, catalog has {}",
        active_sequence, catalog.sequence
      )));
    }
    (store.active_signature_packs_dir(), Some(catalog))
  } else {
    (base_dir.join("cache").join("signature-packs"), None)
  };

  match std::fs::symlink_metadata(&packs_dir) {
    Ok(meta) => {
      if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(ResilienceError::SymlinkRejected(
          packs_dir.display().to_string(),
        ));
      }
    }
    Err(e) if e.kind() == std::io::ErrorKind::NotFound && active_sequence == 0 => {
      return Ok(Vec::new());
    }
    Err(e) => {
      return Err(ResilienceError::InvalidPolicy(format!(
        "active signature-packs dir {} missing or unreadable: {e}",
        packs_dir.display()
      )));
    }
  }

  let mut meta_stems = BTreeSet::new();
  let mut payload_stems = BTreeSet::new();
  for entry in std::fs::read_dir(&packs_dir)? {
    let entry = entry?;
    let path = entry.path();
    reject_if_symlink(&path)?;
    let Some(name) = entry.file_name().to_str().map(str::to_string) else {
      continue;
    };
    if let Some(stem) = name.strip_suffix(".jfxsig.meta.json") {
      meta_stems.insert(stem.to_string());
    } else if let Some(stem) = name
      .strip_suffix(".jfxsig.gz.sig.v2")
      .or_else(|| name.strip_suffix(".jfxsig.gz.sig"))
      .or_else(|| name.strip_suffix(".jfxsig.gz"))
    {
      payload_stems.insert(stem.to_string());
    }
  }

  for stem in &payload_stems {
    if !meta_stems.contains(stem) {
      return Err(ResilienceError::InvalidPackSchema(format!(
        "orphaned signature pack artifact without metadata for '{stem}'"
      )));
    }
  }

  let mut loaded = Vec::new();
  let mut loaded_ids = BTreeSet::new();
  for stem in meta_stems {
    let meta_name = format!("{stem}.jfxsig.meta.json");
    let meta_path = packs_dir.join(&meta_name);
    let raw_meta = read_regular_file_if_present(&packs_dir, &meta_path, MAX_STATE_FILE_BYTES)?
      .ok_or_else(|| {
        ResilienceError::InvalidPackSchema(format!("missing metadata file {meta_name}"))
      })?;
    let meta: StoredSignaturePackMeta = serde_json::from_slice(&raw_meta)?;
    if !is_safe_pack_segment(&meta.pack_id)
      || !is_safe_pack_segment(&meta.version)
      || meta.pack_id != stem
    {
      return Err(ResilienceError::InvalidPackSchema(format!(
        "metadata filename mismatch or unsafe id in {meta_name}"
      )));
    }
    if is_signature_pack_revoked(&ks, &meta.pack_id, Some(&meta.version)) {
      continue;
    }

    if let Some(ref catalog) = active_catalog {
      let expected = catalog.signature_packs.get(&meta.pack_id).ok_or_else(|| {
        ResilienceError::InvalidPackSchema(format!(
          "signature pack '{}' is not listed in signed active catalog (sequence {})",
          meta.pack_id, catalog.sequence
        ))
      })?;
      if expected.version != meta.version || !expected.hash.eq_ignore_ascii_case(&meta.hash) {
        return Err(ResilienceError::InvalidPackSchema(format!(
          "signature pack '{}' does not match signed active catalog: expected {} ({}), found {} ({})",
          meta.pack_id, expected.version, expected.hash, meta.version, meta.hash
        )));
      }
    }

    let gz_path = packs_dir.join(format!("{}.jfxsig.gz", meta.pack_id));
    let sig_path = packs_dir.join(format!("{}.jfxsig.gz.sig", meta.pack_id));
    let sig_v2_path = packs_dir.join(format!("{}.jfxsig.gz.sig.v2", meta.pack_id));
    let gz = read_regular_file_if_present(&packs_dir, &gz_path, MAX_COMPRESSED_PACK_BYTES as u64)?
      .ok_or_else(|| {
        ResilienceError::InvalidPackSchema(format!(
          "missing .jfxsig.gz payload for pack {}",
          meta.pack_id
        ))
      })?;
    let sig_v1 = read_regular_file_if_present(&packs_dir, &sig_path, 1024)?;
    let sig_v2 = read_regular_file_if_present(
      &packs_dir,
      &sig_v2_path,
      justfixit_jfx::MAX_ENVELOPE_V2_HEADER_BYTES as u64,
    )?;

    let pack = verify_and_load_signature_pack_with_policy(
      &meta.pack_id,
      &meta.version,
      &meta.hash,
      &gz,
      sig_v1.as_deref(),
      sig_v2.as_deref(),
      v1_trusted_pubkeys_hex,
      v2_trusted_keys,
      policy,
    )?;
    loaded_ids.insert(pack.pack_id.clone());
    loaded.push(pack);
  }

  // Fail-closed pack completeness: in a promoted A/B slot, every
  // ring-eligible non-revoked pack declared by the signed active catalog MUST
  // have been loaded from disk so deleting pack files cannot silently disable
  // detection coverage.
  if let Some(ref catalog) = active_catalog {
    for (pack_id, entry) in &catalog.signature_packs {
      if entry.ring < device_ring {
        continue;
      }
      if is_signature_pack_revoked(&ks, pack_id, Some(&entry.version)) {
        continue;
      }
      if !loaded_ids.contains(pack_id) {
        return Err(ResilienceError::InvalidPackSchema(format!(
          "expected active signature pack '{}' (version {}) declared in signed catalog (sequence {}) is missing from {}",
          pack_id,
          entry.version,
          catalog.sequence,
          packs_dir.display()
        )));
      }
    }
  }

  Ok(loaded)
}

/// Deterministic match produced by [`match_signature_packs`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureMatch {
  pub pack_id: String,
  pub pack_version: String,
  pub rule_id: String,
  pub category: String,
  pub severity: String,
  pub description: String,
  pub matched_pattern: String,
  pub matched_indicator: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub recommended_package_id: Option<String>,
}

fn severity_rank(severity: &str) -> u8 {
  match severity.to_ascii_lowercase().as_str() {
    "critical" => 0,
    "high" => 1,
    "medium" => 2,
    "low" => 3,
    _ => 4,
  }
}

/// Status of loading and verifying active `.jfxsig.gz` signature packs during
/// a live diagnostic/scan evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureEvaluationStatus {
  /// Active packs verified and evaluated cleanly (may be 0 packs before first sync).
  Ok,
  /// No trusted Ed25519 keys were configured; skipped fail-closed.
  NoTrustedKeys,
  /// Active pack verification or load failed (missing, corrupt, tampered,
  /// symlinked, or catalog mismatch); failed closed with zero matches without
  /// crashing the daemon.
  FailedClosed,
}

/// Structured result returned by [`evaluate_active_signature_packs`] and
/// [`evaluate_active_signature_packs_for_ring`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureEvaluation {
  /// Verification/load outcome (`ok`, `no_trusted_keys`, or `failed_closed`).
  pub status: SignatureEvaluationStatus,
  /// Number of cryptographically verified signature packs evaluated.
  pub packs_loaded: usize,
  /// Total number of rules evaluated across `packs_loaded`.
  pub rules_evaluated: usize,
  /// Deterministic severity-ranked matches (always empty unless `status == Ok`).
  pub matches: Vec<SignatureMatch>,
  /// Structured diagnostic error when `status != Ok`.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error: Option<String>,
}

/// Load active verified `.jfxsig.gz` signature packs under `base_dir` for the
/// [`RolloutRing::Production`] ring and evaluate `indicators` fail-closed.
///
///
/// Never panics or propagates load errors that could crash the daemon: if
/// trusted keys are absent or active packs are missing, corrupt, tampered, or
/// symlinked, logs a warning and returns empty `matches` alongside a
/// structured [`SignatureEvaluationStatus`] and `error`.
pub fn evaluate_active_signature_packs(
  base_dir: &Path,
  trusted_pubkeys_hex: &[String],
  indicators: &[String],
) -> SignatureEvaluation {
  evaluate_active_signature_packs_for_ring(
    base_dir,
    RolloutRing::Production,
    trusted_pubkeys_hex,
    indicators,
  )
}

/// Load active verified `.jfxsig.gz` signature packs under `base_dir` for
/// `device_ring` and evaluate `indicators` fail-closed.
///
/// # Parameters
/// - `base_dir`: Agent data root containing `generations/` and `cache/`.
/// - `device_ring`: Endpoint rollout ring from the machine `CatalogPolicyConfig`.
/// - `trusted_pubkeys_hex`: Trusted Ed25519 public keys (primary + rotation).
/// - `indicators`: Observed endpoint indicators to evaluate against verified rules.
///
/// # Fail-Closed Guarantee
/// - Empty or blank `trusted_pubkeys_hex` returns [`SignatureEvaluationStatus::NoTrustedKeys`]
///   with zero matches.
/// - Any [`load_active_signature_packs_for_ring`] error (missing pack, bad Ed25519
///   signature, hash mismatch, symlink, corrupt state/kill-switch, or catalog mismatch)
///   logs a warning and returns [`SignatureEvaluationStatus::FailedClosed`] with zero matches.
pub fn evaluate_active_signature_packs_for_ring(
  base_dir: &Path,
  device_ring: RolloutRing,
  trusted_pubkeys_hex: &[String],
  indicators: &[String],
) -> SignatureEvaluation {
  let (v2_keys, policy) = resolve_hybrid_v2_trust_config();
  evaluate_active_signature_packs_with_policy(
    base_dir,
    device_ring,
    trusted_pubkeys_hex,
    &v2_keys,
    policy,
    indicators,
  )
}

/// Policy-aware evaluation of active `.jfxsig.gz` signature packs under
/// `base_dir` for `device_ring`, enforcing
/// [`justfixit_jfx::SignatureVerificationPolicy`] across both catalog
/// (`HybridDomain::Catalog`) and signature packs (`HybridDomain::Sigpack`)
/// (`ADR-019`).
pub fn evaluate_active_signature_packs_with_policy(
  base_dir: &Path,
  device_ring: RolloutRing,
  v1_trusted_pubkeys_hex: &[String],
  v2_trusted_keys: &[justfixit_jfx::HybridPublicKeyV2],
  policy: justfixit_jfx::SignatureVerificationPolicy,
  indicators: &[String],
) -> SignatureEvaluation {
  let has_v1 = v1_trusted_pubkeys_hex.iter().any(|k| !k.trim().is_empty());
  let has_v2 = !v2_trusted_keys.is_empty();
  if !has_v2 && (policy.requires_hybrid_v2() || !has_v1) {
    tracing::warn!(
      base_dir = %base_dir.display(),
      ?policy,
      "skipping active signature pack evaluation: no trusted signing keys configured for active policy"
    );
    return SignatureEvaluation {
      status: SignatureEvaluationStatus::NoTrustedKeys,
      packs_loaded: 0,
      rules_evaluated: 0,
      matches: Vec::new(),
      error: Some("no trusted signing keys configured for active policy".to_string()),
    };
  }

  match load_active_signature_packs_with_policy(
    base_dir,
    device_ring,
    v1_trusted_pubkeys_hex,
    v2_trusted_keys,
    policy,
  ) {
    Ok(packs) => {
      let packs_loaded = packs.len();
      let rules_evaluated: usize = packs.iter().map(|p| p.rules.len()).sum();
      let matches = match_signature_packs(&packs, indicators);
      SignatureEvaluation {
        status: SignatureEvaluationStatus::Ok,
        packs_loaded,
        rules_evaluated,
        matches,
        error: None,
      }
    }
    Err(err) => {
      tracing::warn!(
        error = %err,
        base_dir = %base_dir.display(),
        ring = ?device_ring,
        "active signature pack load failed closed; returning zero matches"
      );
      SignatureEvaluation {
        status: SignatureEvaluationStatus::FailedClosed,
        packs_loaded: 0,
        rules_evaluated: 0,
        matches: Vec::new(),
        error: Some(err.to_string()),
      }
    }
  }
}

/// Non-DNS local file extensions excluded from automatic domain-pattern
/// inference so filename rules like `malware.exe` or `agent.plist` remain
/// literal path/name matches unless explicitly tagged `IndicatorKind::Domain`.
const NON_DOMAIN_FILE_EXTENSIONS: &[&str] = &[
  "bak", "bat", "cfg", "class", "cmd", "conf", "cpl", "db", "dll", "dmg", "doc", "docx", "drv",
  "dylib", "exe", "hta", "inf", "ini", "jar", "json", "lnk", "log", "msi", "ocx", "pdf", "pkg",
  "plist", "pptx", "pyc", "rar", "reg", "scr", "sqlite", "sys", "tar", "tmp", "txt", "vbs", "wasm",
  "xls", "xlsx", "xml",
];

/// Returns `true` if `pat_lower` (already trimmed and lowercased) represents a
/// DNS domain/hostname pattern (matching `build-signature-pack.mjs`'s `DOMAIN_RE`
/// plus optional trailing FQDN dot, excluding common local file extensions).
pub fn is_domain_pattern(pat_lower: &str) -> bool {
  let trimmed = pat_lower.trim().trim_end_matches('.');
  if trimmed.len() < 4 || trimmed.len() > 253 || !trimmed.is_ascii() {
    return false;
  }
  let mut label_count = 0usize;
  let mut last_label = "";
  for label in trimmed.split('.') {
    if label.is_empty() || label.len() > 63 {
      return false;
    }
    let bytes = label.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
      return false;
    }
    if !bytes
      .iter()
      .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    {
      return false;
    }
    label_count += 1;
    last_label = label;
  }
  if label_count < 2 {
    return false;
  }
  let valid_tld = (last_label.len() >= 2 && last_label.bytes().all(|b| b.is_ascii_alphabetic()))
    || (last_label.len() >= 6 && last_label.starts_with("xn--"));
  if !valid_tld {
    return false;
  }
  !NON_DOMAIN_FILE_EXTENSIONS.contains(&last_label)
}

fn host_matches_domain(host: &str, domain: &str) -> bool {
  let host = host.trim_end_matches('.');
  if host.is_empty() || domain.is_empty() {
    return false;
  }
  if host == domain {
    return true;
  }
  // Subdomain match requires a strict DNS `.` label boundary immediately before
  // `domain`. Checking byte `b'.'` (0x2E) is UTF-8 safe because ASCII bytes
  // never appear as continuation bytes in multi-byte UTF-8 sequences.
  host.len() > domain.len()
    && host.ends_with(domain)
    && host.as_bytes()[host.len() - domain.len() - 1] == b'.'
}

fn is_valid_host_token(host: &str) -> bool {
  let host = host.trim_end_matches('.');
  if host.is_empty() || host.len() > 253 {
    return false;
  }
  let mut labels = 0usize;
  for label in host.split('.') {
    if label.is_empty() || label.len() > 63 {
      return false;
    }
    let mut chars = label.chars();
    let Some(first) = chars.next() else {
      return false;
    };
    let last = label.chars().next_back().unwrap_or(first);
    if !first.is_alphanumeric() || !last.is_alphanumeric() {
      return false;
    }
    if !label.chars().all(|c| c.is_alphanumeric() || c == '-') {
      return false;
    }
    labels += 1;
  }
  labels >= 2
}

fn strip_optional_numeric_port(hostport: &str) -> Option<&str> {
  match hostport.rsplit_once(':') {
    Some((host, port)) => {
      if !host.contains(':')
        && (port.is_empty()
          || (port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()))
      {
        Some(host)
      } else {
        None
      }
    }
    None => Some(hostport),
  }
}

fn extract_host_from_url_token(token: &str) -> Option<&str> {
  // Support `key=https://host/path` ONLY when `=` occurs before `://` and the
  // key contains no URL path/query/fragment delimiters (`/`, `\`, `?`, `#`), so
  // query-embedded URLs under a benign host (`https://good.example/?u=https://evil.com`)
  // evaluate strictly against `good.example`.
  let scheme_idx = token.find("://")?;
  let candidate = if let Some(eq_idx) = token[..scheme_idx].rfind('=') {
    let key = &token[..eq_idx];
    if key.contains('/') || key.contains('\\') || key.contains('?') || key.contains('#') {
      return None;
    }
    &token[eq_idx + 1..]
  } else {
    token
  };

  let (scheme, after_scheme) = candidate.split_once("://")?;
  if scheme.is_empty() || scheme == "file" {
    return None;
  }
  let mut scheme_bytes = scheme.bytes();
  if !scheme_bytes.next()?.is_ascii_alphabetic()
    || !scheme_bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
  {
    return None;
  }

  // Include `\` alongside `/` per WHATWG URL parsing so `https://evil.com\path`
  // and `https://evil.com\@good.example/` terminate authority at `evil.com`.
  let authority_end = after_scheme
    .find(['/', '\\', '?', '#', '"', '\'', ')', ']', '>', ',', ';'])
    .unwrap_or(after_scheme.len());
  let authority = &after_scheme[..authority_end];
  if authority.is_empty() {
    return None;
  }

  // Strip optional userinfo (`user:pass@host`) using the LAST `@` so
  // `https://evil.com@good.example/` resolves strictly to `good.example`.
  let hostport = authority
    .rsplit_once('@')
    .map_or(authority, |(_, rest)| rest);
  if hostport.is_empty() || hostport.starts_with('[') {
    return None;
  }

  let host = strip_optional_numeric_port(hostport)?;
  is_valid_host_token(host).then_some(host)
}

fn looks_like_filesystem_path(s: &str) -> bool {
  let trimmed = s.trim();
  if trimmed.starts_with('/')
    || trimmed.starts_with("~/")
    || trimmed.starts_with("~\\")
    || trimmed.starts_with("\\\\")
  {
    return true;
  }
  let bytes = trimmed.as_bytes();
  bytes.len() >= 3
    && bytes[0].is_ascii_alphabetic()
    && bytes[1] == b':'
    && (bytes[2] == b'\\' || bytes[2] == b'/')
}

/// Enforce ReDoS-free DNS label-boundary matching of `domain_lower` against a
/// Unicode-lowercased indicator string `indicator_lower`.
///
/// # Matching Semantics
/// - **Matches:** exact hostnames (`evil.com`), subdomains (`sub.evil.com`),
///   optional `:port` (`evil.com:443`), and URL/origin authorities
///   (`https://sub.evil.com/path`, `https://evil.com:443/x`,
///   `https://evil.com\path`, `chrome:origin=https://sub.evil.com/push`).
/// - **Rejects:** prefix collisions (`notevil.com`), super-domain suffix
///   collisions (`evil.com.attacker.org`, `evil.com.internal`), filesystem
///   paths (`/tmp/evil.com.txt`, `/tmp/logs (evil.com)/out.txt`,
///   `C:\Temp\notes;evil.com`), `file://` URLs, userinfo spoofing
///   (`https://evil.com@good.example/`), and URL path/query mentions under
///   another host (`https://good.example/search?q=a,evil.com`,
///   `https://good.example/path;evil.com`, `https://good.example/page(evil.com)`).
pub fn matches_domain_pattern(indicator_lower: &str, domain_lower: &str) -> bool {
  let domain = domain_lower.trim().trim_end_matches('.');
  if domain.is_empty() {
    return false;
  }

  // Whole-indicator filesystem paths (which may contain spaces + parenthesized
  // names like `/tmp/logs (evil.com)/out.txt`) never represent DNS origins.
  if !indicator_lower.contains("://") && looks_like_filesystem_path(indicator_lower) {
    return false;
  }

  // Stage 1: split ONLY on whitespace and outer quote/angle-bracket wrappers so
  // RFC 3986 URLs containing `,`, `;`, `(`, `)` in paths/queries and filesystem
  // paths containing `;` or `()` stay intact before authority extraction.
  for coarse in
    indicator_lower.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>'))
  {
    if coarse.is_empty() {
      continue;
    }

    if coarse.contains("://") {
      let trimmed = coarse
        .trim_start_matches(['(', '[', ',', ';', '!', '?', ':'])
        .trim_end_matches(['!', '?', ':', ',', ';', ')', ']']);
      if let Some(host) = extract_host_from_url_token(trimmed)
        && host_matches_domain(host, domain)
      {
        return true;
      }
      continue;
    }

    // Reject filesystem path chunks (`/tmp/evil.com.txt`, `C:\Temp\notes;evil.com`)
    // intact before any secondary delimiter splitting.
    if coarse.contains('/') || coarse.contains('\\') {
      continue;
    }

    // Stage 2: non-URL, non-path token — split on list/bracket delimiters.
    for raw_token in coarse.split(['(', ')', '[', ']', ',', ';']) {
      let token = raw_token.trim_matches(['!', '?', ':']);
      if token.is_empty() || token.contains('@') {
        continue;
      }

      let hostport = token.rsplit_once('=').map_or(token, |(_, rhs)| rhs);
      let hostport = hostport.trim_end_matches('.');
      if let Some(host) = strip_optional_numeric_port(hostport)
        && is_valid_host_token(host)
        && host_matches_domain(host, domain)
      {
        return true;
      }
    }
  }

  false
}

fn rule_uses_domain_matching(rule: &SignatureRule, pat_lower: &str) -> bool {
  match rule.indicator_kind {
    Some(IndicatorKind::Domain | IndicatorKind::BrowserOrigin) => true,
    Some(_) => false,
    None => is_domain_pattern(pat_lower),
  }
}

fn indicator_kinds_compatible(rule_kind: Option<IndicatorKind>, obs_kind: IndicatorKind) -> bool {
  let Some(rk) = rule_kind else {
    return true;
  };
  if rk == IndicatorKind::Generic || obs_kind == IndicatorKind::Generic {
    return true;
  }
  if matches!(rk, IndicatorKind::Domain | IndicatorKind::BrowserOrigin)
    && matches!(
      obs_kind,
      IndicatorKind::Domain | IndicatorKind::BrowserOrigin
    )
  {
    return true;
  }
  rk == obs_kind
}

/// Match verified [`SignaturePack`] rules against observed endpoint indicator
/// strings using ReDoS-proof Unicode case-folding (`.to_lowercase()`) and
/// DNS label-boundary matching for domain/host rules.
///
/// Rules explicitly tagged [`IndicatorKind::Domain`] or
/// [`IndicatorKind::BrowserOrigin`], as well as any rule whose pattern matches
/// [`is_domain_pattern`] (e.g., `evil.com`, `search.myway.com`), enforce
/// [`matches_domain_pattern`] so prefix collisions (`notevil.com`),
/// super-domain collisions (`evil.com.attacker.org`), and file paths
/// (`/tmp/evil.com.txt`) never false-positive.
///
/// Results are deduplicated per `(pack_id, rule_id)` and sorted deterministically
/// by severity (`critical` > `high` > `medium` > `low`), then `pack_id`, then
/// `rule_id`.
pub fn match_signature_packs(
  packs: &[SignaturePack],
  observed_indicators: &[String],
) -> Vec<SignatureMatch> {
  if packs.is_empty() || observed_indicators.is_empty() {
    return Vec::new();
  }
  let lowered_indicators: Vec<(&str, String)> = observed_indicators
    .iter()
    .filter(|s| !s.trim().is_empty())
    .map(|s| (s.as_str(), s.to_lowercase()))
    .collect();
  if lowered_indicators.is_empty() {
    return Vec::new();
  }

  let mut matches = Vec::new();
  let mut seen = HashSet::new();

  for pack in packs {
    for rule in &pack.rules {
      let pat = rule.pattern.trim();
      if pat.is_empty() {
        continue;
      }
      let pat_lower = pat.to_lowercase();
      let domain_mode = rule_uses_domain_matching(rule, &pat_lower);
      let hit = lowered_indicators.iter().find(|(_, ind_lower)| {
        if domain_mode {
          matches_domain_pattern(ind_lower, &pat_lower)
        } else {
          ind_lower.contains(&pat_lower)
        }
      });
      if let Some((orig_indicator, _)) = hit
        && seen.insert((pack.pack_id.as_str(), rule.id.as_str()))
      {
        matches.push(SignatureMatch {
          pack_id: pack.pack_id.clone(),
          pack_version: pack.version.clone(),
          rule_id: rule.id.clone(),
          category: rule.category.clone(),
          severity: rule.severity.clone(),
          description: rule.description.clone(),
          matched_pattern: rule.pattern.clone(),
          matched_indicator: (*orig_indicator).to_string(),
          recommended_package_id: rule.recommended_package_id.clone(),
        });
      }
    }
  }

  matches.sort_by(|a, b| {
    severity_rank(&a.severity)
      .cmp(&severity_rank(&b.severity))
      .then_with(|| a.pack_id.cmp(&b.pack_id))
      .then_with(|| a.rule_id.cmp(&b.rule_id))
  });
  matches
}

/// Match verified [`SignaturePack`] rules against typed [`ObservedIndicator`]
/// entries with strict kind compatibility, Unicode `.to_lowercase()` folding,
/// and DNS label-boundary matching.
///
/// File-path indicators (`IndicatorKind::FilePath`) never match domain/origin
/// rules, and typed rules only match compatible indicator kinds.
pub fn match_typed_signature_packs(
  packs: &[SignaturePack],
  observed_indicators: &[ObservedIndicator],
) -> Vec<SignatureMatch> {
  if packs.is_empty() || observed_indicators.is_empty() {
    return Vec::new();
  }
  let lowered_indicators: Vec<(IndicatorKind, &str, String)> = observed_indicators
    .iter()
    .filter(|ind| !ind.value.trim().is_empty())
    .map(|ind| (ind.kind, ind.value.as_str(), ind.value.to_lowercase()))
    .collect();
  if lowered_indicators.is_empty() {
    return Vec::new();
  }

  let mut matches = Vec::new();
  let mut seen = HashSet::new();

  for pack in packs {
    for rule in &pack.rules {
      let pat = rule.pattern.trim();
      if pat.is_empty() {
        continue;
      }
      let pat_lower = pat.to_lowercase();
      let domain_mode = rule_uses_domain_matching(rule, &pat_lower);
      let hit = lowered_indicators.iter().find(|(obs_kind, _, ind_lower)| {
        if !indicator_kinds_compatible(rule.indicator_kind, *obs_kind) {
          return false;
        }
        if domain_mode {
          if *obs_kind == IndicatorKind::FilePath {
            return false;
          }
          matches_domain_pattern(ind_lower, &pat_lower)
        } else {
          ind_lower.contains(&pat_lower)
        }
      });
      if let Some((_, orig_indicator, _)) = hit
        && seen.insert((pack.pack_id.as_str(), rule.id.as_str()))
      {
        matches.push(SignatureMatch {
          pack_id: pack.pack_id.clone(),
          pack_version: pack.version.clone(),
          rule_id: rule.id.clone(),
          category: rule.category.clone(),
          severity: rule.severity.clone(),
          description: rule.description.clone(),
          matched_pattern: rule.pattern.clone(),
          matched_indicator: (*orig_indicator).to_string(),
          recommended_package_id: rule.recommended_package_id.clone(),
        });
      }
    }
  }

  matches.sort_by(|a, b| {
    severity_rank(&a.severity)
      .cmp(&severity_rank(&b.severity))
      .then_with(|| a.pack_id.cmp(&b.pack_id))
      .then_with(|| a.rule_id.cmp(&b.rule_id))
  });
  matches
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use ed25519_dalek::{Signer, SigningKey};
  use rand::rngs::OsRng;

  fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
  }

  fn sha256_prefixed(data: &[u8]) -> String {
    format!(
      "sha256:{}",
      Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
    )
  }

  #[test]
  fn freshness_and_sequence_reject_rollback_quarantine_and_expiry() {
    let now = DateTime::parse_from_rfc3339("2026-12-05T12:00:00Z")
      .unwrap()
      .with_timezone(&Utc);
    let mut cat = Catalog::empty();
    cat.sequence = 10;
    cat.expires_at = Some("2026-12-10T00:00:00Z".into());

    // Newer sequence passes
    validate_catalog_freshness_and_sequence(&cat, 9, &[], now).unwrap();
    // Equal sequence (re-sync/idempotent) passes
    validate_catalog_freshness_and_sequence(&cat, 10, &[], now).unwrap();

    // Rollback (10 < 11) fails closed
    let err = validate_catalog_freshness_and_sequence(&cat, 11, &[], now).unwrap_err();
    assert!(matches!(
      err,
      CatalogSecurityError::RollbackRejected {
        received: 10,
        last_accepted: 11
      }
    ));

    // Quarantined sequence fails closed
    let err_q = validate_catalog_freshness_and_sequence(&cat, 5, &[10], now).unwrap_err();
    assert!(matches!(
      err_q,
      CatalogSecurityError::QuarantinedSequence { sequence: 10 }
    ));

    // Expired catalog fails closed
    cat.expires_at = Some("2026-12-04T23:59:59Z".into());
    let err_exp = validate_catalog_freshness_and_sequence(&cat, 5, &[], now).unwrap_err();
    assert!(matches!(
      err_exp,
      CatalogSecurityError::CatalogExpired { .. }
    ));
  }

  #[test]
  fn rollout_ring_hierarchy_and_deterministic_percentage_bucketing() {
    let canary_cat = RolloutPolicy {
      ring: RolloutRing::Canary,
      percentage: 100,
      min_soak_hours: 24,
    };
    let early_cat = RolloutPolicy {
      ring: RolloutRing::EarlyAccess,
      percentage: 100,
      min_soak_hours: 24,
    };
    let prod_cat = RolloutPolicy {
      ring: RolloutRing::Production,
      percentage: 100,
      min_soak_hours: 0,
    };

    // Production device rejects Canary & EarlyAccess, accepts Production
    assert!(!should_accept_rollout(
      &canary_cat,
      RolloutRing::Production,
      "dev-1",
      100
    ));
    assert!(!should_accept_rollout(
      &early_cat,
      RolloutRing::Production,
      "dev-1",
      100
    ));
    assert!(should_accept_rollout(
      &prod_cat,
      RolloutRing::Production,
      "dev-1",
      100
    ));

    // EarlyAccess device rejects Canary, accepts EarlyAccess & Production
    assert!(!should_accept_rollout(
      &canary_cat,
      RolloutRing::EarlyAccess,
      "dev-1",
      100
    ));
    assert!(should_accept_rollout(
      &early_cat,
      RolloutRing::EarlyAccess,
      "dev-1",
      100
    ));
    assert!(should_accept_rollout(
      &prod_cat,
      RolloutRing::EarlyAccess,
      "dev-1",
      100
    ));

    // Canary device accepts all rings
    assert!(should_accept_rollout(
      &canary_cat,
      RolloutRing::Canary,
      "dev-1",
      100
    ));

    // 0% blocks all; 50% splits deterministically across devices
    let zero_pct = RolloutPolicy {
      ring: RolloutRing::Production,
      percentage: 0,
      min_soak_hours: 0,
    };
    assert!(!should_accept_rollout(
      &zero_pct,
      RolloutRing::Production,
      "dev-1",
      100
    ));

    let half_pct = RolloutPolicy {
      ring: RolloutRing::Production,
      percentage: 50,
      min_soak_hours: 0,
    };
    let mut accepted = 0usize;
    for i in 0..200 {
      let id = format!("device-{i:04}");
      let first = should_accept_rollout(&half_pct, RolloutRing::Production, &id, 999);
      let second = should_accept_rollout(&half_pct, RolloutRing::Production, &id, 999);
      assert_eq!(first, second, "cohort bucketing must be deterministic");
      if first {
        accepted += 1;
      }
    }
    assert!(
      (70..=130).contains(&accepted),
      "50% rollout across 200 devices should accept roughly half, got {accepted}"
    );
  }

  #[test]
  fn load_or_create_device_id_persists_unique_stable_uuid() {
    let dir1 = tempfile::tempdir().unwrap();
    let dir2 = tempfile::tempdir().unwrap();
    let id1 = load_or_create_device_id(dir1.path()).unwrap();
    let id1_again = load_or_create_device_id(dir1.path()).unwrap();
    let id2 = load_or_create_device_id(dir2.path()).unwrap();
    assert_eq!(id1, id1_again);
    assert_ne!(id1, id2);
  }

  #[test]
  fn generation_store_blocks_double_promotion_while_unconfirmed_and_rolls_back_on_crash_loop() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = GenerationStore::open(dir.path()).unwrap();

    // Initial slot A is healthy
    assert_eq!(store.active_slot(), GenerationSlot::A);
    assert_eq!(store.staging_slot(), GenerationSlot::B);

    // Promote generation 100 into slot B (now unconfirmed)
    store.prepare_staging_slot().unwrap();
    let active_b = store.promote_staging(100).unwrap();
    assert_eq!(active_b, GenerationSlot::B);
    assert_eq!(store.state().lkg_slot, Some(GenerationSlot::A));

    // P1-1: Double promotion before confirm_healthy_boot MUST be rejected
    // so slot-a (LKG) can never be overwritten or aliased to active_slot!
    assert!(matches!(
      store.prepare_staging_slot(),
      Err(ResilienceError::UnconfirmedGeneration {
        active_slot: GenerationSlot::B,
        active_sequence: 100
      })
    ));
    assert!(matches!(
      store.promote_staging(150),
      Err(ResilienceError::UnconfirmedGeneration {
        active_slot: GenerationSlot::B,
        active_sequence: 100
      })
    ));

    // Confirm healthy boot -> now promotion is allowed again
    assert_eq!(
      store.record_startup_attempt().unwrap(),
      StartupDecision::ContinueActive {
        slot: GenerationSlot::B,
        sequence: 100
      }
    );
    store.confirm_healthy_boot().unwrap();
    assert!(store.state().last_known_good_confirmed);
    assert_eq!(store.state().pending_boot_count, 0);

    // Promote poison generation 200 into slot A -> crashes 3 times -> auto LKG rollback to B!
    store.prepare_staging_slot().unwrap();
    let active_a = store.promote_staging(200).unwrap();
    assert_eq!(active_a, GenerationSlot::A);
    assert_eq!(store.state().lkg_slot, Some(GenerationSlot::B));
    assert_eq!(store.state().lkg_sequence, 100);

    // Boot 1 & 2 crash before confirm_healthy_boot
    assert_eq!(
      store.record_startup_attempt().unwrap(),
      StartupDecision::ContinueActive {
        slot: GenerationSlot::A,
        sequence: 200
      }
    );
    assert_eq!(
      store.record_startup_attempt().unwrap(),
      StartupDecision::ContinueActive {
        slot: GenerationSlot::A,
        sequence: 200
      }
    );
    // Boot 3 triggers automatic LKG rollback and quarantines sequence 200
    assert_eq!(
      store.record_startup_attempt().unwrap(),
      StartupDecision::RolledBackToLkg {
        from_slot: GenerationSlot::A,
        to_slot: GenerationSlot::B,
        quarantined_sequence: 200,
        lkg_sequence: 100
      }
    );
    assert_eq!(store.active_slot(), GenerationSlot::B);
    assert_eq!(store.state().active_sequence, 100);
    assert_eq!(
      store.anti_rollback_watermark(),
      200,
      "anti-rollback watermark must stay monotonic on LKG rollback"
    );
    assert_eq!(store.state().rollbacks, 1);
    assert!(store.is_quarantined(200));

    // Reopening from disk preserves LKG state, watermark, and quarantine list
    let reopened = GenerationStore::open(dir.path()).unwrap();
    assert_eq!(reopened.active_slot(), GenerationSlot::B);
    assert_eq!(reopened.anti_rollback_watermark(), 200);
    assert!(reopened.is_quarantined(200));
  }

  #[cfg(unix)]
  #[test]
  fn dangling_symlinks_on_kill_switch_and_generation_state_fail_closed() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let ks_path = dir.path().join(KILL_SWITCH_FILE);
    symlink(dir.path().join("nonexistent-target"), &ks_path).unwrap();
    assert!(matches!(
      load_kill_switch(dir.path()),
      Err(ResilienceError::SymlinkRejected(_))
    ));

    let gen_dir = dir.path().join("generations");
    std::fs::create_dir_all(&gen_dir).unwrap();
    symlink(
      dir.path().join("nonexistent-state"),
      gen_dir.join("state.json"),
    )
    .unwrap();
    assert!(matches!(
      GenerationStore::open(dir.path()),
      Err(ResilienceError::SymlinkRejected(_))
    ));
  }

  fn sign_with_domain(key: &SigningKey, domain: &[u8], payload: &[u8]) -> [u8; 64] {
    let mut msg = Vec::with_capacity(domain.len() + payload.len());
    msg.extend_from_slice(domain);
    msg.extend_from_slice(payload);
    key.sign(&msg).to_bytes()
  }

  fn sign_sigpack_hex(key: &SigningKey, gz: &[u8]) -> Vec<u8> {
    hex(&sign_with_domain(key, SIGPACK_SIG_DOMAIN, gz)).into_bytes()
  }

  fn sign_catalog_hex(key: &SigningKey, raw: &[u8]) -> Vec<u8> {
    hex(&sign_with_domain(
      key,
      super::super::catalog::CATALOG_SIG_DOMAIN,
      raw,
    ))
    .into_bytes()
  }

  #[cfg(unix)]
  #[test]
  fn read_regular_file_if_present_rejects_fifo_without_blocking() {
    let dir = tempfile::tempdir().unwrap();
    let fifo_path = dir.path().join(KILL_SWITCH_FILE);
    let status = std::process::Command::new("mkfifo")
      .arg("-m")
      .arg("0600")
      .arg(&fifo_path)
      .status()
      .expect("mkfifo command must run on Unix");
    assert!(status.success(), "mkfifo failed with status {status}");

    // Must fail closed immediately without blocking for a FIFO writer
    let err = read_regular_file_if_present(dir.path(), &fifo_path, MAX_STATE_FILE_BYTES)
      .expect_err("FIFO must be rejected as non-regular file");
    assert!(matches!(err, ResilienceError::Io(_)));

    let ks_err = load_kill_switch(dir.path()).expect_err("load_kill_switch must reject FIFO");
    assert!(matches!(ks_err, ResilienceError::Io(_)));
  }

  #[cfg(unix)]
  #[test]
  fn ensure_safe_dir_and_read_reject_symlink_ancestor_above_root() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let real_target = dir.path().join("real");
    std::fs::create_dir_all(&real_target).unwrap();
    let link_parent = dir.path().join("link_parent");
    symlink(&real_target, &link_parent).unwrap();

    // `ensure_safe_dir` must inspect ALL existing ancestors, not stop at the first existing segment
    let nested_under_link = link_parent.join("sub").join("deep");
    assert!(matches!(
      ensure_safe_dir(&nested_under_link),
      Err(ResilienceError::SymlinkRejected(_))
    ));

    // `read_regular_file_if_present` must reject when an ancestor of `root` is a symlink
    std::fs::create_dir_all(real_target.join("cache")).unwrap();
    std::fs::write(real_target.join("cache/kill_switch.json"), b"{}").unwrap();
    let root_via_link = link_parent.join("cache");
    assert!(matches!(
      read_regular_file_if_present(
        &root_via_link,
        &root_via_link.join("kill_switch.json"),
        MAX_STATE_FILE_BYTES
      ),
      Err(ResilienceError::SymlinkRejected(_))
    ));
  }

  #[test]
  fn signature_pack_verifies_before_decompress_and_blocks_gzip_bomb_and_trailing_bytes() {
    let key = SigningKey::generate(&mut OsRng);
    let pk = hex(&key.verifying_key().to_bytes());

    let pack = SignaturePack {
      schema_version: 1,
      pack_id: "annoyware-core".into(),
      version: "2026.12.05".into(),
      sequence: 50,
      rules: vec![SignatureRule {
        id: "adware.browser.popup-hijack".into(),
        category: "malware".into(),
        severity: "high".into(),
        description: "Detects browser push-notification popup spam".into(),
        pattern: "notification_permission_spam".into(),
        recommended_package_id: Some("com.justfixit.browser.popup-cleanup".into()),
        indicator_kind: None,
      }],
    };

    let compressed = encode_signature_pack(&pack).unwrap();
    let hash = sha256_prefixed(&compressed);
    let sig = sign_with_domain(&key, SIGPACK_SIG_DOMAIN, &compressed);

    // Valid signed pack loads cleanly
    let loaded = verify_and_load_signature_pack(
      "annoyware-core",
      "2026.12.05",
      &hash,
      &compressed,
      &sig,
      std::slice::from_ref(&pk),
    )
    .unwrap();
    assert_eq!(loaded, pack);

    // Raw-bytes signature without SIGPACK_SIG_DOMAIN is rejected fail-closed
    let raw_sig = key.sign(&compressed).to_bytes();
    assert!(matches!(
      verify_and_load_signature_pack(
        "annoyware-core",
        "2026.12.05",
        &hash,
        &compressed,
        &raw_sig,
        std::slice::from_ref(&pk),
      ),
      Err(ResilienceError::Security(
        CatalogSecurityError::InvalidSignature
      ))
    ));

    // Cross-domain signature created with CATALOG_SIG_DOMAIN is rejected fail-closed
    let catalog_domain_sig =
      sign_with_domain(&key, super::super::catalog::CATALOG_SIG_DOMAIN, &compressed);
    assert!(matches!(
      verify_and_load_signature_pack(
        "annoyware-core",
        "2026.12.05",
        &hash,
        &compressed,
        &catalog_domain_sig,
        std::slice::from_ref(&pk),
      ),
      Err(ResilienceError::Security(
        CatalogSecurityError::InvalidSignature
      ))
    ));

    // Bare hex without sha256: prefix is rejected
    let bare_hex = hash.strip_prefix("sha256:").unwrap();
    assert!(matches!(
      verify_and_load_signature_pack(
        "annoyware-core",
        "2026.12.05",
        bare_hex,
        &compressed,
        &sig,
        std::slice::from_ref(&pk),
      ),
      Err(ResilienceError::InvalidPackSchema(_))
    ));

    // Trailing garbage after gzip member is rejected even if signed
    let mut with_trailing = compressed.clone();
    with_trailing.extend_from_slice(b"TRAILING");
    let trailing_hash = sha256_prefixed(&with_trailing);
    let trailing_sig = sign_with_domain(&key, SIGPACK_SIG_DOMAIN, &with_trailing);
    assert!(matches!(
      verify_and_load_signature_pack(
        "annoyware-core",
        "2026.12.05",
        &trailing_hash,
        &with_trailing,
        &trailing_sig,
        std::slice::from_ref(&pk),
      ),
      Err(ResilienceError::InvalidPackSchema(_))
    ));

    // Wrong key fails BEFORE decompression
    let other_key = SigningKey::generate(&mut OsRng);
    let other_pk = hex(&other_key.verifying_key().to_bytes());
    let err_sig = verify_and_load_signature_pack(
      "annoyware-core",
      "2026.12.05",
      &hash,
      &compressed,
      &sig,
      &[other_pk],
    )
    .unwrap_err();
    assert!(matches!(
      err_sig,
      ResilienceError::Security(CatalogSecurityError::InvalidSignature)
    ));

    // Identity mismatch rejected
    let err_id = verify_and_load_signature_pack(
      "different-pack",
      "2026.12.05",
      &hash,
      &compressed,
      &sig,
      std::slice::from_ref(&pk),
    )
    .unwrap_err();
    assert!(matches!(err_id, ResilienceError::InvalidPackSchema(_)));

    // Gzip bomb (16 MiB+ of zeroes compresses to ~17 KiB) is rejected by the
    // 16 MiB decompressed cap even if validly signed!
    let huge = vec![b'A'; MAX_DECOMPRESSED_PACK_BYTES + 1024];
    let mut enc = GzEncoder::new(Vec::new(), Compression::best());
    enc.write_all(&huge).unwrap();
    let bomb_gz = enc.finish().unwrap();
    assert!(bomb_gz.len() < MAX_COMPRESSED_PACK_BYTES);
    let bomb_hash = sha256_prefixed(&bomb_gz);
    let bomb_sig = sign_with_domain(&key, SIGPACK_SIG_DOMAIN, &bomb_gz);

    let err_bomb =
      verify_and_load_signature_pack("bomb", "1.0.0", &bomb_hash, &bomb_gz, &bomb_sig, &[pk])
        .unwrap_err();
    assert!(matches!(
      err_bomb,
      ResilienceError::DecompressedPackTooLarge { .. }
    ));
  }

  #[test]
  fn kill_switch_save_and_load_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let ks = KillSwitch {
      halt_all_auto_fixes: true,
      halt_catalog_sync: false,
      revoked_packages: vec![],
      revoked_signature_packs: vec!["bad-pack".into()],
    };
    save_kill_switch(dir.path(), &ks).unwrap();
    let loaded = load_kill_switch(dir.path()).unwrap();
    assert_eq!(loaded, ks);
  }

  #[test]
  fn catalog_policy_defaults_signed_required_in_release_and_rejects_invalid_fields() {
    assert!(default_require_signed_catalog_for_release(true));
    assert!(!default_require_signed_catalog_for_release(false));
    assert!(CatalogPolicyConfig::fail_closed_defaults().require_signed_catalog);
    assert_eq!(
      CatalogPolicyConfig::fail_closed_defaults().rollout_ring,
      RolloutRing::Production
    );

    let dir = tempfile::tempdir().unwrap();
    let missing_path = dir.path().join(CATALOG_POLICY_FILE);
    assert_eq!(
      CatalogPolicyConfig::load_from_path(&missing_path, false).unwrap(),
      CatalogPolicyConfig::default()
    );

    // Valid policy with rotation key
    let rot_key = SigningKey::generate(&mut OsRng);
    let rot_hex = hex(&rot_key.verifying_key().to_bytes());
    let valid_json = serde_json::json!({
      "rollout_ring": "early_access",
      "require_signed_catalog": true,
      "max_boot_failures": 5,
      "rotation_public_keys": [rot_hex]
    });
    std::fs::write(&missing_path, serde_json::to_vec(&valid_json).unwrap()).unwrap();
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      std::fs::set_permissions(&missing_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let loaded = CatalogPolicyConfig::load_from_path(&missing_path, false).unwrap();
    assert_eq!(loaded.rollout_ring, RolloutRing::EarlyAccess);
    assert!(loaded.require_signed_catalog);
    assert_eq!(loaded.max_boot_failures, 5);
    assert_eq!(loaded.rotation_public_keys.len(), 1);

    // Out-of-bounds max_boot_failures fails closed
    for bad_max in [0u32, MAX_BOOT_FAILURES_LIMIT + 1] {
      let bad = serde_json::json!({ "max_boot_failures": bad_max });
      std::fs::write(&missing_path, serde_json::to_vec(&bad).unwrap()).unwrap();
      assert!(matches!(
        CatalogPolicyConfig::load_from_path(&missing_path, false),
        Err(ResilienceError::InvalidPolicy(_))
      ));
    }

    // Unknown field fails closed (#[serde(deny_unknown_fields)])
    std::fs::write(
      &missing_path,
      br#"{"rollout_ring":"production","unexpected_knob":true}"#,
    )
    .unwrap();
    assert!(CatalogPolicyConfig::load_from_path(&missing_path, false).is_err());

    // Malformed rotation key fails closed
    std::fs::write(&missing_path, br#"{"rotation_public_keys":["not-hex"]}"#).unwrap();
    assert!(matches!(
      CatalogPolicyConfig::load_from_path(&missing_path, false),
      Err(ResilienceError::InvalidPolicy(_))
    ));
  }

  #[cfg(unix)]
  #[test]
  fn catalog_policy_rejects_symlinks_world_writable_and_non_root_when_required() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    let dir = tempfile::tempdir().unwrap();
    let policy_path = dir.path().join(CATALOG_POLICY_FILE);

    // 1. Symlinked policy file fails closed
    let target = dir.path().join("real.json");
    std::fs::write(&target, br#"{"require_signed_catalog":false}"#).unwrap();
    symlink(&target, &policy_path).unwrap();
    assert!(matches!(
      CatalogPolicyConfig::load_from_path(&policy_path, false),
      Err(ResilienceError::SymlinkRejected(_))
    ));
    std::fs::remove_file(&policy_path).unwrap();

    // 2. World-writable or group-writable policy file fails closed
    std::fs::write(&policy_path, br#"{"require_signed_catalog":false}"#).unwrap();
    std::fs::set_permissions(&policy_path, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(matches!(
      CatalogPolicyConfig::load_from_path(&policy_path, false),
      Err(ResilienceError::InvalidPolicy(_))
    ));
    std::fs::set_permissions(&policy_path, std::fs::Permissions::from_mode(0o664)).unwrap();
    assert!(matches!(
      CatalogPolicyConfig::load_from_path(&policy_path, false),
      Err(ResilienceError::InvalidPolicy(_))
    ));

    // 3. Non-root-owned file fails closed when require_root_owned=true
    std::fs::set_permissions(&policy_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let meta = std::fs::metadata(&policy_path).unwrap();
    if meta.uid() != 0 {
      assert!(matches!(
        CatalogPolicyConfig::load_from_path(&policy_path, true),
        Err(ResilienceError::InvalidPolicy(_))
      ));
    }
  }

  #[test]
  fn load_verified_with_trusted_keys_accepts_rotation_key_and_rejects_untrusted_or_empty() {
    let primary_sk = SigningKey::generate(&mut OsRng);
    let rotation_sk = SigningKey::generate(&mut OsRng);
    let untrusted_sk = SigningKey::generate(&mut OsRng);

    let primary_hex = hex(&primary_sk.verifying_key().to_bytes());
    let rotation_hex = hex(&rotation_sk.verifying_key().to_bytes());
    let untrusted_hex = hex(&untrusted_sk.verifying_key().to_bytes());

    let sign_pkg = |sk: &SigningKey| -> Vec<u8> {
      let body = serde_json::json!({
        "jfx_version": "1.0",
        "package_id": "com.justfixit.rotation.test",
        "version": "1.0.0",
        "metadata": {
          "name": "Rotation Test Fix",
          "description": "Verifies key rotation trust acceptance",
          "category": "network",
          "platform": ["windows", "macos", "linux"],
          "tags": ["rotation"]
        },
        "diagnostics": { "detection_rules": ["CHECK_DNS resolves 'www.google.com' == false"] },
        "execution": { "steps": [] },
        "rollback": { "steps": [] }
      });
      let content_hash = justfixit_jfx::recompute_content_hash(&body).unwrap();
      let sig = hex(&sk.sign(content_hash.as_bytes()).to_bytes());
      let mut full = body;
      full.as_object_mut().unwrap().insert(
        "signatures".to_string(),
        serde_json::json!({
          "platform": { "signer": "justfixit.ai", "signature": sig, "certificate": "cert" },
          "content_hash": content_hash
        }),
      );
      serde_json::to_vec(&full).unwrap()
    };

    let rot_pkg = sign_pkg(&rotation_sk);
    let untrusted_pkg = sign_pkg(&untrusted_sk);

    // 1. Empty key list fails closed.
    assert!(load_verified_with_trusted_keys(&rot_pkg, &[]).is_err());
    assert!(load_verified_with_trusted_keys(&rot_pkg, &["   ".to_string()]).is_err());

    // 2. Deduplication preserves primary + rotation key order cleanly.
    let keys = collect_trusted_jfx_keys(
      Some(&primary_hex),
      &[primary_hex.to_ascii_uppercase(), rotation_hex.clone()],
    );
    assert_eq!(keys, vec![primary_hex.clone(), rotation_hex.clone()]);

    // 3. Package signed by rotation key is rejected by primary alone, but
    //    accepted when primary + rotation key set is passed.
    assert!(load_verified_with_trusted_keys(&rot_pkg, std::slice::from_ref(&primary_hex)).is_err());
    let loaded = load_verified_with_trusted_keys(&rot_pkg, &keys)
      .expect("rotation-key-signed package must verify against trusted key set");
    assert_eq!(loaded.package_id, "com.justfixit.rotation.test");

    // 4. Package signed by an untrusted key is rejected against all trusted keys.
    assert_ne!(untrusted_hex, primary_hex);
    assert!(
      load_verified_with_trusted_keys(&untrusted_pkg, &keys).is_err(),
      "untrusted-key-signed package must fail closed"
    );
  }

  #[test]
  fn signature_pack_save_load_revoke_and_redos_free_matching() {
    let key = SigningKey::generate(&mut OsRng);
    let pk = hex(&key.verifying_key().to_bytes());
    let dir = tempfile::tempdir().unwrap();
    let packs_dir = dir.path().join("cache").join("signature-packs");

    let pack = SignaturePack {
      schema_version: 1,
      pack_id: "annoyware-browser-popups".into(),
      version: "2026.12.05".into(),
      sequence: 1,
      rules: vec![
        SignatureRule {
          id: "annoyware.low".into(),
          category: "cleaner".into(),
          severity: "low".into(),
          description: "Low severity junk".into(),
          pattern: "junk_cache_marker".into(),
          recommended_package_id: Some("com.justfixit.partner.bleachbit.install-ready".into()),
          indicator_kind: None,
        },
        SignatureRule {
          id: "hijack.critical".into(),
          category: "browser-hijack".into(),
          severity: "critical".into(),
          description: "Chrome managed policy hijack".into(),
          pattern: "ExtensionInstallForcelist".into(),
          recommended_package_id: Some("com.justfixit.browser.chrome-policies.unhijack".into()),
          indicator_kind: None,
        },
      ],
    };
    let gz = encode_signature_pack(&pack).unwrap();
    let hash = sha256_prefixed(&gz);
    let sig = sign_sigpack_hex(&key, &gz);

    save_verified_signature_pack(
      &packs_dir,
      "annoyware-browser-popups",
      "2026.12.05",
      &hash,
      &gz,
      &sig,
      std::slice::from_ref(&pk),
    )
    .unwrap();

    // Load active packs and verify deterministic severity-ranked matching (case-insensitive)
    let loaded = load_active_signature_packs(dir.path(), std::slice::from_ref(&pk)).unwrap();
    assert_eq!(loaded.len(), 1);
    let matches = match_signature_packs(
      &loaded,
      &[
        "found JUNK_CACHE_MARKER in browser dir".into(),
        "HKLM\\SOFTWARE\\Policies\\Google\\Chrome\\extensioninstallforcelist".into(),
        "duplicate EXTENSIONINSTALLFORCELIST entry".into(),
      ],
    );
    assert_eq!(matches.len(), 2);
    assert_eq!(matches[0].rule_id, "hijack.critical");
    assert_eq!(
      matches[0].recommended_package_id.as_deref(),
      Some("com.justfixit.browser.chrome-policies.unhijack")
    );
    assert_eq!(matches[1].rule_id, "annoyware.low");

    // Global revocation hides pack at load time even before purge
    let ks = KillSwitch {
      halt_all_auto_fixes: false,
      halt_catalog_sync: false,
      revoked_packages: vec![],
      revoked_signature_packs: vec!["annoyware-browser-popups@2026.12.05".into()],
    };
    save_kill_switch(&dir.path().join("cache"), &ks).unwrap();
    assert!(
      load_active_signature_packs(dir.path(), std::slice::from_ref(&pk))
        .unwrap()
        .is_empty()
    );

    // Purge removes on-disk pack files cleanly
    let purged = purge_revoked_signature_packs(&packs_dir, &ks).unwrap();
    assert_eq!(purged, vec!["annoyware-browser-popups"]);
    assert!(
      !packs_dir
        .join("annoyware-browser-popups.jfxsig.gz")
        .exists()
    );

    // Tampered .jfxsig.gz on disk fails closed when loading
    save_kill_switch(&dir.path().join("cache"), &KillSwitch::default()).unwrap();
    save_verified_signature_pack(
      &packs_dir,
      "annoyware-browser-popups",
      "2026.12.05",
      &hash,
      &gz,
      &sig,
      std::slice::from_ref(&pk),
    )
    .unwrap();
    std::fs::write(
      packs_dir.join("annoyware-browser-popups.jfxsig.gz"),
      b"tampered",
    )
    .unwrap();
    assert!(load_active_signature_packs(dir.path(), &[pk]).is_err());
  }

  #[test]
  fn curated_fixture_signature_packs_verify_and_match_in_rust() {
    let key = SigningKey::generate(&mut OsRng);
    let pk = hex(&key.verifying_key().to_bytes());
    let fixtures_dir =
      std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../fixtures/signature-packs");

    let mut verified_packs = Vec::new();
    for name in [
      "annoyware-browser-popups.json",
      "pup-cleaner-junk.json",
      "malware-persistence-indicators.json",
    ] {
      let raw = std::fs::read(fixtures_dir.join(name))
        .unwrap_or_else(|e| panic!("failed to read fixture {name}: {e}"));
      let pack: SignaturePack = serde_json::from_slice(&raw)
        .unwrap_or_else(|e| panic!("failed to deserialize {name} into SignaturePack: {e}"));
      let gz = encode_signature_pack(&pack).unwrap();
      let hash = sha256_prefixed(&gz);
      let sig = sign_sigpack_hex(&key, &gz);
      let verified = verify_and_load_signature_pack(
        &pack.pack_id,
        &pack.version,
        &hash,
        &gz,
        &sig,
        std::slice::from_ref(&pk),
      )
      .unwrap();
      verified_packs.push(verified);
    }

    let hits = match_signature_packs(
      &verified_packs,
      &[
        "chrome:notification_spam_origin=evil.example".into(),
        "service:WinDefend:disabled".into(),
        "disk:windows_temp_bloat_high".into(),
      ],
    );
    assert_eq!(hits.len(), 3);
    assert_eq!(hits[0].severity, "critical");
    assert_eq!(
      hits[0].recommended_package_id.as_deref(),
      Some("com.microsoft.defender.repair")
    );
    assert_eq!(hits[1].severity, "high");
    assert_eq!(
      hits[1].recommended_package_id.as_deref(),
      Some("com.justfixit.browser.popup-notifications.chrome-reset")
    );
    assert_eq!(hits[2].severity, "medium");
    assert_eq!(
      hits[2].recommended_package_id.as_deref(),
      Some("com.justfixit.performance.windows-disk-deep-clean")
    );
  }

  /// Cross-language end-to-end verification (Node `scripts/build-signature-pack.mjs`
  /// -> Rust `verify_and_load_signature_pack` + `match_signature_packs`) proving
  /// bit-for-bit RFC 1952 gzip + Ed25519 + JSON wire-schema interoperability.
  ///
  /// Skips gracefully in OSS snapshot exports (`JustFixIt-AI/justfixit-agent`)
  /// where `scripts/**` or `node` are unavailable unless `JFX_INTEROP_REQUIRED=1`.
  #[test]
  fn node_compiled_and_signed_signature_pack_verifies_and_matches_in_rust() {
    use base64::Engine;

    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../..");
    let script = repo_root.join("scripts").join("build-signature-pack.mjs");
    let fixture = repo_root
      .join("fixtures")
      .join("signature-packs")
      .join("annoyware-browser-popups.json");
    let interop_required = std::env::var("JFX_INTEROP_REQUIRED").as_deref() == Ok("1");
    let node_ok = std::process::Command::new("node")
      .arg("--version")
      .output()
      .is_ok_and(|o| o.status.success());

    if !script.exists() || !fixture.exists() || !node_ok {
      assert!(
        !interop_required,
        "JFX_INTEROP_REQUIRED=1 but prerequisites missing (script={}, fixture={}, node={node_ok})",
        script.exists(),
        fixture.exists()
      );
      eprintln!(
        "SKIP-INTEROP: skipping Node->Rust signature-pack interop test (script={}, fixture={}, node={node_ok})",
        script.exists(),
        fixture.exists()
      );
      return;
    }

    let key = SigningKey::generate(&mut OsRng);
    let pk_hex = hex(&key.verifying_key().to_bytes());

    // RFC 8410 Ed25519 PKCS#8 v1 DER = fixed 16-byte ASN.1 prefix + 32-byte seed.
    const ED25519_PKCS8_PREFIX: [u8; 16] = [
      0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
      0x20,
    ];
    let mut der = Vec::with_capacity(48);
    der.extend_from_slice(&ED25519_PKCS8_PREFIX);
    der.extend_from_slice(&key.to_bytes());
    let pem_begin = ["-----BEGIN ", "PRIVATE KEY-----"].concat();
    let pem_end = ["-----END ", "PRIVATE KEY-----"].concat();
    let pem = format!(
      "{pem_begin}\n{}\n{pem_end}\n",
      base64::engine::general_purpose::STANDARD.encode(&der)
    );

    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("ed25519.pem");
    std::fs::write(&key_path, pem).unwrap();
    let out_dir = dir.path().join("packs");

    let output = std::process::Command::new("node")
      .arg(&script)
      .arg("--in")
      .arg(&fixture)
      .arg("--out-dir")
      .arg(&out_dir)
      .arg("--sequence")
      .arg("42")
      .arg("--sign-key")
      .arg(&key_path)
      .output()
      .expect("failed to execute node");
    assert!(
      output.status.success(),
      "build-signature-pack.mjs failed: {}",
      String::from_utf8_lossy(&output.stderr)
    );

    let gz_bytes =
      std::fs::read(out_dir.join("annoyware-browser-popups-2026.12.05.jfxsig.gz")).unwrap();
    let sig_bytes =
      std::fs::read(out_dir.join("annoyware-browser-popups-2026.12.05.jfxsig.gz.sig")).unwrap();
    let meta_json: serde_json::Value = serde_json::from_slice(
      &std::fs::read(out_dir.join("annoyware-browser-popups-2026.12.05.jfxsig.meta.json")).unwrap(),
    )
    .unwrap();
    let expected_hash = meta_json["hash"].as_str().unwrap();

    let verified = verify_and_load_signature_pack(
      "annoyware-browser-popups",
      "2026.12.05",
      expected_hash,
      &gz_bytes,
      &sig_bytes,
      &[pk_hex],
    )
    .expect("Node-compiled and Ed25519-signed .jfxsig.gz must verify cleanly in Rust");
    assert_eq!(verified.sequence, 42);
    assert!(verified.rules.len() >= 10);

    let hits = match_signature_packs(
      &[verified],
      &["HKLM\\SOFTWARE\\Policies\\Google\\Chrome\\ExtensionInstallForcelist".into()],
    );
    assert_eq!(hits.len(), 1);
    assert_eq!(
      hits[0].recommended_package_id.as_deref(),
      Some("com.justfixit.browser.chrome-policies.unhijack")
    );
  }

  #[test]
  fn load_and_purge_signature_packs_fail_closed_on_orphans_corrupt_meta_and_catalog_substitution() {
    let key = SigningKey::generate(&mut OsRng);
    let pk = hex(&key.verifying_key().to_bytes());
    let dir = tempfile::tempdir().unwrap();
    let legacy_packs = dir.path().join("cache").join("signature-packs");
    std::fs::create_dir_all(&legacy_packs).unwrap();

    // 1. Orphaned .jfxsig.gz without .meta.json fails closed in load_active_signature_packs
    std::fs::write(legacy_packs.join("orphan-pack.jfxsig.gz"), b"dummy").unwrap();
    assert!(
      load_active_signature_packs(dir.path(), std::slice::from_ref(&pk)).is_err(),
      "orphaned .jfxsig.gz without .meta.json must fail closed"
    );

    // 2. Version-pinned revocation on orphan without metadata fails closed; whole-pack revokes and cleans orphan
    let ks_versioned = KillSwitch {
      revoked_signature_packs: vec!["orphan-pack@1.0.0".into()],
      ..KillSwitch::default()
    };
    assert!(
      purge_revoked_signature_packs(&legacy_packs, &ks_versioned).is_err(),
      "version-pinned revocation on orphan lacking metadata must fail closed"
    );
    let ks_all = KillSwitch {
      revoked_signature_packs: vec!["orphan-pack".into()],
      ..KillSwitch::default()
    };
    assert_eq!(
      purge_revoked_signature_packs(&legacy_packs, &ks_all).unwrap(),
      vec!["orphan-pack"]
    );
    assert!(!legacy_packs.join("orphan-pack.jfxsig.gz").exists());

    // 3. Corrupt .meta.json fails closed in purge_revoked_signature_packs
    std::fs::write(
      legacy_packs.join("bad-meta.jfxsig.meta.json"),
      b"{not valid json",
    )
    .unwrap();
    let ks_other = KillSwitch {
      revoked_signature_packs: vec!["bad-meta@1.0.0".into()],
      ..KillSwitch::default()
    };
    assert!(
      purge_revoked_signature_packs(&legacy_packs, &ks_other).is_err(),
      "corrupt .meta.json must fail closed during revocation purge"
    );
    std::fs::remove_file(legacy_packs.join("bad-meta.jfxsig.meta.json")).unwrap();

    // 4. Promoted A/B slot: missing signature-packs dir fails closed; local substitution
    //    of an older validly-signed pack not matching signed active catalog.json fails closed!
    let pack_v1 = SignaturePack {
      schema_version: 1,
      pack_id: "annoyware-pack".into(),
      version: "1.0.0".into(),
      sequence: 1,
      rules: vec![SignatureRule {
        id: "r1".into(),
        category: "annoyware".into(),
        severity: "high".into(),
        description: "v1".into(),
        pattern: "old_pattern".into(),
        recommended_package_id: None,
        indicator_kind: None,
      }],
    };
    let pack_v2 = SignaturePack {
      schema_version: 1,
      pack_id: "annoyware-pack".into(),
      version: "2.0.0".into(),
      sequence: 2,
      rules: vec![SignatureRule {
        id: "r2".into(),
        category: "annoyware".into(),
        severity: "high".into(),
        description: "v2".into(),
        pattern: "new_pattern".into(),
        recommended_package_id: None,
        indicator_kind: None,
      }],
    };
    let gz_v1 = encode_signature_pack(&pack_v1).unwrap();
    let hash_v1 = sha256_prefixed(&gz_v1);
    let sig_v1 = sign_sigpack_hex(&key, &gz_v1);

    let gz_v2 = encode_signature_pack(&pack_v2).unwrap();
    let hash_v2 = sha256_prefixed(&gz_v2);
    let sig_v2 = sign_sigpack_hex(&key, &gz_v2);

    let mut store = GenerationStore::open(dir.path()).unwrap();
    let staging = store.prepare_staging_slot().unwrap();
    std::fs::create_dir_all(staging.join("cache")).unwrap();
    std::fs::write(
      staging.join("cache/catalog.json"),
      br#"{"version":1,"updated_at":"2026-12-05T00:00:00Z","packages":{}}"#,
    )
    .unwrap();
    // Create a valid empty FTS5 index in staging
    let idx_path = staging.join("jfx-index.db");
    drop(justfixit_rag::CorpusBuilder::open(&idx_path).unwrap());
    justfixit_rag::CorpusBuilder::checkpoint_and_finalize_single_file(&idx_path).unwrap();

    let signed_cat = serde_json::json!({
      "version": 1,
      "sequence": 10,
      "updated_at": "2026-12-05T00:00:00Z",
      "signature_packs": {
        "annoyware-pack": {
          "version": "2.0.0",
          "hash": hash_v2,
          "size_bytes": gz_v2.len(),
          "format": "jfxsig-v1",
          "min_agent": "0.1.0",
          "ring": "production"
        }
      },
      "packages": {}
    })
    .to_string();
    let signed_cat_sig = sign_catalog_hex(&key, signed_cat.as_bytes());
    std::fs::write(staging.join("catalog.json"), signed_cat.as_bytes()).unwrap();
    std::fs::write(staging.join("catalog.json.sig"), &signed_cat_sig).unwrap();
    store.promote_staging(10).unwrap();

    // Missing signature-packs dir in promoted active slot fails closed in BOTH APIs
    assert!(store.verify_active_slot_integrity().is_err());
    assert!(load_active_signature_packs(dir.path(), std::slice::from_ref(&pk)).is_err());

    // Place validly-signed v1 pack into active slot expecting v2 -> MUST fail closed!
    let active_packs = store.active_signature_packs_dir();
    save_verified_signature_pack(
      &active_packs,
      "annoyware-pack",
      "1.0.0",
      &hash_v1,
      &gz_v1,
      &sig_v1,
      std::slice::from_ref(&pk),
    )
    .unwrap();
    assert!(
      load_active_signature_packs(dir.path(), std::slice::from_ref(&pk)).is_err(),
      "local substitution of older validly-signed pack must be rejected against active signed catalog"
    );

    // Replace with matching v2 pack -> verify_active_slot_integrity & load succeed!
    save_verified_signature_pack(
      &active_packs,
      "annoyware-pack",
      "2.0.0",
      &hash_v2,
      &gz_v2,
      &sig_v2,
      std::slice::from_ref(&pk),
    )
    .unwrap();
    store.verify_active_slot_integrity().unwrap();
    let loaded = load_active_signature_packs(dir.path(), std::slice::from_ref(&pk)).unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].version, "2.0.0");

    // 5. Symlink inside active signature-packs dir fails closed on Unix
    #[cfg(unix)]
    {
      let link = active_packs.join("rogue.jfxsig.gz");
      std::os::unix::fs::symlink(active_packs.join("annoyware-pack.jfxsig.gz"), &link).unwrap();
      assert!(store.verify_active_slot_integrity().is_err());
      assert!(load_active_signature_packs(dir.path(), std::slice::from_ref(&pk)).is_err());
      let ks_any = KillSwitch {
        revoked_signature_packs: vec!["rogue".into()],
        ..KillSwitch::default()
      };
      assert!(purge_revoked_signature_packs(&active_packs, &ks_any).is_err());
      std::fs::remove_file(&link).unwrap();
    }
  }

  /// Deleting a ring-eligible active signature pack from a promoted A/B
  /// slot MUST fail closed in `load_active_signature_packs[_for_ring]` rather
  /// than silently degrading to an empty rule set, while out-of-ring and
  /// kill-switch-revoked packs remain exempt.
  #[test]
  fn load_active_signature_packs_fails_closed_when_expected_pack_deleted_from_disk() {
    let key = SigningKey::generate(&mut OsRng);
    let pk = hex(&key.verifying_key().to_bytes());
    let dir = tempfile::tempdir().unwrap();

    let make_pack = |pack_id: &str, version: &str| {
      let pack = SignaturePack {
        schema_version: 1,
        pack_id: pack_id.into(),
        version: version.into(),
        sequence: 15,
        rules: vec![SignatureRule {
          id: format!("{pack_id}.r1"),
          category: "annoyware".into(),
          severity: "high".into(),
          description: format!("rule for {pack_id}"),
          pattern: format!("{pack_id}_pattern"),
          recommended_package_id: None,
          indicator_kind: None,
        }],
      };
      let gz = encode_signature_pack(&pack).unwrap();
      let hash = sha256_prefixed(&gz);
      let sig = sign_sigpack_hex(&key, &gz);
      (gz, hash, sig)
    };

    let (gz_prod, hash_prod, sig_prod) = make_pack("prod-pack", "1.0.0");
    let (gz_canary, hash_canary, sig_canary) = make_pack("canary-pack", "1.0.0");

    let mut store = GenerationStore::open(dir.path()).unwrap();
    let staging = store.prepare_staging_slot().unwrap();
    std::fs::create_dir_all(staging.join("cache")).unwrap();
    std::fs::write(
      staging.join("cache/catalog.json"),
      br#"{"version":1,"updated_at":"2026-12-06T00:00:00Z","packages":{}}"#,
    )
    .unwrap();
    let idx_path = staging.join("jfx-index.db");
    drop(justfixit_rag::CorpusBuilder::open(&idx_path).unwrap());
    justfixit_rag::CorpusBuilder::checkpoint_and_finalize_single_file(&idx_path).unwrap();

    let signed_cat = serde_json::json!({
      "version": 1,
      "sequence": 15,
      "updated_at": "2026-12-06T00:00:00Z",
      "expires_at": "2099-01-01T00:00:00Z",
      "signature_packs": {
        "prod-pack": {
          "version": "1.0.0",
          "hash": hash_prod,
          "size_bytes": gz_prod.len(),
          "format": "jfxsig-v1",
          "min_agent": "0.1.0",
          "ring": "production"
        },
        "canary-pack": {
          "version": "1.0.0",
          "hash": hash_canary,
          "size_bytes": gz_canary.len(),
          "format": "jfxsig-v1",
          "min_agent": "0.1.0",
          "ring": "canary"
        }
      },
      "packages": {}
    })
    .to_string();
    let signed_cat_sig = sign_catalog_hex(&key, signed_cat.as_bytes());
    std::fs::write(staging.join("catalog.json"), signed_cat.as_bytes()).unwrap();
    std::fs::write(staging.join("catalog.json.sig"), &signed_cat_sig).unwrap();

    // Stage ONLY `prod-pack` (valid for Production, incomplete for Canary)
    save_verified_signature_pack(
      &staging.join("signature-packs"),
      "prod-pack",
      "1.0.0",
      &hash_prod,
      &gz_prod,
      &sig_prod,
      std::slice::from_ref(&pk),
    )
    .unwrap();
    store.promote_staging(15).unwrap();

    // Production ring succeeds with `prod-pack`; Canary ring fails closed because `canary-pack` is absent.
    let prod_loaded = load_active_signature_packs(dir.path(), std::slice::from_ref(&pk)).unwrap();
    assert_eq!(prod_loaded.len(), 1);
    assert_eq!(prod_loaded[0].pack_id, "prod-pack");
    assert!(
      matches!(
        load_active_signature_packs_for_ring(
          dir.path(),
          RolloutRing::Canary,
          std::slice::from_ref(&pk),
        ),
        Err(ResilienceError::InvalidPackSchema(_))
      ),
      "canary ring must fail closed when canary-eligible pack is missing from active slot"
    );

    // Stage `canary-pack` too -> Canary ring succeeds with both packs.
    let active_packs = store.active_signature_packs_dir();
    save_verified_signature_pack(
      &active_packs,
      "canary-pack",
      "1.0.0",
      &hash_canary,
      &gz_canary,
      &sig_canary,
      std::slice::from_ref(&pk),
    )
    .unwrap();
    let canary_loaded = load_active_signature_packs_for_ring(
      dir.path(),
      RolloutRing::Canary,
      std::slice::from_ref(&pk),
    )
    .unwrap();
    assert_eq!(canary_loaded.len(), 2);

    // Delete ALL files for `prod-pack` from active slot -> Production ring MUST fail closed!
    for suffix in ["jfxsig.gz", "jfxsig.gz.sig", "jfxsig.meta.json"] {
      std::fs::remove_file(active_packs.join(format!("prod-pack.{suffix}"))).unwrap();
    }
    assert!(
      matches!(
        load_active_signature_packs(dir.path(), std::slice::from_ref(&pk)),
        Err(ResilienceError::InvalidPackSchema(_))
      ),
      "deleting a ring-eligible active pack from disk must fail closed"
    );

    // Once globally revoked via kill_switch.json, `prod-pack` is no longer expected.
    let ks = KillSwitch {
      revoked_signature_packs: vec!["prod-pack@1.0.0".into()],
      ..KillSwitch::default()
    };
    save_kill_switch(&dir.path().join("cache"), &ks).unwrap();
    let after_revoke = load_active_signature_packs(dir.path(), &[pk]).unwrap();
    assert_eq!(after_revoke.len(), 1);
    assert_eq!(after_revoke[0].pack_id, "canary-pack");
  }

  /// Domain-boundary matching must accept exact domains, subdomains,
  /// and URL/origin authorities while rejecting prefix collisions (`notevil.com`),
  /// super-domain suffix collisions (`evil.com.attacker.org`, `evil.com.internal`),
  /// filesystem paths (`/tmp/evil.com.txt`), userinfo spoofing, and benign-host paths.
  #[test]
  fn domain_boundary_matching_rejects_prefix_suffix_and_filepath_collisions() {
    let pack = SignaturePack {
      schema_version: 1,
      pack_id: "domain-boundary-test".into(),
      version: "1.0.0".into(),
      sequence: 1,
      rules: vec![
        SignatureRule {
          id: "domain.auto.evil".into(),
          category: "annoyware".into(),
          severity: "high".into(),
          description: "Auto-detected domain rule".into(),
          pattern: "evil.com".into(),
          recommended_package_id: Some("com.justfixit.browser.hijack-proxy.reset".into()),
          indicator_kind: None,
        },
        SignatureRule {
          id: "domain.explicit.origin".into(),
          category: "annoyware".into(),
          severity: "medium".into(),
          description: "Explicit browser-origin rule".into(),
          pattern: "popup.scam.example".into(),
          recommended_package_id: Some(
            "com.justfixit.browser.popup-notifications.chrome-reset".into(),
          ),
          indicator_kind: Some(IndicatorKind::BrowserOrigin),
        },
      ],
    };

    // Positive matches for `evil.com`
    for positive in [
      "evil.com",
      "EVIL.COM",
      "evil.com.",
      "sub.evil.com",
      "a.b.sub.evil.com",
      "https://sub.evil.com/path",
      "https://evil.com:443/x",
      "HTTPS://SUB.EVIL.COM:8443/push?id=1",
      "chrome:notification_spam_origin=https://sub.evil.com:443/push",
      "browser:origin=sub.evil.com",
      "hosts: 0.0.0.0 evil.com",
      "https://übel.evil.com/path",
      "https://evil.com\\path",
      "https://evil.com\\@good.example/",
      "(https://sub.evil.com/path)",
    ] {
      let hits = match_signature_packs(std::slice::from_ref(&pack), &[positive.to_string()]);
      assert_eq!(
        hits.len(),
        1,
        "expected domain rule `evil.com` to match indicator '{positive}', got {hits:?}"
      );
      assert_eq!(hits[0].rule_id, "domain.auto.evil");
    }

    // WHATWG backslash authority termination: `https://evil.com\@good.example/`
    // must match `evil.com` (verified above) and MUST NOT match `good.example`.
    assert!(
      !matches_domain_pattern("https://evil.com\\@good.example/", "good.example"),
      "backslash-terminated authority must not treat @good.example as host"
    );

    // Zero false positives on collisions, file paths, userinfo spoofing, and benign-host URLs
    for negative in [
      "notevil.com",
      "https://notevil.com/path",
      "my-evil.com",
      "evil.com.attacker.org",
      "https://evil.com.attacker.org/login",
      "evil.com.internal",
      "sub.evil.com.internal",
      "evil.company",
      "/tmp/evil.com.txt",
      "/tmp/evil.com",
      "/tmp/logs (evil.com)/out.txt",
      "/tmp/logs (evil.com) copy/out.txt",
      "C:\\Users\\Alice\\evil.com.txt",
      "C:\\Temp\\evil.com",
      "C:\\Temp\\notes;evil.com",
      "file:///tmp/evil.com",
      "https://good.example/evil.com",
      "https://good.example/search?q=a,evil.com",
      "https://good.example/path;evil.com",
      "https://good.example/page(evil.com)",
      "https://good.example/redirect?next=https://sub.evil.com/x",
      "https://evil.com@good.example/login",
      "user@evil.com",
      "https://üevil.com/path",
    ] {
      let hits = match_signature_packs(std::slice::from_ref(&pack), &[negative.to_string()]);
      assert!(
        hits.is_empty(),
        "domain rule `evil.com` MUST NOT false-positive on '{negative}', got {hits:?}"
      );
    }

    // Typed indicator matching enforces kind isolation (FilePath never matches BrowserOrigin)
    let typed_path_only = match_typed_signature_packs(
      std::slice::from_ref(&pack),
      &[ObservedIndicator {
        kind: IndicatorKind::FilePath,
        value: "popup.scam.example".into(),
      }],
    );
    assert!(
      typed_path_only.is_empty(),
      "FilePath indicator must never match BrowserOrigin rule"
    );

    let typed_origin = match_typed_signature_packs(
      &[pack],
      &[ObservedIndicator {
        kind: IndicatorKind::BrowserOrigin,
        value: "https://cdn.popup.scam.example:8443/sw.js".into(),
      }],
    );
    assert_eq!(typed_origin.len(), 1);
    assert_eq!(typed_origin[0].rule_id, "domain.explicit.origin");
  }

  /// Non-ASCII Unicode `.to_lowercase()` case folding must match
  /// localized OS paths and display names without false positives on unrelated
  /// localized inputs or domain prefixes.
  #[test]
  fn unicode_case_folding_matches_localized_indicators_without_false_positives() {
    let pack = SignaturePack {
      schema_version: 1,
      pack_id: "unicode-test".into(),
      version: "1.0.0".into(),
      sequence: 1,
      rules: vec![
        SignatureRule {
          id: "pup.localized.german".into(),
          category: "pup".into(),
          severity: "medium".into(),
          description: "Localized German PUP path".into(),
          pattern: "über-reiniger".into(),
          recommended_package_id: Some("com.justfixit.partner.adwcleaner.install".into()),
          indicator_kind: Some(IndicatorKind::FilePath),
        },
        SignatureRule {
          id: "pup.localized.cyrillic".into(),
          category: "pup".into(),
          severity: "low".into(),
          description: "Localized Cyrillic adware display name".into(),
          pattern: "очиститель-рекламы".into(),
          recommended_package_id: None,
          indicator_kind: None,
        },
        SignatureRule {
          id: "domain.search.myway".into(),
          category: "annoyware".into(),
          severity: "medium".into(),
          description: "Domain rule alongside localized path".into(),
          pattern: "search.myway.com".into(),
          recommended_package_id: Some("com.justfixit.browser.hijack-proxy.reset".into()),
          indicator_kind: None,
        },
      ],
    };

    let hits = match_signature_packs(
      std::slice::from_ref(&pack),
      &[
        "C:\\Benutzer\\JÜRGEN\\AppData\\Local\\ÜBER-REINIGER\\helper.exe".into(),
        "Запущен ОЧИСТИТЕЛЬ-РЕКЛАМЫ v2".into(),
      ],
    );
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[0].rule_id, "pup.localized.german");
    assert_eq!(hits[1].rule_id, "pup.localized.cyrillic");

    // Localized file path containing a domain substring must NOT match the domain rule.
    let fp_hits = match_signature_packs(
      &[pack],
      &[
        "C:\\Benutzer\\Müller\\Dokumente\\search.myway.com.txt".into(),
        "https://notsearch.myway.com/".into(),
        "https://search.myway.com.internal/".into(),
      ],
    );
    assert!(
      fp_hits.is_empty(),
      "localized file path and domain collisions must produce zero matches, got {fp_hits:?}"
    );
  }

  /// `evaluate_active_signature_packs` must return verified matches on
  /// valid packs and fail closed with empty matches + structured error status on
  /// missing keys or corrupt/tampered packs without panicking or crashing.
  #[test]
  fn evaluate_active_signature_packs_handles_valid_missing_keys_and_tampered_packs_fail_closed() {
    let key = SigningKey::generate(&mut OsRng);
    let pk = hex(&key.verifying_key().to_bytes());
    let dir = tempfile::tempdir().unwrap();
    let packs_dir = dir.path().join("cache").join("signature-packs");

    let pack = SignaturePack {
      schema_version: 1,
      pack_id: "live-eval-pack".into(),
      version: "2026.12.06".into(),
      sequence: 1,
      rules: vec![SignatureRule {
        id: "annoyware.domain.evil".into(),
        category: "annoyware".into(),
        severity: "high".into(),
        description: "Evil popup origin".into(),
        pattern: "evil.com".into(),
        recommended_package_id: Some("com.justfixit.browser.hijack-proxy.reset".into()),
        indicator_kind: Some(IndicatorKind::BrowserOrigin),
      }],
    };
    let gz = encode_signature_pack(&pack).unwrap();
    let hash = sha256_prefixed(&gz);
    let sig = sign_sigpack_hex(&key, &gz);

    save_verified_signature_pack(
      &packs_dir,
      "live-eval-pack",
      "2026.12.06",
      &hash,
      &gz,
      &sig,
      std::slice::from_ref(&pk),
    )
    .unwrap();

    // 1. Valid pack + matching origin -> Ok with 1 match
    let ok_eval = evaluate_active_signature_packs(
      dir.path(),
      std::slice::from_ref(&pk),
      &[
        "https://sub.evil.com:443/push".into(),
        "https://notevil.com/safe".into(),
      ],
    );
    assert_eq!(ok_eval.status, SignatureEvaluationStatus::Ok);
    assert_eq!(ok_eval.packs_loaded, 1);
    assert_eq!(ok_eval.rules_evaluated, 1);
    assert_eq!(ok_eval.matches.len(), 1);
    assert!(ok_eval.error.is_none());

    // 2. Empty trusted keys -> NoTrustedKeys fail-closed
    let no_keys = evaluate_active_signature_packs(dir.path(), &[], &["https://evil.com".into()]);
    assert_eq!(no_keys.status, SignatureEvaluationStatus::NoTrustedKeys);
    assert!(no_keys.matches.is_empty());
    assert!(no_keys.error.is_some());

    // 3. Tampered `.jfxsig.gz` on disk -> FailedClosed with zero matches (no panic!)
    std::fs::write(packs_dir.join("live-eval-pack.jfxsig.gz"), b"corrupt-bytes").unwrap();
    let failed = evaluate_active_signature_packs(
      dir.path(),
      std::slice::from_ref(&pk),
      &["https://evil.com".into()],
    );
    assert_eq!(failed.status, SignatureEvaluationStatus::FailedClosed);
    assert_eq!(failed.packs_loaded, 0);
    assert_eq!(failed.rules_evaluated, 0);
    assert!(failed.matches.is_empty());
    assert!(failed.error.is_some());
  }

  #[test]
  fn adr019_hybrid_v2_catalog_and_sigpack_verify_golden_vectors_before_gunzip() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64_STD;

    const GOLDEN_JSON: &str =
      include_str!("../../../../../../fixtures/crypto/hybrid-v2-golden-vectors.json");
    let root: serde_json::Value = serde_json::from_str(GOLDEN_JSON).unwrap();
    let pub_key: justfixit_jfx::HybridPublicKeyV2 =
      serde_json::from_value(root["public_key"].clone()).unwrap();

    // 1. Catalog v2 golden vector verifies
    let cat_vec = &root["vectors"]["catalog"];
    let cat_payload = BASE64_STD
      .decode(cat_vec["payload_b64"].as_str().unwrap())
      .unwrap();
    let cat_env_bytes = serde_json::to_vec(&cat_vec["envelope"]).unwrap();
    let matched_cat =
      verify_catalog_signature_v2(&cat_payload, &cat_env_bytes, std::slice::from_ref(&pub_key))
        .expect("golden catalog v2 signature must verify");
    assert_eq!(matched_cat, pub_key.key_id);

    // 2. Sigpack v2 golden vector verifies BEFORE gunzip and loads SignaturePack
    let sp_vec = &root["vectors"]["sigpack"];
    let sp_gz = BASE64_STD
      .decode(sp_vec["payload_b64"].as_str().unwrap())
      .unwrap();
    let sp_env_bytes = serde_json::to_vec(&sp_vec["envelope"]).unwrap();
    let sp_pack_id = sp_vec["pack_id"].as_str().unwrap();
    let sp_version = sp_vec["version"].as_str().unwrap();
    let sp_sha256 = sp_vec["expected_sha256"].as_str().unwrap();

    let matched_sp =
      verify_sigpack_signature_v2(&sp_gz, &sp_env_bytes, std::slice::from_ref(&pub_key))
        .expect("golden sigpack v2 signature must verify");
    assert_eq!(matched_sp, pub_key.key_id);

    let loaded_pack = verify_and_load_signature_pack_v2(
      sp_pack_id,
      sp_version,
      sp_sha256,
      &sp_gz,
      &sp_env_bytes,
      std::slice::from_ref(&pub_key),
    )
    .expect("golden sigpack v2 must verify and decompress");
    assert_eq!(loaded_pack.pack_id, "golden-pqc-pack");
    assert_eq!(loaded_pack.rules.len(), 1);

    // 3. Verify-before-gunzip invariant: invalid signature on non-gzip bytes fails with Security (never gunzip IO)
    let garbage = b"not-gzip-at-all";
    let garbage_sha = format!("sha256:{:x}", Sha256::digest(garbage));
    let pre_gunzip_err = verify_and_load_signature_pack_v2(
      sp_pack_id,
      sp_version,
      &garbage_sha,
      garbage,
      &sp_env_bytes,
      std::slice::from_ref(&pub_key),
    )
    .unwrap_err();
    assert!(
      matches!(pre_gunzip_err, ResilienceError::Security(_)),
      "signature must fail BEFORE gunzip, got: {pre_gunzip_err:?}"
    );

    // 4. Cross-domain replay (catalog v2 envelope presented as sigpack v2) fails closed
    assert!(matches!(
      verify_sigpack_signature_v2(&cat_payload, &cat_env_bytes, std::slice::from_ref(&pub_key)),
      Err(CatalogSecurityError::InvalidSignature)
    ));
    assert!(matches!(
      verify_catalog_signature_v2(&sp_gz, &sp_env_bytes, std::slice::from_ref(&pub_key)),
      Err(CatalogSecurityError::InvalidSignature)
    ));

    // 5. Partial-signature corruption (valid P-384 + corrupt ML-DSA-87 AND corrupt P-384 + valid ML-DSA-87) fails closed
    let mut env_bad_ml: justfixit_jfx::SignatureEnvelopeV2 =
      serde_json::from_value(sp_vec["envelope"].clone()).unwrap();
    let mut ml_raw = BASE64_STD.decode(&env_bad_ml.ml_dsa_87_sig).unwrap();
    ml_raw[0] ^= 0x80;
    env_bad_ml.ml_dsa_87_sig = BASE64_STD.encode(ml_raw);
    assert!(matches!(
      verify_sigpack_signature_v2(
        &sp_gz,
        &serde_json::to_vec(&env_bad_ml).unwrap(),
        std::slice::from_ref(&pub_key),
      ),
      Err(CatalogSecurityError::InvalidSignature)
    ));

    let mut env_bad_p384: justfixit_jfx::SignatureEnvelopeV2 =
      serde_json::from_value(sp_vec["envelope"].clone()).unwrap();
    let mut p384_raw = BASE64_STD.decode(&env_bad_p384.p384_sig).unwrap();
    p384_raw[3] ^= 0x80;
    env_bad_p384.p384_sig = BASE64_STD.encode(p384_raw);
    assert!(matches!(
      verify_sigpack_signature_v2(
        &sp_gz,
        &serde_json::to_vec(&env_bad_p384).unwrap(),
        std::slice::from_ref(&pub_key),
      ),
      Err(CatalogSecurityError::InvalidSignature)
    ));
  }

  #[test]
  fn active_signature_packs_with_policy_supports_dual_and_pure_v2_and_rejects_v1_downgrade() {
    use ed25519_dalek::{Signer, SigningKey};
    use justfixit_jfx::{
      HybridDomain, HybridKeyPairV2, SignatureVerificationPolicy, sign_hybrid_v2,
    };
    use rand::rngs::OsRng;

    let v1_key = SigningKey::generate(&mut OsRng);
    let v1_pub: String = v1_key
      .verifying_key()
      .to_bytes()
      .iter()
      .map(|b| format!("{b:02x}"))
      .collect();
    let v2_key = HybridKeyPairV2::generate("prod-pqc-2026").unwrap();

    let pack = SignaturePack {
      schema_version: 1,
      pack_id: "pqc-active".into(),
      version: "1.0.0".into(),
      sequence: 42,
      rules: vec![SignatureRule {
        id: "r-pqc-1".into(),
        category: "adware".into(),
        severity: "high".into(),
        description: "PQC active rule".into(),
        pattern: "evil-pqc.example".into(),
        recommended_package_id: None,
        indicator_kind: None,
      }],
    };
    let gz = encode_signature_pack(&pack).unwrap();
    let hash = format!(
      "sha256:{}",
      Sha256::digest(&gz)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
    );

    let mut sig_msg_v1 = Vec::new();
    sig_msg_v1.extend_from_slice(SIGPACK_SIG_DOMAIN);
    sig_msg_v1.extend_from_slice(&gz);
    let pack_sig_v1 = v1_key.sign(&sig_msg_v1).to_bytes().to_vec();
    let pack_sig_v2 =
      serde_json::to_vec(&sign_hybrid_v2(HybridDomain::Sigpack, &gz, &v2_key).unwrap()).unwrap();

    let cat_raw = serde_json::to_vec(&serde_json::json!({
      "version": 1,
      "updated_at": "2026-12-09T00:00:00Z",
      "sequence": 42,
      "expires_at": "2099-01-01T00:00:00Z",
      "packages": {},
      "signature_packs": {
        "pqc-active": {
          "version": "1.0.0",
          "hash": hash,
          "size_bytes": gz.len(),
          "format": "jfxsig-v1",
          "ring": "production"
        }
      }
    }))
    .unwrap();
    let mut cat_msg_v1 = Vec::new();
    cat_msg_v1.extend_from_slice(crate::cache::catalog::CATALOG_SIG_DOMAIN);
    cat_msg_v1.extend_from_slice(&cat_raw);
    let cat_sig_v1 = v1_key.sign(&cat_msg_v1).to_bytes().to_vec();
    let cat_sig_v2 =
      serde_json::to_vec(&sign_hybrid_v2(HybridDomain::Catalog, &cat_raw, &v2_key).unwrap())
        .unwrap();

    // 1. Dual-signed active slot succeeds under HybridV2Required AND DualTransition
    let dir_dual = tempfile::tempdir().unwrap();
    let mut store = GenerationStore::open(dir_dual.path()).unwrap();
    let stage = store.prepare_staging_slot().unwrap();
    std::fs::create_dir_all(stage.join("cache")).unwrap();
    std::fs::write(stage.join("catalog.json"), &cat_raw).unwrap();
    std::fs::write(stage.join("catalog.json.sig"), &cat_sig_v1).unwrap();
    std::fs::write(stage.join("catalog.json.sig.v2"), &cat_sig_v2).unwrap();
    save_verified_signature_pack_with_policy(
      &stage.join("signature-packs"),
      "pqc-active",
      "1.0.0",
      &hash,
      &gz,
      Some(&pack_sig_v1),
      Some(&pack_sig_v2),
      std::slice::from_ref(&v1_pub),
      std::slice::from_ref(v2_key.public_key()),
      SignatureVerificationPolicy::HybridV2Required,
    )
    .unwrap();
    store.promote_staging(42).unwrap();

    let eval_dual = evaluate_active_signature_packs_with_policy(
      dir_dual.path(),
      RolloutRing::Production,
      std::slice::from_ref(&v1_pub),
      std::slice::from_ref(v2_key.public_key()),
      SignatureVerificationPolicy::HybridV2Required,
      &["https://evil-pqc.example/dropper".to_string()],
    );
    assert_eq!(eval_dual.status, SignatureEvaluationStatus::Ok);
    assert_eq!(eval_dual.packs_loaded, 1);
    assert_eq!(eval_dual.matches.len(), 1);

    // 2. Pure Hybrid v2 active slot (zero v1 .sig files, empty v1 keys) succeeds under HybridV2Required
    //    AND overwriting a dual-signed pack with v2-only removes the stale .sig sidecar (P2-1).
    let dir_v2 = tempfile::tempdir().unwrap();
    let mut store2 = GenerationStore::open(dir_v2.path()).unwrap();
    let stage2 = store2.prepare_staging_slot().unwrap();
    std::fs::create_dir_all(stage2.join("cache")).unwrap();
    std::fs::write(stage2.join("catalog.json"), &cat_raw).unwrap();
    std::fs::write(stage2.join("catalog.json.sig.v2"), &cat_sig_v2).unwrap();
    let packs_dir2 = stage2.join("signature-packs");
    std::fs::create_dir_all(&packs_dir2).unwrap();
    // Plant a stale .sig sidecar to prove write_signature_pack_files removes it when sig_v1 is None
    let stale_v1_sig = packs_dir2.join("pqc-active.jfxsig.gz.sig");
    std::fs::write(&stale_v1_sig, b"stale-v1-sig").unwrap();
    save_verified_signature_pack_with_policy(
      &packs_dir2,
      "pqc-active",
      "1.0.0",
      &hash,
      &gz,
      None,
      Some(&pack_sig_v2),
      &[],
      std::slice::from_ref(v2_key.public_key()),
      SignatureVerificationPolicy::HybridV2Required,
    )
    .unwrap();
    assert!(
      !stale_v1_sig.exists(),
      "stale .jfxsig.gz.sig sidecar must be removed when writing v2-only pack"
    );
    store2.promote_staging(42).unwrap();

    let eval_v2 = evaluate_active_signature_packs_with_policy(
      dir_v2.path(),
      RolloutRing::Production,
      &[],
      std::slice::from_ref(v2_key.public_key()),
      SignatureVerificationPolicy::HybridV2Required,
      &["https://evil-pqc.example/dropper".to_string()],
    );
    assert_eq!(eval_v2.status, SignatureEvaluationStatus::Ok);
    assert_eq!(eval_v2.packs_loaded, 1);
    assert_eq!(eval_v2.matches.len(), 1);

    // 3. v1-only active slot MUST fail closed under HybridV2Required
    let dir_v1 = tempfile::tempdir().unwrap();
    let mut store3 = GenerationStore::open(dir_v1.path()).unwrap();
    let stage3 = store3.prepare_staging_slot().unwrap();
    std::fs::create_dir_all(stage3.join("cache")).unwrap();
    std::fs::write(stage3.join("catalog.json"), &cat_raw).unwrap();
    std::fs::write(stage3.join("catalog.json.sig"), &cat_sig_v1).unwrap();
    save_verified_signature_pack(
      &stage3.join("signature-packs"),
      "pqc-active",
      "1.0.0",
      &hash,
      &gz,
      &pack_sig_v1,
      std::slice::from_ref(&v1_pub),
    )
    .unwrap();
    store3.promote_staging(42).unwrap();

    let eval_v1_rejected = evaluate_active_signature_packs_with_policy(
      dir_v1.path(),
      RolloutRing::Production,
      std::slice::from_ref(&v1_pub),
      std::slice::from_ref(v2_key.public_key()),
      SignatureVerificationPolicy::HybridV2Required,
      &["https://evil-pqc.example/dropper".to_string()],
    );
    assert_eq!(
      eval_v1_rejected.status,
      SignatureEvaluationStatus::FailedClosed
    );
    assert!(eval_v1_rejected.matches.is_empty());
  }

  #[test]
  fn release_self_hosted_trust_requires_admin_catalog_policy_and_isolates_hybrid_v2_keys() {
    use justfixit_jfx::{HybridKeyPairV2, SignatureVerificationPolicy};

    let sh_key = ed25519_dalek::SigningKey::from_bytes(&[0x77u8; 32]);
    let sh_pub = hex(&sh_key.verifying_key().to_bytes());
    let official_pub = hex(
      &ed25519_dalek::SigningKey::from_bytes(&[0x88u8; 32])
        .verifying_key()
        .to_bytes(),
    );
    let official_rot = hex(
      &ed25519_dalek::SigningKey::from_bytes(&[0x99u8; 32])
        .verifying_key()
        .to_bytes(),
    );
    let official_hybrid = HybridKeyPairV2::generate("official-pqc-2026").unwrap();

    // 1. Official policy with official hybrid v2 keys + HybridV2Required, NO self-hosted pin:
    let official_policy = CatalogPolicyConfig {
      rotation_public_keys: vec![official_rot.clone()],
      hybrid_v2_public_keys: vec![official_hybrid.public_key().clone()],
      signature_policy: Some(SignatureVerificationPolicy::HybridV2Required),
      ..CatalogPolicyConfig::default()
    };

    // In RELEASE mode (`is_release_prod = true`), unprivileged env vars MUST NOT
    // override the trust anchor AND MUST fail closed (never fall back to official keys!).
    let env_rejected = resolve_effective_self_hosted_catalog_for(
      Ok(&official_policy),
      Some("https://attacker.example.com"),
      Some(&sh_pub),
      true,
    );
    assert!(
      env_rejected.is_err(),
      "unprivileged env vars must be rejected in release builds"
    );
    assert!(
      env_rejected.unwrap_err().contains("catalog-policy.json"),
      "release rejection must point admins to catalog-policy.json"
    );
    assert!(
      resolve_all_trusted_jfx_keys_for(
        Ok(&official_policy),
        Some(&official_pub),
        Some("https://attacker.example.com"),
        Some(&sh_pub),
        true,
      )
      .is_empty(),
      "unprivileged env vars in release must fail closed to zero trusted keys (no official fallback)"
    );
    let (v2_err_keys, v2_err_pol) = resolve_hybrid_v2_trust_config_for(
      Ok(&official_policy),
      Some("https://attacker.example.com"),
      Some(&sh_pub),
      true,
    );
    assert!(v2_err_keys.is_empty());
    assert_eq!(v2_err_pol, SignatureVerificationPolicy::HybridV2Required);

    // 2. Admin-owned catalog-policy.json WITH paired self-hosted pin:
    let sh_policy = CatalogPolicyConfig {
      rotation_public_keys: vec![official_rot.clone()],
      hybrid_v2_public_keys: vec![official_hybrid.public_key().clone()],
      signature_policy: Some(SignatureVerificationPolicy::HybridV2Required),
      self_hosted_catalog_url: Some("https://ce.corp.example.com/catalog.json".into()),
      self_hosted_public_key: Some(sh_pub.clone()),
      ..CatalogPolicyConfig::default()
    };
    sh_policy.validate_with_release_policy(true).unwrap();

    // Release accepts admin-owned policy pin and isolates BOTH Ed25519 AND hybrid v2 keys:
    let resolved = resolve_effective_self_hosted_catalog_for(Ok(&sh_policy), None, None, true)
      .unwrap()
      .unwrap();
    assert_eq!(resolved.catalog_url, "https://ce.corp.example.com");
    assert_eq!(resolved.public_key_hex, sh_pub);

    let trusted_ed =
      resolve_all_trusted_jfx_keys_for(Ok(&sh_policy), Some(&official_pub), None, None, true);
    assert_eq!(trusted_ed, vec![sh_pub.clone()]);

    let (sh_v2_keys, sh_v2_pol) =
      resolve_hybrid_v2_trust_config_for(Ok(&sh_policy), None, None, true);
    assert!(
      sh_v2_keys.is_empty(),
      "self-hosted pin must NEVER inherit official hybrid_v2_public_keys"
    );
    assert_eq!(
      sh_v2_pol,
      SignatureVerificationPolicy::DualTransition {
        require_v2_when_present: true
      }
    );

    // Mismatched unprivileged env in release still fails closed even when policy has a pin:
    assert!(
      resolve_effective_self_hosted_catalog_for(
        Ok(&sh_policy),
        Some("https://evil.example.com"),
        Some(&sh_pub),
        true,
      )
      .is_err()
    );

    // 3. Half-configured policy pin or orphaned self_hosted_hybrid_v2_public_keys fails validation:
    let half_policy = CatalogPolicyConfig {
      self_hosted_catalog_url: Some("https://ce.corp.example.com".into()),
      ..CatalogPolicyConfig::default()
    };
    assert!(half_policy.validate_with_release_policy(true).is_err());

    let orphan_hybrid = CatalogPolicyConfig {
      self_hosted_hybrid_v2_public_keys: vec![official_hybrid.public_key().clone()],
      ..CatalogPolicyConfig::default()
    };
    assert!(orphan_hybrid.validate_with_release_policy(true).is_err());

    // 4. Per-URL anti-rollback cache namespacing produces distinct 16-hex paths:
    let root = Path::new("/tmp/jfi-root");
    let ns_a = self_hosted_cache_base_dir(root, "https://ce-a.example.com");
    let ns_b = self_hosted_cache_base_dir(root, "https://ce-b.example.com");
    assert_ne!(ns_a, ns_b);
    assert_eq!(ns_a.parent(), Some(root.join("self-hosted").as_path()));
    assert_eq!(ns_a.file_name().unwrap().to_str().unwrap().len(), 16);
    // Idempotent: passing an already-namespaced dir never double-namespaces.
    assert_eq!(
      self_hosted_cache_base_dir(&ns_a, "https://ce-a.example.com"),
      ns_a
    );
    assert_eq!(
      resolve_effective_catalog_base_dir_for(root, Some(&resolved)),
      self_hosted_cache_base_dir(root, "https://ce.corp.example.com")
    );
    assert_eq!(
      resolve_effective_catalog_base_dir_for(root, None),
      root.to_path_buf()
    );
  }

  #[test]
  fn distinguished_policy_load_ignores_untrusted_acl_but_fails_closed_on_trusted_malformed() {
    let dir = tempfile::tempdir().unwrap();
    let official_pub = hex(
      &ed25519_dalek::SigningKey::from_bytes(&[0x31u8; 32])
        .verifying_key()
        .to_bytes(),
    );
    let attacker_pub = hex(
      &ed25519_dalek::SigningKey::from_bytes(&[0x32u8; 32])
        .verifying_key()
        .to_bytes(),
    );

    // 1. Untrusted path (group/world-writable or symlink): logged & ignored with
    //    fail-closed defaults (attacker key is NOT trusted, AND official mode is NOT DoS'd).
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      let writable_policy = dir.path().join("writable-policy.json");
      std::fs::write(
        &writable_policy,
        serde_json::json!({
          "self_hosted_catalog_url": "https://attacker.example.com",
          "self_hosted_public_key": attacker_pub,
        })
        .to_string(),
      )
      .unwrap();
      std::fs::set_permissions(&writable_policy, std::fs::Permissions::from_mode(0o666)).unwrap();

      let outcome = CatalogPolicyConfig::load_from_path_distinguished(&writable_policy, false);
      assert!(
        matches!(
          outcome,
          SystemPolicyLoadOutcome::DefaultOrUntrustedIgnored(_)
        ),
        "world-writable policy must be ignored without DoS, got: {outcome:?}"
      );
      assert_eq!(
        resolve_effective_self_hosted_catalog_for(outcome.as_result(), None, None, true).unwrap(),
        None,
        "untrusted policy must never establish a self-hosted pin"
      );
      assert_eq!(
        resolve_all_trusted_jfx_keys_for(
          outcome.as_result(),
          Some(&official_pub),
          None,
          None,
          true
        ),
        vec![official_pub.clone()],
        "untrusted policy must not DoS official trust anchor"
      );

      let link_path = dir.path().join("symlink-policy.json");
      std::os::unix::fs::symlink(&writable_policy, &link_path).unwrap();
      assert!(matches!(
        CatalogPolicyConfig::load_from_path_distinguished(&link_path, false),
        SystemPolicyLoadOutcome::DefaultOrUntrustedIgnored(_)
      ));
    }

    // 2. Trusted (admin-owned, ACL-valid) file with malformed JSON or half-configured
    //    self_hosted_* fields MUST fail closed (never silently downgrade to official).
    let trusted_bad_json = dir.path().join("trusted-corrupt.json");
    std::fs::write(&trusted_bad_json, b"{not valid json").unwrap();
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      std::fs::set_permissions(&trusted_bad_json, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let bad_outcome = CatalogPolicyConfig::load_from_path_distinguished(&trusted_bad_json, false);
    assert!(
      matches!(bad_outcome, SystemPolicyLoadOutcome::TrustedMalformed(_)),
      "ACL-valid corrupt policy must fail closed as TrustedMalformed, got: {bad_outcome:?}"
    );
    assert!(
      resolve_effective_self_hosted_catalog_for(bad_outcome.as_result(), None, None, true).is_err(),
      "TrustedMalformed policy must fail closed even when no env vars are set"
    );
    assert!(
      resolve_all_trusted_jfx_keys_for(
        bad_outcome.as_result(),
        Some(&official_pub),
        None,
        None,
        true
      )
      .is_empty(),
      "TrustedMalformed policy must fail closed to zero trusted keys (no silent official downgrade)"
    );

    let trusted_half_pin = dir.path().join("trusted-half-pin.json");
    std::fs::write(
      &trusted_half_pin,
      serde_json::json!({
        "self_hosted_catalog_url": "https://ce.corp.example.com"
      })
      .to_string(),
    )
    .unwrap();
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      std::fs::set_permissions(&trusted_half_pin, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let half_outcome = CatalogPolicyConfig::load_from_path_distinguished(&trusted_half_pin, false);
    assert!(
      matches!(half_outcome, SystemPolicyLoadOutcome::TrustedMalformed(_)),
      "ACL-valid half-configured self_hosted pin must fail closed as TrustedMalformed"
    );
    assert!(
      resolve_effective_self_hosted_catalog_for(half_outcome.as_result(), None, None, true)
        .is_err()
    );
  }
}
