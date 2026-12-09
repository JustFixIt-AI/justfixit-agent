//! Linux-specific platform implementation (`FEAT-021`).
//!
//! Provides:
//! - Service management via `systemctl` (Linux runtime) and pure output parsing
//! - Btrfs & LVM2 system snapshot backend detection (`/proc/mounts`), strict
//!   identifier validation, shell-free absolute-binary command construction
//!   (including Debian/Ubuntu/Fedora/Arch `/usr/sbin/lvm` multicall binaries),
//!   safe targeted file restoration from read-only Btrfs snapshots, and Linux
//!   snapshot create / rollback / delete execution.
//!
//! Pure parsing, validation, argv builders, and Btrfs file-restore helpers are
//! compiled on all platforms so cross-platform unit tests run on macOS, Windows,
//! and Linux; live Linux runtime execution is gated on `#[cfg(target_os = "linux")]`.

use super::PlatformError;
use crate::{ServiceInfo, ServiceStatus};
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

#[cfg(target_os = "linux")]
use tracing::{info, warn};

// ---------------------------------------------------------------------------
// Validated constants (no bare magic literals)
// ---------------------------------------------------------------------------

/// Default private directory (`0700`) storing read-only Btrfs snapshots.
pub const LINUX_SNAPSHOT_DIR: &str = "/var/lib/justfixit/snapshots";

/// Default copy-on-write extent allocation size for LVM2 snapshots.
pub const DEFAULT_LVM_SNAPSHOT_SIZE: &str = "2G";

/// Mandatory prefix for LVM2 snapshot logical volume names created by JustFixIt.
pub const LVM_SNAPSHOT_PREFIX: &str = "jfx_snap_";

/// Platform snapshot ID prefix for Btrfs snapshots (`btrfs:<id>`).
pub const BTRFS_ID_PREFIX: &str = "btrfs:";

/// Platform snapshot ID prefix for LVM2 snapshots (`lvm:<vg>/<lv>:jfx_snap_<id>`).
pub const LVM_ID_PREFIX: &str = "lvm:";

/// Maximum length of a snapshot identifier (`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`).
pub const MAX_SNAPSHOT_ID_LEN: usize = 64;

/// Maximum length of an LVM VG/LV/snapshot identifier.
pub const MAX_LVM_NAME_LEN: usize = 64;

/// Maximum single file size (64 MiB) restored from a Btrfs snapshot during rollback.
pub const MAX_BTRFS_RESTORE_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum `/proc/mounts` bytes read when detecting root filesystem backend.
#[cfg(target_os = "linux")]
const MAX_PROC_MOUNTS_BYTES: u64 = 1024 * 1024;

/// Default canonical absolute paths for pure argv construction and fallback.
pub const DEFAULT_BTRFS_BIN: &str = "/usr/sbin/btrfs";
pub const DEFAULT_LVM_BIN: &str = "/usr/sbin/lvm";
pub const DEFAULT_LVCREATE_BIN: &str = "/usr/sbin/lvcreate";
pub const DEFAULT_LVCONVERT_BIN: &str = "/usr/sbin/lvconvert";
pub const DEFAULT_LVREMOVE_BIN: &str = "/usr/sbin/lvremove";

#[cfg(target_os = "linux")]
const BTRFS_BIN_CANDIDATES: &[&str] = &[
  "/usr/sbin/btrfs",
  "/sbin/btrfs",
  "/usr/bin/btrfs",
  "/bin/btrfs",
];

#[cfg(target_os = "linux")]
const LVCREATE_BIN_CANDIDATES: &[&str] = &[
  "/usr/sbin/lvcreate",
  "/sbin/lvcreate",
  "/usr/bin/lvcreate",
  "/bin/lvcreate",
  "/usr/sbin/lvm",
  "/sbin/lvm",
  "/usr/bin/lvm",
  "/bin/lvm",
];

#[cfg(target_os = "linux")]
const LVCONVERT_BIN_CANDIDATES: &[&str] = &[
  "/usr/sbin/lvconvert",
  "/sbin/lvconvert",
  "/usr/bin/lvconvert",
  "/bin/lvconvert",
  "/usr/sbin/lvm",
  "/sbin/lvm",
  "/usr/bin/lvm",
  "/bin/lvm",
];

#[cfg(target_os = "linux")]
const LVREMOVE_BIN_CANDIDATES: &[&str] = &[
  "/usr/sbin/lvremove",
  "/sbin/lvremove",
  "/usr/bin/lvremove",
  "/bin/lvremove",
  "/usr/sbin/lvm",
  "/sbin/lvm",
  "/usr/bin/lvm",
  "/bin/lvm",
];

#[cfg(target_os = "linux")]
const INSTALL_BIN_CANDIDATES: &[&str] = &["/usr/bin/install", "/bin/install"];

/// Non-LVM `/dev/<subdir>/...` directories that must never be misclassified as
/// LVM volume group names.
const NON_LVM_DEV_SUBDIRS: &[&str] = &[
  "mapper",
  "disk",
  "block",
  "char",
  "bus",
  "input",
  "snd",
  "dri",
  "pts",
  "shm",
  "mqueue",
  "hugepages",
  "net",
  "cpu",
  "vfio",
  "by-uuid",
  "by-label",
  "by-id",
  "by-path",
  "by-partuuid",
  "md",
  "zvol",
  "drbd",
  "rbd",
  "bcache",
];

/// Common non-LVM dm-crypt / LUKS single-hyphen `/dev/mapper/` prefixes that
/// must never be mistaken for an LVM VG name (e.g., `/dev/mapper/luks-root` or
/// `/dev/mapper/crypt-root`).
const NON_LVM_MAPPER_VG_PREFIXES: &[&str] = &["luks", "crypt"];

// ---------------------------------------------------------------------------
// Snapshot types & pure parsing / validation / argv builders
// ---------------------------------------------------------------------------

/// Detected Linux root filesystem snapshot backend (`FEAT-021`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinuxSnapshotBackend {
  /// Btrfs root subvolume snapshots stored under `snapshot_dir` (`0700`).
  Btrfs {
    root_mount: String,
    snapshot_dir: PathBuf,
  },
  /// LVM2 logical volume snapshots on `/dev/<vg_name>/<lv_name>`.
  Lvm { vg_name: String, lv_name: String },
}

/// Validated, parsed Linux snapshot platform identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedLinuxSnapshotId {
  /// `btrfs:<id>`
  Btrfs { id: String },
  /// `lvm:<vg_name>/<lv_name>:<snap_name>` where `snap_name` starts with `jfx_snap_`.
  Lvm {
    vg_name: String,
    lv_name: String,
    snap_name: String,
  },
}

/// Typed, shell-free command specification (absolute binary path + argv).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxSnapshotCommand {
  pub program: String,
  pub args: Vec<String>,
}

/// True when `binary_path` resolves to the LVM2 multicall binary (`lvm`), which
/// requires the subcommand (`lvcreate`, `lvconvert`, `lvremove`) as `args[0]`.
pub fn is_lvm_multicall_binary(binary_path: &str) -> bool {
  binary_path.rsplit('/').next() == Some("lvm")
}

/// Strictly validate a Linux snapshot identifier (`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`).
///
/// Rejects path traversal (`..`), path separators (`/` / `\`), leading `-`
/// (CLI flag injection), shell metacharacters, whitespace, and control bytes.
pub fn validate_snapshot_id(id: &str) -> Result<(), PlatformError> {
  if id.is_empty() || id.len() > MAX_SNAPSHOT_ID_LEN {
    return Err(PlatformError::SnapshotFailed(format!(
      "invalid Linux snapshot ID length: '{id}'"
    )));
  }
  if id.contains("..") {
    return Err(PlatformError::SnapshotFailed(format!(
      "path traversal rejected in Linux snapshot ID: '{id}'"
    )));
  }
  let mut bytes = id.bytes();
  let Some(first) = bytes.next() else {
    return Err(PlatformError::SnapshotFailed(
      "empty Linux snapshot ID".into(),
    ));
  };
  if !first.is_ascii_alphanumeric() {
    return Err(PlatformError::SnapshotFailed(format!(
      "Linux snapshot ID must start with ASCII alphanumeric: '{id}'"
    )));
  }
  if !bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) {
    return Err(PlatformError::SnapshotFailed(format!(
      "invalid character in Linux snapshot ID: '{id}'"
    )));
  }
  Ok(())
}

/// Strictly validate an LVM2 volume group or logical volume name
/// (`^[A-Za-z0-9._+-]{1,64}$`, excluding `.`, `..`, and leading `-`).
pub fn validate_lvm_name(name: &str) -> Result<(), PlatformError> {
  if name.is_empty()
    || name.len() > MAX_LVM_NAME_LEN
    || name == "."
    || name == ".."
    || name.contains("..")
    || name.starts_with('-')
    || !name
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
  {
    return Err(PlatformError::SnapshotFailed(format!(
      "invalid LVM VG/LV name: '{name}'"
    )));
  }
  Ok(())
}

/// Strictly validate an LVM2 snapshot logical volume name created by JustFixIt
/// (`jfx_snap_<valid_snapshot_id>` and `<= MAX_LVM_NAME_LEN`).
pub fn validate_lvm_snapshot_name(name: &str) -> Result<(), PlatformError> {
  validate_lvm_name(name)?;
  let Some(suffix) = name.strip_prefix(LVM_SNAPSHOT_PREFIX) else {
    return Err(PlatformError::SnapshotFailed(format!(
      "LVM snapshot name must start with '{LVM_SNAPSHOT_PREFIX}': '{name}'"
    )));
  };
  validate_snapshot_id(suffix)
}

/// Parse an LVM block device source path from `/proc/mounts` into `(vg, lv)`.
///
/// Supports both:
/// - `/dev/mapper/<vg>-<lv>` with device-mapper `--` hyphen escaping (e.g.
///   `/dev/mapper/my--vg-root--lv` -> `("my-vg", "root-lv")`). Requires
///   *exactly one* unescaped `-` separator and rejects `luks-*` / `crypt-*`
///   dm-crypt mapper names.
/// - `/dev/<vg>/<lv>` excluding well-known non-LVM `/dev/` subdirectories.
pub fn parse_lvm_device_path(source: &str) -> Option<(String, String)> {
  if let Some(dm_name) = source.strip_prefix("/dev/mapper/") {
    if dm_name.is_empty() || dm_name.contains('/') {
      return None;
    }
    let bytes = dm_name.as_bytes();
    let mut vg = String::new();
    let mut lv = String::new();
    let mut seen_separator = false;
    let mut i = 0;
    while i < bytes.len() {
      if bytes[i] == b'-' {
        if i + 1 < bytes.len() && bytes[i + 1] == b'-' {
          // Escaped literal hyphen inside VG or LV name.
          if seen_separator {
            lv.push('-');
          } else {
            vg.push('-');
          }
          i += 2;
        } else if !seen_separator {
          seen_separator = true;
          i += 1;
        } else {
          // Multiple unescaped single hyphens -> not an LVM dm-mapper path.
          return None;
        }
      } else {
        let ch = bytes[i] as char;
        if seen_separator {
          lv.push(ch);
        } else {
          vg.push(ch);
        }
        i += 1;
      }
    }
    if !seen_separator || vg.is_empty() || lv.is_empty() {
      return None;
    }
    if NON_LVM_MAPPER_VG_PREFIXES
      .iter()
      .any(|prefix| vg.eq_ignore_ascii_case(prefix))
    {
      return None;
    }
    if validate_lvm_name(&vg).is_ok() && validate_lvm_name(&lv).is_ok() {
      return Some((vg, lv));
    }
    return None;
  }

  if let Some(rest) = source.strip_prefix("/dev/") {
    let mut parts = rest.split('/');
    let (Some(vg), Some(lv), None) = (parts.next(), parts.next(), parts.next()) else {
      return None;
    };
    if NON_LVM_DEV_SUBDIRS.contains(&vg) {
      return None;
    }
    if validate_lvm_name(vg).is_ok() && validate_lvm_name(lv).is_ok() {
      return Some((vg.to_string(), lv.to_string()));
    }
  }

  None
}

/// Detect the active Linux root (`/`) snapshot backend from `/proc/mounts` text.
///
/// Skips `rootfs` pseudo-mounts and honors Linux VFS stacking order (the final
/// non-`rootfs` entry mounted at `/` wins). Returns `None` for unsupported root
/// filesystems (such as plain `ext4`/`xfs` directly on `/dev/sda1` or NVMe
/// partitions without LVM).
pub fn detect_snapshot_backend_from_mounts(mounts_content: &str) -> Option<LinuxSnapshotBackend> {
  let mut detected: Option<LinuxSnapshotBackend> = None;

  for line in mounts_content.lines() {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
      continue;
    }
    let mut fields = trimmed.split_whitespace();
    let (Some(source), Some(mountpoint), Some(fstype)) =
      (fields.next(), fields.next(), fields.next())
    else {
      continue;
    };
    if mountpoint != "/" {
      continue;
    }
    if source == "rootfs" || fstype == "rootfs" {
      continue;
    }

    if fstype == "btrfs" {
      detected = Some(LinuxSnapshotBackend::Btrfs {
        root_mount: "/".to_string(),
        snapshot_dir: PathBuf::from(LINUX_SNAPSHOT_DIR),
      });
    } else if let Some((vg_name, lv_name)) = parse_lvm_device_path(source) {
      detected = Some(LinuxSnapshotBackend::Lvm { vg_name, lv_name });
    } else {
      // Later plain non-LVM/non-Btrfs mount at `/` supersedes earlier entries.
      detected = None;
    }
  }

  detected
}

/// Parse and strictly validate a Linux snapshot platform ID (`btrfs:<id>` or
/// `lvm:<vg>/<lv>:jfx_snap_<id>`).
pub fn parse_snapshot_platform_id(
  platform_id: &str,
) -> Result<ParsedLinuxSnapshotId, PlatformError> {
  if let Some(id) = platform_id.strip_prefix(BTRFS_ID_PREFIX) {
    validate_snapshot_id(id)?;
    return Ok(ParsedLinuxSnapshotId::Btrfs { id: id.to_string() });
  }

  if let Some(rest) = platform_id.strip_prefix(LVM_ID_PREFIX) {
    let mut colon_parts = rest.split(':');
    let (Some(origin), Some(snap_name), None) =
      (colon_parts.next(), colon_parts.next(), colon_parts.next())
    else {
      return Err(PlatformError::SnapshotFailed(format!(
        "malformed LVM snapshot platform ID: '{platform_id}'"
      )));
    };
    let mut slash_parts = origin.split('/');
    let (Some(vg_name), Some(lv_name), None) =
      (slash_parts.next(), slash_parts.next(), slash_parts.next())
    else {
      return Err(PlatformError::SnapshotFailed(format!(
        "malformed LVM origin in snapshot platform ID: '{platform_id}'"
      )));
    };
    validate_lvm_name(vg_name)?;
    validate_lvm_name(lv_name)?;
    validate_lvm_snapshot_name(snap_name)?;
    return Ok(ParsedLinuxSnapshotId::Lvm {
      vg_name: vg_name.to_string(),
      lv_name: lv_name.to_string(),
      snap_name: snap_name.to_string(),
    });
  }

  Err(PlatformError::SnapshotFailed(format!(
    "unsupported Linux snapshot platform ID prefix: '{platform_id}'"
  )))
}

fn validate_absolute_linux_binary(binary_path: &str) -> Result<(), PlatformError> {
  if !binary_path.starts_with('/')
    || binary_path.contains("..")
    || binary_path.contains('\\')
    || binary_path
      .chars()
      .any(|c| c.is_whitespace() || c.is_control())
  {
    return Err(PlatformError::SnapshotFailed(format!(
      "snapshot tool path must be a clean absolute path: '{binary_path}'"
    )));
  }
  Ok(())
}

fn format_linux_snapshot_child_path(
  snapshot_dir: &Path,
  leaf: &str,
) -> Result<String, PlatformError> {
  let dir_str = snapshot_dir.to_str().ok_or_else(|| {
    PlatformError::SnapshotFailed("non-UTF-8 Linux snapshot directory path".into())
  })?;
  if !dir_str.starts_with('/')
    || dir_str.contains("..")
    || dir_str.contains('\\')
    || dir_str.chars().any(char::is_control)
  {
    return Err(PlatformError::SnapshotFailed(format!(
      "invalid Linux snapshot directory: '{dir_str}'"
    )));
  }
  let trimmed = dir_str.trim_end_matches('/');
  let prefix = if trimmed.is_empty() { "" } else { trimmed };
  Ok(format!("{prefix}/{leaf}"))
}

/// Build the shell-free absolute-binary command and platform ID for creating a
/// Linux Btrfs or LVM2 snapshot.
///
/// Handles both standalone `lvcreate` binaries and canonicalized LVM2 multicall
/// binaries (`/usr/sbin/lvm` -> prepends `"lvcreate"` as `args[0]`).
pub fn build_create_snapshot_command(
  backend: &LinuxSnapshotBackend,
  snapshot_id: &str,
  binary_path: &str,
) -> Result<(LinuxSnapshotCommand, String), PlatformError> {
  validate_snapshot_id(snapshot_id)?;
  validate_absolute_linux_binary(binary_path)?;

  match backend {
    LinuxSnapshotBackend::Btrfs {
      root_mount,
      snapshot_dir,
    } => {
      if !root_mount.starts_with('/') || root_mount.contains("..") || root_mount.contains('\\') {
        return Err(PlatformError::SnapshotFailed(format!(
          "invalid Btrfs root mount: '{root_mount}'"
        )));
      }
      let target = format_linux_snapshot_child_path(snapshot_dir, snapshot_id)?;
      let cmd = LinuxSnapshotCommand {
        program: binary_path.to_string(),
        args: vec![
          "subvolume".to_string(),
          "snapshot".to_string(),
          "-r".to_string(),
          root_mount.clone(),
          target,
        ],
      };
      Ok((cmd, format!("{BTRFS_ID_PREFIX}{snapshot_id}")))
    }
    LinuxSnapshotBackend::Lvm { vg_name, lv_name } => {
      validate_lvm_name(vg_name)?;
      validate_lvm_name(lv_name)?;
      let snap_name = format!("{LVM_SNAPSHOT_PREFIX}{snapshot_id}");
      validate_lvm_snapshot_name(&snap_name)?;
      let origin = format!("/dev/{vg_name}/{lv_name}");
      let mut args = Vec::with_capacity(7);
      if is_lvm_multicall_binary(binary_path) {
        args.push("lvcreate".to_string());
      }
      args.extend([
        "--snapshot".to_string(),
        "--size".to_string(),
        DEFAULT_LVM_SNAPSHOT_SIZE.to_string(),
        "--name".to_string(),
        snap_name.clone(),
        origin,
      ]);
      let cmd = LinuxSnapshotCommand {
        program: binary_path.to_string(),
        args,
      };
      Ok((
        cmd,
        format!("{LVM_ID_PREFIX}{vg_name}/{lv_name}:{snap_name}"),
      ))
    }
  }
}

/// Build the shell-free absolute-binary command for rolling back an LVM2
/// snapshot via `lvconvert --merge /dev/<vg>/jfx_snap_<id>` (or
/// `lvm lvconvert --merge ...` when `binary_path` resolves to multicall `lvm`).
///
/// Fails closed for `btrfs:` IDs because live Btrfs rollback restores tracked
/// files via [`restore_files_from_btrfs_snapshot_dir`] rather than mutating a
/// mounted root subvolume in place.
pub fn build_rollback_snapshot_command(
  platform_id: &str,
  binary_path: &str,
) -> Result<LinuxSnapshotCommand, PlatformError> {
  validate_absolute_linux_binary(binary_path)?;
  match parse_snapshot_platform_id(platform_id)? {
    ParsedLinuxSnapshotId::Btrfs { .. } => Err(PlatformError::SnapshotFailed(
      "Btrfs rollback uses targeted file restoration from the read-only snapshot; \
       live root subvolume replacement requires an offline/boot-time swap"
        .into(),
    )),
    ParsedLinuxSnapshotId::Lvm {
      vg_name, snap_name, ..
    } => {
      let snap_dev = format!("/dev/{vg_name}/{snap_name}");
      let mut args = Vec::with_capacity(3);
      if is_lvm_multicall_binary(binary_path) {
        args.push("lvconvert".to_string());
      }
      args.extend(["--merge".to_string(), snap_dev]);
      Ok(LinuxSnapshotCommand {
        program: binary_path.to_string(),
        args,
      })
    }
  }
}

/// Build the shell-free absolute-binary command for deleting a Linux Btrfs or
/// LVM2 snapshot (supporting multicall `/usr/sbin/lvm` via `args[0] = "lvremove"`).
pub fn build_delete_snapshot_command(
  platform_id: &str,
  snapshot_dir: &Path,
  binary_path: &str,
) -> Result<LinuxSnapshotCommand, PlatformError> {
  validate_absolute_linux_binary(binary_path)?;
  match parse_snapshot_platform_id(platform_id)? {
    ParsedLinuxSnapshotId::Btrfs { id } => {
      let target = format_linux_snapshot_child_path(snapshot_dir, &id)?;
      Ok(LinuxSnapshotCommand {
        program: binary_path.to_string(),
        args: vec!["subvolume".to_string(), "delete".to_string(), target],
      })
    }
    ParsedLinuxSnapshotId::Lvm {
      vg_name, snap_name, ..
    } => {
      let snap_dev = format!("/dev/{vg_name}/{snap_name}");
      let mut args = Vec::with_capacity(3);
      if is_lvm_multicall_binary(binary_path) {
        args.push("lvremove".to_string());
      }
      args.extend(["--force".to_string(), snap_dev]);
      Ok(LinuxSnapshotCommand {
        program: binary_path.to_string(),
        args,
      })
    }
  }
}

/// Validate a POSIX path requested for targeted file restoration from a Btrfs
/// snapshot, returning the sanitized relative path components.
pub fn validate_btrfs_restore_path(raw: &str) -> Result<PathBuf, PlatformError> {
  if raw.is_empty()
    || !raw.starts_with('/')
    || raw.contains('\\')
    || raw.chars().any(char::is_control)
  {
    return Err(PlatformError::SnapshotFailed(format!(
      "Btrfs restore path must be a clean absolute POSIX path: '{raw}'"
    )));
  }
  let mut rel = PathBuf::new();
  for comp in Path::new(raw).components() {
    match comp {
      Component::RootDir => {}
      Component::Normal(part) => rel.push(part),
      Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
        return Err(PlatformError::SnapshotFailed(format!(
          "path traversal or invalid component rejected in Btrfs restore path: '{raw}'"
        )));
      }
    }
  }
  if rel.as_os_str().is_empty() {
    return Err(PlatformError::SnapshotFailed(
      "refusing to restore bare root '/' path".into(),
    ));
  }
  Ok(rel)
}

fn ensure_no_symlink_components(root: &Path, rel: &Path) -> Result<(), PlatformError> {
  let mut cursor = root.to_path_buf();
  for comp in rel.components() {
    let Component::Normal(part) = comp else {
      return Err(PlatformError::SnapshotFailed(
        "invalid component while walking snapshot path".into(),
      ));
    };
    cursor.push(part);
    if let Ok(meta) = std::fs::symlink_metadata(&cursor)
      && meta.file_type().is_symlink()
    {
      return Err(PlatformError::SnapshotFailed(format!(
        "refusing symlink in Btrfs restore path: {}",
        cursor.display()
      )));
    }
  }
  Ok(())
}

/// Restore tracked `changed_paths` from a read-only Btrfs snapshot directory
/// (`snapshot_root`) back into `target_root` safely (`P1-5`).
///
/// Fails closed if `changed_paths` is empty (live root subvolume replacement
/// requires an offline/boot-time swap — never returns silent false-success),
/// if any path traverses outside the root or touches a symlink, or if any
/// source file is missing/oversized in the snapshot.
pub fn restore_files_from_btrfs_snapshot_dir(
  snapshot_root: &Path,
  target_root: &Path,
  changed_paths: &[String],
) -> Result<usize, PlatformError> {
  if changed_paths.is_empty() {
    return Err(PlatformError::SnapshotFailed(
      "live Btrfs root subvolume rollback without explicit changed_paths requires \
       an offline/boot-time subvolume swap; pass changed_paths for targeted file restore"
        .into(),
    ));
  }

  let snap_meta = std::fs::symlink_metadata(snapshot_root).map_err(|e| {
    PlatformError::SnapshotFailed(format!(
      "Btrfs snapshot root {} unavailable: {e}",
      snapshot_root.display()
    ))
  })?;
  if snap_meta.file_type().is_symlink() || !snap_meta.is_dir() {
    return Err(PlatformError::SnapshotFailed(format!(
      "refusing symlink or non-directory Btrfs snapshot root {}",
      snapshot_root.display()
    )));
  }

  let mut restored = 0usize;
  for raw_path in changed_paths {
    let rel = validate_btrfs_restore_path(raw_path)?;
    ensure_no_symlink_components(snapshot_root, &rel)?;
    ensure_no_symlink_components(target_root, &rel)?;

    let src_path = snapshot_root.join(&rel);
    let dst_path = target_root.join(&rel);

    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
      use std::os::unix::fs::OpenOptionsExt;
      open_opts.custom_flags(libc::O_NOFOLLOW);
    }
    let src_file = open_opts.open(&src_path).map_err(|e| {
      PlatformError::SnapshotFailed(format!(
        "failed to open snapshot file {} for restore: {e}",
        src_path.display()
      ))
    })?;
    let src_meta = src_file.metadata().map_err(|e| {
      PlatformError::SnapshotFailed(format!(
        "failed to stat snapshot file {}: {e}",
        src_path.display()
      ))
    })?;
    if !src_meta.file_type().is_file() {
      return Err(PlatformError::SnapshotFailed(format!(
        "refusing non-regular Btrfs snapshot file {}",
        src_path.display()
      )));
    }
    if src_meta.len() > MAX_BTRFS_RESTORE_FILE_BYTES {
      return Err(PlatformError::SnapshotFailed(format!(
        "snapshot file {} exceeds {} byte restore limit",
        src_path.display(),
        MAX_BTRFS_RESTORE_FILE_BYTES
      )));
    }

    let mut bytes = Vec::with_capacity(src_meta.len() as usize);
    src_file
      .take(MAX_BTRFS_RESTORE_FILE_BYTES.saturating_add(1))
      .read_to_end(&mut bytes)
      .map_err(|e| {
        PlatformError::SnapshotFailed(format!(
          "failed to read snapshot file {}: {e}",
          src_path.display()
        ))
      })?;
    if bytes.len() as u64 > MAX_BTRFS_RESTORE_FILE_BYTES {
      return Err(PlatformError::SnapshotFailed(format!(
        "snapshot file {} exceeded restore size limit during read",
        src_path.display()
      )));
    }

    let dst_parent = dst_path.parent().ok_or_else(|| {
      PlatformError::SnapshotFailed(format!(
        "destination path {} has no parent directory",
        dst_path.display()
      ))
    })?;
    std::fs::create_dir_all(dst_parent).map_err(|e| {
      PlatformError::SnapshotFailed(format!(
        "failed to ensure parent dir {}: {e}",
        dst_parent.display()
      ))
    })?;
    if let Ok(dst_meta) = std::fs::symlink_metadata(&dst_path)
      && (dst_meta.file_type().is_symlink() || !dst_meta.file_type().is_file())
    {
      return Err(PlatformError::SnapshotFailed(format!(
        "refusing to overwrite symlink or non-regular file {}",
        dst_path.display()
      )));
    }

    let tmp_name = format!(".jfx-restore-{}.tmp", uuid::Uuid::new_v4().simple());
    let tmp_path = dst_parent.join(tmp_name);
    let mut dst_opts = std::fs::OpenOptions::new();
    dst_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
      use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
      dst_opts
        .mode(src_meta.mode() & 0o7777)
        .custom_flags(libc::O_NOFOLLOW);
    }
    let write_res = (|| -> std::io::Result<()> {
      use std::io::Write as _;
      let mut out = dst_opts.open(&tmp_path)?;
      out.write_all(&bytes)?;
      out.sync_all()?;
      Ok(())
    })();
    if let Err(e) = write_res {
      let _ = std::fs::remove_file(&tmp_path);
      return Err(PlatformError::SnapshotFailed(format!(
        "failed writing restore temp file for {}: {e}",
        dst_path.display()
      )));
    }
    if let Err(e) = std::fs::rename(&tmp_path, &dst_path) {
      let _ = std::fs::remove_file(&tmp_path);
      return Err(PlatformError::SnapshotFailed(format!(
        "failed atomically replacing {} during Btrfs restore: {e}",
        dst_path.display()
      )));
    }
    restored += 1;
  }

  Ok(restored)
}

/// Parse `systemctl list-units` output into [`ServiceInfo`] entries.
pub fn parse_systemctl_output(output: &str) -> Vec<ServiceInfo> {
  output
    .lines()
    .filter_map(|line| {
      let parts: Vec<&str> = line.split_whitespace().collect();
      if parts.len() >= 4 && parts[0].ends_with(".service") {
        let name = parts[0]
          .strip_suffix(".service")
          .unwrap_or(parts[0])
          .to_string();
        let status = match parts[3] {
          "running" => ServiceStatus::Running,
          "exited" | "dead" => ServiceStatus::Stopped,
          _ => ServiceStatus::Unknown,
        };
        Some(ServiceInfo { name, status })
      } else {
        None
      }
    })
    .collect()
}

// ---------------------------------------------------------------------------
// Linux runtime execution (compiled only on `target_os = "linux"`)
// ---------------------------------------------------------------------------

/// List Linux services via `systemctl list-units --type=service`.
#[cfg(target_os = "linux")]
pub fn list_services() -> Vec<ServiceInfo> {
  let output = std::process::Command::new("systemctl")
    .args(["list-units", "--type=service", "--no-pager", "--plain"])
    .output();

  match output {
    Ok(o) if o.status.success() => {
      let text = String::from_utf8_lossy(&o.stdout);
      parse_systemctl_output(&text)
    }
    Ok(o) => {
      warn!(status = %o.status, "systemctl list-units failed");
      vec![]
    }
    Err(e) => {
      warn!(error = %e, "failed to run systemctl");
      vec![]
    }
  }
}

/// Check if a Linux service is running via `systemctl is-active`.
#[cfg(target_os = "linux")]
pub fn is_service_running(name: &str) -> bool {
  let output = std::process::Command::new("systemctl")
    .args(["is-active", "--quiet", name])
    .status();

  matches!(output, Ok(status) if status.success())
}

/// Restart a Linux service via `systemctl restart`, elevating via PolicyKit
/// (`pkexec`) when the agent is not already running as root.
#[cfg(target_os = "linux")]
pub async fn restart_service(name: &str) -> Result<(), PlatformError> {
  if name.is_empty()
    || name.starts_with('-')
    || name
      .chars()
      .any(|c| c.is_whitespace() || c.is_control() || c == '/')
  {
    return Err(PlatformError::ServiceFailed(format!(
      "invalid Linux service name: {name}"
    )));
  }

  info!(service = %name, "restarting Linux service");

  let args = vec!["restart".to_string(), "--".to_string(), name.to_string()];
  if crate::fix::privilege::PrivilegeEscalation::is_process_elevated() {
    let output = tokio::process::Command::new("systemctl")
      .args(&args)
      .output()
      .await
      .map_err(|e| PlatformError::ServiceFailed(e.to_string()))?;

    if !output.status.success() {
      let stderr = String::from_utf8_lossy(&output.stderr);
      return Err(PlatformError::ServiceFailed(format!(
        "systemctl restart {} failed: {}",
        name, stderr
      )));
    }
    return Ok(());
  }

  crate::fix::privilege::PrivilegeEscalation::execute_argv_with_admin(
    "systemctl",
    &args,
    &format!("Restart system service {name}"),
  )
  .await
  .map(|_| ())
  .map_err(|e| PlatformError::ServiceFailed(format!("systemctl restart {name} failed: {e}")))
}

#[cfg(target_os = "linux")]
fn resolve_linux_snapshot_binary(
  candidates: &[&str],
  tool_label: &str,
) -> Result<String, PlatformError> {
  use std::os::unix::fs::MetadataExt;

  for candidate in candidates {
    let path = Path::new(candidate);
    let Ok(canon) = std::fs::canonicalize(path) else {
      continue;
    };
    let Some(canon_str) = canon.to_str() else {
      continue;
    };
    let single_level_system_bin =
      ["/usr/sbin/", "/sbin/", "/usr/bin/", "/bin/"]
        .iter()
        .any(|prefix| {
          canon_str
            .strip_prefix(prefix)
            .is_some_and(|leaf| !leaf.is_empty() && !leaf.contains('/'))
        });
    if !single_level_system_bin {
      continue;
    }
    let Ok(meta) = std::fs::metadata(&canon) else {
      continue;
    };
    if meta.is_file() && meta.uid() == 0 && (meta.mode() & 0o022) == 0 {
      return Ok(canon_str.to_string());
    }
  }
  Err(PlatformError::SnapshotFailed(format!(
    "required root-owned Linux snapshot utility '{tool_label}' was not found in system directories"
  )))
}

/// Passively verify that existing `/var/lib/justfixit` and
/// `/var/lib/justfixit/snapshots` entries (if present) are real root-owned
/// (`uid == 0`) non-symlink directories without attempting unprivileged writes.
#[cfg(target_os = "linux")]
fn verify_existing_snapshot_dir_trust(dir: &Path) -> Result<bool, PlatformError> {
  use std::os::unix::fs::MetadataExt;

  if let Some(parent) = dir.parent() {
    match std::fs::symlink_metadata(parent) {
      Ok(meta) => {
        if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != 0 {
          return Err(PlatformError::SnapshotFailed(format!(
            "refusing untrusted, foreign-owned, or symlinked snapshot parent {}",
            parent.display()
          )));
        }
      }
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
      Err(e) => {
        return Err(PlatformError::SnapshotFailed(format!(
          "cannot stat snapshot parent {}: {e}",
          parent.display()
        )));
      }
    }
  }

  match std::fs::symlink_metadata(dir) {
    Ok(meta) => {
      if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != 0 {
        return Err(PlatformError::SnapshotFailed(format!(
          "refusing untrusted, foreign-owned, or symlinked snapshot dir {}",
          dir.display()
        )));
      }
      Ok(true)
    }
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
    Err(e) => Err(PlatformError::SnapshotFailed(format!(
      "cannot stat snapshot dir {}: {e}",
      dir.display()
    ))),
  }
}

/// Ensure `/var/lib/justfixit/snapshots` exists with root ownership (`uid == 0`),
/// non-symlink parents, and `0o700` mode. When running unprivileged, defers
/// directory creation to elevated `/usr/bin/install -d -m 0700 -o 0 -g 0` via
/// PolicyKit (`pkexec`) instead of failing pre-elevation with `EACCES`.
#[cfg(target_os = "linux")]
async fn ensure_snapshot_dir(dir: &Path) -> Result<(), PlatformError> {
  use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

  let exists = verify_existing_snapshot_dir_trust(dir)?;

  if !crate::fix::privilege::PrivilegeEscalation::is_process_elevated() {
    if exists {
      return Ok(());
    }
    let install_bin = resolve_linux_snapshot_binary(INSTALL_BIN_CANDIDATES, "install")?;
    let mut args = vec![
      "-d".to_string(),
      "-m".to_string(),
      "0700".to_string(),
      "-o".to_string(),
      "0".to_string(),
      "-g".to_string(),
      "0".to_string(),
    ];
    if let Some(parent) = dir.parent().and_then(Path::to_str) {
      args.push(parent.to_string());
    }
    let dir_str = dir
      .to_str()
      .ok_or_else(|| PlatformError::SnapshotFailed("non-UTF-8 snapshot directory path".into()))?;
    args.push(dir_str.to_string());
    let cmd = LinuxSnapshotCommand {
      program: install_bin,
      args,
    };
    run_snapshot_command(&cmd, "Create private Linux snapshot directory").await?;
    let created = verify_existing_snapshot_dir_trust(dir)?;
    if !created {
      return Err(PlatformError::SnapshotFailed(format!(
        "snapshot dir {} missing after elevated creation",
        dir.display()
      )));
    }
    return Ok(());
  }

  if let Some(parent) = dir.parent()
    && std::fs::symlink_metadata(parent).is_err()
  {
    std::fs::DirBuilder::new()
      .recursive(true)
      .mode(0o700)
      .create(parent)
      .map_err(|e| {
        PlatformError::SnapshotFailed(format!(
          "failed to create snapshot parent {}: {e}",
          parent.display()
        ))
      })?;
  }

  if !exists {
    std::fs::DirBuilder::new()
      .mode(0o700)
      .create(dir)
      .map_err(|err| {
        PlatformError::SnapshotFailed(format!(
          "failed to create snapshot dir {}: {err}",
          dir.display()
        ))
      })?;
  }

  let meta = std::fs::symlink_metadata(dir).map_err(|e| {
    PlatformError::SnapshotFailed(format!("cannot stat snapshot dir {}: {e}", dir.display()))
  })?;
  if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != 0 {
    return Err(PlatformError::SnapshotFailed(format!(
      "refusing untrusted snapshot dir {}",
      dir.display()
    )));
  }

  std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| {
    PlatformError::SnapshotFailed(format!(
      "failed to set 0700 permissions on {}: {e}",
      dir.display()
    ))
  })
}

#[cfg(target_os = "linux")]
fn read_proc_mounts() -> Result<String, PlatformError> {
  let file = std::fs::File::open("/proc/mounts")
    .map_err(|e| PlatformError::SnapshotFailed(format!("failed to open /proc/mounts: {e}")))?;
  let mut buf = String::new();
  file
    .take(MAX_PROC_MOUNTS_BYTES)
    .read_to_string(&mut buf)
    .map_err(|e| PlatformError::SnapshotFailed(format!("failed to read /proc/mounts: {e}")))?;
  Ok(buf)
}

#[cfg(target_os = "linux")]
async fn run_snapshot_command(
  cmd: &LinuxSnapshotCommand,
  action_reason: &str,
) -> Result<(), PlatformError> {
  if crate::fix::privilege::PrivilegeEscalation::is_process_elevated() {
    let output = tokio::process::Command::new(&cmd.program)
      .args(&cmd.args)
      .output()
      .await
      .map_err(|e| {
        PlatformError::SnapshotFailed(format!("failed to execute {}: {e}", cmd.program))
      })?;
    if !output.status.success() {
      let detail =
        super::command_failure_detail(output.status.code(), &output.stdout, &output.stderr);
      return Err(PlatformError::SnapshotFailed(format!(
        "{} failed: {detail}",
        cmd.program
      )));
    }
    return Ok(());
  }

  crate::fix::privilege::PrivilegeEscalation::execute_argv_with_admin(
    &cmd.program,
    &cmd.args,
    action_reason,
  )
  .await
  .map(|_| ())
  .map_err(|e| PlatformError::SnapshotFailed(format!("{} failed: {e}", cmd.program)))
}

/// Create a Linux Btrfs or LVM2 system snapshot (`FEAT-021`).
///
/// Fails closed with an actionable [`PlatformError::SnapshotFailed`] when root
/// (`/`) is neither Btrfs nor LVM (for example, plain `ext4` without LVM), so
/// `RollbackPoint::create` falls back cleanly to targeted file-level backups.
#[cfg(target_os = "linux")]
pub async fn create_snapshot(description: &str) -> Result<String, PlatformError> {
  let mounts = read_proc_mounts()?;
  let backend = detect_snapshot_backend_from_mounts(&mounts).ok_or_else(|| {
    warn!(
      description = %description,
      "no Btrfs or LVM root volume detected in /proc/mounts; filesystem snapshot unavailable"
    );
    PlatformError::SnapshotFailed(
      "Linux filesystem-level snapshots require a Btrfs or LVM root volume \
       (file-level targeted backup still protects modified files)"
        .into(),
    )
  })?;

  let short_uuid = &uuid::Uuid::new_v4().simple().to_string()[..8];
  let snapshot_id = format!(
    "jfx_{}_{}",
    chrono::Utc::now().format("%Y%m%dT%H%M%SZ"),
    short_uuid
  );

  let binary = match &backend {
    LinuxSnapshotBackend::Btrfs { snapshot_dir, .. } => {
      ensure_snapshot_dir(snapshot_dir).await?;
      resolve_linux_snapshot_binary(BTRFS_BIN_CANDIDATES, "btrfs")?
    }
    LinuxSnapshotBackend::Lvm { .. } => {
      resolve_linux_snapshot_binary(LVCREATE_BIN_CANDIDATES, "lvcreate")?
    }
  };

  let (cmd, platform_id) = build_create_snapshot_command(&backend, &snapshot_id, &binary)?;
  info!(
    description = %description,
    platform_id = %platform_id,
    program = %cmd.program,
    "creating Linux system snapshot"
  );
  run_snapshot_command(&cmd, "Create Linux system snapshot before repair").await?;
  Ok(platform_id)
}

/// Roll back a Linux Btrfs or LVM2 system snapshot (`FEAT-021`, `P1-5`).
///
/// - For **Btrfs (`btrfs:<id>`)**: restores each path in `changed_paths`
///   atomically from `/var/lib/justfixit/snapshots/<id>/<rel_path>` (failing
///   closed if `changed_paths` is empty or the agent is not elevated, because
///   live root subvolume replacement requires an offline/boot-time swap).
/// - For **LVM (`lvm:<vg>/<lv>:jfx_snap_<id>`)**: initiates full-volume merge
///   via `lvconvert --merge /dev/<vg>/jfx_snap_<id>` (or `lvm lvconvert --merge`).
#[cfg(target_os = "linux")]
pub async fn rollback_snapshot_paths(
  platform_id: &str,
  changed_paths: &[String],
) -> Result<(), PlatformError> {
  let parsed = parse_snapshot_platform_id(platform_id)?;
  let snapshot_dir = Path::new(LINUX_SNAPSHOT_DIR);

  match &parsed {
    ParsedLinuxSnapshotId::Btrfs { id } => {
      if changed_paths.is_empty() {
        return Err(PlatformError::SnapshotFailed(
          "live Btrfs root subvolume rollback without explicit changed_paths requires \
           an offline/boot-time subvolume swap; pass changed_paths for targeted file restore"
            .into(),
        ));
      }
      if !crate::fix::privilege::PrivilegeEscalation::is_process_elevated() {
        return Err(PlatformError::SnapshotFailed(
          "Btrfs snapshot file restoration requires root privileges".into(),
        ));
      }
      if !verify_existing_snapshot_dir_trust(snapshot_dir)? {
        return Err(PlatformError::SnapshotFailed(format!(
          "Btrfs snapshot dir {} does not exist",
          snapshot_dir.display()
        )));
      }
      let snap_path = snapshot_dir.join(id);
      let restored =
        restore_files_from_btrfs_snapshot_dir(&snap_path, Path::new("/"), changed_paths)?;
      info!(
        platform_id = %platform_id,
        restored_files = restored,
        "restored files from Linux Btrfs snapshot"
      );
      Ok(())
    }
    ParsedLinuxSnapshotId::Lvm { .. } => {
      let binary = resolve_linux_snapshot_binary(LVCONVERT_BIN_CANDIDATES, "lvconvert")?;
      let cmd = build_rollback_snapshot_command(platform_id, &binary)?;
      info!(
        platform_id = %platform_id,
        program = %cmd.program,
        "initiating Linux LVM snapshot merge"
      );
      run_snapshot_command(&cmd, "Roll back Linux LVM system snapshot").await
    }
  }
}

/// Roll back a Linux snapshot without explicit `changed_paths`.
///
/// Succeeds for LVM (`lvconvert --merge`), and fails closed for Btrfs (use
/// [`rollback_snapshot_paths`] for targeted Btrfs file restoration).
#[cfg(target_os = "linux")]
pub async fn rollback_snapshot(platform_id: &str) -> Result<(), PlatformError> {
  rollback_snapshot_paths(platform_id, &[]).await
}

/// Delete a Linux Btrfs or LVM2 system snapshot (`FEAT-021`).
#[cfg(target_os = "linux")]
pub async fn delete_snapshot(platform_id: &str) -> Result<(), PlatformError> {
  let parsed = parse_snapshot_platform_id(platform_id)?;
  let snapshot_dir = Path::new(LINUX_SNAPSHOT_DIR);

  let binary = match &parsed {
    ParsedLinuxSnapshotId::Btrfs { id } => {
      if !verify_existing_snapshot_dir_trust(snapshot_dir)? {
        return Err(PlatformError::SnapshotFailed(format!(
          "Btrfs snapshot dir {} does not exist",
          snapshot_dir.display()
        )));
      }
      let snap_path = snapshot_dir.join(id);
      // Only check the child directly when elevated; non-root cannot traverse `0700` dir pre-pkexec.
      if crate::fix::privilege::PrivilegeEscalation::is_process_elevated() {
        let meta = std::fs::symlink_metadata(&snap_path).map_err(|e| {
          PlatformError::SnapshotFailed(format!(
            "Btrfs snapshot {} not found: {e}",
            snap_path.display()
          ))
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
          return Err(PlatformError::SnapshotFailed(format!(
            "refusing symlink or non-directory Btrfs snapshot {}",
            snap_path.display()
          )));
        }
      }
      resolve_linux_snapshot_binary(BTRFS_BIN_CANDIDATES, "btrfs")?
    }
    ParsedLinuxSnapshotId::Lvm { .. } => {
      resolve_linux_snapshot_binary(LVREMOVE_BIN_CANDIDATES, "lvremove")?
    }
  };

  let cmd = build_delete_snapshot_command(platform_id, snapshot_dir, &binary)?;
  info!(
    platform_id = %platform_id,
    program = %cmd.program,
    "deleting Linux system snapshot"
  );
  run_snapshot_command(&cmd, "Delete Linux system snapshot").await
}

// ---------------------------------------------------------------------------
// Cross-platform unit tests (run on macOS, Windows, AND Linux)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn detects_btrfs_root_from_proc_mounts() {
    let mounts = "\
sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
/dev/nvme0n1p2 / btrfs rw,relatime,compress=zstd:1,subvol=/@ 0 0
/dev/nvme0n1p1 /boot/efi vfat rw,relatime 0 0
";
    assert_eq!(
      detect_snapshot_backend_from_mounts(mounts),
      Some(LinuxSnapshotBackend::Btrfs {
        root_mount: "/".to_string(),
        snapshot_dir: PathBuf::from(LINUX_SNAPSHOT_DIR),
      })
    );
  }

  #[test]
  fn detects_lvm_mapper_including_hyphenated_vg_and_lv_names() {
    let mounts = "\
rootfs / rootfs rw 0 0
/dev/mapper/my--vg-root--lv / ext4 rw,relatime 0 0
/dev/sda1 /boot ext4 rw,relatime 0 0
";
    assert_eq!(
      detect_snapshot_backend_from_mounts(mounts),
      Some(LinuxSnapshotBackend::Lvm {
        vg_name: "my-vg".to_string(),
        lv_name: "root-lv".to_string(),
      })
    );

    let ubuntu_mounts = "/dev/mapper/ubuntu--vg-ubuntu--lv / ext4 rw,relatime 0 0\n";
    assert_eq!(
      detect_snapshot_backend_from_mounts(ubuntu_mounts),
      Some(LinuxSnapshotBackend::Lvm {
        vg_name: "ubuntu-vg".to_string(),
        lv_name: "ubuntu-lv".to_string(),
      })
    );
  }

  #[test]
  fn detects_lvm_dev_vg_lv_path_and_rejects_non_lvm_dev_subdirs_and_dm_crypt() {
    let mounts = "/dev/vg0/root / xfs rw,relatime 0 0\n";
    assert_eq!(
      detect_snapshot_backend_from_mounts(mounts),
      Some(LinuxSnapshotBackend::Lvm {
        vg_name: "vg0".to_string(),
        lv_name: "root".to_string(),
      })
    );

    for non_lvm in [
      "/dev/sda1 / ext4 rw,relatime 0 0\n",
      "/dev/nvme0n1p2 / xfs rw,relatime 0 0\n",
      "/dev/disk/by-uuid/1234 / ext4 rw 0 0\n",
      "/dev/md/root0 / ext4 rw 0 0\n",
      "/dev/zvol/rpool / ext4 rw 0 0\n",
      "/dev/drbd/by-res / ext4 rw 0 0\n",
      "/dev/rbd/pool0 / ext4 rw 0 0\n",
      "/dev/bcache/by-uuid / ext4 rw 0 0\n",
      "/dev/mapper/cryptroot / ext4 rw 0 0\n",
      "/dev/mapper/luks-root / ext4 rw 0 0\n",
      "/dev/mapper/crypt-root / ext4 rw 0 0\n",
      "/dev/mapper/luks-1111-2222-3333 / ext4 rw 0 0\n",
    ] {
      assert_eq!(
        detect_snapshot_backend_from_mounts(non_lvm),
        None,
        "expected None for non-Btrfs/non-LVM mount: {non_lvm}"
      );
    }
  }

  #[test]
  fn snapshot_id_and_lvm_validation_rejects_injection_and_traversal() {
    assert!(validate_snapshot_id("jfx_20261206T120000Z_deadbeef").is_ok());
    assert!(validate_snapshot_id("snap.1-a_B").is_ok());

    for bad in [
      "",
      "../escape",
      "a..b",
      "foo/bar",
      "foo\\bar",
      "-flag",
      "--delete",
      "snap;rm -rf /",
      "snap$(whoami)",
      "snap`id`",
      "snap with space",
      "snap\nnewline",
      &"a".repeat(MAX_SNAPSHOT_ID_LEN + 1),
    ] {
      assert!(
        validate_snapshot_id(bad).is_err(),
        "expected snapshot ID rejection for {bad:?}"
      );
    }

    assert!(validate_lvm_name("my-vg").is_ok());
    assert!(validate_lvm_name("root_lv.0+1").is_ok());
    for bad_lvm in ["", ".", "..", "-vg", "vg/lv", "vg;id", "a..b"] {
      assert!(
        validate_lvm_name(bad_lvm).is_err(),
        "expected LVM name rejection for {bad_lvm:?}"
      );
    }
  }

  #[test]
  fn builds_safe_btrfs_create_and_delete_commands_and_rejects_in_place_btrfs_command() {
    let backend = LinuxSnapshotBackend::Btrfs {
      root_mount: "/".to_string(),
      snapshot_dir: PathBuf::from(LINUX_SNAPSHOT_DIR),
    };
    let (create_cmd, platform_id) =
      build_create_snapshot_command(&backend, "snap01", DEFAULT_BTRFS_BIN).unwrap();
    assert_eq!(platform_id, "btrfs:snap01");
    assert_eq!(create_cmd.program, DEFAULT_BTRFS_BIN);
    assert_eq!(
      create_cmd.args,
      vec![
        "subvolume",
        "snapshot",
        "-r",
        "/",
        "/var/lib/justfixit/snapshots/snap01"
      ]
    );

    // P1-5: Btrfs rollback does not pretend a `.restore` subvolume rolls back live `/`.
    assert!(build_rollback_snapshot_command(&platform_id, DEFAULT_BTRFS_BIN).is_err());

    let delete_cmd = build_delete_snapshot_command(
      &platform_id,
      Path::new(LINUX_SNAPSHOT_DIR),
      DEFAULT_BTRFS_BIN,
    )
    .unwrap();
    assert_eq!(delete_cmd.program, DEFAULT_BTRFS_BIN);
    assert_eq!(
      delete_cmd.args,
      vec!["subvolume", "delete", "/var/lib/justfixit/snapshots/snap01",]
    );
  }

  #[test]
  fn builds_safe_lvm_standalone_and_multicall_lvm_commands() {
    let backend = LinuxSnapshotBackend::Lvm {
      vg_name: "my-vg".to_string(),
      lv_name: "root-lv".to_string(),
    };

    // Standalone binary paths.
    let (create_cmd, platform_id) =
      build_create_snapshot_command(&backend, "snap02", DEFAULT_LVCREATE_BIN).unwrap();
    assert_eq!(platform_id, "lvm:my-vg/root-lv:jfx_snap_snap02");
    assert_eq!(create_cmd.program, DEFAULT_LVCREATE_BIN);
    assert_eq!(
      create_cmd.args,
      vec![
        "--snapshot",
        "--size",
        "2G",
        "--name",
        "jfx_snap_snap02",
        "/dev/my-vg/root-lv",
      ]
    );

    let rollback_cmd =
      build_rollback_snapshot_command(&platform_id, DEFAULT_LVCONVERT_BIN).unwrap();
    assert_eq!(rollback_cmd.program, DEFAULT_LVCONVERT_BIN);
    assert_eq!(
      rollback_cmd.args,
      vec!["--merge", "/dev/my-vg/jfx_snap_snap02"]
    );

    let delete_cmd = build_delete_snapshot_command(
      &platform_id,
      Path::new(LINUX_SNAPSHOT_DIR),
      DEFAULT_LVREMOVE_BIN,
    )
    .unwrap();
    assert_eq!(delete_cmd.program, DEFAULT_LVREMOVE_BIN);
    assert_eq!(
      delete_cmd.args,
      vec!["--force", "/dev/my-vg/jfx_snap_snap02"]
    );

    // P0-3: Canonicalized multicall `/usr/sbin/lvm` binary MUST prepend the subcommand.
    let (mc_create, mc_id) =
      build_create_snapshot_command(&backend, "snap03", DEFAULT_LVM_BIN).unwrap();
    assert_eq!(mc_id, "lvm:my-vg/root-lv:jfx_snap_snap03");
    assert_eq!(mc_create.program, DEFAULT_LVM_BIN);
    assert_eq!(
      mc_create.args,
      vec![
        "lvcreate",
        "--snapshot",
        "--size",
        "2G",
        "--name",
        "jfx_snap_snap03",
        "/dev/my-vg/root-lv",
      ]
    );

    let mc_rollback = build_rollback_snapshot_command(&mc_id, DEFAULT_LVM_BIN).unwrap();
    assert_eq!(mc_rollback.program, DEFAULT_LVM_BIN);
    assert_eq!(
      mc_rollback.args,
      vec!["lvconvert", "--merge", "/dev/my-vg/jfx_snap_snap03"]
    );

    let mc_delete =
      build_delete_snapshot_command(&mc_id, Path::new(LINUX_SNAPSHOT_DIR), DEFAULT_LVM_BIN)
        .unwrap();
    assert_eq!(mc_delete.program, DEFAULT_LVM_BIN);
    assert_eq!(
      mc_delete.args,
      vec!["lvremove", "--force", "/dev/my-vg/jfx_snap_snap03"]
    );
  }

  #[test]
  fn btrfs_targeted_file_restore_recovers_files_and_fails_closed_on_empty_or_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let snap_root = dir.path().join("snapshot");
    let target_root = dir.path().join("target");
    std::fs::create_dir_all(snap_root.join("etc/demo")).unwrap();
    std::fs::create_dir_all(target_root.join("etc/demo")).unwrap();

    std::fs::write(snap_root.join("etc/demo/app.conf"), b"good=true\n").unwrap();
    std::fs::write(target_root.join("etc/demo/app.conf"), b"broken=true\n").unwrap();

    // P1-5: Empty changed_paths MUST fail closed (never silent Ok(())).
    let err = restore_files_from_btrfs_snapshot_dir(&snap_root, &target_root, &[]).unwrap_err();
    assert!(
      err.to_string().contains("offline/boot-time"),
      "expected actionable offline swap error, got: {err}"
    );

    // Traversal rejected fail-closed.
    assert!(
      restore_files_from_btrfs_snapshot_dir(
        &snap_root,
        &target_root,
        &["/etc/../etc/demo/app.conf".to_string()],
      )
      .is_err()
    );

    // Valid targeted file restore recovers exact original bytes.
    let count = restore_files_from_btrfs_snapshot_dir(
      &snap_root,
      &target_root,
      &["/etc/demo/app.conf".to_string()],
    )
    .unwrap();
    assert_eq!(count, 1);
    assert_eq!(
      std::fs::read(target_root.join("etc/demo/app.conf")).unwrap(),
      b"good=true\n"
    );

    // Symlink target rejected fail-closed on Unix.
    #[cfg(unix)]
    {
      let outside = dir.path().join("outside.txt");
      std::fs::write(&outside, b"victim").unwrap();
      let link_dst = target_root.join("etc/demo/app.conf");
      std::fs::remove_file(&link_dst).unwrap();
      std::os::unix::fs::symlink(&outside, &link_dst).unwrap();
      assert!(
        restore_files_from_btrfs_snapshot_dir(
          &snap_root,
          &target_root,
          &["/etc/demo/app.conf".to_string()],
        )
        .is_err()
      );
      assert_eq!(std::fs::read(&outside).unwrap(), b"victim");
    }
  }

  #[test]
  fn rejects_invalid_platform_ids_and_relative_binaries() {
    assert!(parse_snapshot_platform_id("unknown:snap01").is_err());
    assert!(parse_snapshot_platform_id("btrfs:../etc").is_err());
    assert!(parse_snapshot_platform_id("lvm:vg/lv:not_jfx_prefix").is_err());
    assert!(parse_snapshot_platform_id("lvm:vg/lv:jfx_snap_-flag").is_err());
    assert!(
      build_delete_snapshot_command("btrfs:snap01", Path::new(LINUX_SNAPSHOT_DIR), "btrfs")
        .is_err()
    );
  }

  #[test]
  fn parses_systemctl_list_units_output() {
    let out = "\
systemd-resolved.service loaded active running Network Name Resolution
cron.service             loaded active exited  Regular background program processing daemon
broken.service           loaded failed failed  Broken Service
";
    let services = parse_systemctl_output(out);
    assert_eq!(services.len(), 3);
    assert_eq!(services[0].name, "systemd-resolved");
    assert_eq!(services[0].status, ServiceStatus::Running);
    assert_eq!(services[1].name, "cron");
    assert_eq!(services[1].status, ServiceStatus::Stopped);
    assert_eq!(services[2].name, "broken");
    assert_eq!(services[2].status, ServiceStatus::Unknown);
  }
}
