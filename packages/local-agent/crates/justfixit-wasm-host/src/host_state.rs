use std::collections::BTreeMap;
use std::fs::{File, Metadata, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use wasmtime::component::{Resource, ResourceTable};
use wasmtime::{StoreLimits, StoreLimitsBuilder};
use wasmtime_wasi::p2::DynPollable;
use wasmtime_wasi::p2::bindings::{clocks::monotonic_clock, sync::io::poll};
use wasmtime_wasi::{WasiCtx, WasiCtxView, WasiView};
use zip::ZipArchive;

/// Maximum number of simultaneously open archive handles per WASM invocation (#190).
pub const MAX_ARCHIVE_HANDLES: usize = 32;

/// Maximum bytes returned by a single `read-file`, `read-file-text`, `read-entry`,
/// or `read-entry-text` host call (16 MiB) (#190).
pub const MAX_HOST_READ_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum on-disk archive file size allowed for `host-archive::open` (64 MiB) (#190).
pub const MAX_ARCHIVE_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum ZIP central-directory byte size allowed before invoking `ZipArchive::new` (4 MiB) (#190).
pub const MAX_CENTRAL_DIR_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum directory entries returned by a single `list-directory` call (#190).
pub const MAX_DIR_ENTRIES: usize = 10_000;

/// Maximum total directory entries inspected (including skipped symlinks/errors) per `list-directory` call (#190).
pub const MAX_DIR_INSPECTED: usize = 20_000;

/// Maximum archive entries enumerated by a single `host-archive::entries` call (#190).
pub const MAX_ARCHIVE_ENTRIES: usize = 10_000;

/// Maximum linear memory a WASM diagnostic store may allocate (64 MiB) (#190).
pub const MAX_MEMORY_BYTES: usize = 64 * 1024 * 1024;

/// Maximum table elements per WASM diagnostic store (#190).
pub const MAX_TABLE_ELEMENTS: usize = 10_000;

/// Maximum WASI `ResourceTable` entries per WASM diagnostic store (#190).
pub const MAX_RESOURCE_TABLE_ENTRIES: usize = 256;

/// Maximum byte length of a guest-supplied path string (#190).
const MAX_GUEST_PATH_BYTES: usize = 4096;

/// Uniform access-denied message preventing host-wide file/symlink existence oracles (#190).
const ACCESS_DENIED: &str = "access denied";

static HANDLE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Strip a Windows `\\?\` or `\\?\UNC\` verbatim prefix for guest display/path joining (#190).
pub fn strip_verbatim_str(s: &str) -> String {
  if let Some(unc_rest) = s.strip_prefix(r"\\?\UNC\") {
    format!(r"\\{unc_rest}")
  } else if let Some(rest) = s.strip_prefix(r"\\?\") {
    rest.to_string()
  } else {
    s.to_string()
  }
}

/// Convert a canonicalized host path into a guest-safe path string without Windows `\\?\` prefix (#190).
pub fn guest_display_path(canonical: &Path) -> String {
  strip_verbatim_str(&canonical.display().to_string())
}

/// True if `meta` represents a symlink or (on Windows) an NTFS reparse point / junction (#190).
pub fn is_symlink_or_reparse(meta: &Metadata) -> bool {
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

/// Open a regular, non-symlink file without following leaf symlinks or blocking on FIFOs (#190).
pub fn open_regular_file_nofollow(path: &Path) -> std::io::Result<File> {
  let lstat = std::fs::symlink_metadata(path)?;
  if is_symlink_or_reparse(&lstat) || !lstat.file_type().is_file() {
    return Err(std::io::Error::new(
      std::io::ErrorKind::InvalidInput,
      "target must be a regular non-symlink file",
    ));
  }

  let mut opts = OpenOptions::new();
  opts.read(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
  }
  let file = opts.open(path)?;

  let fd_meta = file.metadata()?;
  if is_symlink_or_reparse(&fd_meta) || !fd_meta.file_type().is_file() {
    return Err(std::io::Error::new(
      std::io::ErrorKind::InvalidInput,
      "open handle is not a regular non-symlink file",
    ));
  }
  Ok(file)
}

/// Pre-validate a ZIP file's End-of-Central-Directory (and ZIP64 EOCD if present)
/// BEFORE calling `zip::ZipArchive::new` to prevent forged-header OOM allocations (#190).
pub fn validate_zip_eocd(
  file: &mut File,
  max_entries: usize,
  max_cd_bytes: u64,
) -> Result<(), String> {
  const EOCD_SIG: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
  const ZIP64_LOCATOR_SIG: [u8; 4] = [0x50, 0x4b, 0x06, 0x07];
  const ZIP64_EOCD_SIG: [u8; 4] = [0x50, 0x4b, 0x06, 0x06];
  const MIN_EOCD_LEN: usize = 22;
  const MAX_EOCD_WINDOW: u64 = 22 + 65_535;
  const ZIP64_LOCATOR_LEN: usize = 20;
  const ZIP64_EOCD_MIN_LEN: usize = 56;

  let file_len = file
    .metadata()
    .map_err(|_| "failed to inspect archive metadata".to_string())?
    .len();
  if file_len < MIN_EOCD_LEN as u64 {
    return Err("file is too small to be a valid ZIP archive".to_string());
  }
  if file_len > MAX_ARCHIVE_FILE_BYTES {
    return Err(format!(
      "archive exceeds maximum allowed size ({MAX_ARCHIVE_FILE_BYTES} bytes)"
    ));
  }

  let tail_len = file_len.min(MAX_EOCD_WINDOW);
  let tail_start = file_len - tail_len;
  file
    .seek(SeekFrom::Start(tail_start))
    .map_err(|_| "failed to seek archive tail".to_string())?;
  let mut tail = Vec::with_capacity(usize::try_from(tail_len).unwrap_or(0));
  file
    .take(tail_len)
    .read_to_end(&mut tail)
    .map_err(|_| "failed to read archive tail".to_string())?;

  let mut eocd_rel: Option<usize> = None;
  if tail.len() >= MIN_EOCD_LEN {
    for idx in (0..=tail.len() - MIN_EOCD_LEN).rev() {
      if tail.get(idx..idx + 4) == Some(&EOCD_SIG) {
        let comment_len = u16::from_le_bytes([tail[idx + 20], tail[idx + 21]]) as usize;
        if idx + MIN_EOCD_LEN + comment_len == tail.len() {
          eocd_rel = Some(idx);
          break;
        }
      }
    }
  }
  let Some(eocd_idx) = eocd_rel else {
    return Err("ZIP end-of-central-directory record not found".to_string());
  };

  let eocd_entries_disk = u64::from(u16::from_le_bytes([tail[eocd_idx + 8], tail[eocd_idx + 9]]));
  let eocd_entries_total = u64::from(u16::from_le_bytes([
    tail[eocd_idx + 10],
    tail[eocd_idx + 11],
  ]));
  let eocd_cd_size = u64::from(u32::from_le_bytes([
    tail[eocd_idx + 12],
    tail[eocd_idx + 13],
    tail[eocd_idx + 14],
    tail[eocd_idx + 15],
  ]));
  let eocd_cd_offset = u64::from(u32::from_le_bytes([
    tail[eocd_idx + 16],
    tail[eocd_idx + 17],
    tail[eocd_idx + 18],
    tail[eocd_idx + 19],
  ]));

  let eocd_abs = tail_start + eocd_idx as u64;
  let has_zip64_locator = if eocd_abs >= ZIP64_LOCATOR_LEN as u64 {
    let loc_start = eocd_abs - ZIP64_LOCATOR_LEN as u64;
    let mut loc = [0u8; ZIP64_LOCATOR_LEN];
    file
      .seek(SeekFrom::Start(loc_start))
      .map_err(|_| "failed to seek ZIP64 locator".to_string())?;
    file
      .read_exact(&mut loc)
      .map_err(|_| "failed to read ZIP64 locator".to_string())?;
    if loc[0..4] == ZIP64_LOCATOR_SIG {
      let z64_offset = u64::from_le_bytes([
        loc[8], loc[9], loc[10], loc[11], loc[12], loc[13], loc[14], loc[15],
      ]);
      Some(z64_offset)
    } else {
      None
    }
  } else {
    None
  };

  let (total_entries, cd_size) = if let Some(z64_offset) = has_zip64_locator {
    if z64_offset.saturating_add(ZIP64_EOCD_MIN_LEN as u64) > file_len {
      return Err("invalid ZIP64 EOCD offset".to_string());
    }
    let mut z64 = [0u8; ZIP64_EOCD_MIN_LEN];
    file
      .seek(SeekFrom::Start(z64_offset))
      .map_err(|_| "failed to seek ZIP64 EOCD".to_string())?;
    file
      .read_exact(&mut z64)
      .map_err(|_| "failed to read ZIP64 EOCD".to_string())?;
    if z64[0..4] != ZIP64_EOCD_SIG {
      return Err("invalid ZIP64 EOCD signature".to_string());
    }
    let disk_entries = u64::from_le_bytes([
      z64[24], z64[25], z64[26], z64[27], z64[28], z64[29], z64[30], z64[31],
    ]);
    let entries = u64::from_le_bytes([
      z64[32], z64[33], z64[34], z64[35], z64[36], z64[37], z64[38], z64[39],
    ]);
    let size = u64::from_le_bytes([
      z64[40], z64[41], z64[42], z64[43], z64[44], z64[45], z64[46], z64[47],
    ]);
    (disk_entries.max(entries), size)
  } else if eocd_entries_disk == u64::from(u16::MAX)
    || eocd_entries_total == u64::from(u16::MAX)
    || eocd_cd_size == u64::from(u32::MAX)
    || eocd_cd_offset == u64::from(u32::MAX)
  {
    return Err("ZIP64 sentinel without valid ZIP64 EOCD locator".to_string());
  } else {
    let max_eocd_entries = eocd_entries_disk.max(eocd_entries_total);
    if max_eocd_entries > 0
      && (eocd_cd_offset >= eocd_abs || eocd_cd_offset.saturating_add(eocd_cd_size) > eocd_abs)
    {
      return Err("invalid ZIP central directory offset".to_string());
    }
    (max_eocd_entries, eocd_cd_size)
  };

  if total_entries > max_entries as u64 {
    return Err(format!(
      "archive entry count {total_entries} exceeds limit ({max_entries})"
    ));
  }
  if cd_size > max_cd_bytes || cd_size > file_len {
    return Err(format!(
      "archive central directory size {cd_size} exceeds limit ({max_cd_bytes} bytes)"
    ));
  }

  scan_embedded_zip64_eocd(file, max_entries, max_cd_bytes)?;

  file
    .seek(SeekFrom::Start(0))
    .map_err(|_| "failed to rewind archive".to_string())?;
  Ok(())
}

/// Stream-scan the opened archive (`<= MAX_ARCHIVE_FILE_BYTES`) for ANY embedded
/// ZIP64 EOCD record exceeding our entry/central-directory caps so a decoy EOCD
/// at EOF cannot cause `zip::ZipArchive::new` to backtrack into a forged ZIP64
/// EOCD and trigger a multi-GiB `Vec::with_capacity` OOM abort (#190).
fn scan_embedded_zip64_eocd(
  file: &mut File,
  max_entries: usize,
  max_cd_bytes: u64,
) -> Result<(), String> {
  const ZIP64_EOCD_SIG: [u8; 4] = [0x50, 0x4b, 0x06, 0x06];
  const ZIP64_EOCD_MIN_LEN: usize = 56;
  const CHUNK_SIZE: usize = 64 * 1024;
  const OVERLAP: usize = ZIP64_EOCD_MIN_LEN - 1;

  file
    .seek(SeekFrom::Start(0))
    .map_err(|_| "failed to rewind archive for ZIP64 scan".to_string())?;
  let mut window = Vec::with_capacity(CHUNK_SIZE + OVERLAP);
  let mut chunk = vec![0u8; CHUNK_SIZE];
  loop {
    let n = file
      .read(&mut chunk)
      .map_err(|_| "failed to scan archive for ZIP64 records".to_string())?;
    if n == 0 {
      break;
    }
    window.extend_from_slice(&chunk[..n]);
    if window.len() >= ZIP64_EOCD_MIN_LEN {
      let last_start = window.len() - ZIP64_EOCD_MIN_LEN;
      for i in 0..=last_start {
        if window[i..i + 4] != ZIP64_EOCD_SIG {
          continue;
        }
        let record_size = u64::from_le_bytes([
          window[i + 4],
          window[i + 5],
          window[i + 6],
          window[i + 7],
          window[i + 8],
          window[i + 9],
          window[i + 10],
          window[i + 11],
        ]);
        if record_size < 44 {
          continue;
        }
        let disk_entries = u64::from_le_bytes([
          window[i + 24],
          window[i + 25],
          window[i + 26],
          window[i + 27],
          window[i + 28],
          window[i + 29],
          window[i + 30],
          window[i + 31],
        ]);
        let entries = u64::from_le_bytes([
          window[i + 32],
          window[i + 33],
          window[i + 34],
          window[i + 35],
          window[i + 36],
          window[i + 37],
          window[i + 38],
          window[i + 39],
        ]);
        let z64_cd_size = u64::from_le_bytes([
          window[i + 40],
          window[i + 41],
          window[i + 42],
          window[i + 43],
          window[i + 44],
          window[i + 45],
          window[i + 46],
          window[i + 47],
        ]);
        let worst_entries = disk_entries.max(entries);
        if worst_entries > max_entries as u64 {
          return Err(format!(
            "embedded ZIP64 EOCD entry count {worst_entries} exceeds limit ({max_entries})"
          ));
        }
        if z64_cd_size > max_cd_bytes {
          return Err(format!(
            "embedded ZIP64 EOCD central directory size {z64_cd_size} exceeds limit ({max_cd_bytes} bytes)"
          ));
        }
      }
      let keep_from = window.len() - OVERLAP;
      window.drain(..keep_from);
    }
  }
  Ok(())
}

/// Strip an expected root prefix (comparing slashes agnostically) if `raw` is inside `prefix`.
fn strip_root_prefix<'a>(raw: &'a str, prefix: &str) -> Option<&'a str> {
  if prefix.is_empty() {
    return None;
  }
  let p_trimmed = prefix.trim_end_matches(['/', '\\']);
  let r_bytes = raw.as_bytes();
  let p_bytes = p_trimmed.as_bytes();
  if r_bytes.len() < p_bytes.len() {
    return None;
  }
  for (rb, pb) in r_bytes.iter().zip(p_bytes.iter()) {
    let matches = if cfg!(windows) {
      let r_norm = if *rb == b'\\' {
        b'/'
      } else {
        rb.to_ascii_lowercase()
      };
      let p_norm = if *pb == b'\\' {
        b'/'
      } else {
        pb.to_ascii_lowercase()
      };
      r_norm == p_norm
    } else {
      *rb == *pb
    };
    if !matches {
      return None;
    }
  }
  let rest = &raw[p_trimmed.len()..];
  if rest.is_empty() {
    Some("")
  } else if let Some(after_sep) = rest.strip_prefix('/').or_else(|| rest.strip_prefix('\\')) {
    Some(after_sep)
  } else {
    None
  }
}

/// Per-invocation host state backing a sandboxed WASM diagnostic store (#190).
pub struct HostState {
  wasi: WasiCtx,
  table: ResourceTable,
  limits: StoreLimits,
  started_at: Instant,
  /// Canonicalized instance directory root. `None` disables all filesystem and
  /// archive access (e.g. during `module-name` and `module-version` calls).
  allowed_root: Option<PathBuf>,
  /// Guest-facing root string (Windows `\\?\` stripped) for lexical prefix matching.
  guest_root: Option<String>,
  /// Open, pre-verified `ZipArchive<File>` handles (eliminating path re-open TOCTOU).
  archive_handles: BTreeMap<u64, ZipArchive<File>>,
}

impl HostState {
  /// Create a new `HostState` with optional canonicalized filesystem root confinement.
  pub fn new(wasi: WasiCtx, allowed_root: Option<PathBuf>) -> Self {
    let limits = StoreLimitsBuilder::new()
      .memory_size(MAX_MEMORY_BYTES)
      .table_elements(MAX_TABLE_ELEMENTS)
      .instances(16)
      .memories(4)
      .tables(4)
      .build();
    let mut table = ResourceTable::new();
    table.set_max_capacity(MAX_RESOURCE_TABLE_ENTRIES);
    let guest_root = allowed_root.as_deref().map(guest_display_path);
    Self {
      wasi,
      table,
      limits,
      started_at: Instant::now(),
      allowed_root,
      guest_root,
      archive_handles: BTreeMap::new(),
    }
  }

  /// Mutable reference to Wasmtime `StoreLimits` for `store.limiter(...)`.
  pub const fn limits_mut(&mut self) -> &mut StoreLimits {
    &mut self.limits
  }

  /// Canonicalized instance root directory, if filesystem access is enabled.
  pub fn allowed_root(&self) -> Option<&Path> {
    self.allowed_root.as_deref()
  }

  /// Resolve and validate `raw_path` strictly inside `self.allowed_root` (#190).
  ///
  /// Performs ALL prefix/root/UNC/device/drive/traversal checks BEFORE touching
  /// the OS filesystem so out-of-root paths trigger zero syscalls (preventing
  /// Windows UNC DNS/SMB exfiltration and host-wide existence/symlink oracles).
  /// Always returns a uniform `"access denied"` error on any rejection.
  pub fn resolve_confined_path(&self, raw_path: &str) -> Result<PathBuf, String> {
    let root = self
      .allowed_root
      .as_deref()
      .ok_or_else(|| ACCESS_DENIED.to_string())?;
    let guest_root = self
      .guest_root
      .as_deref()
      .ok_or_else(|| ACCESS_DENIED.to_string())?;

    if raw_path.is_empty()
      || raw_path.len() > MAX_GUEST_PATH_BYTES
      || raw_path.contains('\0')
      || raw_path.starts_with(r"\\")
      || raw_path.starts_with("//")
    {
      return Err(ACCESS_DENIED.to_string());
    }

    let root_str = root.display().to_string();
    let rel_str = if let Some(rel) =
      strip_root_prefix(raw_path, guest_root).or_else(|| strip_root_prefix(raw_path, &root_str))
    {
      rel
    } else if raw_path.starts_with('/')
      || raw_path.starts_with('\\')
      || raw_path.as_bytes().get(1) == Some(&b':')
      || Path::new(raw_path).is_absolute()
    {
      // Out-of-root absolute, root-relative, or drive-relative path: reject
      // BEFORE issuing any OS syscall.
      return Err(ACCESS_DENIED.to_string());
    } else {
      raw_path
    };

    let mut current = root.to_path_buf();
    for segment in rel_str.split(['/', '\\']) {
      if segment.is_empty() || segment == "." {
        continue;
      }
      if segment == ".." || segment.contains(':') {
        return Err(ACCESS_DENIED.to_string());
      }
      current.push(segment);
      let lstat = std::fs::symlink_metadata(&current).map_err(|_| ACCESS_DENIED.to_string())?;
      if is_symlink_or_reparse(&lstat) {
        return Err(ACCESS_DENIED.to_string());
      }
    }

    let canonical = std::fs::canonicalize(&current).map_err(|_| ACCESS_DENIED.to_string())?;
    if !canonical.starts_with(root) {
      return Err(ACCESS_DENIED.to_string());
    }

    Ok(canonical)
  }

  /// Register an already-opened, verified `ZipArchive<File>` up to [`MAX_ARCHIVE_HANDLES`].
  pub fn open_archive(&mut self, archive: ZipArchive<File>) -> Result<u64, String> {
    if self.archive_handles.len() >= MAX_ARCHIVE_HANDLES {
      return Err(format!(
        "archive handle limit reached (max {MAX_ARCHIVE_HANDLES})"
      ));
    }
    let id = HANDLE_COUNTER.fetch_add(1, Ordering::Relaxed);
    self.archive_handles.insert(id, archive);
    Ok(id)
  }

  /// Mutable reference to a previously opened `ZipArchive<File>`.
  pub fn get_archive_mut(&mut self, id: u64) -> Option<&mut ZipArchive<File>> {
    self.archive_handles.get_mut(&id)
  }

  /// Release and close an archive handle ID.
  pub fn close_archive(&mut self, id: u64) -> bool {
    self.archive_handles.remove(&id).is_some()
  }

  /// Current number of open archive handles (for tests/diagnostics).
  pub fn open_archive_count(&self) -> usize {
    self.archive_handles.len()
  }
}

impl WasiView for HostState {
  fn ctx(&mut self) -> WasiCtxView<'_> {
    WasiCtxView {
      ctx: &mut self.wasi,
      table: &mut self.table,
    }
  }
}

/// Non-blocking monotonic clock implementation (#190): `now()` and `resolution()`
/// work normally, while `subscribe-instant` / `subscribe-duration` trap immediately
/// instead of allowing unbounded synchronous sleeps via `in_tokio`.
impl monotonic_clock::Host for HostState {
  fn now(&mut self) -> wasmtime::Result<monotonic_clock::Instant> {
    Ok(u64::try_from(self.started_at.elapsed().as_nanos()).unwrap_or(u64::MAX))
  }

  fn resolution(&mut self) -> wasmtime::Result<monotonic_clock::Instant> {
    Ok(1_000_000)
  }

  fn subscribe_instant(
    &mut self,
    _when: monotonic_clock::Instant,
  ) -> wasmtime::Result<Resource<DynPollable>> {
    wasmtime::bail!("blocking WASI clock subscriptions are disabled in diagnostic sandbox")
  }

  fn subscribe_duration(
    &mut self,
    _when: monotonic_clock::Duration,
  ) -> wasmtime::Result<Resource<DynPollable>> {
    wasmtime::bail!("blocking WASI clock subscriptions are disabled in diagnostic sandbox")
  }
}

/// Non-blocking `wasi:io/poll` implementation (#190): `poll` and `pollable.block`
/// trap immediately without touching Tokio or blocking the host thread.
impl poll::Host for HostState {
  fn poll(&mut self, _in_: Vec<Resource<DynPollable>>) -> wasmtime::Result<Vec<u32>> {
    wasmtime::bail!("blocking WASI poll is disabled in diagnostic sandbox")
  }
}

impl poll::HostPollable for HostState {
  fn ready(&mut self, _self_: Resource<DynPollable>) -> wasmtime::Result<bool> {
    Ok(true)
  }

  fn block(&mut self, _self_: Resource<DynPollable>) -> wasmtime::Result<()> {
    wasmtime::bail!("blocking WASI pollable.block is disabled in diagnostic sandbox")
  }

  fn drop(&mut self, rep: Resource<DynPollable>) -> wasmtime::Result<()> {
    self.table.delete(rep)?;
    Ok(())
  }
}
