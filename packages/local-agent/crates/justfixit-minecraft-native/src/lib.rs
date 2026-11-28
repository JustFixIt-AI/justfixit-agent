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

impl FileSystem for NativeFileSystem {
  fn create_dir_new(&self, path: &str) -> Result<bool, String> {
    match std::fs::create_dir(path) {
      Ok(()) => Ok(true),
      Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
      Err(e) => Err(format!("create {path}: {e}")),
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
    use std::io::Write;
    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
    let dst = std::path::Path::new(path);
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
      #[cfg(unix)]
      {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
      }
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

  fn copy_file(&self, from: &str, to: &str) -> Result<(), String> {
    self.copy_file_verified(from, to, None)
  }

  fn copy_file_verified(
    &self,
    from: &str,
    to: &str,
    expected_sha256: Option<&str>,
  ) -> Result<(), String> {
    use sha2::{Digest, Sha256};
    use std::io::Write;
    static COPY_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    let src_meta = std::fs::symlink_metadata(from).map_err(|e| e.to_string())?;
    if is_symlink_or_reparse(&src_meta) || !src_meta.file_type().is_file() {
      return Err(format!(
        "refusing to copy symlink or non-regular file: {from}"
      ));
    }
    let mut src_file = std::fs::File::open(from).map_err(|e| format!("open {from}: {e}"))?;
    let fd_meta = src_file
      .metadata()
      .map_err(|e| format!("fstat {from}: {e}"))?;
    if !fd_meta.file_type().is_file() {
      return Err(format!("refusing to copy non-regular file: {from}"));
    }
    #[cfg(unix)]
    {
      use std::os::unix::fs::MetadataExt;
      if src_meta.dev() != fd_meta.dev() || src_meta.ino() != fd_meta.ino() {
        return Err(format!(
          "source file changed between stat and open (TOCTOU): {from}"
        ));
      }
    }

    let dst = std::path::Path::new(to);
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
    let stream_res: Result<(), String> = loop {
      match src_file.read(&mut buf) {
        Ok(0) => break Ok(()),
        Ok(n) => {
          hasher.update(&buf[..n]);
          if let Err(e) = tmp_file.write_all(&buf[..n]) {
            break Err(format!("write staging file for {to}: {e}"));
          }
        }
        Err(e) => break Err(format!("read {from}: {e}")),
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
    Ok(())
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
    use sha2::{Digest, Sha256};
    let meta = std::fs::symlink_metadata(path).map_err(|e| format!("stat {path}: {e}"))?;
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
      return Err(format!(
        "refusing to hash symlink or non-regular file: {path}"
      ));
    }
    let mut file = std::fs::File::open(path).map_err(|e| format!("open {path}: {e}"))?;
    let fd_meta = file.metadata().map_err(|e| format!("fstat {path}: {e}"))?;
    if !fd_meta.file_type().is_file() {
      return Err(format!("refusing to hash non-regular file: {path}"));
    }
    #[cfg(unix)]
    {
      use std::os::unix::fs::MetadataExt;
      if meta.dev() != fd_meta.dev() || meta.ino() != fd_meta.ino() {
        return Err(format!(
          "file changed between stat and open (TOCTOU): {path}"
        ));
      }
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
      .filter_map(|i| archive.name_for_index(i).map(|s| s.to_string()))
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
