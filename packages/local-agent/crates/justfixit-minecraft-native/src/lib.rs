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
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static HANDLE_COUNTER: AtomicU64 = AtomicU64::new(0);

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
          DirEntry {
            name: e.file_name().to_string_lossy().to_string(),
            path: p.display().to_string(),
            is_file: p.is_file(),
            is_dir: p.is_dir(),
          }
        })
        .collect(),
    )
  }

  fn path_exists(&self, path: &str) -> bool {
    Path::new(path).exists()
  }

  fn is_directory(&self, path: &str) -> bool {
    Path::new(path).is_dir()
  }

  fn file_size(&self, path: &str) -> Option<u64> {
    std::fs::metadata(path).ok().map(|m| m.len())
  }

  fn write_file(&self, path: &str, content: &[u8]) -> Result<(), String> {
    std::fs::write(path, content).map_err(|e| e.to_string())
  }

  fn copy_file(&self, from: &str, to: &str) -> Result<(), String> {
    std::fs::copy(from, to)
      .map(|_| ())
      .map_err(|e| e.to_string())
  }

  fn create_dir_all(&self, path: &str) -> Result<(), String> {
    std::fs::create_dir_all(path).map_err(|e| e.to_string())
  }

  fn rename(&self, from: &str, to: &str) -> Result<(), String> {
    std::fs::rename(from, to).map_err(|e| e.to_string())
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
    let f = std::fs::File::open(&handle.path).ok()?;
    let mut archive = zip::ZipArchive::new(f).ok()?;
    let mut entry = archive.by_name(name).ok()?;
    let mut buf = Vec::new();
    entry.read_to_end(&mut buf).ok()?;
    Some(buf)
  }

  fn read_entry_text(&self, handle: &ArchiveHandle, name: &str) -> Option<String> {
    self
      .read_entry(handle, name)
      .and_then(|b| String::from_utf8(b).ok())
  }
}
