//! Native filesystem and archive implementations for testing.

use crate::{ArchiveHandle, ArchiveReader, DirEntry, FileSystem};

pub struct NativeFs;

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

impl FileSystem for NativeFs {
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
    if let Ok(meta) = std::fs::symlink_metadata(path)
      && is_symlink_or_reparse(&meta)
    {
      return Err(format!("refusing to write through symlink: {path}"));
    }
    std::fs::write(path, content).map_err(|e| e.to_string())
  }

  fn copy_file(&self, from: &str, to: &str) -> Result<(), String> {
    let src_meta = std::fs::symlink_metadata(from).map_err(|e| e.to_string())?;
    if is_symlink_or_reparse(&src_meta) || !src_meta.file_type().is_file() {
      return Err(format!(
        "refusing to copy symlink or non-regular file: {from}"
      ));
    }
    if let Ok(dst_meta) = std::fs::symlink_metadata(to)
      && is_symlink_or_reparse(&dst_meta)
    {
      return Err(format!("refusing to overwrite symlink destination: {to}"));
    }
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

  fn is_symlink(&self, path: &str) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| is_symlink_or_reparse(&m))
  }
}

pub struct NativeArchive;

impl ArchiveReader for NativeArchive {
  fn open(&self, path: &str) -> Result<ArchiveHandle, String> {
    let f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    zip::ZipArchive::new(f).map_err(|e| e.to_string())?;
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    Ok(ArchiveHandle {
      id: COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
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
    let f = std::fs::File::open(&handle.path).ok()?;
    let mut archive = zip::ZipArchive::new(f).ok()?;
    let mut entry = archive.by_name(name).ok()?;
    let mut buf = Vec::new();
    std::io::Read::read_to_end(&mut entry, &mut buf).ok()?;
    Some(buf)
  }

  fn read_entry_text(&self, handle: &ArchiveHandle, name: &str) -> Option<String> {
    self
      .read_entry(handle, name)
      .and_then(|b| String::from_utf8(b).ok())
  }
}
