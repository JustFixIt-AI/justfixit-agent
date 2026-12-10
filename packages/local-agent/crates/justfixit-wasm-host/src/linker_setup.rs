use crate::host_state::{
  HostState, MAX_ARCHIVE_ENTRIES, MAX_ARCHIVE_FILE_BYTES, MAX_CENTRAL_DIR_BYTES, MAX_DIR_ENTRIES,
  MAX_DIR_INSPECTED, MAX_HOST_READ_BYTES, guest_display_path, is_symlink_or_reparse,
  open_regular_file_nofollow, validate_zip_eocd,
};
use std::io::Read;
use std::path::Path;
use tracing::debug;
use wasmtime::StoreContextMut;
use wasmtime::component::{ComponentType, HasData, HasSelf, Linker, Lower, ResourceTable};
use wasmtime_wasi::WasiView;
use wasmtime_wasi::cli::{WasiCli, WasiCliView as _};
use wasmtime_wasi::clocks::{WasiClocks, WasiClocksView as _};
use wasmtime_wasi::filesystem::{WasiFilesystem, WasiFilesystemView as _};
use wasmtime_wasi::p2::bindings::{self, cli, clocks, filesystem, random, sync};
use wasmtime_wasi::random::{WasiRandom, WasiRandomView as _};

#[derive(ComponentType, Lower)]
#[component(record)]
struct WitDirEntry {
  name: String,
  path: String,
  #[component(name = "is-file")]
  is_file: bool,
  #[component(name = "is-dir")]
  is_dir: bool,
}

struct HasIo;

impl HasData for HasIo {
  type Data<'a> = &'a mut ResourceTable;
}

fn read_confined_regular_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
  let file = open_regular_file_nofollow(path).map_err(|_| "access denied".to_string())?;
  let fd_meta = file
    .metadata()
    .map_err(|_| "failed to inspect open file metadata".to_string())?;
  if fd_meta.len() > max_bytes {
    return Err(format!(
      "file size {} exceeds host read limit of {max_bytes} bytes",
      fd_meta.len()
    ));
  }
  let cap = usize::try_from(fd_meta.len().min(max_bytes)).unwrap_or(0);
  let mut buf = Vec::with_capacity(cap);
  file
    .take(max_bytes.saturating_add(1))
    .read_to_end(&mut buf)
    .map_err(|_| "failed to read file".to_string())?;
  if (buf.len() as u64) > max_bytes {
    return Err(format!(
      "file read exceeded host limit of {max_bytes} bytes"
    ));
  }
  Ok(buf)
}

fn read_zip_entry_bounded(
  archive: &mut zip::ZipArchive<std::fs::File>,
  entry_name: &str,
  max_bytes: u64,
) -> Option<Vec<u8>> {
  let entry = archive.by_name(entry_name).ok()?;
  if entry.size() > max_bytes {
    return None;
  }
  let mut buf = Vec::new();
  entry
    .take(max_bytes.saturating_add(1))
    .read_to_end(&mut buf)
    .ok()?;
  if (buf.len() as u64) > max_bytes {
    return None;
  }
  Some(buf)
}

/// Register strictly non-blocking, socket-free WASI interfaces (#190).
///
/// Replaces `wasmtime_wasi::p2::add_to_linker_sync` so that:
/// - `wasi:sockets/*` are NOT linked at all.
/// - `wasi:clocks/monotonic-clock` and `wasi:io/poll` use `HostState`'s
///   non-blocking implementations that trap immediately on `subscribe-*` /
///   `poll` / `block` (preventing permanent thread hangs and Tokio-worker panics).
pub fn register_sandboxed_wasi(linker: &mut Linker<HostState>) -> wasmtime::Result<()> {
  clocks::wall_clock::add_to_linker::<HostState, WasiClocks>(linker, HostState::clocks)?;
  clocks::monotonic_clock::add_to_linker::<HostState, HasSelf<HostState>>(linker, |s| s)?;

  filesystem::preopens::add_to_linker::<HostState, WasiFilesystem>(linker, HostState::filesystem)?;
  sync::filesystem::types::add_to_linker::<HostState, WasiFilesystem>(
    linker,
    HostState::filesystem,
  )?;

  random::random::add_to_linker::<HostState, WasiRandom>(linker, HostState::random)?;
  random::insecure::add_to_linker::<HostState, WasiRandom>(linker, HostState::random)?;
  random::insecure_seed::add_to_linker::<HostState, WasiRandom>(linker, HostState::random)?;

  cli::exit::add_to_linker::<HostState, WasiCli>(linker, HostState::cli)?;
  cli::environment::add_to_linker::<HostState, WasiCli>(linker, HostState::cli)?;
  cli::stdin::add_to_linker::<HostState, WasiCli>(linker, HostState::cli)?;
  cli::stdout::add_to_linker::<HostState, WasiCli>(linker, HostState::cli)?;
  cli::stderr::add_to_linker::<HostState, WasiCli>(linker, HostState::cli)?;
  cli::terminal_input::add_to_linker::<HostState, WasiCli>(linker, HostState::cli)?;
  cli::terminal_output::add_to_linker::<HostState, WasiCli>(linker, HostState::cli)?;
  cli::terminal_stdin::add_to_linker::<HostState, WasiCli>(linker, HostState::cli)?;
  cli::terminal_stdout::add_to_linker::<HostState, WasiCli>(linker, HostState::cli)?;
  cli::terminal_stderr::add_to_linker::<HostState, WasiCli>(linker, HostState::cli)?;

  bindings::io::error::add_to_linker::<HostState, HasIo>(linker, |s| s.ctx().table)?;
  sync::io::poll::add_to_linker::<HostState, HasSelf<HostState>>(linker, |s| s)?;
  sync::io::streams::add_to_linker::<HostState, HasIo>(linker, |s| s.ctx().table)?;

  Ok(())
}

/// Register statically typed, read-only, instance-confined host functions for
/// the `diagnostic-module` world (#190).
pub fn register_host_functions(linker: &mut Linker<HostState>) -> wasmtime::Result<()> {
  register_host_fs(linker)?;
  register_host_archive(linker)?;
  register_host_clock(linker)?;
  Ok(())
}

fn register_host_fs(linker: &mut Linker<HostState>) -> wasmtime::Result<()> {
  let mut inst = linker.instance("justfixit:diagnostic/host-fs")?;

  // read-file: func(path: string) -> result<list<u8>, string>
  // Statically typed `Vec<u8>` lowers 1 byte/byte (eliminating Val::U8 40x heap amplification).
  inst.func_wrap(
    "read-file",
    |store: StoreContextMut<'_, HostState>,
     (path,): (String,)|
     -> wasmtime::Result<(Result<Vec<u8>, String>,)> {
      debug!(%path, "host-fs: read-file");
      let res = store
        .data()
        .resolve_confined_path(&path)
        .and_then(|canonical| read_confined_regular_file(&canonical, MAX_HOST_READ_BYTES));
      Ok((res,))
    },
  )?;

  // read-file-text: func(path: string) -> result<string, string>
  inst.func_wrap(
    "read-file-text",
    |store: StoreContextMut<'_, HostState>,
     (path,): (String,)|
     -> wasmtime::Result<(Result<String, String>,)> {
      debug!(%path, "host-fs: read-file-text");
      let res = store
        .data()
        .resolve_confined_path(&path)
        .and_then(|canonical| read_confined_regular_file(&canonical, MAX_HOST_READ_BYTES))
        .and_then(|bytes| {
          String::from_utf8(bytes).map_err(|_| "file is not valid UTF-8".to_string())
        });
      Ok((res,))
    },
  )?;

  // list-directory: func(path: string) -> result<list<dir-entry>, string>
  inst.func_wrap(
    "list-directory",
    |store: StoreContextMut<'_, HostState>,
     (path,): (String,)|
     -> wasmtime::Result<(Result<Vec<WitDirEntry>, String>,)> {
      debug!(%path, "host-fs: list-directory");
      let res = match store.data().resolve_confined_path(&path) {
        Ok(canonical) => {
          let root = store.data().allowed_root();
          match std::fs::read_dir(&canonical) {
            Ok(entries) => {
              let mut out = Vec::new();
              let mut inspected = 0usize;
              for entry in entries.flatten() {
                inspected += 1;
                if inspected > MAX_DIR_INSPECTED || out.len() >= MAX_DIR_ENTRIES {
                  break;
                }
                let entry_path = entry.path();
                let Ok(lstat) = std::fs::symlink_metadata(&entry_path) else {
                  continue;
                };
                if is_symlink_or_reparse(&lstat) {
                  continue;
                }
                let Ok(entry_canon) = std::fs::canonicalize(&entry_path) else {
                  continue;
                };
                if !root.is_some_and(|r| entry_canon.starts_with(r)) {
                  continue;
                }
                out.push(WitDirEntry {
                  name: entry.file_name().to_string_lossy().to_string(),
                  path: guest_display_path(&entry_canon),
                  is_file: lstat.file_type().is_file(),
                  is_dir: lstat.file_type().is_dir(),
                });
              }
              Ok(out)
            }
            Err(_) => Err("access denied".to_string()),
          }
        }
        Err(err) => Err(err),
      };
      Ok((res,))
    },
  )?;

  // path-exists: func(path: string) -> bool
  inst.func_wrap(
    "path-exists",
    |store: StoreContextMut<'_, HostState>, (path,): (String,)| -> wasmtime::Result<(bool,)> {
      debug!(%path, "host-fs: path-exists");
      Ok((store.data().resolve_confined_path(&path).is_ok(),))
    },
  )?;

  // is-directory: func(path: string) -> bool
  inst.func_wrap(
    "is-directory",
    |store: StoreContextMut<'_, HostState>, (path,): (String,)| -> wasmtime::Result<(bool,)> {
      debug!(%path, "host-fs: is-directory");
      let is_dir = store
        .data()
        .resolve_confined_path(&path)
        .ok()
        .and_then(|p| std::fs::symlink_metadata(p).ok())
        .is_some_and(|m| !is_symlink_or_reparse(&m) && m.file_type().is_dir());
      Ok((is_dir,))
    },
  )?;

  // file-size: func(path: string) -> option<u64>
  inst.func_wrap(
    "file-size",
    |store: StoreContextMut<'_, HostState>,
     (path,): (String,)|
     -> wasmtime::Result<(Option<u64>,)> {
      debug!(%path, "host-fs: file-size");
      let size = store
        .data()
        .resolve_confined_path(&path)
        .ok()
        .and_then(|p| std::fs::symlink_metadata(p).ok())
        .filter(|m| !is_symlink_or_reparse(m) && m.file_type().is_file())
        .map(|m| m.len());
      Ok((size,))
    },
  )?;

  // NOTE: write-file, copy-file, and create-dir-all were intentionally removed
  // (#190): WASM diagnostic plugins are strictly read-only.

  Ok(())
}

fn register_host_archive(linker: &mut Linker<HostState>) -> wasmtime::Result<()> {
  let mut inst = linker.instance("justfixit:diagnostic/host-archive")?;

  // open: func(path: string) -> result<u64, string>
  inst.func_wrap(
    "open",
    |mut store: StoreContextMut<'_, HostState>,
     (path,): (String,)|
     -> wasmtime::Result<(Result<u64, String>,)> {
      debug!(%path, "host-archive: open");
      let res = store.data().resolve_confined_path(&path).and_then(|canon| {
        let mut file =
          open_regular_file_nofollow(&canon).map_err(|_| "access denied".to_string())?;
        let meta = file
          .metadata()
          .map_err(|_| "failed to inspect archive metadata".to_string())?;
        if meta.len() > MAX_ARCHIVE_FILE_BYTES {
          return Err(format!(
            "archive exceeds maximum allowed size ({MAX_ARCHIVE_FILE_BYTES} bytes)"
          ));
        }
        validate_zip_eocd(&mut file, MAX_ARCHIVE_ENTRIES, MAX_CENTRAL_DIR_BYTES)?;
        let archive = zip::ZipArchive::new(file).map_err(|e| e.to_string())?;
        if archive.len() > MAX_ARCHIVE_ENTRIES {
          return Err(format!(
            "archive entry count exceeds limit ({MAX_ARCHIVE_ENTRIES})"
          ));
        }
        store.data_mut().open_archive(archive)
      });
      Ok((res,))
    },
  )?;

  // entries: func(handle: u64) -> list<string>
  inst.func_wrap(
    "entries",
    |mut store: StoreContextMut<'_, HostState>,
     (handle_id,): (u64,)|
     -> wasmtime::Result<(Vec<String>,)> {
      debug!(handle_id, "host-archive: entries");
      let entries = store
        .data_mut()
        .get_archive_mut(handle_id)
        .map_or_else(Vec::new, |archive| {
          let count = archive.len().min(MAX_ARCHIVE_ENTRIES);
          (0..count)
            .filter_map(|i| {
              archive
                .name_for_index(i)
                .and_then(Result::ok)
                .map(std::borrow::Cow::into_owned)
            })
            .collect()
        });
      Ok((entries,))
    },
  )?;

  // read-entry: func(handle: u64, name: string) -> option<list<u8>>
  inst.func_wrap(
    "read-entry",
    |mut store: StoreContextMut<'_, HostState>,
     (handle_id, name): (u64, String)|
     -> wasmtime::Result<(Option<Vec<u8>>,)> {
      debug!(handle_id, %name, "host-archive: read-entry");
      let out = store
        .data_mut()
        .get_archive_mut(handle_id)
        .and_then(|archive| read_zip_entry_bounded(archive, &name, MAX_HOST_READ_BYTES));
      Ok((out,))
    },
  )?;

  // read-entry-text: func(handle: u64, name: string) -> option<string>
  inst.func_wrap(
    "read-entry-text",
    |mut store: StoreContextMut<'_, HostState>,
     (handle_id, name): (u64, String)|
     -> wasmtime::Result<(Option<String>,)> {
      debug!(handle_id, %name, "host-archive: read-entry-text");
      let out = store
        .data_mut()
        .get_archive_mut(handle_id)
        .and_then(|archive| read_zip_entry_bounded(archive, &name, MAX_HOST_READ_BYTES))
        .and_then(|bytes| String::from_utf8(bytes).ok());
      Ok((out,))
    },
  )?;

  // close: func(handle: u64)
  inst.func_wrap(
    "close",
    |mut store: StoreContextMut<'_, HostState>, (handle_id,): (u64,)| -> wasmtime::Result<()> {
      debug!(handle_id, "host-archive: close");
      store.data_mut().close_archive(handle_id);
      Ok(())
    },
  )?;

  Ok(())
}

fn register_host_clock(linker: &mut Linker<HostState>) -> wasmtime::Result<()> {
  let mut inst = linker.instance("justfixit:diagnostic/host-clock")?;

  // now-unix-secs: func() -> u64
  inst.func_wrap(
    "now-unix-secs",
    |_store: StoreContextMut<'_, HostState>, (): ()| -> wasmtime::Result<(u64,)> {
      let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
      Ok((secs,))
    },
  )?;

  // now-unix-millis: func() -> u64
  inst.func_wrap(
    "now-unix-millis",
    |_store: StoreContextMut<'_, HostState>, (): ()| -> wasmtime::Result<(u64,)> {
      let millis = u64::try_from(
        std::time::SystemTime::now()
          .duration_since(std::time::UNIX_EPOCH)
          .unwrap_or_default()
          .as_millis(),
      )
      .unwrap_or(u64::MAX);
      Ok((millis,))
    },
  )?;

  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::MAX_ARCHIVE_HANDLES;
  use crate::host_state::strip_verbatim_str;
  use std::io::Write;
  use wasmtime_wasi::WasiCtxBuilder;
  use wasmtime_wasi::p2::bindings::clocks::monotonic_clock::Host as MonotonicClockHost;
  use wasmtime_wasi::p2::bindings::sync::io::poll::Host as PollHost;

  fn make_test_zip(path: &Path, entry_name: &str, data: &[u8]) {
    let file = std::fs::File::create(path).expect("create zip");
    let mut writer = zip::ZipWriter::new(file);
    let opts = zip::write::SimpleFileOptions::default();
    writer.start_file(entry_name, opts).expect("start");
    writer.write_all(data).expect("write");
    writer.finish().expect("finish");
  }

  #[test]
  fn strip_verbatim_handles_windows_drive_and_unc_prefixes() {
    assert_eq!(
      strip_verbatim_str(r"\\?\C:\Users\alice\instance"),
      r"C:\Users\alice\instance"
    );
    assert_eq!(
      strip_verbatim_str(r"\\?\UNC\server\share\mc"),
      r"\\server\share\mc"
    );
    assert_eq!(strip_verbatim_str("/private/tmp/inst"), "/private/tmp/inst");
  }

  #[test]
  fn confined_path_rejects_traversal_unc_outside_and_symlinks_with_uniform_error() {
    let root_dir = tempfile::tempdir().expect("root");
    let outside_dir = tempfile::tempdir().expect("outside");
    let crash_dir = root_dir.path().join("crash-reports");
    std::fs::create_dir(&crash_dir).expect("mkdir");
    let inside_file = crash_dir.join("crash.txt");
    let outside_file = outside_dir.path().join("secret.txt");
    std::fs::write(&inside_file, b"ok").expect("write inside");
    std::fs::write(&outside_file, b"top-secret").expect("write outside");

    let canonical_root = std::fs::canonicalize(root_dir.path()).expect("canon root");
    let guest_root = guest_display_path(&canonical_root);
    let state = HostState::new(WasiCtxBuilder::new().build(), Some(canonical_root));

    // Valid relative & guest-joined paths (using `/` as `justfixit-minecraft-core` does) succeed.
    assert!(
      state
        .resolve_confined_path("crash-reports/crash.txt")
        .is_ok()
    );
    assert!(
      state
        .resolve_confined_path(&format!("{guest_root}/crash-reports/crash.txt"))
        .is_ok()
    );

    // Every denied path must fail with the exact same "access denied" message (no oracle).
    let denied_cases = [
      String::new(),
      "crash.txt\0".to_string(),
      "../secret.txt".to_string(),
      "crash-reports/../../secret.txt".to_string(),
      outside_file.display().to_string(),
      "/definitely/nonexistent/host/path".to_string(),
      r"\\attacker.example\share\file".to_string(),
      r"\\.\pipe\evil".to_string(),
      r"\\?\C:\Windows\System32\cmd.exe".to_string(),
      "C:relative.txt".to_string(),
      r"\Windows\System32".to_string(),
      "a".repeat(5000),
    ];
    for case in &denied_cases {
      let err = state
        .resolve_confined_path(case)
        .expect_err(&format!("must reject {case:?}"));
      assert_eq!(err, "access denied", "uniform error required for {case:?}");
    }

    // Leaf symlink and intermediate directory symlink escapes must be rejected with uniform error.
    #[cfg(unix)]
    {
      let link_file = root_dir.path().join("escape.txt");
      std::os::unix::fs::symlink(&outside_file, &link_file).expect("symlink file");
      assert_eq!(
        state
          .resolve_confined_path("escape.txt")
          .expect_err("must reject leaf symlink"),
        "access denied"
      );

      let link_dir = root_dir.path().join("sublink");
      std::os::unix::fs::symlink(outside_dir.path(), &link_dir).expect("symlink dir");
      assert_eq!(
        state
          .resolve_confined_path("sublink/secret.txt")
          .expect_err("must reject intermediate symlink"),
        "access denied"
      );
    }

    // Disabled filesystem root (metadata calls) rejects all paths.
    let disabled = HostState::new(WasiCtxBuilder::new().build(), None);
    assert_eq!(
      disabled
        .resolve_confined_path("crash-reports/crash.txt")
        .expect_err("must reject when root disabled"),
      "access denied"
    );
  }

  #[test]
  fn read_confined_regular_file_enforces_size_limit_and_rejects_symlinks() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("big.bin");
    std::fs::write(&path, vec![0x41u8; 64]).expect("write");

    assert!(read_confined_regular_file(&path, 32).is_err());
    assert_eq!(
      read_confined_regular_file(&path, 64)
        .expect("within limit")
        .len(),
      64
    );

    #[cfg(unix)]
    {
      let link = dir.path().join("link.bin");
      std::os::unix::fs::symlink(&path, &link).expect("symlink");
      assert!(read_confined_regular_file(&link, 64).is_err());
    }
  }

  #[test]
  fn archive_handle_limit_close_and_entry_size_cap_enforced() {
    let dir = tempfile::tempdir().expect("dir");
    let canonical_root = std::fs::canonicalize(dir.path()).expect("canon");
    let mut state = HostState::new(WasiCtxBuilder::new().build(), Some(canonical_root));

    let zip_path = dir.path().join("mod.jar");
    make_test_zip(&zip_path, "fabric.mod.json", br#"{"id":"demo"}"#);

    let mut ids = Vec::new();
    for _ in 0..MAX_ARCHIVE_HANDLES {
      let f = open_regular_file_nofollow(&zip_path).expect("open");
      let archive = zip::ZipArchive::new(f).expect("zip");
      let id = state.open_archive(archive).expect("within handle limit");
      ids.push(id);
    }
    let overflow_file = open_regular_file_nofollow(&zip_path).expect("open");
    let overflow_archive = zip::ZipArchive::new(overflow_file).expect("zip");
    assert!(
      state.open_archive(overflow_archive).is_err(),
      "must reject opening beyond MAX_ARCHIVE_HANDLES"
    );

    // Bounded entry read succeeds within limit and fails above limit.
    let arch = state.get_archive_mut(ids[0]).expect("handle");
    assert_eq!(
      read_zip_entry_bounded(arch, "fabric.mod.json", 64).as_deref(),
      Some(br#"{"id":"demo"}"#.as_slice())
    );
    assert!(
      read_zip_entry_bounded(arch, "fabric.mod.json", 4).is_none(),
      "oversized entry must return None"
    );

    // Closing one handle frees a slot.
    assert!(state.close_archive(ids[0]));
    assert!(state.get_archive_mut(ids[0]).is_none());
    let reused_file = open_regular_file_nofollow(&zip_path).expect("open");
    let reused_archive = zip::ZipArchive::new(reused_file).expect("zip");
    assert!(state.open_archive(reused_archive).is_ok());
  }

  #[test]
  fn validate_zip_eocd_rejects_forged_zip64_entry_count_before_allocation() {
    let dir = tempfile::tempdir().expect("dir");
    let forged = dir.path().join("forged-zip64.zip");

    // Construct a minimal file containing:
    //   [0..56]:  ZIP64 EOCD claiming 67,000,000 entries
    //   [56..76]: ZIP64 EOCD locator pointing to offset 0
    //   [76..98]: Standard EOCD with 0xFFFF / 0xFFFFFFFF sentinels
    let mut buf = Vec::new();
    // ZIP64 EOCD (56 bytes)
    buf.extend_from_slice(&[0x50, 0x4b, 0x06, 0x06]); // sig
    buf.extend_from_slice(&44u64.to_le_bytes()); // record size
    buf.extend_from_slice(&45u16.to_le_bytes()); // version made by
    buf.extend_from_slice(&45u16.to_le_bytes()); // version needed
    buf.extend_from_slice(&0u32.to_le_bytes()); // disk num
    buf.extend_from_slice(&0u32.to_le_bytes()); // cd disk num
    buf.extend_from_slice(&67_000_000u64.to_le_bytes()); // entries on disk
    buf.extend_from_slice(&67_000_000u64.to_le_bytes()); // total entries
    buf.extend_from_slice(&1024u64.to_le_bytes()); // cd size
    buf.extend_from_slice(&0u64.to_le_bytes()); // cd offset
    assert_eq!(buf.len(), 56);

    // ZIP64 EOCD Locator (20 bytes)
    buf.extend_from_slice(&[0x50, 0x4b, 0x06, 0x07]); // sig
    buf.extend_from_slice(&0u32.to_le_bytes()); // disk with z64 eocd
    buf.extend_from_slice(&0u64.to_le_bytes()); // offset of z64 eocd = 0
    buf.extend_from_slice(&1u32.to_le_bytes()); // total disks
    assert_eq!(buf.len(), 76);

    // Standard EOCD (22 bytes)
    buf.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]); // sig
    buf.extend_from_slice(&0u16.to_le_bytes()); // disk
    buf.extend_from_slice(&0u16.to_le_bytes()); // cd disk
    buf.extend_from_slice(&u16::MAX.to_le_bytes()); // entries on disk sentinel
    buf.extend_from_slice(&u16::MAX.to_le_bytes()); // total entries sentinel
    buf.extend_from_slice(&u32::MAX.to_le_bytes()); // cd size sentinel
    buf.extend_from_slice(&u32::MAX.to_le_bytes()); // cd offset sentinel
    buf.extend_from_slice(&0u16.to_le_bytes()); // comment len
    assert_eq!(buf.len(), 98);

    std::fs::write(&forged, &buf).expect("write forged zip");
    let mut file = open_regular_file_nofollow(&forged).expect("open forged zip");
    let err = validate_zip_eocd(&mut file, MAX_ARCHIVE_ENTRIES, MAX_CENTRAL_DIR_BYTES)
      .expect_err("forged ZIP64 EOCD must be rejected before ZipArchive::new");
    assert!(err.contains("exceeds limit"), "unexpected error: {err}");

    // Appending a decoy EOCD at EOF with small entry count (designed to make
    // `zip::ZipArchive::new` backtrack into the earlier forged ZIP64 EOCD)
    // must ALSO be rejected.
    let mut with_decoy = buf;
    with_decoy.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]); // decoy EOCD sig
    with_decoy.extend_from_slice(&0u16.to_le_bytes()); // disk
    with_decoy.extend_from_slice(&0u16.to_le_bytes()); // cd disk
    with_decoy.extend_from_slice(&1u16.to_le_bytes()); // 1 entry on disk
    with_decoy.extend_from_slice(&1u16.to_le_bytes()); // 1 total entry
    with_decoy.extend_from_slice(&46u32.to_le_bytes()); // small cd size
    with_decoy.extend_from_slice(&0u32.to_le_bytes()); // plausible cd offset
    with_decoy.extend_from_slice(&0u16.to_le_bytes()); // comment len
    let decoy_path = dir.path().join("forged-zip64-with-decoy.zip");
    std::fs::write(&decoy_path, &with_decoy).expect("write decoy zip");
    let mut decoy_file = open_regular_file_nofollow(&decoy_path).expect("open decoy zip");
    let decoy_err = validate_zip_eocd(&mut decoy_file, MAX_ARCHIVE_ENTRIES, MAX_CENTRAL_DIR_BYTES)
      .expect_err("decoy EOCD after forged ZIP64 EOCD must be rejected");
    assert!(
      decoy_err.contains("exceeds limit"),
      "unexpected decoy error: {decoy_err}"
    );
  }

  #[test]
  fn nonblocking_wasi_clock_and_poll_trap_immediately() {
    let mut state = HostState::new(WasiCtxBuilder::new().build(), None);
    assert!(MonotonicClockHost::now(&mut state).is_ok());
    assert!(MonotonicClockHost::subscribe_duration(&mut state, u64::MAX).is_err());
    assert!(MonotonicClockHost::subscribe_instant(&mut state, u64::MAX).is_err());
    assert!(PollHost::poll(&mut state, Vec::new()).is_err());
  }
}
