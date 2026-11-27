use crate::host_state::HostState;
use justfixit_minecraft_core::ArchiveReader;
use justfixit_minecraft_core::{DirEntry, FileSystem};
use justfixit_minecraft_native::{NativeArchiveReader, NativeFileSystem};
use tracing::debug;
use wasmtime::component::{Linker, Val};

fn extract_string(val: &Val) -> &str {
  match val {
    Val::String(s) => s.as_str(),
    other => panic!("expected String, got {other:?}"),
  }
}

fn extract_u64(val: &Val) -> u64 {
  match val {
    Val::U64(n) => *n,
    other => panic!("expected U64, got {other:?}"),
  }
}

fn dir_entry_to_val(e: &DirEntry) -> Val {
  Val::Record(vec![
    ("name".into(), Val::String(e.name.clone())),
    ("path".into(), Val::String(e.path.clone())),
    ("is-file".into(), Val::Bool(e.is_file)),
    ("is-dir".into(), Val::Bool(e.is_dir)),
  ])
}

pub fn register_host_functions(linker: &mut Linker<HostState>) -> wasmtime::Result<()> {
  register_host_fs(linker)?;
  register_host_archive(linker)?;
  register_host_clock(linker)?;
  Ok(())
}

fn register_host_fs(linker: &mut Linker<HostState>) -> wasmtime::Result<()> {
  let mut inst = linker.instance("justfixit:diagnostic/host-fs")?;
  let fs = NativeFileSystem;

  // read-file: func(path: string) -> result<list<u8>, string>
  inst.func_new("read-file", move |_store, _ty, params, results| {
    let path = extract_string(&params[0]);
    debug!(path, "host-fs: read-file");
    match fs.read_file(path) {
      Some(data) => {
        results[0] = Val::Result(Ok(Some(Box::new(Val::List(
          data.into_iter().map(Val::U8).collect(),
        )))));
      }
      None => {
        results[0] = Val::Result(Err(Some(Box::new(Val::String(format!(
          "failed to read file: {path}"
        ))))));
      }
    }
    Ok(())
  })?;

  // read-file-text: func(path: string) -> result<string, string>
  let fs = NativeFileSystem;
  inst.func_new("read-file-text", move |_store, _ty, params, results| {
    let path = extract_string(&params[0]);
    debug!(path, "host-fs: read-file-text");
    match fs.read_file_text(path) {
      Some(text) => {
        results[0] = Val::Result(Ok(Some(Box::new(Val::String(text)))));
      }
      None => {
        results[0] = Val::Result(Err(Some(Box::new(Val::String(format!(
          "failed to read file as text: {path}"
        ))))));
      }
    }
    Ok(())
  })?;

  // list-directory: func(path: string) -> result<list<dir-entry>, string>
  let fs = NativeFileSystem;
  inst.func_new("list-directory", move |_store, _ty, params, results| {
    let path = extract_string(&params[0]);
    debug!(path, "host-fs: list-directory");
    match fs.list_directory(path) {
      Ok(entries) => {
        let vals: Vec<Val> = entries.iter().map(dir_entry_to_val).collect();
        results[0] = Val::Result(Ok(Some(Box::new(Val::List(vals)))));
      }
      Err(e) => {
        results[0] = Val::Result(Err(Some(Box::new(Val::String(e)))));
      }
    }
    Ok(())
  })?;

  // path-exists: func(path: string) -> bool
  let fs = NativeFileSystem;
  inst.func_new("path-exists", move |_store, _ty, params, results| {
    let path = extract_string(&params[0]);
    debug!(path, "host-fs: path-exists");
    results[0] = Val::Bool(fs.path_exists(path));
    Ok(())
  })?;

  // is-directory: func(path: string) -> bool
  let fs = NativeFileSystem;
  inst.func_new("is-directory", move |_store, _ty, params, results| {
    let path = extract_string(&params[0]);
    debug!(path, "host-fs: is-directory");
    results[0] = Val::Bool(fs.is_directory(path));
    Ok(())
  })?;

  // file-size: func(path: string) -> option<u64>
  let fs = NativeFileSystem;
  inst.func_new("file-size", move |_store, _ty, params, results| {
    let path = extract_string(&params[0]);
    debug!(path, "host-fs: file-size");
    match fs.file_size(path) {
      Some(size) => {
        results[0] = Val::Option(Some(Box::new(Val::U64(size))));
      }
      None => {
        results[0] = Val::Option(None);
      }
    }
    Ok(())
  })?;

  // write-file: func(path: string, content: list<u8>) -> result<_, string>
  let fs = NativeFileSystem;
  inst.func_new("write-file", move |_store, _ty, params, results| {
    let path = extract_string(&params[0]);
    debug!(path, "host-fs: write-file");
    let content: Vec<u8> = match &params[1] {
      Val::List(items) => items
        .iter()
        .map(|v| match v {
          Val::U8(b) => *b,
          other => panic!("expected U8, got {other:?}"),
        })
        .collect(),
      other => panic!("expected List, got {other:?}"),
    };
    match fs.write_file(path, &content) {
      Ok(()) => {
        results[0] = Val::Result(Ok(None));
      }
      Err(e) => {
        results[0] = Val::Result(Err(Some(Box::new(Val::String(e)))));
      }
    }
    Ok(())
  })?;

  // copy-file: func(source: string, dest: string) -> result<_, string>
  let fs = NativeFileSystem;
  inst.func_new("copy-file", move |_store, _ty, params, results| {
    let from = extract_string(&params[0]);
    let to = extract_string(&params[1]);
    debug!(source = from, dest = to, "host-fs: copy-file");
    match fs.copy_file(from, to) {
      Ok(()) => {
        results[0] = Val::Result(Ok(None));
      }
      Err(e) => {
        results[0] = Val::Result(Err(Some(Box::new(Val::String(e)))));
      }
    }
    Ok(())
  })?;

  // create-dir-all: func(path: string) -> result<_, string>
  let fs = NativeFileSystem;
  inst.func_new("create-dir-all", move |_store, _ty, params, results| {
    let path = extract_string(&params[0]);
    debug!(path, "host-fs: create-dir-all");
    match fs.create_dir_all(path) {
      Ok(()) => {
        results[0] = Val::Result(Ok(None));
      }
      Err(e) => {
        results[0] = Val::Result(Err(Some(Box::new(Val::String(e)))));
      }
    }
    Ok(())
  })?;

  Ok(())
}

fn register_host_archive(linker: &mut Linker<HostState>) -> wasmtime::Result<()> {
  let mut inst = linker.instance("justfixit:diagnostic/host-archive")?;

  // open: func(path: string) -> result<u64, string>
  inst.func_new("open", move |mut store, _ty, params, results| {
    let path = extract_string(&params[0]);
    debug!(path, "host-archive: open");
    let ar = NativeArchiveReader;
    match ar.open(path) {
      Ok(handle) => {
        let id = store.data_mut().open_archive(handle);
        results[0] = Val::Result(Ok(Some(Box::new(Val::U64(id)))));
      }
      Err(e) => {
        results[0] = Val::Result(Err(Some(Box::new(Val::String(e)))));
      }
    }
    Ok(())
  })?;

  // entries: func(handle: u64) -> list<string>
  inst.func_new("entries", move |store, _ty, params, results| {
    let handle_id = extract_u64(&params[0]);
    debug!(handle_id, "host-archive: entries");
    let ar = NativeArchiveReader;
    let entries = match store.data().get_archive(handle_id) {
      Some(handle) => ar.entries(handle),
      None => Vec::new(),
    };
    results[0] = Val::List(entries.into_iter().map(Val::String).collect());
    Ok(())
  })?;

  // read-entry: func(handle: u64, name: string) -> option<list<u8>>
  inst.func_new("read-entry", move |store, _ty, params, results| {
    let handle_id = extract_u64(&params[0]);
    let name = extract_string(&params[1]);
    debug!(handle_id, name, "host-archive: read-entry");
    let ar = NativeArchiveReader;
    match store.data().get_archive(handle_id) {
      Some(handle) => match ar.read_entry(handle, name) {
        Some(data) => {
          results[0] = Val::Option(Some(Box::new(Val::List(
            data.into_iter().map(Val::U8).collect(),
          ))));
        }
        None => {
          results[0] = Val::Option(None);
        }
      },
      None => {
        results[0] = Val::Option(None);
      }
    }
    Ok(())
  })?;

  // read-entry-text: func(handle: u64, name: string) -> option<string>
  inst.func_new("read-entry-text", move |store, _ty, params, results| {
    let handle_id = extract_u64(&params[0]);
    let name = extract_string(&params[1]);
    debug!(handle_id, name, "host-archive: read-entry-text");
    let ar = NativeArchiveReader;
    match store.data().get_archive(handle_id) {
      Some(handle) => match ar.read_entry_text(handle, name) {
        Some(text) => {
          results[0] = Val::Option(Some(Box::new(Val::String(text))));
        }
        None => {
          results[0] = Val::Option(None);
        }
      },
      None => {
        results[0] = Val::Option(None);
      }
    }
    Ok(())
  })?;

  Ok(())
}

fn register_host_clock(linker: &mut Linker<HostState>) -> wasmtime::Result<()> {
  let mut inst = linker.instance("justfixit:diagnostic/host-clock")?;

  // now-unix-secs: func() -> u64
  inst.func_new("now-unix-secs", |_store, _ty, _params, results| {
    let secs = std::time::SystemTime::now()
      .duration_since(std::time::UNIX_EPOCH)
      .unwrap_or_default()
      .as_secs();
    results[0] = Val::U64(secs);
    Ok(())
  })?;

  // now-unix-millis: func() -> u64
  inst.func_new("now-unix-millis", |_store, _ty, _params, results| {
    let millis = std::time::SystemTime::now()
      .duration_since(std::time::UNIX_EPOCH)
      .unwrap_or_default()
      .as_millis() as u64;
    results[0] = Val::U64(millis);
    Ok(())
  })?;

  Ok(())
}
