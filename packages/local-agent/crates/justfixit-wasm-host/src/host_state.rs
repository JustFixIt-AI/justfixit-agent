use justfixit_minecraft_core::ArchiveHandle;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use wasmtime::component::ResourceTable;
use wasmtime_wasi::{WasiCtx, WasiCtxView, WasiView};

static HANDLE_COUNTER: AtomicU64 = AtomicU64::new(1);

pub struct HostState {
  wasi: WasiCtx,
  table: ResourceTable,
  archive_handles: HashMap<u64, ArchiveHandle>,
}

impl HostState {
  pub fn new(wasi: WasiCtx) -> Self {
    Self {
      wasi,
      table: ResourceTable::new(),
      archive_handles: HashMap::new(),
    }
  }

  pub fn open_archive(&mut self, handle: ArchiveHandle) -> u64 {
    let id = HANDLE_COUNTER.fetch_add(1, Ordering::Relaxed);
    self.archive_handles.insert(id, handle);
    id
  }

  pub fn get_archive(&self, id: u64) -> Option<&ArchiveHandle> {
    self.archive_handles.get(&id)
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
