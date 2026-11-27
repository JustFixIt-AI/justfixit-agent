#[allow(warnings)]
mod bindings;

use bindings::justfixit::diagnostic::host_archive;
use bindings::justfixit::diagnostic::host_fs;
use bindings::Guest;
use justfixit_minecraft_core::{
    ArchiveHandle, ArchiveReader, DirEntry, FileSystem,
};
use justfixit_minecraft_core::orchestrator::MinecraftDiagnostics;

struct WasmFileSystem;

impl FileSystem for WasmFileSystem {
    fn read_file(&self, path: &str) -> Option<Vec<u8>> {
        host_fs::read_file(path).ok()
    }

    fn read_file_text(&self, path: &str) -> Option<String> {
        host_fs::read_file_text(path).ok()
    }

    fn list_directory(&self, path: &str) -> Result<Vec<DirEntry>, String> {
        host_fs::list_directory(path).map(|entries| {
            entries
                .into_iter()
                .map(|e| DirEntry {
                    name: e.name,
                    path: e.path,
                    is_file: e.is_file,
                    is_dir: e.is_dir,
                })
                .collect()
        })
    }

    fn path_exists(&self, path: &str) -> bool {
        host_fs::path_exists(path)
    }

    fn is_directory(&self, path: &str) -> bool {
        host_fs::is_directory(path)
    }

    fn file_size(&self, path: &str) -> Option<u64> {
        host_fs::file_size(path)
    }

    fn write_file(&self, path: &str, content: &[u8]) -> Result<(), String> {
        host_fs::write_file(path, content)
    }

    fn copy_file(&self, from: &str, to: &str) -> Result<(), String> {
        host_fs::copy_file(from, to)
    }

    fn create_dir_all(&self, path: &str) -> Result<(), String> {
        host_fs::create_dir_all(path)
    }
}

struct WasmArchiveReader;

impl ArchiveReader for WasmArchiveReader {
    fn open(&self, path: &str) -> Result<ArchiveHandle, String> {
        let id = host_archive::open(path)?;
        Ok(ArchiveHandle {
            id,
            path: path.to_string(),
        })
    }

    fn entries(&self, handle: &ArchiveHandle) -> Vec<String> {
        host_archive::entries(handle.id)
    }

    fn read_entry(&self, handle: &ArchiveHandle, name: &str) -> Option<Vec<u8>> {
        host_archive::read_entry(handle.id, name)
    }

    fn read_entry_text(&self, handle: &ArchiveHandle, name: &str) -> Option<String> {
        host_archive::read_entry_text(handle.id, name)
    }
}

struct MinecraftWasmModule;

impl Guest for MinecraftWasmModule {
    fn module_name() -> String {
        "minecraft-diagnostics".to_string()
    }

    fn module_version() -> String {
        env!("CARGO_PKG_VERSION").to_string()
    }

    fn diagnose(instance_path: String, system_ram_bytes: u64) -> String {
        let fs = WasmFileSystem;
        let ar = WasmArchiveReader;
        let report =
            MinecraftDiagnostics::diagnose(&instance_path, system_ram_bytes, &fs, &ar);
        serde_json::to_string(&report).unwrap_or_else(|e| {
            format!(r#"{{"error":"serialization failed: {e}"}}"#)
        })
    }
}

bindings::export!(MinecraftWasmModule with_types_in bindings);
