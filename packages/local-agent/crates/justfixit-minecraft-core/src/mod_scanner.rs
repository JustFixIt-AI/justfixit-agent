//! Minecraft mod metadata scanner.
//!
//! Scans a `mods/` directory, reads JAR files (ZIP archives), and extracts
//! metadata from Fabric (`fabric.mod.json`) and Forge/NeoForge
//! (`META-INF/mods.toml`) mod formats. Builds a dependency graph.

use crate::{ArchiveHandle, ArchiveReader, FileSystem};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tracing::{debug, warn};

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum ModScanError {
  #[error("I/O error reading {path}: {message}")]
  Io { path: String, message: String },

  #[error("ZIP error reading {path}: {message}")]
  Zip { path: String, message: String },

  #[error("JSON parse error in {path}: {source}")]
  Json {
    path: String,
    source: serde_json::Error,
  },

  #[error("TOML parse error in {path}: {source}")]
  Toml {
    path: String,
    source: toml::de::Error,
  },
}

// ---------------------------------------------------------------------------
// Mod metadata types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CorruptModJar {
  pub file_name: String,
  pub file_path: String,
  pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModInfo {
  pub id: String,
  pub name: String,
  pub version: String,
  pub loader: String,
  pub file_path: String,
  pub dependencies: Vec<Dependency>,
  pub breaks: Vec<String>,
  pub conflicts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Dependency {
  pub mod_id: String,
  pub version_range: Option<String>,
  pub required: bool,
}

// ---------------------------------------------------------------------------
// Fabric metadata (fabric.mod.json)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct FabricModJson {
  id: Option<String>,
  version: Option<String>,
  name: Option<String>,
  #[serde(default)]
  depends: HashMap<String, serde_json::Value>,
  #[serde(default)]
  breaks: HashMap<String, serde_json::Value>,
  #[serde(default)]
  conflicts: HashMap<String, serde_json::Value>,
}

// ---------------------------------------------------------------------------
// Forge/NeoForge metadata (META-INF/mods.toml)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct ForgeModsToml {
  #[serde(default)]
  mods: Vec<ForgeModEntry>,
  #[serde(default, rename = "dependencies")]
  dependencies_map: HashMap<String, Vec<ForgeDependency>>,
}

#[derive(Debug, Deserialize)]
struct ForgeModEntry {
  #[serde(rename = "modId")]
  mod_id: Option<String>,
  version: Option<String>,
  #[serde(rename = "displayName")]
  display_name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ForgeDependency {
  #[serde(rename = "modId")]
  mod_id: Option<String>,
  #[serde(rename = "versionRange")]
  version_range: Option<String>,
  #[serde(default = "default_true")]
  mandatory: bool,
}

fn default_true() -> bool {
  true
}

// ---------------------------------------------------------------------------
// Scanner
// ---------------------------------------------------------------------------

pub struct ModScanner;

impl ModScanner {
  pub fn new() -> Self {
    Self
  }

  /// Scan all JAR files in a mods directory and extract metadata.
  pub fn scan_directory(
    &self,
    mods_dir: &str,
    fs: &dyn FileSystem,
    ar: &dyn ArchiveReader,
  ) -> Result<Vec<ModInfo>, ModScanError> {
    let (mods, _) = self.scan_directory_with_corrupt(mods_dir, fs, ar)?;
    Ok(mods)
  }

  /// Scan all JAR files in a mods directory, returning both recognized mod
  /// metadata and any corrupt/truncated/0-byte `.jar` files found directly
  /// under `mods_dir`.
  pub fn scan_directory_with_corrupt(
    &self,
    mods_dir: &str,
    fs: &dyn FileSystem,
    ar: &dyn ArchiveReader,
  ) -> Result<(Vec<ModInfo>, Vec<CorruptModJar>), ModScanError> {
    let mut mods = Vec::new();
    let mut corrupt = Vec::new();

    let mut entries = fs.list_directory(mods_dir).map_err(|e| ModScanError::Io {
      path: mods_dir.to_string(),
      message: e,
    })?;
    entries.sort_by(|a, b| a.name.cmp(&b.name));

    for entry in entries {
      if fs.is_symlink(&entry.path) {
        continue;
      }
      if entry.is_file && entry.name.to_ascii_lowercase().ends_with(".jar") {
        if fs.file_size(&entry.path) == Some(0) {
          corrupt.push(CorruptModJar {
            file_name: entry.name,
            file_path: entry.path,
            reason: "0-byte JAR file".to_string(),
          });
          continue;
        }
        match self.scan_jar(&entry.path, ar) {
          Ok(Some(info)) => {
            debug!(id = %info.id, loader = %info.loader, "scanned mod");
            mods.push(info);
          }
          Ok(None) => {
            debug!(path = %entry.path, "JAR has no recognized mod metadata");
          }
          Err(ModScanError::Zip { message, .. }) => {
            warn!(path = %entry.path, error = %message, "corrupt or unreadable JAR");
            corrupt.push(CorruptModJar {
              file_name: entry.name,
              file_path: entry.path,
              reason: message,
            });
          }
          Err(e) => {
            warn!(path = %entry.path, error = %e, "failed to scan JAR");
          }
        }
      }
    }

    Ok((mods, corrupt))
  }

  /// Scan a single JAR file for mod metadata.
  pub fn scan_jar(
    &self,
    jar_path: &str,
    ar: &dyn ArchiveReader,
  ) -> Result<Option<ModInfo>, ModScanError> {
    struct ArchiveCloseGuard<'a> {
      ar: &'a dyn ArchiveReader,
      handle: ArchiveHandle,
    }
    impl Drop for ArchiveCloseGuard<'_> {
      fn drop(&mut self) {
        self.ar.close(&self.handle);
      }
    }

    let handle = ar.open(jar_path).map_err(|e| ModScanError::Zip {
      path: jar_path.to_string(),
      message: e,
    })?;
    let guard = ArchiveCloseGuard { ar, handle };

    // Try Fabric first
    if let Ok(info) = self.try_fabric(&guard.handle, ar, jar_path) {
      return Ok(Some(info));
    }

    // Try Forge/NeoForge
    if let Ok(info) = self.try_forge(&guard.handle, ar, jar_path) {
      return Ok(Some(info));
    }

    Ok(None)
  }

  fn try_fabric(
    &self,
    handle: &ArchiveHandle,
    ar: &dyn ArchiveReader,
    jar_path: &str,
  ) -> Result<ModInfo, ModScanError> {
    let content = ar
      .read_entry_text(handle, "fabric.mod.json")
      .ok_or_else(|| ModScanError::Zip {
        path: jar_path.to_string(),
        message: "fabric.mod.json not found".to_string(),
      })?;

    let fabric: FabricModJson = serde_json::from_str(&content).map_err(|e| ModScanError::Json {
      path: jar_path.to_string(),
      source: e,
    })?;

    let id = fabric.id.unwrap_or_else(|| "unknown".to_string());
    let name = fabric.name.unwrap_or_else(|| id.clone());
    let version = fabric.version.unwrap_or_else(|| "0.0.0".to_string());

    let dependencies: Vec<Dependency> = fabric
      .depends
      .iter()
      .map(|(dep_id, ver)| Dependency {
        mod_id: dep_id.clone(),
        version_range: match ver {
          serde_json::Value::String(s) => Some(s.clone()),
          _ => None,
        },
        required: true,
      })
      .collect();

    let breaks: Vec<String> = fabric.breaks.keys().cloned().collect();
    let conflicts: Vec<String> = fabric.conflicts.keys().cloned().collect();

    Ok(ModInfo {
      id,
      name,
      version,
      loader: "fabric".to_string(),
      file_path: jar_path.to_string(),
      dependencies,
      breaks,
      conflicts,
    })
  }

  fn try_forge(
    &self,
    handle: &ArchiveHandle,
    ar: &dyn ArchiveReader,
    jar_path: &str,
  ) -> Result<ModInfo, ModScanError> {
    let content = ar
      .read_entry_text(handle, "META-INF/mods.toml")
      .ok_or_else(|| ModScanError::Zip {
        path: jar_path.to_string(),
        message: "META-INF/mods.toml not found".to_string(),
      })?;

    let mut forge: ForgeModsToml = toml::from_str(&content).map_err(|e| ModScanError::Toml {
      path: jar_path.to_string(),
      source: e,
    })?;

    let first_mod = forge.mods.first();
    let mod_id = first_mod
      .and_then(|m| m.mod_id.clone())
      .unwrap_or_else(|| "unknown".to_string());
    let name = first_mod
      .and_then(|m| m.display_name.clone())
      .unwrap_or_else(|| mod_id.clone());
    let version = first_mod
      .and_then(|m| m.version.clone())
      .unwrap_or_else(|| "0.0.0".to_string());

    let dependencies: Vec<Dependency> = forge
      .dependencies_map
      .remove(&mod_id)
      .unwrap_or_default()
      .into_iter()
      .map(|d| Dependency {
        mod_id: d.mod_id.unwrap_or_else(|| "unknown".to_string()),
        version_range: d.version_range,
        required: d.mandatory,
      })
      .collect();

    Ok(ModInfo {
      id: mod_id,
      name,
      version,
      loader: "forge".to_string(),
      file_path: jar_path.to_string(),
      dependencies,
      breaks: Vec::new(),
      conflicts: Vec::new(),
    })
  }

  /// Build a dependency graph from scanned mods.
  pub fn build_dependency_graph(mods: &[ModInfo]) -> HashMap<String, Vec<Dependency>> {
    let mut graph = HashMap::new();
    for m in mods {
      graph.insert(m.id.clone(), m.dependencies.clone());
    }
    graph
  }

  /// Detect loader mismatches in a set of scanned mods.
  pub fn detect_loader_mismatches(mods: &[ModInfo]) -> Vec<(String, String)> {
    if mods.is_empty() {
      return Vec::new();
    }

    let mut loader_counts: HashMap<&str, usize> = HashMap::new();
    for m in mods {
      *loader_counts.entry(m.loader.as_str()).or_insert(0) += 1;
    }

    let majority_loader = loader_counts
      .iter()
      .max_by_key(|(_, count)| *count)
      .map(|(loader, _)| *loader)
      .unwrap_or("unknown");

    mods
      .iter()
      .filter(|m| m.loader != majority_loader)
      .map(|m| (m.id.clone(), m.loader.clone()))
      .collect()
  }
}

impl Default for ModScanner {
  fn default() -> Self {
    Self::new()
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use crate::test_support::{NativeArchive, NativeFs};
  use std::io::Write;
  use tempfile::TempDir;

  fn create_fabric_jar(dir: &std::path::Path, filename: &str, json: &str) -> String {
    let jar_path = dir.join(filename);
    let file = std::fs::File::create(&jar_path).expect("create jar file");
    let mut zip = zip::ZipWriter::new(file);

    let options =
      zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    zip
      .start_file("fabric.mod.json", options)
      .expect("start file in zip");
    zip.write_all(json.as_bytes()).expect("write to zip");
    zip.finish().expect("finish zip");

    jar_path.display().to_string()
  }

  fn create_forge_jar(dir: &std::path::Path, filename: &str, toml_content: &str) -> String {
    let jar_path = dir.join(filename);
    let file = std::fs::File::create(&jar_path).expect("create jar file");
    let mut zip = zip::ZipWriter::new(file);

    let options =
      zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    zip
      .start_file("META-INF/mods.toml", options)
      .expect("start file in zip");
    zip
      .write_all(toml_content.as_bytes())
      .expect("write to zip");
    zip.finish().expect("finish zip");

    jar_path.display().to_string()
  }

  #[test]
  fn test_scan_fabric_mod() {
    let fs = NativeFs;
    let ar = NativeArchive;
    let tmp = TempDir::new().expect("create temp dir");
    let json = r#"{
            "id": "sodium",
            "version": "0.6.0",
            "name": "Sodium",
            "depends": {
                "fabricloader": ">=0.14.22",
                "fabric-api": ">=0.90.0",
                "minecraft": "~1.21",
                "java": ">=21"
            },
            "breaks": {
                "optifabric": "*"
            },
            "conflicts": {}
        }"#;

    create_fabric_jar(tmp.path(), "sodium-0.6.0.jar", json);

    let scanner = ModScanner::new();
    let mods = scanner
      .scan_directory(&tmp.path().display().to_string(), &fs, &ar)
      .expect("scan dir");

    assert_eq!(mods.len(), 1);
    let m = &mods[0];
    assert_eq!(m.id, "sodium");
    assert_eq!(m.version, "0.6.0");
    assert_eq!(m.name, "Sodium");
    assert_eq!(m.loader, "fabric");
    assert_eq!(m.dependencies.len(), 4);
    assert!(m.dependencies.iter().any(|d| d.mod_id == "fabricloader"));
    assert!(m.breaks.contains(&"optifabric".to_string()));
  }

  #[test]
  fn test_scan_forge_mod() {
    let fs = NativeFs;
    let ar = NativeArchive;
    let tmp = TempDir::new().expect("create temp dir");
    let toml_content = r#"
[[mods]]
modId = "examplemod"
version = "1.2.3"
displayName = "Example Mod"

[[dependencies.examplemod]]
modId = "forge"
mandatory = true
versionRange = "[47,)"

[[dependencies.examplemod]]
modId = "minecraft"
mandatory = true
versionRange = "[1.20,1.21)"
"#;

    create_forge_jar(tmp.path(), "examplemod-1.2.3.jar", toml_content);

    let scanner = ModScanner::new();
    let mods = scanner
      .scan_directory(&tmp.path().display().to_string(), &fs, &ar)
      .expect("scan dir");

    assert_eq!(mods.len(), 1);
    let m = &mods[0];
    assert_eq!(m.id, "examplemod");
    assert_eq!(m.version, "1.2.3");
    assert_eq!(m.name, "Example Mod");
    assert_eq!(m.loader, "forge");
    assert_eq!(m.dependencies.len(), 2);
    assert!(
      m.dependencies
        .iter()
        .any(|d| d.mod_id == "forge" && d.required)
    );
  }

  #[test]
  fn test_scan_mixed_directory() {
    let fs = NativeFs;
    let ar = NativeArchive;
    let tmp = TempDir::new().expect("create temp dir");

    let fabric_json = r#"{"id": "iris", "version": "1.7.0", "name": "Iris Shaders"}"#;
    create_fabric_jar(tmp.path(), "iris-1.7.0.jar", fabric_json);

    let forge_toml = r#"
[[mods]]
modId = "jei"
version = "15.2.0"
displayName = "Just Enough Items"
"#;
    create_forge_jar(tmp.path(), "jei-15.2.0.jar", forge_toml);

    let scanner = ModScanner::new();
    let mods = scanner
      .scan_directory(&tmp.path().display().to_string(), &fs, &ar)
      .expect("scan dir");

    assert_eq!(mods.len(), 2);
    assert!(mods.iter().any(|m| m.loader == "fabric"));
    assert!(mods.iter().any(|m| m.loader == "forge"));
  }

  #[test]
  fn test_detect_loader_mismatches() {
    let mods = vec![
      ModInfo {
        id: "mod-a".to_string(),
        name: "Mod A".to_string(),
        version: "1.0.0".to_string(),
        loader: "fabric".to_string(),
        file_path: "a.jar".to_string(),
        dependencies: vec![],
        breaks: vec![],
        conflicts: vec![],
      },
      ModInfo {
        id: "mod-b".to_string(),
        name: "Mod B".to_string(),
        version: "1.0.0".to_string(),
        loader: "fabric".to_string(),
        file_path: "b.jar".to_string(),
        dependencies: vec![],
        breaks: vec![],
        conflicts: vec![],
      },
      ModInfo {
        id: "mod-c".to_string(),
        name: "Mod C".to_string(),
        version: "1.0.0".to_string(),
        loader: "forge".to_string(),
        file_path: "c.jar".to_string(),
        dependencies: vec![],
        breaks: vec![],
        conflicts: vec![],
      },
    ];

    let mismatches = ModScanner::detect_loader_mismatches(&mods);
    assert_eq!(mismatches.len(), 1);
    assert_eq!(mismatches[0].0, "mod-c");
    assert_eq!(mismatches[0].1, "forge");
  }

  #[test]
  fn test_build_dependency_graph() {
    let mods = vec![
      ModInfo {
        id: "sodium".to_string(),
        name: "Sodium".to_string(),
        version: "0.6.0".to_string(),
        loader: "fabric".to_string(),
        file_path: "sodium.jar".to_string(),
        dependencies: vec![
          Dependency {
            mod_id: "fabricloader".to_string(),
            version_range: Some(">=0.14".to_string()),
            required: true,
          },
          Dependency {
            mod_id: "fabric-api".to_string(),
            version_range: Some(">=0.90".to_string()),
            required: true,
          },
        ],
        breaks: vec![],
        conflicts: vec![],
      },
      ModInfo {
        id: "iris".to_string(),
        name: "Iris".to_string(),
        version: "1.7.0".to_string(),
        loader: "fabric".to_string(),
        file_path: "iris.jar".to_string(),
        dependencies: vec![Dependency {
          mod_id: "sodium".to_string(),
          version_range: Some(">=0.5".to_string()),
          required: true,
        }],
        breaks: vec![],
        conflicts: vec![],
      },
    ];

    let graph = ModScanner::build_dependency_graph(&mods);
    assert_eq!(graph.len(), 2);
    assert_eq!(graph["sodium"].len(), 2);
    assert_eq!(graph["iris"].len(), 1);
    assert_eq!(graph["iris"][0].mod_id, "sodium");
  }

  #[test]
  fn test_empty_directory() {
    let fs = NativeFs;
    let ar = NativeArchive;
    let tmp = TempDir::new().expect("create temp dir");
    let scanner = ModScanner::new();
    let mods = scanner
      .scan_directory(&tmp.path().display().to_string(), &fs, &ar)
      .expect("scan dir");
    assert!(mods.is_empty());
  }

  #[test]
  fn test_non_jar_files_ignored() {
    let fs = NativeFs;
    let ar = NativeArchive;
    let tmp = TempDir::new().expect("create temp dir");
    std::fs::write(tmp.path().join("readme.txt"), "hello").expect("write file");
    std::fs::write(tmp.path().join("config.json"), "{}").expect("write file");

    let scanner = ModScanner::new();
    let mods = scanner
      .scan_directory(&tmp.path().display().to_string(), &fs, &ar)
      .expect("scan dir");
    assert!(mods.is_empty());
  }

  #[test]
  fn test_scan_jar_no_metadata() {
    let ar = NativeArchive;
    let tmp = TempDir::new().expect("create temp dir");
    let jar_path = tmp.path().join("empty.jar");

    let file = std::fs::File::create(&jar_path).expect("create file");
    let mut zip = zip::ZipWriter::new(file);
    let options =
      zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    zip
      .start_file("com/example/Main.class", options)
      .expect("start file");
    zip.write_all(b"fake class data").expect("write");
    zip.finish().expect("finish");

    let scanner = ModScanner::new();
    let result = scanner
      .scan_jar(&jar_path.display().to_string(), &ar)
      .expect("scan jar");
    assert!(result.is_none());
  }

  #[test]
  fn test_loader_mismatch_empty_list() {
    let mismatches = ModScanner::detect_loader_mismatches(&[]);
    assert!(mismatches.is_empty());
  }

  #[test]
  fn scan_directory_closes_handles_past_max_handle_cap() {
    use std::cell::RefCell;

    struct CappedArchive {
      open: RefCell<std::collections::HashSet<u64>>,
      next_id: RefCell<u64>,
      max_open: usize,
      inner: NativeArchive,
    }

    impl ArchiveReader for CappedArchive {
      fn open(&self, path: &str) -> Result<ArchiveHandle, String> {
        let mut open = self.open.borrow_mut();
        if open.len() >= self.max_open {
          return Err("handle limit reached".into());
        }
        let mut handle = self.inner.open(path)?;
        let mut next = self.next_id.borrow_mut();
        *next += 1;
        handle.id = *next;
        open.insert(handle.id);
        Ok(handle)
      }
      fn entries(&self, handle: &ArchiveHandle) -> Vec<String> {
        self.inner.entries(handle)
      }
      fn read_entry(&self, handle: &ArchiveHandle, name: &str) -> Option<Vec<u8>> {
        self.inner.read_entry(handle, name)
      }
      fn read_entry_text(&self, handle: &ArchiveHandle, name: &str) -> Option<String> {
        self.inner.read_entry_text(handle, name)
      }
      fn close(&self, handle: &ArchiveHandle) {
        self.open.borrow_mut().remove(&handle.id);
      }
    }

    let tmp = TempDir::new().expect("create temp dir");
    for i in 0..40 {
      let json = format!(r#"{{"id":"mod{i}","version":"1.0.0","name":"Mod {i}"}}"#);
      create_fabric_jar(tmp.path(), &format!("mod-{i}.jar"), &json);
    }
    let fs = NativeFs;
    let ar = CappedArchive {
      open: RefCell::new(std::collections::HashSet::new()),
      next_id: RefCell::new(0),
      max_open: 4,
      inner: NativeArchive,
    };
    let scanner = ModScanner::new();
    let mods = scanner
      .scan_directory(&tmp.path().display().to_string(), &fs, &ar)
      .expect("scan 40 jars under 4-handle cap");
    assert_eq!(mods.len(), 40);
    assert!(ar.open.borrow().is_empty(), "all handles must be closed");
  }
}
