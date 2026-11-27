//! Catalog index for JFX packages — load, save, and query `catalog.json`.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum CatalogError {
  #[error("IO error: {0}")]
  Io(#[from] std::io::Error),

  #[error("JSON error: {0}")]
  Json(#[from] serde_json::Error),
}

// ---------------------------------------------------------------------------
// Data types
// ---------------------------------------------------------------------------

/// Top-level catalog index, mirroring `catalog.json` on disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Catalog {
  pub version: u32,
  pub updated_at: String,
  pub packages: HashMap<String, CatalogEntry>,
}

/// Metadata for a single package in the catalog.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogEntry {
  pub latest: String,
  pub tier: u8,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub vendor: Option<String>,
  pub versions: HashMap<String, VersionEntry>,
}

/// Metadata for a single version of a package.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionEntry {
  pub hash: String,
  pub size_kb: u32,
  pub platforms: Vec<String>,
  /// SRCH-04: CPU architectures this build targets (e.g. `x86_64`, `aarch64`).
  /// An empty set means "any architecture".
  #[serde(default)]
  pub arch: Vec<String>,
  pub min_agent: String,
}

// ---------------------------------------------------------------------------
// Implementation
// ---------------------------------------------------------------------------

impl Catalog {
  /// Create an empty catalog with schema version 1.
  pub fn empty() -> Self {
    Self {
      version: 1,
      updated_at: chrono::Utc::now().to_rfc3339(),
      packages: HashMap::new(),
    }
  }

  /// Load a catalog from a JSON file on disk.
  ///
  /// Returns an empty catalog if the file does not exist.
  pub fn load(path: &Path) -> Result<Self, CatalogError> {
    if !path.exists() {
      return Ok(Self::empty());
    }
    let contents = std::fs::read_to_string(path)?;
    let catalog: Self = serde_json::from_str(&contents)?;
    Ok(catalog)
  }

  /// Serialize and write the catalog to a JSON file.
  pub fn save(&self, path: &Path) -> Result<(), CatalogError> {
    let json = serde_json::to_string_pretty(self)?;
    if let Some(parent) = path.parent() {
      std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, json)?;
    Ok(())
  }

  /// Look up a package by its fully-qualified ID.
  pub fn get_package(&self, id: &str) -> Option<&CatalogEntry> {
    self.packages.get(id)
  }

  /// List all package IDs in the catalog.
  pub fn list_packages(&self) -> Vec<&str> {
    self.packages.keys().map(|s| s.as_str()).collect()
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  fn sample_catalog() -> Catalog {
    let mut versions = HashMap::new();
    versions.insert(
      "1.0.0".to_string(),
      VersionEntry {
        hash: "sha256:abc123".to_string(),
        size_kb: 12,
        platforms: vec!["windows".to_string()],
        arch: Vec::new(),
        min_agent: "0.1.0".to_string(),
      },
    );
    versions.insert(
      "1.1.0".to_string(),
      VersionEntry {
        hash: "sha256:def456".to_string(),
        size_kb: 14,
        platforms: vec!["windows".to_string()],
        arch: Vec::new(),
        min_agent: "0.1.0".to_string(),
      },
    );

    let mut packages = HashMap::new();
    packages.insert(
      "com.microsoft.windows-update.reset".to_string(),
      CatalogEntry {
        latest: "1.1.0".to_string(),
        tier: 1,
        vendor: Some("Microsoft Corporation".to_string()),
        versions,
      },
    );

    Catalog {
      version: 1,
      updated_at: "2026-03-19T14:30:00Z".to_string(),
      packages,
    }
  }

  #[test]
  fn load_save_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("catalog.json");

    let original = sample_catalog();
    original.save(&path).unwrap();

    let loaded = Catalog::load(&path).unwrap();
    assert_eq!(loaded.version, 1);
    assert_eq!(loaded.packages.len(), 1);

    let entry = loaded
      .get_package("com.microsoft.windows-update.reset")
      .unwrap();
    assert_eq!(entry.latest, "1.1.0");
    assert_eq!(entry.tier, 1);
    assert_eq!(entry.vendor.as_deref(), Some("Microsoft Corporation"));
    assert_eq!(entry.versions.len(), 2);
    assert_eq!(entry.versions["1.0.0"].hash, "sha256:abc123");
    assert_eq!(entry.versions["1.1.0"].size_kb, 14);
  }

  #[test]
  fn load_nonexistent_returns_empty() {
    let catalog = Catalog::load(Path::new("/nonexistent/catalog.json")).unwrap();
    assert_eq!(catalog.version, 1);
    assert!(catalog.packages.is_empty());
  }

  #[test]
  fn get_package_found() {
    let catalog = sample_catalog();
    let entry = catalog
      .get_package("com.microsoft.windows-update.reset")
      .unwrap();
    assert_eq!(entry.latest, "1.1.0");
  }

  #[test]
  fn get_package_not_found() {
    let catalog = sample_catalog();
    assert!(catalog.get_package("com.nonexistent.pkg").is_none());
  }

  #[test]
  fn list_packages() {
    let catalog = sample_catalog();
    let packages = catalog.list_packages();
    assert_eq!(packages.len(), 1);
    assert!(packages.contains(&"com.microsoft.windows-update.reset"));
  }

  #[test]
  fn empty_catalog() {
    let catalog = Catalog::empty();
    assert_eq!(catalog.version, 1);
    assert!(catalog.packages.is_empty());
    assert!(catalog.list_packages().is_empty());
  }

  #[test]
  fn save_creates_parent_dirs() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nested").join("deep").join("catalog.json");

    let catalog = sample_catalog();
    catalog.save(&path).unwrap();

    assert!(path.exists());
    let loaded = Catalog::load(&path).unwrap();
    assert_eq!(loaded.packages.len(), 1);
  }

  #[test]
  fn version_entry_platforms() {
    let catalog = sample_catalog();
    let entry = catalog
      .get_package("com.microsoft.windows-update.reset")
      .unwrap();
    let v100 = &entry.versions["1.0.0"];
    assert_eq!(v100.platforms, vec!["windows"]);
    assert_eq!(v100.min_agent, "0.1.0");
  }
}
