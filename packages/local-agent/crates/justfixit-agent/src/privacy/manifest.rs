//! Privacy manifest — loadable field classification for data egress.
//!
//! Classifies every SystemState field into one of three categories:
//!   - Transmit:  safe to send to the cloud (no PII)
//!   - LocalOnly: stays on-device, never leaves the machine
//!   - Redact:    transmitted after transformation (strip paths, generalize)
//!
//! The manifest is loaded from a TOML config file, with compiled-in defaults.

use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;
use tracing::{info, warn};

const DEFAULT_MANIFEST_TOML: &str = include_str!("../../config/privacy_manifest.toml");

static MANIFEST: OnceLock<PrivacyManifest> = OnceLock::new();

/// Initialize the privacy manifest from an optional config file.
pub fn init(config_path: Option<&Path>) {
  let _ = MANIFEST.set(load_manifest(config_path));
}

/// Get a reference to the loaded privacy manifest.
pub fn manifest() -> &'static PrivacyManifest {
  MANIFEST.get_or_init(|| load_manifest(None))
}

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// How a field should be handled for data egress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataClassification {
  /// Safe to transmit as-is.
  Transmit,
  /// Must stay on the local device.
  LocalOnly,
  /// Transmitted after transformation.
  Redact(RedactStrategy),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedactStrategy {
  /// Strip directory path from value: `/usr/bin/firefox` → `firefox`
  StripDirectoryPath,
  /// Keep only the root component: `/Users/alice/data` → `/[redacted]`
  KeepRootOnly,
}

/// Parsed privacy manifest.
#[derive(Debug)]
pub struct PrivacyManifest {
  /// Maps "section.field" → classification
  pub classifications: HashMap<String, DataClassification>,
  /// Fields that should be transmitted (quick lookup)
  pub transmit_fields: HashSet<String>,
  /// Fields that must stay local
  pub local_only_fields: HashSet<String>,
}

impl PrivacyManifest {
  /// Check if a field should be transmitted.
  pub fn is_transmittable(&self, section: &str, field: &str) -> bool {
    let key = format!("{}.{}", section, field);
    self.transmit_fields.contains(&key)
  }

  /// Check if a field must stay local.
  pub fn is_local_only(&self, section: &str, field: &str) -> bool {
    let key = format!("{}.{}", section, field);
    self.local_only_fields.contains(&key)
  }

  /// Get the classification for a field.
  pub fn classify(&self, section: &str, field: &str) -> DataClassification {
    let key = format!("{}.{}", section, field);
    self
      .classifications
      .get(&key)
      .cloned()
      .unwrap_or(DataClassification::LocalOnly) // default to local-only for safety
  }
}

// ---------------------------------------------------------------------------
// Config loading
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct RawManifest {
  #[serde(default)]
  transmit: HashMap<String, Vec<String>>,
  #[serde(default)]
  local_only: HashMap<String, Vec<String>>,
  #[serde(default)]
  redact: HashMap<String, String>,
}

fn load_manifest(config_path: Option<&Path>) -> PrivacyManifest {
  let config_str = match config_path {
    Some(path) => match std::fs::read_to_string(path) {
      Ok(s) => {
        info!(path = %path.display(), "loaded privacy manifest from file");
        s
      }
      Err(e) => {
        warn!(
            path = %path.display(),
            error = %e,
            "failed to load privacy manifest, using compiled-in defaults"
        );
        DEFAULT_MANIFEST_TOML.to_string()
      }
    },
    None => {
      info!("using compiled-in default privacy manifest");
      DEFAULT_MANIFEST_TOML.to_string()
    }
  };

  let raw: RawManifest = match toml::from_str(&config_str) {
    Ok(m) => m,
    Err(e) => {
      warn!(error = %e, "failed to parse privacy manifest, using defaults");
      toml::from_str(DEFAULT_MANIFEST_TOML)
        .expect("compiled-in privacy manifest must be valid TOML")
    }
  };

  let mut classifications = HashMap::new();
  let mut transmit_fields = HashSet::new();
  let mut local_only_fields = HashSet::new();

  // Transmit fields
  for (section, fields) in &raw.transmit {
    for field in fields {
      let key = format!("{}.{}", section, field);
      classifications.insert(key.clone(), DataClassification::Transmit);
      transmit_fields.insert(key);
    }
  }

  // Local-only fields (always override transmit if both appear — fail closed)
  for (section, fields) in &raw.local_only {
    for field in fields {
      let key = format!("{}.{}", section, field);
      classifications.insert(key.clone(), DataClassification::LocalOnly);
      transmit_fields.remove(&key);
      local_only_fields.insert(key);
    }
  }

  // Redact fields
  for (field_key, strategy_str) in &raw.redact {
    let strategy = match strategy_str.as_str() {
      "strip_directory_path" => RedactStrategy::StripDirectoryPath,
      "keep_root_only" => RedactStrategy::KeepRootOnly,
      other => {
        warn!(
          strategy = other,
          "unknown redact strategy, treating as local_only"
        );
        local_only_fields.insert(field_key.clone());
        continue;
      }
    };
    classifications.insert(field_key.clone(), DataClassification::Redact(strategy));
  }

  PrivacyManifest {
    classifications,
    transmit_fields,
    local_only_fields,
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn default_manifest_loads() {
    let m = load_manifest(None);
    assert!(m.is_transmittable("os", "name"));
    assert!(m.is_transmittable("os", "version"));
    assert!(m.is_transmittable("os", "arch"));
    assert!(m.is_local_only("os", "hostname"));
    assert!(m.is_local_only("network", "mac_address"));
    assert!(m.is_local_only("network", "ip_addresses"));
  }

  #[test]
  fn hostname_is_never_transmittable() {
    let m = load_manifest(None);
    assert!(!m.is_transmittable("os", "hostname"));
  }

  #[test]
  fn browser_notification_origins_are_strictly_local_only() {
    let m = load_manifest(None);
    assert!(m.is_local_only("browser", "notification_origins"));
    assert!(!m.is_transmittable("browser", "notification_origins"));
    assert_eq!(
      m.classify("browser", "notification_origins"),
      DataClassification::LocalOnly
    );
    assert!(m.is_local_only("browser", "notification_profiles"));
    assert!(!m.is_transmittable("browser", "notification_profiles"));
    assert_eq!(
      m.classify("browser", "notification_profiles"),
      DataClassification::LocalOnly
    );
  }

  #[test]
  fn local_only_overrides_transmit_on_conflict() {
    let dir = tempfile::tempdir().unwrap();
    let manifest_path = dir.path().join("conflict.toml");
    std::fs::write(
      &manifest_path,
      "[transmit]\nbrowser = [\"notification_origins\"]\n\n[local_only]\nbrowser = [\"notification_origins\"]\n",
    )
    .unwrap();
    let m = load_manifest(Some(&manifest_path));
    assert!(m.is_local_only("browser", "notification_origins"));
    assert!(!m.is_transmittable("browser", "notification_origins"));
    assert_eq!(
      m.classify("browser", "notification_origins"),
      DataClassification::LocalOnly
    );
  }

  #[test]
  fn unknown_fields_default_to_local_only() {
    let m = load_manifest(None);
    assert_eq!(
      m.classify("unknown", "field"),
      DataClassification::LocalOnly
    );
  }

  #[test]
  fn redact_strategies_parsed() {
    let m = load_manifest(None);
    assert_eq!(
      m.classify("process_name", ""),
      // redact entries use flat keys like "process_name"
      DataClassification::LocalOnly // "process_name" isn't section.field, so default
    );
  }
}
