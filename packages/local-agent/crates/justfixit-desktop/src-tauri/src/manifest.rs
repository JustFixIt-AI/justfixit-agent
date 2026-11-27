use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;

pub const MANIFEST_URL: &str = "https://justfixit.ai/downloads/manifest.json";

/// QA/staging override for the bootstrap manifest URL (0.1.3+). Lets a test
/// install read a staged manifest (e.g. `releases/0.1.3-test/manifest.json`)
/// without touching the live one. Safe to expose: every artifact the manifest
/// names is still sha256- and Ed25519-checked against the built-in keys, so a
/// different manifest can't make the app run anything we didn't sign.
pub const MANIFEST_URL_ENV: &str = "JUSTFIXIT_MANIFEST_URL";

/// Parse an `https://` URL override from an env value. Anything else
/// (unset, blank, `http://`, garbage) is ignored.
pub fn https_override(raw: Option<&str>) -> Option<String> {
  let v = raw?.trim();
  (v.starts_with("https://") && v.len() > "https://".len()).then(|| v.to_string())
}

/// The manifest URL to fetch: [`MANIFEST_URL_ENV`] if it is a valid https URL,
/// otherwise [`MANIFEST_URL`].
pub fn manifest_url() -> String {
  match https_override(std::env::var(MANIFEST_URL_ENV).ok().as_deref()) {
    Some(url) => {
      log::warn!("[manifest] {MANIFEST_URL_ENV} override in effect: {url}");
      url
    }
    None => MANIFEST_URL.to_string(),
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
  pub schema_version: u32,
  pub version: String,
  pub minimum_shell_version: String,
  pub update_url: String,
  pub components: Components,
  pub api: ApiConfig,
  pub features: Features,
  pub messages: Messages,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Components {
  pub agent: AgentComponent,
  pub models: HashMap<String, ModelComponent>,
  pub catalog: CatalogComponent,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentComponent {
  pub version: String,
  pub platforms: HashMap<String, ComponentDownload>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComponentDownload {
  pub url: String,
  pub sha256: String,
  pub ed25519_sig: String,
  pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelComponent {
  pub id: String,
  pub url: String,
  pub sha256: String,
  pub ed25519_sig: String,
  pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogComponent {
  pub version: String,
  pub url: String,
  pub sha256: String,
  pub ed25519_sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiConfig {
  pub repair_api: String,
  pub downloads_cdn: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Features {
  pub local_llm_enabled: bool,
  pub cloud_diagnosis_enabled: bool,
  pub auto_fix_enabled: bool,
  pub kill_switch: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Messages {
  pub maintenance: Option<String>,
  pub update_required: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
  #[error("HTTP request failed: {0}")]
  Http(#[from] reqwest::Error),
  #[error("JSON parse failed: {0}")]
  Json(#[from] serde_json::Error),
  #[error("IO error: {0}")]
  Io(#[from] std::io::Error),
  #[error("No cached manifest available")]
  NoCachedManifest,
}

fn cache_path() -> PathBuf {
  crate::platform::justfixit_dir()
    .join("cache")
    .join("manifest.json")
}

pub async fn fetch_manifest() -> Result<Manifest, ManifestError> {
  let client = reqwest::Client::builder()
    .timeout(std::time::Duration::from_secs(10))
    .build()?;
  let resp = client
    .get(manifest_url())
    .send()
    .await?
    .error_for_status()?;
  let manifest: Manifest = resp.json().await?;
  Ok(manifest)
}

pub fn load_cached_manifest() -> Result<Manifest, ManifestError> {
  let path = cache_path();
  if !path.exists() {
    return Err(ManifestError::NoCachedManifest);
  }
  let data = std::fs::read_to_string(&path)?;
  let manifest: Manifest = serde_json::from_str(&data)?;
  Ok(manifest)
}

pub fn cache_manifest(manifest: &Manifest) -> Result<(), ManifestError> {
  let path = cache_path();
  if let Some(parent) = path.parent() {
    std::fs::create_dir_all(parent)?;
  }
  let data = serde_json::to_string_pretty(manifest)?;
  std::fs::write(&path, data)?;
  Ok(())
}

pub async fn fetch_or_cached() -> Result<Manifest, ManifestError> {
  match fetch_manifest().await {
    Ok(manifest) => {
      let _ = cache_manifest(&manifest);
      Ok(manifest)
    }
    Err(_) => load_cached_manifest(),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn https_override_accepts_only_https() {
    assert_eq!(
      https_override(Some(
        " https://updates.justfixit.ai/releases/0.1.3-test/manifest.json "
      )),
      Some("https://updates.justfixit.ai/releases/0.1.3-test/manifest.json".to_string())
    );
    assert_eq!(https_override(None), None);
    assert_eq!(https_override(Some("")), None);
    assert_eq!(https_override(Some("https://")), None);
    assert_eq!(https_override(Some("http://evil.test/m.json")), None);
    assert_eq!(https_override(Some("file:///tmp/m.json")), None);
  }

  fn sample_manifest_json() -> &'static str {
    r#"{
            "schema_version": 1,
            "version": "0.1.0",
            "minimum_shell_version": "0.1.0",
            "update_url": "https://downloads.justfixit.ai/update",
            "components": {
                "agent": {
                    "version": "0.1.0",
                    "platforms": {
                        "macos-arm64": {
                            "url": "https://downloads.justfixit.ai/agent/macos-arm64/0.1.0",
                            "sha256": "abc123",
                            "ed25519_sig": "sig123",
                            "size_bytes": 10485760
                        }
                    }
                },
                "models": {
                    "qwen-3b": {
                        "id": "qwen-3b",
                        "url": "https://downloads.justfixit.ai/models/qwen-3b.gguf",
                        "sha256": "def456",
                        "ed25519_sig": "sig456",
                        "size_bytes": 2147483648
                    }
                },
                "catalog": {
                    "version": "2025.03.01",
                    "url": "https://downloads.justfixit.ai/catalog/latest.json",
                    "sha256": "ghi789",
                    "ed25519_sig": "sig789"
                }
            },
            "api": {
                "repair_api": "https://api.justfixit.ai",
                "downloads_cdn": "https://downloads.justfixit.ai"
            },
            "features": {
                "local_llm_enabled": true,
                "cloud_diagnosis_enabled": true,
                "auto_fix_enabled": false,
                "kill_switch": false
            },
            "messages": {
                "maintenance": null,
                "update_required": null
            }
        }"#
  }

  #[test]
  fn test_manifest_deserialize() {
    let manifest: Manifest = serde_json::from_str(sample_manifest_json()).unwrap();
    assert_eq!(manifest.schema_version, 1);
    assert_eq!(manifest.version, "0.1.0");
    assert_eq!(manifest.components.agent.version, "0.1.0");
    assert!(manifest
      .components
      .agent
      .platforms
      .contains_key("macos-arm64"));
    assert!(manifest.components.models.contains_key("qwen-3b"));
    assert_eq!(manifest.components.catalog.version, "2025.03.01");
    assert!(manifest.features.local_llm_enabled);
    assert!(!manifest.features.kill_switch);
    assert!(manifest.messages.maintenance.is_none());
  }

  #[test]
  fn test_manifest_roundtrip() {
    let manifest: Manifest = serde_json::from_str(sample_manifest_json()).unwrap();
    let serialized = serde_json::to_string(&manifest).unwrap();
    let deserialized: Manifest = serde_json::from_str(&serialized).unwrap();
    assert_eq!(deserialized.version, manifest.version);
    assert_eq!(deserialized.schema_version, manifest.schema_version);
  }
}
