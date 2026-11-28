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

/// Maximum allowed manifest JSON payload size (2 MiB) to prevent OOM DoS (#189).
const MAX_MANIFEST_BYTES: usize = 2 * 1024 * 1024;

/// Allowed download/manifest hosts for official JustFixIt infrastructure (#189).
/// Prevents SSRF or redirection to arbitrary attacker origins.
pub fn is_allowed_host(host: &str) -> bool {
  let host = host.to_ascii_lowercase();
  if host == "justfixit.ai" {
    return true;
  }
  if let Some(sub) = host.strip_suffix(".justfixit.ai") {
    return !sub.is_empty()
      && !sub.starts_with('.')
      && !sub.ends_with('.')
      && !sub.contains("..")
      && sub
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
  }
  false
}

/// Validate that `raw` is a syntactically valid `https://` URL targeting an
/// allowed JustFixIt host on the default HTTPS port without embedded credentials (#189).
pub fn validate_trusted_https_url(raw: &str) -> Result<reqwest::Url, String> {
  let trimmed = raw.trim();
  let parsed = reqwest::Url::parse(trimmed).map_err(|e| format!("invalid URL '{trimmed}': {e}"))?;
  if parsed.scheme() != "https" {
    return Err(format!("non-HTTPS URL rejected: {trimmed}"));
  }
  if !parsed.username().is_empty() || parsed.password().is_some() {
    return Err(format!("URL with embedded credentials rejected: {trimmed}"));
  }
  if parsed.port().is_some_and(|p| p != 443) {
    return Err(format!("non-standard HTTPS port rejected: {trimmed}"));
  }
  let host = parsed
    .host_str()
    .ok_or_else(|| format!("URL missing host: {trimmed}"))?;
  if !is_allowed_host(host) {
    return Err(format!("untrusted download/manifest host rejected: {host}"));
  }
  Ok(parsed)
}

/// Parse an `https://` URL override from an env value (debug/test builds only).
/// Anything else (unset, blank, `http://`, embedded credentials, untrusted host,
/// garbage) is ignored.
pub fn https_override(raw: Option<&str>) -> Option<String> {
  let v = raw?.trim();
  validate_trusted_https_url(v).ok().map(|u| u.to_string())
}

/// The manifest URL to fetch.
///
/// In release builds (#189), [`MANIFEST_URL_ENV`] is ignored (logged at warn if set)
/// so an untrusted environment variable cannot redirect manifest discovery.
/// In debug builds, [`MANIFEST_URL_ENV`] is honored only when it passes
/// [`validate_trusted_https_url`].
pub fn manifest_url() -> String {
  #[cfg(debug_assertions)]
  {
    if let Some(url) = https_override(std::env::var(MANIFEST_URL_ENV).ok().as_deref()) {
      log::warn!("[manifest] {MANIFEST_URL_ENV} override in effect (debug build): {url}");
      return url;
    }
  }
  #[cfg(not(debug_assertions))]
  {
    if std::env::var_os(MANIFEST_URL_ENV).is_some() {
      log::warn!("[manifest] ignoring {MANIFEST_URL_ENV} override in release build");
    }
  }
  MANIFEST_URL.to_string()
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
  #[error("Manifest validation failed: {0}")]
  Validation(String),
}

/// Validate manifest URLs and enforce HTTPS + trusted host allowlist (#189).
pub fn validate_manifest(manifest: &Manifest) -> Result<(), ManifestError> {
  validate_trusted_https_url(&manifest.update_url).map_err(ManifestError::Validation)?;
  validate_trusted_https_url(&manifest.api.repair_api)
    .map_err(|e| ManifestError::Validation(format!("api.repair_api: {e}")))?;
  validate_trusted_https_url(&manifest.api.downloads_cdn)
    .map_err(|e| ManifestError::Validation(format!("api.downloads_cdn: {e}")))?;
  validate_trusted_https_url(&manifest.components.catalog.url)
    .map_err(ManifestError::Validation)?;
  for (plat, dl) in &manifest.components.agent.platforms {
    validate_trusted_https_url(&dl.url)
      .map_err(|e| ManifestError::Validation(format!("agent platform {plat}: {e}")))?;
  }
  for (id, model) in &manifest.components.models {
    validate_trusted_https_url(&model.url)
      .map_err(|e| ManifestError::Validation(format!("model {id}: {e}")))?;
  }
  Ok(())
}

/// Build a hardened HTTPS-only reqwest client with timeouts and bounded redirects (#189).
pub fn build_hardened_client(timeout_secs: u64) -> Result<reqwest::Client, reqwest::Error> {
  reqwest::Client::builder()
    .https_only(true)
    .connect_timeout(std::time::Duration::from_secs(10))
    .timeout(std::time::Duration::from_secs(timeout_secs))
    .redirect(reqwest::redirect::Policy::custom(|attempt| {
      if attempt.previous().len() >= 5 {
        attempt.error("too many redirects")
      } else if validate_trusted_https_url(attempt.url().as_str()).is_err() {
        attempt.error("redirect to untrusted or non-HTTPS host blocked")
      } else {
        attempt.follow()
      }
    }))
    .build()
}

fn cache_path() -> PathBuf {
  crate::platform::justfixit_dir()
    .join("cache")
    .join("manifest.json")
}

pub async fn fetch_manifest() -> Result<Manifest, ManifestError> {
  let url = manifest_url();
  validate_trusted_https_url(&url).map_err(ManifestError::Validation)?;
  let client = build_hardened_client(15)?;
  let resp = client.get(&url).send().await?.error_for_status()?;
  if resp
    .content_length()
    .is_some_and(|len| len > MAX_MANIFEST_BYTES as u64)
  {
    return Err(ManifestError::Validation(
      "manifest exceeds maximum allowed size".into(),
    ));
  }
  use futures_util::StreamExt;
  let mut stream = resp.bytes_stream();
  let mut buf = Vec::new();
  while let Some(chunk) = stream.next().await {
    let chunk = chunk?;
    if buf.len().saturating_add(chunk.len()) > MAX_MANIFEST_BYTES {
      return Err(ManifestError::Validation(
        "manifest stream exceeded maximum allowed size".into(),
      ));
    }
    buf.extend_from_slice(&chunk);
  }
  let manifest: Manifest = serde_json::from_slice(&buf)?;
  validate_manifest(&manifest)?;
  Ok(manifest)
}

pub fn load_cached_manifest() -> Result<Manifest, ManifestError> {
  let path = cache_path();
  let meta = match std::fs::symlink_metadata(&path) {
    Ok(m) => m,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
      return Err(ManifestError::NoCachedManifest);
    }
    Err(e) => return Err(ManifestError::Io(e)),
  };
  if meta.file_type().is_symlink()
    || !meta.file_type().is_file()
    || meta.len() > MAX_MANIFEST_BYTES as u64
  {
    return Err(ManifestError::Validation(
      "cached manifest is not a regular file or exceeds size limit".into(),
    ));
  }
  use std::io::Read;
  let file = std::fs::File::open(&path)?;
  let mut buf = Vec::new();
  file
    .take((MAX_MANIFEST_BYTES as u64).saturating_add(1))
    .read_to_end(&mut buf)?;
  if buf.len() > MAX_MANIFEST_BYTES {
    return Err(ManifestError::Validation(
      "cached manifest exceeded maximum allowed size".into(),
    ));
  }
  let manifest: Manifest = serde_json::from_slice(&buf)?;
  validate_manifest(&manifest)?;
  Ok(manifest)
}

pub fn cache_manifest(manifest: &Manifest) -> Result<(), ManifestError> {
  let path = cache_path();
  let parent = path
    .parent()
    .ok_or_else(|| ManifestError::Validation("invalid manifest cache path".into()))?;
  std::fs::create_dir_all(parent)?;
  let data = serde_json::to_string_pretty(manifest)?;
  let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
  use std::io::Write;
  tmp.write_all(data.as_bytes())?;
  tmp.flush()?;
  tmp.persist(&path).map_err(|e| ManifestError::Io(e.error))?;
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
    assert_eq!(https_override(Some("https://evil.test/m.json")), None);
    assert_eq!(https_override(Some("https://notjustfixit.ai/m.json")), None);
    assert_eq!(
      https_override(Some(
        "https://github.com/attacker/evil/releases/download/v1/m.json"
      )),
      None
    );
    assert_eq!(
      https_override(Some("https://objects.githubusercontent.com/attacker/file")),
      None
    );
    assert_eq!(https_override(Some("https://.justfixit.ai/m.json")), None);
    assert_eq!(
      https_override(Some("https://a..b.justfixit.ai/m.json")),
      None
    );
    assert_eq!(
      https_override(Some("https://justfixit.ai:8443/m.json")),
      None
    );
    assert_eq!(
      https_override(Some("https://user:pass@justfixit.ai/m.json")),
      None
    );
    assert_eq!(https_override(Some("file:///tmp/m.json")), None);
  }

  #[test]
  fn sec189_validate_manifest_rejects_untrusted_urls() {
    let mut manifest: Manifest = serde_json::from_str(sample_manifest_json()).unwrap();
    assert!(validate_manifest(&manifest).is_ok());

    manifest.update_url = "https://attacker.example/update".into();
    assert!(validate_manifest(&manifest).is_err());

    let mut manifest_gh: Manifest = serde_json::from_str(sample_manifest_json()).unwrap();
    manifest_gh.update_url = "https://github.com/attacker/evil/releases/download/v1/a.dmg".into();
    assert!(validate_manifest(&manifest_gh).is_err());

    let mut manifest2: Manifest = serde_json::from_str(sample_manifest_json()).unwrap();
    manifest2.components.catalog.url = "http://downloads.justfixit.ai/catalog/latest.json".into();
    assert!(validate_manifest(&manifest2).is_err());

    let mut manifest3: Manifest = serde_json::from_str(sample_manifest_json()).unwrap();
    manifest3.api.repair_api = "https://evil.example/api".into();
    assert!(validate_manifest(&manifest3).is_err());

    let mut manifest4: Manifest = serde_json::from_str(sample_manifest_json()).unwrap();
    manifest4.api.downloads_cdn = "http://downloads.justfixit.ai".into();
    assert!(validate_manifest(&manifest4).is_err());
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
