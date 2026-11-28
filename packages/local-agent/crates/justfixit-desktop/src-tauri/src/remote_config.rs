//! Remote configuration fetcher for the desktop app.
//!
//! On startup, fetches `https://api.justfixit.ai/config/desktop.json` for
//! feature flags, minimum version (force-update), announcement banners,
//! and AI model preferences. Falls back to bundled defaults when offline.
//! Caches with 1hr TTL.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::RwLock;

const REMOTE_CONFIG_URL: &str = "https://api.justfixit.ai/config/desktop.json";
const CACHE_TTL_SECS: u64 = 3600; // 1 hour
/// Cap remote config payload size (256 KiB) to prevent OOM DoS (#194).
const MAX_REMOTE_CONFIG_BYTES: usize = 256 * 1024;

/// Remote configuration for the desktop app.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteConfig {
  /// Feature flags (key-value pairs).
  #[serde(default)]
  pub feature_flags: std::collections::HashMap<String, bool>,
  /// Minimum supported version. Versions below this show a force-update prompt.
  #[serde(default)]
  pub min_version: Option<String>,
  /// Announcement banner to display in the app (if any).
  #[serde(default)]
  pub announcement: Option<Announcement>,
  /// AI model preferences from the server.
  #[serde(default)]
  pub ai_model_preferences: AiModelPreferences,
  /// Scan interval in seconds (default 86400 = 24h).
  #[serde(default = "default_scan_interval")]
  pub scan_interval_secs: u64,
}

fn default_scan_interval() -> u64 {
  86400
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Announcement {
  /// The announcement message.
  pub message: String,
  /// Optional link URL.
  #[serde(default)]
  pub link: Option<String>,
  /// Announcement level: "info", "warning", "critical".
  #[serde(default = "default_level")]
  pub level: String,
}

fn default_level() -> String {
  "info".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiModelPreferences {
  /// Preferred local model name.
  #[serde(default = "default_local_model")]
  pub local_model: String,
  /// Whether to prefer local over cloud.
  #[serde(default = "default_true")]
  pub prefer_local: bool,
}

fn default_local_model() -> String {
  "qwen3.5:0.8b".into()
}

fn default_true() -> bool {
  true
}

impl Default for AiModelPreferences {
  fn default() -> Self {
    Self {
      local_model: default_local_model(),
      prefer_local: true,
    }
  }
}

impl Default for RemoteConfig {
  fn default() -> Self {
    Self {
      feature_flags: std::collections::HashMap::new(),
      min_version: None,
      announcement: None,
      ai_model_preferences: AiModelPreferences::default(),
      scan_interval_secs: default_scan_interval(),
    }
  }
}

struct CachedConfig {
  config: RemoteConfig,
  fetched_at: std::time::Instant,
}

/// Manages remote config fetching, caching, and fallback.
pub struct RemoteConfigManager {
  cache: Arc<RwLock<Option<CachedConfig>>>,
  cache_path: Option<PathBuf>,
}

impl RemoteConfigManager {
  pub fn new() -> Self {
    let cache_path =
      dirs::home_dir().map(|h| h.join(".justfixit").join("remote-config-cache.json"));
    Self {
      cache: Arc::new(RwLock::new(None)),
      cache_path,
    }
  }

  /// Sanitize untrusted remote config fields before exposing them to the UI (#194).
  fn sanitize_config(mut config: RemoteConfig) -> RemoteConfig {
    if let Some(ref mut ann) = config.announcement {
      if let Some(ref link) = ann.link {
        match crate::manifest::validate_trusted_https_url(link) {
          Ok(parsed) => ann.link = Some(parsed.to_string()),
          Err(_) => {
            log::warn!("[remote-config] stripped untrusted announcement link");
            ann.link = None;
          }
        }
      }
    }
    config
  }

  /// Get the current config. Returns cached if fresh, otherwise fetches.
  pub async fn get_config(&self) -> RemoteConfig {
    // Check in-memory cache
    {
      let guard = self.cache.read().await;
      if let Some(cached) = guard.as_ref() {
        if cached.fetched_at.elapsed().as_secs() < CACHE_TTL_SECS {
          return cached.config.clone();
        }
      }
    }

    // Try to fetch fresh config
    match self.fetch_remote().await {
      Ok(config) => {
        // Save to disk cache
        self.save_disk_cache(&config);
        // Update in-memory cache
        let mut guard = self.cache.write().await;
        *guard = Some(CachedConfig {
          config: config.clone(),
          fetched_at: std::time::Instant::now(),
        });
        config
      }
      Err(e) => {
        eprintln!("[remote-config] fetch failed: {e}, falling back");
        // Try disk cache
        if let Some(config) = self.load_disk_cache() {
          let mut guard = self.cache.write().await;
          *guard = Some(CachedConfig {
            config: config.clone(),
            fetched_at: std::time::Instant::now(),
          });
          return config;
        }
        // Final fallback: bundled defaults
        RemoteConfig::default()
      }
    }
  }

  /// Check if the current app version is below min_version.
  pub fn needs_update(&self, current_version: &str, config: &RemoteConfig) -> bool {
    if let Some(ref min) = config.min_version {
      version_lt(current_version, min)
    } else {
      false
    }
  }

  /// Check if a feature flag is enabled.
  pub fn is_feature_enabled(config: &RemoteConfig, flag: &str) -> bool {
    config.feature_flags.get(flag).copied().unwrap_or(false)
  }

  async fn fetch_remote(&self) -> Result<RemoteConfig, String> {
    use futures_util::StreamExt;

    let client =
      crate::manifest::build_hardened_client(10).map_err(|e| e.without_url().to_string())?;

    let resp = client
      .get(REMOTE_CONFIG_URL)
      .header(
        "User-Agent",
        format!("JustFixIt-Desktop/{}", env!("CARGO_PKG_VERSION")),
      )
      .send()
      .await
      .map_err(|e| e.without_url().to_string())?;

    if !resp.status().is_success() {
      return Err(format!("HTTP {}", resp.status()));
    }

    if let Some(len) = resp.content_length() {
      if len > MAX_REMOTE_CONFIG_BYTES as u64 {
        return Err(format!(
          "remote config exceeds {MAX_REMOTE_CONFIG_BYTES} bytes"
        ));
      }
    }

    let mut body = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
      let chunk = chunk.map_err(|e| e.without_url().to_string())?;
      if body.len().saturating_add(chunk.len()) > MAX_REMOTE_CONFIG_BYTES {
        return Err(format!(
          "remote config exceeds {MAX_REMOTE_CONFIG_BYTES} bytes"
        ));
      }
      body.extend_from_slice(&chunk);
    }

    let config: RemoteConfig = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    Ok(Self::sanitize_config(config))
  }

  fn save_disk_cache(&self, config: &RemoteConfig) {
    let Some(ref cache_path) = self.cache_path else {
      return;
    };
    if let Ok(json) = serde_json::to_string_pretty(config) {
      if let Some(parent) = cache_path.parent() {
        let _ = crate::logging::ensure_private_dir(parent);
      }
      // Refuse to overwrite a symlink at cache_path.
      if let Ok(meta) = std::fs::symlink_metadata(cache_path) {
        if meta.file_type().is_symlink() {
          log::warn!("[remote-config] refusing to overwrite symlink cache file");
          return;
        }
      }
      let _ = crate::logging::write_private_atomic(cache_path, json.as_bytes());
    }
  }

  fn load_disk_cache(&self) -> Option<RemoteConfig> {
    let cache_path = self.cache_path.as_ref()?;
    let data =
      crate::logging::read_private_string(cache_path, MAX_REMOTE_CONFIG_BYTES as u64).ok()?;
    let config: RemoteConfig = serde_json::from_str(&data).ok()?;
    Some(Self::sanitize_config(config))
  }
}

/// Simple semver less-than comparison (handles "x.y.z" format).
fn version_lt(current: &str, required: &str) -> bool {
  let parse =
    |v: &str| -> Vec<u32> { v.split('.').filter_map(|p| p.parse::<u32>().ok()).collect() };
  let c = parse(current);
  let r = parse(required);

  for i in 0..3 {
    let cv = c.get(i).copied().unwrap_or(0);
    let rv = r.get(i).copied().unwrap_or(0);
    if cv < rv {
      return true;
    }
    if cv > rv {
      return false;
    }
  }
  false
}

/// Tauri command: fetch the remote config (cached with 1hr TTL).
#[tauri::command]
pub async fn get_remote_config(
  state: tauri::State<'_, RemoteConfigManager>,
) -> Result<RemoteConfig, String> {
  Ok(state.get_config().await)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn default_config_is_valid() {
    let config = RemoteConfig::default();
    assert!(config.feature_flags.is_empty());
    assert!(config.min_version.is_none());
    assert!(config.announcement.is_none());
    assert!(config.ai_model_preferences.prefer_local);
    assert_eq!(config.scan_interval_secs, 86400);
  }

  #[test]
  fn version_comparison() {
    assert!(version_lt("0.1.0", "0.2.0"));
    assert!(version_lt("0.1.0", "1.0.0"));
    assert!(!version_lt("0.2.0", "0.1.0"));
    assert!(!version_lt("1.0.0", "1.0.0"));
    assert!(version_lt("0.1.9", "0.2.0"));
  }

  #[test]
  fn feature_flag_check() {
    let mut config = RemoteConfig::default();
    config.feature_flags.insert("dark_mode".into(), true);
    config.feature_flags.insert("beta_scan".into(), false);

    assert!(RemoteConfigManager::is_feature_enabled(
      &config,
      "dark_mode"
    ));
    assert!(!RemoteConfigManager::is_feature_enabled(
      &config,
      "beta_scan"
    ));
    assert!(!RemoteConfigManager::is_feature_enabled(
      &config,
      "nonexistent"
    ));
  }

  #[test]
  fn deserialize_partial_config() {
    let json = r#"{"feature_flags": {"test": true}}"#;
    let config: RemoteConfig = serde_json::from_str(json).unwrap();
    assert!(config.feature_flags.get("test").copied().unwrap_or(false));
    assert!(config.min_version.is_none());
    assert_eq!(config.scan_interval_secs, 86400);
  }
}
