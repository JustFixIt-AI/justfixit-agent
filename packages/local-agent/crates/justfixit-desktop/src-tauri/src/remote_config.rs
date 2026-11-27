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
  cache_path: PathBuf,
}

impl RemoteConfigManager {
  pub fn new() -> Self {
    let home = dirs::home_dir().unwrap_or_else(|| "/tmp".into());
    let cache_path = home.join(".justfixit").join("remote-config-cache.json");
    Self {
      cache: Arc::new(RwLock::new(None)),
      cache_path,
    }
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
    let client = reqwest::Client::builder()
      .timeout(std::time::Duration::from_secs(10))
      .build()
      .map_err(|e| e.to_string())?;

    let resp = client
      .get(REMOTE_CONFIG_URL)
      .header(
        "User-Agent",
        format!("JustFixIt-Desktop/{}", env!("CARGO_PKG_VERSION")),
      )
      .send()
      .await
      .map_err(|e| e.to_string())?;

    if !resp.status().is_success() {
      return Err(format!("HTTP {}", resp.status()));
    }

    let config: RemoteConfig = resp.json().await.map_err(|e| e.to_string())?;
    Ok(config)
  }

  fn save_disk_cache(&self, config: &RemoteConfig) {
    if let Ok(json) = serde_json::to_string_pretty(config) {
      if let Some(parent) = self.cache_path.parent() {
        let _ = std::fs::create_dir_all(parent);
      }
      let _ = std::fs::write(&self.cache_path, json);
    }
  }

  fn load_disk_cache(&self) -> Option<RemoteConfig> {
    let data = std::fs::read_to_string(&self.cache_path).ok()?;
    serde_json::from_str(&data).ok()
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
