use serde::{Deserialize, Serialize};
use tracing::{debug, error, info, warn};

use crate::cloud::CloudRagClient;
use crate::error::{RagError, Result};
use crate::types::FixDocument;

/// Cloud corpus sync manifest — describes available updates.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncManifest {
  pub version: String,
  pub last_sync: String,
  pub doc_count: u64,
  pub delta_available: bool,
  pub delta_size_bytes: u64,
}

/// Statistics from a sync operation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SyncStats {
  pub docs_added: u32,
  pub docs_updated: u32,
  pub docs_demoted: u32,
  pub sync_duration_ms: u64,
}

/// An emerging widespread issue detected from the global corpus feed.
/// Per D-19/D-20: proactive monitoring pushes fixes for widespread problems.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmergingIssue {
  pub issue_id: String,
  pub description: String,
  pub affected_platforms: Vec<String>,
  pub fix_package_id: Option<String>,
  pub severity: String,
  pub first_seen: String,
  pub affected_count: u64,
}

/// Configuration for the sync client.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncConfig {
  /// Base URL for the justfixit corpus sync API.
  pub api_base_url: String,
  /// Interval between sync polls in seconds. Default: 300 (5 minutes per D-18).
  pub sync_interval_secs: u64,
  /// Maximum delta size to download (bytes). Default: 50MB.
  pub max_delta_bytes: u64,
  /// Whether to check for emerging issues during sync.
  pub check_emerging_issues: bool,
}

impl Default for SyncConfig {
  fn default() -> Self {
    Self {
      api_base_url: "https://api.justfixit.ai/v1/corpus".into(),
      sync_interval_secs: 300,
      max_delta_bytes: 50 * 1024 * 1024,
      check_emerging_issues: true,
    }
  }
}

/// Client for syncing cloud corpus updates to the local SQLite database.
/// Per D-17 through D-21: CrowdStrike-style update model.
///
/// Protocol:
/// 1. Poll cloud manifest endpoint every `sync_interval_secs`
/// 2. If `delta_available`, download changed documents since `last_sync`
/// 3. Insert/update into local corpus via `CorpusBuilder`
/// 4. Update local sync manifest
/// 5. Check for emerging issues (separate endpoint for D-20 push notifications)
#[derive(Debug)]
pub struct CorpusSyncClient {
  cloud: CloudRagClient,
  sync_config: SyncConfig,
  http: reqwest::Client,
  last_sync_version: Option<String>,
}

impl CorpusSyncClient {
  pub fn new(cloud: CloudRagClient, sync_config: SyncConfig) -> Self {
    let http = reqwest::Client::builder()
      .timeout(std::time::Duration::from_secs(60))
      .build()
      .unwrap_or_default();

    Self {
      cloud,
      sync_config,
      http,
      last_sync_version: None,
    }
  }

  /// Access the underlying cloud client.
  #[must_use]
  pub const fn cloud_client(&self) -> &CloudRagClient {
    &self.cloud
  }

  /// Access the sync configuration.
  #[must_use]
  pub const fn config(&self) -> &SyncConfig {
    &self.sync_config
  }

  /// Check cloud for new corpus updates since last sync.
  /// Returns `None` if no updates are available.
  pub async fn check_for_updates(&self) -> Result<Option<SyncManifest>> {
    if !self.cloud.is_enabled() {
      return Err(RagError::CloudDisabled);
    }

    let url = format!("{}/manifest", self.sync_config.api_base_url);

    let mut request = self.http.get(&url);

    if let Some(ref key) = self.cloud.config().api_key {
      request = request.bearer_auth(key);
    }

    if let Some(ref version) = self.last_sync_version {
      request = request.query(&[("since_version", version.as_str())]);
    }

    debug!(url = %url, "Checking for corpus updates");

    let response = request.send().await?;

    if !response.status().is_success() {
      let status = response.status();
      let body = response.text().await.unwrap_or_else(|_| "no body".into());
      warn!(status = %status, "Failed to check for corpus updates");
      return Err(RagError::CloudApi(format!(
        "Manifest check failed {status}: {body}"
      )));
    }

    let manifest: SyncManifest = response.json().await?;

    if manifest.delta_available {
      Ok(Some(manifest))
    } else {
      debug!("No corpus updates available");
      Ok(None)
    }
  }

  /// Download and apply delta updates to local corpus.
  /// Per D-18: syncs every few minutes (not daily).
  ///
  /// Returns statistics about what was synced. The caller is responsible
  /// for passing the documents to a `CorpusBuilder` for local insertion.
  pub async fn download_delta(&mut self) -> Result<(Vec<SyncDocument>, SyncStats)> {
    if !self.cloud.is_enabled() {
      return Err(RagError::CloudDisabled);
    }

    let start = std::time::Instant::now();

    let manifest = self
      .check_for_updates()
      .await?
      .ok_or_else(|| RagError::Sync("No updates available".into()))?;

    if manifest.delta_size_bytes > self.sync_config.max_delta_bytes {
      return Err(RagError::Sync(format!(
        "Delta too large: {} bytes (max: {})",
        manifest.delta_size_bytes, self.sync_config.max_delta_bytes,
      )));
    }

    let url = format!("{}/delta", self.sync_config.api_base_url);

    let mut request = self.http.get(&url);

    if let Some(ref key) = self.cloud.config().api_key {
      request = request.bearer_auth(key);
    }

    if let Some(ref version) = self.last_sync_version {
      request = request.query(&[("since_version", version.as_str())]);
    }

    let response = request.send().await?;

    if !response.status().is_success() {
      let status = response.status();
      let body = response.text().await.unwrap_or_else(|_| "no body".into());
      return Err(RagError::CloudApi(format!(
        "Delta download failed {status}: {body}"
      )));
    }

    let delta: DeltaResponse = response.json().await?;

    let stats = SyncStats {
      docs_added: delta.added.len().try_into().unwrap_or(u32::MAX),
      docs_updated: delta.updated.len().try_into().unwrap_or(u32::MAX),
      docs_demoted: delta.demoted.len().try_into().unwrap_or(u32::MAX),
      sync_duration_ms: start.elapsed().as_millis().try_into().unwrap_or(u64::MAX),
    };

    self.last_sync_version = Some(manifest.version);

    let mut documents = Vec::new();
    documents.extend(delta.added.into_iter().map(SyncDocument::Add));
    documents.extend(delta.updated.into_iter().map(SyncDocument::Update));
    documents.extend(delta.demoted.into_iter().map(SyncDocument::Demote));

    info!(
      added = stats.docs_added,
      updated = stats.docs_updated,
      demoted = stats.docs_demoted,
      duration_ms = stats.sync_duration_ms,
      "Corpus sync complete"
    );

    Ok((documents, stats))
  }

  /// Check global feed for emerging widespread issues.
  /// Per D-20: push fixes to all installations for widespread problems.
  pub async fn check_emerging_issues(&self) -> Result<Vec<EmergingIssue>> {
    if !self.cloud.is_enabled() {
      return Err(RagError::CloudDisabled);
    }

    if !self.sync_config.check_emerging_issues {
      return Ok(Vec::new());
    }

    let url = format!("{}/emerging-issues", self.sync_config.api_base_url);

    let mut request = self.http.get(&url);

    if let Some(ref key) = self.cloud.config().api_key {
      request = request.bearer_auth(key);
    }

    debug!(url = %url, "Checking for emerging issues");

    let response = request.send().await?;

    if !response.status().is_success() {
      let status = response.status();
      warn!(status = %status, "Failed to check emerging issues");
      return Ok(Vec::new());
    }

    let issues: EmergingIssuesResponse = response.json().await?;
    Ok(issues.issues)
  }

  /// Start background sync loop (runs every `sync_interval_secs`).
  /// Per D-19: "Just Keep It Fixed" proactive monitoring.
  ///
  /// This loop:
  /// 1. Checks for corpus delta updates
  /// 2. Checks for emerging issues
  /// 3. Sleeps for `sync_interval_secs`
  /// 4. Repeats until shutdown signal
  ///
  /// T-10-17 mitigation: exponential backoff on failures.
  pub async fn start_sync_loop(
    &mut self,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
  ) -> Result<()> {
    let interval = std::time::Duration::from_secs(self.sync_config.sync_interval_secs);
    let mut backoff_secs: u64 = 0;
    let max_backoff: u64 = 3600;

    info!(
      interval_secs = self.sync_config.sync_interval_secs,
      "Starting corpus sync loop"
    );

    loop {
      let wait_duration = if backoff_secs > 0 {
        std::time::Duration::from_secs(backoff_secs)
      } else {
        interval
      };

      tokio::select! {
          () = tokio::time::sleep(wait_duration) => {},
          result = shutdown.changed() => {
              if result.is_ok() && *shutdown.borrow() {
                  info!("Sync loop shutting down");
                  return Ok(());
              }
          }
      }

      match self.download_delta().await {
        Ok((_docs, stats)) => {
          backoff_secs = 0;
          debug!(
            added = stats.docs_added,
            updated = stats.docs_updated,
            "Sync cycle completed"
          );
        }
        Err(RagError::Sync(msg)) if msg.contains("No updates") => {
          backoff_secs = 0;
          debug!("No updates available");
        }
        Err(e) => {
          backoff_secs = if backoff_secs == 0 {
            30
          } else {
            (backoff_secs * 2).min(max_backoff)
          };
          error!(
              error = %e,
              next_retry_secs = backoff_secs,
              "Sync failed, backing off"
          );
        }
      }

      if self.sync_config.check_emerging_issues {
        match self.check_emerging_issues().await {
          Ok(issues) if !issues.is_empty() => {
            info!(count = issues.len(), "Emerging issues detected");
          }
          Ok(_) => {}
          Err(e) => {
            warn!(error = %e, "Failed to check emerging issues");
          }
        }
      }
    }
  }
}

/// A document received from a sync delta.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SyncDocument {
  Add(SyncFixPayload),
  Update(SyncFixPayload),
  Demote(String),
}

/// Payload for a fix document in a sync delta.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncFixPayload {
  pub id: String,
  pub name: String,
  pub description: String,
  pub category: String,
  pub platform: String,
  pub steps: String,
  pub risk_level: String,
  pub rollback: String,
  pub detection: String,
}

impl From<SyncFixPayload> for FixDocument {
  fn from(p: SyncFixPayload) -> Self {
    Self {
      id: p.id,
      name: p.name,
      description: p.description,
      category: p.category,
      platform: p.platform,
      steps: p.steps,
      risk_level: p.risk_level,
      rollback: p.rollback,
      detection: p.detection,
    }
  }
}

/// Wire format for delta responses from the sync API.
#[derive(Debug, Deserialize)]
struct DeltaResponse {
  #[serde(default)]
  added: Vec<SyncFixPayload>,
  #[serde(default)]
  updated: Vec<SyncFixPayload>,
  #[serde(default)]
  demoted: Vec<String>,
}

/// Wire format for emerging issues response.
#[derive(Debug, Deserialize)]
struct EmergingIssuesResponse {
  #[serde(default)]
  issues: Vec<EmergingIssue>,
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::cloud::CloudRagConfig;

  fn disabled_cloud_client() -> CloudRagClient {
    CloudRagClient::new(CloudRagConfig {
      project_id: "test-project".into(),
      region: "us-central1".into(),
      corpus_id: "test-corpus".into(),
      api_key: Some("test-key".into()),
      enabled: false,
    })
  }

  fn test_sync_config() -> SyncConfig {
    SyncConfig {
      api_base_url: "http://localhost:0/v1/corpus".into(),
      sync_interval_secs: 60,
      max_delta_bytes: 1024 * 1024,
      check_emerging_issues: true,
    }
  }

  #[test]
  fn sync_client_creation() {
    let client = CorpusSyncClient::new(disabled_cloud_client(), test_sync_config());
    assert!(!client.cloud_client().is_enabled());
    assert_eq!(client.config().sync_interval_secs, 60);
  }

  #[test]
  fn sync_config_default() {
    let config = SyncConfig::default();
    assert_eq!(config.sync_interval_secs, 300);
    assert!(config.check_emerging_issues);
    assert_eq!(config.api_base_url, "https://api.justfixit.ai/v1/corpus");
  }

  #[tokio::test]
  async fn sync_check_updates_disabled_returns_error() {
    let client = CorpusSyncClient::new(disabled_cloud_client(), test_sync_config());
    let result = client.check_for_updates().await;
    assert!(matches!(result, Err(RagError::CloudDisabled)));
  }

  #[tokio::test]
  async fn sync_download_delta_disabled_returns_error() {
    let mut client = CorpusSyncClient::new(disabled_cloud_client(), test_sync_config());
    let result = client.download_delta().await;
    assert!(matches!(result, Err(RagError::CloudDisabled)));
  }

  #[tokio::test]
  async fn sync_emerging_issues_disabled_returns_error() {
    let client = CorpusSyncClient::new(disabled_cloud_client(), test_sync_config());
    let result = client.check_emerging_issues().await;
    assert!(matches!(result, Err(RagError::CloudDisabled)));
  }

  #[tokio::test]
  async fn sync_emerging_issues_disabled_in_config() {
    let cloud = CloudRagClient::new(CloudRagConfig {
      project_id: "test".into(),
      region: "us-central1".into(),
      corpus_id: "test".into(),
      api_key: Some("key".into()),
      enabled: true,
    });
    let config = SyncConfig {
      check_emerging_issues: false,
      ..test_sync_config()
    };
    let client = CorpusSyncClient::new(cloud, config);
    let result = client.check_emerging_issues().await;
    assert!(result.is_ok());
    assert!(result.expect("ok").is_empty());
  }

  #[test]
  fn sync_manifest_deserializes() {
    let json = r#"{
            "version": "2026-04-13-001",
            "last_sync": "2026-04-13T00:00:00Z",
            "doc_count": 750,
            "delta_available": true,
            "delta_size_bytes": 12345
        }"#;
    let manifest: SyncManifest = serde_json::from_str(json).expect("parse");
    assert!(manifest.delta_available);
    assert_eq!(manifest.doc_count, 750);
    assert_eq!(manifest.version, "2026-04-13-001");
  }

  #[test]
  fn sync_fix_payload_converts_to_fix_document() {
    let payload = SyncFixPayload {
      id: "fix-cloud-dns".into(),
      name: "Cloud DNS Fix".into(),
      description: "Fix from cloud".into(),
      category: "network".into(),
      platform: "macos".into(),
      steps: "sudo flush dns".into(),
      risk_level: "low".into(),
      rollback: "auto".into(),
      detection: "dig test".into(),
    };
    let fix: FixDocument = payload.into();
    assert_eq!(fix.id, "fix-cloud-dns");
    assert_eq!(fix.platform, "macos");
  }

  #[test]
  fn emerging_issue_deserializes() {
    let json = r#"{
            "issue_id": "ISS-2026-001",
            "description": "Widespread DNS failure after macOS 15.4 update",
            "affected_platforms": ["macos"],
            "fix_package_id": "com.justfixit.macos.network.flush-dns",
            "severity": "critical",
            "first_seen": "2026-04-12T10:00:00Z",
            "affected_count": 5000
        }"#;
    let issue: EmergingIssue = serde_json::from_str(json).expect("parse");
    assert_eq!(issue.issue_id, "ISS-2026-001");
    assert_eq!(issue.severity, "critical");
    assert_eq!(issue.affected_count, 5000);
    assert_eq!(issue.affected_platforms, vec!["macos"]);
  }

  #[test]
  fn delta_response_deserializes() {
    let json = r#"{
            "added": [
                {
                    "id": "fix-new",
                    "name": "New Fix",
                    "description": "A new fix",
                    "category": "system",
                    "platform": "macos",
                    "steps": "do something",
                    "risk_level": "low",
                    "rollback": "undo",
                    "detection": "check"
                }
            ],
            "updated": [],
            "demoted": ["fix-old"]
        }"#;
    let delta: DeltaResponse = serde_json::from_str(json).expect("parse");
    assert_eq!(delta.added.len(), 1);
    assert!(delta.updated.is_empty());
    assert_eq!(delta.demoted, vec!["fix-old"]);
  }

  #[test]
  fn sync_document_enum_variants() {
    let add = SyncDocument::Add(SyncFixPayload {
      id: "fix-1".into(),
      name: "Fix 1".into(),
      description: "desc".into(),
      category: "cat".into(),
      platform: "macos".into(),
      steps: "steps".into(),
      risk_level: "low".into(),
      rollback: "roll".into(),
      detection: "det".into(),
    });
    assert!(matches!(add, SyncDocument::Add(_)));

    let demote = SyncDocument::Demote("fix-old".into());
    assert!(matches!(demote, SyncDocument::Demote(_)));
  }
}
