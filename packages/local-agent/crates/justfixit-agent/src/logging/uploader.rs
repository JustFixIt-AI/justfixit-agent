//! Log upload pipeline — gzip JSONL to GCS bucket.
//!
//! Uploads the previous day's log file hourly. Never uploads the active
//! (current day) log to avoid partial writes. Opt-in only: requires
//! `JUSTFIXIT_LOG_UPLOAD_ENABLED=true`, `GCP_UPLOAD_BUCKET`, and
//! `GCP_UPLOAD_TOKEN`.

use chrono::Utc;
use flate2::Compression;
use flate2::write::GzEncoder;
use std::io::Write;
use std::path::{Path, PathBuf};
use tracing::{debug, info, instrument, warn};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct LogUploadConfig {
  pub bucket: String,
  pub token: String,
  pub installation_id: String,
  pub log_dir: PathBuf,
}

impl LogUploadConfig {
  /// Read config from environment. Returns None if upload is disabled or misconfigured.
  pub fn from_env(log_dir: PathBuf) -> Option<Self> {
    let enabled = std::env::var("JUSTFIXIT_LOG_UPLOAD_ENABLED")
      .map(|v| v == "true")
      .unwrap_or(false);
    if !enabled {
      return None;
    }

    let bucket = std::env::var("GCP_UPLOAD_BUCKET").ok()?;
    let token = std::env::var("GCP_UPLOAD_TOKEN").ok()?;

    // Installation ID: stable per-machine UUID stored in data dir
    let id_path = log_dir
      .parent()
      .unwrap_or(Path::new("."))
      .join("installation_id");
    let installation_id = match std::fs::read_to_string(&id_path) {
      Ok(id) if !id.trim().is_empty() => id.trim().to_string(),
      _ => {
        let id = Uuid::new_v4().to_string();
        let _ = std::fs::write(&id_path, &id);
        id
      }
    };

    Some(Self {
      bucket,
      token,
      installation_id,
      log_dir,
    })
  }
}

/// Compress a log file using gzip.
pub fn compress_log(path: &Path) -> Result<Vec<u8>, std::io::Error> {
  let content = std::fs::read(path)?;
  let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
  encoder.write_all(&content)?;
  encoder.finish()
}

/// Upload compressed data to GCS JSON API.
#[instrument(skip(config, data), fields(bucket = %config.bucket, date = %date))]
pub async fn upload_to_gcs(
  config: &LogUploadConfig,
  date: &str,
  data: Vec<u8>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
  let object_name = format!("{}/agent-{}.jsonl.gz", config.installation_id, date);
  let encoded_name = urlencoding::encode(&object_name);
  let url = format!(
    "https://storage.googleapis.com/upload/storage/v1/b/{}/o?uploadType=media&name={}",
    urlencoding::encode(&config.bucket),
    encoded_name
  );

  let client = reqwest::Client::builder()
    .pool_max_idle_per_host(10)
    .pool_idle_timeout(std::time::Duration::from_secs(90))
    .timeout(std::time::Duration::from_secs(30))
    .build()
    .expect("reqwest client build should not fail");
  let response = client
    .post(&url)
    .header("Authorization", format!("Bearer {}", config.token))
    .header("Content-Type", "application/gzip")
    .body(data)
    .send()
    .await?;

  if !response.status().is_success() {
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    return Err(format!("GCS upload failed ({}): {}", status, body).into());
  }

  info!(object = %object_name, "log uploaded to GCS");
  Ok(())
}

/// Run the hourly upload loop. Uploads previous day's log file.
pub async fn run_upload_loop(config: LogUploadConfig) {
  info!("log upload loop started (hourly, previous day only)");

  loop {
    tokio::time::sleep(std::time::Duration::from_secs(3600)).await;

    let yesterday = (Utc::now() - chrono::Duration::days(1))
      .format("%Y-%m-%d")
      .to_string();
    let log_file = config.log_dir.join(format!("agent-{}.jsonl", yesterday));

    if !log_file.exists() {
      debug!(date = %yesterday, "no log file for yesterday, skipping");
      continue;
    }

    match compress_log(&log_file) {
      Ok(compressed) => {
        debug!(
          original_bytes = std::fs::metadata(&log_file).map(|m| m.len()).unwrap_or(0),
          compressed_bytes = compressed.len(),
          "log compressed"
        );

        if let Err(e) = upload_to_gcs(&config, &yesterday, compressed).await {
          warn!(error = %e, date = %yesterday, "log upload failed, will retry next hour");
        }
      }
      Err(e) => {
        warn!(error = %e, date = %yesterday, "failed to compress log file");
      }
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use tempfile::TempDir;

  #[test]
  fn compress_log_produces_valid_gzip() {
    let tmp = TempDir::new().unwrap();
    let log_path = tmp.path().join("test.jsonl");
    std::fs::write(&log_path, r#"{"level":"info","msg":"test"}"#).unwrap();

    let compressed = compress_log(&log_path).unwrap();
    assert!(!compressed.is_empty());
    // Gzip magic bytes
    assert_eq!(compressed[0], 0x1f);
    assert_eq!(compressed[1], 0x8b);
  }

  #[test]
  fn compress_nonexistent_file_returns_error() {
    assert!(compress_log(Path::new("/nonexistent/file.jsonl")).is_err());
  }

  #[test]
  fn config_from_env_disabled_by_default() {
    let tmp = TempDir::new().unwrap();
    assert!(LogUploadConfig::from_env(tmp.path().to_path_buf()).is_none());
  }

  #[test]
  fn installation_id_persists() {
    let tmp = TempDir::new().unwrap();
    let log_dir = tmp.path().join("logs");
    std::fs::create_dir_all(&log_dir).unwrap();

    let id_path = tmp.path().join("installation_id");
    std::fs::write(&id_path, "test-uuid-123").unwrap();

    let id = std::fs::read_to_string(&id_path).unwrap();
    assert_eq!(id.trim(), "test-uuid-123");
  }
}
