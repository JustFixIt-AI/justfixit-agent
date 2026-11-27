//! Resumable model downloader with SHA-256 verification.
//!
//! Handles first-run model setup and model updates. Downloads are
//! resumable via HTTP Range headers and verified with SHA-256 after
//! completion.
//!
//! For Ollama-managed models, this delegates to `ollama pull` which
//! handles its own resumable downloads. This module handles direct
//! GGUF downloads for future embedded inference (llama-cpp-2 / mistral.rs).

use crate::hardware::{self, HardwareTier, ModelDef};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use tracing::{info, warn};

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum DownloadError {
  #[error("insufficient disk space: need {needed_mb}MB, have {available_mb}MB")]
  InsufficientDisk { needed_mb: u64, available_mb: u64 },

  #[error("download failed: {0}")]
  NetworkError(String),

  #[error("integrity check failed: expected {expected}, got {actual}")]
  IntegrityFailed { expected: String, actual: String },

  #[error("IO error: {0}")]
  Io(#[from] std::io::Error),

  #[error("model not found: {0}")]
  NotFound(String),
}

// ---------------------------------------------------------------------------
// Download manifest
// ---------------------------------------------------------------------------

/// Describes a model to download.
#[derive(Debug, Clone)]
pub struct ModelDownloadSpec {
  pub name: String,
  /// URL for direct GGUF download (None for Ollama-managed models).
  pub url: Option<String>,
  /// Ollama tag (for `ollama pull`).
  pub ollama_tag: Option<String>,
  /// Expected size in bytes (for progress + disk check).
  pub size_bytes: u64,
  /// SHA-256 hash of the downloaded file (None for Ollama-managed).
  pub sha256: Option<String>,
  /// Destination path for direct downloads.
  pub dest_path: Option<PathBuf>,
}

/// Status of a model download.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownloadStatus {
  /// Not yet started.
  Pending,
  /// Download in progress (bytes downloaded so far).
  InProgress { bytes_downloaded: u64 },
  /// Download complete, verification pending.
  Verifying,
  /// Ready to use.
  Complete,
  /// Download or verification failed.
  Failed(String),
}

// ---------------------------------------------------------------------------
// First-run setup
// ---------------------------------------------------------------------------

/// Determine which models need to be downloaded for the detected tier.
pub fn models_for_tier(tier: HardwareTier) -> Vec<ModelDownloadSpec> {
  let cfg = hardware::config();
  let mut specs = Vec::new();

  let assignment = match tier {
    HardwareTier::Constrained => &cfg.tier_models.constrained,
    HardwareTier::Standard => &cfg.tier_models.standard,
    HardwareTier::Comfortable => &cfg.tier_models.comfortable,
  };

  // Helper to add a model spec from a config key
  let mut add_model = |key: &str| {
    if key.is_empty() {
      return;
    }
    if let Some(def) = model_def_by_key(key, cfg) {
      specs.push(ModelDownloadSpec {
        name: def.name.clone(),
        url: None, // Ollama-managed for now
        ollama_tag: def.ollama_tag.clone(),
        size_bytes: def.memory_mb as u64 * 1_048_576, // rough estimate
        sha256: None,
        dest_path: None,
      });
    }
  };

  add_model(&assignment.primary);
  add_model(&assignment.safety);
  if let Some(ref mm) = assignment.multimodal {
    add_model(mm);
  }

  // Deduplicate (e.g., standard has same model for primary and safety)
  specs.dedup_by(|a, b| a.name == b.name);

  specs
}

/// Estimate total download size for a tier.
pub fn estimated_download_size_mb(tier: HardwareTier) -> u64 {
  let specs = models_for_tier(tier);
  specs.iter().map(|s| s.size_bytes / 1_048_576).sum()
}

// ---------------------------------------------------------------------------
// Disk space check
// ---------------------------------------------------------------------------

/// Check if there's enough disk space for a download.
pub fn check_disk_space(path: &Path, needed_mb: u64) -> Result<(), DownloadError> {
  let config = hardware::config();
  let headroom = config.download.min_disk_headroom_mb as u64;
  let total_needed = needed_mb + headroom;

  let disks = crate::platform::disks::list_disks();
  let available_mb =
    crate::platform::disks::available_bytes_for_path(&disks, path).unwrap_or(0) / 1_048_576;

  if available_mb < total_needed {
    return Err(DownloadError::InsufficientDisk {
      needed_mb: total_needed,
      available_mb,
    });
  }

  Ok(())
}

// ---------------------------------------------------------------------------
// SHA-256 verification
// ---------------------------------------------------------------------------

/// Verify a file's SHA-256 hash.
pub fn verify_sha256(path: &Path, expected_hex: &str) -> Result<(), DownloadError> {
  let file_bytes = std::fs::read(path)?;
  let mut hasher = Sha256::new();
  hasher.update(&file_bytes);
  let actual = format!("{:x}", hasher.finalize());

  if actual != expected_hex {
    return Err(DownloadError::IntegrityFailed {
      expected: expected_hex.to_string(),
      actual,
    });
  }

  info!(path = %path.display(), "SHA-256 verified");
  Ok(())
}

/// Compute SHA-256 of a file (for generating hashes).
pub fn compute_sha256(path: &Path) -> Result<String, DownloadError> {
  let file_bytes = std::fs::read(path)?;
  let mut hasher = Sha256::new();
  hasher.update(&file_bytes);
  Ok(format!("{:x}", hasher.finalize()))
}

// ---------------------------------------------------------------------------
// Resumable download (for future direct GGUF downloads)
// ---------------------------------------------------------------------------

/// Download a file with resume support via HTTP Range headers.
///
/// If `dest_path` already exists and is partially downloaded, resumes
/// from the existing size.
pub async fn download_file(
  url: &str,
  dest_path: &Path,
  expected_sha256: Option<&str>,
  on_progress: impl Fn(u64, u64), // (downloaded, total)
) -> Result<(), DownloadError> {
  // Config available for future chunked download support
  let _cfg = hardware::config();

  // Check existing partial download
  let existing_size = if dest_path.exists() {
    tokio::fs::metadata(dest_path)
      .await
      .map(|m| m.len())
      .unwrap_or(0)
  } else {
    // Ensure parent directory exists
    if let Some(parent) = dest_path.parent() {
      tokio::fs::create_dir_all(parent).await?;
    }
    0
  };

  let client = reqwest::Client::builder()
    .connect_timeout(std::time::Duration::from_secs(10))
    .timeout(std::time::Duration::from_secs(30))
    .pool_max_idle_per_host(10)
    .pool_idle_timeout(std::time::Duration::from_secs(90))
    .build()
    .map_err(|e| DownloadError::NetworkError(format!("client build failed: {}", e)))?;

  // HEAD request to get total size
  let head_resp = client
    .head(url)
    .send()
    .await
    .map_err(|e| DownloadError::NetworkError(format!("HEAD failed: {}", e)))?;

  let total_size = head_resp
    .headers()
    .get("content-length")
    .and_then(|v| v.to_str().ok())
    .and_then(|v| v.parse::<u64>().ok())
    .unwrap_or(0);

  if existing_size > 0 && existing_size == total_size {
    info!(path = %dest_path.display(), "file already fully downloaded");
    on_progress(total_size, total_size);
  } else {
    // Resumable GET with Range header
    let mut request = client.get(url);
    if existing_size > 0 {
      info!(
          path = %dest_path.display(),
          existing_bytes = existing_size,
          total_bytes = total_size,
          "resuming download"
      );
      request = request.header("Range", format!("bytes={}-", existing_size));
    }

    let resp = request
      .send()
      .await
      .map_err(|e| DownloadError::NetworkError(format!("GET failed: {}", e)))?;

    if !resp.status().is_success() && resp.status().as_u16() != 206 {
      return Err(DownloadError::NetworkError(format!(
        "server returned {}",
        resp.status()
      )));
    }

    let bytes = resp
      .bytes()
      .await
      .map_err(|e| DownloadError::NetworkError(format!("read failed: {}", e)))?;

    // Append to file
    use tokio::io::AsyncWriteExt;
    let mut file = tokio::fs::OpenOptions::new()
      .create(true)
      .append(true)
      .open(dest_path)
      .await?;
    file.write_all(&bytes).await?;
    file.flush().await?;

    on_progress(existing_size + bytes.len() as u64, total_size);
  }

  // Verify integrity
  if let Some(expected) = expected_sha256 {
    info!(path = %dest_path.display(), "verifying SHA-256");
    verify_sha256(dest_path, expected)?;
  }

  Ok(())
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn model_def_by_key<'a>(key: &str, cfg: &'a hardware::HardwareConfig) -> Option<&'a ModelDef> {
  match key {
    "qwen35_0_8b" => Some(&cfg.models.qwen35_0_8b),
    "qwen35_2b" => Some(&cfg.models.qwen35_2b),
    "qwen35_4b" => Some(&cfg.models.qwen35_4b),
    "qwen35_small" => Some(&cfg.models.qwen35_small),
    "granite_1b" => Some(&cfg.models.granite_1b),
    "embeddings" => Some(&cfg.models.embeddings),
    _ => {
      warn!(key, "unknown model key");
      None
    }
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn constrained_tier_has_triage_model() {
    let specs = models_for_tier(HardwareTier::Constrained);
    assert!(
      !specs.is_empty(),
      "constrained tier should have triage model"
    );
    let names: Vec<&str> = specs.iter().map(|s| s.name.as_str()).collect();
    assert!(
      names.iter().any(|n| n.contains("0.8B")),
      "constrained should include Qwen 0.8B: {:?}",
      names
    );
  }

  #[test]
  fn standard_tier_has_models() {
    let specs = models_for_tier(HardwareTier::Standard);
    assert!(!specs.is_empty(), "standard tier should have models");
    let names: Vec<&str> = specs.iter().map(|s| s.name.as_str()).collect();
    assert!(
      names.iter().any(|n| n.contains("Qwen")),
      "standard should include Qwen model: {:?}",
      names
    );
  }

  #[test]
  fn comfortable_tier_has_models() {
    let specs = models_for_tier(HardwareTier::Comfortable);
    assert!(!specs.is_empty());
    let names: Vec<&str> = specs.iter().map(|s| s.name.as_str()).collect();
    assert!(
      names.iter().any(|n| n.contains("Qwen")),
      "comfortable should include Qwen model: {:?}",
      names
    );
  }

  #[test]
  fn standard_tier_deduplicates() {
    let specs = models_for_tier(HardwareTier::Standard);
    let names: Vec<&str> = specs.iter().map(|s| s.name.as_str()).collect();
    let unique: std::collections::HashSet<&&str> = names.iter().collect();
    assert_eq!(
      names.len(),
      unique.len(),
      "model specs should be deduplicated"
    );
  }

  #[test]
  fn estimated_size_constrained_has_triage_model() {
    let size = estimated_download_size_mb(HardwareTier::Constrained);
    // Should be ~533MB for Qwen 0.8B
    assert!(size > 100, "constrained should need >100MB, got {}MB", size);
    assert!(size < 2000, "constrained should need <2GB, got {}MB", size);
  }

  #[test]
  fn estimated_size_standard_reasonable() {
    let size = estimated_download_size_mb(HardwareTier::Standard);
    // Should be ~2-4GB range
    assert!(size > 1000, "standard should need >1GB, got {}MB", size);
    assert!(size < 10000, "standard should need <10GB, got {}MB", size);
  }

  #[test]
  fn estimated_size_comfortable_larger_than_standard() {
    let standard = estimated_download_size_mb(HardwareTier::Standard);
    let comfortable = estimated_download_size_mb(HardwareTier::Comfortable);
    assert!(
      comfortable >= standard,
      "comfortable ({}) should >= standard ({})",
      comfortable,
      standard
    );
  }

  #[test]
  fn sha256_verify_correct() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.bin");
    std::fs::write(&path, b"hello world").unwrap();

    let hash = compute_sha256(&path).unwrap();
    assert!(verify_sha256(&path, &hash).is_ok());
  }

  #[test]
  fn sha256_verify_wrong_hash() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.bin");
    std::fs::write(&path, b"hello world").unwrap();

    let result = verify_sha256(
      &path,
      "0000000000000000000000000000000000000000000000000000000000000000",
    );
    assert!(result.is_err());
    match result.unwrap_err() {
      DownloadError::IntegrityFailed { .. } => {} // expected
      other => panic!("expected IntegrityFailed, got: {:?}", other),
    }
  }

  #[test]
  fn sha256_verify_nonexistent_file() {
    let result = verify_sha256(Path::new("/nonexistent/file"), "abc");
    assert!(result.is_err());
  }

  #[test]
  fn sha256_compute_deterministic() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.bin");
    std::fs::write(&path, b"deterministic content").unwrap();

    let hash1 = compute_sha256(&path).unwrap();
    let hash2 = compute_sha256(&path).unwrap();
    assert_eq!(hash1, hash2);
  }

  #[test]
  fn disk_space_check_root() {
    // Root path should have disk space on any machine
    let result = check_disk_space(Path::new("/"), 1);
    // This might fail in constrained CI, so just check it doesn't panic
    let _ = result;
  }

  #[test]
  fn model_specs_have_ollama_tags() {
    let specs = models_for_tier(HardwareTier::Standard);
    for spec in &specs {
      assert!(
        spec.ollama_tag.is_some(),
        "model {} should have an Ollama tag",
        spec.name
      );
    }
  }
}
