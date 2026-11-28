//! Upload backends for encrypted backup data.
//!
//! The `BackupDestination` trait defines a provider-agnostic upload interface.
//! The `B2Backend` implementation uses the Backblaze B2 S3-compatible API.
//! The `LocalBackend` stores files on disk for testing and offline mode.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{debug, warn};

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadProgress {
  pub files_done: u64,
  pub files_total: u64,
  pub bytes_done: u64,
  pub bytes_total: u64,
}

impl UploadProgress {
  pub fn percentage(&self) -> f64 {
    if self.bytes_total == 0 {
      return if self.files_total == 0 { 100.0 } else { 0.0 };
    }
    (self.bytes_done as f64 / self.bytes_total as f64) * 100.0
  }

  pub fn is_complete(&self) -> bool {
    self.files_done == self.files_total && self.bytes_done == self.bytes_total
  }
}

impl std::fmt::Display for UploadProgress {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(
      f,
      "{}/{} files ({:.1}%)",
      self.files_done,
      self.files_total,
      self.percentage()
    )
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteFileInfo {
  pub key: String,
  pub size_bytes: u64,
  pub content_hash: String,
  pub uploaded_at: String,
}

#[derive(Debug, thiserror::Error)]
pub enum UploadError {
  #[error("authentication failed: {0}")]
  AuthFailed(String),
  #[error("upload failed: {0}")]
  UploadFailed(String),
  #[error("network error: {0}")]
  Network(String),
  #[error("quota exceeded: used {used_bytes} of {quota_bytes} bytes")]
  QuotaExceeded { used_bytes: u64, quota_bytes: u64 },
  #[error("IO error: {0}")]
  Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageUsage {
  pub used_bytes: u64,
  pub quota_bytes: Option<u64>,
  pub file_count: u64,
}

// ---------------------------------------------------------------------------
// Trait
// ---------------------------------------------------------------------------

pub trait BackupDestination: Send + Sync {
  fn upload_file(
    &self,
    key: &str,
    data: &[u8],
    content_hash: &str,
  ) -> impl std::future::Future<Output = Result<RemoteFileInfo, UploadError>> + Send;

  fn list_files(
    &self,
    prefix: Option<&str>,
  ) -> impl std::future::Future<Output = Result<Vec<RemoteFileInfo>, UploadError>> + Send;

  fn delete_file(
    &self,
    key: &str,
  ) -> impl std::future::Future<Output = Result<(), UploadError>> + Send;

  fn get_usage(
    &self,
  ) -> impl std::future::Future<Output = Result<StorageUsage, UploadError>> + Send;

  fn file_exists(
    &self,
    content_hash: &str,
  ) -> impl std::future::Future<Output = Result<bool, UploadError>> + Send;
}

// ---------------------------------------------------------------------------
// B2Backend (Backblaze B2 via S3-compatible API)
// ---------------------------------------------------------------------------

pub struct B2Backend {
  client: reqwest::Client,
  endpoint: String,
  bucket: String,
  key_id: String,
  app_key: String,
  user_prefix: String,
}

impl B2Backend {
  pub fn new(endpoint: &str, bucket: &str, key_id: &str, app_key: &str, user_prefix: &str) -> Self {
    Self {
      client: reqwest::Client::builder()
        .pool_max_idle_per_host(10)
        .pool_idle_timeout(std::time::Duration::from_secs(90))
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .expect("reqwest client build should not fail"),
      endpoint: endpoint.trim_end_matches('/').to_string(),
      bucket: bucket.to_string(),
      key_id: key_id.to_string(),
      app_key: app_key.to_string(),
      user_prefix: user_prefix.trim_matches('/').to_string(),
    }
  }

  fn full_key(&self, key: &str) -> String {
    if self.user_prefix.is_empty() {
      key.to_string()
    } else {
      format!("{}/{}", self.user_prefix, key)
    }
  }

  fn object_url(&self, key: &str) -> String {
    format!("{}/{}/{}", self.endpoint, self.bucket, self.full_key(key))
  }

  fn bucket_url(&self) -> String {
    format!("{}/{}", self.endpoint, self.bucket)
  }

  fn basic_auth_header(&self) -> String {
    use base64::prelude::*;
    let credentials = format!("{}:{}", self.key_id, self.app_key);
    format!("Basic {}", BASE64_STANDARD.encode(credentials.as_bytes()))
  }
}

impl BackupDestination for B2Backend {
  async fn upload_file(
    &self,
    key: &str,
    data: &[u8],
    content_hash: &str,
  ) -> Result<RemoteFileInfo, UploadError> {
    let url = self.object_url(key);
    debug!(url = %url, size = data.len(), "uploading to B2");

    let response = self
      .client
      .put(&url)
      .header("Authorization", self.basic_auth_header())
      .header("Content-Type", "application/octet-stream")
      .header("x-amz-content-sha256", content_hash)
      .body(data.to_vec())
      .send()
      .await
      .map_err(|e| UploadError::Network(e.to_string()))?;

    let status = response.status();
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
      let body = response.text().await.unwrap_or_default();
      return Err(UploadError::AuthFailed(format!(
        "HTTP {}: {}",
        status, body
      )));
    }

    if !status.is_success() {
      let body = response.text().await.unwrap_or_default();
      return Err(UploadError::UploadFailed(format!(
        "HTTP {}: {}",
        status, body
      )));
    }

    let now = chrono::Utc::now().to_rfc3339();
    Ok(RemoteFileInfo {
      key: key.to_string(),
      size_bytes: data.len() as u64,
      content_hash: content_hash.to_string(),
      uploaded_at: now,
    })
  }

  async fn list_files(&self, prefix: Option<&str>) -> Result<Vec<RemoteFileInfo>, UploadError> {
    let full_prefix = match prefix {
      Some(p) => self.full_key(p),
      None => {
        if self.user_prefix.is_empty() {
          String::new()
        } else {
          format!("{}/", self.user_prefix)
        }
      }
    };

    let mut url = self.bucket_url();
    url.push_str("?list-type=2");
    if !full_prefix.is_empty() {
      url.push_str(&format!("&prefix={}", urlencoding::encode(&full_prefix)));
    }

    debug!(url = %url, "listing files from B2");

    let response = self
      .client
      .get(&url)
      .header("Authorization", self.basic_auth_header())
      .send()
      .await
      .map_err(|e| UploadError::Network(e.to_string()))?;

    let status = response.status();
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
      let body = response.text().await.unwrap_or_default();
      return Err(UploadError::AuthFailed(format!(
        "HTTP {}: {}",
        status, body
      )));
    }

    if !status.is_success() {
      let body = response.text().await.unwrap_or_default();
      return Err(UploadError::UploadFailed(format!(
        "HTTP {}: {}",
        status, body
      )));
    }

    // B2 S3-compatible API returns XML; for now return empty vec.
    // Full XML parsing will be added when we integrate with real B2.
    warn!("B2 list_files XML parsing not yet implemented, returning empty");
    Ok(Vec::new())
  }

  async fn delete_file(&self, key: &str) -> Result<(), UploadError> {
    let url = self.object_url(key);
    debug!(url = %url, "deleting from B2");

    let response = self
      .client
      .delete(&url)
      .header("Authorization", self.basic_auth_header())
      .send()
      .await
      .map_err(|e| UploadError::Network(e.to_string()))?;

    let status = response.status();
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
      let body = response.text().await.unwrap_or_default();
      return Err(UploadError::AuthFailed(format!(
        "HTTP {}: {}",
        status, body
      )));
    }

    if !status.is_success() {
      let body = response.text().await.unwrap_or_default();
      return Err(UploadError::UploadFailed(format!(
        "HTTP {}: {}",
        status, body
      )));
    }

    Ok(())
  }

  async fn get_usage(&self) -> Result<StorageUsage, UploadError> {
    // B2 doesn't have a direct usage endpoint via S3 API.
    // List all files and sum sizes.
    let files = self.list_files(None).await?;
    let used_bytes = files.iter().map(|f| f.size_bytes).sum();
    let file_count = files.len() as u64;

    Ok(StorageUsage {
      used_bytes,
      quota_bytes: None,
      file_count,
    })
  }

  async fn file_exists(&self, content_hash: &str) -> Result<bool, UploadError> {
    let files = self.list_files(None).await?;
    Ok(files.iter().any(|f| f.content_hash == content_hash))
  }
}

// ---------------------------------------------------------------------------
// LocalBackend (filesystem, for tests and offline mode)
// ---------------------------------------------------------------------------

pub struct LocalBackend {
  base_dir: PathBuf,
}

impl LocalBackend {
  pub fn new(base_dir: PathBuf) -> Self {
    Self { base_dir }
  }

  /// Validate a relative object key and resolve it safely under `self.base_dir`,
  /// rejecting absolute paths, `..`/`.` traversal, NUL/control chars, Windows drive
  /// prefixes, and symlink ancestors/targets (#196).
  fn resolve_safe_key(&self, key: &str, suffix: &str) -> Result<PathBuf, UploadError> {
    if key.is_empty()
      || key.starts_with('/')
      || key.starts_with('\\')
      || key.contains('\\')
      || key.contains(':')
      || key.chars().any(|c| c.is_control())
    {
      return Err(UploadError::UploadFailed(format!(
        "invalid backup object key: {key}"
      )));
    }
    let mut path = self.base_dir.clone();
    let segments: Vec<&str> = key.split('/').collect();
    if segments
      .iter()
      .any(|seg| seg.is_empty() || *seg == "." || *seg == "..")
    {
      return Err(UploadError::UploadFailed(format!(
        "backup object key contains disallowed path segment: {key}"
      )));
    }
    let last_idx = segments.len() - 1;
    for (idx, seg) in segments.iter().enumerate() {
      if idx == last_idx && !suffix.is_empty() {
        path.push(format!("{seg}{suffix}"));
      } else {
        path.push(seg);
      }
      if let Ok(meta) = std::fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() {
          return Err(UploadError::UploadFailed(format!(
            "refusing to traverse or overwrite symlink in backup store: {}",
            path.display()
          )));
        }
      }
    }
    Ok(path)
  }

  fn file_path(&self, key: &str) -> Result<PathBuf, UploadError> {
    self.resolve_safe_key(key, "")
  }

  fn meta_path(&self, key: &str) -> Result<PathBuf, UploadError> {
    self.resolve_safe_key(key, ".meta.json")
  }

  fn compute_hash(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    format!("{:x}", hasher.finalize())
  }
}

impl BackupDestination for LocalBackend {
  async fn upload_file(
    &self,
    key: &str,
    data: &[u8],
    content_hash: &str,
  ) -> Result<RemoteFileInfo, UploadError> {
    let path = self.file_path(key)?;
    let meta_path = self.meta_path(key)?;
    if let Some(parent) = path.parent() {
      std::fs::create_dir_all(parent)?;
    }

    std::fs::write(&path, data)?;

    let now = chrono::Utc::now().to_rfc3339();
    let info = RemoteFileInfo {
      key: key.to_string(),
      size_bytes: data.len() as u64,
      content_hash: content_hash.to_string(),
      uploaded_at: now,
    };

    let meta_json =
      serde_json::to_string(&info).map_err(|e| UploadError::UploadFailed(e.to_string()))?;
    std::fs::write(meta_path, meta_json)?;

    debug!(key = %key, size = data.len(), "stored locally");
    Ok(info)
  }

  async fn list_files(&self, prefix: Option<&str>) -> Result<Vec<RemoteFileInfo>, UploadError> {
    let mut results = Vec::new();

    if !self.base_dir.exists() {
      return Ok(results);
    }

    collect_files(&self.base_dir, &self.base_dir, prefix, &mut results)?;
    results.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(results)
  }

  async fn delete_file(&self, key: &str) -> Result<(), UploadError> {
    let path = self.file_path(key)?;
    if let Ok(meta) = std::fs::symlink_metadata(&path) {
      if !meta.file_type().is_symlink() {
        std::fs::remove_file(&path)?;
      }
    }

    let meta = self.meta_path(key)?;
    if let Ok(m) = std::fs::symlink_metadata(&meta) {
      if !m.file_type().is_symlink() {
        std::fs::remove_file(&meta)?;
      }
    }

    debug!(key = %key, "deleted locally");
    Ok(())
  }

  async fn get_usage(&self) -> Result<StorageUsage, UploadError> {
    let files = self.list_files(None).await?;
    let used_bytes = files.iter().map(|f| f.size_bytes).sum();
    let file_count = files.len() as u64;

    Ok(StorageUsage {
      used_bytes,
      quota_bytes: None,
      file_count,
    })
  }

  async fn file_exists(&self, content_hash: &str) -> Result<bool, UploadError> {
    let files = self.list_files(None).await?;
    Ok(files.iter().any(|f| f.content_hash == content_hash))
  }
}

fn collect_files(
  base: &std::path::Path,
  dir: &std::path::Path,
  prefix: Option<&str>,
  results: &mut Vec<RemoteFileInfo>,
) -> Result<(), UploadError> {
  let entries = match std::fs::read_dir(dir) {
    Ok(e) => e,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
    Err(e) => return Err(UploadError::Io(e)),
  };

  for entry in entries {
    let entry = entry?;
    let ft = entry.file_type()?;

    if ft.is_dir() {
      collect_files(base, &entry.path(), prefix, results)?;
    } else if ft.is_file() {
      let path = entry.path();

      // Skip .meta.json sidecar files
      if path
        .file_name()
        .map(|n| n.to_string_lossy().ends_with(".meta.json"))
        .unwrap_or(false)
      {
        continue;
      }

      let rel = path
        .strip_prefix(base)
        .map_err(|e| UploadError::UploadFailed(e.to_string()))?;
      // Canonical forward-slash keys so prefix matching is consistent on
      // Windows (where rel uses '\'). Unix keeps names verbatim: `\` is a
      // legal filename character there, and translating it would mangle the
      // key (collision with a real `/` path).
      #[cfg(windows)]
      let key = rel.to_string_lossy().replace('\\', "/");
      #[cfg(not(windows))]
      let key = rel.to_string_lossy().to_string();

      if let Some(pfx) = prefix {
        if !key.starts_with(pfx) {
          continue;
        }
      }

      // Try to load metadata from sidecar
      let meta_path = base.join(format!("{}.meta.json", key));
      if let Ok(meta_str) = std::fs::read_to_string(&meta_path) {
        if let Ok(info) = serde_json::from_str::<RemoteFileInfo>(&meta_str) {
          results.push(info);
          continue;
        }
      }

      // Fallback: compute from file
      let data = std::fs::read(&path)?;
      let hash = LocalBackend::compute_hash(&data);
      results.push(RemoteFileInfo {
        key,
        size_bytes: data.len() as u64,
        content_hash: hash,
        uploaded_at: String::new(),
      });
    }
  }

  Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use tempfile::TempDir;

  fn local_backend(dir: &TempDir) -> LocalBackend {
    LocalBackend::new(dir.path().to_path_buf())
  }

  fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    format!("{:x}", hasher.finalize())
  }

  // -- LocalBackend tests --

  #[tokio::test]
  async fn local_upload_and_list() {
    let tmp = TempDir::new().unwrap();
    let backend = local_backend(&tmp);

    let data = b"backup payload";
    let hash = sha256_hex(data);

    let info = backend
      .upload_file("docs/file1.enc", data, &hash)
      .await
      .unwrap();
    assert_eq!(info.key, "docs/file1.enc");
    assert_eq!(info.size_bytes, data.len() as u64);
    assert_eq!(info.content_hash, hash);

    let files = backend.list_files(None).await.unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].key, "docs/file1.enc");
  }

  #[tokio::test]
  async fn local_upload_and_delete() {
    let tmp = TempDir::new().unwrap();
    let backend = local_backend(&tmp);

    let data = b"to be deleted";
    let hash = sha256_hex(data);

    backend.upload_file("temp.enc", data, &hash).await.unwrap();

    let files = backend.list_files(None).await.unwrap();
    assert_eq!(files.len(), 1);

    backend.delete_file("temp.enc").await.unwrap();

    let files = backend.list_files(None).await.unwrap();
    assert_eq!(files.len(), 0);

    assert!(!tmp.path().join("temp.enc").exists());
    assert!(!tmp.path().join("temp.enc.meta.json").exists());
  }

  #[tokio::test]
  async fn local_file_exists_check() {
    let tmp = TempDir::new().unwrap();
    let backend = local_backend(&tmp);

    let data = b"unique content";
    let hash = sha256_hex(data);

    assert!(!backend.file_exists(&hash).await.unwrap());

    backend.upload_file("check.enc", data, &hash).await.unwrap();

    assert!(backend.file_exists(&hash).await.unwrap());
    assert!(!backend.file_exists("nonexistent_hash").await.unwrap());
  }

  #[tokio::test]
  async fn local_get_usage_tracking() {
    let tmp = TempDir::new().unwrap();
    let backend = local_backend(&tmp);

    let usage = backend.get_usage().await.unwrap();
    assert_eq!(usage.used_bytes, 0);
    assert_eq!(usage.file_count, 0);

    let data1 = b"first file data";
    let data2 = b"second file payload";
    backend
      .upload_file("a.enc", data1, &sha256_hex(data1))
      .await
      .unwrap();
    backend
      .upload_file("b.enc", data2, &sha256_hex(data2))
      .await
      .unwrap();

    let usage = backend.get_usage().await.unwrap();
    assert_eq!(usage.file_count, 2);
    assert_eq!(usage.used_bytes, (data1.len() + data2.len()) as u64);
    assert!(usage.quota_bytes.is_none());
  }

  #[tokio::test]
  async fn local_duplicate_upload_overwrites() {
    let tmp = TempDir::new().unwrap();
    let backend = local_backend(&tmp);

    let data_v1 = b"version 1";
    let data_v2 = b"version 2 longer";
    let hash_v1 = sha256_hex(data_v1);
    let hash_v2 = sha256_hex(data_v2);

    backend
      .upload_file("doc.enc", data_v1, &hash_v1)
      .await
      .unwrap();
    backend
      .upload_file("doc.enc", data_v2, &hash_v2)
      .await
      .unwrap();

    let files = backend.list_files(None).await.unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].size_bytes, data_v2.len() as u64);
    assert_eq!(files[0].content_hash, hash_v2);

    let on_disk = std::fs::read(tmp.path().join("doc.enc")).unwrap();
    assert_eq!(on_disk, data_v2);
  }

  #[tokio::test]
  async fn local_list_with_prefix() {
    let tmp = TempDir::new().unwrap();
    let backend = local_backend(&tmp);

    let data = b"x";
    let hash = sha256_hex(data);

    backend
      .upload_file("docs/a.enc", data, &hash)
      .await
      .unwrap();
    backend
      .upload_file("docs/b.enc", data, &hash)
      .await
      .unwrap();
    backend
      .upload_file("pics/c.enc", data, &hash)
      .await
      .unwrap();

    let docs = backend.list_files(Some("docs/")).await.unwrap();
    assert_eq!(docs.len(), 2);

    let pics = backend.list_files(Some("pics/")).await.unwrap();
    assert_eq!(pics.len(), 1);

    let all = backend.list_files(None).await.unwrap();
    assert_eq!(all.len(), 3);
  }

  #[tokio::test]
  async fn local_delete_nonexistent_succeeds() {
    let tmp = TempDir::new().unwrap();
    let backend = local_backend(&tmp);
    let result = backend.delete_file("ghost.enc").await;
    assert!(result.is_ok());
  }

  // -- B2Backend tests --

  #[test]
  fn b2_new_creates_instance() {
    let b2 = B2Backend::new(
      "https://s3.us-west-004.backblazeb2.com",
      "my-bucket",
      "key-id-123",
      "app-key-456",
      "user/abc",
    );
    assert_eq!(b2.endpoint, "https://s3.us-west-004.backblazeb2.com");
    assert_eq!(b2.bucket, "my-bucket");
    assert_eq!(b2.key_id, "key-id-123");
    assert_eq!(b2.app_key, "app-key-456");
    assert_eq!(b2.user_prefix, "user/abc");
  }

  #[test]
  fn b2_full_key_with_prefix() {
    let b2 = B2Backend::new("https://example.com", "bkt", "k", "s", "usr/123");
    assert_eq!(b2.full_key("docs/file.enc"), "usr/123/docs/file.enc");
  }

  #[test]
  fn b2_full_key_empty_prefix() {
    let b2 = B2Backend::new("https://example.com", "bkt", "k", "s", "");
    assert_eq!(b2.full_key("docs/file.enc"), "docs/file.enc");
  }

  #[test]
  fn b2_object_url() {
    let b2 = B2Backend::new(
      "https://s3.us-west-004.backblazeb2.com/",
      "backups",
      "k",
      "s",
      "user42",
    );
    assert_eq!(
      b2.object_url("file.enc"),
      "https://s3.us-west-004.backblazeb2.com/backups/user42/file.enc"
    );
  }

  #[test]
  fn b2_basic_auth_header() {
    let b2 = B2Backend::new("https://example.com", "bkt", "myKeyId", "myAppKey", "");
    let header = b2.basic_auth_header();
    assert!(header.starts_with("Basic "));
    use base64::prelude::*;
    let decoded = BASE64_STANDARD
      .decode(header.strip_prefix("Basic ").unwrap())
      .unwrap();
    assert_eq!(String::from_utf8(decoded).unwrap(), "myKeyId:myAppKey");
  }

  // -- UploadProgress tests --

  #[test]
  fn progress_percentage_mid() {
    let p = UploadProgress {
      files_done: 5,
      files_total: 10,
      bytes_done: 500,
      bytes_total: 1000,
    };
    assert!((p.percentage() - 50.0).abs() < f64::EPSILON);
    assert!(!p.is_complete());
  }

  #[test]
  fn progress_percentage_complete() {
    let p = UploadProgress {
      files_done: 10,
      files_total: 10,
      bytes_done: 1000,
      bytes_total: 1000,
    };
    assert!((p.percentage() - 100.0).abs() < f64::EPSILON);
    assert!(p.is_complete());
  }

  #[test]
  fn progress_percentage_zero_total() {
    let p = UploadProgress {
      files_done: 0,
      files_total: 0,
      bytes_done: 0,
      bytes_total: 0,
    };
    assert!((p.percentage() - 100.0).abs() < f64::EPSILON);
  }

  #[test]
  fn progress_display_format() {
    let p = UploadProgress {
      files_done: 3,
      files_total: 7,
      bytes_done: 300,
      bytes_total: 700,
    };
    let s = format!("{}", p);
    assert!(s.contains("3/7 files"));
    assert!(s.contains("42.9%"));
  }

  // -- RemoteFileInfo tests --

  #[test]
  fn remote_file_info_serde_round_trip() {
    let info = RemoteFileInfo {
      key: "backups/docs/report.enc".to_string(),
      size_bytes: 123456,
      content_hash: "abc123def456".to_string(),
      uploaded_at: "2026-03-20T12:00:00Z".to_string(),
    };

    let json = serde_json::to_string(&info).unwrap();
    let deserialized: RemoteFileInfo = serde_json::from_str(&json).unwrap();
    assert_eq!(deserialized.key, info.key);
    assert_eq!(deserialized.size_bytes, info.size_bytes);
    assert_eq!(deserialized.content_hash, info.content_hash);
    assert_eq!(deserialized.uploaded_at, info.uploaded_at);
  }

  #[test]
  fn storage_usage_serde_round_trip() {
    let usage = StorageUsage {
      used_bytes: 1_000_000,
      quota_bytes: Some(10_000_000),
      file_count: 42,
    };

    let json = serde_json::to_string(&usage).unwrap();
    let deserialized: StorageUsage = serde_json::from_str(&json).unwrap();
    assert_eq!(deserialized.used_bytes, usage.used_bytes);
    assert_eq!(deserialized.quota_bytes, usage.quota_bytes);
    assert_eq!(deserialized.file_count, usage.file_count);
  }

  #[test]
  fn upload_error_display() {
    let err = UploadError::AuthFailed("bad credentials".into());
    assert_eq!(err.to_string(), "authentication failed: bad credentials");

    let err = UploadError::QuotaExceeded {
      used_bytes: 100,
      quota_bytes: 50,
    };
    assert!(err.to_string().contains("100"));
    assert!(err.to_string().contains("50"));

    let err = UploadError::Network("timeout".into());
    assert_eq!(err.to_string(), "network error: timeout");
  }

  #[tokio::test]
  async fn local_backend_rejects_path_traversal_keys() {
    let dir = TempDir::new().unwrap();
    let backend = local_backend(&dir);
    for bad in [
      "../escape.enc",
      "sub/../../escape.enc",
      "/etc/passwd",
      "\\windows\\system32\\evil",
      "C:evil.enc",
      "",
      "foo/\0bar",
    ] {
      assert!(
        backend.upload_file(bad, b"data", "hash").await.is_err(),
        "upload_file should reject {bad:?}"
      );
      assert!(
        backend.delete_file(bad).await.is_err(),
        "delete_file should reject {bad:?}"
      );
    }
  }
}
