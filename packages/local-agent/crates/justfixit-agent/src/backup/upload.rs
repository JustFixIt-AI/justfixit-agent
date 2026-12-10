//! Upload backends for encrypted backup data.
//!
//! The `BackupDestination` trait defines a provider-agnostic upload interface.
//! The `B2Backend` implementation uses the Backblaze B2 S3-compatible API.
//! The `LocalBackend` stores files on disk for testing and offline mode.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{debug, warn};

/// Maximum HTTP response body size accepted from Backblaze B2 `ListObjectsV2` (16 MiB).
pub const MAX_LIST_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum HTTP error body size buffered from B2 error responses (64 KiB).
const MAX_ERROR_RESPONSE_BYTES: usize = 64 * 1024;

/// Maximum number of `<Contents>` entries accepted in a single S3/B2 listing XML response.
pub const MAX_LIST_BUCKET_ENTRIES: usize = 10_000;

/// Maximum number of paginated `ListObjectsV2` pages traversed before failing closed.
pub const MAX_LIST_BUCKET_PAGES: usize = 100;

/// Maximum byte length of any single XML text field (`Key`, `Size`, `ETag`, `LastModified`).
pub const MAX_XML_FIELD_BYTES: usize = 4096;

/// Fail-closed default Backblaze B2 storage quota safety floor (1 GiB).
///
/// Whenever `quota_bytes` is `None`, `B2Backend` enforces this ceiling so a
/// misconfigured caller can never upload unbounded data to Backblaze B2.
/// BYO-B2 users can opt into a custom quota via [`B2Backend::new_with_quota`]
/// or [`B2Backend::with_quota`].
pub const DEFAULT_B2_QUOTA_BYTES: u64 = 1_073_741_824;

/// Hard per-file upload size ceiling enforced by `B2Backend` (256 MiB).
pub const MAX_SINGLE_UPLOAD_BYTES: u64 = 256 * 1024 * 1024;

/// Read a `reqwest::Response` body as UTF-8 text while enforcing a hard `max_bytes` ceiling.
///
/// Pre-checks `Content-Length` when present and streams incremental chunks so a
/// malicious or misbehaving upstream endpoint cannot cause unbounded memory growth.
async fn read_bounded_response_text(
  mut response: reqwest::Response,
  max_bytes: usize,
) -> Result<String, UploadError> {
  if let Some(content_len) = response.content_length() {
    if content_len > max_bytes as u64 {
      return Err(UploadError::UploadFailed(format!(
        "B2 HTTP response Content-Length ({content_len} bytes) exceeds maximum allowed size of {max_bytes} bytes"
      )));
    }
  }

  let initial_cap = response
    .content_length()
    .and_then(|n| usize::try_from(n).ok())
    .unwrap_or(0)
    .min(max_bytes)
    .min(64 * 1024);
  let mut buf = Vec::with_capacity(initial_cap);

  while let Some(chunk) = response
    .chunk()
    .await
    .map_err(|e| UploadError::Network(e.to_string()))?
  {
    if buf.len().saturating_add(chunk.len()) > max_bytes {
      return Err(UploadError::UploadFailed(format!(
        "B2 HTTP response body exceeded maximum allowed size of {max_bytes} bytes"
      )));
    }
    buf.extend_from_slice(&chunk);
  }

  String::from_utf8(buf).map_err(|e| {
    UploadError::UploadFailed(format!("B2 HTTP response body is not valid UTF-8: {e}"))
  })
}

/// Sum file byte sizes using saturating arithmetic so malformed or huge size metadata
/// can never trigger integer overflow (`SIGABRT` under `overflow-checks = true`).
fn sum_file_sizes_saturating(files: &[RemoteFileInfo]) -> u64 {
  files
    .iter()
    .fold(0u64, |acc, f| acc.saturating_add(f.size_bytes))
}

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

/// RAII guard that releases reserved in-flight upload bytes automatically when
/// `upload_file` completes, fails, or is cancelled/dropped.
struct InFlightReservation {
  counter: Arc<Mutex<u64>>,
  bytes: u64,
}

impl Drop for InFlightReservation {
  fn drop(&mut self) {
    let mut guard = self
      .counter
      .lock()
      .unwrap_or_else(|poisoned| poisoned.into_inner());
    *guard = guard.saturating_sub(self.bytes);
  }
}

pub struct B2Backend {
  client: reqwest::Client,
  endpoint: String,
  bucket: String,
  key_id: String,
  app_key: String,
  user_prefix: String,
  quota_bytes: u64,
  max_single_upload_bytes: u64,
  max_list_pages: usize,
  in_flight_bytes: Arc<Mutex<u64>>,
}

impl B2Backend {
  /// Create a `B2Backend` enforcing the fail-closed [`DEFAULT_B2_QUOTA_BYTES`]
  /// (1 GiB) storage cap and [`MAX_SINGLE_UPLOAD_BYTES`] (256 MiB) per-file cap.
  pub fn new(endpoint: &str, bucket: &str, key_id: &str, app_key: &str, user_prefix: &str) -> Self {
    Self::new_with_quota(endpoint, bucket, key_id, app_key, user_prefix, None)
  }

  /// Create a `B2Backend` with an optional custom BYO-B2 quota.
  ///
  /// Passing `None` falls back fail-closed to [`DEFAULT_B2_QUOTA_BYTES`] (1 GiB)
  /// so no caller can accidentally leave uploads uncapped.
  pub fn new_with_quota(
    endpoint: &str,
    bucket: &str,
    key_id: &str,
    app_key: &str,
    user_prefix: &str,
    quota_bytes: Option<u64>,
  ) -> Self {
    Self {
      client: crate::security::tls::hardened_http_client_builder()
        .expect("hardened TLS config should initialize")
        .build()
        .expect("reqwest client build should not fail"),
      endpoint: endpoint.trim_end_matches('/').to_string(),
      bucket: bucket.to_string(),
      key_id: key_id.to_string(),
      app_key: app_key.to_string(),
      user_prefix: user_prefix.trim_matches('/').to_string(),
      quota_bytes: quota_bytes.unwrap_or(DEFAULT_B2_QUOTA_BYTES),
      max_single_upload_bytes: MAX_SINGLE_UPLOAD_BYTES,
      max_list_pages: MAX_LIST_BUCKET_PAGES,
      in_flight_bytes: Arc::new(Mutex::new(0)),
    }
  }

  /// Override the storage quota for BYO-B2 users. Passing `None` resets to the
  /// fail-closed [`DEFAULT_B2_QUOTA_BYTES`] safety floor.
  pub fn with_quota(mut self, quota_bytes: Option<u64>) -> Self {
    self.quota_bytes = quota_bytes.unwrap_or(DEFAULT_B2_QUOTA_BYTES);
    self
  }

  /// Return the active fail-closed storage quota in bytes.
  pub fn quota_bytes(&self) -> u64 {
    self.quota_bytes
  }

  /// Return the active per-file upload size cap in bytes.
  pub fn max_single_upload_bytes(&self) -> u64 {
    self.max_single_upload_bytes
  }

  /// Validate a prospective upload of `upload_bytes` against the per-file size
  /// ceiling and cumulative bucket quota using overflow-checked arithmetic.
  pub fn check_upload_bounds(&self, used_bytes: u64, upload_bytes: u64) -> Result<(), UploadError> {
    if upload_bytes > self.max_single_upload_bytes {
      return Err(UploadError::UploadFailed(format!(
        "single file upload size ({upload_bytes} bytes) exceeds maximum allowed size of {} bytes",
        self.max_single_upload_bytes
      )));
    }
    let Some(projected) = used_bytes.checked_add(upload_bytes) else {
      return Err(UploadError::QuotaExceeded {
        used_bytes: u64::MAX,
        quota_bytes: self.quota_bytes,
      });
    };
    if projected > self.quota_bytes {
      return Err(UploadError::QuotaExceeded {
        used_bytes: projected,
        quota_bytes: self.quota_bytes,
      });
    }
    Ok(())
  }

  /// Atomically reserve `upload_bytes` against `used_bytes + in_flight_bytes`
  /// so concurrent `upload_file` calls cannot bypass `quota_bytes` via TOCTOU.
  fn reserve_in_flight(
    &self,
    used_bytes: u64,
    upload_bytes: u64,
  ) -> Result<InFlightReservation, UploadError> {
    let mut in_flight = self
      .in_flight_bytes
      .lock()
      .unwrap_or_else(|poisoned| poisoned.into_inner());
    let Some(effective_used) = used_bytes.checked_add(*in_flight) else {
      return Err(UploadError::QuotaExceeded {
        used_bytes: u64::MAX,
        quota_bytes: self.quota_bytes,
      });
    };
    self.check_upload_bounds(effective_used, upload_bytes)?;
    let Some(next_in_flight) = in_flight.checked_add(upload_bytes) else {
      return Err(UploadError::QuotaExceeded {
        used_bytes: u64::MAX,
        quota_bytes: self.quota_bytes,
      });
    };
    *in_flight = next_in_flight;
    Ok(InFlightReservation {
      counter: Arc::clone(&self.in_flight_bytes),
      bytes: upload_bytes,
    })
  }

  #[cfg(test)]
  fn with_max_single_upload_bytes_for_test(mut self, limit: u64) -> Self {
    self.max_single_upload_bytes = limit;
    self
  }

  #[cfg(test)]
  fn with_max_list_pages_for_test(mut self, pages: usize) -> Self {
    self.max_list_pages = pages;
    self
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
    let upload_bytes = data.len() as u64;
    // Fast fail-closed pre-check before touching the network.
    self.check_upload_bounds(0, upload_bytes)?;

    // Fail closed against cumulative bucket usage + concurrent in-flight uploads
    // so callers cannot exceed `quota_bytes` across sequential or racing uploads.
    let usage = self.get_usage().await?;
    let _reservation = self.reserve_in_flight(usage.used_bytes, upload_bytes)?;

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
      let body = read_bounded_response_text(response, MAX_ERROR_RESPONSE_BYTES)
        .await
        .unwrap_or_default();
      return Err(UploadError::AuthFailed(format!(
        "HTTP {}: {}",
        status, body
      )));
    }

    if !status.is_success() {
      let body = read_bounded_response_text(response, MAX_ERROR_RESPONSE_BYTES)
        .await
        .unwrap_or_default();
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

    let mut all_files = Vec::new();
    let mut continuation_token: Option<String> = None;

    for _page_idx in 0..self.max_list_pages {
      let mut url = self.bucket_url();
      url.push_str("?list-type=2");
      if !full_prefix.is_empty() {
        url.push_str(&format!("&prefix={}", urlencoding::encode(&full_prefix)));
      }
      if let Some(ref token) = continuation_token {
        url.push_str(&format!(
          "&continuation-token={}",
          urlencoding::encode(token)
        ));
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
        let body = read_bounded_response_text(response, MAX_ERROR_RESPONSE_BYTES)
          .await
          .unwrap_or_default();
        return Err(UploadError::AuthFailed(format!(
          "HTTP {}: {}",
          status, body
        )));
      }

      if !status.is_success() {
        let body = read_bounded_response_text(response, MAX_ERROR_RESPONSE_BYTES)
          .await
          .unwrap_or_default();
        return Err(UploadError::UploadFailed(format!(
          "HTTP {}: {}",
          status, body
        )));
      }

      let body = read_bounded_response_text(response, MAX_LIST_RESPONSE_BYTES).await?;
      let page = parse_s3_list_bucket_xml_page(&body, &self.user_prefix)?;
      all_files.extend(page.files);

      if !page.is_truncated {
        return Ok(all_files);
      }

      continuation_token = page.next_continuation_token;
    }

    Err(UploadError::UploadFailed(format!(
      "S3/B2 bucket listing remained truncated after maximum of {} pages; failing closed",
      self.max_list_pages
    )))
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
      let body = read_bounded_response_text(response, MAX_ERROR_RESPONSE_BYTES)
        .await
        .unwrap_or_default();
      return Err(UploadError::AuthFailed(format!(
        "HTTP {}: {}",
        status, body
      )));
    }

    if !status.is_success() {
      let body = read_bounded_response_text(response, MAX_ERROR_RESPONSE_BYTES)
        .await
        .unwrap_or_default();
      return Err(UploadError::UploadFailed(format!(
        "HTTP {}: {}",
        status, body
      )));
    }

    Ok(())
  }

  async fn get_usage(&self) -> Result<StorageUsage, UploadError> {
    // B2 doesn't have a direct usage endpoint via S3 API.
    // List all files and sum sizes using saturating arithmetic.
    let files = self.list_files(None).await?;
    let used_bytes = sum_file_sizes_saturating(&files);
    let file_count = files.len() as u64;

    Ok(StorageUsage {
      used_bytes,
      quota_bytes: Some(self.quota_bytes),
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
    let used_bytes = sum_file_sizes_saturating(&files);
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

/// Append `chunk` to `target` while enforcing [`MAX_XML_FIELD_BYTES`].
fn append_bounded_field(
  target: &mut String,
  chunk: &str,
  field_name: &str,
) -> Result<(), UploadError> {
  if target.len().saturating_add(chunk.len()) > MAX_XML_FIELD_BYTES {
    return Err(UploadError::UploadFailed(format!(
      "S3/B2 XML <{field_name}> field exceeded maximum length of {MAX_XML_FIELD_BYTES} bytes"
    )));
  }
  target.push_str(chunk);
  Ok(())
}

/// Validate that a relative object key returned from S3/B2 does not escape via
/// absolute paths, backslashes, control characters, or `.` / `..` segments.
fn is_safe_relative_key(key: &str) -> bool {
  !key.is_empty()
    && !key.starts_with('/')
    && !key.starts_with('\\')
    && !key.contains('\\')
    && !key.chars().any(char::is_control)
    && key
      .split('/')
      .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// Parsed page of an S3/Backblaze B2 `ListObjectsV2` XML response.
#[derive(Debug, Clone)]
pub struct S3ListBucketPage {
  pub files: Vec<RemoteFileInfo>,
  pub is_truncated: bool,
  pub next_continuation_token: Option<String>,
}

/// Parse a single page of an S3/Backblaze B2 `ListObjectsV2` XML response,
/// extracting `<Contents>` items along with `<IsTruncated>` and
/// `<NextContinuationToken>` pagination state.
///
/// Security invariants:
/// - Enforces [`MAX_LIST_BUCKET_ENTRIES`] on `<Contents>` entries and
///   [`MAX_XML_FIELD_BYTES`] on each parsed text field.
/// - Tracks XML nesting depth so only direct children of `<ListBucketResult>`
///   populate pagination state and only direct children of `<Contents>` populate
///   `Key`, `Size`, `ETag`, and `LastModified` (ignoring nested `<Owner><ID>`).
/// - Fails closed when `<IsTruncated>true</IsTruncated>` omits
///   `<NextContinuationToken>` or when `<IsTruncated>` is malformed.
/// - Filters out any `<Key>` outside `user_prefix/` (when non-empty) or containing
///   `..` / unsafe path traversal segments instead of falling back to the raw key.
pub fn parse_s3_list_bucket_xml_page(
  xml: &str,
  user_prefix: &str,
) -> Result<S3ListBucketPage, UploadError> {
  use quick_xml::Reader;
  use quick_xml::events::Event;

  let mut reader = Reader::from_str(xml);
  // Do NOT trim text globally so S3 keys with leading/trailing spaces stay intact.
  reader.config_mut().trim_text(false);

  let mut files = Vec::new();
  let mut entries_seen: usize = 0;
  let mut saw_list_bucket_result = false;
  let mut depth: usize = 0;
  let mut in_contents = false;
  let mut root_field_tag = String::new();
  let mut current_tag = String::new();
  let mut key = String::new();
  let mut size_raw = String::new();
  let mut content_hash = String::new();
  let mut uploaded_at = String::new();
  let mut is_truncated_raw = String::new();
  let mut next_continuation_token_raw = String::new();

  let normalized_prefix = user_prefix.trim_matches('/');
  let strip_prefix = if normalized_prefix.is_empty() {
    String::new()
  } else {
    format!("{normalized_prefix}/")
  };

  loop {
    match reader.read_event() {
      Ok(Event::Start(e)) => {
        depth = depth.saturating_add(1);
        let tag = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
        if depth == 1 && tag == "ListBucketResult" {
          saw_list_bucket_result = true;
        } else if saw_list_bucket_result && depth == 2 && !in_contents {
          if tag == "Contents" {
            entries_seen = entries_seen.saturating_add(1);
            if entries_seen > MAX_LIST_BUCKET_ENTRIES {
              return Err(UploadError::UploadFailed(format!(
                "S3/B2 XML response exceeded maximum of {MAX_LIST_BUCKET_ENTRIES} entries"
              )));
            }
            in_contents = true;
            current_tag.clear();
            key.clear();
            size_raw.clear();
            content_hash.clear();
            uploaded_at.clear();
          } else if tag == "IsTruncated" || tag == "NextContinuationToken" {
            root_field_tag = tag;
          }
        } else if in_contents {
          if depth == 3 {
            current_tag = tag;
          } else {
            // Ignore nested elements (e.g. <Owner><ID> or nested <Key>/<Size>).
            current_tag.clear();
          }
        }
      }
      Ok(Event::Empty(e)) => {
        if depth == 0 && e.local_name().as_ref() == b"ListBucketResult" {
          saw_list_bucket_result = true;
        }
      }
      Ok(Event::Text(e)) => {
        if in_contents && depth == 3 && !current_tag.is_empty() {
          let text = e
            .unescape()
            .map_err(|err| UploadError::UploadFailed(format!("XML unescape error: {err}")))?;
          match current_tag.as_str() {
            "Key" => append_bounded_field(&mut key, &text, "Key")?,
            "Size" => append_bounded_field(&mut size_raw, &text, "Size")?,
            "ETag" => append_bounded_field(&mut content_hash, &text, "ETag")?,
            "LastModified" => append_bounded_field(&mut uploaded_at, &text, "LastModified")?,
            _ => {}
          }
        } else if !in_contents && depth == 2 && !root_field_tag.is_empty() {
          let text = e
            .unescape()
            .map_err(|err| UploadError::UploadFailed(format!("XML unescape error: {err}")))?;
          match root_field_tag.as_str() {
            "IsTruncated" => append_bounded_field(&mut is_truncated_raw, &text, "IsTruncated")?,
            "NextContinuationToken" => append_bounded_field(
              &mut next_continuation_token_raw,
              &text,
              "NextContinuationToken",
            )?,
            _ => {}
          }
        }
      }
      Ok(Event::CData(e)) => {
        if in_contents && depth == 3 && !current_tag.is_empty() {
          let text = String::from_utf8_lossy(e.as_ref());
          match current_tag.as_str() {
            "Key" => append_bounded_field(&mut key, &text, "Key")?,
            "Size" => append_bounded_field(&mut size_raw, &text, "Size")?,
            "ETag" => append_bounded_field(&mut content_hash, &text, "ETag")?,
            "LastModified" => append_bounded_field(&mut uploaded_at, &text, "LastModified")?,
            _ => {}
          }
        } else if !in_contents && depth == 2 && !root_field_tag.is_empty() {
          let text = String::from_utf8_lossy(e.as_ref());
          match root_field_tag.as_str() {
            "IsTruncated" => append_bounded_field(&mut is_truncated_raw, &text, "IsTruncated")?,
            "NextContinuationToken" => append_bounded_field(
              &mut next_continuation_token_raw,
              &text,
              "NextContinuationToken",
            )?,
            _ => {}
          }
        }
      }
      Ok(Event::End(_)) => {
        if in_contents && depth == 2 {
          in_contents = false;
          current_tag.clear();
          if !key.is_empty() {
            let relative_key = if !strip_prefix.is_empty() {
              let Some(stripped) = key.strip_prefix(&strip_prefix) else {
                warn!(
                  key = %key,
                  prefix = %strip_prefix,
                  "skipping S3/B2 listing key outside user_prefix"
                );
                depth = depth.saturating_sub(1);
                continue;
              };
              stripped.to_string()
            } else {
              key.clone()
            };

            if !is_safe_relative_key(&relative_key) {
              warn!(
                key = %key,
                "skipping S3/B2 listing key containing disallowed path traversal or control chars"
              );
              depth = depth.saturating_sub(1);
              continue;
            }

            let size_bytes = size_raw.trim().parse::<u64>().map_err(|_| {
              UploadError::UploadFailed(format!(
                "invalid S3/B2 XML <Size> value: '{}'",
                size_raw.trim()
              ))
            })?;

            files.push(RemoteFileInfo {
              key: relative_key,
              size_bytes,
              content_hash: content_hash.trim().trim_matches('"').to_string(),
              uploaded_at: uploaded_at.trim().to_string(),
            });
          }
        } else if in_contents && depth == 3 {
          current_tag.clear();
        } else if !in_contents && depth == 2 {
          root_field_tag.clear();
        }
        depth = depth.saturating_sub(1);
      }
      Ok(Event::Eof) => break,
      Err(err) => {
        return Err(UploadError::UploadFailed(format!(
          "invalid S3/B2 XML response: {err}"
        )));
      }
      _ => {}
    }
  }

  if !saw_list_bucket_result {
    return Err(UploadError::UploadFailed(
      "S3/B2 XML response missing <ListBucketResult> root element".into(),
    ));
  }

  let is_truncated = match is_truncated_raw.trim().to_ascii_lowercase().as_str() {
    "" | "false" => false,
    "true" => true,
    other => {
      return Err(UploadError::UploadFailed(format!(
        "invalid S3/B2 XML <IsTruncated> value: '{other}'"
      )));
    }
  };

  let next_continuation_token = {
    let trimmed = next_continuation_token_raw.trim();
    if trimmed.is_empty() {
      None
    } else {
      Some(trimmed.to_string())
    }
  };

  if is_truncated && next_continuation_token.is_none() {
    return Err(UploadError::UploadFailed(
      "S3/B2 XML response reported <IsTruncated>true</IsTruncated> without <NextContinuationToken>"
        .into(),
    ));
  }

  Ok(S3ListBucketPage {
    files,
    is_truncated,
    next_continuation_token,
  })
}

/// Parse an S3/Backblaze B2 `ListObjectsV2` XML response into `RemoteFileInfo` items.
///
/// Strips `user_prefix/` from returned keys so callers receive user-relative keys
/// matching `LocalBackend::list_files`.
pub fn parse_s3_list_bucket_xml(
  xml: &str,
  user_prefix: &str,
) -> Result<Vec<RemoteFileInfo>, UploadError> {
  parse_s3_list_bucket_xml_page(xml, user_prefix).map(|page| page.files)
}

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
    let tmp = TempDir::new().expect("create tempdir");
    let backend = local_backend(&tmp);

    let data = b"backup payload";
    let hash = sha256_hex(data);

    let info = backend
      .upload_file("docs/file1.enc", data, &hash)
      .await
      .expect("upload file1");
    assert_eq!(info.key, "docs/file1.enc");
    assert_eq!(info.size_bytes, data.len() as u64);
    assert_eq!(info.content_hash, hash);

    let files = backend.list_files(None).await.expect("list files");
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].key, "docs/file1.enc");
  }

  #[tokio::test]
  async fn local_upload_and_delete() {
    let tmp = TempDir::new().expect("create tempdir");
    let backend = local_backend(&tmp);

    let data = b"to be deleted";
    let hash = sha256_hex(data);

    backend
      .upload_file("temp.enc", data, &hash)
      .await
      .expect("upload temp.enc");

    let files = backend.list_files(None).await.expect("list files");
    assert_eq!(files.len(), 1);

    backend
      .delete_file("temp.enc")
      .await
      .expect("delete temp.enc");

    let files = backend
      .list_files(None)
      .await
      .expect("list files after delete");
    assert_eq!(files.len(), 0);

    assert!(!tmp.path().join("temp.enc").exists());
    assert!(!tmp.path().join("temp.enc.meta.json").exists());
  }

  #[tokio::test]
  async fn local_file_exists_check() {
    let tmp = TempDir::new().expect("create tempdir");
    let backend = local_backend(&tmp);

    let data = b"unique content";
    let hash = sha256_hex(data);

    assert!(
      !backend
        .file_exists(&hash)
        .await
        .expect("check non-existent")
    );

    backend
      .upload_file("check.enc", data, &hash)
      .await
      .expect("upload check.enc");

    assert!(backend.file_exists(&hash).await.expect("check existing"));
    assert!(
      !backend
        .file_exists("nonexistent_hash")
        .await
        .expect("check missing hash")
    );
  }

  #[tokio::test]
  async fn local_get_usage_tracking() {
    let tmp = TempDir::new().expect("create tempdir");
    let backend = local_backend(&tmp);

    let usage = backend.get_usage().await.expect("get empty usage");
    assert_eq!(usage.used_bytes, 0);
    assert_eq!(usage.file_count, 0);

    let data1 = b"first file data";
    let data2 = b"second file payload";
    backend
      .upload_file("a.enc", data1, &sha256_hex(data1))
      .await
      .expect("upload a.enc");
    backend
      .upload_file("b.enc", data2, &sha256_hex(data2))
      .await
      .expect("upload b.enc");

    let usage = backend.get_usage().await.expect("get usage");
    assert_eq!(usage.file_count, 2);
    assert_eq!(usage.used_bytes, (data1.len() + data2.len()) as u64);
    assert!(usage.quota_bytes.is_none());
  }

  #[tokio::test]
  async fn local_duplicate_upload_overwrites() {
    let tmp = TempDir::new().expect("create tempdir");
    let backend = local_backend(&tmp);

    let data_v1 = b"version 1";
    let data_v2 = b"version 2 longer";
    let hash_v1 = sha256_hex(data_v1);
    let hash_v2 = sha256_hex(data_v2);

    backend
      .upload_file("doc.enc", data_v1, &hash_v1)
      .await
      .expect("upload v1");
    backend
      .upload_file("doc.enc", data_v2, &hash_v2)
      .await
      .expect("upload v2");

    let files = backend.list_files(None).await.expect("list files");
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].size_bytes, data_v2.len() as u64);
    assert_eq!(files[0].content_hash, hash_v2);

    let on_disk = std::fs::read(tmp.path().join("doc.enc")).expect("read doc.enc");
    assert_eq!(on_disk, data_v2);
  }

  #[tokio::test]
  async fn local_list_with_prefix() {
    let tmp = TempDir::new().expect("create tempdir");
    let backend = local_backend(&tmp);

    let data = b"x";
    let hash = sha256_hex(data);

    backend
      .upload_file("docs/a.enc", data, &hash)
      .await
      .expect("upload docs/a.enc");
    backend
      .upload_file("docs/b.enc", data, &hash)
      .await
      .expect("upload docs/b.enc");
    backend
      .upload_file("pics/c.enc", data, &hash)
      .await
      .expect("upload pics/c.enc");

    let docs = backend.list_files(Some("docs/")).await.expect("list docs");
    assert_eq!(docs.len(), 2);

    let pics = backend.list_files(Some("pics/")).await.expect("list pics");
    assert_eq!(pics.len(), 1);

    let all = backend.list_files(None).await.expect("list all");
    assert_eq!(all.len(), 3);
  }

  #[tokio::test]
  async fn local_delete_nonexistent_succeeds() {
    let tmp = TempDir::new().expect("create tempdir");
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
    assert_eq!(b2.quota_bytes(), DEFAULT_B2_QUOTA_BYTES);
    assert_eq!(b2.max_single_upload_bytes(), MAX_SINGLE_UPLOAD_BYTES);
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
      .decode(header.strip_prefix("Basic ").expect("Basic prefix"))
      .expect("base64 decode");
    assert_eq!(
      String::from_utf8(decoded).expect("utf8 credentials"),
      "myKeyId:myAppKey"
    );
  }

  #[test]
  fn b2_quota_defaults_fail_closed_and_allows_byo_override() {
    let default_b2 = B2Backend::new_with_quota("https://example.com", "bkt", "k", "s", "u1", None);
    assert_eq!(default_b2.quota_bytes(), DEFAULT_B2_QUOTA_BYTES);

    // Per-file cap rejects > 256 MiB even when quota is much larger.
    let byo_b2 = default_b2.with_quota(Some(10 * 1024 * 1024 * 1024));
    assert_eq!(byo_b2.quota_bytes(), 10 * 1024 * 1024 * 1024);
    assert!(
      byo_b2
        .check_upload_bounds(0, MAX_SINGLE_UPLOAD_BYTES)
        .is_ok()
    );
    let single_err = byo_b2
      .check_upload_bounds(0, MAX_SINGLE_UPLOAD_BYTES + 1)
      .expect_err("single file above 256 MiB must fail");
    assert!(
      single_err
        .to_string()
        .contains("exceeds maximum allowed size")
    );

    // Resetting quota to None returns to the fail-closed 1 GiB floor.
    let reset_b2 = byo_b2.with_quota(None);
    assert_eq!(reset_b2.quota_bytes(), DEFAULT_B2_QUOTA_BYTES);

    // Exact boundary passes; 1 byte over fails closed with QuotaExceeded.
    assert!(
      reset_b2
        .check_upload_bounds(DEFAULT_B2_QUOTA_BYTES - 64, 64)
        .is_ok()
    );
    let over_err = reset_b2
      .check_upload_bounds(DEFAULT_B2_QUOTA_BYTES - 64, 65)
      .expect_err("exceeding default 1 GiB quota must fail closed");
    assert!(matches!(
      over_err,
      UploadError::QuotaExceeded {
        used_bytes,
        quota_bytes
      } if used_bytes == DEFAULT_B2_QUOTA_BYTES + 1 && quota_bytes == DEFAULT_B2_QUOTA_BYTES
    ));

    // Checked addition prevents u64 overflow bypass even if quota_bytes == u64::MAX.
    let overflow_err = reset_b2
      .check_upload_bounds(u64::MAX - 5, 10)
      .expect_err("overflowing sum must fail closed");
    assert!(matches!(overflow_err, UploadError::QuotaExceeded { .. }));

    let max_quota_b2 = reset_b2.with_quota(Some(u64::MAX));
    let max_overflow_err = max_quota_b2
      .check_upload_bounds(u64::MAX, 1)
      .expect_err("u64::MAX + 1 must fail closed even when quota_bytes == u64::MAX");
    assert!(matches!(
      max_overflow_err,
      UploadError::QuotaExceeded { .. }
    ));
  }

  #[tokio::test]
  async fn b2_upload_enforces_default_quota_and_respects_byo_quota_end_to_end() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // 1. Pre-network rejection when payload exceeds per-file cap or quota.
    let strict = B2Backend::new("http://127.0.0.1:1", "bkt", "k", "s", "user-1")
      .with_max_single_upload_bytes_for_test(16);
    let too_big_file = strict
      .upload_file("big.enc", &[0u8; 17], "hash")
      .await
      .expect_err("per-file cap must reject before network");
    assert!(
      too_big_file
        .to_string()
        .contains("exceeds maximum allowed size")
    );

    let tiny_quota =
      B2Backend::new("http://127.0.0.1:1", "bkt", "k", "s", "user-1").with_quota(Some(10));
    let over_tiny_quota = tiny_quota
      .upload_file("over.enc", &[0u8; 11], "hash")
      .await
      .expect_err("quota cap must reject before network");
    assert!(matches!(
      over_tiny_quota,
      UploadError::QuotaExceeded {
        used_bytes: 11,
        quota_bytes: 10
      }
    ));

    // 2. Mock B2 S3 server reporting existing usage = DEFAULT_B2_QUOTA_BYTES - 10.
    let existing_size = DEFAULT_B2_QUOTA_BYTES - 10;
    let xml = format!(
      "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><Contents><Key>user-1/existing.enc</Key><Size>{existing_size}</Size><ETag>\"aaa\"</ETag><LastModified>2026-12-10T00:00:00Z</LastModified></Contents></ListBucketResult>"
    );

    let put_count = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0")
      .await
      .expect("bind mock B2 server");
    let addr = listener.local_addr().expect("get local addr");

    let put_count_srv = Arc::clone(&put_count);
    let xml_srv = xml.clone();
    let server = tokio::spawn(async move {
      // Handle 3 requests:
      //   1) GET list for default-quota upload (rejected before PUT)
      //   2) GET list for BYO-quota upload
      //   3) PUT for BYO-quota upload
      for _ in 0..3 {
        let (mut socket, _) = listener.accept().await.expect("accept connection");
        let mut req_buf = [0u8; 2048];
        let n = socket.read(&mut req_buf).await.expect("read request");
        let req_line = String::from_utf8_lossy(&req_buf[..n]);
        if req_line.starts_with("PUT ") {
          put_count_srv.fetch_add(1, Ordering::SeqCst);
          let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
          socket
            .write_all(resp.as_bytes())
            .await
            .expect("write PUT resp");
        } else {
          let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            xml_srv.len(),
            xml_srv
          );
          socket
            .write_all(resp.as_bytes())
            .await
            .expect("write GET resp");
        }
      }
    });

    // Default 1 GiB quota rejects a 20-byte upload when 1 GiB - 10 bytes are already used.
    let default_b2 = B2Backend::new(&format!("http://{addr}"), "bkt", "k", "s", "user-1");
    let err = default_b2
      .upload_file("new.enc", &[1u8; 20], "hash20")
      .await
      .expect_err("default quota must reject cumulative overflow");
    assert!(matches!(
      err,
      UploadError::QuotaExceeded {
        used_bytes,
        quota_bytes
      } if used_bytes == DEFAULT_B2_QUOTA_BYTES + 10 && quota_bytes == DEFAULT_B2_QUOTA_BYTES
    ));
    assert_eq!(
      put_count.load(Ordering::SeqCst),
      0,
      "PUT must not be sent when quota check fails"
    );

    // Custom BYO-B2 quota (1 GiB + 1 KiB) allows the same 20-byte upload.
    let byo_b2 = B2Backend::new_with_quota(
      &format!("http://{addr}"),
      "bkt",
      "k",
      "s",
      "user-1",
      Some(DEFAULT_B2_QUOTA_BYTES + 1024),
    );
    let info = byo_b2
      .upload_file("new.enc", &[1u8; 20], "hash20")
      .await
      .expect("BYO quota upload should succeed");
    assert_eq!(info.size_bytes, 20);
    assert_eq!(put_count.load(Ordering::SeqCst), 1);

    server
      .await
      .expect("mock server task should finish cleanly");
  }

  #[tokio::test]
  async fn b2_list_files_paginates_and_fails_closed_on_missing_token_or_page_cap() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // 1. Parser rejects <IsTruncated>true</IsTruncated> without <NextContinuationToken>.
    let missing_token_xml = r#"<ListBucketResult><IsTruncated>true</IsTruncated><Contents><Key>u/a.enc</Key><Size>10</Size></Contents></ListBucketResult>"#;
    let err = parse_s3_list_bucket_xml_page(missing_token_xml, "u")
      .expect_err("truncated without token must fail closed");
    assert!(err.to_string().contains("NextContinuationToken"));

    // 2. End-to-end 2-page listing sums usage across both pages.
    let page1 = r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>tok-page-2</NextContinuationToken><Contents><Key>user-1/p1.enc</Key><Size>600</Size><ETag>"h1"</ETag><LastModified>2026-12-10T00:00:00Z</LastModified></Contents></ListBucketResult>"#;
    let page2 = r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>user-1/p2.enc</Key><Size>500</Size><ETag>"h2"</ETag><LastModified>2026-12-10T00:01:00Z</LastModified></Contents></ListBucketResult>"#;

    let listener = TcpListener::bind("127.0.0.1:0")
      .await
      .expect("bind paginated server");
    let addr = listener.local_addr().expect("paginated server addr");

    let server = tokio::spawn(async move {
      for expected_page in 0..2 {
        let (mut socket, _) = listener.accept().await.expect("accept paginated req");
        let mut buf = [0u8; 2048];
        let n = socket.read(&mut buf).await.expect("read paginated req");
        let req = String::from_utf8_lossy(&buf[..n]);
        let body = if expected_page == 0 {
          assert!(!req.contains("continuation-token="));
          page1
        } else {
          assert!(req.contains("continuation-token=tok-page-2"));
          page2
        };
        let resp = format!(
          "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
          body.len(),
          body
        );
        socket
          .write_all(resp.as_bytes())
          .await
          .expect("write paginated resp");
      }
    });

    let b2 = B2Backend::new(&format!("http://{addr}"), "bkt", "k", "s", "user-1");
    let usage = b2.get_usage().await.expect("paginated get_usage");
    assert_eq!(usage.file_count, 2);
    assert_eq!(usage.used_bytes, 1100);
    assert_eq!(usage.quota_bytes, Some(DEFAULT_B2_QUOTA_BYTES));
    server.await.expect("paginated server done");

    // 3. Listing still truncated after max_list_pages fails closed.
    let listener_cap = TcpListener::bind("127.0.0.1:0")
      .await
      .expect("bind cap server");
    let addr_cap = listener_cap.local_addr().expect("cap server addr");
    let cap_server = tokio::spawn(async move {
      for _ in 0..2 {
        let (mut socket, _) = listener_cap.accept().await.expect("accept cap req");
        let mut buf = [0u8; 2048];
        let _ = socket.read(&mut buf).await;
        let resp = format!(
          "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
          page1.len(),
          page1
        );
        socket
          .write_all(resp.as_bytes())
          .await
          .expect("write cap resp");
      }
    });

    let capped_b2 = B2Backend::new(&format!("http://{addr_cap}"), "bkt", "k", "s", "user-1")
      .with_max_list_pages_for_test(2);
    let cap_err = capped_b2
      .get_usage()
      .await
      .expect_err("truncated listing at page cap must fail closed");
    assert!(cap_err.to_string().contains("remained truncated"));
    cap_server.await.expect("cap server done");
  }

  #[tokio::test]
  async fn b2_concurrent_uploads_cannot_bypass_quota_via_toctou() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Barrier;

    // Bucket currently holds 60 bytes; quota is 100 bytes; two concurrent
    // uploads of 30 bytes each would total 120 > 100, so only one may succeed.
    let list_xml = r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>user-1/base.enc</Key><Size>60</Size><ETag>"h0"</ETag><LastModified>2026-12-10T00:00:00Z</LastModified></Contents></ListBucketResult>"#;

    let listener = TcpListener::bind("127.0.0.1:0")
      .await
      .expect("bind concurrent server");
    let addr = listener.local_addr().expect("concurrent server addr");

    let put_count = Arc::new(AtomicUsize::new(0));
    let put_count_srv = Arc::clone(&put_count);
    let get_barrier = Arc::new(Barrier::new(2));

    // Spawn accept loop handling both synchronized GETs and the single allowed PUT.
    let server = tokio::spawn(async move {
      let mut handles = Vec::new();
      for _ in 0..3 {
        let (mut socket, _) = listener.accept().await.expect("accept concurrent req");
        let put_counter = Arc::clone(&put_count_srv);
        let barrier = Arc::clone(&get_barrier);
        handles.push(tokio::spawn(async move {
          let mut buf = [0u8; 2048];
          let n = socket.read(&mut buf).await.expect("read concurrent req");
          let req = String::from_utf8_lossy(&buf[..n]);
          if req.starts_with("PUT ") {
            put_counter.fetch_add(1, Ordering::SeqCst);
            // Hold PUT open briefly so the second upload's reservation runs while in-flight.
            tokio::time::sleep(std::time::Duration::from_millis(80)).await;
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            socket
              .write_all(resp.as_bytes())
              .await
              .expect("write PUT resp");
          } else {
            // Synchronize both GET list responses so both callers observe used_bytes = 60 simultaneously.
            barrier.wait().await;
            let resp = format!(
              "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
              list_xml.len(),
              list_xml
            );
            socket
              .write_all(resp.as_bytes())
              .await
              .expect("write GET resp");
          }
        }));
      }
      for h in handles {
        h.await.expect("handler finished");
      }
    });

    let b2 = Arc::new(B2Backend::new_with_quota(
      &format!("http://{addr}"),
      "bkt",
      "k",
      "s",
      "user-1",
      Some(100),
    ));

    let b2_a = Arc::clone(&b2);
    let b2_b = Arc::clone(&b2);
    let (res_a, res_b) = tokio::join!(
      b2_a.upload_file("a.enc", &[1u8; 30], "ha"),
      b2_b.upload_file("b.enc", &[2u8; 30], "hb"),
    );

    let ok_count = usize::from(res_a.is_ok()) + usize::from(res_b.is_ok());
    let quota_err_count = usize::from(matches!(res_a, Err(UploadError::QuotaExceeded { .. })))
      + usize::from(matches!(res_b, Err(UploadError::QuotaExceeded { .. })));

    assert_eq!(ok_count, 1, "exactly one racing upload must succeed");
    assert_eq!(
      quota_err_count, 1,
      "the second racing upload must fail closed with QuotaExceeded"
    );
    assert_eq!(put_count.load(Ordering::SeqCst), 1);

    // Reservation must be fully released after Drop.
    let remaining_in_flight = *b2
      .in_flight_bytes
      .lock()
      .expect("lock in_flight_bytes after completion");
    assert_eq!(remaining_in_flight, 0);

    server.await.expect("concurrent server done");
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

    let json = serde_json::to_string(&info).expect("serialize RemoteFileInfo");
    let deserialized: RemoteFileInfo =
      serde_json::from_str(&json).expect("deserialize RemoteFileInfo");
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

    let json = serde_json::to_string(&usage).expect("serialize StorageUsage");
    let deserialized: StorageUsage = serde_json::from_str(&json).expect("deserialize StorageUsage");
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
    let dir = TempDir::new().expect("create tempdir");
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

  #[test]
  fn parse_s3_list_bucket_xml_extracts_objects_and_strips_prefix() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>justfixit-backups</Name>
  <Contents>
    <Key>user-42/docs/notes.enc</Key>
    <LastModified>2026-12-05T06:00:00.000Z</LastModified>
    <ETag>&quot;abc123def456&quot;</ETag>
    <Size>4096</Size>
  </Contents>
  <Contents>
    <Key>user-42/photos/pic.enc</Key>
    <LastModified>2026-12-05T06:05:00.000Z</LastModified>
    <ETag>"deadbeef"</ETag>
    <Size>8192</Size>
  </Contents>
</ListBucketResult>"#;

    let items = parse_s3_list_bucket_xml(xml, "user-42").expect("parse S3 XML");
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].key, "docs/notes.enc");
    assert_eq!(items[0].size_bytes, 4096);
    assert_eq!(items[0].content_hash, "abc123def456");
    assert_eq!(items[0].uploaded_at, "2026-12-05T06:00:00.000Z");
    assert_eq!(items[1].key, "photos/pic.enc");
    assert_eq!(items[1].content_hash, "deadbeef");
  }

  #[tokio::test]
  async fn usage_sum_saturates_on_u64_overflow() {
    let huge_files = vec![
      RemoteFileInfo {
        key: "a.enc".to_string(),
        size_bytes: u64::MAX - 10,
        content_hash: "h1".to_string(),
        uploaded_at: String::new(),
      },
      RemoteFileInfo {
        key: "b.enc".to_string(),
        size_bytes: 100,
        content_hash: "h2".to_string(),
        uploaded_at: String::new(),
      },
    ];
    assert_eq!(sum_file_sizes_saturating(&huge_files), u64::MAX);

    // Also verify LocalBackend::get_usage saturates on huge sidecar metadata instead of aborting.
    let tmp = TempDir::new().expect("create tempdir");
    let backend = local_backend(&tmp);
    backend
      .upload_file("a.enc", b"a", "h1")
      .await
      .expect("upload a.enc");
    backend
      .upload_file("b.enc", b"b", "h2")
      .await
      .expect("upload b.enc");
    std::fs::write(
      tmp.path().join("a.enc.meta.json"),
      serde_json::to_string(&huge_files[0]).expect("serialize meta 0"),
    )
    .expect("write meta 0");
    std::fs::write(
      tmp.path().join("b.enc.meta.json"),
      serde_json::to_string(&huge_files[1]).expect("serialize meta 1"),
    )
    .expect("write meta 1");

    let usage = backend.get_usage().await.expect("get saturated usage");
    assert_eq!(usage.file_count, 2);
    assert_eq!(usage.used_bytes, u64::MAX);
  }

  #[test]
  fn parse_s3_list_bucket_xml_enforces_entry_cap() {
    let mut xml = String::from("<ListBucketResult>");
    for i in 0..=MAX_LIST_BUCKET_ENTRIES {
      xml.push_str(&format!(
        "<Contents><Key>user-1/f{i}.enc</Key><Size>1</Size></Contents>"
      ));
    }
    xml.push_str("</ListBucketResult>");

    let err = parse_s3_list_bucket_xml(&xml, "user-1").expect_err("entry cap error");
    assert!(
      err.to_string().contains("exceeded maximum"),
      "unexpected error: {err}"
    );
  }

  #[test]
  fn parse_s3_list_bucket_xml_enforces_field_length_cap() {
    let oversized_key = format!("user-1/{}", "a".repeat(MAX_XML_FIELD_BYTES + 1));
    let xml = format!(
      "<ListBucketResult><Contents><Key>{oversized_key}</Key><Size>1</Size></Contents></ListBucketResult>"
    );
    let err = parse_s3_list_bucket_xml(&xml, "user-1").expect_err("field length cap error");
    assert!(
      err.to_string().contains("exceeded maximum length"),
      "unexpected error: {err}"
    );
  }

  #[test]
  fn parse_s3_list_bucket_xml_ignores_nested_owner_and_non_direct_children() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult>
  <Contents>
    <Owner>
      <ID>owner-should-be-ignored</ID>
      <Key>user-42/poisoned.enc</Key>
      <Size>999999</Size>
      <ETag>"bad"</ETag>
      <LastModified>1999-01-01T00:00:00Z</LastModified>
    </Owner>
    <Key>user-42/docs/clean.enc</Key>
    <LastModified>2026-12-06T00:00:00Z</LastModified>
    <ETag>"goodhash"</ETag>
    <Size>512</Size>
  </Contents>
</ListBucketResult>"#;

    let items = parse_s3_list_bucket_xml(xml, "user-42").expect("parse S3 XML with <Owner>");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].key, "docs/clean.enc");
    assert_eq!(items[0].size_bytes, 512);
    assert_eq!(items[0].content_hash, "goodhash");
    assert_eq!(items[0].uploaded_at, "2026-12-06T00:00:00Z");
  }

  #[test]
  fn parse_s3_list_bucket_xml_filters_outside_prefix_and_traversal_keys() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult>
  <Contents>
    <Key>other-user/secret.enc</Key>
    <Size>100</Size>
  </Contents>
  <Contents>
    <Key>user-42/../other-user/secret.enc</Key>
    <Size>200</Size>
  </Contents>
  <Contents>
    <Key>user-42/docs/../escape.enc</Key>
    <Size>300</Size>
  </Contents>
  <Contents>
    <Key>user-42/</Key>
    <Size>0</Size>
  </Contents>
  <Contents>
    <Key>user-42/valid/report.enc</Key>
    <Size>400</Size>
  </Contents>
</ListBucketResult>"#;

    let items = parse_s3_list_bucket_xml(xml, "user-42").expect("parse S3 XML");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].key, "valid/report.enc");
    assert_eq!(items[0].size_bytes, 400);
  }

  #[tokio::test]
  async fn read_bounded_response_text_rejects_oversized_content_length_and_stream() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // 1. Oversized Content-Length header rejected immediately.
    let listener1 = TcpListener::bind("127.0.0.1:0")
      .await
      .expect("bind listener1");
    let addr1 = listener1.local_addr().expect("addr1");
    let server1 = tokio::spawn(async move {
      let (mut socket, _) = listener1.accept().await.expect("accept1");
      let mut req_buf = [0u8; 512];
      let _ = socket.read(&mut req_buf).await;
      let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        MAX_LIST_RESPONSE_BYTES + 1
      );
      let _ = socket.write_all(resp.as_bytes()).await;
    });

    let b2 = B2Backend::new(&format!("http://{addr1}"), "bkt", "k", "s", "user-1");
    let err = b2
      .list_files(None)
      .await
      .expect_err("oversized Content-Length error");
    assert!(
      err.to_string().contains("exceeds maximum allowed size"),
      "expected Content-Length cap error, got: {err}"
    );
    let _ = server1.await;

    // 2. Chunked stream without Content-Length exceeding byte cap rejected mid-stream.
    let listener2 = TcpListener::bind("127.0.0.1:0")
      .await
      .expect("bind listener2");
    let addr2 = listener2.local_addr().expect("addr2");
    let server2 = tokio::spawn(async move {
      let (mut socket, _) = listener2.accept().await.expect("accept2");
      let mut req_buf = [0u8; 512];
      let _ = socket.read(&mut req_buf).await;
      let body = "x".repeat(256);
      let resp = format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        body.len(),
        body
      );
      let _ = socket.write_all(resp.as_bytes()).await;
    });

    let resp = reqwest::Client::new()
      .get(format!("http://{addr2}/"))
      .send()
      .await
      .expect("send chunked req");
    let stream_err = read_bounded_response_text(resp, 128)
      .await
      .expect_err("chunked overflow error");
    assert!(
      stream_err
        .to_string()
        .contains("exceeded maximum allowed size"),
      "expected streaming cap error, got: {stream_err}"
    );
    let _ = server2.await;
  }
}
