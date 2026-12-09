//! Upload backends for encrypted backup data.
//!
//! The `BackupDestination` trait defines a provider-agnostic upload interface.
//! The `B2Backend` implementation uses the Backblaze B2 S3-compatible API.
//! The `LocalBackend` stores files on disk for testing and offline mode.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{debug, warn};

/// Maximum HTTP response body size accepted from Backblaze B2 `ListObjectsV2` (16 MiB).
pub const MAX_LIST_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum HTTP error body size buffered from B2 error responses (64 KiB).
const MAX_ERROR_RESPONSE_BYTES: usize = 64 * 1024;

/// Maximum number of `<Contents>` entries accepted in a single S3/B2 listing XML response.
pub const MAX_LIST_BUCKET_ENTRIES: usize = 10_000;

/// Maximum byte length of any single XML text field (`Key`, `Size`, `ETag`, `LastModified`).
pub const MAX_XML_FIELD_BYTES: usize = 4096;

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
      client: crate::security::tls::hardened_http_client_builder()
        .expect("hardened TLS config should initialize")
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

    parse_s3_list_bucket_xml(&body, &self.user_prefix)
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

/// Parse an S3/Backblaze B2 `ListObjectsV2` XML response into `RemoteFileInfo` items.
///
/// Strips `user_prefix/` from returned keys so callers receive user-relative keys
/// matching `LocalBackend::list_files`.
///
/// Security invariants:
/// - Enforces [`MAX_LIST_BUCKET_ENTRIES`] on `<Contents>` entries and
///   [`MAX_XML_FIELD_BYTES`] on each parsed text field.
/// - Tracks XML nesting depth inside `<Contents>` so only direct children
///   (`depth == 1`) populate `Key`, `Size`, `ETag`, and `LastModified`, ignoring
///   nested structures such as `<Owner><ID>`.
/// - Filters out any `<Key>` outside `user_prefix/` (when non-empty) or containing
///   `..` / unsafe path traversal segments instead of falling back to the raw key.
pub fn parse_s3_list_bucket_xml(
  xml: &str,
  user_prefix: &str,
) -> Result<Vec<RemoteFileInfo>, UploadError> {
  use quick_xml::Reader;
  use quick_xml::events::Event;

  let mut reader = Reader::from_str(xml);
  // Do NOT trim text globally so S3 keys with leading/trailing spaces stay intact.
  reader.config_mut().trim_text(false);

  let mut files = Vec::new();
  let mut entries_seen: usize = 0;
  let mut saw_list_bucket_result = false;
  let mut in_contents = false;
  let mut contents_depth: usize = 0;
  let mut current_tag = String::new();
  let mut key = String::new();
  let mut size_raw = String::new();
  let mut content_hash = String::new();
  let mut uploaded_at = String::new();

  let normalized_prefix = user_prefix.trim_matches('/');
  let strip_prefix = if normalized_prefix.is_empty() {
    String::new()
  } else {
    format!("{normalized_prefix}/")
  };

  loop {
    match reader.read_event() {
      Ok(Event::Start(e)) => {
        let tag = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
        if !in_contents {
          if tag == "ListBucketResult" {
            saw_list_bucket_result = true;
          } else if tag == "Contents" {
            entries_seen = entries_seen.saturating_add(1);
            if entries_seen > MAX_LIST_BUCKET_ENTRIES {
              return Err(UploadError::UploadFailed(format!(
                "S3/B2 XML response exceeded maximum of {MAX_LIST_BUCKET_ENTRIES} entries"
              )));
            }
            in_contents = true;
            contents_depth = 0;
            current_tag.clear();
            key.clear();
            size_raw.clear();
            content_hash.clear();
            uploaded_at.clear();
          }
        } else {
          contents_depth = contents_depth.saturating_add(1);
          if contents_depth == 1 {
            current_tag = tag;
          } else {
            // Ignore nested elements (e.g. <Owner><ID> or nested <Key>/<Size>).
            current_tag.clear();
          }
        }
      }
      Ok(Event::Empty(e)) => {
        if !in_contents && e.local_name().as_ref() == b"ListBucketResult" {
          saw_list_bucket_result = true;
        }
      }
      Ok(Event::Text(e)) if in_contents && contents_depth == 1 && !current_tag.is_empty() => {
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
      }
      Ok(Event::CData(e)) if in_contents && contents_depth == 1 && !current_tag.is_empty() => {
        let text = String::from_utf8_lossy(e.as_ref());
        match current_tag.as_str() {
          "Key" => append_bounded_field(&mut key, &text, "Key")?,
          "Size" => append_bounded_field(&mut size_raw, &text, "Size")?,
          "ETag" => append_bounded_field(&mut content_hash, &text, "ETag")?,
          "LastModified" => append_bounded_field(&mut uploaded_at, &text, "LastModified")?,
          _ => {}
        }
      }
      Ok(Event::End(_)) => {
        if in_contents {
          if contents_depth == 0 {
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
          } else {
            contents_depth -= 1;
            if contents_depth == 0 {
              current_tag.clear();
            }
          }
        }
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

  Ok(files)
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
    let tmp = TempDir::new().unwrap();
    let backend = local_backend(&tmp);
    backend.upload_file("a.enc", b"a", "h1").await.unwrap();
    backend.upload_file("b.enc", b"b", "h2").await.unwrap();
    std::fs::write(
      tmp.path().join("a.enc.meta.json"),
      serde_json::to_string(&huge_files[0]).unwrap(),
    )
    .unwrap();
    std::fs::write(
      tmp.path().join("b.enc.meta.json"),
      serde_json::to_string(&huge_files[1]).unwrap(),
    )
    .unwrap();

    let usage = backend.get_usage().await.unwrap();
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

    let err = parse_s3_list_bucket_xml(&xml, "user-1").unwrap_err();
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
    let err = parse_s3_list_bucket_xml(&xml, "user-1").unwrap_err();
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
    let listener1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr1 = listener1.local_addr().unwrap();
    let server1 = tokio::spawn(async move {
      let (mut socket, _) = listener1.accept().await.unwrap();
      let mut req_buf = [0u8; 512];
      let _ = socket.read(&mut req_buf).await;
      let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        MAX_LIST_RESPONSE_BYTES + 1
      );
      let _ = socket.write_all(resp.as_bytes()).await;
    });

    let b2 = B2Backend::new(&format!("http://{addr1}"), "bkt", "k", "s", "user-1");
    let err = b2.list_files(None).await.unwrap_err();
    assert!(
      err.to_string().contains("exceeds maximum allowed size"),
      "expected Content-Length cap error, got: {err}"
    );
    let _ = server1.await;

    // 2. Chunked stream without Content-Length exceeding byte cap rejected mid-stream.
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let server2 = tokio::spawn(async move {
      let (mut socket, _) = listener2.accept().await.unwrap();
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
      .unwrap();
    let stream_err = read_bounded_response_text(resp, 128).await.unwrap_err();
    assert!(
      stream_err
        .to_string()
        .contains("exceeded maximum allowed size"),
      "expected streaming cap error, got: {stream_err}"
    );
    let _ = server2.await;
  }
}
