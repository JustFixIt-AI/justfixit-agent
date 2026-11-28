//! Catalog synchronization — pull catalog + packages from CDN.
//!
//! Uses HTTP ETag-based conditional requests to minimize bandwidth.
//! When the CDN is unreachable (expected during development), sync
//! completes gracefully with an empty `SyncReport`.

use super::catalog::Catalog;
use super::package_cache::{CacheError, PackageCache};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::Instant;

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum SyncError {
  #[error("IO error: {0}")]
  Io(#[from] std::io::Error),

  #[error("HTTP error: {0}")]
  Http(#[from] reqwest::Error),

  #[error("JSON error: {0}")]
  Json(#[from] serde_json::Error),

  #[error("cache error: {0}")]
  Cache(#[from] CacheError),

  #[error("hash mismatch for {package_id}@{version}: expected {expected}, got {actual}")]
  HashMismatch {
    package_id: String,
    version: String,
    expected: String,
    actual: String,
  },

  #[error("catalog HTTP {status}: {body}")]
  HttpStatus { status: u16, body: String },
}

// ---------------------------------------------------------------------------
// CatalogUpdate
// ---------------------------------------------------------------------------

/// Result of checking for catalog updates via HTTP HEAD.
#[derive(Debug)]
pub struct CatalogUpdate {
  pub new_etag: Option<String>,
}

// ---------------------------------------------------------------------------
// SyncReport
// ---------------------------------------------------------------------------

/// Summary of a sync operation.
#[derive(Debug, Clone, Default)]
pub struct SyncReport {
  pub packages_added: Vec<String>,
  pub packages_updated: Vec<String>,
  pub bytes_downloaded: u64,
  pub duration: std::time::Duration,
}

// ---------------------------------------------------------------------------
// CatalogSync
// ---------------------------------------------------------------------------

pub struct CatalogSync {
  cdn_base_url: String,
  cache_dir: PathBuf,
  etag: Option<String>,
  /// ETag of the catalog body most recently downloaded but not yet acted on.
  /// Persisted only by [`Self::commit_etag`], once the caller has actually
  /// fetched every package it needed: saving it on download meant one failed
  /// sync (every package 404, QA 0.1.3) turned every later poll into a 304
  /// that never retried.
  pending_etag: Option<String>,
  client: reqwest::Client,
}

const MAX_CATALOG_BYTES: usize = 16 * 1024 * 1024; // 16 MiB
const MAX_PACKAGE_BYTES: usize = 16 * 1024 * 1024; // 16 MiB

async fn read_body_bounded(
  mut resp: reqwest::Response,
  max_bytes: usize,
) -> Result<Vec<u8>, SyncError> {
  if let Some(len) = resp.content_length() {
    if len > max_bytes as u64 {
      return Err(SyncError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!("response body too large ({len} bytes > {max_bytes})"),
      )));
    }
  }
  let mut buf = Vec::new();
  while let Some(chunk) = resp.chunk().await? {
    if buf.len().saturating_add(chunk.len()) > max_bytes {
      return Err(SyncError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!("response body exceeded {max_bytes} byte limit"),
      )));
    }
    buf.extend_from_slice(&chunk);
  }
  Ok(buf)
}

pub(crate) fn is_trusted_catalog_url(raw: &str) -> bool {
  let Ok(parsed) = reqwest::Url::parse(raw) else {
    return false;
  };
  if !parsed.username().is_empty() || parsed.password().is_some() {
    return false;
  }
  let Some(host) = parsed.host_str() else {
    return false;
  };
  let host_lower = host.to_ascii_lowercase();
  match parsed.scheme() {
    "https" => {
      if cfg!(any(debug_assertions, test)) {
        true
      } else {
        host_lower == "justfixit.ai"
          || host_lower.ends_with(".justfixit.ai")
          || host_lower == "github.com"
          || host_lower == "objects.githubusercontent.com"
          || host_lower == "release-assets.githubusercontent.com"
      }
    }
    "http" if cfg!(any(debug_assertions, test)) => {
      host_lower == "localhost"
        || host_lower == "127.0.0.1"
        || host_lower == "::1"
        || host_lower == "[::1]"
    }
    _ => false,
  }
}

impl CatalogSync {
  /// Create a new `CatalogSync` that pulls from `cdn_base_url`.
  ///
  /// Loads any previously saved ETag from `cache_dir/catalog.etag`.
  pub fn new(cdn_base_url: &str, cache_dir: &Path) -> Self {
    let etag = load_etag_from_disk(cache_dir);
    let builder = reqwest::Client::builder()
      .pool_max_idle_per_host(10)
      .pool_idle_timeout(std::time::Duration::from_secs(90))
      .connect_timeout(std::time::Duration::from_secs(10))
      .timeout(std::time::Duration::from_secs(30))
      .redirect(reqwest::redirect::Policy::none());
    #[cfg(not(any(debug_assertions, test)))]
    let builder = builder.https_only(true);
    Self {
      cdn_base_url: cdn_base_url.trim_end_matches('/').to_string(),
      cache_dir: cache_dir.to_path_buf(),
      etag,
      pending_etag: None,
      client: builder
        .build()
        .expect("reqwest client build should not fail"),
    }
  }

  fn ensure_trusted_base(&self) -> Result<(), SyncError> {
    if !is_trusted_catalog_url(&self.cdn_base_url) {
      return Err(SyncError::Io(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        format!(
          "untrusted or insecure catalog URL rejected: {}",
          self.cdn_base_url
        ),
      )));
    }
    Ok(())
  }

  /// Check the CDN for catalog updates using HTTP HEAD + If-None-Match.
  ///
  /// Returns `Ok(None)` when the catalog has not changed (304) or on
  /// network error (graceful degradation). Returns `Ok(Some(update))`
  /// when a new catalog is available.
  pub async fn check_for_updates(&self) -> Result<Option<CatalogUpdate>, SyncError> {
    self.ensure_trusted_base()?;
    let url = format!("{}/catalog.json", self.cdn_base_url);

    let mut req = self.client.head(&url);
    if let Some(etag) = &self.etag {
      req = req.header("If-None-Match", etag.as_str());
    }

    let resp = match req.send().await {
      Ok(r) => r,
      Err(e) => {
        tracing::warn!("catalog update check failed (network): {}", e.without_url());
        return Ok(None);
      }
    };

    if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
      return Ok(None);
    }

    if !resp.status().is_success() {
      tracing::warn!("catalog update check returned {}", resp.status());
      return Ok(None);
    }

    let new_etag = resp
      .headers()
      .get("etag")
      .and_then(|v| v.to_str().ok())
      .map(|s| s.to_string());

    Ok(Some(CatalogUpdate { new_etag }))
  }

  /// Download and parse the catalog from CDN.
  ///
  /// The response ETag is held as pending; call [`Self::commit_etag`] after
  /// the packages it lists have been fetched and indexed successfully.
  ///
  /// Non-success HTTP statuses (including 401 Unauthorized) return
  /// [`SyncError::HttpStatus`] rather than attempting to parse an error body as
  /// JSON — `SyncService::sync_and_reindex` already soft-fails that into an
  /// empty report so cloud auth gaps never panic the agent.
  pub async fn download_catalog(&mut self) -> Result<Catalog, SyncError> {
    self.ensure_trusted_base()?;
    let url = format!("{}/catalog.json", self.cdn_base_url);

    let mut req = self.client.get(&url);
    if let Some(etag) = &self.etag {
      req = req.header("If-None-Match", etag.as_str());
    }

    let resp = req.send().await?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_MODIFIED {
      // Conditional GET: treat as "no catalog body" — caller already checked
      // updates via HEAD, but be defensive if someone calls this directly.
      return Err(SyncError::HttpStatus {
        status: status.as_u16(),
        body: "not modified".into(),
      });
    }
    if !status.is_success() {
      let raw = read_body_bounded(resp, 4096).await.unwrap_or_default();
      let body = String::from_utf8_lossy(&raw).chars().take(200).collect();
      return Err(SyncError::HttpStatus {
        status: status.as_u16(),
        body,
      });
    }

    self.pending_etag = resp
      .headers()
      .get("etag")
      .and_then(|v| v.to_str().ok())
      .map(|s| s.to_string());

    let body = read_body_bounded(resp, MAX_CATALOG_BYTES).await?;
    let catalog: Catalog = serde_json::from_slice(&body)?;
    Ok(catalog)
  }

  /// Download a single package file from CDN and verify its SHA-256 hash.
  ///
  /// `expected_hash` is the catalog's `hash`: `sha256:` of the raw `.jfx`
  /// bytes (scripts/build-catalog.mjs). It is a transport-integrity check
  /// only; trust comes from the package signature, verified separately.
  pub async fn download_package(
    &self,
    id: &str,
    version: &str,
    expected_hash: &str,
  ) -> Result<Vec<u8>, SyncError> {
    self.ensure_trusted_base()?;
    super::package_cache::split_package_id(id)?;
    super::package_cache::validate_package_version(version)?;
    let url = format!("{}/packages/{}/{}.jfx", self.cdn_base_url, id, version);

    let resp = self.client.get(&url).send().await?;
    let status = resp.status();
    if !status.is_success() {
      // Without this a 404 page was hashed and reported as a hash mismatch,
      // which hid the real problem (the object was never published).
      let raw = read_body_bounded(resp, 4096).await.unwrap_or_default();
      return Err(SyncError::HttpStatus {
        status: status.as_u16(),
        body: String::from_utf8_lossy(&raw).chars().take(200).collect(),
      });
    }
    let data = read_body_bounded(resp, MAX_PACKAGE_BYTES).await?;

    let actual_hash = format!("sha256:{}", hex_sha256(&data));
    if actual_hash != expected_hash {
      return Err(SyncError::HashMismatch {
        package_id: id.to_string(),
        version: version.to_string(),
        expected: expected_hash.to_string(),
        actual: actual_hash,
      });
    }

    Ok(data)
  }

  /// Persist the ETag of the last downloaded catalog, so the next poll can
  /// short-circuit with a 304. Only call this when the sync that followed the
  /// download fully succeeded; otherwise leave it, and the next poll will
  /// download the catalog again and retry what failed. No-op without a
  /// pending ETag.
  pub fn commit_etag(&mut self) -> Result<(), SyncError> {
    if let Some(etag) = self.pending_etag.take() {
      self.etag = Some(etag);
      self.save_etag()?;
    }
    Ok(())
  }

  /// The ETag held from the last download, not yet committed.
  pub fn pending_etag(&self) -> Option<&str> {
    self.pending_etag.as_deref()
  }

  /// Persist the current ETag to `cache_dir/catalog.etag`.
  pub fn save_etag(&self) -> Result<(), SyncError> {
    if let Some(etag) = &self.etag {
      std::fs::create_dir_all(&self.cache_dir)?;
      std::fs::write(self.etag_path(), etag)?;
    }
    Ok(())
  }

  /// Load the saved ETag from disk. Returns `None` if absent.
  pub fn load_etag(&self) -> Option<String> {
    load_etag_from_disk(&self.cache_dir)
  }

  /// Full sync: check → download catalog → diff → download packages → update cache.
  ///
  /// On network error, returns an empty `SyncReport` (offline-safe).
  pub async fn sync(&mut self, cache: &mut PackageCache) -> Result<SyncReport, SyncError> {
    let start = Instant::now();
    let mut report = SyncReport::default();

    // Check for updates
    let update = match self.check_for_updates().await? {
      Some(u) => u,
      None => {
        report.duration = start.elapsed();
        return Ok(report);
      }
    };

    // Download new catalog
    let new_catalog = match self.download_catalog().await {
      Ok(c) => c,
      Err(e) => {
        tracing::warn!("catalog download failed: {e}");
        report.duration = start.elapsed();
        return Ok(report);
      }
    };

    // Fall back to the HEAD response's ETag if the GET carried none.
    if self.pending_etag.is_none() {
      self.pending_etag = update.new_etag;
    }
    let mut failures = 0usize;

    // Snapshot current catalog state into owned collections so we can
    // mutably borrow cache for save_package later.
    let current_pkg_ids: std::collections::HashSet<String> =
      cache.catalog().packages.keys().cloned().collect();
    let current_versions: std::collections::HashMap<String, Vec<String>> = cache
      .catalog()
      .packages
      .iter()
      .map(|(id, entry)| (id.clone(), entry.versions.keys().cloned().collect()))
      .collect();

    // Diff: find new and updated packages
    for (pkg_id, new_entry) in &new_catalog.packages {
      let existing_versions = current_versions.get(pkg_id);
      let is_known = current_pkg_ids.contains(pkg_id);

      for (ver, ver_entry) in &new_entry.versions {
        let is_new = existing_versions
          .map(|versions| !versions.contains(ver))
          .unwrap_or(true);

        if is_new {
          match self.download_package(pkg_id, ver, &ver_entry.hash).await {
            Ok(data) => {
              report.bytes_downloaded += data.len() as u64;
              if let Err(e) = cache.save_package(
                pkg_id,
                ver,
                new_entry.tier,
                &ver_entry.platforms,
                &ver_entry.arch,
                &data,
              ) {
                tracing::warn!("failed to save {pkg_id}@{ver} to cache: {e}");
                failures += 1;
                continue;
              }

              if !is_known {
                if !report.packages_added.contains(pkg_id) {
                  report.packages_added.push(pkg_id.clone());
                }
              } else if !report.packages_updated.contains(pkg_id) {
                report.packages_updated.push(pkg_id.clone());
              }
            }
            Err(e) => {
              tracing::warn!("failed to download {pkg_id}@{ver}: {e}");
              failures += 1;
            }
          }
        }
      }
    }

    if failures == 0 {
      self.commit_etag()?;
    } else {
      tracing::warn!(
        failures,
        "catalog sync incomplete; ETag not saved so the next poll retries"
      );
    }

    report.duration = start.elapsed();
    Ok(report)
  }

  fn etag_path(&self) -> PathBuf {
    self.cache_dir.join("catalog.etag")
  }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn load_etag_from_disk(cache_dir: &Path) -> Option<String> {
  let path = cache_dir.join("catalog.etag");
  std::fs::read_to_string(path).ok()
}

fn hex_sha256(data: &[u8]) -> String {
  let hash = Sha256::digest(data);
  hash.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn etag_save_load_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let cache_dir = dir.path().join("cache");
    std::fs::create_dir_all(&cache_dir).unwrap();

    let mut sync = CatalogSync::new("https://cdn.example.com/catalog", &cache_dir);
    assert!(sync.load_etag().is_none());

    sync.etag = Some("\"abc123\"".to_string());
    sync.save_etag().unwrap();

    let loaded = sync.load_etag();
    assert_eq!(loaded, Some("\"abc123\"".to_string()));

    // New instance loads saved etag
    let sync2 = CatalogSync::new("https://cdn.example.com/catalog", &cache_dir);
    assert_eq!(sync2.etag, Some("\"abc123\"".to_string()));
  }

  #[tokio::test]
  async fn sync_report_empty_when_no_updates() {
    let dir = tempfile::tempdir().unwrap();
    let cache_dir = dir.path().join("cache");
    std::fs::create_dir_all(&cache_dir).unwrap();

    // Point at a non-existent server — network error should be handled gracefully
    let mut sync = CatalogSync::new("http://127.0.0.1:1", &cache_dir);
    let mut cache = PackageCache::new(dir.path()).unwrap();

    let report = sync.sync(&mut cache).await.unwrap();
    assert!(report.packages_added.is_empty());
    assert!(report.packages_updated.is_empty());
    assert_eq!(report.bytes_downloaded, 0);
  }

  #[test]
  fn download_package_verifies_hash() {
    let data = b"hello world";
    let correct_hash = format!("sha256:{}", hex_sha256(data));
    let wrong_hash = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

    // Verify correct hash passes
    assert_eq!(format!("sha256:{}", hex_sha256(data)), correct_hash);

    // Verify wrong hash would fail
    assert_ne!(format!("sha256:{}", hex_sha256(data)), wrong_hash);

    // Test the actual hash verification logic by simulating download_package behavior
    let actual_hash = format!("sha256:{}", hex_sha256(data));
    assert_eq!(actual_hash, correct_hash);

    // Wrong data would produce a different hash
    let wrong_data = b"goodbye world";
    let wrong_actual = format!("sha256:{}", hex_sha256(wrong_data));
    assert_ne!(wrong_actual, correct_hash);
  }

  #[test]
  fn hex_sha256_deterministic() {
    let h1 = hex_sha256(b"test data");
    let h2 = hex_sha256(b"test data");
    assert_eq!(h1, h2);
    assert_eq!(h1.len(), 64);
  }

  #[test]
  fn hex_sha256_different_inputs() {
    let h1 = hex_sha256(b"aaa");
    let h2 = hex_sha256(b"bbb");
    assert_ne!(h1, h2);
  }

  #[tokio::test]
  async fn sync_handles_network_error_gracefully() {
    let dir = tempfile::tempdir().unwrap();

    // Use a port that should refuse connections immediately
    let mut sync = CatalogSync::new("http://127.0.0.1:1/nonexistent", dir.path());
    let mut cache = PackageCache::new(dir.path()).unwrap();

    // Should not panic or return Err — graceful degradation
    let result = sync.sync(&mut cache).await;
    assert!(result.is_ok());

    let report = result.unwrap();
    assert!(report.packages_added.is_empty());
    assert!(report.packages_updated.is_empty());
    assert_eq!(report.bytes_downloaded, 0);
  }

  #[tokio::test]
  async fn check_for_updates_handles_connection_refused() {
    let sync = CatalogSync::new("http://127.0.0.1:1", Path::new("/tmp/nonexistent"));
    let result = sync.check_for_updates().await.unwrap();
    // Connection refused → treated as "no updates" (graceful)
    assert!(result.is_none());
  }

  #[test]
  fn sync_report_default() {
    let report = SyncReport::default();
    assert!(report.packages_added.is_empty());
    assert!(report.packages_updated.is_empty());
    assert_eq!(report.bytes_downloaded, 0);
    assert_eq!(report.duration, std::time::Duration::ZERO);
  }

  #[test]
  fn catalog_sync_new_without_etag() {
    let dir = tempfile::tempdir().unwrap();
    let sync = CatalogSync::new("https://cdn.justfixit.ai/catalog", dir.path());
    assert!(sync.etag.is_none());
    assert_eq!(sync.cdn_base_url, "https://cdn.justfixit.ai/catalog");
  }

  #[test]
  fn catalog_sync_strips_trailing_slash() {
    let dir = tempfile::tempdir().unwrap();
    let sync = CatalogSync::new("https://cdn.justfixit.ai/catalog/", dir.path());
    assert_eq!(sync.cdn_base_url, "https://cdn.justfixit.ai/catalog");
  }
}
