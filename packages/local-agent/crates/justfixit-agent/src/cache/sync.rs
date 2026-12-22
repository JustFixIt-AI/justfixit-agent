//! Catalog synchronization — pull catalog + packages from CDN.
//!
//! Uses HTTP ETag-based conditional requests to minimize bandwidth.
//! When the CDN is unreachable (expected during development), sync
//! completes gracefully with an empty `SyncReport`.

use super::catalog::Catalog;
use super::package_cache::{CacheError, PackageCache};
use sha2::{Digest, Sha256, Sha384};
use std::path::{Path, PathBuf};
use std::time::Instant;
use subtle::ConstantTimeEq;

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
  /// Packages purged from cache due to signed kill-switch revocations (ADR-018).
  pub packages_revoked: Vec<String>,
  /// Verified `.jfxsig.gz` signature packs downloaded and staged (ADR-018 Phase 3).
  pub signature_packs_added: Vec<String>,
  /// Signature packs purged from cache due to signed kill-switch revocations.
  pub signature_packs_revoked: Vec<String>,
  /// Non-empty when sync intentionally halted or skipped (e.g. rollout ring
  /// ineligibility, kill switch halt, or catalog security rejection).
  pub skipped_reason: Option<String>,
  pub bytes_downloaded: u64,
  pub duration: std::time::Duration,
}

// ---------------------------------------------------------------------------
// CatalogSync
// ---------------------------------------------------------------------------

pub struct CatalogSync {
  cdn_base_url: String,
  /// When set, this client is explicitly pinned to a validated self-hosted
  /// catalog URL (paired with `JUSTFIXIT_SELF_HOSTED_PUBLIC_KEY`).
  pinned_self_hosted_url: Option<String>,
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
const MAX_ETAG_FILE_BYTES: u64 = 512;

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
    Self::build_internal(cdn_base_url, None, cache_dir)
  }

  /// Create a `CatalogSync` explicitly pinned to a validated self-hosted
  /// catalog configuration (`JUSTFIXIT_SELF_HOSTED_CATALOG_URL` +
  /// `JUSTFIXIT_SELF_HOSTED_PUBLIC_KEY`).
  ///
  /// Leaves official CDN host allowlists untouched while permitting the exact
  /// validated self-hosted catalog URL (HTTPS-only in release builds; no
  /// credentials; loopback HTTP permitted only in debug/test builds).
  pub fn new_self_hosted(
    config: &justfixit_jfx::SelfHostedCatalogConfig,
    cache_dir: &Path,
  ) -> Self {
    Self::build_internal(
      &config.catalog_url,
      Some(config.catalog_url.clone()),
      cache_dir,
    )
  }

  fn build_internal(
    cdn_base_url: &str,
    pinned_self_hosted_url: Option<String>,
    cache_dir: &Path,
  ) -> Self {
    let etag = load_etag_from_disk(cache_dir);
    let builder = crate::security::tls::hardened_http_client_builder()
      .expect("hardened TLS config should initialize")
      .redirect(reqwest::redirect::Policy::none());
    #[cfg(not(any(debug_assertions, test)))]
    let builder = builder.https_only(true);
    Self {
      cdn_base_url: cdn_base_url.trim_end_matches('/').to_string(),
      pinned_self_hosted_url,
      cache_dir: cache_dir.to_path_buf(),
      etag,
      pending_etag: None,
      client: builder
        .build()
        .expect("reqwest client build should not fail"),
    }
  }

  fn ensure_trusted_base(&self) -> Result<(), SyncError> {
    let allowed = if let Some(ref pinned) = self.pinned_self_hosted_url {
      let allow_dev_http = cfg!(any(debug_assertions, test));
      self.cdn_base_url == *pinned
        && justfixit_jfx::validate_self_hosted_catalog_url(pinned, allow_dev_http).is_ok()
        && reqwest::Url::parse(pinned).ok().is_some_and(|u| {
          u.username().is_empty() && u.password().is_none() && u.host_str().is_some()
        })
    } else {
      is_trusted_catalog_url(&self.cdn_base_url)
    };
    if !allowed {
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

  /// Download the raw `catalog.json` bytes and parse the `Catalog` (ADR-018).
  ///
  /// Returning the exact raw bytes enables detached Ed25519 signature
  /// verification (`catalog.json.sig`) BEFORE trusting any parsed field.
  pub async fn download_catalog_raw(&mut self) -> Result<(Vec<u8>, Catalog), SyncError> {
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
    Ok((body, catalog))
  }

  /// Download and parse the catalog from CDN.
  ///
  /// The response ETag is held as pending; call [`Self::commit_etag`] after
  /// the packages it lists have been fetched and indexed successfully.
  pub async fn download_catalog(&mut self) -> Result<Catalog, SyncError> {
    let (_, catalog) = self.download_catalog_raw().await?;
    Ok(catalog)
  }

  /// Download the detached Ed25519 signature (`catalog.json.sig`) for the
  /// catalog (ADR-018).
  ///
  /// Returns `Ok(None)` when the server responds `404 Not Found` (legacy
  /// unsigned catalogs); callers enforcing `require_signed_catalog` treat
  /// `Ok(None)` as fail-closed rejection.
  pub async fn download_catalog_signature(&self) -> Result<Option<Vec<u8>>, SyncError> {
    self.ensure_trusted_base()?;
    let url = format!("{}/catalog.json.sig", self.cdn_base_url);
    let resp = self.client.get(&url).send().await?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
      return Ok(None);
    }
    if !status.is_success() {
      let raw = read_body_bounded(resp, 4096).await.unwrap_or_default();
      let body = String::from_utf8_lossy(&raw).chars().take(200).collect();
      return Err(SyncError::HttpStatus {
        status: status.as_u16(),
        body,
      });
    }
    // Detached Ed25519 signatures are 64 bytes raw or 128 bytes hex (+ optional newline).
    let sig = read_body_bounded(resp, 1024).await?;
    Ok(Some(sig))
  }

  /// Download the detached hybrid v2 (`ML-DSA-87 + ECDSA P-384`) signature
  /// sidecar for the catalog (`ADR-019`).
  ///
  /// Requests `/catalog.json.sig.v2` first and falls back on `404 Not Found`
  /// to `/catalog.json.sig.v2.json` for Cloud CE compatibility.
  /// Returns `Ok(None)` when both endpoints respond `404 Not Found`; callers
  /// enforcing `HybridV2Required` treat `Ok(None)` as fail-closed rejection.
  pub async fn download_catalog_signature_v2(&self) -> Result<Option<Vec<u8>>, SyncError> {
    self.ensure_trusted_base()?;
    for suffix in ["catalog.json.sig.v2", "catalog.json.sig.v2.json"] {
      let url = format!("{}/{suffix}", self.cdn_base_url);
      let resp = self.client.get(&url).send().await?;
      let status = resp.status();
      if status == reqwest::StatusCode::NOT_FOUND {
        continue;
      }
      if !status.is_success() {
        let raw = read_body_bounded(resp, 4096).await.unwrap_or_default();
        let body = String::from_utf8_lossy(&raw).chars().take(200).collect();
        return Err(SyncError::HttpStatus {
          status: status.as_u16(),
          body,
        });
      }
      let sig = read_body_bounded(resp, justfixit_jfx::MAX_ENVELOPE_V2_HEADER_BYTES).await?;
      return Ok(Some(sig));
    }
    Ok(None)
  }

  /// Download a single package file from CDN and verify its transport digest.
  ///
  /// `expected_hash` is the catalog's `hash`: either `sha256:<64-hex>` or
  /// `sha384:<96-hex>` of the raw `.jfx` bytes. Unknown algorithm prefixes or
  /// malformed hex lengths fail closed. Trust comes from the package signature,
  /// verified separately.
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

    if let Err(actual_or_reason) = verify_package_digest(&data, expected_hash) {
      return Err(SyncError::HashMismatch {
        package_id: id.to_string(),
        version: version.to_string(),
        expected: expected_hash.to_string(),
        actual: actual_or_reason,
      });
    }

    Ok(data)
  }

  /// Download a compressed `.jfxsig.gz` signature pack from CDN bounded to
  /// `MAX_COMPRESSED_PACK_BYTES` (4 MiB) and verify its SHA-256 hash before
  /// returning (ADR-018 Phase 3).
  pub async fn download_signature_pack(
    &self,
    pack_id: &str,
    version: &str,
    expected_hash: &str,
  ) -> Result<Vec<u8>, SyncError> {
    self.ensure_trusted_base()?;
    if !super::resilience::is_safe_pack_segment(pack_id)
      || !super::resilience::is_safe_pack_segment(version)
    {
      return Err(SyncError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!("unsafe signature pack path segment: {pack_id}@{version}"),
      )));
    }
    let url = format!(
      "{}/signature-packs/{}/{}.jfxsig.gz",
      self.cdn_base_url, pack_id, version
    );
    let resp = self.client.get(&url).send().await?;
    let status = resp.status();
    if !status.is_success() {
      let raw = read_body_bounded(resp, 4096).await.unwrap_or_default();
      return Err(SyncError::HttpStatus {
        status: status.as_u16(),
        body: String::from_utf8_lossy(&raw).chars().take(200).collect(),
      });
    }
    let data = read_body_bounded(resp, super::resilience::MAX_COMPRESSED_PACK_BYTES).await?;
    let actual_hash = format!("sha256:{}", hex_sha256(&data));
    if !actual_hash.eq_ignore_ascii_case(expected_hash) {
      return Err(SyncError::HashMismatch {
        package_id: pack_id.to_string(),
        version: version.to_string(),
        expected: expected_hash.to_string(),
        actual: actual_hash,
      });
    }
    Ok(data)
  }

  /// Download the mandatory detached Ed25519 signature (`<version>.jfxsig.gz.sig`)
  /// for a signature pack (fail-closed on 404 or non-2xx).
  pub async fn download_signature_pack_signature(
    &self,
    pack_id: &str,
    version: &str,
  ) -> Result<Vec<u8>, SyncError> {
    self.ensure_trusted_base()?;
    if !super::resilience::is_safe_pack_segment(pack_id)
      || !super::resilience::is_safe_pack_segment(version)
    {
      return Err(SyncError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!("unsafe signature pack path segment: {pack_id}@{version}"),
      )));
    }
    let url = format!(
      "{}/signature-packs/{}/{}.jfxsig.gz.sig",
      self.cdn_base_url, pack_id, version
    );
    let resp = self.client.get(&url).send().await?;
    let status = resp.status();
    if !status.is_success() {
      let raw = read_body_bounded(resp, 4096).await.unwrap_or_default();
      return Err(SyncError::HttpStatus {
        status: status.as_u16(),
        body: String::from_utf8_lossy(&raw).chars().take(200).collect(),
      });
    }
    read_body_bounded(resp, 1024).await
  }

  /// Download the optional detached v1 Ed25519 signature (`<version>.jfxsig.gz.sig`)
  /// for a signature pack, returning `Ok(None)` on `404 Not Found` so pure hybrid v2
  /// CDNs do not fail when only `.sig.v2` is published.
  pub async fn download_signature_pack_signature_optional(
    &self,
    pack_id: &str,
    version: &str,
  ) -> Result<Option<Vec<u8>>, SyncError> {
    self.ensure_trusted_base()?;
    if !super::resilience::is_safe_pack_segment(pack_id)
      || !super::resilience::is_safe_pack_segment(version)
    {
      return Err(SyncError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!("unsafe signature pack path segment: {pack_id}@{version}"),
      )));
    }
    let url = format!(
      "{}/signature-packs/{}/{}.jfxsig.gz.sig",
      self.cdn_base_url, pack_id, version
    );
    let resp = self.client.get(&url).send().await?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
      return Ok(None);
    }
    if !status.is_success() {
      let raw = read_body_bounded(resp, 4096).await.unwrap_or_default();
      return Err(SyncError::HttpStatus {
        status: status.as_u16(),
        body: String::from_utf8_lossy(&raw).chars().take(200).collect(),
      });
    }
    read_body_bounded(resp, 1024).await.map(Some)
  }

  /// Download the detached hybrid v2 (`ML-DSA-87 + ECDSA P-384`) signature
  /// (`<version>.jfxsig.gz.sig.v2`) for a signature pack (`ADR-019`).
  ///
  /// Returns `Ok(None)` on `404 Not Found`; callers enforcing `HybridV2Required`
  /// reject missing `.sig.v2` fail-closed.
  pub async fn download_signature_pack_signature_v2(
    &self,
    pack_id: &str,
    version: &str,
  ) -> Result<Option<Vec<u8>>, SyncError> {
    self.ensure_trusted_base()?;
    if !super::resilience::is_safe_pack_segment(pack_id)
      || !super::resilience::is_safe_pack_segment(version)
    {
      return Err(SyncError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!("unsafe signature pack path segment: {pack_id}@{version}"),
      )));
    }
    let url = format!(
      "{}/signature-packs/{}/{}.jfxsig.gz.sig.v2",
      self.cdn_base_url, pack_id, version
    );
    let resp = self.client.get(&url).send().await?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
      return Ok(None);
    }
    if !status.is_success() {
      let raw = read_body_bounded(resp, 4096).await.unwrap_or_default();
      return Err(SyncError::HttpStatus {
        status: status.as_u16(),
        body: String::from_utf8_lossy(&raw).chars().take(200).collect(),
      });
    }
    read_body_bounded(resp, justfixit_jfx::MAX_ENVELOPE_V2_HEADER_BYTES)
      .await
      .map(Some)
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

  /// Atomically persist the current ETag to `cache_dir/catalog.etag` (refusing symlinks).
  pub fn save_etag(&self) -> Result<(), SyncError> {
    if let Some(etag) = &self.etag {
      super::resilience::atomic_write_checked(&self.etag_path(), etag.as_bytes()).map_err(|e| {
        match e {
          super::resilience::ResilienceError::Io(io_err) => SyncError::Io(io_err),
          other => SyncError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            other.to_string(),
          )),
        }
      })?;
    }
    Ok(())
  }

  /// Load the saved ETag from disk. Returns `None` if absent.
  pub fn load_etag(&self) -> Option<String> {
    load_etag_from_disk(&self.cache_dir)
  }

  /// Low-level transport sync: check → download catalog → diff → download packages → update cache.
  ///
  /// NOTE: Does NOT perform Ed25519 signature verification or ADR-018 resilience
  /// enforcement. Production callers MUST use [`super::sync_service::SyncService::sync_and_reindex`].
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
  match super::resilience::read_regular_file_if_present(cache_dir, &path, MAX_ETAG_FILE_BYTES) {
    Ok(Some(bytes)) => String::from_utf8(bytes).ok(),
    Ok(None) => None,
    Err(e) => {
      tracing::warn!(error = %e, "ignoring unsafe or oversized catalog.etag");
      None
    }
  }
}

fn decode_hex_exact<const N: usize>(hex_str: &str) -> Option<[u8; N]> {
  if hex_str.len() != N * 2 {
    return None;
  }
  let mut out = [0u8; N];
  for (i, chunk) in hex_str.as_bytes().chunks_exact(2).enumerate() {
    let hi = (chunk[0] as char).to_digit(16)?;
    let lo = (chunk[1] as char).to_digit(16)?;
    out[i] = ((hi << 4) | lo) as u8;
  }
  Some(out)
}

fn hex_sha256(data: &[u8]) -> String {
  let hash = Sha256::digest(data);
  hash.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_sha384(data: &[u8]) -> String {
  let hash = Sha384::digest(data);
  hash.iter().map(|b| format!("{b:02x}")).collect()
}

/// Verify package bytes against a catalog digest string dispatched strictly by
/// prefix:
/// - `sha256:<64-hex>` -> SHA-256 constant-time comparison
/// - `sha384:<96-hex>` -> SHA-384 constant-time comparison
///
/// Fails closed on any unknown/missing prefix or wrong hex length.
pub(crate) fn verify_package_digest(data: &[u8], expected_hash: &str) -> Result<(), String> {
  if let Some(hex_part) = expected_hash.strip_prefix("sha256:") {
    let Some(expected_bytes) = decode_hex_exact::<32>(hex_part) else {
      return Err(format!(
        "invalid sha256 digest length/hex (expected 64 hex chars, got {})",
        hex_part.len()
      ));
    };
    let actual_digest = Sha256::digest(data);
    if bool::from(actual_digest.as_slice().ct_eq(&expected_bytes)) {
      return Ok(());
    }
    return Err(format!("sha256:{}", hex_sha256(data)));
  }

  if let Some(hex_part) = expected_hash.strip_prefix("sha384:") {
    let Some(expected_bytes) = decode_hex_exact::<48>(hex_part) else {
      return Err(format!(
        "invalid sha384 digest length/hex (expected 96 hex chars, got {})",
        hex_part.len()
      ));
    };
    let actual_digest = Sha384::digest(data);
    if bool::from(actual_digest.as_slice().ct_eq(&expected_bytes)) {
      return Ok(());
    }
    return Err(format!("sha384:{}", hex_sha384(data)));
  }

  Err("unsupported or missing digest prefix (expected sha256:<64-hex> or sha384:<96-hex>)".into())
}

/// Convenience boolean wrapper around [`verify_package_digest`].
pub(crate) fn package_digest_matches(data: &[u8], expected_hash: &str) -> bool {
  verify_package_digest(data, expected_hash).is_ok()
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

    // Oversized etag (> 512 bytes) is ignored safely via read_regular_file_if_present
    std::fs::write(cache_dir.join("catalog.etag"), "x".repeat(1024)).unwrap();
    assert!(sync2.load_etag().is_none());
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

  #[tokio::test]
  async fn download_signature_pack_validates_segments_hash_and_sig_404() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let payload = b"compressed-sigpack-bytes".to_vec();
    let hash_lower = format!("sha256:{}", hex_sha256(&payload));
    let hash_upper = format!("SHA256:{}", hex_sha256(&payload).to_ascii_uppercase());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let payload_srv = payload.clone();
    tokio::spawn(async move {
      loop {
        let Ok((mut sock, _)) = listener.accept().await else {
          break;
        };
        let body = payload_srv.clone();
        tokio::spawn(async move {
          let mut buf = vec![0u8; 4096];
          let n = sock.read(&mut buf).await.unwrap_or(0);
          let req = String::from_utf8_lossy(&buf[..n]);
          let path = req
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .unwrap_or("/");
          let (status, resp_body) = if path == "/signature-packs/test-pack/1.0.0.jfxsig.gz" {
            ("200 OK", body.as_slice())
          } else {
            ("404 Not Found", b"not found".as_slice())
          };
          let header = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            resp_body.len()
          );
          let _ = sock.write_all(header.as_bytes()).await;
          let _ = sock.write_all(resp_body).await;
        });
      }
    });

    let dir = tempfile::tempdir().unwrap();
    let sync = CatalogSync::new(&format!("http://{addr}"), dir.path());

    // Traversal segments rejected fail-closed before HTTP GET
    assert!(matches!(
      sync
        .download_signature_pack("../evil", "1.0.0", &hash_lower)
        .await,
      Err(SyncError::Io(_))
    ));
    assert!(matches!(
      sync
        .download_signature_pack("test-pack", "../1.0.0", &hash_lower)
        .await,
      Err(SyncError::Io(_))
    ));
    assert!(matches!(
      sync
        .download_signature_pack_signature("../evil", "1.0.0")
        .await,
      Err(SyncError::Io(_))
    ));

    // Exact hash (both lower & uppercase) succeeds
    let got = sync
      .download_signature_pack("test-pack", "1.0.0", &hash_lower)
      .await
      .unwrap();
    assert_eq!(got, payload);
    let got_upper = sync
      .download_signature_pack("test-pack", "1.0.0", &hash_upper)
      .await
      .unwrap();
    assert_eq!(got_upper, payload);

    // Wrong hash fails closed with HashMismatch
    assert!(matches!(
      sync
        .download_signature_pack("test-pack", "1.0.0", &format!("sha256:{}", "00".repeat(32)))
        .await,
      Err(SyncError::HashMismatch { .. })
    ));

    // Missing detached .sig fails closed on HTTP 404
    assert!(matches!(
      sync
        .download_signature_pack_signature("test-pack", "1.0.0")
        .await,
      Err(SyncError::HttpStatus { status: 404, .. })
    ));
  }

  #[test]
  fn verify_package_digest_supports_sha256_and_sha384_and_fails_closed() {
    let data = b"signed-jfx-package-bytes";
    let ok_256 = format!("sha256:{}", hex_sha256(data));
    let ok_256_upper = format!("sha256:{}", hex_sha256(data).to_ascii_uppercase());
    let ok_384 = format!("sha384:{}", hex_sha384(data));
    let ok_384_upper = format!("sha384:{}", hex_sha384(data).to_ascii_uppercase());

    assert!(verify_package_digest(data, &ok_256).is_ok());
    assert!(verify_package_digest(data, &ok_256_upper).is_ok());
    assert!(verify_package_digest(data, &ok_384).is_ok());
    assert!(verify_package_digest(data, &ok_384_upper).is_ok());

    // Wrong digest fails
    assert!(verify_package_digest(b"tampered", &ok_256).is_err());
    assert!(verify_package_digest(b"tampered", &ok_384).is_err());

    // Wrong length or unknown/missing algorithm prefix fails closed
    assert!(verify_package_digest(data, &hex_sha256(data)).is_err());
    assert!(verify_package_digest(data, &format!("md5:{}", "00".repeat(16))).is_err());
    assert!(verify_package_digest(data, &format!("sha512:{}", "00".repeat(64))).is_err());
    assert!(verify_package_digest(data, "sha256:abcd").is_err());
    assert!(verify_package_digest(data, &format!("sha384:{}", hex_sha256(data))).is_err());
    assert!(verify_package_digest(data, &format!("sha256:{}", hex_sha384(data))).is_err());
    assert!(verify_package_digest(data, "").is_err());
  }

  #[tokio::test]
  async fn download_catalog_signature_v2_falls_back_to_dot_json_on_404() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let envelope_body = br#"{"sig_version":2,"key_id":"ce-key"}"#.to_vec();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let body_srv = envelope_body.clone();
    tokio::spawn(async move {
      loop {
        let Ok((mut sock, _)) = listener.accept().await else {
          break;
        };
        let body = body_srv.clone();
        tokio::spawn(async move {
          let mut buf = vec![0u8; 4096];
          let n = sock.read(&mut buf).await.unwrap_or(0);
          let req = String::from_utf8_lossy(&buf[..n]);
          let path = req
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .unwrap_or("/");
          let (status, resp_body) = if path == "/catalog.json.sig.v2.json" {
            ("200 OK", body.as_slice())
          } else {
            ("404 Not Found", b"not found".as_slice())
          };
          let header = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            resp_body.len()
          );
          let _ = sock.write_all(header.as_bytes()).await;
          let _ = sock.write_all(resp_body).await;
        });
      }
    });

    let dir = tempfile::tempdir().unwrap();
    let sync = CatalogSync::new(&format!("http://{addr}"), dir.path());
    let fetched = sync.download_catalog_signature_v2().await.unwrap();
    assert_eq!(fetched.as_deref(), Some(envelope_body.as_slice()));
  }

  #[tokio::test]
  async fn download_package_accepts_sha384_hash_from_cloud_ce() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let pkg_bytes =
      br#"{"jfx_version":"1.0","package_id":"com.example.dns.flush","version":"1.0.0"}"#.to_vec();
    let sha384_hash = format!("sha384:{}", hex_sha384(&pkg_bytes));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let body_srv = pkg_bytes.clone();
    tokio::spawn(async move {
      loop {
        let Ok((mut sock, _)) = listener.accept().await else {
          break;
        };
        let body = body_srv.clone();
        tokio::spawn(async move {
          let mut buf = vec![0u8; 4096];
          let n = sock.read(&mut buf).await.unwrap_or(0);
          let req = String::from_utf8_lossy(&buf[..n]);
          let path = req
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .unwrap_or("/");
          let (status, resp_body) = if path == "/packages/com.example.dns.flush/1.0.0.jfx" {
            ("200 OK", body.as_slice())
          } else {
            ("404 Not Found", b"not found".as_slice())
          };
          let header = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            resp_body.len()
          );
          let _ = sock.write_all(header.as_bytes()).await;
          let _ = sock.write_all(resp_body).await;
        });
      }
    });

    let dir = tempfile::tempdir().unwrap();
    let sync = CatalogSync::new(&format!("http://{addr}"), dir.path());
    let got = sync
      .download_package("com.example.dns.flush", "1.0.0", &sha384_hash)
      .await
      .unwrap();
    assert_eq!(got, pkg_bytes);

    // Mismatched sha384 fails closed with HashMismatch
    assert!(matches!(
      sync
        .download_package(
          "com.example.dns.flush",
          "1.0.0",
          &format!("sha384:{}", "00".repeat(48)),
        )
        .await,
      Err(SyncError::HashMismatch { .. })
    ));
  }
}
