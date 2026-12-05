//! AGNT-01: cloud-catalog sync orchestrator — the production caller of
//! [`CatalogSync`].
//!
//! Wires the cloud→agent half of the JFX package lifecycle:
//!
//!   1. Poll the cloud catalog index (`cache/sync.rs` ETag-conditional fetch).
//!   2. For every new/changed version, download the package bytes (SHA-256
//!      hash-verified by [`CatalogSync::download_package`]).
//!   3. **Verify the signature** with the load-time SignatureGate
//!      (`justfixit_jfx::load_verified`) BEFORE the bytes touch the cache —
//!      fail-closed: an untrusted/tampered package is rejected and never cached
//!      or indexed.
//!   4. Cache the verified package into the [`PackageCache`].
//!   5. Re-index the cache into the on-disk JFX problem-signature index
//!      (SRCH-01) so the router (SRCH-02) can match newly-synced packages and
//!      AGNT-03 can execute them.
//!
//! `run_sync_loop` is the long-running background task spawned by the agent
//! runtime (`agent::run`), mirroring the existing health-monitor / log-upload
//! loop patterns: a startup sync followed by a periodic poll.

use super::package_cache::PackageCache;
use super::sync::{CatalogSync, SyncError, SyncReport};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing::{info, warn};

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum SyncServiceError {
  #[error("sync error: {0}")]
  Sync(#[from] SyncError),

  #[error("cache error: {0}")]
  Cache(#[from] super::package_cache::CacheError),

  #[error("index error: {0}")]
  Index(String),
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Default interval between catalog polls (6 hours).
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);

/// Built-in fallback catalog base: the directory of the catalog the bootstrap
/// manifest published most recently when this build was cut. Used only when
/// nothing better is known (agent started on its own, before any desktop
/// bootstrap has run).
/// Production-signed (5e6dfb42…) catalog. catalog-v2026.08.24 is demo-signed and
/// stays as is for 0.1.2 clients; 0.1.3 trusts only the production key.
pub const DEFAULT_CATALOG_BASE: &str = "https://updates.justfixit.ai/releases/catalog-v2026.10.03";

/// File the desktop bootstrap writes with the catalog base it derived from the
/// signed manifest (`components.catalog.url` minus `/catalog.json`).
pub const CATALOG_BASE_FILE: &str = "catalog-base-url";

/// Resolve the cloud catalog base URL the agent syncs FROM.
///
/// `cache/sync.rs` appends `/catalog.json` and `/packages/{id}/{ver}.jfx`, so
/// this must be the catalog's DIRECTORY on the update CDN. Order:
///   1. `JUSTFIXIT_CATALOG_URL` (explicit override; the desktop sets it)
///   2. `~/.justfixit/catalog-base-url` (written by the desktop bootstrap)
///   3. [`DEFAULT_CATALOG_BASE`]
///
/// Before 0.1.3 the fallback was `{JUSTFIXIT_API_URL}/api/v1/packages`. The
/// desktop always sets `JUSTFIXIT_API_URL`, and that endpoint needs auth the
/// agent doesn't have, so every install polled a 401 and never synced a
/// package.
pub fn resolve_catalog_url() -> Option<String> {
  let home = dirs::home_dir().map(|h| h.join(".justfixit"));
  Some(resolve_catalog_url_from(
    std::env::var("JUSTFIXIT_CATALOG_URL").ok().as_deref(),
    home.as_deref(),
  ))
}

fn normalize_base(url: &str) -> Option<String> {
  let url = url.trim().trim_end_matches('/');
  let url = url.strip_suffix("/catalog.json").unwrap_or(url);
  super::sync::is_trusted_catalog_url(url).then(|| url.to_string())
}

/// Pure core of [`resolve_catalog_url`], for tests.
pub fn resolve_catalog_url_from(env_override: Option<&str>, data_dir: Option<&Path>) -> String {
  if let Some(url) = env_override.and_then(normalize_base) {
    return url;
  }
  if let Some(url) = data_dir
    .and_then(|d| std::fs::read_to_string(d.join(CATALOG_BASE_FILE)).ok())
    .and_then(|s| normalize_base(&s))
  {
    return url;
  }
  DEFAULT_CATALOG_BASE.to_string()
}

// ---------------------------------------------------------------------------
// SyncService
// ---------------------------------------------------------------------------

/// Orchestrates one sync→verify→cache→reindex cycle.
pub struct SyncService {
  cache_base_dir: PathBuf,
  index_path: PathBuf,
  catalog_url: String,
  trusted_pubkey_hex: Option<String>,
}

impl SyncService {
  /// Construct a sync service.
  ///
  /// * `cache_base_dir` — the agent data dir (`~/.justfixit`); the cache lives
  ///   under `cache_base_dir/cache`.
  /// * `index_path` — the on-disk FTS5 JFX index (`~/.justfixit/jfx-index.db`).
  /// * `catalog_url` — cloud catalog base URL (see [`resolve_catalog_url`]).
  /// * `trusted_pubkey_hex` — Ed25519 trusted public key (64-hex). `None`
  ///   makes verification fail-closed: no package can be trusted, so none are
  ///   cached or indexed.
  pub fn new(
    cache_base_dir: &Path,
    index_path: &Path,
    catalog_url: &str,
    trusted_pubkey_hex: Option<String>,
  ) -> Self {
    Self {
      cache_base_dir: cache_base_dir.to_path_buf(),
      index_path: index_path.to_path_buf(),
      catalog_url: catalog_url.to_string(),
      trusted_pubkey_hex,
    }
  }

  /// Run one sync cycle: pull the catalog, verify+cache new packages, then
  /// re-index the cache. Returns a report of what changed.
  ///
  /// Offline-safe: a network error yields an empty report (no error). A
  /// package with a missing/invalid signature is skipped (fail-closed) and
  /// never reaches the cache or the index.
  pub async fn sync_and_reindex(&self) -> Result<SyncReport, SyncServiceError> {
    let cache_dir = self.cache_base_dir.join("cache");
    let mut cache = PackageCache::new(&self.cache_base_dir)?;
    let mut sync = CatalogSync::new(&self.catalog_url, &cache_dir);

    // 1. Check for updates (ETag-conditional). Even when nothing changed on the
    //    CDN (HTTP 304) or we are offline, rebuild a missing/empty jfx-index.db
    //    from already-cached packages so certified-fix discovery never stays blind.
    if sync.check_for_updates().await?.is_none() {
      let index_empty = std::fs::metadata(&self.index_path)
        .map(|m| m.len() == 0)
        .unwrap_or(true);
      if index_empty {
        self.reindex(&cache_dir)?;
      }
      return Ok(SyncReport::default());
    }

    // 2. Download the catalog. Its ETag is only committed at the end, and
    //    only if nothing failed (see CatalogSync::commit_etag).
    let catalog = match sync.download_catalog().await {
      Ok(c) => c,
      Err(e) => {
        warn!(error = %e, "catalog download failed; sync skipped");
        return Ok(SyncReport::default());
      }
    };

    let mut report = SyncReport::default();
    let mut failures = 0usize;

    // 3+4. For each version: skip it if the exact bytes are already on disk,
    //      otherwise download → verify signature → cache.
    //
    // "Already have it" is decided by the FILE (present, and its SHA-256
    // matching the catalog hash), not by `cache/catalog.json`. The desktop
    // bootstrap downloads the CDN catalog to that same path, so on a clean
    // install every package already looked "known" and nothing was fetched
    // (QA 0.1.3: added=0, empty index). Comparing hashes also picks up a
    // package re-signed in place under the same version.
    for (pkg_id, entry) in &catalog.packages {
      for (ver, ver_entry) in &entry.versions {
        let path = match cache.package_path(pkg_id, ver, entry.tier) {
          Ok(p) => p,
          Err(e) => {
            warn!(package = %pkg_id, version = %ver, error = %e, "unusable catalog entry; skipping");
            failures += 1;
            continue;
          }
        };
        let on_disk = cache.read_cached_file_if_present(&path);
        if on_disk
          .as_deref()
          .is_some_and(|bytes| hash_matches(bytes, &ver_entry.hash))
        {
          continue;
        }
        let is_update = on_disk.is_some();

        let bytes = match sync.download_package(pkg_id, ver, &ver_entry.hash).await {
          Ok(b) => b,
          Err(e) => {
            warn!(package = %pkg_id, version = %ver, error = %e, "package download/hash-verify failed; skipping");
            failures += 1;
            continue;
          }
        };

        // ── SignatureGate (fail-closed) BEFORE caching/indexing ──────────
        if let Err(e) = self.verify_signature(pkg_id, ver, &bytes) {
          warn!(package = %pkg_id, version = %ver, error = %e, "signature verification REJECTED; package not cached");
          failures += 1;
          continue;
        }

        report.bytes_downloaded += bytes.len() as u64;
        if let Err(e) = cache.save_package(
          pkg_id,
          ver,
          entry.tier,
          &ver_entry.platforms,
          &ver_entry.arch,
          &bytes,
        ) {
          warn!(package = %pkg_id, version = %ver, error = %e, "failed to cache verified package");
          failures += 1;
          continue;
        }

        if is_update {
          if !report.packages_updated.contains(pkg_id) {
            report.packages_updated.push(pkg_id.clone());
          }
        } else if !report.packages_added.contains(pkg_id) {
          report.packages_added.push(pkg_id.clone());
        }
      }
    }

    // 5. Re-index the cache so the router can match the newly-synced packages
    //    (also when the index is missing/empty but the cache is not).
    let index_empty = std::fs::metadata(&self.index_path)
      .map(|m| m.len() == 0)
      .unwrap_or(true);
    if !report.packages_added.is_empty() || !report.packages_updated.is_empty() || index_empty {
      self.reindex(&cache_dir)?;
    }

    // 6. Only now is this catalog fully handled: remember its ETag. Any
    //    failure leaves the old one, so the next poll re-downloads the
    //    catalog and retries exactly the packages still missing.
    if failures == 0 {
      sync.commit_etag()?;
    } else {
      warn!(
        failures,
        "catalog sync incomplete; ETag not saved so the next poll retries"
      );
    }

    info!(
      added = report.packages_added.len(),
      updated = report.packages_updated.len(),
      failures,
      bytes = report.bytes_downloaded,
      "catalog sync + reindex complete"
    );
    Ok(report)
  }

  /// Verify a downloaded package's signature through the load-time gate and
  /// bind the verified package's `package_id` and `version` to the catalog entry (#196).
  /// Fail-closed: no trusted key or ID/version mismatch → rejected.
  fn verify_signature(
    &self,
    expected_id: &str,
    expected_version: &str,
    bytes: &[u8],
  ) -> Result<(), String> {
    let trusted = self
      .trusted_pubkey_hex
      .as_deref()
      .ok_or_else(|| "no trusted public key configured".to_string())?;
    let loaded = justfixit_jfx::load_verified(bytes, trusted).map_err(|e| e.to_string())?;
    if loaded.package_id != expected_id || loaded.version != expected_version {
      return Err(format!(
        "signed package identity mismatch: catalog requested {expected_id}@{expected_version}, got {}@{}",
        loaded.package_id, loaded.version
      ));
    }
    Ok(())
  }

  /// Rebuild the on-disk JFX problem-signature index (SRCH-01) from the
  /// package cache directory.
  fn reindex(&self, cache_dir: &Path) -> Result<usize, SyncServiceError> {
    justfixit_rag::build_jfx_index(&self.index_path, cache_dir)
      .map_err(|e| SyncServiceError::Index(e.to_string()))
  }
}

/// Does `bytes` hash to the catalog's `sha256:<hex>` value?
fn hash_matches(bytes: &[u8], catalog_hash: &str) -> bool {
  use sha2::{Digest, Sha256};
  let want = catalog_hash.strip_prefix("sha256:").unwrap_or(catalog_hash);
  let got: String = Sha256::digest(bytes)
    .iter()
    .map(|b| format!("{b:02x}"))
    .collect();
  got.eq_ignore_ascii_case(want)
}

// ---------------------------------------------------------------------------
// Background loop
// ---------------------------------------------------------------------------

/// Long-running catalog-sync poll loop. Spawned by the agent runtime.
///
/// Performs a startup sync, then re-syncs every `interval`. Each cycle is
/// offline-safe and fail-closed on bad signatures (see [`SyncService::sync_and_reindex`]).
pub async fn run_sync_loop(service: SyncService, interval: Duration) {
  info!(
    interval_secs = interval.as_secs(),
    "catalog sync loop started"
  );

  // Startup sync.
  if let Err(e) = service.sync_and_reindex().await {
    warn!(error = %e, "startup catalog sync failed");
  }

  loop {
    tokio::time::sleep(interval).await;
    if let Err(e) = service.sync_and_reindex().await {
      warn!(error = %e, "periodic catalog sync failed");
    }
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use ed25519_dalek::{Signer, SigningKey};
  use rand::rngs::OsRng;
  use sha2::{Digest, Sha256};
  use std::sync::Arc;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;

  fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
  }

  fn sha256_hex(data: &[u8]) -> String {
    let d = Sha256::digest(data);
    d.iter().map(|b| format!("{b:02x}")).collect()
  }

  /// A full, signature-bearing JFX package. The package carries a
  /// `network`/`dns` problem signature so it is discoverable after indexing.
  ///
  /// The `content_hash` is recomputed from the package body (canonical RFC 8785
  /// form, sans `signatures`) via the shared `recompute_content_hash`, so the
  /// gate's content_hash↔body binding accepts it. The platform signature is
  /// then Ed25519 over that real hash.
  fn signed_package(signing_key: &SigningKey) -> String {
    let body = serde_json::json!({
      "jfx_version": "1.0",
      "package_id": "com.generic.dns-cache.flush",
      "version": "1.0.0",
      "metadata": {
        "name": "Flush DNS Cache",
        "description": "Flushes the DNS resolver cache so websites resolve again",
        "category": "network",
        "platform": ["macos"],
        "tags": ["dns", "flush", "connectivity"]
      },
      "diagnostics": { "detection_rules": ["CHECK_DNS resolves 'www.google.com' == false"] },
      "execution": { "steps": [] },
      "rollback": { "steps": [] }
    });
    let content_hash = justfixit_jfx::recompute_content_hash(&body)
      .expect("recompute content hash for test fixture");
    let sig = hex(&signing_key.sign(content_hash.as_bytes()).to_bytes());

    let mut full = body;
    full.as_object_mut().unwrap().insert(
      "signatures".to_string(),
      serde_json::json!({
        "platform": { "signer": "justfixit.ai", "signature": sig, "certificate": "cert" },
        "content_hash": content_hash
      }),
    );
    serde_json::to_string(&full).expect("serialize signed test package")
  }

  /// Minimal in-test HTTP/1.1 server. Serves `catalog.json` and one package
  /// file. Returns the bound base URL. No external mock crate — a real socket
  /// the real reqwest client in `CatalogSync` connects to.
  async fn spawn_mock_server(
    catalog: String,
    package_path: String,
    package_body: Vec<u8>,
  ) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let catalog = Arc::new(catalog);
    let package_path = Arc::new(package_path);
    let package_body = Arc::new(package_body);

    tokio::spawn(async move {
      loop {
        let (mut stream, _) = match listener.accept().await {
          Ok(c) => c,
          Err(_) => break,
        };
        let catalog = Arc::clone(&catalog);
        let package_path = Arc::clone(&package_path);
        let package_body = Arc::clone(&package_body);
        tokio::spawn(async move {
          let mut buf = [0u8; 4096];
          let n = stream.read(&mut buf).await.unwrap_or(0);
          let req = String::from_utf8_lossy(&buf[..n]);
          let first = req.lines().next().unwrap_or("");
          // "GET /path HTTP/1.1"
          let path = first.split_whitespace().nth(1).unwrap_or("/");
          let is_head = first.starts_with("HEAD");

          let (status, body): (&str, Vec<u8>) = if path.ends_with("/catalog.json") {
            ("200 OK", catalog.as_bytes().to_vec())
          } else if path.ends_with(package_path.as_str()) {
            ("200 OK", package_body.as_ref().clone())
          } else {
            ("404 Not Found", b"not found".to_vec())
          };

          let headers = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n",
            body.len()
          );
          let _ = stream.write_all(headers.as_bytes()).await;
          if !is_head {
            let _ = stream.write_all(&body).await;
          }
          let _ = stream.flush().await;
        });
      }
    });

    format!("http://{addr}")
  }

  /// Build a catalog.json that advertises one package version whose hash is the
  /// SHA-256 of `package_body` (matching what sync.rs::download_package checks).
  fn catalog_json(package_body: &[u8]) -> String {
    let hash = format!("sha256:{}", sha256_hex(package_body));
    format!(
      r#"{{
        "version": 1,
        "updated_at": "2026-06-06T00:00:00Z",
        "packages": {{
          "com.generic.dns-cache.flush": {{
            "latest": "1.0.0",
            "tier": 1,
            "versions": {{
              "1.0.0": {{
                "hash": "{hash}",
                "size_kb": 1,
                "platforms": ["macos"],
                "min_agent": "0.1.0"
              }}
            }}
          }}
        }}
      }}"#
    )
  }

  #[tokio::test]
  async fn sync_pulls_verifies_caches_and_indexes_a_signed_package() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let pubkey_hex = hex(&signing_key.verifying_key().to_bytes());

    let pkg = signed_package(&signing_key);
    let pkg_body = pkg.into_bytes();
    let catalog = catalog_json(&pkg_body);

    let base = spawn_mock_server(
      catalog,
      "/packages/com.generic.dns-cache.flush/1.0.0.jfx".to_string(),
      pkg_body.clone(),
    )
    .await;

    let dir = tempfile::tempdir().unwrap();
    let index_path = dir.path().join("jfx-index.db");

    let service = SyncService::new(dir.path(), &index_path, &base, Some(pubkey_hex));
    let report = service
      .sync_and_reindex()
      .await
      .expect("sync should succeed");

    // The signed package landed in the cache.
    assert_eq!(
      report.packages_added,
      vec!["com.generic.dns-cache.flush".to_string()],
      "the signed package must be reported as added"
    );

    let cache = PackageCache::new(dir.path()).unwrap();
    let cached = cache.list_cached().unwrap();
    assert!(
      cached
        .iter()
        .any(|(id, v)| id == "com.generic.dns-cache.flush" && v == "1.0.0"),
      "package must be cached on disk; got {cached:?}"
    );

    // It got indexed and is discoverable via the JFX problem-signature index.
    use justfixit_rag::CorpusBuilder;
    use justfixit_rag::fts::{FtsSearcher, SearchQuery};
    use justfixit_rag::types::DocType;
    let corpus = CorpusBuilder::open(&index_path).unwrap();
    let searcher = FtsSearcher::new(corpus.connection());
    let query = SearchQuery {
      query: "DNS flush".into(),
      doc_types: Some(vec![DocType::Signature]),
      platform: None,
      arch: None,
      os_version: None,
      limit: 5,
    };
    let results = searcher.search(&query).unwrap();
    assert!(
      results.iter().any(|r| {
        r.metadata.get("fix_package_id").and_then(|v| v.as_str())
          == Some("com.generic.dns-cache.flush")
      }),
      "synced package must be discoverable in the JFX index; got {results:?}"
    );
  }

  #[tokio::test]
  async fn sync_rejects_invalid_signature_fail_closed() {
    // Sign with one key but verify against a DIFFERENT key → signature invalid.
    let signing_key = SigningKey::generate(&mut OsRng);
    let other_key = SigningKey::generate(&mut OsRng);
    let wrong_pubkey_hex = hex(&other_key.verifying_key().to_bytes());

    let pkg = signed_package(&signing_key);
    let pkg_body = pkg.into_bytes();
    let catalog = catalog_json(&pkg_body);

    let base = spawn_mock_server(
      catalog,
      "/packages/com.generic.dns-cache.flush/1.0.0.jfx".to_string(),
      pkg_body.clone(),
    )
    .await;

    let dir = tempfile::tempdir().unwrap();
    let index_path = dir.path().join("jfx-index.db");

    let service = SyncService::new(dir.path(), &index_path, &base, Some(wrong_pubkey_hex));
    let report = service
      .sync_and_reindex()
      .await
      .expect("sync returns Ok even when rejecting");

    assert!(
      report.packages_added.is_empty() && report.packages_updated.is_empty(),
      "invalid-signature package must NOT be added; got {report:?}"
    );

    // Nothing cached (fail-closed before caching).
    let cache = PackageCache::new(dir.path()).unwrap();
    assert!(
      cache.list_cached().unwrap().is_empty(),
      "rejected package must not be cached"
    );
    // A rejected package is a failed sync: the ETag must not be saved, or
    // the next poll would 304 and never retry.
    assert!(!dir.path().join("cache/catalog.etag").exists());
  }

  // ── QA 0.1.3 blocker 1: ETag + "already cached" regressions ──────────────

  struct Mock {
    catalog: String,
    package_path: String,
    package_body: Vec<u8>,
    package_available: bool,
    package_gets: usize,
    catalog_gets: usize,
  }

  /// Like `spawn_mock_server`, but honours `If-None-Match` on the catalog
  /// (304 for the current ETag, as the real CDN does), can 404 the package on
  /// demand, and counts requests.
  async fn spawn_conditional_server(state: Arc<std::sync::Mutex<Mock>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
      while let Ok((mut stream, _)) = listener.accept().await {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
          let mut buf = [0u8; 4096];
          let n = stream.read(&mut buf).await.unwrap_or(0);
          let req = String::from_utf8_lossy(&buf[..n]).to_string();
          let first = req.lines().next().unwrap_or("").to_string();
          let path = first.split_whitespace().nth(1).unwrap_or("/").to_string();
          let is_head = first.starts_with("HEAD");
          let inm = req.lines().find_map(|l| {
            l.to_ascii_lowercase()
              .starts_with("if-none-match:")
              .then(|| l[14..].trim().to_string())
          });
          let (status, body): (&str, Vec<u8>) = {
            let mut st = state.lock().unwrap();
            if path.ends_with("/catalog.json") {
              if inm.as_deref() == Some("\"v1\"") {
                ("304 Not Modified", Vec::new())
              } else {
                if !is_head {
                  st.catalog_gets += 1;
                }
                ("200 OK", st.catalog.as_bytes().to_vec())
              }
            } else if path.ends_with(st.package_path.as_str()) {
              st.package_gets += 1;
              if st.package_available {
                ("200 OK", st.package_body.clone())
              } else {
                ("404 Not Found", b"Not found".to_vec())
              }
            } else {
              ("404 Not Found", b"Not found".to_vec())
            }
          };
          let headers = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n",
            body.len()
          );
          let _ = stream.write_all(headers.as_bytes()).await;
          if !is_head {
            let _ = stream.write_all(&body).await;
          }
          let _ = stream.flush().await;
        });
      }
    });
    format!("http://{addr}")
  }

  fn mock_state(pkg_body: &[u8], available: bool) -> Arc<std::sync::Mutex<Mock>> {
    Arc::new(std::sync::Mutex::new(Mock {
      catalog: catalog_json(pkg_body),
      package_path: "/packages/com.generic.dns-cache.flush/1.0.0.jfx".to_string(),
      package_body: pkg_body.to_vec(),
      package_available: available,
      package_gets: 0,
      catalog_gets: 0,
    }))
  }

  /// 1c: every package 404s → no ETag saved; once the package is published
  /// the next poll re-downloads the catalog and picks it up; after that the
  /// poll is a cheap 304.
  #[tokio::test]
  async fn failed_package_download_does_not_save_etag_and_next_poll_retries() {
    let key = SigningKey::generate(&mut OsRng);
    let pk = hex(&key.verifying_key().to_bytes());
    let pkg_body = signed_package(&key).into_bytes();
    let state = mock_state(&pkg_body, false);
    let base = spawn_conditional_server(Arc::clone(&state)).await;
    let dir = tempfile::tempdir().unwrap();
    let index_path = dir.path().join("jfx-index.db");
    let etag_file = dir.path().join("cache/catalog.etag");
    let service = SyncService::new(dir.path(), &index_path, &base, Some(pk));

    let r1 = service.sync_and_reindex().await.unwrap();
    assert!(r1.packages_added.is_empty());
    assert!(
      !etag_file.exists(),
      "ETag must not be saved when a package failed"
    );

    state.lock().unwrap().package_available = true;
    let r2 = service.sync_and_reindex().await.unwrap();
    assert_eq!(
      r2.packages_added,
      vec!["com.generic.dns-cache.flush".to_string()]
    );
    assert_eq!(std::fs::read_to_string(&etag_file).unwrap(), "\"v1\"");
    assert!(
      std::fs::metadata(&index_path).unwrap().len() > 0,
      "index must be built"
    );

    let gets_before = state.lock().unwrap().package_gets;
    let catalog_gets_before = state.lock().unwrap().catalog_gets;
    let r3 = service.sync_and_reindex().await.unwrap();
    assert!(r3.packages_added.is_empty() && r3.packages_updated.is_empty());
    assert_eq!(
      state.lock().unwrap().package_gets,
      gets_before,
      "304 → no package requests"
    );
    assert_eq!(
      state.lock().unwrap().catalog_gets,
      catalog_gets_before,
      "304 → no catalog GET"
    );
  }

  /// 1a (agent half): the desktop bootstrap writes the CDN catalog to
  /// `cache/catalog.json` before the agent's first sync. That must not make
  /// packages look already-cached.
  #[tokio::test]
  async fn bootstrap_catalog_in_cache_does_not_suppress_downloads() {
    let key = SigningKey::generate(&mut OsRng);
    let pk = hex(&key.verifying_key().to_bytes());
    let pkg_body = signed_package(&key).into_bytes();
    let state = mock_state(&pkg_body, true);
    let base = spawn_conditional_server(Arc::clone(&state)).await;
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("cache")).unwrap();
    std::fs::write(
      dir.path().join("cache/catalog.json"),
      catalog_json(&pkg_body),
    )
    .unwrap();
    let index_path = dir.path().join("jfx-index.db");

    let service = SyncService::new(dir.path(), &index_path, &base, Some(pk));
    let r = service.sync_and_reindex().await.unwrap();
    assert_eq!(
      r.packages_added,
      vec!["com.generic.dns-cache.flush".to_string()]
    );
    let cache = PackageCache::new(dir.path()).unwrap();
    assert_eq!(cache.list_cached().unwrap().len(), 1);
  }

  /// A cached file whose bytes no longer match the catalog hash (package
  /// re-signed under the same version) is fetched again and reported updated.
  #[tokio::test]
  async fn stale_cached_bytes_are_refetched() {
    let key = SigningKey::generate(&mut OsRng);
    let pk = hex(&key.verifying_key().to_bytes());
    let pkg_body = signed_package(&key).into_bytes();
    let state = mock_state(&pkg_body, true);
    let base = spawn_conditional_server(Arc::clone(&state)).await;
    let dir = tempfile::tempdir().unwrap();
    let index_path = dir.path().join("jfx-index.db");
    let cache = PackageCache::new(dir.path()).unwrap();
    let path = cache
      .package_path("com.generic.dns-cache.flush", "1.0.0", 1)
      .unwrap();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, b"old demo-signed bytes").unwrap();

    let service = SyncService::new(dir.path(), &index_path, &base, Some(pk));
    let r = service.sync_and_reindex().await.unwrap();
    assert_eq!(
      r.packages_updated,
      vec!["com.generic.dns-cache.flush".to_string()]
    );
    assert_eq!(std::fs::read(&path).unwrap(), pkg_body);
  }

  #[tokio::test]
  async fn sync_fails_closed_without_trusted_key() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let pkg = signed_package(&signing_key);
    let pkg_body = pkg.into_bytes();
    let catalog = catalog_json(&pkg_body);

    let base = spawn_mock_server(
      catalog,
      "/packages/com.generic.dns-cache.flush/1.0.0.jfx".to_string(),
      pkg_body.clone(),
    )
    .await;

    let dir = tempfile::tempdir().unwrap();
    let index_path = dir.path().join("jfx-index.db");

    // No trusted key → nothing can be trusted.
    let service = SyncService::new(dir.path(), &index_path, &base, None);
    let report = service.sync_and_reindex().await.expect("sync returns Ok");

    assert!(
      report.packages_added.is_empty(),
      "must cache nothing without a trusted key"
    );
    let cache = PackageCache::new(dir.path()).unwrap();
    assert!(cache.list_cached().unwrap().is_empty());
  }

  #[tokio::test]
  async fn offline_sync_is_graceful() {
    let dir = tempfile::tempdir().unwrap();
    let index_path = dir.path().join("jfx-index.db");
    // Connection-refused address.
    let service = SyncService::new(
      dir.path(),
      &index_path,
      "http://127.0.0.1:1",
      Some("ab".repeat(32)),
    );
    let report = service
      .sync_and_reindex()
      .await
      .expect("offline sync must be graceful");
    assert!(report.packages_added.is_empty());
  }

  #[test]
  fn verify_signature_rejects_package_id_or_version_mismatch() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let pubkey_hex = hex(&signing_key.verifying_key().to_bytes());
    let pkg_bytes = signed_package(&signing_key).into_bytes();

    let dir = tempfile::tempdir().unwrap();
    let index_path = dir.path().join("jfx-index.db");
    let service = SyncService::new(
      dir.path(),
      &index_path,
      "http://127.0.0.1:1",
      Some(pubkey_hex),
    );

    // Exact match passes
    assert!(
      service
        .verify_signature("com.generic.dns-cache.flush", "1.0.0", &pkg_bytes)
        .is_ok()
    );
    // Swapped package_id or version must fail closed (#196)
    assert!(
      service
        .verify_signature("com.generic.other.fix", "1.0.0", &pkg_bytes)
        .is_err()
    );
    assert!(
      service
        .verify_signature("com.generic.dns-cache.flush", "2.0.0", &pkg_bytes)
        .is_err()
    );
  }

  #[tokio::test]
  async fn sync_304_rebuilds_deleted_index_from_cached_packages() {
    let key = SigningKey::generate(&mut OsRng);
    let pk = hex(&key.verifying_key().to_bytes());
    let pkg_body = signed_package(&key).into_bytes();
    let state = mock_state(&pkg_body, true);
    let base = spawn_conditional_server(Arc::clone(&state)).await;
    let dir = tempfile::tempdir().unwrap();
    let index_path = dir.path().join("jfx-index.db");
    let service = SyncService::new(dir.path(), &index_path, &base, Some(pk));

    // Initial sync caches the package, builds the index, and saves the ETag.
    let r1 = service.sync_and_reindex().await.unwrap();
    assert_eq!(r1.packages_added, vec!["com.generic.dns-cache.flush"]);
    assert!(index_path.exists());

    // Delete jfx-index.db while keeping the cached .jfx + ETag intact.
    std::fs::remove_file(&index_path).unwrap();
    assert!(!index_path.exists());

    // Second sync gets HTTP 304 Not Modified on catalog.json, yet MUST still
    // rebuild jfx-index.db from the local package cache.
    let r2 = service.sync_and_reindex().await.unwrap();
    assert!(r2.packages_added.is_empty());
    assert!(
      index_path.exists(),
      "deleted jfx-index.db must be rebuilt on HTTP 304"
    );
    use justfixit_rag::CorpusBuilder;
    use justfixit_rag::fts::{FtsSearcher, SearchQuery};
    use justfixit_rag::types::DocType;
    let corpus = CorpusBuilder::open(&index_path).unwrap();
    let searcher = FtsSearcher::new(corpus.connection());
    let results = searcher
      .search(&SearchQuery {
        query: "DNS flush".into(),
        doc_types: Some(vec![DocType::Signature]),
        platform: None,
        arch: None,
        os_version: None,
        limit: 5,
      })
      .unwrap();
    assert!(
      results.iter().any(|r| {
        r.metadata.get("fix_package_id").and_then(|v| v.as_str())
          == Some("com.generic.dns-cache.flush")
      }),
      "rebuilt index must contain cached packages; got {results:?}"
    );
    assert_eq!(
      state.lock().unwrap().catalog_gets,
      1,
      "catalog should not have been re-downloaded (HTTP 304)"
    );
  }
}

#[cfg(test)]
mod catalog_url_tests {
  use super::*;

  #[test]
  fn env_override_wins_and_is_normalized() {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(
      dir.path().join(CATALOG_BASE_FILE),
      "https://x.test/from-file",
    )
    .unwrap();
    assert_eq!(
      resolve_catalog_url_from(
        Some("https://cdn.test/releases/catalog-v1/catalog.json"),
        Some(dir.path())
      ),
      "https://cdn.test/releases/catalog-v1"
    );
  }

  #[test]
  fn bootstrap_file_beats_builtin_default() {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(
      dir.path().join(CATALOG_BASE_FILE),
      "https://updates.justfixit.ai/releases/catalog-v2026.10.01/\n",
    )
    .unwrap();
    assert_eq!(
      resolve_catalog_url_from(None, Some(dir.path())),
      "https://updates.justfixit.ai/releases/catalog-v2026.10.01"
    );
  }

  #[test]
  fn never_falls_back_to_the_authenticated_api() {
    let dir = tempfile::TempDir::new().unwrap();
    let url = resolve_catalog_url_from(Some("  "), Some(dir.path()));
    assert_eq!(url, DEFAULT_CATALOG_BASE);
    assert!(!url.contains("/api/v1/packages"));
    // Garbage in the file or env is ignored, not used as a URL.
    std::fs::write(dir.path().join(CATALOG_BASE_FILE), "not a url").unwrap();
    assert_eq!(
      resolve_catalog_url_from(Some("ftp://x"), Some(dir.path())),
      DEFAULT_CATALOG_BASE
    );
  }
}
