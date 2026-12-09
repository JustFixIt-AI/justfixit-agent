//! Modrinth v2 API client for Minecraft mod dependency resolution.
//!
//! Pure HTTP client for the Modrinth API — searches for mods, fetches version
//! info, and downloads mod files. No resolution logic lives here; this module
//! is consumed by the dependency resolver.

use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;
use tracing::{debug, warn};

const USER_AGENT: &str = "justfixit.AI/0.1.0 (support@justfixit.ai)";
const DEFAULT_BASE_URL: &str = "https://api.modrinth.com";
const MAX_MOD_SIZE: u64 = 50 * 1024 * 1024; // 50 MB
const MAX_RESPONSE_SIZE: usize = 10 * 1024 * 1024; // 10 MB
const REQUEST_TIMEOUT_SECS: u64 = 10;
const DOWNLOAD_TIMEOUT_SECS: u64 = 60;
const VALID_LOADERS: &[&str] = &["fabric", "forge", "quilt", "neoforge"];
const ALLOWED_MODRINTH_HOSTS: &[&str] = &[
  "api.modrinth.com",
  "cdn.modrinth.com",
  "cdn-raw.modrinth.com",
];

fn is_allowed_modrinth_url(raw: &str) -> bool {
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
      ALLOWED_MODRINTH_HOSTS.contains(&host_lower.as_str()) || host_lower.ends_with(".modrinth.com")
    }
    "http" if cfg!(test) => {
      host_lower == "127.0.0.1"
        || host_lower == "localhost"
        || host_lower == "::1"
        || host_lower == "[::1]"
    }
    _ => false,
  }
}

/// Strictly validate an untrusted Modrinth mod filename before joining onto a
/// local `mods/` directory (#196).
///
/// Rejects path separators, `:` (Windows drive-relative `C:evil.jar` and NTFS
/// Alternate Data Streams), control characters, dotfiles, trailing dots/spaces,
/// Windows reserved device names, non-`.jar` extensions, and multi-component paths.
pub fn is_safe_mod_filename(name: &str) -> bool {
  if name.is_empty()
    || name.len() > 255
    || name.starts_with('.')
    || name.ends_with('.')
    || name.ends_with(' ')
    || name.contains('/')
    || name.contains('\\')
    || name.contains(':')
    || name.contains("..")
    || name.chars().any(|c| c.is_control())
  {
    return false;
  }
  if !name.to_ascii_lowercase().ends_with(".jar") {
    return false;
  }
  let stem = name.split('.').next().unwrap_or("").to_ascii_uppercase();
  if matches!(
    stem.as_str(),
    "CON"
      | "PRN"
      | "AUX"
      | "NUL"
      | "COM1"
      | "COM2"
      | "COM3"
      | "COM4"
      | "COM5"
      | "COM6"
      | "COM7"
      | "COM8"
      | "COM9"
      | "LPT1"
      | "LPT2"
      | "LPT3"
      | "LPT4"
      | "LPT5"
      | "LPT6"
      | "LPT7"
      | "LPT8"
      | "LPT9"
  ) {
    return false;
  }
  let mut comps = Path::new(name).components();
  matches!(
    (comps.next(), comps.next()),
    (Some(std::path::Component::Normal(_)), None)
  )
}

fn build_hardened_rustls_config() -> Result<rustls::ClientConfig, ModrinthError> {
  use rustls::crypto::ring;
  let mut root_store = rustls::RootCertStore::empty();
  root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

  // ADR-019: 256-bit AEAD suites only (zero 128-bit AES), SECP384R1 preferred first.
  #[allow(deprecated)]
  let mut provider = ring::default_provider();
  provider.cipher_suites = vec![
    ring::cipher_suite::TLS13_AES_256_GCM_SHA384,
    ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    ring::cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    ring::cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
  ];
  provider.kx_groups = vec![
    ring::kx_group::SECP384R1,
    ring::kx_group::X25519,
    ring::kx_group::SECP256R1,
  ];
  let mut tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(provider))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .map_err(|e| ModrinthError::HttpError(format!("hardened TLS config failed: {e}")))?
    .with_root_certificates(root_store)
    .with_no_client_auth();
  tls.alpn_protocols = vec![b"http/1.1".to_vec()];
  Ok(tls)
}

fn build_modrinth_http_client(timeout_secs: u64) -> Result<Client, ModrinthError> {
  let tls_config = build_hardened_rustls_config()?;
  let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
    if attempt.previous().len() >= 5 {
      return attempt.error("too many redirects");
    }
    let url = attempt.url().as_str();
    if !is_allowed_modrinth_url(url) {
      return attempt.error("redirect to untrusted or non-HTTPS host rejected");
    }
    attempt.follow()
  });

  let builder = Client::builder()
    .use_preconfigured_tls(tls_config)
    .user_agent(USER_AGENT)
    .connect_timeout(std::time::Duration::from_secs(REQUEST_TIMEOUT_SECS))
    .timeout(std::time::Duration::from_secs(timeout_secs))
    .pool_max_idle_per_host(10)
    .pool_idle_timeout(std::time::Duration::from_secs(90))
    .redirect(redirect_policy);
  #[cfg(not(test))]
  let builder = builder.https_only(true);
  builder
    .build()
    .map_err(|e| ModrinthError::HttpError(format!("client build failed: {e}")))
}

async fn read_text_bounded(mut resp: reqwest::Response) -> Result<String, ModrinthError> {
  if let Some(len) = resp.content_length() {
    if len > MAX_RESPONSE_SIZE as u64 {
      return Err(ModrinthError::HttpError(format!(
        "response too large: {len} bytes"
      )));
    }
  }
  let mut buf = Vec::new();
  while let Some(chunk) = resp
    .chunk()
    .await
    .map_err(|e| ModrinthError::HttpError(e.without_url().to_string()))?
  {
    if buf.len().saturating_add(chunk.len()) > MAX_RESPONSE_SIZE {
      return Err(ModrinthError::HttpError(
        "response exceeded size limit".into(),
      ));
    }
    buf.extend_from_slice(&chunk);
  }
  String::from_utf8(buf).map_err(|e| ModrinthError::ParseError(format!("invalid utf-8: {e}")))
}

// ---------------------------------------------------------------------------
// Error types
// ---------------------------------------------------------------------------

#[derive(Debug, Error)]
pub enum ModrinthError {
  #[error("HTTP error: {0}")]
  HttpError(String),

  #[error("rate limited by Modrinth API")]
  RateLimited,

  #[error("resource not found")]
  NotFound,

  #[error("failed to parse response: {0}")]
  ParseError(String),

  #[error("file too large: {0} bytes exceeds {MAX_MOD_SIZE} byte limit")]
  TooLarge(u64),

  #[error("insecure download URL rejected (HTTPS required)")]
  InsecureUrl,
}

// ---------------------------------------------------------------------------
// Response types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModrinthProject {
  pub slug: String,
  #[serde(default)]
  pub title: String,
  #[serde(default)]
  pub project_type: String,
  /// Modrinth project id. Search hits use `project_id`; the project endpoint
  /// uses `id` — accept either.
  #[serde(default, alias = "id")]
  pub project_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModrinthVersion {
  pub id: String,
  #[serde(default)]
  pub version_number: String,
  #[serde(default)]
  pub game_versions: Vec<String>,
  #[serde(default)]
  pub loaders: Vec<String>,
  #[serde(default)]
  pub files: Vec<ModrinthFile>,
  #[serde(default)]
  pub dependencies: Vec<ModrinthDependency>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModrinthFile {
  pub url: String,
  #[serde(default)]
  pub filename: String,
  #[serde(default)]
  pub hashes: ModrinthHashes,
  #[serde(default)]
  pub size: u64,
  #[serde(default)]
  pub primary: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModrinthHashes {
  #[serde(default)]
  pub sha512: String,
  #[serde(default)]
  pub sha1: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModrinthDependency {
  #[serde(default)]
  pub version_id: Option<String>,
  #[serde(default)]
  pub project_id: Option<String>,
  #[serde(default)]
  pub dependency_type: String,
}

#[derive(Debug, Deserialize)]
struct SearchResponse {
  hits: Vec<ModrinthProject>,
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

pub struct ModrinthClient {
  client: Client,
  base_url: String,
}

impl ModrinthClient {
  pub fn new() -> Result<Self, ModrinthError> {
    let client = build_modrinth_http_client(REQUEST_TIMEOUT_SECS)?;

    Ok(Self {
      client,
      base_url: DEFAULT_BASE_URL.to_string(),
    })
  }

  pub fn with_base_url(base_url: String) -> Result<Self, ModrinthError> {
    if !is_allowed_modrinth_url(&base_url) {
      return Err(ModrinthError::InsecureUrl);
    }
    let client = build_modrinth_http_client(REQUEST_TIMEOUT_SECS)?;

    Ok(Self {
      client,
      base_url: base_url.trim_end_matches('/').to_string(),
    })
  }

  /// Search for mods matching `query` filtered by loader type.
  ///
  /// Maps to `GET /v2/search?query=...&facets=...&limit=5`.
  pub async fn search_mod(
    &self,
    query: &str,
    loader: &str,
  ) -> Result<Vec<ModrinthProject>, ModrinthError> {
    if !VALID_LOADERS.contains(&loader) {
      return Err(ModrinthError::HttpError(format!(
        "invalid loader: {}",
        loader
      )));
    }

    let encoded_query = urlencoding::encode(query);
    let facets = format!("[[\"project_type:mod\"],[\"categories:{}\"]]", loader);
    let url = format!(
      "{}/v2/search?query={}&facets={}&limit=5",
      self.base_url,
      encoded_query,
      urlencoding::encode(&facets)
    );

    debug!(url = %url, "searching Modrinth");

    let resp = self
      .client
      .get(&url)
      .send()
      .await
      .map_err(|e| ModrinthError::HttpError(e.without_url().to_string()))?;

    let resp = Self::check_status(resp).await?;
    let body = read_text_bounded(resp).await?;

    let search: SearchResponse =
      serde_json::from_str(&body).map_err(|e| ModrinthError::ParseError(e.to_string()))?;

    Ok(search.hits)
  }

  /// Fetch a project by Modrinth project id or slug.
  ///
  /// Maps to `GET /v2/project/{id|slug}`. Used to map transitive dependency
  /// project ids (e.g. `YL57xq9U`) to the real mod slug before recording or
  /// searching (QA defect #5 on !67).
  pub async fn get_project(&self, id_or_slug: &str) -> Result<ModrinthProject, ModrinthError> {
    let encoded = urlencoding::encode(id_or_slug);
    let url = format!("{}/v2/project/{}", self.base_url, encoded);
    debug!(url = %url, "fetching Modrinth project");

    let resp = self
      .client
      .get(&url)
      .send()
      .await
      .map_err(|e| ModrinthError::HttpError(e.without_url().to_string()))?;

    let resp = Self::check_status(resp).await?;
    let body = read_text_bounded(resp).await?;

    serde_json::from_str(&body).map_err(|e| ModrinthError::ParseError(e.to_string()))
  }

  /// Get versions of a project filtered by Minecraft version and loader.
  ///
  /// Maps to `GET /v2/project/{id}/version?game_versions=["..."]&loaders=["..."]`.
  pub async fn get_versions(
    &self,
    project_id_or_slug: &str,
    mc_version: &str,
    loader: &str,
  ) -> Result<Vec<ModrinthVersion>, ModrinthError> {
    if !VALID_LOADERS.contains(&loader) {
      return Err(ModrinthError::HttpError(format!(
        "invalid loader: {}",
        loader
      )));
    }

    let game_versions = format!("[\"{}\"]", mc_version);
    let loaders = format!("[\"{}\"]", loader);
    let url = format!(
      "{}/v2/project/{}/version?game_versions={}&loaders={}",
      self.base_url,
      urlencoding::encode(project_id_or_slug),
      urlencoding::encode(&game_versions),
      urlencoding::encode(&loaders)
    );

    debug!(url = %url, "fetching versions from Modrinth");

    let resp = self
      .client
      .get(&url)
      .send()
      .await
      .map_err(|e| ModrinthError::HttpError(e.without_url().to_string()))?;

    let resp = Self::check_status(resp).await?;
    let body = read_text_bounded(resp).await?;

    serde_json::from_str(&body).map_err(|e| ModrinthError::ParseError(e.to_string()))
  }

  /// Get a single version by ID.
  ///
  /// Maps to `GET /v2/version/{id}`.
  pub async fn get_version(&self, version_id: &str) -> Result<ModrinthVersion, ModrinthError> {
    let url = format!(
      "{}/v2/version/{}",
      self.base_url,
      urlencoding::encode(version_id)
    );

    debug!(url = %url, "fetching version from Modrinth");

    let resp = self
      .client
      .get(&url)
      .send()
      .await
      .map_err(|e| ModrinthError::HttpError(e.without_url().to_string()))?;

    let resp = Self::check_status(resp).await?;
    let body = read_text_bounded(resp).await?;

    serde_json::from_str(&body).map_err(|e| ModrinthError::ParseError(e.to_string()))
  }

  /// Download a mod file to `dest`, returning bytes written.
  ///
  /// Enforces Modrinth host allowlist + HTTPS (including across redirects),
  /// streams chunks up to `MAX_MOD_SIZE` (50 MB) into a private staging temp
  /// file, refuses symlink destinations, and atomically renames into `dest`.
  pub async fn download_file(&self, url: &str, dest: &Path) -> Result<u64, ModrinthError> {
    self.download_file_verified(url, dest, None).await
  }

  /// Download a mod file, streaming directly to a staging temp file while
  /// checking size limits and (when provided) verifying SHA-512 BEFORE
  /// atomically persisting to `dest` (#196).
  pub async fn download_file_verified(
    &self,
    url: &str,
    dest: &Path,
    expected_sha512: Option<&str>,
  ) -> Result<u64, ModrinthError> {
    use sha2::{Digest, Sha512};
    use tokio::io::AsyncWriteExt;
    static DL_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    if !is_allowed_modrinth_url(url) {
      return Err(ModrinthError::InsecureUrl);
    }

    if let Ok(meta) = std::fs::symlink_metadata(dest) {
      if meta.file_type().is_symlink() {
        return Err(ModrinthError::HttpError(
          "refusing to overwrite symlink destination".into(),
        ));
      }
    }

    debug!(url = %url, dest = %dest.display(), "downloading mod file");

    let dl_client = build_modrinth_http_client(DOWNLOAD_TIMEOUT_SECS)?;
    let resp = dl_client
      .get(url)
      .send()
      .await
      .map_err(|e| ModrinthError::HttpError(e.without_url().to_string()))?;

    let mut resp = Self::check_status(resp).await?;

    if let Some(content_length) = resp.content_length() {
      if content_length > MAX_MOD_SIZE {
        return Err(ModrinthError::TooLarge(content_length));
      }
    }

    let parent = dest
      .parent()
      .filter(|p| !p.as_os_str().is_empty())
      .unwrap_or_else(|| Path::new("."));
    let seq = DL_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_path = parent.join(format!(".jfx-modrinth-{}-{seq}.tmp", std::process::id()));

    let mut file = tokio::fs::OpenOptions::new()
      .write(true)
      .create_new(true)
      .open(&tmp_path)
      .await
      .map_err(|e| ModrinthError::HttpError(format!("create staging file failed: {e}")))?;

    let mut hasher = Sha512::new();
    let mut total: u64 = 0;

    let stream_res: Result<(), ModrinthError> = loop {
      match resp.chunk().await {
        Ok(Some(chunk)) => {
          total = total.saturating_add(chunk.len() as u64);
          if total > MAX_MOD_SIZE {
            break Err(ModrinthError::TooLarge(total));
          }
          hasher.update(&chunk);
          if let Err(e) = file.write_all(&chunk).await {
            break Err(ModrinthError::HttpError(format!("write failed: {e}")));
          }
        }
        Ok(None) => break Ok(()),
        Err(e) => break Err(ModrinthError::HttpError(e.without_url().to_string())),
      }
    };

    if let Err(e) = stream_res {
      drop(file);
      let _ = tokio::fs::remove_file(&tmp_path).await;
      return Err(e);
    }

    if let Err(e) = file.flush().await {
      drop(file);
      let _ = tokio::fs::remove_file(&tmp_path).await;
      return Err(ModrinthError::HttpError(format!("flush failed: {e}")));
    }
    drop(file);

    if let Some(expected) = expected_sha512 {
      let actual: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
      if expected.is_empty() || !actual.eq_ignore_ascii_case(expected) {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(ModrinthError::HttpError(format!(
          "SHA-512 verification failed (expected {expected}, got {actual})"
        )));
      }
    }

    if let Ok(meta) = std::fs::symlink_metadata(dest) {
      if meta.file_type().is_symlink() {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(ModrinthError::HttpError(
          "refusing to overwrite symlink destination".into(),
        ));
      }
    }

    if let Err(e) = tokio::fs::rename(&tmp_path, dest).await {
      let _ = tokio::fs::remove_file(&tmp_path).await;
      return Err(ModrinthError::HttpError(format!("rename failed: {e}")));
    }

    Ok(total)
  }

  async fn check_status(resp: reqwest::Response) -> Result<reqwest::Response, ModrinthError> {
    let status = resp.status();
    if status.is_success() {
      return Ok(resp);
    }

    match status.as_u16() {
      404 => Err(ModrinthError::NotFound),
      429 => Err(ModrinthError::RateLimited),
      code => {
        const MAX_ERR_BODY: usize = 8 * 1024;
        let mut buf = Vec::new();
        let mut resp = resp;
        while let Ok(Some(chunk)) = resp.chunk().await {
          let remaining = MAX_ERR_BODY.saturating_sub(buf.len());
          if remaining == 0 {
            break;
          }
          let take = chunk.len().min(remaining);
          buf.extend_from_slice(&chunk[..take]);
          if buf.len() >= MAX_ERR_BODY {
            break;
          }
        }
        let body = String::from_utf8_lossy(&buf).into_owned();
        warn!(status = code, "Modrinth API error");
        Err(ModrinthError::HttpError(format!("status {code}: {body}")))
      }
    }
  }
}

impl Default for ModrinthClient {
  fn default() -> Self {
    Self::new().expect("failed to build default ModrinthClient")
  }
}

// ---------------------------------------------------------------------------
// URL construction helpers (public for testing)
// ---------------------------------------------------------------------------

#[allow(dead_code)]
fn build_search_url(base: &str, query: &str, loader: &str) -> String {
  let encoded_query = urlencoding::encode(query);
  let facets = format!("[[\"project_type:mod\"],[\"categories:{}\"]]", loader);
  format!(
    "{}/v2/search?query={}&facets={}&limit=5",
    base,
    encoded_query,
    urlencoding::encode(&facets)
  )
}

#[allow(dead_code)]
fn build_versions_url(base: &str, project: &str, mc_version: &str, loader: &str) -> String {
  let game_versions = format!("[\"{}\"]", mc_version);
  let loaders = format!("[\"{}\"]", loader);
  format!(
    "{}/v2/project/{}/version?game_versions={}&loaders={}",
    base,
    urlencoding::encode(project),
    urlencoding::encode(&game_versions),
    urlencoding::encode(&loaders)
  )
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn test_search_response_zero_hits() {
    let json = r#"{"hits":[],"offset":0,"limit":5,"total_hits":0}"#;
    let resp: SearchResponse = serde_json::from_str(json).unwrap();
    assert!(resp.hits.is_empty());
  }

  #[test]
  fn test_search_response_multiple_hits() {
    let json = r#"{
      "hits": [
        {"slug": "sodium", "title": "Sodium", "project_type": "mod"},
        {"slug": "iris", "title": "Iris Shaders", "project_type": "mod"}
      ],
      "offset": 0,
      "limit": 5,
      "total_hits": 2
    }"#;
    let resp: SearchResponse = serde_json::from_str(json).unwrap();
    assert_eq!(resp.hits.len(), 2);
    assert_eq!(resp.hits[0].slug, "sodium");
    assert_eq!(resp.hits[1].title, "Iris Shaders");
  }

  #[test]
  fn test_version_response_full() {
    let json = r#"{
      "id": "abc123",
      "version_number": "0.6.0",
      "game_versions": ["1.21.4", "1.21.5"],
      "loaders": ["fabric", "quilt"],
      "files": [
        {
          "url": "https://cdn.modrinth.com/data/AANobbMI/versions/abc123/sodium-0.6.0.jar",
          "filename": "sodium-0.6.0.jar",
          "hashes": {"sha512": "deadbeef", "sha1": "cafebabe"},
          "size": 1048576,
          "primary": true
        }
      ],
      "dependencies": [
        {
          "version_id": null,
          "project_id": "P75dNhZs",
          "dependency_type": "required"
        }
      ]
    }"#;
    let ver: ModrinthVersion = serde_json::from_str(json).unwrap();
    assert_eq!(ver.id, "abc123");
    assert_eq!(ver.version_number, "0.6.0");
    assert_eq!(ver.game_versions, vec!["1.21.4", "1.21.5"]);
    assert_eq!(ver.loaders, vec!["fabric", "quilt"]);
    assert_eq!(ver.files.len(), 1);
    assert_eq!(ver.files[0].filename, "sodium-0.6.0.jar");
    assert!(ver.files[0].primary);
    assert_eq!(ver.dependencies.len(), 1);
    assert_eq!(ver.dependencies[0].dependency_type, "required");
  }

  #[test]
  fn test_version_with_multiple_dependencies() {
    let json = r#"{
      "id": "v1",
      "version_number": "1.0.0",
      "game_versions": ["1.21.4"],
      "loaders": ["fabric"],
      "files": [],
      "dependencies": [
        {"version_id": "v2", "project_id": "proj-a", "dependency_type": "required"},
        {"version_id": null, "project_id": "proj-b", "dependency_type": "optional"},
        {"project_id": "proj-c", "dependency_type": "incompatible"},
        {"dependency_type": "embedded", "project_id": "proj-d"}
      ]
    }"#;
    let ver: ModrinthVersion = serde_json::from_str(json).unwrap();
    assert_eq!(ver.dependencies.len(), 4);
    assert_eq!(ver.dependencies[0].dependency_type, "required");
    assert_eq!(ver.dependencies[0].version_id, Some("v2".to_string()));
    assert_eq!(ver.dependencies[1].dependency_type, "optional");
    assert!(ver.dependencies[1].version_id.is_none());
    assert_eq!(ver.dependencies[2].dependency_type, "incompatible");
    assert_eq!(ver.dependencies[3].dependency_type, "embedded");
  }

  #[test]
  fn test_version_empty_files() {
    let json = r#"{
      "id": "v1",
      "version_number": "1.0.0",
      "game_versions": [],
      "loaders": [],
      "files": [],
      "dependencies": []
    }"#;
    let ver: ModrinthVersion = serde_json::from_str(json).unwrap();
    assert!(ver.files.is_empty());
    assert!(ver.dependencies.is_empty());
  }

  #[test]
  fn test_modrinth_file_primary_field() {
    let json_primary = r#"{
      "url": "https://cdn.modrinth.com/file.jar",
      "filename": "mod.jar",
      "hashes": {"sha512": "abc", "sha1": "def"},
      "size": 100,
      "primary": true
    }"#;
    let json_secondary = r#"{
      "url": "https://cdn.modrinth.com/file-sources.jar",
      "filename": "mod-sources.jar",
      "hashes": {"sha512": "123", "sha1": "456"},
      "size": 200,
      "primary": false
    }"#;

    let primary: ModrinthFile = serde_json::from_str(json_primary).unwrap();
    let secondary: ModrinthFile = serde_json::from_str(json_secondary).unwrap();

    assert!(primary.primary);
    assert!(!secondary.primary);
    assert_eq!(primary.size, 100);
    assert_eq!(secondary.size, 200);
  }

  #[test]
  fn test_modrinth_hashes_parsing() {
    let json = r#"{"sha512": "abcdef1234567890", "sha1": "1234567890abcdef"}"#;
    let hashes: ModrinthHashes = serde_json::from_str(json).unwrap();
    assert_eq!(hashes.sha512, "abcdef1234567890");
    assert_eq!(hashes.sha1, "1234567890abcdef");
  }

  #[test]
  fn test_modrinth_hashes_default() {
    let hashes = ModrinthHashes::default();
    assert_eq!(hashes.sha512, "");
    assert_eq!(hashes.sha1, "");
  }

  #[test]
  fn test_malformed_json_parse_error() {
    let bad_json = r#"{"hits": [{"slug": "test", BROKEN"#;
    let result: Result<SearchResponse, _> = serde_json::from_str(bad_json);
    assert!(result.is_err());
  }

  #[test]
  fn test_malformed_version_json() {
    let bad_json = r#"not json at all"#;
    let result: Result<ModrinthVersion, _> = serde_json::from_str(bad_json);
    assert!(result.is_err());
  }

  #[test]
  fn test_search_url_construction_simple() {
    let url = build_search_url("https://api.modrinth.com", "sodium", "fabric");
    assert!(url.starts_with("https://api.modrinth.com/v2/search?query=sodium"));
    assert!(url.contains("limit=5"));
    assert!(url.contains("facets="));
  }

  #[test]
  fn test_search_url_special_characters() {
    let url = build_search_url("https://api.modrinth.com", "Create & Additions", "forge");
    assert!(url.contains("Create%20%26%20Additions"));
    assert!(url.contains("categories%3Aforge"));
  }

  #[test]
  fn test_versions_url_construction() {
    let url = build_versions_url("https://api.modrinth.com", "AANobbMI", "1.21.4", "fabric");
    assert!(url.starts_with("https://api.modrinth.com/v2/project/AANobbMI/version"));
    assert!(url.contains("game_versions="));
    assert!(url.contains("loaders="));
  }

  #[test]
  fn test_error_display_messages() {
    let err = ModrinthError::HttpError("connection refused".to_string());
    assert_eq!(err.to_string(), "HTTP error: connection refused");

    let err = ModrinthError::RateLimited;
    assert_eq!(err.to_string(), "rate limited by Modrinth API");

    let err = ModrinthError::NotFound;
    assert_eq!(err.to_string(), "resource not found");

    let err = ModrinthError::ParseError("expected value".to_string());
    assert_eq!(err.to_string(), "failed to parse response: expected value");

    let err = ModrinthError::TooLarge(100_000_000);
    assert!(err.to_string().contains("100000000"));
    assert!(err.to_string().contains("52428800")); // MAX_MOD_SIZE

    let err = ModrinthError::InsecureUrl;
    assert_eq!(
      err.to_string(),
      "insecure download URL rejected (HTTPS required)"
    );
  }

  #[test]
  fn test_project_serde_with_missing_fields() {
    let json = r#"{"slug": "test-mod"}"#;
    let project: ModrinthProject = serde_json::from_str(json).unwrap();
    assert_eq!(project.slug, "test-mod");
    assert_eq!(project.title, "");
    assert_eq!(project.project_type, "");
  }

  #[test]
  fn test_version_serde_minimal() {
    let json = r#"{"id": "xyz"}"#;
    let ver: ModrinthVersion = serde_json::from_str(json).unwrap();
    assert_eq!(ver.id, "xyz");
    assert!(ver.game_versions.is_empty());
    assert!(ver.loaders.is_empty());
    assert!(ver.files.is_empty());
    assert!(ver.dependencies.is_empty());
    assert_eq!(ver.version_number, "");
  }

  #[test]
  fn test_dependency_serde_optional_fields() {
    let json = r#"{"dependency_type": "required"}"#;
    let dep: ModrinthDependency = serde_json::from_str(json).unwrap();
    assert_eq!(dep.dependency_type, "required");
    assert!(dep.version_id.is_none());
    assert!(dep.project_id.is_none());
  }

  #[test]
  fn test_client_default_creates_successfully() {
    let client = ModrinthClient::default();
    assert_eq!(client.base_url, "https://api.modrinth.com");
  }

  #[test]
  fn test_client_new_returns_result() {
    let client = ModrinthClient::new();
    assert!(client.is_ok());
    assert_eq!(client.unwrap().base_url, "https://api.modrinth.com");
  }

  #[test]
  fn test_client_with_base_url() {
    let client = ModrinthClient::with_base_url("http://localhost:8080".to_string());
    assert!(client.is_ok());
    assert_eq!(client.unwrap().base_url, "http://localhost:8080");
  }

  #[test]
  fn test_valid_loaders_accepted() {
    for loader in &["fabric", "forge", "quilt", "neoforge"] {
      assert!(
        VALID_LOADERS.contains(loader),
        "{} should be a valid loader",
        loader
      );
    }
  }

  #[test]
  fn test_invalid_loader_rejected() {
    assert!(!VALID_LOADERS.contains(&"rift"));
    assert!(!VALID_LOADERS.contains(&"liteloader"));
    assert!(!VALID_LOADERS.contains(&""));
    assert!(!VALID_LOADERS.contains(&"../etc/passwd"));
  }

  #[test]
  fn test_response_size_limit_constant() {
    assert_eq!(MAX_RESPONSE_SIZE, 10 * 1024 * 1024);
  }
}
