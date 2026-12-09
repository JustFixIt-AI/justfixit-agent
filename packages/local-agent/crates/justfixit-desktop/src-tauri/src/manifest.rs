use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;

pub const MANIFEST_URL: &str = "https://justfixit.ai/downloads/manifest.json";

/// QA/staging override for the bootstrap manifest URL (0.1.3+). Lets a test
/// install read a staged manifest (e.g. `releases/0.1.3-test/manifest.json`)
/// without touching the live one. Safe to expose: every artifact the manifest
/// names is still sha256- and Ed25519-checked against the built-in keys, so a
/// different manifest can't make the app run anything we didn't sign.
pub const MANIFEST_URL_ENV: &str = "JUSTFIXIT_MANIFEST_URL";

/// Maximum allowed manifest JSON payload size (2 MiB) to prevent OOM DoS (#189).
const MAX_MANIFEST_BYTES: usize = 2 * 1024 * 1024;

/// Allowed download/manifest hosts for official JustFixIt infrastructure (#189).
/// Prevents SSRF or redirection to arbitrary attacker origins.
pub fn is_allowed_host(host: &str) -> bool {
  let host = host.to_ascii_lowercase();
  if host == "justfixit.ai" {
    return true;
  }
  if let Some(sub) = host.strip_suffix(".justfixit.ai") {
    return !sub.is_empty()
      && !sub.starts_with('.')
      && !sub.ends_with('.')
      && !sub.contains("..")
      && sub
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
  }
  false
}

/// Official GitHub organization permitted for signed binary/model release downloads (ADR-017).
const ALLOWED_GITHUB_ORG: &str = "JustFixIt-AI";

/// Official GitHub release-asset CDN hosts permitted strictly on HTTP redirects from
/// a validated `github.com/JustFixIt-AI/<repo>/releases/download/<tag>/<asset>` URL (ADR-017).
const ALLOWED_GITHUB_ASSET_CDN_HOSTS: &[&str] = &[
  "objects.githubusercontent.com",
  "release-assets.githubusercontent.com",
  "github-releases.githubusercontent.com",
];

/// Validate a single URL path segment for GitHub release coordinates (repo, tag, asset).
fn is_safe_github_release_segment(segment: &str) -> bool {
  !segment.is_empty()
    && segment != "."
    && segment != ".."
    && !segment.contains("..")
    && segment
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

/// Validate that `raw` is a syntactically valid `https://` URL on port 443 with no embedded
/// credentials, returning the parsed URL and its lowercase host (#189).
fn parse_base_https_url(raw: &str) -> Result<(reqwest::Url, String), String> {
  let trimmed = raw.trim();
  let parsed = reqwest::Url::parse(trimmed).map_err(|e| format!("invalid URL '{trimmed}': {e}"))?;
  if parsed.scheme() != "https" {
    return Err(format!("non-HTTPS URL rejected: {trimmed}"));
  }
  if !parsed.username().is_empty() || parsed.password().is_some() {
    return Err(format!("URL with embedded credentials rejected: {trimmed}"));
  }
  if parsed.port().is_some_and(|p| p != 443) {
    return Err(format!("non-standard HTTPS port rejected: {trimmed}"));
  }
  let host = parsed
    .host_str()
    .ok_or_else(|| format!("URL missing host: {trimmed}"))?
    .to_ascii_lowercase();
  Ok((parsed, host))
}

/// Validate that `raw` is a syntactically valid `https://` URL targeting an
/// allowed JustFixIt host on the default HTTPS port without embedded credentials (#189).
pub fn validate_trusted_https_url(raw: &str) -> Result<reqwest::Url, String> {
  let (parsed, host) = parse_base_https_url(raw)?;
  if !is_allowed_host(&host) {
    return Err(format!("untrusted download/manifest host rejected: {host}"));
  }
  Ok(parsed)
}

/// Validate that `raw` is a trusted download URL for signed binary/model artifacts (ADR-017).
///
/// Accepts either:
/// - A first-party JustFixIt HTTPS URL (`justfixit.ai` / `*.justfixit.ai`), OR
/// - A tightly scoped GitHub Releases asset URL under our verified `JustFixIt-AI` org:
///   `https://github.com/JustFixIt-AI/<repo>/releases/download/<tag>/<asset>`
///   (no query string, no fragment, no traversal, no percent-encoded separators).
///
/// Every artifact downloaded via this policy still undergoes mandatory SHA-256 and
/// Ed25519 signature verification against compiled-in `TRUSTED_SIGNING_KEYS`.
pub fn validate_trusted_artifact_download_url(raw: &str) -> Result<reqwest::Url, String> {
  if raw.contains('\\') {
    return Err(format!(
      "backslash rejected in artifact URL: {}",
      raw.trim()
    ));
  }
  let (parsed, host) = parse_base_https_url(raw)?;
  if is_allowed_host(&host) {
    return Ok(parsed);
  }
  if host != "github.com" {
    return Err(format!("untrusted artifact download host rejected: {host}"));
  }
  if parsed.query().is_some() || parsed.fragment().is_some() {
    return Err("GitHub Releases artifact URL must not contain query or fragment".into());
  }
  let path = parsed.path();
  let path_lower = path.to_ascii_lowercase();
  if path_lower.contains("%2e")
    || path_lower.contains("%2f")
    || path_lower.contains("%5c")
    || path_lower.contains("%00")
  {
    return Err(format!(
      "encoded traversal or separator rejected in artifact URL path: {path}"
    ));
  }
  // Exact 6-segment path with no empty segments (`//`) or trailing slash.
  let segments: Vec<&str> = path
    .strip_prefix('/')
    .map(|rest| rest.split('/').collect())
    .unwrap_or_default();
  if segments.len() != 6
    || segments[0] != ALLOWED_GITHUB_ORG
    || segments[2] != "releases"
    || segments[3] != "download"
    || !is_safe_github_release_segment(segments[1])
    || !is_safe_github_release_segment(segments[4])
    || !is_safe_github_release_segment(segments[5])
  {
    return Err(format!(
      "GitHub artifact URL must match https://github.com/{ALLOWED_GITHUB_ORG}/<repo>/releases/download/<tag>/<asset>: {path}"
    ));
  }
  Ok(parsed)
}

/// Validate a redirect target while downloading a signed binary/model artifact (ADR-017).
///
/// Permits either another trusted artifact URL (`*.justfixit.ai` or scoped
/// `github.com/JustFixIt-AI/.../releases/download/...`) OR one of GitHub's official
/// release-asset CDN hosts (`objects.githubusercontent.com`,
/// `release-assets.githubusercontent.com`, `github-releases.githubusercontent.com`)
/// over HTTPS port 443 with no embedded credentials.
pub fn validate_trusted_artifact_redirect_url(raw: &str) -> Result<reqwest::Url, String> {
  if let Ok(parsed) = validate_trusted_artifact_download_url(raw) {
    return Ok(parsed);
  }
  let (parsed, host) = parse_base_https_url(raw)?;
  if ALLOWED_GITHUB_ASSET_CDN_HOSTS.contains(&host.as_str()) {
    return Ok(parsed);
  }
  Err(format!("untrusted artifact redirect host rejected: {host}"))
}

/// Parse an `https://` URL override from an env value (debug/test builds only).
/// Anything else (unset, blank, `http://`, embedded credentials, untrusted host,
/// garbage) is ignored.
pub fn https_override(raw: Option<&str>) -> Option<String> {
  let v = raw?.trim();
  validate_trusted_https_url(v).ok().map(|u| u.to_string())
}

/// Strictly validate a QA staging manifest URL (`qa-staging-feed` feature only).
///
/// Only permits `https://updates.justfixit.ai/releases/<version>-test/manifest.json`
/// with no query/fragment, no path traversal, and full SHA-256 + Ed25519
/// verification still enforced on every referenced artifact.
pub fn qa_staging_manifest_override(raw: Option<&str>) -> Option<String> {
  let v = raw?.trim();
  let parsed = validate_trusted_https_url(v).ok()?;
  if !parsed
    .host_str()
    .is_some_and(|h| h.eq_ignore_ascii_case("updates.justfixit.ai"))
  {
    return None;
  }
  if parsed.query().is_some() || parsed.fragment().is_some() {
    return None;
  }
  let path = parsed.path();
  let rest = path
    .strip_prefix("/releases/")?
    .strip_suffix("-test/manifest.json")?;
  if rest.is_empty()
    || rest.contains('/')
    || rest.contains("..")
    || !rest
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
  {
    return None;
  }
  Some(parsed.to_string())
}

/// The manifest URL to fetch.
///
/// - In standard release builds (#189), [`MANIFEST_URL_ENV`] is always ignored.
/// - In explicit non-promotable `qa-staging-feed` release QA builds,
///   [`MANIFEST_URL_ENV`] is honored ONLY when it matches
///   [`qa_staging_manifest_override`] (`https://updates.justfixit.ai/releases/<ver>-test/manifest.json`).
/// - In debug builds, [`MANIFEST_URL_ENV`] is honored when it passes
///   [`validate_trusted_https_url`].
pub fn manifest_url() -> String {
  #[cfg(debug_assertions)]
  {
    if let Some(url) = https_override(std::env::var(MANIFEST_URL_ENV).ok().as_deref()) {
      log::warn!("[manifest] {MANIFEST_URL_ENV} override in effect (debug build): {url}");
      return url;
    }
  }
  #[cfg(all(not(debug_assertions), feature = "qa-staging-feed"))]
  {
    if let Ok(raw) = std::env::var(MANIFEST_URL_ENV) {
      if let Some(url) = qa_staging_manifest_override(Some(&raw)) {
        log::warn!("[manifest] {MANIFEST_URL_ENV} QA staging feed active: {url}");
        return url;
      }
      log::warn!("[manifest] rejecting untrusted {MANIFEST_URL_ENV} in qa-staging-feed build");
    }
  }
  #[cfg(all(not(debug_assertions), not(feature = "qa-staging-feed")))]
  {
    if std::env::var_os(MANIFEST_URL_ENV).is_some() {
      log::warn!("[manifest] ignoring {MANIFEST_URL_ENV} override in release build");
    }
  }
  MANIFEST_URL.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
  pub schema_version: u32,
  pub version: String,
  pub minimum_shell_version: String,
  pub update_url: String,
  pub components: Components,
  pub api: ApiConfig,
  pub features: Features,
  pub messages: Messages,
  /// Optional additive hybrid v2 (`ML-DSA-87 + ECDSA P-384 / SHA-384`) signature
  /// envelope over canonical manifest content (`ADR-019` Phase 2).
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub sig_v2: Option<justfixit_jfx::SignatureEnvelopeV2>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Components {
  pub agent: AgentComponent,
  pub models: HashMap<String, ModelComponent>,
  pub catalog: CatalogComponent,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentComponent {
  pub version: String,
  pub platforms: HashMap<String, ComponentDownload>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComponentDownload {
  pub url: String,
  pub sha256: String,
  pub ed25519_sig: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub sig_v2: Option<justfixit_jfx::SignatureEnvelopeV2>,
  pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelComponent {
  pub id: String,
  pub url: String,
  pub sha256: String,
  pub ed25519_sig: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub sig_v2: Option<justfixit_jfx::SignatureEnvelopeV2>,
  pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogComponent {
  pub version: String,
  pub url: String,
  pub sha256: String,
  pub ed25519_sig: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub sig_v2: Option<justfixit_jfx::SignatureEnvelopeV2>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiConfig {
  pub repair_api: String,
  pub downloads_cdn: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Features {
  pub local_llm_enabled: bool,
  pub cloud_diagnosis_enabled: bool,
  pub auto_fix_enabled: bool,
  pub kill_switch: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Messages {
  pub maintenance: Option<String>,
  pub update_required: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
  #[error("HTTP request failed: {0}")]
  Http(#[from] reqwest::Error),
  #[error("JSON parse failed: {0}")]
  Json(#[from] serde_json::Error),
  #[error("IO error: {0}")]
  Io(#[from] std::io::Error),
  #[error("No cached manifest available")]
  NoCachedManifest,
  #[error("Manifest validation failed: {0}")]
  Validation(String),
  #[error("Remote manifest fetch disabled in local-only mode")]
  LocalOnlyDisabled,
}

/// Validate manifest URLs and enforce HTTPS + trusted host allowlist (#189).
pub fn validate_manifest(manifest: &Manifest) -> Result<(), ManifestError> {
  validate_trusted_https_url(&manifest.update_url).map_err(ManifestError::Validation)?;
  validate_trusted_https_url(&manifest.api.repair_api)
    .map_err(|e| ManifestError::Validation(format!("api.repair_api: {e}")))?;
  validate_trusted_https_url(&manifest.api.downloads_cdn)
    .map_err(|e| ManifestError::Validation(format!("api.downloads_cdn: {e}")))?;
  validate_trusted_https_url(&manifest.components.catalog.url)
    .map_err(ManifestError::Validation)?;
  for (plat, dl) in &manifest.components.agent.platforms {
    validate_trusted_artifact_download_url(&dl.url)
      .map_err(|e| ManifestError::Validation(format!("agent platform {plat}: {e}")))?;
  }
  for (id, model) in &manifest.components.models {
    validate_trusted_artifact_download_url(&model.url)
      .map_err(|e| ManifestError::Validation(format!("model {id}: {e}")))?;
  }
  Ok(())
}

/// Verify an optional detached hybrid v2 (`ML-DSA-87 + ECDSA P-384 / SHA-384`)
/// signature envelope over `justfixit-manifest-v2\n || raw_bytes` (`ADR-019` Phase 2).
///
/// Fail-closed policy:
/// - If `sig_v2` is `Some(envelope)`, verification MUST succeed against `trusted_v2_keys`
///   even when `require_hybrid_v2` is `false`.
/// - If `sig_v2` is `None`: returns `Err` when `require_hybrid_v2` is `true`, or `Ok(None)`
///   during transition when `require_hybrid_v2` is `false`.
pub fn verify_manifest_signature_v2(
  raw_bytes: &[u8],
  sig_v2: Option<&justfixit_jfx::SignatureEnvelopeV2>,
  trusted_v2_keys: &[justfixit_jfx::HybridPublicKeyV2],
  require_hybrid_v2: bool,
) -> Result<Option<String>, ManifestError> {
  match sig_v2 {
    Some(env) => {
      let key_id = justfixit_jfx::verify_hybrid_v2(
        justfixit_jfx::HybridDomain::Manifest,
        raw_bytes,
        env,
        trusted_v2_keys,
      )
      .map_err(|e| {
        ManifestError::Validation(format!("manifest hybrid v2 signature invalid: {e}"))
      })?;
      Ok(Some(key_id))
    }
    None => {
      if require_hybrid_v2 {
        return Err(ManifestError::Validation(
          "missing required manifest hybrid v2 signature".into(),
        ));
      }
      Ok(None)
    }
  }
}

/// Parse, URL-validate, and verify a manifest JSON payload carrying an optional
/// embedded `sig_v2` (`ADR-019` Phase 2).
///
/// When `sig_v2` is present inside the manifest JSON object, strips `sig_v2`
/// and verifies `justfixit-manifest-v2\n || canonical_json_bytes` using
/// RFC 8785 (JCS) canonicalization via `justfixit-jfx`. Fails closed whenever
/// `sig_v2` is present & invalid or when `require_hybrid_v2` is `true` and
/// `sig_v2` is absent.
pub fn verify_embedded_manifest_v2(
  raw_manifest_bytes: &[u8],
  trusted_v2_keys: &[justfixit_jfx::HybridPublicKeyV2],
  require_hybrid_v2: bool,
) -> Result<Manifest, ManifestError> {
  let manifest: Manifest = serde_json::from_slice(raw_manifest_bytes)?;
  validate_manifest(&manifest)?;
  if let Some(ref env) = manifest.sig_v2 {
    let mut val: serde_json::Value = serde_json::from_slice(raw_manifest_bytes)?;
    if let Some(map) = val.as_object_mut() {
      map.remove("sig_v2");
    }
    let canonical = justfixit_jfx::canonical_package_bytes(&val).map_err(|e| {
      ManifestError::Validation(format!("manifest JCS canonicalization failed: {e}"))
    })?;
    verify_manifest_signature_v2(&canonical, Some(env), trusted_v2_keys, true)?;
  } else if require_hybrid_v2 {
    return Err(ManifestError::Validation(
      "missing required manifest.sig_v2 hybrid signature".into(),
    ));
  }
  Ok(manifest)
}

/// Build a hardened HTTPS-only reqwest client with hardened rustls TLS (`ADR-019`),
/// timeouts, and bounded redirects (#189).
pub fn build_hardened_client(timeout_secs: u64) -> Result<reqwest::Client, reqwest::Error> {
  let builder = crate::tls::hardened_http_client_builder()
    .expect("static hardened rustls TLS config must be valid");
  builder
    .https_only(true)
    .connect_timeout(std::time::Duration::from_secs(10))
    .timeout(std::time::Duration::from_secs(timeout_secs))
    .redirect(reqwest::redirect::Policy::custom(|attempt| {
      if attempt.previous().len() >= 5 {
        attempt.error("too many redirects")
      } else if validate_trusted_https_url(attempt.url().as_str()).is_err() {
        attempt.error("redirect to untrusted or non-HTTPS host blocked")
      } else {
        attempt.follow()
      }
    }))
    .build()
}

/// Build a hardened HTTPS-only reqwest client with hardened rustls TLS (`ADR-019`)
/// for signed binary/model artifacts (ADR-017).
///
/// Follows at most 5 redirects and permits redirects only to `*.justfixit.ai`, scoped
/// `github.com/JustFixIt-AI/.../releases/download/...`, or GitHub's official release-asset
/// CDN hosts (`objects.githubusercontent.com`, `release-assets.githubusercontent.com`,
/// `github-releases.githubusercontent.com`).
pub fn build_hardened_artifact_client(
  timeout_secs: u64,
) -> Result<reqwest::Client, reqwest::Error> {
  let builder = crate::tls::hardened_http_client_builder()
    .expect("static hardened rustls TLS config must be valid");
  builder
    .https_only(true)
    .connect_timeout(std::time::Duration::from_secs(10))
    .timeout(std::time::Duration::from_secs(timeout_secs))
    .redirect(reqwest::redirect::Policy::custom(|attempt| {
      if attempt.previous().len() >= 5 {
        attempt.error("too many redirects")
      } else if validate_trusted_artifact_redirect_url(attempt.url().as_str()).is_err() {
        attempt.error("artifact redirect to untrusted or non-HTTPS host blocked")
      } else {
        attempt.follow()
      }
    }))
    .build()
}

fn cache_path() -> PathBuf {
  crate::platform::justfixit_dir()
    .join("cache")
    .join("manifest.json")
}

pub async fn fetch_manifest() -> Result<Manifest, ManifestError> {
  fetch_manifest_with_local_only(crate::settings::is_local_only_active()).await
}

pub(crate) async fn fetch_manifest_with_local_only(
  local_only: bool,
) -> Result<Manifest, ManifestError> {
  if local_only {
    log::info!("[manifest] local-only mode enabled — skipping remote manifest fetch");
    return Err(ManifestError::LocalOnlyDisabled);
  }
  let url = manifest_url();
  validate_trusted_https_url(&url).map_err(ManifestError::Validation)?;
  let client = build_hardened_client(15)?;
  let resp = client.get(&url).send().await?.error_for_status()?;
  if resp
    .content_length()
    .is_some_and(|len| len > MAX_MANIFEST_BYTES as u64)
  {
    return Err(ManifestError::Validation(
      "manifest exceeds maximum allowed size".into(),
    ));
  }
  use futures_util::StreamExt;
  let mut stream = resp.bytes_stream();
  let mut buf = Vec::new();
  while let Some(chunk) = stream.next().await {
    let chunk = chunk?;
    if buf.len().saturating_add(chunk.len()) > MAX_MANIFEST_BYTES {
      return Err(ManifestError::Validation(
        "manifest stream exceeded maximum allowed size".into(),
      ));
    }
    buf.extend_from_slice(&chunk);
  }
  let manifest: Manifest = serde_json::from_slice(&buf)?;
  validate_manifest(&manifest)?;
  Ok(manifest)
}

pub fn load_cached_manifest() -> Result<Manifest, ManifestError> {
  let path = cache_path();
  let meta = match std::fs::symlink_metadata(&path) {
    Ok(m) => m,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
      return Err(ManifestError::NoCachedManifest);
    }
    Err(e) => return Err(ManifestError::Io(e)),
  };
  if meta.file_type().is_symlink()
    || !meta.file_type().is_file()
    || meta.len() > MAX_MANIFEST_BYTES as u64
  {
    return Err(ManifestError::Validation(
      "cached manifest is not a regular file or exceeds size limit".into(),
    ));
  }
  use std::io::Read;
  let file = std::fs::File::open(&path)?;
  let mut buf = Vec::new();
  file
    .take((MAX_MANIFEST_BYTES as u64).saturating_add(1))
    .read_to_end(&mut buf)?;
  if buf.len() > MAX_MANIFEST_BYTES {
    return Err(ManifestError::Validation(
      "cached manifest exceeded maximum allowed size".into(),
    ));
  }
  let manifest: Manifest = serde_json::from_slice(&buf)?;
  validate_manifest(&manifest)?;
  Ok(manifest)
}

pub fn cache_manifest(manifest: &Manifest) -> Result<(), ManifestError> {
  let path = cache_path();
  let parent = path
    .parent()
    .ok_or_else(|| ManifestError::Validation("invalid manifest cache path".into()))?;
  std::fs::create_dir_all(parent)?;
  let data = serde_json::to_string_pretty(manifest)?;
  let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
  use std::io::Write;
  tmp.write_all(data.as_bytes())?;
  tmp.flush()?;
  tmp.persist(&path).map_err(|e| ManifestError::Io(e.error))?;
  Ok(())
}

pub async fn fetch_or_cached() -> Result<Manifest, ManifestError> {
  fetch_or_cached_with_local_only(crate::settings::is_local_only_active()).await
}

pub(crate) async fn fetch_or_cached_with_local_only(
  local_only: bool,
) -> Result<Manifest, ManifestError> {
  if local_only {
    log::info!("[manifest] local-only mode enabled — skipping remote manifest fetch");
    return Err(ManifestError::LocalOnlyDisabled);
  }
  match fetch_manifest_with_local_only(false).await {
    Ok(manifest) => {
      let _ = cache_manifest(&manifest);
      Ok(manifest)
    }
    Err(_) => load_cached_manifest(),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn https_override_accepts_only_https() {
    assert_eq!(
      https_override(Some(
        " https://updates.justfixit.ai/releases/0.1.3-test/manifest.json "
      )),
      Some("https://updates.justfixit.ai/releases/0.1.3-test/manifest.json".to_string())
    );
    assert_eq!(https_override(None), None);
    assert_eq!(https_override(Some("")), None);
    assert_eq!(https_override(Some("https://")), None);
    assert_eq!(https_override(Some("http://evil.test/m.json")), None);
    assert_eq!(https_override(Some("https://evil.test/m.json")), None);
    assert_eq!(https_override(Some("https://notjustfixit.ai/m.json")), None);
    assert_eq!(
      https_override(Some(
        "https://github.com/attacker/evil/releases/download/v1/m.json"
      )),
      None
    );
    assert_eq!(
      https_override(Some("https://objects.githubusercontent.com/attacker/file")),
      None
    );
    assert_eq!(https_override(Some("https://.justfixit.ai/m.json")), None);
    assert_eq!(
      https_override(Some("https://a..b.justfixit.ai/m.json")),
      None
    );
    assert_eq!(
      https_override(Some("https://justfixit.ai:8443/m.json")),
      None
    );
    assert_eq!(
      https_override(Some("https://user:pass@justfixit.ai/m.json")),
      None
    );
    assert_eq!(https_override(Some("file:///tmp/m.json")), None);
  }

  #[test]
  fn sec189_validate_manifest_rejects_untrusted_urls() {
    let mut manifest: Manifest = serde_json::from_str(sample_manifest_json()).unwrap();
    assert!(validate_manifest(&manifest).is_ok());

    manifest.update_url = "https://attacker.example/update".into();
    assert!(validate_manifest(&manifest).is_err());

    let mut manifest_gh: Manifest = serde_json::from_str(sample_manifest_json()).unwrap();
    manifest_gh.update_url = "https://github.com/attacker/evil/releases/download/v1/a.dmg".into();
    assert!(validate_manifest(&manifest_gh).is_err());

    let mut manifest2: Manifest = serde_json::from_str(sample_manifest_json()).unwrap();
    manifest2.components.catalog.url = "http://downloads.justfixit.ai/catalog/latest.json".into();
    assert!(validate_manifest(&manifest2).is_err());

    let mut manifest3: Manifest = serde_json::from_str(sample_manifest_json()).unwrap();
    manifest3.api.repair_api = "https://evil.example/api".into();
    assert!(validate_manifest(&manifest3).is_err());

    let mut manifest4: Manifest = serde_json::from_str(sample_manifest_json()).unwrap();
    manifest4.api.downloads_cdn = "http://downloads.justfixit.ai".into();
    assert!(validate_manifest(&manifest4).is_err());
  }

  fn sample_manifest_json() -> &'static str {
    r#"{
            "schema_version": 1,
            "version": "0.1.0",
            "minimum_shell_version": "0.1.0",
            "update_url": "https://downloads.justfixit.ai/update",
            "components": {
                "agent": {
                    "version": "0.1.0",
                    "platforms": {
                        "macos-arm64": {
                            "url": "https://downloads.justfixit.ai/agent/macos-arm64/0.1.0",
                            "sha256": "abc123",
                            "ed25519_sig": "sig123",
                            "size_bytes": 10485760
                        }
                    }
                },
                "models": {
                    "qwen-3b": {
                        "id": "qwen-3b",
                        "url": "https://downloads.justfixit.ai/models/qwen-3b.gguf",
                        "sha256": "def456",
                        "ed25519_sig": "sig456",
                        "size_bytes": 2147483648
                    }
                },
                "catalog": {
                    "version": "2025.03.01",
                    "url": "https://downloads.justfixit.ai/catalog/latest.json",
                    "sha256": "ghi789",
                    "ed25519_sig": "sig789"
                }
            },
            "api": {
                "repair_api": "https://api.justfixit.ai",
                "downloads_cdn": "https://downloads.justfixit.ai"
            },
            "features": {
                "local_llm_enabled": true,
                "cloud_diagnosis_enabled": true,
                "auto_fix_enabled": false,
                "kill_switch": false
            },
            "messages": {
                "maintenance": null,
                "update_required": null
            }
        }"#
  }

  #[test]
  fn test_manifest_deserialize() {
    let manifest: Manifest = serde_json::from_str(sample_manifest_json()).unwrap();
    assert_eq!(manifest.schema_version, 1);
    assert_eq!(manifest.version, "0.1.0");
    assert_eq!(manifest.components.agent.version, "0.1.0");
    assert!(manifest
      .components
      .agent
      .platforms
      .contains_key("macos-arm64"));
    assert!(manifest.components.models.contains_key("qwen-3b"));
    assert_eq!(manifest.components.catalog.version, "2025.03.01");
    assert!(manifest.features.local_llm_enabled);
    assert!(!manifest.features.kill_switch);
    assert!(manifest.messages.maintenance.is_none());
  }

  #[test]
  fn test_manifest_roundtrip() {
    let manifest: Manifest = serde_json::from_str(sample_manifest_json()).unwrap();
    let serialized = serde_json::to_string(&manifest).unwrap();
    let deserialized: Manifest = serde_json::from_str(&serialized).unwrap();
    assert_eq!(deserialized.version, manifest.version);
    assert_eq!(deserialized.schema_version, manifest.schema_version);
  }

  #[test]
  fn qa_staging_manifest_override_allows_only_signed_test_feeds() {
    assert_eq!(
      qa_staging_manifest_override(Some(
        "https://updates.justfixit.ai/releases/0.1.5-test/manifest.json"
      ))
      .as_deref(),
      Some("https://updates.justfixit.ai/releases/0.1.5-test/manifest.json")
    );
    for bad in [
      "https://127.0.0.1:9/jfx-qa-offline-manifest.json",
      "https://evil.example.com/releases/0.1.5-test/manifest.json",
      "https://justfixit.ai/downloads/manifest.json",
      "https://updates.justfixit.ai/releases/0.1.5/manifest.json",
      "https://updates.justfixit.ai/releases/../0.1.5-test/manifest.json",
      "https://updates.justfixit.ai/releases/0.1.5-test/manifest.json?foo=bar",
      "http://updates.justfixit.ai/releases/0.1.5-test/manifest.json",
    ] {
      assert!(
        qa_staging_manifest_override(Some(bad)).is_none(),
        "must reject untrusted/non-test staging URL: {bad}"
      );
    }
  }

  #[test]
  fn adr017_artifact_download_url_allows_first_party_and_scoped_github_releases() {
    for good in [
      "https://updates.justfixit.ai/releases/0.1.5/justfixit-agent-macos-arm64-abc123def456",
      "https://justfixit.ai/downloads/agent/justfixit-agent",
      "https://github.com/JustFixIt-AI/justfixit-jfx/releases/download/v0.1.6/justfixit-agent-macos-arm64-abc123def456",
      "https://github.com/JustFixIt-AI/justfixit-agent/releases/download/v0.2.0-rc.1/justfixit-agent-windows-x64-0123456789ab.exe",
      "https://github.com/JustFixIt-AI/justfixit-agent/releases/download/models-2026.12/qwen3.5-0.8b-q4_k_m.gguf",
    ] {
      assert!(
        validate_trusted_artifact_download_url(good).is_ok(),
        "must allow trusted artifact download URL: {good}"
      );
    }

    for bad in [
      // Wrong GitHub organization (even lookalike prefixes/casing)
      "https://github.com/attacker/evil/releases/download/v1/agent",
      "https://github.com/justfixit-ai/justfixit-agent/releases/download/v1/agent",
      "https://github.com/JustFixIt-AI-evil/justfixit-agent/releases/download/v1/agent",
      // Non-release GitHub endpoints
      "https://github.com/JustFixIt-AI/justfixit-agent/archive/refs/tags/v1.tar.gz",
      "https://github.com/JustFixIt-AI/justfixit-agent/raw/main/agent",
      "https://github.com/JustFixIt-AI/justfixit-agent/releases/latest/download/agent",
      "https://github.com/JustFixIt-AI/justfixit-agent/releases/download/v1/sub/agent",
      // Direct GitHub CDN URLs are redirect-only, never initial manifest URLs
      "https://objects.githubusercontent.com/github-production-release-asset-2e65be/123/asset",
      "https://release-assets.githubusercontent.com/github-production-release-asset-2e65be/123/asset",
      "https://raw.githubusercontent.com/JustFixIt-AI/justfixit-agent/main/agent",
      // Traversal, double/trailing slashes, backslashes, query/fragment smuggling, credentials, non-HTTPS, non-443
      "https://github.com/JustFixIt-AI//justfixit-agent/releases/download/v1/agent",
      "https://github.com/JustFixIt-AI/justfixit-agent/releases/download/v1/agent/",
      "https://github.com/JustFixIt-AI/justfixit-agent/releases/download/v1\\agent",
      "https://github.com/JustFixIt-AI/justfixit-agent/releases/download/../evil/agent",
      "https://github.com/JustFixIt-AI/justfixit-agent/releases/download/v1/%2e%2e/agent",
      "https://github.com/JustFixIt-AI/justfixit-agent/releases/download/v1/a%2fb",
      "https://github.com/JustFixIt-AI/justfixit-agent/releases/download/v1/agent?token=1",
      "https://github.com/JustFixIt-AI/justfixit-agent/releases/download/v1/agent#frag",
      "https://user:pass@github.com/JustFixIt-AI/justfixit-agent/releases/download/v1/agent",
      "http://github.com/JustFixIt-AI/justfixit-agent/releases/download/v1/agent",
      "https://github.com:8443/JustFixIt-AI/justfixit-agent/releases/download/v1/agent",
    ] {
      assert!(
        validate_trusted_artifact_download_url(bad).is_err(),
        "must reject untrusted artifact download URL: {bad}"
      );
    }
  }

  #[test]
  fn adr017_artifact_redirect_url_allows_only_official_github_asset_cdns() {
    for good in [
      "https://objects.githubusercontent.com/github-production-release-asset-2e65be/123/asset?X-Amz-Signature=abc",
      "https://release-assets.githubusercontent.com/github-production-release-asset-2e65be/123/asset?jwt=eyJ0",
      "https://github-releases.githubusercontent.com/123/asset?se=2026-12-03",
      "https://github.com/JustFixIt-AI/justfixit-agent/releases/download/v0.2.0/agent",
      "https://updates.justfixit.ai/releases/0.1.5/agent",
    ] {
      assert!(
        validate_trusted_artifact_redirect_url(good).is_ok(),
        "must allow official artifact redirect URL: {good}"
      );
    }

    for bad in [
      "https://raw.githubusercontent.com/attacker/repo/main/payload",
      "https://gist.githubusercontent.com/attacker/123/raw/payload",
      "https://evil.githubusercontent.com/payload",
      "https://github.com/attacker/repo/releases/download/v1/payload",
      "https://attacker.example/payload",
      "http://objects.githubusercontent.com/payload",
      "https://objects.githubusercontent.com:8443/payload",
      "https://user:pass@objects.githubusercontent.com/payload",
    ] {
      assert!(
        validate_trusted_artifact_redirect_url(bad).is_err(),
        "must reject untrusted artifact redirect URL: {bad}"
      );
    }
  }

  #[test]
  fn adr017_validate_manifest_allows_github_releases_for_agent_and_models_only() {
    let mut manifest: Manifest = serde_json::from_str(sample_manifest_json()).unwrap();
    manifest
      .components
      .agent
      .platforms
      .get_mut("macos-arm64")
      .unwrap()
      .url =
      "https://github.com/JustFixIt-AI/justfixit-agent/releases/download/v0.2.0/justfixit-agent-macos-arm64-abc123def456"
        .into();
    manifest.components.models.get_mut("qwen-3b").unwrap().url =
      "https://github.com/JustFixIt-AI/justfixit-agent/releases/download/models-v1/qwen3.5-0.8b-q4_k_m.gguf"
        .into();
    assert!(validate_manifest(&manifest).is_ok());

    // Catalog, update_url, and API endpoints MUST remain strictly first-party (*.justfixit.ai)
    let mut bad_catalog = manifest.clone();
    bad_catalog.components.catalog.url =
      "https://github.com/JustFixIt-AI/justfixit-jfx/releases/download/v1/catalog.json".into();
    assert!(validate_manifest(&bad_catalog).is_err());

    let mut bad_update = manifest.clone();
    bad_update.update_url =
      "https://github.com/JustFixIt-AI/justfixit-agent/releases/download/v0.2.0/JustFixIt.dmg"
        .into();
    assert!(validate_manifest(&bad_update).is_err());

    // Foreign GitHub org MUST still be rejected even for agent binaries
    let mut bad_agent = manifest;
    bad_agent
      .components
      .agent
      .platforms
      .get_mut("macos-arm64")
      .unwrap()
      .url = "https://github.com/evil-org/justfixit-agent/releases/download/v0.2.0/agent".into();
    assert!(validate_manifest(&bad_agent).is_err());
  }

  #[test]
  fn adr019_manifest_hybrid_v2_golden_vector_and_embedded_sig_v2() {
    use base64::engine::general_purpose::STANDARD as BASE64_STD;
    use base64::Engine;

    const GOLDEN_JSON: &str =
      include_str!("../../../../../../fixtures/crypto/hybrid-v2-golden-vectors.json");
    let root: serde_json::Value = serde_json::from_str(GOLDEN_JSON).unwrap();
    let v2_pub: justfixit_jfx::HybridPublicKeyV2 =
      serde_json::from_value(root["public_key"].clone()).unwrap();
    let man_vec = &root["vectors"]["manifest"];
    let raw_manifest = BASE64_STD
      .decode(man_vec["payload_b64"].as_str().unwrap())
      .unwrap();
    let env: justfixit_jfx::SignatureEnvelopeV2 =
      serde_json::from_value(man_vec["envelope"].clone()).unwrap();

    // 1. Detached TS golden manifest vector verifies
    let matched = verify_manifest_signature_v2(
      &raw_manifest,
      Some(&env),
      std::slice::from_ref(&v2_pub),
      true,
    )
    .expect("golden manifest v2 signature must verify");
    assert_eq!(matched.as_deref(), Some(v2_pub.key_id.as_str()));

    // 2. Absent sig_v2 falls back cleanly when require_hybrid_v2 = false, fails closed when true
    assert_eq!(
      verify_manifest_signature_v2(&raw_manifest, None, std::slice::from_ref(&v2_pub), false)
        .unwrap(),
      None
    );
    assert!(
      verify_manifest_signature_v2(&raw_manifest, None, std::slice::from_ref(&v2_pub), true)
        .is_err()
    );

    // 3. Present-but-corrupt sig_v2 fails closed even when require_hybrid_v2 = false
    let mut bad_env = env;
    let mut p384_raw = BASE64_STD.decode(&bad_env.p384_sig).unwrap();
    p384_raw[2] ^= 0xff;
    bad_env.p384_sig = BASE64_STD.encode(p384_raw);
    assert!(verify_manifest_signature_v2(
      &raw_manifest,
      Some(&bad_env),
      std::slice::from_ref(&v2_pub),
      false,
    )
    .is_err());

    // 4. Embedded manifest.sig_v2 roundtrip + tamper rejection
    let kp = justfixit_jfx::HybridKeyPairV2::generate("manifest-v2-test").unwrap();
    let mut manifest_val: serde_json::Value = serde_json::from_str(sample_manifest_json()).unwrap();
    let canonical = justfixit_jfx::canonical_package_bytes(&manifest_val).unwrap();
    let embedded_env =
      justfixit_jfx::sign_hybrid_v2(justfixit_jfx::HybridDomain::Manifest, &canonical, &kp)
        .unwrap();
    manifest_val.as_object_mut().unwrap().insert(
      "sig_v2".into(),
      serde_json::to_value(&embedded_env).unwrap(),
    );
    let signed_bytes = serde_json::to_vec(&manifest_val).unwrap();
    let verified =
      verify_embedded_manifest_v2(&signed_bytes, std::slice::from_ref(kp.public_key()), true)
        .expect("embedded sig_v2 manifest must verify");
    assert!(verified.sig_v2.is_some());

    // Tampering manifest version breaks embedded sig_v2 even when require_hybrid_v2 = false
    manifest_val["version"] = serde_json::json!("9.9.9");
    let tampered_bytes = serde_json::to_vec(&manifest_val).unwrap();
    assert!(verify_embedded_manifest_v2(
      &tampered_bytes,
      std::slice::from_ref(kp.public_key()),
      false,
    )
    .is_err());
  }

  #[tokio::test]
  async fn local_only_skips_remote_manifest_fetch_with_zero_network_calls() {
    let fetch_err = fetch_manifest_with_local_only(true)
      .await
      .expect_err("local_only must skip remote manifest fetch");
    assert!(matches!(fetch_err, ManifestError::LocalOnlyDisabled));

    let cached_err = fetch_or_cached_with_local_only(true)
      .await
      .expect_err("local_only must skip fetch_or_cached remote manifest fetch");
    assert!(matches!(cached_err, ManifestError::LocalOnlyDisabled));
  }
}
