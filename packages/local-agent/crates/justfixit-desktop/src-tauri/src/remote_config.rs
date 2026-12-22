//! Remote configuration fetcher for the desktop app.
//!
//! On startup, fetches `https://api.justfixit.ai/config/desktop.json` for
//! feature flags, minimum version (force-update), announcement banners,
//! AI model preferences, and optional Phase 3 signed JFX trust-key rotation.
//!
//! Security invariants (fail-closed detached signing & anti-replay):
//! - Every remote response MUST carry a valid `X-Config-Signature` header
//!   containing a 64-byte hex-encoded Ed25519 signature over the domain-separated
//!   bytes `justfixit-remote-config-v1\n` || raw response body, verified against
//!   [`DESKTOP_CONFIG_SIGNING_KEYS`] (dedicated manifest/config Ed25519 public
//!   key `2b728248...`, isolated from the agent binary signing key and the
//!   JFX package release signing key).
//! - Freshness & anti-rollback: optional `issued_at_unix` and `expires_at_unix`
//!   fields are enforced against wall-clock time (rejecting expired payloads,
//!   future-dated payloads > 300s, and rollbacks older than the previously
//!   verified config).
//! - Disk cache persists the signed raw payload alongside a `.sig` sidecar and
//!   re-verifies signature, freshness, and non-rollback before trusting cached
//!   values.
//! - Trust-key rotation handoff (`trust-key-rotation.json`) cryptographically
//!   verifies incoming `RemoteKeyRotation` payloads via `justfixit-jfx::trust`
//!   before writing, and never strips an unexpired rotation on `None` unless the
//!   incoming verified config carries a strictly fresher `issued_at_unix`.
//! - Callers requiring fail-closed policy (e.g., `privacy_cleaner.rs`) use
//!   [`RemoteConfigManager::get_verified_config`] rather than silently falling
//!   back to unverified `RemoteConfig::default()`.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;

const REMOTE_CONFIG_URL: &str = "https://api.justfixit.ai/config/desktop.json";
/// HTTP header carrying the detached Ed25519 hex signature over the domain-separated config body.
pub const CONFIG_SIGNATURE_HEADER: &str = "X-Config-Signature";
/// HTTP header carrying the detached base64url JSON hybrid v2 (`ML-DSA-87 + ECDSA P-384 / SHA-384`)
/// signature envelope over `justfixit-remote-config-v2\n || raw_body` (`ADR-019` Phase 2).
pub const CONFIG_SIGNATURE_V2_HEADER: &str = "X-Config-Signature-V2";
/// Domain-separation prefix prepended before signing/verifying remote desktop config.
/// Must match `packages/repair-api/src/routes/config.ts::REMOTE_CONFIG_DOMAIN_PREFIX` byte-for-byte.
pub const REMOTE_CONFIG_DOMAIN_PREFIX: &[u8] = b"justfixit-remote-config-v1\n";

/// Dedicated Ed25519 public key for signed desktop remote config (`2b728248...`).
/// Completely isolated from `bootstrap::PRIMARY_SIGNING_KEY` (agent binaries)
/// and the JFX package release signing key.
const DESKTOP_CONFIG_SIGNING_KEY: [u8; 32] = [
  0x2b, 0x72, 0x82, 0x48, 0x53, 0x46, 0x20, 0xf2, 0x75, 0x9a, 0x9f, 0x3f, 0x9c, 0x48, 0x2e, 0x75,
  0x6e, 0x8c, 0x68, 0xde, 0x64, 0xe9, 0xfe, 0xf6, 0xe8, 0x50, 0x9c, 0x57, 0xcb, 0x2e, 0x25, 0x04,
];

const DESKTOP_CONFIG_SIGNING_KEYS: &[[u8; 32]] = &[DESKTOP_CONFIG_SIGNING_KEY];

const CACHE_TTL_SECS: u64 = 3600; // 1 hour
/// Maximum permitted forward clock skew on `issued_at_unix` (5 minutes).
const MAX_CONFIG_FUTURE_SKEW_SECS: i64 = 300;
/// Cap remote config payload size (256 KiB) to prevent OOM DoS (#194).
const MAX_REMOTE_CONFIG_BYTES: usize = 256 * 1024;
/// Cap detached signature sidecar size (1 KiB).
const MAX_SIG_BYTES: u64 = 1024;
/// Cap persisted trust-key-rotation.json size (16 KiB).
const MAX_ROTATION_FILE_BYTES: u64 = 16 * 1024;

/// Optional Phase 3 signed JFX trust-key rotation payload delivered via signed
/// remote config (verified end-to-end by `justfixit-jfx::trust`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteKeyRotation {
  pub version: u32,
  pub new_public_key_hex: String,
  pub issued_at_unix: i64,
  pub expires_at_unix: i64,
  pub signature_hex: String,
}

impl From<&RemoteKeyRotation> for justfixit_jfx::trust::SignedKeyRotation {
  fn from(rot: &RemoteKeyRotation) -> Self {
    Self {
      version: rot.version,
      new_public_key_hex: rot.new_public_key_hex.clone(),
      issued_at_unix: rot.issued_at_unix,
      expires_at_unix: rot.expires_at_unix,
      signature_hex: rot.signature_hex.clone(),
    }
  }
}

/// Remote configuration for the desktop app.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteConfig {
  /// Feature flags (key-value pairs).
  #[serde(default)]
  pub feature_flags: std::collections::HashMap<String, bool>,
  /// Minimum supported version. Versions below this show a force-update prompt.
  #[serde(default)]
  pub min_version: Option<String>,
  /// Announcement banner to display in the app (if any).
  #[serde(default)]
  pub announcement: Option<Announcement>,
  /// AI model preferences from the server.
  #[serde(default)]
  pub ai_model_preferences: AiModelPreferences,
  /// Scan interval in seconds (default 86400 = 24h).
  #[serde(default = "default_scan_interval")]
  pub scan_interval_secs: u64,
  /// Optional Phase 3 signed JFX trust-anchor rotation payload.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub trust_key_rotation: Option<RemoteKeyRotation>,
  /// Optional Unix timestamp (seconds) when this signed config was issued.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub issued_at_unix: Option<i64>,
  /// Optional Unix timestamp (seconds) after which this config is expired.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub expires_at_unix: Option<i64>,
}

fn default_scan_interval() -> u64 {
  86400
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Announcement {
  /// The announcement message.
  pub message: String,
  /// Optional link URL.
  #[serde(default)]
  pub link: Option<String>,
  /// Announcement level: "info", "warning", "critical".
  #[serde(default = "default_level")]
  pub level: String,
}

fn default_level() -> String {
  "info".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiModelPreferences {
  /// Preferred local model name.
  #[serde(default = "default_local_model")]
  pub local_model: String,
  /// Whether to prefer local over cloud.
  #[serde(default = "default_true")]
  pub prefer_local: bool,
}

fn default_local_model() -> String {
  "qwen3.5:0.8b".into()
}

fn default_true() -> bool {
  true
}

impl Default for AiModelPreferences {
  fn default() -> Self {
    Self {
      local_model: default_local_model(),
      prefer_local: true,
    }
  }
}

impl Default for RemoteConfig {
  fn default() -> Self {
    Self {
      feature_flags: std::collections::HashMap::new(),
      min_version: None,
      announcement: None,
      ai_model_preferences: AiModelPreferences::default(),
      scan_interval_secs: default_scan_interval(),
      trust_key_rotation: None,
      issued_at_unix: None,
      expires_at_unix: None,
    }
  }
}

fn current_unix_secs() -> i64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Build the domain-separated byte vector signed by `repair-api` and verified here.
pub fn build_domain_separated_config_message(raw_body: &[u8]) -> Vec<u8> {
  let mut msg = Vec::with_capacity(REMOTE_CONFIG_DOMAIN_PREFIX.len() + raw_body.len());
  msg.extend_from_slice(REMOTE_CONFIG_DOMAIN_PREFIX);
  msg.extend_from_slice(raw_body);
  msg
}

/// Verify a raw remote-config payload against its detached `X-Config-Signature`
/// Ed25519 hex signature using `trusted_keys` at the current wall-clock time.
pub fn verify_signed_config_bytes(
  raw_body: &[u8],
  signature_header: Option<&str>,
  trusted_keys: &[[u8; 32]],
) -> Result<RemoteConfig, String> {
  verify_signed_config_bytes_at(
    raw_body,
    signature_header,
    trusted_keys,
    current_unix_secs(),
    None,
  )
}

/// Deterministic, testable verifier enforcing detached Ed25519 signature,
/// strict schema (`deny_unknown_fields`), freshness (`expires_at_unix`,
/// `issued_at_unix <= now + 300`), and monotonic non-rollback against
/// `min_issued_at_unix`.
pub fn verify_signed_config_bytes_at(
  raw_body: &[u8],
  signature_header: Option<&str>,
  trusted_keys: &[[u8; 32]],
  now_unix: i64,
  min_issued_at_unix: Option<i64>,
) -> Result<RemoteConfig, String> {
  let config = verify_signed_config_signature_and_schema(raw_body, signature_header, trusted_keys)?;
  validate_config_freshness(&config, now_unix, min_issued_at_unix, false)?;
  Ok(RemoteConfigManager::sanitize_config(config))
}

/// Transition-safe hybrid v2 + v1 remote config verifier (`ADR-019` Phase 2).
///
/// Fail-closed policy:
/// - If `v2_signature_header` (`X-Config-Signature-V2`) is present and non-empty,
///   it MUST decode (`<= 16 KiB` base64url JSON) and pass mandatory hybrid
///   conjunction (`ECDSA P-384/SHA-384` AND `ML-DSA-87` over
///   `justfixit-remote-config-v2\n || raw_body`) against `trusted_v2_keys`.
///   A present-but-invalid v2 header ALWAYS fails closed (never falls back to v1).
/// - If `v2_signature_header` is absent:
///   - When `require_hybrid_v2` is `true`, fails closed immediately.
///   - When `require_hybrid_v2` is `false`, falls back cleanly to v1 Ed25519
///     verification (`X-Config-Signature` against `trusted_v1_keys`).
/// - When BOTH `v1_signature_header` and `v2_signature_header` are present and
///   `trusted_v1_keys` is non-empty, v1 is also verified so neither header can
///   be silently tampered during dual-signature transition.
#[allow(clippy::too_many_arguments)]
pub fn verify_signed_config_bytes_v2_at(
  raw_body: &[u8],
  v1_signature_header: Option<&str>,
  v2_signature_header: Option<&str>,
  trusted_v1_keys: &[[u8; 32]],
  trusted_v2_keys: &[justfixit_jfx::HybridPublicKeyV2],
  require_hybrid_v2: bool,
  now_unix: i64,
  min_issued_at_unix: Option<i64>,
) -> Result<RemoteConfig, String> {
  let v2_trimmed = v2_signature_header.map(str::trim).filter(|s| !s.is_empty());
  let v1_trimmed = v1_signature_header.map(str::trim).filter(|s| !s.is_empty());

  if let Some(v2_hdr) = v2_trimmed {
    let envelope = justfixit_jfx::decode_envelope_v2_header(v2_hdr)
      .map_err(|e| format!("invalid {CONFIG_SIGNATURE_V2_HEADER} header: {e}"))?;
    justfixit_jfx::verify_hybrid_v2(
      justfixit_jfx::HybridDomain::RemoteConfig,
      raw_body,
      &envelope,
      trusted_v2_keys,
    )
    .map_err(|e| format!("invalid {CONFIG_SIGNATURE_V2_HEADER} hybrid signature: {e}"))?;

    // If a parallel v1 signature header is also supplied alongside trusted v1 keys,
    // verify it too during dual-signature transition.
    if let Some(v1_sig) = v1_trimmed {
      if !trusted_v1_keys.is_empty() {
        let domain_msg = build_domain_separated_config_message(raw_body);
        if !crate::bootstrap::verify_ed25519_any(&domain_msg, v1_sig, trusted_v1_keys) {
          return Err(format!(
            "invalid parallel {CONFIG_SIGNATURE_HEADER} Ed25519 signature"
          ));
        }
      }
    }

    let config: RemoteConfig = serde_json::from_slice(raw_body).map_err(|e| e.to_string())?;
    validate_config_freshness(&config, now_unix, min_issued_at_unix, false)?;
    return Ok(RemoteConfigManager::sanitize_config(config));
  }

  if require_hybrid_v2 {
    return Err(format!(
      "missing required {CONFIG_SIGNATURE_V2_HEADER} hybrid v2 header"
    ));
  }

  verify_signed_config_bytes_at(
    raw_body,
    v1_signature_header,
    trusted_v1_keys,
    now_unix,
    min_issued_at_unix,
  )
}

fn verify_signed_config_signature_and_schema(
  raw_body: &[u8],
  signature_header: Option<&str>,
  trusted_keys: &[[u8; 32]],
) -> Result<RemoteConfig, String> {
  let sig = signature_header
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .ok_or_else(|| format!("missing required {CONFIG_SIGNATURE_HEADER} header"))?;

  let domain_msg = build_domain_separated_config_message(raw_body);
  if !crate::bootstrap::verify_ed25519_any(&domain_msg, sig, trusted_keys) {
    return Err(format!(
      "invalid {CONFIG_SIGNATURE_HEADER} Ed25519 signature"
    ));
  }

  serde_json::from_slice(raw_body).map_err(|e| e.to_string())
}

fn validate_config_freshness(
  config: &RemoteConfig,
  now_unix: i64,
  min_issued_at_unix: Option<i64>,
  allow_expired_for_floor_only: bool,
) -> Result<(), String> {
  if let Some(exp) = config.expires_at_unix {
    if !allow_expired_for_floor_only && now_unix > exp {
      return Err("remote config has expired".to_string());
    }
    if let Some(issued) = config.issued_at_unix {
      if issued >= exp {
        return Err("remote config has invalid validity window".to_string());
      }
    }
  }
  if let Some(issued) = config.issued_at_unix {
    if issued > now_unix.saturating_add(MAX_CONFIG_FUTURE_SKEW_SECS) {
      return Err("remote config issued_at_unix is too far in the future".to_string());
    }
  }
  if let Some(prev) = min_issued_at_unix {
    match config.issued_at_unix {
      Some(issued) if issued >= prev => {}
      Some(_) => {
        return Err("remote config rollback rejected (older issued_at_unix)".to_string());
      }
      None => {
        return Err("remote config rollback rejected (missing issued_at_unix)".to_string());
      }
    }
  }
  Ok(())
}

fn cache_sig_path(cache_path: &Path) -> PathBuf {
  let mut os = cache_path.as_os_str().to_os_string();
  os.push(".sig");
  PathBuf::from(os)
}

struct CachedConfig {
  config: RemoteConfig,
  fetched_at: std::time::Instant,
  verified: bool,
}

/// Manages remote config fetching, caching, and fallback.
pub struct RemoteConfigManager {
  cache: Arc<RwLock<Option<CachedConfig>>>,
  cache_path: Option<PathBuf>,
  #[cfg(test)]
  offline_fail_fetch: bool,
  #[cfg(test)]
  trusted_keys_override: Option<Vec<[u8; 32]>>,
}

impl RemoteConfigManager {
  pub fn new() -> Self {
    let cache_path =
      dirs::home_dir().map(|h| h.join(".justfixit").join("remote-config-cache.json"));
    Self {
      cache: Arc::new(RwLock::new(None)),
      cache_path,
      #[cfg(test)]
      offline_fail_fetch: false,
      #[cfg(test)]
      trusted_keys_override: None,
    }
  }

  #[cfg(test)]
  pub fn offline_for_test(cache_path: Option<PathBuf>) -> Self {
    Self {
      cache: Arc::new(RwLock::new(None)),
      cache_path,
      offline_fail_fetch: true,
      trusted_keys_override: None,
    }
  }

  #[cfg(test)]
  pub fn offline_for_test_with_keys(
    cache_path: Option<PathBuf>,
    trusted_keys: Vec<[u8; 32]>,
  ) -> Self {
    Self {
      cache: Arc::new(RwLock::new(None)),
      cache_path,
      offline_fail_fetch: true,
      trusted_keys_override: Some(trusted_keys),
    }
  }

  fn active_trusted_keys(&self) -> &[[u8; 32]] {
    #[cfg(test)]
    if let Some(ref keys) = self.trusted_keys_override {
      return keys.as_slice();
    }
    DESKTOP_CONFIG_SIGNING_KEYS
  }

  #[cfg(test)]
  pub async fn seed_verified_for_test(&self, config: RemoteConfig) {
    let mut guard = self.cache.write().await;
    *guard = Some(CachedConfig {
      config,
      fetched_at: std::time::Instant::now(),
      verified: true,
    });
  }

  /// Sanitize untrusted remote config fields before exposing them to the UI (#194).
  ///
  /// Enforces the `never_remote_enabled` invariant: remote config
  /// feature flags (`auto_fix_enabled`, `background_auto_fix_enabled`) may NEVER
  /// enable background auto-fix — `true` values are stripped (`remove`) so
  /// `is_feature_enabled` returns `false` without forging a fake `Some(&false)`
  /// kill switch that would disable locally opted-in users. Explicit remote
  /// `false` kill switches are preserved intact.
  pub(crate) fn sanitize_config(mut config: RemoteConfig) -> RemoteConfig {
    if let Some(ref mut ann) = config.announcement {
      if let Some(ref link) = ann.link {
        match crate::manifest::validate_trusted_https_url(link) {
          Ok(parsed) => ann.link = Some(parsed.to_string()),
          Err(_) => {
            log::warn!("[remote-config] stripped untrusted announcement link");
            ann.link = None;
          }
        }
      }
    }
    for flag in ["auto_fix_enabled", "background_auto_fix_enabled"] {
      if config.feature_flags.get(flag) == Some(&true) {
        log::warn!(
          "[remote-config] stripped remote feature flag '{flag}=true' (never-remote-enabled invariant)"
        );
        config.feature_flags.remove(flag);
      }
    }
    config
  }

  /// Return a cryptographically verified, non-expired remote config (from fresh
  /// in-memory verified cache, signed HTTPS fetch, or verified signed disk
  /// cache). Fails closed with `Err` if only unverified defaults are available.
  ///
  pub async fn get_verified_config(&self) -> Result<RemoteConfig, String> {
    let now_unix = current_unix_secs();
    let mut prev_issued_at: Option<i64> = None;

    // Check in-memory cache
    {
      let guard = self.cache.read().await;
      if let Some(cached) = guard.as_ref() {
        prev_issued_at = cached.config.issued_at_unix;
        let not_expired = cached
          .config
          .expires_at_unix
          .is_none_or(|exp| now_unix <= exp);
        if cached.verified && not_expired && cached.fetched_at.elapsed().as_secs() < CACHE_TTL_SECS
        {
          return Ok(cached.config.clone());
        }
      }
    }

    // Consult verified disk cache anti-rollback floor even if the cached config
    // has expired, so an expired signed cache at T2 still blocks replay of an
    // untimestamped or older T1 < T2 config.
    if let Some(disk_issued) = self.load_disk_cache_issued_at_floor() {
      prev_issued_at = Some(prev_issued_at.map_or(disk_issued, |p| p.max(disk_issued)));
    }

    // Try to fetch fresh signed config
    match self.fetch_remote(prev_issued_at).await {
      Ok((config, raw_body, sig_hex)) => {
        // Save signed payload + sidecar .sig to disk cache
        self.save_disk_cache(&raw_body, &sig_hex);
        // Persist verified Phase 3 trust-key rotation handoff for the agent
        self.persist_trust_key_rotation(&config);
        // Update in-memory cache
        let mut guard = self.cache.write().await;
        *guard = Some(CachedConfig {
          config: config.clone(),
          fetched_at: std::time::Instant::now(),
          verified: true,
        });
        Ok(config)
      }
      Err(e) => {
        // Try verified, non-expired disk cache
        if let Some(config) = self.load_disk_cache(prev_issued_at) {
          let mut guard = self.cache.write().await;
          *guard = Some(CachedConfig {
            config: config.clone(),
            fetched_at: std::time::Instant::now(),
            verified: true,
          });
          return Ok(config);
        }
        Err(format!("unable to verify signed remote config: {e}"))
      }
    }
  }

  /// Get the current config. Returns verified config when available, falling
  /// back to bundled defaults for non-security UI display.
  pub async fn get_config(&self) -> RemoteConfig {
    match self.get_verified_config().await {
      Ok(config) => config,
      Err(e) => {
        eprintln!("[remote-config] {e}, falling back to defaults");
        RemoteConfig::default()
      }
    }
  }

  /// Check if the current app version is below min_version.
  pub fn needs_update(&self, current_version: &str, config: &RemoteConfig) -> bool {
    if let Some(ref min) = config.min_version {
      version_lt(current_version, min)
    } else {
      false
    }
  }

  /// Check whether a feature flag is enabled.
  pub fn is_feature_enabled(config: &RemoteConfig, flag: &str) -> bool {
    config.feature_flags.get(flag).copied().unwrap_or(false)
  }

  /// Return `true` if any previously verified signed remote config (in-memory
  /// or on-disk signed cache, even if expired or under backward local clock
  /// skew) explicitly enabled `compliance_sku = true`.
  ///
  /// Used by `privacy_cleaner` when offline or in `local_only` mode so neither
  /// disconnecting the network nor rolling back the system clock can bypass an
  /// active enterprise compliance lock, while unmanaged offline consumer /
  /// community machines without any verified compliance lock are NOT blocked.
  pub async fn last_known_verified_compliance_sku(&self) -> bool {
    {
      let guard = self.cache.read().await;
      if let Some(cached) = guard.as_ref() {
        if cached.verified && Self::is_feature_enabled(&cached.config, "compliance_sku") {
          return true;
        }
      }
    }
    let Some(cache_path) = self.cache_path.as_ref() else {
      return false;
    };
    Self::load_signed_cache_for_compliance_lock_from(cache_path, self.active_trusted_keys())
      .is_some_and(|cfg| Self::is_feature_enabled(&cfg, "compliance_sku"))
  }

  /// Verify the on-disk signed remote config cache for sticky security locks
  /// (`compliance_sku`) WITHOUT rejecting on wall-clock expiration or backward
  /// system clock skew (`issued_at_unix > now_unix + 300s`).
  ///
  /// Still strictly verifies private file safety, domain-separated Ed25519
  /// signature, JSON schema, and structural validity (`issued_at_unix < expires_at_unix`).
  fn load_signed_cache_for_compliance_lock_from(
    cache_path: &Path,
    trusted_keys: &[[u8; 32]],
  ) -> Option<RemoteConfig> {
    let data =
      crate::logging::read_private_string(cache_path, MAX_REMOTE_CONFIG_BYTES as u64).ok()?;
    let sig_path = cache_sig_path(cache_path);
    let sig_hex = crate::logging::read_private_string(&sig_path, MAX_SIG_BYTES).ok()?;
    let config =
      verify_signed_config_signature_and_schema(data.as_bytes(), Some(&sig_hex), trusted_keys)
        .ok()?;
    if let (Some(issued), Some(exp)) = (config.issued_at_unix, config.expires_at_unix) {
      if issued >= exp {
        return None;
      }
    }
    Some(Self::sanitize_config(config))
  }

  async fn fetch_remote(
    &self,
    min_issued_at_unix: Option<i64>,
  ) -> Result<(RemoteConfig, Vec<u8>, String), String> {
    if crate::settings::is_local_only_active() {
      return Err("remote config disabled in local-only mode".to_string());
    }
    #[cfg(test)]
    if self.offline_fail_fetch {
      return Err("network disabled in deterministic offline test".to_string());
    }

    use futures_util::StreamExt;

    let client =
      crate::manifest::build_hardened_client(10).map_err(|e| e.without_url().to_string())?;

    let resp = client
      .get(REMOTE_CONFIG_URL)
      .header(
        "User-Agent",
        format!("JustFixIt-Desktop/{}", env!("CARGO_PKG_VERSION")),
      )
      .send()
      .await
      .map_err(|e| e.without_url().to_string())?;

    if !resp.status().is_success() {
      return Err(format!("HTTP {}", resp.status()));
    }

    let sig_header = resp
      .headers()
      .get(CONFIG_SIGNATURE_HEADER)
      .and_then(|v| v.to_str().ok())
      .map(|s| s.trim().to_string());

    if let Some(len) = resp.content_length() {
      if len > MAX_REMOTE_CONFIG_BYTES as u64 {
        return Err(format!(
          "remote config exceeds {MAX_REMOTE_CONFIG_BYTES} bytes"
        ));
      }
    }

    let mut body = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
      let chunk = chunk.map_err(|e| e.without_url().to_string())?;
      if body.len().saturating_add(chunk.len()) > MAX_REMOTE_CONFIG_BYTES {
        return Err(format!(
          "remote config exceeds {MAX_REMOTE_CONFIG_BYTES} bytes"
        ));
      }
      body.extend_from_slice(&chunk);
    }

    let config = verify_signed_config_bytes_at(
      &body,
      sig_header.as_deref(),
      DESKTOP_CONFIG_SIGNING_KEYS,
      current_unix_secs(),
      min_issued_at_unix,
    )?;
    let sig_hex = sig_header.unwrap_or_default();
    Ok((config, body, sig_hex))
  }

  fn persist_trust_key_rotation(&self, config: &RemoteConfig) {
    let Some(ref cache_path) = self.cache_path else {
      return;
    };
    let Some(parent) = cache_path.parent() else {
      return;
    };
    let rot_path = parent.join("trust-key-rotation.json");
    if let Err(reason) = Self::persist_trust_key_rotation_to(
      &rot_path,
      config,
      justfixit_jfx::trust::default_trusted_key_hex(),
      current_unix_secs(),
      !cfg!(debug_assertions),
    ) {
      log::warn!("[remote-config] trust-key-rotation.json unchanged: {reason}");
    }
  }

  /// Cryptographically verify and persist (or safely clear) `trust-key-rotation.json`.
  ///
  /// - When `config.trust_key_rotation` is `Some(rot)`: verifies `rot` against
  ///   `outgoing_anchor_hex` via `justfixit-jfx::trust::verify_key_rotation_with_anchor`
  ///   and refuses to downgrade an unexpired existing rotation with a newer
  ///   `issued_at_unix` before atomically writing `rot_path`.
  /// - When `config.trust_key_rotation` is `None`: NEVER deletes an unexpired
  ///   existing `rot_path` unless `config.issued_at_unix` is present and
  ///   strictly greater than the existing rotation's `issued_at_unix`.
  fn persist_trust_key_rotation_to(
    rot_path: &Path,
    config: &RemoteConfig,
    outgoing_anchor_hex: &str,
    now_unix: i64,
    enforce_prod_policy: bool,
  ) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(rot_path) {
      if meta.file_type().is_symlink() {
        return Err("refusing to overwrite symlink trust-key-rotation.json".to_string());
      }
    }

    let existing_rotation: Option<RemoteKeyRotation> =
      crate::logging::read_private_string(rot_path, MAX_ROTATION_FILE_BYTES)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());

    match &config.trust_key_rotation {
      Some(rot) => {
        let jfx_rot = justfixit_jfx::trust::SignedKeyRotation::from(rot);
        justfixit_jfx::trust::verify_key_rotation_with_anchor(
          &jfx_rot,
          outgoing_anchor_hex,
          now_unix,
          enforce_prod_policy,
        )
        .map_err(|e| format!("invalid trust_key_rotation payload: {e}"))?;

        if let Some(existing) = existing_rotation.as_ref() {
          if now_unix < existing.expires_at_unix && rot.issued_at_unix < existing.issued_at_unix {
            return Err(
              "refusing to downgrade unexpired trust-key-rotation.json to older issued_at_unix"
                .to_string(),
            );
          }
        }

        let json = serde_json::to_vec(rot).map_err(|e| e.to_string())?;
        if let Some(parent) = rot_path.parent() {
          crate::logging::ensure_private_dir(parent).map_err(|e| e.to_string())?;
        }
        crate::logging::write_private_atomic(rot_path, &json).map_err(|e| e.to_string())?;
        Ok(())
      }
      None => {
        if !rot_path.exists() {
          return Ok(());
        }
        if let Some(existing) = existing_rotation.as_ref() {
          if now_unix < existing.expires_at_unix {
            let strictly_fresher = config
              .issued_at_unix
              .is_some_and(|cfg_ts| cfg_ts > existing.issued_at_unix);
            if !strictly_fresher {
              return Err(
                "refusing to strip unexpired trust-key-rotation.json without strictly fresher config issued_at_unix"
                  .to_string(),
              );
            }
          }
        }
        std::fs::remove_file(rot_path).map_err(|e| e.to_string())?;
        Ok(())
      }
    }
  }

  fn save_disk_cache(&self, raw_body: &[u8], sig_hex: &str) {
    let Some(ref cache_path) = self.cache_path else {
      return;
    };
    Self::save_signed_cache_to(cache_path, raw_body, sig_hex);
  }

  fn save_signed_cache_to(cache_path: &Path, raw_body: &[u8], sig_hex: &str) {
    if let Some(parent) = cache_path.parent() {
      let _ = crate::logging::ensure_private_dir(parent);
    }
    let sig_path = cache_sig_path(cache_path);
    for target in [cache_path, sig_path.as_path()] {
      if let Ok(meta) = std::fs::symlink_metadata(target) {
        if meta.file_type().is_symlink() {
          log::warn!("[remote-config] refusing to overwrite symlink cache file");
          return;
        }
      }
    }
    let _ = crate::logging::write_private_atomic(cache_path, raw_body);
    let _ = crate::logging::write_private_atomic(&sig_path, sig_hex.trim().as_bytes());
  }

  /// Verify the disk cache's detached Ed25519 signature, strict schema, and
  /// future-skew check WITHOUT rejecting an expired `expires_at_unix`, returning
  /// ONLY its `issued_at_unix` timestamp as an anti-rollback floor.
  ///
  /// Never returns an expired config as an active `RemoteConfig`.
  fn load_disk_cache_issued_at_floor(&self) -> Option<i64> {
    let cache_path = self.cache_path.as_ref()?;
    Self::load_signed_cache_issued_at_floor_from_at(
      cache_path,
      DESKTOP_CONFIG_SIGNING_KEYS,
      current_unix_secs(),
    )
  }

  fn load_signed_cache_issued_at_floor_from_at(
    cache_path: &Path,
    trusted_keys: &[[u8; 32]],
    now_unix: i64,
  ) -> Option<i64> {
    let data =
      crate::logging::read_private_string(cache_path, MAX_REMOTE_CONFIG_BYTES as u64).ok()?;
    let sig_path = cache_sig_path(cache_path);
    let sig_hex = crate::logging::read_private_string(&sig_path, MAX_SIG_BYTES).ok()?;
    let config =
      verify_signed_config_signature_and_schema(data.as_bytes(), Some(&sig_hex), trusted_keys)
        .ok()?;
    validate_config_freshness(&config, now_unix, None, true).ok()?;
    config.issued_at_unix
  }

  fn load_disk_cache(&self, min_issued_at_unix: Option<i64>) -> Option<RemoteConfig> {
    let cache_path = self.cache_path.as_ref()?;
    Self::load_signed_cache_from_at(
      cache_path,
      self.active_trusted_keys(),
      current_unix_secs(),
      min_issued_at_unix,
    )
  }

  #[cfg(test)]
  pub(crate) fn save_signed_cache_for_test(cache_path: &Path, raw_body: &[u8], sig_hex: &str) {
    Self::save_signed_cache_to(cache_path, raw_body, sig_hex);
  }

  #[cfg(test)]
  fn load_signed_cache_from(cache_path: &Path, trusted_keys: &[[u8; 32]]) -> Option<RemoteConfig> {
    Self::load_signed_cache_from_at(cache_path, trusted_keys, current_unix_secs(), None)
  }

  fn load_signed_cache_from_at(
    cache_path: &Path,
    trusted_keys: &[[u8; 32]],
    now_unix: i64,
    min_issued_at_unix: Option<i64>,
  ) -> Option<RemoteConfig> {
    let data =
      crate::logging::read_private_string(cache_path, MAX_REMOTE_CONFIG_BYTES as u64).ok()?;
    let sig_path = cache_sig_path(cache_path);
    let sig_hex = crate::logging::read_private_string(&sig_path, MAX_SIG_BYTES).ok()?;
    verify_signed_config_bytes_at(
      data.as_bytes(),
      Some(&sig_hex),
      trusted_keys,
      now_unix,
      min_issued_at_unix,
    )
    .ok()
  }
}

/// Simple semver less-than comparison (handles "x.y.z" format).
fn version_lt(current: &str, required: &str) -> bool {
  let parse =
    |v: &str| -> Vec<u32> { v.split('.').filter_map(|p| p.parse::<u32>().ok()).collect() };
  let c = parse(current);
  let r = parse(required);

  for i in 0..3 {
    let cv = c.get(i).copied().unwrap_or(0);
    let rv = r.get(i).copied().unwrap_or(0);
    if cv < rv {
      return true;
    }
    if cv > rv {
      return false;
    }
  }
  false
}

/// Tauri command: fetch the remote config (cached with 1hr TTL).
#[tauri::command]
pub async fn get_remote_config(
  state: tauri::State<'_, RemoteConfigManager>,
) -> Result<RemoteConfig, String> {
  Ok(state.get_config().await)
}

#[cfg(test)]
mod tests {
  use super::*;
  use ed25519_dalek::{Signer, SigningKey};

  fn sign_body(signing_key: &SigningKey, body: &[u8]) -> String {
    let domain_msg = build_domain_separated_config_message(body);
    hex::encode(signing_key.sign(&domain_msg).to_bytes())
  }

  fn sign_rotation(
    outgoing: &SigningKey,
    new_pubkey_hex: &str,
    issued_at_unix: i64,
    expires_at_unix: i64,
  ) -> RemoteKeyRotation {
    let mut jfx_rot = justfixit_jfx::trust::SignedKeyRotation {
      version: justfixit_jfx::trust::KEY_ROTATION_SCHEMA_VERSION,
      new_public_key_hex: new_pubkey_hex.to_string(),
      issued_at_unix,
      expires_at_unix,
      signature_hex: String::new(),
    };
    jfx_rot.signature_hex =
      hex::encode(outgoing.sign(&jfx_rot.canonical_signing_bytes()).to_bytes());
    RemoteKeyRotation {
      version: jfx_rot.version,
      new_public_key_hex: jfx_rot.new_public_key_hex,
      issued_at_unix: jfx_rot.issued_at_unix,
      expires_at_unix: jfx_rot.expires_at_unix,
      signature_hex: jfx_rot.signature_hex,
    }
  }

  #[test]
  fn default_config_is_valid() {
    let config = RemoteConfig::default();
    assert!(config.feature_flags.is_empty());
    assert!(config.min_version.is_none());
    assert!(config.announcement.is_none());
    assert!(config.ai_model_preferences.prefer_local);
    assert_eq!(config.scan_interval_secs, 86400);
    assert!(config.issued_at_unix.is_none());
    assert!(config.expires_at_unix.is_none());
  }

  #[test]
  fn version_comparison() {
    assert!(version_lt("0.1.0", "0.2.0"));
    assert!(version_lt("0.1.0", "1.0.0"));
    assert!(!version_lt("0.2.0", "0.1.0"));
    assert!(!version_lt("1.0.0", "1.0.0"));
    assert!(version_lt("0.1.9", "0.2.0"));
  }

  #[test]
  fn feature_flag_check() {
    let mut config = RemoteConfig::default();
    config.feature_flags.insert("dark_mode".into(), true);
    config.feature_flags.insert("beta_scan".into(), false);

    assert!(RemoteConfigManager::is_feature_enabled(
      &config,
      "dark_mode"
    ));
    assert!(!RemoteConfigManager::is_feature_enabled(
      &config,
      "beta_scan"
    ));
    assert!(!RemoteConfigManager::is_feature_enabled(
      &config,
      "nonexistent"
    ));
  }

  #[test]
  fn deserialize_partial_config() {
    let json = r#"{"feature_flags": {"test": true}}"#;
    let config: RemoteConfig = serde_json::from_str(json).unwrap();
    assert!(config.feature_flags.get("test").copied().unwrap_or(false));
    assert!(config.min_version.is_none());
    assert_eq!(config.scan_interval_secs, 86400);
    assert!(config.trust_key_rotation.is_none());
  }

  #[test]
  fn detached_config_signature_accepts_valid_and_rejects_missing_tampered_or_cross_protocol() {
    let signing_key = SigningKey::from_bytes(&[0x77u8; 32]);
    let pubkey_bytes: [u8; 32] = signing_key.verifying_key().to_bytes();
    let trusted = [pubkey_bytes];

    let body = br#"{"feature_flags":{"privacy_cleaner":true},"min_version":"0.2.0","trust_key_rotation":{"version":1,"new_public_key_hex":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","issued_at_unix":1700000000,"expires_at_unix":1700086400,"signature_hex":"bbbb"}}"#;
    let sig_hex = sign_body(&signing_key, body);

    let parsed = verify_signed_config_bytes(body, Some(&sig_hex), &trusted).unwrap();
    assert!(RemoteConfigManager::is_feature_enabled(
      &parsed,
      "privacy_cleaner"
    ));
    assert_eq!(parsed.min_version.as_deref(), Some("0.2.0"));
    assert!(parsed.trust_key_rotation.is_some());

    // Raw unprefixed signature MUST fail (prevents cross-protocol catalog/manifest replay)
    let raw_sig_hex = hex::encode(signing_key.sign(body).to_bytes());
    assert!(verify_signed_config_bytes(body, Some(&raw_sig_hex), &trusted).is_err());

    // Unknown JSON fields MUST fail (`deny_unknown_fields`)
    let catalog_like = br#"{"packages":[],"generated_at":"2026-12-05T00:00:00Z"}"#;
    let catalog_sig = sign_body(&signing_key, catalog_like);
    assert!(verify_signed_config_bytes(catalog_like, Some(&catalog_sig), &trusted).is_err());

    // Missing header -> fail closed
    assert!(verify_signed_config_bytes(body, None, &trusted).is_err());
    assert!(verify_signed_config_bytes(body, Some("   "), &trusted).is_err());

    // Tampered body -> fail closed
    let mut tampered = body.to_vec();
    tampered[0] = b' ';
    assert!(verify_signed_config_bytes(&tampered, Some(&sig_hex), &trusted).is_err());

    // Wrong key -> fail closed
    let other_key = SigningKey::from_bytes(&[0x88u8; 32]);
    let other_trusted = [other_key.verifying_key().to_bytes()];
    assert!(verify_signed_config_bytes(body, Some(&sig_hex), &other_trusted).is_err());
  }

  #[test]
  fn verifies_cross_language_golden_signature_vector_from_repair_api() {
    let signing_key = SigningKey::from_bytes(&[0x11u8; 32]);
    let trusted = [signing_key.verifying_key().to_bytes()];
    let fixed_body = br#"{"feature_flags":{"privacy_cleaner":true},"min_version":"0.2.0","announcement":null,"ai_model_preferences":{"local_model":"qwen3.5:0.8b","prefer_local":true},"scan_interval_secs":86400}"#;
    // Exact signature produced by the Node.js control-plane config signing test vector.
    let repair_api_sig = "7b821e5be8c965f7bc5ae415cf65b4731949879f4cf63107a418b9f9a353d8be161231d931b5a60aadffd941855fdffa8e4aae99d2a553bcf43afcbb2512ef02";

    let parsed = verify_signed_config_bytes(fixed_body, Some(repair_api_sig), &trusted).unwrap();
    assert!(RemoteConfigManager::is_feature_enabled(
      &parsed,
      "privacy_cleaner"
    ));
    assert_eq!(parsed.min_version.as_deref(), Some("0.2.0"));
    assert_eq!(parsed.scan_interval_secs, 86400);
  }

  #[test]
  fn signed_disk_cache_roundtrips_and_rejects_tampering() {
    let dir = tempfile::tempdir().unwrap();
    let cache_path = dir.path().join("remote-config-cache.json");

    let signing_key = SigningKey::from_bytes(&[0x99u8; 32]);
    let trusted = [signing_key.verifying_key().to_bytes()];
    let body = br#"{"feature_flags":{"beta":true},"scan_interval_secs":3600}"#;
    let sig_hex = sign_body(&signing_key, body);

    RemoteConfigManager::save_signed_cache_to(&cache_path, body, &sig_hex);
    let loaded = RemoteConfigManager::load_signed_cache_from(&cache_path, &trusted).unwrap();
    assert!(RemoteConfigManager::is_feature_enabled(&loaded, "beta"));
    assert_eq!(loaded.scan_interval_secs, 3600);

    // Local disk tampering invalidates cache fail-closed
    std::fs::write(&cache_path, br#"{"feature_flags":{"beta":false}}"#).unwrap();
    assert!(RemoteConfigManager::load_signed_cache_from(&cache_path, &trusted).is_none());
  }

  #[test]
  fn remote_config_rejects_expired_future_and_rolled_back_issued_at_unix() {
    let signing_key = SigningKey::from_bytes(&[0x55u8; 32]);
    let trusted = [signing_key.verifying_key().to_bytes()];
    let now = 1_750_000_000i64;

    // 1. Fresh valid config succeeds
    let fresh_body = format!(
      r#"{{"feature_flags":{{"compliance_sku":true}},"issued_at_unix":{},"expires_at_unix":{}}}"#,
      now - 60,
      now + 3600
    );
    let fresh_sig = sign_body(&signing_key, fresh_body.as_bytes());
    let cfg =
      verify_signed_config_bytes_at(fresh_body.as_bytes(), Some(&fresh_sig), &trusted, now, None)
        .unwrap();
    assert_eq!(cfg.issued_at_unix, Some(now - 60));

    // 2. Expired config MUST be rejected
    let expired_body = format!(
      r#"{{"feature_flags":{{}},"issued_at_unix":{},"expires_at_unix":{}}}"#,
      now - 7200,
      now - 1
    );
    let expired_sig = sign_body(&signing_key, expired_body.as_bytes());
    assert!(verify_signed_config_bytes_at(
      expired_body.as_bytes(),
      Some(&expired_sig),
      &trusted,
      now,
      None,
    )
    .is_err());

    // 3. Future-dated config (> +300s skew) MUST be rejected
    let future_body = format!(
      r#"{{"feature_flags":{{}},"issued_at_unix":{},"expires_at_unix":{}}}"#,
      now + 600,
      now + 3600
    );
    let future_sig = sign_body(&signing_key, future_body.as_bytes());
    assert!(verify_signed_config_bytes_at(
      future_body.as_bytes(),
      Some(&future_sig),
      &trusted,
      now,
      None,
    )
    .is_err());

    // 4. Rollback to older issued_at_unix (or missing issued_at_unix) MUST be rejected
    let older_body = format!(
      r#"{{"feature_flags":{{"compliance_sku":false}},"issued_at_unix":{},"expires_at_unix":{}}}"#,
      now - 120,
      now + 3600
    );
    let older_sig = sign_body(&signing_key, older_body.as_bytes());
    assert!(verify_signed_config_bytes_at(
      older_body.as_bytes(),
      Some(&older_sig),
      &trusted,
      now,
      Some(now - 60),
    )
    .is_err());

    let untimestamped_body = br#"{"feature_flags":{"compliance_sku":false}}"#;
    let untimestamped_sig = sign_body(&signing_key, untimestamped_body);
    assert!(verify_signed_config_bytes_at(
      untimestamped_body,
      Some(&untimestamped_sig),
      &trusted,
      now,
      Some(now - 60),
    )
    .is_err());
  }

  #[test]
  fn persist_trust_key_rotation_verifies_signature_and_refuses_strip_on_older_none_config() {
    let dir = tempfile::tempdir().unwrap();
    let rot_path = dir.path().join("trust-key-rotation.json");

    let outgoing = SigningKey::from_bytes(&[0x21u8; 32]);
    let outgoing_hex = hex::encode(outgoing.verifying_key().to_bytes());
    let next = SigningKey::from_bytes(&[0x22u8; 32]);
    let next_hex = hex::encode(next.verifying_key().to_bytes());
    let rogue = SigningKey::from_bytes(&[0x23u8; 32]);
    let rogue_hex = hex::encode(rogue.verifying_key().to_bytes());
    let now = 1_750_000_000i64;

    // 1. Valid signed rotation persists to disk
    let valid_rot = sign_rotation(&outgoing, &next_hex, now - 100, now + 3600);
    let cfg_with_rot = RemoteConfig {
      trust_key_rotation: Some(valid_rot),
      issued_at_unix: Some(now - 100),
      expires_at_unix: Some(now + 3600),
      ..RemoteConfig::default()
    };
    RemoteConfigManager::persist_trust_key_rotation_to(
      &rot_path,
      &cfg_with_rot,
      &outgoing_hex,
      now,
      true,
    )
    .unwrap();
    assert!(rot_path.exists());

    // 2. Unverified / forged rotation MUST fail and NEVER overwrite valid file
    let forged_rot = sign_rotation(&rogue, &rogue_hex, now - 50, now + 7200);
    let cfg_forged = RemoteConfig {
      trust_key_rotation: Some(forged_rot),
      issued_at_unix: Some(now - 50),
      expires_at_unix: Some(now + 7200),
      ..RemoteConfig::default()
    };
    assert!(RemoteConfigManager::persist_trust_key_rotation_to(
      &rot_path,
      &cfg_forged,
      &outgoing_hex,
      now,
      true,
    )
    .is_err());
    let on_disk: RemoteKeyRotation =
      serde_json::from_str(&std::fs::read_to_string(&rot_path).unwrap()).unwrap();
    assert_eq!(on_disk.new_public_key_hex, next_hex);

    // 3. Replayed older config with trust_key_rotation: None MUST NOT strip unexpired file
    let older_none = RemoteConfig {
      trust_key_rotation: None,
      issued_at_unix: Some(now - 200),
      expires_at_unix: Some(now + 3600),
      ..RemoteConfig::default()
    };
    assert!(RemoteConfigManager::persist_trust_key_rotation_to(
      &rot_path,
      &older_none,
      &outgoing_hex,
      now,
      true,
    )
    .is_err());
    assert!(
      rot_path.exists(),
      "unexpired rotation file must survive replayed older None config"
    );

    // 4. Untimestamped config with None MUST NOT strip unexpired file either
    let untimestamped_none = RemoteConfig::default();
    assert!(RemoteConfigManager::persist_trust_key_rotation_to(
      &rot_path,
      &untimestamped_none,
      &outgoing_hex,
      now,
      true,
    )
    .is_err());
    assert!(rot_path.exists());

    // 5. Strictly fresher config (issued_at_unix > existing.issued_at_unix) with None removes it
    let fresher_none = RemoteConfig {
      trust_key_rotation: None,
      issued_at_unix: Some(now - 50),
      expires_at_unix: Some(now + 3600),
      ..RemoteConfig::default()
    };
    RemoteConfigManager::persist_trust_key_rotation_to(
      &rot_path,
      &fresher_none,
      &outgoing_hex,
      now,
      true,
    )
    .unwrap();
    assert!(!rot_path.exists());
  }

  #[test]
  fn expired_signed_disk_cache_still_enforces_issued_at_rollback_floor() {
    let dir = tempfile::tempdir().unwrap();
    let cache_path = dir.path().join("remote-config-cache.json");

    let signing_key = SigningKey::from_bytes(&[0x47u8; 32]);
    let trusted = [signing_key.verifying_key().to_bytes()];
    let t2 = 1_750_000_000i64;
    let expired_at = t2 + 600;
    let now = t2 + 1200; // Disk cache is now EXPIRED

    let cached_body = format!(
      r#"{{"feature_flags":{{"compliance_sku":true}},"issued_at_unix":{t2},"expires_at_unix":{expired_at}}}"#
    );
    let cached_sig = sign_body(&signing_key, cached_body.as_bytes());
    RemoteConfigManager::save_signed_cache_to(&cache_path, cached_body.as_bytes(), &cached_sig);

    // 1. Expired disk cache MUST NOT be returned as an active RemoteConfig
    assert!(
      RemoteConfigManager::load_signed_cache_from_at(&cache_path, &trusted, now, None).is_none()
    );

    // 2. Expired signed disk cache STILL supplies T2 as the anti-rollback floor
    let floor =
      RemoteConfigManager::load_signed_cache_issued_at_floor_from_at(&cache_path, &trusted, now);
    assert_eq!(floor, Some(t2));

    // 3. Replayed older signed config (T1 < T2, even with future expiry) MUST be rejected
    let t1 = t2 - 300;
    let older_body = format!(
      r#"{{"feature_flags":{{"compliance_sku":false}},"issued_at_unix":{t1},"expires_at_unix":{}}}"#,
      now + 3600
    );
    let older_sig = sign_body(&signing_key, older_body.as_bytes());
    assert!(verify_signed_config_bytes_at(
      older_body.as_bytes(),
      Some(&older_sig),
      &trusted,
      now,
      floor,
    )
    .is_err());

    // 4. Replayed untimestamped signed config (issued_at_unix: None) MUST be rejected
    let untimestamped_body = br#"{"feature_flags":{"compliance_sku":false}}"#;
    let untimestamped_sig = sign_body(&signing_key, untimestamped_body);
    assert!(verify_signed_config_bytes_at(
      untimestamped_body,
      Some(&untimestamped_sig),
      &trusted,
      now,
      floor,
    )
    .is_err());

    // 5. Strictly fresher signed config (T3 > T2, unexpired) succeeds
    let t3 = now - 30;
    let fresher_body = format!(
      r#"{{"feature_flags":{{"compliance_sku":false}},"issued_at_unix":{t3},"expires_at_unix":{}}}"#,
      now + 3600
    );
    let fresher_sig = sign_body(&signing_key, fresher_body.as_bytes());
    let accepted = verify_signed_config_bytes_at(
      fresher_body.as_bytes(),
      Some(&fresher_sig),
      &trusted,
      now,
      floor,
    )
    .unwrap();
    assert_eq!(accepted.issued_at_unix, Some(t3));
  }

  #[test]
  fn adr019_hybrid_v2_remote_config_golden_vector_and_fail_closed_gates() {
    use base64::engine::general_purpose::STANDARD as BASE64_STD;
    use base64::Engine;

    const GOLDEN_JSON: &str =
      include_str!("../../../../../../fixtures/crypto/hybrid-v2-golden-vectors.json");
    let root: serde_json::Value = serde_json::from_str(GOLDEN_JSON).unwrap();
    let v2_pub: justfixit_jfx::HybridPublicKeyV2 =
      serde_json::from_value(root["public_key"].clone()).unwrap();
    let v1_pub_hex = root["v1_ed25519_pubkey_hex"].as_str().unwrap();
    let v1_pub_bytes: [u8; 32] = hex::decode(v1_pub_hex).unwrap().try_into().unwrap();

    let rc_vec = &root["vectors"]["remoteConfig"];
    let raw_body = BASE64_STD
      .decode(rc_vec["payload_b64"].as_str().unwrap())
      .unwrap();
    let v2_header = rc_vec["header_b64url"].as_str().unwrap();
    let v1_sig = rc_vec["v1_ed25519_sig_hex"].as_str().unwrap();
    let now_unix = 1_796_550_000_i64; // strictly inside [1796515200, 1796601600]

    // 1. Both v1 + v2 headers verify cleanly together
    let cfg_both = verify_signed_config_bytes_v2_at(
      &raw_body,
      Some(v1_sig),
      Some(v2_header),
      &[v1_pub_bytes],
      std::slice::from_ref(&v2_pub),
      true,
      now_unix,
      None,
    )
    .expect("golden dual-signed remote config must verify");
    assert_eq!(cfg_both.min_version.as_deref(), Some("0.1.5"));
    assert_eq!(cfg_both.feature_flags.get("pqc_v2_test"), Some(&true));

    // 2. v2-only passes when require_hybrid_v2 = true
    let cfg_v2_only = verify_signed_config_bytes_v2_at(
      &raw_body,
      None,
      Some(v2_header),
      &[v1_pub_bytes],
      std::slice::from_ref(&v2_pub),
      true,
      now_unix,
      None,
    )
    .expect("golden v2-only remote config must verify");
    assert_eq!(cfg_v2_only.scan_interval_secs, 86400);

    // 3. v1-only fallback works when v2 is absent and require_hybrid_v2 = false
    assert!(verify_signed_config_bytes_v2_at(
      &raw_body,
      Some(v1_sig),
      None,
      &[v1_pub_bytes],
      std::slice::from_ref(&v2_pub),
      false,
      now_unix,
      None,
    )
    .is_ok());

    // 4. v1-only FAILS CLOSED when require_hybrid_v2 = true
    assert!(verify_signed_config_bytes_v2_at(
      &raw_body,
      Some(v1_sig),
      None,
      &[v1_pub_bytes],
      std::slice::from_ref(&v2_pub),
      true,
      now_unix,
      None,
    )
    .is_err());

    // 5. Present-but-corrupt X-Config-Signature-V2 FAILS CLOSED even when require_hybrid_v2 = false and v1 is valid!
    let mut bad_env: justfixit_jfx::SignatureEnvelopeV2 =
      serde_json::from_value(rc_vec["envelope"].clone()).unwrap();
    let mut ml_raw = BASE64_STD.decode(&bad_env.ml_dsa_87_sig).unwrap();
    ml_raw[0] ^= 0x01;
    bad_env.ml_dsa_87_sig = BASE64_STD.encode(ml_raw);
    let bad_v2_header = justfixit_jfx::encode_envelope_v2_header(&bad_env).unwrap();
    assert!(verify_signed_config_bytes_v2_at(
      &raw_body,
      Some(v1_sig),
      Some(&bad_v2_header),
      &[v1_pub_bytes],
      std::slice::from_ref(&v2_pub),
      false,
      now_unix,
      None,
    )
    .is_err());

    // 6. Cross-domain replay (catalog v2 envelope replayed in X-Config-Signature-V2) fails closed
    let cat_env: justfixit_jfx::SignatureEnvelopeV2 =
      serde_json::from_value(root["vectors"]["catalog"]["envelope"].clone()).unwrap();
    let cat_hdr = justfixit_jfx::encode_envelope_v2_header(&cat_env).unwrap();
    assert!(verify_signed_config_bytes_v2_at(
      &raw_body,
      Some(v1_sig),
      Some(&cat_hdr),
      &[v1_pub_bytes],
      std::slice::from_ref(&v2_pub),
      false,
      now_unix,
      None,
    )
    .is_err());
  }

  #[test]
  fn sanitize_config_strips_remote_auto_fix_true_and_preserves_explicit_false_kill_switch() {
    let mut cfg = RemoteConfig::default();
    cfg.feature_flags.insert("auto_fix_enabled".into(), true);
    cfg
      .feature_flags
      .insert("background_auto_fix_enabled".into(), true);
    cfg.feature_flags.insert("halt_all_auto_fixes".into(), true);
    cfg.feature_flags.insert("other_flag".into(), true);

    let sanitized = RemoteConfigManager::sanitize_config(cfg);
    assert!(
      !RemoteConfigManager::is_feature_enabled(&sanitized, "auto_fix_enabled"),
      "remote auto_fix_enabled must never be surfaced as true"
    );
    assert!(
      !RemoteConfigManager::is_feature_enabled(&sanitized, "background_auto_fix_enabled"),
      "remote background_auto_fix_enabled must never be surfaced as true"
    );
    // Stripped `true` flags must be removed (None), NOT rewritten to Some(false)
    // (which would forge a fake kill switch against locally opted-in users).
    assert_eq!(sanitized.feature_flags.get("auto_fix_enabled"), None);
    assert_eq!(
      sanitized.feature_flags.get("background_auto_fix_enabled"),
      None
    );
    assert!(
      RemoteConfigManager::is_feature_enabled(&sanitized, "halt_all_auto_fixes"),
      "remote kill switch flag must remain intact"
    );
    assert!(
      RemoteConfigManager::is_feature_enabled(&sanitized, "other_flag"),
      "unrelated feature flags remain untouched"
    );

    // Explicit remote `false` kill switch must be preserved intact as Some(&false).
    let mut kill_cfg = RemoteConfig::default();
    kill_cfg
      .feature_flags
      .insert("auto_fix_enabled".into(), false);
    let sanitized_kill = RemoteConfigManager::sanitize_config(kill_cfg);
    assert_eq!(
      sanitized_kill.feature_flags.get("auto_fix_enabled"),
      Some(&false)
    );
  }
}
