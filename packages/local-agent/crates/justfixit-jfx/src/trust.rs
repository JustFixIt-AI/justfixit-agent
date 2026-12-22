//! Trust-anchor resolution — the single source of truth for the trusted
//! Ed25519 public key that gates every JFX package (pick-list #6, Phases 1–3
//! of docs/plans/2026-07-02-trust-anchor-provisioning.md).
//!
//! Precedence: **env override (debug/test only) > verified signed remote
//! rotation > compiled-in default > fail-closed.** The anchor is a
//! build/release-time constant for a given channel, not user config: it ships
//! with the app so a fresh install can verify certified fixes with zero manual
//! setup, is overridable by [`TRUSTED_KEY_ENV_VAR`] for dev/test, and by a
//! [`SignedKeyRotation`] payload endorsed by the outgoing compiled-in anchor
//! for zero-downtime key rotation.

use crate::hybrid_v2::{
  HybridDomain, HybridPublicKeyV2, SignatureEnvelopeV2, build_hybrid_v2_signing_input,
  extract_p384_raw_point_from_spki, validate_hybrid_public_key_v2, verify_hybrid_v2,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Environment variable that overrides the compiled-in trust anchor
/// (dev/test). Highest precedence when self-hosted mode is not active.
pub const TRUSTED_KEY_ENV_VAR: &str = "JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX";

/// Environment variable specifying an opt-in self-hosted catalog base URL
/// (honored in both debug and release builds ONLY when paired with
/// [`SELF_HOSTED_PUBLIC_KEY_ENV_VAR`]).
pub const SELF_HOSTED_CATALOG_URL_ENV_VAR: &str = "JUSTFIXIT_SELF_HOSTED_CATALOG_URL";

/// Environment variable specifying the pinned 64-hex Ed25519 public key for a
/// self-hosted catalog (honored in both debug and release builds ONLY when
/// paired with [`SELF_HOSTED_CATALOG_URL_ENV_VAR`]).
pub const SELF_HOSTED_PUBLIC_KEY_ENV_VAR: &str = "JUSTFIXIT_SELF_HOSTED_PUBLIC_KEY";

/// Validated paired self-hosted catalog opt-in
/// (`JUSTFIXIT_SELF_HOSTED_CATALOG_URL` + `JUSTFIXIT_SELF_HOSTED_PUBLIC_KEY`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfHostedCatalogConfig {
  /// Normalized catalog base URL (trailing `/` and `/catalog.json` stripped).
  pub catalog_url: String,
  /// Lowercase 64-character hex Ed25519 public key pinned exclusively for this catalog.
  pub public_key_hex: String,
}

/// Fail-closed validation errors for paired self-hosted catalog configuration.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SelfHostedCatalogError {
  #[error(
    "incomplete self-hosted catalog configuration: {SELF_HOSTED_CATALOG_URL_ENV_VAR} is set without {SELF_HOSTED_PUBLIC_KEY_ENV_VAR} (both must be set together)"
  )]
  MissingPublicKey,
  #[error(
    "incomplete self-hosted catalog configuration: {SELF_HOSTED_PUBLIC_KEY_ENV_VAR} is set without {SELF_HOSTED_CATALOG_URL_ENV_VAR} (both must be set together)"
  )]
  MissingCatalogUrl,
  #[error("invalid {SELF_HOSTED_CATALOG_URL_ENV_VAR}: {0}")]
  InvalidCatalogUrl(String),
  #[error("invalid {SELF_HOSTED_PUBLIC_KEY_ENV_VAR}: {0}")]
  InvalidPublicKey(String),
}

fn is_valid_hostname_label_bytes(host: &str) -> bool {
  !host.is_empty()
    && !host.starts_with('.')
    && !host.ends_with('.')
    && !host.contains("..")
    && host
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

fn is_loopback_http_host(host_lower: &str) -> bool {
  host_lower == "localhost" || host_lower == "127.0.0.1" || host_lower == "[::1]"
}

/// Validate and normalize a self-hosted catalog base URL.
///
/// Security invariants:
/// - Rejects embedded userinfo/credentials (`user:pass@host`), backslashes,
///   whitespace/control characters, query strings, fragments, and traversal.
/// - Requires `https://` in release builds (`allow_dev_http_loopback == false`).
/// - Allows `http://` ONLY for loopback hosts (`localhost`, `127.0.0.1`,
///   `[::1]`) when `allow_dev_http_loopback == true` (debug/test builds).
/// - Normalizes away trailing `/` and an optional trailing `/catalog.json`.
pub fn validate_self_hosted_catalog_url(
  raw: &str,
  allow_dev_http_loopback: bool,
) -> Result<String, SelfHostedCatalogError> {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return Err(SelfHostedCatalogError::InvalidCatalogUrl(
      "URL must not be empty".into(),
    ));
  }
  if trimmed.len() > 2048 {
    return Err(SelfHostedCatalogError::InvalidCatalogUrl(
      "URL exceeds maximum length of 2048 bytes".into(),
    ));
  }
  if trimmed
    .chars()
    .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
  {
    return Err(SelfHostedCatalogError::InvalidCatalogUrl(
      "URL contains whitespace, control characters, or backslash".into(),
    ));
  }
  if trimmed.contains('?') || trimmed.contains('#') {
    return Err(SelfHostedCatalogError::InvalidCatalogUrl(
      "URL must not contain query parameters or fragments".into(),
    ));
  }

  let (scheme, after_scheme) = trimmed.split_once("://").ok_or_else(|| {
    SelfHostedCatalogError::InvalidCatalogUrl("URL must include https:// scheme".into())
  })?;
  let scheme_lower = scheme.to_ascii_lowercase();
  if scheme_lower != "https" && scheme_lower != "http" {
    return Err(SelfHostedCatalogError::InvalidCatalogUrl(format!(
      "unsupported scheme '{scheme}' (expected https)"
    )));
  }

  let (authority, path_raw) = match after_scheme.find('/') {
    Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
    None => (after_scheme, ""),
  };
  if authority.is_empty() {
    return Err(SelfHostedCatalogError::InvalidCatalogUrl(
      "URL is missing host".into(),
    ));
  }
  if authority.contains('@') {
    return Err(SelfHostedCatalogError::InvalidCatalogUrl(
      "URL must not contain embedded credentials/userinfo".into(),
    ));
  }

  let (host, port_opt) = if authority.starts_with('[') {
    let close = authority.find(']').ok_or_else(|| {
      SelfHostedCatalogError::InvalidCatalogUrl("unterminated IPv6 host literal".into())
    })?;
    let ipv6_host = &authority[..=close];
    let inner = &authority[1..close];
    if inner.is_empty()
      || !inner
        .bytes()
        .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
    {
      return Err(SelfHostedCatalogError::InvalidCatalogUrl(
        "invalid IPv6 host literal".into(),
      ));
    }
    let rest = &authority[close + 1..];
    if rest.is_empty() {
      (ipv6_host, None)
    } else if let Some(port_str) = rest.strip_prefix(':') {
      (ipv6_host, Some(port_str))
    } else {
      return Err(SelfHostedCatalogError::InvalidCatalogUrl(
        "malformed authority after IPv6 host".into(),
      ));
    }
  } else {
    match authority.rsplit_once(':') {
      Some((h, p)) => (h, Some(p)),
      None => (authority, None),
    }
  };

  if !host.starts_with('[') && !is_valid_hostname_label_bytes(host) {
    return Err(SelfHostedCatalogError::InvalidCatalogUrl(format!(
      "invalid host '{host}'"
    )));
  }
  if let Some(port_str) = port_opt {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
      return Err(SelfHostedCatalogError::InvalidCatalogUrl(format!(
        "invalid port '{port_str}'"
      )));
    }
    let port: u16 = port_str.parse().map_err(|_| {
      SelfHostedCatalogError::InvalidCatalogUrl(format!("port out of range '{port_str}'"))
    })?;
    if port == 0 {
      return Err(SelfHostedCatalogError::InvalidCatalogUrl(
        "port must be between 1 and 65535".into(),
      ));
    }
  }

  let host_lower = host.to_ascii_lowercase();
  if scheme_lower == "http" {
    if !allow_dev_http_loopback {
      return Err(SelfHostedCatalogError::InvalidCatalogUrl(
        "plaintext http:// is rejected in release builds (use https://)".into(),
      ));
    }
    if !is_loopback_http_host(&host_lower) {
      return Err(SelfHostedCatalogError::InvalidCatalogUrl(format!(
        "plaintext http:// is only allowed for localhost/127.0.0.1 in debug/test builds, got '{host}'"
      )));
    }
  }

  let path_lower = path_raw.to_ascii_lowercase();
  if path_lower.contains("%2e") || path_lower.contains("%5c") || path_lower.contains("%00") {
    return Err(SelfHostedCatalogError::InvalidCatalogUrl(
      "encoded path traversal or control sequence rejected".into(),
    ));
  }
  for seg in path_raw.split('/') {
    if seg == ".." {
      return Err(SelfHostedCatalogError::InvalidCatalogUrl(
        "path traversal '..' rejected".into(),
      ));
    }
  }

  let normalized_path = path_raw.trim_end_matches('/');
  let normalized_path = normalized_path
    .strip_suffix("/catalog.json")
    .unwrap_or(normalized_path)
    .trim_end_matches('/');

  let normalized_authority = match port_opt {
    Some(p) => format!("{host_lower}:{p}"),
    None => host_lower,
  };
  Ok(format!(
    "{scheme_lower}://{normalized_authority}{normalized_path}"
  ))
}

/// Validate a paired self-hosted catalog opt-in (`url`, `public_key`) with
/// explicit policy flags (pure helper for deterministic tests).
///
/// Fail-closed invariants:
/// - `(None, None)` -> `Ok(None)` (self-hosted mode not enabled; use official defaults).
/// - Setting ONLY one of `url` or `public_key` -> `Err(MissingPublicKey | MissingCatalogUrl)`
///   (or `InvalidCatalogUrl`/`InvalidPublicKey` if the provided half is empty).
/// - Setting BOTH with either malformed -> `Err(...)` (NEVER silently falls back).
/// - Setting BOTH valid -> `Ok(Some(SelfHostedCatalogConfig))`.
pub fn validate_self_hosted_catalog_config_with_policy(
  url: Option<&str>,
  public_key: Option<&str>,
  allow_dev_http_loopback: bool,
  reject_demo_keys: bool,
) -> Result<Option<SelfHostedCatalogConfig>, SelfHostedCatalogError> {
  match (url, public_key) {
    (None, None) => Ok(None),
    (Some(raw_url), None) => {
      if raw_url.trim().is_empty() {
        return Err(SelfHostedCatalogError::InvalidCatalogUrl(
          "URL must not be empty".into(),
        ));
      }
      Err(SelfHostedCatalogError::MissingPublicKey)
    }
    (None, Some(raw_key)) => {
      if raw_key.trim().is_empty() {
        return Err(SelfHostedCatalogError::InvalidPublicKey(
          "public key must not be empty".into(),
        ));
      }
      Err(SelfHostedCatalogError::MissingCatalogUrl)
    }
    (Some(raw_url), Some(raw_key)) => {
      let catalog_url = validate_self_hosted_catalog_url(raw_url, allow_dev_http_loopback)?;
      let trimmed_key = raw_key.trim();
      if trimmed_key.is_empty() {
        return Err(SelfHostedCatalogError::InvalidPublicKey(
          "public key must not be empty".into(),
        ));
      }
      if decode_ed25519_key(trimmed_key).is_none() {
        return Err(SelfHostedCatalogError::InvalidPublicKey(
          "must be a valid 64-character hex Ed25519 public key".into(),
        ));
      }
      let public_key_hex = trimmed_key.to_ascii_lowercase();
      if reject_demo_keys && is_demo_or_placeholder_key(&public_key_hex) {
        return Err(SelfHostedCatalogError::InvalidPublicKey(
          "demo or placeholder key is rejected in release builds".into(),
        ));
      }
      Ok(Some(SelfHostedCatalogConfig {
        catalog_url,
        public_key_hex,
      }))
    }
  }
}

/// Validate a paired self-hosted catalog opt-in using the current build profile's
/// release/debug policy.
pub fn validate_self_hosted_catalog_config(
  url: Option<&str>,
  public_key: Option<&str>,
) -> Result<Option<SelfHostedCatalogConfig>, SelfHostedCatalogError> {
  validate_self_hosted_catalog_config_with_policy(
    url,
    public_key,
    cfg!(any(debug_assertions, test)),
    !demo_keys_permitted(),
  )
}

/// Read and validate the paired self-hosted catalog environment variables
/// (`JUSTFIXIT_SELF_HOSTED_CATALOG_URL` + `JUSTFIXIT_SELF_HOSTED_PUBLIC_KEY`).
///
/// Returns:
/// - `Ok(None)` when neither variable is set (standard official catalog mode).
/// - `Ok(Some(cfg))` when BOTH variables are present and valid.
/// - `Err(err)` when ONLY one variable is set or either is malformed (fail-closed;
///   callers MUST refuse to fall back to the official catalog).
pub fn resolve_self_hosted_catalog_config()
-> Result<Option<SelfHostedCatalogConfig>, SelfHostedCatalogError> {
  let url = match std::env::var(SELF_HOSTED_CATALOG_URL_ENV_VAR) {
    Ok(v) => Some(v),
    Err(std::env::VarError::NotPresent) => None,
    Err(std::env::VarError::NotUnicode(_)) => {
      return Err(SelfHostedCatalogError::InvalidCatalogUrl(
        "environment variable is not valid UTF-8".into(),
      ));
    }
  };
  let key = match std::env::var(SELF_HOSTED_PUBLIC_KEY_ENV_VAR) {
    Ok(v) => Some(v),
    Err(std::env::VarError::NotPresent) => None,
    Err(std::env::VarError::NotUnicode(_)) => {
      return Err(SelfHostedCatalogError::InvalidPublicKey(
        "environment variable is not valid UTF-8".into(),
      ));
    }
  };
  validate_self_hosted_catalog_config(url.as_deref(), key.as_deref())
}

/// Current schema version for v1 signed remote key-rotation payloads.
pub const KEY_ROTATION_SCHEMA_VERSION: u32 = 1;

/// Schema version for v2 hybrid PQC signed remote key-rotation payloads.
pub const KEY_ROTATION_V2_SCHEMA_VERSION: u32 = 2;

/// Current schema version for `config/trust/jfx-production-pqc-v2.json`.
pub const TRUST_ANCHORS_V2_SCHEMA_VERSION: u32 = 2;

/// Maximum permitted negative clock skew when validating `issued_at_unix` (5 minutes).
const MAX_CLOCK_SKEW_SECS: i64 = 300;

/// Domain separation prefix for Ed25519 trust-anchor rotation endorsements.
const ROTATION_DOMAIN_PREFIX: &str = "justfixit-trust-rotation-v1";

/// Domain separation prefix for v2 hybrid PQC trust-anchor rotation payloads.
const ROTATION_V2_DOMAIN_PREFIX: &str = "justfixit-trust-rotation-v2";

/// Isolated signing roles governed by `config/trust/jfx-production-pqc-v2.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TrustRoleV2 {
  #[serde(rename = "fix-packages-platform")]
  FixPackagesPlatform,
  #[serde(rename = "fix-packages-vendor")]
  FixPackagesVendor,
  #[serde(rename = "catalog-manifest")]
  CatalogManifest,
  #[serde(rename = "agent-release")]
  AgentRelease,
  #[serde(rename = "remote-config")]
  RemoteConfig,
  #[serde(rename = "security-policy")]
  SecurityPolicy,
  #[serde(rename = "revocations")]
  Revocations,
}

impl TrustRoleV2 {
  /// All 7 isolated v2 signing roles in canonical order.
  pub const ALL: [Self; 7] = [
    Self::FixPackagesPlatform,
    Self::FixPackagesVendor,
    Self::CatalogManifest,
    Self::AgentRelease,
    Self::RemoteConfig,
    Self::SecurityPolicy,
    Self::Revocations,
  ];

  /// Canonical kebab-case role name matching `config/trust/jfx-production-pqc-v2.json`.
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::FixPackagesPlatform => "fix-packages-platform",
      Self::FixPackagesVendor => "fix-packages-vendor",
      Self::CatalogManifest => "catalog-manifest",
      Self::AgentRelease => "agent-release",
      Self::RemoteConfig => "remote-config",
      Self::SecurityPolicy => "security-policy",
      Self::Revocations => "revocations",
    }
  }
}

/// Lifecycle status of the v2 compiled-in trust anchor file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrustAnchorV2Status {
  #[serde(rename = "staging_placeholder")]
  StagingPlaceholder,
  #[serde(rename = "production")]
  Production,
}

/// Per-role compiled-in hybrid v2 public key sets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustAnchorRolesV2 {
  #[serde(rename = "fix-packages-platform")]
  pub fix_packages_platform: Vec<HybridPublicKeyV2>,
  #[serde(rename = "fix-packages-vendor")]
  pub fix_packages_vendor: Vec<HybridPublicKeyV2>,
  #[serde(rename = "catalog-manifest")]
  pub catalog_manifest: Vec<HybridPublicKeyV2>,
  #[serde(rename = "agent-release")]
  pub agent_release: Vec<HybridPublicKeyV2>,
  #[serde(rename = "remote-config")]
  pub remote_config: Vec<HybridPublicKeyV2>,
  #[serde(rename = "security-policy")]
  pub security_policy: Vec<HybridPublicKeyV2>,
  #[serde(rename = "revocations")]
  pub revocations: Vec<HybridPublicKeyV2>,
}

impl TrustAnchorRolesV2 {
  /// Return the slice of trusted keys configured for `role`.
  pub fn keys_for(&self, role: TrustRoleV2) -> &[HybridPublicKeyV2] {
    match role {
      TrustRoleV2::FixPackagesPlatform => &self.fix_packages_platform,
      TrustRoleV2::FixPackagesVendor => &self.fix_packages_vendor,
      TrustRoleV2::CatalogManifest => &self.catalog_manifest,
      TrustRoleV2::AgentRelease => &self.agent_release,
      TrustRoleV2::RemoteConfig => &self.remote_config,
      TrustRoleV2::SecurityPolicy => &self.security_policy,
      TrustRoleV2::Revocations => &self.revocations,
    }
  }
}

/// Parsed and validated `config/trust/jfx-production-pqc-v2.json` trust bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustAnchorsV2 {
  #[serde(rename = "_comment", default, skip_serializing_if = "Option::is_none")]
  pub comment: Option<String>,
  #[serde(rename = "$schema", default, skip_serializing_if = "Option::is_none")]
  pub dollar_schema: Option<String>,
  pub schema_version: u32,
  pub status: TrustAnchorV2Status,
  pub roles: TrustAnchorRolesV2,
}

/// Fail-closed validation errors for v2 PQC hybrid trust anchor bundles.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TrustAnchorV2Error {
  #[error("invalid v2 trust anchors JSON: {0}")]
  InvalidJson(String),
  #[error(
    "unsupported v2 trust anchors schema_version {0} (expected {TRUST_ANCHORS_V2_SCHEMA_VERSION})"
  )]
  UnsupportedSchemaVersion(u32),
  #[error("v2 trust anchors missing production keys for role '{}'", .0.as_str())]
  MissingRoleKeys(TrustRoleV2),
  #[error("duplicate key_id '{key_id}' in role '{}'", role.as_str())]
  DuplicateKeyId { role: TrustRoleV2, key_id: String },
  #[error("fix-packages-vendor and fix-packages-platform must not share keys: {0}")]
  VendorPlatformKeyOverlap(String),
  #[error("invalid v2 public key in role '{}': {message}", role.as_str())]
  InvalidKey { role: TrustRoleV2, message: String },
  #[error(
    "demo or golden-vector test key '{key_id}' rejected in release policy for role '{}'",
    role.as_str()
  )]
  DemoOrGoldenKeyRejected { role: TrustRoleV2, key_id: String },
}

const GOLDEN_V2_VECTORS_RAW: &str =
  include_str!("../../../../../fixtures/crypto/hybrid-v2-golden-vectors.json");
const SECURITY_POLICY_GOLDEN_RAW: &str =
  include_str!("../../../../../fixtures/crypto/security-policy-golden-vector.json");

fn known_golden_v2_keys() -> &'static [HybridPublicKeyV2] {
  static GOLDEN: OnceLock<Vec<HybridPublicKeyV2>> = OnceLock::new();
  GOLDEN.get_or_init(|| {
    #[derive(Deserialize)]
    struct GoldenV2 {
      public_key: HybridPublicKeyV2,
    }
    #[derive(Deserialize)]
    struct SecurityPolicyGolden {
      v2_public_key: HybridPublicKeyV2,
    }
    let mut keys = Vec::new();
    if let Ok(g) = serde_json::from_str::<GoldenV2>(GOLDEN_V2_VECTORS_RAW) {
      keys.push(g.public_key);
    }
    if let Ok(sp) = serde_json::from_str::<SecurityPolicyGolden>(SECURITY_POLICY_GOLDEN_RAW) {
      keys.push(sp.v2_public_key);
    }
    keys
  })
}

/// Return `true` for v2 hybrid public keys that must never be trusted in
/// release builds (golden-vector test keys, malformed keys, or degenerate
/// single-byte-repeated placeholders).
pub fn is_demo_or_placeholder_v2_key(key: &HybridPublicKeyV2) -> bool {
  if known_golden_v2_keys().iter().any(|g| {
    g.key_id == key.key_id
      || g.p384_spki_b64 == key.p384_spki_b64
      || g.ml_dsa_87_pub_b64 == key.ml_dsa_87_pub_b64
  }) {
    return true;
  }
  let Ok(point) = extract_p384_raw_point_from_spki(&key.p384_spki_b64) else {
    return true;
  };
  let coords = &point[1..];
  if coords
    .first()
    .is_none_or(|first| coords.iter().all(|b| b == first))
  {
    return true;
  }
  let Ok(ml_bytes) = BASE64_STD.decode(&key.ml_dsa_87_pub_b64) else {
    return true;
  };
  ml_bytes
    .first()
    .is_none_or(|first| ml_bytes.iter().all(|b| b == first))
}

/// Parse and structurally validate a `jfx-production-pqc-v2.json` trust bundle.
///
/// Enforces:
/// - `schema_version == 2` and exact 7-role layout.
/// - Valid 120-byte P-384 SPKI + 2,592-byte FIPS 204 ML-DSA-87 keys (`validate_hybrid_public_key_v2`).
/// - Unique `key_id` per role.
/// - Strict `fix-packages-vendor != fix-packages-platform` key independence.
/// - Non-empty keys for all 7 roles when `status == Production`.
/// - Refusal of golden-vector/demo/placeholder keys when `enforce_prod_policy == true`.
pub fn parse_and_validate_v2_trust_anchors(
  raw_json: &str,
  enforce_prod_policy: bool,
) -> Result<TrustAnchorsV2, TrustAnchorV2Error> {
  let anchors: TrustAnchorsV2 =
    serde_json::from_str(raw_json).map_err(|e| TrustAnchorV2Error::InvalidJson(e.to_string()))?;
  if anchors.schema_version != TRUST_ANCHORS_V2_SCHEMA_VERSION {
    return Err(TrustAnchorV2Error::UnsupportedSchemaVersion(
      anchors.schema_version,
    ));
  }

  for role in TrustRoleV2::ALL {
    let keys = anchors.roles.keys_for(role);
    if anchors.status == TrustAnchorV2Status::Production && keys.is_empty() {
      return Err(TrustAnchorV2Error::MissingRoleKeys(role));
    }
    let mut seen_ids = BTreeSet::new();
    for key in keys {
      validate_hybrid_public_key_v2(key).map_err(|e| TrustAnchorV2Error::InvalidKey {
        role,
        message: e.to_string(),
      })?;
      if !seen_ids.insert(key.key_id.as_str()) {
        return Err(TrustAnchorV2Error::DuplicateKeyId {
          role,
          key_id: key.key_id.clone(),
        });
      }
      if enforce_prod_policy && is_demo_or_placeholder_v2_key(key) {
        return Err(TrustAnchorV2Error::DemoOrGoldenKeyRejected {
          role,
          key_id: key.key_id.clone(),
        });
      }
    }
  }

  for p in &anchors.roles.fix_packages_platform {
    for v in &anchors.roles.fix_packages_vendor {
      if p.key_id == v.key_id
        || p.p384_spki_b64 == v.p384_spki_b64
        || p.ml_dsa_87_pub_b64 == v.ml_dsa_87_pub_b64
      {
        return Err(TrustAnchorV2Error::VendorPlatformKeyOverlap(
          p.key_id.clone(),
        ));
      }
    }
  }

  Ok(anchors)
}

const RESOLVED_TRUSTED_V2_KEYS_JSON: &str =
  include_str!(concat!(env!("OUT_DIR"), "/resolved-trusted-v2-keys.json"));

static COMPILED_V2_ANCHORS: OnceLock<TrustAnchorsV2> = OnceLock::new();

/// Return the compiled-in v2 PQC trust anchor bundle resolved by `build.rs`.
pub fn compiled_trusted_v2_anchors() -> &'static TrustAnchorsV2 {
  COMPILED_V2_ANCHORS.get_or_init(|| {
    #[allow(clippy::expect_used)]
    parse_and_validate_v2_trust_anchors(RESOLVED_TRUSTED_V2_KEYS_JSON, !demo_keys_permitted())
      .expect("build.rs validated resolved-trusted-v2-keys.json")
  })
}

/// Return the compiled-in default v2 hybrid public keys for `role`.
pub fn default_trusted_v2_keys(role: TrustRoleV2) -> &'static [HybridPublicKeyV2] {
  compiled_trusted_v2_anchors().roles.keys_for(role)
}

const fn default_rotation_v2_role() -> TrustRoleV2 {
  TrustRoleV2::FixPackagesPlatform
}

/// Signed remote key-rotation payload (v1 Ed25519).
///
/// Endorses `new_public_key_hex` with an Ed25519 signature made by the
/// **outgoing compiled-in trust anchor** over [`SignedKeyRotation::canonical_signing_bytes`].
/// A compromised CDN cannot forge a rotation because it lacks the outgoing
/// private signing key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedKeyRotation {
  pub version: u32,
  pub new_public_key_hex: String,
  pub issued_at_unix: i64,
  pub expires_at_unix: i64,
  pub signature_hex: String,
}

impl SignedKeyRotation {
  /// Canonical domain-separated bytes signed by the outgoing trust anchor.
  pub fn canonical_signing_bytes(&self) -> Vec<u8> {
    format!(
      "{ROTATION_DOMAIN_PREFIX}\n{}\n{}\n{}\n{}",
      self.version,
      self.new_public_key_hex.trim().to_ascii_lowercase(),
      self.issued_at_unix,
      self.expires_at_unix,
    )
    .into_bytes()
  }
}

/// Signed remote key-rotation payload (v2 Hybrid PQC `ML-DSA-87 + ECDSA P-384`).
///
/// Endorses `{ key_id, p384_spki_b64, ml_dsa_87_pub_b64 }` for `role`,
/// cross-signed by the outgoing trust anchor (`signature_v2` for v2 -> v2
/// rotations, or `signature_hex` from the outgoing v1 Ed25519 anchor during
/// Stage 3A bootstrap when no outgoing v2 anchor exists for `role`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedKeyRotationV2 {
  pub version: u32,
  #[serde(default = "default_rotation_v2_role")]
  pub role: TrustRoleV2,
  pub key_id: String,
  pub p384_spki_b64: String,
  pub ml_dsa_87_pub_b64: String,
  pub issued_at_unix: i64,
  pub expires_at_unix: i64,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub signature_hex: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub signature_v2: Option<SignatureEnvelopeV2>,
}

impl SignedKeyRotationV2 {
  /// Extract the candidate [`HybridPublicKeyV2`] carried by this rotation payload.
  pub fn to_hybrid_public_key(&self) -> HybridPublicKeyV2 {
    HybridPublicKeyV2 {
      key_id: self.key_id.clone(),
      p384_spki_b64: self.p384_spki_b64.clone(),
      ml_dsa_87_pub_b64: self.ml_dsa_87_pub_b64.clone(),
    }
  }

  /// Canonical payload bytes signed by the outgoing trust anchor (before domain prefixing).
  pub fn canonical_signing_bytes(&self) -> Vec<u8> {
    format!(
      "{ROTATION_V2_DOMAIN_PREFIX}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
      self.version,
      self.role.as_str(),
      self.key_id.trim(),
      self.p384_spki_b64.trim(),
      self.ml_dsa_87_pub_b64.trim(),
      self.issued_at_unix,
      self.expires_at_unix,
    )
    .into_bytes()
  }
}

/// Maximum permitted file size for persisted `trust-key-rotation.json` (16 KiB).
const MAX_ROTATION_FILE_BYTES: u64 = 16 * 1024;

/// Typed failure reasons for Phase 3 remote key-rotation verification.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyRotationError {
  #[error("unsupported key rotation schema version {0}")]
  UnsupportedVersion(u32),
  #[error("invalid new public key hex (expected 64 hex chars representing an Ed25519 public key)")]
  InvalidNewPublicKey,
  #[error("invalid hybrid v2 new public key: {0}")]
  InvalidHybridNewKey(String),
  #[error("invalid outgoing trust anchor public key hex")]
  InvalidAnchorKey,
  #[error("new public key rejected by release policy (demo or placeholder key)")]
  DemoOrPlaceholderKeyRejected,
  #[error("invalid rotation validity window (issued_at >= expires_at)")]
  InvalidValidityWindow,
  #[error("key rotation payload is not yet valid (issued_at in future beyond clock skew)")]
  NotYetValid,
  #[error("key rotation payload has expired")]
  Expired,
  #[error("invalid Ed25519 signature encoding")]
  InvalidSignatureEncoding,
  #[error("key rotation payload is missing a valid outgoing anchor cross-signature")]
  MissingCrossSignature,
  #[error("key rotation signature verification failed under outgoing trust anchor")]
  SignatureVerificationFailed,
  #[error("hybrid v2 key rotation signature verification failed: {0}")]
  HybridSignatureVerificationFailed(String),
  #[error("failed to read key rotation file")]
  Io,
  #[error("invalid or unsafe key rotation payload file (symlink, oversized, or malformed JSON)")]
  InvalidPayload,
  #[error("key rotation payload rejected: older issued_at_unix than currently active rotation")]
  RollbackRejected,
}

#[derive(Debug, Clone)]
struct ActiveRotatedKey {
  public_key_hex: String,
  issued_at_unix: u64,
  expires_at_unix: i64,
}

static ROTATED_TRUST_ANCHOR: OnceLock<RwLock<Option<ActiveRotatedKey>>> = OnceLock::new();

fn rotated_slot() -> &'static RwLock<Option<ActiveRotatedKey>> {
  ROTATED_TRUST_ANCHOR.get_or_init(|| RwLock::new(None))
}

fn current_unix_secs() -> i64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn decode_ed25519_key(key_hex: &str) -> Option<VerifyingKey> {
  let trimmed = key_hex.trim();
  if !is_valid_hex_64(trimmed) {
    return None;
  }
  let bytes = hex::decode(trimmed).ok()?;
  let arr: [u8; 32] = bytes.try_into().ok()?;
  VerifyingKey::from_bytes(&arr).ok()
}

/// Verify a [`SignedKeyRotation`] against an explicit outgoing anchor key and
/// timestamp `now_unix`, returning the normalized lowercase 64-char hex new key.
pub fn verify_key_rotation_with_anchor(
  rotation: &SignedKeyRotation,
  outgoing_anchor_hex: &str,
  now_unix: i64,
  enforce_prod_policy: bool,
) -> Result<String, KeyRotationError> {
  if rotation.version != KEY_ROTATION_SCHEMA_VERSION {
    return Err(KeyRotationError::UnsupportedVersion(rotation.version));
  }

  let new_key_norm = rotation.new_public_key_hex.trim().to_ascii_lowercase();
  if decode_ed25519_key(&new_key_norm).is_none() {
    return Err(KeyRotationError::InvalidNewPublicKey);
  }
  if enforce_prod_policy && is_demo_or_placeholder_key(&new_key_norm) {
    return Err(KeyRotationError::DemoOrPlaceholderKeyRejected);
  }

  if rotation.issued_at_unix < 0 || rotation.issued_at_unix >= rotation.expires_at_unix {
    return Err(KeyRotationError::InvalidValidityWindow);
  }
  if now_unix.saturating_add(MAX_CLOCK_SKEW_SECS) < rotation.issued_at_unix {
    return Err(KeyRotationError::NotYetValid);
  }
  if now_unix >= rotation.expires_at_unix {
    return Err(KeyRotationError::Expired);
  }

  let anchor = decode_ed25519_key(outgoing_anchor_hex).ok_or(KeyRotationError::InvalidAnchorKey)?;
  let sig_bytes = hex::decode(rotation.signature_hex.trim())
    .map_err(|_| KeyRotationError::InvalidSignatureEncoding)?;
  let sig_arr: [u8; 64] = sig_bytes
    .try_into()
    .map_err(|_| KeyRotationError::InvalidSignatureEncoding)?;
  let signature = Signature::from_bytes(&sig_arr);

  let message = rotation.canonical_signing_bytes();
  anchor
    .verify_strict(&message, &signature)
    .map_err(|_| KeyRotationError::SignatureVerificationFailed)?;

  Ok(new_key_norm)
}

/// Verify `rotation` against the compiled-in outgoing trust anchor at the
/// current wall-clock time without modifying global state.
pub fn verify_signed_key_rotation(
  rotation: &SignedKeyRotation,
) -> Result<String, KeyRotationError> {
  verify_key_rotation_with_anchor(
    rotation,
    default_trusted_key_hex(),
    current_unix_secs(),
    !demo_keys_permitted(),
  )
}

/// Verify `rotation` against the compiled-in outgoing trust anchor and, if
/// valid, install it as the active process-wide rotated JFX trust anchor.
pub fn install_signed_key_rotation(
  rotation: &SignedKeyRotation,
) -> Result<String, KeyRotationError> {
  install_signed_key_rotation_at(rotation, default_trusted_key_hex(), current_unix_secs())
}

/// Testable entry point for installing a verified key rotation with an explicit
/// anchor and wall-clock timestamp.
///
/// Enforces monotonic `issued_at_unix` so an older unexpired rotation can never
/// downgrade or overwrite a newer active rotation.
pub fn install_signed_key_rotation_at(
  rotation: &SignedKeyRotation,
  outgoing_anchor_hex: &str,
  now_unix: i64,
) -> Result<String, KeyRotationError> {
  let verified_key = verify_key_rotation_with_anchor(
    rotation,
    outgoing_anchor_hex,
    now_unix,
    !demo_keys_permitted(),
  )?;
  let new_issued_at =
    u64::try_from(rotation.issued_at_unix).map_err(|_| KeyRotationError::InvalidValidityWindow)?;
  let mut guard = rotated_slot()
    .write()
    .unwrap_or_else(std::sync::PoisonError::into_inner);
  if let Some(current) = guard.as_ref()
    && new_issued_at < current.issued_at_unix
  {
    return Err(KeyRotationError::RollbackRejected);
  }
  *guard = Some(ActiveRotatedKey {
    public_key_hex: verified_key.clone(),
    issued_at_unix: new_issued_at,
    expires_at_unix: rotation.expires_at_unix,
  });
  drop(guard);
  Ok(verified_key)
}

/// Load and install a persisted Phase 3 signed key-rotation JSON file.
///
/// Verifies the payload's Ed25519 signature under the compiled-in outgoing
/// trust anchor before activating it. Returns `Ok(None)` if the file does not
/// exist.
pub fn load_and_install_rotation_file(
  path: &std::path::Path,
) -> Result<Option<String>, KeyRotationError> {
  load_and_install_rotation_file_at(path, default_trusted_key_hex(), current_unix_secs())
}

/// Testable entry point for [`load_and_install_rotation_file`].
///
/// Opens directly with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` on Unix and reads
/// via bounded `.take(MAX_ROTATION_FILE_BYTES + 1)` to eliminate symlink/size
/// TOCTOU races. Only `ErrorKind::NotFound` maps to `Ok(None)`;
/// all other I/O or JSON parse errors fail closed with [`KeyRotationError::Io`]
/// or [`KeyRotationError::InvalidPayload`].
pub fn load_and_install_rotation_file_at(
  path: &std::path::Path,
  outgoing_anchor_hex: &str,
  now_unix: i64,
) -> Result<Option<String>, KeyRotationError> {
  use std::io::Read;

  let mut opts = std::fs::OpenOptions::new();
  opts.read(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
  }
  #[cfg(not(unix))]
  {
    let meta = match std::fs::symlink_metadata(path) {
      Ok(m) => m,
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
      Err(_) => return Err(KeyRotationError::Io),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
      return Err(KeyRotationError::InvalidPayload);
    }
  }

  let file = match opts.open(path) {
    Ok(f) => f,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
    #[cfg(unix)]
    Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
      return Err(KeyRotationError::InvalidPayload);
    }
    Err(_) => return Err(KeyRotationError::Io),
  };

  let fd_meta = file.metadata().map_err(|_| KeyRotationError::Io)?;
  if !fd_meta.is_file() || fd_meta.len() > MAX_ROTATION_FILE_BYTES {
    return Err(KeyRotationError::InvalidPayload);
  }

  let mut buf = Vec::new();
  file
    .take(MAX_ROTATION_FILE_BYTES.saturating_add(1))
    .read_to_end(&mut buf)
    .map_err(|_| KeyRotationError::Io)?;
  if (buf.len() as u64) > MAX_ROTATION_FILE_BYTES {
    return Err(KeyRotationError::InvalidPayload);
  }
  let raw = String::from_utf8(buf).map_err(|_| KeyRotationError::InvalidPayload)?;
  let rotation: SignedKeyRotation =
    serde_json::from_str(&raw).map_err(|_| KeyRotationError::InvalidPayload)?;
  let key = install_signed_key_rotation_at(&rotation, outgoing_anchor_hex, now_unix)?;
  Ok(Some(key))
}

/// Verify a [`SignedKeyRotationV2`] against the outgoing v2 or v1 trust anchor.
///
/// Prefers `outgoing_v2_anchors` whenever non-empty (preventing v1 downgrade),
/// falling back to `outgoing_v1_anchor_hex` only during v1 -> v2 bootstrap.
pub fn verify_key_rotation_v2_with_anchors(
  rotation: &SignedKeyRotationV2,
  outgoing_v1_anchor_hex: Option<&str>,
  outgoing_v2_anchors: &[HybridPublicKeyV2],
  now_unix: i64,
  enforce_prod_policy: bool,
) -> Result<HybridPublicKeyV2, KeyRotationError> {
  if rotation.version != KEY_ROTATION_V2_SCHEMA_VERSION {
    return Err(KeyRotationError::UnsupportedVersion(rotation.version));
  }

  let new_key = rotation.to_hybrid_public_key();
  validate_hybrid_public_key_v2(&new_key)
    .map_err(|e| KeyRotationError::InvalidHybridNewKey(e.to_string()))?;
  if enforce_prod_policy && is_demo_or_placeholder_v2_key(&new_key) {
    return Err(KeyRotationError::DemoOrPlaceholderKeyRejected);
  }

  if rotation.issued_at_unix < 0 || rotation.issued_at_unix >= rotation.expires_at_unix {
    return Err(KeyRotationError::InvalidValidityWindow);
  }
  if now_unix.saturating_add(MAX_CLOCK_SKEW_SECS) < rotation.issued_at_unix {
    return Err(KeyRotationError::NotYetValid);
  }
  if now_unix >= rotation.expires_at_unix {
    return Err(KeyRotationError::Expired);
  }

  let canonical = rotation.canonical_signing_bytes();

  // Anti-downgrade: once v2 outgoing anchors exist for this role, require
  // hybrid v2 cross-signing (`signature_v2`) and never fall back to v1.
  if !outgoing_v2_anchors.is_empty() {
    let sig_v2 = rotation
      .signature_v2
      .as_ref()
      .ok_or(KeyRotationError::MissingCrossSignature)?;
    verify_hybrid_v2(
      HybridDomain::TrustRotation,
      &canonical,
      sig_v2,
      outgoing_v2_anchors,
    )
    .map_err(|e| KeyRotationError::HybridSignatureVerificationFailed(e.to_string()))?;
    return Ok(new_key);
  }

  let Some(v1_sig_hex) = rotation.signature_hex.as_deref() else {
    return Err(KeyRotationError::MissingCrossSignature);
  };
  let anchor_hex = outgoing_v1_anchor_hex.ok_or(KeyRotationError::InvalidAnchorKey)?;
  let anchor = decode_ed25519_key(anchor_hex).ok_or(KeyRotationError::InvalidAnchorKey)?;
  let sig_bytes =
    hex::decode(v1_sig_hex.trim()).map_err(|_| KeyRotationError::InvalidSignatureEncoding)?;
  let sig_arr: [u8; 64] = sig_bytes
    .try_into()
    .map_err(|_| KeyRotationError::InvalidSignatureEncoding)?;
  let signature = Signature::from_bytes(&sig_arr);
  let domain_input = build_hybrid_v2_signing_input(HybridDomain::TrustRotation, &canonical);
  anchor
    .verify_strict(&domain_input, &signature)
    .map_err(|_| KeyRotationError::SignatureVerificationFailed)?;

  Ok(new_key)
}

#[derive(Debug, Clone)]
struct ActiveRotatedV2Key {
  key: HybridPublicKeyV2,
  issued_at_unix: u64,
  expires_at_unix: i64,
}

static ROTATED_V2_ANCHORS: OnceLock<RwLock<BTreeMap<TrustRoleV2, ActiveRotatedV2Key>>> =
  OnceLock::new();

fn rotated_v2_slot() -> &'static RwLock<BTreeMap<TrustRoleV2, ActiveRotatedV2Key>> {
  ROTATED_V2_ANCHORS.get_or_init(|| RwLock::new(BTreeMap::new()))
}

/// Verify and install a [`SignedKeyRotationV2`] for `rotation.role` with
/// monotonic `issued_at_unix` anti-rollback enforcement.
pub fn install_signed_key_rotation_v2_at(
  rotation: &SignedKeyRotationV2,
  outgoing_v1_anchor_hex: Option<&str>,
  outgoing_v2_anchors: &[HybridPublicKeyV2],
  now_unix: i64,
) -> Result<HybridPublicKeyV2, KeyRotationError> {
  let verified_key = verify_key_rotation_v2_with_anchors(
    rotation,
    outgoing_v1_anchor_hex,
    outgoing_v2_anchors,
    now_unix,
    !demo_keys_permitted(),
  )?;
  let new_issued_at =
    u64::try_from(rotation.issued_at_unix).map_err(|_| KeyRotationError::InvalidValidityWindow)?;
  let mut guard = rotated_v2_slot()
    .write()
    .unwrap_or_else(std::sync::PoisonError::into_inner);
  if let Some(current) = guard.get(&rotation.role)
    && new_issued_at < current.issued_at_unix
  {
    return Err(KeyRotationError::RollbackRejected);
  }
  guard.insert(
    rotation.role,
    ActiveRotatedV2Key {
      key: verified_key.clone(),
      issued_at_unix: new_issued_at,
      expires_at_unix: rotation.expires_at_unix,
    },
  );
  drop(guard);
  Ok(verified_key)
}

/// Verify and install a [`SignedKeyRotationV2`] against the compiled-in trust
/// anchors at the current wall-clock time.
pub fn install_signed_key_rotation_v2(
  rotation: &SignedKeyRotationV2,
) -> Result<HybridPublicKeyV2, KeyRotationError> {
  let compiled_v2 = default_trusted_v2_keys(rotation.role);
  install_signed_key_rotation_v2_at(
    rotation,
    Some(default_trusted_key_hex()),
    compiled_v2,
    current_unix_secs(),
  )
}

/// Clear all active in-memory rotated v2 hybrid trust keys.
pub fn clear_rotated_v2_keys() {
  let mut guard = rotated_v2_slot()
    .write()
    .unwrap_or_else(std::sync::PoisonError::into_inner);
  guard.clear();
}

/// Resolve active trusted v2 hybrid public keys for `role`, combining any
/// non-expired rotated key with the compiled-in defaults and filtering out
/// demo/golden keys in release builds.
pub fn resolve_trusted_v2_keys(role: TrustRoleV2) -> Vec<HybridPublicKeyV2> {
  let now = current_unix_secs();
  let mut keys = Vec::new();
  if let Some(active) = rotated_v2_slot()
    .read()
    .unwrap_or_else(std::sync::PoisonError::into_inner)
    .get(&role)
    .filter(|entry| now < entry.expires_at_unix)
    .map(|entry| entry.key.clone())
    && (demo_keys_permitted() || !is_demo_or_placeholder_v2_key(&active))
  {
    keys.push(active);
  }

  for compiled in default_trusted_v2_keys(role) {
    if !demo_keys_permitted() && is_demo_or_placeholder_v2_key(compiled) {
      continue;
    }
    if !keys
      .iter()
      .any(|existing| existing.key_id == compiled.key_id)
    {
      keys.push(compiled.clone());
    }
  }
  keys
}

/// Clear any active rotated key (falls back to compiled-in default).
pub fn clear_rotated_key() {
  let mut guard = rotated_slot()
    .write()
    .unwrap_or_else(std::sync::PoisonError::into_inner);
  *guard = None;
}

fn active_rotated_key(now_unix: i64) -> Option<String> {
  let active = rotated_slot()
    .read()
    .unwrap_or_else(std::sync::PoisonError::into_inner)
    .clone()?;
  if now_unix >= active.expires_at_unix {
    return None;
  }
  Some(active.public_key_hex)
}

/// Compiled-in channel trust anchor, raw (may carry surrounding whitespace —
/// use [`default_trusted_key_hex`] for the trimmed value).
///
/// `build.rs` resolves the production anchor (first of: env
/// `JUSTFIXIT_BUILD_TRUSTED_KEY`, env `JUSTFIXIT_BUILD_TRUSTED_KEY_FILE`, the
/// committed `config/trust/jfx-production-public-key.hex`) and exports it as
/// `JUSTFIXIT_RESOLVED_TRUSTED_KEY`. Without one, the committed demo anchor
/// (`fixtures/minecraft-dsl/experimental/com.minecraft/DEMO_PUBLIC_KEY.hex`) is
/// baked in so dev/test builds verify demo-signed packages out of the box —
/// and `build.rs` refuses to produce a RELEASE build in that state.
const DEFAULT_TRUSTED_PUBLIC_KEY_HEX_RAW: &str = match option_env!("JUSTFIXIT_RESOLVED_TRUSTED_KEY")
{
  Some(key) => key,
  None => DEMO_TRUSTED_PUBLIC_KEY_HEX_RAW,
};

/// The committed demo anchor. Never a valid trust root for a release build.
const DEMO_TRUSTED_PUBLIC_KEY_HEX_RAW: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/DEMO_PUBLIC_KEY.hex"
);

/// The committed fixture dev public key (`fixtures/dev-trusted-pubkey.hex`).
/// Never a valid trust root for a release build (#189).
const DEV_FIXTURE_PUBLIC_KEY_HEX_RAW: &str =
  include_str!("../../../../../fixtures/dev-trusted-pubkey.hex");

/// Historical retired dev fixture public keys (always rejected in release builds
/// even after dev fixture key rotation).
const RETIRED_DEV_FIXTURE_PUBLIC_KEYS: &[&str] = &[
  "2e2995f974ae60c1ab0250e8ef8598aabd2c1293c7ed88ed8515c5a5fd092383",
  "72f8a0433dbc8c6603d87b3bc85fcc38fb1fba1dc76d9ab944ca77dc3a30dc00",
  "e15313af7da27bdb32b05cc11fb125c0c4380878541bacb942509b7e6791bfa5",
  "b3d3c0a91c008ea2ade8bd81844e89b58df69ba5e64c656d803c51b1eb1170a7",
  "23515ed0e6361dc8f30259d50ae6818534a6f1166f92fdb91b7d7db7b1a50c85",
  "68cdbbbb03cbfa106280766b1be667b65ba845d01c8a42b9901a34d00048f9f4",
];

/// Return `true` for keys that must never verify anything in a release build.
///
/// Matches the committed demo anchor, the committed `fixtures/dev-trusted-pubkey.hex`
/// key (plus any retired dev keys), and degenerate placeholders (a single repeated
/// hex digit such as all-zeros).
pub fn is_demo_or_placeholder_key(key_hex: &str) -> bool {
  let key = key_hex.trim().to_ascii_lowercase();
  if key == DEMO_TRUSTED_PUBLIC_KEY_HEX_RAW.trim().to_ascii_lowercase()
    || key == DEV_FIXTURE_PUBLIC_KEY_HEX_RAW.trim().to_ascii_lowercase()
    || RETIRED_DEV_FIXTURE_PUBLIC_KEYS.contains(&key.as_str())
  {
    return true;
  }
  let mut chars = key.chars();
  match chars.next() {
    Some(first) => chars.all(|c| c == first),
    None => true,
  }
}

/// Whether this binary may trust demo/placeholder keys: always in debug/test
/// builds; in release builds only when `build.rs` was given the explicit local
/// QA opt-in (`JUSTFIXIT_ALLOW_DEMO_TRUST_ANCHOR=1`).
const fn demo_keys_permitted() -> bool {
  cfg!(debug_assertions) || cfg!(jfx_demo_anchor_allowed)
}

/// Apply the release-build demo-key policy to a resolved key.
fn enforce_release_policy(key: String) -> Option<String> {
  if !demo_keys_permitted() && is_demo_or_placeholder_key(&key) {
    static WARNED: std::sync::Once = std::sync::Once::new();
    WARNED.call_once(|| {
      tracing::warn!(
        "JFX trust anchor is the demo/placeholder key; release builds refuse it — \
         no certified fix will verify until a production key is configured"
      );
    });
    return None;
  }
  Some(key)
}

/// Length of `bytes` after dropping trailing `\n`/`\r` bytes (const-evaluable
/// — the fixture file, like most text files, ends with a trailing newline).
const fn trimmed_end_len(bytes: &[u8]) -> usize {
  let mut len = bytes.len();
  while len > 0 && (bytes[len - 1] == b'\n' || bytes[len - 1] == b'\r') {
    len -= 1;
  }
  len
}

/// Returns `true` iff `s`, after trimming a single trailing newline/carriage
/// return, is exactly 64 ASCII hex characters (a 32-byte Ed25519 public key
/// encoded as hex). Const-evaluable so it can gate a compile-time assertion
/// on [`DEFAULT_TRUSTED_PUBLIC_KEY_HEX_RAW`] below.
const fn is_valid_hex_64(s: &str) -> bool {
  let bytes = s.as_bytes();
  let len = trimmed_end_len(bytes);
  if len != 64 {
    return false;
  }
  let mut i = 0;
  while i < len {
    if !bytes[i].is_ascii_hexdigit() {
      return false;
    }
    i += 1;
  }
  true
}

/// Compile-time guarantee: the compiled-in trust anchor (the key `build.rs`
/// resolved, or the demo fixture when it resolved none) is exactly a
/// 64-char hex string once a trailing newline is trimmed. A malformed value —
/// wrong length, non-hex characters, CI injecting garbage, a corrupted
/// fixture — fails `cargo build` outright instead of silently compiling into
/// a binary that fail-closed-rejects every JFX package for the whole channel.
const _: () = assert!(
  is_valid_hex_64(DEFAULT_TRUSTED_PUBLIC_KEY_HEX_RAW),
  "compiled-in JFX trust anchor must be exactly 64 ASCII hex chars (32-byte \
   Ed25519 key, after trimming a trailing newline) — check \
   JUSTFIXIT_BUILD_TRUSTED_KEY[_FILE], config/trust/, or the demo fixture"
);

/// The compiled-in trust anchor, trimmed to the bare 64-char hex value.
pub fn default_trusted_key_hex() -> &'static str {
  DEFAULT_TRUSTED_PUBLIC_KEY_HEX_RAW.trim()
}

/// Resolve the trusted Ed25519 public key (64-char hex) for JFX signature
/// verification.
///
/// Precedence:
/// - In **debug/test builds**:
///   1. Paired self-hosted dev opt-in (`JUSTFIXIT_SELF_HOSTED_CATALOG_URL` +
///      `JUSTFIXIT_SELF_HOSTED_PUBLIC_KEY`). **Fail-closed:** if either variable
///      is set alone or malformed, logs an error and returns `None` (never falls
///      back to the compiled-in anchor).
///   2. [`TRUSTED_KEY_ENV_VAR`] (trimmed, non-empty).
///   3. Verified non-expired Phase 3 [`SignedKeyRotation`] endorsed by the
///      outgoing compiled-in anchor.
///   4. Compiled-in channel default.
/// - In **release builds**:
///   - Unprivileged process environment variables (`JUSTFIXIT_SELF_HOSTED_*` and
///     `JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX`) are **NEVER** trusted to replace the
///     compiled-in trust anchor. Release self-hosted trust anchors are configured
///     exclusively via the root/admin-owned, ACL-validated system
///     `catalog-policy.json` (loaded by `justfixit-agent`).
///   - Only a verified Phase 3 rotation endorsed by the outgoing anchor or the
///     compiled-in production trust anchor is returned here.
///
/// Returns `None` if every permitted source is absent/blank or rejected by
/// release policy (or if self-hosted dev env vars are malformed in debug/test).
///
/// This resolves the *key value* only — the algorithm (Ed25519) is fixed and
/// never selected from package data.
pub fn resolve_trusted_key() -> Option<String> {
  #[cfg(any(debug_assertions, test))]
  {
    match resolve_self_hosted_catalog_config() {
      Ok(Some(cfg)) => return Some(cfg.public_key_hex),
      Ok(None) => {}
      Err(e) => {
        tracing::error!(
          error = %e,
          "invalid self-hosted catalog configuration; refusing trust-anchor fallback"
        );
        return None;
      }
    }

    if let Ok(value) = std::env::var(TRUSTED_KEY_ENV_VAR) {
      let value = value.trim();
      if !value.is_empty() {
        return enforce_release_policy(value.to_string());
      }
    }
  }
  #[cfg(not(any(debug_assertions, test)))]
  {
    if std::env::var_os(SELF_HOSTED_CATALOG_URL_ENV_VAR).is_some()
      || std::env::var_os(SELF_HOSTED_PUBLIC_KEY_ENV_VAR).is_some()
    {
      static WARNED_SELF_HOSTED_ENV: std::sync::Once = std::sync::Once::new();
      WARNED_SELF_HOSTED_ENV.call_once(|| {
        tracing::error!(
          url_env = SELF_HOSTED_CATALOG_URL_ENV_VAR,
          key_env = SELF_HOSTED_PUBLIC_KEY_ENV_VAR,
          "ignoring unprivileged self-hosted environment variables in release build; configure self_hosted_catalog_url and self_hosted_public_key in administrator-owned catalog-policy.json"
        );
      });
    }
    if std::env::var_os(TRUSTED_KEY_ENV_VAR).is_some() {
      static WARNED_ENV: std::sync::Once = std::sync::Once::new();
      WARNED_ENV.call_once(|| {
        tracing::warn!(
          env_var = TRUSTED_KEY_ENV_VAR,
          "ignoring runtime JFX trust-anchor env override in release build"
        );
      });
    }
  }

  // Phase 3: consult verified non-expired signed remote key rotation endorsed
  // by the outgoing compiled-in anchor.
  if let Some(rotated) = active_rotated_key(current_unix_secs()) {
    if let Some(accepted) = enforce_release_policy(rotated) {
      return Some(accepted);
    }
  }

  let default = default_trusted_key_hex();
  if default.is_empty() {
    None
  } else {
    enforce_release_policy(default.to_string())
  }
}

#[cfg(test)]
// Locally allow `unsafe` (workspace denies it): `std::env::set_var`/`remove_var`
// are `unsafe` in edition 2024. Mutation is test-only and serialized by ENV_LOCK.
#[allow(unsafe_code)]
mod tests {
  use super::*;
  use std::sync::Mutex;

  /// Serializes the env-mutating tests in this module — `std::env::set_var` /
  /// `remove_var` are process-global and would otherwise race under the
  /// parallel test harness.
  static ENV_LOCK: Mutex<()> = Mutex::new(());

  fn lock_env() -> std::sync::MutexGuard<'static, ()> {
    ENV_LOCK
      .lock()
      .unwrap_or_else(std::sync::PoisonError::into_inner)
  }

  #[test]
  fn compiled_default_is_a_valid_32_byte_hex_key() {
    let key = default_trusted_key_hex();
    assert_eq!(key.len(), 64, "trust anchor must be 32-byte hex (64 chars)");
    assert!(
      key.chars().all(|c| c.is_ascii_hexdigit()),
      "trust anchor must be pure hex, got: {key}"
    );
  }

  #[test]
  fn resolver_returns_compiled_default_when_env_unset() {
    let _guard = lock_env();
    // SAFETY: env mutation is serialized by ENV_LOCK and confined to tests.
    unsafe { std::env::remove_var(TRUSTED_KEY_ENV_VAR) };
    assert_eq!(
      resolve_trusted_key().as_deref(),
      Some(default_trusted_key_hex()),
      "with no env override the compiled-in default must win (fresh-install path)"
    );
  }

  #[test]
  fn resolver_env_override_wins_over_compiled_default() {
    let _guard = lock_env();
    let override_key = "ab".repeat(32);
    assert_ne!(override_key, default_trusted_key_hex());
    // SAFETY: env mutation is serialized by ENV_LOCK and confined to tests.
    unsafe { std::env::set_var(TRUSTED_KEY_ENV_VAR, format!("  {override_key}\n")) };
    let resolved = resolve_trusted_key();
    unsafe { std::env::remove_var(TRUSTED_KEY_ENV_VAR) };
    assert_eq!(
      resolved.as_deref(),
      Some(override_key.as_str()),
      "env override must take precedence (and be trimmed)"
    );
  }

  #[test]
  fn resolver_blank_env_falls_back_to_compiled_default() {
    let _guard = lock_env();
    // SAFETY: env mutation is serialized by ENV_LOCK and confined to tests.
    unsafe { std::env::set_var(TRUSTED_KEY_ENV_VAR, "   ") };
    let resolved = resolve_trusted_key();
    unsafe { std::env::remove_var(TRUSTED_KEY_ENV_VAR) };
    assert_eq!(
      resolved.as_deref(),
      Some(default_trusted_key_hex()),
      "a blank env value counts as unset"
    );
  }

  #[test]
  fn compiled_default_matches_committed_demo_anchor_when_not_injected() {
    // When build.rs resolves no production key, the default must be
    // exactly the committed demo anchor (rotation = edit that one file).
    if option_env!("JUSTFIXIT_RESOLVED_TRUSTED_KEY").is_none() {
      let committed = include_str!(
        "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/DEMO_PUBLIC_KEY.hex"
      );
      assert_eq!(default_trusted_key_hex(), committed.trim());
    }
  }

  #[test]
  fn demo_and_placeholder_keys_are_recognised() {
    assert!(is_demo_or_placeholder_key(DEMO_TRUSTED_PUBLIC_KEY_HEX_RAW));
    assert!(is_demo_or_placeholder_key(
      &DEMO_TRUSTED_PUBLIC_KEY_HEX_RAW.to_uppercase()
    ));
    assert!(is_demo_or_placeholder_key(DEV_FIXTURE_PUBLIC_KEY_HEX_RAW));
    assert!(is_demo_or_placeholder_key(
      &DEV_FIXTURE_PUBLIC_KEY_HEX_RAW.to_uppercase()
    ));
    for retired in RETIRED_DEV_FIXTURE_PUBLIC_KEYS {
      assert!(is_demo_or_placeholder_key(retired));
      assert!(is_demo_or_placeholder_key(&retired.to_uppercase()));
    }
    assert!(is_demo_or_placeholder_key(&"0".repeat(64)));
    assert!(is_demo_or_placeholder_key(""));
    assert!(!is_demo_or_placeholder_key(&"ab".repeat(32)));
  }

  #[test]
  fn debug_builds_still_accept_the_demo_anchor() {
    // Tests run with debug_assertions; the release refusal is exercised by
    // build.rs (compile-time) and `enforce_release_policy` (runtime).
    assert!(demo_keys_permitted());
    assert_eq!(
      enforce_release_policy(DEMO_TRUSTED_PUBLIC_KEY_HEX_RAW.trim().to_string()).as_deref(),
      Some(DEMO_TRUSTED_PUBLIC_KEY_HEX_RAW.trim())
    );
  }

  fn sign_rotation(
    outgoing_secret: &ed25519_dalek::SigningKey,
    new_pubkey_hex: &str,
    issued_at_unix: i64,
    expires_at_unix: i64,
  ) -> SignedKeyRotation {
    use ed25519_dalek::Signer;
    let mut payload = SignedKeyRotation {
      version: KEY_ROTATION_SCHEMA_VERSION,
      new_public_key_hex: new_pubkey_hex.to_string(),
      issued_at_unix,
      expires_at_unix,
      signature_hex: String::new(),
    };
    let sig = outgoing_secret.sign(&payload.canonical_signing_bytes());
    payload.signature_hex = hex::encode(sig.to_bytes());
    payload
  }

  #[test]
  fn phase3_valid_signed_rotation_supersedes_compiled_default_and_respects_env() {
    let _guard = lock_env();
    clear_rotated_key();
    unsafe { std::env::remove_var(TRUSTED_KEY_ENV_VAR) };

    let outgoing = ed25519_dalek::SigningKey::from_bytes(&[0x11u8; 32]);
    let outgoing_hex = hex::encode(outgoing.verifying_key().to_bytes());
    let next = ed25519_dalek::SigningKey::from_bytes(&[0x22u8; 32]);
    let next_hex = hex::encode(next.verifying_key().to_bytes());

    let now = current_unix_secs();
    let payload = sign_rotation(&outgoing, &next_hex, now - 60, now + 3600);
    let installed = install_signed_key_rotation_at(&payload, &outgoing_hex, now).unwrap();
    assert_eq!(installed, next_hex);

    // Rotated key wins over compiled default when env is unset
    assert_eq!(resolve_trusted_key().as_deref(), Some(next_hex.as_str()));

    // Env override (in debug/test) still takes highest precedence
    let env_key = "cd".repeat(32);
    unsafe { std::env::set_var(TRUSTED_KEY_ENV_VAR, &env_key) };
    assert_eq!(resolve_trusted_key().as_deref(), Some(env_key.as_str()));
    unsafe { std::env::remove_var(TRUSTED_KEY_ENV_VAR) };

    clear_rotated_key();
    assert_eq!(
      resolve_trusted_key().as_deref(),
      Some(default_trusted_key_hex())
    );
  }

  #[test]
  fn phase3_rotation_rejects_forged_signature_and_rogue_self_signed_key() {
    let outgoing = ed25519_dalek::SigningKey::from_bytes(&[0x33u8; 32]);
    let outgoing_hex = hex::encode(outgoing.verifying_key().to_bytes());
    let rogue = ed25519_dalek::SigningKey::from_bytes(&[0x44u8; 32]);
    let rogue_hex = hex::encode(rogue.verifying_key().to_bytes());

    // Self-signed by attacker's rogue key instead of outgoing anchor -> MUST FAIL
    let self_signed = sign_rotation(&rogue, &rogue_hex, 1_700_000_000, 1_700_003_600);
    assert_eq!(
      verify_key_rotation_with_anchor(&self_signed, &outgoing_hex, 1_700_000_100, true),
      Err(KeyRotationError::SignatureVerificationFailed)
    );

    // Tampered expiry after signing -> MUST FAIL
    let mut tampered = sign_rotation(&outgoing, &rogue_hex, 1_700_000_000, 1_700_003_600);
    tampered.expires_at_unix += 86400;
    assert_eq!(
      verify_key_rotation_with_anchor(&tampered, &outgoing_hex, 1_700_000_100, true),
      Err(KeyRotationError::SignatureVerificationFailed)
    );
  }

  #[test]
  fn phase3_rotation_rejects_expired_future_and_demo_keys_in_prod_mode() {
    let outgoing = ed25519_dalek::SigningKey::from_bytes(&[0x55u8; 32]);
    let outgoing_hex = hex::encode(outgoing.verifying_key().to_bytes());
    let next = ed25519_dalek::SigningKey::from_bytes(&[0x66u8; 32]);
    let next_hex = hex::encode(next.verifying_key().to_bytes());

    let expired = sign_rotation(&outgoing, &next_hex, 1_700_000_000, 1_700_001_000);
    assert_eq!(
      verify_key_rotation_with_anchor(&expired, &outgoing_hex, 1_700_001_001, true),
      Err(KeyRotationError::Expired)
    );

    let future = sign_rotation(&outgoing, &next_hex, 1_700_010_000, 1_700_020_000);
    assert_eq!(
      verify_key_rotation_with_anchor(&future, &outgoing_hex, 1_700_000_000, true),
      Err(KeyRotationError::NotYetValid)
    );

    let demo_rotation = sign_rotation(
      &outgoing,
      DEMO_TRUSTED_PUBLIC_KEY_HEX_RAW.trim(),
      1_700_000_000,
      1_700_003_600,
    );
    assert_eq!(
      verify_key_rotation_with_anchor(&demo_rotation, &outgoing_hex, 1_700_000_100, true),
      Err(KeyRotationError::DemoOrPlaceholderKeyRejected)
    );
  }

  #[test]
  fn phase3_rotation_file_roundtrip_verifies_and_installs() {
    let _guard = lock_env();
    clear_rotated_key();
    let dir = tempfile::tempdir().unwrap();
    let rot_path = dir.path().join("trust-key-rotation.json");

    // Missing file -> Ok(None)
    assert_eq!(
      load_and_install_rotation_file_at(&rot_path, default_trusted_key_hex(), 1_700_000_100)
        .unwrap(),
      None
    );

    let outgoing = ed25519_dalek::SigningKey::from_bytes(&[0x71u8; 32]);
    let outgoing_hex = hex::encode(outgoing.verifying_key().to_bytes());
    let next = ed25519_dalek::SigningKey::from_bytes(&[0x72u8; 32]);
    let next_hex = hex::encode(next.verifying_key().to_bytes());
    let now = current_unix_secs();
    let payload = sign_rotation(&outgoing, &next_hex, now - 60, now + 3600);
    std::fs::write(&rot_path, serde_json::to_string(&payload).unwrap()).unwrap();

    let installed = load_and_install_rotation_file_at(&rot_path, &outgoing_hex, now).unwrap();
    assert_eq!(installed.as_deref(), Some(next_hex.as_str()));
    clear_rotated_key();
  }

  #[test]
  fn phase3_rotation_rejects_older_issued_at_unix_rollback() {
    let _guard = lock_env();
    clear_rotated_key();
    unsafe { std::env::remove_var(TRUSTED_KEY_ENV_VAR) };

    let outgoing = ed25519_dalek::SigningKey::from_bytes(&[0x81u8; 32]);
    let outgoing_hex = hex::encode(outgoing.verifying_key().to_bytes());
    let key_v1 = ed25519_dalek::SigningKey::from_bytes(&[0x82u8; 32]);
    let key_v1_hex = hex::encode(key_v1.verifying_key().to_bytes());
    let key_v2 = ed25519_dalek::SigningKey::from_bytes(&[0x83u8; 32]);
    let key_v2_hex = hex::encode(key_v2.verifying_key().to_bytes());

    let now = current_unix_secs();
    let newer = sign_rotation(&outgoing, &key_v2_hex, now - 60, now + 7200);
    let older = sign_rotation(&outgoing, &key_v1_hex, now - 3600, now + 7200);

    // Install newer rotation first
    assert_eq!(
      install_signed_key_rotation_at(&newer, &outgoing_hex, now).unwrap(),
      key_v2_hex
    );

    // Older unexpired rotation MUST be rejected (monotonic issued_at_unix)
    assert_eq!(
      install_signed_key_rotation_at(&older, &outgoing_hex, now),
      Err(KeyRotationError::RollbackRejected)
    );
    assert_eq!(
      resolve_trusted_key().as_deref(),
      Some(key_v2_hex.as_str()),
      "active rotated key must remain key_v2 after rejected rollback"
    );

    // Same-timestamp re-install (idempotent reload) succeeds
    assert_eq!(
      install_signed_key_rotation_at(&newer, &outgoing_hex, now).unwrap(),
      key_v2_hex
    );

    clear_rotated_key();
  }

  #[cfg(unix)]
  #[test]
  fn phase3_rotation_file_rejects_symlink_and_oversized_payload() {
    use std::os::unix::fs::symlink;

    let _guard = lock_env();
    clear_rotated_key();
    let dir = tempfile::tempdir().unwrap();

    let outgoing = ed25519_dalek::SigningKey::from_bytes(&[0x91u8; 32]);
    let outgoing_hex = hex::encode(outgoing.verifying_key().to_bytes());
    let next = ed25519_dalek::SigningKey::from_bytes(&[0x92u8; 32]);
    let next_hex = hex::encode(next.verifying_key().to_bytes());
    let now = current_unix_secs();

    let real_file = dir.path().join("real.json");
    let payload = sign_rotation(&outgoing, &next_hex, now - 60, now + 3600);
    std::fs::write(&real_file, serde_json::to_string(&payload).unwrap()).unwrap();

    let link_file = dir.path().join("link.json");
    symlink(&real_file, &link_file).unwrap();
    assert_eq!(
      load_and_install_rotation_file_at(&link_file, &outgoing_hex, now),
      Err(KeyRotationError::InvalidPayload)
    );

    let big_file = dir.path().join("oversized.json");
    let oversized_len = usize::try_from(MAX_ROTATION_FILE_BYTES).unwrap() + 64;
    std::fs::write(&big_file, vec![b' '; oversized_len]).unwrap();
    assert_eq!(
      load_and_install_rotation_file_at(&big_file, &outgoing_hex, now),
      Err(KeyRotationError::InvalidPayload)
    );
    clear_rotated_key();
  }

  #[test]
  fn self_hosted_config_accepts_paired_https_and_normalizes_catalog_suffix() {
    let key = ed25519_dalek::SigningKey::from_bytes(&[0x42u8; 32]);
    let pk_hex = hex::encode(key.verifying_key().to_bytes());
    let pk_upper = pk_hex.to_uppercase();

    let cfg = validate_self_hosted_catalog_config_with_policy(
      Some("  https://ce.Corp.Example.com:8443/sub/catalog.json  "),
      Some(&format!("  {pk_upper}\n")),
      false,
      true,
    )
    .unwrap()
    .expect("paired config must resolve");
    assert_eq!(cfg.catalog_url, "https://ce.corp.example.com:8443/sub");
    assert_eq!(cfg.public_key_hex, pk_hex);
  }

  #[test]
  fn self_hosted_config_enforces_https_only_in_release_and_loopback_http_in_dev() {
    let key = ed25519_dalek::SigningKey::from_bytes(&[0x43u8; 32]);
    let pk_hex = hex::encode(key.verifying_key().to_bytes());

    // Release rejects plaintext HTTP even on loopback
    assert!(matches!(
      validate_self_hosted_catalog_config_with_policy(
        Some("http://127.0.0.1:8080"),
        Some(&pk_hex),
        false,
        true
      ),
      Err(SelfHostedCatalogError::InvalidCatalogUrl(_))
    ));
    assert!(matches!(
      validate_self_hosted_catalog_config_with_policy(
        Some("http://localhost:8080/catalog.json"),
        Some(&pk_hex),
        false,
        true
      ),
      Err(SelfHostedCatalogError::InvalidCatalogUrl(_))
    ));

    // Dev/test accepts loopback HTTP
    let dev_local = validate_self_hosted_catalog_config_with_policy(
      Some("http://127.0.0.1:8080/catalog.json"),
      Some(&pk_hex),
      true,
      false,
    )
    .unwrap()
    .unwrap();
    assert_eq!(dev_local.catalog_url, "http://127.0.0.1:8080");

    let dev_localhost = validate_self_hosted_catalog_config_with_policy(
      Some("http://localhost:9000/"),
      Some(&pk_hex),
      true,
      false,
    )
    .unwrap()
    .unwrap();
    assert_eq!(dev_localhost.catalog_url, "http://localhost:9000");

    // Non-loopback HTTP is rejected even in dev/test
    assert!(matches!(
      validate_self_hosted_catalog_config_with_policy(
        Some("http://ce.example.com"),
        Some(&pk_hex),
        true,
        false
      ),
      Err(SelfHostedCatalogError::InvalidCatalogUrl(_))
    ));

    // Userinfo/credentials in URL are always rejected
    assert!(matches!(
      validate_self_hosted_catalog_config_with_policy(
        Some("https://user:pass@ce.example.com"),
        Some(&pk_hex),
        true,
        false
      ),
      Err(SelfHostedCatalogError::InvalidCatalogUrl(_))
    ));
  }

  #[test]
  fn self_hosted_config_fails_closed_when_half_configured_or_malformed() {
    let key = ed25519_dalek::SigningKey::from_bytes(&[0x44u8; 32]);
    let pk_hex = hex::encode(key.verifying_key().to_bytes());

    // Both unset -> Ok(None) (official mode)
    assert_eq!(
      validate_self_hosted_catalog_config_with_policy(None, None, false, true).unwrap(),
      None
    );

    // URL set without public key -> MissingPublicKey
    assert_eq!(
      validate_self_hosted_catalog_config_with_policy(
        Some("https://ce.example.com"),
        None,
        false,
        true
      ),
      Err(SelfHostedCatalogError::MissingPublicKey)
    );

    // Public key set without URL -> MissingCatalogUrl
    assert_eq!(
      validate_self_hosted_catalog_config_with_policy(None, Some(&pk_hex), false, true),
      Err(SelfHostedCatalogError::MissingCatalogUrl)
    );

    // Empty key when URL set -> InvalidPublicKey (e.g. failed $(cat missing))
    assert!(matches!(
      validate_self_hosted_catalog_config_with_policy(
        Some("https://ce.example.com"),
        Some(""),
        false,
        true
      ),
      Err(SelfHostedCatalogError::InvalidPublicKey(_))
    ));

    // Malformed key (not 64 hex) -> InvalidPublicKey
    assert!(matches!(
      validate_self_hosted_catalog_config_with_policy(
        Some("https://ce.example.com"),
        Some("not-hex"),
        false,
        true
      ),
      Err(SelfHostedCatalogError::InvalidPublicKey(_))
    ));

    // Demo key rejected when reject_demo_keys=true (release policy)
    assert!(matches!(
      validate_self_hosted_catalog_config_with_policy(
        Some("https://ce.example.com"),
        Some(DEMO_TRUSTED_PUBLIC_KEY_HEX_RAW.trim()),
        false,
        true
      ),
      Err(SelfHostedCatalogError::InvalidPublicKey(_))
    ));
  }

  #[test]
  fn resolve_trusted_key_pins_self_hosted_key_and_fails_closed_when_incomplete() {
    let _guard = lock_env();
    clear_rotated_key();
    // SAFETY: env mutation is serialized by ENV_LOCK and confined to tests.
    unsafe {
      std::env::remove_var(TRUSTED_KEY_ENV_VAR);
      std::env::remove_var(SELF_HOSTED_CATALOG_URL_ENV_VAR);
      std::env::remove_var(SELF_HOSTED_PUBLIC_KEY_ENV_VAR);
    }

    let sh_key = ed25519_dalek::SigningKey::from_bytes(&[0x51u8; 32]);
    let sh_pk_hex = hex::encode(sh_key.verifying_key().to_bytes());

    // 1. Both set and valid -> resolves exclusively to self-hosted key
    unsafe {
      std::env::set_var(SELF_HOSTED_CATALOG_URL_ENV_VAR, "https://ce.example.com");
      std::env::set_var(SELF_HOSTED_PUBLIC_KEY_ENV_VAR, &sh_pk_hex);
    }
    assert_eq!(resolve_trusted_key().as_deref(), Some(sh_pk_hex.as_str()));

    // 2. Only URL set -> fails closed (None, NEVER falls back to compiled default)
    unsafe {
      std::env::remove_var(SELF_HOSTED_PUBLIC_KEY_ENV_VAR);
    }
    assert_eq!(resolve_trusted_key(), None);

    // 3. Only public key set -> fails closed (None)
    unsafe {
      std::env::remove_var(SELF_HOSTED_CATALOG_URL_ENV_VAR);
      std::env::set_var(SELF_HOSTED_PUBLIC_KEY_ENV_VAR, &sh_pk_hex);
    }
    assert_eq!(resolve_trusted_key(), None);

    // 4. Clean up -> official compiled default resumes
    unsafe {
      std::env::remove_var(SELF_HOSTED_CATALOG_URL_ENV_VAR);
      std::env::remove_var(SELF_HOSTED_PUBLIC_KEY_ENV_VAR);
    }
    assert_eq!(
      resolve_trusted_key().as_deref(),
      Some(default_trusted_key_hex())
    );
  }

  fn make_test_v2_bundle_json(
    status: &str,
    keys_by_role: &[(&str, Vec<HybridPublicKeyV2>)],
  ) -> String {
    let mut roles = serde_json::Map::new();
    for (role, keys) in keys_by_role {
      roles.insert((*role).to_string(), serde_json::to_value(keys).unwrap());
    }
    serde_json::json!({
      "schema_version": 2,
      "status": status,
      "roles": roles,
    })
    .to_string()
  }

  #[test]
  fn compiled_v2_anchors_parse_all_seven_roles() {
    let anchors = compiled_trusted_v2_anchors();
    assert_eq!(anchors.schema_version, 2);
    for role in TrustRoleV2::ALL {
      let keys = default_trusted_v2_keys(role);
      if anchors.status == TrustAnchorV2Status::Production {
        assert_ne!(keys, []);
      }
    }
  }

  #[test]
  fn v2_trust_anchors_reject_golden_vector_and_placeholder_keys_in_release_policy() {
    #[derive(Deserialize)]
    struct GoldenV2 {
      public_key: HybridPublicKeyV2,
    }
    #[derive(Deserialize)]
    struct SecurityPolicyGolden {
      v2_public_key: HybridPublicKeyV2,
    }
    let golden_v2: GoldenV2 = serde_json::from_str(GOLDEN_V2_VECTORS_RAW).unwrap();
    let sp_golden: SecurityPolicyGolden = serde_json::from_str(SECURITY_POLICY_GOLDEN_RAW).unwrap();

    assert!(is_demo_or_placeholder_v2_key(&golden_v2.public_key));
    assert!(is_demo_or_placeholder_v2_key(&sp_golden.v2_public_key));

    let fresh_keys: Vec<_> = TrustRoleV2::ALL
      .iter()
      .map(|role| {
        (
          role.as_str(),
          vec![
            crate::hybrid_v2::HybridKeyPairV2::generate(&format!("prod-{}-2026", role.as_str()))
              .unwrap()
              .public_key()
              .clone(),
          ],
        )
      })
      .collect();
    assert!(!is_demo_or_placeholder_v2_key(&fresh_keys[0].1[0]));

    let valid_json = make_test_v2_bundle_json("production", &fresh_keys);
    let parsed = parse_and_validate_v2_trust_anchors(&valid_json, true)
      .expect("fresh production keys across all 7 roles must pass");
    assert_eq!(parsed.status, TrustAnchorV2Status::Production);

    // Golden-vector key from hybrid-v2-golden-vectors.json MUST fail release policy
    let mut with_golden = fresh_keys.clone();
    with_golden[0].1 = vec![golden_v2.public_key];
    let err_golden = parse_and_validate_v2_trust_anchors(
      &make_test_v2_bundle_json("production", &with_golden),
      true,
    )
    .unwrap_err();
    assert!(matches!(
      err_golden,
      TrustAnchorV2Error::DemoOrGoldenKeyRejected {
        role: TrustRoleV2::FixPackagesPlatform,
        ..
      }
    ));

    // Golden-vector key from security-policy-golden-vector.json MUST fail release policy
    let mut with_sp_golden = fresh_keys;
    with_sp_golden[5].1 = vec![sp_golden.v2_public_key];
    let err_sp = parse_and_validate_v2_trust_anchors(
      &make_test_v2_bundle_json("production", &with_sp_golden),
      true,
    )
    .unwrap_err();
    assert!(matches!(
      err_sp,
      TrustAnchorV2Error::DemoOrGoldenKeyRejected {
        role: TrustRoleV2::SecurityPolicy,
        ..
      }
    ));

    // Degenerate repeated-byte payload is recognized as placeholder
    let mut zero_spki = vec![0u8; crate::hybrid_v2::P384_SPKI_DER_BYTES];
    zero_spki[..crate::hybrid_v2::P384_SPKI_PREFIX.len()]
      .copy_from_slice(&crate::hybrid_v2::P384_SPKI_PREFIX);
    zero_spki[crate::hybrid_v2::P384_SPKI_PREFIX.len()] = 0x04;
    let degenerate = HybridPublicKeyV2 {
      key_id: "degenerate-key".into(),
      p384_spki_b64: BASE64_STD.encode(zero_spki),
      ml_dsa_87_pub_b64: BASE64_STD.encode(vec![0u8; crate::hybrid_v2::ML_DSA_87_PUBLIC_KEY_BYTES]),
    };
    assert!(is_demo_or_placeholder_v2_key(&degenerate));
  }

  #[test]
  fn v2_trust_anchors_reject_vendor_platform_overlap_duplicates_and_missing_roles() {
    let mut fresh_keys: Vec<_> = TrustRoleV2::ALL
      .iter()
      .map(|role| {
        (
          role.as_str(),
          vec![
            crate::hybrid_v2::HybridKeyPairV2::generate(&format!("prod-{}-2026", role.as_str()))
              .unwrap()
              .public_key()
              .clone(),
          ],
        )
      })
      .collect();

    // 1. vendor == platform key overlap -> rejected
    let shared_key = fresh_keys[0].1[0].clone();
    fresh_keys[1].1 = vec![shared_key];
    let err_overlap = parse_and_validate_v2_trust_anchors(
      &make_test_v2_bundle_json("production", &fresh_keys),
      false,
    )
    .unwrap_err();
    assert!(matches!(
      err_overlap,
      TrustAnchorV2Error::VendorPlatformKeyOverlap(_)
    ));

    // 2. Duplicate key_id within a role -> rejected
    fresh_keys[1].1 = vec![
      crate::hybrid_v2::HybridKeyPairV2::generate("vend-a")
        .unwrap()
        .public_key()
        .clone(),
      crate::hybrid_v2::HybridKeyPairV2::generate("vend-a")
        .unwrap()
        .public_key()
        .clone(),
    ];
    let err_dup = parse_and_validate_v2_trust_anchors(
      &make_test_v2_bundle_json("production", &fresh_keys),
      false,
    )
    .unwrap_err();
    assert!(matches!(
      err_dup,
      TrustAnchorV2Error::DuplicateKeyId {
        role: TrustRoleV2::FixPackagesVendor,
        ..
      }
    ));

    // 3. Empty role array when status=production -> rejected
    fresh_keys[1].1 = Vec::new();
    let err_missing = parse_and_validate_v2_trust_anchors(
      &make_test_v2_bundle_json("production", &fresh_keys),
      false,
    )
    .unwrap_err();
    assert_eq!(
      err_missing,
      TrustAnchorV2Error::MissingRoleKeys(TrustRoleV2::FixPackagesVendor)
    );
  }

  fn sign_rotation_v2_with_v1(
    outgoing_v1: &ed25519_dalek::SigningKey,
    role: TrustRoleV2,
    new_key: &HybridPublicKeyV2,
    issued_at_unix: i64,
    expires_at_unix: i64,
  ) -> SignedKeyRotationV2 {
    use ed25519_dalek::Signer;
    let mut payload = SignedKeyRotationV2 {
      version: KEY_ROTATION_V2_SCHEMA_VERSION,
      role,
      key_id: new_key.key_id.clone(),
      p384_spki_b64: new_key.p384_spki_b64.clone(),
      ml_dsa_87_pub_b64: new_key.ml_dsa_87_pub_b64.clone(),
      issued_at_unix,
      expires_at_unix,
      signature_hex: None,
      signature_v2: None,
    };
    let domain_input = build_hybrid_v2_signing_input(
      HybridDomain::TrustRotation,
      &payload.canonical_signing_bytes(),
    );
    payload.signature_hex = Some(hex::encode(outgoing_v1.sign(&domain_input).to_bytes()));
    payload
  }

  fn sign_rotation_v2_with_v2(
    outgoing_v2: &crate::hybrid_v2::HybridKeyPairV2,
    role: TrustRoleV2,
    new_key: &HybridPublicKeyV2,
    issued_at_unix: i64,
    expires_at_unix: i64,
  ) -> SignedKeyRotationV2 {
    let mut payload = SignedKeyRotationV2 {
      version: KEY_ROTATION_V2_SCHEMA_VERSION,
      role,
      key_id: new_key.key_id.clone(),
      p384_spki_b64: new_key.p384_spki_b64.clone(),
      ml_dsa_87_pub_b64: new_key.ml_dsa_87_pub_b64.clone(),
      issued_at_unix,
      expires_at_unix,
      signature_hex: None,
      signature_v2: None,
    };
    let sig = crate::hybrid_v2::sign_hybrid_v2(
      HybridDomain::TrustRotation,
      &payload.canonical_signing_bytes(),
      outgoing_v2,
    )
    .unwrap();
    payload.signature_v2 = Some(sig);
    payload
  }

  #[test]
  fn signed_key_rotation_v2_verifies_bootstrap_v2_rotation_and_enforces_anti_downgrade_and_rollback()
   {
    #[derive(Deserialize)]
    struct GoldenV2 {
      public_key: HybridPublicKeyV2,
    }

    let _guard = lock_env();
    clear_rotated_v2_keys();

    let v1_outgoing = ed25519_dalek::SigningKey::from_bytes(&[0x61u8; 32]);
    let v1_outgoing_hex = hex::encode(v1_outgoing.verifying_key().to_bytes());
    let v2_anchor_1 = crate::hybrid_v2::HybridKeyPairV2::generate("anchor-plat-v2-1").unwrap();
    let v2_anchor_2 = crate::hybrid_v2::HybridKeyPairV2::generate("anchor-plat-v2-2").unwrap();
    let v2_anchor_3 = crate::hybrid_v2::HybridKeyPairV2::generate("anchor-plat-v2-3").unwrap();

    let now = current_unix_secs();

    // 1. Bootstrap rotation (v1 -> v2) when no v2 outgoing anchors exist
    let bootstrap_rot = sign_rotation_v2_with_v1(
      &v1_outgoing,
      TrustRoleV2::FixPackagesPlatform,
      v2_anchor_1.public_key(),
      now - 120,
      now + 3600,
    );
    let installed_1 =
      install_signed_key_rotation_v2_at(&bootstrap_rot, Some(&v1_outgoing_hex), &[], now)
        .expect("v1 -> v2 bootstrap rotation must verify");
    assert_eq!(installed_1, *v2_anchor_1.public_key());
    assert!(
      resolve_trusted_v2_keys(TrustRoleV2::FixPackagesPlatform).contains(v2_anchor_1.public_key())
    );

    // 2. Anti-downgrade: once outgoing v2 anchors exist, v1-only cross-sig MUST fail
    let downgrade_attempt = sign_rotation_v2_with_v1(
      &v1_outgoing,
      TrustRoleV2::FixPackagesPlatform,
      v2_anchor_2.public_key(),
      now - 60,
      now + 3600,
    );
    assert_eq!(
      verify_key_rotation_v2_with_anchors(
        &downgrade_attempt,
        Some(&v1_outgoing_hex),
        std::slice::from_ref(v2_anchor_1.public_key()),
        now,
        true,
      ),
      Err(KeyRotationError::MissingCrossSignature)
    );

    // 3. Steady-state v2 -> v2 rotation cross-signed by v2_anchor_1 succeeds
    let v2_rot = sign_rotation_v2_with_v2(
      &v2_anchor_1,
      TrustRoleV2::FixPackagesPlatform,
      v2_anchor_2.public_key(),
      now - 60,
      now + 3600,
    );
    let installed_2 = install_signed_key_rotation_v2_at(
      &v2_rot,
      None,
      std::slice::from_ref(v2_anchor_1.public_key()),
      now,
    )
    .expect("v2 -> v2 rotation must succeed");
    assert_eq!(installed_2, *v2_anchor_2.public_key());

    // 4. Role tampering fails verification
    let mut wrong_role = v2_rot;
    wrong_role.role = TrustRoleV2::CatalogManifest;
    assert!(matches!(
      verify_key_rotation_v2_with_anchors(
        &wrong_role,
        None,
        std::slice::from_ref(v2_anchor_1.public_key()),
        now,
        true,
      ),
      Err(KeyRotationError::HybridSignatureVerificationFailed(_))
    ));

    // 5. Monotonic anti-rollback rejects older issued_at_unix
    let older_rot = sign_rotation_v2_with_v2(
      &v2_anchor_1,
      TrustRoleV2::FixPackagesPlatform,
      v2_anchor_3.public_key(),
      now - 300,
      now + 3600,
    );
    assert_eq!(
      install_signed_key_rotation_v2_at(
        &older_rot,
        None,
        std::slice::from_ref(v2_anchor_1.public_key()),
        now,
      ),
      Err(KeyRotationError::RollbackRejected)
    );

    // 6. Golden-vector test key rejected under enforce_prod_policy=true
    let golden: GoldenV2 = serde_json::from_str(GOLDEN_V2_VECTORS_RAW).unwrap();
    let golden_rot = sign_rotation_v2_with_v2(
      &v2_anchor_1,
      TrustRoleV2::FixPackagesPlatform,
      &golden.public_key,
      now - 30,
      now + 3600,
    );
    assert_eq!(
      verify_key_rotation_v2_with_anchors(
        &golden_rot,
        None,
        std::slice::from_ref(v2_anchor_1.public_key()),
        now,
        true,
      ),
      Err(KeyRotationError::DemoOrPlaceholderKeyRejected)
    );

    clear_rotated_v2_keys();
  }
}
