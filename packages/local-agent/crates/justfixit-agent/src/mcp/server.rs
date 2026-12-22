//! MCP server setup and lifecycle for justfixit-agent.
//!
//! Configures the rmcp `Router` with all 6 tools and provides
//! functions to start the server over stdio or HTTP transport.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rand::RngCore;
use rmcp::{
  ServerHandler,
  handler::server::router::Router,
  handler::server::tool::ToolRouter,
  model::{Implementation, ServerCapabilities, ServerInfo},
  serve_server,
  transport::io::stdio,
};
use secrecy::{ExposeSecret, SecretString};
use subtle::ConstantTimeEq;
use tokio::io::AsyncReadExt;
use tokio::sync::Semaphore;
use tracing::info;

use super::tools::*;

const MCP_HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MCP_HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MCP_CONSENT_TTL: Duration = Duration::from_secs(10 * 60);
const MAX_MCP_CONSENT_TOKENS: usize = 256;
const MAX_MCP_TCP_CONNECTIONS: usize = 16;
const MCP_TCP_AUTH_TIMEOUT: Duration = Duration::from_secs(5);
const MCP_TCP_AUTH_MAX_LINE: usize = 1024;
const MIN_MCP_AUTH_TOKEN_LEN: usize = 32;

#[derive(Debug, Clone)]
struct ConsentGrant {
  package_id: String,
  package_version: String,
  plan_digest: String,
  issued_at: Instant,
}

#[derive(Debug, Clone)]
struct ServerConfirmationGrant {
  token: String,
  issued_at: Instant,
}

fn build_mcp_http_client() -> reqwest::Client {
  let builder = crate::security::tls::hardened_http_client_builder()
    .expect("hardened TLS config should initialize")
    .connect_timeout(MCP_HTTP_CONNECT_TIMEOUT)
    .timeout(MCP_HTTP_REQUEST_TIMEOUT)
    .redirect(reqwest::redirect::Policy::none());
  #[cfg(not(any(debug_assertions, test)))]
  let builder = builder.https_only(true);
  builder
    .build()
    .expect("MCP HTTP client build should not fail")
}

/// Validate an MCP Repair API base URL.
///
/// Release builds strictly require `https://` and reject embedded credentials
/// or control characters. Debug/test builds additionally allow loopback
/// `http://` endpoints (`127.0.0.1`, `localhost`, `[::1]`).
pub fn validate_api_url(raw: &str) -> Result<String, String> {
  let trimmed = raw.trim().trim_end_matches('/');
  if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
    return Err("API URL is empty or contains invalid characters".into());
  }
  let parsed =
    reqwest::Url::parse(trimmed).map_err(|_| "API URL is not a valid URL".to_string())?;
  if !parsed.username().is_empty() || parsed.password().is_some() {
    return Err("API URL must not contain embedded credentials".into());
  }
  let host = parsed
    .host_str()
    .ok_or_else(|| "API URL missing host".to_string())?;
  match parsed.scheme() {
    "https" => Ok(trimmed.to_string()),
    "http" if cfg!(any(debug_assertions, test)) && is_loopback_host(host) => {
      Ok(trimmed.to_string())
    }
    _ => Err("API URL must use https://".into()),
  }
}

/// True only for explicit loopback hostnames/IPs (`127.0.0.1`, `::1`, `localhost`).
pub fn is_loopback_host(host: &str) -> bool {
  let normalized = host.trim().trim_start_matches('[').trim_end_matches(']');
  if normalized.eq_ignore_ascii_case("localhost") {
    return true;
  }
  normalized
    .parse::<IpAddr>()
    .is_ok_and(|ip| ip.is_loopback())
}

/// Explicit opt-in hosted Repair API endpoint (NEVER used as a silent fallback).
pub const HOSTED_API_URL: &str = "https://api.justfixit.ai";

/// Parse a boolean environment flag (`1`, `true`, `yes`, `on`, case-insensitive).
pub fn is_truthy_env_flag(raw: Option<&str>) -> bool {
  raw.is_some_and(|v| {
    matches!(
      v.trim().to_ascii_lowercase().as_str(),
      "1" | "true" | "yes" | "on"
    )
  })
}

/// Resolve the optional Repair API base URL without silent hosted egress.
///
/// - When `local_only` is `true` (`JUSTFIXIT_LOCAL_ONLY=1`), unconditionally
///   returns `Ok(None)` so cloud/hosted API calls are never attempted.
/// - When `explicit_api_url` (`JUSTFIXIT_API_URL`) is non-empty, validates it
///   via [`validate_api_url`] and uses it verbatim (returning `Err` if invalid —
///   never silently falling back to [`HOSTED_API_URL`]).
/// - When `explicit_api_url` is unset/blank, returns `Ok(Some(HOSTED_API_URL))`
///   ONLY if `explicit_hosted_opt_in` (`JUSTFIXIT_USE_HOSTED_API=1`) is `true`;
///   otherwise returns `Ok(None)`.
pub fn resolve_mcp_api_url(
  explicit_api_url: Option<&str>,
  local_only: bool,
  explicit_hosted_opt_in: bool,
) -> Result<Option<String>, String> {
  if local_only {
    return Ok(None);
  }
  if let Some(raw) = explicit_api_url {
    let trimmed = raw.trim();
    if !trimmed.is_empty() {
      return validate_api_url(trimmed).map(Some);
    }
  }
  if explicit_hosted_opt_in {
    return Ok(Some(HOSTED_API_URL.to_string()));
  }
  Ok(None)
}

// ─── Server state shared across all tool invocations ─────────────────────────

#[derive(Clone)]
pub struct McpState {
  /// Configured Repair API base URL, or `None` when unconfigured / `JUSTFIXIT_LOCAL_ONLY=1`.
  pub api_url: Option<String>,
  local_only: bool,
  telemetry_enabled: bool,
  base_dir_override: Option<std::path::PathBuf>,
  trusted_keys_override: Option<Vec<String>>,
  v2_trust_override: Option<(
    Vec<justfixit_jfx::HybridPublicKeyV2>,
    justfixit_jfx::SignatureVerificationPolicy,
  )>,
  api_key: SecretString,
  pub http: reqwest::Client,
  /// Cache: whether the API key has been validated against the repair-api.
  /// None = not yet checked, Some(true) = valid, Some(false) = invalid.
  api_key_validated: Arc<Mutex<Option<bool>>>,
  /// Server-minted, single-use local consent tokens bound to `(package_id, package_version, plan_digest)`.
  consent_tokens: Arc<Mutex<HashMap<String, ConsentGrant>>>,
  /// Single-use Repair API `confirmation_token` values captured from `justfixit_get_fix`.
  server_confirmation_tokens:
    Arc<Mutex<HashMap<(String, Option<String>), ServerConfirmationGrant>>>,
}

impl std::fmt::Debug for McpState {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("McpState")
      .field("api_url", &self.api_url)
      .field("local_only", &self.local_only)
      .field("telemetry_enabled", &self.telemetry_enabled)
      .field("api_key", &"[REDACTED]")
      .finish_non_exhaustive()
  }
}

impl McpState {
  /// Construct MCP server state from an explicit URL and API key.
  ///
  /// Fail-closed: empty or invalid `api_url` sets `api_url = None`
  /// rather than silently falling back to a hosted cloud endpoint.
  /// Telemetry defaults to `false` unless explicitly enabled.
  pub fn new(api_url: String, api_key: String) -> Self {
    let trimmed = api_url.trim();
    let validated_url = if trimmed.is_empty() {
      None
    } else {
      match validate_api_url(trimmed) {
        Ok(valid) => Some(valid),
        Err(e) => {
          tracing::warn!(
            error = %e,
            "invalid MCP API URL rejected; cloud API egress disabled (no silent hosted fallback)"
          );
          None
        }
      }
    };
    Self {
      api_url: validated_url,
      local_only: false,
      telemetry_enabled: false,
      base_dir_override: None,
      trusted_keys_override: None,
      v2_trust_override: None,
      api_key: SecretString::from(api_key),
      http: build_mcp_http_client(),
      api_key_validated: Arc::new(Mutex::new(None)),
      consent_tokens: Arc::new(Mutex::new(HashMap::new())),
      server_confirmation_tokens: Arc::new(Mutex::new(HashMap::new())),
    }
  }

  /// Pure core of [`Self::from_env`] accepting explicit environment values so
  /// tests remain deterministic without mutating process-global env vars.
  pub fn from_env_values(
    api_url: Option<&str>,
    api_key: Option<&str>,
    local_only_flag: Option<&str>,
    use_hosted_api_flag: Option<&str>,
  ) -> Self {
    let local_only = is_truthy_env_flag(local_only_flag);
    let hosted_opt_in = is_truthy_env_flag(use_hosted_api_flag);
    let resolved_url = match resolve_mcp_api_url(api_url, local_only, hosted_opt_in) {
      Ok(url) => url,
      Err(e) => {
        tracing::warn!(
          error = %e,
          "invalid JUSTFIXIT_API_URL rejected; cloud API egress disabled (no silent hosted fallback)"
        );
        None
      }
    };
    Self {
      api_url: resolved_url,
      local_only,
      telemetry_enabled: false,
      base_dir_override: None,
      trusted_keys_override: None,
      v2_trust_override: None,
      api_key: SecretString::from(api_key.unwrap_or_default().to_string()),
      http: build_mcp_http_client(),
      api_key_validated: Arc::new(Mutex::new(None)),
      consent_tokens: Arc::new(Mutex::new(HashMap::new())),
      server_confirmation_tokens: Arc::new(Mutex::new(HashMap::new())),
    }
  }

  /// Override the agent base directory (`~/.justfixit`) for isolated tests.
  pub fn with_base_dir(mut self, base_dir: std::path::PathBuf) -> Self {
    self.base_dir_override = Some(base_dir);
    self
  }

  /// Override the trusted Ed25519 public key list for deterministic tests.
  pub fn with_trusted_keys(mut self, keys: Vec<String>) -> Self {
    self.trusted_keys_override = Some(keys);
    self
  }

  /// Override the Hybrid v2 trust configuration for deterministic tests.
  pub fn with_v2_trust_config(
    mut self,
    v2_keys: Vec<justfixit_jfx::HybridPublicKeyV2>,
    policy: justfixit_jfx::SignatureVerificationPolicy,
  ) -> Self {
    self.v2_trust_override = Some((v2_keys, policy));
    self
  }

  /// Enable or disable anonymized outcome telemetry reporting (ignored when `local_only` is active).
  pub fn with_telemetry_enabled(mut self, enabled: bool) -> Self {
    self.telemetry_enabled = !self.local_only && enabled;
    self
  }

  /// Set `local_only` mode monotonically (disabling cloud API URL and telemetry when `true`).
  pub fn with_local_only(mut self, local_only: bool) -> Self {
    self.local_only = local_only;
    if local_only {
      self.api_url = None;
      self.telemetry_enabled = false;
    }
    self
  }

  /// Resolve the effective agent base directory (`base_dir_override` or `~/.justfixit`).
  pub(crate) fn base_dir(&self) -> Option<std::path::PathBuf> {
    self
      .base_dir_override
      .clone()
      .or_else(|| dirs::home_dir().map(|h| h.join(".justfixit")))
  }

  /// True when an explicit `base_dir_override` was configured (isolating tests from `$HOME`).
  pub(crate) fn has_custom_base_dir(&self) -> bool {
    self.base_dir_override.is_some()
  }

  /// Resolve effective trusted v1 Ed25519 public keys.
  pub(crate) fn effective_trusted_keys(&self) -> Vec<String> {
    self
      .trusted_keys_override
      .clone()
      .unwrap_or_else(crate::cache::resolve_all_trusted_jfx_keys)
  }

  /// Resolve effective Hybrid v2 trust keys and verification policy.
  pub(crate) fn effective_v2_trust_config(
    &self,
  ) -> (
    Vec<justfixit_jfx::HybridPublicKeyV2>,
    justfixit_jfx::SignatureVerificationPolicy,
  ) {
    self
      .v2_trust_override
      .clone()
      .unwrap_or_else(crate::cache::resolve_hybrid_v2_trust_config)
  }

  /// Returns `true` when `JUSTFIXIT_LOCAL_ONLY` or `~/.justfixit/settings.json`
  /// `local_only` mode is active.
  pub fn is_local_only(&self) -> bool {
    self.local_only || crate::privacy::is_local_only_active()
  }

  /// Returns `true` only when `!local_only` AND telemetry opt-in is enabled.
  pub fn is_telemetry_enabled(&self) -> bool {
    !self.local_only && self.telemetry_enabled
  }

  /// Return the validated Repair API base URL or a fail-closed error when
  /// local-only mode is enabled or no endpoint is configured.
  pub fn require_api_url(&self) -> Result<&str, String> {
    if self.is_local_only() {
      return Err(
        "cloud Repair API calls are disabled because JUSTFIXIT_LOCAL_ONLY / local_only is enabled"
          .into(),
      );
    }
    self.api_url.as_deref().ok_or_else(|| {
      "no Repair API URL configured (set JUSTFIXIT_API_URL or opt in explicitly with JUSTFIXIT_USE_HOSTED_API=1)"
        .into()
    })
  }

  /// Access the configured API key for outbound Authorization headers.
  pub(crate) fn api_key(&self) -> &str {
    self.api_key.expose_secret()
  }

  /// Mint a single-use local consent token bound to `(package_id, package_version, plan_digest)`.
  ///
  /// Must only be called after an out-of-band user confirmation prompt has been
  /// explicitly approved by the human user.
  pub fn issue_consent_token(
    &self,
    package_id: &str,
    package_version: &str,
    plan_digest: &str,
  ) -> String {
    let mut raw = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let token: String = raw.iter().map(|b| format!("{b:02x}")).collect();

    let mut store = self
      .consent_tokens
      .lock()
      .unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    store.retain(|_, grant| now.saturating_duration_since(grant.issued_at) <= MCP_CONSENT_TTL);
    if store.len() >= MAX_MCP_CONSENT_TOKENS {
      if let Some(oldest_key) = store
        .iter()
        .min_by_key(|(_, g)| g.issued_at)
        .map(|(k, _)| k.clone())
      {
        store.remove(&oldest_key);
      }
    }
    store.insert(
      token.clone(),
      ConsentGrant {
        package_id: package_id.to_string(),
        package_version: package_version.to_string(),
        plan_digest: plan_digest.to_string(),
        issued_at: now,
      },
    );
    token
  }

  /// Non-consuming pre-check verifying that `token` exists, is unexpired, and
  /// matches `(package_id, package_version)`.
  ///
  /// Prevents invalid or mismatched consent tokens from touching disk cache or
  /// external Repair API endpoints before rejecting with `ConsentRequired`.
  pub(crate) fn has_matching_consent_token(
    &self,
    token: &str,
    package_id: &str,
    package_version: &str,
  ) -> bool {
    if token.is_empty() {
      return false;
    }
    let mut store = self
      .consent_tokens
      .lock()
      .unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    store.retain(|_, grant| now.saturating_duration_since(grant.issued_at) <= MCP_CONSENT_TTL);

    for (stored_key, grant) in store.iter() {
      if stored_key.len() == token.len()
        && bool::from(stored_key.as_bytes().ct_eq(token.as_bytes()))
      {
        return grant.package_id == package_id
          && grant.package_version == package_version
          && !grant.plan_digest.trim().is_empty();
      }
    }
    false
  }

  /// Verify and atomically consume a single-use local consent token bound to
  /// `(package_id, package_version, plan_digest)`.
  pub fn consume_consent_token(
    &self,
    token: &str,
    package_id: &str,
    package_version: &str,
    plan_digest: &str,
  ) -> bool {
    if token.is_empty() || plan_digest.trim().is_empty() {
      return false;
    }
    let mut store = self
      .consent_tokens
      .lock()
      .unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    store.retain(|_, grant| now.saturating_duration_since(grant.issued_at) <= MCP_CONSENT_TTL);

    let mut matched_key: Option<String> = None;
    for stored_key in store.keys() {
      if stored_key.len() == token.len()
        && bool::from(stored_key.as_bytes().ct_eq(token.as_bytes()))
      {
        matched_key = Some(stored_key.clone());
      }
    }
    let Some(key) = matched_key else {
      return false;
    };
    let Some(grant) = store.get(&key) else {
      return false;
    };
    let digest_ok = !grant.plan_digest.trim().is_empty()
      && grant.plan_digest.len() == plan_digest.len()
      && bool::from(grant.plan_digest.as_bytes().ct_eq(plan_digest.as_bytes()));
    if grant.package_id != package_id || grant.package_version != package_version || !digest_ok {
      return false;
    }
    store.remove(&key);
    true
  }

  /// Record a Repair API `confirmation_token` returned by `justfixit_get_fix`
  /// for subsequent single-use carry-over into `justfixit_execute_fix`.
  pub(crate) fn record_server_confirmation_token(
    &self,
    package_id: &str,
    package_version: Option<&str>,
    token: &str,
  ) {
    if package_id.is_empty() || token.is_empty() {
      return;
    }
    let mut store = self
      .server_confirmation_tokens
      .lock()
      .unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    store.retain(|_, entry| now.saturating_duration_since(entry.issued_at) <= MCP_CONSENT_TTL);
    if store.len() >= MAX_MCP_CONSENT_TOKENS {
      if let Some(oldest_key) = store
        .iter()
        .min_by_key(|(_, g)| g.issued_at)
        .map(|(k, _)| k.clone())
      {
        store.remove(&oldest_key);
      }
    }
    store.insert(
      (
        package_id.to_string(),
        package_version.map(std::string::ToString::to_string),
      ),
      ServerConfirmationGrant {
        token: token.to_string(),
        issued_at: now,
      },
    );
  }

  /// Check whether a `server_confirmation_token` is available (either explicitly
  /// supplied or cached from `justfixit_get_fix`) without consuming it.
  pub(crate) fn has_server_confirmation_token(
    &self,
    package_id: &str,
    package_version: &str,
    provided: Option<&str>,
  ) -> bool {
    if let Some(tok) = provided {
      return !tok.is_empty();
    }
    let mut store = self
      .server_confirmation_tokens
      .lock()
      .unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    store.retain(|_, entry| now.saturating_duration_since(entry.issued_at) <= MCP_CONSENT_TTL);
    store.contains_key(&(package_id.to_string(), Some(package_version.to_string())))
      || store.contains_key(&(package_id.to_string(), None))
  }

  /// Consume a `server_confirmation_token` (using the explicit caller-provided
  /// token when present, or the single-use token captured by `justfixit_get_fix`).
  pub(crate) fn consume_server_confirmation_token(
    &self,
    package_id: &str,
    package_version: &str,
    provided: Option<&str>,
  ) -> Option<String> {
    let mut store = self
      .server_confirmation_tokens
      .lock()
      .unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    store.retain(|_, entry| now.saturating_duration_since(entry.issued_at) <= MCP_CONSENT_TTL);

    if let Some(tok) = provided {
      let version_key = (package_id.to_string(), Some(package_version.to_string()));
      if store.get(&version_key).is_some_and(|e| {
        e.token.len() == tok.len() && bool::from(e.token.as_bytes().ct_eq(tok.as_bytes()))
      }) {
        store.remove(&version_key);
      }
      let unversioned_key = (package_id.to_string(), None);
      if store.get(&unversioned_key).is_some_and(|e| {
        e.token.len() == tok.len() && bool::from(e.token.as_bytes().ct_eq(tok.as_bytes()))
      }) {
        store.remove(&unversioned_key);
      }
      return Some(tok.to_string());
    }

    if let Some(entry) = store.remove(&(package_id.to_string(), Some(package_version.to_string())))
    {
      return Some(entry.token);
    }
    store
      .remove(&(package_id.to_string(), None))
      .map(|entry| entry.token)
  }

  pub fn from_env() -> Self {
    let api_url = std::env::var("JUSTFIXIT_API_URL").ok();
    let api_key = std::env::var("JUSTFIXIT_API_KEY").ok();
    let local_only = if crate::privacy::is_local_only_active() {
      Some("1".to_string())
    } else {
      std::env::var("JUSTFIXIT_LOCAL_ONLY").ok()
    };
    let use_hosted = std::env::var("JUSTFIXIT_USE_HOSTED_API").ok();
    let mut state = Self::from_env_values(
      api_url.as_deref(),
      api_key.as_deref(),
      local_only.as_deref(),
      use_hosted.as_deref(),
    );
    state.telemetry_enabled = !state.local_only && crate::logging::otel::is_telemetry_enabled();
    state
  }

  /// Validate the API key against the repair-api on first use.
  /// Caches the result so subsequent calls skip the network round-trip.
  /// Returns Ok(()) if key is valid, Err with message if invalid, disabled, or unreachable.
  pub async fn validate_api_key(&self) -> Result<(), String> {
    let base_url = self.require_api_url()?;

    // Check cache
    {
      let cached = self
        .api_key_validated
        .lock()
        .unwrap_or_else(|e| e.into_inner());
      if let Some(valid) = *cached {
        return if valid {
          Ok(())
        } else {
          Err("API key previously failed validation".into())
        };
      }
    }

    // First-use validation: call POST /api/v1/auth/verify with the key
    let resp = self
      .http
      .post(format!("{base_url}/api/v1/auth/verify"))
      .header("Content-Type", "application/json")
      .json(&serde_json::json!({ "token": self.api_key() }))
      .send()
      .await
      .map_err(|e| format!("API key validation request failed: {}", e.without_url()))?;

    let valid = resp.status().is_success();
    if valid {
      const MAX_VERIFY_BODY: usize = 64 * 1024;
      if let Ok(body) =
        crate::security::http_bounds::read_json_bounded::<serde_json::Value>(resp, MAX_VERIFY_BODY)
          .await
      {
        let is_valid = body.get("valid").and_then(|v| v.as_bool()).unwrap_or(false);
        let mut cached = self
          .api_key_validated
          .lock()
          .unwrap_or_else(|e| e.into_inner());
        *cached = Some(is_valid);
        return if is_valid {
          Ok(())
        } else {
          Err("API key rejected by repair-api".into())
        };
      }
    }

    let mut cached = self
      .api_key_validated
      .lock()
      .unwrap_or_else(|e| e.into_inner());
    *cached = Some(false);
    Err("API key validation failed".into())
  }
}

impl ServerHandler for McpState {
  fn get_info(&self) -> ServerInfo {
    ServerInfo::new(ServerCapabilities::builder().enable_tools().build())
      .with_server_info(Implementation::new("justfixit", env!("CARGO_PKG_VERSION")))
      .with_instructions(
        "justfixit.AI MCP server — diagnose system problems, search for fixes, \
         execute certified repairs, and report outcomes."
          .to_string(),
      )
  }
}

// ─── Build router with all 6 tools ──────────────────────────────────────────

pub fn build_tool_router() -> ToolRouter<McpState> {
  ToolRouter::new()
    .with_async_tool::<SearchTool>()
    .with_async_tool::<DiagnoseTool>()
    .with_async_tool::<GetFixTool>()
    .with_async_tool::<ExecuteFixTool>()
    .with_async_tool::<ReportOutcomeTool>()
    .with_async_tool::<HealthTool>()
}

pub fn build_router(state: McpState) -> Router<McpState> {
  Router::new(state).with_tools(build_tool_router())
}

// ─── Stdio transport ─────────────────────────────────────────────────────────

pub async fn start_stdio(state: McpState) -> Result<(), Box<dyn std::error::Error>> {
  info!(
    api_url = state.api_url.as_deref().unwrap_or("<unconfigured>"),
    local_only = state.is_local_only(),
    "Starting justfixit MCP server (transport=stdio)"
  );

  let router = build_router(state);
  let transport = stdio();
  let service = serve_server(router, transport).await?;
  service.waiting().await?;
  Ok(())
}

// ─── Loopback authenticated TCP transport ────────────────────────────────────

/// Authenticate a raw TCP MCP connection by reading a single `AUTH <token>\n`
/// line directly from the stream (without over-reading subsequent JSON-RPC
/// frames) and verifying it in constant time.
async fn authenticate_tcp_stream(
  stream: &mut tokio::net::TcpStream,
  expected_token: &SecretString,
) -> Result<(), &'static str> {
  let mut line = Vec::with_capacity(128);
  let mut byte = [0u8; 1];
  let read_res = tokio::time::timeout(MCP_TCP_AUTH_TIMEOUT, async {
    loop {
      let n = stream.read(&mut byte).await.map_err(|_| "io error")?;
      if n == 0 {
        return Err("connection closed before auth");
      }
      if byte[0] == b'\n' {
        break;
      }
      if line.len() >= MCP_TCP_AUTH_MAX_LINE {
        return Err("auth line exceeded maximum length");
      }
      line.push(byte[0]);
    }
    Ok::<(), &'static str>(())
  })
  .await;

  match read_res {
    Ok(Ok(())) => {}
    Ok(Err(reason)) => return Err(reason),
    Err(_) => return Err("auth handshake timed out"),
  }

  if line.last() == Some(&b'\r') {
    line.pop();
  }
  let text = std::str::from_utf8(&line).map_err(|_| "invalid utf-8 in auth line")?;
  let provided = text
    .strip_prefix("AUTH ")
    .ok_or("missing AUTH handshake prefix")?;
  let expected = expected_token.expose_secret();
  if provided.len() != expected.len() || !bool::from(provided.as_bytes().ct_eq(expected.as_bytes()))
  {
    return Err("invalid MCP auth token");
  }
  Ok(())
}

/// Start the local TCP MCP transport.
///
/// Security invariants (#195):
/// - Strictly refuses non-loopback bind hosts (`127.0.0.1`, `::1`, `localhost` only).
/// - Requires `JUSTFIXIT_MCP_AUTH_TOKEN` (>= 32 chars) and enforces a bounded,
///   constant-time `AUTH <token>\n` handshake on every accepted loopback connection.
/// - Bounds concurrent sessions to `MAX_MCP_TCP_CONNECTIONS`.
pub async fn start_http(
  state: McpState,
  host: &str,
  port: u16,
) -> Result<(), Box<dyn std::error::Error>> {
  if !is_loopback_host(host) {
    return Err(
      format!(
        "refusing to bind plaintext MCP TCP transport on non-loopback host '{host}' (use 127.0.0.1 or ::1)"
      )
      .into(),
    );
  }

  let auth_token = std::env::var("JUSTFIXIT_MCP_AUTH_TOKEN")
    .ok()
    .map(|t| t.trim().to_string())
    .filter(|t| t.len() >= MIN_MCP_AUTH_TOKEN_LEN)
    .ok_or_else(|| {
      format!(
        "JUSTFIXIT_MCP_AUTH_TOKEN must be set to at least {MIN_MCP_AUTH_TOKEN_LEN} characters before starting MCP TCP transport"
      )
    })?;
  let auth_token = Arc::new(SecretString::from(auth_token));

  info!(
    api_url = state.api_url.as_deref().unwrap_or("<unconfigured>"),
    local_only = state.is_local_only(),
    host = %host,
    port = %port,
    "Starting justfixit MCP server (transport=loopback-tcp)"
  );

  let bind_host = host.trim().trim_start_matches('[').trim_end_matches(']');
  let listener = tokio::net::TcpListener::bind((bind_host, port)).await?;
  let local_addr = listener.local_addr()?;
  if !local_addr.ip().is_loopback() {
    return Err(
      format!("refusing non-loopback resolved bind address '{local_addr}' for host '{host}'")
        .into(),
    );
  }
  let conn_limit = Arc::new(Semaphore::new(MAX_MCP_TCP_CONNECTIONS));
  info!("Listening on {local_addr}");

  loop {
    let (mut stream, addr) = listener.accept().await?;
    if !addr.ip().is_loopback() {
      tracing::warn!(?addr, "Rejected non-loopback MCP connection");
      continue;
    }

    let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
      tracing::warn!(?addr, "Rejected MCP connection: concurrency limit reached");
      continue;
    };

    let state = state.clone();
    let expected = Arc::clone(&auth_token);

    tokio::spawn(async move {
      let _permit = permit;
      if let Err(reason) = authenticate_tcp_stream(&mut stream, &expected).await {
        tracing::warn!(?addr, reason, "Rejected unauthenticated MCP TCP connection");
        return;
      }

      let router = build_router(state);
      match serve_server(router, stream).await {
        Ok(service) => {
          if let Err(e) = service.waiting().await {
            tracing::warn!(?addr, error = %e, "MCP session error");
          }
        }
        Err(e) => {
          tracing::warn!(?addr, error = %e, "MCP initialization error");
        }
      }
    });
  }
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn test_state_new() {
    let state = McpState::new("http://localhost:8080".into(), "key-123".into());
    assert_eq!(state.api_url.as_deref(), Some("http://localhost:8080"));
    assert_eq!(state.api_key(), "key-123");
    let debug = format!("{state:?}");
    assert!(
      !debug.contains("key-123"),
      "Debug output must redact api_key"
    );
    assert!(debug.contains("[REDACTED]"));
  }

  #[tokio::test]
  async fn unset_or_invalid_mcp_api_url_never_defaults_to_hosted_and_honors_local_only() {
    // 1. Unset env never silently targets https://api.justfixit.ai
    let unset = McpState::from_env_values(None, Some("key"), None, None);
    assert_eq!(unset.api_url, None);
    assert!(!unset.is_local_only());
    let err = unset.validate_api_key().await.unwrap_err();
    assert!(err.contains("no Repair API URL configured"), "got: {err}");

    // 2. Empty or invalid URL in McpState::new never silently falls back to hosted API
    let empty = McpState::new(String::new(), "key".into());
    assert_eq!(empty.api_url, None);
    let invalid = McpState::new("http://evil.example.com".into(), "key".into());
    assert_eq!(invalid.api_url, None);

    // 3. Explicit JUSTFIXIT_API_URL is used verbatim (trailing slash stripped)
    let configured = McpState::from_env_values(
      Some("https://self-hosted.example.org/repair/"),
      Some("key"),
      None,
      None,
    );
    assert_eq!(
      configured.api_url.as_deref(),
      Some("https://self-hosted.example.org/repair")
    );

    // 4. JUSTFIXIT_LOCAL_ONLY=1 disables cloud egress even when URL or hosted opt-in is set
    let local_only = McpState::from_env_values(
      Some("https://self-hosted.example.org"),
      Some("key"),
      Some("1"),
      Some("1"),
    );
    assert!(local_only.is_local_only());
    assert_eq!(local_only.api_url, None);
    let err_local = local_only.validate_api_key().await.unwrap_err();
    assert!(
      err_local.contains("JUSTFIXIT_LOCAL_ONLY"),
      "got: {err_local}"
    );

    // 5. Explicit hosted opt-in works only when not in local-only mode
    let hosted = McpState::from_env_values(None, Some("key"), Some("0"), Some("1"));
    assert_eq!(hosted.api_url.as_deref(), Some(HOSTED_API_URL));
  }

  #[test]
  fn test_validate_api_url_rules() {
    assert!(validate_api_url("https://api.justfixit.ai").is_ok());
    assert!(validate_api_url("https://user:pass@api.justfixit.ai").is_err());
    assert!(validate_api_url("http://evil.example.com").is_err());
    assert!(validate_api_url("ftp://api.justfixit.ai").is_err());
    assert!(validate_api_url("https://api.justfixit.ai\r\nX-Injected: 1").is_err());
  }

  #[test]
  fn test_is_loopback_host() {
    assert!(is_loopback_host("127.0.0.1"));
    assert!(is_loopback_host("::1"));
    assert!(is_loopback_host("[::1]"));
    assert!(is_loopback_host("localhost"));
    assert!(!is_loopback_host("0.0.0.0"));
    assert!(!is_loopback_host("::"));
    assert!(!is_loopback_host("192.168.1.10"));
    assert!(!is_loopback_host("example.com"));
  }

  #[tokio::test]
  async fn test_start_http_rejects_non_loopback_host() {
    let state = McpState::new("http://localhost:8080".into(), "key-123".into());
    let err = start_http(state, "0.0.0.0", 0).await.unwrap_err();
    assert!(err.to_string().contains("non-loopback"));
  }

  #[test]
  fn test_consent_token_single_use_and_bound() {
    let state = McpState::new("http://localhost:8080".into(), "key-123".into());
    let digest = "a".repeat(64);
    let wrong_digest = "b".repeat(64);
    let token = state.issue_consent_token("com.test.fix", "1.0.0", &digest);
    assert!(!state.consume_consent_token(&token, "com.test.other", "1.0.0", &digest));
    assert!(!state.consume_consent_token(&token, "com.test.fix", "2.0.0", &digest));
    assert!(!state.consume_consent_token(&token, "com.test.fix", "1.0.0", &wrong_digest));
    assert!(!state.consume_consent_token(&token, "com.test.fix", "1.0.0", ""));
    assert!(state.consume_consent_token(&token, "com.test.fix", "1.0.0", &digest));
    // Replay must fail
    assert!(!state.consume_consent_token(&token, "com.test.fix", "1.0.0", &digest));
  }

  #[test]
  fn test_build_tool_router_has_all_tools() {
    let router = build_tool_router();
    let tools = router.list_all();
    assert_eq!(tools.len(), 6);

    let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    assert!(names.contains(&"justfixit_search"));
    assert!(names.contains(&"justfixit_diagnose"));
    assert!(names.contains(&"justfixit_get_fix"));
    assert!(names.contains(&"justfixit_execute_fix"));
    assert!(names.contains(&"justfixit_report_outcome"));
    assert!(names.contains(&"justfixit_health"));
  }

  #[test]
  fn test_tool_descriptions_present() {
    let router = build_tool_router();
    for tool in router.list_all() {
      assert!(
        tool.description.is_some(),
        "Tool {} missing description",
        tool.name
      );
      assert!(
        !tool.description.as_ref().unwrap().is_empty(),
        "Tool {} has empty description",
        tool.name
      );
    }
  }

  #[test]
  fn test_tool_schemas_present() {
    let router = build_tool_router();
    for tool in router.list_all() {
      assert!(
        !tool.input_schema.is_empty(),
        "Tool {} missing input schema",
        tool.name
      );
    }
  }

  #[test]
  fn test_server_info() {
    let state = McpState::new("http://localhost".into(), "key".into());
    let info = state.get_info();
    assert_eq!(info.server_info.name, "justfixit");
    assert!(info.instructions.is_some());
  }

  #[test]
  fn test_build_router() {
    let state = McpState::new("http://localhost".into(), "key".into());
    let router = build_router(state);
    let tools = router.tool_router.list_all();
    assert_eq!(tools.len(), 6);
  }
}
