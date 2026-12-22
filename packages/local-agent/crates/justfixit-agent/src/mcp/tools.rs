//! MCP tool definitions for justfixit-agent.
//!
//! Each tool implements `ToolBase` + `AsyncTool` from the rmcp crate.
//! Tools call the Repair API (or local subsystems) and return MCP-formatted results.

use std::borrow::Cow;

use rmcp::{
  ErrorData,
  handler::server::router::tool::{AsyncTool, ToolBase},
  schemars::{self, JsonSchema},
};
use serde::{Deserialize, Serialize};

use super::server::McpState;

// ─── Error type ──────────────────────────────────────────────────────────────

#[derive(Debug, thiserror::Error)]
pub enum ToolError {
  #[error("validation: {0}")]
  Validation(String),
  #[error("api: {0}")]
  Api(String),
  #[error("network: {0}")]
  Network(String),
  #[error("consent required")]
  ConsentRequired,
}

impl From<ToolError> for ErrorData {
  fn from(err: ToolError) -> Self {
    match err {
      ToolError::Validation(msg) => ErrorData::invalid_params(msg, None),
      ToolError::Api(msg) => ErrorData::internal_error(msg, None),
      ToolError::Network(msg) => ErrorData::internal_error(msg, None),
      ToolError::ConsentRequired => {
        ErrorData::invalid_params("User consent is required before fix execution", None)
      }
    }
  }
}

// ─── Helper: call Repair API ─────────────────────────────────────────────────

const MAX_API_RESPONSE_BYTES: usize = crate::security::http_bounds::DEFAULT_MAX_API_JSON_BYTES;

async fn read_json_bounded(resp: reqwest::Response) -> Result<serde_json::Value, ToolError> {
  crate::security::http_bounds::read_json_bounded(resp, MAX_API_RESPONSE_BYTES)
    .await
    .map_err(|e| match e {
      crate::security::http_bounds::HttpBodyError::Transport(msg) => ToolError::Network(msg),
      other => ToolError::Api(other.to_string()),
    })
}

async fn api_get(state: &McpState, path: &str) -> Result<serde_json::Value, ToolError> {
  let base_url = state.require_api_url().map_err(ToolError::Api)?;

  // Validate API key on first use (cached after first check)
  state
    .validate_api_key()
    .await
    .map_err(|e| ToolError::Api(format!("API key validation failed: {e}")))?;

  let url = format!("{base_url}{path}");
  let resp = state
    .http
    .get(&url)
    .header("Authorization", format!("Bearer {}", state.api_key()))
    .header("Content-Type", "application/json")
    .send()
    .await
    .map_err(|e| ToolError::Network(e.without_url().to_string()))?;

  if resp.status() == 401 {
    return Err(ToolError::Api(
      "Authentication failed. Check your API key.".into(),
    ));
  }
  if !resp.status().is_success() {
    return Err(ToolError::Api(format!(
      "Repair API returned status {}",
      resp.status()
    )));
  }
  read_json_bounded(resp).await
}

async fn api_post(
  state: &McpState,
  path: &str,
  body: &impl Serialize,
) -> Result<serde_json::Value, ToolError> {
  let base_url = state.require_api_url().map_err(ToolError::Api)?;

  // Validate API key on first use (cached after first check)
  state
    .validate_api_key()
    .await
    .map_err(|e| ToolError::Api(format!("API key validation failed: {e}")))?;

  let url = format!("{base_url}{path}");
  let resp = state
    .http
    .post(&url)
    .header("Authorization", format!("Bearer {}", state.api_key()))
    .header("Content-Type", "application/json")
    .json(body)
    .send()
    .await
    .map_err(|e| ToolError::Network(e.without_url().to_string()))?;

  if resp.status() == 401 {
    return Err(ToolError::Api(
      "Authentication failed. Check your API key.".into(),
    ));
  }
  if !resp.status().is_success() {
    return Err(ToolError::Api(format!(
      "Repair API returned status {}",
      resp.status()
    )));
  }
  read_json_bounded(resp).await
}

// ─── Shared output wrapper ──────────────────────────────────────────────────

#[derive(Debug, Serialize, JsonSchema)]
pub struct JsonResult {
  pub data: serde_json::Value,
}

// ═════════════════════════════════════════════════════════════════════════════
// Tool 1: justfixit_search
// ═════════════════════════════════════════════════════════════════════════════

pub struct SearchTool;

#[derive(Debug, Deserialize, JsonSchema, Default)]
pub struct SearchParams {
  /// Search query (keyword or natural language).
  pub query: String,
  /// Filter by platform (e.g. "windows", "macos", "linux").
  pub platform: Option<String>,
  /// Filter by tier ("vendor", "community", "experimental").
  pub tier: Option<String>,
  /// Minimum relevance score (0.0-1.0).
  pub min_score: Option<f64>,
  /// Maximum number of results (default 10, max 100).
  pub limit: Option<u32>,
}

impl ToolBase for SearchTool {
  type Parameter = SearchParams;
  type Output = JsonResult;
  type Error = ToolError;

  fn name() -> Cow<'static, str> {
    "justfixit_search".into()
  }

  fn description() -> Option<Cow<'static, str>> {
    Some(
      "Search the fix repository for packages matching a keyword or description. \
       Supports filtering by platform, tier, and minimum score."
        .into(),
    )
  }
}

impl AsyncTool<McpState> for SearchTool {
  async fn invoke(state: &McpState, params: SearchParams) -> Result<JsonResult, ToolError> {
    if params.query.is_empty() {
      return Err(ToolError::Validation("query is required".into()));
    }
    if params.query.len() > 500 {
      return Err(ToolError::Validation(
        "query must be 500 characters or fewer".into(),
      ));
    }
    if let Some(ref p) = params.platform {
      validate_safe_string(p, "platform")?;
    }
    if let Some(ref t) = params.tier {
      validate_safe_string(t, "tier")?;
    }
    if let Some(score) = params.min_score {
      if !(0.0..=1.0).contains(&score) {
        return Err(ToolError::Validation(
          "min_score must be between 0 and 1".into(),
        ));
      }
    }
    if let Some(limit) = params.limit {
      if limit == 0 || limit > 100 {
        return Err(ToolError::Validation(
          "limit must be between 1 and 100".into(),
        ));
      }
    }

    let mut query_parts = vec![format!("q={}", urlencoding::encode(&params.query))];
    if let Some(ref p) = params.platform {
      query_parts.push(format!("platform={}", urlencoding::encode(p)));
    }
    if let Some(ref t) = params.tier {
      query_parts.push(format!("tier={}", urlencoding::encode(t)));
    }
    if let Some(score) = params.min_score {
      query_parts.push(format!("min_score={score}"));
    }
    if let Some(limit) = params.limit {
      query_parts.push(format!("limit={limit}"));
    }

    let path = format!("/api/v1/search?{}", query_parts.join("&"));
    let data = api_get(state, &path).await?;
    Ok(JsonResult { data })
  }
}

// ═════════════════════════════════════════════════════════════════════════════
// Tool 2: justfixit_diagnose
// ═════════════════════════════════════════════════════════════════════════════

pub struct DiagnoseTool;

#[derive(Debug, Deserialize, Serialize, JsonSchema, Default)]
pub struct OsInfo {
  pub platform: String,
  pub version: String,
  pub build: Option<String>,
  pub arch: String,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema, Default)]
pub struct HardwareInfo {
  pub cpu: String,
  pub ram_gb: f64,
  pub gpu: Option<String>,
  pub manufacturer: Option<String>,
  pub model: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema, Default)]
pub struct InstalledSoftware {
  pub name: String,
  pub version: String,
  pub publisher: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema, Default)]
pub struct ServiceInfo {
  pub name: String,
  pub status: String,
  pub start_type: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema, Default)]
pub struct ProcessInfo {
  pub name: String,
  pub pid: u32,
  pub cpu_percent: Option<f64>,
  pub memory_mb: Option<f64>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema, Default)]
pub struct ErrorEntry {
  pub source: String,
  pub code: Option<String>,
  pub message: String,
  pub timestamp: String,
  pub severity: String,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema, Default)]
pub struct NetworkAdapter {
  pub name: String,
  #[serde(rename = "type")]
  pub adapter_type: String,
  pub status: String,
  pub ip_address: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema, Default)]
pub struct NetworkInfo {
  pub connected: bool,
  pub adapters: Vec<NetworkAdapter>,
  pub dns_servers: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema, Default)]
pub struct DiskInfo {
  pub drive: String,
  pub total_gb: f64,
  pub free_gb: f64,
  pub filesystem: String,
  pub health: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema, Default)]
pub struct SystemState {
  pub os: OsInfo,
  pub hardware: HardwareInfo,
  pub software: Vec<InstalledSoftware>,
  pub services: Vec<ServiceInfo>,
  pub processes: Vec<ProcessInfo>,
  pub errors: Vec<ErrorEntry>,
  pub network: NetworkInfo,
  pub disk: Vec<DiskInfo>,
  pub symptoms: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema, Default)]
pub struct DiagnoseParams {
  /// Structured system state snapshot.
  pub system_state: SystemState,
}

impl ToolBase for DiagnoseTool {
  type Parameter = DiagnoseParams;
  type Output = JsonResult;
  type Error = ToolError;

  fn name() -> Cow<'static, str> {
    "justfixit_diagnose".into()
  }

  fn description() -> Option<Cow<'static, str>> {
    Some(
      "Diagnose system problems. Accepts a structured system state snapshot and \
       returns identified problems with confidence scores."
        .into(),
    )
  }
}

const MAX_OUTBOUND_FIELD_CHARS: usize = 1024;

fn scrub_outbound_text(text: &str) -> String {
  let redacted = crate::privacy::sensitive_detector::redact_secrets(text);
  redacted.chars().take(MAX_OUTBOUND_FIELD_CHARS).collect()
}

fn scrub_outbound_egress_text(text: &str, preserve_non_empty_placeholder: bool) -> String {
  let manifest = crate::privacy::manifest::manifest();
  match crate::privacy::egress_filter::sanitize_symptom_entry(text, manifest) {
    Some(cleaned) => scrub_outbound_text(
      &crate::security::prompt_sanitizer::sanitize_prompt_input(&cleaned),
    ),
    None if preserve_non_empty_placeholder && !text.trim().is_empty() => {
      "[local-only redacted]".to_string()
    }
    None => String::new(),
  }
}

/// Strip PII (IP addresses, DNS servers, directory paths in processes/disks)
/// and redact secrets from every string field in an MCP `SystemState` payload
/// before cloud egress (#195).
pub(crate) fn sanitize_mcp_system_state(mut state: SystemState) -> SystemState {
  state.os.platform = scrub_outbound_text(&state.os.platform);
  state.os.version = scrub_outbound_text(&state.os.version);
  state.os.arch = scrub_outbound_text(&state.os.arch);
  if let Some(ref mut build) = state.os.build {
    *build = scrub_outbound_text(build);
  }

  state.hardware.cpu = scrub_outbound_text(&state.hardware.cpu);
  if let Some(ref mut gpu) = state.hardware.gpu {
    *gpu = scrub_outbound_text(gpu);
  }
  if let Some(ref mut manufacturer) = state.hardware.manufacturer {
    *manufacturer = scrub_outbound_text(manufacturer);
  }
  if let Some(ref mut model) = state.hardware.model {
    *model = scrub_outbound_text(model);
  }

  for adapter in &mut state.network.adapters {
    adapter.ip_address = None;
    adapter.name = scrub_outbound_text(&adapter.name);
    adapter.adapter_type = scrub_outbound_text(&adapter.adapter_type);
    adapter.status = scrub_outbound_text(&adapter.status);
  }
  state.network.dns_servers = None;

  for proc in &mut state.processes {
    proc.name = scrub_outbound_text(&crate::privacy::egress_filter::redact_process_name(
      &proc.name,
    ));
  }
  for disk in &mut state.disk {
    disk.drive = crate::privacy::egress_filter::redact_mount_point(&disk.drive);
    disk.filesystem = scrub_outbound_text(&disk.filesystem);
    if let Some(ref mut health) = disk.health {
      *health = scrub_outbound_text(health);
    }
  }
  for sw in &mut state.software {
    sw.name = scrub_outbound_text(&sw.name);
    sw.version = scrub_outbound_text(&sw.version);
    if let Some(ref mut pub_name) = sw.publisher {
      *pub_name = scrub_outbound_text(pub_name);
    }
  }
  for svc in &mut state.services {
    svc.name = scrub_outbound_text(&svc.name);
    svc.status = scrub_outbound_text(&svc.status);
    if let Some(ref mut start_type) = svc.start_type {
      *start_type = scrub_outbound_text(start_type);
    }
  }
  for err in &mut state.errors {
    err.source = scrub_outbound_egress_text(&err.source, true);
    if let Some(ref mut code) = err.code {
      *code = scrub_outbound_text(code);
    }
    err.message = scrub_outbound_egress_text(&err.message, true);
    err.timestamp = scrub_outbound_text(&err.timestamp);
    err.severity = scrub_outbound_text(&err.severity);
  }
  let manifest = crate::privacy::manifest::manifest();
  let scrubbed_symptoms =
    crate::privacy::egress_filter::sanitize_symptoms_for_cloud(&state.symptoms, manifest);
  state.symptoms = scrubbed_symptoms
    .as_slice()
    .iter()
    .map(|s| scrub_outbound_text(&crate::security::prompt_sanitizer::sanitize_prompt_input(s)))
    .filter(|s| !s.is_empty())
    .collect();
  state
}

impl AsyncTool<McpState> for DiagnoseTool {
  async fn invoke(state: &McpState, params: DiagnoseParams) -> Result<JsonResult, ToolError> {
    if params.system_state.symptoms.is_empty() && params.system_state.errors.is_empty() {
      return Err(ToolError::Validation(
        "system_state must include at least symptoms or errors".into(),
      ));
    }
    if params.system_state.symptoms.len() > 50 {
      return Err(ToolError::Validation("too many symptoms (max 50)".into()));
    }
    if params.system_state.errors.len() > 100 {
      return Err(ToolError::Validation("too many errors (max 100)".into()));
    }
    if params.system_state.processes.len() > 500 {
      return Err(ToolError::Validation("too many processes (max 500)".into()));
    }
    if params.system_state.software.len() > 1000 {
      return Err(ToolError::Validation(
        "too many software entries (max 1000)".into(),
      ));
    }
    if params.system_state.services.len() > 500 {
      return Err(ToolError::Validation("too many services (max 500)".into()));
    }
    if params.system_state.disk.len() > 64 {
      return Err(ToolError::Validation(
        "too many disk entries (max 64)".into(),
      ));
    }
    if params.system_state.network.adapters.len() > 64 {
      return Err(ToolError::Validation(
        "too many network adapters (max 64)".into(),
      ));
    }
    for symptom in &params.system_state.symptoms {
      if symptom.len() > 1000 {
        return Err(ToolError::Validation(
          "symptom text too long (max 1000 chars)".into(),
        ));
      }
    }

    let sanitized_state = sanitize_mcp_system_state(params.system_state);
    let body = serde_json::json!({ "system_state": sanitized_state });
    let data = api_post(state, "/api/v1/diagnose", &body).await?;
    Ok(JsonResult { data })
  }
}

// ═════════════════════════════════════════════════════════════════════════════
// Tool 3: justfixit_get_fix
// ═════════════════════════════════════════════════════════════════════════════

pub struct GetFixTool;

#[derive(Debug, Deserialize, JsonSchema, Default)]
pub struct SystemProfile {
  pub platform: Option<String>,
  pub arch: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema, Default)]
pub struct GetFixParams {
  /// The problem ID from a diagnose result.
  pub problem_id: String,
  /// Optional system profile for better matching.
  pub system_profile: Option<SystemProfile>,
  /// Preferred package tier: "vendor_only", "community", or "experimental".
  pub tier_preference: Option<String>,
}

impl ToolBase for GetFixTool {
  type Parameter = GetFixParams;
  type Output = JsonResult;
  type Error = ToolError;

  fn name() -> Cow<'static, str> {
    "justfixit_get_fix".into()
  }

  fn description() -> Option<Cow<'static, str>> {
    Some(
      "Get the best fix for a diagnosed problem. Returns a JFX package with risk score, \
       success rate, and alternative fixes."
        .into(),
    )
  }
}

impl AsyncTool<McpState> for GetFixTool {
  async fn invoke(state: &McpState, params: GetFixParams) -> Result<JsonResult, ToolError> {
    if params.problem_id.is_empty() {
      return Err(ToolError::Validation("problem_id is required".into()));
    }
    validate_id_string(&params.problem_id, "problem_id")?;

    if let Some(ref profile) = params.system_profile {
      if let Some(ref p) = profile.platform {
        validate_safe_string(p, "system_profile.platform")?;
      }
      if let Some(ref a) = profile.arch {
        validate_safe_string(a, "system_profile.arch")?;
      }
    }
    if let Some(ref tier) = params.tier_preference {
      if !["vendor_only", "community", "experimental"].contains(&tier.as_str()) {
        return Err(ToolError::Validation(
          "tier_preference must be vendor_only, community, or experimental".into(),
        ));
      }
    }

    let mut query_parts = vec!["agent_id=local-agent".to_string()];
    if let Some(ref profile) = params.system_profile {
      if let Some(ref p) = profile.platform {
        query_parts.push(format!("platform={}", urlencoding::encode(p)));
      }
    }
    if let Some(ref tier) = params.tier_preference {
      query_parts.push(format!("tier={}", urlencoding::encode(tier)));
    }

    let path = format!(
      "/api/v1/fix/{}?{}",
      urlencoding::encode(&params.problem_id),
      query_parts.join("&")
    );

    let data = api_get(state, &path).await?;
    cache_server_confirmation_tokens_from_response(state, &data);
    Ok(JsonResult { data })
  }
}

/// Validate a Repair API `confirmation_token` syntax (bounded, safe ASCII token characters).
fn is_valid_confirmation_token_format(token: &str) -> bool {
  !token.is_empty()
    && token.len() <= 4096
    && token
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn cache_server_confirmation_tokens_from_response(state: &McpState, data: &serde_json::Value) {
  let Some(token) = data
    .get("confirmation_token")
    .and_then(|v| v.as_str())
    .filter(|t| is_valid_confirmation_token_format(t))
  else {
    return;
  };

  let record_pkg = |pkg_val: &serde_json::Value| {
    let Some(pkg_id) = pkg_val.get("package_id").and_then(|v| v.as_str()) else {
      return;
    };
    let pkg_ver = pkg_val.get("version").and_then(|v| v.as_str());
    state.record_server_confirmation_token(pkg_id, pkg_ver, token);
  };

  if let Some(rec) = data.get("recommended") {
    record_pkg(rec);
  }
  if let Some(jfx_pkg) = data.get("jfx_package") {
    record_pkg(jfx_pkg);
  }
  if let Some(alts) = data.get("alternatives").and_then(|v| v.as_array()) {
    for alt in alts {
      record_pkg(alt);
    }
  }
}

fn canonical_json_value(v: &serde_json::Value) -> serde_json::Value {
  match v {
    serde_json::Value::Object(map) => {
      let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
      entries.sort_by(|a, b| a.0.cmp(b.0));
      let mut out = serde_json::Map::with_capacity(entries.len());
      for (k, val) in entries {
        out.insert(k.clone(), canonical_json_value(val));
      }
      serde_json::Value::Object(out)
    }
    serde_json::Value::Array(arr) => {
      serde_json::Value::Array(arr.iter().map(canonical_json_value).collect())
    }
    other => other.clone(),
  }
}

/// Compute a deterministic, domain-separated SHA-256 plan digest binding a
/// single-use `local_consent_token` to the exact verified package content.
pub fn compute_verified_package_plan_digest(
  verified: &crate::agent::fix_flow::VerifiedPackage,
) -> String {
  use sha2::{Digest, Sha256};

  fn update_str(h: &mut Sha256, s: &str) {
    h.update((s.len() as u64).to_le_bytes());
    h.update(s.as_bytes());
  }

  let mut h = Sha256::new();
  update_str(&mut h, "justfixit-mcp-plan-v1");
  match verified {
    crate::agent::fix_flow::VerifiedPackage::Wire(loaded) => {
      update_str(&mut h, "wire");
      update_str(&mut h, &loaded.package_id);
      update_str(&mut h, &loaded.version);
      update_str(&mut h, &loaded.jfx_version);
      let canonical = canonical_json_value(&loaded.raw);
      let serialized = serde_json::to_string(&canonical).unwrap_or_default();
      update_str(&mut h, &serialized);
    }
    crate::agent::fix_flow::VerifiedPackage::Legacy(pkg) => {
      update_str(&mut h, "legacy");
      update_str(&mut h, &pkg.name);
      update_str(&mut h, &pkg.version);
      let serialized = serde_json::to_value(pkg)
        .map(|v| serde_json::to_string(&canonical_json_value(&v)).unwrap_or_default())
        .unwrap_or_default();
      update_str(&mut h, &serialized);
    }
  }
  format!("{:x}", h.finalize())
}

fn open_verified_active_cache_and_load(
  state: &McpState,
  package_id: &str,
  package_version: &str,
) -> Result<
  (
    std::path::PathBuf,
    crate::cache::PackageCache,
    crate::agent::fix_flow::VerifiedPackage,
    String,
  ),
  ToolError,
> {
  let base_dir = state
    .base_dir()
    .ok_or_else(|| ToolError::Api("could not resolve agent base directory".into()))?;
  let catalog_base_dir = if state.has_custom_base_dir() {
    crate::cache::resolve_effective_catalog_base_dir_for(&base_dir, None)
  } else {
    crate::cache::resolve_effective_catalog_base_dir(&base_dir)
      .map_err(|e| ToolError::Api(format!("invalid catalog configuration: {e}")))?
  };
  let cache = crate::cache::PackageCache::open_active(&catalog_base_dir)
    .map_err(|e| ToolError::Api(format!("active package cache unavailable: {e}")))?;

  let v1_keys = state.effective_trusted_keys();
  let (v2_keys, policy) = state.effective_v2_trust_config();
  let (verified, sha256_hex) =
    crate::agent::fix_flow::load_cached_verified_package_versioned_with_policy_and_hash(
      &cache,
      package_id,
      Some(package_version),
      &v1_keys,
      &v2_keys,
      policy,
    )
    .map_err(|e| match e {
      crate::agent::fix_flow::FixFlowError::SignatureRejected { reason, .. } => {
        ToolError::Api(format!("package signature verification failed: {reason}"))
      }
      crate::agent::fix_flow::FixFlowError::NoTrustedKey => {
        ToolError::Api("no trusted public key configured for JFX verification".into())
      }
      other => ToolError::Api(format!("verified cache lookup failed: {other}")),
    })?;

  Ok((base_dir, cache, verified, sha256_hex))
}

/// Compute the deterministic `plan_digest` for a cached, signature-verified
/// `(package_id, package_version)` before minting an out-of-band
/// `local_consent_token`.
pub fn compute_cached_plan_digest(
  state: &McpState,
  package_id: &str,
  package_version: &str,
) -> Result<String, ToolError> {
  let (_, _, verified, _) =
    open_verified_active_cache_and_load(state, package_id, package_version)?;
  Ok(compute_verified_package_plan_digest(&verified))
}

// ═════════════════════════════════════════════════════════════════════════════
// Tool 4: justfixit_execute_fix
// ═════════════════════════════════════════════════════════════════════════════

pub struct ExecuteFixTool;

#[derive(Debug, Deserialize, JsonSchema, Default)]
pub struct ExecuteFixParams {
  /// The ID of the JFX package to execute.
  pub package_id: String,
  /// The version of the JFX package.
  pub package_version: String,
  /// Optional problem ID from diagnosis (hashed for anonymized outcome reporting).
  pub problem_id: Option<String>,
  /// User must explicitly confirm execution. Required.
  pub user_confirmed: Option<bool>,
  /// Single-use, server-minted local consent token bound to `(package_id, package_version, plan_digest)`.
  /// Self-asserted `user_confirmed: true` without a valid token is rejected.
  #[serde(alias = "consent_token")]
  pub local_consent_token: Option<String>,
  /// Single-use Repair API confirmation token returned by `justfixit_get_fix`.
  /// Required when `!local_only` and a Repair API URL is configured (unless executing
  /// purely from local verified cache under offline/local mode).
  #[serde(alias = "confirmation_token")]
  pub server_confirmation_token: Option<String>,
  /// Explicit opt-in to execute purely from local verified active cache when
  /// offline / unconfigured without a Repair API endpoint.
  pub local_cache_only: Option<bool>,
  /// Optional dry-run preview flag (validates and previews without mutating disk).
  pub dry_run: Option<bool>,
}

impl ToolBase for ExecuteFixTool {
  type Parameter = ExecuteFixParams;
  type Output = JsonResult;
  type Error = ToolError;

  fn name() -> Cow<'static, str> {
    "justfixit_execute_fix".into()
  }

  fn description() -> Option<Cow<'static, str>> {
    Some(
      "Execute a verified fix package from the local active cache. Requires explicit \
       user consent backed by a single-use local consent token bound to \
       (package_id, package_version, plan_digest), Repair API confirmation token \
       when cloud approval is active, kill-switch checks, targeted-file snapshot/backup, \
       post-fix verification, and automatic rollback on failure."
        .into(),
    )
  }
}

impl AsyncTool<McpState> for ExecuteFixTool {
  async fn invoke(state: &McpState, params: ExecuteFixParams) -> Result<JsonResult, ToolError> {
    Self::invoke_with_kid_mode(
      state,
      params,
      crate::comms::ipc_server::is_kid_mode_active(),
    )
    .await
  }
}

impl ExecuteFixTool {
  async fn invoke_with_kid_mode(
    state: &McpState,
    params: ExecuteFixParams,
    kid_mode: bool,
  ) -> Result<JsonResult, ToolError> {
    if kid_mode {
      return Err(ToolError::Validation(
        "justfixit_execute_fix is disabled while Kid Mode is active".into(),
      ));
    }
    if params.package_id.is_empty() {
      return Err(ToolError::Validation("package_id is required".into()));
    }
    if params.package_version.is_empty() {
      return Err(ToolError::Validation("package_version is required".into()));
    }
    validate_id_string(&params.package_id, "package_id")?;
    validate_version_string(&params.package_version, "package_version")?;
    if let Some(ref pid) = params.problem_id {
      if pid.is_empty() {
        return Err(ToolError::Validation("problem_id must not be empty".into()));
      }
      validate_id_string(pid, "problem_id")?;
    }

    if params.user_confirmed != Some(true) {
      return Err(ToolError::ConsentRequired);
    }
    let Some(local_token) = params.local_consent_token.as_deref() else {
      return Err(ToolError::ConsentRequired);
    };
    if !state.has_matching_consent_token(local_token, &params.package_id, &params.package_version) {
      return Err(ToolError::ConsentRequired);
    }

    if let Some(raw_server_tok) = params.server_confirmation_token.as_deref()
      && !is_valid_confirmation_token_format(raw_server_tok)
    {
      return Err(ToolError::Validation(
        "server_confirmation_token contains invalid characters or exceeds maximum length".into(),
      ));
    }

    let offline_local_mode = if state.is_local_only() {
      true
    } else if state.api_url.is_none() {
      if params.local_cache_only == Some(true) {
        true
      } else {
        state.require_api_url().map_err(ToolError::Api)?;
        unreachable!("require_api_url returns Err when api_url is None");
      }
    } else {
      false
    };

    if !offline_local_mode
      && !state.has_server_confirmation_token(
        &params.package_id,
        &params.package_version,
        params.server_confirmation_token.as_deref(),
      )
    {
      return Err(ToolError::Validation(
        "server_confirmation_token is required when calling Repair API; call justfixit_get_fix first"
          .into(),
      ));
    }

    // 1. Load and cryptographically verify the exact package version from the
    //    active cache via `load_verified_with_policy` before any mutation.
    let (base_dir, cache, verified, package_sha256) =
      open_verified_active_cache_and_load(state, &params.package_id, &params.package_version)?;
    let plan_digest = compute_verified_package_plan_digest(&verified);

    // 2. Validate and atomically consume the single-use `local_consent_token`
    //    bound to `(package_id, package_version, plan_digest)`.
    if !state.consume_consent_token(
      local_token,
      &params.package_id,
      &params.package_version,
      &plan_digest,
    ) {
      return Err(ToolError::ConsentRequired);
    }

    // 3. Enforce local on-disk kill switch + remote signed catalog kill switch
    //    before contacting Repair API or executing anything.
    let mut gates = crate::agent::executor::ExecutionGates::new(
      Some(crate::safety::kill_switch::KillSwitch::new(&base_dir)),
      crate::agent::executor::ConsentGate::token(local_token.to_string(), local_token.to_string()),
    )
    .with_catalog_kill_switch_dir(cache.kill_switch_dir().to_path_buf())
    .with_undo_base_dir(base_dir.clone());
    if base_dir.file_name() == Some(std::ffi::OsStr::new(".justfixit"))
      && let Some(home) = base_dir.parent()
    {
      gates = gates.with_backup_home(home.to_path_buf());
    }
    gates = gates.with_catalog_revocation_check(base_dir.clone());
    let (resolved_gates, _) =
      crate::agent::fix_flow::resolve_gates_for_verified_package(&verified, &gates, None);
    resolved_gates
      .check_package(&params.package_id, &params.package_version)
      .map_err(|e| ToolError::Api(format!("execution refused by safety gate: {e}")))?;

    // 4. In cloud-connected mode (`!local_only`), forward `confirmation_token`
    //    to `POST /api/v1/fix/execute` (pull-only approval gate) and fail closed
    //    if not approved.
    let api_approval = if offline_local_mode {
      serde_json::Value::Null
    } else {
      let Some(server_conf_token) = state.consume_server_confirmation_token(
        &params.package_id,
        &params.package_version,
        params.server_confirmation_token.as_deref(),
      ) else {
        return Err(ToolError::Validation(
          "server_confirmation_token is required when calling Repair API; call justfixit_get_fix first"
            .into(),
        ));
      };
      let body = serde_json::json!({
        "package_id": params.package_id,
        "version": params.package_version,
        "user_confirmed": true,
        "agent_id": "local-agent",
        "confirmation_token": server_conf_token,
        "consent_method": "explicit_token",
        "consent_timestamp": chrono::Utc::now().to_rfc3339(),
      });
      let approval = api_post(state, "/api/v1/fix/execute", &body).await?;
      if approval.get("approved").and_then(|v| v.as_bool()) != Some(true) {
        return Err(ToolError::Api(
          "Repair API did not approve fix execution".into(),
        ));
      }
      approval
    };

    let verify_criteria_count = match &verified {
      crate::agent::fix_flow::VerifiedPackage::Wire(loaded) => {
        justfixit_jfx::interpreter::JfxExecutionPlan::from_raw(&loaded.raw)
          .map(|p| p.verify_criteria.len())
          .unwrap_or(0)
      }
      crate::agent::fix_flow::VerifiedPackage::Legacy(_) => 0,
    };

    // 5. Execute locally through the real safety pipeline (targeted-file
    //    snapshot/backup + JFX execution + post-fix verify + auto-rollback).
    let dry_run = params.dry_run.unwrap_or(false);
    let trusted_keys = state.effective_trusted_keys();
    let (outcome, backup_scope) =
      crate::agent::fix_flow::execute_verified_package_with_keys_and_context(
        verified,
        &trusted_keys,
        &resolved_gates,
        None,
        dry_run,
      )
      .await
      .map_err(|e| ToolError::Api(format!("local fix execution failed: {e}")))?;

    // 6. Wire live anonymized OutcomeReporter strictly gated on
    //    `!local_only && telemetry_enabled && api_url.is_some()` (never on dry-run).
    let mut outcome_reported = false;
    if !dry_run && !state.is_local_only() && state.is_telemetry_enabled() && state.api_url.is_some()
    {
      let reporter = crate::agent::outcome_reporter::OutcomeReporter::from_gated_config(
        state.api_url.as_deref(),
        Some(state.api_key()),
        state.is_local_only(),
        state.is_telemetry_enabled(),
        Some(&base_dir),
      );
      if reporter.is_enabled() {
        let problem_sig = params.problem_id.as_deref().unwrap_or(&params.package_id);
        let record = reporter.build_outcome(
          &outcome,
          f64::from(outcome.health_before.value()),
          f64::from(outcome.health_after.value()),
          problem_sig,
          &package_sha256,
        );
        match reporter.report(record).await {
          Ok(()) => outcome_reported = true,
          Err(e) => {
            tracing::warn!(error = %e, "MCP execute_fix outcome reporting failed (non-fatal)");
          }
        }
      }
    }

    let status_str = match outcome.status {
      crate::ExecutionStatus::Success => "success",
      crate::ExecutionStatus::PartialSuccess => "partial_success",
      crate::ExecutionStatus::Failed => "failed",
      crate::ExecutionStatus::RolledBack => "rolled_back",
      crate::ExecutionStatus::Aborted => "aborted",
    };
    let verification_status =
      if outcome.rolled_back || matches!(outcome.status, crate::ExecutionStatus::RolledBack) {
        "failed_rolled_back"
      } else if !matches!(outcome.status, crate::ExecutionStatus::Success) {
        "failed"
      } else if verify_criteria_count > 0 {
        "passed"
      } else {
        "passed_no_criteria"
      };

    Ok(JsonResult {
      data: serde_json::json!({
        "executed_locally": !dry_run,
        "dry_run": dry_run,
        "mode": if offline_local_mode { "local_cache" } else { "cloud_approved_local_exec" },
        "package_id": params.package_id,
        "package_version": params.package_version,
        "plan_digest": plan_digest,
        "package_sha256": package_sha256,
        "status": status_str,
        "steps_completed": outcome.steps_completed,
        "steps_total": outcome.steps_total,
        "rolled_back": outcome.rolled_back,
        "verification": {
          "status": verification_status,
          "criteria_checked": verify_criteria_count,
        },
        "backup_scope": backup_scope,
        "undo_handle": outcome.undo_handle,
        "changed_paths": outcome.changed_paths,
        "health_before": outcome.health_before.value(),
        "health_after": outcome.health_after.value(),
        "error": outcome.error,
        "outcome_reported": outcome_reported,
        "api_approval": api_approval,
      }),
    })
  }
}

// ═════════════════════════════════════════════════════════════════════════════
// Tool 5: justfixit_report_outcome
// ═════════════════════════════════════════════════════════════════════════════

pub struct ReportOutcomeTool;

#[derive(Debug, Deserialize, JsonSchema, Default)]
pub struct ReportOutcomeParams {
  /// The fix package ID.
  pub fix_id: String,
  /// The execution ID from execute_fix result.
  pub execution_id: Option<String>,
  /// The problem ID from the diagnosis.
  pub problem_id: Option<String>,
  /// The outcome: "success", "failure", "partial", or "rollback".
  pub outcome: String,
  /// Change in system health score after the fix.
  pub health_delta: f64,
  /// How long the fix took to execute, in seconds.
  pub execution_time_seconds: Option<f64>,
}

impl ToolBase for ReportOutcomeTool {
  type Parameter = ReportOutcomeParams;
  type Output = JsonResult;
  type Error = ToolError;

  fn name() -> Cow<'static, str> {
    "justfixit_report_outcome".into()
  }

  fn description() -> Option<Cow<'static, str>> {
    Some(
      "Report the outcome of a fix execution. Sends anonymized results to the \
       learning engine to improve future fix recommendations."
        .into(),
    )
  }
}

impl AsyncTool<McpState> for ReportOutcomeTool {
  async fn invoke(state: &McpState, params: ReportOutcomeParams) -> Result<JsonResult, ToolError> {
    if params.fix_id.is_empty() {
      return Err(ToolError::Validation("fix_id is required".into()));
    }
    validate_id_string(&params.fix_id, "fix_id")?;
    if let Some(ref eid) = params.execution_id {
      validate_id_string(eid, "execution_id")?;
    }
    if let Some(ref pid) = params.problem_id {
      validate_id_string(pid, "problem_id")?;
    }
    if !["success", "failure", "partial", "rollback"].contains(&params.outcome.as_str()) {
      return Err(ToolError::Validation(
        "outcome must be success, failure, partial, or rollback".into(),
      ));
    }
    if let Some(t) = params.execution_time_seconds {
      if t < 0.0 {
        return Err(ToolError::Validation(
          "execution_time_seconds must be non-negative".into(),
        ));
      }
    }

    let body = serde_json::json!({
      "execution_id": params.execution_id.unwrap_or_else(|| format!("exec_{}", params.fix_id)),
      "fix_id": params.fix_id,
      "problem_id": params.problem_id.unwrap_or_else(|| format!("prob_{}", params.fix_id)),
      "outcome": params.outcome,
      "health_delta": params.health_delta,
      "execution_time_seconds": params.execution_time_seconds.unwrap_or(0.0),
    });

    let data = api_post(state, "/api/v1/outcome", &body).await?;
    Ok(JsonResult { data })
  }
}

// ═════════════════════════════════════════════════════════════════════════════
// Tool 6: justfixit_health
// ═════════════════════════════════════════════════════════════════════════════

pub struct HealthTool;

#[derive(Debug, Deserialize, JsonSchema, Default)]
pub struct HealthParams {
  /// Optional list of specific metric names to retrieve.
  pub metrics: Option<Vec<String>>,
}

impl ToolBase for HealthTool {
  type Parameter = HealthParams;
  type Output = JsonResult;
  type Error = ToolError;

  fn name() -> Cow<'static, str> {
    "justfixit_health".into()
  }

  fn description() -> Option<Cow<'static, str>> {
    Some(
      "Get the current system health score and key metrics. \
       Optionally request only specific metrics."
        .into(),
    )
  }
}

impl AsyncTool<McpState> for HealthTool {
  async fn invoke(state: &McpState, params: HealthParams) -> Result<JsonResult, ToolError> {
    if let Some(ref metrics) = params.metrics {
      if metrics.len() > 50 {
        return Err(ToolError::Validation("too many metrics (max 50)".into()));
      }
      for m in metrics {
        validate_safe_string(m, "metric name")?;
        if m.len() > 100 {
          return Err(ToolError::Validation(
            "metric name too long (max 100 chars)".into(),
          ));
        }
      }
    }

    let path = if let Some(ref metrics) = params.metrics {
      if metrics.is_empty() {
        "/api/v1/health".to_string()
      } else {
        format!(
          "/api/v1/health?metrics={}",
          urlencoding::encode(&metrics.join(","))
        )
      }
    } else {
      "/api/v1/health".to_string()
    };

    let data = api_get(state, &path).await?;
    Ok(JsonResult { data })
  }
}

// ─── Validation helpers ──────────────────────────────────────────────────────

/// Validates that a string contains only safe characters for query params.
fn validate_safe_string(s: &str, field: &str) -> Result<(), ToolError> {
  if s.len() > 50 {
    return Err(ToolError::Validation(format!(
      "{field} must be 50 characters or fewer"
    )));
  }
  if !s
    .chars()
    .all(|c| c.is_alphanumeric() || c == '.' || c == '-' || c == '_')
  {
    return Err(ToolError::Validation(format!(
      "{field} must contain only alphanumeric characters, dots, hyphens, and underscores"
    )));
  }
  Ok(())
}

/// Validates ID strings (allows slashes in addition to safe chars, rejects `..`).
fn validate_id_string(s: &str, field: &str) -> Result<(), ToolError> {
  if s.len() > 128 {
    return Err(ToolError::Validation(format!(
      "{field} must be 128 characters or fewer"
    )));
  }
  if s.contains("..") || s.starts_with('/') || s.ends_with('/') {
    return Err(ToolError::Validation(format!(
      "{field} must not contain path traversal segments"
    )));
  }
  if !s
    .chars()
    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' || c == '/')
  {
    return Err(ToolError::Validation(format!(
      "{field} must contain only alphanumeric characters, dots, hyphens, slashes, and underscores"
    )));
  }
  Ok(())
}

/// Validates version strings (allows + for semver build metadata, rejects `..`).
fn validate_version_string(s: &str, field: &str) -> Result<(), ToolError> {
  if s.len() > 64 {
    return Err(ToolError::Validation(format!(
      "{field} must be 64 characters or fewer"
    )));
  }
  if s.contains("..") {
    return Err(ToolError::Validation(format!(
      "{field} must not contain path traversal segments"
    )));
  }
  if !s
    .chars()
    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' || c == '+')
  {
    return Err(ToolError::Validation(format!(
      "{field} must be a valid semver-like string"
    )));
  }
  Ok(())
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn test_validate_safe_string_valid() {
    assert!(validate_safe_string("macos", "platform").is_ok());
    assert!(validate_safe_string("windows-10.0", "platform").is_ok());
    assert!(validate_safe_string("arm_64", "platform").is_ok());
  }

  #[test]
  fn test_validate_safe_string_rejects_injection() {
    assert!(validate_safe_string("'; DROP TABLE", "platform").is_err());
    assert!(validate_safe_string("foo bar", "platform").is_err());
    assert!(validate_safe_string("../../../etc/passwd", "platform").is_err());
  }

  #[test]
  fn test_validate_safe_string_too_long() {
    let long = "a".repeat(51);
    assert!(validate_safe_string(&long, "platform").is_err());
  }

  #[test]
  fn test_validate_id_string_valid() {
    assert!(validate_id_string("disk-space-low", "problem_id").is_ok());
    assert!(validate_id_string("vendor/wifi-fix-1.0", "problem_id").is_ok());
  }

  #[test]
  fn test_validate_id_string_rejects_injection() {
    assert!(validate_id_string("id; rm -rf /", "problem_id").is_err());
  }

  #[test]
  fn test_validate_version_string_valid() {
    assert!(validate_version_string("1.0.0", "version").is_ok());
    assert!(validate_version_string("1.0.0-beta+build.123", "version").is_ok());
  }

  #[test]
  fn test_validate_version_string_rejects_injection() {
    assert!(validate_version_string("1.0; echo pwned", "version").is_err());
  }

  fn make_test_state() -> McpState {
    McpState::new("http://localhost:8080".into(), "test-key-1234".into())
  }

  #[tokio::test]
  async fn test_search_empty_query() {
    let state = make_test_state();
    let params = SearchParams {
      query: String::new(),
      ..Default::default()
    };
    let result = SearchTool::invoke(&state, params).await;
    assert!(result.is_err());
    assert!(
      result
        .unwrap_err()
        .to_string()
        .contains("query is required")
    );
  }

  #[tokio::test]
  async fn test_search_query_too_long() {
    let state = make_test_state();
    let params = SearchParams {
      query: "x".repeat(501),
      ..Default::default()
    };
    let result = SearchTool::invoke(&state, params).await;
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("500 characters"));
  }

  #[tokio::test]
  async fn test_search_invalid_platform() {
    let state = make_test_state();
    let params = SearchParams {
      query: "wifi issue".into(),
      platform: Some("'; DROP TABLE fixes".into()),
      ..Default::default()
    };
    let result = SearchTool::invoke(&state, params).await;
    assert!(result.is_err());
  }

  #[tokio::test]
  async fn test_search_invalid_min_score() {
    let state = make_test_state();
    let params = SearchParams {
      query: "wifi".into(),
      min_score: Some(1.5),
      ..Default::default()
    };
    let result = SearchTool::invoke(&state, params).await;
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("min_score"));
  }

  #[tokio::test]
  async fn test_search_invalid_limit() {
    let state = make_test_state();
    let params = SearchParams {
      query: "wifi".into(),
      limit: Some(101),
      ..Default::default()
    };
    let result = SearchTool::invoke(&state, params).await;
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("limit"));
  }

  #[tokio::test]
  async fn test_get_fix_empty_problem_id() {
    let state = make_test_state();
    let params = GetFixParams {
      problem_id: String::new(),
      ..Default::default()
    };
    let result = GetFixTool::invoke(&state, params).await;
    assert!(result.is_err());
    assert!(
      result
        .unwrap_err()
        .to_string()
        .contains("problem_id is required")
    );
  }

  #[tokio::test]
  async fn test_get_fix_invalid_tier() {
    let state = make_test_state();
    let params = GetFixParams {
      problem_id: "disk-full".into(),
      tier_preference: Some("invalid_tier".into()),
      ..Default::default()
    };
    let result = GetFixTool::invoke(&state, params).await;
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("tier_preference"));
  }

  #[tokio::test]
  async fn test_execute_fix_missing_consent() {
    let state = make_test_state();
    let params = ExecuteFixParams {
      package_id: "wifi-fix".into(),
      package_version: "1.0.0".into(),
      user_confirmed: None,
      local_consent_token: None,
      ..Default::default()
    };
    let result = ExecuteFixTool::invoke(&state, params).await;
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("consent"));
  }

  #[tokio::test]
  async fn test_execute_fix_rejects_self_asserted_consent_without_token() {
    let state = make_test_state();
    let params = ExecuteFixParams {
      package_id: "wifi-fix".into(),
      package_version: "1.0.0".into(),
      user_confirmed: Some(true),
      local_consent_token: None,
      ..Default::default()
    };
    let result = ExecuteFixTool::invoke(&state, params).await;
    assert!(matches!(result, Err(ToolError::ConsentRequired)));
  }

  #[tokio::test]
  async fn test_execute_fix_rejects_mismatched_consent_token() {
    let state = make_test_state();
    let token = state.issue_consent_token("other-fix", "1.0.0", &"a".repeat(64));
    let params = ExecuteFixParams {
      package_id: "wifi-fix".into(),
      package_version: "1.0.0".into(),
      user_confirmed: Some(true),
      local_consent_token: Some(token),
      ..Default::default()
    };
    let result = ExecuteFixTool::invoke(&state, params).await;
    assert!(matches!(result, Err(ToolError::ConsentRequired)));
  }

  #[test]
  fn test_diagnose_sanitizes_pii_and_secrets() {
    let state = SystemState {
      processes: vec![ProcessInfo {
        name: "/Users/alice/bin/my-app".into(),
        pid: 42,
        cpu_percent: None,
        memory_mb: None,
      }],
      network: NetworkInfo {
        connected: true,
        adapters: vec![NetworkAdapter {
          name: "en0".into(),
          adapter_type: "wifi".into(),
          status: "up".into(),
          ip_address: Some("192.168.1.42".into()),
        }],
        dns_servers: Some(vec!["192.168.1.1".into()]),
      },
      disk: vec![DiskInfo {
        drive: "/Users/alice/Documents".into(),
        total_gb: 500.0,
        free_gb: 100.0,
        filesystem: "apfs".into(),
        health: None,
      }],
      errors: vec![ErrorEntry {
        source: "C:\\Users\\Jane Doe\\AppData\\helper.exe".into(),
        code: None,
        message: "local_only: private browser origin https://secret.example profile: Personal"
          .into(),
        timestamp: "2026-12-13T00:00:00Z".into(),
        severity: "error".into(),
      }],
      symptoms: vec![
        "token sk-ant-abcdefghijklmnopqrstuvwxyz123456 failed".into(),
        "local_only: raw push origin https://hidden.example profile: Work".into(),
        "Connect failed https://bad.example/path from /Users/alice/docs/note.txt (alice@example.com, 10.0.0.5)".into(),
      ],
      ..Default::default()
    };
    let clean = sanitize_mcp_system_state(state);
    assert_eq!(clean.processes[0].name, "my-app");
    assert_eq!(clean.network.adapters[0].ip_address, None);
    assert_eq!(clean.network.dns_servers, None);
    assert_eq!(clean.disk[0].drive, "/[redacted]");
    assert_eq!(clean.errors[0].source, "[path-redacted]");
    assert_eq!(clean.errors[0].message, "[local-only redacted]");
    assert_eq!(clean.symptoms.len(), 2);
    assert!(!clean.symptoms[0].contains("sk-ant-"));
    assert!(!clean.symptoms.iter().any(|s| s.contains("hidden.example")));
    assert!(!clean.symptoms[1].contains("bad.example"));
    assert!(!clean.symptoms[1].contains("alice"));
    assert!(!clean.symptoms[1].contains("10.0.0.5"));
    assert!(clean.symptoms[1].contains("[origin-redacted]"));
    assert!(clean.symptoms[1].contains("[path-redacted]"));
    assert!(clean.symptoms[1].contains("[email-redacted]"));
    assert!(clean.symptoms[1].contains("[ip-redacted]"));
  }

  #[tokio::test]
  async fn test_execute_fix_empty_package_id() {
    let state = make_test_state();
    let params = ExecuteFixParams {
      package_id: String::new(),
      package_version: "1.0.0".into(),
      user_confirmed: Some(true),
      local_consent_token: None,
      ..Default::default()
    };
    let result = ExecuteFixTool::invoke(&state, params).await;
    assert!(result.is_err());
    assert!(
      result
        .unwrap_err()
        .to_string()
        .contains("package_id is required")
    );
  }

  #[tokio::test]
  async fn test_execute_fix_invalid_version() {
    let state = make_test_state();
    let params = ExecuteFixParams {
      package_id: "wifi-fix".into(),
      package_version: "1.0; echo pwned".into(),
      user_confirmed: Some(true),
      local_consent_token: None,
      ..Default::default()
    };
    let result = ExecuteFixTool::invoke(&state, params).await;
    assert!(result.is_err());
  }

  #[tokio::test]
  async fn test_report_outcome_empty_fix_id() {
    let state = make_test_state();
    let params = ReportOutcomeParams {
      fix_id: String::new(),
      outcome: "success".into(),
      health_delta: 5.0,
      ..Default::default()
    };
    let result = ReportOutcomeTool::invoke(&state, params).await;
    assert!(result.is_err());
    assert!(
      result
        .unwrap_err()
        .to_string()
        .contains("fix_id is required")
    );
  }

  #[tokio::test]
  async fn test_report_outcome_invalid_outcome() {
    let state = make_test_state();
    let params = ReportOutcomeParams {
      fix_id: "wifi-fix".into(),
      outcome: "maybe".into(),
      health_delta: 5.0,
      ..Default::default()
    };
    let result = ReportOutcomeTool::invoke(&state, params).await;
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("outcome"));
  }

  #[tokio::test]
  async fn test_report_outcome_negative_time() {
    let state = make_test_state();
    let params = ReportOutcomeParams {
      fix_id: "wifi-fix".into(),
      outcome: "success".into(),
      health_delta: 5.0,
      execution_time_seconds: Some(-1.0),
      ..Default::default()
    };
    let result = ReportOutcomeTool::invoke(&state, params).await;
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("non-negative"));
  }

  #[tokio::test]
  async fn test_health_too_many_metrics() {
    let state = make_test_state();
    let params = HealthParams {
      metrics: Some((0..51).map(|i| format!("metric{i}")).collect()),
    };
    let result = HealthTool::invoke(&state, params).await;
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("too many metrics"));
  }

  #[tokio::test]
  async fn test_health_invalid_metric_name() {
    let state = make_test_state();
    let params = HealthParams {
      metrics: Some(vec!["cpu; rm -rf /".into()]),
    };
    let result = HealthTool::invoke(&state, params).await;
    assert!(result.is_err());
  }

  #[tokio::test]
  async fn test_diagnose_empty_state() {
    let state = make_test_state();
    let params = DiagnoseParams {
      system_state: SystemState::default(),
    };
    let result = DiagnoseTool::invoke(&state, params).await;
    assert!(result.is_err());
    assert!(
      result
        .unwrap_err()
        .to_string()
        .contains("symptoms or errors")
    );
  }

  #[tokio::test]
  async fn test_diagnose_too_many_symptoms() {
    let state = make_test_state();
    let params = DiagnoseParams {
      system_state: SystemState {
        symptoms: (0..51).map(|i| format!("symptom {i}")).collect(),
        ..Default::default()
      },
    };
    let result = DiagnoseTool::invoke(&state, params).await;
    assert!(result.is_err());
    assert!(
      result
        .unwrap_err()
        .to_string()
        .contains("too many symptoms")
    );
  }

  #[tokio::test]
  async fn test_diagnose_symptom_too_long() {
    let state = make_test_state();
    let params = DiagnoseParams {
      system_state: SystemState {
        symptoms: vec!["x".repeat(1001)],
        ..Default::default()
      },
    };
    let result = DiagnoseTool::invoke(&state, params).await;
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("too long"));
  }

  fn sign_mcp_test_wire_package(mut raw: serde_json::Value) -> (Vec<u8>, String) {
    use ed25519_dalek::{Signer, SigningKey};
    use std::fmt::Write as _;

    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let pubkey_bytes = signing_key.verifying_key().to_bytes();
    let mut pubkey_hex = String::with_capacity(64);
    for b in pubkey_bytes {
      let _ = write!(pubkey_hex, "{b:02x}");
    }
    let content_hash = justfixit_jfx::recompute_content_hash(&raw).expect("canonical hash");
    let sig_bytes = signing_key.sign(content_hash.as_bytes()).to_bytes();
    let mut sig_hex = String::with_capacity(128);
    for b in sig_bytes {
      let _ = write!(sig_hex, "{b:02x}");
    }
    raw["signatures"] = serde_json::json!({
      "signature_format": "ed25519",
      "content_hash": content_hash,
      "platform": {
        "signer": "mcp-test-key",
        "signature": sig_hex,
      }
    });
    let bytes = serde_json::to_vec_pretty(&raw).expect("serialize signed pkg");
    (bytes, pubkey_hex)
  }

  fn seed_mcp_test_cache(
    home: &std::path::Path,
    package_id: &str,
    version: &str,
    modify_path: &std::path::Path,
    verify_criterion: &str,
  ) -> String {
    let base_dir = home.join(".justfixit");
    let mut cache = crate::cache::PackageCache::new(&base_dir).unwrap();
    let (bytes, pubkey_hex) = sign_mcp_test_wire_package(serde_json::json!({
      "jfx_version": "1.0",
      "package_id": package_id,
      "version": version,
      "metadata": {
        "name": "Local Config Repair",
        "description": "Updates user configuration setting",
        "category": "other",
        "platform": ["macos", "windows", "linux"],
        "risk_level": "low"
      },
      "execution": {
        "steps": [{
          "step": 1,
          "op": format!("MODIFY_CONFIG '{}' 'mode' 'fixed'", modify_path.display()),
          "on_fail": "ROLLBACK"
        }]
      },
      "rollback": {
        "steps": [{
          "step": 1,
          "op": "LOG 'restored config'"
        }]
      },
      "verification": {
        "success_criteria": [verify_criterion],
        "timeout_minutes": 1
      }
    }));
    cache
      .save_package(package_id, version, 1, &[], &[], &bytes)
      .unwrap();
    pubkey_hex
  }

  #[derive(Debug, Clone)]
  struct RecordedHttpRequest {
    method: String,
    path: String,
    body: serde_json::Value,
  }

  async fn spawn_mcp_mock_api(
    fix_package_id: String,
    fix_version: String,
    confirmation_token: String,
    approved: bool,
  ) -> (
    String,
    std::sync::Arc<std::sync::Mutex<Vec<RecordedHttpRequest>>>,
    tokio::task::JoinHandle<()>,
  ) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let recorded_clone = std::sync::Arc::clone(&recorded);

    let handle = tokio::spawn(async move {
      loop {
        let Ok((mut stream, _)) = listener.accept().await else {
          break;
        };
        let recorded_req = std::sync::Arc::clone(&recorded_clone);
        let pkg_id = fix_package_id.clone();
        let pkg_ver = fix_version.clone();
        let conf_tok = confirmation_token.clone();
        tokio::spawn(async move {
          let mut buf = Vec::new();
          let mut chunk = [0u8; 4096];
          let mut header_end = None;
          let mut content_len = 0usize;
          while let Ok(n) = stream.read(&mut chunk).await {
            if n == 0 {
              break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if header_end.is_none()
              && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
              let hdr_str = String::from_utf8_lossy(&buf[..pos]);
              for line in hdr_str.lines() {
                if let Some((k, v)) = line.split_once(':')
                  && k.trim().eq_ignore_ascii_case("content-length")
                {
                  content_len = v.trim().parse().unwrap_or(0);
                }
              }
              header_end = Some(pos + 4);
            }
            if let Some(end) = header_end
              && buf.len() >= end + content_len
            {
              break;
            }
          }
          let Some(end) = header_end else {
            return;
          };
          let hdr_str = String::from_utf8_lossy(&buf[..end]);
          let first_line = hdr_str.lines().next().unwrap_or("");
          let mut parts = first_line.split_whitespace();
          let method = parts.next().unwrap_or("").to_string();
          let path = parts.next().unwrap_or("").to_string();
          let body_bytes = &buf[end..(end + content_len).min(buf.len())];
          let body_json: serde_json::Value =
            serde_json::from_slice(body_bytes).unwrap_or(serde_json::Value::Null);

          if let Ok(mut list) = recorded_req.lock() {
            list.push(RecordedHttpRequest {
              method: method.clone(),
              path: path.clone(),
              body: body_json,
            });
          }

          let (status, resp_json) = if path == "/api/v1/auth/verify" {
            ("200 OK", serde_json::json!({ "valid": true }))
          } else if path.starts_with("/api/v1/fix/execute") {
            (
              "200 OK",
              serde_json::json!({
                "execution_id": "exec_mock_1",
                "approved": approved,
                "risk_score": 0.1
              }),
            )
          } else if path.starts_with("/api/v1/fix/") {
            (
              "200 OK",
              serde_json::json!({
                "recommended": {
                  "package_id": pkg_id,
                  "version": pkg_ver
                },
                "alternatives": [],
                "risk_score": 0.1,
                "confirmation_token": conf_tok
              }),
            )
          } else if path == "/api/v1/outcomes" {
            ("201 Created", serde_json::json!({ "acknowledged": true }))
          } else {
            ("404 Not Found", serde_json::json!({ "error": "not found" }))
          };
          let body_str = resp_json.to_string();
          let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
            body_str.len()
          );
          let _ = stream.write_all(resp.as_bytes()).await;
        });
      }
    });

    (format!("http://{addr}"), recorded, handle)
  }

  #[tokio::test]
  async fn execute_fix_carries_server_confirmation_token_executes_locally_and_reports_outcome() {
    let home = tempfile::TempDir::new().unwrap();
    let base_dir = home.path().join(".justfixit");
    let target_file = home.path().join("app.conf");
    std::fs::write(&target_file, "mode=broken\n").unwrap();

    let pkg_id = "com.example.config.repair";
    let pkg_ver = "1.0.0";
    let verify_criterion = format!("CHECK_FILE '{}' == true", target_file.display());
    let pubkey_hex = seed_mcp_test_cache(
      home.path(),
      pkg_id,
      pkg_ver,
      &target_file,
      &verify_criterion,
    );

    let (api_url, recorded, server_handle) = spawn_mcp_mock_api(
      pkg_id.into(),
      pkg_ver.into(),
      "v2.server-payload.mac-sig".into(),
      true,
    )
    .await;

    let state = McpState::new(api_url, "test-api-key".into())
      .with_base_dir(base_dir)
      .with_trusted_keys(vec![pubkey_hex])
      .with_v2_trust_config(
        vec![],
        justfixit_jfx::SignatureVerificationPolicy::DualTransition {
          require_v2_when_present: true,
        },
      )
      .with_telemetry_enabled(true);

    // 1. Call justfixit_get_fix -> captures server confirmation_token bound to local-agent
    let fix_res = GetFixTool::invoke(
      &state,
      GetFixParams {
        problem_id: "prob-config-1".into(),
        ..Default::default()
      },
    )
    .await
    .unwrap();
    assert_eq!(
      fix_res.data["confirmation_token"],
      "v2.server-payload.mac-sig"
    );

    // 2. Mint single-use local_consent_token bound to (package_id, version, plan_digest)
    let plan_digest = compute_cached_plan_digest(&state, pkg_id, pkg_ver).unwrap();
    let local_tok = state.issue_consent_token(pkg_id, pkg_ver, &plan_digest);

    // 3. Execute locally without passing server_confirmation_token explicitly
    //    (carried from justfixit_get_fix!)
    let exec_res = ExecuteFixTool::invoke(
      &state,
      ExecuteFixParams {
        package_id: pkg_id.into(),
        package_version: pkg_ver.into(),
        problem_id: Some("prob-config-1".into()),
        user_confirmed: Some(true),
        local_consent_token: Some(local_tok.clone()),
        ..Default::default()
      },
    )
    .await
    .unwrap();

    assert_eq!(exec_res.data["executed_locally"], true);
    assert_eq!(exec_res.data["status"], "success");
    assert_eq!(exec_res.data["rolled_back"], false);
    assert_eq!(exec_res.data["verification"]["status"], "passed");
    assert_eq!(exec_res.data["outcome_reported"], true);
    assert_eq!(exec_res.data["plan_digest"], plan_digest);
    assert_eq!(
      std::fs::read_to_string(&target_file).unwrap(),
      "mode=fixed\n"
    );

    // 4. Verify single-use local_consent_token replay is rejected
    let replay_res = ExecuteFixTool::invoke(
      &state,
      ExecuteFixParams {
        package_id: pkg_id.into(),
        package_version: pkg_ver.into(),
        user_confirmed: Some(true),
        local_consent_token: Some(local_tok),
        server_confirmation_token: Some("v2.server-payload.mac-sig".into()),
        ..Default::default()
      },
    )
    .await;
    assert!(matches!(replay_res, Err(ToolError::ConsentRequired)));

    // 5. Inspect HTTP calls: GET /api/v1/fix/... had agent_id=local-agent,
    //    POST /api/v1/fix/execute carried confirmation_token, and
    //    POST /api/v1/outcomes sent anonymized payload (zero PII).
    let reqs = recorded.lock().unwrap().clone();
    let get_fix_req = reqs
      .iter()
      .find(|r| r.method == "GET" && r.path.starts_with("/api/v1/fix/"))
      .unwrap();
    assert!(get_fix_req.path.contains("agent_id=local-agent"));

    let exec_req = reqs
      .iter()
      .find(|r| r.method == "POST" && r.path == "/api/v1/fix/execute")
      .unwrap();
    assert_eq!(
      exec_req.body["confirmation_token"],
      "v2.server-payload.mac-sig"
    );
    assert_eq!(exec_req.body["agent_id"], "local-agent");

    let outcome_req = reqs
      .iter()
      .find(|r| r.method == "POST" && r.path == "/api/v1/outcomes")
      .unwrap();
    assert_eq!(
      outcome_req.body["problem_signature_hash"]
        .as_str()
        .unwrap()
        .len(),
      64
    );
    assert_eq!(
      outcome_req.body["fix_package_hash"].as_str().unwrap().len(),
      64
    );
    assert_eq!(outcome_req.body["outcome_code"], "success");
    let raw_outcome = outcome_req.body.to_string();
    assert!(!raw_outcome.contains("prob-config-1"));
    assert!(!raw_outcome.contains(pkg_id));

    server_handle.abort();
  }

  #[tokio::test]
  async fn execute_fix_fails_closed_without_server_confirmation_token_when_online() {
    let home = tempfile::TempDir::new().unwrap();
    let base_dir = home.path().join(".justfixit");
    let target_file = home.path().join("app.conf");
    std::fs::write(&target_file, "mode=broken\n").unwrap();

    let pkg_id = "com.example.config.repair";
    let pkg_ver = "1.0.0";
    let verify_criterion = format!("CHECK_FILE '{}' == true", target_file.display());
    let pubkey_hex = seed_mcp_test_cache(
      home.path(),
      pkg_id,
      pkg_ver,
      &target_file,
      &verify_criterion,
    );

    let (api_url, recorded, server_handle) =
      spawn_mcp_mock_api(pkg_id.into(), pkg_ver.into(), "v2.unused.mac".into(), true).await;
    let state = McpState::new(api_url, "test-api-key".into())
      .with_base_dir(base_dir)
      .with_trusted_keys(vec![pubkey_hex])
      .with_v2_trust_config(
        vec![],
        justfixit_jfx::SignatureVerificationPolicy::DualTransition {
          require_v2_when_present: true,
        },
      );

    let plan_digest = compute_cached_plan_digest(&state, pkg_id, pkg_ver).unwrap();
    let local_tok = state.issue_consent_token(pkg_id, pkg_ver, &plan_digest);

    let err = ExecuteFixTool::invoke(
      &state,
      ExecuteFixParams {
        package_id: pkg_id.into(),
        package_version: pkg_ver.into(),
        user_confirmed: Some(true),
        local_consent_token: Some(local_tok),
        server_confirmation_token: None,
        ..Default::default()
      },
    )
    .await
    .unwrap_err();

    assert!(err.to_string().contains("server_confirmation_token"));
    assert!(
      recorded
        .lock()
        .unwrap()
        .iter()
        .all(|r| r.path != "/api/v1/fix/execute"),
      "must not call POST /api/v1/fix/execute without server_confirmation_token"
    );
    assert_eq!(
      std::fs::read_to_string(&target_file).unwrap(),
      "mode=broken\n"
    );

    server_handle.abort();
  }

  #[tokio::test]
  async fn execute_fix_rejects_mismatched_plan_digest_and_auto_rolls_back_on_verify_failure() {
    let home = tempfile::TempDir::new().unwrap();
    let base_dir = home.path().join(".justfixit");
    let target_file = home.path().join("app.conf");
    std::fs::write(&target_file, "mode=broken\n").unwrap();

    let pkg_id = "com.example.config.rollback";
    let pkg_ver = "1.0.0";
    // Verification criterion fails so auto-rollback must restore `app.conf`.
    let missing_marker = home.path().join("must-exist-after-fix.txt");
    let verify_criterion = format!("CHECK_FILE '{}' == true", missing_marker.display());
    let pubkey_hex = seed_mcp_test_cache(
      home.path(),
      pkg_id,
      pkg_ver,
      &target_file,
      &verify_criterion,
    );

    // Offline local_only mode (zero cloud egress, no OutcomeReporter network call)
    let state = McpState::from_env_values(None, None, Some("1"), None)
      .with_base_dir(base_dir)
      .with_trusted_keys(vec![pubkey_hex])
      .with_v2_trust_config(
        vec![],
        justfixit_jfx::SignatureVerificationPolicy::DualTransition {
          require_v2_when_present: true,
        },
      );

    // 1. Token bound to wrong plan_digest must be rejected without mutating disk
    let wrong_tok = state.issue_consent_token(pkg_id, pkg_ver, &"f".repeat(64));
    let mismatch_err = ExecuteFixTool::invoke(
      &state,
      ExecuteFixParams {
        package_id: pkg_id.into(),
        package_version: pkg_ver.into(),
        user_confirmed: Some(true),
        local_consent_token: Some(wrong_tok),
        ..Default::default()
      },
    )
    .await
    .unwrap_err();
    assert!(matches!(mismatch_err, ToolError::ConsentRequired));
    assert_eq!(
      std::fs::read_to_string(&target_file).unwrap(),
      "mode=broken\n"
    );

    // 2. Token bound to real plan_digest runs verified pipeline, detects verify failure,
    //    and auto-rolls back `app.conf` via targeted-file snapshot.
    let real_digest = compute_cached_plan_digest(&state, pkg_id, pkg_ver).unwrap();
    let real_tok = state.issue_consent_token(pkg_id, pkg_ver, &real_digest);
    let exec_res = ExecuteFixTool::invoke(
      &state,
      ExecuteFixParams {
        package_id: pkg_id.into(),
        package_version: pkg_ver.into(),
        user_confirmed: Some(true),
        local_consent_token: Some(real_tok),
        ..Default::default()
      },
    )
    .await
    .unwrap();

    assert_eq!(exec_res.data["mode"], "local_cache");
    assert_eq!(exec_res.data["status"], "rolled_back");
    assert_eq!(exec_res.data["rolled_back"], true);
    assert_eq!(
      exec_res.data["verification"]["status"],
      "failed_rolled_back"
    );
    assert_eq!(exec_res.data["outcome_reported"], false);
    assert_eq!(
      std::fs::read_to_string(&target_file).unwrap(),
      "mode=broken\n",
      "auto-rollback must restore original file content"
    );
  }

  #[tokio::test]
  async fn execute_fix_suppresses_outcome_reporter_when_telemetry_disabled() {
    let home = tempfile::TempDir::new().unwrap();
    let base_dir = home.path().join(".justfixit");
    let target_file = home.path().join("app.conf");
    std::fs::write(&target_file, "mode=broken\n").unwrap();

    let pkg_id = "com.example.config.notel";
    let pkg_ver = "1.0.0";
    let verify_criterion = format!("CHECK_FILE '{}' == true", target_file.display());
    let pubkey_hex = seed_mcp_test_cache(
      home.path(),
      pkg_id,
      pkg_ver,
      &target_file,
      &verify_criterion,
    );

    let (api_url, recorded, server_handle) = spawn_mcp_mock_api(
      pkg_id.into(),
      pkg_ver.into(),
      "v2.server-tok.notel".into(),
      true,
    )
    .await;

    // telemetry_enabled = false (default)
    let state = McpState::new(api_url, "test-api-key".into())
      .with_base_dir(base_dir)
      .with_trusted_keys(vec![pubkey_hex])
      .with_v2_trust_config(
        vec![],
        justfixit_jfx::SignatureVerificationPolicy::DualTransition {
          require_v2_when_present: true,
        },
      )
      .with_telemetry_enabled(false);

    let plan_digest = compute_cached_plan_digest(&state, pkg_id, pkg_ver).unwrap();
    let local_tok = state.issue_consent_token(pkg_id, pkg_ver, &plan_digest);

    let exec_res = ExecuteFixTool::invoke(
      &state,
      ExecuteFixParams {
        package_id: pkg_id.into(),
        package_version: pkg_ver.into(),
        user_confirmed: Some(true),
        local_consent_token: Some(local_tok),
        server_confirmation_token: Some("v2.server-tok.notel".into()),
        ..Default::default()
      },
    )
    .await
    .unwrap();

    assert_eq!(exec_res.data["status"], "success");
    assert_eq!(exec_res.data["outcome_reported"], false);
    assert!(
      recorded
        .lock()
        .unwrap()
        .iter()
        .all(|r| r.path != "/api/v1/outcomes"),
      "OutcomeReporter must NOT transmit when telemetry_enabled is false"
    );

    server_handle.abort();
  }

  #[tokio::test]
  async fn execute_fix_blocks_when_kill_switch_engaged() {
    let home = tempfile::TempDir::new().unwrap();
    let base_dir = home.path().join(".justfixit");
    let target_file = home.path().join("app.conf");
    std::fs::write(&target_file, "mode=broken\n").unwrap();

    let pkg_id = "com.example.config.killswitch";
    let pkg_ver = "1.0.0";
    let verify_criterion = format!("CHECK_FILE '{}' == true", target_file.display());
    let pubkey_hex = seed_mcp_test_cache(
      home.path(),
      pkg_id,
      pkg_ver,
      &target_file,
      &verify_criterion,
    );

    let state = McpState::from_env_values(None, None, Some("1"), None)
      .with_base_dir(base_dir.clone())
      .with_trusted_keys(vec![pubkey_hex])
      .with_v2_trust_config(
        vec![],
        justfixit_jfx::SignatureVerificationPolicy::DualTransition {
          require_v2_when_present: true,
        },
      );

    let plan_digest = compute_cached_plan_digest(&state, pkg_id, pkg_ver).unwrap();
    let local_tok = state.issue_consent_token(pkg_id, pkg_ver, &plan_digest);

    crate::safety::kill_switch::KillSwitch::new(&base_dir)
      .activate("emergency test halt")
      .unwrap();

    let err = ExecuteFixTool::invoke(
      &state,
      ExecuteFixParams {
        package_id: pkg_id.into(),
        package_version: pkg_ver.into(),
        user_confirmed: Some(true),
        local_consent_token: Some(local_tok),
        ..Default::default()
      },
    )
    .await
    .unwrap_err();

    assert!(err.to_string().contains("kill switch"));
    assert_eq!(
      std::fs::read_to_string(&target_file).unwrap(),
      "mode=broken\n"
    );
  }

  #[tokio::test]
  async fn execute_fix_custom_base_dir_enforces_catalog_revocation() {
    let home = tempfile::TempDir::new().unwrap();
    let base_dir = home.path().join(".justfixit");
    let target_file = home.path().join("app.conf");
    std::fs::write(&target_file, "mode=broken\n").unwrap();

    let pkg_id = "com.example.config.revoked";
    let pkg_ver = "1.0.0";
    let verify_criterion = format!("CHECK_FILE '{}' == true", target_file.display());
    let pubkey_hex = seed_mcp_test_cache(
      home.path(),
      pkg_id,
      pkg_ver,
      &target_file,
      &verify_criterion,
    );

    let state = McpState::from_env_values(None, None, Some("1"), None)
      .with_base_dir(base_dir.clone())
      .with_trusted_keys(vec![pubkey_hex])
      .with_v2_trust_config(
        vec![],
        justfixit_jfx::SignatureVerificationPolicy::DualTransition {
          require_v2_when_present: true,
        },
      );

    let plan_digest = compute_cached_plan_digest(&state, pkg_id, pkg_ver).unwrap();
    let local_tok = state.issue_consent_token(pkg_id, pkg_ver, &plan_digest);

    crate::cache::save_kill_switch(
      &base_dir.join("cache"),
      &crate::cache::KillSwitch {
        halt_all_auto_fixes: false,
        halt_catalog_sync: false,
        revoked_packages: vec![crate::cache::RevokedPackage {
          package_id: pkg_id.into(),
          versions: vec![],
          reason: "security revocation".into(),
        }],
        revoked_signature_packs: vec![],
      },
    )
    .unwrap();

    let err = ExecuteFixTool::invoke(
      &state,
      ExecuteFixParams {
        package_id: pkg_id.into(),
        package_version: pkg_ver.into(),
        user_confirmed: Some(true),
        local_consent_token: Some(local_tok),
        ..Default::default()
      },
    )
    .await
    .unwrap_err();

    assert!(err.to_string().contains("revoked"), "unexpected err: {err}");
    assert_eq!(
      std::fs::read_to_string(&target_file).unwrap(),
      "mode=broken\n"
    );
  }

  #[tokio::test]
  async fn execute_fix_refuses_when_kid_mode_active_without_consuming_token() {
    let home = tempfile::TempDir::new().unwrap();
    let base_dir = home.path().join(".justfixit");
    let target_file = home.path().join("app.conf");
    std::fs::write(&target_file, "mode=broken\n").unwrap();

    let pkg_id = "com.example.config.kidmode";
    let pkg_ver = "1.0.0";
    let verify_criterion = format!("CHECK_FILE '{}' == true", target_file.display());
    let pubkey_hex = seed_mcp_test_cache(
      home.path(),
      pkg_id,
      pkg_ver,
      &target_file,
      &verify_criterion,
    );

    let state = McpState::from_env_values(None, None, Some("1"), None)
      .with_base_dir(base_dir)
      .with_trusted_keys(vec![pubkey_hex])
      .with_v2_trust_config(
        vec![],
        justfixit_jfx::SignatureVerificationPolicy::DualTransition {
          require_v2_when_present: true,
        },
      );

    let plan_digest = compute_cached_plan_digest(&state, pkg_id, pkg_ver).unwrap();
    let local_tok = state.issue_consent_token(pkg_id, pkg_ver, &plan_digest);

    let err = ExecuteFixTool::invoke_with_kid_mode(
      &state,
      ExecuteFixParams {
        package_id: pkg_id.into(),
        package_version: pkg_ver.into(),
        user_confirmed: Some(true),
        local_consent_token: Some(local_tok.clone()),
        ..Default::default()
      },
      true,
    )
    .await
    .unwrap_err();

    assert!(
      err.to_string().contains("Kid Mode"),
      "unexpected err: {err}"
    );
    assert!(
      state.has_matching_consent_token(&local_tok, pkg_id, pkg_ver),
      "Kid Mode refusal must not consume local_consent_token"
    );
    assert_eq!(
      std::fs::read_to_string(&target_file).unwrap(),
      "mode=broken\n"
    );
  }

  #[tokio::test]
  async fn execute_fix_fails_closed_when_api_approved_is_missing_null_or_string() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    for execute_body in [
      serde_json::json!({ "execution_id": "exec_missing" }),
      serde_json::json!({ "execution_id": "exec_null", "approved": null }),
      serde_json::json!({ "execution_id": "exec_str", "approved": "true" }),
    ] {
      let home = tempfile::TempDir::new().unwrap();
      let base_dir = home.path().join(".justfixit");
      let target_file = home.path().join("app.conf");
      std::fs::write(&target_file, "mode=broken\n").unwrap();

      let pkg_id = "com.example.config.apifail";
      let pkg_ver = "1.0.0";
      let verify_criterion = format!("CHECK_FILE '{}' == true", target_file.display());
      let pubkey_hex = seed_mcp_test_cache(
        home.path(),
        pkg_id,
        pkg_ver,
        &target_file,
        &verify_criterion,
      );

      let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
      let addr = listener.local_addr().unwrap();
      let body_clone = execute_body.clone();
      let server_handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
          let resp_json = body_clone.to_string();
          tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let resp_body = if req.contains("POST /api/v1/auth/verify") {
              serde_json::json!({ "valid": true }).to_string()
            } else {
              resp_json
            };
            let resp = format!(
              "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
              resp_body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
          });
        }
      });

      let state = McpState::new(format!("http://{addr}"), "test-api-key".into())
        .with_base_dir(base_dir)
        .with_trusted_keys(vec![pubkey_hex])
        .with_v2_trust_config(
          vec![],
          justfixit_jfx::SignatureVerificationPolicy::DualTransition {
            require_v2_when_present: true,
          },
        );
      let plan_digest = compute_cached_plan_digest(&state, pkg_id, pkg_ver).unwrap();
      let local_tok = state.issue_consent_token(pkg_id, pkg_ver, &plan_digest);
      state.record_server_confirmation_token(pkg_id, Some(pkg_ver), "v2.server-payload.mac-sig");

      let err = ExecuteFixTool::invoke(
        &state,
        ExecuteFixParams {
          package_id: pkg_id.into(),
          package_version: pkg_ver.into(),
          user_confirmed: Some(true),
          local_consent_token: Some(local_tok),
          ..Default::default()
        },
      )
      .await
      .unwrap_err();

      assert!(
        err.to_string().contains("did not approve"),
        "unexpected err for {execute_body}: {err}"
      );
      assert_eq!(
        std::fs::read_to_string(&target_file).unwrap(),
        "mode=broken\n"
      );
      server_handle.abort();
    }
  }
}
