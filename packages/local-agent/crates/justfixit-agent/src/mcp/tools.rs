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

const MAX_API_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

async fn read_json_bounded(mut resp: reqwest::Response) -> Result<serde_json::Value, ToolError> {
  if let Some(len) = resp.content_length() {
    if len > MAX_API_RESPONSE_BYTES as u64 {
      return Err(ToolError::Api(format!(
        "Repair API response too large ({len} bytes)"
      )));
    }
  }
  let mut buf = Vec::new();
  while let Some(chunk) = resp
    .chunk()
    .await
    .map_err(|e| ToolError::Network(e.without_url().to_string()))?
  {
    if buf.len().saturating_add(chunk.len()) > MAX_API_RESPONSE_BYTES {
      return Err(ToolError::Api(
        "Repair API response exceeded maximum size".into(),
      ));
    }
    buf.extend_from_slice(&chunk);
  }
  serde_json::from_slice(&buf).map_err(|e| ToolError::Api(e.to_string()))
}

async fn api_get(state: &McpState, path: &str) -> Result<serde_json::Value, ToolError> {
  // Validate API key on first use (cached after first check)
  state
    .validate_api_key()
    .await
    .map_err(|e| ToolError::Api(format!("API key validation failed: {e}")))?;

  let url = format!("{}{}", state.api_url, path);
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
  // Validate API key on first use (cached after first check)
  state
    .validate_api_key()
    .await
    .map_err(|e| ToolError::Api(format!("API key validation failed: {e}")))?;

  let url = format!("{}{}", state.api_url, path);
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
    err.source = scrub_outbound_text(&err.source);
    if let Some(ref mut code) = err.code {
      *code = scrub_outbound_text(code);
    }
    err.message = scrub_outbound_text(&err.message);
    err.timestamp = scrub_outbound_text(&err.timestamp);
    err.severity = scrub_outbound_text(&err.severity);
  }
  for symptom in &mut state.symptoms {
    *symptom = scrub_outbound_text(symptom);
  }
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

    let mut query_parts = Vec::new();
    if let Some(ref profile) = params.system_profile {
      if let Some(ref p) = profile.platform {
        query_parts.push(format!("platform={}", urlencoding::encode(p)));
      }
    }
    if let Some(ref tier) = params.tier_preference {
      query_parts.push(format!("tier={}", urlencoding::encode(tier)));
    }

    let path = if query_parts.is_empty() {
      format!("/api/v1/fix/{}", urlencoding::encode(&params.problem_id))
    } else {
      format!(
        "/api/v1/fix/{}?{}",
        urlencoding::encode(&params.problem_id),
        query_parts.join("&")
      )
    };

    let data = api_get(state, &path).await?;
    Ok(JsonResult { data })
  }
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
  /// User must explicitly confirm execution. Required.
  pub user_confirmed: Option<bool>,
  /// Single-use, server-minted consent token bound to `(package_id, package_version)`.
  /// Self-asserted `user_confirmed: true` without a valid token is rejected (#195).
  pub consent_token: Option<String>,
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
      "Execute a fix package on the user's system. Requires explicit user consent \
       backed by a single-use server-minted consent token. Validates package \
       signature and creates a snapshot before execution."
        .into(),
    )
  }
}

impl AsyncTool<McpState> for ExecuteFixTool {
  async fn invoke(state: &McpState, params: ExecuteFixParams) -> Result<JsonResult, ToolError> {
    if params.package_id.is_empty() {
      return Err(ToolError::Validation("package_id is required".into()));
    }
    if params.package_version.is_empty() {
      return Err(ToolError::Validation("package_version is required".into()));
    }
    validate_id_string(&params.package_id, "package_id")?;
    validate_version_string(&params.package_version, "package_version")?;

    if params.user_confirmed != Some(true) {
      return Err(ToolError::ConsentRequired);
    }
    let Some(token) = params.consent_token.as_deref() else {
      return Err(ToolError::ConsentRequired);
    };
    if !state.consume_consent_token(token, &params.package_id, &params.package_version) {
      return Err(ToolError::ConsentRequired);
    }

    let body = serde_json::json!({
      "package_id": params.package_id,
      "version": params.package_version,
      "user_confirmed": true,
      "agent_id": "local-agent",
      "consent_method": "explicit_token",
      "consent_timestamp": chrono::Utc::now().to_rfc3339(),
    });

    let data = api_post(state, "/api/v1/fix/execute", &body).await?;
    Ok(JsonResult { data })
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
      consent_token: None,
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
      consent_token: None,
    };
    let result = ExecuteFixTool::invoke(&state, params).await;
    assert!(matches!(result, Err(ToolError::ConsentRequired)));
  }

  #[tokio::test]
  async fn test_execute_fix_rejects_mismatched_consent_token() {
    let state = make_test_state();
    let token = state.issue_consent_token("other-fix", "1.0.0");
    let params = ExecuteFixParams {
      package_id: "wifi-fix".into(),
      package_version: "1.0.0".into(),
      user_confirmed: Some(true),
      consent_token: Some(token),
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
      symptoms: vec!["token sk-ant-abcdefghijklmnopqrstuvwxyz123456 failed".into()],
      ..Default::default()
    };
    let clean = sanitize_mcp_system_state(state);
    assert_eq!(clean.processes[0].name, "my-app");
    assert_eq!(clean.network.adapters[0].ip_address, None);
    assert_eq!(clean.network.dns_servers, None);
    assert_eq!(clean.disk[0].drive, "/[redacted]");
    assert!(!clean.symptoms[0].contains("sk-ant-"));
  }

  #[tokio::test]
  async fn test_execute_fix_empty_package_id() {
    let state = make_test_state();
    let params = ExecuteFixParams {
      package_id: String::new(),
      package_version: "1.0.0".into(),
      user_confirmed: Some(true),
      consent_token: None,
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
      consent_token: None,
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
}
