//! HTTPS client for the justfixit.AI cloud Repair API.
//!
//! Uses `reqwest` with `rustls-tls` (hardened 256-bit AEAD + `SECP384R1`
//! preferred, `https_only(true)` in production) for all HTTP communication.
//! The client handles:
//! - Submitting diagnostics / system state (`POST /api/v1/diagnose`)
//! - Fetching JFX packages (`GET /api/v1/fix/{id}`)
//! - Reporting execution outcomes (`POST /api/v1/outcome`)
//! - Reporting authenticated health anomaly alerts (`POST /api/v1/alerts`,
//!   wire-compatible with `packages/repair-api/src/routes/alerts.ts`)

use crate::privacy::egress_filter::TransmittableSystemState;
use crate::security::http_bounds::{
  DEFAULT_MAX_API_JSON_BYTES, DEFAULT_MAX_ERROR_BODY_BYTES, read_error_snippet_bounded,
  read_json_bounded,
};
use crate::security::tls::{CertPinConfig, TlsConfig, configure_pinned_client};
use crate::{ExecutionOutcome, JfxPackage};
use chrono::{DateTime, Utc};
use justfixit_types::WireJfxPackage;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use tracing::{debug, info};

// ---------------------------------------------------------------------------
// Validated payload & response bounds (matching repair-api ALERTS_LIMITS)
// ---------------------------------------------------------------------------

/// Maximum character length for `AlertPayload::anomaly_description`
/// (matches `repair-api::ALERTS_LIMITS.maxDescriptionLength`).
pub const MAX_ALERT_DESCRIPTION_CHARS: usize = 500;

/// Maximum character length for `AlertPayload::agent_version` (matches Zod `.max(32)`).
pub const MAX_ALERT_AGENT_VERSION_CHARS: usize = 32;

/// Exact hex length for `AlertPayload::installation_id_hash` (64-hex SHA-256).
pub const INSTALLATION_ID_HASH_HEX_LEN: usize = 64;

/// Maximum valid health score (`0..=100`).
pub const MAX_HEALTH_SCORE: u8 = 100;

/// Maximum error response body bytes retained in [`ApiClientError::ApiError`].
pub const MAX_ERROR_BODY_BYTES: usize = DEFAULT_MAX_ERROR_BODY_BYTES;

/// Maximum JSON response body bytes accepted from Repair API endpoints (`8 MiB`).
pub const MAX_API_RESPONSE_BYTES: usize = DEFAULT_MAX_API_JSON_BYTES;

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Configuration for the API client.
#[derive(Debug, Clone)]
pub struct ApiClientConfig {
  /// Base URL of the Repair API (e.g., `https://api.justfixit.ai`)
  pub base_url: String,
  /// Agent authentication token
  pub auth_token: String,
  /// Request timeout in seconds
  pub timeout_seconds: u64,
}

impl Default for ApiClientConfig {
  fn default() -> Self {
    Self {
      base_url: "https://api.justfixit.ai".into(),
      auth_token: String::new(),
      timeout_seconds: 30,
    }
  }
}

// ---------------------------------------------------------------------------
// Alert types & validation (exact repair-api AlertPayloadSchema parity)
// ---------------------------------------------------------------------------

/// Severity level for an anomaly alert submitted to `POST /api/v1/alerts`
/// (`"info" | "warning" | "critical"`, matching `repair-api::AlertSeverity`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AlertSeverity {
  Info,
  Warning,
  Critical,
}

impl AlertSeverity {
  /// Derive default severity from a `0..=100` health score, matching
  /// `repair-api/src/routes/alerts.ts::deriveSeverity`.
  pub const fn from_health_score(health_score: u8) -> Self {
    if health_score < 40 {
      Self::Critical
    } else if health_score < 70 {
      Self::Warning
    } else {
      Self::Info
    }
  }
}

/// Coarse OS family enum matching `repair-api::AlertPayloadSchema.os_family`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AlertOsFamily {
  Macos,
  Windows,
  Linux,
}

impl AlertOsFamily {
  /// Coarse OS family for the current compiled target.
  pub const fn current() -> Self {
    if cfg!(target_os = "macos") {
      Self::Macos
    } else if cfg!(target_os = "windows") {
      Self::Windows
    } else {
      Self::Linux
    }
  }
}

/// Authenticated anomaly alert payload sent to `POST {base_url}/api/v1/alerts`.
///
/// Matches `packages/repair-api/src/routes/alerts.ts::AlertPayloadSchema`
/// exactly so `repair-api` accepts every valid alert without schema drift.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AlertPayload {
  /// Human-readable anomaly description (1..=500 chars; PII & secrets scrubbed).
  pub anomaly_description: String,
  /// Current system health score (`0..=100`).
  pub health_score: u8,
  /// Optional explicit severity (`"info" | "warning" | "critical"`).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub severity: Option<AlertSeverity>,
  /// Optional 64-char hex SHA-256 hash of the installation ID.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub installation_id_hash: Option<String>,
  /// Optional agent semantic version (`1..=32` chars).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub agent_version: Option<String>,
  /// Optional coarse OS family (`"macos" | "windows" | "linux"`).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub os_family: Option<AlertOsFamily>,
  /// Optional RFC-3339 / ISO-8601 UTC timestamp with offset.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub timestamp: Option<String>,
}

impl AlertPayload {
  /// Validate all fields against `repair-api::AlertPayloadSchema` bounds and
  /// return a PII- and secret-scrubbed copy ready for network egress.
  pub fn validate_and_scrub(&self) -> Result<Self, ApiClientError> {
    if self.health_score > MAX_HEALTH_SCORE {
      return Err(ApiClientError::ValidationFailed(format!(
        "health_score must be 0..={MAX_HEALTH_SCORE}"
      )));
    }

    let raw_desc = self.anomaly_description.trim();
    if raw_desc.is_empty() || raw_desc.chars().count() > MAX_ALERT_DESCRIPTION_CHARS {
      return Err(ApiClientError::ValidationFailed(format!(
        "anomaly_description must be 1..={MAX_ALERT_DESCRIPTION_CHARS} characters"
      )));
    }
    let scrubbed_desc = crate::logging::execution_chain::truncate_chars(
      &crate::logging::scrub_execution_text(raw_desc),
      MAX_ALERT_DESCRIPTION_CHARS,
    );

    let installation_id_hash = match &self.installation_id_hash {
      Some(raw) => {
        let trimmed = raw.trim();
        if trimmed.len() != INSTALLATION_ID_HASH_HEX_LEN
          || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        {
          return Err(ApiClientError::ValidationFailed(
            "installation_id_hash must be a 64-character hex SHA-256 string".into(),
          ));
        }
        Some(trimmed.to_ascii_lowercase())
      }
      None => None,
    };

    let agent_version = match &self.agent_version {
      Some(raw) => {
        let trimmed = raw.trim();
        if trimmed.is_empty()
          || trimmed.chars().count() > MAX_ALERT_AGENT_VERSION_CHARS
          || trimmed.chars().any(char::is_control)
        {
          return Err(ApiClientError::ValidationFailed(format!(
            "agent_version must be 1..={MAX_ALERT_AGENT_VERSION_CHARS} characters without control characters"
          )));
        }
        Some(trimmed.to_string())
      }
      None => None,
    };

    let timestamp = match &self.timestamp {
      Some(raw) => {
        let trimmed = raw.trim();
        if trimmed.is_empty() || DateTime::parse_from_rfc3339(trimmed).is_err() {
          return Err(ApiClientError::ValidationFailed(
            "timestamp must be a valid RFC-3339 / ISO-8601 datetime with offset".into(),
          ));
        }
        Some(trimmed.to_string())
      }
      None => None,
    };

    Ok(Self {
      anomaly_description: scrubbed_desc,
      health_score: self.health_score,
      severity: self.severity,
      installation_id_hash,
      agent_version,
      os_family: self.os_family,
      timestamp,
    })
  }
}

/// HTTPS client wrapper for the Repair API.
pub struct ApiClient {
  client: Client,
  config: ApiClientConfig,
  max_response_bytes: usize,
}

impl ApiClient {
  /// Create a new API client with default TLS and certificate pinning.
  pub fn new(config: ApiClientConfig) -> Result<Self, ApiClientError> {
    let tls_config = TlsConfig::default();
    let pin_config = CertPinConfig::default();
    Self::with_tls(config, &tls_config, &pin_config)
  }

  /// Create with custom TLS and pin configuration.
  pub fn with_tls(
    config: ApiClientConfig,
    tls_config: &TlsConfig,
    pin_config: &CertPinConfig,
  ) -> Result<Self, ApiClientError> {
    let builder = configure_pinned_client(tls_config, pin_config)
      .map_err(|e| ApiClientError::InitFailed(e.to_string()))?;

    let client = builder
      .timeout(std::time::Duration::from_secs(config.timeout_seconds))
      .build()
      .map_err(|e| ApiClientError::InitFailed(e.to_string()))?;

    Ok(Self {
      client,
      config,
      max_response_bytes: MAX_API_RESPONSE_BYTES,
    })
  }

  /// Test-only constructor allowing a custom `reqwest::Client` against a local
  /// loopback mock TCP server without relaxing production `https_only(true)`.
  #[cfg(test)]
  pub(crate) fn with_test_client(config: ApiClientConfig, client: Client) -> Self {
    Self {
      client,
      config,
      max_response_bytes: MAX_API_RESPONSE_BYTES,
    }
  }

  /// Override the maximum HTTP response body ceiling (test helper).
  #[cfg(test)]
  pub(crate) fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
    self.max_response_bytes = max_bytes;
    self
  }

  fn endpoint(&self, path: &str) -> String {
    let base = self.config.base_url.trim_end_matches('/');
    format!("{base}{path}")
  }

  /// Submit a sanitized diagnostic payload to the Repair API.
  ///
  /// Accepts only [`TransmittableSystemState`] — not raw `SystemState`.
  /// This is a **compile-time guarantee** that PII has been stripped.
  /// Callers must use [`crate::privacy::egress_filter::sanitize`] first.
  pub async fn submit_diagnostics(
    &self,
    state: &TransmittableSystemState,
  ) -> Result<DiagnosticsResponse, ApiClientError> {
    let url = self.endpoint("/api/v1/diagnose");
    debug!(url = %url, "submitting diagnostics");

    let resp = self
      .client
      .post(&url)
      .bearer_auth(&self.config.auth_token)
      .json(state)
      .send()
      .await
      .map_err(|e| ApiClientError::RequestFailed(e.to_string()))?;

    if !resp.status().is_success() {
      let status = resp.status();
      let body = read_error_snippet_bounded(resp, MAX_ERROR_BODY_BYTES).await;
      return Err(ApiClientError::ApiError {
        status: status.as_u16(),
        body,
      });
    }

    read_json_bounded::<DiagnosticsResponse>(resp, self.max_response_bytes)
      .await
      .map_err(|e| ApiClientError::ParseFailed(e.to_string()))
  }

  /// Canonical 52-operation JFX 1.0 entry point: fetch and validate a
  /// [`WireJfxPackage`] (preserving full metadata, diagnostics, rollback,
  /// verification, and signature envelopes) by ID from `GET /api/v1/fix/{id}`.
  ///
  /// Accepts either Cloud CE's `{ "recommended": <WireJfxPackage>, ... }`
  /// envelope OR a bare `<WireJfxPackage>`, validating against the JFX 1.0
  /// schema and constrained operation vocabulary fail-closed.
  pub async fn fetch_wire_package(
    &self,
    package_id: &str,
  ) -> Result<WireJfxPackage, ApiClientError> {
    let raw = self.fetch_fix_json(package_id).await?;
    parse_wire_fix_package_response(raw)
  }

  async fn fetch_fix_json(&self, package_id: &str) -> Result<serde_json::Value, ApiClientError> {
    let url = self.endpoint(&format!("/api/v1/fix/{package_id}"));
    debug!(url = %url, "fetching JFX package");

    let resp = self
      .client
      .get(&url)
      .bearer_auth(&self.config.auth_token)
      .send()
      .await
      .map_err(|e| ApiClientError::RequestFailed(e.to_string()))?;

    if !resp.status().is_success() {
      let status = resp.status();
      let body = read_error_snippet_bounded(resp, MAX_ERROR_BODY_BYTES).await;
      return Err(ApiClientError::ApiError {
        status: status.as_u16(),
        body,
      });
    }

    read_json_bounded::<serde_json::Value>(resp, self.max_response_bytes)
      .await
      .map_err(|e| ApiClientError::ParseFailed(e.to_string()))
  }

  /// Report the outcome of a JFX execution back to the cloud.
  pub async fn report_outcome(&self, outcome: &ExecutionOutcome) -> Result<(), ApiClientError> {
    let url = self.endpoint("/api/v1/outcome");
    info!(package_id = %outcome.package_id, status = ?outcome.status, "reporting outcome");

    let resp = self
      .client
      .post(&url)
      .bearer_auth(&self.config.auth_token)
      .json(outcome)
      .send()
      .await
      .map_err(|e| ApiClientError::RequestFailed(e.to_string()))?;

    if !resp.status().is_success() {
      let status = resp.status();
      let body = read_error_snippet_bounded(resp, MAX_ERROR_BODY_BYTES).await;
      return Err(ApiClientError::ApiError {
        status: status.as_u16(),
        body,
      });
    }

    Ok(())
  }

  /// Send an authenticated anomaly alert to `POST {base_url}/api/v1/alerts`.
  ///
  /// Fails closed if `auth_token` is empty or any payload field violates
  /// [`AlertPayload::validate_and_scrub`] bounds.
  pub async fn send_alert(&self, alert: &AlertPayload) -> Result<(), ApiClientError> {
    if self.config.auth_token.trim().is_empty() {
      return Err(ApiClientError::ValidationFailed(
        "authentication token is required for POST /api/v1/alerts".into(),
      ));
    }
    let scrubbed = alert.validate_and_scrub()?;
    let url = self.endpoint("/api/v1/alerts");
    info!(
      health_score = scrubbed.health_score,
      severity = ?scrubbed.severity,
      "sending anomaly alert to /api/v1/alerts"
    );

    let resp = self
      .client
      .post(&url)
      .bearer_auth(&self.config.auth_token)
      .json(&scrubbed)
      .send()
      .await
      .map_err(|e| ApiClientError::RequestFailed(e.to_string()))?;

    if !resp.status().is_success() {
      let status = resp.status();
      let body = read_error_snippet_bounded(resp, MAX_ERROR_BODY_BYTES).await;
      return Err(ApiClientError::ApiError {
        status: status.as_u16(),
        body,
      });
    }

    Ok(())
  }

  /// Alias for [`Self::send_alert`] submitting a structured alert to
  /// `POST {base_url}/api/v1/alerts`.
  pub async fn report_alert(&self, alert: &AlertPayload) -> Result<(), ApiClientError> {
    self.send_alert(alert).await
  }

  /// Send a health anomaly alert to `POST {base_url}/api/v1/alerts`.
  ///
  /// Scrubs PII/secrets from `anomaly_description`, bounds it to 500 chars,
  /// derives [`AlertSeverity`] from `health_score`, attaches `agent_version`,
  /// `os_family`, and RFC-3339 `timestamp`, and posts an [`AlertPayload`].
  pub async fn send_anomaly_alert(
    &self,
    anomaly_description: &str,
    health_score: u8,
  ) -> Result<(), ApiClientError> {
    let clean_desc = anomaly_description.trim();
    if clean_desc.is_empty() {
      return Err(ApiClientError::ValidationFailed(
        "anomaly_description must not be empty".into(),
      ));
    }
    let scrubbed_desc = crate::logging::execution_chain::truncate_chars(
      &crate::logging::scrub_execution_text(clean_desc),
      MAX_ALERT_DESCRIPTION_CHARS,
    );
    let payload = AlertPayload {
      anomaly_description: scrubbed_desc,
      health_score,
      severity: Some(AlertSeverity::from_health_score(health_score)),
      installation_id_hash: None,
      agent_version: Some(env!("CARGO_PKG_VERSION").to_string()),
      os_family: Some(AlertOsFamily::current()),
      timestamp: Some(Utc::now().to_rfc3339()),
    };
    self.send_alert(&payload).await
  }
}

// ---------------------------------------------------------------------------
// API types
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
pub struct DiagnosticsResponse {
  pub session_id: String,
  pub recommended_packages: Vec<String>,
}

/// Unwrap an optional Cloud CE `{ "recommended": <object>, ... }` envelope,
/// failing closed if `"recommended"` is present but not a JSON object.
fn unwrap_recommended_candidate(
  mut raw: serde_json::Value,
) -> Result<(serde_json::Value, bool), ApiClientError> {
  if let Some(obj) = raw.as_object_mut()
    && let Some(recommended) = obj.remove("recommended")
  {
    if !recommended.is_object() {
      return Err(ApiClientError::ParseFailed(
        "invalid recommended fix envelope: 'recommended' must be a JSON object".into(),
      ));
    }
    return Ok((recommended, true));
  }
  if !raw.is_object() {
    return Err(ApiClientError::ParseFailed(
      "fix response must be a JSON object".into(),
    ));
  }
  Ok((raw, false))
}

/// Validate a JFX 1.0 JSON candidate against the full 52-operation JFX 1.0
/// schema and constrained operation vocabulary fail-closed.
fn validate_wire_jfx_value(candidate: &serde_json::Value) -> Result<(), ApiClientError> {
  let validation = justfixit_jfx::validate_package(candidate)
    .map_err(|e| ApiClientError::ParseFailed(format!("JFX 1.0 validation error: {e}")))?;
  if !validation.is_valid {
    let summary = validation
      .errors
      .iter()
      .take(5)
      .map(|e| format!("{}: {}", e.path, e.message))
      .collect::<Vec<_>>()
      .join("; ");
    return Err(ApiClientError::ParseFailed(format!(
      "wire JFX package failed schema/vocabulary validation: {summary}"
    )));
  }
  Ok(())
}

/// Parse and validate a `GET /api/v1/fix/{id}` JSON response body into a
/// [`WireJfxPackage`], accepting either Cloud CE's
/// `{ "recommended": <WireJfxPackage>, ... }` envelope or a bare
/// `<WireJfxPackage>`.
///
/// Validates the candidate against the full 52-operation JFX 1.0 schema and
/// constrained vocabulary via [`justfixit_jfx::validate_package`] before
/// deserializing, failing closed on forbidden operations (such as
/// `RUN_COMMAND`) or schema violations.
fn parse_wire_fix_package_response(
  raw: serde_json::Value,
) -> Result<WireJfxPackage, ApiClientError> {
  let (candidate, from_envelope) = unwrap_recommended_candidate(raw)?;
  validate_wire_jfx_value(&candidate)?;
  serde_json::from_value::<WireJfxPackage>(candidate).map_err(|e| {
    if from_envelope {
      ApiClientError::ParseFailed(format!("invalid recommended WireJfxPackage: {e}"))
    } else {
      ApiClientError::ParseFailed(format!("invalid WireJfxPackage: {e}"))
    }
  })
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum ApiClientError {
  #[error("client initialization failed: {0}")]
  InitFailed(String),

  #[error("request validation failed: {0}")]
  ValidationFailed(String),

  #[error("request failed: {0}")]
  RequestFailed(String),

  #[error("API error {status}: {body}")]
  ApiError { status: u16, body: String },

  #[error("response parse failed: {0}")]
  ParseFailed(String),
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;

  async fn spawn_mock_alert_server(
    status_line: &'static str,
    response_body: &'static str,
  ) -> (String, tokio::task::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
      let (mut stream, _) = listener.accept().await.unwrap();
      let mut buf = Vec::new();
      let mut chunk = [0u8; 4096];
      let mut content_length: Option<usize> = None;
      let mut header_end: Option<usize> = None;

      loop {
        let n = stream.read(&mut chunk).await.unwrap();
        if n == 0 {
          break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if header_end.is_none()
          && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
          header_end = Some(pos + 4);
          let headers = String::from_utf8_lossy(&buf[..pos]);
          for line in headers.lines() {
            if let Some((k, v)) = line.split_once(':')
              && k.eq_ignore_ascii_case("content-length")
            {
              content_length = v.trim().parse::<usize>().ok();
            }
          }
        }
        if let Some(end) = header_end {
          let body_len = buf.len().saturating_sub(end);
          if content_length.is_none_or(|expected| body_len >= expected) {
            break;
          }
        }
      }

      let resp = format!(
        "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
        response_body.len()
      );
      stream.write_all(resp.as_bytes()).await.unwrap();
      let _ = stream.shutdown().await;
      String::from_utf8_lossy(&buf).into_owned()
    });
    (format!("http://{addr}"), handle)
  }

  fn build_test_client(base_url: String, auth_token: &str) -> ApiClient {
    let http = Client::builder().no_proxy().build().unwrap();
    ApiClient::with_test_client(
      ApiClientConfig {
        base_url,
        auth_token: auth_token.to_string(),
        timeout_seconds: 5,
      },
      http,
    )
  }

  #[tokio::test]
  async fn send_alert_posts_repair_api_schema_and_scrubs_all_pii_and_secrets() {
    let (base_url, server) = spawn_mock_alert_server(
      "201 Created",
      r#"{"id":"alert_123","acknowledged":true,"severity":"critical"}"#,
    )
    .await;
    let client = build_test_client(base_url, "jfi-bearer-token-123");

    let alert = AlertPayload {
      anomaly_description: concat!(
        "Crash for alice@example.com ssn 123-45-6789 at /Users/alice/app, ",
        r"/home/bob/data, C:\Users\charlie\cache, D:/Users/dana/tmp ",
        "with Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig and jfx_key12345678"
      )
      .into(),
      health_score: 22,
      severity: Some(AlertSeverity::Critical),
      installation_id_hash: Some("A".repeat(64)),
      agent_version: Some("0.1.5".into()),
      os_family: Some(AlertOsFamily::Macos),
      timestamp: Some("2026-12-06T12:00:00Z".into()),
    };

    client.report_alert(&alert).await.unwrap();
    let raw_req = server.await.unwrap();
    assert!(
      raw_req.starts_with("POST /api/v1/alerts HTTP/1.1\r\n"),
      "unexpected request line: {raw_req}"
    );
    assert!(
      raw_req
        .to_ascii_lowercase()
        .contains("authorization: bearer jfi-bearer-token-123"),
      "missing bearer auth header: {raw_req}"
    );

    let (_, body) = raw_req.split_once("\r\n\r\n").unwrap();
    let json_val: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(json_val["health_score"], 22);
    assert_eq!(json_val["severity"], "critical");
    assert_eq!(json_val["installation_id_hash"], "a".repeat(64));
    assert_eq!(json_val["agent_version"], "0.1.5");
    assert_eq!(json_val["os_family"], "macos");
    assert_eq!(json_val["timestamp"], "2026-12-06T12:00:00Z");

    let desc = json_val["anomaly_description"].as_str().unwrap();
    for leaked in [
      "alice@example.com",
      "123-45-6789",
      "/Users/alice",
      "/home/bob",
      r"C:\Users\charlie",
      "D:/Users/dana",
      "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
      "jfx_key12345678",
    ] {
      assert!(!desc.contains(leaked), "{leaked} leaked in {desc}");
    }
  }

  #[tokio::test]
  async fn send_anomaly_alert_derives_severity_and_posts_to_alerts_endpoint() {
    let (base_url, server) =
      spawn_mock_alert_server("201 Created", r#"{"acknowledged":true}"#).await;
    let client = build_test_client(base_url, "tok-anomaly");

    client
      .send_anomaly_alert("Disk usage spiked above 95% on /home/alice/work", 55)
      .await
      .unwrap();

    let raw_req = server.await.unwrap();
    let (_, body) = raw_req.split_once("\r\n\r\n").unwrap();
    let parsed: AlertPayload = serde_json::from_str(body).unwrap();
    assert_eq!(parsed.health_score, 55);
    assert_eq!(parsed.severity, Some(AlertSeverity::Warning));
    assert_eq!(
      parsed.agent_version.as_deref(),
      Some(env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(parsed.os_family, Some(AlertOsFamily::current()));
    assert!(
      parsed
        .anomaly_description
        .contains("Disk usage spiked above 95%")
    );
    assert!(!parsed.anomaly_description.contains("/home/alice"));
    assert!(DateTime::parse_from_rfc3339(parsed.timestamp.as_deref().unwrap()).is_ok());
  }

  #[tokio::test]
  async fn send_alert_returns_api_error_on_non_2xx_response() {
    let (base_url, server) =
      spawn_mock_alert_server("401 Unauthorized", r#"{"error":"invalid token"}"#).await;
    let client = build_test_client(base_url, "expired-token");

    let alert = AlertPayload {
      anomaly_description: "Root volume at 94%".into(),
      health_score: 45,
      severity: Some(AlertSeverity::Warning),
      installation_id_hash: None,
      agent_version: None,
      os_family: None,
      timestamp: None,
    };

    let err = client.send_alert(&alert).await.unwrap_err();
    let _ = server.await.unwrap();
    match err {
      ApiClientError::ApiError { status, body } => {
        assert_eq!(status, 401);
        assert!(body.contains("invalid token"));
      }
      other => panic!("expected ApiError, got {other:?}"),
    }
  }

  #[tokio::test]
  async fn send_alert_fails_closed_on_missing_token_or_schema_violations() {
    let valid_alert = AlertPayload {
      anomaly_description: "Normal anomaly".into(),
      health_score: 75,
      severity: Some(AlertSeverity::Info),
      installation_id_hash: Some("0".repeat(64)),
      agent_version: Some("0.1.5".into()),
      os_family: Some(AlertOsFamily::Linux),
      timestamp: Some("2026-12-06T12:00:00Z".into()),
    };

    let no_auth = build_test_client("http://127.0.0.1:9".into(), "   ");
    assert!(matches!(
      no_auth.send_alert(&valid_alert).await,
      Err(ApiClientError::ValidationFailed(_))
    ));

    let client = build_test_client("http://127.0.0.1:9".into(), "tok");

    // health_score > 100 rejected.
    let mut bad = valid_alert.clone();
    bad.health_score = 101;
    assert!(matches!(
      client.send_alert(&bad).await,
      Err(ApiClientError::ValidationFailed(_))
    ));

    // anomaly_description > 500 chars rejected.
    let mut bad = valid_alert.clone();
    bad.anomaly_description = "x".repeat(MAX_ALERT_DESCRIPTION_CHARS + 1);
    assert!(matches!(
      client.send_alert(&bad).await,
      Err(ApiClientError::ValidationFailed(_))
    ));

    // Invalid installation_id_hash (not 64 hex) rejected.
    let mut bad = valid_alert.clone();
    bad.installation_id_hash = Some("not-a-sha256".into());
    assert!(matches!(
      client.send_alert(&bad).await,
      Err(ApiClientError::ValidationFailed(_))
    ));

    // Oversized agent_version (> 32 chars) rejected.
    let mut bad = valid_alert.clone();
    bad.agent_version = Some("v".repeat(MAX_ALERT_AGENT_VERSION_CHARS + 1));
    assert!(matches!(
      client.send_alert(&bad).await,
      Err(ApiClientError::ValidationFailed(_))
    ));

    // Invalid RFC-3339 timestamp rejected.
    let mut bad = valid_alert.clone();
    bad.timestamp = Some("not-a-timestamp".into());
    assert!(matches!(
      client.send_alert(&bad).await,
      Err(ApiClientError::ValidationFailed(_))
    ));
  }

  #[tokio::test]
  async fn submit_diagnostics_enforces_bounded_http_response_reads() {
    let state = TransmittableSystemState {
      id: uuid::Uuid::new_v4(),
      collected_at: Utc::now(),
      os_info: crate::privacy::egress_filter::TransmittableOsInfo {
        name: "linux".into(),
        version: "6.8".into(),
        arch: "x86_64".into(),
      },
      cpu: crate::CpuMetrics {
        usage_percent: 10.0,
        core_count: 4,
        frequency_mhz: 3000,
      },
      memory: crate::MemoryMetrics {
        total_bytes: 8_000_000_000,
        used_bytes: 4_000_000_000,
        available_bytes: 4_000_000_000,
        usage_percent: 50.0,
      },
      disks: Vec::new(),
      network: Vec::new(),
      processes: Vec::new(),
      services: Vec::new(),
    };

    // 1. At-limit response succeeds
    let ok_json = r#"{"session_id":"s-1","recommended_packages":["com.test.fix"]}"#;
    let exact_limit = ok_json.len();
    let (base_ok, srv_ok) = spawn_mock_alert_server("200 OK", ok_json).await;
    let client_ok = build_test_client(base_ok, "tok").with_max_response_bytes(exact_limit);
    let diag = client_ok.submit_diagnostics(&state).await.unwrap();
    assert_eq!(diag.session_id, "s-1");
    let _ = srv_ok.await.unwrap();

    // 2. Oversized chunked response fails closed without buffering
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_big = tokio::spawn(async move {
      let (mut stream, _) = listener.accept().await.unwrap();
      let mut buf = [0u8; 4096];
      let _ = stream.read(&mut buf).await;
      let headers = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
      if stream.write_all(headers.as_bytes()).await.is_err() {
        return;
      }
      let big_body = format!(
        r#"{{"session_id":"{}","recommended_packages":[]}}"#,
        "z".repeat(512)
      );
      let frame = format!("{:x}\r\n{big_body}\r\n0\r\n\r\n", big_body.len());
      let _ = stream.write_all(frame.as_bytes()).await;
    });

    let client_big =
      build_test_client(format!("http://{addr}"), "tok").with_max_response_bytes(exact_limit);
    let err = client_big.submit_diagnostics(&state).await.unwrap_err();
    match err {
      ApiClientError::ParseFailed(msg) => {
        assert!(
          msg.contains("exceeded maximum allowed size"),
          "expected bounded size rejection, got: {msg}"
        );
      }
      other => panic!("expected ParseFailed due to size cap, got {other:?}"),
    }
    let _ = srv_big.await;
  }

  /// Exact Cloud CE JFX 1.0 wire package payload matching
  /// `packages/cloud-ce/examples/sample-fixes/com.example.dns.flush.jfx.json`.
  const CLOUD_CE_WIRE_FIX_JSON: &str = r#"{
    "jfx_version": "1.0",
    "package_id": "com.example.dns.flush",
    "version": "1.0.0",
    "metadata": {
      "name": "Flush DNS Resolver Cache",
      "description": "Clears stale local DNS resolver cache entries when websites fail to resolve despite an active network connection.",
      "author": "justfixit-community",
      "platform": ["windows", "macos", "linux"],
      "category": "network",
      "risk_level": "low",
      "estimated_time_minutes": 1,
      "requires_reboot": false,
      "tags": ["dns", "network", "cache", "connectivity", "wifi"],
      "tier": "community"
    },
    "diagnostics": {
      "detection_rules": ["CHECK_DNS resolves 'dns.google' == false"],
      "applies_when": "ANY"
    },
    "prerequisites": [],
    "execution": {
      "pre_flight": [
        { "step": 1, "op": "LOG 'Starting DNS resolver cache flush'", "on_fail": "CONTINUE" }
      ],
      "steps": [
        { "step": 1, "op": "FLUSH_DNS", "on_fail": "ABORT", "timeout_seconds": 15 },
        { "step": 2, "op": "LOG 'DNS resolver cache flush completed'", "on_fail": "CONTINUE" }
      ],
      "post_flight": [
        { "step": 1, "op": "VERIFY CHECK_DNS resolves 'dns.google' == true ON_FAIL LOG_WARNING", "on_fail": "LOG_WARNING" }
      ]
    },
    "rollback": {
      "steps": [
        { "step": 1, "op": "LOG 'DNS cache flush is idempotent; no rollback required'", "on_fail": "CONTINUE" }
      ]
    },
    "verification": {
      "success_criteria": ["CHECK_DNS resolves 'dns.google' == true"],
      "timeout_minutes": 2
    },
    "signatures": {
      "content_hash": "sha256:9e83790e1030762b05d899fe54736e1328add8b335f5c777831e1a44a3568ee7"
    }
  }"#;

  #[tokio::test]
  async fn fetch_wire_package_accepts_real_cloud_ce_wire_envelope_and_bare_packages() {
    let dns_wire_val: serde_json::Value = serde_json::from_str(CLOUD_CE_WIRE_FIX_JSON).unwrap();

    // 1. Real Cloud CE `GET /api/v1/fix/:id` response envelope carrying the shipped
    //    `com.example.dns.flush.jfx.json` (52-op JFX 1.0 wire format: FLUSH_DNS + LOG).
    let ce_dns_envelope = serde_json::to_string(&serde_json::json!({
      "recommended": dns_wire_val,
      "alternatives": [],
      "risk_score": 0.15,
      "confirmation_token": "v2.payload.mac"
    }))
    .unwrap();
    let ce_dns_static: &'static str = Box::leak(ce_dns_envelope.into_boxed_str());
    let (base_wire, srv_wire) = spawn_mock_alert_server("200 OK", ce_dns_static).await;
    let client_wire = build_test_client(base_wire, "tok");
    let wire_pkg = client_wire
      .fetch_wire_package("com.example.dns.flush")
      .await
      .unwrap();
    assert_eq!(wire_pkg.jfx_version, "1.0");
    assert_eq!(wire_pkg.package_id, "com.example.dns.flush");
    assert_eq!(wire_pkg.version, "1.0.0");
    assert_eq!(wire_pkg.metadata.name, "Flush DNS Resolver Cache");
    assert_eq!(wire_pkg.execution.steps.len(), 2);
    assert_eq!(wire_pkg.rollback.steps.len(), 1);
    let _ = srv_wire.await.unwrap();

    // 2. Bare JFX 1.0 wire JSON via `fetch_wire_package`
    let (base_bare_wire, srv_bare_wire) =
      spawn_mock_alert_server("200 OK", CLOUD_CE_WIRE_FIX_JSON).await;
    let client_bare_wire = build_test_client(base_bare_wire, "tok");
    let bare_wire_pkg = client_bare_wire
      .fetch_wire_package("com.example.dns.flush")
      .await
      .unwrap();
    assert_eq!(bare_wire_pkg.package_id, "com.example.dns.flush");
    assert_eq!(bare_wire_pkg.execution.steps.len(), 2);
    let _ = srv_bare_wire.await.unwrap();

    // 3. Invalid envelope (`recommended: null`) fails closed with ParseFailed
    let (base_bad, srv_bad) =
      spawn_mock_alert_server("200 OK", r#"{"recommended":null,"alternatives":[]}"#).await;
    let client_bad = build_test_client(base_bad, "tok");
    assert!(matches!(
      client_bad.fetch_wire_package("com.example.dns.flush").await,
      Err(ApiClientError::ParseFailed(_))
    ));
    let _ = srv_bad.await.unwrap();

    // 4. Wire package carrying forbidden `RUN_COMMAND` fails closed in `fetch_wire_package`
    let mut evil_wire: serde_json::Value = serde_json::from_str(CLOUD_CE_WIRE_FIX_JSON).unwrap();
    evil_wire["execution"]["steps"][0]["op"] = serde_json::json!("RUN_COMMAND 'rm -rf /'");
    let evil_env = serde_json::to_string(&serde_json::json!({
      "recommended": evil_wire,
      "alternatives": []
    }))
    .unwrap();
    let evil_static_1: &'static str = Box::leak(evil_env.into_boxed_str());
    let (base_evil_1, srv_evil_1) = spawn_mock_alert_server("200 OK", evil_static_1).await;
    assert!(matches!(
      build_test_client(base_evil_1, "tok")
        .fetch_wire_package("com.example.dns.flush")
        .await,
      Err(ApiClientError::ParseFailed(_))
    ));
    let _ = srv_evil_1.await.unwrap();
  }
}
