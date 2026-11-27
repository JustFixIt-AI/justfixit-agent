//! HTTPS client for the justfixit.AI cloud Repair API.
//!
//! Uses `reqwest` with `rustls-tls` for all HTTP communication.
//! The client handles:
//!   - Submitting diagnostics / system state
//!   - Fetching JFX packages
//!   - Reporting execution outcomes
//!   - Health anomaly alerts

use crate::privacy::egress_filter::TransmittableSystemState;
use crate::security::tls::{CertPinConfig, TlsConfig, configure_pinned_client};
use crate::{ExecutionOutcome, JfxPackage};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};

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
// Client
// ---------------------------------------------------------------------------

/// HTTPS client wrapper for the Repair API.
pub struct ApiClient {
  client: Client,
  config: ApiClientConfig,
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

    Ok(Self { client, config })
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
    let url = format!("{}/api/v1/diagnose", self.config.base_url);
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
      let body = resp.text().await.unwrap_or_default();
      return Err(ApiClientError::ApiError {
        status: status.as_u16(),
        body,
      });
    }

    resp
      .json::<DiagnosticsResponse>()
      .await
      .map_err(|e| ApiClientError::ParseFailed(e.to_string()))
  }

  /// Fetch a JFX package by ID from the Repair API.
  pub async fn fetch_package(&self, package_id: &str) -> Result<JfxPackage, ApiClientError> {
    let url = format!("{}/api/v1/fix/{}", self.config.base_url, package_id);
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
      let body = resp.text().await.unwrap_or_default();
      return Err(ApiClientError::ApiError {
        status: status.as_u16(),
        body,
      });
    }

    resp
      .json::<JfxPackage>()
      .await
      .map_err(|e| ApiClientError::ParseFailed(e.to_string()))
  }

  /// Report the outcome of a JFX execution back to the cloud.
  pub async fn report_outcome(&self, outcome: &ExecutionOutcome) -> Result<(), ApiClientError> {
    let url = format!("{}/api/v1/outcome", self.config.base_url);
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
      let body = resp.text().await.unwrap_or_default();
      return Err(ApiClientError::ApiError {
        status: status.as_u16(),
        body,
      });
    }

    Ok(())
  }

  /// Send a health anomaly alert to the cloud API.
  ///
  // TODO: Add /api/v1/alerts endpoint to repair-api
  pub async fn send_anomaly_alert(
    &self,
    anomaly_description: &str,
    health_score: u8,
  ) -> Result<(), ApiClientError> {
    warn!(
        description = %anomaly_description,
        health_score = health_score,
        "anomaly alert not sent: /api/v1/alerts endpoint not yet implemented in repair-api"
    );
    Ok(())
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

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum ApiClientError {
  #[error("client initialization failed: {0}")]
  InitFailed(String),

  #[error("request failed: {0}")]
  RequestFailed(String),

  #[error("API error {status}: {body}")]
  ApiError { status: u16, body: String },

  #[error("response parse failed: {0}")]
  ParseFailed(String),
}
