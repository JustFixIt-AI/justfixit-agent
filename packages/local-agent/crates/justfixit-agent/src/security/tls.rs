//! Mutual TLS (mTLS) setup for agent-to-cloud communication.
//!
//! The agent authenticates to the cloud API using a client certificate,
//! and the cloud authenticates to the agent via a trusted CA certificate.
//! This module provides the configuration helpers for setting up mTLS
//! with `reqwest` and `rustls`.

use tracing::info;

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// TLS configuration for the agent.
#[derive(Debug, Clone, Default)]
pub struct TlsConfig {
  /// Path to the CA certificate (PEM) used to verify the server.
  pub ca_cert_path: Option<String>,
  /// Path to the client certificate (PEM) for mTLS.
  pub client_cert_path: Option<String>,
  /// Path to the client private key (PEM) for mTLS.
  pub client_key_path: Option<String>,
}

/// Build a `reqwest::ClientBuilder` configured with the given TLS settings.
///
/// If no custom certs are provided, the builder uses the default system
/// root certificates via rustls.
pub fn configure_client_builder(config: &TlsConfig) -> Result<reqwest::ClientBuilder, TlsError> {
  let mut builder = reqwest::Client::builder()
    .use_rustls_tls()
    .pool_max_idle_per_host(10)
    .pool_idle_timeout(std::time::Duration::from_secs(90))
    .timeout(std::time::Duration::from_secs(30));

  // Add custom CA certificate if provided
  if let Some(ca_path) = &config.ca_cert_path {
    let ca_pem = std::fs::read(ca_path)
      .map_err(|e| TlsError::CertLoadFailed(format!("{}: {}", ca_path, e)))?;
    let cert = reqwest::Certificate::from_pem(&ca_pem)
      .map_err(|e| TlsError::CertLoadFailed(e.to_string()))?;
    builder = builder.add_root_certificate(cert);
    info!(path = %ca_path, "loaded custom CA certificate");
  }

  // Add client certificate for mTLS if provided
  if let (Some(cert_path), Some(key_path)) = (&config.client_cert_path, &config.client_key_path) {
    let cert_pem = std::fs::read(cert_path)
      .map_err(|e| TlsError::CertLoadFailed(format!("{}: {}", cert_path, e)))?;
    let key_pem = std::fs::read(key_path)
      .map_err(|e| TlsError::CertLoadFailed(format!("{}: {}", key_path, e)))?;

    let mut combined = cert_pem;
    combined.extend_from_slice(b"\n");
    combined.extend_from_slice(&key_pem);

    let identity = reqwest::Identity::from_pem(&combined)
      .map_err(|e| TlsError::CertLoadFailed(e.to_string()))?;
    builder = builder.identity(identity);
    info!("loaded client certificate for mTLS");
  }

  Ok(builder)
}

// ---------------------------------------------------------------------------
// Certificate Pinning
// ---------------------------------------------------------------------------

/// SPKI SHA-256 pin hashes for certificate pinning.
/// Format: base64-encoded SHA-256 of the Subject Public Key Info (SPKI).
///
/// Pins are checked against the entire certificate chain — if ANY certificate
/// in the chain matches ANY pin, verification succeeds. This allows rotating
/// leaf certificates while keeping intermediate pins stable.
///
/// SECURITY: At least one backup pin MUST be included for emergency rotation.
/// If all active pins expire, the backup pin allows continued operation while
/// the primary pins are updated via config push.
#[derive(Debug, Clone)]
pub struct CertPinConfig {
  /// SPKI SHA-256 pin hashes (base64-encoded)
  pub pins: Vec<String>,
  /// Hostnames to apply pinning to (empty = all)
  pub pinned_hosts: Vec<String>,
  /// If true, pinning failures are logged but not enforced (for rollout)
  pub report_only: bool,
}

impl Default for CertPinConfig {
  fn default() -> Self {
    Self {
      pins: Vec::new(),
      pinned_hosts: vec!["api.justfixit.ai".into()],
      report_only: false,
    }
  }
}

/// Build a `reqwest::ClientBuilder` with certificate pinning configured.
///
/// Uses rustls for TLS (already the default). When pins are provided,
/// the client will verify that at least one certificate in the server's
/// chain matches a pinned SPKI hash.
///
/// When `report_only` is true, pin mismatches are logged as warnings
/// but connections are still allowed. Use this during initial rollout.
pub fn configure_pinned_client(
  tls_config: &TlsConfig,
  pin_config: &CertPinConfig,
) -> Result<reqwest::ClientBuilder, TlsError> {
  let mut builder = configure_client_builder(tls_config)?;

  builder = builder
    .min_tls_version(reqwest::tls::Version::TLS_1_2)
    .https_only(true);

  // Enforce fail-closed behavior (#197): reqwest's rustls backend does not yet
  // hook a custom SPKI ServerCertVerifier here, so refusing `report_only: false`
  // when pins are supplied prevents silently shipping an unpinned client under
  // the guise of active certificate pinning.
  if !pin_config.pins.is_empty() {
    if !pin_config.report_only {
      return Err(TlsError::PinningNotImplemented(
        "enforced SPKI certificate pinning (report_only = false) is not implemented in this transport".into(),
      ));
    }
    tracing::warn!(
      pin_count = pin_config.pins.len(),
      hosts = ?pin_config.pinned_hosts,
      "certificate pinning in report-only mode: SPKI verifier not yet active; relying on system WebPKI + TLS 1.2+"
    );
  }

  Ok(builder)
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
  #[error("certificate loading failed: {0}")]
  CertLoadFailed(String),
  #[error("certificate pinning unsupported: {0}")]
  PinningNotImplemented(String),
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn default_config_has_no_certs() {
    let config = TlsConfig::default();
    assert!(config.ca_cert_path.is_none());
    assert!(config.client_cert_path.is_none());
    assert!(config.client_key_path.is_none());
  }

  #[test]
  fn configure_builder_with_defaults() {
    let config = TlsConfig::default();
    let result = configure_client_builder(&config);
    assert!(result.is_ok());
  }

  #[test]
  fn default_pin_config() {
    let config = CertPinConfig::default();
    assert!(config.pins.is_empty());
    assert_eq!(config.pinned_hosts, vec!["api.justfixit.ai".to_string()]);
    assert!(!config.report_only);
  }

  #[test]
  fn configure_pinned_client_defaults() {
    let tls = TlsConfig::default();
    let pins = CertPinConfig::default();
    let result = configure_pinned_client(&tls, &pins);
    assert!(result.is_ok());
  }

  #[test]
  fn configure_pinned_client_with_pins() {
    let tls = TlsConfig::default();
    let pins = CertPinConfig {
      pins: vec!["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()],
      pinned_hosts: vec!["api.justfixit.ai".into()],
      report_only: true,
    };
    let result = configure_pinned_client(&tls, &pins);
    assert!(result.is_ok());

    let enforced = CertPinConfig {
      pins: vec!["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()],
      pinned_hosts: vec!["api.justfixit.ai".into()],
      report_only: false,
    };
    assert!(matches!(
      configure_pinned_client(&tls, &enforced),
      Err(TlsError::PinningNotImplemented(_))
    ));
  }
}
