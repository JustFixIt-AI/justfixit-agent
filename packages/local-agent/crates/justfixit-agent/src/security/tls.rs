//! Hardened TLS and mutual TLS (mTLS) transport setup for outbound agent HTTP
//! communication (`ADR-019` / `FEAT-016`).
//!
//! Responsibilities & security invariants:
//! - Constructs an explicit `rustls 0.23` `CryptoProvider` backed by `ring`
//!   (zero CMake/NASM build dependencies on macOS, Linux, and Windows MSVC CI).
//! - Permits **only** 256-bit AEAD cipher suites (`TLS13_AES_256_GCM_SHA384`,
//!   `TLS13_CHACHA20_POLY1305_SHA256`, `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`,
//!   `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`,
//!   `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256`,
//!   `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256`), explicitly excluding all
//!   128-bit AES suites (`TLS13_AES_128_GCM_SHA256`,
//!   `TLS_ECDHE_*_AES_128_GCM_SHA256`).
//! - Prioritizes `SECP384R1` (`P-384`, >= 384-bit classical ECC) as the #1
//!   preferred key-exchange group so TLS 1.3 `key_share` offers P-384 first,
//!   while providing a [`TlsSecurityProfile::StrictTls13P384Only`] profile for
//!   strict TLS 1.3 + `AES-256-GCM-SHA384` + `P-384`-only deployments.
//! - Uses `webpki-roots` for deterministic cross-platform WebPKI trust roots,
//!   with optional fail-closed custom CA and mTLS client certificate loading.
//!
//! Phase 2 roadmap (`ADR-019`): an opt-in `aws-lc-rs` + `X25519MLKEM768` PQC
//! hybrid key-exchange Cargo feature will be introduced once CMake/NASM
//! toolchain availability on Windows CI is verified.

use rustls::crypto::{CryptoProvider, ring};
use rustls::{ClientConfig, RootCertStore, SupportedCipherSuite};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::sync::Arc;
use std::time::Duration;
use tracing::info;

// ---------------------------------------------------------------------------
// Constants (validated defaults — no scattered magic literals)
// ---------------------------------------------------------------------------

const DEFAULT_POOL_MAX_IDLE_PER_HOST: usize = 10;
const DEFAULT_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Hardened 256-bit AEAD cipher suites (TLS 1.3 prioritized, SHA-384+ first).
///
/// Explicitly excludes all 128-bit AES cipher suites (`TLS13_AES_128_GCM_SHA256`,
/// `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`, `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`).
const HARDENED_STANDARD_CIPHER_SUITES: &[SupportedCipherSuite] = &[
  ring::cipher_suite::TLS13_AES_256_GCM_SHA384,
  ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
  ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
  ring::cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
  ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
  ring::cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
];

/// Strict CNSA 2.0 classical cipher suite set: TLS 1.3 AES-256-GCM-SHA384 only.
const HARDENED_STRICT_CIPHER_SUITES: &[SupportedCipherSuite] =
  &[ring::cipher_suite::TLS13_AES_256_GCM_SHA384];

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Outbound TLS security profile (`ADR-019`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TlsSecurityProfile {
  /// Default production profile: TLS 1.3 prioritized (TLS 1.2 permitted only
  /// with 256-bit AEAD suites), zero 128-bit AES ciphers, and `SECP384R1`
  /// (`P-384`) preferred first for key exchange (with `X25519`/`SECP256R1`
  /// fallback for interoperability).
  #[default]
  Standard,
  /// Strict CNSA 2.0 classical profile: TLS 1.3 minimum, `TLS13_AES_256_GCM_SHA384`
  /// only, and `SECP384R1` (`P-384`) key exchange only.
  StrictTls13P384Only,
}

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

/// Build the explicit hardened `rustls` [`CryptoProvider`] backed by `ring`.
///
/// - `Standard`: 256-bit AEAD cipher suites only (`TLS13_AES_256_GCM_SHA384`
///   preferred first, zero `AES_128_GCM_SHA256`), `SECP384R1` preferred first.
/// - `StrictTls13P384Only`: `TLS13_AES_256_GCM_SHA384` and `SECP384R1` only.
pub fn hardened_crypto_provider(profile: TlsSecurityProfile) -> CryptoProvider {
  // Phase 1 (ADR-019): `rustls 0.23.48` deprecates `ring::default_provider()`
  // because `ring` does not implement ML-KEM. We intentionally retain `ring`
  // here with explicit 256-bit AEAD + SECP384R1 hardening to avoid adding
  // CMake/NASM (`aws-lc-sys`) build requirements on Windows MSVC CI until the
  // Phase 2 `pqc-tls` (`aws-lc-rs` + `X25519MLKEM768`) feature is validated.
  #[allow(deprecated)]
  let mut provider = ring::default_provider();
  match profile {
    TlsSecurityProfile::Standard => {
      provider.cipher_suites = HARDENED_STANDARD_CIPHER_SUITES.to_vec();
      // Place SECP384R1 (P-384) first so TLS 1.3 ClientHello sends a P-384 key
      // share upfront; retain X25519/SECP256R1 as fallback for legacy servers.
      provider.kx_groups = vec![
        ring::kx_group::SECP384R1,
        ring::kx_group::X25519,
        ring::kx_group::SECP256R1,
      ];
    }
    TlsSecurityProfile::StrictTls13P384Only => {
      provider.cipher_suites = HARDENED_STRICT_CIPHER_SUITES.to_vec();
      provider.kx_groups = vec![ring::kx_group::SECP384R1];
    }
  }
  provider
}

/// Build the default hardened `rustls::ClientConfig` (`TlsSecurityProfile::Standard`)
/// using bundled WebPKI root certificates.
///
/// Enforces:
/// - TLS 1.3 prioritized (TLS 1.2 fallback strictly 256-bit AEAD only)
/// - Zero 128-bit AES cipher suites (`AES_128_GCM_SHA256` excluded)
/// - `SECP384R1` (`P-384`) as the #1 preferred classical key-exchange group
/// - `http/1.1` ALPN matching `reqwest`'s configured HTTP/1.1 transport
pub fn hardened_tls_client_config() -> Result<ClientConfig, TlsError> {
  hardened_tls_client_config_with_options(&TlsConfig::default(), TlsSecurityProfile::Standard)
}

/// Build a hardened `rustls::ClientConfig` for an explicit [`TlsSecurityProfile`].
pub fn hardened_tls_client_config_with_profile(
  profile: TlsSecurityProfile,
) -> Result<ClientConfig, TlsError> {
  hardened_tls_client_config_with_options(&TlsConfig::default(), profile)
}

/// Build a hardened `rustls::ClientConfig` with optional custom CA / mTLS
/// client credentials and explicit [`TlsSecurityProfile`].
///
/// Fails closed if a configured CA/client PEM path cannot be read, contains no
/// valid PEM objects, or only one half of an mTLS certificate/key pair is set.
pub fn hardened_tls_client_config_with_options(
  config: &TlsConfig,
  profile: TlsSecurityProfile,
) -> Result<ClientConfig, TlsError> {
  let mut root_store = RootCertStore::empty();
  root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

  if let Some(ca_path) = &config.ca_cert_path {
    let ca_pem =
      std::fs::read(ca_path).map_err(|e| TlsError::CertLoadFailed(format!("{ca_path}: {e}")))?;
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(&ca_pem) {
      let cert = item.map_err(|e| TlsError::CertLoadFailed(format!("{ca_path}: {e}")))?;
      certs.push(cert);
    }
    if certs.is_empty() {
      return Err(TlsError::CertLoadFailed(format!(
        "{ca_path}: no PEM certificates found"
      )));
    }
    let (added, ignored) = root_store.add_parsable_certificates(certs);
    if added == 0 || ignored > 0 {
      return Err(TlsError::CertLoadFailed(format!(
        "{ca_path}: failed to load all CA certificates (added={added}, ignored={ignored})"
      )));
    }
    info!(path = %ca_path, count = added, "loaded custom CA certificate(s)");
  }

  let provider = Arc::new(hardened_crypto_provider(profile));
  let protocol_versions: &[&rustls::SupportedProtocolVersion] = match profile {
    TlsSecurityProfile::Standard => &[&rustls::version::TLS13, &rustls::version::TLS12],
    TlsSecurityProfile::StrictTls13P384Only => &[&rustls::version::TLS13],
  };

  let tls_builder = ClientConfig::builder_with_provider(provider)
    .with_protocol_versions(protocol_versions)
    .map_err(|e| TlsError::TlsConfigFailed(e.to_string()))?
    .with_root_certificates(root_store);

  let mut client_config = match (&config.client_cert_path, &config.client_key_path) {
    (Some(cert_path), Some(key_path)) => {
      let cert_pem = std::fs::read(cert_path)
        .map_err(|e| TlsError::CertLoadFailed(format!("{cert_path}: {e}")))?;
      let key_pem = zeroize::Zeroizing::new(
        std::fs::read(key_path)
          .map_err(|e| TlsError::CertLoadFailed(format!("{key_path}: {e}")))?,
      );

      let mut cert_chain = Vec::new();
      for item in CertificateDer::pem_slice_iter(&cert_pem) {
        let cert = item.map_err(|e| TlsError::CertLoadFailed(format!("{cert_path}: {e}")))?;
        cert_chain.push(cert);
      }
      if cert_chain.is_empty() {
        return Err(TlsError::CertLoadFailed(format!(
          "{cert_path}: no client certificates found"
        )));
      }

      let private_key = PrivateKeyDer::from_pem_slice(&key_pem)
        .map_err(|e| TlsError::CertLoadFailed(format!("{key_path}: {e}")))?;

      let cfg = tls_builder
        .with_client_auth_cert(cert_chain, private_key)
        .map_err(|e| TlsError::CertLoadFailed(e.to_string()))?;
      info!("loaded client certificate for mTLS");
      cfg
    }
    (None, None) => tls_builder.with_no_client_auth(),
    _ => {
      return Err(TlsError::CertLoadFailed(
        "mTLS requires both client_cert_path and client_key_path".into(),
      ));
    }
  };

  // `reqwest` does not inject ALPN when `use_preconfigured_tls` is used; pin
  // `http/1.1` to match our workspace's `reqwest` feature set.
  client_config.alpn_protocols = vec![b"http/1.1".to_vec()];
  Ok(client_config)
}

/// Build a `reqwest::ClientBuilder` preconfigured with [`hardened_tls_client_config`],
/// connection pooling, and safe connect/request timeouts.
///
/// Callers may chain additional overrides (`.timeout(...)`, `.redirect(...)`,
/// `.https_only(true)`) without losing the hardened `rustls::ClientConfig`.
pub fn hardened_http_client_builder() -> Result<reqwest::ClientBuilder, TlsError> {
  let tls_config = hardened_tls_client_config()?;
  Ok(
    reqwest::Client::builder()
      .use_preconfigured_tls(tls_config)
      .pool_max_idle_per_host(DEFAULT_POOL_MAX_IDLE_PER_HOST)
      .pool_idle_timeout(DEFAULT_POOL_IDLE_TIMEOUT)
      .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
      .timeout(DEFAULT_REQUEST_TIMEOUT),
  )
}

/// Build a `reqwest::ClientBuilder` configured with the given TLS settings on
/// top of the hardened `rustls` provider (`ADR-019`).
///
/// If no custom certs are provided, the builder uses bundled WebPKI root
/// certificates with 256-bit AEAD suites and `SECP384R1` preferred key exchange.
pub fn configure_client_builder(config: &TlsConfig) -> Result<reqwest::ClientBuilder, TlsError> {
  let tls_config = hardened_tls_client_config_with_options(config, TlsSecurityProfile::Standard)?;
  Ok(
    reqwest::Client::builder()
      .use_preconfigured_tls(tls_config)
      .pool_max_idle_per_host(DEFAULT_POOL_MAX_IDLE_PER_HOST)
      .pool_idle_timeout(DEFAULT_POOL_IDLE_TIMEOUT)
      .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
      .timeout(DEFAULT_REQUEST_TIMEOUT),
  )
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

/// Build a `reqwest::ClientBuilder` with hardened TLS and certificate pinning
/// configuration.
///
/// Uses [`configure_client_builder`] (`rustls` + 256-bit AEAD + `SECP384R1`
/// preferred + `https_only(true)`). Enforces fail-closed rejection when
/// `report_only` is `false` and pins are supplied until a custom SPKI
/// `ServerCertVerifier` is wired.
pub fn configure_pinned_client(
  tls_config: &TlsConfig,
  pin_config: &CertPinConfig,
) -> Result<reqwest::ClientBuilder, TlsError> {
  let builder = configure_client_builder(tls_config)?.https_only(true);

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
      "certificate pinning in report-only mode: SPKI verifier not yet active; relying on hardened rustls WebPKI + 256-bit AEAD"
    );
  }

  Ok(builder)
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Errors produced while building a hardened TLS / mTLS client configuration.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
  /// Failed to read or parse a custom CA or mTLS client certificate/key file.
  #[error("certificate loading failed: {0}")]
  CertLoadFailed(String),
  /// Failed to construct a valid `rustls::ClientConfig`.
  #[error("TLS configuration failed: {0}")]
  TlsConfigFailed(String),
  /// Enforced SPKI certificate pinning was requested before verifier support landed.
  #[error("certificate pinning unsupported: {0}")]
  PinningNotImplemented(String),
}

#[cfg(test)]
mod tests {
  use super::*;
  use rustls::{CipherSuite, NamedGroup};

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
    let builder = configure_client_builder(&config).expect("default TLS builder should succeed");
    assert!(builder.build().is_ok());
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

  #[test]
  fn hardened_tls_excludes_all_128bit_aes_and_prioritizes_aes256_sha384() {
    let config = hardened_tls_client_config().expect("hardened TLS config should succeed");
    let suites: Vec<CipherSuite> = config
      .crypto_provider()
      .cipher_suites
      .iter()
      .map(SupportedCipherSuite::suite)
      .collect();

    assert!(
      !suites.is_empty(),
      "hardened TLS provider must include cipher suites"
    );
    assert_eq!(
      suites[0],
      CipherSuite::TLS13_AES_256_GCM_SHA384,
      "TLS13_AES_256_GCM_SHA384 must be the #1 preferred cipher suite"
    );

    // Every permitted cipher suite must be 256-bit AEAD (SHA-384+ or ChaCha20-Poly1305).
    for suite in &suites {
      assert!(
        matches!(
          suite,
          CipherSuite::TLS13_AES_256_GCM_SHA384
            | CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
            | CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
            | CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
            | CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
            | CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        ),
        "unexpected cipher suite in hardened TLS config: {suite:?}"
      );
    }

    // Explicitly verify zero 128-bit AES suites are present.
    assert!(!suites.contains(&CipherSuite::TLS13_AES_128_GCM_SHA256));
    assert!(!suites.contains(&CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256));
    assert!(!suites.contains(&CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256));
  }

  #[test]
  fn hardened_tls_prefers_secp384r1_key_exchange_group() {
    let config = hardened_tls_client_config().expect("hardened TLS config should succeed");
    let groups: Vec<NamedGroup> = config
      .crypto_provider()
      .kx_groups
      .iter()
      .map(|g| g.name())
      .collect();

    assert!(!groups.is_empty());
    assert_eq!(
      groups[0],
      NamedGroup::secp384r1,
      "SECP384R1 (P-384) must be the #1 preferred classical key-exchange group"
    );
    assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
  }

  #[test]
  fn strict_tls13_p384_profile_permits_only_tls13_aes256_sha384_and_secp384r1() {
    let config = hardened_tls_client_config_with_profile(TlsSecurityProfile::StrictTls13P384Only)
      .expect("strict TLS 1.3 P-384 config should succeed");
    let suites: Vec<CipherSuite> = config
      .crypto_provider()
      .cipher_suites
      .iter()
      .map(SupportedCipherSuite::suite)
      .collect();
    let groups: Vec<NamedGroup> = config
      .crypto_provider()
      .kx_groups
      .iter()
      .map(|g| g.name())
      .collect();

    assert_eq!(suites, vec![CipherSuite::TLS13_AES_256_GCM_SHA384]);
    assert_eq!(groups, vec![NamedGroup::secp384r1]);
  }

  #[test]
  fn hardened_http_client_builder_builds_cleanly() {
    let client = hardened_http_client_builder()
      .expect("hardened HTTP client builder should initialize")
      .build();
    assert!(client.is_ok());
  }

  #[test]
  fn tls_config_fails_closed_on_partial_mtls_or_invalid_ca() {
    let partial_mtls = TlsConfig {
      ca_cert_path: None,
      client_cert_path: Some("/nonexistent/client.crt".into()),
      client_key_path: None,
    };
    assert!(matches!(
      configure_client_builder(&partial_mtls),
      Err(TlsError::CertLoadFailed(_))
    ));

    let missing_ca = TlsConfig {
      ca_cert_path: Some("/nonexistent/ca.pem".into()),
      client_cert_path: None,
      client_key_path: None,
    };
    assert!(matches!(
      configure_client_builder(&missing_ca),
      Err(TlsError::CertLoadFailed(_))
    ));
  }
}
