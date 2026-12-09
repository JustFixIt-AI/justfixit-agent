//! Hardened outbound `rustls` TLS configuration for `justfixit-rag` (`ADR-019` / `FEAT-016`).
//!
//! Permits only 256-bit AEAD suites (zero 128-bit AES), prioritizes
//! `TLS13_AES_256_GCM_SHA384` and `SECP384R1` (`P-384`), and uses `webpki-roots`
//! on top of `ring` (zero CMake/NASM build requirements on Windows MSVC CI).

use rustls::crypto::{CryptoProvider, ring};
use rustls::{ClientConfig, RootCertStore, SupportedCipherSuite};
use std::sync::Arc;

const HARDENED_STANDARD_CIPHER_SUITES: &[SupportedCipherSuite] = &[
  ring::cipher_suite::TLS13_AES_256_GCM_SHA384,
  ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
  ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
  ring::cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
  ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
  ring::cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
];

/// Build the hardened `rustls` [`CryptoProvider`] backed by `ring`.
pub fn hardened_crypto_provider() -> CryptoProvider {
  #[allow(deprecated)]
  let mut provider = ring::default_provider();
  provider.cipher_suites = HARDENED_STANDARD_CIPHER_SUITES.to_vec();
  provider.kx_groups = vec![
    ring::kx_group::SECP384R1,
    ring::kx_group::X25519,
    ring::kx_group::SECP256R1,
  ];
  provider
}

/// Build the hardened `rustls::ClientConfig` (`ADR-019`).
pub fn hardened_tls_client_config() -> Result<ClientConfig, String> {
  let mut root_store = RootCertStore::empty();
  root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

  let provider = Arc::new(hardened_crypto_provider());
  let mut config = ClientConfig::builder_with_provider(provider)
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .map_err(|e| format!("hardened TLS configuration failed: {e}"))?
    .with_root_certificates(root_store)
    .with_no_client_auth();
  config.alpn_protocols = vec![b"http/1.1".to_vec()];
  Ok(config)
}

/// Build a `reqwest::ClientBuilder` preconfigured with [`hardened_tls_client_config`].
pub fn hardened_http_client_builder() -> Result<reqwest::ClientBuilder, String> {
  Ok(reqwest::Client::builder().use_preconfigured_tls(hardened_tls_client_config()?))
}

#[cfg(test)]
mod tests {
  use super::*;
  use rustls::{CipherSuite, NamedGroup};

  #[test]
  fn rag_hardened_tls_excludes_128bit_aes_and_prefers_secp384r1() {
    let config = hardened_tls_client_config().expect("rag TLS config must succeed");
    let suites: Vec<CipherSuite> = config
      .crypto_provider()
      .cipher_suites
      .iter()
      .map(SupportedCipherSuite::suite)
      .collect();
    assert_eq!(suites[0], CipherSuite::TLS13_AES_256_GCM_SHA384);
    assert!(!suites.contains(&CipherSuite::TLS13_AES_128_GCM_SHA256));
    let groups: Vec<NamedGroup> = config
      .crypto_provider()
      .kx_groups
      .iter()
      .map(|g| g.name())
      .collect();
    assert_eq!(groups[0], NamedGroup::secp384r1);
    assert!(
      hardened_http_client_builder()
        .expect("rag TLS builder must succeed")
        .build()
        .is_ok()
    );
  }
}
