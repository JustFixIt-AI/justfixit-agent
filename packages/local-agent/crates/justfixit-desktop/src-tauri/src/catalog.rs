//! Manual refresh of the fix catalog — the list of certified fixes the agent
//! matches problems against.
//!
//! Bootstrap already downloads this at startup when the manifest's hash has
//! moved, which means new fixes only ever arrived on the next launch, silently.
//! For a repair tool that is the wrong shape: "are my fixes current?" is a
//! question a person is entitled to ask and get an answer to, the same way an
//! antivirus lets you update definitions on demand.
//!
//! This deliberately re-fetches the manifest over the network rather than
//! calling `manifest::fetch_or_cached()`. A manual refresh that can be answered
//! from a cache is not a refresh.

use crate::bootstrap::{
  read_verified_catalog_bytes, trusted_signing_keys, verify_catalog_ed25519_any, MAX_CATALOG_BYTES,
};
use crate::manifest;
use crate::platform;

#[derive(Debug, Clone, serde::Serialize)]
pub struct CatalogInfo {
  /// Catalog version from the manifest, e.g. "2026.08.24".
  pub version: String,
  /// How many fixes it holds — the number a person actually cares about.
  pub fixes: usize,
  /// True when this refresh downloaded something new.
  pub updated: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum CatalogError {
  #[error("Could not reach the fix catalog: {0}")]
  Manifest(#[from] manifest::ManifestError),
  #[error("Download failed: {0}")]
  Download(String),
  #[error("The downloaded catalog did not match its checksum")]
  ChecksumMismatch,
  #[error("The downloaded catalog was not signed by JustFixIt")]
  SignatureMismatch,
  #[error("Could not read the catalog: {0}")]
  Io(#[from] std::io::Error),
  #[error("The catalog file is not valid JSON: {0}")]
  Parse(#[from] serde_json::Error),
  #[error("Catalog refresh is disabled in local-only mode")]
  LocalOnlyDisabled,
}

fn count_fixes(bytes: &[u8]) -> Result<usize, CatalogError> {
  let parsed: serde_json::Value = serde_json::from_slice(bytes)?;
  Ok(
    parsed
      .get("packages")
      .and_then(|p| p.as_object())
      .map(serde_json::Map::len)
      .unwrap_or(0),
  )
}

/// Verify a freshly downloaded catalog payload against its raw-byte SHA-256
/// digest and ADR-018 domain-separated Ed25519 signature (`justfixit-catalog-v1\n || body`)
/// before parsing and persisting it (`BUG-043`).
fn verify_downloaded_catalog(
  body: &[u8],
  expected_sha256: &str,
  expected_sig: &str,
  keys: &[[u8; 32]],
) -> Result<usize, CatalogError> {
  let digest = format!("{:x}", <sha2::Sha256 as sha2::Digest>::digest(body));
  if !digest.eq_ignore_ascii_case(expected_sha256) {
    return Err(CatalogError::ChecksumMismatch);
  }
  if !verify_catalog_ed25519_any(body, expected_sig.trim(), keys) {
    return Err(CatalogError::SignatureMismatch);
  }
  count_fixes(body)
}

/// Fetch the manifest, and download the catalog if what is on disk is not what
/// the manifest points at. Verifies SHA-256 **and** the Ed25519 signature before
/// the file is allowed to replace the current one — the same gate bootstrap
/// applies, because a fix catalog is executable intent even though it is JSON.
pub async fn refresh() -> Result<CatalogInfo, CatalogError> {
  if crate::settings::is_local_only_active() {
    log::info!("[catalog] local-only mode enabled — skipping remote catalog refresh");
    return Err(CatalogError::LocalOnlyDisabled);
  }
  let manifest = manifest::fetch_manifest().await?;
  let catalog = &manifest.components.catalog;

  let cache_dir = platform::justfixit_dir().join("cache");
  std::fs::create_dir_all(&cache_dir)?;
  let path = cache_dir.join("catalog.json");

  // A `placeholder` hash is ONLY honored in debug builds (#189).
  let is_dev = cfg!(debug_assertions) && catalog.sha256.starts_with("placeholder");
  if is_dev {
    let fixes = count_fixes(&std::fs::read(&path)?)?;
    return Ok(CatalogInfo {
      version: catalog.version.clone(),
      fixes,
      updated: false,
    });
  }
  if let Some(verified_bytes) = read_verified_catalog_bytes(
    &path,
    &catalog.sha256,
    &catalog.ed25519_sig,
    MAX_CATALOG_BYTES,
  ) {
    let fixes = count_fixes(&verified_bytes)?;
    return Ok(CatalogInfo {
      version: catalog.version.clone(),
      fixes,
      updated: false,
    });
  }

  manifest::validate_trusted_https_url(&catalog.url).map_err(CatalogError::Download)?;
  let client =
    manifest::build_hardened_client(60).map_err(|e| CatalogError::Download(e.to_string()))?;
  let response = client
    .get(&catalog.url)
    .send()
    .await
    .map_err(|e| CatalogError::Download(e.to_string()))?;
  if !response.status().is_success() {
    return Err(CatalogError::Download(format!(
      "server returned {}",
      response.status()
    )));
  }
  if response
    .content_length()
    .is_some_and(|len| len > MAX_CATALOG_BYTES)
  {
    return Err(CatalogError::Download(
      "catalog exceeds maximum allowed size".into(),
    ));
  }

  use futures_util::StreamExt;
  let mut stream = response.bytes_stream();
  let mut body = Vec::new();
  while let Some(chunk) = stream.next().await {
    let chunk = chunk.map_err(|e| CatalogError::Download(e.to_string()))?;
    if body.len().saturating_add(chunk.len()) as u64 > MAX_CATALOG_BYTES {
      return Err(CatalogError::Download(
        "catalog stream exceeded maximum allowed size".into(),
      ));
    }
    body.extend_from_slice(&chunk);
  }

  // Verify BEFORE writing. The old catalog stays in place if this fails, so a
  // tampered or truncated download cannot leave the agent with no fixes.
  let fixes = verify_downloaded_catalog(
    &body,
    &catalog.sha256,
    &catalog.ed25519_sig,
    trusted_signing_keys(),
  )?;
  let mut tmp = tempfile::NamedTempFile::new_in(&cache_dir)?;
  use std::io::Write;
  tmp.write_all(&body)?;
  tmp.flush()?;
  tmp.persist(&path).map_err(|e| CatalogError::Io(e.error))?;

  // Keep ~/.justfixit/catalog-base-url synchronized with the newly refreshed
  // catalog URL so the agent syncs packages from the updated catalog version.
  if let Some(base) = crate::bootstrap::catalog_base_from_url(&catalog.url) {
    let base_url_path = platform::justfixit_dir().join("catalog-base-url");
    if let Err(e) = crate::logging::write_private_atomic(&base_url_path, base.as_bytes()) {
      log::warn!("[catalog] failed to persist catalog-base-url: {e}");
    }
  }

  Ok(CatalogInfo {
    version: catalog.version.clone(),
    fixes,
    updated: true,
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn counts_the_packages_a_person_would_count() {
    let json = br#"{"version":1,"updated_at":"2026-08-24T00:00:00Z",
                    "packages":{"a":{},"b":{},"c":{}}}"#;
    assert_eq!(count_fixes(json).unwrap(), 3);
  }

  #[test]
  fn a_catalog_with_no_packages_is_zero_not_an_error() {
    // Reporting "0 fixes available" is honest. Failing the refresh outright
    // would tell the user something is broken when the download was fine.
    assert_eq!(count_fixes(br#"{"version":1}"#).unwrap(), 0);
    assert_eq!(count_fixes(br#"{"packages":{}}"#).unwrap(), 0);
    // `packages` as the wrong type is also not a crash.
    assert_eq!(count_fixes(br#"{"packages":[1,2,3]}"#).unwrap(), 0);
  }

  /// Hits the real CDN. `#[ignore]` so CI and the pre-commit hook stay offline;
  /// run it deliberately with `--ignored` when the delivery chain is what you
  /// are checking:
  ///
  ///   cargo test -p justfixit-desktop -- --ignored --nocapture
  #[tokio::test]
  #[ignore = "network: fetches the live manifest and catalog"]
  async fn refresh_against_the_live_catalog() {
    let info = refresh().await.expect("refresh should succeed");
    println!(
      "catalog {} — {} fixes (updated: {})",
      info.version, info.fixes, info.updated
    );
    assert!(
      info.fixes > 0,
      "a live catalog with zero fixes means the delivery chain is broken"
    );
    assert!(!info.version.is_empty());

    // Second call must be a no-op: the file is on disk and its hash matches, so
    // there is nothing to download. If this reports `updated` again, the
    // hash check is not doing its job and every refresh re-downloads.
    let again = refresh().await.expect("second refresh should succeed");
    assert!(
      !again.updated,
      "second refresh should find it already current"
    );
    assert_eq!(again.fixes, info.fixes);
  }

  #[test]
  fn malformed_json_is_an_error_not_a_silent_zero() {
    // This one MUST fail loudly: a truncated download reporting "0 fixes"
    // would read as a successful refresh that wiped the catalog.
    assert!(count_fixes(b"{not json").is_err());
  }

  #[test]
  fn bug043_verify_downloaded_catalog_requires_domain_prefix_and_rejects_raw_sig() {
    use crate::bootstrap::CATALOG_SIG_DOMAIN;
    use ed25519_dalek::{Signer, SigningKey};

    let signing_key = SigningKey::from_bytes(&[0x55u8; 32]);
    let trusted = [signing_key.verifying_key().to_bytes()];
    let body = br#"{"version":1,"sequence":12,"packages":{"fix.a":{},"fix.b":{}}}"#;
    let expected_sha256 = format!("{:x}", <sha2::Sha256 as sha2::Digest>::digest(body));

    let mut prefixed = Vec::with_capacity(CATALOG_SIG_DOMAIN.len() + body.len());
    prefixed.extend_from_slice(CATALOG_SIG_DOMAIN);
    prefixed.extend_from_slice(body);
    let domain_sig_hex = hex::encode(signing_key.sign(&prefixed).to_bytes());
    let raw_sig_hex = hex::encode(signing_key.sign(body).to_bytes());

    // Domain-prefixed signature verifies (including trailing newline from .sig files).
    let fixes = verify_downloaded_catalog(
      body,
      &expected_sha256,
      &format!("{domain_sig_hex}\n"),
      &trusted,
    )
    .expect("domain-prefixed catalog signature must verify");
    assert_eq!(fixes, 2);

    // Raw un-prefixed signature MUST be rejected fail-closed.
    assert!(matches!(
      verify_downloaded_catalog(body, &expected_sha256, &raw_sig_hex, &trusted),
      Err(CatalogError::SignatureMismatch)
    ));

    // Wrong trusted key MUST be rejected.
    let other_key = SigningKey::from_bytes(&[0x66u8; 32]);
    let other_trusted = [other_key.verifying_key().to_bytes()];
    assert!(matches!(
      verify_downloaded_catalog(body, &expected_sha256, &domain_sig_hex, &other_trusted),
      Err(CatalogError::SignatureMismatch)
    ));

    // SHA-256 mismatch MUST fail before signature acceptance.
    assert!(matches!(
      verify_downloaded_catalog(body, &"00".repeat(32), &domain_sig_hex, &trusted),
      Err(CatalogError::ChecksumMismatch)
    ));
  }
}
