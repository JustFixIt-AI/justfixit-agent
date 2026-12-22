//! AGNT-01: cloud-catalog sync orchestrator — the production caller of
//! [`CatalogSync`].
//!
//! Wires the cloud→agent half of the JFX package lifecycle:
//!
//!   1. Poll the cloud catalog index (`cache/sync.rs` ETag-conditional fetch).
//!   2. For every new/changed version, download the package bytes (SHA-256
//!      hash-verified by [`CatalogSync::download_package`]).
//!   3. **Verify the signature** with the load-time SignatureGate
//!      (`justfixit_jfx::load_verified`) BEFORE the bytes touch the cache —
//!      fail-closed: an untrusted/tampered package is rejected and never cached
//!      or indexed.
//!   4. Cache the verified package into the [`PackageCache`].
//!   5. Re-index the cache into the on-disk JFX problem-signature index
//!      (SRCH-01) so the router (SRCH-02) can match newly-synced packages and
//!      AGNT-03 can execute them.
//!
//! `run_sync_loop` is the long-running background task spawned by the agent
//! runtime (`agent::run`), mirroring the existing health-monitor / log-upload
//! loop patterns: a startup sync followed by a periodic poll.

use super::catalog::{Catalog, KillSwitch, RolloutRing};
use super::package_cache::PackageCache;
use super::resilience::{
  CatalogPolicyConfig, DEFAULT_RUNTIME_CONFIRM_SOAK, GenerationStore, MAX_COMPRESSED_PACK_BYTES,
  MAX_STATE_FILE_BYTES, StoredSignaturePackMeta, atomic_write_checked,
  confirm_runtime_soak_if_healthy, default_require_signed_catalog, ensure_safe_dir_under,
  is_signature_pack_revoked, load_kill_switch, load_or_create_device_id, load_verified_with_policy,
  purge_revoked_signature_packs, read_regular_file_if_present,
  read_reusable_signature_pack_with_policy, resolve_active_cache_dir, resolve_active_index_path,
  resolve_effective_self_hosted_catalog_with_policy, save_kill_switch, save_reused_signature_pack,
  save_verified_signature_pack_with_policy, self_hosted_cache_base_dir, should_accept_rollout,
  validate_catalog_freshness_and_sequence, verify_catalog_signature_with_policy,
};
use super::sync::{CatalogSync, SyncError, SyncReport};
use justfixit_jfx::{HybridPublicKeyV2, SignatureVerificationPolicy};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tracing::{info, warn};

static REINDEX_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum SyncServiceError {
  #[error("sync error: {0}")]
  Sync(#[from] SyncError),

  #[error("cache error: {0}")]
  Cache(#[from] super::package_cache::CacheError),

  #[error("index error: {0}")]
  Index(String),
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Default interval between catalog polls (6 hours).
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);

/// Built-in fallback catalog base: the directory of the catalog the bootstrap
/// manifest published most recently when this build was cut. Used only when
/// nothing better is known (agent started on its own, before any desktop
/// bootstrap has run).
/// Production-signed (5e6dfb42…) catalog. catalog-v2026.08.24 is demo-signed and
/// stays as is for 0.1.2 clients; 0.1.3 trusts only the production key.
pub const DEFAULT_CATALOG_BASE: &str = "https://updates.justfixit.ai/releases/catalog-v2026.10.03";

/// File the desktop bootstrap writes with the catalog base it derived from the
/// signed manifest (`components.catalog.url` minus `/catalog.json`).
pub const CATALOG_BASE_FILE: &str = "catalog-base-url";

/// Maximum accepted byte length of `catalog-base-url` read from disk.
const MAX_CATALOG_BASE_FILE_BYTES: u64 = 2048;

/// Environment variable pointing to a local signed starter catalog directory
/// containing `catalog.json`, detached signature sidecars (`catalog.json.sig`
/// and/or `catalog.json.sig.v2` / `catalog.json.sig.v2.json`), and
/// `packages/<id>/<version>.jfx`.
pub const LOCAL_CATALOG_DIR_ENV: &str = "JUSTFIXIT_LOCAL_CATALOG_DIR";

/// Maximum local `catalog.json` file size accepted during offline seeding (16 MiB).
const MAX_LOCAL_CATALOG_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum local `.jfx` package file size accepted during offline seeding (16 MiB).
const MAX_LOCAL_PACKAGE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum local detached Ed25519 signature sidecar size (1 KiB).
const MAX_LOCAL_SIG_V1_BYTES: u64 = 1024;

fn is_real_non_symlink_dir(path: &Path) -> bool {
  std::fs::symlink_metadata(path)
    .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_dir())
}

fn is_macos_app_bundle_exe_dir(exe_dir: &Path) -> bool {
  let Some(dir_name) = exe_dir.file_name().and_then(|n| n.to_str()) else {
    return false;
  };
  if !matches!(dir_name, "MacOS" | "Helpers") {
    return false;
  }
  let Some(contents_dir) = exe_dir.parent() else {
    return false;
  };
  if contents_dir.file_name().and_then(|n| n.to_str()) != Some("Contents") {
    return false;
  }
  let Some(bundle_dir) = contents_dir.parent() else {
    return false;
  };
  bundle_dir
    .file_name()
    .and_then(|n| n.to_str())
    .is_some_and(|n| n.ends_with(".app"))
    && is_real_non_symlink_dir(exe_dir)
    && is_real_non_symlink_dir(contents_dir)
    && is_real_non_symlink_dir(bundle_dir)
}

/// Resolve a local signed starter catalog directory for offline / `local_only`
/// mode or fresh-install startup seeding.
///
/// Resolution order:
/// 1. `JUSTFIXIT_LOCAL_CATALOG_DIR` environment variable (when non-empty).
/// 2. `<exe_dir>/catalog` next to the running binary.
/// 3. `<exe_dir>/../Resources/catalog` inside a macOS `.app` bundle
///    (`*.app/Contents/MacOS` or `*.app/Contents/Helpers`).
///
/// Returns `None` if no candidate directory exists or if a candidate is a
/// symlink or non-directory (fail-closed).
pub fn resolve_local_catalog_dir() -> Option<PathBuf> {
  let env_override = std::env::var(LOCAL_CATALOG_DIR_ENV).ok();
  let exe_dir = std::env::current_exe()
    .ok()
    .and_then(|p| p.parent().map(Path::to_path_buf));
  resolve_local_catalog_dir_from(env_override.as_deref(), exe_dir.as_deref())
}

/// Pure core of [`resolve_local_catalog_dir`], for deterministic unit testing.
///
/// If `env_override` is explicitly set (non-empty) to a missing, non-directory,
/// or symlinked path, logs a warning and fails closed (`None`) rather than
/// silently falling back to `<exe_dir>/catalog` or `../Resources/catalog`.
pub fn resolve_local_catalog_dir_from(
  env_override: Option<&str>,
  exe_dir: Option<&Path>,
) -> Option<PathBuf> {
  if let Some(raw) = env_override.map(str::trim).filter(|s| !s.is_empty()) {
    let candidate = PathBuf::from(raw);
    if is_real_non_symlink_dir(&candidate) {
      return Some(candidate);
    }
    warn!(
      path = %candidate.display(),
      "ignoring missing, non-directory, or symlinked local catalog directory override"
    );
    return None;
  }
  if let Some(dir) = exe_dir {
    let candidate = dir.join("catalog");
    if is_real_non_symlink_dir(&candidate) {
      return Some(candidate);
    }
    if is_macos_app_bundle_exe_dir(dir)
      && let Some(contents_dir) = dir.parent()
    {
      let resources_dir = contents_dir.join("Resources");
      let bundle_catalog = resources_dir.join("catalog");
      if is_real_non_symlink_dir(&resources_dir) && is_real_non_symlink_dir(&bundle_catalog) {
        return Some(bundle_catalog);
      }
    }
  }
  None
}

/// Resolved catalog source target for [`SyncService`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedCatalogTarget {
  /// Standard official JustFixIt catalog (uses compiled-in/rotated official trust anchor).
  Official { catalog_url: String },
  /// Explicit paired self-hosted catalog opt-in (`self_hosted_catalog_url` +
  /// `self_hosted_public_key` in admin-owned `catalog-policy.json` for release,
  /// or paired `JUSTFIXIT_SELF_HOSTED_*` env vars in debug/test) with trust
  /// pinned exclusively to `config.public_key_hex`.
  SelfHosted(justfixit_jfx::SelfHostedCatalogConfig),
}

/// Resolve the cloud catalog target against a validated [`CatalogPolicyConfig`]
/// (official vs self-hosted pin).
///
/// **Fail-closed invariant:**
/// - In release builds, self-hosted pins come exclusively from the root/admin-owned
///   `catalog-policy.json`; unprivileged `JUSTFIXIT_SELF_HOSTED_*` env vars without
///   a matching admin policy pin fail closed with an error (never trusting env and
///   never silently falling back to the official catalog).
/// - In debug/test builds, paired `JUSTFIXIT_SELF_HOSTED_*` env vars are accepted
///   as a dev convenience and still fail closed if half-configured or malformed.
pub fn resolve_catalog_target_with_policy(
  policy: &CatalogPolicyConfig,
) -> Result<ResolvedCatalogTarget, String> {
  let home = dirs::home_dir().map(|h| h.join(".justfixit"));
  let self_hosted = resolve_effective_self_hosted_catalog_with_policy(policy)?;
  Ok(resolve_catalog_target_from(
    self_hosted,
    std::env::var("JUSTFIXIT_CATALOG_URL").ok().as_deref(),
    home.as_deref(),
  ))
}

/// Resolve the cloud catalog target by loading the system [`CatalogPolicyConfig`]
/// (ignoring untrusted paths without DoS while failing closed on malformed
/// admin-owned policies).
pub fn resolve_catalog_target() -> Result<ResolvedCatalogTarget, String> {
  let home = dirs::home_dir().map(|h| h.join(".justfixit"));
  let self_hosted = super::resilience::resolve_effective_self_hosted_catalog()?;
  Ok(resolve_catalog_target_from(
    self_hosted,
    std::env::var("JUSTFIXIT_CATALOG_URL").ok().as_deref(),
    home.as_deref(),
  ))
}

/// Pure core of [`resolve_catalog_target`], for deterministic tests.
pub fn resolve_catalog_target_from(
  self_hosted: Option<justfixit_jfx::SelfHostedCatalogConfig>,
  env_override: Option<&str>,
  data_dir: Option<&Path>,
) -> ResolvedCatalogTarget {
  if let Some(cfg) = self_hosted {
    return ResolvedCatalogTarget::SelfHosted(cfg);
  }
  ResolvedCatalogTarget::Official {
    catalog_url: resolve_catalog_url_from(env_override, data_dir),
  }
}

/// Resolve the cloud catalog base URL the agent syncs FROM.
///
/// `cache/sync.rs` appends `/catalog.json` and `/packages/{id}/{ver}.jfx`, so
/// this must be the catalog's DIRECTORY on the update CDN. Order:
///   1. Paired `JUSTFIXIT_SELF_HOSTED_CATALOG_URL` + `JUSTFIXIT_SELF_HOSTED_PUBLIC_KEY`
///      (fails closed returning `None` if half-configured or malformed; never
///      silently falls back to the official catalog)
///   2. `JUSTFIXIT_CATALOG_URL` (explicit override; the desktop sets it)
///   3. `~/.justfixit/catalog-base-url` (written by the desktop bootstrap)
///   4. [`DEFAULT_CATALOG_BASE`]
pub fn resolve_catalog_url() -> Option<String> {
  match resolve_catalog_target() {
    Ok(ResolvedCatalogTarget::SelfHosted(cfg)) => Some(cfg.catalog_url),
    Ok(ResolvedCatalogTarget::Official { catalog_url }) => Some(catalog_url),
    Err(e) => {
      tracing::error!(
        error = %e,
        "invalid self-hosted catalog configuration; refusing to fall back to official catalog"
      );
      None
    }
  }
}

fn normalize_base(url: &str) -> Option<String> {
  let url = url.trim().trim_end_matches('/');
  let url = url.strip_suffix("/catalog.json").unwrap_or(url);
  super::sync::is_trusted_catalog_url(url).then(|| url.to_string())
}

/// Pure core of [`resolve_catalog_url`], for tests.
pub fn resolve_catalog_url_from(env_override: Option<&str>, data_dir: Option<&Path>) -> String {
  if let Some(url) = env_override.and_then(normalize_base) {
    return url;
  }
  if let Some(url) = data_dir
    .and_then(|d| {
      let path = d.join(CATALOG_BASE_FILE);
      match read_regular_file_if_present(d, &path, MAX_CATALOG_BASE_FILE_BYTES) {
        Ok(Some(bytes)) => String::from_utf8(bytes).ok(),
        Ok(None) => None,
        Err(e) => {
          warn!(error = %e, "ignoring unsafe or oversized catalog-base-url file");
          None
        }
      }
    })
    .and_then(|s| normalize_base(&s))
  {
    return url;
  }
  DEFAULT_CATALOG_BASE.to_string()
}

// ---------------------------------------------------------------------------
// SyncService
// ---------------------------------------------------------------------------

/// Orchestrates one sync→verify→cache→reindex cycle with ADR-018 resilience
/// controls (detached `catalog.json.sig`, key rotation, anti-rollback sequence,
/// rollout ring/percentage gating, remote kill switch, and A/B LKG promotion).
pub struct SyncService {
  cache_base_dir: PathBuf,
  index_path: PathBuf,
  catalog_url: String,
  self_hosted_pinned: Option<justfixit_jfx::SelfHostedCatalogConfig>,
  trusted_pubkey_hex: Option<String>,
  additional_pubkeys_hex: Vec<String>,
  trusted_hybrid_v2_keys: Vec<HybridPublicKeyV2>,
  signature_policy: SignatureVerificationPolicy,
  require_signed_catalog: bool,
  rollout_ring: RolloutRing,
  device_id: String,
}

impl SyncService {
  /// Construct a sync service.
  ///
  /// * `cache_base_dir` — the agent data dir (`~/.justfixit`); the cache lives
  ///   under `cache_base_dir/cache`.
  /// * `index_path` — the on-disk FTS5 JFX index (`~/.justfixit/jfx-index.db`).
  /// * `catalog_url` — cloud catalog base URL (see [`resolve_catalog_url`]).
  /// * `trusted_pubkey_hex` — Ed25519 trusted public key (64-hex). `None`
  ///   makes verification fail-closed: no package can be trusted, so none are
  ///   cached or indexed.
  pub fn new(
    cache_base_dir: &Path,
    index_path: &Path,
    catalog_url: &str,
    trusted_pubkey_hex: Option<String>,
  ) -> Self {
    // ADR-018 Phase 2: rollout ring is NEVER read from untrusted
    // process environment variables; production callers load it from the
    // tamper-hardened root/admin-owned `CatalogPolicyConfig`.
    let rollout_ring = RolloutRing::Production;
    let device_id = {
      #[cfg(any(debug_assertions, test, feature = "dev"))]
      {
        std::env::var("JUSTFIXIT_DEVICE_ID")
          .ok()
          .filter(|s| !s.trim().is_empty())
          .or_else(|| load_or_create_device_id(cache_base_dir).ok())
          .unwrap_or_else(|| uuid::Uuid::new_v4().to_string())
      }
      #[cfg(not(any(debug_assertions, test, feature = "dev")))]
      {
        load_or_create_device_id(cache_base_dir)
          .unwrap_or_else(|_| uuid::Uuid::new_v4().to_string())
      }
    };
    Self {
      cache_base_dir: cache_base_dir.to_path_buf(),
      index_path: index_path.to_path_buf(),
      catalog_url: catalog_url.to_string(),
      self_hosted_pinned: None,
      trusted_pubkey_hex,
      additional_pubkeys_hex: Vec::new(),
      trusted_hybrid_v2_keys: Vec::new(),
      signature_policy: SignatureVerificationPolicy::DualTransition {
        require_v2_when_present: true,
      },
      require_signed_catalog: default_require_signed_catalog(),
      rollout_ring,
      device_id,
    }
  }

  /// Construct a sync service pinned exclusively to a validated self-hosted
  /// catalog.
  ///
  /// - Namespaces the cache, `catalog.etag`, `kill_switch.json`, and A/B
  ///   anti-rollback generation store under
  ///   `<cache_base_dir>/self-hosted/<16-hex-sha256-of-url>` so switching between
  ///   the official catalog and a self-hosted catalog (or between two self-hosted
  ///   origins) never causes false anti-rollback rejections.
  /// - Pins Ed25519 trust strictly to `config.public_key_hex`; official
  ///   `rotation_public_keys`, official `hybrid_v2_public_keys`, and official
  ///   `HybridV2Required` policy are NOT copied in by [`Self::with_policy`].
  pub fn new_self_hosted(
    cache_base_dir: &Path,
    index_path: &Path,
    config: justfixit_jfx::SelfHostedCatalogConfig,
  ) -> Self {
    let isolated_base = self_hosted_cache_base_dir(cache_base_dir, &config.catalog_url);
    let mut svc = Self::new(
      &isolated_base,
      index_path,
      &config.catalog_url,
      Some(config.public_key_hex.clone()),
    );
    svc.self_hosted_pinned = Some(config);
    svc
  }

  /// Return the effective cache/generation base directory used by this service
  /// (`<base_dir>/self-hosted/<16-hex>` when self-hosted, else `<base_dir>`).
  pub fn cache_base_dir(&self) -> &Path {
    &self.cache_base_dir
  }

  /// Apply a validated machine [`CatalogPolicyConfig`] (rollout ring,
  /// `require_signed_catalog`, Ed25519 key-rotation public keys, and hybrid v2
  /// keys + [`SignatureVerificationPolicy`]).
  ///
  /// When this service is pinned to a self-hosted catalog ([`Self::new_self_hosted`]),
  /// official `policy.rotation_public_keys`, official `policy.hybrid_v2_public_keys`,
  /// and official `policy.signature_policy` are intentionally NOT copied so trust
  /// remains isolated exclusively to the self-hosted keys (`self_hosted_public_key`
  /// and optional `self_hosted_hybrid_v2_public_keys`).
  pub fn with_policy(mut self, policy: &CatalogPolicyConfig) -> Self {
    self.rollout_ring = policy.rollout_ring;
    self.require_signed_catalog = policy.require_signed_catalog;
    if self.self_hosted_pinned.is_some() {
      self.additional_pubkeys_hex.clear();
      self
        .trusted_hybrid_v2_keys
        .clone_from(&policy.self_hosted_hybrid_v2_public_keys);
      self.signature_policy = policy.effective_self_hosted_signature_policy();
    } else {
      for key in &policy.rotation_public_keys {
        let trimmed = key.trim().to_string();
        if !trimmed.is_empty() && !self.additional_pubkeys_hex.contains(&trimmed) {
          self.additional_pubkeys_hex.push(trimmed);
        }
      }
      self
        .trusted_hybrid_v2_keys
        .clone_from(&policy.hybrid_v2_public_keys);
      self.signature_policy = policy.effective_signature_policy();
    }
    self
  }

  /// Configure trusted hybrid v2 (`ML-DSA-87 + ECDSA P-384`) public keys (`ADR-019`).
  ///
  /// Defaults [`SignatureVerificationPolicy`] to `HybridV2Required` whenever
  /// `keys` is non-empty (call [`Self::with_signature_policy`] afterwards only
  /// when explicitly enabling controlled `DualTransition` mode).
  pub fn with_hybrid_v2_keys(mut self, keys: Vec<HybridPublicKeyV2>) -> Self {
    self.signature_policy = SignatureVerificationPolicy::default_for_hybrid_keys(&keys);
    self.trusted_hybrid_v2_keys = keys;
    self
  }

  /// Explicitly configure [`SignatureVerificationPolicy`] (`HybridV2Required` vs
  /// `DualTransition { require_v2_when_present }`).
  pub fn with_signature_policy(mut self, policy: SignatureVerificationPolicy) -> Self {
    self.signature_policy = policy;
    self
  }

  /// Add rotation Ed25519 verifying keys (64-hex) accepted alongside the primary key.
  pub fn with_additional_pubkeys(mut self, keys: Vec<String>) -> Self {
    self.additional_pubkeys_hex = keys;
    self
  }

  /// When `true`, reject any catalog that does not ship a valid detached
  /// `catalog.json.sig` (fail-closed production hardening — ADR-018).
  pub fn with_require_signed_catalog(mut self, required: bool) -> Self {
    self.require_signed_catalog = required;
    self
  }

  /// Configure the rollout ring (`Canary`, `EarlyAccess`, or `Production`).
  pub fn with_rollout_ring(mut self, ring: RolloutRing) -> Self {
    self.rollout_ring = ring;
    self
  }

  /// Configure the stable device identifier used for deterministic cohort
  /// bucketing on percentage rollouts.
  pub fn with_device_id(mut self, device_id: impl Into<String>) -> Self {
    self.device_id = device_id.into();
    self
  }

  fn all_trusted_keys(&self) -> Vec<String> {
    let mut keys = Vec::new();
    if let Some(primary) = &self.trusted_pubkey_hex {
      keys.push(primary.clone());
    }
    keys.extend(self.additional_pubkeys_hex.iter().cloned());
    keys
  }

  /// Returns `true` if the last verified signed catalog kill switch halted
  /// automatic/background fixes. Fails CLOSED (`true`) if `kill_switch.json`
  /// is corrupt, symlinked, or unreadable (P0-3).
  pub fn is_auto_fix_halted(&self) -> bool {
    match load_kill_switch(&self.cache_base_dir.join("cache")) {
      Ok(ks) => ks.halt_all_auto_fixes,
      Err(e) => {
        warn!(error = %e, "kill_switch.json unreadable; failing closed (auto-fixes halted)");
        true
      }
    }
  }

  /// Seed the local package cache and FTS5 index from a local signed starter
  /// catalog directory (`catalog.json`, detached `catalog.json.sig` /
  /// `catalog.json.sig.v2`, `packages/<id>/<version>.jfx`, and optional
  /// `signature-packs/<pack_id>/<version>.jfxsig.gz`) with **zero network
  /// access**.
  ///
  /// Enforces the exact same fail-closed security controls as
  /// [`Self::sync_and_reindex`]:
  /// - Symlink-safe, FIFO-safe, bounded regular-file reads under `local_dir`.
  /// - Mandatory detached cryptographic catalog signature verification via
  ///   [`verify_catalog_signature_with_policy`] (unsigned local catalogs always
  ///   fail closed).
  /// - Positive anti-rollback sequence (`sequence > 0`), explicit `expires_at`
  ///   freshness deadline, and quarantine enforcement via
  ///   [`validate_catalog_freshness_and_sequence`].
  /// - Rollout ring/cohort gating and signed kill-switch / revocation checks.
  /// - Per-package SHA-256 digest check + load-time signature & identity
  ///   verification via [`load_verified_with_policy`].
  /// - Atomic A/B [`GenerationStore`] staging, FTS5 `reindex`, and promotion
  ///   so any tampered, missing, or symlinked artifact leaves the active cache
  ///   completely untouched.
  pub fn seed_from_local_dir(&self, local_dir: &Path) -> Result<SyncReport, SyncServiceError> {
    let mut report = SyncReport::default();

    if !is_real_non_symlink_dir(local_dir) {
      warn!(
        path = %local_dir.display(),
        "local starter catalog path is missing, symlinked, or not a directory; failing closed"
      );
      report.skipped_reason = Some("local_catalog_invalid_dir".into());
      return Ok(report);
    }

    let catalog_path = local_dir.join("catalog.json");
    let catalog_raw =
      match read_regular_file_if_present(local_dir, &catalog_path, MAX_LOCAL_CATALOG_BYTES) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
          warn!(
            path = %catalog_path.display(),
            "local starter catalog missing catalog.json; skipping"
          );
          report.skipped_reason = Some("local_catalog_missing".into());
          return Ok(report);
        }
        Err(e) => {
          warn!(
            path = %catalog_path.display(),
            error = %e,
            "local starter catalog.json failed safe-read validation; failing closed"
          );
          report.skipped_reason = Some("local_catalog_unsafe_file".into());
          return Ok(report);
        }
      };

    let catalog: Catalog = match serde_json::from_slice(&catalog_raw) {
      Ok(c) => c,
      Err(e) => {
        warn!(error = %e, "local starter catalog.json is invalid JSON; failing closed");
        report.skipped_reason = Some("local_catalog_invalid_json".into());
        return Ok(report);
      }
    };

    let catalog_sig = match read_regular_file_if_present(
      local_dir,
      &local_dir.join("catalog.json.sig"),
      MAX_LOCAL_SIG_V1_BYTES,
    ) {
      Ok(sig) => sig,
      Err(e) => {
        warn!(error = %e, "local starter catalog.json.sig failed safe-read validation; failing closed");
        report.skipped_reason = Some("local_catalog_signature_read_failed".into());
        return Ok(report);
      }
    };
    let catalog_sig_v2 = match read_regular_file_if_present(
      local_dir,
      &local_dir.join("catalog.json.sig.v2"),
      justfixit_jfx::MAX_ENVELOPE_V2_HEADER_BYTES as u64,
    ) {
      Ok(Some(sig)) => Some(sig),
      Ok(None) => match read_regular_file_if_present(
        local_dir,
        &local_dir.join("catalog.json.sig.v2.json"),
        justfixit_jfx::MAX_ENVELOPE_V2_HEADER_BYTES as u64,
      ) {
        Ok(sig) => sig,
        Err(e) => {
          warn!(error = %e, "local starter catalog.json.sig.v2.json failed safe-read validation; failing closed");
          report.skipped_reason = Some("local_catalog_signature_read_failed".into());
          return Ok(report);
        }
      },
      Err(e) => {
        warn!(error = %e, "local starter catalog.json.sig.v2 failed safe-read validation; failing closed");
        report.skipped_reason = Some("local_catalog_signature_read_failed".into());
        return Ok(report);
      }
    };

    // Local starter catalogs MUST ALWAYS be cryptographically signed.
    let trusted_keys = self.all_trusted_keys();
    if self.signature_policy.requires_hybrid_v2() {
      if catalog_sig_v2.is_none() {
        warn!(
          "local starter catalog.json.sig.v2 missing under HybridV2Required policy; failing closed"
        );
        report.skipped_reason = Some("missing_catalog_signature_v2".into());
        return Ok(report);
      }
    } else if catalog_sig.is_none() && catalog_sig_v2.is_none() {
      warn!("local starter catalog missing detached signature sidecar; failing closed");
      report.skipped_reason = Some("missing_catalog_signature".into());
      return Ok(report);
    }

    if let Err(e) = verify_catalog_signature_with_policy(
      &catalog_raw,
      catalog_sig.as_deref(),
      catalog_sig_v2.as_deref(),
      &trusted_keys,
      &self.trusted_hybrid_v2_keys,
      self.signature_policy,
    ) {
      warn!(error = %e, "local starter catalog signature verification REJECTED; failing closed");
      report.skipped_reason = Some("invalid_catalog_signature".into());
      return Ok(report);
    }

    if catalog.sequence == 0 {
      warn!(
        local_dir = %local_dir.display(),
        "local starter catalog has sequence=0; failing closed"
      );
      report.skipped_reason = Some("missing_catalog_sequence".into());
      return Ok(report);
    }
    if catalog.expires_at.is_none() {
      warn!(
        local_dir = %local_dir.display(),
        sequence = catalog.sequence,
        "local starter catalog missing expires_at; failing closed"
      );
      report.skipped_reason = Some("missing_catalog_expiration".into());
      return Ok(report);
    }

    let mut gen_store = match GenerationStore::open(&self.cache_base_dir) {
      Ok(g) => g,
      Err(e) => {
        warn!(error = %e, "failed to open A/B generation store during local seed; failing closed");
        report.skipped_reason = Some("generation_store_error".into());
        return Ok(report);
      }
    };
    let watermark = gen_store.anti_rollback_watermark();
    let quarantined = gen_store.state().quarantined_sequences.clone();

    if let Err(e) =
      validate_catalog_freshness_and_sequence(&catalog, watermark, &quarantined, chrono::Utc::now())
    {
      match &e {
        super::catalog::CatalogSecurityError::CatalogExpired { expires_at } => {
          warn!(
            local_dir = %local_dir.display(),
            expires_at = %expires_at,
            sequence = catalog.sequence,
            error = %e,
            "local starter catalog REJECTED (expired); failing closed without mutating active cache"
          );
          report.skipped_reason = Some("catalog_security_rejected: expired".into());
        }
        _ => {
          warn!(
            local_dir = %local_dir.display(),
            error = %e,
            sequence = catalog.sequence,
            "local starter catalog freshness/anti-rollback check REJECTED; failing closed"
          );
          report.skipped_reason = Some(format!("catalog_security_rejected: {e}"));
        }
      }
      return Ok(report);
    }

    if !should_accept_rollout(
      &catalog.rollout,
      self.rollout_ring,
      &self.device_id,
      catalog.sequence,
    ) {
      info!(
        catalog_ring = ?catalog.rollout.ring,
        device_ring = ?self.rollout_ring,
        percentage = catalog.rollout.percentage,
        sequence = catalog.sequence,
        "local starter catalog skipped: endpoint not in rollout ring/cohort"
      );
      report.skipped_reason = Some("rollout_ineligible".into());
      return Ok(report);
    }

    // Mirror cloud sync parity: immediately after catalog signature, sequence,
    // freshness, and rollout verification, record `last_verified_sequence`,
    // persist the effective kill switch, and purge revoked packages/signature
    // packs from both legacy cache and the active A/B slot — BEFORE checking
    // `halt_catalog_sync`, `already_active`, or staging downstream packages so
    // an older signed catalog can never be replayed to erase revocations or halts.
    let cache_dir = self.cache_base_dir.join("cache");
    let mut legacy_cache = PackageCache::new(&self.cache_base_dir)?;
    let prev_watermark = gen_store.anti_rollback_watermark();
    let effective_kill_switch = if catalog.sequence > prev_watermark {
      catalog.kill_switch.clone()
    } else {
      let existing_ks = match load_kill_switch(&cache_dir) {
        Ok(ks) => ks,
        Err(e) => {
          warn!(error = %e, "kill_switch.json unreadable during local seed; failing closed");
          report.skipped_reason = Some("kill_switch_unreadable".into());
          return Ok(report);
        }
      };
      existing_ks.merge_strengthened(&catalog.kill_switch)
    };

    if let Err(e) = gen_store.record_verified_sequence(catalog.sequence) {
      warn!(error = %e, "failed to persist verified catalog sequence during local seed; failing closed");
      report.skipped_reason = Some("generation_store_error".into());
      return Ok(report);
    }

    if let Err(e) = save_kill_switch(&cache_dir, &effective_kill_switch) {
      warn!(error = %e, "failed to persist kill_switch.json during local seed; failing closed");
      report.skipped_reason = Some("kill_switch_persist_error".into());
      return Ok(report);
    }

    let mut failures = 0usize;

    let mut active_slot_cache = if gen_store.has_active_content_slot() {
      match PackageCache::new_in_dir(&gen_store.active_cache_dir(), &cache_dir) {
        Ok(c) => Some(c),
        Err(e) => {
          warn!(error = %e, "failed to open active A/B slot cache for local revocation purge");
          failures += 1;
          None
        }
      }
    } else {
      None
    };

    for rev in &effective_kill_switch.revoked_packages {
      let mut removed_count = 0usize;
      if rev.versions.is_empty() {
        match legacy_cache.remove_package(&rev.package_id, None) {
          Ok(n) => removed_count += n,
          Err(e) => {
            warn!(package = %rev.package_id, error = %e, "failed to purge revoked package during local seed");
            failures += 1;
          }
        }
        if let Some(ref mut slot_cache) = active_slot_cache {
          match slot_cache.remove_package(&rev.package_id, None) {
            Ok(n) => removed_count += n,
            Err(e) => {
              warn!(package = %rev.package_id, error = %e, "failed to purge revoked package from active slot during local seed");
              failures += 1;
            }
          }
        }
      } else {
        for v in &rev.versions {
          match legacy_cache.remove_package(&rev.package_id, Some(v)) {
            Ok(n) => removed_count += n,
            Err(e) => {
              warn!(package = %rev.package_id, version = %v, error = %e, "failed to purge revoked package version during local seed");
              failures += 1;
            }
          }
          if let Some(ref mut slot_cache) = active_slot_cache {
            match slot_cache.remove_package(&rev.package_id, Some(v)) {
              Ok(n) => removed_count += n,
              Err(e) => {
                warn!(package = %rev.package_id, version = %v, error = %e, "failed to purge revoked package version from active slot during local seed");
                failures += 1;
              }
            }
          }
        }
      }
      if removed_count > 0 && !report.packages_revoked.contains(&rev.package_id) {
        warn!(
          package = %rev.package_id,
          removed_files = removed_count,
          reason = %rev.reason,
          "purged revoked package from local cache during local seed"
        );
        report.packages_revoked.push(rev.package_id.clone());
      }
    }

    if !report.packages_revoked.is_empty() {
      if let Some(ref slot_cache) = active_slot_cache {
        Self::reindex_to(&gen_store.active_index_path(), slot_cache.cache_dir())?;
        if self.index_path != gen_store.active_index_path()
          && let Err(e) = self.reindex(slot_cache.cache_dir())
        {
          warn!(error = %e, "failed to mirror post-revocation index to legacy path during local seed");
        }
      } else {
        self.reindex(&cache_dir)?;
      }
    }

    if !effective_kill_switch.revoked_signature_packs.is_empty() {
      let mut pack_dirs = vec![cache_dir.join("signature-packs")];
      if gen_store.state().active_sequence > 0 {
        pack_dirs.push(gen_store.active_signature_packs_dir());
      }
      for dir in pack_dirs {
        match purge_revoked_signature_packs(&dir, &effective_kill_switch) {
          Ok(purged) => {
            for pid in purged {
              if !report.signature_packs_revoked.contains(&pid) {
                report.signature_packs_revoked.push(pid);
              }
            }
          }
          Err(e) => {
            warn!(error = %e, dir = %dir.display(), "failed to purge revoked signature packs during local seed");
            failures += 1;
          }
        }
      }
    }

    if effective_kill_switch.halt_catalog_sync {
      warn!(
        sequence = catalog.sequence,
        "signed kill switch halt_catalog_sync=true; local starter catalog seed halted"
      );
      report.skipped_reason = Some("kill_switch_halt_sync".into());
      return Ok(report);
    }

    if gen_store.state().active_sequence >= catalog.sequence {
      if let Ok(active_cache) = resolve_active_cache_dir(&self.cache_base_dir)
        && resolve_active_index_path(&self.cache_base_dir).is_err()
      {
        let slot_idx = gen_store.active_index_path();
        let is_symlink = std::fs::symlink_metadata(&slot_idx)
          .map(|m| m.file_type().is_symlink())
          .unwrap_or(false);
        if is_symlink {
          report.skipped_reason = Some("generation_store_error".into());
          return Ok(report);
        }
        Self::reindex_to(&slot_idx, &active_cache)?;
        if self.index_path != slot_idx
          && let Err(e) = self.reindex(&active_cache)
        {
          warn!(error = %e, "failed to mirror active A/B index to legacy path during local seed");
        }
      }
      report.skipped_reason = Some("local_catalog_already_active".into());
      return Ok(report);
    }

    let staging_dir = match gen_store.prepare_staging_slot() {
      Ok(dir) => dir,
      Err(e) => {
        warn!(
          error = %e,
          "skipping local starter catalog staging (active generation not yet confirmed healthy)"
        );
        report.skipped_reason = Some("unconfirmed_active_generation".into());
        return Ok(report);
      }
    };

    let staging_cache_dir = staging_dir.join("cache");
    let staging_sig_packs_dir = staging_dir.join("signature-packs");
    if let Err(e) = ensure_safe_dir_under(&staging_dir, &staging_cache_dir)
      .and_then(|()| ensure_safe_dir_under(&staging_dir, &staging_sig_packs_dir))
    {
      warn!(error = %e, "failed to prepare staging A/B slot subdirectories for local seed");
      report.skipped_reason = Some("generation_store_error".into());
      return Ok(report);
    }

    let existing_active = PackageCache::open_active(&self.cache_base_dir).ok();
    let mut staging_cache = PackageCache::new_in_dir(&staging_cache_dir, &cache_dir)?;

    for (pkg_id, entry) in &catalog.packages {
      for (ver, ver_entry) in &entry.versions {
        if let Some(reason) = effective_kill_switch.revocation_reason(pkg_id, ver) {
          warn!(
            package = %pkg_id,
            version = %ver,
            reason = %reason,
            "skipping local seed of revoked package"
          );
          continue;
        }
        if let Err(e) = super::package_cache::split_package_id(pkg_id)
          .and_then(|_| super::package_cache::validate_package_version(ver))
        {
          warn!(
            package = %pkg_id,
            version = %ver,
            error = %e,
            "local starter catalog contains unsafe package identifier or version; rejecting"
          );
          failures += 1;
          continue;
        }

        let pkg_path = local_dir
          .join("packages")
          .join(pkg_id)
          .join(format!("{ver}.jfx"));
        let bytes =
          match read_regular_file_if_present(local_dir, &pkg_path, MAX_LOCAL_PACKAGE_BYTES) {
            Ok(Some(b)) => b,
            Ok(None) => {
              warn!(
                package = %pkg_id,
                version = %ver,
                path = %pkg_path.display(),
                "local starter catalog package file missing; failing staging"
              );
              failures += 1;
              continue;
            }
            Err(e) => {
              warn!(
                package = %pkg_id,
                version = %ver,
                path = %pkg_path.display(),
                error = %e,
                "local starter catalog package failed safe-read validation; rejecting"
              );
              failures += 1;
              continue;
            }
          };

        if !hash_matches(&bytes, &ver_entry.hash) {
          warn!(
            package = %pkg_id,
            version = %ver,
            "local starter catalog package digest mismatch; rejecting"
          );
          failures += 1;
          continue;
        }

        if let Err(e) = self.verify_signature(pkg_id, ver, &bytes) {
          warn!(
            package = %pkg_id,
            version = %ver,
            error = %e,
            "local starter catalog package signature verification REJECTED"
          );
          failures += 1;
          continue;
        }

        let is_update = existing_active
          .as_ref()
          .and_then(|active| active.catalog().get_package(pkg_id))
          .is_some();

        if let Err(e) = staging_cache.save_package(
          pkg_id,
          ver,
          entry.tier,
          &ver_entry.platforms,
          &ver_entry.arch,
          &bytes,
        ) {
          warn!(
            package = %pkg_id,
            version = %ver,
            error = %e,
            "failed to stage verified local starter package"
          );
          failures += 1;
          continue;
        }

        if is_update {
          if !report.packages_updated.contains(pkg_id) {
            report.packages_updated.push(pkg_id.clone());
          }
        } else if !report.packages_added.contains(pkg_id) {
          report.packages_added.push(pkg_id.clone());
        }
      }
    }

    // Verify-before-decompress any ring-eligible signature packs bundled in `local_dir`.
    for (pack_id, pack_entry) in &catalog.signature_packs {
      if is_signature_pack_revoked(&effective_kill_switch, pack_id, Some(&pack_entry.version)) {
        continue;
      }
      if pack_entry.ring < self.rollout_ring {
        continue;
      }
      if pack_entry.format != "jfxsig-v1"
        || pack_entry.size_bytes == 0
        || pack_entry.size_bytes > MAX_COMPRESSED_PACK_BYTES as u64
        || !super::resilience::is_safe_pack_segment(pack_id)
        || !super::resilience::is_safe_pack_segment(&pack_entry.version)
      {
        warn!(
          pack_id = %pack_id,
          version = %pack_entry.version,
          "local starter catalog contains invalid signature pack metadata; failing closed"
        );
        failures += 1;
        continue;
      }
      let pack_dir = local_dir.join("signature-packs").join(pack_id);
      let gz_path = pack_dir.join(format!("{}.jfxsig.gz", pack_entry.version));
      let gz_bytes = match read_regular_file_if_present(
        local_dir,
        &gz_path,
        MAX_COMPRESSED_PACK_BYTES as u64,
      ) {
        Ok(Some(b)) => b,
        Ok(None) => {
          warn!(pack_id = %pack_id, path = %gz_path.display(), "local signature pack missing");
          failures += 1;
          continue;
        }
        Err(e) => {
          warn!(pack_id = %pack_id, error = %e, "local signature pack failed safe-read validation");
          failures += 1;
          continue;
        }
      };
      if gz_bytes.len() as u64 != pack_entry.size_bytes
        || !hash_matches(&gz_bytes, &pack_entry.hash)
      {
        warn!(pack_id = %pack_id, "local signature pack size or digest mismatch; rejecting");
        failures += 1;
        continue;
      }
      let sig_v1 = match read_regular_file_if_present(
        local_dir,
        &pack_dir.join(format!("{}.jfxsig.gz.sig", pack_entry.version)),
        MAX_LOCAL_SIG_V1_BYTES,
      ) {
        Ok(s) => s,
        Err(e) => {
          warn!(pack_id = %pack_id, error = %e, "local signature pack .sig failed safe-read validation");
          failures += 1;
          continue;
        }
      };
      let sig_v2 = match read_regular_file_if_present(
        local_dir,
        &pack_dir.join(format!("{}.jfxsig.gz.sig.v2", pack_entry.version)),
        justfixit_jfx::MAX_ENVELOPE_V2_HEADER_BYTES as u64,
      ) {
        Ok(s) => s,
        Err(e) => {
          warn!(pack_id = %pack_id, error = %e, "local signature pack .sig.v2 failed safe-read validation");
          failures += 1;
          continue;
        }
      };
      if let Err(e) = save_verified_signature_pack_with_policy(
        &staging_sig_packs_dir,
        pack_id,
        &pack_entry.version,
        &pack_entry.hash,
        &gz_bytes,
        sig_v1.as_deref(),
        sig_v2.as_deref(),
        &trusted_keys,
        &self.trusted_hybrid_v2_keys,
        self.signature_policy,
      ) {
        warn!(pack_id = %pack_id, error = %e, "local signature pack verification REJECTED");
        failures += 1;
        continue;
      }
      if !report.signature_packs_added.contains(pack_id) {
        report.signature_packs_added.push(pack_id.clone());
      }
    }

    if failures > 0 {
      warn!(
        failures,
        path = %local_dir.display(),
        "local starter catalog verification incomplete; active slot untouched"
      );
      report.packages_added.clear();
      report.packages_updated.clear();
      report.signature_packs_added.clear();
      report.skipped_reason = Some("local_catalog_verification_failed".into());
      return Ok(report);
    }

    let staging_index_path = staging_dir.join("jfx-index.db");
    if let Err(e) = staging_cache
      .catalog()
      .save(&staging_cache_dir.join("catalog.json"))
    {
      warn!(error = %e, "failed to persist staged local cache catalog.json; skipping promotion");
      report.skipped_reason = Some("generation_stage_write_error".into());
      return Ok(report);
    }
    let write_ok = atomic_write_checked(&staging_dir.join("catalog.json"), &catalog_raw)
      .and_then(|()| match &catalog_sig {
        Some(sig) => atomic_write_checked(&staging_dir.join("catalog.json.sig"), sig),
        None => Ok(()),
      })
      .and_then(|()| match &catalog_sig_v2 {
        Some(sig_v2) => atomic_write_checked(&staging_dir.join("catalog.json.sig.v2"), sig_v2),
        None => Ok(()),
      });
    if let Err(e) = write_ok {
      warn!(error = %e, "failed to write staged local catalog artifacts; skipping promotion");
      report.skipped_reason = Some("generation_stage_write_error".into());
      return Ok(report);
    }

    Self::reindex_to(&staging_index_path, staging_cache.cache_dir())?;
    if let Err(e) = gen_store.promote_staging(catalog.sequence) {
      warn!(error = %e, "failed to promote locally seeded A/B generation slot");
      report.skipped_reason = Some("generation_promote_error".into());
      return Ok(report);
    }
    if self.index_path != gen_store.active_index_path()
      && let Err(e) = self.reindex(&gen_store.active_cache_dir())
    {
      warn!(error = %e, "failed to mirror locally seeded A/B index to legacy path");
    }

    info!(
      path = %local_dir.display(),
      added = report.packages_added.len(),
      updated = report.packages_updated.len(),
      signature_packs_added = report.signature_packs_added.len(),
      sequence = catalog.sequence,
      active_slot = %gen_store.active_slot().dir_name(),
      "local starter catalog seed + reindex complete (zero network egress)"
    );
    Ok(report)
  }

  /// Run one sync cycle: pull the catalog, verify detached signature +
  /// anti-rollback + freshness + rollout ring + kill switch, verify+cache new
  /// packages, promote A/B generation, then re-index the cache.
  ///
  /// Offline-safe: a network error yields an empty report (no error). A
  /// catalog or package with a missing/invalid signature is rejected
  /// (fail-closed) and never reaches the cache or the index.
  pub async fn sync_and_reindex(&self) -> Result<SyncReport, SyncServiceError> {
    let cache_dir = self.cache_base_dir.join("cache");
    let mut cache = PackageCache::new(&self.cache_base_dir)?;
    let mut sync = if let Some(ref sh_cfg) = self.self_hosted_pinned {
      CatalogSync::new_self_hosted(sh_cfg, &cache_dir)
    } else {
      CatalogSync::new(&self.catalog_url, &cache_dir)
    };

    // 1. Check for updates (ETag-conditional). Even when nothing changed on the
    //    CDN (HTTP 304) or we are offline, rebuild a missing/empty jfx-index.db
    //    from already-cached packages (preferring the active A/B slot) so
    //    certified-fix discovery never stays blind. Fails closed if the A/B
    //    generation store is corrupt or symlinked (P1-6).
    if sync.check_for_updates().await?.is_none() {
      let gen_store = match GenerationStore::open(&self.cache_base_dir) {
        Ok(g) => g,
        Err(e) => {
          warn!(error = %e, "failed to open A/B generation store on 304; failing closed");
          return Ok(SyncReport {
            skipped_reason: Some("generation_store_error".into()),
            ..Default::default()
          });
        }
      };
      if gen_store.state().active_sequence > 0 {
        let active_cache = match resolve_active_cache_dir(&self.cache_base_dir) {
          Ok(p) => p,
          Err(e) => {
            warn!(error = %e, "promoted active A/B cache invalid on 304; failing closed");
            return Ok(SyncReport {
              skipped_reason: Some("generation_store_error".into()),
              ..Default::default()
            });
          }
        };
        if resolve_active_index_path(&self.cache_base_dir).is_err() {
          // Only rebuild active slot index if it is genuinely absent/empty (never symlinked).
          let slot_idx = gen_store.active_index_path();
          let is_symlink = std::fs::symlink_metadata(&slot_idx)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false);
          if is_symlink {
            return Ok(SyncReport {
              skipped_reason: Some("generation_store_error".into()),
              ..Default::default()
            });
          }
          Self::reindex_to(&slot_idx, &active_cache)?;
        }
        if self.index_path != gen_store.active_index_path() {
          let index_empty = std::fs::metadata(&self.index_path)
            .map(|m| m.len() == 0)
            .unwrap_or(true);
          if index_empty {
            if let Err(e) = self.reindex(&active_cache) {
              warn!(error = %e, "failed to mirror active A/B index to legacy path");
            }
          }
        }
      } else {
        let index_empty = std::fs::metadata(&self.index_path)
          .map(|m| m.len() == 0)
          .unwrap_or(true);
        if index_empty {
          self.reindex(&cache_dir)?;
        }
      }
      return Ok(SyncReport::default());
    }

    // 2. Download the raw catalog bytes + parse. Its ETag is only committed at
    //    the end, and only if nothing failed (see CatalogSync::commit_etag).
    let (catalog_raw, catalog) = match sync.download_catalog_raw().await {
      Ok(pair) => pair,
      Err(e) => {
        warn!(error = %e, "catalog download failed; sync skipped");
        return Ok(SyncReport::default());
      }
    };

    let mut report = SyncReport::default();

    // 2a. Verify detached `catalog.json.sig` / `catalog.json.sig.v2` (ADR-018 / ADR-019).
    //     - Under `HybridV2Required`, any signed catalog (or `require_signed_catalog`)
    //       MUST ship a valid `catalog.json.sig.v2` verified under `HybridDomain::Catalog`.
    //     - Under `DualTransition { require_v2_when_present: true }`, if `catalog.json.sig.v2`
    //       is present it MUST verify cleanly (never falls back to v1 on failure).
    //     - If both signatures are absent and `require_signed_catalog` is enabled, fail closed.
    let trusted_keys = self.all_trusted_keys();
    let catalog_sig = match sync.download_catalog_signature().await {
      Ok(s) => s,
      Err(e) => {
        warn!(error = %e, "catalog.json.sig fetch failed; failing closed");
        report.skipped_reason = Some("catalog_signature_fetch_failed".into());
        return Ok(report);
      }
    };
    let catalog_sig_v2 = match sync.download_catalog_signature_v2().await {
      Ok(s) => s,
      Err(e) => {
        warn!(error = %e, "catalog.json.sig.v2 fetch failed; failing closed");
        report.skipped_reason = Some("catalog_signature_fetch_failed".into());
        return Ok(report);
      }
    };
    let has_any_catalog_sig = catalog_sig.is_some() || catalog_sig_v2.is_some();
    if self.signature_policy.requires_hybrid_v2() {
      // Unconditionally require and verify `catalog.json.sig.v2` under `HybridV2Required`
      // regardless of `require_signed_catalog` so 404-stripping both `.sig` and `.sig.v2`
      // can NEVER downgrade or bypass Hybrid v2 enforcement.
      if catalog_sig_v2.is_none() {
        warn!(
          "catalog.json.sig.v2 missing under HybridV2Required policy; failing closed (downgrade rejected)"
        );
        report.skipped_reason = Some("missing_catalog_signature_v2".into());
        return Ok(report);
      }
      if let Err(e) = verify_catalog_signature_with_policy(
        &catalog_raw,
        catalog_sig.as_deref(),
        catalog_sig_v2.as_deref(),
        &trusted_keys,
        &self.trusted_hybrid_v2_keys,
        self.signature_policy,
      ) {
        warn!(error = %e, "catalog.json.sig.v2 verification REJECTED; sync aborted");
        report.skipped_reason = Some("invalid_catalog_signature".into());
        return Ok(report);
      }
    } else if has_any_catalog_sig {
      if let Err(e) = verify_catalog_signature_with_policy(
        &catalog_raw,
        catalog_sig.as_deref(),
        catalog_sig_v2.as_deref(),
        &trusted_keys,
        &self.trusted_hybrid_v2_keys,
        self.signature_policy,
      ) {
        warn!(error = %e, "catalog signature verification REJECTED; sync aborted");
        report.skipped_reason = Some("invalid_catalog_signature".into());
        return Ok(report);
      }
    } else if self.require_signed_catalog {
      warn!("catalog.json.sig missing while require_signed_catalog=true; failing closed");
      report.skipped_reason = Some("missing_catalog_signature".into());
      return Ok(report);
    }

    let catalog_verified = has_any_catalog_sig;

    // 2a-ii. In strict signed-catalog mode (`require_signed_catalog`), require
    //        a positive anti-rollback sequence (`sequence > 0`) AND an explicit
    // `expires_at` freshness deadline.
    if self.require_signed_catalog {
      if catalog.sequence == 0 {
        warn!("signed catalog has sequence=0 while require_signed_catalog=true; failing closed");
        report.skipped_reason = Some("missing_catalog_sequence".into());
        return Ok(report);
      }
      if catalog.expires_at.is_none() {
        warn!(
          sequence = catalog.sequence,
          "signed catalog missing expires_at while require_signed_catalog=true; failing closed"
        );
        report.skipped_reason = Some("missing_catalog_expiration".into());
        return Ok(report);
      }
    }

    // 2b. Open A/B generation store FAIL-CLOSED (P1-2) and validate monotonic
    //     anti-rollback sequence, quarantine list, and `expires_at` freshness.
    let mut gen_store = match GenerationStore::open(&self.cache_base_dir) {
      Ok(g) => g,
      Err(e) => {
        warn!(error = %e, "failed to open A/B generation store; failing closed");
        report.skipped_reason = Some("generation_store_error".into());
        return Ok(report);
      }
    };
    let watermark = gen_store.anti_rollback_watermark();
    let quarantined = gen_store.state().quarantined_sequences.clone();

    if let Err(e) =
      validate_catalog_freshness_and_sequence(&catalog, watermark, &quarantined, chrono::Utc::now())
    {
      warn!(error = %e, sequence = catalog.sequence, "catalog freshness/anti-rollback check REJECTED");
      report.skipped_reason = Some(format!("catalog_security_rejected: {e}"));
      return Ok(report);
    }

    // 2c. Staged rollout ring & deterministic cohort gating (ADR-018 Pillar 3).
    if !should_accept_rollout(
      &catalog.rollout,
      self.rollout_ring,
      &self.device_id,
      catalog.sequence,
    ) {
      info!(
        catalog_ring = ?catalog.rollout.ring,
        device_ring = ?self.rollout_ring,
        percentage = catalog.rollout.percentage,
        sequence = catalog.sequence,
        "catalog skipped: endpoint not in rollout ring/cohort"
      );
      report.skipped_reason = Some("rollout_ineligible".into());
      return Ok(report);
    }

    let mut failures = 0usize;

    // 2d. Remote kill switch & package revocation enforcement (ADR-018 Pillar 2).
    //     STRICTLY gated on `catalog_verified` (cryptographically verified
    //     `catalog.json.sig`) so an unsigned catalog can NEVER clear a signed
    //     kill switch, purge cached packages, halt sync, or pin sequence (P0-1).
    if catalog_verified {
      // Snapshot prior anti-rollback watermark BEFORE advancing it so only a
      // strictly newer sequence (`catalog.sequence > prev_watermark`) may
      // replace/relax a persisted `kill_switch.json`. Equal-sequence refreshes
      // (or `sequence == 0` in compatibility mode) strictly union/strengthen
      // active halts and revocations so replays can never wipe them.
      let prev_watermark = gen_store.anti_rollback_watermark();
      let effective_kill_switch = if catalog.sequence > prev_watermark {
        catalog.kill_switch.clone()
      } else {
        let existing_ks = match load_kill_switch(&cache_dir) {
          Ok(ks) => ks,
          Err(e) => {
            warn!(
              error = %e,
              "kill_switch.json unreadable during equal-sequence merge; failing closed"
            );
            report.skipped_reason = Some("kill_switch_unreadable".into());
            return Ok(report);
          }
        };
        existing_ks.merge_strengthened(&catalog.kill_switch)
      };

      // Immediately advance `last_verified_sequence` before any early return
      // (`halt_catalog_sync`) or partial download failure so older signed
      // catalogs can NEVER be replayed to erase this kill switch (P0-2).
      if let Err(e) = gen_store.record_verified_sequence(catalog.sequence) {
        warn!(error = %e, "failed to persist verified catalog sequence; failing closed");
        report.skipped_reason = Some("generation_store_error".into());
        return Ok(report);
      }

      if let Err(e) = save_kill_switch(&cache_dir, &effective_kill_switch) {
        warn!(error = %e, "failed to persist kill_switch.json; failing closed");
        report.skipped_reason = Some("kill_switch_persist_error".into());
        return Ok(report);
      }

      // Purge revoked packages from BOTH legacy `<base_dir>/cache` AND the
      // currently active A/B slot cache (when promoted) so emergency recalls
      // immediately disappear from active reads and the live FTS5 index.
      let mut active_slot_cache = if gen_store.has_active_content_slot() {
        match PackageCache::new_in_dir(&gen_store.active_cache_dir(), &cache_dir) {
          Ok(c) => Some(c),
          Err(e) => {
            warn!(error = %e, "failed to open active A/B slot cache for revocation purge");
            failures += 1;
            None
          }
        }
      } else {
        None
      };

      for rev in &effective_kill_switch.revoked_packages {
        let mut removed_count = 0usize;
        if rev.versions.is_empty() {
          match cache.remove_package(&rev.package_id, None) {
            Ok(n) => removed_count += n,
            Err(e) => {
              warn!(package = %rev.package_id, error = %e, "failed to purge revoked package");
              failures += 1;
            }
          }
          if let Some(ref mut slot_cache) = active_slot_cache {
            match slot_cache.remove_package(&rev.package_id, None) {
              Ok(n) => removed_count += n,
              Err(e) => {
                warn!(package = %rev.package_id, error = %e, "failed to purge revoked package from active slot");
                failures += 1;
              }
            }
          }
        } else {
          for v in &rev.versions {
            match cache.remove_package(&rev.package_id, Some(v)) {
              Ok(n) => removed_count += n,
              Err(e) => {
                warn!(package = %rev.package_id, version = %v, error = %e, "failed to purge revoked package version");
                failures += 1;
              }
            }
            if let Some(ref mut slot_cache) = active_slot_cache {
              match slot_cache.remove_package(&rev.package_id, Some(v)) {
                Ok(n) => removed_count += n,
                Err(e) => {
                  warn!(package = %rev.package_id, version = %v, error = %e, "failed to purge revoked package version from active slot");
                  failures += 1;
                }
              }
            }
          }
        }
        if removed_count > 0 && !report.packages_revoked.contains(&rev.package_id) {
          warn!(
            package = %rev.package_id,
            removed_files = removed_count,
            reason = %rev.reason,
            "purged revoked package from local cache"
          );
          report.packages_revoked.push(rev.package_id.clone());
        }
      }

      // Immediately reindex the active slot (and legacy mirror) whenever any
      // package was revoked — BEFORE `halt_catalog_sync`, `unconfirmed_active_generation`,
      // or any later download failure can return early (P1-6).
      if !report.packages_revoked.is_empty() {
        if let Some(ref slot_cache) = active_slot_cache {
          Self::reindex_to(&gen_store.active_index_path(), slot_cache.cache_dir())?;
          if self.index_path != gen_store.active_index_path() {
            if let Err(e) = self.reindex(slot_cache.cache_dir()) {
              warn!(error = %e, "failed to mirror post-revocation index to legacy path");
            }
          }
        } else {
          self.reindex(&cache_dir)?;
        }
      }

      // Immediately purge any revoked `.jfxsig.gz` signature packs from BOTH
      // legacy `<base_dir>/cache/signature-packs` and the active A/B slot.
      if !effective_kill_switch.revoked_signature_packs.is_empty() {
        let mut pack_dirs = vec![cache_dir.join("signature-packs")];
        if gen_store.state().active_sequence > 0 {
          pack_dirs.push(gen_store.active_signature_packs_dir());
        }
        for dir in pack_dirs {
          match purge_revoked_signature_packs(&dir, &effective_kill_switch) {
            Ok(purged) => {
              for pid in purged {
                if !report.signature_packs_revoked.contains(&pid) {
                  report.signature_packs_revoked.push(pid);
                }
              }
            }
            Err(e) => {
              warn!(error = %e, dir = %dir.display(), "failed to purge revoked signature packs");
              failures += 1;
            }
          }
        }
      }

      if effective_kill_switch.halt_catalog_sync {
        if failures == 0 {
          sync.commit_etag()?;
        }
        warn!(
          sequence = catalog.sequence,
          "remote kill switch halted catalog sync; no new packages downloaded"
        );
        report.skipped_reason = Some("kill_switch_halt_sync".into());
        return Ok(report);
      }
    } else if catalog.kill_switch.halt_all_auto_fixes
      || catalog.kill_switch.halt_catalog_sync
      || !catalog.kill_switch.revoked_packages.is_empty()
      || !catalog.kill_switch.revoked_signature_packs.is_empty()
      || !catalog.signature_packs.is_empty()
      || catalog.sequence > 0
    {
      warn!(
        sequence = catalog.sequence,
        signature_packs = catalog.signature_packs.len(),
        "ignoring unverified kill_switch, signature_packs, and sequence fields on unsigned catalog"
      );
    }

    // Load active persisted signed kill switch (if any) so even during a legacy
    // unsigned catalog sync, previously revoked packages are never re-cached
    // and an active `halt_catalog_sync` freeze cannot be bypassed.
    let active_kill_switch = match load_kill_switch(&cache_dir) {
      Ok(ks) => ks,
      Err(e) => {
        warn!(error = %e, "kill_switch.json unreadable during sync; failing closed");
        report.skipped_reason = Some("kill_switch_unreadable".into());
        return Ok(report);
      }
    };
    if active_kill_switch.halt_catalog_sync {
      warn!("persisted signed kill switch halt_catalog_sync=true; aborting package sync");
      report.skipped_reason = Some("kill_switch_halt_sync".into());
      return Ok(report);
    }

    // 3+4+5+6. Full A/B Generation Staging (ADR-018 Phase 2) vs legacy sync.
    //
    // When a cryptographically verified catalog advances `sequence`, stage the
    // complete `cache/` + `signature-packs/` + `catalog.json[.sig]` +
    // `jfx-index.db` into the INACTIVE A/B slot without mutating the live
    // active slot, then promote atomically once every package & index build
    // succeeds. Automatic LKG rollback reverts packages and FTS5 index in lockstep.
    let should_stage_ab = catalog_verified && catalog.sequence > gen_store.state().active_sequence;
    if should_stage_ab {
      let staging_dir = match gen_store.prepare_staging_slot() {
        Ok(dir) => dir,
        Err(e) => {
          warn!(
            error = %e,
            "skipping A/B generation staging (active generation not yet confirmed healthy)"
          );
          report.skipped_reason = Some("unconfirmed_active_generation".into());
          return Ok(report);
        }
      };

      let staging_cache_dir = staging_dir.join("cache");
      let staging_sig_packs_dir = staging_dir.join("signature-packs");
      if let Err(e) = ensure_safe_dir_under(&staging_dir, &staging_cache_dir)
        .and_then(|()| ensure_safe_dir_under(&staging_dir, &staging_sig_packs_dir))
      {
        warn!(error = %e, "failed to prepare staging A/B slot subdirectories");
        report.skipped_reason = Some("generation_store_error".into());
        return Ok(report);
      }

      let existing_active = PackageCache::open_active(&self.cache_base_dir).ok();
      let mut staging_cache = PackageCache::new_in_dir(&staging_cache_dir, &cache_dir)?;

      for (pkg_id, entry) in &catalog.packages {
        for (ver, ver_entry) in &entry.versions {
          if let Some(reason) = active_kill_switch.revocation_reason(pkg_id, ver) {
            warn!(
              package = %pkg_id,
              version = %ver,
              reason = %reason,
              "skipping download of revoked package"
            );
            continue;
          }

          // Reuse exact hash- & signature-verified bytes from the current active
          // cache when available so unchanged packages avoid re-downloading while
          // keeping the staged slot 100% self-contained for atomic rollback.
          let reused = existing_active.as_ref().and_then(|active| {
            let p = active.package_path(pkg_id, ver, entry.tier).ok()?;
            let bytes = active.read_cached_file_if_present(&p)?;
            if hash_matches(&bytes, &ver_entry.hash)
              && self.verify_signature(pkg_id, ver, &bytes).is_ok()
            {
              Some(bytes)
            } else {
              None
            }
          });

          if let Some(bytes) = reused {
            if let Err(e) = staging_cache.save_package(
              pkg_id,
              ver,
              entry.tier,
              &ver_entry.platforms,
              &ver_entry.arch,
              &bytes,
            ) {
              warn!(package = %pkg_id, version = %ver, error = %e, "failed to stage reused package into A/B slot");
              failures += 1;
            }
            continue;
          }

          let is_update = existing_active
            .as_ref()
            .and_then(|active| active.catalog().get_package(pkg_id))
            .is_some();

          let bytes = match sync.download_package(pkg_id, ver, &ver_entry.hash).await {
            Ok(b) => b,
            Err(e) => {
              warn!(package = %pkg_id, version = %ver, error = %e, "package download/hash-verify failed; skipping");
              failures += 1;
              continue;
            }
          };

          // ── SignatureGate (fail-closed) BEFORE staging/indexing ────────
          if let Err(e) = self.verify_signature(pkg_id, ver, &bytes) {
            warn!(package = %pkg_id, version = %ver, error = %e, "signature verification REJECTED; package not staged");
            failures += 1;
            continue;
          }

          report.bytes_downloaded += bytes.len() as u64;
          if let Err(e) = staging_cache.save_package(
            pkg_id,
            ver,
            entry.tier,
            &ver_entry.platforms,
            &ver_entry.arch,
            &bytes,
          ) {
            warn!(package = %pkg_id, version = %ver, error = %e, "failed to stage verified package into A/B slot");
            failures += 1;
            continue;
          }

          if is_update {
            if !report.packages_updated.contains(pkg_id) {
              report.packages_updated.push(pkg_id.clone());
            }
          } else if !report.packages_added.contains(pkg_id) {
            report.packages_added.push(pkg_id.clone());
          }
        }
      }

      // Sync, verify-before-decompress, and stage `.jfxsig.gz` signature packs
      // into `<staging_dir>/signature-packs/` (ADR-018 Phase 3).
      let active_sig_packs_dir = if gen_store.state().active_sequence > 0 {
        Some(gen_store.active_signature_packs_dir())
      } else {
        None
      };
      self
        .sync_signature_packs_into(
          &sync,
          &catalog,
          &active_kill_switch,
          &trusted_keys,
          &staging_sig_packs_dir,
          active_sig_packs_dir.as_deref(),
          &mut report,
          &mut failures,
        )
        .await;

      if failures == 0 {
        let staging_index_path = staging_dir.join("jfx-index.db");
        // Always persist `<staging>/cache/catalog.json` even when 0 packages
        // were staged (empty or all-revoked catalog) so promoted slots never
        // lack `cache/catalog.json` and fail active-slot validation (P0-3).
        if let Err(e) = staging_cache
          .catalog()
          .save(&staging_cache_dir.join("catalog.json"))
        {
          warn!(error = %e, "failed to persist staged cache catalog.json; skipping promotion");
          report.skipped_reason = Some("generation_stage_write_error".into());
          return Ok(report);
        }
        let write_ok = atomic_write_checked(&staging_dir.join("catalog.json"), &catalog_raw)
          .and_then(|()| match &catalog_sig {
            Some(sig) => atomic_write_checked(&staging_dir.join("catalog.json.sig"), sig),
            None => Ok(()),
          })
          .and_then(|()| match &catalog_sig_v2 {
            Some(sig_v2) => atomic_write_checked(&staging_dir.join("catalog.json.sig.v2"), sig_v2),
            None => Ok(()),
          });
        match write_ok {
          Ok(()) => {
            Self::reindex_to(&staging_index_path, staging_cache.cache_dir())?;
            if let Err(e) = gen_store.promote_staging(catalog.sequence) {
              warn!(error = %e, "failed to promote A/B generation slot");
              report.skipped_reason = Some("generation_promote_error".into());
              return Ok(report);
            }
            // Commit ETag immediately after promotion succeeds so a non-fatal
            // legacy mirror failure cannot leave ETag uncommitted (Nit-14).
            sync.commit_etag()?;
            // Best-effort mirror to legacy `self.index_path` for callers not yet
            // using `resolve_active_index_path`.
            if self.index_path != gen_store.active_index_path() {
              if let Err(e) = self.reindex(&gen_store.active_cache_dir()) {
                warn!(error = %e, "failed to mirror promoted A/B index to legacy path");
              }
            }
          }
          Err(e) => {
            warn!(error = %e, "failed to write staged catalog artifacts; skipping promotion");
            report.skipped_reason = Some("generation_stage_write_error".into());
            return Ok(report);
          }
        }
      } else {
        warn!(
          failures,
          "staged A/B catalog sync incomplete; active slot untouched and ETag not saved"
        );
        report.packages_added.clear();
        report.packages_updated.clear();
        report.signature_packs_added.clear();
        report.skipped_reason = Some("catalog_package_verification_failed".into());
      }

      info!(
        added = report.packages_added.len(),
        updated = report.packages_updated.len(),
        revoked = report.packages_revoked.len(),
        signature_packs_added = report.signature_packs_added.len(),
        signature_packs_revoked = report.signature_packs_revoked.len(),
        failures,
        bytes = report.bytes_downloaded,
        sequence = catalog.sequence,
        active_slot = %gen_store.active_slot().dir_name(),
        "A/B catalog sync + reindex complete"
      );
      return Ok(report);
    }

    // Legacy unsigned sync (dev/test when `require_signed_catalog == false`)
    // or same-sequence signed catalog refresh (writing into active slot when promoted).
    let refresh_active_slot = catalog_verified && gen_store.state().active_sequence > 0;
    let mut target_cache = if refresh_active_slot {
      PackageCache::new_in_dir(&gen_store.active_cache_dir(), &cache_dir)?
    } else {
      cache
    };
    for (pkg_id, entry) in &catalog.packages {
      for (ver, ver_entry) in &entry.versions {
        if let Some(reason) = active_kill_switch.revocation_reason(pkg_id, ver) {
          warn!(
            package = %pkg_id,
            version = %ver,
            reason = %reason,
            "skipping download of revoked package"
          );
          continue;
        }

        let path = match target_cache.package_path(pkg_id, ver, entry.tier) {
          Ok(p) => p,
          Err(e) => {
            warn!(package = %pkg_id, version = %ver, error = %e, "unusable catalog entry; skipping");
            failures += 1;
            continue;
          }
        };
        let on_disk = target_cache.read_cached_file_if_present(&path);
        if on_disk
          .as_deref()
          .is_some_and(|bytes| hash_matches(bytes, &ver_entry.hash))
        {
          continue;
        }
        let is_update = on_disk.is_some();

        let bytes = match sync.download_package(pkg_id, ver, &ver_entry.hash).await {
          Ok(b) => b,
          Err(e) => {
            warn!(package = %pkg_id, version = %ver, error = %e, "package download/hash-verify failed; skipping");
            failures += 1;
            continue;
          }
        };

        // ── SignatureGate (fail-closed) BEFORE caching/indexing ──────────
        if let Err(e) = self.verify_signature(pkg_id, ver, &bytes) {
          warn!(package = %pkg_id, version = %ver, error = %e, "signature verification REJECTED; package not cached");
          failures += 1;
          continue;
        }

        report.bytes_downloaded += bytes.len() as u64;
        if let Err(e) = target_cache.save_package(
          pkg_id,
          ver,
          entry.tier,
          &ver_entry.platforms,
          &ver_entry.arch,
          &bytes,
        ) {
          warn!(package = %pkg_id, version = %ver, error = %e, "failed to cache verified package");
          failures += 1;
          continue;
        }

        if is_update {
          if !report.packages_updated.contains(pkg_id) {
            report.packages_updated.push(pkg_id.clone());
          }
        } else if !report.packages_added.contains(pkg_id) {
          report.packages_added.push(pkg_id.clone());
        }
      }
    }

    // Signature pack handling on non-A/B paths:
    // - When `refresh_active_slot` is true (`active_sequence > 0`), NEVER mutate
    //   `active_signature_packs_dir()` or overwrite `<active_dir>/catalog.json[.sig]`
    //   in place. Any attempt to add, modify, or remove non-revoked eligible
    //   signature packs on an already-promoted slot requires a catalog sequence
    //   bump so changes stage safely in the inactive A/B slot. True no-op
    //   refreshes succeed cleanly without touching disk.
    // - Pre-A/B compatibility sync (`!refresh_active_slot && catalog_verified`,
    //   e.g. `require_signed_catalog == false` and `sequence == 0`) continues
    //   syncing verified packs into legacy `<base_dir>/cache/signature-packs`.
    if refresh_active_slot {
      self.verify_active_slot_signature_packs_match(
        &catalog,
        &active_kill_switch,
        &trusted_keys,
        &gen_store.active_signature_packs_dir(),
        &mut failures,
      );
    } else if catalog_verified && !catalog.signature_packs.is_empty() {
      let target_sig_packs_dir = cache_dir.join("signature-packs");
      self
        .sync_signature_packs_into(
          &sync,
          &catalog,
          &active_kill_switch,
          &trusted_keys,
          &target_sig_packs_dir,
          Some(target_sig_packs_dir.as_path()),
          &mut report,
          &mut failures,
        )
        .await;
    }

    // 5. Re-index the cache so the router can match the newly-synced packages
    //    (also when revocations purged cached files or the index is missing/empty).
    let target_index = if refresh_active_slot {
      gen_store.active_index_path()
    } else {
      self.index_path.clone()
    };
    let index_empty = std::fs::metadata(&target_index)
      .map(|m| m.len() == 0)
      .unwrap_or(true);
    if !report.packages_added.is_empty()
      || !report.packages_updated.is_empty()
      || !report.packages_revoked.is_empty()
      || index_empty
    {
      Self::reindex_to(&target_index, target_cache.cache_dir())?;
      if self.index_path != target_index {
        if let Err(e) = self.reindex(target_cache.cache_dir()) {
          warn!(error = %e, "failed to mirror active slot index to legacy path");
        }
      }
    }

    // 6. Commit ETag only when all downloads/verifications succeeded.
    if failures == 0 {
      sync.commit_etag()?;
    } else {
      warn!(
        failures,
        "catalog sync incomplete; ETag not saved so the next poll retries"
      );
    }

    info!(
      added = report.packages_added.len(),
      updated = report.packages_updated.len(),
      revoked = report.packages_revoked.len(),
      signature_packs_added = report.signature_packs_added.len(),
      signature_packs_revoked = report.signature_packs_revoked.len(),
      failures,
      bytes = report.bytes_downloaded,
      sequence = catalog.sequence,
      "catalog sync + reindex complete"
    );
    Ok(report)
  }

  /// Read-only check used on same-sequence signed refreshes of an already
  /// promoted A/B slot. Never writes to `active_packs_dir` or
  /// `<active_dir>/catalog.json[.sig]`.
  ///
  /// Succeeds silently when the active slot already contains the exact set of
  /// verified ring-eligible non-revoked packs declared by `catalog`; otherwise
  /// logs a warning requiring a sequence bump and increments `failures` so ETag
  /// is not committed and the live confirmed LKG slot stays untouched.
  fn verify_active_slot_signature_packs_match(
    &self,
    catalog: &Catalog,
    active_kill_switch: &KillSwitch,
    trusted_keys: &[String],
    active_packs_dir: &Path,
    failures: &mut usize,
  ) {
    let mut expected_ids = BTreeSet::new();
    for (pack_id, pack_entry) in &catalog.signature_packs {
      if is_signature_pack_revoked(active_kill_switch, pack_id, Some(&pack_entry.version)) {
        continue;
      }
      if pack_entry.ring < self.rollout_ring {
        continue;
      }
      expected_ids.insert(pack_id.as_str());
      if pack_entry.format != "jfxsig-v1"
        || pack_entry.size_bytes == 0
        || pack_entry.size_bytes > MAX_COMPRESSED_PACK_BYTES as u64
      {
        warn!(
          pack_id = %pack_id,
          sequence = catalog.sequence,
          "same-sequence catalog contains invalid signature pack entry for active A/B slot; refusing in-place mutation (sequence bump required)"
        );
        *failures += 1;
        continue;
      }
      let matches_active = read_reusable_signature_pack_with_policy(
        active_packs_dir,
        pack_id,
        &pack_entry.version,
        &pack_entry.hash,
        trusted_keys,
        &self.trusted_hybrid_v2_keys,
        self.signature_policy,
      )
      .is_some_and(|verified| verified.compressed_len() as u64 == pack_entry.size_bytes);
      if !matches_active {
        warn!(
          pack_id = %pack_id,
          version = %pack_entry.version,
          sequence = catalog.sequence,
          "same-sequence catalog attempts to add or change signature pack in promoted A/B slot; refusing in-place mutation (bump catalog sequence to stage in inactive slot)"
        );
        *failures += 1;
      }
    }

    // Also refuse same-sequence removals of non-revoked packs currently staged
    // in the promoted active slot.
    match std::fs::symlink_metadata(active_packs_dir) {
      Ok(meta) if meta.file_type().is_dir() && !meta.file_type().is_symlink() => {
        match std::fs::read_dir(active_packs_dir) {
          Ok(entries) => {
            for entry in entries {
              let Ok(entry) = entry else {
                *failures += 1;
                continue;
              };
              let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
              };
              if !name.ends_with(".jfxsig.meta.json") {
                continue;
              }
              let meta_path = entry.path();
              match read_regular_file_if_present(active_packs_dir, &meta_path, MAX_STATE_FILE_BYTES)
                .ok()
                .flatten()
                .and_then(|raw| serde_json::from_slice::<StoredSignaturePackMeta>(&raw).ok())
              {
                Some(meta) => {
                  if is_signature_pack_revoked(
                    active_kill_switch,
                    &meta.pack_id,
                    Some(&meta.version),
                  ) {
                    continue;
                  }
                  if !expected_ids.contains(meta.pack_id.as_str()) {
                    warn!(
                      pack_id = %meta.pack_id,
                      version = %meta.version,
                      sequence = catalog.sequence,
                      "same-sequence catalog attempts to remove signature pack from promoted A/B slot; refusing in-place mutation (bump catalog sequence to stage in inactive slot)"
                    );
                    *failures += 1;
                  }
                }
                None => {
                  warn!(
                    path = %meta_path.display(),
                    sequence = catalog.sequence,
                    "unreadable signature pack metadata in active A/B slot during same-sequence refresh"
                  );
                  *failures += 1;
                }
              }
            }
          }
          Err(e) => {
            warn!(error = %e, "failed to inspect active signature-packs dir on same-sequence refresh");
            *failures += 1;
          }
        }
      }
      Ok(_) => {
        warn!(
          path = %active_packs_dir.display(),
          "active signature-packs path is symlinked or not a directory"
        );
        *failures += 1;
      }
      Err(e) if e.kind() == std::io::ErrorKind::NotFound && expected_ids.is_empty() => {}
      Err(e) => {
        warn!(error = %e, "active signature-packs dir missing or unreadable on same-sequence refresh");
        *failures += 1;
      }
    }
  }

  /// Sync, verify-before-decompress, and write signed `.jfxsig.gz` signature
  /// packs from `catalog` into `target_sig_packs_dir`, reusing unchanged
  /// verified packs from `reuse_from_dir` when available.
  #[allow(clippy::too_many_arguments)]
  async fn sync_signature_packs_into(
    &self,
    sync: &CatalogSync,
    catalog: &Catalog,
    active_kill_switch: &KillSwitch,
    trusted_keys: &[String],
    target_sig_packs_dir: &Path,
    reuse_from_dir: Option<&Path>,
    report: &mut SyncReport,
    failures: &mut usize,
  ) {
    for (pack_id, pack_entry) in &catalog.signature_packs {
      if is_signature_pack_revoked(active_kill_switch, pack_id, Some(&pack_entry.version)) {
        warn!(pack_id = %pack_id, version = %pack_entry.version, "skipping download of revoked signature pack");
        continue;
      }
      if pack_entry.ring < self.rollout_ring {
        info!(
          pack_id = %pack_id,
          pack_ring = ?pack_entry.ring,
          device_ring = ?self.rollout_ring,
          "skipping signature pack outside endpoint rollout ring"
        );
        continue;
      }
      if pack_entry.format != "jfxsig-v1" {
        warn!(pack_id = %pack_id, format = %pack_entry.format, "unsupported signature pack format; failing staging");
        *failures += 1;
        continue;
      }
      if pack_entry.size_bytes == 0 || pack_entry.size_bytes > MAX_COMPRESSED_PACK_BYTES as u64 {
        warn!(
          pack_id = %pack_id,
          size_bytes = pack_entry.size_bytes,
          max = MAX_COMPRESSED_PACK_BYTES,
          "signature pack declared size_bytes out of bounds; failing closed"
        );
        *failures += 1;
        continue;
      }

      // Reuse already-verified compressed pack + detached sig when unchanged.
      let reused_pack = reuse_from_dir.and_then(|dir| {
        let verified = read_reusable_signature_pack_with_policy(
          dir,
          pack_id,
          &pack_entry.version,
          &pack_entry.hash,
          trusted_keys,
          &self.trusted_hybrid_v2_keys,
          self.signature_policy,
        )?;
        if verified.compressed_len() as u64 == pack_entry.size_bytes {
          Some((dir, verified))
        } else {
          None
        }
      });
      if let Some((source_dir, verified)) = reused_pack {
        if source_dir != target_sig_packs_dir {
          if let Err(e) = save_reused_signature_pack(target_sig_packs_dir, &verified) {
            warn!(pack_id = %pack_id, error = %e, "failed to stage reused signature pack");
            *failures += 1;
          }
        }
        continue;
      }

      let gz_bytes = match sync
        .download_signature_pack(pack_id, &pack_entry.version, &pack_entry.hash)
        .await
      {
        Ok(b) => b,
        Err(e) => {
          warn!(pack_id = %pack_id, version = %pack_entry.version, error = %e, "signature pack download/hash-verify failed");
          *failures += 1;
          continue;
        }
      };
      if gz_bytes.len() as u64 != pack_entry.size_bytes {
        warn!(
          pack_id = %pack_id,
          expected = pack_entry.size_bytes,
          actual = gz_bytes.len(),
          "downloaded signature pack byte length did not match catalog size_bytes; rejecting"
        );
        *failures += 1;
        continue;
      }
      let sig_v2_bytes = match sync
        .download_signature_pack_signature_v2(pack_id, &pack_entry.version)
        .await
      {
        Ok(s) => s,
        Err(e) => {
          warn!(pack_id = %pack_id, version = %pack_entry.version, error = %e, "signature pack .sig.v2 download failed");
          *failures += 1;
          continue;
        }
      };
      let sig_v1_bytes = match sync
        .download_signature_pack_signature_optional(pack_id, &pack_entry.version)
        .await
      {
        Ok(s) => s,
        Err(e) => {
          warn!(pack_id = %pack_id, version = %pack_entry.version, error = %e, "signature pack .sig download failed");
          *failures += 1;
          continue;
        }
      };

      report.bytes_downloaded += (gz_bytes.len()
        + sig_v1_bytes.as_ref().map_or(0, Vec::len)
        + sig_v2_bytes.as_ref().map_or(0, Vec::len)) as u64;
      if let Err(e) = save_verified_signature_pack_with_policy(
        target_sig_packs_dir,
        pack_id,
        &pack_entry.version,
        &pack_entry.hash,
        &gz_bytes,
        sig_v1_bytes.as_deref(),
        sig_v2_bytes.as_deref(),
        trusted_keys,
        &self.trusted_hybrid_v2_keys,
        self.signature_policy,
      ) {
        warn!(pack_id = %pack_id, version = %pack_entry.version, error = %e, "signature pack verification REJECTED; not staged");
        *failures += 1;
        continue;
      }
      if !report.signature_packs_added.contains(pack_id) {
        report.signature_packs_added.push(pack_id.clone());
      }
    }
  }

  /// Verify a downloaded package's signature under [`Self::signature_policy`]
  /// across all configured trust keys (hybrid v2 and/or Ed25519 primary +
  /// rotation) and bind the verified package's `package_id` and `version` to
  /// the catalog entry (#196, `ADR-019`).
  ///
  /// Fail-closed: missing trusted keys, downgrade attempts, cross-domain
  /// signatures, or ID/version mismatches are unconditionally rejected.
  fn verify_signature(
    &self,
    expected_id: &str,
    expected_version: &str,
    bytes: &[u8],
  ) -> Result<(), String> {
    let v1_keys = self.all_trusted_keys();
    let loaded = load_verified_with_policy(
      bytes,
      &v1_keys,
      &self.trusted_hybrid_v2_keys,
      self.signature_policy,
    )?;
    if loaded.package_id != expected_id || loaded.version != expected_version {
      return Err(format!(
        "signed package identity mismatch: catalog requested {expected_id}@{expected_version}, got {}@{}",
        loaded.package_id, loaded.version
      ));
    }
    Ok(())
  }

  /// Rebuild the on-disk JFX problem-signature index (SRCH-01) from the
  /// package cache directory.
  fn reindex(&self, cache_dir: &Path) -> Result<usize, SyncServiceError> {
    Self::reindex_to(&self.index_path, cache_dir)
  }

  /// Atomically rebuild an explicit FTS5 JFX index file from `cache_dir`
  /// via a unique sibling temp DB + rename, refusing symlinks on the target
  /// file, parent directory, and `-wal`/`-shm` sidecars (P1-9).
  fn reindex_to(index_path: &Path, cache_dir: &Path) -> Result<usize, SyncServiceError> {
    let parent = index_path
      .parent()
      .filter(|p| !p.as_os_str().is_empty())
      .ok_or_else(|| SyncServiceError::Index("index_path has no parent directory".into()))?;
    if let Ok(meta) = std::fs::symlink_metadata(parent)
      && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
      return Err(SyncServiceError::Index(format!(
        "refusing to write index into symlink or non-directory {}",
        parent.display()
      )));
    }
    let file_name = index_path
      .file_name()
      .and_then(|n| n.to_str())
      .ok_or_else(|| SyncServiceError::Index("invalid index filename".into()))?;
    let wal_path = parent.join(format!("{file_name}-wal"));
    let shm_path = parent.join(format!("{file_name}-shm"));
    for p in [index_path, wal_path.as_path(), shm_path.as_path()] {
      if let Ok(meta) = std::fs::symlink_metadata(p)
        && meta.file_type().is_symlink()
      {
        return Err(SyncServiceError::Index(format!(
          "refusing to overwrite symlinked index file {}",
          p.display()
        )));
      }
    }

    let seq = REINDEX_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{file_name}.tmp.{}.{seq}", std::process::id());
    let tmp_path = parent.join(&tmp_name);
    let tmp_wal = parent.join(format!("{tmp_name}-wal"));
    let tmp_shm = parent.join(format!("{tmp_name}-shm"));

    let cleanup_tmp = || {
      let _ = std::fs::remove_file(&tmp_path);
      let _ = std::fs::remove_file(&tmp_wal);
      let _ = std::fs::remove_file(&tmp_shm);
    };

    let count = match justfixit_rag::build_jfx_index(&tmp_path, cache_dir).and_then(|n| {
      justfixit_rag::CorpusBuilder::checkpoint_and_finalize_single_file(&tmp_path)?;
      Ok(n)
    }) {
      Ok(n) => n,
      Err(e) => {
        cleanup_tmp();
        return Err(SyncServiceError::Index(e.to_string()));
      }
    };

    // Never unlink live target `-wal`/`-shm` while concurrent readers may hold
    // them open (violates SQLite WAL locking). Swap the single-file temp DB
    // atomically; on error, always clean up `tmp_path`. On Windows, if a live
    // reader holds `index_path` open during an in-place revocation reindex,
    // fall back safely to transactional in-place rebuild (symlinks already checked).
    match std::fs::rename(&tmp_path, index_path) {
      Ok(()) => Ok(count),
      Err(rename_err) => {
        cleanup_tmp();
        #[cfg(windows)]
        {
          if index_path.exists() {
            warn!(
              error = %rename_err,
              index = %index_path.display(),
              "atomic index swap blocked by active reader on Windows; falling back to transactional in-place rebuild"
            );
            return justfixit_rag::build_jfx_index(index_path, cache_dir)
              .map_err(|e| SyncServiceError::Index(e.to_string()));
          }
        }
        Err(SyncServiceError::Index(format!(
          "atomic index swap failed: {rename_err}"
        )))
      }
    }
  }
}

/// Does `bytes` match the catalog's `sha256:<64-hex>` or `sha384:<96-hex>` digest?
fn hash_matches(bytes: &[u8], catalog_hash: &str) -> bool {
  super::sync::package_digest_matches(bytes, catalog_hash)
}

// ---------------------------------------------------------------------------
// Background loop
// ---------------------------------------------------------------------------

/// Long-running catalog-sync poll loop. Spawned by the agent runtime.
///
/// Performs a startup sync, then re-syncs every `interval`. Once a runtime-promoted
/// A/B generation soaks cleanly for [`DEFAULT_RUNTIME_CONFIRM_SOAK`] (10 minutes)
/// with `pending_boot_count == 0` and passes active-slot integrity verification,
/// confirms it as LKG so long-running daemons continue receiving future catalog
/// updates without requiring a restart (P1-4).
pub async fn run_sync_loop(service: SyncService, interval: Duration) {
  run_sync_loop_with_soak(service, interval, DEFAULT_RUNTIME_CONFIRM_SOAK).await;
}

/// Testable core of [`run_sync_loop`] accepting a configurable `runtime_confirm_soak`.
pub async fn run_sync_loop_with_soak(
  service: SyncService,
  interval: Duration,
  runtime_confirm_soak: Duration,
) {
  info!(
    interval_secs = interval.as_secs(),
    soak_secs = runtime_confirm_soak.as_secs(),
    "catalog sync loop started"
  );

  let mut last_promoted_at: Option<Instant> = GenerationStore::open(&service.cache_base_dir)
    .ok()
    .filter(|g| {
      g.state().active_sequence > 0
        && !g.state().last_known_good_confirmed
        && g.state().pending_boot_count == 0
    })
    .map(|_| Instant::now());

  let run_once_with_soak = |promoted_at: &mut Option<Instant>| {
    if let Some(ts) = *promoted_at {
      match confirm_runtime_soak_if_healthy(
        &service.cache_base_dir,
        ts.elapsed(),
        runtime_confirm_soak,
      ) {
        Ok(true) => {
          info!(
            "runtime soak elapsed and integrity verified; promoted A/B generation confirmed as LKG"
          );
          *promoted_at = None;
        }
        Ok(false) => {}
        Err(e) => {
          warn!(error = %e, "runtime soak health verification failed; LKG confirmation withheld");
        }
      }
    }
  };

  let seq_before = GenerationStore::open(&service.cache_base_dir)
    .ok()
    .map_or(0, |g| g.state().active_sequence);
  if let Err(e) = service.sync_and_reindex().await {
    warn!(error = %e, "startup catalog sync failed");
  } else if let Ok(g) = GenerationStore::open(&service.cache_base_dir)
    && g.state().active_sequence > seq_before
    && !g.state().last_known_good_confirmed
  {
    last_promoted_at = Some(Instant::now());
  }

  loop {
    tokio::time::sleep(interval).await;
    run_once_with_soak(&mut last_promoted_at);
    let seq_before = GenerationStore::open(&service.cache_base_dir)
      .ok()
      .map_or(0, |g| g.state().active_sequence);
    if let Err(e) = service.sync_and_reindex().await {
      warn!(error = %e, "periodic catalog sync failed");
    } else if let Ok(g) = GenerationStore::open(&service.cache_base_dir)
      && g.state().active_sequence > seq_before
      && !g.state().last_known_good_confirmed
    {
      last_promoted_at = Some(Instant::now());
    }
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use ed25519_dalek::{Signer, SigningKey};
  use rand::rngs::OsRng;
  use sha2::{Digest, Sha256};
  use std::sync::Arc;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;

  fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
  }

  fn sha256_hex(data: &[u8]) -> String {
    let d = Sha256::digest(data);
    d.iter().map(|b| format!("{b:02x}")).collect()
  }

  /// A full, signature-bearing JFX package. The package carries a
  /// `network`/`dns` problem signature so it is discoverable after indexing.
  ///
  /// The `content_hash` is recomputed from the package body (canonical RFC 8785
  /// form, sans `signatures`) via the shared `recompute_content_hash`, so the
  /// gate's content_hash↔body binding accepts it. The platform signature is
  /// then Ed25519 over that real hash.
  fn signed_package(signing_key: &SigningKey) -> String {
    let body = serde_json::json!({
      "jfx_version": "1.0",
      "package_id": "com.generic.dns-cache.flush",
      "version": "1.0.0",
      "metadata": {
        "name": "Flush DNS Cache",
        "description": "Flushes the DNS resolver cache so websites resolve again",
        "category": "network",
        "platform": ["macos"],
        "tags": ["dns", "flush", "connectivity"]
      },
      "diagnostics": { "detection_rules": ["CHECK_DNS resolves 'www.google.com' == false"] },
      "execution": { "steps": [] },
      "rollback": { "steps": [] }
    });
    let content_hash = justfixit_jfx::recompute_content_hash(&body)
      .expect("recompute content hash for test fixture");
    let sig = hex(&signing_key.sign(content_hash.as_bytes()).to_bytes());

    let mut full = body;
    full.as_object_mut().unwrap().insert(
      "signatures".to_string(),
      serde_json::json!({
        "platform": { "signer": "justfixit.ai", "signature": sig, "certificate": "cert" },
        "content_hash": content_hash
      }),
    );
    serde_json::to_string(&full).expect("serialize signed test package")
  }

  /// Minimal in-test HTTP/1.1 server. Serves `catalog.json` and one package
  /// file. Returns the bound base URL. No external mock crate — a real socket
  /// the real reqwest client in `CatalogSync` connects to.
  async fn spawn_mock_server(
    catalog: String,
    package_path: String,
    package_body: Vec<u8>,
  ) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let catalog = Arc::new(catalog);
    let package_path = Arc::new(package_path);
    let package_body = Arc::new(package_body);

    tokio::spawn(async move {
      loop {
        let (mut stream, _) = match listener.accept().await {
          Ok(c) => c,
          Err(_) => break,
        };
        let catalog = Arc::clone(&catalog);
        let package_path = Arc::clone(&package_path);
        let package_body = Arc::clone(&package_body);
        tokio::spawn(async move {
          let mut buf = [0u8; 4096];
          let n = stream.read(&mut buf).await.unwrap_or(0);
          let req = String::from_utf8_lossy(&buf[..n]);
          let first = req.lines().next().unwrap_or("");
          // "GET /path HTTP/1.1"
          let path = first.split_whitespace().nth(1).unwrap_or("/");
          let is_head = first.starts_with("HEAD");

          let (status, body): (&str, Vec<u8>) = if path.ends_with("/catalog.json") {
            ("200 OK", catalog.as_bytes().to_vec())
          } else if path.ends_with(package_path.as_str()) {
            ("200 OK", package_body.as_ref().clone())
          } else {
            ("404 Not Found", b"not found".to_vec())
          };

          let headers = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n",
            body.len()
          );
          let _ = stream.write_all(headers.as_bytes()).await;
          if !is_head {
            let _ = stream.write_all(&body).await;
          }
          let _ = stream.flush().await;
        });
      }
    });

    format!("http://{addr}")
  }

  /// Build a catalog.json that advertises one package version whose hash is the
  /// SHA-256 of `package_body` (matching what sync.rs::download_package checks).
  fn catalog_json(package_body: &[u8]) -> String {
    let hash = format!("sha256:{}", sha256_hex(package_body));
    format!(
      r#"{{
        "version": 1,
        "updated_at": "2026-06-06T00:00:00Z",
        "packages": {{
          "com.generic.dns-cache.flush": {{
            "latest": "1.0.0",
            "tier": 1,
            "versions": {{
              "1.0.0": {{
                "hash": "{hash}",
                "size_kb": 1,
                "platforms": ["macos"],
                "min_agent": "0.1.0"
              }}
            }}
          }}
        }}
      }}"#
    )
  }

  #[tokio::test]
  async fn sync_pulls_verifies_caches_and_indexes_a_signed_package() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let pubkey_hex = hex(&signing_key.verifying_key().to_bytes());

    let pkg = signed_package(&signing_key);
    let pkg_body = pkg.into_bytes();
    let catalog = catalog_json(&pkg_body);

    let base = spawn_mock_server(
      catalog,
      "/packages/com.generic.dns-cache.flush/1.0.0.jfx".to_string(),
      pkg_body.clone(),
    )
    .await;

    let dir = tempfile::tempdir().unwrap();
    let index_path = dir.path().join("jfx-index.db");

    let service = SyncService::new(dir.path(), &index_path, &base, Some(pubkey_hex));
    let report = service
      .sync_and_reindex()
      .await
      .expect("sync should succeed");

    // The signed package landed in the cache.
    assert_eq!(
      report.packages_added,
      vec!["com.generic.dns-cache.flush".to_string()],
      "the signed package must be reported as added"
    );

    let cache = PackageCache::new(dir.path()).unwrap();
    let cached = cache.list_cached().unwrap();
    assert!(
      cached
        .iter()
        .any(|(id, v)| id == "com.generic.dns-cache.flush" && v == "1.0.0"),
      "package must be cached on disk; got {cached:?}"
    );

    // It got indexed and is discoverable via the JFX problem-signature index.
    use justfixit_rag::CorpusBuilder;
    use justfixit_rag::fts::{FtsSearcher, SearchQuery};
    use justfixit_rag::types::DocType;
    let corpus = CorpusBuilder::open(&index_path).unwrap();
    let searcher = FtsSearcher::new(corpus.connection());
    let query = SearchQuery {
      query: "DNS flush".into(),
      doc_types: Some(vec![DocType::Signature]),
      platform: None,
      arch: None,
      os_version: None,
      limit: 5,
    };
    let results = searcher.search(&query).unwrap();
    assert!(
      results.iter().any(|r| {
        r.metadata.get("fix_package_id").and_then(|v| v.as_str())
          == Some("com.generic.dns-cache.flush")
      }),
      "synced package must be discoverable in the JFX index; got {results:?}"
    );
  }

  #[tokio::test]
  async fn sync_rejects_invalid_signature_fail_closed() {
    // Sign with one key but verify against a DIFFERENT key → signature invalid.
    let signing_key = SigningKey::generate(&mut OsRng);
    let other_key = SigningKey::generate(&mut OsRng);
    let wrong_pubkey_hex = hex(&other_key.verifying_key().to_bytes());

    let pkg = signed_package(&signing_key);
    let pkg_body = pkg.into_bytes();
    let catalog = catalog_json(&pkg_body);

    let base = spawn_mock_server(
      catalog,
      "/packages/com.generic.dns-cache.flush/1.0.0.jfx".to_string(),
      pkg_body.clone(),
    )
    .await;

    let dir = tempfile::tempdir().unwrap();
    let index_path = dir.path().join("jfx-index.db");

    let service = SyncService::new(dir.path(), &index_path, &base, Some(wrong_pubkey_hex));
    let report = service
      .sync_and_reindex()
      .await
      .expect("sync returns Ok even when rejecting");

    assert!(
      report.packages_added.is_empty() && report.packages_updated.is_empty(),
      "invalid-signature package must NOT be added; got {report:?}"
    );

    // Nothing cached (fail-closed before caching).
    let cache = PackageCache::new(dir.path()).unwrap();
    assert!(
      cache.list_cached().unwrap().is_empty(),
      "rejected package must not be cached"
    );
    // A rejected package is a failed sync: the ETag must not be saved, or
    // the next poll would 304 and never retry.
    assert!(!dir.path().join("cache/catalog.etag").exists());
  }

  // ── QA 0.1.3 blocker 1: ETag + "already cached" regressions ──────────────

  struct Mock {
    catalog: String,
    package_path: String,
    package_body: Vec<u8>,
    package_available: bool,
    package_gets: usize,
    catalog_gets: usize,
  }

  /// Like `spawn_mock_server`, but honours `If-None-Match` on the catalog
  /// (304 for the current ETag, as the real CDN does), can 404 the package on
  /// demand, and counts requests.
  async fn spawn_conditional_server(state: Arc<std::sync::Mutex<Mock>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
      while let Ok((mut stream, _)) = listener.accept().await {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
          let mut buf = [0u8; 4096];
          let n = stream.read(&mut buf).await.unwrap_or(0);
          let req = String::from_utf8_lossy(&buf[..n]).to_string();
          let first = req.lines().next().unwrap_or("").to_string();
          let path = first.split_whitespace().nth(1).unwrap_or("/").to_string();
          let is_head = first.starts_with("HEAD");
          let inm = req.lines().find_map(|l| {
            l.to_ascii_lowercase()
              .starts_with("if-none-match:")
              .then(|| l[14..].trim().to_string())
          });
          let (status, body): (&str, Vec<u8>) = {
            let mut st = state.lock().unwrap();
            if path.ends_with("/catalog.json") {
              if inm.as_deref() == Some("\"v1\"") {
                ("304 Not Modified", Vec::new())
              } else {
                if !is_head {
                  st.catalog_gets += 1;
                }
                ("200 OK", st.catalog.as_bytes().to_vec())
              }
            } else if path.ends_with(st.package_path.as_str()) {
              st.package_gets += 1;
              if st.package_available {
                ("200 OK", st.package_body.clone())
              } else {
                ("404 Not Found", b"Not found".to_vec())
              }
            } else {
              ("404 Not Found", b"Not found".to_vec())
            }
          };
          let headers = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n",
            body.len()
          );
          let _ = stream.write_all(headers.as_bytes()).await;
          if !is_head {
            let _ = stream.write_all(&body).await;
          }
          let _ = stream.flush().await;
        });
      }
    });
    format!("http://{addr}")
  }

  fn mock_state(pkg_body: &[u8], available: bool) -> Arc<std::sync::Mutex<Mock>> {
    Arc::new(std::sync::Mutex::new(Mock {
      catalog: catalog_json(pkg_body),
      package_path: "/packages/com.generic.dns-cache.flush/1.0.0.jfx".to_string(),
      package_body: pkg_body.to_vec(),
      package_available: available,
      package_gets: 0,
      catalog_gets: 0,
    }))
  }

  /// 1c: every package 404s → no ETag saved; once the package is published
  /// the next poll re-downloads the catalog and picks it up; after that the
  /// poll is a cheap 304.
  #[tokio::test]
  async fn failed_package_download_does_not_save_etag_and_next_poll_retries() {
    let key = SigningKey::generate(&mut OsRng);
    let pk = hex(&key.verifying_key().to_bytes());
    let pkg_body = signed_package(&key).into_bytes();
    let state = mock_state(&pkg_body, false);
    let base = spawn_conditional_server(Arc::clone(&state)).await;
    let dir = tempfile::tempdir().unwrap();
    let index_path = dir.path().join("jfx-index.db");
    let etag_file = dir.path().join("cache/catalog.etag");
    let service = SyncService::new(dir.path(), &index_path, &base, Some(pk));

    let r1 = service.sync_and_reindex().await.unwrap();
    assert!(r1.packages_added.is_empty());
    assert!(
      !etag_file.exists(),
      "ETag must not be saved when a package failed"
    );

    state.lock().unwrap().package_available = true;
    let r2 = service.sync_and_reindex().await.unwrap();
    assert_eq!(
      r2.packages_added,
      vec!["com.generic.dns-cache.flush".to_string()]
    );
    assert_eq!(std::fs::read_to_string(&etag_file).unwrap(), "\"v1\"");
    assert!(
      std::fs::metadata(&index_path).unwrap().len() > 0,
      "index must be built"
    );

    let gets_before = state.lock().unwrap().package_gets;
    let catalog_gets_before = state.lock().unwrap().catalog_gets;
    let r3 = service.sync_and_reindex().await.unwrap();
    assert!(r3.packages_added.is_empty() && r3.packages_updated.is_empty());
    assert_eq!(
      state.lock().unwrap().package_gets,
      gets_before,
      "304 → no package requests"
    );
    assert_eq!(
      state.lock().unwrap().catalog_gets,
      catalog_gets_before,
      "304 → no catalog GET"
    );
  }

  /// 1a (agent half): the desktop bootstrap writes the CDN catalog to
  /// `cache/catalog.json` before the agent's first sync. That must not make
  /// packages look already-cached.
  #[tokio::test]
  async fn bootstrap_catalog_in_cache_does_not_suppress_downloads() {
    let key = SigningKey::generate(&mut OsRng);
    let pk = hex(&key.verifying_key().to_bytes());
    let pkg_body = signed_package(&key).into_bytes();
    let state = mock_state(&pkg_body, true);
    let base = spawn_conditional_server(Arc::clone(&state)).await;
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("cache")).unwrap();
    std::fs::write(
      dir.path().join("cache/catalog.json"),
      catalog_json(&pkg_body),
    )
    .unwrap();
    let index_path = dir.path().join("jfx-index.db");

    let service = SyncService::new(dir.path(), &index_path, &base, Some(pk));
    let r = service.sync_and_reindex().await.unwrap();
    assert_eq!(
      r.packages_added,
      vec!["com.generic.dns-cache.flush".to_string()]
    );
    let cache = PackageCache::new(dir.path()).unwrap();
    assert_eq!(cache.list_cached().unwrap().len(), 1);
  }

  /// A cached file whose bytes no longer match the catalog hash (package
  /// re-signed under the same version) is fetched again and reported updated.
  #[tokio::test]
  async fn stale_cached_bytes_are_refetched() {
    let key = SigningKey::generate(&mut OsRng);
    let pk = hex(&key.verifying_key().to_bytes());
    let pkg_body = signed_package(&key).into_bytes();
    let state = mock_state(&pkg_body, true);
    let base = spawn_conditional_server(Arc::clone(&state)).await;
    let dir = tempfile::tempdir().unwrap();
    let index_path = dir.path().join("jfx-index.db");
    let cache = PackageCache::new(dir.path()).unwrap();
    let path = cache
      .package_path("com.generic.dns-cache.flush", "1.0.0", 1)
      .unwrap();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, b"old demo-signed bytes").unwrap();

    let service = SyncService::new(dir.path(), &index_path, &base, Some(pk));
    let r = service.sync_and_reindex().await.unwrap();
    assert_eq!(
      r.packages_updated,
      vec!["com.generic.dns-cache.flush".to_string()]
    );
    assert_eq!(std::fs::read(&path).unwrap(), pkg_body);
  }

  #[tokio::test]
  async fn sync_fails_closed_without_trusted_key() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let pkg = signed_package(&signing_key);
    let pkg_body = pkg.into_bytes();
    let catalog = catalog_json(&pkg_body);

    let base = spawn_mock_server(
      catalog,
      "/packages/com.generic.dns-cache.flush/1.0.0.jfx".to_string(),
      pkg_body.clone(),
    )
    .await;

    let dir = tempfile::tempdir().unwrap();
    let index_path = dir.path().join("jfx-index.db");

    // No trusted key → nothing can be trusted.
    let service = SyncService::new(dir.path(), &index_path, &base, None);
    let report = service.sync_and_reindex().await.expect("sync returns Ok");

    assert!(
      report.packages_added.is_empty(),
      "must cache nothing without a trusted key"
    );
    let cache = PackageCache::new(dir.path()).unwrap();
    assert!(cache.list_cached().unwrap().is_empty());
  }

  #[tokio::test]
  async fn offline_sync_is_graceful() {
    let dir = tempfile::tempdir().unwrap();
    let index_path = dir.path().join("jfx-index.db");
    // Connection-refused address.
    let service = SyncService::new(
      dir.path(),
      &index_path,
      "http://127.0.0.1:1",
      Some("ab".repeat(32)),
    );
    let report = service
      .sync_and_reindex()
      .await
      .expect("offline sync must be graceful");
    assert!(report.packages_added.is_empty());
  }

  #[test]
  fn verify_signature_rejects_package_id_or_version_mismatch() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let pubkey_hex = hex(&signing_key.verifying_key().to_bytes());
    let pkg_bytes = signed_package(&signing_key).into_bytes();

    let dir = tempfile::tempdir().unwrap();
    let index_path = dir.path().join("jfx-index.db");
    let service = SyncService::new(
      dir.path(),
      &index_path,
      "http://127.0.0.1:1",
      Some(pubkey_hex),
    );

    // Exact match passes
    assert!(
      service
        .verify_signature("com.generic.dns-cache.flush", "1.0.0", &pkg_bytes)
        .is_ok()
    );
    // Swapped package_id or version must fail closed (#196)
    assert!(
      service
        .verify_signature("com.generic.other.fix", "1.0.0", &pkg_bytes)
        .is_err()
    );
    assert!(
      service
        .verify_signature("com.generic.dns-cache.flush", "2.0.0", &pkg_bytes)
        .is_err()
    );
  }

  #[tokio::test]
  async fn sync_304_rebuilds_deleted_index_from_cached_packages() {
    let key = SigningKey::generate(&mut OsRng);
    let pk = hex(&key.verifying_key().to_bytes());
    let pkg_body = signed_package(&key).into_bytes();
    let state = mock_state(&pkg_body, true);
    let base = spawn_conditional_server(Arc::clone(&state)).await;
    let dir = tempfile::tempdir().unwrap();
    let index_path = dir.path().join("jfx-index.db");
    let service = SyncService::new(dir.path(), &index_path, &base, Some(pk));

    // Initial sync caches the package, builds the index, and saves the ETag.
    let r1 = service.sync_and_reindex().await.unwrap();
    assert_eq!(r1.packages_added, vec!["com.generic.dns-cache.flush"]);
    assert!(index_path.exists());

    // Delete jfx-index.db while keeping the cached .jfx + ETag intact.
    std::fs::remove_file(&index_path).unwrap();
    assert!(!index_path.exists());

    // Second sync gets HTTP 304 Not Modified on catalog.json, yet MUST still
    // rebuild jfx-index.db from the local package cache.
    let r2 = service.sync_and_reindex().await.unwrap();
    assert!(r2.packages_added.is_empty());
    assert!(
      index_path.exists(),
      "deleted jfx-index.db must be rebuilt on HTTP 304"
    );
    use justfixit_rag::CorpusBuilder;
    use justfixit_rag::fts::{FtsSearcher, SearchQuery};
    use justfixit_rag::types::DocType;
    let corpus = CorpusBuilder::open(&index_path).unwrap();
    let searcher = FtsSearcher::new(corpus.connection());
    let results = searcher
      .search(&SearchQuery {
        query: "DNS flush".into(),
        doc_types: Some(vec![DocType::Signature]),
        platform: None,
        arch: None,
        os_version: None,
        limit: 5,
      })
      .unwrap();
    assert!(
      results.iter().any(|r| {
        r.metadata.get("fix_package_id").and_then(|v| v.as_str())
          == Some("com.generic.dns-cache.flush")
      }),
      "rebuilt index must contain cached packages; got {results:?}"
    );
    assert_eq!(
      state.lock().unwrap().catalog_gets,
      1,
      "catalog should not have been re-downloaded (HTTP 304)"
    );
  }

  // ── ADR-018 end-to-end catalog resilience tests ──────────────

  fn sign_catalog_hex(key: &SigningKey, catalog_json: &str) -> Vec<u8> {
    let mut payload =
      Vec::with_capacity(super::super::catalog::CATALOG_SIG_DOMAIN.len() + catalog_json.len());
    payload.extend_from_slice(super::super::catalog::CATALOG_SIG_DOMAIN);
    payload.extend_from_slice(catalog_json.as_bytes());
    format!("{}\n", hex(&key.sign(&payload).to_bytes())).into_bytes()
  }

  fn sign_sigpack_hex(key: &SigningKey, gz_bytes: &[u8]) -> Vec<u8> {
    let mut payload =
      Vec::with_capacity(super::super::resilience::SIGPACK_SIG_DOMAIN.len() + gz_bytes.len());
    payload.extend_from_slice(super::super::resilience::SIGPACK_SIG_DOMAIN);
    payload.extend_from_slice(gz_bytes);
    format!("{}\n", hex(&key.sign(&payload).to_bytes())).into_bytes()
  }

  async fn spawn_signed_catalog_server(
    catalog: String,
    catalog_sig: Option<Vec<u8>>,
    etag: String,
    package_path: String,
    package_body: Vec<u8>,
  ) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let catalog = Arc::new(catalog);
    let catalog_sig = Arc::new(catalog_sig);
    let etag = Arc::new(etag);
    let package_path = Arc::new(package_path);
    let package_body = Arc::new(package_body);

    tokio::spawn(async move {
      while let Ok((mut stream, _)) = listener.accept().await {
        let catalog = Arc::clone(&catalog);
        let catalog_sig = Arc::clone(&catalog_sig);
        let etag = Arc::clone(&etag);
        let package_path = Arc::clone(&package_path);
        let package_body = Arc::clone(&package_body);
        tokio::spawn(async move {
          let mut buf = [0u8; 4096];
          let n = stream.read(&mut buf).await.unwrap_or(0);
          let req = String::from_utf8_lossy(&buf[..n]);
          let first = req.lines().next().unwrap_or("");
          let path = first.split_whitespace().nth(1).unwrap_or("/");
          let is_head = first.starts_with("HEAD");

          let (status, body): (&str, Vec<u8>) = if path.ends_with("/catalog.json") {
            ("200 OK", catalog.as_bytes().to_vec())
          } else if path.ends_with("/catalog.json.sig") {
            match catalog_sig.as_ref() {
              Some(sig) => ("200 OK", sig.clone()),
              None => ("404 Not Found", b"not found".to_vec()),
            }
          } else if path.ends_with(package_path.as_str()) {
            ("200 OK", package_body.as_ref().clone())
          } else {
            ("404 Not Found", b"not found".to_vec())
          };

          let headers = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nETag: \"{}\"\r\nConnection: close\r\n\r\n",
            body.len(),
            etag.as_str()
          );
          let _ = stream.write_all(headers.as_bytes()).await;
          if !is_head {
            let _ = stream.write_all(&body).await;
          }
          let _ = stream.flush().await;
        });
      }
    });

    format!("http://{addr}")
  }

  #[tokio::test]
  async fn adr018_signed_catalog_required_and_key_rotation_verified() {
    let primary_key = SigningKey::generate(&mut OsRng);
    let rotated_key = SigningKey::generate(&mut OsRng);
    let pk_primary = hex(&primary_key.verifying_key().to_bytes());
    let pk_rotated = hex(&rotated_key.verifying_key().to_bytes());

    let pkg_body = signed_package(&rotated_key).into_bytes();
    let hash = format!("sha256:{}", sha256_hex(&pkg_body));
    let catalog = serde_json::json!({
      "version": 1,
      "sequence": 100,
      "updated_at": "2026-12-05T00:00:00Z",
      "expires_at": "2099-01-01T00:00:00Z",
      "rollout": { "ring": "production", "percentage": 100 },
      "packages": {
        "com.generic.dns-cache.flush": {
          "latest": "1.0.0",
          "tier": 1,
          "versions": {
            "1.0.0": { "hash": hash, "size_kb": 1, "platforms": ["macos"], "min_agent": "0.1.0" }
          }
        }
      }
    })
    .to_string();

    // 1. Missing signature fails closed when require_signed_catalog(true)
    let unsigned_base = spawn_signed_catalog_server(
      catalog.clone(),
      None,
      "v100".into(),
      "/packages/com.generic.dns-cache.flush/1.0.0.jfx".into(),
      pkg_body.clone(),
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let index_path = dir.path().join("jfx-index.db");
    let svc_strict = SyncService::new(
      dir.path(),
      &index_path,
      &unsigned_base,
      Some(pk_primary.clone()),
    )
    .with_require_signed_catalog(true);
    let r_missing = svc_strict.sync_and_reindex().await.unwrap();
    assert_eq!(
      r_missing.skipped_reason.as_deref(),
      Some("missing_catalog_signature")
    );
    assert!(r_missing.packages_added.is_empty());

    // 2. Tampered signature fails closed even when require_signed_catalog(false)
    let bad_sig_base = spawn_signed_catalog_server(
      catalog.clone(),
      Some(vec![0u8; 64]),
      "v100".into(),
      "/packages/com.generic.dns-cache.flush/1.0.0.jfx".into(),
      pkg_body.clone(),
    )
    .await;
    let svc_bad = SyncService::new(
      dir.path(),
      &index_path,
      &bad_sig_base,
      Some(pk_primary.clone()),
    );
    let r_bad = svc_bad.sync_and_reindex().await.unwrap();
    assert_eq!(
      r_bad.skipped_reason.as_deref(),
      Some("invalid_catalog_signature")
    );
    assert!(r_bad.packages_added.is_empty());

    // 3. Raw-bytes signature without CATALOG_SIG_DOMAIN MUST fail closed
    let raw_sig_hex = format!(
      "{}\n",
      hex(&rotated_key.sign(catalog.as_bytes()).to_bytes())
    );
    let raw_sig_base = spawn_signed_catalog_server(
      catalog.clone(),
      Some(raw_sig_hex.into_bytes()),
      "v100-raw".into(),
      "/packages/com.generic.dns-cache.flush/1.0.0.jfx".into(),
      pkg_body.clone(),
    )
    .await;
    let svc_raw_sig = SyncService::new(
      dir.path(),
      &index_path,
      &raw_sig_base,
      Some(pk_primary.clone()),
    )
    .with_additional_pubkeys(vec![pk_rotated.clone()])
    .with_require_signed_catalog(true);
    let r_raw = svc_raw_sig.sync_and_reindex().await.unwrap();
    assert_eq!(
      r_raw.skipped_reason.as_deref(),
      Some("invalid_catalog_signature")
    );
    assert!(r_raw.packages_added.is_empty());

    // 4. Valid rotated-key domain-separated signature succeeds and promotes A/B generation slot
    let sig_hex = sign_catalog_hex(&rotated_key, &catalog);
    let signed_base = spawn_signed_catalog_server(
      catalog,
      Some(sig_hex),
      "v100".into(),
      "/packages/com.generic.dns-cache.flush/1.0.0.jfx".into(),
      pkg_body,
    )
    .await;
    let svc_ok = SyncService::new(dir.path(), &index_path, &signed_base, Some(pk_primary))
      .with_additional_pubkeys(vec![pk_rotated])
      .with_require_signed_catalog(true);
    let r_ok = svc_ok.sync_and_reindex().await.unwrap();
    assert_eq!(r_ok.packages_added, vec!["com.generic.dns-cache.flush"]);
    assert!(r_ok.skipped_reason.is_none());

    let gen_store = GenerationStore::open(dir.path()).unwrap();
    assert_eq!(gen_store.state().active_sequence, 100);
  }

  #[tokio::test]
  async fn adr018_rollout_ring_rollback_and_kill_switch_purge() {
    let key = SigningKey::generate(&mut OsRng);
    let pk = hex(&key.verifying_key().to_bytes());
    let pkg_body = signed_package(&key).into_bytes();
    let hash = format!("sha256:{}", sha256_hex(&pkg_body));

    let dir = tempfile::tempdir().unwrap();
    let index_path = dir.path().join("jfx-index.db");

    // 1. Canary catalog is rejected by Production device
    let canary_cat = serde_json::json!({
      "version": 1,
      "sequence": 200,
      "updated_at": "2026-12-05T00:00:00Z",
      "expires_at": "2099-01-01T00:00:00Z",
      "rollout": { "ring": "canary", "percentage": 100 },
      "packages": {
        "com.generic.dns-cache.flush": {
          "latest": "1.0.0",
          "tier": 1,
          "versions": { "1.0.0": { "hash": hash, "size_kb": 1, "platforms": ["macos"], "min_agent": "0.1.0" } }
        }
      }
    })
    .to_string();
    let canary_sig = sign_catalog_hex(&key, &canary_cat);
    let canary_base = spawn_signed_catalog_server(
      canary_cat,
      Some(canary_sig),
      "v200".into(),
      "/packages/com.generic.dns-cache.flush/1.0.0.jfx".into(),
      pkg_body.clone(),
    )
    .await;

    let prod_svc = SyncService::new(dir.path(), &index_path, &canary_base, Some(pk.clone()))
      .with_require_signed_catalog(true)
      .with_rollout_ring(RolloutRing::Production);
    let r_canary = prod_svc.sync_and_reindex().await.unwrap();
    assert_eq!(
      r_canary.skipped_reason.as_deref(),
      Some("rollout_ineligible")
    );
    assert!(r_canary.packages_added.is_empty());

    // 2. Production catalog (seq 200) installs the package
    let prod_cat = serde_json::json!({
      "version": 1,
      "sequence": 200,
      "updated_at": "2026-12-05T00:00:00Z",
      "expires_at": "2099-01-01T00:00:00Z",
      "rollout": { "ring": "production", "percentage": 100 },
      "packages": {
        "com.generic.dns-cache.flush": {
          "latest": "1.0.0",
          "tier": 1,
          "versions": { "1.0.0": { "hash": hash, "size_kb": 1, "platforms": ["macos"], "min_agent": "0.1.0" } }
        }
      }
    })
    .to_string();
    let prod_sig = sign_catalog_hex(&key, &prod_cat);
    let prod_base = spawn_signed_catalog_server(
      prod_cat,
      Some(prod_sig),
      "v200".into(),
      "/packages/com.generic.dns-cache.flush/1.0.0.jfx".into(),
      pkg_body.clone(),
    )
    .await;
    let svc2 = SyncService::new(dir.path(), &index_path, &prod_base, Some(pk.clone()))
      .with_require_signed_catalog(true);
    let r_install = svc2.sync_and_reindex().await.unwrap();
    assert_eq!(
      r_install.packages_added,
      vec!["com.generic.dns-cache.flush"]
    );

    // 3. Rollback attempt (seq 150 < active 200) is rejected
    let old_cat = serde_json::json!({
      "version": 1,
      "sequence": 150,
      "updated_at": "2026-12-01T00:00:00Z",
      "expires_at": "2099-01-01T00:00:00Z",
      "packages": {}
    })
    .to_string();
    let old_sig = sign_catalog_hex(&key, &old_cat);
    let old_base = spawn_signed_catalog_server(
      old_cat,
      Some(old_sig),
      "v150".into(),
      "/packages/none".into(),
      Vec::new(),
    )
    .await;
    let svc_rollback = SyncService::new(dir.path(), &index_path, &old_base, Some(pk.clone()))
      .with_require_signed_catalog(true);
    let r_rollback = svc_rollback.sync_and_reindex().await.unwrap();
    assert!(
      r_rollback
        .skipped_reason
        .as_deref()
        .is_some_and(|s| s.contains("rollback rejected")),
      "expected rollback rejection, got {:?}",
      r_rollback.skipped_reason
    );

    // 4. Signed kill switch (seq 201) halts auto-fixes AND purges cached package
    let ks_cat = serde_json::json!({
      "version": 1,
      "sequence": 201,
      "updated_at": "2026-12-05T01:00:00Z",
      "expires_at": "2099-01-01T00:00:00Z",
      "kill_switch": {
        "halt_all_auto_fixes": true,
        "halt_catalog_sync": true,
        "revoked_packages": [
          { "package_id": "com.generic.dns-cache.flush", "versions": ["1.0.0"], "reason": "emergency recall" }
        ]
      },
      "packages": {}
    })
    .to_string();
    let ks_sig = sign_catalog_hex(&key, &ks_cat);
    let ks_base = spawn_signed_catalog_server(
      ks_cat,
      Some(ks_sig),
      "v201".into(),
      "/packages/none".into(),
      Vec::new(),
    )
    .await;
    let svc_ks = SyncService::new(dir.path(), &index_path, &ks_base, Some(pk))
      .with_require_signed_catalog(true);
    let r_ks = svc_ks.sync_and_reindex().await.unwrap();
    assert_eq!(r_ks.packages_revoked, vec!["com.generic.dns-cache.flush"]);
    assert_eq!(
      r_ks.skipped_reason.as_deref(),
      Some("kill_switch_halt_sync")
    );
    assert!(svc_ks.is_auto_fix_halted());

    let cache = PackageCache::new(dir.path()).unwrap();
    assert!(
      cache.list_cached().unwrap().is_empty(),
      "revoked package must be purged from legacy cache"
    );
    let active_cache = PackageCache::open_active(dir.path()).unwrap();
    assert!(
      active_cache.list_cached().unwrap().is_empty(),
      "revoked package must be purged from active A/B generation slot"
    );

    // 5. P0-2: Replaying the older signed seq 200 catalog MUST be rejected so
    //    it cannot erase the seq 201 kill switch or reinstall the revoked pkg!
    let r_replay = svc2.sync_and_reindex().await.unwrap();
    assert!(
      r_replay
        .skipped_reason
        .as_deref()
        .is_some_and(|s| s.contains("rollback rejected")),
      "replaying seq 200 after seq 201 halt_catalog_sync must be rejected; got {:?}",
      r_replay.skipped_reason
    );
    assert!(svc_ks.is_auto_fix_halted());
    assert!(
      PackageCache::new(dir.path())
        .unwrap()
        .list_cached()
        .unwrap()
        .is_empty()
    );
  }

  #[tokio::test]
  async fn adr018_unsigned_catalog_cannot_clear_kill_switch_or_advance_sequence_and_corrupt_state_fails_closed()
   {
    let key = SigningKey::generate(&mut OsRng);
    let pk = hex(&key.verifying_key().to_bytes());
    let dir = tempfile::tempdir().unwrap();
    let index_path = dir.path().join("jfx-index.db");
    let cache_dir = dir.path().join("cache");
    std::fs::create_dir_all(&cache_dir).unwrap();

    // Pre-seed a verified kill switch
    let active_ks = crate::cache::KillSwitch {
      halt_all_auto_fixes: true,
      halt_catalog_sync: false,
      revoked_packages: vec![],
      revoked_signature_packs: vec![],
    };
    save_kill_switch(&cache_dir, &active_ks).unwrap();

    // P0-1: An unsigned catalog (404 on .sig, require_signed_catalog=false)
    // claiming sequence u64::MAX and halt_all_auto_fixes=false MUST NOT clear
    // kill_switch.json or pin GenerationStore sequence!
    let malicious_unsigned = serde_json::json!({
      "version": 1,
      "sequence": u64::MAX,
      "updated_at": "2026-12-05T00:00:00Z",
      "kill_switch": { "halt_all_auto_fixes": false, "halt_catalog_sync": false },
      "packages": {}
    })
    .to_string();
    let base = spawn_signed_catalog_server(
      malicious_unsigned,
      None,
      "v-unsigned".into(),
      "/packages/none".into(),
      Vec::new(),
    )
    .await;

    let svc = SyncService::new(dir.path(), &index_path, &base, Some(pk.clone()));
    let _ = svc.sync_and_reindex().await.unwrap();

    assert!(
      svc.is_auto_fix_halted(),
      "unsigned catalog must NEVER clear a persisted kill switch"
    );
    let gen_store = GenerationStore::open(dir.path()).unwrap();
    assert_eq!(
      gen_store.anti_rollback_watermark(),
      0,
      "unsigned catalog must NEVER advance anti-rollback sequence"
    );

    // P1-A: Persisted halt_catalog_sync=true MUST also halt subsequent unsigned
    // catalog polls so an unsigned fallback cannot bypass a signed sync freeze.
    let halt_sync_ks = crate::cache::KillSwitch {
      halt_all_auto_fixes: false,
      halt_catalog_sync: true,
      revoked_packages: vec![],
      revoked_signature_packs: vec![],
    };
    save_kill_switch(&cache_dir, &halt_sync_ks).unwrap();
    let pkg_bytes = signed_package(&key).into_bytes();
    let pkg_hash = format!("sha256:{}", sha256_hex(&pkg_bytes));
    let unsigned_with_pkg = serde_json::json!({
      "version": 1,
      "updated_at": "2026-12-05T00:00:00Z",
      "packages": {
        "com.generic.dns-cache.flush": {
          "latest": "1.0.0",
          "tier": 1,
          "versions": {
            "1.0.0": {
              "hash": pkg_hash,
              "size_kb": 1,
              "platforms": ["windows", "macos", "linux"],
              "arch": ["x64", "arm64"],
              "min_agent": "0.1.0"
            }
          }
        }
      }
    })
    .to_string();
    let halt_base = spawn_signed_catalog_server(
      unsigned_with_pkg,
      None,
      "v-unsigned-pkg".into(),
      "/packages/com.generic.dns-cache.flush/1.0.0.jfx".into(),
      pkg_bytes,
    )
    .await;
    let svc_halt = SyncService::new(dir.path(), &index_path, &halt_base, Some(pk.clone()));
    let _ = std::fs::remove_file(cache_dir.join("catalog.etag"));
    let r_halted = svc_halt.sync_and_reindex().await.unwrap();
    assert_eq!(
      r_halted.skipped_reason.as_deref(),
      Some("kill_switch_halt_sync"),
      "unsigned catalog poll must obey persisted signed halt_catalog_sync"
    );
    assert!(r_halted.packages_added.is_empty());

    // P0-3: Corrupt kill_switch.json makes is_auto_fix_halted() fail CLOSED (true)
    std::fs::write(cache_dir.join("kill_switch.json"), b"{corrupt").unwrap();
    assert!(svc.is_auto_fix_halted());

    // P1-2: Corrupt generations/state.json makes sync_and_reindex fail CLOSED
    let _ = std::fs::remove_file(cache_dir.join("catalog.etag"));
    std::fs::write(dir.path().join("generations/state.json"), b"{corrupt").unwrap();
    let r_corrupt = svc.sync_and_reindex().await.unwrap();
    assert_eq!(
      r_corrupt.skipped_reason.as_deref(),
      Some("generation_store_error")
    );
  }

  #[tokio::test]
  async fn adr018_require_signed_catalog_rejects_zero_sequence_and_missing_expires_at() {
    let key = SigningKey::generate(&mut OsRng);
    let pk = hex(&key.verifying_key().to_bytes());
    let dir = tempfile::tempdir().unwrap();
    let index_path = dir.path().join("jfx-index.db");

    // 1. sequence == 0 rejected fail-closed when require_signed_catalog(true)
    let zero_seq_cat = serde_json::json!({
      "version": 1,
      "sequence": 0,
      "updated_at": "2026-12-06T00:00:00Z",
      "expires_at": "2099-01-01T00:00:00Z",
      "packages": {}
    })
    .to_string();
    let zero_seq_sig = sign_catalog_hex(&key, &zero_seq_cat);
    let zero_seq_base = spawn_signed_catalog_server(
      zero_seq_cat,
      Some(zero_seq_sig),
      "v0".into(),
      "/packages/none".into(),
      Vec::new(),
    )
    .await;
    let svc_zero = SyncService::new(dir.path(), &index_path, &zero_seq_base, Some(pk.clone()))
      .with_require_signed_catalog(true);
    let r_zero = svc_zero.sync_and_reindex().await.unwrap();
    assert_eq!(
      r_zero.skipped_reason.as_deref(),
      Some("missing_catalog_sequence")
    );
    assert!(!dir.path().join("cache/catalog.etag").exists());
    assert!(!dir.path().join("cache/kill_switch.json").exists());

    // 2. Missing expires_at rejected fail-closed when require_signed_catalog(true)
    let no_exp_cat = serde_json::json!({
      "version": 1,
      "sequence": 42,
      "updated_at": "2026-12-06T00:00:00Z",
      "packages": {}
    })
    .to_string();
    let no_exp_sig = sign_catalog_hex(&key, &no_exp_cat);
    let no_exp_base = spawn_signed_catalog_server(
      no_exp_cat,
      Some(no_exp_sig),
      "v42".into(),
      "/packages/none".into(),
      Vec::new(),
    )
    .await;
    let svc_no_exp = SyncService::new(dir.path(), &index_path, &no_exp_base, Some(pk))
      .with_require_signed_catalog(true);
    let r_no_exp = svc_no_exp.sync_and_reindex().await.unwrap();
    assert_eq!(
      r_no_exp.skipped_reason.as_deref(),
      Some("missing_catalog_expiration")
    );
    assert!(!dir.path().join("cache/catalog.etag").exists());
    assert!(!dir.path().join("cache/kill_switch.json").exists());
  }

  #[tokio::test]
  async fn adr018_equal_sequence_replay_cannot_clear_persisted_kill_switch_while_newer_sequence_can()
   {
    let key = SigningKey::generate(&mut OsRng);
    let pk = hex(&key.verifying_key().to_bytes());
    let dir = tempfile::tempdir().unwrap();
    let index_path = dir.path().join("jfx-index.db");
    let cache_dir = dir.path().join("cache");

    // 1. Apply signed kill switch at sequence 500
    let ks_cat = serde_json::json!({
      "version": 1,
      "sequence": 500,
      "updated_at": "2026-12-06T00:00:00Z",
      "expires_at": "2099-01-01T00:00:00Z",
      "kill_switch": {
        "halt_all_auto_fixes": true,
        "halt_catalog_sync": true,
        "revoked_packages": [
          { "package_id": "com.acme.bad", "versions": ["1.0.0"], "reason": "recall" }
        ],
        "revoked_signature_packs": ["pack-bad"]
      },
      "packages": {}
    })
    .to_string();
    let ks_sig = sign_catalog_hex(&key, &ks_cat);
    let ks_base = spawn_signed_catalog_server(
      ks_cat,
      Some(ks_sig),
      "v500-ks".into(),
      "/packages/none".into(),
      Vec::new(),
    )
    .await;
    let svc_ks = SyncService::new(dir.path(), &index_path, &ks_base, Some(pk.clone()))
      .with_require_signed_catalog(true);
    let r_ks = svc_ks.sync_and_reindex().await.unwrap();
    assert_eq!(
      r_ks.skipped_reason.as_deref(),
      Some("kill_switch_halt_sync")
    );
    assert!(svc_ks.is_auto_fix_halted());

    // 2. Replay a DIFFERENT validly signed catalog at the SAME sequence 500 with
    // kill_switch cleared — MUST NOT clear persisted halts or revocations!
    let replay_same_seq = serde_json::json!({
      "version": 1,
      "sequence": 500,
      "updated_at": "2026-12-06T00:01:00Z",
      "expires_at": "2099-01-01T00:00:00Z",
      "kill_switch": {
        "halt_all_auto_fixes": false,
        "halt_catalog_sync": false,
        "revoked_packages": [
          { "package_id": "com.acme.extra", "versions": [], "reason": "additional recall" }
        ]
      },
      "packages": {}
    })
    .to_string();
    let replay_sig = sign_catalog_hex(&key, &replay_same_seq);
    let replay_base = spawn_signed_catalog_server(
      replay_same_seq,
      Some(replay_sig),
      "v500-replay".into(),
      "/packages/none".into(),
      Vec::new(),
    )
    .await;
    let svc_replay = SyncService::new(dir.path(), &index_path, &replay_base, Some(pk.clone()))
      .with_require_signed_catalog(true);
    let r_replay = svc_replay.sync_and_reindex().await.unwrap();
    assert_eq!(
      r_replay.skipped_reason.as_deref(),
      Some("kill_switch_halt_sync"),
      "equal-sequence catalog must preserve persisted halt_catalog_sync=true"
    );
    assert!(
      svc_replay.is_auto_fix_halted(),
      "equal-sequence catalog must NEVER clear persisted halt_all_auto_fixes=true"
    );
    let persisted = load_kill_switch(&cache_dir).unwrap();
    assert!(persisted.halt_all_auto_fixes);
    assert!(persisted.halt_catalog_sync);
    assert!(persisted.is_package_revoked("com.acme.bad", "1.0.0"));
    assert!(persisted.is_package_revoked("com.acme.extra", "2.0.0"));
    assert!(persisted.is_signature_pack_revoked("pack-bad"));

    // 3. A strictly newer signed catalog (sequence 501 > 500) CAN intentionally clear the halt
    let clear_cat = serde_json::json!({
      "version": 1,
      "sequence": 501,
      "updated_at": "2026-12-06T02:00:00Z",
      "expires_at": "2099-01-01T00:00:00Z",
      "kill_switch": {
        "halt_all_auto_fixes": false,
        "halt_catalog_sync": false,
        "revoked_packages": [],
        "revoked_signature_packs": []
      },
      "packages": {}
    })
    .to_string();
    let clear_sig = sign_catalog_hex(&key, &clear_cat);
    let clear_base = spawn_signed_catalog_server(
      clear_cat,
      Some(clear_sig),
      "v501-clear".into(),
      "/packages/none".into(),
      Vec::new(),
    )
    .await;
    let svc_clear = SyncService::new(dir.path(), &index_path, &clear_base, Some(pk))
      .with_require_signed_catalog(true);
    let r_clear = svc_clear.sync_and_reindex().await.unwrap();
    assert!(r_clear.skipped_reason.is_none());
    assert!(!svc_clear.is_auto_fix_halted());
    let persisted_after = load_kill_switch(&cache_dir).unwrap();
    assert!(!persisted_after.halt_all_auto_fixes);
    assert!(!persisted_after.halt_catalog_sync);
    assert!(persisted_after.revoked_packages.is_empty());
  }

  fn signed_package_custom(
    signing_key: &SigningKey,
    package_id: &str,
    version: &str,
    name: &str,
    description: &str,
    tags: &[&str],
  ) -> String {
    let body = serde_json::json!({
      "jfx_version": "1.0",
      "package_id": package_id,
      "version": version,
      "metadata": {
        "name": name,
        "description": description,
        "category": "network",
        "platform": ["windows", "macos", "linux"],
        "tags": tags
      },
      "diagnostics": { "detection_rules": ["CHECK_DNS resolves 'www.google.com' == false"] },
      "execution": { "steps": [] },
      "rollback": { "steps": [] }
    });
    let content_hash = justfixit_jfx::recompute_content_hash(&body)
      .expect("recompute content hash for custom test fixture");
    let sig = hex(&signing_key.sign(content_hash.as_bytes()).to_bytes());
    let mut full = body;
    full.as_object_mut().unwrap().insert(
      "signatures".to_string(),
      serde_json::json!({
        "platform": { "signer": "justfixit.ai", "signature": sig, "certificate": "cert" },
        "content_hash": content_hash
      }),
    );
    serde_json::to_string(&full).expect("serialize custom signed test package")
  }

  #[tokio::test]
  async fn adr018_phase2_ab_slot_staging_crash_loop_rollback_reverts_live_packages_and_fts_index() {
    let key = SigningKey::generate(&mut OsRng);
    let pk = hex(&key.verifying_key().to_bytes());
    let dir = tempfile::tempdir().unwrap();
    let index_path = dir.path().join("jfx-index.db");

    // Generation 100: Package A ("quantum_dns_alpha")
    let pkg_a = signed_package_custom(
      &key,
      "com.generic.dns-cache.flush",
      "1.0.0",
      "Quantum DNS Alpha",
      "Fixes quantum_dns_alpha resolution outage",
      &["quantum_dns_alpha", "dns"],
    )
    .into_bytes();
    let hash_a = format!("sha256:{}", sha256_hex(&pkg_a));
    let cat_100 = serde_json::json!({
      "version": 1,
      "sequence": 100,
      "updated_at": "2026-12-05T00:00:00Z",
      "expires_at": "2099-01-01T00:00:00Z",
      "packages": {
        "com.generic.dns-cache.flush": {
          "latest": "1.0.0",
          "tier": 1,
          "versions": {
            "1.0.0": {
              "hash": hash_a,
              "size_kb": 1,
              "platforms": ["windows", "macos", "linux"],
              "min_agent": "0.1.0"
            }
          }
        }
      }
    })
    .to_string();
    let sig_100 = sign_catalog_hex(&key, &cat_100);
    let base_100 = spawn_signed_catalog_server(
      cat_100,
      Some(sig_100),
      "v100".into(),
      "/packages/com.generic.dns-cache.flush/1.0.0.jfx".into(),
      pkg_a,
    )
    .await;

    let svc_100 = SyncService::new(dir.path(), &index_path, &base_100, Some(pk.clone()))
      .with_require_signed_catalog(true);
    let r_100 = svc_100.sync_and_reindex().await.unwrap();
    assert_eq!(r_100.packages_added, vec!["com.generic.dns-cache.flush"]);

    // Verify active slot B has package A and FTS5 index matches quantum_dns_alpha
    let active_100 = PackageCache::open_active(dir.path()).unwrap();
    assert!(
      active_100
        .load_by_id("com.generic.dns-cache.flush", None)
        .is_ok()
    );
    let idx_100 = resolve_active_index_path(dir.path()).unwrap();
    assert!(idx_100.starts_with(dir.path().join("generations").join("slot-b")));
    {
      let corpus = justfixit_rag::CorpusBuilder::open(&idx_100).unwrap();
      let fts = justfixit_rag::FtsSearcher::new(corpus.connection());
      let hits = fts
        .search(&justfixit_rag::SearchQuery {
          query: "quantum_dns_alpha".into(),
          limit: 5,
          ..Default::default()
        })
        .unwrap();
      assert!(!hits.is_empty());
      assert!(
        hits
          .iter()
          .all(|h| h.doc_id.contains("com.generic.dns-cache.flush"))
      );
    }

    // Generation 200 (poison): Package B ("nebula_winsock_beta")
    let pkg_b = signed_package_custom(
      &key,
      "com.generic.net.winsock-reset",
      "2.0.0",
      "Nebula Winsock Beta",
      "Fixes nebula_winsock_beta socket failure",
      &["nebula_winsock_beta", "winsock"],
    )
    .into_bytes();
    let hash_b = format!("sha256:{}", sha256_hex(&pkg_b));
    let cat_200 = serde_json::json!({
      "version": 1,
      "sequence": 200,
      "updated_at": "2026-12-05T01:00:00Z",
      "expires_at": "2099-01-01T00:00:00Z",
      "packages": {
        "com.generic.net.winsock-reset": {
          "latest": "2.0.0",
          "tier": 1,
          "versions": {
            "2.0.0": {
              "hash": hash_b,
              "size_kb": 1,
              "platforms": ["windows", "macos", "linux"],
              "min_agent": "0.1.0"
            }
          }
        }
      }
    })
    .to_string();
    let sig_200 = sign_catalog_hex(&key, &cat_200);
    let base_200 = spawn_signed_catalog_server(
      cat_200,
      Some(sig_200),
      "v200".into(),
      "/packages/com.generic.net.winsock-reset/2.0.0.jfx".into(),
      pkg_b,
    )
    .await;

    // Attempting to stage seq 200 BEFORE confirming seq 100 healthy MUST skip cleanly!
    let svc_200 = SyncService::new(dir.path(), &index_path, &base_200, Some(pk.clone()))
      .with_require_signed_catalog(true);
    let r_unconfirmed = svc_200.sync_and_reindex().await.unwrap();
    assert_eq!(
      r_unconfirmed.skipped_reason.as_deref(),
      Some("unconfirmed_active_generation")
    );

    // Boot watchdog + confirm healthy boot on seq 100 -> promotes seq 100 to confirmed LKG
    crate::agent::run_startup_watchdog(dir.path()).unwrap();
    crate::agent::confirm_startup_healthy(dir.path()).unwrap();

    // Now seq 200 stages into slot A and promotes cleanly!
    let r_200 = svc_200.sync_and_reindex().await.unwrap();
    assert_eq!(r_200.packages_added, vec!["com.generic.net.winsock-reset"]);
    let active_200 = PackageCache::open_active(dir.path()).unwrap();
    assert!(
      active_200
        .load_by_id("com.generic.net.winsock-reset", None)
        .is_ok()
    );
    assert!(
      active_200
        .load_by_id("com.generic.dns-cache.flush", None)
        .is_err()
    );
    let idx_200 = resolve_active_index_path(dir.path()).unwrap();
    assert!(idx_200.starts_with(dir.path().join("generations").join("slot-a")));
    {
      let corpus = justfixit_rag::CorpusBuilder::open(&idx_200).unwrap();
      let fts = justfixit_rag::FtsSearcher::new(corpus.connection());
      let beta_hits = fts
        .search(&justfixit_rag::SearchQuery {
          query: "nebula_winsock_beta".into(),
          limit: 5,
          ..Default::default()
        })
        .unwrap();
      assert!(!beta_hits.is_empty());
      assert!(
        beta_hits
          .iter()
          .all(|h| h.doc_id.contains("com.generic.net.winsock-reset"))
      );
      assert!(
        fts
          .search(&justfixit_rag::SearchQuery {
            query: "quantum_dns_alpha".into(),
            limit: 5,
            ..Default::default()
          })
          .unwrap()
          .is_empty()
      );
    }

    // Simulate 3 startup crashes on poison seq 200 (never reaching confirm_startup_healthy)
    assert!(matches!(
      crate::agent::run_startup_watchdog(dir.path()).unwrap(),
      crate::cache::StartupDecision::ContinueActive { sequence: 200, .. }
    ));
    assert!(matches!(
      crate::agent::run_startup_watchdog(dir.path()).unwrap(),
      crate::cache::StartupDecision::ContinueActive { sequence: 200, .. }
    ));
    assert!(matches!(
      crate::agent::run_startup_watchdog(dir.path()).unwrap(),
      crate::cache::StartupDecision::RolledBackToLkg {
        quarantined_sequence: 200,
        lkg_sequence: 100,
        ..
      }
    ));

    // Live active cache AND live FTS5 index immediately reverted to LKG seq 100 (Package A)!
    let active_after = PackageCache::open_active(dir.path()).unwrap();
    assert!(
      active_after
        .load_by_id("com.generic.dns-cache.flush", None)
        .is_ok()
    );
    assert!(
      active_after
        .load_by_id("com.generic.net.winsock-reset", None)
        .is_err()
    );
    let idx_after = resolve_active_index_path(dir.path()).unwrap();
    assert!(idx_after.starts_with(dir.path().join("generations").join("slot-b")));
    {
      let corpus = justfixit_rag::CorpusBuilder::open(&idx_after).unwrap();
      let fts = justfixit_rag::FtsSearcher::new(corpus.connection());
      let hits = fts
        .search(&justfixit_rag::SearchQuery {
          query: "quantum_dns_alpha".into(),
          limit: 5,
          ..Default::default()
        })
        .unwrap();
      assert!(!hits.is_empty());
      assert!(
        hits
          .iter()
          .all(|h| h.doc_id.contains("com.generic.dns-cache.flush"))
      );
      assert!(
        fts
          .search(&justfixit_rag::SearchQuery {
            query: "nebula_winsock_beta".into(),
            limit: 5,
            ..Default::default()
          })
          .unwrap()
          .is_empty()
      );
    }

    // Re-polling poison seq 200 is rejected as quarantined
    let _ = std::fs::remove_file(dir.path().join("cache").join("catalog.etag"));
    let r_quarantined = svc_200.sync_and_reindex().await.unwrap();
    assert!(
      r_quarantined
        .skipped_reason
        .as_deref()
        .is_some_and(|s| s.contains("quarantined")),
      "expected quarantine rejection for seq 200, got {:?}",
      r_quarantined.skipped_reason
    );

    // Global kill_switch.json revocations MUST STILL block active slot reads after LKG rollback!
    let revoke_a = crate::cache::KillSwitch {
      halt_all_auto_fixes: false,
      halt_catalog_sync: false,
      revoked_packages: vec![crate::cache::RevokedPackage {
        package_id: "com.generic.dns-cache.flush".into(),
        versions: vec![],
        reason: "post-rollback revocation".into(),
      }],
      revoked_signature_packs: vec![],
    };
    save_kill_switch(&dir.path().join("cache"), &revoke_a).unwrap();
    assert!(matches!(
      PackageCache::open_active(dir.path())
        .unwrap()
        .load_by_id("com.generic.dns-cache.flush", None),
      Err(crate::cache::package_cache::CacheError::PackageRevoked { .. })
    ));
  }

  #[tokio::test]
  async fn adr018_phase2_empty_catalog_and_runtime_soak_and_active_revocation_reindex_and_fail_closed_slot()
   {
    let key = SigningKey::generate(&mut OsRng);
    let pk = hex(&key.verifying_key().to_bytes());
    let dir = tempfile::tempdir().unwrap();
    let index_path = dir.path().join("jfx-index.db");

    // 1. P0-3: An empty signed catalog (0 packages) MUST still materialize
    //    `<slot>/cache/catalog.json` and valid FTS5 `<slot>/jfx-index.db` so
    //    active-slot reads never downgrade to legacy cache.
    let empty_cat = serde_json::json!({
      "version": 1,
      "sequence": 10,
      "updated_at": "2026-12-05T00:00:00Z",
      "expires_at": "2099-01-01T00:00:00Z",
      "packages": {}
    })
    .to_string();
    let empty_sig = sign_catalog_hex(&key, &empty_cat);
    let base_empty = spawn_signed_catalog_server(
      empty_cat,
      Some(empty_sig),
      "v10".into(),
      "/packages/none".into(),
      Vec::new(),
    )
    .await;
    let svc_empty = SyncService::new(dir.path(), &index_path, &base_empty, Some(pk.clone()))
      .with_require_signed_catalog(true);
    let r10 = svc_empty.sync_and_reindex().await.unwrap();
    assert!(r10.skipped_reason.is_none());

    let active_cache_10 = resolve_active_cache_dir(dir.path()).unwrap();
    assert!(active_cache_10.starts_with(dir.path().join("generations")));
    assert!(active_cache_10.join("catalog.json").is_file());
    let active_idx_10 = resolve_active_index_path(dir.path()).unwrap();
    assert!(active_idx_10.starts_with(dir.path().join("generations")));

    // 2. P1-4: Runtime soak confirmation promotes unconfirmed seq 10 to LKG
    //    without requiring a daemon reboot, while refusing before min_soak.
    assert!(
      !confirm_runtime_soak_if_healthy(dir.path(), Duration::from_secs(5), Duration::from_secs(60))
        .unwrap()
    );
    assert!(
      confirm_runtime_soak_if_healthy(dir.path(), Duration::from_secs(60), Duration::from_secs(60))
        .unwrap()
    );

    // 3. Promote seq 20 with Package A, then send seq 21 revoking Package A
    //    with `halt_catalog_sync: false` while seq 20 is still UNCONFIRMED:
    //    even though seq 21 skips A/B promotion (`unconfirmed_active_generation`),
    //    Package A MUST already be purged from seq 20's live FTS5 index (P1-6)!
    let pkg_a = signed_package_custom(
      &key,
      "com.generic.dns-cache.flush",
      "1.0.0",
      "Revokable DNS Fix",
      "Fixes revokable_dns_gamma outage",
      &["revokable_dns_gamma"],
    )
    .into_bytes();
    let hash_a = format!("sha256:{}", sha256_hex(&pkg_a));
    let cat_20 = serde_json::json!({
      "version": 1,
      "sequence": 20,
      "updated_at": "2026-12-05T01:00:00Z",
      "expires_at": "2099-01-01T00:00:00Z",
      "packages": {
        "com.generic.dns-cache.flush": {
          "latest": "1.0.0",
          "tier": 1,
          "versions": {
            "1.0.0": {
              "hash": hash_a,
              "size_kb": 1,
              "platforms": ["windows", "macos", "linux"],
              "min_agent": "0.1.0"
            }
          }
        }
      }
    })
    .to_string();
    let sig_20 = sign_catalog_hex(&key, &cat_20);
    let base_20 = spawn_signed_catalog_server(
      cat_20,
      Some(sig_20),
      "v20".into(),
      "/packages/com.generic.dns-cache.flush/1.0.0.jfx".into(),
      pkg_a,
    )
    .await;
    let svc_20 = SyncService::new(dir.path(), &index_path, &base_20, Some(pk.clone()))
      .with_require_signed_catalog(true);
    let r20 = svc_20.sync_and_reindex().await.unwrap();
    assert_eq!(r20.packages_added, vec!["com.generic.dns-cache.flush"]);

    let cat_21_revoke = serde_json::json!({
      "version": 1,
      "sequence": 21,
      "updated_at": "2026-12-05T02:00:00Z",
      "expires_at": "2099-01-01T00:00:00Z",
      "kill_switch": {
        "halt_all_auto_fixes": false,
        "halt_catalog_sync": false,
        "revoked_packages": [
          { "package_id": "com.generic.dns-cache.flush", "versions": ["1.0.0"], "reason": "recall" }
        ]
      },
      "packages": {}
    })
    .to_string();
    let sig_21 = sign_catalog_hex(&key, &cat_21_revoke);
    let base_21 = spawn_signed_catalog_server(
      cat_21_revoke,
      Some(sig_21),
      "v21".into(),
      "/packages/none".into(),
      Vec::new(),
    )
    .await;
    let svc_21 = SyncService::new(dir.path(), &index_path, &base_21, Some(pk))
      .with_require_signed_catalog(true);
    let r21 = svc_21.sync_and_reindex().await.unwrap();
    assert_eq!(r21.packages_revoked, vec!["com.generic.dns-cache.flush"]);
    assert_eq!(
      r21.skipped_reason.as_deref(),
      Some("unconfirmed_active_generation")
    );
    // Live active slot FTS5 index MUST no longer match the revoked package!
    let live_idx = resolve_active_index_path(dir.path()).unwrap();
    let corpus = justfixit_rag::CorpusBuilder::open(&live_idx).unwrap();
    let fts = justfixit_rag::FtsSearcher::new(corpus.connection());
    assert!(
      fts
        .search(&justfixit_rag::SearchQuery {
          query: "revokable_dns_gamma".into(),
          limit: 5,
          ..Default::default()
        })
        .unwrap()
        .is_empty(),
      "revoked package must be purged from active-slot FTS5 index even when staging skips"
    );

    // 4. P0-3: Deleting or truncating active slot index/catalog MUST FAIL CLOSED
    //    (never silently downgrade to legacy `<dir>/cache` or `<dir>/jfx-index.db`).
    std::fs::write(&live_idx, b"").unwrap();
    assert!(
      resolve_active_index_path(dir.path()).is_err(),
      "truncated 0-byte active slot index must fail closed"
    );
    assert!(
      crate::agent::confirm_startup_healthy(dir.path()).is_err(),
      "confirm_startup_healthy must reject truncated 0-byte active slot index"
    );
    let active_cache_20 = resolve_active_cache_dir(dir.path()).unwrap();
    std::fs::remove_file(active_cache_20.join("catalog.json")).unwrap();
    assert!(
      resolve_active_cache_dir(dir.path()).is_err(),
      "missing active slot catalog.json must fail closed instead of downgrading to legacy cache"
    );
  }

  async fn spawn_route_server(
    routes: std::collections::HashMap<String, Vec<u8>>,
    etag: String,
  ) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let routes = Arc::new(routes);
    let etag = Arc::new(etag);

    tokio::spawn(async move {
      loop {
        let (mut stream, _) = match listener.accept().await {
          Ok(c) => c,
          Err(_) => break,
        };
        let routes = Arc::clone(&routes);
        let etag = Arc::clone(&etag);
        tokio::spawn(async move {
          let mut buf = [0u8; 4096];
          let n = stream.read(&mut buf).await.unwrap_or(0);
          let req = String::from_utf8_lossy(&buf[..n]);
          let first = req.lines().next().unwrap_or("");
          let path = first.split_whitespace().nth(1).unwrap_or("/");
          let is_head = first.starts_with("HEAD");

          let (status, body) = match routes.get(path) {
            Some(b) => ("200 OK", b.clone()),
            None => ("404 Not Found", b"not found".to_vec()),
          };

          let headers = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nETag: \"{}\"\r\nConnection: close\r\n\r\n",
            body.len(),
            etag
          );
          let _ = stream.write_all(headers.as_bytes()).await;
          if !is_head {
            let _ = stream.write_all(&body).await;
          }
          let _ = stream.flush().await;
        });
      }
    });

    format!("http://{addr}")
  }

  #[tokio::test]
  async fn adr018_phase3_ab_signature_pack_sync_rollback_and_revocation() {
    use crate::cache::{
      SignaturePack, SignatureRule, encode_signature_pack, load_active_signature_packs,
      match_signature_packs,
    };

    let key = SigningKey::generate(&mut OsRng);
    let pk = hex(&key.verifying_key().to_bytes());
    let dir = tempfile::tempdir().unwrap();
    let index_path = dir.path().join("jfx-index.db");

    // Generation 100: pack A (`annoyware-browser-popups`)
    let pack_a = SignaturePack {
      schema_version: 1,
      pack_id: "annoyware-browser-popups".into(),
      version: "2026.12.05".into(),
      sequence: 100,
      rules: vec![SignatureRule {
        id: "annoyware.popup.a".into(),
        category: "annoyware".into(),
        severity: "high".into(),
        description: "Popup spam".into(),
        pattern: "chrome:notification_spam_origin".into(),
        recommended_package_id: Some(
          "com.justfixit.browser.popup-notifications.chrome-reset".into(),
        ),
        indicator_kind: None,
      }],
    };
    let gz_a = encode_signature_pack(&pack_a).unwrap();
    let hash_a = format!("sha256:{}", sha256_hex(&gz_a));
    let sig_a = sign_sigpack_hex(&key, &gz_a);

    let cat_100 = serde_json::json!({
      "version": 1,
      "sequence": 100,
      "updated_at": "2026-12-05T00:00:00Z",
      "expires_at": "2099-01-01T00:00:00Z",
      "signature_packs": {
        "annoyware-browser-popups": {
          "version": "2026.12.05",
          "hash": hash_a,
          "size_bytes": gz_a.len(),
          "format": "jfxsig-v1",
          "min_agent": "0.1.0",
          "ring": "production"
        }
      },
      "packages": {}
    })
    .to_string();
    let cat_sig_100 = sign_catalog_hex(&key, &cat_100);
    let mut routes_100 = std::collections::HashMap::new();
    routes_100.insert("/catalog.json".into(), cat_100.into_bytes());
    routes_100.insert("/catalog.json.sig".into(), cat_sig_100);
    routes_100.insert(
      "/signature-packs/annoyware-browser-popups/2026.12.05.jfxsig.gz".into(),
      gz_a,
    );
    routes_100.insert(
      "/signature-packs/annoyware-browser-popups/2026.12.05.jfxsig.gz.sig".into(),
      sig_a,
    );
    let base_100 = spawn_route_server(routes_100, "v100".into()).await;

    let svc_100 = SyncService::new(dir.path(), &index_path, &base_100, Some(pk.clone()))
      .with_require_signed_catalog(true);
    let r100 = svc_100.sync_and_reindex().await.unwrap();
    assert_eq!(r100.signature_packs_added, vec!["annoyware-browser-popups"]);

    let packs_100 = load_active_signature_packs(dir.path(), std::slice::from_ref(&pk)).unwrap();
    assert_eq!(packs_100.len(), 1);
    assert_eq!(packs_100[0].pack_id, "annoyware-browser-popups");
    let hits_100 = match_signature_packs(&packs_100, &["chrome:notification_spam_origin".into()]);
    assert_eq!(hits_100.len(), 1);

    // Confirm healthy boot for seq 100
    crate::agent::run_startup_watchdog(dir.path()).unwrap();
    crate::agent::confirm_startup_healthy(dir.path()).unwrap();

    // Generation 200: pack B (`pup-cleaner-junk`)
    let pack_b = SignaturePack {
      schema_version: 1,
      pack_id: "pup-cleaner-junk".into(),
      version: "2026.12.06".into(),
      sequence: 200,
      rules: vec![SignatureRule {
        id: "pup.cleaner.b".into(),
        category: "cleaner".into(),
        severity: "medium".into(),
        description: "Temp bloat".into(),
        pattern: "disk:windows_temp_bloat_high".into(),
        recommended_package_id: Some("com.justfixit.performance.windows-disk-deep-clean".into()),
        indicator_kind: None,
      }],
    };
    let gz_b = encode_signature_pack(&pack_b).unwrap();
    let hash_b = format!("sha256:{}", sha256_hex(&gz_b));
    let sig_b = sign_sigpack_hex(&key, &gz_b);

    let cat_200 = serde_json::json!({
      "version": 1,
      "sequence": 200,
      "updated_at": "2026-12-05T01:00:00Z",
      "expires_at": "2099-01-01T00:00:00Z",
      "signature_packs": {
        "pup-cleaner-junk": {
          "version": "2026.12.06",
          "hash": hash_b,
          "size_bytes": gz_b.len(),
          "format": "jfxsig-v1",
          "min_agent": "0.1.0",
          "ring": "production"
        }
      },
      "packages": {}
    })
    .to_string();
    let cat_sig_200 = sign_catalog_hex(&key, &cat_200);
    let mut routes_200 = std::collections::HashMap::new();
    routes_200.insert("/catalog.json".into(), cat_200.into_bytes());
    routes_200.insert("/catalog.json.sig".into(), cat_sig_200);
    routes_200.insert(
      "/signature-packs/pup-cleaner-junk/2026.12.06.jfxsig.gz".into(),
      gz_b,
    );
    routes_200.insert(
      "/signature-packs/pup-cleaner-junk/2026.12.06.jfxsig.gz.sig".into(),
      sig_b,
    );
    let base_200 = spawn_route_server(routes_200, "v200".into()).await;

    let svc_200 = SyncService::new(dir.path(), &index_path, &base_200, Some(pk.clone()))
      .with_require_signed_catalog(true);
    let r200 = svc_200.sync_and_reindex().await.unwrap();
    assert_eq!(r200.signature_packs_added, vec!["pup-cleaner-junk"]);
    let packs_200 = load_active_signature_packs(dir.path(), std::slice::from_ref(&pk)).unwrap();
    assert_eq!(packs_200.len(), 1);
    assert_eq!(packs_200[0].pack_id, "pup-cleaner-junk");

    // Crash 3x on seq 200 -> LKG rollback atomically reverts active signature packs back to pack A!
    crate::agent::run_startup_watchdog(dir.path()).unwrap();
    crate::agent::run_startup_watchdog(dir.path()).unwrap();
    assert!(matches!(
      crate::agent::run_startup_watchdog(dir.path()).unwrap(),
      crate::cache::StartupDecision::RolledBackToLkg {
        quarantined_sequence: 200,
        lkg_sequence: 100,
        ..
      }
    ));
    let packs_after_rb =
      load_active_signature_packs(dir.path(), std::slice::from_ref(&pk)).unwrap();
    assert_eq!(packs_after_rb.len(), 1);
    assert_eq!(packs_after_rb[0].pack_id, "annoyware-browser-popups");

    // Push signed kill switch seq 201 revoking `annoyware-browser-popups` -> purges active slot!
    let cat_201 = serde_json::json!({
      "version": 1,
      "sequence": 201,
      "updated_at": "2026-12-05T02:00:00Z",
      "expires_at": "2099-01-01T00:00:00Z",
      "kill_switch": {
        "halt_all_auto_fixes": false,
        "halt_catalog_sync": true,
        "revoked_packages": [],
        "revoked_signature_packs": ["annoyware-browser-popups"]
      },
      "packages": {}
    })
    .to_string();
    let cat_sig_201 = sign_catalog_hex(&key, &cat_201);
    let mut routes_201 = std::collections::HashMap::new();
    routes_201.insert("/catalog.json".into(), cat_201.into_bytes());
    routes_201.insert("/catalog.json.sig".into(), cat_sig_201);
    let base_201 = spawn_route_server(routes_201, "v201".into()).await;

    let svc_201 = SyncService::new(dir.path(), &index_path, &base_201, Some(pk.clone()))
      .with_require_signed_catalog(true);
    let r201 = svc_201.sync_and_reindex().await.unwrap();
    assert_eq!(
      r201.signature_packs_revoked,
      vec!["annoyware-browser-popups"]
    );
    assert!(
      load_active_signature_packs(dir.path(), &[pk])
        .unwrap()
        .is_empty()
    );
  }

  /// ADR-018 Phase 3: verify (1) tampered/404 signature pack blocks
  /// A/B promotion and leaves ETag uncommitted, (2) per-pack rollout ring gating
  /// skips `canary` packs on `production`, (3) unchanged packs reuse verified
  /// bytes across A/B generations without re-downloading, (4) global kill-switch
  /// pack revocations survive crash-loop LKG rollbacks, and (5) signed `seq == 0`
  /// catalogs still sync signature packs (`P1-6`).
  #[tokio::test]
  async fn adr018_phase3_ring_gating_reuse_tamper_block_lkg_revocation_and_seq0_sync() {
    use crate::cache::{
      SignaturePack, SignatureRule, encode_signature_pack, load_active_signature_packs,
    };

    let key = SigningKey::generate(&mut OsRng);
    let pk = hex(&key.verifying_key().to_bytes());
    let dir = tempfile::tempdir().unwrap();
    let index_path = dir.path().join("jfx-index.db");

    let make_pack = |pack_id: &str, version: &str, seq: u64, pattern: &str| {
      let pack = SignaturePack {
        schema_version: 1,
        pack_id: pack_id.into(),
        version: version.into(),
        sequence: seq,
        rules: vec![SignatureRule {
          id: format!("{pack_id}.r1"),
          category: "annoyware".into(),
          severity: "high".into(),
          description: format!("rule for {pack_id}"),
          pattern: pattern.into(),
          recommended_package_id: None,
          indicator_kind: None,
        }],
      };
      let gz = encode_signature_pack(&pack).unwrap();
      let hash = format!(
        "sha256:{}",
        Sha256::digest(&gz)
          .iter()
          .map(|b| format!("{b:02x}"))
          .collect::<String>()
      );
      let sig = sign_sigpack_hex(&key, &gz);
      (gz, hash, sig)
    };

    let (gz_prod, hash_prod, sig_prod) = make_pack("prod-pack", "1.0.0", 1, "prod_marker");
    let (gz_canary, hash_canary, sig_canary) =
      make_pack("canary-pack", "1.0.0", 1, "canary_marker");
    let (gz_extra, hash_extra, sig_extra) = make_pack("extra-pack", "1.0.0", 2, "extra_marker");

    // 1. Signed `sequence == 0` catalog in compatibility mode (`require_signed_catalog == false`)
    //    still syncs verified signature packs into legacy `<base_dir>/cache/signature-packs`.
    let dir_seq0 = tempfile::tempdir().unwrap();
    let cat_seq0 = serde_json::json!({
      "version": 1,
      "sequence": 0,
      "updated_at": "2026-12-05T00:00:00Z",
      "signature_packs": {
        "prod-pack": {
          "version": "1.0.0",
          "hash": hash_prod,
          "size_bytes": gz_prod.len(),
          "format": "jfxsig-v1",
          "min_agent": "0.1.0",
          "ring": "production"
        }
      },
      "packages": {}
    })
    .to_string();
    let mut routes_seq0 = std::collections::HashMap::new();
    routes_seq0.insert("/catalog.json".into(), cat_seq0.as_bytes().to_vec());
    routes_seq0.insert(
      "/catalog.json.sig".into(),
      sign_catalog_hex(&key, &cat_seq0),
    );
    routes_seq0.insert(
      "/signature-packs/prod-pack/1.0.0.jfxsig.gz".into(),
      gz_prod.clone(),
    );
    routes_seq0.insert(
      "/signature-packs/prod-pack/1.0.0.jfxsig.gz.sig".into(),
      sig_prod.clone(),
    );
    let base_seq0 = spawn_route_server(routes_seq0, "seq0".into()).await;
    let svc_seq0 = SyncService::new(
      dir_seq0.path(),
      &dir_seq0.path().join("jfx-index.db"),
      &base_seq0,
      Some(pk.clone()),
    )
    .with_require_signed_catalog(false);
    let r_seq0 = svc_seq0.sync_and_reindex().await.unwrap();
    assert_eq!(r_seq0.signature_packs_added, vec!["prod-pack"]);
    let loaded_seq0 =
      load_active_signature_packs(dir_seq0.path(), std::slice::from_ref(&pk)).unwrap();
    assert_eq!(loaded_seq0.len(), 1);
    assert_eq!(loaded_seq0[0].pack_id, "prod-pack");

    // 2. Tampered/404 signature pack blocks A/B promotion & leaves ETag uncommitted
    let cat_bad = serde_json::json!({
      "version": 1,
      "sequence": 10,
      "updated_at": "2026-12-05T00:00:00Z",
      "expires_at": "2099-01-01T00:00:00Z",
      "signature_packs": {
        "prod-pack": {
          "version": "1.0.0",
          "hash": hash_prod,
          "size_bytes": gz_prod.len(),
          "format": "jfxsig-v1",
          "min_agent": "0.1.0",
          "ring": "production"
        }
      },
      "packages": {}
    })
    .to_string();
    let mut routes_bad = std::collections::HashMap::new();
    routes_bad.insert("/catalog.json".into(), cat_bad.as_bytes().to_vec());
    routes_bad.insert("/catalog.json.sig".into(), sign_catalog_hex(&key, &cat_bad));
    routes_bad.insert(
      "/signature-packs/prod-pack/1.0.0.jfxsig.gz".into(),
      gz_prod.clone(),
    );
    // Intentionally omit `.sig` (404) -> must block A/B promotion & not save ETag
    let base_bad = spawn_route_server(routes_bad, "bad10".into()).await;
    let svc_bad = SyncService::new(dir.path(), &index_path, &base_bad, Some(pk.clone()))
      .with_require_signed_catalog(true);
    let r_bad = svc_bad.sync_and_reindex().await.unwrap();
    assert!(r_bad.signature_packs_added.is_empty());
    assert_eq!(
      GenerationStore::open(dir.path())
        .unwrap()
        .state()
        .active_sequence,
      0,
      "404 .sig must block A/B promotion"
    );
    assert!(
      !dir.path().join("cache/catalog.etag").exists(),
      "ETag must not be committed when signature pack staging fails"
    );

    // 3. Seq 100 on `production` ring: stages `prod-pack`, skips `canary-pack`
    let cat_100 = serde_json::json!({
      "version": 1,
      "sequence": 100,
      "updated_at": "2026-12-05T00:00:00Z",
      "expires_at": "2099-01-01T00:00:00Z",
      "signature_packs": {
        "prod-pack": {
          "version": "1.0.0",
          "hash": hash_prod,
          "size_bytes": gz_prod.len(),
          "format": "jfxsig-v1",
          "min_agent": "0.1.0",
          "ring": "production"
        },
        "canary-pack": {
          "version": "1.0.0",
          "hash": hash_canary,
          "size_bytes": gz_canary.len(),
          "format": "jfxsig-v1",
          "min_agent": "0.1.0",
          "ring": "canary"
        }
      },
      "packages": {}
    })
    .to_string();
    let mut routes_100 = std::collections::HashMap::new();
    routes_100.insert("/catalog.json".into(), cat_100.as_bytes().to_vec());
    routes_100.insert("/catalog.json.sig".into(), sign_catalog_hex(&key, &cat_100));
    routes_100.insert(
      "/signature-packs/prod-pack/1.0.0.jfxsig.gz".into(),
      gz_prod.clone(),
    );
    routes_100.insert(
      "/signature-packs/prod-pack/1.0.0.jfxsig.gz.sig".into(),
      sig_prod.clone(),
    );
    routes_100.insert(
      "/signature-packs/canary-pack/1.0.0.jfxsig.gz".into(),
      gz_canary,
    );
    routes_100.insert(
      "/signature-packs/canary-pack/1.0.0.jfxsig.gz.sig".into(),
      sig_canary,
    );
    let base_100 = spawn_route_server(routes_100, "v100".into()).await;
    let svc_100 = SyncService::new(dir.path(), &index_path, &base_100, Some(pk.clone()))
      .with_require_signed_catalog(true)
      .with_rollout_ring(RolloutRing::Production);
    let r100 = svc_100.sync_and_reindex().await.unwrap();
    assert_eq!(r100.signature_packs_added, vec!["prod-pack"]);
    let packs_100 = load_active_signature_packs(dir.path(), std::slice::from_ref(&pk)).unwrap();
    assert_eq!(packs_100.len(), 1);
    assert_eq!(packs_100[0].pack_id, "prod-pack");

    // Confirm seq 100 healthy as LKG
    crate::agent::run_startup_watchdog(dir.path()).unwrap();
    crate::agent::confirm_startup_healthy(dir.path()).unwrap();

    // 4. Seq 200 keeps `prod-pack` AND adds `extra-pack`, while omitting `prod-pack`
    //    routes from the server -> proves A/B pack reuse without re-downloading!
    let cat_200 = serde_json::json!({
      "version": 1,
      "sequence": 200,
      "updated_at": "2026-12-05T01:00:00Z",
      "expires_at": "2099-01-01T00:00:00Z",
      "signature_packs": {
        "prod-pack": {
          "version": "1.0.0",
          "hash": hash_prod,
          "size_bytes": gz_prod.len(),
          "format": "jfxsig-v1",
          "min_agent": "0.1.0",
          "ring": "production"
        },
        "extra-pack": {
          "version": "1.0.0",
          "hash": hash_extra,
          "size_bytes": gz_extra.len(),
          "format": "jfxsig-v1",
          "min_agent": "0.1.0",
          "ring": "production"
        }
      },
      "packages": {}
    })
    .to_string();
    let mut routes_200 = std::collections::HashMap::new();
    routes_200.insert("/catalog.json".into(), cat_200.as_bytes().to_vec());
    routes_200.insert("/catalog.json.sig".into(), sign_catalog_hex(&key, &cat_200));
    // Only `extra-pack` served; `prod-pack` MUST be reused from active slot!
    routes_200.insert(
      "/signature-packs/extra-pack/1.0.0.jfxsig.gz".into(),
      gz_extra,
    );
    routes_200.insert(
      "/signature-packs/extra-pack/1.0.0.jfxsig.gz.sig".into(),
      sig_extra,
    );
    let base_200 = spawn_route_server(routes_200, "v200".into()).await;
    let svc_200 = SyncService::new(dir.path(), &index_path, &base_200, Some(pk.clone()))
      .with_require_signed_catalog(true);
    let r200 = svc_200.sync_and_reindex().await.unwrap();
    assert_eq!(r200.signature_packs_added, vec!["extra-pack"]);
    let packs_200 = load_active_signature_packs(dir.path(), std::slice::from_ref(&pk)).unwrap();
    assert_eq!(packs_200.len(), 2);

    // 5. Persist global kill-switch revocation for `prod-pack`, then crash 3x on seq 200
    //    -> LKG rollback reverts to seq 100 (which still had `prod-pack` on disk), yet
    //    `load_active_signature_packs` MUST STILL hide `prod-pack`!
    let ks = KillSwitch {
      revoked_signature_packs: vec!["prod-pack@1.0.0".into()],
      ..KillSwitch::default()
    };
    save_kill_switch(&dir.path().join("cache"), &ks).unwrap();
    crate::agent::run_startup_watchdog(dir.path()).unwrap();
    crate::agent::run_startup_watchdog(dir.path()).unwrap();
    assert!(matches!(
      crate::agent::run_startup_watchdog(dir.path()).unwrap(),
      crate::cache::StartupDecision::RolledBackToLkg {
        quarantined_sequence: 200,
        lkg_sequence: 100,
        ..
      }
    ));
    let packs_after_rb = load_active_signature_packs(dir.path(), &[pk]).unwrap();
    assert!(
      packs_after_rb.is_empty(),
      "global kill_switch.json pack revocation must survive crash-loop LKG rollback"
    );
  }

  /// A same-sequence signed refresh on a promoted active A/B slot MUST
  /// NEVER mutate `active_signature_packs_dir()` or `<active_dir>/catalog.json[.sig]`
  /// in place. Attempts to add, change, or remove packs fail closed (requiring
  /// a sequence bump, leaving ETag uncommitted and the active LKG slot 100%
  /// intact), while true no-op refreshes succeed cleanly without touching disk.
  #[tokio::test]
  async fn same_sequence_refresh_refuses_in_place_signature_pack_mutation_and_preserves_active_slot()
   {
    use crate::cache::{
      SignaturePack, SignatureRule, encode_signature_pack, load_active_signature_packs,
    };

    let key = SigningKey::generate(&mut OsRng);
    let pk = hex(&key.verifying_key().to_bytes());
    let dir = tempfile::tempdir().unwrap();
    let index_path = dir.path().join("jfx-index.db");

    let make_pack = |pack_id: &str, version: &str, pattern: &str| {
      let pack = SignaturePack {
        schema_version: 1,
        pack_id: pack_id.into(),
        version: version.into(),
        sequence: 100,
        rules: vec![SignatureRule {
          id: format!("{pack_id}.r1"),
          category: "annoyware".into(),
          severity: "high".into(),
          description: format!("rule for {pack_id}"),
          pattern: pattern.into(),
          recommended_package_id: None,
          indicator_kind: None,
        }],
      };
      let gz = encode_signature_pack(&pack).unwrap();
      let hash = format!("sha256:{}", sha256_hex(&gz));
      let sig = sign_sigpack_hex(&key, &gz);
      (gz, hash, sig)
    };

    let (gz_a, hash_a, sig_a) = make_pack("pack-a", "1.0.0", "marker_a");
    let (gz_b, hash_b, sig_b) = make_pack("pack-b", "1.0.0", "marker_b");

    // 1. Promote seq 100 with `pack-a` and confirm healthy LKG.
    let cat_100 = serde_json::json!({
      "version": 1,
      "sequence": 100,
      "updated_at": "2026-12-06T00:00:00Z",
      "expires_at": "2099-01-01T00:00:00Z",
      "signature_packs": {
        "pack-a": {
          "version": "1.0.0",
          "hash": hash_a,
          "size_bytes": gz_a.len(),
          "format": "jfxsig-v1",
          "min_agent": "0.1.0",
          "ring": "production"
        }
      },
      "packages": {}
    })
    .to_string();
    let mut routes_100 = std::collections::HashMap::new();
    routes_100.insert("/catalog.json".into(), cat_100.as_bytes().to_vec());
    routes_100.insert("/catalog.json.sig".into(), sign_catalog_hex(&key, &cat_100));
    routes_100.insert(
      "/signature-packs/pack-a/1.0.0.jfxsig.gz".into(),
      gz_a.clone(),
    );
    routes_100.insert(
      "/signature-packs/pack-a/1.0.0.jfxsig.gz.sig".into(),
      sig_a.clone(),
    );
    let base_100 = spawn_route_server(routes_100, "v100-orig".into()).await;
    let svc_100 = SyncService::new(dir.path(), &index_path, &base_100, Some(pk.clone()))
      .with_require_signed_catalog(true);
    let r100 = svc_100.sync_and_reindex().await.unwrap();
    assert_eq!(r100.signature_packs_added, vec!["pack-a"]);

    crate::agent::run_startup_watchdog(dir.path()).unwrap();
    crate::agent::confirm_startup_healthy(dir.path()).unwrap();

    let store = GenerationStore::open(dir.path()).unwrap();
    let active_cat_before = std::fs::read(store.active_dir().join("catalog.json")).unwrap();
    let active_sig_before = std::fs::read(store.active_dir().join("catalog.json.sig")).unwrap();

    // 2. Same-sequence no-op refresh (identical `pack-a`, new ETag) succeeds cleanly
    //    without touching disk and commits the new ETag.
    let mut routes_noop = std::collections::HashMap::new();
    routes_noop.insert("/catalog.json".into(), cat_100.as_bytes().to_vec());
    routes_noop.insert("/catalog.json.sig".into(), sign_catalog_hex(&key, &cat_100));
    let base_noop = spawn_route_server(routes_noop, "v100-noop".into()).await;
    let svc_noop = SyncService::new(dir.path(), &index_path, &base_noop, Some(pk.clone()))
      .with_require_signed_catalog(true);
    let r_noop = svc_noop.sync_and_reindex().await.unwrap();
    assert!(r_noop.signature_packs_added.is_empty());
    assert_eq!(
      std::fs::read_to_string(dir.path().join("cache/catalog.etag"))
        .unwrap()
        .trim(),
      "\"v100-noop\""
    );
    assert_eq!(
      std::fs::read(store.active_dir().join("catalog.json")).unwrap(),
      active_cat_before
    );
    assert_eq!(
      std::fs::read(store.active_dir().join("catalog.json.sig")).unwrap(),
      active_sig_before
    );

    // 3. Same-sequence refresh attempting to ADD `pack-b` MUST refuse in-place
    //    mutation, leave ETag unchanged, and keep active slot 100% intact.
    let cat_100_add = serde_json::json!({
      "version": 1,
      "sequence": 100,
      "updated_at": "2026-12-06T00:05:00Z",
      "expires_at": "2099-01-01T00:00:00Z",
      "signature_packs": {
        "pack-a": {
          "version": "1.0.0",
          "hash": hash_a,
          "size_bytes": gz_a.len(),
          "format": "jfxsig-v1",
          "min_agent": "0.1.0",
          "ring": "production"
        },
        "pack-b": {
          "version": "1.0.0",
          "hash": hash_b,
          "size_bytes": gz_b.len(),
          "format": "jfxsig-v1",
          "min_agent": "0.1.0",
          "ring": "production"
        }
      },
      "packages": {}
    })
    .to_string();
    let mut routes_add = std::collections::HashMap::new();
    routes_add.insert("/catalog.json".into(), cat_100_add.as_bytes().to_vec());
    routes_add.insert(
      "/catalog.json.sig".into(),
      sign_catalog_hex(&key, &cat_100_add),
    );
    routes_add.insert("/signature-packs/pack-b/1.0.0.jfxsig.gz".into(), gz_b);
    routes_add.insert("/signature-packs/pack-b/1.0.0.jfxsig.gz.sig".into(), sig_b);
    let base_add = spawn_route_server(routes_add, "v100-add-b".into()).await;
    let svc_add = SyncService::new(dir.path(), &index_path, &base_add, Some(pk.clone()))
      .with_require_signed_catalog(true);
    let r_add = svc_add.sync_and_reindex().await.unwrap();
    assert!(r_add.signature_packs_added.is_empty());
    assert_eq!(
      std::fs::read_to_string(dir.path().join("cache/catalog.etag"))
        .unwrap()
        .trim(),
      "\"v100-noop\"",
      "ETag must not advance when same-sequence pack mutation is refused"
    );
    assert!(
      !store
        .active_signature_packs_dir()
        .join("pack-b.jfxsig.gz")
        .exists(),
      "active slot must not be mutated in place on same-sequence pack addition"
    );
    assert_eq!(
      std::fs::read(store.active_dir().join("catalog.json")).unwrap(),
      active_cat_before
    );
    let loaded_after_add =
      load_active_signature_packs(dir.path(), std::slice::from_ref(&pk)).unwrap();
    assert_eq!(loaded_after_add.len(), 1);
    assert_eq!(loaded_after_add[0].pack_id, "pack-a");

    // 4. Same-sequence refresh attempting to REMOVE `pack-a` without revoking it
    //    MUST also refuse in-place mutation and keep active slot intact.
    let cat_100_rm = serde_json::json!({
      "version": 1,
      "sequence": 100,
      "updated_at": "2026-12-06T00:10:00Z",
      "expires_at": "2099-01-01T00:00:00Z",
      "signature_packs": {},
      "packages": {}
    })
    .to_string();
    let mut routes_rm = std::collections::HashMap::new();
    routes_rm.insert("/catalog.json".into(), cat_100_rm.as_bytes().to_vec());
    routes_rm.insert(
      "/catalog.json.sig".into(),
      sign_catalog_hex(&key, &cat_100_rm),
    );
    let base_rm = spawn_route_server(routes_rm, "v100-rm-a".into()).await;
    let svc_rm = SyncService::new(dir.path(), &index_path, &base_rm, Some(pk.clone()))
      .with_require_signed_catalog(true);
    svc_rm.sync_and_reindex().await.unwrap();
    assert_eq!(
      std::fs::read_to_string(dir.path().join("cache/catalog.etag"))
        .unwrap()
        .trim(),
      "\"v100-noop\"",
      "ETag must not advance when same-sequence pack removal is refused"
    );
    let loaded_after_rm = load_active_signature_packs(dir.path(), &[pk]).unwrap();
    assert_eq!(loaded_after_rm.len(), 1);
    assert_eq!(loaded_after_rm[0].pack_id, "pack-a");
  }
}

#[cfg(test)]
mod catalog_url_tests {
  use super::*;

  #[test]
  fn env_override_wins_and_is_normalized() {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(
      dir.path().join(CATALOG_BASE_FILE),
      "https://x.test/from-file",
    )
    .unwrap();
    assert_eq!(
      resolve_catalog_url_from(
        Some("https://cdn.test/releases/catalog-v1/catalog.json"),
        Some(dir.path())
      ),
      "https://cdn.test/releases/catalog-v1"
    );
  }

  #[test]
  fn bootstrap_file_beats_builtin_default() {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(
      dir.path().join(CATALOG_BASE_FILE),
      "https://updates.justfixit.ai/releases/catalog-v2026.10.01/\n",
    )
    .unwrap();
    assert_eq!(
      resolve_catalog_url_from(None, Some(dir.path())),
      "https://updates.justfixit.ai/releases/catalog-v2026.10.01"
    );
  }

  #[test]
  fn never_falls_back_to_the_authenticated_api() {
    let dir = tempfile::TempDir::new().unwrap();
    let url = resolve_catalog_url_from(Some("  "), Some(dir.path()));
    assert_eq!(url, DEFAULT_CATALOG_BASE);
    assert!(!url.contains("/api/v1/packages"));
    // Garbage in the file or env is ignored, not used as a URL.
    std::fs::write(dir.path().join(CATALOG_BASE_FILE), "not a url").unwrap();
    assert_eq!(
      resolve_catalog_url_from(Some("ftp://x"), Some(dir.path())),
      DEFAULT_CATALOG_BASE
    );
  }
}

#[cfg(test)]
mod hybrid_v2_runtime_tests {
  use super::*;
  use crate::cache::catalog::CATALOG_SIG_DOMAIN;
  use crate::cache::resilience::{
    SIGPACK_SIG_DOMAIN, SignaturePack, SignatureRule, encode_signature_pack,
    load_active_signature_packs_with_policy,
  };
  use ed25519_dalek::{Signer, SigningKey};
  use justfixit_jfx::{HybridDomain, HybridKeyPairV2, sign_hybrid_v2};
  use rand::rngs::OsRng;
  use sha2::{Digest, Sha256};
  use std::collections::HashMap;
  use std::sync::Arc;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;

  fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
  }

  fn sha256_prefixed(data: &[u8]) -> String {
    format!("sha256:{}", hex(&Sha256::digest(data)))
  }

  fn build_dual_signed_pkg(
    v1_key: &SigningKey,
    v2_key: &HybridKeyPairV2,
    v2_domain: HybridDomain,
  ) -> serde_json::Value {
    let body = serde_json::json!({
      "jfx_version": "1.0",
      "package_id": "com.generic.dns-cache.flush",
      "version": "1.0.0",
      "metadata": {
        "name": "Flush DNS Cache",
        "description": "Flushes DNS resolver cache",
        "category": "network",
        "platform": ["macos", "linux", "windows"],
        "tags": ["dns", "flush"]
      },
      "diagnostics": { "detection_rules": ["CHECK_DNS resolves 'www.google.com' == false"] },
      "execution": { "steps": [] },
      "rollback": { "steps": [] }
    });
    let content_hash = justfixit_jfx::recompute_content_hash(&body).unwrap();
    let content_hash_sha384 = justfixit_jfx::recompute_content_hash_sha384(&body).unwrap();
    let canonical = justfixit_jfx::canonical_package_bytes(&body).unwrap();
    let v1_sig = hex(&v1_key.sign(content_hash.as_bytes()).to_bytes());
    let v2_env = sign_hybrid_v2(v2_domain, &canonical, v2_key).unwrap();

    let mut full = body;
    full.as_object_mut().unwrap().insert(
      "signatures".to_string(),
      serde_json::json!({
        "platform": { "signer": "justfixit.ai", "signature": v1_sig, "certificate": "cert" },
        "content_hash": content_hash,
        "content_hash_sha384": content_hash_sha384,
        "signature_format": "ed25519",
        "v2": v2_env
      }),
    );
    full
  }

  fn build_v1_only_pkg(v1_key: &SigningKey) -> Vec<u8> {
    let body = serde_json::json!({
      "jfx_version": "1.0",
      "package_id": "com.generic.dns-cache.flush",
      "version": "1.0.0",
      "metadata": {
        "name": "Flush DNS Cache",
        "description": "Flushes DNS resolver cache",
        "category": "network",
        "platform": ["macos", "linux", "windows"],
        "tags": ["dns", "flush"]
      },
      "diagnostics": { "detection_rules": ["CHECK_DNS resolves 'www.google.com' == false"] },
      "execution": { "steps": [] },
      "rollback": { "steps": [] }
    });
    let content_hash = justfixit_jfx::recompute_content_hash(&body).unwrap();
    let v1_sig = hex(&v1_key.sign(content_hash.as_bytes()).to_bytes());
    let mut full = body;
    full.as_object_mut().unwrap().insert(
      "signatures".to_string(),
      serde_json::json!({
        "platform": { "signer": "justfixit.ai", "signature": v1_sig, "certificate": "cert" },
        "content_hash": content_hash,
        "signature_format": "ed25519"
      }),
    );
    serde_json::to_vec(&full).unwrap()
  }

  fn sign_v1_domain(key: &SigningKey, domain: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(domain.len() + payload.len());
    msg.extend_from_slice(domain);
    msg.extend_from_slice(payload);
    key.sign(&msg).to_bytes().to_vec()
  }

  async fn spawn_routes_server(routes: HashMap<String, Vec<u8>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let routes = Arc::new(routes);
    tokio::spawn(async move {
      loop {
        let Ok((mut stream, _)) = listener.accept().await else {
          break;
        };
        let routes = Arc::clone(&routes);
        tokio::spawn(async move {
          let mut buf = [0u8; 4096];
          let n = stream.read(&mut buf).await.unwrap_or(0);
          let req = String::from_utf8_lossy(&buf[..n]);
          let first = req.lines().next().unwrap_or("");
          let path = first.split_whitespace().nth(1).unwrap_or("/");
          let is_head = first.starts_with("HEAD");

          let (status, body) = match routes.get(path) {
            Some(bytes) => ("200 OK", bytes.as_slice()),
            None => ("404 Not Found", b"not found".as_slice()),
          };
          let headers = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nETag: \"v2-test\"\r\nConnection: close\r\n\r\n",
            body.len()
          );
          let _ = stream.write_all(headers.as_bytes()).await;
          if !is_head {
            let _ = stream.write_all(body).await;
          }
          let _ = stream.flush().await;
        });
      }
    });
    format!("http://{addr}")
  }

  fn build_catalog_with_pkg_and_pack(sequence: u64, pkg_bytes: &[u8], pack_gz: &[u8]) -> Vec<u8> {
    let pkg_hash = sha256_prefixed(pkg_bytes);
    let pack_hash = sha256_prefixed(pack_gz);
    serde_json::to_vec(&serde_json::json!({
      "version": 1,
      "updated_at": "2026-12-09T00:00:00Z",
      "sequence": sequence,
      "expires_at": "2099-01-01T00:00:00Z",
      "packages": {
        "com.generic.dns-cache.flush": {
          "latest": "1.0.0",
          "tier": 1,
          "versions": {
            "1.0.0": {
              "hash": pkg_hash,
              "size_kb": 1,
              "platforms": ["macos", "linux", "windows"],
              "min_agent": "0.1.0"
            }
          }
        }
      },
      "signature_packs": {
        "core-pqc": {
          "version": "1.0.0",
          "hash": pack_hash,
          "size_bytes": pack_gz.len(),
          "format": "jfxsig-v1",
          "ring": "production"
        }
      }
    }))
    .unwrap()
  }

  fn sample_sigpack_gz() -> Vec<u8> {
    let pack = SignaturePack {
      schema_version: 1,
      pack_id: "core-pqc".into(),
      version: "1.0.0".into(),
      sequence: 10,
      rules: vec![SignatureRule {
        id: "pqc-rule-1".into(),
        category: "adware".into(),
        severity: "high".into(),
        description: "Test PQC rule".into(),
        pattern: "bad-pqc.example".into(),
        recommended_package_id: Some("com.generic.dns-cache.flush".into()),
        indicator_kind: None,
      }],
    };
    encode_signature_pack(&pack).unwrap()
  }

  #[tokio::test]
  async fn hybrid_v2_required_syncs_and_verifies_catalog_package_and_sigpack() {
    let v1_key = SigningKey::generate(&mut OsRng);
    let v1_pub = hex(&v1_key.verifying_key().to_bytes());
    let v2_key = HybridKeyPairV2::generate("prod-pqc-2026").unwrap();

    let pkg_bytes =
      serde_json::to_vec(&build_dual_signed_pkg(&v1_key, &v2_key, HybridDomain::Jfx)).unwrap();
    let pack_gz = sample_sigpack_gz();
    let pack_sig_v2 =
      serde_json::to_vec(&sign_hybrid_v2(HybridDomain::Sigpack, &pack_gz, &v2_key).unwrap())
        .unwrap();

    let catalog_raw = build_catalog_with_pkg_and_pack(10, &pkg_bytes, &pack_gz);
    let catalog_sig_v2 =
      serde_json::to_vec(&sign_hybrid_v2(HybridDomain::Catalog, &catalog_raw, &v2_key).unwrap())
        .unwrap();

    // Pure v2 CDN (no v1 catalog.json.sig or .jfxsig.gz.sig sidecars at all!)
    let mut routes = HashMap::new();
    routes.insert("/catalog.json".into(), catalog_raw);
    routes.insert("/catalog.json.sig.v2".into(), catalog_sig_v2);
    routes.insert(
      "/packages/com.generic.dns-cache.flush/1.0.0.jfx".into(),
      pkg_bytes,
    );
    routes.insert("/signature-packs/core-pqc/1.0.0.jfxsig.gz".into(), pack_gz);
    routes.insert(
      "/signature-packs/core-pqc/1.0.0.jfxsig.gz.sig.v2".into(),
      pack_sig_v2,
    );
    let base = spawn_routes_server(routes).await;

    let dir = tempfile::tempdir().unwrap();
    let index_path = dir.path().join("jfx-index.db");
    // Configuring hybrid v2 keys defaults policy to HybridV2Required
    let svc = SyncService::new(dir.path(), &index_path, &base, Some(v1_pub))
      .with_require_signed_catalog(true)
      .with_hybrid_v2_keys(vec![v2_key.public_key().clone()]);

    let report = svc.sync_and_reindex().await.unwrap();
    assert!(
      report.skipped_reason.is_none(),
      "unexpected skip: {report:?}"
    );
    assert_eq!(report.packages_added, vec!["com.generic.dns-cache.flush"]);
    assert_eq!(report.signature_packs_added, vec!["core-pqc"]);

    // Verify on-disk active A/B slot re-verifies strictly under HybridV2Required
    let loaded_packs = load_active_signature_packs_with_policy(
      dir.path(),
      RolloutRing::Production,
      &[],
      std::slice::from_ref(v2_key.public_key()),
      SignatureVerificationPolicy::HybridV2Required,
    )
    .expect("promoted A/B slot must verify strictly under HybridV2Required");
    assert_eq!(loaded_packs.len(), 1);
    assert_eq!(loaded_packs[0].pack_id, "core-pqc");
  }

  #[tokio::test]
  async fn hybrid_v2_required_rejects_v1_only_package_catalog_and_sigpack() {
    let v1_key = SigningKey::generate(&mut OsRng);
    let v1_pub = hex(&v1_key.verifying_key().to_bytes());
    let v2_key = HybridKeyPairV2::generate("prod-pqc-2026").unwrap();

    // 1. v1-only catalog rejected under HybridV2Required
    let pkg_v2 =
      serde_json::to_vec(&build_dual_signed_pkg(&v1_key, &v2_key, HybridDomain::Jfx)).unwrap();
    let pack_gz = sample_sigpack_gz();
    let cat_raw = build_catalog_with_pkg_and_pack(10, &pkg_v2, &pack_gz);
    let cat_v1_sig = sign_v1_domain(&v1_key, CATALOG_SIG_DOMAIN, &cat_raw);
    let mut routes = HashMap::new();
    routes.insert("/catalog.json".into(), cat_raw.clone());
    routes.insert("/catalog.json.sig".into(), cat_v1_sig);
    let base = spawn_routes_server(routes).await;

    let dir = tempfile::tempdir().unwrap();
    let index_path = dir.path().join("jfx-index.db");
    let svc = SyncService::new(dir.path(), &index_path, &base, Some(v1_pub.clone()))
      .with_require_signed_catalog(true)
      .with_hybrid_v2_keys(vec![v2_key.public_key().clone()]);
    let report = svc.sync_and_reindex().await.unwrap();
    assert_eq!(
      report.skipped_reason.as_deref(),
      Some("missing_catalog_signature_v2"),
      "v1-only catalog must be rejected under HybridV2Required"
    );

    // 2. Valid v2 catalog + v1-only package + valid v2 sigpack -> package rejected, slot NOT promoted
    let v1_only_pkg = build_v1_only_pkg(&v1_key);
    let cat_raw2 = build_catalog_with_pkg_and_pack(11, &v1_only_pkg, &pack_gz);
    let cat_sig_v2 =
      serde_json::to_vec(&sign_hybrid_v2(HybridDomain::Catalog, &cat_raw2, &v2_key).unwrap())
        .unwrap();
    let pack_sig_v2 =
      serde_json::to_vec(&sign_hybrid_v2(HybridDomain::Sigpack, &pack_gz, &v2_key).unwrap())
        .unwrap();
    let mut routes2 = HashMap::new();
    routes2.insert("/catalog.json".into(), cat_raw2);
    routes2.insert("/catalog.json.sig.v2".into(), cat_sig_v2);
    routes2.insert(
      "/packages/com.generic.dns-cache.flush/1.0.0.jfx".into(),
      v1_only_pkg,
    );
    routes2.insert(
      "/signature-packs/core-pqc/1.0.0.jfxsig.gz".into(),
      pack_gz.clone(),
    );
    routes2.insert(
      "/signature-packs/core-pqc/1.0.0.jfxsig.gz.sig.v2".into(),
      pack_sig_v2,
    );
    let base2 = spawn_routes_server(routes2).await;

    let dir2 = tempfile::tempdir().unwrap();
    let svc2 = SyncService::new(
      dir2.path(),
      &dir2.path().join("jfx-index.db"),
      &base2,
      Some(v1_pub.clone()),
    )
    .with_require_signed_catalog(true)
    .with_hybrid_v2_keys(vec![v2_key.public_key().clone()]);
    let report2 = svc2.sync_and_reindex().await.unwrap();
    assert!(
      report2.packages_added.is_empty(),
      "v1-only package must be rejected under HybridV2Required"
    );
    assert_eq!(
      GenerationStore::open(dir2.path())
        .unwrap()
        .state()
        .active_sequence,
      0,
      "failed package verification must not promote A/B slot"
    );

    // 3. Valid v2 catalog + valid v2 package + v1-only sigpack -> sigpack rejected, slot NOT promoted
    let cat_raw3 = build_catalog_with_pkg_and_pack(12, &pkg_v2, &pack_gz);
    let cat_sig_v2_3 =
      serde_json::to_vec(&sign_hybrid_v2(HybridDomain::Catalog, &cat_raw3, &v2_key).unwrap())
        .unwrap();
    let pack_sig_v1 = sign_v1_domain(&v1_key, SIGPACK_SIG_DOMAIN, &pack_gz);
    let mut routes3 = HashMap::new();
    routes3.insert("/catalog.json".into(), cat_raw3);
    routes3.insert("/catalog.json.sig.v2".into(), cat_sig_v2_3);
    routes3.insert(
      "/packages/com.generic.dns-cache.flush/1.0.0.jfx".into(),
      pkg_v2,
    );
    routes3.insert("/signature-packs/core-pqc/1.0.0.jfxsig.gz".into(), pack_gz);
    routes3.insert(
      "/signature-packs/core-pqc/1.0.0.jfxsig.gz.sig".into(),
      pack_sig_v1,
    );
    let base3 = spawn_routes_server(routes3).await;

    let dir3 = tempfile::tempdir().unwrap();
    let svc3 = SyncService::new(
      dir3.path(),
      &dir3.path().join("jfx-index.db"),
      &base3,
      Some(v1_pub),
    )
    .with_require_signed_catalog(true)
    .with_hybrid_v2_keys(vec![v2_key.public_key().clone()]);
    let report3 = svc3.sync_and_reindex().await.unwrap();
    assert!(
      report3.signature_packs_added.is_empty(),
      "v1-only sigpack must be rejected under HybridV2Required"
    );
    assert_eq!(
      GenerationStore::open(dir3.path())
        .unwrap()
        .state()
        .active_sequence,
      0
    );
  }

  #[tokio::test]
  async fn rejects_cross_domain_and_downgrade_attempts_fail_closed() {
    let v1_key = SigningKey::generate(&mut OsRng);
    let v1_pub = hex(&v1_key.verifying_key().to_bytes());
    let v2_key = HybridKeyPairV2::generate("prod-pqc-2026").unwrap();

    // Cross-domain package: HybridDomain::Catalog envelope placed in package signatures.v2
    let cross_pkg = serde_json::to_vec(&build_dual_signed_pkg(
      &v1_key,
      &v2_key,
      HybridDomain::Catalog,
    ))
    .unwrap();
    let pack_gz = sample_sigpack_gz();
    let cat_raw = build_catalog_with_pkg_and_pack(20, &cross_pkg, &pack_gz);
    let cat_v1_sig = sign_v1_domain(&v1_key, CATALOG_SIG_DOMAIN, &cat_raw);
    let cat_v2_sig =
      serde_json::to_vec(&sign_hybrid_v2(HybridDomain::Catalog, &cat_raw, &v2_key).unwrap())
        .unwrap();
    // Cross-domain sigpack: signed with HybridDomain::Catalog instead of HybridDomain::Sigpack
    let bad_pack_v2_sig =
      serde_json::to_vec(&sign_hybrid_v2(HybridDomain::Catalog, &pack_gz, &v2_key).unwrap())
        .unwrap();
    let pack_v1_sig = sign_v1_domain(&v1_key, SIGPACK_SIG_DOMAIN, &pack_gz);

    let mut routes = HashMap::new();
    routes.insert("/catalog.json".into(), cat_raw.clone());
    routes.insert("/catalog.json.sig".into(), cat_v1_sig.clone());
    routes.insert("/catalog.json.sig.v2".into(), cat_v2_sig);
    routes.insert(
      "/packages/com.generic.dns-cache.flush/1.0.0.jfx".into(),
      cross_pkg,
    );
    routes.insert(
      "/signature-packs/core-pqc/1.0.0.jfxsig.gz".into(),
      pack_gz.clone(),
    );
    routes.insert(
      "/signature-packs/core-pqc/1.0.0.jfxsig.gz.sig".into(),
      pack_v1_sig,
    );
    routes.insert(
      "/signature-packs/core-pqc/1.0.0.jfxsig.gz.sig.v2".into(),
      bad_pack_v2_sig,
    );
    let base = spawn_routes_server(routes).await;

    // Even under DualTransition { require_v2_when_present: true } with valid v1 signatures,
    // cross-domain v2 signatures MUST fail closed (never fall back to v1).
    let dir = tempfile::tempdir().unwrap();
    let svc = SyncService::new(
      dir.path(),
      &dir.path().join("jfx-index.db"),
      &base,
      Some(v1_pub.clone()),
    )
    .with_require_signed_catalog(true)
    .with_hybrid_v2_keys(vec![v2_key.public_key().clone()])
    .with_signature_policy(SignatureVerificationPolicy::DualTransition {
      require_v2_when_present: true,
    });
    let report = svc.sync_and_reindex().await.unwrap();
    assert!(
      report.packages_added.is_empty(),
      "cross-domain v2 package signature must fail closed even in DualTransition"
    );
    assert!(
      report.signature_packs_added.is_empty(),
      "cross-domain v2 sigpack signature must fail closed even in DualTransition"
    );

    // Cross-domain catalog.json.sig.v2 (signed under HybridDomain::Jfx) with valid v1 sig -> MUST fail closed
    let bad_cat_v2_sig =
      serde_json::to_vec(&sign_hybrid_v2(HybridDomain::Jfx, &cat_raw, &v2_key).unwrap()).unwrap();
    let mut routes_cat = HashMap::new();
    routes_cat.insert("/catalog.json".into(), cat_raw);
    routes_cat.insert("/catalog.json.sig".into(), cat_v1_sig);
    routes_cat.insert("/catalog.json.sig.v2".into(), bad_cat_v2_sig);
    let base_cat = spawn_routes_server(routes_cat).await;

    let dir_cat = tempfile::tempdir().unwrap();
    let svc_cat = SyncService::new(
      dir_cat.path(),
      &dir_cat.path().join("jfx-index.db"),
      &base_cat,
      Some(v1_pub.clone()),
    )
    .with_require_signed_catalog(true)
    .with_hybrid_v2_keys(vec![v2_key.public_key().clone()])
    .with_signature_policy(SignatureVerificationPolicy::DualTransition {
      require_v2_when_present: true,
    });
    let report_cat = svc_cat.sync_and_reindex().await.unwrap();
    assert_eq!(
      report_cat.skipped_reason.as_deref(),
      Some("invalid_catalog_signature"),
      "cross-domain catalog.json.sig.v2 must never fall back to v1"
    );

    // Downgrade attempt: strip `signatures.v2` while leaving `content_hash_sha384` + valid v1 sig
    let mut stripped_val = build_dual_signed_pkg(&v1_key, &v2_key, HybridDomain::Jfx);
    stripped_val
      .get_mut("signatures")
      .unwrap()
      .as_object_mut()
      .unwrap()
      .remove("v2");
    let stripped_bytes = serde_json::to_vec(&stripped_val).unwrap();
    assert!(
      svc
        .verify_signature("com.generic.dns-cache.flush", "1.0.0", &stripped_bytes)
        .is_err(),
      "stripped v2 downgrade attempt must fail closed even in DualTransition"
    );
  }

  #[tokio::test]
  async fn hybrid_v2_required_rejects_unsigned_404_catalog_even_when_require_signed_catalog_false()
  {
    let v1_key = SigningKey::generate(&mut OsRng);
    let v1_pub = hex(&v1_key.verifying_key().to_bytes());
    let v2_key = HybridKeyPairV2::generate("prod-pqc-2026").unwrap();

    let pkg_v2 =
      serde_json::to_vec(&build_dual_signed_pkg(&v1_key, &v2_key, HybridDomain::Jfx)).unwrap();
    let pack_gz = sample_sigpack_gz();
    let cat_raw = build_catalog_with_pkg_and_pack(30, &pkg_v2, &pack_gz);

    // Server serves ONLY /catalog.json (404 for both catalog.json.sig and catalog.json.sig.v2)
    let mut routes = HashMap::new();
    routes.insert("/catalog.json".into(), cat_raw);
    routes.insert(
      "/packages/com.generic.dns-cache.flush/1.0.0.jfx".into(),
      pkg_v2,
    );
    let base = spawn_routes_server(routes).await;

    let dir = tempfile::tempdir().unwrap();
    let svc = SyncService::new(
      dir.path(),
      &dir.path().join("jfx-index.db"),
      &base,
      Some(v1_pub),
    )
    .with_require_signed_catalog(false)
    .with_hybrid_v2_keys(vec![v2_key.public_key().clone()]);

    let report = svc.sync_and_reindex().await.unwrap();
    assert_eq!(
      report.skipped_reason.as_deref(),
      Some("missing_catalog_signature_v2"),
      "404 for both .sig and .sig.v2 MUST fail closed under HybridV2Required even when require_signed_catalog=false"
    );
    assert!(report.packages_added.is_empty());
  }

  #[tokio::test]
  async fn sync_accepts_cloud_ce_v2_signed_catalog_with_sha384_sequence_expires_and_dot_json_sidecar()
   {
    use sha2::Sha384;

    let sh_key = SigningKey::generate(&mut OsRng);
    let sh_pub = hex(&sh_key.verifying_key().to_bytes());
    let hybrid_key = HybridKeyPairV2::generate("self-hosted-pqc-2026").unwrap();

    let build_cloud_ce_catalog = |pkg_bytes: &[u8]| -> (Vec<u8>, Vec<u8>) {
      let pkg_sha384 = hex(&Sha384::digest(pkg_bytes));
      let expires_at = (chrono::Utc::now() + chrono::Duration::days(30)).to_rfc3339();
      let catalog_raw = serde_json::to_vec(&serde_json::json!({
        "version": 2,
        "digest_alg": "sha384",
        "sequence": 1,
        "updated_at": chrono::Utc::now().to_rfc3339(),
        "expires_at": expires_at,
        "packages": {
          "com.generic.dns-cache.flush": {
            "latest": "1.0.0",
            "tier": 2,
            "name": "Flush DNS Cache",
            "description": "Flushes the DNS resolver cache",
            "category": "network",
            "tags": ["dns", "flush"],
            "versions": {
              "1.0.0": {
                "hash": format!("sha384:{pkg_sha384}"),
                "size_kb": 1,
                "platforms": ["macos", "windows", "linux"],
                "arch": ["x64", "arm64"],
                "min_agent": "0.1.0"
              }
            }
          }
        }
      }))
      .unwrap();
      let cat_digest = Sha384::digest(&catalog_raw);
      let mut v2_ed_input =
        Vec::with_capacity(super::super::catalog::CATALOG_SIG_DOMAIN_V2.len() + cat_digest.len());
      v2_ed_input.extend_from_slice(super::super::catalog::CATALOG_SIG_DOMAIN_V2);
      v2_ed_input.extend_from_slice(&cat_digest);
      let ed_sig_hex = format!("{}\n", hex(&sh_key.sign(&v2_ed_input).to_bytes()));
      (catalog_raw, ed_sig_hex.into_bytes())
    };

    // 1. Ed25519-only Cloud CE catalog (v2 domain SHA-384 catalog sig + sha384 package hash +
    //    Ed25519-signed package, no hybrid v2 sidecar):
    let ed_pkg_bytes = {
      let body = serde_json::json!({
        "jfx_version": "1.0",
        "package_id": "com.generic.dns-cache.flush",
        "version": "1.0.0",
        "metadata": {
          "name": "Flush DNS Cache",
          "description": "Flushes the DNS resolver cache",
          "category": "network",
          "platform": ["macos", "windows", "linux"],
          "tags": ["dns", "flush"]
        },
        "diagnostics": { "detection_rules": ["CHECK_DNS resolves 'www.google.com' == false"] },
        "execution": { "steps": [] },
        "rollback": { "steps": [] }
      });
      let content_hash = justfixit_jfx::recompute_content_hash(&body).unwrap();
      let sig = hex(&sh_key.sign(content_hash.as_bytes()).to_bytes());
      let mut full = body;
      full.as_object_mut().unwrap().insert(
        "signatures".into(),
        serde_json::json!({
          "platform": { "signer": "self-hosted", "signature": sig, "certificate": "cert" },
          "content_hash": content_hash
        }),
      );
      serde_json::to_vec(&full).unwrap()
    };
    let (ed_catalog_raw, ed_sig_bytes) = build_cloud_ce_catalog(&ed_pkg_bytes);

    let mut ed_routes = HashMap::new();
    ed_routes.insert("/catalog.json".into(), ed_catalog_raw);
    ed_routes.insert("/catalog.json.sig".into(), ed_sig_bytes);
    ed_routes.insert(
      "/packages/com.generic.dns-cache.flush/1.0.0.jfx".into(),
      ed_pkg_bytes,
    );
    let ed_base = spawn_routes_server(ed_routes).await;

    let sh_cfg = justfixit_jfx::validate_self_hosted_catalog_config_with_policy(
      Some(&ed_base),
      Some(&sh_pub),
      true,
      false,
    )
    .unwrap()
    .unwrap();

    let dir_ed = tempfile::tempdir().unwrap();
    let svc_ed =
      SyncService::new_self_hosted(dir_ed.path(), &dir_ed.path().join("jfx-index.db"), sh_cfg)
        .with_require_signed_catalog(true);

    let report_ed = svc_ed.sync_and_reindex().await.unwrap();
    assert!(
      report_ed.skipped_reason.is_none(),
      "Cloud CE v2 Ed25519 + sha384 catalog must verify and sync cleanly: {:?}",
      report_ed.skipped_reason
    );
    assert_eq!(
      report_ed.packages_added,
      vec!["com.generic.dns-cache.flush".to_string()]
    );

    // 2. Hybrid PQC v2 Cloud CE catalog serving `/catalog.json.sig.v2.json`
    //    (404 on `/catalog.json.sig.v2` so fallback to `.v2.json` is exercised):
    let dual_pkg_bytes = serde_json::to_vec(&build_dual_signed_pkg(
      &sh_key,
      &hybrid_key,
      HybridDomain::Jfx,
    ))
    .unwrap();
    let (hybrid_catalog_raw, hybrid_ed_sig_bytes) = build_cloud_ce_catalog(&dual_pkg_bytes);
    let hybrid_env = justfixit_jfx::sign_hybrid_v2(
      justfixit_jfx::HybridDomain::Catalog,
      &hybrid_catalog_raw,
      &hybrid_key,
    )
    .unwrap();
    let hybrid_env_json = serde_json::to_vec(&hybrid_env).unwrap();

    let mut hybrid_routes = HashMap::new();
    hybrid_routes.insert("/catalog.json".into(), hybrid_catalog_raw);
    hybrid_routes.insert("/catalog.json.sig".into(), hybrid_ed_sig_bytes);
    hybrid_routes.insert("/catalog.json.sig.v2.json".into(), hybrid_env_json);
    hybrid_routes.insert(
      "/packages/com.generic.dns-cache.flush/1.0.0.jfx".into(),
      dual_pkg_bytes,
    );
    let hybrid_base = spawn_routes_server(hybrid_routes).await;

    let sh_cfg_hybrid = justfixit_jfx::validate_self_hosted_catalog_config_with_policy(
      Some(&hybrid_base),
      Some(&sh_pub),
      true,
      false,
    )
    .unwrap()
    .unwrap();

    let dir_hybrid = tempfile::tempdir().unwrap();
    let svc_hybrid = SyncService::new_self_hosted(
      dir_hybrid.path(),
      &dir_hybrid.path().join("jfx-index.db"),
      sh_cfg_hybrid,
    )
    .with_require_signed_catalog(true)
    .with_hybrid_v2_keys(vec![hybrid_key.public_key().clone()]);

    let report_hybrid = svc_hybrid.sync_and_reindex().await.unwrap();
    assert!(
      report_hybrid.skipped_reason.is_none(),
      "Cloud CE Hybrid PQC v2 catalog at .sig.v2.json must verify and sync cleanly: {:?}",
      report_hybrid.skipped_reason
    );
    assert_eq!(
      report_hybrid.packages_added,
      vec!["com.generic.dns-cache.flush".to_string()]
    );
  }

  #[tokio::test]
  async fn self_hosted_sync_service_isolates_official_rotation_and_hybrid_v2_keys_and_namespaces_watermarks()
   {
    use sha2::Sha384;

    let sh_key = SigningKey::generate(&mut OsRng);
    let sh_pub = hex(&sh_key.verifying_key().to_bytes());
    let official_key = SigningKey::generate(&mut OsRng);
    let official_pub = hex(&official_key.verifying_key().to_bytes());
    let official_rot = SigningKey::generate(&mut OsRng);
    let official_rot_pub = hex(&official_rot.verifying_key().to_bytes());
    let official_hybrid = HybridKeyPairV2::generate("official-pqc-2026").unwrap();

    // 1. Official policy with official rotation key + official hybrid v2 key + HybridV2Required:
    let official_policy = CatalogPolicyConfig {
      require_signed_catalog: true,
      rotation_public_keys: vec![official_rot_pub.clone()],
      hybrid_v2_public_keys: vec![official_hybrid.public_key().clone()],
      signature_policy: Some(SignatureVerificationPolicy::HybridV2Required),
      ..CatalogPolicyConfig::default()
    };

    // Build an Ed25519-only Cloud CE catalog at sequence = 1
    let ed_pkg_bytes = {
      let body = serde_json::json!({
        "jfx_version": "1.0",
        "package_id": "com.generic.dns-cache.flush",
        "version": "1.0.0",
        "metadata": {
          "name": "Flush DNS Cache",
          "description": "Flushes the DNS resolver cache",
          "category": "network",
          "platform": ["macos", "windows", "linux"],
          "tags": ["dns", "flush"]
        },
        "diagnostics": { "detection_rules": ["CHECK_DNS resolves 'www.google.com' == false"] },
        "execution": { "steps": [] },
        "rollback": { "steps": [] }
      });
      let content_hash = justfixit_jfx::recompute_content_hash(&body).unwrap();
      let sig = hex(&sh_key.sign(content_hash.as_bytes()).to_bytes());
      let mut full = body;
      full.as_object_mut().unwrap().insert(
        "signatures".into(),
        serde_json::json!({
          "platform": { "signer": "self-hosted", "signature": sig, "certificate": "cert" },
          "content_hash": content_hash
        }),
      );
      serde_json::to_vec(&full).unwrap()
    };
    let pkg_sha384 = hex(&Sha384::digest(&ed_pkg_bytes));
    let expires_at = (chrono::Utc::now() + chrono::Duration::days(30)).to_rfc3339();
    let sh_cat_raw = serde_json::to_vec(&serde_json::json!({
      "version": 2,
      "digest_alg": "sha384",
      "sequence": 1,
      "updated_at": chrono::Utc::now().to_rfc3339(),
      "expires_at": expires_at,
      "packages": {
        "com.generic.dns-cache.flush": {
          "latest": "1.0.0",
          "tier": 2,
          "versions": {
            "1.0.0": {
              "hash": format!("sha384:{pkg_sha384}"),
              "size_kb": 1,
              "platforms": ["macos", "windows", "linux"],
              "min_agent": "0.1.0"
            }
          }
        }
      }
    }))
    .unwrap();
    let sh_cat_digest = Sha384::digest(&sh_cat_raw);
    let mut sh_sig_input =
      Vec::with_capacity(super::super::catalog::CATALOG_SIG_DOMAIN_V2.len() + sh_cat_digest.len());
    sh_sig_input.extend_from_slice(super::super::catalog::CATALOG_SIG_DOMAIN_V2);
    sh_sig_input.extend_from_slice(&sh_cat_digest);
    let sh_sig_hex = format!("{}\n", hex(&sh_key.sign(&sh_sig_input).to_bytes()));

    let mut sh_routes = HashMap::new();
    sh_routes.insert("/catalog.json".into(), sh_cat_raw);
    sh_routes.insert("/catalog.json.sig".into(), sh_sig_hex.into_bytes());
    sh_routes.insert(
      "/packages/com.generic.dns-cache.flush/1.0.0.jfx".into(),
      ed_pkg_bytes,
    );
    let sh_base = spawn_routes_server(sh_routes).await;

    let sh_cfg = justfixit_jfx::validate_self_hosted_catalog_config_with_policy(
      Some(&sh_base),
      Some(&sh_pub),
      true,
      false,
    )
    .unwrap()
    .unwrap();

    // 2. Advance the OFFICIAL anti-rollback watermark to sequence = 50 in `dir.path()`
    let dir = tempfile::tempdir().unwrap();
    {
      let mut official_store = GenerationStore::open(dir.path()).unwrap();
      official_store.record_verified_sequence(50).unwrap();
      assert_eq!(official_store.anti_rollback_watermark(), 50);
    }

    // 3. Self-hosted SyncService applied with `official_policy` MUST:
    //    - contain ZERO official rotation keys
    //    - contain ZERO official hybrid v2 keys
    //    - NOT inherit official HybridV2Required
    //    - sync Ed25519-only Cloud CE catalog at sequence = 1 without false rollback rejection
    //    - leave official watermark untouched at 50
    let svc = SyncService::new_self_hosted(dir.path(), &dir.path().join("jfx-index.db"), sh_cfg)
      .with_policy(&official_policy);

    assert_eq!(svc.all_trusted_keys(), vec![sh_pub]);
    assert!(!svc.all_trusted_keys().contains(&official_rot_pub));
    assert!(!svc.all_trusted_keys().contains(&official_pub));
    assert!(
      svc.trusted_hybrid_v2_keys.is_empty(),
      "self-hosted SyncService must contain zero official hybrid v2 keys"
    );
    assert_eq!(
      svc.signature_policy,
      SignatureVerificationPolicy::DualTransition {
        require_v2_when_present: true
      }
    );
    assert_ne!(svc.cache_base_dir(), dir.path());

    let report = svc.sync_and_reindex().await.unwrap();
    assert!(
      report.skipped_reason.is_none(),
      "self-hosted sequence=1 catalog must sync cleanly despite official watermark=50 and official HybridV2Required: {:?}",
      report.skipped_reason
    );
    assert_eq!(
      report.packages_added,
      vec!["com.generic.dns-cache.flush".to_string()]
    );

    // Official watermark remains 50; self-hosted isolated watermark is 1
    let official_after = GenerationStore::open(dir.path()).unwrap();
    assert_eq!(official_after.anti_rollback_watermark(), 50);
    let sh_after = GenerationStore::open(svc.cache_base_dir()).unwrap();
    assert_eq!(sh_after.anti_rollback_watermark(), 1);
  }

  /// Blocking-A E2E regression: proves a self-hosted Cloud CE sync writes into
  /// `<root>/self-hosted/<16-hex>` AND runtime readers (`CacheFixResolver`,
  /// `PackageCache::open_active`, and `ExecutionGates` kill-switch enforcement)
  /// read from that exact namespaced dir — never falling back to an old official
  /// generation in `<root>`, and enforcing revocations/halts published by the
  /// self-hosted server without mutating official `<root>/cache/kill_switch.json`.
  #[tokio::test]
  async fn self_hosted_sync_wires_fix_resolver_package_cache_and_kill_switch_to_namespaced_dir() {
    use crate::agent::executor::{ConsentGate, ExecutionGates};
    use crate::agent::fix_resolver::{CacheFixResolver, FixResolver};
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha384};

    let dir = tempfile::tempdir().unwrap();
    let official_key = SigningKey::from_bytes(&[0x51u8; 32]);
    let official_pub = hex(&official_key.verifying_key().to_bytes());
    let sh_key = SigningKey::from_bytes(&[0x52u8; 32]);
    let sh_pub = hex(&sh_key.verifying_key().to_bytes());

    let make_ed_pkg = |package_id: &str, version: &str, key: &SigningKey| -> Vec<u8> {
      let body = serde_json::json!({
        "jfx_version": "1.0",
        "package_id": package_id,
        "version": version,
        "metadata": {
          "name": format!("Test {package_id}"),
          "description": "Self-hosted E2E test package",
          "author": "self-hosted-test",
          "category": "network",
          "risk_level": "low",
          "estimated_time_minutes": 1,
          "requires_reboot": false,
          "tier": "community",
          "platform": ["macos", "windows", "linux"],
          "tags": ["dns", "test"]
        },
        "diagnostics": {
          "detection_rules": ["CHECK_DNS resolves 'www.google.com' == false"],
          "applies_when": "ANY"
        },
        "prerequisites": [],
        "execution": {
          "steps": [
            { "step": 1, "op": "FLUSH_DNS", "on_fail": "ABORT", "timeout_seconds": 15 }
          ]
        },
        "rollback": { "steps": [] },
        "verification": {
          "success_criteria": ["CHECK_DNS resolves 'www.google.com' == true"],
          "timeout_minutes": 1
        }
      });
      let content_hash = justfixit_jfx::recompute_content_hash(&body).unwrap();
      let sig = hex(&key.sign(content_hash.as_bytes()).to_bytes());
      let mut full = body;
      full.as_object_mut().unwrap().insert(
        "signatures".into(),
        serde_json::json!({
          "platform": { "signer": "test", "signature": sig, "certificate": "cert" },
          "content_hash": content_hash
        }),
      );
      serde_json::to_vec(&full).unwrap()
    };

    // 1. Seed `<root>` with an official package (`com.official.only@1.0.0`) and
    //    official watermark = 50 + non-halting official `kill_switch.json`.
    let official_pkg = make_ed_pkg("com.official.only", "1.0.0", &official_key);
    {
      let mut official_cache = PackageCache::new(dir.path()).unwrap();
      official_cache
        .save_package(
          "com.official.only",
          "1.0.0",
          2,
          &["macos".into(), "windows".into(), "linux".into()],
          &[],
          &official_pkg,
        )
        .unwrap();
      let mut official_store = GenerationStore::open(dir.path()).unwrap();
      official_store.record_verified_sequence(50).unwrap();
    }

    // 2. Serve a self-hosted Cloud CE catalog (seq=1) containing `com.selfhosted.dns.flush@1.0.0`.
    let sh_pkg = make_ed_pkg("com.selfhosted.dns.flush", "1.0.0", &sh_key);
    let sh_pkg_sha384 = hex(&Sha384::digest(&sh_pkg));
    let sh_cat_v1 = serde_json::to_vec(&serde_json::json!({
      "version": 2,
      "digest_alg": "sha384",
      "sequence": 1,
      "updated_at": "2026-12-12T00:00:00Z",
      "expires_at": "2030-01-01T00:00:00Z",
      "packages": {
        "com.selfhosted.dns.flush": {
          "latest": "1.0.0",
          "tier": 2,
          "versions": {
            "1.0.0": {
              "hash": format!("sha384:{sh_pkg_sha384}"),
              "size_kb": 1,
              "platforms": ["macos", "windows", "linux"],
              "min_agent": "0.1.0"
            }
          }
        }
      }
    }))
    .unwrap();
    let sign_ce_v2 = |cat_bytes: &[u8]| -> Vec<u8> {
      let digest = Sha384::digest(cat_bytes);
      let mut msg =
        Vec::with_capacity(super::super::catalog::CATALOG_SIG_DOMAIN_V2.len() + digest.len());
      msg.extend_from_slice(super::super::catalog::CATALOG_SIG_DOMAIN_V2);
      msg.extend_from_slice(&digest);
      format!("{}\n", hex(&sh_key.sign(&msg).to_bytes())).into_bytes()
    };

    let mut routes_v1 = HashMap::new();
    routes_v1.insert("/catalog.json".into(), sh_cat_v1.clone());
    routes_v1.insert("/catalog.json.sig".into(), sign_ce_v2(&sh_cat_v1));
    routes_v1.insert(
      "/packages/com.selfhosted.dns.flush/1.0.0.jfx".into(),
      sh_pkg.clone(),
    );
    let sh_base = spawn_routes_server(routes_v1).await;

    let sh_cfg = justfixit_jfx::validate_self_hosted_catalog_config_with_policy(
      Some(&sh_base),
      Some(&sh_pub),
      true,
      false,
    )
    .unwrap()
    .unwrap();

    // 3. Sync self-hosted catalog (seq=1) -> populates `<root>/self-hosted/<16-hex>`.
    let svc =
      SyncService::new_self_hosted(dir.path(), &dir.path().join("jfx-index.db"), sh_cfg.clone());
    let rep1 = svc.sync_and_reindex().await.unwrap();
    assert!(rep1.skipped_reason.is_none());
    assert_eq!(
      rep1.packages_added,
      vec!["com.selfhosted.dns.flush".to_string()]
    );

    let effective_base =
      crate::cache::resilience::resolve_effective_catalog_base_dir_for(dir.path(), Some(&sh_cfg));
    assert_eq!(effective_base, svc.cache_base_dir());
    assert_ne!(effective_base, dir.path());

    // 4. Runtime readers read from `<root>/self-hosted/<16-hex>` and NEVER fall back to `<root>`:
    let resolver = CacheFixResolver::new_for_self_hosted(dir.path().to_path_buf(), sh_cfg.clone());
    let loaded_sh = resolver
      .resolve_wire("com.selfhosted.dns.flush", &sh_pub)
      .await
      .expect("wire package present")
      .expect("self-hosted package verifies from namespaced active cache");
    assert_eq!(loaded_sh.package_id, "com.selfhosted.dns.flush");

    let official_leak = resolver
      .resolve_wire("com.official.only", &official_pub)
      .await
      .expect("error returned for missing package");
    assert!(
      official_leak.is_err(),
      "self-hosted resolver must NEVER fall back to official packages in <root>"
    );

    let active_sh_cache = PackageCache::open_active(&effective_base).unwrap();
    assert!(
      active_sh_cache
        .load_by_id("com.selfhosted.dns.flush", None)
        .is_ok()
    );
    assert!(
      active_sh_cache
        .load_by_id("com.official.only", None)
        .is_err()
    );

    let gates_before = ExecutionGates::new(
      None,
      ConsentGate::token("test-consent".into(), "test-consent".into()),
    )
    .with_catalog_kill_switch_for(dir.path(), Some(&sh_cfg), true);
    assert!(
      gates_before
        .check_package("com.selfhosted.dns.flush", "1.0.0")
        .is_ok(),
      "unrevoked self-hosted package should pass gates before kill switch"
    );

    // 5. Persist a self-hosted kill switch (halt_all_auto_fixes + revoke package)
    //    into the namespaced cache dir via `save_kill_switch`.
    crate::cache::resilience::save_kill_switch(
      &effective_base.join("cache"),
      &crate::cache::catalog::KillSwitch {
        halt_all_auto_fixes: true,
        halt_catalog_sync: false,
        revoked_packages: vec![crate::cache::catalog::RevokedPackage {
          package_id: "com.selfhosted.dns.flush".into(),
          versions: vec!["1.0.0".into()],
          reason: "revoked by self-hosted operator".into(),
        }],
        revoked_signature_packs: Vec::new(),
      },
    )
    .unwrap();

    // 6. Both ExecutionGates AND CacheFixResolver enforce the namespaced kill switch fail-closed!
    let gates_after = ExecutionGates::new(
      None,
      ConsentGate::token("test-consent".into(), "test-consent".into()),
    )
    .with_catalog_kill_switch_for(dir.path(), Some(&sh_cfg), true);
    assert!(
      gates_after
        .check_package("com.selfhosted.dns.flush", "1.0.0")
        .is_err(),
      "namespaced kill_switch.json must block self-hosted execution"
    );
    let revoked_resolve = resolver
      .resolve_wire("com.selfhosted.dns.flush", &sh_pub)
      .await
      .expect("revocation returns Err");
    assert!(
      revoked_resolve.is_err(),
      "namespaced kill_switch.json must block CacheFixResolver from loading revoked package"
    );

    // Official `<root>` kill switch remains completely unaffected!
    let official_gates = ExecutionGates::new(
      None,
      ConsentGate::token("test-consent".into(), "test-consent".into()),
    )
    .with_catalog_kill_switch_for(dir.path(), None, true);
    assert!(
      official_gates
        .check_package("com.official.only", "1.0.0")
        .is_ok(),
      "self-hosted kill switch must not contaminate official <root>/cache/kill_switch.json"
    );
  }

  #[tokio::test]
  async fn ab_http_sync_surfaces_package_verification_failure_and_accepts_signed_package() {
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha384};

    let sh_key = SigningKey::from_bytes(&[0x61u8; 32]);
    let wrong_key = SigningKey::from_bytes(&[0x62u8; 32]);
    let sh_pub = hex(&sh_key.verifying_key().to_bytes());

    let make_pkg = |pkg_id: &str, signer: Option<&SigningKey>| -> Vec<u8> {
      let mut body = serde_json::json!({
        "jfx_version": "1.0",
        "package_id": pkg_id,
        "version": "1.0.0",
        "metadata": {
          "name": format!("Test {pkg_id}"),
          "description": "HTTP sync package verification test",
          "category": "network",
          "platform": ["macos", "windows", "linux"],
          "tags": ["dns"]
        },
        "diagnostics": {
          "detection_rules": ["CHECK_DNS resolves 'dns.google' == false"],
          "applies_when": "ANY"
        },
        "prerequisites": [],
        "execution": {
          "steps": [
            { "step": 1, "op": "FLUSH_DNS", "on_fail": "ABORT", "timeout_seconds": 15 }
          ]
        },
        "rollback": { "steps": [] },
        "verification": {
          "success_criteria": ["CHECK_DNS resolves 'dns.google' == true"],
          "timeout_minutes": 1
        }
      });
      let content_hash = justfixit_jfx::recompute_content_hash(&body).unwrap();
      let sigs = if let Some(key) = signer {
        let sig = hex(&key.sign(content_hash.as_bytes()).to_bytes());
        serde_json::json!({
          "content_hash": content_hash,
          "signature_format": "ed25519",
          "platform": { "signer": "cloud-ce-catalog", "signature": sig, "certificate": "" }
        })
      } else {
        serde_json::json!({ "content_hash": content_hash })
      };
      body
        .as_object_mut()
        .unwrap()
        .insert("signatures".into(), sigs);
      serde_json::to_vec(&body).unwrap()
    };

    let sign_ce_v2 = |cat_bytes: &[u8]| -> Vec<u8> {
      let digest = Sha384::digest(cat_bytes);
      let mut msg =
        Vec::with_capacity(super::super::catalog::CATALOG_SIG_DOMAIN_V2.len() + digest.len());
      msg.extend_from_slice(super::super::catalog::CATALOG_SIG_DOMAIN_V2);
      msg.extend_from_slice(&digest);
      format!("{}\n", hex(&sh_key.sign(&msg).to_bytes())).into_bytes()
    };

    let build_catalog = |seq: u64, entries: &[(&str, &[u8])]| -> Vec<u8> {
      let mut pkgs = serde_json::Map::new();
      for (pkg_id, bytes) in entries {
        let sha = hex(&Sha384::digest(bytes));
        pkgs.insert(
          (*pkg_id).into(),
          serde_json::json!({
            "latest": "1.0.0",
            "tier": 2,
            "versions": {
              "1.0.0": {
                "hash": format!("sha384:{sha}"),
                "size_kb": 1,
                "platforms": ["macos", "windows", "linux"],
                "min_agent": "0.1.0"
              }
            }
          }),
        );
      }
      serde_json::to_vec(&serde_json::json!({
        "version": 2,
        "digest_alg": "sha384",
        "sequence": seq,
        "updated_at": "2026-12-12T00:00:00Z",
        "expires_at": "2099-01-01T00:00:00Z",
        "packages": pkgs
      }))
      .unwrap()
    };

    let valid_dns_pkg = make_pkg("com.example.dns.flush", Some(&sh_key));
    let unsigned_pkg = make_pkg("com.example.unsigned", None);
    let wrong_sig_pkg = make_pkg("com.example.bad.sig", Some(&wrong_key));

    // 1. Unsigned package fails closed and clears staged report fields + sets skipped_reason
    let cat_unsigned = build_catalog(
      1,
      &[
        ("com.example.dns.flush", &valid_dns_pkg),
        ("com.example.unsigned", &unsigned_pkg),
      ],
    );
    let mut routes_unsigned = HashMap::new();
    routes_unsigned.insert("/catalog.json".into(), cat_unsigned.clone());
    routes_unsigned.insert("/catalog.json.sig".into(), sign_ce_v2(&cat_unsigned));
    routes_unsigned.insert(
      "/packages/com.example.dns.flush/1.0.0.jfx".into(),
      valid_dns_pkg.clone(),
    );
    routes_unsigned.insert(
      "/packages/com.example.unsigned/1.0.0.jfx".into(),
      unsigned_pkg,
    );
    let base_unsigned = spawn_routes_server(routes_unsigned).await;
    let cfg_unsigned = justfixit_jfx::validate_self_hosted_catalog_config_with_policy(
      Some(&base_unsigned),
      Some(&sh_pub),
      true,
      false,
    )
    .unwrap()
    .unwrap();
    let dir_unsigned = tempfile::tempdir().unwrap();
    let svc_unsigned = SyncService::new_self_hosted(
      dir_unsigned.path(),
      &dir_unsigned.path().join("jfx-index.db"),
      cfg_unsigned,
    );
    let rep_unsigned = svc_unsigned.sync_and_reindex().await.unwrap();
    assert_eq!(
      rep_unsigned.skipped_reason.as_deref(),
      Some("catalog_package_verification_failed")
    );
    assert!(
      rep_unsigned.packages_added.is_empty(),
      "unpromoted A/B sync must not report staged packages_added: {:?}",
      rep_unsigned.packages_added
    );
    assert_eq!(rep_unsigned.packages_updated.len(), 0);
    assert_eq!(rep_unsigned.signature_packs_added.len(), 0);
    assert_eq!(
      GenerationStore::open(svc_unsigned.cache_base_dir())
        .unwrap()
        .state()
        .active_sequence,
      0
    );

    // 2. Wrong-key package signature also surfaces catalog_package_verification_failed
    let cat_wrong = build_catalog(1, &[("com.example.bad.sig", &wrong_sig_pkg)]);
    let mut routes_wrong = HashMap::new();
    routes_wrong.insert("/catalog.json".into(), cat_wrong.clone());
    routes_wrong.insert("/catalog.json.sig".into(), sign_ce_v2(&cat_wrong));
    routes_wrong.insert(
      "/packages/com.example.bad.sig/1.0.0.jfx".into(),
      wrong_sig_pkg,
    );
    let base_wrong = spawn_routes_server(routes_wrong).await;
    let cfg_wrong = justfixit_jfx::validate_self_hosted_catalog_config_with_policy(
      Some(&base_wrong),
      Some(&sh_pub),
      true,
      false,
    )
    .unwrap()
    .unwrap();
    let dir_wrong = tempfile::tempdir().unwrap();
    let svc_wrong = SyncService::new_self_hosted(
      dir_wrong.path(),
      &dir_wrong.path().join("jfx-index.db"),
      cfg_wrong,
    );
    let rep_wrong = svc_wrong.sync_and_reindex().await.unwrap();
    assert_eq!(
      rep_wrong.skipped_reason.as_deref(),
      Some("catalog_package_verification_failed")
    );
    assert_eq!(rep_wrong.packages_added.len(), 0);

    // 3. Valid signed HTTP sync succeeds cleanly with skipped_reason: None
    let cat_ok = build_catalog(1, &[("com.example.dns.flush", &valid_dns_pkg)]);
    let mut routes_ok = HashMap::new();
    routes_ok.insert("/catalog.json".into(), cat_ok.clone());
    routes_ok.insert("/catalog.json.sig".into(), sign_ce_v2(&cat_ok));
    routes_ok.insert(
      "/packages/com.example.dns.flush/1.0.0.jfx".into(),
      valid_dns_pkg,
    );
    let base_ok = spawn_routes_server(routes_ok).await;
    let cfg_ok = justfixit_jfx::validate_self_hosted_catalog_config_with_policy(
      Some(&base_ok),
      Some(&sh_pub),
      true,
      false,
    )
    .unwrap()
    .unwrap();
    let dir_ok = tempfile::tempdir().unwrap();
    let svc_ok =
      SyncService::new_self_hosted(dir_ok.path(), &dir_ok.path().join("jfx-index.db"), cfg_ok);
    let rep_ok = svc_ok.sync_and_reindex().await.unwrap();
    assert!(
      rep_ok.skipped_reason.is_none(),
      "expected None skipped_reason, got {:?}",
      rep_ok.skipped_reason
    );
    assert_eq!(
      rep_ok.packages_added,
      vec!["com.example.dns.flush".to_string()]
    );
  }
}

#[cfg(test)]
mod local_catalog_seed_tests {
  use super::*;
  use crate::cache::catalog::CATALOG_SIG_DOMAIN;
  use ed25519_dalek::{Signer, SigningKey};
  use sha2::{Digest, Sha256};

  fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
  }

  fn sha256_hex(data: &[u8]) -> String {
    hex_bytes(&Sha256::digest(data))
  }

  fn sign_catalog_v1(key: &SigningKey, catalog_raw: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(CATALOG_SIG_DOMAIN.len() + catalog_raw.len());
    payload.extend_from_slice(CATALOG_SIG_DOMAIN);
    payload.extend_from_slice(catalog_raw);
    hex_bytes(&key.sign(&payload).to_bytes()).into_bytes()
  }

  fn signed_local_package(signing_key: &SigningKey, package_id: &str, version: &str) -> Vec<u8> {
    let body = serde_json::json!({
      "jfx_version": "1.0",
      "package_id": package_id,
      "version": version,
      "metadata": {
        "name": "Local Starter DNS Flush",
        "description": "Flushes DNS cache offline from a verified starter catalog",
        "category": "network",
        "platform": ["macos", "windows", "linux"],
        "tags": ["dns", "flush", "starter"]
      },
      "diagnostics": { "detection_rules": ["CHECK_DNS resolves 'www.google.com' == false"] },
      "execution": { "steps": [{ "step": 1, "op": "FLUSH_DNS", "on_fail": "CONTINUE" }] },
      "rollback": { "steps": [{ "step": 1, "op": "LOG 'rollback'", "on_fail": "CONTINUE" }] }
    });
    let content_hash = justfixit_jfx::recompute_content_hash(&body).unwrap();
    let sig_hex = hex_bytes(&signing_key.sign(content_hash.as_bytes()).to_bytes());
    let mut full = body;
    full.as_object_mut().unwrap().insert(
      "signatures".into(),
      serde_json::json!({
        "platform": { "signer": "justfixit.ai", "signature": sig_hex, "certificate": "cert" },
        "content_hash": content_hash
      }),
    );
    serde_json::to_vec_pretty(&full).unwrap()
  }

  #[allow(clippy::too_many_arguments)]
  fn write_signed_local_catalog(
    local_dir: &Path,
    signing_key: &SigningKey,
    sequence: u64,
    expires_at: &str,
    package_id: &str,
    version: &str,
    pkg_bytes: &[u8],
    write_sig: bool,
  ) {
    let pkg_dir = local_dir.join("packages").join(package_id);
    std::fs::create_dir_all(&pkg_dir).unwrap();
    std::fs::write(pkg_dir.join(format!("{version}.jfx")), pkg_bytes).unwrap();

    let catalog = serde_json::json!({
      "version": 1,
      "updated_at": "2026-12-12T00:00:00Z",
      "sequence": sequence,
      "expires_at": expires_at,
      "rollout": { "ring": "production", "percentage": 100, "min_soak_hours": 0 },
      "packages": {
        package_id: {
          "tier": 1,
          "latest": version,
          "versions": {
            version: {
              "hash": format!("sha256:{}", sha256_hex(pkg_bytes)),
              "size_kb": 1,
              "platforms": ["macos", "windows", "linux"],
              "arch": ["x86_64", "aarch64"],
              "min_agent": "0.1.0"
            }
          }
        }
      }
    });
    let cat_raw = serde_json::to_vec_pretty(&catalog).unwrap();
    std::fs::write(local_dir.join("catalog.json"), &cat_raw).unwrap();
    if write_sig {
      let sig = sign_catalog_v1(signing_key, &cat_raw);
      std::fs::write(local_dir.join("catalog.json.sig"), sig).unwrap();
    }
  }

  #[test]
  fn resolve_local_catalog_dir_prefers_env_falls_back_to_exe_dir_and_rejects_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let env_dir = root.join("env-catalog");
    let exe_dir = root.join("bin");
    let exe_catalog = exe_dir.join("catalog");
    std::fs::create_dir_all(&env_dir).unwrap();
    std::fs::create_dir_all(&exe_catalog).unwrap();

    // 1. Explicit env override takes precedence over <exe_dir>/catalog.
    assert_eq!(
      resolve_local_catalog_dir_from(Some(env_dir.to_str().unwrap()), Some(&exe_dir)),
      Some(env_dir.clone())
    );

    // 2. When env is unset/empty, falls back to <exe_dir>/catalog.
    assert_eq!(
      resolve_local_catalog_dir_from(None, Some(&exe_dir)),
      Some(exe_catalog.clone())
    );
    assert_eq!(
      resolve_local_catalog_dir_from(Some("   "), Some(&exe_dir)),
      Some(exe_catalog.clone())
    );

    // 3. Explicit missing env override fails closed (does NOT silently fall back).
    let missing = root.join("does-not-exist");
    assert_eq!(
      resolve_local_catalog_dir_from(Some(missing.to_str().unwrap()), Some(&exe_dir)),
      None
    );

    // 4. Symlinked directory is rejected fail-closed.
    #[cfg(unix)]
    {
      let link_dir = root.join("symlink-catalog");
      std::os::unix::fs::symlink(&env_dir, &link_dir).unwrap();
      assert_eq!(
        resolve_local_catalog_dir_from(Some(link_dir.to_str().unwrap()), Some(&exe_dir)),
        None,
        "symlinked JUSTFIXIT_LOCAL_CATALOG_DIR must fail closed"
      );
    }
  }

  #[test]
  fn resolve_local_catalog_dir_checks_macos_app_bundle_resources_catalog() {
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap();

    let app_contents = root.join("JustFixIt.app").join("Contents");
    let macos_dir = app_contents.join("MacOS");
    let helpers_dir = app_contents.join("Helpers");
    let resources_dir = app_contents.join("Resources");
    let resources_catalog = resources_dir.join("catalog");
    std::fs::create_dir_all(&macos_dir).unwrap();
    std::fs::create_dir_all(&helpers_dir).unwrap();
    std::fs::create_dir_all(&resources_catalog).unwrap();

    // 1. Falls back to ../Resources/catalog for both Contents/MacOS and Contents/Helpers.
    assert_eq!(
      resolve_local_catalog_dir_from(None, Some(&macos_dir)),
      Some(resources_catalog.clone())
    );
    assert_eq!(
      resolve_local_catalog_dir_from(None, Some(&helpers_dir)),
      Some(resources_catalog.clone())
    );

    // 2. <exe_dir>/catalog takes precedence over ../Resources/catalog.
    let exe_catalog = macos_dir.join("catalog");
    std::fs::create_dir_all(&exe_catalog).unwrap();
    assert_eq!(
      resolve_local_catalog_dir_from(None, Some(&macos_dir)),
      Some(exe_catalog)
    );

    // 3. Explicit missing env override fails closed instead of falling back to Resources/catalog.
    let missing = root.join("missing-env-catalog");
    assert_eq!(
      resolve_local_catalog_dir_from(Some(missing.to_str().unwrap()), Some(&helpers_dir)),
      None
    );

    // 4. Non-.app directory does not probe ../Resources/catalog.
    let non_app_bin = root.join("plain-dir").join("Contents").join("MacOS");
    let non_app_res_cat = root
      .join("plain-dir")
      .join("Contents")
      .join("Resources")
      .join("catalog");
    std::fs::create_dir_all(&non_app_bin).unwrap();
    std::fs::create_dir_all(&non_app_res_cat).unwrap();
    assert_eq!(
      resolve_local_catalog_dir_from(None, Some(&non_app_bin)),
      None
    );

    // 5. Symlinked Resources/catalog inside .app bundle fails closed.
    #[cfg(unix)]
    {
      let outside = root.join("outside-catalog");
      std::fs::create_dir_all(&outside).unwrap();
      std::fs::remove_dir(&resources_catalog).unwrap();
      std::os::unix::fs::symlink(&outside, &resources_catalog).unwrap();
      assert_eq!(
        resolve_local_catalog_dir_from(None, Some(&helpers_dir)),
        None,
        "symlinked ../Resources/catalog must fail closed"
      );
    }
  }

  #[test]
  fn seed_from_local_dir_valid_signed_catalog_promotes_and_indexes_with_zero_http() {
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let base_dir = root.join("agent-data");
    let local_dir = root.join("starter-catalog");
    std::fs::create_dir_all(&base_dir).unwrap();
    std::fs::create_dir_all(&local_dir).unwrap();

    let key = SigningKey::from_bytes(&[0x11u8; 32]);
    let pub_hex = hex_bytes(&key.verifying_key().to_bytes());
    let pkg_id = "com.generic.dns-cache.flush";
    let pkg_bytes = signed_local_package(&key, pkg_id, "1.0.0");
    write_signed_local_catalog(
      &local_dir,
      &key,
      1,
      "2099-01-01T00:00:00Z",
      pkg_id,
      "1.0.0",
      &pkg_bytes,
      true,
    );

    // Intentionally pass an unreachable/empty catalog URL to prove ZERO HTTP happens.
    let index_path = base_dir.join("jfx-index.db");
    let svc =
      SyncService::new(&base_dir, &index_path, "", Some(pub_hex)).with_require_signed_catalog(true);
    let report = svc.seed_from_local_dir(&local_dir).unwrap();

    assert!(
      report.skipped_reason.is_none(),
      "valid signed local catalog must seed cleanly, got: {:?}",
      report.skipped_reason
    );
    assert_eq!(report.packages_added, vec![pkg_id.to_string()]);
    assert_eq!(report.bytes_downloaded, 0);

    // Active cache and A/B generation store must reflect promoted sequence 1.
    let gen_store = GenerationStore::open(&base_dir).unwrap();
    assert_eq!(gen_store.state().active_sequence, 1);
    let active_cache = PackageCache::open_active(&base_dir).unwrap();
    let loaded = active_cache.load_by_id(pkg_id, None).unwrap();
    assert_eq!(loaded, pkg_bytes);
    let active_index = resolve_active_index_path(&base_dir).unwrap();
    assert!(std::fs::metadata(&active_index).unwrap().len() > 0);
    assert!(std::fs::metadata(&index_path).unwrap().len() > 0);

    // Re-seeding the exact same sequence is an idempotent no-op.
    let second = svc.seed_from_local_dir(&local_dir).unwrap();
    assert_eq!(
      second.skipped_reason.as_deref(),
      Some("local_catalog_already_active")
    );
  }

  #[test]
  fn seed_from_local_dir_rejects_unsigned_tampered_and_symlinked_without_poisoning_active_cache() {
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let base_dir = root.join("agent-data");
    std::fs::create_dir_all(&base_dir).unwrap();

    let key = SigningKey::from_bytes(&[0x22u8; 32]);
    let pub_hex = hex_bytes(&key.verifying_key().to_bytes());
    let good_pkg_id = "com.generic.dns-cache.flush";
    let good_pkg_bytes = signed_local_package(&key, good_pkg_id, "1.0.0");

    // Seed a legitimate sequence=5 catalog first and confirm it as LKG so
    // subsequent bad local catalogs can be tested against an active cache.
    let good_dir = root.join("good-catalog");
    std::fs::create_dir_all(&good_dir).unwrap();
    write_signed_local_catalog(
      &good_dir,
      &key,
      5,
      "2099-01-01T00:00:00Z",
      good_pkg_id,
      "1.0.0",
      &good_pkg_bytes,
      true,
    );
    let index_path = base_dir.join("jfx-index.db");
    let svc =
      SyncService::new(&base_dir, &index_path, "", Some(pub_hex)).with_require_signed_catalog(true);
    let seeded = svc.seed_from_local_dir(&good_dir).unwrap();
    assert_eq!(seeded.packages_added, vec![good_pkg_id.to_string()]);
    GenerationStore::open(&base_dir)
      .unwrap()
      .confirm_healthy_boot()
      .unwrap();

    let assert_active_unpoisoned = || {
      let gen_store = GenerationStore::open(&base_dir).unwrap();
      assert_eq!(gen_store.state().active_sequence, 5);
      let active_cache = PackageCache::open_active(&base_dir).unwrap();
      assert_eq!(
        active_cache.load_by_id(good_pkg_id, None).unwrap(),
        good_pkg_bytes
      );
      assert!(
        active_cache
          .load_by_id("com.evil.poison.pkg", None)
          .is_err()
      );
    };

    // 1. Unsigned local catalog (missing catalog.json.sig) must fail closed.
    let unsigned_dir = root.join("unsigned-catalog");
    std::fs::create_dir_all(&unsigned_dir).unwrap();
    let evil_pkg = signed_local_package(&key, "com.evil.poison.pkg", "1.0.0");
    write_signed_local_catalog(
      &unsigned_dir,
      &key,
      6,
      "2099-01-01T00:00:00Z",
      "com.evil.poison.pkg",
      "1.0.0",
      &evil_pkg,
      false,
    );
    let r_unsigned = svc.seed_from_local_dir(&unsigned_dir).unwrap();
    assert_eq!(
      r_unsigned.skipped_reason.as_deref(),
      Some("missing_catalog_signature")
    );
    assert!(r_unsigned.packages_added.is_empty());
    assert_active_unpoisoned();

    // 2. Wrong signing key / tampered catalog signature must fail closed.
    let wrong_key = SigningKey::from_bytes(&[0x99u8; 32]);
    let bad_sig_dir = root.join("bad-sig-catalog");
    std::fs::create_dir_all(&bad_sig_dir).unwrap();
    write_signed_local_catalog(
      &bad_sig_dir,
      &wrong_key,
      6,
      "2099-01-01T00:00:00Z",
      "com.evil.poison.pkg",
      "1.0.0",
      &evil_pkg,
      true,
    );
    let r_bad_sig = svc.seed_from_local_dir(&bad_sig_dir).unwrap();
    assert_eq!(
      r_bad_sig.skipped_reason.as_deref(),
      Some("invalid_catalog_signature")
    );
    assert_active_unpoisoned();

    // 3. Valid catalog signature but tampered .jfx package bytes (digest/sig mismatch).
    let tampered_pkg_dir = root.join("tampered-pkg-catalog");
    std::fs::create_dir_all(&tampered_pkg_dir).unwrap();
    write_signed_local_catalog(
      &tampered_pkg_dir,
      &key,
      6,
      "2099-01-01T00:00:00Z",
      "com.evil.poison.pkg",
      "1.0.0",
      &evil_pkg,
      true,
    );
    std::fs::write(
      tampered_pkg_dir
        .join("packages")
        .join("com.evil.poison.pkg")
        .join("1.0.0.jfx"),
      b"{\"tampered\": true}",
    )
    .unwrap();
    let r_tampered = svc.seed_from_local_dir(&tampered_pkg_dir).unwrap();
    assert_eq!(
      r_tampered.skipped_reason.as_deref(),
      Some("local_catalog_verification_failed")
    );
    assert!(r_tampered.packages_added.is_empty());
    assert_active_unpoisoned();

    // 4. Expired local catalog must fail closed.
    let expired_dir = root.join("expired-catalog");
    std::fs::create_dir_all(&expired_dir).unwrap();
    write_signed_local_catalog(
      &expired_dir,
      &key,
      6,
      "2020-01-01T00:00:00Z",
      "com.evil.poison.pkg",
      "1.0.0",
      &evil_pkg,
      true,
    );
    let r_expired = svc.seed_from_local_dir(&expired_dir).unwrap();
    assert_eq!(
      r_expired.skipped_reason.as_deref(),
      Some("catalog_security_rejected: expired"),
      "expected explicit expired rejection reason, got: {:?}",
      r_expired.skipped_reason
    );
    assert_eq!(r_expired.packages_added.len(), 0);
    assert_active_unpoisoned();

    // 5. Anti-rollback: sequence < active_sequence (4 < 5) must fail closed.
    let rollback_dir = root.join("rollback-catalog");
    std::fs::create_dir_all(&rollback_dir).unwrap();
    write_signed_local_catalog(
      &rollback_dir,
      &key,
      4,
      "2099-01-01T00:00:00Z",
      "com.evil.poison.pkg",
      "1.0.0",
      &evil_pkg,
      true,
    );
    let r_rollback = svc.seed_from_local_dir(&rollback_dir).unwrap();
    assert!(
      r_rollback
        .skipped_reason
        .as_deref()
        .is_some_and(|s| s.starts_with("catalog_security_rejected:")),
      "rollback sequence must fail closed, got: {:?}",
      r_rollback.skipped_reason
    );
    assert_active_unpoisoned();

    // 6. Symlinked catalog directory and symlinked package file must fail closed.
    #[cfg(unix)]
    {
      let symlink_root = root.join("symlink-root");
      std::os::unix::fs::symlink(&good_dir, &symlink_root).unwrap();
      let r_sym_root = svc.seed_from_local_dir(&symlink_root).unwrap();
      assert_eq!(
        r_sym_root.skipped_reason.as_deref(),
        Some("local_catalog_invalid_dir")
      );
      assert_active_unpoisoned();

      let symlink_pkg_dir = root.join("symlink-pkg-catalog");
      std::fs::create_dir_all(&symlink_pkg_dir).unwrap();
      write_signed_local_catalog(
        &symlink_pkg_dir,
        &key,
        7,
        "2099-01-01T00:00:00Z",
        "com.evil.poison.pkg",
        "1.0.0",
        &evil_pkg,
        true,
      );
      let outside_pkg = root.join("outside.jfx");
      std::fs::write(&outside_pkg, &evil_pkg).unwrap();
      let target_pkg = symlink_pkg_dir
        .join("packages")
        .join("com.evil.poison.pkg")
        .join("1.0.0.jfx");
      std::fs::remove_file(&target_pkg).unwrap();
      std::os::unix::fs::symlink(&outside_pkg, &target_pkg).unwrap();
      let r_sym_pkg = svc.seed_from_local_dir(&symlink_pkg_dir).unwrap();
      assert_eq!(
        r_sym_pkg.skipped_reason.as_deref(),
        Some("local_catalog_verification_failed")
      );
      assert_active_unpoisoned();
    }
  }

  #[test]
  fn seed_from_local_dir_records_sequence_persists_kill_switch_and_purges_revocations_before_halt()
  {
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let base_dir = root.join("agent-ks");
    let seed_dir = root.join("seed-v1");
    let halt_dir = root.join("seed-v2-halt");
    std::fs::create_dir_all(&base_dir).unwrap();
    std::fs::create_dir_all(&seed_dir).unwrap();
    std::fs::create_dir_all(&halt_dir).unwrap();

    let key = SigningKey::from_bytes(&[0x44u8; 32]);
    let pub_hex = hex_bytes(&key.verifying_key().to_bytes());
    let pkg_id = "com.generic.dns-cache.flush";
    let pkg_bytes = signed_local_package(&key, pkg_id, "1.0.0");

    // 1. Seed valid signed catalog sequence=5 and confirm healthy boot.
    write_signed_local_catalog(
      &seed_dir,
      &key,
      5,
      "2099-01-01T00:00:00Z",
      pkg_id,
      "1.0.0",
      &pkg_bytes,
      true,
    );
    let index_path = base_dir.join("jfx-index.db");
    let svc =
      SyncService::new(&base_dir, &index_path, "", Some(pub_hex)).with_require_signed_catalog(true);
    let seeded = svc.seed_from_local_dir(&seed_dir).unwrap();
    assert_eq!(seeded.packages_added, vec![pkg_id.to_string()]);
    GenerationStore::open(&base_dir)
      .unwrap()
      .confirm_healthy_boot()
      .unwrap();

    // 2. Apply a signed local catalog sequence=6 carrying halt_catalog_sync=true
    //    AND revoking `pkg_id` (even without shipping package bytes).
    let halt_catalog = serde_json::json!({
      "version": 1,
      "updated_at": "2026-12-12T01:00:00Z",
      "sequence": 6,
      "expires_at": "2099-01-01T00:00:00Z",
      "rollout": { "ring": "production", "percentage": 100, "min_soak_hours": 0 },
      "kill_switch": {
        "halt_all_auto_fixes": true,
        "halt_catalog_sync": true,
        "revoked_packages": [
          { "package_id": pkg_id, "versions": [], "reason": "emergency recall" }
        ]
      },
      "packages": {}
    });
    let halt_raw = serde_json::to_vec_pretty(&halt_catalog).unwrap();
    std::fs::write(halt_dir.join("catalog.json"), &halt_raw).unwrap();
    std::fs::write(
      halt_dir.join("catalog.json.sig"),
      sign_catalog_v1(&key, &halt_raw),
    )
    .unwrap();

    let report = svc.seed_from_local_dir(&halt_dir).unwrap();
    assert_eq!(
      report.skipped_reason.as_deref(),
      Some("kill_switch_halt_sync")
    );
    assert_eq!(report.packages_revoked, vec![pkg_id.to_string()]);

    // Anti-rollback watermark advanced to 6, kill switch persisted, and revoked package purged.
    let gen_store = GenerationStore::open(&base_dir).unwrap();
    assert_eq!(gen_store.anti_rollback_watermark(), 6);
    assert!(svc.is_auto_fix_halted());
    let ks = load_kill_switch(&base_dir.join("cache")).unwrap();
    assert!(ks.halt_catalog_sync);
    assert!(ks.is_package_revoked(pkg_id, "1.0.0"));
    let active_cache = PackageCache::open_active(&base_dir).unwrap();
    assert!(
      active_cache.load_by_id(pkg_id, None).is_err(),
      "revoked package must be purged from active slot even when halt_catalog_sync=true"
    );

    // 3. Replaying older sequence=5 catalog MUST fail closed (cannot clear kill switch).
    let replay = svc.seed_from_local_dir(&seed_dir).unwrap();
    assert!(
      replay
        .skipped_reason
        .as_deref()
        .is_some_and(|s| s.starts_with("catalog_security_rejected:")),
      "replaying sequence=5 after halt sequence=6 must fail closed, got: {:?}",
      replay.skipped_reason
    );
  }
}
