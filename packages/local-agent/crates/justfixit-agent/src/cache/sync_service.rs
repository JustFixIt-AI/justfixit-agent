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
  save_kill_switch, save_reused_signature_pack, save_verified_signature_pack_with_policy,
  should_accept_rollout, validate_catalog_freshness_and_sequence,
  verify_catalog_signature_with_policy,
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

/// Maximum accepted byte length of `catalog-base-url` read from disk (`BUG-040`).
const MAX_CATALOG_BASE_FILE_BYTES: u64 = 2048;

/// Resolve the cloud catalog base URL the agent syncs FROM.
///
/// `cache/sync.rs` appends `/catalog.json` and `/packages/{id}/{ver}.jfx`, so
/// this must be the catalog's DIRECTORY on the update CDN. Order:
///   1. `JUSTFIXIT_CATALOG_URL` (explicit override; the desktop sets it)
///   2. `~/.justfixit/catalog-base-url` (written by the desktop bootstrap)
///   3. [`DEFAULT_CATALOG_BASE`]
///
/// Before 0.1.3 the fallback was `{JUSTFIXIT_API_URL}/api/v1/packages`. The
/// desktop always sets `JUSTFIXIT_API_URL`, and that endpoint needs auth the
/// agent doesn't have, so every install polled a 401 and never synced a
/// package.
pub fn resolve_catalog_url() -> Option<String> {
  let home = dirs::home_dir().map(|h| h.join(".justfixit"));
  Some(resolve_catalog_url_from(
    std::env::var("JUSTFIXIT_CATALOG_URL").ok().as_deref(),
    home.as_deref(),
  ))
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
    // ADR-018 Phase 2 (FEAT-013): rollout ring is NEVER read from untrusted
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

  /// Apply a validated machine [`CatalogPolicyConfig`] (rollout ring,
  /// `require_signed_catalog`, Ed25519 key-rotation public keys, and hybrid v2
  /// keys + [`SignatureVerificationPolicy`]).
  pub fn with_policy(mut self, policy: &CatalogPolicyConfig) -> Self {
    self.rollout_ring = policy.rollout_ring;
    self.require_signed_catalog = policy.require_signed_catalog;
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
    self
  }

  /// Configure trusted hybrid v2 (`ML-DSA-87 + ECDSA P-384`) public keys (`ADR-019` / `BUG-055`).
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
    let mut sync = CatalogSync::new(&self.catalog_url, &cache_dir);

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
      // can NEVER downgrade or bypass Hybrid v2 enforcement (`BUG-055`).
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
    //        `expires_at` freshness deadline (`BUG-040`).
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
      // active halts and revocations so replays can never wipe them (`BUG-040`).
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
      // into `<staging_dir>/signature-packs/` (ADR-018 Phase 3 / FEAT-014).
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

    // Signature pack handling on non-A/B paths (BUG-042):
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
  /// promoted A/B slot (`BUG-042`). Never writes to `active_packs_dir` or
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
  /// the catalog entry (#196, `ADR-019` / `BUG-055`).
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

/// Does `bytes` hash to the catalog's `sha256:<hex>` value?
fn hash_matches(bytes: &[u8], catalog_hash: &str) -> bool {
  use sha2::{Digest, Sha256};
  let want = catalog_hash.strip_prefix("sha256:").unwrap_or(catalog_hash);
  let got: String = Sha256::digest(bytes)
    .iter()
    .map(|b| format!("{b:02x}"))
    .collect();
  got.eq_ignore_ascii_case(want)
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

  let mut last_promoted_at: Option<Instant> = None;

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

  // ── ADR-018 / FEAT-012 end-to-end catalog resilience tests ──────────────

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

    // 3. Raw-bytes signature without CATALOG_SIG_DOMAIN MUST fail closed (BUG-040)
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
    //    kill_switch cleared — MUST NOT clear persisted halts or revocations (BUG-040)!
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

  /// ADR-018 Phase 3 (`FEAT-014`): verify (1) tampered/404 signature pack blocks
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

  /// BUG-042: A same-sequence signed refresh on a promoted active A/B slot MUST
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
}
