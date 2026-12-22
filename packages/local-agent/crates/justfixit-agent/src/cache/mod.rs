//! JFX package cache — on-disk storage, catalog index, version resolution,
//! resilience controls (ADR-018), and CDN sync.
//!
//! Implements the package storage layout specified in
//! `docs/architecture/PACKAGE_STORAGE_LAYOUT.md`. Packages are organized by
//! trust tier (vendor/community/experimental) using reverse-domain directory
//! hierarchies with semver-versioned files.
//!
//! # Modules
//!
//! - [`catalog`] — catalog.json parsing, serialization, detached Ed25519 verification, and query
//! - [`package_cache`] — high-level cache operations (load, save, remove, list)
//! - [`resilience`] — anti-rollback, rollout rings, kill switch, A/B LKG generations, `.jfxsig.gz` packs
//! - [`sync`] — CDN catalog sync with ETag-based conditional requests
//! - [`sync_service`] — sync→verify→cache→reindex orchestrator + poll loop (AGNT-01)
//! - [`version`] — semver parsing and constraint resolution

pub mod catalog;
pub mod package_cache;
pub mod resilience;
pub mod sync;
pub mod sync_service;
pub mod version;

pub use catalog::{
  CATALOG_SIG_DOMAIN, CATALOG_SIG_DOMAIN_V2, Catalog, CatalogEntry, CatalogSecurityError,
  KillSwitch, RevokedPackage, RolloutPolicy, RolloutRing, SignaturePackEntry, VersionEntry,
  verify_catalog_signature,
};
pub use package_cache::PackageCache;
pub use resilience::{
  CATALOG_POLICY_FILE, CatalogPolicyConfig, DEFAULT_MAX_BOOT_FAILURES,
  DEFAULT_RUNTIME_CONFIRM_SOAK, GenerationSlot, GenerationState, GenerationStore, IndicatorKind,
  MAX_BOOT_FAILURES_LIMIT, ObservedIndicator, ResilienceError, SIGPACK_SIG_DOMAIN,
  SignatureEvaluation, SignatureEvaluationStatus, SignatureMatch, SignaturePack, SignatureRule,
  StartupDecision, StoredSignaturePackMeta, SystemPolicyLoadOutcome, VerifiedSignaturePackBytes,
  cohort_bucket, collect_trusted_jfx_keys, confirm_runtime_soak_if_healthy,
  default_require_signed_catalog, default_require_signed_catalog_for_release,
  encode_signature_pack, evaluate_active_signature_packs, evaluate_active_signature_packs_for_ring,
  evaluate_active_signature_packs_with_policy, is_domain_pattern, is_safe_pack_segment,
  is_signature_pack_revoked, load_active_signature_packs, load_active_signature_packs_for_ring,
  load_active_signature_packs_with_policy, load_effective_revocations_for_base_dir,
  load_kill_switch, load_or_create_device_id, load_verified_with_policy,
  load_verified_with_trusted_keys, match_signature_packs, match_typed_signature_packs,
  matches_domain_pattern, purge_revoked_signature_packs, read_reusable_signature_pack,
  read_reusable_signature_pack_with_policy, resolve_active_cache_dir, resolve_active_index_path,
  resolve_all_trusted_jfx_keys, resolve_all_trusted_jfx_keys_for,
  resolve_effective_catalog_base_dir, resolve_effective_catalog_base_dir_for,
  resolve_effective_catalog_base_dir_with_policy, resolve_effective_self_hosted_catalog,
  resolve_effective_self_hosted_catalog_for, resolve_effective_self_hosted_catalog_with_policy,
  resolve_hybrid_v2_trust_config, resolve_hybrid_v2_trust_config_for, save_kill_switch,
  save_reused_signature_pack, save_verified_signature_pack,
  save_verified_signature_pack_with_policy, self_hosted_cache_base_dir, should_accept_rollout,
  validate_catalog_freshness_and_sequence, verify_and_load_signature_pack,
  verify_and_load_signature_pack_v2, verify_and_load_signature_pack_with_policy,
  verify_catalog_signature_v2, verify_catalog_signature_with_policy,
  verify_signature_pack_signature, verify_sigpack_signature_v2,
  verify_sigpack_signature_with_policy,
};
pub use sync::{CatalogSync, SyncReport};
pub use sync_service::{
  DEFAULT_POLL_INTERVAL, LOCAL_CATALOG_DIR_ENV, ResolvedCatalogTarget, SyncService,
  resolve_catalog_target, resolve_catalog_target_from, resolve_catalog_target_with_policy,
  resolve_catalog_url, resolve_local_catalog_dir, resolve_local_catalog_dir_from, run_sync_loop,
};
pub use version::{parse_semver, resolve_version, resolve_version_for_platform, satisfies};
