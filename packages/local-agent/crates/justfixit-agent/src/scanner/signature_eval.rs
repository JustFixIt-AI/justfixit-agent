//! Live signature-pack indicator collection, catalog verification, and IPC/scanner
//! enrichment (`ADR-018 Phase 4`).
//!
//! Bridges verified `.jfxsig.gz` signature packs loaded by [`crate::cache::resilience`]
//! with live endpoint observations from [`crate::scanner::ScanEngine`],
//! [`crate::SystemState`], [`crate::comms::ipc_server`], and
//! [`crate::agent::repair_loop::RepairLoop`].
//!
//! # Security Invariants (Fail-Closed)
//! - Active signature packs are always verified via
//!   [`crate::cache::evaluate_active_signature_packs_for_ring`]; missing keys or
//!   corrupt/tampered/symlinked packs log a warning and return empty matches with
//!   a structured error status without crashing the daemon.
//! - Every `recommended_package_id` surfaced to the UI or repair loop is checked
//!   against the global `<base_dir>/cache/kill_switch.json` and, when cached on
//!   disk, cryptographically verified via [`crate::cache::load_verified_with_trusted_keys`].
//!   Revoked or tampered packages fail closed (`effective_fix_package_id = None`).

use crate::cache::package_cache::{CacheError, split_package_id};
use crate::cache::{
  CatalogPolicyConfig, PackageCache, RolloutRing, SignatureEvaluation, SignatureEvaluationStatus,
  SignatureMatch, evaluate_active_signature_packs_for_ring, load_active_signature_packs_for_ring,
  load_kill_switch, load_verified_with_trusted_keys,
};
use crate::scanner::engine::{CheckStatusEntry, Issue, ScanResult};
use crate::{ServiceStatus, SystemState};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;
use tracing::warn;

/// Threshold above which a running process emits `proc:<name>:cpu_high`
/// for signature-pack performance/runaway-process rules.
const HIGH_CPU_PROCESS_THRESHOLD_PERCENT: f32 = 50.0;

/// Resolution status of a signature rule's `recommended_package_id` against the
/// local kill switch and verified active package cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedRecommendedPackage {
  /// Effective package ID safe to expose as `fix_package_id` (`None` if absent,
  /// revoked by `kill_switch.json`, or tampered on disk).
  pub effective_fix_package_id: Option<String>,
  /// `true` when the package is present in the active local cache, passes
  /// Ed25519 signature verification against `trusted_pubkeys_hex`, and is not
  /// revoked by `kill_switch.json`.
  pub catalog_verified: bool,
  /// `true` when the global kill switch explicitly revokes this package or
  /// failed closed (corrupt/unreadable `kill_switch.json`).
  pub revoked: bool,
}

/// [`SignatureMatch`] enriched with verified local catalog & revocation state
/// for Desktop IPC (`scan` / `diagnose`) responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrichedSignatureMatch {
  pub pack_id: String,
  pub pack_version: String,
  pub rule_id: String,
  pub category: String,
  pub severity: String,
  pub description: String,
  pub matched_pattern: String,
  pub matched_indicator: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub recommended_package_id: Option<String>,
  /// Effective package ID safe to pass to `propose_fix` (`None` if revoked or tampered).
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub fix_package_id: Option<String>,
  /// Whether `recommended_package_id` is cached locally and Ed25519-verified.
  pub catalog_verified: bool,
  /// Whether `recommended_package_id` is blocked by `kill_switch.json`.
  pub revoked: bool,
}

/// Resolve the endpoint's rollout ring from the tamper-hardened system
/// [`CatalogPolicyConfig`], failing closed to [`RolloutRing::Production`].
pub fn resolve_device_ring_fail_closed() -> RolloutRing {
  match CatalogPolicyConfig::load_system() {
    Ok(policy) => policy.rollout_ring,
    Err(err) => {
      warn!(
        error = %err,
        "system catalog-policy.json failed validation; defaulting signature pack ring to production"
      );
      RolloutRing::Production
    }
  }
}

/// Collect deduplicated live indicator strings from native scanner [`Issue`]s.
///
/// Extracts non-empty `evidence`, `title`, `description`, and `id` values so
/// domain/origin, registry policy, startup persistence, and PUP rules can match
/// directly against real scan findings.
pub fn collect_indicators_from_issues(issues: &[Issue]) -> Vec<String> {
  let mut out = Vec::new();
  let mut seen = HashSet::new();
  let mut push = |raw: &str| {
    let trimmed = raw.trim();
    if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
      out.push(trimmed.to_string());
    }
  };

  for issue in issues {
    push(&issue.id);
    push(&issue.title);
    push(&issue.description);
    for ev in &issue.evidence {
      push(ev);
    }
  }
  out
}

/// Collect deduplicated live indicator strings from JSON problem payloads built
/// by `handle_diagnose`.
pub fn collect_indicators_from_problem_values(problems: &[serde_json::Value]) -> Vec<String> {
  let mut out = Vec::new();
  let mut seen = HashSet::new();
  let mut push = |raw: &str| {
    let trimmed = raw.trim();
    if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
      out.push(trimmed.to_string());
    }
  };

  for problem in problems {
    for key in ["id", "title", "description", "category"] {
      if let Some(s) = problem.get(key).and_then(|v| v.as_str()) {
        push(s);
      }
    }
    if let Some(arr) = problem.get("evidence").and_then(|v| v.as_array()) {
      for item in arr {
        if let Some(s) = item.as_str() {
          push(s);
        }
      }
    }
  }
  out
}

/// Collect canonical live indicator markers from a [`SystemState`] snapshot.
///
/// Emits structured markers aligned with curated `.jfxsig.gz` packs:
/// - Stopped services: `service:<name>:disabled` and `service:<name>:stopped`
/// - Running processes: `proc:<name>` and (above 50% CPU) `proc:<name>:cpu_high`
/// - Critically low disk space (<10% free): `disk:low_free_space:<mount>`
pub fn collect_indicators_from_system_state(state: &SystemState) -> Vec<String> {
  let mut out = Vec::new();
  let mut seen = HashSet::new();
  let mut push = |val: String| {
    let trimmed = val.trim();
    if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
      out.push(trimmed.to_string());
    }
  };

  for svc in &state.services {
    if svc.status == ServiceStatus::Stopped {
      push(format!("service:{}:disabled", svc.name));
      push(format!("service:{}:stopped", svc.name));
    }
  }

  for proc_info in &state.processes {
    if !proc_info.name.trim().is_empty() {
      push(format!("proc:{}", proc_info.name));
      if proc_info.cpu_usage > HIGH_CPU_PROCESS_THRESHOLD_PERCENT {
        push(format!("proc:{}:cpu_high", proc_info.name));
      }
    }
  }

  for disk in &state.disks {
    let avail_percent = 100.0 - disk.usage_percent;
    if avail_percent < 10.0 {
      push(format!("disk:low_free_space:{}", disk.mount_point));
    }
  }

  out
}

/// Verify a rule's `recommended_package_id` against package-ID syntax, the
/// global `kill_switch.json`, and the active local [`PackageCache`] fail-closed.
///
///
/// # Fail-Closed Guarantees
/// - Invalid package IDs (rejected by [`split_package_id`]) return
///   `effective_fix_package_id: None`.
/// - Unreadable/corrupt `kill_switch.json`, corrupt `generations/state.json`,
///   corrupt `catalog.json`, symlinked cache directories/files, incompatible
///   platform versions, or tampered/untrusted cached `.jfx` bytes all fail
///   closed (`effective_fix_package_id: None`).
/// - Platform-resolved revocations (`load_by_id(pkg_id, None)`) return
///   `effective_fix_package_id: None, revoked: true`.
/// - Only an uncached/not-yet-synced package (`PackageNotFound` or
///   `FileNotCached`) that passed package-ID validation and blanket kill-switch
///   checks may remain as an unverified (`catalog_verified: false`) recommendation
///   for downstream gated resolution.
pub fn resolve_verified_recommended_package(
  base_dir: &Path,
  trusted_pubkeys_hex: &[String],
  recommended_package_id: Option<&str>,
) -> ResolvedRecommendedPackage {
  let Some(pkg_id) = recommended_package_id
    .map(str::trim)
    .filter(|s| !s.is_empty())
  else {
    return ResolvedRecommendedPackage {
      effective_fix_package_id: None,
      catalog_verified: false,
      revoked: false,
    };
  };

  // 1. Validate canonical reverse-domain package ID format upfront.
  if let Err(err) = split_package_id(pkg_id) {
    warn!(
      package_id = %pkg_id,
      error = %err,
      "signature-pack recommended_package_id failed format validation; failing closed"
    );
    return ResolvedRecommendedPackage {
      effective_fix_package_id: None,
      catalog_verified: false,
      revoked: false,
    };
  }

  // Resolve the active catalog base directory (namespaced under
  // `<base_dir>/self-hosted/<16-hex>` when self-hosted pinning is active).
  let effective_base = match crate::cache::resolve_effective_catalog_base_dir(base_dir) {
    Ok(dir) => dir,
    Err(err) => {
      warn!(
        error = %err,
        package_id = %pkg_id,
        "self-hosted catalog configuration invalid while resolving signature recommendation; failing closed"
      );
      return ResolvedRecommendedPackage {
        effective_fix_package_id: None,
        catalog_verified: false,
        revoked: true,
      };
    }
  };

  // 2. Fail-closed global kill-switch check (revoked packages or corrupt kill_switch.json).
  let ks = match load_kill_switch(&effective_base.join("cache")) {
    Ok(ks) => ks,
    Err(err) => {
      warn!(
        error = %err,
        package_id = %pkg_id,
        "kill_switch.json unreadable while resolving signature recommendation; failing closed"
      );
      return ResolvedRecommendedPackage {
        effective_fix_package_id: None,
        catalog_verified: false,
        revoked: true,
      };
    }
  };

  // Check blanket package revocation (empty `versions` or `"*"`) before version lookup.
  if ks.is_package_revoked(pkg_id, "") || ks.is_package_revoked(pkg_id, "*") {
    warn!(
      package_id = %pkg_id,
      "signature-pack recommended package is revoked by kill_switch.json; omitting fix_package_id"
    );
    return ResolvedRecommendedPackage {
      effective_fix_package_id: None,
      catalog_verified: false,
      revoked: true,
    };
  }

  // 3. Explicitly open active PackageCache and fail closed on cache/generation/catalog errors.
  let cache = match PackageCache::open_active(&effective_base) {
    Ok(cache) => cache,
    Err(CacheError::KillSwitchUnavailable(reason)) => {
      warn!(
        package_id = %pkg_id,
        error = %reason,
        "active package cache / generation state unavailable; failing closed"
      );
      return ResolvedRecommendedPackage {
        effective_fix_package_id: None,
        catalog_verified: false,
        revoked: true,
      };
    }
    Err(err) => {
      warn!(
        package_id = %pkg_id,
        error = %err,
        "failed to open active package cache; failing closed"
      );
      return ResolvedRecommendedPackage {
        effective_fix_package_id: None,
        catalog_verified: false,
        revoked: false,
      };
    }
  };

  // 4. Resolve for THIS host's OS + arch via `load_by_id(pkg_id, None)`, which
  //    enforces platform matching, version-specific kill-switch revocation,
  //    symlink rejection, and bounded reads.
  match cache.load_by_id(pkg_id, None) {
    Ok(bytes) => match load_verified_with_trusted_keys(&bytes, trusted_pubkeys_hex) {
      Ok(loaded) if loaded.package_id == pkg_id => ResolvedRecommendedPackage {
        effective_fix_package_id: Some(pkg_id.to_string()),
        catalog_verified: true,
        revoked: false,
      },
      Ok(loaded) => {
        warn!(
          expected = %pkg_id,
          actual = %loaded.package_id,
          "cached package_id mismatch during signature-pack recommendation check; failing closed"
        );
        ResolvedRecommendedPackage {
          effective_fix_package_id: None,
          catalog_verified: false,
          revoked: false,
        }
      }
      Err(err) => {
        warn!(
          package_id = %pkg_id,
          error = %err,
          "cached package failed Ed25519 signature verification; omitting fix_package_id"
        );
        ResolvedRecommendedPackage {
          effective_fix_package_id: None,
          catalog_verified: false,
          revoked: false,
        }
      }
    },
    Err(CacheError::PackageRevoked {
      version, reason, ..
    }) => {
      warn!(
        package_id = %pkg_id,
        version = %version,
        reason = %reason,
        "platform-resolved signature-pack recommended package is revoked; omitting fix_package_id"
      );
      ResolvedRecommendedPackage {
        effective_fix_package_id: None,
        catalog_verified: false,
        revoked: true,
      }
    }
    Err(CacheError::KillSwitchUnavailable(reason)) => {
      warn!(
        package_id = %pkg_id,
        error = %reason,
        "kill_switch.json unavailable during cache lookup; failing closed"
      );
      ResolvedRecommendedPackage {
        effective_fix_package_id: None,
        catalog_verified: false,
        revoked: true,
      }
    }
    Err(CacheError::FileNotCached(_) | CacheError::PackageNotFound(_)) => {
      // Not yet cached locally (or not yet present in local catalog), passed
      // `split_package_id` and blanket kill-switch checks. Downstream
      // `propose_fix` / `discover_and_fix` still verifies signatures fail-closed
      // before offering or executing any step.
      ResolvedRecommendedPackage {
        effective_fix_package_id: Some(pkg_id.to_string()),
        catalog_verified: false,
        revoked: false,
      }
    }
    Err(err) => {
      // Symlinks, IO failures, oversized files, NoPlatformMatch, invalid tier,
      // or invalid IDs MUST fail closed rather than falling through.
      warn!(
        package_id = %pkg_id,
        error = %err,
        "package cache lookup failed closed; omitting fix_package_id"
      );
      ResolvedRecommendedPackage {
        effective_fix_package_id: None,
        catalog_verified: false,
        revoked: false,
      }
    }
  }
}

/// Enrich raw [`SignatureMatch`] results with verified catalog/revocation state.
pub fn enrich_matches_with_catalog_verification(
  matches: &[SignatureMatch],
  base_dir: &Path,
  trusted_pubkeys_hex: &[String],
) -> Vec<EnrichedSignatureMatch> {
  matches
    .iter()
    .map(|m| {
      let resolved = resolve_verified_recommended_package(
        base_dir,
        trusted_pubkeys_hex,
        m.recommended_package_id.as_deref(),
      );
      EnrichedSignatureMatch {
        pack_id: m.pack_id.clone(),
        pack_version: m.pack_version.clone(),
        rule_id: m.rule_id.clone(),
        category: m.category.clone(),
        severity: m.severity.clone(),
        description: m.description.clone(),
        matched_pattern: m.matched_pattern.clone(),
        matched_indicator: m.matched_indicator.clone(),
        recommended_package_id: m.recommended_package_id.clone(),
        fix_package_id: resolved.effective_fix_package_id,
        catalog_verified: resolved.catalog_verified,
        revoked: resolved.revoked,
      }
    })
    .collect()
}

fn severity_to_issue_level(severity: &str) -> u8 {
  match severity.to_ascii_lowercase().as_str() {
    "critical" => 0,
    "high" | "medium" => 1,
    _ => 2,
  }
}

fn severity_to_diagnose_str(severity: &str) -> &'static str {
  match severity.to_ascii_lowercase().as_str() {
    "critical" => "critical",
    "high" | "medium" => "warning",
    _ => "info",
  }
}

/// Convert [`EnrichedSignatureMatch`] entries into scanner [`Issue`]s so
/// `handle_scan` surfaces matched annoyware/PUP/malware findings with verified
/// `fix_package_id` mappings.
pub fn signature_matches_to_issues(enriched: &[EnrichedSignatureMatch]) -> Vec<Issue> {
  enriched
    .iter()
    .map(|m| Issue {
      id: format!("sigpack:{}:{}", m.pack_id, m.rule_id),
      title: m.description.clone(),
      description: format!(
        "Matched verified signature pack {}@{} rule {}: {}",
        m.pack_id, m.pack_version, m.rule_id, m.description
      ),
      severity: severity_to_issue_level(&m.severity),
      category: m.category.clone(),
      fix_package_id: m.fix_package_id.clone(),
      evidence: vec![
        format!("pack:{}@{}", m.pack_id, m.pack_version),
        format!("rule:{}", m.rule_id),
        format!("pattern:{}", m.matched_pattern),
        format!("indicator:{}", m.matched_indicator),
      ],
      local_details: Vec::new(),
    })
    .collect()
}

/// Convert [`EnrichedSignatureMatch`] entries into Desktop UI `diagnose` JSON
/// problem objects carrying `fix_package_id`, `pack_id`, `rule_id`, and
/// `catalog_verified`.
pub fn signature_matches_to_diagnose_problems(
  diagnostic_id: &str,
  enriched: &[EnrichedSignatureMatch],
) -> Vec<serde_json::Value> {
  let suffix: String = diagnostic_id.chars().take(8).collect();
  enriched
    .iter()
    .map(|m| {
      serde_json::json!({
        "id": format!("sigpack-{}-{suffix}", m.rule_id),
        "title": m.description,
        "description": format!(
          "Matched verified signature pack {}@{} rule {}: {}",
          m.pack_id, m.pack_version, m.rule_id, m.description
        ),
        "severity": severity_to_diagnose_str(&m.severity),
        "confidence": 0.95,
        "category": m.category,
        "fix_package_id": m.fix_package_id,
        "pack_id": m.pack_id,
        "pack_version": m.pack_version,
        "rule_id": m.rule_id,
        "catalog_verified": m.catalog_verified,
        "revoked": m.revoked,
        "evidence": [
          format!("pack:{}@{}", m.pack_id, m.pack_version),
          format!("rule:{}", m.rule_id),
          format!("pattern:{}", m.matched_pattern),
          format!("indicator:{}", m.matched_indicator),
        ]
      })
    })
    .collect()
}

/// Evaluate active verified `.jfxsig.gz` signature packs against a [`ScanResult`]
/// (plus any `extra_indicators`) fail-closed, appending matched [`Issue`]s and
/// a `"signature_packs"` [`CheckStatusEntry`] to `result`.
pub fn enrich_scan_result_with_signature_packs(
  result: &mut ScanResult,
  base_dir: &Path,
  device_ring: RolloutRing,
  trusted_pubkeys_hex: &[String],
  extra_indicators: &[String],
) -> (SignatureEvaluation, Vec<EnrichedSignatureMatch>) {
  let mut indicators = collect_indicators_from_issues(&result.issues);
  for extra in extra_indicators {
    let trimmed = extra.trim();
    if !trimmed.is_empty() && !indicators.iter().any(|existing| existing == trimmed) {
      indicators.push(trimmed.to_string());
    }
  }

  let effective_base = match crate::cache::resolve_effective_catalog_base_dir(base_dir) {
    Ok(dir) => dir,
    Err(err) => {
      let eval = SignatureEvaluation {
        status: SignatureEvaluationStatus::FailedClosed,
        packs_loaded: 0,
        rules_evaluated: 0,
        matches: Vec::new(),
        error: Some(format!("invalid self-hosted catalog configuration: {err}")),
      };
      result.checks_run.push(CheckStatusEntry {
        name: "signature_packs".to_string(),
        status: "error".to_string(),
        issues_found: 0,
        error: eval.error.clone(),
      });
      return (eval, Vec::new());
    }
  };

  let eval = evaluate_active_signature_packs_for_ring(
    &effective_base,
    device_ring,
    trusted_pubkeys_hex,
    &indicators,
  );
  let enriched =
    enrich_matches_with_catalog_verification(&eval.matches, &effective_base, trusted_pubkeys_hex);

  let (status_str, err_msg) = match eval.status {
    SignatureEvaluationStatus::Ok => ("ran", None),
    SignatureEvaluationStatus::NoTrustedKeys => ("error", eval.error.clone()),
    SignatureEvaluationStatus::FailedClosed => ("error", eval.error.clone()),
  };
  result.checks_run.push(CheckStatusEntry {
    name: "signature_packs".to_string(),
    status: status_str.to_string(),
    issues_found: enriched.len(),
    error: err_msg,
  });

  if !enriched.is_empty() {
    let existing_ids: HashSet<String> = result.issues.iter().map(|i| i.id.clone()).collect();
    for issue in signature_matches_to_issues(&enriched) {
      if !existing_ids.contains(&issue.id) {
        result.issues.push(issue);
      }
    }
    result.issues.sort_by_key(|i| i.severity);
    result.issues_found = result.issues.len();
  }

  (eval, enriched)
}

/// Evaluate active verified `.jfxsig.gz` signature packs against a live
/// `diagnose` snapshot (`system_state` + `problems` + `extra_indicators`)
/// fail-closed, appending matched problem JSON objects to `problems`.
pub fn enrich_diagnose_with_signature_packs(
  diagnostic_id: &str,
  system_state: &SystemState,
  problems: &mut Vec<serde_json::Value>,
  base_dir: &Path,
  device_ring: RolloutRing,
  trusted_pubkeys_hex: &[String],
  extra_indicators: &[String],
) -> (SignatureEvaluation, Vec<EnrichedSignatureMatch>) {
  let mut indicators = collect_indicators_from_system_state(system_state);
  for ind in collect_indicators_from_problem_values(problems) {
    if !indicators.iter().any(|existing| existing == &ind) {
      indicators.push(ind);
    }
  }
  for extra in extra_indicators {
    let trimmed = extra.trim();
    if !trimmed.is_empty() && !indicators.iter().any(|existing| existing == trimmed) {
      indicators.push(trimmed.to_string());
    }
  }

  let effective_base = match crate::cache::resolve_effective_catalog_base_dir(base_dir) {
    Ok(dir) => dir,
    Err(err) => {
      return (
        SignatureEvaluation {
          status: SignatureEvaluationStatus::FailedClosed,
          packs_loaded: 0,
          rules_evaluated: 0,
          matches: Vec::new(),
          error: Some(format!("invalid self-hosted catalog configuration: {err}")),
        },
        Vec::new(),
      );
    }
  };

  let eval = evaluate_active_signature_packs_for_ring(
    &effective_base,
    device_ring,
    trusted_pubkeys_hex,
    &indicators,
  );
  let enriched =
    enrich_matches_with_catalog_verification(&eval.matches, &effective_base, trusted_pubkeys_hex);

  if !enriched.is_empty() {
    problems.extend(signature_matches_to_diagnose_problems(
      diagnostic_id,
      &enriched,
    ));
  }

  (eval, enriched)
}

/// Build the `signature_packs` status JSON object exposed by `knowledge_status`
///, failing closed cleanly without crashing on corrupt packs.
pub fn signature_pack_status_summary(
  base_dir: Option<&Path>,
  device_ring: RolloutRing,
  trusted_pubkeys_hex: &[String],
) -> serde_json::Value {
  let Some(dir) = base_dir else {
    return serde_json::json!({
      "status": "unavailable",
      "packs_loaded": 0,
      "rules_loaded": 0,
      "packs": [],
      "error": "agent data directory unavailable",
    });
  };

  if trusted_pubkeys_hex.iter().all(|k| k.trim().is_empty()) {
    return serde_json::json!({
      "status": "no_trusted_keys",
      "packs_loaded": 0,
      "rules_loaded": 0,
      "packs": [],
      "error": "no trusted Ed25519 keys configured",
    });
  }

  let effective_dir = match crate::cache::resolve_effective_catalog_base_dir(dir) {
    Ok(d) => d,
    Err(err) => {
      return serde_json::json!({
        "status": "failed_closed",
        "packs_loaded": 0,
        "rules_loaded": 0,
        "packs": [],
        "error": format!("invalid self-hosted catalog configuration: {err}"),
      });
    }
  };

  match load_active_signature_packs_for_ring(&effective_dir, device_ring, trusted_pubkeys_hex) {
    Ok(packs) => {
      let rules_loaded: usize = packs.iter().map(|p| p.rules.len()).sum();
      let pack_summaries: Vec<serde_json::Value> = packs
        .iter()
        .map(|p| {
          serde_json::json!({
            "pack_id": p.pack_id,
            "version": p.version,
            "sequence": p.sequence,
            "rule_count": p.rules.len(),
          })
        })
        .collect();
      serde_json::json!({
        "status": "ok",
        "packs_loaded": packs.len(),
        "rules_loaded": rules_loaded,
        "packs": pack_summaries,
        "error": serde_json::Value::Null,
      })
    }
    Err(err) => {
      warn!(
        error = %err,
        base_dir = %dir.display(),
        "knowledge_status signature pack verification failed closed"
      );
      serde_json::json!({
        "status": "failed_closed",
        "packs_loaded": 0,
        "rules_loaded": 0,
        "packs": [],
        "error": err.to_string(),
      })
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::cache::{
    IndicatorKind, KillSwitch, SIGPACK_SIG_DOMAIN, SignaturePack, SignatureRule,
    encode_signature_pack, save_kill_switch, save_verified_signature_pack,
  };
  use crate::{
    CpuMetrics, DiskMetrics, MemoryMetrics, NetworkInterface, OsInfo, ProcessInfo, ServiceInfo,
  };
  use chrono::Utc;
  use ed25519_dalek::{Signer, SigningKey};
  use rand::rngs::OsRng;
  use sha2::{Digest, Sha256};
  use uuid::Uuid;

  fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
  }

  fn sha256_prefixed(data: &[u8]) -> String {
    format!("sha256:{}", hex(&Sha256::digest(data)))
  }

  fn sign_sigpack_hex(key: &SigningKey, gz: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(SIGPACK_SIG_DOMAIN.len() + gz.len());
    msg.extend_from_slice(SIGPACK_SIG_DOMAIN);
    msg.extend_from_slice(gz);
    hex(&key.sign(&msg).to_bytes()).into_bytes()
  }

  fn write_signed_jfx_to_cache(base_dir: &Path, package_id: &str, signer: &SigningKey) {
    let mut body = serde_json::json!({
      "jfx_version": "1.0",
      "package_id": package_id,
      "version": "1.0.0",
      "metadata": {
        "name": "Verified Browser Reset",
        "description": "Reset browser hijacks",
        "author": "justfixit.ai",
        "platform": ["windows", "macos", "linux"],
        "category": "browser",
        "tags": ["browser", "popup"]
      },
      "diagnostics": { "detection_rules": [] },
      "execution": { "steps": [] },
      "rollback": { "steps": [] }
    });
    let content_hash = justfixit_jfx::recompute_content_hash(&body).unwrap();
    let sig = hex(&signer.sign(content_hash.as_bytes()).to_bytes());
    body.as_object_mut().unwrap().insert(
      "signatures".to_string(),
      serde_json::json!({
        "platform": { "signer": "justfixit.ai", "signature": sig, "certificate": "cert" },
        "content_hash": content_hash
      }),
    );
    let bytes = serde_json::to_vec_pretty(&body).unwrap();
    let mut cache = PackageCache::new(base_dir).unwrap();
    cache
      .save_package(package_id, "1.0.0", 1, &[], &[], &bytes)
      .unwrap();
  }

  fn sample_system_state_with_defender_stopped() -> SystemState {
    SystemState {
      id: Uuid::new_v4(),
      collected_at: Utc::now(),
      os_info: OsInfo {
        name: "Windows".into(),
        version: "11".into(),
        arch: "x86_64".into(),
        hostname: "test-pc".into(),
      },
      cpu: CpuMetrics {
        usage_percent: 15.0,
        core_count: 8,
        frequency_mhz: 3200,
      },
      memory: MemoryMetrics {
        total_bytes: 16_000_000_000,
        used_bytes: 4_000_000_000,
        available_bytes: 12_000_000_000,
        usage_percent: 25.0,
      },
      disks: vec![DiskMetrics {
        name: "C:".into(),
        mount_point: "C:\\".into(),
        total_bytes: 500_000_000_000,
        available_bytes: 200_000_000_000,
        usage_percent: 60.0,
        fs_type: "NTFS".into(),
      }],
      network: vec![NetworkInterface {
        name: "Ethernet".into(),
        ip_addresses: vec!["192.168.1.50".into()],
        mac_address: "AA:BB:CC:DD:EE:FF".into(),
        is_up: true,
      }],
      processes: vec![ProcessInfo {
        pid: 4242,
        name: "SearchIndexer.exe".into(),
        cpu_usage: 82.0,
        memory_bytes: 128_000_000,
      }],
      services: vec![ServiceInfo {
        name: "WinDefend".into(),
        status: ServiceStatus::Stopped,
      }],
    }
  }

  #[test]
  fn enrich_scan_and_diagnose_match_verified_pack_and_map_catalog_package() {
    let key = SigningKey::generate(&mut OsRng);
    let pk = hex(&key.verifying_key().to_bytes());
    let dir = tempfile::tempdir().unwrap();
    let packs_dir = dir.path().join("cache").join("signature-packs");

    let pkg_id = "com.justfixit.browser.hijack-proxy.reset";
    write_signed_jfx_to_cache(dir.path(), pkg_id, &key);

    let pack = SignaturePack {
      schema_version: 1,
      pack_id: "annoyware-browser-popups".into(),
      version: "2026.12.06".into(),
      sequence: 1,
      rules: vec![
        SignatureRule {
          id: "annoyware.browser.search-redirect-myway".into(),
          category: "annoyware".into(),
          severity: "high".into(),
          description: "Detects MyWay search redirect domain".into(),
          pattern: "search.myway.com".into(),
          recommended_package_id: Some(pkg_id.into()),
          indicator_kind: Some(IndicatorKind::BrowserOrigin),
        },
        SignatureRule {
          id: "malware.windows.defender-service-disabled".into(),
          category: "malware".into(),
          severity: "critical".into(),
          description: "Windows Defender service disabled".into(),
          pattern: "service:WinDefend:disabled".into(),
          recommended_package_id: Some("com.microsoft.defender.repair".into()),
          indicator_kind: Some(IndicatorKind::ServiceState),
        },
      ],
    };
    let gz = encode_signature_pack(&pack).unwrap();
    save_verified_signature_pack(
      &packs_dir,
      &pack.pack_id,
      &pack.version,
      &sha256_prefixed(&gz),
      &gz,
      &sign_sigpack_hex(&key, &gz),
      std::slice::from_ref(&pk),
    )
    .unwrap();

    // 1. Scan enrichment matches domain origin in issue evidence and verifies catalog package
    let mut scan = ScanResult {
      diagnostic_id: "diag-12345678".into(),
      issues_found: 1,
      issues: vec![Issue {
        id: "browser-hijacked".into(),
        title: "Browser homepage hijacked".into(),
        description: "Redirected to https://sub.search.myway.com/web".into(),
        severity: 0,
        category: "browser".into(),
        fix_package_id: None,
        evidence: vec![
          "https://sub.search.myway.com/web".into(),
          "https://notsearch.myway.com/safe".into(),
        ],
        local_details: Vec::new(),
      }],
      checks_run: vec![],
      scan_duration_ms: 10,
    };

    let (eval, enriched) = enrich_scan_result_with_signature_packs(
      &mut scan,
      dir.path(),
      RolloutRing::Production,
      std::slice::from_ref(&pk),
      &[],
    );
    assert_eq!(eval.status, SignatureEvaluationStatus::Ok);
    assert_eq!(enriched.len(), 1);
    assert_eq!(
      enriched[0].rule_id,
      "annoyware.browser.search-redirect-myway"
    );
    assert_eq!(enriched[0].fix_package_id.as_deref(), Some(pkg_id));
    assert!(enriched[0].catalog_verified);
    assert!(!enriched[0].revoked);
    assert_eq!(scan.issues_found, 2);
    assert!(scan.issues.iter().any(|i| i.id
      == "sigpack:annoyware-browser-popups:annoyware.browser.search-redirect-myway"
      && i.fix_package_id.as_deref() == Some(pkg_id)));
    assert!(
      scan
        .checks_run
        .iter()
        .any(|c| c.name == "signature_packs" && c.status == "ran" && c.issues_found == 1)
    );

    // 2. Diagnose enrichment collects SystemState indicators (`service:WinDefend:disabled`)
    let state = sample_system_state_with_defender_stopped();
    let mut diag_problems = Vec::new();
    let (diag_eval, diag_enriched) = enrich_diagnose_with_signature_packs(
      "diag-abcdef01",
      &state,
      &mut diag_problems,
      dir.path(),
      RolloutRing::Production,
      std::slice::from_ref(&pk),
      &[],
    );
    assert_eq!(diag_eval.status, SignatureEvaluationStatus::Ok);
    assert_eq!(diag_enriched.len(), 1);
    assert_eq!(
      diag_enriched[0].rule_id,
      "malware.windows.defender-service-disabled"
    );
    assert_eq!(diag_problems.len(), 1);
    assert_eq!(
      diag_problems[0]["fix_package_id"],
      "com.microsoft.defender.repair"
    );
    assert_eq!(diag_problems[0]["severity"], "critical");
    assert_eq!(diag_problems[0]["pack_id"], "annoyware-browser-popups");

    // 3. Knowledge status reports verified pack count and rule count
    let status = signature_pack_status_summary(
      Some(dir.path()),
      RolloutRing::Production,
      std::slice::from_ref(&pk),
    );
    assert_eq!(status["status"], "ok");
    assert_eq!(status["packs_loaded"], 1);
    assert_eq!(status["rules_loaded"], 2);
  }

  #[test]
  fn revoked_or_tampered_recommended_package_fails_closed_to_none() {
    let key = SigningKey::generate(&mut OsRng);
    let untrusted = SigningKey::generate(&mut OsRng);
    let pk = hex(&key.verifying_key().to_bytes());
    let dir = tempfile::tempdir().unwrap();

    // 1. Package signed by untrusted key cached on disk -> fail closed (fix_package_id = None)
    let tampered_id = "com.justfixit.browser.chrome-policies.unhijack";
    write_signed_jfx_to_cache(dir.path(), tampered_id, &untrusted);
    let resolved_tampered = resolve_verified_recommended_package(
      dir.path(),
      std::slice::from_ref(&pk),
      Some(tampered_id),
    );
    assert!(resolved_tampered.effective_fix_package_id.is_none());
    assert!(!resolved_tampered.catalog_verified);

    // 2. Validly signed package revoked via kill_switch.json -> fail closed
    let revoked_id = "com.justfixit.browser.popup-notifications.chrome-reset";
    write_signed_jfx_to_cache(dir.path(), revoked_id, &key);
    let ks = KillSwitch {
      revoked_packages: vec![crate::cache::RevokedPackage {
        package_id: revoked_id.into(),
        versions: vec![],
        reason: "emergency rollback".into(),
      }],
      ..KillSwitch::default()
    };
    save_kill_switch(&dir.path().join("cache"), &ks).unwrap();
    let resolved_revoked =
      resolve_verified_recommended_package(dir.path(), &[pk], Some(revoked_id));
    assert!(resolved_revoked.effective_fix_package_id.is_none());
    assert!(!resolved_revoked.catalog_verified);
    assert!(resolved_revoked.revoked);
  }

  #[test]
  fn tampered_signature_pack_fails_closed_in_scan_and_knowledge_status_without_crashing() {
    let key = SigningKey::generate(&mut OsRng);
    let pk = hex(&key.verifying_key().to_bytes());
    let dir = tempfile::tempdir().unwrap();
    let packs_dir = dir.path().join("cache").join("signature-packs");

    let pack = SignaturePack {
      schema_version: 1,
      pack_id: "corrupt-pack".into(),
      version: "1.0.0".into(),
      sequence: 1,
      rules: vec![SignatureRule {
        id: "r1".into(),
        category: "annoyware".into(),
        severity: "high".into(),
        description: "Test rule".into(),
        pattern: "evil.com".into(),
        recommended_package_id: None,
        indicator_kind: None,
      }],
    };
    let gz = encode_signature_pack(&pack).unwrap();
    save_verified_signature_pack(
      &packs_dir,
      &pack.pack_id,
      &pack.version,
      &sha256_prefixed(&gz),
      &gz,
      &sign_sigpack_hex(&key, &gz),
      std::slice::from_ref(&pk),
    )
    .unwrap();

    // Tamper payload on disk
    std::fs::write(packs_dir.join("corrupt-pack.jfxsig.gz"), b"tampered").unwrap();

    let mut scan = ScanResult {
      diagnostic_id: "diag-fail".into(),
      issues_found: 0,
      issues: vec![],
      checks_run: vec![],
      scan_duration_ms: 5,
    };
    let (eval, enriched) = enrich_scan_result_with_signature_packs(
      &mut scan,
      dir.path(),
      RolloutRing::Production,
      std::slice::from_ref(&pk),
      &["https://evil.com".into()],
    );
    assert_eq!(eval.status, SignatureEvaluationStatus::FailedClosed);
    assert!(enriched.is_empty());
    assert!(scan.issues.is_empty());
    assert!(
      scan
        .checks_run
        .iter()
        .any(|c| c.name == "signature_packs" && c.status == "error" && c.error.is_some())
    );

    let status = signature_pack_status_summary(Some(dir.path()), RolloutRing::Production, &[pk]);
    assert_eq!(status["status"], "failed_closed");
    assert_eq!(status["packs_loaded"], 0);
    assert!(status["error"].is_string());
  }

  #[test]
  fn resolve_recommended_package_fails_closed_on_invalid_id_corrupt_state_platform_revocation_and_symlink()
   {
    let key = SigningKey::generate(&mut OsRng);
    let pk = hex(&key.verifying_key().to_bytes());

    // 1. Invalid `recommended_package_id` (traversal / too few segments) fails closed
    let dir_invalid = tempfile::tempdir().unwrap();
    for bad_id in ["../evil.pkg", "not-a-reverse-domain", "com.onlytwo"] {
      let res = resolve_verified_recommended_package(
        dir_invalid.path(),
        std::slice::from_ref(&pk),
        Some(bad_id),
      );
      assert!(
        res.effective_fix_package_id.is_none(),
        "invalid package_id '{bad_id}' must fail closed"
      );
      assert!(!res.catalog_verified);
    }

    // 2. Corrupt `generations/state.json` fails closed with revoked=true
    let dir_corrupt_gen = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir_corrupt_gen.path().join("generations")).unwrap();
    std::fs::write(
      dir_corrupt_gen.path().join("generations/state.json"),
      b"{not valid json",
    )
    .unwrap();
    let res_corrupt = resolve_verified_recommended_package(
      dir_corrupt_gen.path(),
      std::slice::from_ref(&pk),
      Some("com.justfixit.browser.hijack-proxy.reset"),
    );
    assert!(res_corrupt.effective_fix_package_id.is_none());
    assert!(!res_corrupt.catalog_verified);
    assert!(res_corrupt.revoked);

    // 3. Platform-specific version revocation: catalog has 1.0.0 for current OS
    //    and 2.0.0 (latest) for another OS; revoking 1.0.0 MUST fail closed!
    let dir_plat = tempfile::tempdir().unwrap();
    let pkg_id = "com.justfixit.browser.platform-revoked";
    let mut cache = PackageCache::new(dir_plat.path()).unwrap();
    let make_signed_bytes = || {
      let mut body = serde_json::json!({
        "jfx_version": "1.0",
        "package_id": pkg_id,
        "version": "1.0.0",
        "metadata": {
          "name": "Platform Revoked Test",
          "description": "Test",
          "author": "justfixit.ai",
          "platform": ["windows", "macos", "linux"],
          "category": "browser",
          "tags": ["browser"]
        },
        "diagnostics": { "detection_rules": [] },
        "execution": { "steps": [] },
        "rollback": { "steps": [] }
      });
      let content_hash = justfixit_jfx::recompute_content_hash(&body).unwrap();
      let sig = hex(&key.sign(content_hash.as_bytes()).to_bytes());
      body.as_object_mut().unwrap().insert(
        "signatures".into(),
        serde_json::json!({
          "platform": { "signer": "justfixit.ai", "signature": sig, "certificate": "cert" },
          "content_hash": content_hash
        }),
      );
      serde_json::to_vec_pretty(&body).unwrap()
    };
    let signed_bytes = make_signed_bytes();
    let current_os = std::env::consts::OS;
    let other_os = if current_os == "windows" {
      "linux"
    } else {
      "windows"
    };
    cache
      .save_package(
        pkg_id,
        "1.0.0",
        1,
        &[current_os.to_string()],
        &[],
        &signed_bytes,
      )
      .unwrap();
    cache
      .save_package(
        pkg_id,
        "2.0.0",
        1,
        &[other_os.to_string()],
        &[],
        &signed_bytes,
      )
      .unwrap();
    save_kill_switch(
      &dir_plat.path().join("cache"),
      &KillSwitch {
        revoked_packages: vec![crate::cache::RevokedPackage {
          package_id: pkg_id.into(),
          versions: vec!["1.0.0".into()],
          reason: "platform-specific vulnerability".into(),
        }],
        ..KillSwitch::default()
      },
    )
    .unwrap();
    let res_plat = resolve_verified_recommended_package(
      dir_plat.path(),
      std::slice::from_ref(&pk),
      Some(pkg_id),
    );
    assert!(
      res_plat.effective_fix_package_id.is_none(),
      "platform-resolved revoked version 1.0.0 must fail closed even when 2.0.0 is catalog latest"
    );
    assert!(res_plat.revoked);

    // 4. Symlinked cached `.jfx` file fails closed on Unix
    #[cfg(unix)]
    {
      let dir_sym = tempfile::tempdir().unwrap();
      let sym_pkg_id = "com.justfixit.browser.symlink-test";
      write_signed_jfx_to_cache(dir_sym.path(), sym_pkg_id, &key);
      let cached_cache = PackageCache::open_active(dir_sym.path()).unwrap();
      let pkg_path = cached_cache.package_path(sym_pkg_id, "1.0.0", 1).unwrap();
      let real_copy = dir_sym.path().join("outside.jfx");
      std::fs::copy(&pkg_path, &real_copy).unwrap();
      std::fs::remove_file(&pkg_path).unwrap();
      std::os::unix::fs::symlink(&real_copy, &pkg_path).unwrap();

      let res_sym = resolve_verified_recommended_package(
        dir_sym.path(),
        std::slice::from_ref(&pk),
        Some(sym_pkg_id),
      );
      assert!(
        res_sym.effective_fix_package_id.is_none(),
        "symlinked cached .jfx must fail closed"
      );
      assert!(!res_sym.catalog_verified);
    }

    // 5. Non-ASCII diagnostic_id prefix never panics on char boundary
    let problems = signature_matches_to_diagnose_problems(
      "🎉🚀🔥диагностика",
      &[EnrichedSignatureMatch {
        pack_id: "p".into(),
        pack_version: "1.0.0".into(),
        rule_id: "r".into(),
        category: "annoyware".into(),
        severity: "high".into(),
        description: "desc".into(),
        matched_pattern: "pat".into(),
        matched_indicator: "ind".into(),
        recommended_package_id: None,
        fix_package_id: None,
        catalog_verified: false,
        revoked: false,
      }],
    );
    assert_eq!(problems.len(), 1);
    assert!(
      problems[0]["id"]
        .as_str()
        .unwrap()
        .starts_with("sigpack-r-")
    );
  }
}
