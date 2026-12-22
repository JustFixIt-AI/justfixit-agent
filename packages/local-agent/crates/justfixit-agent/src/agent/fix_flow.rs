//! Generic discover -> load -> execute flow (AGNT-03).
//!
//! This is the product keystone: a single, package-agnostic loop that
//! diagnoses a problem, discovers a matching certified fix package from the
//! local cache (via the JFX index), verifies it at load time, and executes it
//! through the gated executor. It contains NO problem-specific code (no
//! Minecraft, no hardcoded fix IDs) — it works for ANY indexed package.
//!
//! Flow:
//!   1. `router.route(symptoms, platform)` — 3-stage diagnostic routing.
//!   2. If the decision came from the JFX index (`source == "jfx-index"`) and
//!      carries a `fix_package_id`, resolve the package bytes from the local
//!      [`PackageCache`].
//!   3. `justfixit_jfx::load_verified(bytes, trusted_key)` — the load-time
//!      Ed25519 SignatureGate (AGNT-02). Fail-closed: an unsigned, tampered, or
//!      wrong-key package is rejected here and never reaches execution.
//!   4. Deserialize the verified bytes into an executor [`JfxPackage`] and run
//!      [`executor::execute_package_gated`] — kill switch + consent + whitelist
//!      + snapshot + auto-rollback (from PR #46). No ungated path exists.
//!   5. Return a structured [`FixFlowOutcome`].
//!
//! If there is no JFX index match, the flow returns
//! [`FixFlowOutcome::LlmFallback`] so the caller can run the existing AI/LLM
//! path unchanged.

use crate::JfxPackage;
use crate::agent::executor::{self, ExecutionGates};
use crate::cache::package_cache::PackageCache;
use crate::routing::{DiagnosticRouter, RouteDecision};

/// Source tag set by the router when a diagnosis is resolved from the JFX
/// package index (SRCH-02). The generic flow keys off this to decide whether a
/// certified package is available for direct execution.
const JFX_INDEX_SOURCE: &str = "jfx-index";

/// Errors from the generic discover -> load -> execute flow.
#[derive(Debug, thiserror::Error)]
pub enum FixFlowError {
  /// Diagnostic routing failed across all stages.
  #[error("routing failed: {0}")]
  Routing(#[from] crate::routing::RoutingError),

  /// No trusted public key configured — fail-closed, refuse to load.
  #[error("no trusted public key configured (set JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX)")]
  NoTrustedKey,

  /// The package could not be resolved from the local cache.
  #[error("cache lookup failed for '{id}': {source}")]
  CacheLookup {
    id: String,
    source: crate::cache::package_cache::CacheError,
  },

  /// The load-time SignatureGate (AGNT-02) rejected the cached package.
  #[error("signature rejected for '{id}': {reason}")]
  SignatureRejected { id: String, reason: String },

  /// The verified package bytes did not deserialize into an executor package.
  #[error("package '{id}' is not a valid executor package: {reason}")]
  MalformedPackage { id: String, reason: String },

  /// Gated execution failed.
  #[error("execution failed: {0}")]
  Execution(#[from] executor::ExecutorError),
}

/// Structured result of the generic flow.
#[derive(Debug)]
pub enum FixFlowOutcome {
  /// A certified package was discovered in the cache, verified, and executed.
  Executed {
    /// The fix package id that was discovered + run.
    fix_package_id: String,
    /// The routing decision that selected it.
    decision: RouteDecision,
    /// The executor outcome (status, health deltas, rollback, etc.).
    outcome: crate::ExecutionOutcome,
  },
  /// No JFX index match — the caller should fall back to the AI/LLM path.
  LlmFallback {
    /// The routing decision (carries the LLM/cloud diagnosis).
    decision: RouteDecision,
  },
}

/// The trust root used to gate package loading and execution.
///
/// Both keys share one trust root in production, resolved by
/// `justfixit_jfx::resolve_trusted_key` in precedence order: the
/// `JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX` env override (dev/test), then the
/// compiled-in channel default baked in at build time (see
/// `justfixit-jfx/src/trust.rs`). They are threaded together so the
/// load-time gate and the executor verify path each run unchanged.
pub struct TrustContext<'a> {
  /// Trusted Ed25519 public key (64-char hex) for the load-time SignatureGate
  /// (`load_verified`).
  pub trusted_key_hex: &'a str,
  /// 32-byte Ed25519 public key the executor verifies the package's internal
  /// signature against.
  pub executor_pubkey: &'a [u8; 32],
}

/// A cached fix package that has passed the load-time Ed25519 SignatureGate
/// (`justfixit_jfx::load_verified`, RFC 8785 JCS + Ed25519).
#[derive(Debug, Clone)]
pub enum VerifiedPackage {
  /// Canonical Wire JFX 1.0 package (`execution.steps`), executed directly by
  /// [`crate::agent::jfx_runner::execute_wire_package_gated`].
  Wire(justfixit_jfx::LoadedPackage),
  /// Legacy domain `JfxPackage` (`steps: Vec<FixStep>`), retained only for
  /// backward compatibility with legacy test fixtures.
  Legacy(JfxPackage),
}

/// Load and verify a certified package by id from the local cache against one
/// or more trusted Ed25519 keys (primary + validated rotation keys),
/// returning both the verified package and the exact hex SHA-256 of the
/// verified bytes from a single read (eliminating double-read TOCTOU).
///
/// Enforces:
/// 1. Non-empty trust anchor list (`NoTrustedKey` fail-closed).
/// 2. Load-time SignatureGate honoring [`justfixit_jfx::SignatureVerificationPolicy`]
/// via [`crate::cache::resolve_hybrid_v2_trust_config`].
/// 3. Exact `loaded.package_id == fix_package_id` binding (prevents cross-package
///    cache substitution attacks).
pub fn load_cached_verified_package_with_keys_and_hash(
  cache: &PackageCache,
  fix_package_id: &str,
  trusted_keys: &[String],
) -> Result<(VerifiedPackage, String), FixFlowError> {
  load_cached_verified_package_versioned_with_keys_and_hash(
    cache,
    fix_package_id,
    None,
    trusted_keys,
  )
}

/// Version-aware variant of [`load_cached_verified_package_with_keys_and_hash`].
///
/// When `expected_version` is `Some(ver)`, loads that exact version from the
/// active cache and verifies that the cryptographically signed package version
/// matches `ver` fail-closed.
pub fn load_cached_verified_package_versioned_with_keys_and_hash(
  cache: &PackageCache,
  fix_package_id: &str,
  expected_version: Option<&str>,
  trusted_keys: &[String],
) -> Result<(VerifiedPackage, String), FixFlowError> {
  let (v2_keys, policy) = crate::cache::resolve_hybrid_v2_trust_config();
  load_cached_verified_package_versioned_with_policy_and_hash(
    cache,
    fix_package_id,
    expected_version,
    trusted_keys,
    &v2_keys,
    policy,
  )
}

/// Load and verify a certified package by id from the local cache under an
/// explicit [`justfixit_jfx::SignatureVerificationPolicy`] (`ADR-019`).
///
/// Accepts pure Hybrid v2 packages when `v2_trusted_keys` is configured (even
/// when `v1_trusted_keys` is empty) and fails closed on v1-only downgrades,
/// stripped v2 envelopes, cross-domain signatures, or `package_id` mismatches.
pub fn load_cached_verified_package_with_policy_and_hash(
  cache: &PackageCache,
  fix_package_id: &str,
  v1_trusted_keys: &[String],
  v2_trusted_keys: &[justfixit_jfx::HybridPublicKeyV2],
  policy: justfixit_jfx::SignatureVerificationPolicy,
) -> Result<(VerifiedPackage, String), FixFlowError> {
  load_cached_verified_package_versioned_with_policy_and_hash(
    cache,
    fix_package_id,
    None,
    v1_trusted_keys,
    v2_trusted_keys,
    policy,
  )
}

/// Version-aware variant of [`load_cached_verified_package_with_policy_and_hash`].
///
/// When `expected_version` is `Some(ver)`, enforces both cache version lookup
/// and signed inner `version == ver` matching before returning the verified
/// package and its raw SHA-256 hex digest.
pub fn load_cached_verified_package_versioned_with_policy_and_hash(
  cache: &PackageCache,
  fix_package_id: &str,
  expected_version: Option<&str>,
  v1_trusted_keys: &[String],
  v2_trusted_keys: &[justfixit_jfx::HybridPublicKeyV2],
  policy: justfixit_jfx::SignatureVerificationPolicy,
) -> Result<(VerifiedPackage, String), FixFlowError> {
  let has_v1 = v1_trusted_keys.iter().any(|k| !k.trim().is_empty());
  let has_v2 = !v2_trusted_keys.is_empty();
  if !has_v1 && !has_v2 {
    return Err(FixFlowError::NoTrustedKey);
  }

  let bytes = cache
    .load_by_id(fix_package_id, expected_version)
    .map_err(|source| FixFlowError::CacheLookup {
      id: fix_package_id.to_string(),
      source,
    })?;

  use sha2::{Digest, Sha256};
  let sha256_hex = format!("{:x}", Sha256::digest(&bytes));

  let loaded =
    crate::cache::load_verified_with_policy(&bytes, v1_trusted_keys, v2_trusted_keys, policy)
      .map_err(|reason| FixFlowError::SignatureRejected {
        id: fix_package_id.to_string(),
        reason,
      })?;

  if loaded.package_id != fix_package_id {
    return Err(FixFlowError::SignatureRejected {
      id: fix_package_id.to_string(),
      reason: format!(
        "signed package_id '{}' does not match requested '{}'",
        loaded.package_id, fix_package_id
      ),
    });
  }
  if let Some(ver) = expected_version
    && loaded.version != ver
  {
    return Err(FixFlowError::SignatureRejected {
      id: fix_package_id.to_string(),
      reason: format!(
        "signed version '{}' does not match requested '{}'",
        loaded.version, ver
      ),
    });
  }

  let has_wire_steps = loaded
    .raw
    .get("execution")
    .and_then(|e| e.get("steps"))
    .and_then(serde_json::Value::as_array)
    .is_some_and(|steps| !steps.is_empty());

  if has_wire_steps {
    return Ok((VerifiedPackage::Wire(loaded), sha256_hex));
  }

  let legacy: JfxPackage =
    serde_json::from_slice(&bytes).map_err(|e| FixFlowError::MalformedPackage {
      id: fix_package_id.to_string(),
      reason: e.to_string(),
    })?;
  if let Some(ver) = expected_version
    && legacy.version != ver
  {
    return Err(FixFlowError::SignatureRejected {
      id: fix_package_id.to_string(),
      reason: format!(
        "legacy package version '{}' does not match requested '{}'",
        legacy.version, ver
      ),
    });
  }
  Ok((VerifiedPackage::Legacy(legacy), sha256_hex))
}

/// Load and verify a certified package by id from the local cache against a
/// single `trusted_key_hex`, returning `(VerifiedPackage, sha256_hex)`.
pub fn load_cached_verified_package_with_hash(
  cache: &PackageCache,
  fix_package_id: &str,
  trusted_key_hex: &str,
) -> Result<(VerifiedPackage, String), FixFlowError> {
  if trusted_key_hex.trim().is_empty() {
    return Err(FixFlowError::NoTrustedKey);
  }
  load_cached_verified_package_with_keys_and_hash(
    cache,
    fix_package_id,
    &[trusted_key_hex.to_string()],
  )
}

/// Load a certified package by id from the local cache against one or more
/// trusted Ed25519 keys.
pub fn load_cached_verified_package_with_keys(
  cache: &PackageCache,
  fix_package_id: &str,
  trusted_keys: &[String],
) -> Result<VerifiedPackage, FixFlowError> {
  load_cached_verified_package_with_keys_and_hash(cache, fix_package_id, trusted_keys)
    .map(|(pkg, _)| pkg)
}

/// Load a certified package by id from the local cache: resolve the bytes
/// (latest version for this platform) and pass the load-time Ed25519
/// SignatureGate (`justfixit_jfx::load_verified`, fail-closed).
pub fn load_cached_verified_package(
  cache: &PackageCache,
  fix_package_id: &str,
  trusted_key_hex: &str,
) -> Result<VerifiedPackage, FixFlowError> {
  load_cached_verified_package_with_hash(cache, fix_package_id, trusted_key_hex).map(|(pkg, _)| pkg)
}

/// Load a legacy domain [`JfxPackage`] from the local cache (retained for
/// legacy callers; prefer [`load_cached_verified_package`] for Wire JFX 1.0).
pub fn load_cached_package(
  cache: &PackageCache,
  fix_package_id: &str,
  trusted_key_hex: &str,
) -> Result<JfxPackage, FixFlowError> {
  match load_cached_verified_package(cache, fix_package_id, trusted_key_hex)? {
    VerifiedPackage::Legacy(pkg) => Ok(pkg),
    VerifiedPackage::Wire(loaded) => {
      serde_json::from_value(loaded.raw).map_err(|e| FixFlowError::MalformedPackage {
        id: fix_package_id.to_string(),
        reason: e.to_string(),
      })
    }
  }
}

/// Optional caller-supplied symptom/problem context unioned with the verified
/// signed package metadata when computing a post-routing [`BackupScope`].
///
#[derive(Debug, Clone, Copy, Default)]
pub struct BackupScopeContext<'a> {
  pub category: &'a str,
  pub title: &'a str,
  pub summary: &'a str,
}

/// Resolve the effective [`ExecutionGates`] for a verified package.
///
/// When `gates.explicit_backup_scope()` is `Some(scope)`, preserves the caller's
/// explicit scope. When `None` (no caller override), derives the scope AFTER
/// routing and Ed25519 verification from the signed package's own metadata
/// unioned with `context`, preventing pre-routing callers from
/// freezing `TargetedFiles` on malware/security or deep-system packages.
pub(crate) fn resolve_gates_for_verified_package(
  verified: &VerifiedPackage,
  gates: &ExecutionGates,
  context: Option<&BackupScopeContext<'_>>,
) -> (ExecutionGates, crate::agent::snapshot::BackupScope) {
  if let Some(explicit) = gates.explicit_backup_scope() {
    return (gates.clone(), explicit);
  }
  let ctx = context.copied().unwrap_or_default();
  let rec = crate::agent::snapshot::recommend_backup_scope_for_verified_package(
    verified,
    ctx.category,
    ctx.title,
    ctx.summary,
    false,
    false,
  );
  (
    gates.clone().with_backup_scope(rec.recommended_scope),
    rec.recommended_scope,
  )
}

/// Decode a hex string into bytes, returning `None` on odd length or invalid hex.
fn decode_hex_bytes(hex_str: &str) -> Option<Vec<u8>> {
  let s = hex_str.trim();
  if !s.len().is_multiple_of(2) {
    return None;
  }
  let mut out = Vec::with_capacity(s.len() / 2);
  for chunk in s.as_bytes().chunks_exact(2) {
    let pair = std::str::from_utf8(chunk).ok()?;
    out.push(u8::from_str_radix(pair, 16).ok()?);
  }
  Some(out)
}

/// Decode a 64-character hex Ed25519 public key into 32 bytes.
fn decode_ed25519_pubkey_hex(hex_str: &str) -> Option<[u8; 32]> {
  let bytes = decode_hex_bytes(hex_str)?;
  bytes.try_into().ok()
}

/// Execute an already-verified [`VerifiedPackage`] through the single gated
/// entry point (kill switch + consent + whitelist + snapshot + auto-rollback),
/// resolving `BackupScope` from verified signed package metadata unioned with
/// `context` whenever `gates.explicit_backup_scope()` is `None`.
pub async fn execute_verified_package_with_keys_and_context(
  verified: VerifiedPackage,
  trusted_keys: &[String],
  gates: &ExecutionGates,
  context: Option<&BackupScopeContext<'_>>,
  dry_run: bool,
) -> Result<(crate::ExecutionOutcome, crate::agent::snapshot::BackupScope), FixFlowError> {
  let (resolved_gates, resolved_scope) =
    resolve_gates_for_verified_package(&verified, gates, context);
  let outcome = match verified {
    VerifiedPackage::Wire(loaded) => {
      crate::agent::jfx_runner::execute_wire_package_gated(&loaded, &resolved_gates, dry_run)
        .await?
    }
    VerifiedPackage::Legacy(package) => {
      let decoded: Vec<[u8; 32]> = trusted_keys
        .iter()
        .filter_map(|k| decode_ed25519_pubkey_hex(k))
        .collect();
      if decoded.is_empty() {
        return Err(FixFlowError::NoTrustedKey);
      }
      let canonical = executor::canonical_package_bytes(&package);
      let sig_bytes = decode_hex_bytes(&package.signature);
      let chosen = sig_bytes
        .as_deref()
        .and_then(|sig| {
          decoded
            .iter()
            .find(|pk| crate::security::signatures::verify_signature(pk, &canonical, sig).is_ok())
        })
        .unwrap_or(&decoded[0]);
      executor::execute_package_gated(&package, chosen, dry_run, &resolved_gates).await?
    }
  };
  Ok((outcome, resolved_scope))
}

/// Execute a cached certified package verified against one or more trusted
/// Ed25519 keys (primary + validated rotation keys), resolving
/// `BackupScope` from verified signed package metadata unioned with `context`
/// whenever `gates.explicit_backup_scope()` is `None`.
pub async fn execute_cached_package_with_keys_and_context(
  cache: &PackageCache,
  fix_package_id: &str,
  trusted_keys: &[String],
  gates: &ExecutionGates,
  context: Option<&BackupScopeContext<'_>>,
  dry_run: bool,
) -> Result<(crate::ExecutionOutcome, crate::agent::snapshot::BackupScope), FixFlowError> {
  let verified = load_cached_verified_package_with_keys(cache, fix_package_id, trusted_keys)?;
  execute_verified_package_with_keys_and_context(verified, trusted_keys, gates, context, dry_run)
    .await
}

/// Execute a cached certified package verified against one or more trusted
/// Ed25519 keys (primary + validated rotation keys).
pub async fn execute_cached_package_with_keys(
  cache: &PackageCache,
  fix_package_id: &str,
  trusted_keys: &[String],
  gates: &ExecutionGates,
  dry_run: bool,
) -> Result<crate::ExecutionOutcome, FixFlowError> {
  execute_cached_package_with_keys_and_context(
    cache,
    fix_package_id,
    trusted_keys,
    gates,
    None,
    dry_run,
  )
  .await
  .map(|(outcome, _)| outcome)
}

/// Execute a cached certified package through the single gated entry point,
/// resolving `BackupScope` from the verified signed package metadata unioned with
/// `context` whenever `gates.explicit_backup_scope()` is `None`.
pub async fn execute_cached_package_with_context(
  cache: &PackageCache,
  fix_package_id: &str,
  trust: &TrustContext<'_>,
  gates: &ExecutionGates,
  context: Option<&BackupScopeContext<'_>>,
  dry_run: bool,
) -> Result<(crate::ExecutionOutcome, crate::agent::snapshot::BackupScope), FixFlowError> {
  let verified = load_cached_verified_package(cache, fix_package_id, trust.trusted_key_hex)?;
  let (resolved_gates, resolved_scope) =
    resolve_gates_for_verified_package(&verified, gates, context);
  let outcome = match verified {
    VerifiedPackage::Wire(loaded) => {
      crate::agent::jfx_runner::execute_wire_package_gated(&loaded, &resolved_gates, dry_run)
        .await?
    }
    VerifiedPackage::Legacy(package) => {
      executor::execute_package_gated(&package, trust.executor_pubkey, dry_run, &resolved_gates)
        .await?
    }
  };
  Ok((outcome, resolved_scope))
}

/// Execute a cached certified package through the single gated entry point
/// (kill switch + consent + whitelist + snapshot + auto-rollback). Shared by
/// `discover_and_fix`, `RepairLoop`, and the Fix It path (`approve_and_execute_fix`).
pub async fn execute_cached_package(
  cache: &PackageCache,
  fix_package_id: &str,
  trust: &TrustContext<'_>,
  gates: &ExecutionGates,
  dry_run: bool,
) -> Result<crate::ExecutionOutcome, FixFlowError> {
  execute_cached_package_with_context(cache, fix_package_id, trust, gates, None, dry_run)
    .await
    .map(|(outcome, _)| outcome)
}

/// Run the generic discover -> load -> execute loop with optional caller
/// problem/symptom context for post-routing backup-scope resolution, returning
/// both the [`FixFlowOutcome`] and the resolved [`BackupScope`] (when executed).
#[allow(clippy::too_many_arguments)]
pub async fn diagnose_and_fix_with_context(
  router: &DiagnosticRouter,
  cache: &PackageCache,
  symptoms: &[String],
  platform: &str,
  trust: &TrustContext<'_>,
  gates: &ExecutionGates,
  context: Option<&BackupScopeContext<'_>>,
  dry_run: bool,
) -> Result<(FixFlowOutcome, Option<crate::agent::snapshot::BackupScope>), FixFlowError> {
  if trust.trusted_key_hex.trim().is_empty() {
    return Err(FixFlowError::NoTrustedKey);
  }

  // 1. Diagnose / route.
  let decision = router.route(symptoms, platform).await?;

  // 2. Only the JFX-index fast path yields a directly-executable certified
  //    package. Anything else (local LLM, cloud) is an AI-path fallback.
  let fix_package_id = match (decision.source.as_str(), &decision.fix_package_id) {
    (JFX_INDEX_SOURCE, Some(id)) => id.clone(),
    _ => return Ok((FixFlowOutcome::LlmFallback { decision }, None)),
  };

  // 3-5. Resolve from the cache, verify, derive post-routing BackupScope from
  //      verified package metadata + symptom context when no explicit override
  //      was supplied, and run through the gated executor.
  let symptom_summary = symptoms.join(" ");
  let merged_summary = match context {
    Some(ctx) if !ctx.summary.is_empty() => format!("{} {symptom_summary}", ctx.summary),
    _ => symptom_summary,
  };
  let effective_ctx = BackupScopeContext {
    category: context.map_or("", |c| c.category),
    title: context.map_or("", |c| c.title),
    summary: &merged_summary,
  };
  let (outcome, resolved_scope) = execute_cached_package_with_context(
    cache,
    &fix_package_id,
    trust,
    gates,
    Some(&effective_ctx),
    dry_run,
  )
  .await?;

  Ok((
    FixFlowOutcome::Executed {
      fix_package_id,
      decision,
      outcome,
    },
    Some(resolved_scope),
  ))
}

/// Run the generic discover -> load -> execute loop against one or more trusted
/// Ed25519 keys (primary + validated rotation keys) with optional
/// caller problem/symptom context for post-routing backup-scope resolution.
#[allow(clippy::too_many_arguments)]
pub async fn diagnose_and_fix_with_keys_and_context(
  router: &DiagnosticRouter,
  cache: &PackageCache,
  symptoms: &[String],
  platform: &str,
  trusted_keys: &[String],
  gates: &ExecutionGates,
  context: Option<&BackupScopeContext<'_>>,
  dry_run: bool,
) -> Result<(FixFlowOutcome, Option<crate::agent::snapshot::BackupScope>), FixFlowError> {
  let (v2_keys, _) = crate::cache::resolve_hybrid_v2_trust_config();
  if !trusted_keys.iter().any(|k| !k.trim().is_empty()) && v2_keys.is_empty() {
    return Err(FixFlowError::NoTrustedKey);
  }

  let decision = router.route(symptoms, platform).await?;
  let fix_package_id = match (decision.source.as_str(), &decision.fix_package_id) {
    (JFX_INDEX_SOURCE, Some(id)) => id.clone(),
    _ => return Ok((FixFlowOutcome::LlmFallback { decision }, None)),
  };

  let symptom_summary = symptoms.join(" ");
  let merged_summary = match context {
    Some(ctx) if !ctx.summary.is_empty() => format!("{} {symptom_summary}", ctx.summary),
    _ => symptom_summary,
  };
  let effective_ctx = BackupScopeContext {
    category: context.map_or("", |c| c.category),
    title: context.map_or("", |c| c.title),
    summary: &merged_summary,
  };
  let (outcome, resolved_scope) = execute_cached_package_with_keys_and_context(
    cache,
    &fix_package_id,
    trusted_keys,
    gates,
    Some(&effective_ctx),
    dry_run,
  )
  .await?;

  Ok((
    FixFlowOutcome::Executed {
      fix_package_id,
      decision,
      outcome,
    },
    Some(resolved_scope),
  ))
}

/// Run the generic discover -> load -> execute loop against one or more trusted
/// Ed25519 keys (primary + validated rotation keys).
pub async fn diagnose_and_fix_with_keys(
  router: &DiagnosticRouter,
  cache: &PackageCache,
  symptoms: &[String],
  platform: &str,
  trusted_keys: &[String],
  gates: &ExecutionGates,
  dry_run: bool,
) -> Result<FixFlowOutcome, FixFlowError> {
  diagnose_and_fix_with_keys_and_context(
    router,
    cache,
    symptoms,
    platform,
    trusted_keys,
    gates,
    None,
    dry_run,
  )
  .await
  .map(|(outcome, _)| outcome)
}

/// Run the generic discover -> load -> execute loop for a diagnosed problem.
pub async fn diagnose_and_fix(
  router: &DiagnosticRouter,
  cache: &PackageCache,
  symptoms: &[String],
  platform: &str,
  trust: &TrustContext<'_>,
  gates: &ExecutionGates,
  dry_run: bool,
) -> Result<FixFlowOutcome, FixFlowError> {
  diagnose_and_fix_with_context(
    router, cache, symptoms, platform, trust, gates, None, dry_run,
  )
  .await
  .map(|(outcome, _)| outcome)
}

#[cfg(test)]
mod hybrid_v2_fix_flow_tests {
  use super::*;
  use ed25519_dalek::{Signer, SigningKey};
  use justfixit_jfx::{
    HybridDomain, HybridKeyPairV2, SignatureVerificationPolicy, canonical_package_bytes,
    recompute_content_hash, recompute_content_hash_sha384, sign_hybrid_v2,
  };
  use rand::rngs::OsRng;

  fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
  }

  fn sample_wire_body() -> serde_json::Value {
    serde_json::json!({
      "jfx_version": "1.0",
      "package_id": "com.justfixit.test.hybrid-fix-flow",
      "version": "1.0.0",
      "metadata": {
        "name": "Hybrid Fix Flow Test",
        "description": "Verifies Hybrid v2 enforcement at fix_flow load boundary",
        "category": "network"
      },
      "execution": {
        "steps": [
          { "step": 1, "action": "LOG 'hybrid v2 ok'", "on_fail": "ABORT" }
        ]
      },
      "rollback": { "steps": [] }
    })
  }

  fn save_pkg_to_temp_cache(pkg_bytes: &[u8]) -> (tempfile::TempDir, PackageCache) {
    let dir = tempfile::tempdir().unwrap();
    let mut cache = PackageCache::new(dir.path()).unwrap();
    let platforms = vec![
      "macos".to_string(),
      "linux".to_string(),
      "windows".to_string(),
    ];
    cache
      .save_package(
        "com.justfixit.test.hybrid-fix-flow",
        "1.0.0",
        1,
        &platforms,
        &[],
        pkg_bytes,
      )
      .unwrap();
    (dir, cache)
  }

  #[test]
  fn fix_flow_accepts_pure_hybrid_v2_and_rejects_v1_stripped_and_cross_domain() {
    let v1_key = SigningKey::generate(&mut OsRng);
    let v1_pub = hex(&v1_key.verifying_key().to_bytes());
    let v2_key = HybridKeyPairV2::generate("prod-pqc-2026").unwrap();

    let body = sample_wire_body();
    let content_hash = recompute_content_hash(&body).unwrap();
    let content_hash_sha384 = recompute_content_hash_sha384(&body).unwrap();
    let canonical = canonical_package_bytes(&body).unwrap();
    let v1_sig = hex(&v1_key.sign(content_hash.as_bytes()).to_bytes());
    let v2_env_jfx = sign_hybrid_v2(HybridDomain::Jfx, &canonical, &v2_key).unwrap();
    let v2_env_cross = sign_hybrid_v2(HybridDomain::Catalog, &canonical, &v2_key).unwrap();

    // 1. Pure Hybrid v2 package (no v1 signature, empty v1 trust keys) succeeds under HybridV2Required
    let mut pure_v2 = body.clone();
    pure_v2.as_object_mut().unwrap().insert(
      "signatures".into(),
      serde_json::json!({
        "content_hash": content_hash,
        "content_hash_sha384": content_hash_sha384,
        "v2": v2_env_jfx
      }),
    );
    let (_d1, cache1) = save_pkg_to_temp_cache(&serde_json::to_vec(&pure_v2).unwrap());
    let (verified, _hash) = load_cached_verified_package_with_policy_and_hash(
      &cache1,
      "com.justfixit.test.hybrid-fix-flow",
      &[],
      std::slice::from_ref(v2_key.public_key()),
      SignatureVerificationPolicy::HybridV2Required,
    )
    .expect("pure Hybrid v2 package must load at fix_flow boundary under HybridV2Required");
    assert!(matches!(verified, VerifiedPackage::Wire(_)));

    // 2. v1-only package rejected under HybridV2Required
    let mut v1_only = body.clone();
    v1_only.as_object_mut().unwrap().insert(
      "signatures".into(),
      serde_json::json!({
        "platform": { "signer": "justfixit.ai", "signature": v1_sig, "certificate": "cert" },
        "content_hash": content_hash,
        "signature_format": "ed25519"
      }),
    );
    let (_d2, cache2) = save_pkg_to_temp_cache(&serde_json::to_vec(&v1_only).unwrap());
    assert!(matches!(
      load_cached_verified_package_with_policy_and_hash(
        &cache2,
        "com.justfixit.test.hybrid-fix-flow",
        std::slice::from_ref(&v1_pub),
        std::slice::from_ref(v2_key.public_key()),
        SignatureVerificationPolicy::HybridV2Required,
      ),
      Err(FixFlowError::SignatureRejected { .. })
    ));

    // 3. Stripped-v2 downgrade (v1 valid + content_hash_sha384 present, signatures.v2 removed) fails closed
    let mut stripped_v2 = body.clone();
    stripped_v2.as_object_mut().unwrap().insert(
      "signatures".into(),
      serde_json::json!({
        "platform": { "signer": "justfixit.ai", "signature": v1_sig, "certificate": "cert" },
        "content_hash": content_hash,
        "content_hash_sha384": content_hash_sha384,
        "signature_format": "ed25519"
      }),
    );
    let (_d3, cache3) = save_pkg_to_temp_cache(&serde_json::to_vec(&stripped_v2).unwrap());
    for policy in [
      SignatureVerificationPolicy::HybridV2Required,
      SignatureVerificationPolicy::DualTransition {
        require_v2_when_present: true,
      },
    ] {
      assert!(matches!(
        load_cached_verified_package_with_policy_and_hash(
          &cache3,
          "com.justfixit.test.hybrid-fix-flow",
          std::slice::from_ref(&v1_pub),
          std::slice::from_ref(v2_key.public_key()),
          policy,
        ),
        Err(FixFlowError::SignatureRejected { .. })
      ));
    }

    // 4. Cross-domain HybridDomain::Catalog signature fails closed under both policies
    let mut cross_domain = body;
    cross_domain.as_object_mut().unwrap().insert(
      "signatures".into(),
      serde_json::json!({
        "platform": { "signer": "justfixit.ai", "signature": v1_sig, "certificate": "cert" },
        "content_hash": content_hash,
        "content_hash_sha384": content_hash_sha384,
        "signature_format": "ed25519",
        "v2": v2_env_cross
      }),
    );
    let (_d4, cache4) = save_pkg_to_temp_cache(&serde_json::to_vec(&cross_domain).unwrap());
    for policy in [
      SignatureVerificationPolicy::HybridV2Required,
      SignatureVerificationPolicy::DualTransition {
        require_v2_when_present: true,
      },
    ] {
      assert!(matches!(
        load_cached_verified_package_with_policy_and_hash(
          &cache4,
          "com.justfixit.test.hybrid-fix-flow",
          std::slice::from_ref(&v1_pub),
          std::slice::from_ref(v2_key.public_key()),
          policy,
        ),
        Err(FixFlowError::SignatureRejected { .. })
      ));
    }
  }
}
