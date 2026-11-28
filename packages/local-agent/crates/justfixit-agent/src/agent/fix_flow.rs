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

/// Load and verify a certified package by id from the local cache, returning
/// both the verified package and the exact hex SHA-256 of the verified bytes
/// from a single read (eliminating double-read TOCTOU).
///
/// Enforces:
/// 1. Non-empty trust anchor (`NoTrustedKey` fail-closed).
/// 2. Load-time Ed25519 SignatureGate (`justfixit_jfx::load_verified`, RFC 8785 JCS).
/// 3. Exact `loaded.package_id == fix_package_id` binding (prevents cross-package
///    cache substitution attacks).
pub fn load_cached_verified_package_with_hash(
  cache: &PackageCache,
  fix_package_id: &str,
  trusted_key_hex: &str,
) -> Result<(VerifiedPackage, String), FixFlowError> {
  if trusted_key_hex.trim().is_empty() {
    return Err(FixFlowError::NoTrustedKey);
  }

  let bytes =
    cache
      .load_by_id(fix_package_id, None)
      .map_err(|source| FixFlowError::CacheLookup {
        id: fix_package_id.to_string(),
        source,
      })?;

  use sha2::{Digest, Sha256};
  let sha256_hex = format!("{:x}", Sha256::digest(&bytes));

  let loaded = justfixit_jfx::load_verified(&bytes, trusted_key_hex).map_err(|e| {
    FixFlowError::SignatureRejected {
      id: fix_package_id.to_string(),
      reason: e.to_string(),
    }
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
  Ok((VerifiedPackage::Legacy(legacy), sha256_hex))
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
  match load_cached_verified_package(cache, fix_package_id, trust.trusted_key_hex)? {
    VerifiedPackage::Wire(loaded) => {
      Ok(crate::agent::jfx_runner::execute_wire_package_gated(&loaded, gates, dry_run).await?)
    }
    VerifiedPackage::Legacy(package) => {
      Ok(executor::execute_package_gated(&package, trust.executor_pubkey, dry_run, gates).await?)
    }
  }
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
  if trust.trusted_key_hex.trim().is_empty() {
    return Err(FixFlowError::NoTrustedKey);
  }

  // 1. Diagnose / route.
  let decision = router.route(symptoms, platform).await?;

  // 2. Only the JFX-index fast path yields a directly-executable certified
  //    package. Anything else (local LLM, cloud) is an AI-path fallback.
  let fix_package_id = match (decision.source.as_str(), &decision.fix_package_id) {
    (JFX_INDEX_SOURCE, Some(id)) => id.clone(),
    _ => return Ok(FixFlowOutcome::LlmFallback { decision }),
  };

  // 3-5. Resolve from the cache, verify, and run through the gated executor.
  let outcome = execute_cached_package(cache, &fix_package_id, trust, gates, dry_run).await?;

  Ok(FixFlowOutcome::Executed {
    fix_package_id,
    decision,
    outcome,
  })
}
