//! Configuration and supporting types for the autonomous repair loop.

use crate::ExecutionOutcome;
use crate::routing::RouteDecision;
use crate::safety::tier_classifier::SafetyTier;
use std::time::Duration;

// ---------------------------------------------------------------------------
// RepairLoopConfig
// ---------------------------------------------------------------------------

/// Configuration for the autonomous repair loop.
#[derive(Debug, Clone)]
pub struct RepairLoopConfig {
  /// Interval between health polls. Default: 60s.
  pub poll_interval: Duration,
  /// Health score threshold below which anomalies trigger diagnosis. Default: 50.
  pub anomaly_threshold: u8,
  /// Minimum routing confidence to proceed with a fix. Default: 0.60.
  pub min_confidence: f32,
  /// If true, run the full cycle but skip actual JFX execution. Default: false.
  pub dry_run: bool,
  /// Maximum consecutive failures before the circuit breaker opens. Default: 3.
  pub max_consecutive_failures: u32,
  /// Maximum recovery attempts per anomaly before giving up. Default: 3.
  pub max_recovery_attempts: u32,
  /// Maximum fix candidates to try per diagnosis before giving up. Default: 5.
  pub max_fix_candidates: u32,
  /// Highest safety tier that enters the auto-execute path.
  ///
  /// Candidates at this tier or below are placed in the `executable` vec and
  /// run through `execute_package_gated` without user interaction.
  /// Candidates above this tier (but at Consent level) surface as
  /// `ConsentRequired`; Block-tier candidates are silently dropped.
  ///
  /// Default: `SafetyTier::Notify` — preserves the existing Auto+Notify
  /// behavior for all callers that use `RepairLoopConfig::default()`.
  ///
  /// The autonomous daemon sets this to `SafetyTier::Auto` so that only
  /// Tier-1 fixes execute silently in the background.
  pub auto_exec_max_tier: SafetyTier,
  /// Agent base directory (e.g. `~/.justfixit`) used to evaluate BOTH the local
  /// `KILL_SWITCH` file and the remote signed catalog kill switch
  /// (`<base_dir>/cache/kill_switch.json`, ADR-018 Phase 2), as well as active
  /// verified `.jfxsig.gz` signature packs (`ADR-018 Phase 4`).
  ///
  /// When `None`, defaults to `dirs::home_dir().map(|h| h.join(".justfixit"))`
  /// for kill-switch execution gates and disables automatic signature-pack
  /// loading in unit tests that do not supply a base directory.
  pub kill_switch_base_dir: Option<std::path::PathBuf>,
  /// Rollout ring used when loading active `.jfxsig.gz` signature packs under
  /// `kill_switch_base_dir`. Defaults to [`crate::cache::RolloutRing::Production`].
  pub signature_pack_ring: crate::cache::RolloutRing,
  /// Optional explicit trusted Ed25519 public keys (64-char hex) for verifying
  /// active `.jfxsig.gz` signature packs. When `None`, resolves
  /// keys from [`crate::cache::resolve_all_trusted_jfx_keys`].
  pub signature_pack_trusted_keys: Option<Vec<String>>,
  /// Local user opt-in consent metadata read from `<base_dir>/settings.json`
  /// required when `dry_run == false` for Tier-1 autonomous fixes.
  pub background_consent: Option<crate::agent::executor::LocalBackgroundConsentState>,
}

impl Default for RepairLoopConfig {
  fn default() -> Self {
    Self {
      poll_interval: Duration::from_secs(60),
      anomaly_threshold: 50,
      min_confidence: 0.60,
      dry_run: false,
      max_consecutive_failures: 3,
      max_recovery_attempts: 3,
      max_fix_candidates: 5,
      auto_exec_max_tier: SafetyTier::Notify,
      kill_switch_base_dir: None,
      signature_pack_ring: crate::cache::RolloutRing::Production,
      signature_pack_trusted_keys: None,
      background_consent: None,
    }
  }
}

// ---------------------------------------------------------------------------
// Recovery types
// ---------------------------------------------------------------------------

/// Strategy chosen by the recovery engine after a failed attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryStrategy {
  /// Re-diagnose with failure context added to symptoms, exclude failed fix.
  RetryWithContext,
  /// All recovery paths exhausted — give up on this anomaly.
  Exhausted,
}

/// Mutable context threaded through recovery attempts.
#[derive(Debug, Clone, Default)]
pub struct RecoveryContext {
  /// Current attempt number (1-indexed).
  pub attempt: u32,
  /// Extra symptoms injected from prior failures.
  pub extra_symptoms: Vec<String>,
  /// Fix IDs to exclude (already tried and failed).
  pub excluded_fix_ids: Vec<String>,
  /// Chain of prior errors for learning pipeline.
  pub prior_errors: Vec<String>,
}

/// Record of a single fix attempt within a fix chain.
#[derive(Debug, Clone)]
pub struct FixAttempt {
  /// Fix package ID that was tried.
  pub fix_id: String,
  /// Score from the resolver ranking.
  pub score: f32,
  /// Whether the fix succeeded.
  pub success: bool,
  /// Error message (if failed).
  pub error: Option<String>,
}

/// Context about the fix chain passed to outcome recording (D-10, D-11).
///
/// Tracks position within the chain so the RAG corpus captures
/// per-attempt metadata for future fix ranking.
#[derive(Debug, Clone, Default)]
pub struct ChainContext {
  /// 1-indexed position of this attempt in the chain.
  pub attempt_number: u32,
  /// Total executable candidates being tried in this chain.
  pub total_candidates: u32,
  /// Safety tier at the time of this attempt (e.g., "Auto", "Notify").
  pub tier: String,
}

// ---------------------------------------------------------------------------
// RepairAction — outcome of a single run_once() cycle
// ---------------------------------------------------------------------------

/// The result of a single Observe -> Think -> Act -> Verify cycle.
#[derive(Debug)]
pub enum RepairAction {
  /// System is healthy, no action needed.
  Healthy,
  /// Diagnosis failed — all routing stages errored.
  DiagnosisFailed { error: String },
  /// Routing returned a diagnosis but confidence was too low to act.
  LowConfidence { confidence: f32, diagnosis: String },
  /// Diagnosis succeeded but no fix package was identified.
  NoFixAvailable { diagnosis: String },
  /// Circuit breaker is open — too many consecutive failures.
  CircuitBreakerOpen,
  /// Dry-run proposal: fix passed verification and safety gates, but no
  /// snapshot or system modification occurred.
  ///
  /// Distinct from [`RepairAction::FixApplied`] so neither the UI, durable
  /// state store, nor RAG/telemetry pipelines mistake a dry-run for a real fix.
  Proposed {
    outcome: ExecutionOutcome,
    decision: RouteDecision,
  },
  /// Fix was applied and verified.
  FixApplied {
    outcome: ExecutionOutcome,
    decision: RouteDecision,
  },
  /// Fix execution failed.
  FixFailed {
    error: String,
    decision: RouteDecision,
  },
  /// All recovery attempts exhausted for this anomaly.
  RecoveryExhausted {
    attempts: u32,
    last_error: String,
    /// All fix attempts made in the chain (empty for legacy single-fix path).
    fix_chain: Vec<FixAttempt>,
  },
  /// Safety tier requires user consent before execution.
  ConsentRequired {
    decision: RouteDecision,
    tier: crate::safety::tier_classifier::TierDecision,
  },
  /// Safety tier blocked execution entirely.
  TierBlocked {
    decision: RouteDecision,
    tier: crate::safety::tier_classifier::TierDecision,
  },
}

// ---------------------------------------------------------------------------
// RepairLoopError
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum RepairLoopError {
  #[error("diagnostics collection failed: {0}")]
  DiagnosticsFailed(String),

  #[error("model phase transition failed: {0}")]
  PhaseTransitionFailed(String),

  #[error("fix resolution failed: {0}")]
  FixResolutionFailed(String),

  #[error("execution failed: {0}")]
  ExecutionFailed(String),
}
