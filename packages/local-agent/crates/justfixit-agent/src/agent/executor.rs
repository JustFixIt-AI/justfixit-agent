//! JFX package execution engine.
//!
//! Responsible for:
//!   1. Parsing a JFX package
//!   2. Verifying its cryptographic signature
//!   3. Checking prerequisites
//!   4. Creating a system snapshot
//!   5. Executing fix steps in sequence
//!   6. Monitoring health during execution
//!   7. Reporting the outcome

use crate::agent::health;
use crate::agent::snapshot;
use crate::fix::privilege::{PrivilegeError, PrivilegeEscalation};
use crate::safety::backup_detection::{BackupStatus, detect_backup_status};
use crate::security::command_whitelist;
use crate::security::signatures;
use crate::{
  ExecutionOutcome, ExecutionStatus, FailurePolicy, FixStep, HealthScore, JfxPackage,
  PrerequisiteCheck, StepAction,
};
use chrono::Utc;
use serde_json;
use std::time::Duration;
use tracing::{debug, error, info, instrument, warn};

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum ExecutorError {
  #[error("signature verification failed: {0}")]
  SignatureInvalid(String),

  #[error("prerequisite not met: {0}")]
  PrerequisiteNotMet(String),

  #[error("snapshot creation failed: {0}")]
  SnapshotFailed(String),

  #[error("step execution failed at step {step}: {message}")]
  StepFailed { step: u32, message: String },

  #[error("health degradation during execution: score dropped to {score}")]
  HealthDegraded { score: u8 },

  #[error("circuit breaker open — manual approval required")]
  CircuitBreakerOpen,

  #[error("execution aborted")]
  Aborted,

  #[error("pre-flight validation failed: {0} errors")]
  PreflightFailed(usize),

  #[error("execution refused: kill switch engaged ({0})")]
  KillSwitchEngaged(String),

  #[error("execution refused: consent token invalid or missing")]
  ConsentInvalid,
}

// ---------------------------------------------------------------------------
// Execution gates (FIX-H / SEC-CRIT-2 / W1)
// ---------------------------------------------------------------------------

/// Local user opt-in consent state read from `<base_dir>/settings.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalBackgroundConsentState {
  pub enabled: bool,
  pub consent_at: String,
  pub policy_version: String,
}

/// Mandatory elevated consent binding verified inside [`ConsentGate::ElevatedBinding`]
/// before any elevated package execution begins.
#[derive(Debug, Clone)]
pub struct ElevatedConsentBinding {
  pub proof: crate::agent::helper_ipc::ElevatedConsentProof,
  pub expected_caller_id: String,
  pub expected_package_id: String,
  pub expected_content_hash: String,
  pub expected_step_indices: Option<Vec<usize>>,
  pub expected_backup_scope: snapshot::BackupScope,
  pub is_tier1_auto_package: bool,
  pub local_auto_fix_opt_in: Option<LocalBackgroundConsentState>,
  pub now_unix: i64,
}

impl ElevatedConsentBinding {
  /// Verify the elevated consent proof against expected caller, package,
  /// content hash, step slice, backup scope, TTL, and mode-specific policy,
  /// returning a specific diagnostic reason on failure.
  pub fn verify_detailed(&self) -> Result<(), String> {
    use subtle::ConstantTimeEq;

    self.proof.validate_envelope(self.now_unix)?;

    if self.expected_caller_id.trim().is_empty()
      || !bool::from(
        self
          .proof
          .caller_id
          .as_bytes()
          .ct_eq(self.expected_caller_id.as_bytes()),
      )
    {
      return Err(format!(
        "consent_proof caller_id '{}' does not match OS-verified caller '{}'",
        self.proof.caller_id, self.expected_caller_id
      ));
    }

    if self.expected_package_id.trim().is_empty()
      || !bool::from(
        self
          .proof
          .package_id
          .as_bytes()
          .ct_eq(self.expected_package_id.as_bytes()),
      )
    {
      return Err(format!(
        "consent_proof package_id '{}' does not match verified package '{}'",
        self.proof.package_id, self.expected_package_id
      ));
    }

    if !PrivilegeEscalation::is_valid_sha256_content_hash(&self.expected_content_hash)
      || !bool::from(
        self
          .proof
          .expected_content_hash
          .as_bytes()
          .ct_eq(self.expected_content_hash.as_bytes()),
      )
    {
      return Err(
        "consent_proof expected_content_hash does not match verified package hash".into(),
      );
    }

    if self.proof.step_indices != self.expected_step_indices {
      return Err("consent_proof step_indices does not match requested step slice".into());
    }

    if self.proof.backup_scope != self.expected_backup_scope {
      return Err(format!(
        "consent_proof backup_scope '{}' does not match resolved scope '{}'",
        self.proof.backup_scope, self.expected_backup_scope
      ));
    }

    if let crate::agent::helper_ipc::ElevatedConsentMode::BackgroundTier1 {
      policy_version,
      consent_at,
    } = &self.proof.mode
    {
      if !self.is_tier1_auto_package {
        return Err(format!(
          "refusing BackgroundTier1 elevated execution: package '{}' is not Tier-1 Auto low-risk non-destructive",
          self.expected_package_id
        ));
      }
      let Some(ref local) = self.local_auto_fix_opt_in else {
        return Err(
          "refusing BackgroundTier1 elevated execution: local background_auto_fix_enabled setting is missing or disabled"
            .into(),
        );
      };
      if !local.enabled
        || local.policy_version.trim().is_empty()
        || chrono::DateTime::parse_from_rfc3339(local.consent_at.trim()).is_err()
      {
        return Err(
          "refusing BackgroundTier1 elevated execution: local background_auto_fix_enabled opt-in is not validly consented"
            .into(),
        );
      }
      if !bool::from(
        local
          .policy_version
          .trim()
          .as_bytes()
          .ct_eq(policy_version.trim().as_bytes()),
      ) || !bool::from(
        local
          .consent_at
          .trim()
          .as_bytes()
          .ct_eq(consent_at.trim().as_bytes()),
      ) {
        return Err(
          "refusing BackgroundTier1 elevated execution: proof metadata does not match local settings.json consent"
            .into(),
        );
      }
    }

    Ok(())
  }
}

/// Consent requirement carried into the canonical executor.
///
/// Every execution path must supply an explicit consent variant; there is no
/// bypass variant.
#[derive(Debug, Clone)]
pub enum ConsentGate {
  /// A consent token must match `expected` exactly (constant-time).
  Token { expected: String, provided: String },
  /// Autonomous background Tier-1 execution bound to local opt-in consent metadata.
  BackgroundTier1 {
    policy_version: String,
    consent_at: String,
  },
  /// Elevated execution consent bound to a verified [`ElevatedConsentProof`],
  /// caller identity, package hash, step slice, and backup scope.
  ElevatedBinding(Box<ElevatedConsentBinding>),
  /// Read-only dry-run preview (`dry_run == true` only; fails closed if `dry_run == false`).
  DryRunPreview,
}

impl ConsentGate {
  /// Build a token gate from an expected + provided pair.
  pub fn token(expected: String, provided: String) -> Self {
    ConsentGate::Token { expected, provided }
  }

  /// Build an elevated consent binding gate.
  pub fn elevated_binding(binding: ElevatedConsentBinding) -> Self {
    ConsentGate::ElevatedBinding(Box::new(binding))
  }

  /// Validate consent for execution (`dry_run == false` rejects [`Self::DryRunPreview`]).
  fn verify_for_execution(&self, dry_run: bool) -> Result<(), ExecutorError> {
    match self {
      ConsentGate::Token { expected, provided } => {
        use subtle::ConstantTimeEq;
        // Reject empty tokens up front (ct_eq of two empties would be "equal").
        if provided.is_empty() || expected.is_empty() {
          return Err(ExecutorError::ConsentInvalid);
        }
        let ok: bool = provided.as_bytes().ct_eq(expected.as_bytes()).into();
        if ok {
          Ok(())
        } else {
          Err(ExecutorError::ConsentInvalid)
        }
      }
      ConsentGate::BackgroundTier1 {
        policy_version,
        consent_at,
      } => {
        if policy_version.trim().is_empty()
          || chrono::DateTime::parse_from_rfc3339(consent_at.trim()).is_err()
        {
          return Err(ExecutorError::ConsentInvalid);
        }
        Ok(())
      }
      ConsentGate::ElevatedBinding(binding) => binding
        .verify_detailed()
        .map_err(|_| ExecutorError::ConsentInvalid),
      ConsentGate::DryRunPreview => {
        if dry_run {
          Ok(())
        } else {
          Err(ExecutorError::ConsentInvalid)
        }
      }
    }
  }
}

/// Safety gates evaluated at the top of `execute_package_gated`, before
/// signature verification or any side effect.
///
/// Enforces:
/// 1. Local on-disk emergency `KILL_SWITCH` file (`crate::safety::kill_switch::KillSwitch`)
/// 2. Remote signed catalog kill switch (`<base_dir>/cache/kill_switch.json`, ADR-018):
///    - When `enforce_auto_fix_halt` is `true` (autonomous/background execution),
///      refuses execution if `halt_all_auto_fixes == true` OR if `kill_switch.json`
///      is corrupt/symlinked/unreadable (fail-closed).
///    - On package execution (`check_package`), refuses any package/version listed
///      in `revoked_packages` OR if `kill_switch.json` is unreadable (fail-closed).
/// 3. Constant-time consent token verification (`ConsentGate`).
/// 4. Optional explicit [`snapshot::BackupScope`] policy.
#[derive(Clone)]
pub struct ExecutionGates {
  kill_switch: Option<crate::safety::kill_switch::KillSwitch>,
  /// One or more `<base_dir>/cache` directories whose `kill_switch.json` must
  /// be checked fail-closed (supports multi-profile checks in privileged helpers).
  catalog_kill_switch_dirs: Vec<std::path::PathBuf>,
  /// Captured fail-closed error when self-hosted catalog configuration is
  /// malformed or rejected at gate construction time.
  catalog_config_error: Option<String>,
  enforce_auto_fix_halt: bool,
  consent: ConsentGate,
  /// Explicit caller-requested backup scope (`None` means unset so package-aware
  /// callers such as `fix_flow` can derive the safest scope after routing and
  /// Ed25519 verification; direct low-level callers fall back to `FullMachine`).
  backup_scope: Option<snapshot::BackupScope>,
  /// Optional home directory override for file-level backup sessions (`.justfixit-backups`).
  /// `None` uses the invoking user's real home directory.
  backup_home_override: Option<std::path::PathBuf>,
  /// Optional base directory override for manual undo records (`<dir>/undo/`).
  /// `None` uses `~/.justfixit`.
  undo_base_dir_override: Option<std::path::PathBuf>,
}

impl ExecutionGates {
  pub fn new(
    kill_switch: Option<crate::safety::kill_switch::KillSwitch>,
    consent: ConsentGate,
  ) -> Self {
    Self {
      kill_switch,
      catalog_kill_switch_dirs: Vec::new(),
      catalog_config_error: None,
      enforce_auto_fix_halt: false,
      consent,
      backup_scope: None,
      backup_home_override: None,
      undo_base_dir_override: None,
    }
  }

  /// Dev/test-only gate set carrying a synthetic test consent token. Compiled out
  /// of production release builds so no ungated path exists in release binaries.
  #[cfg(any(test, feature = "dev"))]
  pub fn none() -> Self {
    Self {
      kill_switch: None,
      catalog_kill_switch_dirs: Vec::new(),
      catalog_config_error: None,
      enforce_auto_fix_halt: false,
      consent: ConsentGate::token("dev-test-consent".into(), "dev-test-consent".into()),
      backup_scope: None,
      backup_home_override: None,
      undo_base_dir_override: None,
    }
  }

  /// Return the active [`ConsentGate`] configured on this gate set.
  pub fn consent(&self) -> &ConsentGate {
    &self.consent
  }

  /// Override the home directory used for `.justfixit-backups` sessions (used
  /// by isolated tests so they never write into the user's real `$HOME`).
  pub fn with_backup_home(mut self, home: std::path::PathBuf) -> Self {
    self.backup_home_override = Some(home);
    self
  }

  /// Return the optional backup home directory override, if configured.
  pub fn backup_home_override(&self) -> Option<&std::path::Path> {
    self.backup_home_override.as_deref()
  }

  /// Override the base directory used for `undo/` records (used by isolated
  /// tests so they never write into the user's real `~/.justfixit`).
  pub fn with_undo_base_dir(mut self, dir: std::path::PathBuf) -> Self {
    self.undo_base_dir_override = Some(dir);
    self
  }

  /// Return the optional undo base directory override, if configured.
  pub fn undo_base_dir_override(&self) -> Option<&std::path::Path> {
    self.undo_base_dir_override.as_deref()
  }

  /// Attach a kill switch to an existing gate set.
  pub fn with_kill_switch(mut self, ks: crate::safety::kill_switch::KillSwitch) -> Self {
    self.kill_switch = Some(ks);
    self
  }

  /// Configure an explicit [`snapshot::BackupScope`] enforced when creating the
  /// pre-fix rollback point (and forwarded across privilege boundaries).
  pub fn with_backup_scope(mut self, scope: snapshot::BackupScope) -> Self {
    self.backup_scope = Some(scope);
    self
  }

  /// Configure an optional explicit [`snapshot::BackupScope`]. Passing `None`
  /// leaves the scope unresolved so package-aware flows (`fix_flow`) compute
  /// [`snapshot::recommend_backup_scope_for_verified_package`] after routing.
  pub fn with_optional_backup_scope(mut self, scope: Option<snapshot::BackupScope>) -> Self {
    self.backup_scope = scope;
    self
  }

  /// Return the explicit [`snapshot::BackupScope`] if the caller set one, or
  /// `None` if backup scope resolution was deferred to post-routing package
  /// classification.
  pub fn explicit_backup_scope(&self) -> Option<snapshot::BackupScope> {
    self.backup_scope
  }

  /// Return the active [`snapshot::BackupScope`] for this execution, defaulting
  /// to [`snapshot::BackupScope::FullMachine`] for direct low-level callers.
  pub fn backup_scope(&self) -> snapshot::BackupScope {
    self
      .backup_scope
      .unwrap_or(snapshot::BackupScope::FullMachine)
  }

  fn push_catalog_kill_switch_dir(&mut self, cache_dir: std::path::PathBuf) {
    if !self.catalog_kill_switch_dirs.contains(&cache_dir) {
      self.catalog_kill_switch_dirs.push(cache_dir);
    }
  }

  /// Enforce the signed remote catalog kill switch (`<effective_base_dir>/cache/kill_switch.json`)
  /// for autonomous/background auto-fixes: fails closed when `halt_all_auto_fixes == true`,
  /// when the target package is revoked, when `kill_switch.json` is corrupt/unreadable, or
  /// when self-hosted catalog configuration is invalid.
  pub fn with_catalog_auto_fix_halt(mut self, base_dir: std::path::PathBuf) -> Self {
    match crate::cache::resolve_effective_catalog_base_dir(&base_dir) {
      Ok(effective_dir) => self.push_catalog_kill_switch_dir(effective_dir.join("cache")),
      Err(e) => {
        if self.catalog_config_error.is_none() {
          self.catalog_config_error = Some(e);
        }
      }
    }
    self.enforce_auto_fix_halt = true;
    self
  }

  /// Enforce remote catalog package revocation checks (`<effective_base_dir>/cache/kill_switch.json`)
  /// for user-consented interactive or privileged package executions (fails closed if
  /// revoked, if `kill_switch.json` is corrupt/unreadable, or if self-hosted catalog
  /// configuration is invalid). May be called multiple times (e.g. caller profile +
  /// process home in privileged helpers).
  pub fn with_catalog_revocation_check(mut self, base_dir: std::path::PathBuf) -> Self {
    match crate::cache::resolve_effective_catalog_base_dir(&base_dir) {
      Ok(effective_dir) => self.push_catalog_kill_switch_dir(effective_dir.join("cache")),
      Err(e) => {
        if self.catalog_config_error.is_none() {
          self.catalog_config_error = Some(e);
        }
      }
    }
    self
  }

  /// Enforce remote catalog kill-switch / revocation checks for an explicit
  /// self-hosted catalog pin (or `None` for official) without reading process env.
  pub fn with_catalog_kill_switch_for(
    mut self,
    base_dir: &std::path::Path,
    self_hosted: Option<&justfixit_jfx::SelfHostedCatalogConfig>,
    enforce_auto_fix_halt: bool,
  ) -> Self {
    let effective_dir = crate::cache::resolve_effective_catalog_base_dir_for(base_dir, self_hosted);
    self.push_catalog_kill_switch_dir(effective_dir.join("cache"));
    if enforce_auto_fix_halt {
      self.enforce_auto_fix_halt = true;
    }
    self
  }

  /// Enforce remote catalog package revocation checks directly against an
  /// explicit `cache_dir` containing `kill_switch.json` (e.g. `PackageCache::kill_switch_dir()`).
  pub fn with_catalog_kill_switch_dir(mut self, cache_dir: std::path::PathBuf) -> Self {
    self.push_catalog_kill_switch_dir(cache_dir);
    self
  }

  fn check_internal(
    &self,
    package: Option<(&str, &str)>,
    dry_run: bool,
  ) -> Result<(), ExecutorError> {
    // 1. Local on-disk kill switch — emergency halt takes precedence over everything.
    if let Some(ks) = &self.kill_switch {
      if ks.is_active() {
        let reason = ks.reason().unwrap_or_else(|| "engaged".to_string());
        return Err(ExecutorError::KillSwitchEngaged(reason));
      }
    }
    if let Some(ref cfg_err) = self.catalog_config_error {
      return Err(ExecutorError::KillSwitchEngaged(format!(
        "invalid self-hosted catalog configuration; refusing execution: {cfg_err}"
      )));
    }
    // 2. Remote signed catalog kill switch (ADR-018 Phase 2, fail-closed, single read per dir).
    if self.enforce_auto_fix_halt || package.is_some() {
      for cache_dir in &self.catalog_kill_switch_dirs {
        match crate::cache::load_kill_switch(cache_dir) {
          Ok(remote_ks) => {
            if self.enforce_auto_fix_halt && remote_ks.halt_all_auto_fixes {
              return Err(ExecutorError::KillSwitchEngaged(
                "remote catalog kill switch halted all automatic fixes".to_string(),
              ));
            }
            if let Some((package_id, version)) = package
              && let Some(reason) = remote_ks.revocation_reason(package_id, version)
            {
              return Err(ExecutorError::KillSwitchEngaged(format!(
                "package {package_id}@{version} revoked by remote kill switch: {reason}"
              )));
            }
          }
          Err(e) => {
            return Err(ExecutorError::KillSwitchEngaged(format!(
              "remote catalog kill switch unreadable (failing closed): {e}"
            )));
          }
        }
      }
    }
    // 3. Consent (constant-time / elevated binding / background Tier-1).
    self.consent.verify_for_execution(dry_run)?;
    Ok(())
  }

  /// Check all non-package-specific gates for real execution.
  pub fn check(&self) -> Result<(), ExecutorError> {
    self.check_internal(None, false)
  }

  /// Check all gates PLUS remote catalog package revocation for `(package_id, version)`
  /// in a single pass per `kill_switch.json`.
  pub fn check_package(&self, package_id: &str, version: &str) -> Result<(), ExecutorError> {
    self.check_internal(Some((package_id, version)), false)
  }

  /// Check all gates PLUS remote catalog package revocation while honoring `dry_run`
  /// for [`ConsentGate::DryRunPreview`].
  pub fn check_package_for_mode(
    &self,
    package_id: &str,
    version: &str,
    dry_run: bool,
  ) -> Result<(), ExecutorError> {
    self.check_internal(Some((package_id, version)), dry_run)
  }
}

// ---------------------------------------------------------------------------
// Post-execution verification
// ---------------------------------------------------------------------------

/// Default settle time (seconds) before post-execution health check.
///
/// After all fix steps complete, the system needs time to stabilize —
/// services restart, caches warm, file locks release. This delay ensures
/// the health measurement reflects the steady-state after the fix, not
/// a transient spike during the last step.
const POST_VERIFY_SETTLE_SECS: u64 = 5;

/// Maximum allowed health score degradation (points) before auto-rollback.
///
/// If `health_after - health_before` drops by more than this threshold,
/// the fix is considered harmful and the snapshot is automatically restored.
/// The value of 15 allows minor fluctuations (CPU spike during service restart)
/// while catching genuine regressions (disk full, service crash, network loss).
const POST_VERIFY_MAX_DEGRADATION: u8 = 15;

/// Result of post-execution health verification.
#[derive(Debug, Clone)]
enum PostVerifyResult {
  /// Health is stable or improved. Snapshot has been cleaned up.
  Stable { health_after: HealthScore },
  /// Health degraded beyond threshold. Rollback was attempted.
  Degraded {
    health_after: HealthScore,
    rolled_back: bool,
  },
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Test-only call counter for [`detect_backup_status_safe`] (D-02 regression
/// guard). Lets tests assert the dry-run/recommend path never reaches backup
/// detection without depending on a real `tmutil`/TCC dialog. Compiled out
/// entirely in non-test builds.
#[cfg(test)]
static BACKUP_DETECTION_CALLS: std::sync::atomic::AtomicUsize =
  std::sync::atomic::AtomicUsize::new(0);

/// Detect backup status, returning a safe default on failure.
///
/// Backup detection is non-blocking: if it fails (e.g., `tmutil` not found,
/// permission denied), we return an "unknown" status rather than blocking
/// fix execution. The consent dialog will not show a backup warning in
/// this case, erring on the side of not alarming the user with a false negative.
///
/// Execute-only (D-01): callers must invoke this strictly on the real-execute
/// path, never for a dry-run/recommend call — it shells out to `tmutil`,
/// which is TCC-gated on macOS and must not surface a permission prompt for a
/// call that only wants a diagnosis.
pub fn detect_backup_status_safe() -> BackupStatus {
  #[cfg(test)]
  BACKUP_DETECTION_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);

  match detect_backup_status() {
    Ok(status) => {
      debug!(has_any = status.has_any_backup, "backup status detected");
      status
    }
    Err(e) => {
      warn!(error = %e, "backup detection failed, using unknown default");
      BackupStatus {
        has_any_backup: false,
        ..Default::default()
      }
    }
  }
}

/// Execute a JFX package end-to-end.
///
/// This is the main orchestration function that coordinates the full lifecycle:
/// parse -> verify -> prereqs -> snapshot -> execute -> monitor -> report.
///
/// When `dry_run` is true, verifies signature and prerequisites, then logs
/// each step as "DRY-RUN: Would execute ..." without creating snapshots
/// or running any actions.
/// Dev/test-only wrapper using [`ExecutionGates::none()`]. Compiled out of
/// production release builds.
#[cfg(any(test, feature = "dev"))]
pub async fn execute_package(
  package: &JfxPackage,
  public_key_bytes: &[u8; 32],
  dry_run: bool,
) -> Result<ExecutionOutcome, ExecutorError> {
  execute_package_gated(package, public_key_bytes, dry_run, &ExecutionGates::none()).await
}

/// Execute a JFX package end-to-end with explicit safety gates.
///
/// Identical to [`execute_package`] but additionally enforces, BEFORE any
/// side effect (signature verify, snapshot, step execution):
///   1. the kill switch (emergency halt) — refuse if engaged;
///   2. consent (constant-time token comparison) — refuse on mismatch.
///
/// This is the single gated entry point; all execution paths route here so
/// the safety machinery cannot be bypassed (FIX-H / SEC-CRIT-2 / W1).
#[instrument(
    skip(package, public_key_bytes, gates),
    fields(
        package_id = %package.id,
        package_name = %package.name,
        package_version = %package.version,
        steps_total = package.steps.len(),
        tier = ?package.tier,
    )
)]
pub async fn execute_package_gated(
  package: &JfxPackage,
  public_key_bytes: &[u8; 32],
  dry_run: bool,
  gates: &ExecutionGates,
) -> Result<ExecutionOutcome, ExecutorError> {
  let started_at = Utc::now();
  let steps_total = package.steps.len() as u32;

  info!(
      package_id = %package.id,
      name = %package.name,
      dry_run,
      "starting JFX execution"
  );
  debug!(
      author = %package.author,
      prerequisites = package.prerequisites.len(),
      on_fail = ?package.on_fail,
      "package details"
  );

  // 0. Safety gates — local + remote catalog kill switch + consent, BEFORE anything else.
  gates.check_package_for_mode(&package.name, &package.version, dry_run)?;
  debug!("safety gates passed (kill switch + remote revocation + consent)");

  // 1. Verify signature
  verify_package(package, public_key_bytes)?;
  info!("signature verified");

  // 2. Check prerequisites
  check_prerequisites(&package.prerequisites)?;
  info!("prerequisites satisfied");

  // 2b. Pre-flight validation
  let mut raw_value =
    serde_json::to_value(package).map_err(|_| ExecutorError::PreflightFailed(0))?;
  // Domain `JfxPackage` values rely on this executor's mandatory pre-execution
  // snapshot + rollback engine rather than an embedded DSL `rollback.steps`
  // array. Expose that snapshot rollback contract to `justfixit_jfx::preflight`
  // only when the package or at least one step opts into `FailurePolicy::Rollback`,
  // keeping destructive non-rollback packages fail-closed.
  let has_snapshot_rollback = package.on_fail == FailurePolicy::Rollback
    || package
      .steps
      .iter()
      .any(|s| s.on_fail == FailurePolicy::Rollback);
  if has_snapshot_rollback
    && let Some(obj) = raw_value.as_object_mut()
    && !obj.contains_key("rollback")
    && !obj.contains_key("rollback_steps")
  {
    obj.insert(
      "rollback".into(),
      serde_json::json!({
        "steps": [{
          "step": 1,
          "op": "RESTORE_FILE 'snapshot' 'backup'",
          "on_fail": "ABORT"
        }]
      }),
    );
  }
  let loaded = justfixit_jfx::LoadedPackage {
    package_id: package.id.to_string(),
    version: package.version.clone(),
    jfx_version: "1.0".into(),
    raw: raw_value,
  };
  let translator = justfixit_jfx::platform::detect_platform();
  let preflight_report = justfixit_jfx::preflight::preflight(&loaded, translator.as_ref());
  if !preflight_report.passed {
    warn!(
      errors = preflight_report.errors.len(),
      warnings = preflight_report.warnings.len(),
      "pre-flight validation failed"
    );
    for err in &preflight_report.errors {
      warn!(step = err.step_index, code = %err.code, msg = %err.message, "preflight error");
    }
    return Err(ExecutorError::PreflightFailed(
      preflight_report.errors.len(),
    ));
  }
  info!(
    steps = preflight_report.steps_validated,
    duration_ms = preflight_report.duration_ms,
    "pre-flight validation passed"
  );

  // Dry-run: log what would happen without executing. Recommend/diagnose-only
  // calls must never reach backup detection or create a snapshot (D-01) —
  // both are execute-only and deferred below this early-return.
  if dry_run {
    for step in &package.steps {
      info!(
          step = step.order,
          desc = %step.description,
          action = ?step.action,
          "DRY-RUN: would execute step"
      );
    }
    let health_now = collect_current_health().await;
    return Ok(ExecutionOutcome {
      package_id: package.id,
      started_at,
      completed_at: Utc::now(),
      status: ExecutionStatus::Success,
      steps_completed: steps_total,
      steps_total,
      error: None,
      health_before: health_now,
      health_after: health_now,
      rolled_back: false,
      changed_paths: vec![],
      undo_handle: None,
    });
  }

  // 2c. Detect backup status (non-blocking — failure yields safe default).
  // Execute-only (D-01): this must run strictly after the dry_run
  // early-return above, never before it — it shells out to `tmutil`, which
  // is TCC-gated on macOS and must not surface a permission prompt for a
  // call that only wanted a recommendation. Also skipped in malware-safe mode.
  if gates.backup_scope() != snapshot::BackupScope::SkipMalwareSafe {
    let backup_status = detect_backup_status_safe();
    info!(
      has_backup = backup_status.has_any_backup,
      "backup detection complete"
    );
  }

  // 3. Collect pre-execution health score
  let health_before = collect_current_health().await;

  // 4. Rollback point honoring the caller/policy BackupScope.
  let snapshot_handle = snapshot::RollbackPoint::create_for_scope_in_home(
    &format!("pre-fix-{}-{}", package.name, package.version),
    backup_targets(&package.steps),
    gates.backup_scope(),
    gates.backup_home_override.clone(),
  )
  .await
  .map_err(ExecutorError::SnapshotFailed)?;
  info!(rollback_point = %snapshot_handle.describe(), "rollback point created");

  // 5. Execute steps
  let mut steps_completed: u32 = 0;
  let mut last_error: Option<String> = None;
  let mut rolled_back = false;
  let mut changed_paths: Vec<String> = Vec::new();

  for step in &package.steps {
    info!(step = step.order, desc = %step.description, "executing step");

    match execute_step(step).await {
      Ok(()) => {
        steps_completed += 1;
        changed_paths.extend(extract_paths_from_action(&step.action));
        info!(step = step.order, "step completed successfully");

        // Check health after each step
        let current_health = collect_current_health().await;
        if current_health.value() < health_before.value().saturating_sub(20) {
          warn!(
            before = health_before.value(),
            current = current_health.value(),
            "health degraded during execution"
          );
          // Trigger rollback (skipped in malware-safe mode to avoid re-introducing threats).
          if snapshot_handle.is_malware_safe_skipped() {
            info!("health degraded during malware-safe fix; skipping rollback intentionally");
          } else {
            if let Err(e) = snapshot_handle.rollback(&changed_paths).await {
              error!(error = %e, "rollback failed");
            }
            rolled_back = true;
          }
          last_error = Some(format!(
            "Health degraded from {} to {}",
            health_before.value(),
            current_health.value()
          ));
          break;
        }
      }
      Err(e) => {
        warn!(step = step.order, error = %e, "step failed");
        last_error = Some(e.to_string());

        match &step.on_fail {
          FailurePolicy::Rollback => {
            if snapshot_handle.is_malware_safe_skipped() {
              info!("step failure policy: rollback skipped in malware-safe mode");
            } else {
              info!("step failure policy: rollback");
              if let Err(re) = snapshot_handle.rollback(&changed_paths).await {
                error!(error = %re, "rollback failed");
              }
              rolled_back = true;
            }
            break;
          }
          FailurePolicy::Skip => {
            info!("step failure policy: skip, continuing");
            steps_completed += 1;
            continue;
          }
          FailurePolicy::Abort => {
            info!("step failure policy: abort");
            break;
          }
          FailurePolicy::Retry { max_attempts } => {
            let mut succeeded = false;
            for attempt in 1..=*max_attempts {
              info!(attempt, max = max_attempts, "retrying step");
              if execute_step(step).await.is_ok() {
                succeeded = true;
                steps_completed += 1;
                break;
              }
            }
            if !succeeded {
              // Exhausted retries, fall back to package-level policy
              if let FailurePolicy::Rollback = &package.on_fail {
                if snapshot_handle.is_malware_safe_skipped() {
                  info!("retries exhausted: rollback skipped in malware-safe mode");
                } else {
                  if let Err(re) = snapshot_handle.rollback(&changed_paths).await {
                    error!(error = %re, "rollback failed");
                  }
                  rolled_back = true;
                }
              }
              break;
            }
          }
        }
      }
    }
  }

  // 6. Post-execution verification (only when all steps completed cleanly without error)
  let health_after = if steps_completed == steps_total && !rolled_back && last_error.is_none() {
    match post_execution_verify(
      &health_before,
      &snapshot_handle,
      POST_VERIFY_SETTLE_SECS,
      POST_VERIFY_MAX_DEGRADATION,
      &changed_paths,
    )
    .await
    {
      PostVerifyResult::Stable { health_after } => health_after,
      PostVerifyResult::Degraded {
        health_after,
        rolled_back: rb,
      } => {
        rolled_back = rb;
        last_error = Some(format!(
          "Post-execution health degraded from {} to {} (threshold: {})",
          health_before.value(),
          health_after.value(),
          POST_VERIFY_MAX_DEGRADATION
        ));
        health_after
      }
    }
  } else {
    // Steps didn't all complete or already rolled back — just measure now
    collect_current_health().await
  };

  // 7. Determine final status
  let status = if rolled_back {
    ExecutionStatus::RolledBack
  } else if steps_completed == steps_total && last_error.is_none() {
    ExecutionStatus::Success
  } else if steps_completed > 0 {
    ExecutionStatus::PartialSuccess
  } else {
    ExecutionStatus::Failed
  };

  // Success: drop the system snapshot (as before), or keep the file backup
  // and register it for manual Undo.
  let undo_handle = if status == ExecutionStatus::Success {
    snapshot_handle
      .finish_success_with_metadata(
        Vec::new(),
        Vec::new(),
        Vec::new(),
        gates.undo_base_dir_override.clone(),
        None,
      )
      .await
  } else {
    None
  };

  let outcome = ExecutionOutcome {
    package_id: package.id,
    started_at,
    completed_at: Utc::now(),
    status,
    steps_completed,
    steps_total,
    error: last_error,
    health_before,
    health_after,
    rolled_back,
    changed_paths,
    undo_handle,
  };

  // Record OTel metrics
  if let Some(m) = crate::logging::metrics::global_metrics() {
    m.fix_executions_total.add(1, &[]);
    let duration_ms = (outcome.completed_at - outcome.started_at)
      .num_milliseconds()
      .max(0) as f64;
    m.fix_duration_ms.record(duration_ms, &[]);
    if outcome.rolled_back {
      m.fix_rollbacks_total.add(1, &[]);
    }
    if outcome.status == ExecutionStatus::Failed {
      m.fix_failures_total.add(1, &[]);
    }
  }

  info!(
      status = ?outcome.status,
      steps = format!("{}/{}", steps_completed, steps_total),
      "JFX execution complete"
  );

  Ok(outcome)
}

/// Run a sequence of fix steps through the canonical safety machinery WITHOUT
/// an Ed25519 package signature.
///
/// This is the gated entry point for the AI-fix path (FIX-H / SEC-CRIT-2 /
/// VULN-01). AI-proposed commands are not cloud-signed today, so they cannot
/// use [`execute_package_gated`] (which fail-closes on signature). Instead this
/// reuses EXACTLY the same downstream gates that protect Path A:
///   * kill switch + consent (`gates.check()`),
///   * per-step command whitelist + argv + denied-path checks (`execute_action`
///     calls `command_whitelist::is_command_safe` — NO `sh -c`),
///   * a pre-fix snapshot, and
///   * auto-rollback on failure.
///
/// Callers MUST pass argv-shaped `StepAction::Command` (no shell strings). Any
/// command rejected by the whitelist surfaces as a step failure and triggers
/// rollback rather than executing. Signature/trust on AI fixes is a documented
/// follow-up (cloud-signed JFX ops — see
/// `docs/audits/2026-06-06-W2-fixes/01-FIX-H-consolidation-design.md`).
#[instrument(skip(steps, gates), fields(steps_total = steps.len()))]
pub async fn execute_steps_gated(
  steps: &[FixStep],
  package_on_fail: &FailurePolicy,
  gates: &ExecutionGates,
) -> Result<ExecutionOutcome, ExecutorError> {
  let started_at = Utc::now();
  let steps_total = steps.len() as u32;

  // 0. Safety gates — kill switch + consent, BEFORE anything else.
  gates.check()?;

  let health_before = collect_current_health().await;

  // Rollback point honoring the caller/policy BackupScope.
  let snapshot_handle = snapshot::RollbackPoint::create_for_scope_in_home(
    "pre-fix-ai",
    backup_targets(steps),
    gates.backup_scope(),
    gates.backup_home_override.clone(),
  )
  .await
  .map_err(ExecutorError::SnapshotFailed)?;
  info!(rollback_point = %snapshot_handle.describe(), "rollback point created (AI path)");

  let mut steps_completed: u32 = 0;
  let mut last_error: Option<String> = None;
  let mut rolled_back = false;
  let mut changed_paths: Vec<String> = Vec::new();
  let id = uuid::Uuid::new_v4();

  for step in steps {
    info!(step = step.order, desc = %step.description, "executing AI step");
    match execute_step(step).await {
      Ok(()) => {
        steps_completed += 1;
        changed_paths.extend(extract_paths_from_action(&step.action));
      }
      Err(e) => {
        warn!(step = step.order, error = %e, "AI step failed");
        last_error = Some(e.to_string());
        // AI path is conservative: any failure rolls back (the proposal is a
        // best-effort generated fix; a partial application is worse than none),
        // unless malware-safe mode intentionally skipped backups.
        if snapshot_handle.is_malware_safe_skipped() {
          info!("AI step failed in malware-safe mode; skipping rollback intentionally");
        } else {
          if let Err(re) = snapshot_handle.rollback(&changed_paths).await {
            error!(error = %re, "rollback failed");
          }
          rolled_back = true;
        }
        break;
      }
    }
  }

  let health_after = collect_current_health().await;

  // Everything succeeded: drop the system snapshot, or keep the file backup
  // and register it for manual Undo.
  let undo_handle = if !rolled_back && steps_completed == steps_total && last_error.is_none() {
    snapshot_handle
      .finish_success_with_metadata(
        Vec::new(),
        Vec::new(),
        Vec::new(),
        gates.undo_base_dir_override.clone(),
        None,
      )
      .await
  } else {
    None
  };

  let _ = package_on_fail; // reserved: AI path always rolls back on failure today

  let status = if rolled_back {
    ExecutionStatus::RolledBack
  } else if steps_completed == steps_total && last_error.is_none() {
    ExecutionStatus::Success
  } else if steps_completed > 0 {
    ExecutionStatus::PartialSuccess
  } else {
    ExecutionStatus::Failed
  };

  Ok(ExecutionOutcome {
    package_id: id,
    started_at,
    completed_at: Utc::now(),
    status,
    steps_completed,
    steps_total,
    error: last_error,
    health_before,
    health_after,
    rolled_back,
    changed_paths,
    undo_handle,
  })
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Post-execution health verification with settle period.
///
/// Waits `settle_secs` after execution completes, then measures health.
/// If health dropped more than `max_degradation` points from `health_before`,
/// triggers an automatic rollback to protect the user's system.
/// If health is stable or improved, deletes the snapshot to reclaim disk space.
#[instrument(
    skip(snapshot_handle, changed_paths),
    fields(
        health_before = health_before.value(),
        settle_secs,
        max_degradation,
    )
)]
async fn post_execution_verify(
  health_before: &HealthScore,
  snapshot_handle: &snapshot::RollbackPoint,
  settle_secs: u64,
  max_degradation: u8,
  changed_paths: &[String],
) -> PostVerifyResult {
  // 1. Wait for system to settle after fix execution
  info!(
    settle_secs,
    "waiting for system to settle before health check"
  );
  tokio::time::sleep(Duration::from_secs(settle_secs)).await;

  // 2. Measure current health
  let health_after = collect_current_health().await;
  info!(
    before = health_before.value(),
    after = health_after.value(),
    "post-execution health measured"
  );

  // 3. Compare: did health degrade beyond the allowed threshold?
  let degradation = health_before.value().saturating_sub(health_after.value());

  if degradation > max_degradation {
    warn!(
      before = health_before.value(),
      after = health_after.value(),
      degradation,
      threshold = max_degradation,
      "health degraded beyond threshold — triggering rollback"
    );

    let rolled_back = if snapshot_handle.is_malware_safe_skipped() {
      info!("post-verify degraded in malware-safe mode; skipping rollback intentionally");
      false
    } else {
      match snapshot_handle.rollback(changed_paths).await {
        Ok(()) => {
          info!("post-verify rollback completed successfully");
          true
        }
        Err(e) => {
          error!(error = %e, "post-verify rollback failed");
          false
        }
      }
    };

    PostVerifyResult::Degraded {
      health_after,
      rolled_back,
    }
  } else {
    // Health stable or improved. The caller finishes the rollback point
    // (drops the system snapshot / registers the file backup for Undo).
    info!(
      before = health_before.value(),
      after = health_after.value(),
      "post-execution verification passed"
    );

    PostVerifyResult::Stable { health_after }
  }
}

/// Return a short type name for a `StepAction` (for structured logging).
fn action_type_name(action: &StepAction) -> &'static str {
  match action {
    StepAction::Command { .. } => "command",
    StepAction::WriteFile { .. } => "write_file",
    StepAction::DeletePath { .. } => "delete_path",
    StepAction::RestartService { .. } => "restart_service",
    StepAction::RegistrySet { .. } => "registry_set",
  }
}

/// Verify the package signature against the provided public key.
#[instrument(skip_all, fields(package_id = %package.id))]
pub(crate) fn verify_package(
  package: &JfxPackage,
  public_key_bytes: &[u8; 32],
) -> Result<(), ExecutorError> {
  debug!(
    signature_len = package.signature.len(),
    "verifying package signature"
  );

  // Compute the canonical content to verify: serialize the package without the
  // signature field, then verify the signature over that content.
  let content = canonical_package_bytes(package);
  debug!(
    canonical_hash_bytes = content.len(),
    "canonical content computed"
  );
  let sig_bytes = hex::decode(&package.signature);

  // If signature bytes are missing or wrong length, that is also invalid
  let sig_bytes = sig_bytes
    .ok_or_else(|| ExecutorError::SignatureInvalid("could not decode signature hex".into()))?;

  debug!(
    sig_bytes_len = sig_bytes.len(),
    "signature decoded, verifying"
  );
  signatures::verify_signature(public_key_bytes, &content, &sig_bytes)
    .map_err(|e| ExecutorError::SignatureInvalid(e.to_string()))
}

/// Produce a deterministic byte representation of the package for signing.
///
/// Uses `serde_json::to_string` instead of `Debug` formatting because the
/// `Debug` output is NOT guaranteed to be stable across Rust compiler versions.
/// `Serialize` derives produce field-order-deterministic JSON based on the
/// struct definition in source code, making the canonical hash reproducible
/// regardless of toolchain.
///
/// # What is covered, and why it changed (CR-01 / backlog P1-7)
///
/// This previously hashed only `name`, `version`, `description` and `steps`,
/// leaving `id`, `author`, `tier`, `prerequisites` and `on_fail` outside the
/// signature. Two of those are security-critical:
///
/// - **`tier`** drives execution policy. An attacker who could flip
///   `Experimental` to `Safe` without breaking the signature would promote a
///   package straight past the trust gate.
/// - **`on_fail`** is the only branching JFX permits, so it decides what runs
///   after a failed step — including whether a rollback happens at all.
///
/// `prerequisites` gate whether the package is applicable at all, and `id` /
/// `author` are the provenance a user is shown. None of them were bound to the
/// signature, so a "verified" package could be altered in every way that
/// actually determines its behaviour.
///
/// Each field is **length-prefixed**. Raw concatenation is ambiguous — name
/// `"ab"` + version `"c"` hashes identically to name `"a"` + version `"bc"` —
/// which lets two different packages share one signature.
pub fn canonical_package_bytes(package: &JfxPackage) -> Vec<u8> {
  use sha2::{Digest, Sha256};
  let mut hasher = Sha256::new();

  // Length-prefixed so field boundaries are unambiguous.
  let mut field = |bytes: &[u8]| {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
  };

  field(package.id.to_string().as_bytes());
  field(package.name.as_bytes());
  field(package.version.as_bytes());
  field(package.description.as_bytes());
  field(package.author.as_bytes());
  field(
    serde_json::to_string(&package.tier)
      .unwrap_or_default()
      .as_bytes(),
  );
  field(
    serde_json::to_string(&package.prerequisites)
      .unwrap_or_default()
      .as_bytes(),
  );
  field(
    serde_json::to_string(&package.on_fail)
      .unwrap_or_default()
      .as_bytes(),
  );

  field(&(package.steps.len() as u64).to_le_bytes());
  for step in &package.steps {
    let json = serde_json::to_string(step).unwrap_or_default();
    field(json.as_bytes());
  }

  hasher.finalize().to_vec()
}

/// Build a single command string from a base command + args, suitable for
/// PrivilegeEscalation::requires_admin detection and execute_with_admin
/// (which passes the result to `do shell script` / `/bin/sh -c`).
///
/// Args containing whitespace or shell metacharacters are POSIX-quoted via
/// shlex so the resulting string round-trips through a shell parser.
fn build_full_command_string(cmd: &str, args: &[String]) -> String {
  if args.is_empty() {
    return cmd.to_string();
  }
  let mut parts: Vec<String> = Vec::with_capacity(args.len() + 1);
  parts.push(cmd.to_string());
  for arg in args {
    match shlex::try_quote(arg) {
      Ok(q) => parts.push(q.into_owned()),
      // shlex only fails on NUL bytes; pass the arg through verbatim and let
      // the shell error out rather than silently drop it.
      Err(_) => parts.push(arg.clone()),
    }
  }
  parts.join(" ")
}

/// Check that all prerequisites are satisfied on this machine.
pub(crate) fn check_prerequisites(
  prerequisites: &[crate::Prerequisite],
) -> Result<(), ExecutorError> {
  for prereq in prerequisites {
    match &prereq.check {
      PrerequisiteCheck::OsType(expected) => {
        let current = std::env::consts::OS;
        if current != expected.as_str() {
          return Err(ExecutorError::PrerequisiteNotMet(format!(
            "requires OS '{}', running '{}'",
            expected, current
          )));
        }
      }
      PrerequisiteCheck::MinDiskSpaceMb(required_mb) => {
        let disks = crate::platform::disks::list_disks();
        let root_available_mb = disks
          .iter()
          .find(|d| d.mount_point == "/")
          .or_else(|| disks.first()) // fallback to any disk on Windows
          .map(|d| d.available_bytes / (1024 * 1024))
          .unwrap_or(0);
        if root_available_mb < *required_mb {
          return Err(ExecutorError::PrerequisiteNotMet(format!(
            "need {}MB disk space, only {}MB available",
            required_mb, root_available_mb
          )));
        }
      }
      PrerequisiteCheck::ServiceRunning(service_name) => {
        // Delegate to platform module
        if !crate::platform::is_service_running(service_name) {
          return Err(ExecutorError::PrerequisiteNotMet(format!(
            "service '{}' is not running",
            service_name
          )));
        }
      }
      PrerequisiteCheck::FileExists(path) => {
        if !std::path::Path::new(path).exists() {
          return Err(ExecutorError::PrerequisiteNotMet(format!(
            "file '{}' does not exist",
            path
          )));
        }
      }
    }
  }
  Ok(())
}

/// Execute a single fix step.
#[instrument(skip(step), fields(step_order = step.order, step_desc = %step.description))]
async fn execute_step(step: &FixStep) -> Result<(), ExecutorError> {
  let timeout = std::time::Duration::from_secs(step.timeout_seconds);
  debug!(
      timeout_secs = step.timeout_seconds,
      on_fail = ?step.on_fail,
      action = ?step.action,
      "executing step"
  );

  let start = std::time::Instant::now();
  let result = tokio::time::timeout(timeout, execute_action(&step.action)).await;
  let elapsed_ms = start.elapsed().as_millis();

  match result {
    Ok(Ok(())) => {
      debug!(elapsed_ms = elapsed_ms, "step completed");
      Ok(())
    }
    Ok(Err(e)) => {
      debug!(elapsed_ms = elapsed_ms, error = %e, "step failed");
      Err(e)
    }
    Err(_) => {
      debug!(elapsed_ms = elapsed_ms, "step timed out");
      Err(ExecutorError::StepFailed {
        step: step.order,
        message: format!("step timed out after {}s", step.timeout_seconds),
      })
    }
  }
}

/// Execute a single step action.
///
/// Enforces the security policy before every action:
/// - Commands must be in the platform whitelist (shell interpreters always blocked)
/// - File operations check the denied path list
/// - File-reading commands (cat, type) additionally check sensitive read paths
#[instrument(skip(action), fields(action_type = action_type_name(action)))]
async fn execute_action(action: &StepAction) -> Result<(), ExecutorError> {
  let policy = command_whitelist::policy();

  match action {
    StepAction::Command { cmd, args } => {
      // Security: command must be whitelisted AND arguments must be safe
      if let Err(e) = command_whitelist::is_command_safe(cmd, args) {
        warn!(cmd = %cmd, error = %e, "BLOCKED: command failed safety check");
        return Err(ExecutorError::StepFailed {
          step: 0,
          message: format!("{}", e),
        });
      }

      // Security: if this is a file-reading/copy/move command, validate ALL arguments
      // (including flag-attached `=value` targets), never just `args[0]`.
      let base = command_whitelist::base_command_name(cmd).to_lowercase();
      if command_whitelist::is_sensitive_read_command(&base) {
        for arg in args {
          for candidate in command_whitelist::extract_arg_path_candidates(arg) {
            if policy.is_sensitive_read_path(candidate) {
              warn!(cmd = %cmd, path = %arg, "BLOCKED: sensitive read path");
              return Err(ExecutorError::StepFailed {
                step: 0,
                message: format!("reading '{}' is blocked by security policy", arg),
              });
            }
          }
        }
      }

      info!(cmd = %cmd, allowed = true, "executing command");
      debug!(cmd = %cmd, args = ?args, "command details");

      // RC audit P0-3 (docs/audits/2026-05-28-RC-READINESS.md): commands that
      // require admin privileges must route through PrivilegeEscalation
      // (osascript native dialog on macOS). Previously this step spawned every
      // command directly via tokio::process::Command, so any step needing sudo
      // failed silently. Patent 3 Claim 5 hinges on per-op privilege gating.
      let full_cmd = build_full_command_string(cmd, args);
      if PrivilegeEscalation::requires_admin(&full_cmd) {
        info!(cmd = %cmd, "command requires admin — routing through privilege escalator");
        let cmd_start = std::time::Instant::now();
        let result = PrivilegeEscalation::execute_argv_with_admin(cmd, args, "JFX step").await;
        let cmd_elapsed_ms = cmd_start.elapsed().as_millis();

        match result {
          Ok(output) => {
            debug!(
                cmd = %cmd,
                exit_code = output.exit_code,
                elapsed_ms = cmd_elapsed_ms,
                stdout_bytes = output.stdout.len(),
                stderr_bytes = output.stderr.len(),
                "privileged command completed"
            );
            if output.exit_code != 0 {
              return Err(ExecutorError::StepFailed {
                step: 0,
                message: format!(
                  "privileged command exited with {}: {}",
                  output.exit_code, output.stderr
                ),
              });
            }
            return Ok(());
          }
          Err(PrivilegeError::UserCancelled) => {
            return Err(ExecutorError::StepFailed {
              step: 0,
              message: "user cancelled admin authorization".to_string(),
            });
          }
          Err(PrivilegeError::UnsupportedPlatform) => {
            return Err(ExecutorError::StepFailed {
              step: 0,
              message: "admin escalation is not supported on this platform".to_string(),
            });
          }
          Err(e) => {
            return Err(ExecutorError::StepFailed {
              step: 0,
              message: format!("privileged command failed: {e}"),
            });
          }
        }
      }

      // Non-admin path (unchanged).
      let cmd_start = std::time::Instant::now();
      let output = tokio::process::Command::new(cmd)
        .args(args)
        .output()
        .await
        .map_err(|e| ExecutorError::StepFailed {
          step: 0,
          message: format!("command failed to start: {}", e),
        })?;
      let cmd_elapsed_ms = cmd_start.elapsed().as_millis();

      debug!(
          cmd = %cmd,
          exit_code = output.status.code(),
          elapsed_ms = cmd_elapsed_ms,
          stdout_bytes = output.stdout.len(),
          stderr_bytes = output.stderr.len(),
          "command completed"
      );

      if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(ExecutorError::StepFailed {
          step: 0,
          message: format!("command exited with {}: {}", output.status, stderr),
        });
      }
      Ok(())
    }
    StepAction::WriteFile { path, content } => {
      // Security: check denied path list
      if policy.is_denied_path(path) {
        warn!(path = %path, "BLOCKED: write to denied path");
        return Err(ExecutorError::StepFailed {
          step: 0,
          message: format!("writing to '{}' is blocked by security policy", path),
        });
      }

      tokio::fs::write(path, content)
        .await
        .map_err(|e| ExecutorError::StepFailed {
          step: 0,
          message: format!("failed to write file '{}': {}", path, e),
        })
    }
    StepAction::DeletePath { path } => {
      // Security: check denied path list
      if policy.is_denied_path(path) {
        warn!(path = %path, "BLOCKED: delete of denied path");
        return Err(ExecutorError::StepFailed {
          step: 0,
          message: format!("deleting '{}' is blocked by security policy", path),
        });
      }

      let p = std::path::Path::new(path);
      if p.is_dir() {
        tokio::fs::remove_dir_all(path).await
      } else {
        tokio::fs::remove_file(path).await
      }
      .map_err(|e| ExecutorError::StepFailed {
        step: 0,
        message: format!("failed to delete '{}': {}", path, e),
      })
    }
    StepAction::RestartService { name } => {
      crate::platform::restart_service(name)
        .await
        .map_err(|e| ExecutorError::StepFailed {
          step: 0,
          message: format!("failed to restart service '{}': {}", name, e),
        })
    }
    StepAction::RegistrySet {
      key,
      value_name,
      value,
    } => {
      crate::platform::validate_registry_key_and_value(key, value_name).map_err(|e| {
        ExecutorError::StepFailed {
          step: 0,
          message: format!("registry validation failed: {e}"),
        }
      })?;
      #[cfg(target_os = "windows")]
      {
        crate::platform::windows::set_registry_value(key, value_name, value)
          .await
          .map_err(|e| ExecutorError::StepFailed {
            step: 0,
            message: format!("registry set failed: {}", e),
          })
      }
      #[cfg(not(target_os = "windows"))]
      {
        let _ = value;
        Err(ExecutorError::StepFailed {
          step: 0,
          message: "registry operations are only supported on Windows".into(),
        })
      }
    }
  }
}

/// Collect the current health score (thin wrapper for use within executor).
/// Always fresh, never the shared snapshot: it brackets a change we just made.
async fn collect_current_health() -> HealthScore {
  match crate::agent::diagnostics::collect_system_state().await {
    Ok(state) => health::compute_health_score(&state),
    Err(_) => HealthScore::new(50), // conservative fallback
  }
}

// We need hex for signature decoding; it's a small dependency already
// pulled transitively. We'll add a minimal inline decoder as fallback.
mod hex {
  pub fn decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
      return None;
    }
    (0..s.len())
      .step_by(2)
      .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
      .collect()
  }
}

/// Extract absolute file paths that a step action likely modifies.
///
/// For `StepAction::Command`, inspects the command name and args to find
/// target file paths (e.g., the destination of `cp`, targets of `chmod`).
/// For other action types (service restart, config write), returns the
/// known target path if available.
/// Absolute file/dir path a fix might change — not a `/switch` flag.
///
/// `Path::is_absolute` alone treats Windows `/flushdns`-style switches as
/// absolute on Unix (they start with `/`). Real targets are nested
/// (`/home/...`, `C:\\Users\\...`) or have an extension (`/tmp/x.cfg`).
fn looks_like_absolute_file_path(p: &str) -> bool {
  let path = std::path::Path::new(p);
  if !path.is_absolute() {
    return false;
  }
  path.components().count() > 2 || path.extension().is_some()
}

/// Paths a fix's steps name, for the file-backup fallback
/// ([`snapshot::RollbackPoint`]). Wider than [`extract_paths_from_action`]
/// on purpose: `mv` sources too (the file has to come back), and absolute
/// paths by the host's rules, so `C:\...` counts on Windows while a
/// `/flag` switch does not. Registry and service steps name no files.
pub fn backup_targets(steps: &[FixStep]) -> Vec<String> {
  let mut out: Vec<String> = Vec::new();
  for step in steps {
    let found: Vec<String> = match &step.action {
      StepAction::Command { cmd, args } => {
        let base = command_whitelist::base_command_name(cmd).to_lowercase();
        let abs: Vec<&str> = args
          .iter()
          .map(String::as_str)
          .filter(|a| !a.starts_with('-') && looks_like_absolute_file_path(a))
          .collect();
        match base.trim_end_matches(".exe") {
          // Copies only change their destination.
          "cp" | "install" | "copy" => abs
            .last()
            .map(|p| vec![(*p).to_string()])
            .unwrap_or_default(),
          _ => abs.iter().map(|p| (*p).to_string()).collect(),
        }
      }
      StepAction::WriteFile { path, .. } | StepAction::DeletePath { path } => vec![path.clone()],
      StepAction::RestartService { .. } | StepAction::RegistrySet { .. } => vec![],
    };
    for p in found {
      if !out.contains(&p) {
        out.push(p);
      }
    }
  }
  out
}

fn extract_paths_from_action(action: &StepAction) -> Vec<String> {
  match action {
    StepAction::Command { cmd, args } => {
      let base = command_whitelist::base_command_name(cmd).to_lowercase();
      let non_flag_args: Vec<&str> = args
        .iter()
        .map(|s| s.as_str())
        .filter(|a| !a.starts_with('-'))
        .collect();

      match base.as_str() {
        "cp" | "mv" | "install" => non_flag_args
          .last()
          .filter(|p| p.starts_with('/'))
          .map(|p| vec![(*p).to_string()])
          .unwrap_or_default(),
        "rm" | "chmod" | "chown" | "chgrp" | "touch" | "tee" => non_flag_args
          .iter()
          .filter(|p| p.starts_with('/'))
          .map(|p| (*p).to_string())
          .collect(),
        "defaults" => {
          if non_flag_args.first() == Some(&"write") {
            non_flag_args
              .get(1)
              .filter(|p| p.starts_with('/'))
              .map(|p| vec![(*p).to_string()])
              .unwrap_or_default()
          } else {
            vec![]
          }
        }
        _ => non_flag_args
          .iter()
          .filter(|p| p.starts_with('/'))
          .map(|p| (*p).to_string())
          .collect(),
      }
    }
    StepAction::WriteFile { path, .. } => vec![path.clone()],
    StepAction::DeletePath { path } => vec![path.clone()],
    // Service restart and registry changes don't modify tracked file paths
    _ => vec![],
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::*;

  fn step(action: StepAction) -> FixStep {
    FixStep {
      order: 1,
      description: "s".into(),
      action,
      timeout_seconds: 5,
      on_fail: FailurePolicy::Rollback,
    }
  }

  #[test]
  fn backup_targets_cover_what_a_fix_changes() {
    #[cfg(windows)]
    let (a, b) = (r"C:\Users\u\a.jar", r"C:\Users\u\b.jar");
    #[cfg(not(windows))]
    let (a, b) = ("/home/u/a.jar", "/home/u/b.jar");
    let steps = vec![
      step(StepAction::Command {
        cmd: "mv".into(),
        args: vec![a.into(), b.into()],
      }),
      step(StepAction::Command {
        cmd: "cp".into(),
        args: vec!["-r".into(), a.into(), b.into()],
      }),
      step(StepAction::DeletePath { path: a.into() }),
      step(StepAction::Command {
        cmd: "ipconfig".into(),
        args: vec!["/flushdns".into()],
      }),
      step(StepAction::RegistrySet {
        key: "HKCU\\X".into(),
        value_name: "v".into(),
        value: "1".into(),
      }),
    ];
    let got = backup_targets(&steps);
    // mv: source AND destination; cp: destination only; deduplicated.
    assert_eq!(got, vec![a.to_string(), b.to_string()]);
    // A Windows "/switch" is not a path on Windows.
    #[cfg(windows)]
    assert!(!got.iter().any(|p| p == "/flushdns"));
  }

  fn sample_package() -> JfxPackage {
    JfxPackage {
      id: uuid::Uuid::new_v4(),
      name: "test-fix".into(),
      version: "1.0.0".into(),
      description: "A test fix package".into(),
      author: "test".into(),
      tier: FixTier::Safe,
      signature: "deadbeef".repeat(8), // 64 hex chars (32 bytes) — will fail verification intentionally
      prerequisites: vec![],
      steps: vec![FixStep {
        order: 1,
        description: "echo hello".into(),
        action: StepAction::Command {
          cmd: "echo".into(),
          args: vec!["hello".into()],
        },
        timeout_seconds: 10,
        on_fail: FailurePolicy::Abort,
      }],
      on_fail: FailurePolicy::Rollback,
      // SECURITY: Test-only hash. Real packages must have verified SHA-256.
      sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
    }
  }

  #[test]
  fn hex_decode_valid() {
    assert_eq!(hex::decode("deadbeef"), Some(vec![0xde, 0xad, 0xbe, 0xef]));
  }

  // ── build_full_command_string + privilege detection (RC P0-3) ────────────

  #[test]
  fn build_full_command_string_no_args() {
    assert_eq!(build_full_command_string("echo", &[]), "echo");
  }

  #[test]
  fn build_full_command_string_simple_args() {
    let args = vec!["hello".to_string(), "world".to_string()];
    assert_eq!(build_full_command_string("echo", &args), "echo hello world");
  }

  #[test]
  fn build_full_command_string_quotes_arg_with_spaces() {
    let args = vec!["my file.txt".to_string()];
    let out = build_full_command_string("cat", &args);
    // shlex quotes the arg containing the space; the exact quoting style
    // doesn't matter as long as a shell would round-trip it.
    let parsed = shlex::split(&out).expect("shlex round-trip");
    assert_eq!(parsed, vec!["cat", "my file.txt"]);
  }

  #[test]
  fn admin_routing_matches_privilege_detector_sudo() {
    let cmd = build_full_command_string("sudo", &["launchctl".into(), "kickstart".into()]);
    assert!(PrivilegeEscalation::requires_admin(&cmd));
  }

  #[test]
  fn admin_routing_matches_privilege_detector_launchctl() {
    let cmd = build_full_command_string(
      "launchctl",
      &[
        "unload".into(),
        "/Library/LaunchDaemons/com.apple.cups.plist".into(),
      ],
    );
    assert!(PrivilegeEscalation::requires_admin(&cmd));
  }

  #[test]
  fn admin_routing_skips_safe_commands() {
    let cmd = build_full_command_string("echo", &["hello".into()]);
    assert!(!PrivilegeEscalation::requires_admin(&cmd));
    let cmd = build_full_command_string("ls", &["-la".into(), "/tmp".into()]);
    assert!(!PrivilegeEscalation::requires_admin(&cmd));
    // `defaults read` is safe; `defaults write /Library/...` requires admin.
    let cmd = build_full_command_string("defaults", &["read".into(), "com.apple.finder".into()]);
    assert!(!PrivilegeEscalation::requires_admin(&cmd));
  }

  #[test]
  fn hex_decode_invalid_odd() {
    assert_eq!(hex::decode("abc"), None);
  }

  #[test]
  fn check_prerequisites_os_match() {
    let prereqs = vec![Prerequisite {
      check: PrerequisiteCheck::OsType(std::env::consts::OS.to_string()),
      description: "correct OS".into(),
    }];
    assert!(check_prerequisites(&prereqs).is_ok());
  }

  #[test]
  fn check_prerequisites_os_mismatch() {
    let prereqs = vec![Prerequisite {
      check: PrerequisiteCheck::OsType("plan9".to_string()),
      description: "wrong OS".into(),
    }];
    assert!(check_prerequisites(&prereqs).is_err());
  }

  #[test]
  fn check_prerequisites_file_missing() {
    let prereqs = vec![Prerequisite {
      check: PrerequisiteCheck::FileExists("/nonexistent/file/path".into()),
      description: "missing file".into(),
    }];
    assert!(check_prerequisites(&prereqs).is_err());
  }

  #[test]
  fn canonical_bytes_deterministic() {
    let pkg = sample_package();
    let a = canonical_package_bytes(&pkg);
    let b = canonical_package_bytes(&pkg);
    assert_eq!(a, b);
  }

  // ── CR-01 / P1-7: every security-relevant field must be inside the digest ──
  //
  // These previously sat OUTSIDE the signature, so a "verified" package could
  // be altered in exactly the ways that change what it does.

  #[test]
  fn changing_tier_changes_the_digest() {
    // The one that matters most: tier drives execution policy, so an
    // unsigned-but-accepted Experimental -> Safe flip would walk a package
    // straight through the trust gate.
    let mut pkg = sample_package();
    let before = canonical_package_bytes(&pkg);
    pkg.tier = FixTier::Experimental;
    assert_ne!(before, canonical_package_bytes(&pkg));
  }

  #[test]
  fn changing_on_fail_changes_the_digest() {
    // on_fail is the only branching JFX permits — it decides what happens
    // after a failed step, including whether a rollback occurs at all.
    let mut pkg = sample_package();
    let before = canonical_package_bytes(&pkg);
    // Rollback -> Skip is the dangerous direction: it silently removes the
    // recovery step a user was told would run.
    pkg.on_fail = if matches!(pkg.on_fail, FailurePolicy::Rollback) {
      FailurePolicy::Skip
    } else {
      FailurePolicy::Rollback
    };
    assert_ne!(before, canonical_package_bytes(&pkg));
  }

  #[test]
  fn changing_provenance_changes_the_digest() {
    let mut pkg = sample_package();
    let before = canonical_package_bytes(&pkg);
    pkg.author = format!("{}-impostor", pkg.author);
    assert_ne!(before, canonical_package_bytes(&pkg));

    let mut pkg2 = sample_package();
    let before2 = canonical_package_bytes(&pkg2);
    pkg2.id = uuid::Uuid::new_v4();
    assert_ne!(before2, canonical_package_bytes(&pkg2));
  }

  #[test]
  fn changing_prerequisites_changes_the_digest() {
    // Prerequisites gate applicability — dropping them makes a package claim
    // to be safe on systems it was never checked against.
    let mut pkg = sample_package();
    let before = canonical_package_bytes(&pkg);
    pkg.prerequisites.push(Prerequisite {
      check: PrerequisiteCheck::OsType("windows".into()),
      description: "injected".into(),
    });
    assert_ne!(before, canonical_package_bytes(&pkg));
  }

  #[test]
  fn field_boundaries_are_unambiguous() {
    // Raw concatenation would hash name "ab" + version "c" identically to
    // name "a" + version "bc", letting two different packages share one
    // signature. Length prefixing is what rules that out.
    let mut a = sample_package();
    a.name = "ab".into();
    a.version = "c".into();

    let mut b = sample_package();
    b.name = "a".into();
    b.version = "bc".into();

    assert_ne!(canonical_package_bytes(&a), canonical_package_bytes(&b));
  }

  // ── D-01/D-02: recommend/dry-run must never trigger backup detection ─────
  //
  // Both checks live in ONE test function, sequentially, on purpose: they
  // share the `BACKUP_DETECTION_CALLS` static, and `cargo test` runs tests
  // in parallel threads by default. Splitting this into two `#[test]`/
  // `#[tokio::test]` functions previously caused a real race (each test's
  // reset/read interleaved with the other's), producing flaky failures on
  // both sides. Do not split this without adding synchronization.

  /// D-01 regression test: a dry-run (recommend/diagnose-only) call through
  /// the real gated entry point must complete successfully WITHOUT ever
  /// reaching backup detection. Caught live during 2026-07-21 OAuth QA — the
  /// "We need permission to create a safety backup" prompt fired while only
  /// recommending a fix.
  ///
  /// Step 1 proves the instrumentation itself is trustworthy (a direct call
  /// increments the counter) — without this, step 2 could pass for the wrong
  /// reason (broken instrumentation reporting zero calls regardless). Step 2
  /// then uses a validly-signed package (unlike `sample_package()` used bare,
  /// whose placeholder signature fails verification before reaching this
  /// code) so the dry-run call proceeds all the way through to the branch
  /// under test.
  #[tokio::test]
  async fn dry_run_does_not_invoke_backup_detection() {
    use ed25519_dalek::Signer;

    // Step 1: the counter mechanism itself works.
    let before = BACKUP_DETECTION_CALLS.load(std::sync::atomic::Ordering::SeqCst);
    let _ = detect_backup_status_safe();
    let after = BACKUP_DETECTION_CALLS.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
      after > before,
      "detect_backup_status_safe must increment the test call counter (before={before}, after={after})"
    );

    // Step 2: a dry-run (recommend) call must not reach backup detection.
    BACKUP_DETECTION_CALLS.store(0, std::sync::atomic::Ordering::SeqCst);

    let mut pkg = sample_package();
    let (signing_key, public_key_bytes) = crate::security::signatures::generate_test_keypair();
    let content = canonical_package_bytes(&pkg);
    let sig = signing_key.sign(&content);
    pkg.signature = sig.to_bytes().iter().map(|b| format!("{b:02x}")).collect();

    let gates = ExecutionGates::none();
    let outcome = execute_package_gated(&pkg, &public_key_bytes, true, &gates)
      .await
      .expect("valid signature + dry_run should succeed end-to-end");

    assert_eq!(outcome.status, ExecutionStatus::Success);
    assert_eq!(outcome.steps_completed, outcome.steps_total);
    assert!(!outcome.rolled_back);
    assert!(outcome.error.is_none());

    assert_eq!(
      BACKUP_DETECTION_CALLS.load(std::sync::atomic::Ordering::SeqCst),
      0,
      "dry_run (recommend/diagnose-only) must not trigger backup detection (D-01)"
    );
  }

  #[test]
  fn post_verify_settle_secs_constant_is_reasonable() {
    // Settle period must be at least 1 second (anything less is pointless)
    // and at most 60 seconds (user shouldn't wait longer than a minute).
    assert!(
      POST_VERIFY_SETTLE_SECS >= 1 && POST_VERIFY_SETTLE_SECS <= 60,
      "POST_VERIFY_SETTLE_SECS = {} is outside reasonable range [1, 60]",
      POST_VERIFY_SETTLE_SECS
    );
  }

  #[tokio::test]
  async fn bug027_registry_set_validates_key_and_value_before_platform_dispatch() {
    let err = execute_action(&StepAction::RegistrySet {
      key: r"HKLM\SAM\Domains\Account".into(),
      value_name: "Evil".into(),
      value: "1".into(),
    })
    .await
    .expect_err("sensitive HKLM\\SAM key must fail validation");
    assert!(
      err.to_string().contains("registry validation failed"),
      "unexpected error: {err}"
    );

    let err_remote = execute_action(&StepAction::RegistrySet {
      key: r"\\remote\HKLM\Software\App".into(),
      value_name: "Val".into(),
      value: "1".into(),
    })
    .await
    .expect_err("remote registry key must fail validation");
    assert!(
      err_remote
        .to_string()
        .contains("registry validation failed"),
      "unexpected error: {err_remote}"
    );

    let err_flag = execute_action(&StepAction::RegistrySet {
      key: r"HKCU\Software\App".into(),
      value_name: "/f".into(),
      value: "1".into(),
    })
    .await
    .expect_err("flag-like value_name must fail validation");
    assert!(
      err_flag.to_string().contains("registry validation failed"),
      "unexpected error: {err_flag}"
    );
  }

  #[test]
  fn post_verify_max_degradation_constant_is_reasonable() {
    // Threshold must be at least 5 (avoid rollback on minor jitter)
    // and at most 50 (beyond 50 the system is in serious trouble regardless).
    assert!(
      POST_VERIFY_MAX_DEGRADATION >= 5 && POST_VERIFY_MAX_DEGRADATION <= 50,
      "POST_VERIFY_MAX_DEGRADATION = {} is outside reasonable range [5, 50]",
      POST_VERIFY_MAX_DEGRADATION
    );
  }
}
