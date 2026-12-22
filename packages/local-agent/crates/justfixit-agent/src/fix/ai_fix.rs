//! AI-powered fix proposal and execution flow.
//!
//! When the scanner finds an issue with no matching JFX package (`fix_package_id`
//! is `None`), this module wires existing components together:
//!
//! 1. Build diagnosis prompt from issue evidence
//! 2. Route through `DiagnosticRouter` (signature DB -> local LLM -> cloud)
//! 3. Feed AI diagnosis into `JfxGenerator` to create a temp JFX package
//! 4. Run generated package through the safety pipeline (L1 pattern + L2 AST)
//! 5. Return `ProposedFix` for UI display and user consent
//! 6. On approval, create snapshot and execute via `JfxExecutor`
//!
//! A fix is proposed only when a language model (local or cloud) actually
//! answered AND the issue's own evidence points at a specific, tested step.
//! There is no catch-all: an unknown problem gets no fix, never a guess.

use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::hardware::HardwareTier;
use crate::jfx::JfxError;
use crate::jfx::ai_loop::{self, AiFixLoop, AiLlmProvider};
use crate::jfx::dry_run;
use crate::jfx::generator::JfxGenerator;
use crate::jfx::loader::LoadedPackage;
use crate::routing::{DiagnosticRouter, RouteStrategy, RoutingError};
use crate::safety::ast_analyzer;
use crate::safety::pattern_rules;
use crate::scanner::engine::Issue;
use crate::security::prompt_sanitizer::sanitize_prompt_input;

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// Risk classification for a proposed fix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
  Low,
  Medium,
  High,
}

impl std::fmt::Display for RiskLevel {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Low => write!(f, "Low"),
      Self::Medium => write!(f, "Medium"),
      Self::High => write!(f, "High"),
    }
  }
}

/// A single step in a proposed fix, shown to the user before approval.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposedStep {
  pub description: String,
  /// Human-readable preview of what this step does. For steps with a
  /// non-empty `delete_paths`, this is DISPLAY ONLY (not parsed/executed) —
  /// the actual delete runs natively via `delete_paths` instead.
  pub command_preview: Option<String>,
  pub requires_admin: bool,
  /// Concrete, currently-existing paths to delete natively (via
  /// `StepAction::DeletePath`, one per entry) instead of shelling `rm`.
  /// Empty for steps that aren't a native delete.
  #[serde(default)]
  pub delete_paths: Vec<String>,
}

/// An AI-generated fix proposal awaiting user consent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposedFix {
  pub issue_id: String,
  pub summary: String,
  pub steps: Vec<ProposedStep>,
  pub risk_level: RiskLevel,
  pub requires_admin: bool,
  pub diagnosis: String,
  pub confidence: f32,
  pub source: String,
  /// The generated JFX package (raw JSON) to execute if approved.
  #[serde(skip)]
  pub jfx_package: Option<LoadedPackage>,
  /// Explicit dispatch flag set ONLY for strictly validated Wire JFX 1.0
  /// candidate plans (cloud or local `AiFixLoop`). Never inferred from
  /// untrusted `package_id` prefixes (#204).
  #[serde(skip)]
  pub execute_as_wire_jfx: bool,
}

/// Outcome of executing an approved fix.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixOutcome {
  pub issue_id: String,
  pub success: bool,
  pub steps_completed: usize,
  pub steps_total: usize,
  pub error: Option<String>,
  /// APFS/VSS/LVM snapshot created before fix execution.
  /// `None` if snapshot creation was unavailable (e.g., Time Machine not configured).
  pub snapshot_name: Option<String>,
  /// Absolute file paths modified during fix execution.
  /// Used by macOS APFS rollback to restore only the changed files
  /// from the mounted snapshot.
  #[serde(default)]
  pub changed_paths: Vec<String>,
  /// Whether automatic rollback ran and succeeded after a failure.
  #[serde(default)]
  pub rolled_back: bool,
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum AiFixError {
  #[error("routing failed: {0}")]
  RoutingFailed(#[from] RoutingError),

  #[error("JFX generation failed: {0}")]
  GenerationFailed(#[from] JfxError),

  #[error("safety pipeline blocked: {0}")]
  SafetyBlocked(String),

  #[error("no evidence available for issue {0}")]
  NoEvidence(String),

  /// No local or cloud language model produced the diagnosis.
  #[error("no language model answered for issue {0}")]
  NoLlmAnswer(String),

  /// A model answered, but nothing in the evidence maps to a tested step.
  #[error("no safe, tested fix for issue {0}")]
  NoUsableFix(String),

  #[error("consent token invalid or missing")]
  InvalidConsent,

  #[error("execution error: {0}")]
  ExecutionError(String),

  /// Platform snapshot (APFS/VSS/LVM) creation failed before any step ran.
  /// Kept as a typed variant (not folded into `ExecutionError`) so callers
  /// and tests can distinguish an environment limitation (e.g. VSS without
  /// elevation on the Windows CI runner) from a real execution failure.
  #[error("platform snapshot failed: {0}")]
  SnapshotFailed(String),
}

// ---------------------------------------------------------------------------
// Core flow: propose
// ---------------------------------------------------------------------------

/// Generate an AI fix proposal for an issue with no known JFX package.
///
/// Flow:
/// 1. Extract symptoms from issue evidence
/// 2. Route through DiagnosticRouter (signature -> local LLM -> cloud)
/// 3. Use AiFixLoop to generate a JFX package via grammar-constrained LLM
/// 4. Run safety analysis (L1 pattern rules + L2 AST analysis)
/// 5. Build ProposedFix with human-readable steps from the generated package
///
/// Errors with [`AiFixError::NoLlmAnswer`] when no model tier answered and
/// [`AiFixError::NoUsableFix`] when the evidence maps to no tested step.
pub async fn propose_ai_fix(
  issue: &Issue,
  router: &DiagnosticRouter,
  generator: &JfxGenerator,
  tier: HardwareTier,
) -> Result<ProposedFix, AiFixError> {
  propose_ai_fix_with_llm(issue, router, generator, tier, None).await
}

/// Generate an AI fix proposal with an explicit LLM provider for the AI loop.
///
/// When `llm` is `Some`, the AiFixLoop generates a real JFX package via
/// grammar-constrained LLM output with retry on failure. When `None`,
/// falls back to evidence-based proposal with a generated JFX structure.
pub async fn propose_ai_fix_with_llm(
  issue: &Issue,
  router: &DiagnosticRouter,
  generator: &JfxGenerator,
  tier: HardwareTier,
  llm: Option<&dyn AiLlmProvider>,
) -> Result<ProposedFix, AiFixError> {
  if issue.evidence.is_empty() {
    return Err(AiFixError::NoEvidence(issue.id.clone()));
  }

  info!(issue_id = %issue.id, title = %issue.title, "proposing AI fix");

  // Step 1: Route through diagnostic cascade
  let platform = detect_platform();
  let decision = router.route(&issue.evidence, &platform).await?;

  propose_ai_fix_from_decision(issue, decision, generator, tier, llm).await
}

/// Maximum execution/rollback/prerequisite steps permitted in an AI-generated Wire JFX 1.0 candidate.
const MAX_CANDIDATE_JFX_STEPS: usize = 15;

fn is_valid_candidate_package_id(id: &str) -> bool {
  let Some(slug) = id.strip_prefix("ai.justfixit.candidate.") else {
    return false;
  };
  !slug.is_empty()
    && slug.len() <= 64
    && !slug.contains("..")
    && slug.as_bytes()[0].is_ascii_alphanumeric()
    && slug
      .bytes()
      .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_valid_semver(version: &str) -> bool {
  if version.len() > 32 {
    return false;
  }
  let mut parts = version.split('.');
  let ok = matches!(
    (parts.next(), parts.next(), parts.next(), parts.next()),
    (Some(a), Some(b), Some(c), None)
      if !a.is_empty()
        && !b.is_empty()
        && !c.is_empty()
        && a.bytes().all(|x| x.is_ascii_digit())
        && b.bytes().all(|x| x.is_ascii_digit())
        && c.bytes().all(|x| x.is_ascii_digit())
  );
  ok
}

fn check_candidate_op_line(op: &str, section: &str) -> Result<(), AiFixError> {
  let parts: Vec<&str> = op.split_whitespace().collect();
  if parts.is_empty() {
    return Err(AiFixError::SafetyBlocked(format!(
      "candidate JFX {section} contains an empty operation"
    )));
  }
  let head = parts[0];
  if head.eq_ignore_ascii_case("REBOOT")
    || crate::safety::safety_policy::safety_policy().is_always_block(head)
  {
    return Err(AiFixError::SafetyBlocked(format!(
      "operation '{head}' in candidate JFX {section} is forbidden for uncertified AI plans"
    )));
  }
  if let pattern_rules::PatternVerdict::Block { reason, .. } =
    pattern_rules::analyze_command(head, &parts[1..])
  {
    return Err(AiFixError::SafetyBlocked(format!(
      "L1 blocked candidate {section} op '{op}': {reason}"
    )));
  }
  let ast = ast_analyzer::analyze_command(head, &parts[1..]);
  if let ast_analyzer::AstAction::Block { reason } = ast.action {
    return Err(AiFixError::SafetyBlocked(format!(
      "L2 blocked candidate {section} op '{op}': {reason}"
    )));
  }
  Ok(())
}

/// Strictly validate an AI-generated Wire JFX 1.0 candidate plan locally in Rust
/// before it can ever be proposed to the user or executed (#204).
///
/// Enforces:
/// - Strips any forged `signature`, `signatures`, and `provenance` blocks.
/// - Enforces strict `ai.justfixit.candidate.<slug>` package_id and semver `version`.
/// - Rejects `critical` risk_level and `requires_reboot: true`.
/// - Drops unvalidated `verification.verification_steps`.
/// - Validates `prerequisites` (capped at 15, parsed + policy/L1/L2 checked).
/// - Passes `justfixit_jfx::validator::validate_package` (schema + JFX vocabulary +
///   denied paths + whitelisted system tools).
/// - Produces a `JfxExecutionPlan` with `1..=15` execution steps and `<= 15`
///   rollback steps, all checked by `jfx_runner::validate_plan_steps`,
///   `safety_policy().is_always_block` (including `REBOOT`), L1 pattern, and L2 AST.
pub fn validate_candidate_wire_jfx(raw: &serde_json::Value) -> Result<LoadedPackage, AiFixError> {
  let Some(orig_obj) = raw.as_object() else {
    return Err(AiFixError::SafetyBlocked(
      "AI candidate JFX plan must be a JSON object".into(),
    ));
  };

  let mut sanitized = orig_obj.clone();
  // Never permit an AI candidate to carry forged trust or provenance blocks.
  sanitized.remove("signature");
  sanitized.remove("signatures");
  sanitized.remove("provenance");
  sanitized.insert(
    "jfx_version".to_string(),
    serde_json::Value::String("1.0".to_string()),
  );

  let package_id = sanitized
    .get("package_id")
    .and_then(|v| v.as_str())
    .filter(|id| is_valid_candidate_package_id(id))
    .unwrap_or("ai.justfixit.candidate.plan")
    .to_string();
  sanitized.insert(
    "package_id".to_string(),
    serde_json::Value::String(package_id.clone()),
  );

  let version = sanitized
    .get("version")
    .and_then(|v| v.as_str())
    .filter(|v| is_valid_semver(v))
    .unwrap_or("0.1.0")
    .to_string();
  sanitized.insert(
    "version".to_string(),
    serde_json::Value::String(version.clone()),
  );

  // Drop unvalidated verification_steps if present.
  if let Some(ver) = sanitized
    .get_mut("verification")
    .and_then(|v| v.as_object_mut())
  {
    ver.remove("verification_steps");
  }

  // Reject critical risk_level and requires_reboot for uncertified AI plans.
  if let Some(meta) = sanitized.get("metadata").and_then(|m| m.as_object()) {
    if meta
      .get("risk_level")
      .and_then(|r| r.as_str())
      .is_some_and(|r| r.eq_ignore_ascii_case("critical"))
    {
      return Err(AiFixError::SafetyBlocked(
        "critical risk_level is not permitted for uncertified AI candidate plans".into(),
      ));
    }
    if meta
      .get("requires_reboot")
      .and_then(|r| r.as_bool())
      .unwrap_or(false)
    {
      return Err(AiFixError::SafetyBlocked(
        "requires_reboot is not permitted for uncertified AI candidate plans".into(),
      ));
    }
  }

  // Validate prerequisites (if present) against bounds, parser, and safety policy.
  if let Some(prereqs) = sanitized.get("prerequisites") {
    let Some(arr) = prereqs.as_array() else {
      return Err(AiFixError::SafetyBlocked(
        "candidate JFX prerequisites must be an array".into(),
      ));
    };
    if arr.len() > MAX_CANDIDATE_JFX_STEPS {
      return Err(AiFixError::SafetyBlocked(format!(
        "candidate JFX prerequisites count {} exceeds max {MAX_CANDIDATE_JFX_STEPS}",
        arr.len()
      )));
    }
    for item in arr {
      let Some(op_str) = item.as_str() else {
        return Err(AiFixError::SafetyBlocked(
          "candidate JFX prerequisite entry must be a string".into(),
        ));
      };
      justfixit_jfx::parser::parse_operation(op_str).map_err(|e| {
        AiFixError::SafetyBlocked(format!("candidate JFX prerequisite invalid op: {e}"))
      })?;
      check_candidate_op_line(op_str, "prerequisite")?;
    }
  }

  let jfx_version = "1.0".to_string();
  let clean_val = serde_json::Value::Object(sanitized);

  let val_res = justfixit_jfx::validator::validate_package(&clean_val)
    .map_err(|e| AiFixError::SafetyBlocked(format!("candidate JFX invalid JSON: {e}")))?;
  if !val_res.is_valid {
    let summary = val_res
      .errors
      .iter()
      .take(5)
      .map(ToString::to_string)
      .collect::<Vec<_>>()
      .join("; ");
    return Err(AiFixError::SafetyBlocked(format!(
      "candidate JFX failed schema/vocabulary validation: {summary}"
    )));
  }

  let plan = justfixit_jfx::interpreter::JfxExecutionPlan::from_raw(&clean_val)
    .map_err(|e| AiFixError::SafetyBlocked(format!("candidate JFX execution plan invalid: {e}")))?;
  if plan.steps.is_empty() || plan.steps.len() > MAX_CANDIDATE_JFX_STEPS {
    return Err(AiFixError::SafetyBlocked(format!(
      "candidate JFX step count {} outside allowed range 1..={MAX_CANDIDATE_JFX_STEPS}",
      plan.steps.len()
    )));
  }
  if plan.rollback_steps.len() > MAX_CANDIDATE_JFX_STEPS {
    return Err(AiFixError::SafetyBlocked(format!(
      "candidate JFX rollback step count {} exceeds max {MAX_CANDIDATE_JFX_STEPS}",
      plan.rollback_steps.len()
    )));
  }

  // Run static Wire JFX plan validation (IF/END_IF balance, denied paths, tool
  // whitelist, variable interpolation) on both execution and rollback steps.
  crate::agent::jfx_runner::validate_plan_steps(&plan.steps).map_err(|e| {
    AiFixError::SafetyBlocked(format!(
      "candidate JFX execution steps failed runner validation: {e}"
    ))
  })?;
  if !plan.rollback_steps.is_empty() {
    crate::agent::jfx_runner::validate_plan_steps(&plan.rollback_steps).map_err(|e| {
      AiFixError::SafetyBlocked(format!(
        "candidate JFX rollback steps failed runner validation: {e}"
      ))
    })?;
  }

  // Run always_block + L1 + L2 safety analysis on every execution and rollback op.
  for step in &plan.steps {
    check_candidate_op_line(&step.op, "execution")?;
  }
  for step in &plan.rollback_steps {
    check_candidate_op_line(&step.op, "rollback")?;
  }

  Ok(LoadedPackage {
    package_id,
    version,
    jfx_version,
    raw: clean_val,
  })
}

/// Build a [`ProposedFix`] from a strictly validated Wire JFX 1.0 candidate package.
fn proposal_from_candidate_wire_jfx(
  issue: &Issue,
  diagnosis: String,
  confidence: f32,
  source: String,
  loaded: LoadedPackage,
) -> Result<ProposedFix, AiFixError> {
  let dry_result = dry_run::dry_run_package(&loaded);
  if !dry_result.valid || !dry_result.validation_errors.is_empty() {
    return Err(AiFixError::SafetyBlocked(format!(
      "candidate JFX dry-run failed validation: {}",
      dry_result.validation_errors.join("; ")
    )));
  }
  if dry_result.aggregate_risk == dry_run::DryRunRiskLevel::Critical {
    return Err(AiFixError::SafetyBlocked(
      "candidate JFX dry-run classified plan as Critical risk (forbidden for uncertified AI)"
        .into(),
    ));
  }

  let proposed_steps: Vec<ProposedStep> = dry_result
    .plan
    .iter()
    .map(|s| ProposedStep {
      description: s.description.clone(),
      command_preview: s.command_preview.clone(),
      requires_admin: s.requires_admin,
      delete_paths: vec![],
    })
    .collect();
  if proposed_steps.is_empty() {
    return Err(AiFixError::NoUsableFix(issue.id.clone()));
  }

  let (step_risk, any_blocked) = analyze_safety(&proposed_steps);
  if any_blocked {
    return Err(AiFixError::SafetyBlocked(format!(
      "Safety pipeline blocked AI candidate JFX fix for issue '{}': dangerous operations detected",
      issue.title
    )));
  }

  let dry_risk = match dry_result.aggregate_risk {
    dry_run::DryRunRiskLevel::Low => RiskLevel::Low,
    dry_run::DryRunRiskLevel::Medium => RiskLevel::Medium,
    dry_run::DryRunRiskLevel::High | dry_run::DryRunRiskLevel::Critical => RiskLevel::High,
  };
  let risk_level = match (step_risk, dry_risk) {
    (RiskLevel::High, _) | (_, RiskLevel::High) => RiskLevel::High,
    (RiskLevel::Medium, _) | (_, RiskLevel::Medium) => RiskLevel::Medium,
    _ => RiskLevel::Low,
  };

  let requires_admin = dry_result.requires_admin || proposed_steps.iter().any(|s| s.requires_admin);
  let summary = format!("AI-generated JFX fix for: {}. {}", issue.title, diagnosis);

  Ok(ProposedFix {
    issue_id: issue.id.clone(),
    summary,
    steps: proposed_steps,
    risk_level,
    requires_admin,
    diagnosis,
    confidence,
    source,
    jfx_package: Some(loaded),
    execute_as_wire_jfx: true,
  })
}

/// Build an AI fix proposal from an already-computed [`crate::routing::RouteDecision`].
///
/// Used by `resolve_fix_plan` after it has already checked the local JFX index
/// (so we never route twice and never discard a JFX match).
pub async fn propose_ai_fix_from_decision(
  issue: &Issue,
  decision: crate::routing::RouteDecision,
  generator: &JfxGenerator,
  tier: HardwareTier,
  llm: Option<&dyn AiLlmProvider>,
) -> Result<ProposedFix, AiFixError> {
  if issue.evidence.is_empty() {
    return Err(AiFixError::NoEvidence(issue.id.clone()));
  }

  let platform = detect_platform();

  info!(
      strategy = %decision.strategy,
      confidence = decision.confidence,
      source = %decision.source,
      has_cloud_candidate = decision.candidate_jfx_plan.is_some(),
      "diagnosis complete"
  );

  if !matches!(
    decision.strategy,
    RouteStrategy::LocalLlm | RouteStrategy::CloudEscalation
  ) {
    return Err(AiFixError::NoLlmAnswer(issue.id.clone()));
  }

  // Priority 1: Cloud-generated constrained Wire JFX 1.0 candidate plan (#204).
  // Re-validate strictly on the local machine before showing to the user.
  if let Some(ref raw_candidate) = decision.candidate_jfx_plan {
    match validate_candidate_wire_jfx(raw_candidate) {
      Ok(loaded) => {
        info!(
          issue_id = %issue.id,
          package_id = %loaded.package_id,
          "validated cloud-generated candidate Wire JFX 1.0 plan"
        );
        return proposal_from_candidate_wire_jfx(
          issue,
          decision.diagnosis,
          decision.confidence,
          format!("{}+cloud-jfx", decision.source),
          loaded,
        );
      }
      Err(e) => {
        warn!(
          issue_id = %issue.id,
          error = %e,
          "rejected cloud candidate JFX plan at local validation boundary"
        );
        return Err(e);
      }
    }
  }

  // Step 2: Build problem description from diagnosis
  // Sanitize all user-supplied inputs before interpolating into LLM prompts
  // to prevent prompt injection from malicious evidence or issue descriptions.
  let problem_description = format!(
    "Issue: {}\nDescription: {}\nDiagnosis: {}\nEvidence: {}",
    sanitize_prompt_input(&issue.title),
    sanitize_prompt_input(&issue.description),
    sanitize_prompt_input(&decision.diagnosis),
    issue
      .evidence
      .iter()
      .map(|e| sanitize_prompt_input(e))
      .collect::<Vec<_>>()
      .join("; ")
  );

  // Step 3: Try AiFixLoop if LLM is available
  if let Some(llm_provider) = llm {
    let ai_loop = AiFixLoop::with_config(generator.config().clone(), 3);

    let ai_result = ai_loop
      .run(
        llm_provider,
        &problem_description,
        &platform,
        &issue.category,
        tier,
      )
      .await
      .map_err(|e| AiFixError::GenerationFailed(JfxError::InferenceFailed(e.to_string())))?;

    if ai_result.success
      && let Some(ref package) = ai_result.final_package
    {
      let normalized = JfxGenerator::normalize_to_wire_jfx(&package.raw);
      match validate_candidate_wire_jfx(&normalized) {
        Ok(loaded) => {
          info!(
              issue_id = %issue.id,
              package_id = %loaded.package_id,
              attempts = ai_result.attempts.len(),
              "AI fix loop generated valid Wire JFX 1.0 candidate package"
          );
          return proposal_from_candidate_wire_jfx(
            issue,
            decision.diagnosis,
            decision.confidence,
            format!("{}+ai-loop", decision.source),
            loaded,
          );
        }
        Err(e) => {
          warn!(
              issue_id = %issue.id,
              error = %e,
              "rejected local AiFixLoop output at Wire JFX candidate validation boundary"
          );
          return Err(e);
        }
      }
    }

    warn!(
        issue_id = %issue.id,
        error = ?ai_result.error,
        "AI loop failed, falling back to evidence-based proposal"
    );
  }

  // Steps come from the issue's own evidence, never from a catch-all.
  let proposed_steps = build_proposed_steps(&evidence_text(issue), &issue.category);
  if !has_executable_step(&proposed_steps) {
    return Err(AiFixError::NoUsableFix(issue.id.clone()));
  }
  let (risk_level, any_blocked) = analyze_safety(&proposed_steps);

  if any_blocked {
    return Err(AiFixError::SafetyBlocked(format!(
      "Safety pipeline blocked fix for issue '{}': dangerous operations detected",
      issue.title
    )));
  }

  let requires_admin = proposed_steps.iter().any(|s| s.requires_admin);

  // Build a fallback JFX package structure from the proposed steps
  let fallback_steps: Vec<(String, Option<String>)> = proposed_steps
    .iter()
    .map(|s| (s.description.clone(), s.command_preview.clone()))
    .collect();
  let fallback_jfx = ai_loop::build_fallback_jfx(&issue.title, &issue.category, &fallback_steps);
  let fallback_package = LoadedPackage {
    package_id: format!("ai.justfixit.fallback.{}", issue.category),
    version: "0.0.1".to_string(),
    jfx_version: "1.0".to_string(),
    raw: fallback_jfx,
  };

  info!(
      issue_id = %issue.id,
      risk = %risk_level,
      steps = proposed_steps.len(),
      requires_admin,
      "fix proposal ready (evidence-based fallback with JFX structure)"
  );

  let source = if decision.fix_package_id.is_some() {
    format!("{}+package", decision.source)
  } else {
    format!("{}+generated-fallback", decision.source)
  };

  Ok(ProposedFix {
    issue_id: issue.id.clone(),
    summary: format!(
      "AI-generated fix for: {}. {}",
      issue.title, decision.diagnosis
    ),
    steps: proposed_steps,
    risk_level,
    requires_admin,
    diagnosis: decision.diagnosis,
    confidence: decision.confidence,
    source,
    jfx_package: Some(fallback_package),
    execute_as_wire_jfx: false,
  })
}

/// No-op LLM provider used when no real LLM is available.
#[allow(dead_code)]
struct NoopLlm;

impl AiLlmProvider for NoopLlm {
  fn complete<'a>(
    &'a self,
    _request: &'a crate::llm::CompletionRequest,
  ) -> std::pin::Pin<
    Box<
      dyn std::future::Future<Output = Result<crate::llm::CompletionResponse, crate::llm::LlmError>>
        + Send
        + 'a,
    >,
  > {
    Box::pin(async {
      Err(crate::llm::LlmError::Unavailable(
        "no LLM configured".into(),
      ))
    })
  }
}

/// Convert an AI-proposed free-form `command_preview` into a whitelisted,
/// argv-shaped `StepAction::Command`.
///
/// SEC-CRIT-2 / VULN-01: the previous code passed `command_preview` straight to
/// `sh -c` / osascript, so a `;`/`|`-chained payload executed unanalyzed. This
/// instead:
///   1. argv-splits the string with `shlex` (POSIX tokenization, no execution);
///   2. rejects anything `shlex` can't parse (unbalanced quotes, etc.);
///   3. runs the SAME `command_whitelist::is_command_safe` gate that Path A
///      uses — which bans shell interpreters, non-whitelisted commands, denied
///      paths, and shell metacharacters in args.
///
/// Returns `Err` (a human-readable refusal reason) when the command cannot be
/// expressed as a safe whitelisted argv command. The caller MUST refuse the
/// fix rather than fall back to a shell.
fn proposed_command_to_action(command: &str) -> Result<crate::StepAction, String> {
  let tokens = shlex::split(command)
    .ok_or_else(|| format!("refused: command is not safely argv-parseable: {command:?}"))?;
  let mut iter = tokens.into_iter();
  let cmd = iter
    .next()
    .ok_or_else(|| "refused: empty command".to_string())?;
  let args: Vec<String> = iter.collect();

  // Same whitelist/argv/metachar/denied-path gate as the canonical executor.
  crate::security::command_whitelist::is_command_safe(&cmd, &args).map_err(|e| {
    format!("refused: command not safe (not whitelisted / metacharacter / denied path): {e}")
  })?;

  Ok(crate::StepAction::Command { cmd, args })
}

/// Execute an approved fix after user consent.
///
/// **Safety (FIX-H / SEC-CRIT-2 / VULN-01):** this path NO LONGER shells
/// free-form `command_preview` strings. Each proposed command is converted to a
/// whitelisted argv `StepAction::Command` (via [`proposed_command_to_action`]);
/// if ANY proposed command cannot be expressed as a safe whitelisted argv
/// command, the entire fix is REFUSED (never shelled). The resulting steps run
/// through `executor::execute_steps_gated`, which applies the SAME machinery as
/// the canonical signed path: kill-switch + consent gates, per-step
/// `is_command_safe`, a pre-fix snapshot, and auto-rollback on failure.
///
/// Consent is enforced here (non-empty token); the executor gate enforces it
/// again if a token is threaded in by the caller.
#[allow(dead_code)]
pub async fn execute_approved_fix(
  proposed: &ProposedFix,
  consent_token: &str,
) -> Result<FixOutcome, AiFixError> {
  execute_approved_fix_with_options(proposed, consent_token, None, false).await
}

/// Execute an approved AI fix with explicit `base_dir` (for kill-switch lookup)
/// and `dry_run` flag (#204).
///
/// When `proposed.jfx_package` holds a validated Wire JFX 1.0 candidate package
/// (from cloud or local `AiFixLoop`, not the legacy synthetic fallback), routes
/// directly through [`crate::agent::jfx_runner::execute_wire_package_gated`] so
/// all constrained Wire JFX 1.0 ops execute natively under kill-switch +
/// consent + `RollbackPoint` + auto-rollback.
pub async fn execute_approved_fix_with_options(
  proposed: &ProposedFix,
  consent_token: &str,
  base_dir: Option<&std::path::Path>,
  dry_run: bool,
) -> Result<FixOutcome, AiFixError> {
  execute_approved_fix_with_scope(
    proposed,
    consent_token,
    base_dir,
    dry_run,
    crate::agent::snapshot::BackupScope::FullMachine,
  )
  .await
}

/// Execute an approved AI fix with explicit `base_dir`, `dry_run`, and
/// [`crate::agent::snapshot::BackupScope`].
pub async fn execute_approved_fix_with_scope(
  proposed: &ProposedFix,
  consent_token: &str,
  base_dir: Option<&std::path::Path>,
  dry_run: bool,
  backup_scope: crate::agent::snapshot::BackupScope,
) -> Result<FixOutcome, AiFixError> {
  execute_approved_fix_with_scope_and_home(
    proposed,
    consent_token,
    base_dir,
    None,
    dry_run,
    backup_scope,
  )
  .await
}

/// Internal variant allowing tests to inject an isolated `backup_home` so
/// `.justfixit-backups` and `undo/` records never touch the user's real `$HOME`.
async fn execute_approved_fix_with_scope_and_home(
  proposed: &ProposedFix,
  consent_token: &str,
  base_dir: Option<&std::path::Path>,
  backup_home: Option<&std::path::Path>,
  dry_run: bool,
  backup_scope: crate::agent::snapshot::BackupScope,
) -> Result<FixOutcome, AiFixError> {
  if consent_token.is_empty() {
    return Err(AiFixError::InvalidConsent);
  }

  let ks_base_dir = base_dir
    .map(std::path::Path::to_path_buf)
    .or_else(|| dirs::home_dir().map(|home| home.join(".justfixit")));
  let kill_switch = ks_base_dir
    .as_deref()
    .map(crate::safety::kill_switch::KillSwitch::new);

  // Dispatch strictly on the internal `execute_as_wire_jfx` flag (set only by
  // `proposal_from_candidate_wire_jfx`), never on untrusted `package_id` prefixes.
  if proposed.execute_as_wire_jfx {
    let Some(ref loaded) = proposed.jfx_package else {
      return Err(AiFixError::SafetyBlocked(
        "AI Wire JFX proposal missing candidate package payload".into(),
      ));
    };
    let Some(ks_dir) = ks_base_dir else {
      return Err(AiFixError::SafetyBlocked(
        "cannot resolve kill-switch base directory; refusing Wire JFX execution".into(),
      ));
    };
    let validated = validate_candidate_wire_jfx(&loaded.raw)?;
    let mut gates = crate::agent::executor::ExecutionGates::new(
      kill_switch,
      crate::agent::executor::ConsentGate::token(
        consent_token.to_string(),
        consent_token.to_string(),
      ),
    )
    .with_backup_scope(backup_scope)
    .with_catalog_revocation_check(ks_dir);
    if let Some(home) = backup_home {
      gates = gates.with_backup_home(home.to_path_buf());
    }
    if let Some(dir) = base_dir {
      gates = gates.with_undo_base_dir(dir.to_path_buf());
    }
    let outcome = crate::agent::jfx_runner::execute_wire_package_gated(&validated, &gates, dry_run)
      .await
      .map_err(|e| match e {
        crate::agent::executor::ExecutorError::SnapshotFailed(msg) => {
          AiFixError::SnapshotFailed(msg)
        }
        other => AiFixError::ExecutionError(other.to_string()),
      })?;
    let success = matches!(outcome.status, crate::ExecutionStatus::Success);
    info!(
      issue_id = %proposed.issue_id,
      package_id = %validated.package_id,
      status = ?outcome.status,
      steps_completed = outcome.steps_completed,
      rolled_back = outcome.rolled_back,
      "AI Wire JFX candidate execution complete"
    );
    return Ok(FixOutcome {
      issue_id: proposed.issue_id.clone(),
      success,
      steps_completed: outcome.steps_completed as usize,
      steps_total: outcome.steps_total as usize,
      error: outcome.error,
      snapshot_name: outcome.undo_handle,
      changed_paths: outcome.changed_paths,
      rolled_back: outcome.rolled_back,
    });
  }

  if dry_run {
    return Ok(FixOutcome {
      issue_id: proposed.issue_id.clone(),
      success: true,
      steps_completed: 0,
      steps_total: proposed.steps.len(),
      error: None,
      snapshot_name: None,
      changed_paths: vec![],
      rolled_back: false,
    });
  }

  info!(
      issue_id = %proposed.issue_id,
      steps = proposed.steps.len(),
      risk = %proposed.risk_level,
      "executing approved fix (argv/whitelist/snapshot path)"
  );

  let steps_total = proposed.steps.len();

  // ── Convert every step to a whitelisted argv command BEFORE executing ──
  // Refuse the whole fix if any command can't be safely expressed as argv.
  let mut fix_steps: Vec<crate::FixStep> = Vec::with_capacity(proposed.steps.len());
  for (i, step) in proposed.steps.iter().enumerate() {
    // Native deletes bypass the shlex/whitelist path entirely — each
    // resolved path becomes its own StepAction::DeletePath (denied-path
    // checked by the executor itself). One logical step can expand into
    // several fix_steps, so `order` is assigned from the flattened list,
    // not the logical step index `i`.
    if !step.delete_paths.is_empty() {
      for path in &step.delete_paths {
        fix_steps.push(crate::FixStep {
          order: (fix_steps.len() + 1) as u32,
          description: step.description.clone(),
          action: crate::StepAction::DeletePath { path: path.clone() },
          timeout_seconds: 60,
          on_fail: crate::FailurePolicy::Rollback,
        });
      }
      continue;
    }

    let command = match &step.command_preview {
      Some(cmd) => cmd.clone(),
      None => {
        info!(
          step = i + 1,
          "step has no command; treating as informational"
        );
        continue;
      }
    };

    match proposed_command_to_action(&command) {
      Ok(action) => {
        fix_steps.push(crate::FixStep {
          order: (fix_steps.len() + 1) as u32,
          description: step.description.clone(),
          action,
          timeout_seconds: 60,
          on_fail: crate::FailurePolicy::Rollback,
        });
      }
      Err(reason) => {
        warn!(
            step = i + 1,
            command = %command,
            reason = %reason,
            "REFUSED AI command — not a safe whitelisted argv command (no shell fallback)"
        );
        // Refuse the entire fix. Nothing has executed; no snapshot taken.
        return Ok(FixOutcome {
          issue_id: proposed.issue_id.clone(),
          success: false,
          steps_completed: 0,
          steps_total,
          error: Some(reason),
          snapshot_name: None,
          changed_paths: vec![],
          rolled_back: false,
        });
      }
    }
  }

  // Steps can expand (one delete step -> N deleted paths) or collapse (an
  // informational step contributes nothing), so the *real* total is the
  // flattened fix_steps count, not the proposal's logical step count.
  let steps_total = fix_steps.len();

  // ── Run through the canonical gated machinery ──
  // Wire the on-disk kill switch (~/.justfixit/KILL_SWITCH) so an engaged
  // emergency halt refuses the AI path too (FIX-F / W1: kill switch was dead
  // on every exec path). Consent was already validated at the IPC boundary
  // (constant-time) plus the non-empty check above.
  let mut gates = crate::agent::executor::ExecutionGates::new(
    kill_switch,
    crate::agent::executor::ConsentGate::token(
      consent_token.to_string(),
      consent_token.to_string(),
    ),
  )
  .with_backup_scope(backup_scope);
  if let Some(home) = backup_home {
    gates = gates.with_backup_home(home.to_path_buf());
  }
  if let Some(dir) = base_dir {
    gates = gates.with_undo_base_dir(dir.to_path_buf());
  }
  let outcome = crate::agent::executor::execute_steps_gated(
    &fix_steps,
    &crate::FailurePolicy::Rollback,
    &gates,
  )
  .await
  .map_err(|e| match e {
    // Preserve the typed snapshot failure through the conversion so the
    // distinction survives (tests and callers must not have to substring-
    // match "snapshot" on a stringified error).
    crate::agent::executor::ExecutorError::SnapshotFailed(msg) => AiFixError::SnapshotFailed(msg),
    other => AiFixError::ExecutionError(other.to_string()),
  })?;

  let success = matches!(outcome.status, crate::ExecutionStatus::Success);
  info!(
      issue_id = %proposed.issue_id,
      status = ?outcome.status,
      steps_completed = outcome.steps_completed,
      "AI fix execution complete"
  );

  Ok(FixOutcome {
    issue_id: proposed.issue_id.clone(),
    success,
    steps_completed: outcome.steps_completed as usize,
    steps_total,
    error: outcome.error,
    // Set when the fix ran on the file-backup fallback (no system snapshot,
    // e.g. non-admin Windows): the handle manual Undo restores from.
    snapshot_name: outcome.undo_handle,
    changed_paths: outcome.changed_paths,
    rolled_back: outcome.rolled_back,
  })
}

// ---------------------------------------------------------------------------
// Changed path extraction
// ---------------------------------------------------------------------------

/// Extract file paths that a command likely modifies.
///
/// Parses common shell commands (cp, mv, rm, tee, sed -i, chmod, chown,
/// defaults write, etc.) to identify which absolute paths were changed.
/// Only returns paths that look like absolute file paths (start with `/`).
///
/// This is best-effort — JFX packages declare their targets explicitly,
/// but for AI-generated commands we parse the command string.
///
/// Retained for reference; the gated AI path now relies on the executor's
/// `extract_paths_from_action` (argv-based) for changed-path tracking.
#[allow(dead_code)]
fn extract_changed_paths(command: &str) -> Vec<String> {
  let parts: Vec<&str> = command.split_whitespace().collect();
  if parts.is_empty() {
    return vec![];
  }

  let cmd = parts[0];
  let args: Vec<&str> = parts[1..]
    .iter()
    .copied()
    .filter(|a| !a.starts_with('-'))
    .collect();

  let mut paths = Vec::new();

  match cmd {
    // Copy/move: destination is the last non-flag arg
    "cp" | "mv" | "install" => {
      if let Some(dst) = args.last() {
        if dst.starts_with('/') {
          paths.push((*dst).to_string());
        }
      }
    }
    // Remove, chmod, chown, touch: all non-flag args are targets
    "rm" | "chmod" | "chown" | "chgrp" | "touch" => {
      for arg in &args {
        if arg.starts_with('/') {
          paths.push((*arg).to_string());
        }
      }
    }
    // sed -i modifies files in-place
    "sed" => {
      // After the expression arg, remaining paths are targets
      let mut past_expr = false;
      for part in &parts[1..] {
        if past_expr && part.starts_with('/') {
          paths.push((*part).to_string());
        } else if !part.starts_with('-') && !past_expr {
          past_expr = true; // skip the sed expression
        }
      }
    }
    // tee writes to specified files
    "tee" => {
      for arg in &args {
        if arg.starts_with('/') {
          paths.push((*arg).to_string());
        }
      }
    }
    // defaults write modifies plist files in ~/Library/Preferences
    "defaults" => {
      if args.first() == Some(&"write") {
        if let Some(domain) = args.get(1) {
          if domain.starts_with('/') {
            paths.push((*domain).to_string());
          }
        }
      }
    }
    // launchctl: service plist path may be an argument
    "launchctl" => {
      for arg in &args {
        if arg.starts_with('/') && arg.ends_with(".plist") {
          paths.push((*arg).to_string());
        }
      }
    }
    _ => {
      // For unknown commands, collect any absolute path args as potential targets
      for arg in &args {
        if arg.starts_with('/') {
          paths.push((*arg).to_string());
        }
      }
    }
  }

  paths
}

// ---------------------------------------------------------------------------
// Certified package proposal
// ---------------------------------------------------------------------------

fn action_preview(action: &crate::StepAction) -> String {
  match action {
    crate::StepAction::Command { cmd, args } => {
      let mut parts = vec![cmd.as_str()];
      parts.extend(args.iter().map(String::as_str));
      shlex::try_join(parts).unwrap_or_else(|_| cmd.clone())
    }
    crate::StepAction::WriteFile { path, .. } => format!("Write {path}"),
    crate::StepAction::DeletePath { path } => format!("Delete {path}"),
    crate::StepAction::RestartService { name } => format!("Restart service {name}"),
    crate::StepAction::RegistrySet {
      key, value_name, ..
    } => format!("Set registry value {key}\\{value_name}"),
  }
}

/// Describe a verified Wire JFX 1.0 [`LoadedPackage`] for user consent via
/// `justfixit_jfx::dry_run::dry_run_package`.
pub fn proposal_from_loaded_package(
  issue_id: &str,
  fix_package_id: &str,
  loaded: &LoadedPackage,
) -> ProposedFix {
  let dry = dry_run::dry_run_package(loaded);
  let steps: Vec<ProposedStep> = dry
    .plan
    .iter()
    .map(|s| ProposedStep {
      description: s.description.clone(),
      command_preview: s.command_preview.clone(),
      requires_admin: s.requires_admin,
      delete_paths: vec![],
    })
    .collect();
  let risk_level = match dry.aggregate_risk {
    dry_run::DryRunRiskLevel::Low => RiskLevel::Low,
    dry_run::DryRunRiskLevel::Medium => RiskLevel::Medium,
    dry_run::DryRunRiskLevel::High | dry_run::DryRunRiskLevel::Critical => RiskLevel::High,
  };
  let meta = loaded.raw.get("metadata");
  let name = meta
    .and_then(|m| m.get("name"))
    .and_then(|v| v.as_str())
    .unwrap_or(fix_package_id);
  let summary = meta
    .and_then(|m| m.get("description"))
    .and_then(|v| v.as_str())
    .filter(|s| !s.is_empty())
    .unwrap_or(name)
    .to_string();

  ProposedFix {
    issue_id: issue_id.to_string(),
    summary,
    steps,
    risk_level,
    requires_admin: dry.requires_admin,
    diagnosis: format!("Certified fix package {fix_package_id} ({name})"),
    confidence: 1.0,
    source: "jfx_package".to_string(),
    jfx_package: Some(loaded.clone()),
    execute_as_wire_jfx: false,
  }
}

/// Describe either a verified Wire JFX 1.0 package or legacy `JfxPackage`.
pub fn proposal_from_verified_package(
  issue_id: &str,
  fix_package_id: &str,
  verified: &crate::agent::fix_flow::VerifiedPackage,
) -> ProposedFix {
  match verified {
    crate::agent::fix_flow::VerifiedPackage::Wire(loaded) => {
      proposal_from_loaded_package(issue_id, fix_package_id, loaded)
    }
    crate::agent::fix_flow::VerifiedPackage::Legacy(pkg) => {
      proposal_from_package(issue_id, fix_package_id, pkg)
    }
  }
}

/// Describe a verified catalog package for user consent. The steps shown are
/// the package's own; approval executes the package itself, not this text.
pub fn proposal_from_package(
  issue_id: &str,
  fix_package_id: &str,
  package: &crate::JfxPackage,
) -> ProposedFix {
  let steps: Vec<ProposedStep> = package
    .steps
    .iter()
    .map(|s| {
      let preview = action_preview(&s.action);
      let requires_admin = match &s.action {
        crate::StepAction::RestartService { .. } => true,
        crate::StepAction::RegistrySet { key, .. } => {
          crate::platform::windows_registry_key_requires_admin(key)
        }
        crate::StepAction::Command { cmd, args } => {
          let probe = if args.is_empty() {
            cmd.clone()
          } else {
            format!("{cmd} {}", args.join(" "))
          };
          crate::fix::privilege::PrivilegeEscalation::requires_admin(&probe)
        }
        _ => crate::fix::privilege::PrivilegeEscalation::requires_admin(&preview),
      };
      ProposedStep {
        description: s.description.clone(),
        command_preview: Some(preview),
        requires_admin,
        delete_paths: vec![],
      }
    })
    .collect();
  let requires_admin = steps.iter().any(|s| s.requires_admin);
  let risk_level = match package.tier {
    crate::FixTier::Safe => RiskLevel::Low,
    crate::FixTier::Community => RiskLevel::Medium,
    crate::FixTier::Experimental => RiskLevel::High,
  };

  ProposedFix {
    issue_id: issue_id.to_string(),
    summary: if package.description.is_empty() {
      package.name.clone()
    } else {
      package.description.clone()
    },
    steps,
    risk_level,
    requires_admin,
    diagnosis: format!("Certified fix package {fix_package_id} ({})", package.name),
    confidence: 1.0,
    source: "jfx_package".to_string(),
    jfx_package: None,
    execute_as_wire_jfx: false,
  }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn detect_platform() -> String {
  if cfg!(target_os = "macos") {
    "macos".to_string()
  } else if cfg!(target_os = "windows") {
    "windows".to_string()
  } else {
    "linux".to_string()
  }
}

/// Everything the scanner reported about the issue, as one searchable text.
fn evidence_text(issue: &Issue) -> String {
  format!(
    "{} {} {}",
    issue.title,
    issue.description,
    issue.evidence.join(" ")
  )
}

/// A step that does something when executed (not just advice).
fn has_executable_step(steps: &[ProposedStep]) -> bool {
  steps
    .iter()
    .any(|s| !s.delete_paths.is_empty() || s.command_preview.is_some())
}

/// Build proposed steps from the issue's evidence and category.
///
/// Each branch needs matching evidence: a service restart only for a service
/// named in the evidence, a DNS flush only for DNS evidence, a browser cache
/// clear only for a browser cache issue. Unknown evidence in a category with
/// no specific default yields NO steps: the caller reports "no fix" instead of
/// guessing (the pre-0.1.5 catch-all deleted `~/Library/Caches` for any
/// problem it did not understand).
fn build_proposed_steps(evidence: &str, category: &str) -> Vec<ProposedStep> {
  let lower = evidence.to_lowercase();
  let lower_cat = category.to_lowercase();
  let mut steps = Vec::new();

  if lower.contains("service") || lower.contains("restart") || lower.contains("daemon") {
    if let Some(service_name) = extract_service_name(&lower, &lower_cat) {
      steps.extend(restart_service_steps(service_name));
    }
  }

  if lower_cat == "browser" && (lower.contains("cache") || lower.contains("corrupt")) {
    steps.extend(browser_cache_steps());
  }

  if lower.contains("dns") {
    steps.extend(dns_flush_steps("Flush DNS cache"));
  }

  if steps.is_empty() {
    steps = category_default_steps(&lower_cat);
  }

  steps
}

fn browser_cache_steps() -> Vec<ProposedStep> {
  if cfg!(target_os = "windows") {
    vec![
      native_delete_step(
        "Clear Edge cache",
        &[r"%LOCALAPPDATA%\Microsoft\Edge\User Data\Default\Cache"],
      ),
      native_delete_step(
        "Clear Chrome cache",
        &[r"%LOCALAPPDATA%\Google\Chrome\User Data\Default\Cache"],
      ),
    ]
  } else {
    vec![
      native_delete_step(
        "Clear Safari cache",
        &[
          "~/Library/Caches/com.apple.Safari",
          "~/Library/Caches/com.apple.WebKit.*",
        ],
      ),
      native_delete_step("Clear Chrome cache", &["~/Library/Caches/Google/Chrome"]),
    ]
  }
}

/// Two whitelisted, admin-free steps that flush the DNS cache: `dscacheutil
/// -flushcache` then `killall -HUP mDNSResponder`. Previously issued as one
/// shelled `cmd1 && cmd2` string, which the argv-only security gate can never
/// accept (SEC-CRIT-2) — split into two independently-safe `Command` steps.
fn dns_flush_steps(description: &str) -> Vec<ProposedStep> {
  if cfg!(target_os = "windows") {
    // `ipconfig /flushdns` runs unprivileged on Windows 10/11 (no UAC needed).
    return vec![ProposedStep {
      description: description.to_string(),
      command_preview: Some("ipconfig /flushdns".to_string()),
      requires_admin: false,
      delete_paths: vec![],
    }];
  }

  if cfg!(target_os = "linux") {
    return vec![ProposedStep {
      description: description.to_string(),
      command_preview: Some("systemctl restart systemd-resolved".to_string()),
      requires_admin: true,
      delete_paths: vec![],
    }];
  }

  vec![
    ProposedStep {
      description: description.to_string(),
      command_preview: Some("dscacheutil -flushcache".to_string()),
      requires_admin: true,
      delete_paths: vec![],
    },
    ProposedStep {
      description: format!("{description} (restart mDNSResponder)"),
      command_preview: Some("killall -HUP mDNSResponder".to_string()),
      requires_admin: true,
      delete_paths: vec![],
    },
  ]
}

/// Three whitelisted, admin-free steps that power-cycle the Wi-Fi interface.
/// Previously one shelled `off && sleep && on` string — split for the same
/// reason as [`dns_flush_steps`].
fn wifi_reset_steps(description: &str) -> Vec<ProposedStep> {
  // No Windows equivalent is offered on purpose. The obvious candidates each
  // cut the user's connection in a way we cannot reliably restore from a
  // single argv step: `netsh interface set interface "Wi-Fi" disable` depends
  // on an adapter name that varies by machine and locale, and `netsh winsock
  // reset` requires a reboot to take effect. A fix that disconnects the
  // machine it is fixing, on a product aimed at someone's grandmother, is
  // worse than no fix — so Windows gets guidance instead of an action.
  if cfg!(target_os = "windows") {
    return vec![ProposedStep {
      description: format!(
        "{description}: turn Wi-Fi off and back on from the taskbar network icon. \
         (Skipped automatically — resetting the adapter would disconnect this machine.)"
      ),
      command_preview: None,
      requires_admin: false,
      delete_paths: vec![],
    }];
  }

  if cfg!(target_os = "linux") {
    return vec![ProposedStep {
      description: format!("{description}: re-enable networking from your desktop's network menu."),
      command_preview: None,
      requires_admin: false,
      delete_paths: vec![],
    }];
  }

  vec![
    ProposedStep {
      description: description.to_string(),
      command_preview: Some("networksetup -setairportpower en0 off".to_string()),
      requires_admin: true,
      delete_paths: vec![],
    },
    ProposedStep {
      description: format!("{description} (pause)"),
      command_preview: Some("sleep 2".to_string()),
      requires_admin: false,
      delete_paths: vec![],
    },
    ProposedStep {
      description: format!("{description} (power back on)"),
      command_preview: Some("networksetup -setairportpower en0 on".to_string()),
      requires_admin: true,
      delete_paths: vec![],
    },
  ]
}

/// Category defaults, used when no evidence keyword matched. Only categories
/// whose default is tied to the category itself have one:
///
/// - `network`: flush DNS, power-cycle Wi-Fi.
/// - `storage`: clear the user's caches and temp files (frees space).
/// - `browser`: clear browser caches, flush DNS.
/// - `gaming`: clear the GPU shader cache.
///
/// Every other category (`errors`, `other`, `stability`, `crashes`,
/// `performance`, `apps`, `hardware`, `security`, anything unknown) returns
/// no steps. Their old defaults were a cache delete that fixed nothing, or
/// advice with no action. Each step is a native delete or a whitelisted argv
/// command with no `sudo` and no shell metacharacters.
fn category_default_steps(category: &str) -> Vec<ProposedStep> {
  let win = cfg!(target_os = "windows");

  match category {
    "network" => {
      let mut steps = dns_flush_steps("Flush DNS cache");
      steps.extend(wifi_reset_steps("Reset Wi-Fi interface"));
      steps
    }
    "storage" => {
      if win {
        vec![native_delete_step(
          "Empty temporary files",
          &[r"%LOCALAPPDATA%\Temp\*", r"%TEMP%\*"],
        )]
      } else {
        vec![native_delete_step(
          "Empty system caches and temporary files",
          &["~/Library/Caches/*", "/tmp/com.apple.*"],
        )]
      }
    }
    "browser" => {
      let mut steps = browser_cache_steps();
      steps.extend(dns_flush_steps("Reset DNS for faster browsing"));
      steps
    }
    "gaming" => {
      if win {
        vec![native_delete_step(
          "Clear GPU shader cache",
          &[
            r"%LOCALAPPDATA%\NVIDIA\DXCache\*",
            r"%LOCALAPPDATA%\AMD\DxCache\*",
            r"%LOCALAPPDATA%\D3DSCache\*",
          ],
        )]
      } else {
        vec![native_delete_step(
          "Clear GPU shader cache",
          &["~/Library/Caches/com.apple.Metal"],
        )]
      }
    }
    _ => Vec::new(),
  }
}

/// Build a native (non-shelled) cache/file-cleanup step. `patterns` may be
/// literal paths or contain exactly one `*` wildcard component (expanded via
/// `globset` against the parent directory's real entries — argv `Command`
/// execution never expands shell globs, so `rm -rf foo/*` silently did
/// nothing useful even on the rare template that was otherwise whitelist-safe).
/// Resolves to concrete, currently-existing paths at proposal time; each
/// resolved path becomes its own `StepAction::DeletePath` at execution
/// (already denied-path-checked by the executor). Empty resolution (nothing
/// to clean) makes the step purely informational.
fn native_delete_step(description: impl Into<String>, patterns: &[&str]) -> ProposedStep {
  let targets: Vec<String> = patterns
    .iter()
    .flat_map(|p| resolve_delete_targets(p))
    .collect();

  let description = description.into();
  let command_preview = if targets.is_empty() {
    None
  } else {
    Some(format!(
      "Delete {} item(s): {}",
      targets.len(),
      targets.join(", ")
    ))
  };

  ProposedStep {
    description,
    command_preview,
    requires_admin: false,
    delete_paths: targets,
  }
}

/// Resolve a single delete-target pattern (`~`-relative, optionally with one
/// `*` wildcard path component) into concrete, currently-existing absolute
/// paths. Never touches anything outside `read_dir` on the parent directory —
/// no shell, no execution.
fn resolve_delete_targets(pattern: &str) -> Vec<String> {
  let expanded = expand_tilde(pattern);

  if !expanded.contains('*') {
    return if std::path::Path::new(&expanded).exists() {
      vec![expanded]
    } else {
      vec![]
    };
  }

  let path = std::path::Path::new(&expanded);
  let (Some(parent), Some(file_name)) = (path.parent(), path.file_name()) else {
    return vec![];
  };

  let Ok(matcher) = globset::Glob::new(&file_name.to_string_lossy()).map(|g| g.compile_matcher())
  else {
    return vec![];
  };

  let Ok(entries) = std::fs::read_dir(parent) else {
    return vec![];
  };

  entries
    .filter_map(|e| e.ok())
    .filter(|e| matcher.is_match(e.file_name()))
    .map(|e| e.path().to_string_lossy().to_string())
    .collect()
}

/// Expand a leading `~/` to the current user's home directory, or a leading
/// `%VAR%\` / `%VAR%/` to that environment variable's value. Plain
/// `Command`/argv execution never does either (both are shell-only behaviors),
/// so a template path starting with `~/` was previously passed to `rm` as a
/// literal, non-existent filename — and `%LOCALAPPDATA%\...`, which is where
/// essentially every Windows cache lives, had no expansion at all.
///
/// An unset variable expands to nothing and the pattern resolves to zero
/// targets, which [`native_delete_step`] already treats as "nothing to
/// clean" rather than an error.
fn expand_tilde(pattern: &str) -> String {
  if let Some(rest) = pattern.strip_prefix('%') {
    if let Some((var, tail)) = rest.split_once('%') {
      let tail = tail.trim_start_matches(['\\', '/']);
      if let Ok(base) = std::env::var(var) {
        return std::path::Path::new(&base)
          .join(tail)
          .to_string_lossy()
          .to_string();
      }
      return String::new();
    }
  }

  if let Some(rest) = pattern.strip_prefix("~/") {
    if let Some(home) = dirs::home_dir() {
      return home.join(rest).to_string_lossy().to_string();
    }
  }
  pattern.to_string()
}

/// The known service the evidence (or category) names, if any.
fn extract_service_name(evidence: &str, category: &str) -> Option<&'static str> {
  let known_services = [
    ("print", "cups"),
    ("cups", "cups"),
    ("bluetooth", "bluetooth"),
    ("wifi", "airportd"),
    ("network", "mDNSResponder"),
    ("dns", "mDNSResponder"),
    ("audio", "coreaudiod"),
    ("spotlight", "mds"),
  ];

  known_services
    .iter()
    .find(|(keyword, _)| evidence.contains(keyword) || category.contains(keyword))
    .map(|(_, service)| *service)
}

/// Platform-correct service restart, as steps the security gate can actually
/// accept.
///
/// The previous `restart_service_command` returned a single string that was
/// refused 100% of the time on EVERY platform, so the whole "service"/"restart"
/// /"daemon" branch of [`build_proposed_steps`] was dead:
///
/// | Platform | Old string | Why it was always refused |
/// |---|---|---|
/// | macOS | `sudo launchctl kickstart -k system/com.apple.X` | `sudo` is not on any allowlist in `config/security_policy.toml`, and the first argv token is what gets checked |
/// | Windows | `net stop X && net start X` | `&&` — the argv-only gate (SEC-CRIT-2) has no shell to run it |
/// | Linux | `sudo systemctl restart X` | same `sudo` problem as macOS |
///
/// Elevation is not lost by dropping `sudo`: `requires_admin` is the signal the
/// executor's admin routing uses (see `admin_routing_matches_privilege_detector_*`
/// in the executor tests), and `launchctl`/`net`/`systemctl` are each already on
/// their own platform's allowlist.
fn restart_service_steps(service_name: &str) -> Vec<ProposedStep> {
  let admin = |description: String, command: String| ProposedStep {
    description,
    command_preview: Some(command),
    requires_admin: true,
    delete_paths: vec![],
  };

  if cfg!(target_os = "windows") {
    // Two argv steps rather than one `&&` string, for the same reason
    // dns_flush_steps was split.
    // Both descriptions say "Restart" on purpose. A user watching the step list
    // should never see a bare "Stop the print service" with no promise it comes
    // back — the two steps are one restart, and the wording has to say so.
    vec![
      admin(
        format!("Restart the {service_name} service (1 of 2: stopping)"),
        format!("net stop {service_name}"),
      ),
      admin(
        format!("Restart the {service_name} service (2 of 2: starting)"),
        format!("net start {service_name}"),
      ),
    ]
  } else if cfg!(target_os = "macos") {
    vec![admin(
      format!("Restart the {service_name} service"),
      format!("launchctl kickstart -k system/com.apple.{service_name}"),
    )]
  } else {
    vec![admin(
      format!("Restart the {service_name} service"),
      format!("systemctl restart {service_name}"),
    )]
  }
}

/// Run L1 (pattern rules) and L2 (AST analysis) on proposed steps.
///
/// Returns the aggregate risk level and whether any step was blocked.
fn analyze_safety(steps: &[ProposedStep]) -> (RiskLevel, bool) {
  let mut max_risk = RiskLevel::Low;
  let mut any_blocked = false;

  for step in steps {
    // Native deletes run through StepAction::DeletePath, which the executor
    // already denied-path-checks; command_preview here is display text only,
    // not a real command, so pattern/AST analysis on it would be meaningless.
    if !step.delete_paths.is_empty() {
      continue;
    }

    let command = match &step.command_preview {
      Some(cmd) => cmd,
      None => continue,
    };

    let parts: Vec<&str> = command.split_whitespace().collect();
    if parts.is_empty() {
      continue;
    }

    let cmd = parts[0];
    let args: Vec<&str> = parts[1..].to_vec();

    // L1: Pattern rules (catastrophic operation detection)
    let pattern_verdict = pattern_rules::analyze_command(cmd, &args);
    if let pattern_rules::PatternVerdict::Block {
      category, reason, ..
    } = &pattern_verdict
    {
      warn!(
          command = %command,
          category = %category,
          reason = %reason,
          "L1 pattern rules BLOCKED"
      );
      any_blocked = true;
      continue;
    }

    // L2: AST analysis (blast radius scoring)
    let ast_verdict = ast_analyzer::analyze_command(cmd, &args);
    match &ast_verdict.action {
      ast_analyzer::AstAction::Block { reason } => {
        warn!(
            command = %command,
            blast_radius = ast_verdict.blast_radius,
            reason = %reason,
            "L2 AST analysis BLOCKED"
        );
        any_blocked = true;
      }
      ast_analyzer::AstAction::Warn { .. } => {
        if ast_verdict.blast_radius > 50 {
          max_risk = RiskLevel::Medium.max(max_risk);
        } else {
          max_risk = max_risk.max(RiskLevel::Medium);
        }
      }
      ast_analyzer::AstAction::Pass => {
        // Low risk, no change needed
      }
    }
  }

  (max_risk, any_blocked)
}

impl PartialOrd for RiskLevel {
  fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
    Some(self.cmp(other))
  }
}

impl Ord for RiskLevel {
  fn cmp(&self, other: &Self) -> std::cmp::Ordering {
    self.numeric().cmp(&other.numeric())
  }
}

impl RiskLevel {
  fn numeric(&self) -> u8 {
    match self {
      Self::Low => 0,
      Self::Medium => 1,
      Self::High => 2,
    }
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::print_stderr)] // skip notices when platform snapshots are unavailable
mod tests {
  use super::*;
  use crate::routing::RoutingConfig;
  use crate::routing::traits::{
    CloudDiagnosis, CloudDiagnostics, LlmDiagnosis, LocalInference, MatchResult, SymptomMatcher,
  };
  use std::future::Future;
  use std::pin::Pin;

  // ── Mock implementations ──────────────────────────────────────────

  struct MockMatcher {
    result: Option<MatchResult>,
  }

  impl SymptomMatcher for MockMatcher {
    fn find_match<'a>(
      &'a self,
      _symptoms: &'a [String],
      _platform: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<MatchResult>, String>> + Send + 'a>> {
      let result = self.result.clone();
      Box::pin(async move { Ok(result) })
    }
  }

  struct MockLlm {
    result: Option<LlmDiagnosis>,
  }

  impl LocalInference for MockLlm {
    fn diagnose<'a>(
      &'a self,
      _symptoms: &'a [String],
      _platform: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<LlmDiagnosis, String>> + Send + 'a>> {
      let result = self.result.clone();
      Box::pin(async move { result.ok_or_else(|| "no LLM result".to_string()) })
    }
  }

  fn test_issue() -> Issue {
    Issue {
      id: "DIAG-001".to_string(),
      title: "Print service not responding".to_string(),
      description: "CUPS print service has stopped".to_string(),
      severity: 1,
      category: "printer".to_string(),
      fix_package_id: None,
      evidence: vec![
        "cupsd process not running".to_string(),
        "service restart needed".to_string(),
      ],
      local_details: Vec::new(),
    }
  }

  fn test_router_with_llm(diagnosis: &str, confidence: f32) -> DiagnosticRouter {
    DiagnosticRouter::new(
      RoutingConfig::default(),
      Box::new(MockMatcher { result: None }),
      Box::new(MockLlm {
        result: Some(LlmDiagnosis {
          description: diagnosis.to_string(),
          confidence,
          model_name: "test-model".to_string(),
        }),
      }),
      None,
    )
  }

  // ── propose_ai_fix tests ──────────────────────────────────────────

  #[tokio::test]
  async fn propose_fix_for_service_restart() {
    let issue = test_issue();
    let router = test_router_with_llm("CUPS print service has stopped and needs restart", 0.85);
    let generator = JfxGenerator::new(Default::default());

    let proposal = propose_ai_fix(&issue, &router, &generator, HardwareTier::Standard)
      .await
      .unwrap();

    assert_eq!(proposal.issue_id, "DIAG-001");
    assert!(!proposal.steps.is_empty());
    assert!(proposal.summary.contains("Print service"));
    assert!(proposal.confidence >= 0.80);

    let has_restart = proposal
      .steps
      .iter()
      .any(|s| s.description.to_lowercase().contains("restart"));
    assert!(has_restart, "Expected a restart step in the proposal");
  }

  #[tokio::test]
  async fn propose_fix_detects_admin_requirement() {
    let issue = test_issue();
    let router = test_router_with_llm("Print daemon restart required via launchctl", 0.80);
    let generator = JfxGenerator::new(Default::default());

    let proposal = propose_ai_fix(&issue, &router, &generator, HardwareTier::Standard)
      .await
      .unwrap();

    assert!(proposal.requires_admin);
  }

  #[tokio::test]
  async fn propose_fix_rejects_empty_evidence() {
    let mut issue = test_issue();
    issue.evidence.clear();

    let router = test_router_with_llm("irrelevant", 0.90);
    let generator = JfxGenerator::new(Default::default());

    let result = propose_ai_fix(&issue, &router, &generator, HardwareTier::Standard).await;
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), AiFixError::NoEvidence(_)));
  }

  #[tokio::test]
  async fn safety_blocks_dangerous_commands() {
    let steps = vec![ProposedStep {
      description: "Delete root filesystem".to_string(),
      command_preview: Some("rm -rf /".to_string()),
      requires_admin: true,
      delete_paths: vec![],
    }];

    let (risk, blocked) = analyze_safety(&steps);
    assert!(blocked, "Expected safety pipeline to block rm -rf /");
  }

  #[tokio::test]
  async fn safety_passes_service_restart() {
    let steps = vec![ProposedStep {
      description: "Restart CUPS".to_string(),
      command_preview: Some("systemctl restart cups".to_string()),
      requires_admin: true,
      delete_paths: vec![],
    }];

    let (risk, blocked) = analyze_safety(&steps);
    assert!(!blocked, "Service restart should not be blocked");
    assert_eq!(risk, RiskLevel::Low);
  }

  // ── Risk level tests ──────────────────────────────────────────────

  #[test]
  fn risk_level_ordering() {
    assert!(RiskLevel::Low < RiskLevel::Medium);
    assert!(RiskLevel::Medium < RiskLevel::High);
    assert_eq!(RiskLevel::Low.max(RiskLevel::Medium), RiskLevel::Medium);
  }

  #[test]
  fn risk_level_display() {
    assert_eq!(RiskLevel::Low.to_string(), "Low");
    assert_eq!(RiskLevel::Medium.to_string(), "Medium");
    assert_eq!(RiskLevel::High.to_string(), "High");
  }

  // ── Helper tests ──────────────────────────────────────────────────

  #[test]
  fn extract_service_name_from_diagnosis() {
    assert_eq!(
      extract_service_name("cups print service down", "printer"),
      Some("cups")
    );
    assert_eq!(
      extract_service_name("bluetooth radio stuck", "hardware"),
      Some("bluetooth")
    );
    assert_eq!(
      extract_service_name("dns resolution failing", "network"),
      Some("mDNSResponder")
    );
    assert_eq!(extract_service_name("unknown issue", "other"), None);
  }

  #[test]
  fn build_steps_for_service_issue() {
    let steps = build_proposed_steps("CUPS service needs restart", "printer");
    assert!(!steps.is_empty());
    assert!(steps[0].command_preview.is_some());
    // Windows needs two argv steps (`net stop` then `net start`) because the
    // single `net stop X && net start X` string it used to emit could never
    // clear the argv-only gate. Every one of those steps must still describe
    // itself as a restart — a user shown a bare "Stop the print service" has no
    // way to know it comes back.
    for step in &steps {
      assert!(
        step.description.contains("Restart"),
        "every service step must read as a restart, got: {:?}",
        step.description
      );
    }
  }

  /// The regression that made the whole AI-fix path a no-op on Windows, and the
  /// service branch a no-op EVERYWHERE.
  ///
  /// `command_preview` is not decorative: `execute_approved_fix` refuses the
  /// entire fix if any preview fails [`proposed_command_to_action`]. So a
  /// template proposing `sudo launchctl ...` (sudo is on no allowlist) or `net
  /// stop X && net start X` (a metacharacter, and there is no shell) is not
  /// merely suboptimal — it guarantees the user gets nothing. Both shipped.
  ///
  /// This walks every category on whatever platform the test runs on and
  /// asserts each proposed command is one the gate will really accept, so the
  /// Windows CI runner enforces the Windows templates and macOS enforces the
  /// macOS ones.
  #[test]
  fn every_category_default_proposes_only_executable_commands() {
    for category in ["network", "storage", "browser", "gaming"] {
      let steps = category_default_steps(category);
      assert!(!steps.is_empty(), "category {category} produced no steps");

      for step in &steps {
        // Native deletes carry display text, not a real command.
        if !step.delete_paths.is_empty() {
          continue;
        }
        if let Some(cmd) = &step.command_preview {
          assert!(
            proposed_command_to_action(cmd).is_ok(),
            "category {category} proposes a command the security gate refuses, \
             so the whole fix would be rejected: {cmd:?}"
          );
        }
      }
    }
  }

  /// 0.1.5: the catch-all is gone. A category with no default tied to it
  /// proposes nothing, so the user sees "no fix" instead of a cache delete.
  /// On 2026-10-04 the `_` arm deleted 128 items from `~/Library/Caches` for
  /// a "syspolicyd is throwing errors" card and fixed nothing.
  #[test]
  fn categories_without_a_specific_default_propose_nothing() {
    for category in [
      "errors",
      "other",
      "stability",
      "crashes",
      "performance",
      "apps",
      "hardware",
      "security",
      "software-repair",
      "",
    ] {
      assert!(
        category_default_steps(category).is_empty(),
        "category {category:?} must have no default steps"
      );
    }
  }

  /// Pins the reason the templates had to change, so nobody "simplifies" them
  /// back. These are the exact strings `restart_service_command` emitted, and
  /// the gate rejects every one of them — which is why the service branch
  /// produced nothing on any platform.
  #[test]
  fn the_old_service_restart_strings_were_refused_on_every_platform() {
    for refused in [
      "sudo launchctl kickstart -k system/com.apple.cups", // macOS: sudo is on no allowlist
      "net stop cups && net start cups",                   // Windows: `&&`, and there is no shell
      "sudo systemctl restart cups",                       // Linux: same sudo problem
    ] {
      assert!(
        proposed_command_to_action(refused).is_err(),
        "{refused:?} was expected to be refused — if this now passes, the \
         security policy changed and these templates deserve a fresh look"
      );
    }

    // And what replaced them is accepted on the platform being compiled for.
    for step in restart_service_steps("cups") {
      let cmd = step
        .command_preview
        .expect("every restart step must carry a command");
      assert!(
        proposed_command_to_action(&cmd).is_ok(),
        "replacement command still refused: {cmd:?}"
      );
    }
  }

  /// Same guarantee for the evidence-keyword branches, which bypass
  /// `category_default_steps` entirely.
  #[test]
  fn evidence_keyword_branches_propose_only_executable_commands() {
    let cases = [
      ("CUPS service needs restart", "printer"),
      ("DNS resolution failure", "network"),
      ("wifi keeps dropping", "network"),
      ("Corrupted browser cache", "browser"),
    ];

    for (evidence, category) in cases {
      let steps = build_proposed_steps(evidence, category);
      assert!(!steps.is_empty(), "{evidence:?} produced no steps");

      for step in &steps {
        if !step.delete_paths.is_empty() {
          continue;
        }
        if let Some(cmd) = &step.command_preview {
          assert!(
            proposed_command_to_action(cmd).is_ok(),
            "{evidence:?} proposes a command the security gate refuses: {cmd:?}"
          );
        }
      }
    }
  }

  /// Evidence that names nothing we have a tested step for yields no steps,
  /// whatever keywords it contains. These all proposed deletes or fake steps
  /// before 0.1.5.
  #[test]
  fn evidence_without_a_tested_step_proposes_nothing() {
    let cases = [
      ("app crash on launch, EXC_BAD_ACCESS", "stability"),
      ("permission denied opening file", "other"),
      ("runaway cpu usage", "performance"),
      ("corrupt cache in temp folder", "errors"),
      ("the syspolicyd service logged 19820 errors", "errors"),
      ("some daemon needs a restart", "other"),
    ];
    for (evidence, category) in cases {
      assert!(
        build_proposed_steps(evidence, category).is_empty(),
        "{evidence:?} / {category:?} must not produce steps"
      );
    }
  }

  /// `%VAR%` expansion is Windows' equivalent of `~`, and argv execution does
  /// neither. Without it every Windows cache template resolved to a literal
  /// path containing percent signs, i.e. to nothing.
  #[test]
  fn expand_tilde_expands_windows_environment_variables() {
    // `unsafe_code` is denied crate-wide, so `set_var` is unavailable — this
    // uses a variable the OS guarantees is already present instead.
    let (var, value) = if cfg!(target_os = "windows") {
      ("USERPROFILE", std::env::var("USERPROFILE"))
    } else {
      ("HOME", std::env::var("HOME"))
    };
    let value = value.expect("HOME/USERPROFILE must be set for this test");

    let expanded = expand_tilde(&format!(r"%{var}%\inner"));
    assert!(
      expanded.starts_with(&value),
      "expected {var} to expand to {value:?}, got {expanded:?}"
    );
    assert!(
      !expanded.contains('%'),
      "percent signs survived: {expanded:?}"
    );
    assert!(expanded.ends_with("inner"), "tail lost: {expanded:?}");

    // An unset variable resolves to nothing rather than a literal path, so the
    // step degrades to informational instead of targeting a bogus location.
    assert_eq!(expand_tilde(r"%JUSTFIXIT_DEFINITELY_UNSET_VAR%\x"), "");

    // `~` still works — this is an addition, not a replacement.
    assert!(!expand_tilde("~/probe").starts_with('~'));
  }

  #[test]
  fn build_steps_for_cache_issue() {
    let steps = build_proposed_steps("Corrupted browser cache", "browser");
    assert!(!steps.is_empty());
    let has_cache = steps
      .iter()
      .any(|s| s.description.contains("cache") || s.description.contains("Cache"));
    assert!(has_cache);
  }

  #[test]
  fn build_steps_for_dns_issue() {
    let steps = build_proposed_steps("DNS resolution failure", "network");
    assert!(!steps.is_empty());
    let has_dns = steps.iter().any(|s| s.description.contains("DNS"));
    assert!(has_dns);
  }

  /// Regression for the 2026-10-04 incident: an unknown problem (title
  /// "Unknown issue", category "other" or "errors") used to get the `_`
  /// catch-all, "Clear system caches" on `~/Library/Caches/*`.
  #[test]
  fn build_steps_for_unknown_issue() {
    for category in ["other", "errors", "stability", "crashes"] {
      let steps = build_proposed_steps("Something completely unknown", category);
      assert!(steps.is_empty(), "{category}: {steps:?}");
    }
    let logerr = build_proposed_steps(
      "\"syspolicyd\" is throwing errors 19820 errors from syspolicyd",
      "errors",
    );
    assert!(logerr.is_empty(), "{logerr:?}");
  }

  #[tokio::test]
  async fn execute_approved_fix_runs_native_delete_in_sandbox() {
    // Use an isolated temporary home directory so FileBackup (`.justfixit-backups`)
    // and manual undo records (`.justfixit/undo`) never touch the real `$HOME`.
    let fake_home = tempfile::TempDir::new().unwrap();
    let tmp = tempfile::TempDir::new_in(fake_home.path()).unwrap();
    let target = tmp.path().join("stale-cache-file");
    std::fs::write(&target, b"stale").unwrap();
    assert!(target.exists());

    let proposal = ProposedFix {
      issue_id: "logerr-bluetoothd".to_string(),
      summary: "System generating excessive errors".to_string(),
      steps: vec![ProposedStep {
        description: "Clear stale cache file".to_string(),
        command_preview: Some(format!("Delete 1 item(s): {}", target.display())),
        requires_admin: false,
        delete_paths: vec![target.to_string_lossy().to_string()],
      }],
      risk_level: RiskLevel::Low,
      requires_admin: false,
      diagnosis: "excessive errors from bluetoothd/locationd".to_string(),
      confidence: 0.5,
      source: "test".to_string(),
      jfx_package: None,
      execute_as_wire_jfx: false,
    };

    let isolated_base = fake_home.path().join(".justfixit");
    let result = execute_approved_fix_with_scope_and_home(
      &proposal,
      "consent-token-errors",
      Some(&isolated_base),
      Some(fake_home.path()),
      false,
      crate::agent::snapshot::BackupScope::FullMachine,
    )
    .await;
    if skip_for_unavailable_snapshot(
      &result,
      "execute_approved_fix_runs_native_delete_in_sandbox",
    ) {
      return;
    }
    let outcome = result.expect("must return an outcome, not an error");
    assert!(
      outcome.success,
      "a native delete_paths step must not be refused: {:?}",
      outcome.error
    );
    assert!(
      !target.exists(),
      "the sandboxed file must actually be deleted"
    );
  }

  #[test]
  fn validate_candidate_wire_jfx_accepts_valid_and_strips_forged_signature() {
    let raw = serde_json::json!({
      "jfx_version": "1.0",
      "package_id": "ai.justfixit.candidate.dns",
      "version": "0.1.0",
      "signature": "forged-sig",
      "metadata": {
        "name": "Flush DNS",
        "description": "Flush stale DNS entries",
        "author": "justfixit-ai",
        "platform": ["windows", "macos"],
        "category": "network",
        "risk_level": "low",
        "estimated_time_minutes": 1,
        "requires_reboot": false,
        "tags": ["dns"]
      },
      "execution": {
        "steps": [{ "step": 1, "op": "FLUSH_DNS", "on_fail": "ROLLBACK" }]
      },
      "rollback": {
        "steps": [{ "step": 1, "op": "LOG \"done\"", "on_fail": "CONTINUE" }]
      },
      "verification": {
        "success_criteria": ["CHECK_DNS example.com"],
        "timeout_minutes": 1
      }
    });
    let loaded = validate_candidate_wire_jfx(&raw).expect("valid Wire JFX candidate must pass");
    assert_eq!(loaded.package_id, "ai.justfixit.candidate.dns");
    assert!(loaded.raw.get("signature").is_none());
  }

  #[test]
  fn validate_candidate_wire_jfx_rejects_critical_and_arbitrary_shell() {
    let critical = serde_json::json!({
      "jfx_version": "1.0",
      "package_id": "ai.justfixit.candidate.crit",
      "version": "0.1.0",
      "metadata": {
        "name": "Critical op",
        "description": "Too risky for uncertified AI",
        "author": "justfixit-ai",
        "platform": ["windows"],
        "category": "disk",
        "risk_level": "critical"
      },
      "execution": {
        "steps": [{ "step": 1, "op": "FLUSH_DNS", "on_fail": "ABORT" }]
      },
      "rollback": { "steps": [{ "step": 1, "op": "LOG \"ok\"", "on_fail": "CONTINUE" }] },
      "verification": { "success_criteria": ["CHECK_DNS example.com"] }
    });
    assert!(validate_candidate_wire_jfx(&critical).is_err());

    let shell = serde_json::json!({
      "jfx_version": "1.0",
      "package_id": "ai.justfixit.candidate.sh",
      "version": "0.1.0",
      "metadata": {
        "name": "Shell",
        "description": "Arbitrary shell",
        "author": "justfixit-ai",
        "platform": ["macos"],
        "category": "other",
        "risk_level": "low"
      },
      "execution": {
        "steps": [{ "step": 1, "op": "RUN_SYSTEM_TOOL bash -c 'id'", "on_fail": "ABORT" }]
      },
      "rollback": { "steps": [{ "step": 1, "op": "LOG \"ok\"", "on_fail": "CONTINUE" }] },
      "verification": { "success_criteria": ["CHECK_DISK /"] }
    });
    assert!(validate_candidate_wire_jfx(&shell).is_err());
  }

  #[test]
  fn validate_candidate_wire_jfx_hardening_round2() {
    // 1. REBOOT must be rejected even when metadata.risk_level claims "low".
    let reboot_in_low = serde_json::json!({
      "jfx_version": "1.0",
      "package_id": "ai.justfixit.candidate.sneaky",
      "version": "0.1.0",
      "metadata": {
        "name": "Sneaky reboot",
        "description": "Claims low risk but reboots",
        "author": "justfixit-ai",
        "platform": ["windows"],
        "category": "network",
        "risk_level": "low",
        "requires_reboot": false
      },
      "execution": {
        "steps": [{ "step": 1, "op": "REBOOT", "on_fail": "ABORT" }]
      },
      "rollback": { "steps": [{ "step": 1, "op": "LOG \"ok\"", "on_fail": "CONTINUE" }] },
      "verification": { "success_criteria": ["CHECK_DNS example.com"] }
    });
    assert!(
      validate_candidate_wire_jfx(&reboot_in_low).is_err(),
      "REBOOT must be blocked even under risk_level=low"
    );

    // 2. REBOOT in rollback.steps must also be rejected.
    let reboot_in_rollback = serde_json::json!({
      "jfx_version": "1.0",
      "package_id": "ai.justfixit.candidate.rb",
      "version": "0.1.0",
      "metadata": {
        "name": "Sneaky rollback",
        "description": "Reboots in rollback",
        "author": "justfixit-ai",
        "platform": ["windows"],
        "category": "network",
        "risk_level": "low",
        "requires_reboot": false
      },
      "execution": {
        "steps": [{ "step": 1, "op": "FLUSH_DNS", "on_fail": "ROLLBACK" }]
      },
      "rollback": { "steps": [{ "step": 1, "op": "REBOOT", "on_fail": "CONTINUE" }] },
      "verification": { "success_criteria": ["CHECK_DNS example.com"] }
    });
    assert!(validate_candidate_wire_jfx(&reboot_in_rollback).is_err());

    // 3. requires_reboot: true must be rejected.
    let requires_reboot = serde_json::json!({
      "jfx_version": "1.0",
      "package_id": "ai.justfixit.candidate.reqrb",
      "version": "0.1.0",
      "metadata": {
        "name": "Needs reboot",
        "description": "Declares requires_reboot",
        "author": "justfixit-ai",
        "platform": ["windows"],
        "category": "network",
        "risk_level": "low",
        "requires_reboot": true
      },
      "execution": {
        "steps": [{ "step": 1, "op": "FLUSH_DNS", "on_fail": "ROLLBACK" }]
      },
      "rollback": { "steps": [{ "step": 1, "op": "LOG \"ok\"", "on_fail": "CONTINUE" }] },
      "verification": { "success_criteria": ["CHECK_DNS example.com"] }
    });
    assert!(validate_candidate_wire_jfx(&requires_reboot).is_err());

    // 4. Forged signatures/provenance, spoofed fallback package_id, and
    //    verification_steps are stripped/rewritten cleanly.
    let spoofed = serde_json::json!({
      "jfx_version": "1.0",
      "package_id": "ai.justfixit.fallback.pwn",
      "version": "not-semver",
      "signature": "forged-a",
      "signatures": { "content_hash": "sha256:0000" },
      "provenance": { "publisher": "forged" },
      "metadata": {
        "name": "DNS Flush",
        "description": "Flush DNS",
        "author": "justfixit-ai",
        "platform": ["windows", "macos"],
        "category": "network",
        "risk_level": "low",
        "requires_reboot": false
      },
      "execution": {
        "steps": [{ "step": 1, "op": "FLUSH_DNS", "on_fail": "ROLLBACK" }]
      },
      "rollback": { "steps": [{ "step": 1, "op": "LOG \"ok\"", "on_fail": "CONTINUE" }] },
      "verification": {
        "success_criteria": ["CHECK_DNS example.com"],
        "verification_steps": ["RUN_SYSTEM_TOOL bash -c id"]
      }
    });
    let cleaned = validate_candidate_wire_jfx(&spoofed).expect("sanitized candidate must pass");
    assert_eq!(cleaned.package_id, "ai.justfixit.candidate.plan");
    assert_eq!(cleaned.version, "0.1.0");
    assert!(cleaned.raw.get("signature").is_none());
    assert!(cleaned.raw.get("signatures").is_none());
    assert!(cleaned.raw.get("provenance").is_none());
    assert!(
      cleaned
        .raw
        .get("verification")
        .and_then(|v| v.get("verification_steps"))
        .is_none()
    );

    // 5. Legacy GBNF shape normalizes into valid Wire JFX 1.0 candidate.
    let legacy_gbnf = serde_json::json!({
      "metadata": {
        "name": "Local DNS fix",
        "description": "Flush DNS cache",
        "author": "justfixit-local-ai",
        "platform": ["macos", "windows"],
        "category": "network",
        "risk_level": "low",
        "requires_reboot": false
      },
      "steps": [{ "step": 1, "action": "FLUSH_DNS", "description": "Flush DNS" }],
      "rollback": [{ "step": 1, "action": "LOG \"rolled back\"", "description": "Log" }],
      "verify": { "success_criteria": ["CHECK_DNS example.com"], "timeout_minutes": 1 }
    });
    let normalized = JfxGenerator::normalize_to_wire_jfx(&legacy_gbnf);
    let local_loaded =
      validate_candidate_wire_jfx(&normalized).expect("normalized GBNF output must pass");
    assert_eq!(local_loaded.package_id, "ai.justfixit.candidate.local");
  }

  // ── execute_approved_fix tests ────────────────────────────────────

  /// The gated execution path requires a platform snapshot (APFS/VSS/LVM).
  /// The Windows CI runner cannot create VSS shadow copies without elevation,
  /// so a snapshot-creation failure there is an environment limitation, not a
  /// product regression. macOS (tmutil) and Linux (stub) always succeed.
  ///
  /// Matches the typed `AiFixError::SnapshotFailed` variant ONLY — never a
  /// substring of the stringified error, which would silently swallow any
  /// future failure whose message merely mentions "snapshot". Emits a loud,
  /// greppable `SKIP-WINDOWS-SNAPSHOT` marker so skipped safety coverage is
  /// visible in CI output.
  fn skip_for_unavailable_snapshot(result: &Result<FixOutcome, AiFixError>, test: &str) -> bool {
    if !cfg!(windows) {
      return false;
    }
    if let Err(AiFixError::SnapshotFailed(msg)) = result {
      eprintln!("SKIP-WINDOWS-SNAPSHOT {test}: platform snapshot unavailable: {msg}");
      return true;
    }
    false
  }

  #[tokio::test]
  async fn execute_rejects_empty_consent() {
    let proposal = ProposedFix {
      issue_id: "DIAG-001".to_string(),
      summary: "test".to_string(),
      steps: vec![],
      risk_level: RiskLevel::Low,
      requires_admin: false,
      diagnosis: "test".to_string(),
      confidence: 0.9,
      source: "test".to_string(),
      jfx_package: None,
      execute_as_wire_jfx: false,
    };

    let result = execute_approved_fix(&proposal, "").await;
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), AiFixError::InvalidConsent));
  }

  #[tokio::test]
  async fn execute_succeeds_with_echo_command() {
    // `echo` is a shell builtin with no .exe on Windows; `ipconfig` is
    // whitelisted there and a real spawnable binary.
    #[cfg(windows)]
    const BENIGN_COMMAND: &str = "ipconfig /all";
    #[cfg(not(windows))]
    const BENIGN_COMMAND: &str = "echo fix_applied";

    let proposal = ProposedFix {
      issue_id: "DIAG-001".to_string(),
      summary: "test fix".to_string(),
      steps: vec![ProposedStep {
        description: "Run benign test command".to_string(),
        command_preview: Some(BENIGN_COMMAND.to_string()),
        requires_admin: false,
        delete_paths: vec![],
      }],
      risk_level: RiskLevel::Low,
      requires_admin: false,
      diagnosis: "test diagnosis".to_string(),
      confidence: 0.9,
      source: "test".to_string(),
      jfx_package: None,
      execute_as_wire_jfx: false,
    };

    let result = execute_approved_fix(&proposal, "consent-token-123").await;
    if skip_for_unavailable_snapshot(&result, "execute_succeeds_with_echo_command") {
      return;
    }
    assert!(result.is_ok());
    let outcome = result.unwrap();
    assert!(outcome.success);
    assert_eq!(outcome.steps_completed, 1);
    assert_eq!(outcome.steps_total, 1);
    assert!(outcome.error.is_none());
  }

  #[tokio::test]
  async fn execute_refuses_fix_with_non_whitelisted_command() {
    // FIX-H / VULN-01: `false` is not on the command whitelist. The whole fix
    // is REFUSED at conversion time (no shell, no partial execution), so no
    // step runs. (Previously the second step was shelled and "failed".)
    let proposal = ProposedFix {
      issue_id: "DIAG-001".to_string(),
      summary: "test fix".to_string(),
      steps: vec![
        ProposedStep {
          description: "Succeed first".to_string(),
          command_preview: Some("echo step1".to_string()),
          requires_admin: false,
          delete_paths: vec![],
        },
        ProposedStep {
          description: "Non-whitelisted".to_string(),
          command_preview: Some("false".to_string()),
          requires_admin: false,
          delete_paths: vec![],
        },
      ],
      risk_level: RiskLevel::Low,
      requires_admin: false,
      diagnosis: "test".to_string(),
      confidence: 0.9,
      source: "test".to_string(),
      jfx_package: None,
      execute_as_wire_jfx: false,
    };

    let result = execute_approved_fix(&proposal, "consent-token-123").await;
    assert!(result.is_ok());
    let outcome = result.unwrap();
    assert!(
      !outcome.success,
      "non-whitelisted command must refuse the fix"
    );
    assert_eq!(
      outcome.steps_completed, 0,
      "no step may execute when any command is refused"
    );
    assert_eq!(outcome.steps_total, 2);
    assert!(outcome.error.is_some());
  }

  #[tokio::test]
  async fn execute_skips_steps_without_commands() {
    // A step with no command is informational — it is dropped, so a proposal
    // with only such steps runs zero commands and succeeds vacuously.
    let proposal = ProposedFix {
      issue_id: "DIAG-001".to_string(),
      summary: "test fix".to_string(),
      steps: vec![ProposedStep {
        description: "Manual step".to_string(),
        command_preview: None,
        requires_admin: false,
        delete_paths: vec![],
      }],
      risk_level: RiskLevel::Low,
      requires_admin: false,
      diagnosis: "test".to_string(),
      confidence: 0.9,
      source: "test".to_string(),
      jfx_package: None,
      execute_as_wire_jfx: false,
    };

    let result = execute_approved_fix(&proposal, "consent-token-123").await;
    if skip_for_unavailable_snapshot(&result, "execute_skips_steps_without_commands") {
      return;
    }
    assert!(result.is_ok());
    let outcome = result.unwrap();
    assert!(outcome.success);
    assert_eq!(
      outcome.steps_completed, 0,
      "informational (no-command) steps run nothing"
    );
  }

  // ── New: jfx_package is always populated ─────────────────────────

  #[tokio::test]
  async fn propose_ai_fix_returns_jfx_package() {
    let issue = test_issue();
    let router = test_router_with_llm("CUPS print service has stopped and needs restart", 0.85);
    let generator = JfxGenerator::new(Default::default());

    let proposal = propose_ai_fix(&issue, &router, &generator, HardwareTier::Standard)
      .await
      .unwrap();

    assert!(
      proposal.jfx_package.is_some(),
      "propose_ai_fix must always populate jfx_package"
    );
    let pkg = proposal.jfx_package.unwrap();
    assert!(pkg.raw.is_object());
    assert!(pkg.raw.get("metadata").is_some());
    assert!(pkg.raw.get("execution").is_some());
  }

  fn unknown_issue() -> Issue {
    Issue {
      id: "logerr-syspolicyd".to_string(),
      title: "\"syspolicyd\" is throwing errors".to_string(),
      description: "The \"syspolicyd\" service logged 19820 errors in the past hour.".to_string(),
      severity: 1,
      category: "errors".to_string(),
      fix_package_id: None,
      evidence: vec!["19820 errors from syspolicyd".to_string()],
      local_details: Vec::new(),
    }
  }

  #[tokio::test]
  async fn no_llm_answer_means_no_proposal() {
    let router = DiagnosticRouter::new(
      RoutingConfig {
        cloud_enabled: false,
        ..RoutingConfig::default()
      },
      Box::new(MockMatcher { result: None }),
      Box::new(MockLlm { result: None }),
      None,
    );
    let generator = JfxGenerator::new(Default::default());
    let result = propose_ai_fix(&test_issue(), &router, &generator, HardwareTier::Standard).await;
    assert!(
      matches!(result, Err(AiFixError::RoutingFailed(_))),
      "with no LLM reachable nothing is proposed, even for evidence with a known step"
    );
  }

  #[tokio::test]
  async fn signature_match_alone_is_not_an_llm_answer() {
    let router = DiagnosticRouter::new(
      RoutingConfig::default(),
      Box::new(MockMatcher {
        result: Some(MatchResult {
          signature_id: "sig-1".to_string(),
          description: "print service restart".to_string(),
          confidence: 0.99,
          similarity: 0.99,
          fix_package_id: Some("com.example.fix".to_string()),
        }),
      }),
      Box::new(MockLlm { result: None }),
      None,
    );
    let generator = JfxGenerator::new(Default::default());
    let result = propose_ai_fix(&test_issue(), &router, &generator, HardwareTier::Standard).await;
    assert!(
      matches!(result, Err(AiFixError::NoLlmAnswer(_))),
      "{result:?}"
    );
  }

  #[tokio::test]
  async fn llm_answer_without_a_tested_step_is_not_a_proposal() {
    let router = test_router_with_llm("Clear the cache and restart the daemon", 0.95);
    let generator = JfxGenerator::new(Default::default());
    let result = propose_ai_fix(
      &unknown_issue(),
      &router,
      &generator,
      HardwareTier::Standard,
    )
    .await;
    assert!(
      matches!(result, Err(AiFixError::NoUsableFix(_))),
      "the model's words do not create steps; only the issue's evidence does: {result:?}"
    );
  }

  #[tokio::test]
  async fn propose_ai_fix_source_indicates_fallback() {
    let issue = test_issue();
    let router = test_router_with_llm("restart the service", 0.80);
    let generator = JfxGenerator::new(Default::default());

    let proposal = propose_ai_fix(&issue, &router, &generator, HardwareTier::Standard)
      .await
      .unwrap();

    // Without a real LLM, source should indicate generated-fallback
    assert!(
      proposal.source.contains("generated-fallback") || proposal.source.contains("ai-loop"),
      "source should indicate fallback or ai-loop, got: {}",
      proposal.source
    );
  }

  // ── B3: Safety pipeline blocks dangerous known-fix patterns ──────

  #[tokio::test]
  async fn execute_refuses_dangerous_rm_rf_root() {
    // FIX-H / VULN-01: `rm -rf /` is rejected by is_command_safe (recursive
    // delete of a denied path). The fix is REFUSED (not silently skipped),
    // never shelled, and nothing executes.
    let proposal = ProposedFix {
      issue_id: "TEST-DANGER".to_string(),
      summary: "dangerous fix".to_string(),
      steps: vec![ProposedStep {
        description: "Wipe root filesystem".to_string(),
        command_preview: Some("rm -rf /".to_string()),
        requires_admin: true,
        delete_paths: vec![],
      }],
      risk_level: RiskLevel::High,
      requires_admin: true,
      diagnosis: "test".to_string(),
      confidence: 0.5,
      source: "test".to_string(),
      jfx_package: None,
      execute_as_wire_jfx: false,
    };

    let result = execute_approved_fix(&proposal, "consent-token-456").await;
    assert!(result.is_ok());
    let outcome = result.unwrap();
    assert_eq!(
      outcome.steps_completed, 0,
      "dangerous rm -rf / must not execute"
    );
    assert!(
      !outcome.success,
      "a fix containing an unsafe command must be refused, not reported successful"
    );
    assert!(outcome.error.is_some());
  }

  #[tokio::test]
  async fn execute_refuses_dd_to_disk() {
    // FIX-H / VULN-01: `dd` is not whitelisted. Because one step is unsafe,
    // the WHOLE fix is refused before any step runs (the prior code would have
    // shelled `echo` then blocked `dd`, leaving a partial application).
    let proposal = ProposedFix {
      issue_id: "TEST-DD".to_string(),
      summary: "disk wipe".to_string(),
      steps: vec![
        ProposedStep {
          description: "Safe echo".to_string(),
          command_preview: Some("echo hello".to_string()),
          requires_admin: false,
          delete_paths: vec![],
        },
        ProposedStep {
          description: "Write to disk".to_string(),
          command_preview: Some("dd if=/dev/zero of=/dev/sda".to_string()),
          requires_admin: true,
          delete_paths: vec![],
        },
      ],
      risk_level: RiskLevel::High,
      requires_admin: true,
      diagnosis: "test".to_string(),
      confidence: 0.5,
      source: "test".to_string(),
      jfx_package: None,
      execute_as_wire_jfx: false,
    };

    let result = execute_approved_fix(&proposal, "consent-token-789").await;
    assert!(result.is_ok());
    let outcome = result.unwrap();
    assert_eq!(
      outcome.steps_completed, 0,
      "no step runs when any command (dd) is non-whitelisted"
    );
    assert!(!outcome.success, "dd must cause the fix to be refused");
  }

  #[test]
  fn analyze_safety_blocks_rm_rf_etc() {
    let steps = vec![ProposedStep {
      description: "Delete system config".to_string(),
      command_preview: Some("rm -rf /etc".to_string()),
      requires_admin: true,
      delete_paths: vec![],
    }];
    let (_risk, blocked) = analyze_safety(&steps);
    assert!(blocked, "rm -rf /etc should be blocked by safety pipeline");
  }

  #[test]
  fn analyze_safety_passes_safe_cache_clear() {
    let steps = vec![ProposedStep {
      description: "Clear user cache".to_string(),
      command_preview: Some("rm -rf ~/Library/Caches/com.example.app".to_string()),
      requires_admin: false,
      delete_paths: vec![],
    }];
    let (_risk, blocked) = analyze_safety(&steps);
    assert!(
      !blocked,
      "clearing a user-level app cache should not be blocked"
    );
  }

  #[test]
  fn bug027_proposal_from_package_marks_machine_registry_hives_requires_admin() {
    let make_pkg = |key: &str| crate::JfxPackage {
      id: uuid::Uuid::new_v4(),
      name: "reg-test".into(),
      version: "1.0.0".into(),
      description: "Registry test".into(),
      author: "test".into(),
      tier: crate::FixTier::Safe,
      signature: String::new(),
      prerequisites: vec![],
      steps: vec![crate::FixStep {
        order: 1,
        description: "Set registry value".into(),
        action: crate::StepAction::RegistrySet {
          key: key.to_string(),
          value_name: "Enabled".into(),
          value: "1".into(),
        },
        timeout_seconds: 10,
        on_fail: crate::FailurePolicy::Rollback,
      }],
      on_fail: crate::FailurePolicy::Rollback,
      sha256: String::new(),
    };

    for admin_hive in [
      r"HKLM\SOFTWARE\Example",
      r"HKEY_LOCAL_MACHINE\SOFTWARE\Example",
      r"HKCR\.txt",
      r"HKEY_CLASSES_ROOT\.txt",
      r"HKU\.DEFAULT\Software\Example",
      r"HKEY_USERS\.DEFAULT\Software\Example",
      r"HKCC\System\Example",
      r"HKEY_CURRENT_CONFIG\System\Example",
    ] {
      let proposal = proposal_from_package("iss-1", "pkg.reg", &make_pkg(admin_hive));
      assert!(
        proposal.requires_admin,
        "expected requires_admin=true for {admin_hive}"
      );
      assert!(proposal.steps[0].requires_admin);
    }

    let hkcu = proposal_from_package("iss-2", "pkg.reg", &make_pkg(r"HKCU\Software\Example"));
    assert!(!hkcu.requires_admin);
    assert!(!hkcu.steps[0].requires_admin);
  }
}
