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

  info!(
      strategy = %decision.strategy,
      confidence = decision.confidence,
      source = %decision.source,
      "diagnosis complete"
  );

  if !matches!(
    decision.strategy,
    RouteStrategy::LocalLlm | RouteStrategy::CloudEscalation
  ) {
    return Err(AiFixError::NoLlmAnswer(issue.id.clone()));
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

    if ai_result.success {
      if let Some(ref package) = ai_result.final_package {
        // Build proposed steps from the generated JFX package via dry-run
        let dry_result = dry_run::dry_run_package(package);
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

        let (risk_level, any_blocked) = analyze_safety(&proposed_steps);
        if any_blocked {
          return Err(AiFixError::SafetyBlocked(format!(
            "Safety pipeline blocked AI-generated fix for issue '{}': dangerous operations detected",
            issue.title
          )));
        }

        let requires_admin = proposed_steps.iter().any(|s| s.requires_admin);
        let source = format!("{}+ai-loop", decision.source);

        info!(
            issue_id = %issue.id,
            risk = %risk_level,
            steps = proposed_steps.len(),
            attempts = ai_result.attempts.len(),
            "AI fix loop generated valid JFX package"
        );

        return Ok(ProposedFix {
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
          jfx_package: Some(package.clone()),
        });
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
  if consent_token.is_empty() {
    return Err(AiFixError::InvalidConsent);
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
  let kill_switch = dirs::home_dir()
    .map(|home| crate::safety::kill_switch::KillSwitch::new(&home.join(".justfixit")));
  let gates = crate::agent::executor::ExecutionGates::new(
    kill_switch,
    crate::agent::executor::ConsentGate::NotRequired,
  );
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
    .map(|s| ProposedStep {
      description: s.description.clone(),
      command_preview: Some(action_preview(&s.action)),
      requires_admin: false,
      delete_paths: vec![],
    })
    .collect();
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
    requires_admin: false,
    diagnosis: format!("Certified fix package {fix_package_id} ({})", package.name),
    confidence: 1.0,
    source: "jfx_package".to_string(),
    jfx_package: None,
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
    // `ipconfig` is on the Windows allowlist; `/flushdns` is an ordinary argv
    // token, no shell involved.
    return vec![ProposedStep {
      description: description.to_string(),
      command_preview: Some("ipconfig /flushdns".to_string()),
      requires_admin: true,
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
      requires_admin: false,
      delete_paths: vec![],
    },
    ProposedStep {
      description: format!("{description} (restart mDNSResponder)"),
      command_preview: Some("killall -HUP mDNSResponder".to_string()),
      requires_admin: false,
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
      requires_admin: false,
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
      requires_admin: false,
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
      id: "ISSUE-001".to_string(),
      title: "Print service not responding".to_string(),
      description: "CUPS print service has stopped".to_string(),
      severity: 1,
      category: "printer".to_string(),
      fix_package_id: None,
      evidence: vec![
        "cupsd process not running".to_string(),
        "service restart needed".to_string(),
      ],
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

    assert_eq!(proposal.issue_id, "ISSUE-001");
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
    let tmp = tempfile::TempDir::new().unwrap();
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
    };

    let result = execute_approved_fix(&proposal, "consent-token-errors").await;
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
      issue_id: "ISSUE-001".to_string(),
      summary: "test".to_string(),
      steps: vec![],
      risk_level: RiskLevel::Low,
      requires_admin: false,
      diagnosis: "test".to_string(),
      confidence: 0.9,
      source: "test".to_string(),
      jfx_package: None,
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
    const BENIGN_COMMAND: &str = "ipconfig";
    #[cfg(not(windows))]
    const BENIGN_COMMAND: &str = "echo fix_applied";

    let proposal = ProposedFix {
      issue_id: "ISSUE-001".to_string(),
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
      issue_id: "ISSUE-001".to_string(),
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
      issue_id: "ISSUE-001".to_string(),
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
}
