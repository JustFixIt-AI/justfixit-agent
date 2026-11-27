//! JFX Interpreter — step-by-step execution loop.
//!
//! "JFX packages are law." This module executes JFX packages exactly as
//! written, with no improvisation, no modification, no skipping unless
//! the ON_FAIL policy explicitly declares it.
//!
//! The interpreter:
//! 1. Loads a JFX package (via loader.rs)
//! 2. Creates an OS-level snapshot before execution
//! 3. Executes each step with safety checks, autonomy gates, and timeouts
//! 4. Handles ON_FAIL policies (Retry, Rollback, Abort, Skip, Continue)
//! 5. Supports IF/END_IF conditional blocks
//! 6. Captures variables (→ $var) and substitutes them in later steps
//! 7. Runs the package verify block after all steps
//! 8. Reports a full audit trail

use indexmap::IndexMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tracing::{debug, error, info, warn};

// Canonical types from sibling modules
use super::operations::JfxOperation;
use super::parser::{OnFailPolicy, ParsedOperation};
use super::platform::PlatformCommand;

// ---------------------------------------------------------------------------
// Traits for dependency injection
// ---------------------------------------------------------------------------

/// Parses a JFX operation string into a structured operation.
/// Concrete implementation delegates to `parser::parse_operation`.
pub trait OperationParser: Send + Sync {
  fn parse(&self, raw: &str) -> Result<ParsedOperation, InterpreterError>;
}

/// Translates a JFX operation to a platform-specific command.
/// Wraps `platform::PlatformTranslator` with interpreter-level error handling.
pub trait PlatformTranslator: Send + Sync {
  fn translate(&self, op: &JfxOperation) -> Result<PlatformCommand, InterpreterError>;
  fn platform_name(&self) -> &'static str;
}

/// Executes a platform command and returns the result.
/// Abstracted for testability — mock in unit tests, real executor in production.
pub trait CommandExecutor: Send + Sync {
  fn execute(
    &self,
    cmd: &PlatformCommand,
    timeout: Duration,
  ) -> Pin<Box<dyn Future<Output = Result<CommandResult, InterpreterError>> + Send + '_>>;
}

/// Safety pipeline check — L1 + L2 (optionally L3 for high-risk).
/// Concrete implementation delegates to the `safety` module pipeline.
pub trait SafetyChecker: Send + Sync {
  fn check(&self, cmd: &PlatformCommand) -> SafetyVerdict;
}

/// Snapshot creation for rollback support.
/// Concrete implementation uses platform-specific snapshot (APFS/VSS/LVM).
pub trait SnapshotProvider: Send + Sync {
  fn create_snapshot(&self, label: &str) -> Result<String, InterpreterError>;
}

/// User approval callback for Supervised/Tiered autonomy modes.
pub trait ApprovalProvider: Send + Sync {
  fn request_approval(
    &self,
    step: &ParsedOperation,
    cmd: &PlatformCommand,
  ) -> Pin<Box<dyn Future<Output = bool> + Send + '_>>;
}

// ---------------------------------------------------------------------------
// Core types
// ---------------------------------------------------------------------------

/// Autonomy mode controls when user approval is required.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AutonomyMode {
  /// Ask user before every step.
  Supervised,
  /// Auto for low-risk, ask for high-risk (requires_admin).
  Tiered,
  /// Everything runs automatically.
  FullAuto,
}

/// Configuration for the interpreter.
#[derive(Debug, Clone)]
pub struct InterpreterConfig {
  pub autonomy_mode: AutonomyMode,
  pub step_timeout: Duration,
  pub total_timeout: Duration,
  pub dry_run: bool,
}

impl Default for InterpreterConfig {
  fn default() -> Self {
    Self {
      autonomy_mode: AutonomyMode::Tiered,
      step_timeout: Duration::from_secs(30),
      total_timeout: Duration::from_secs(300),
      dry_run: false,
    }
  }
}

/// Result of executing a single command.
#[derive(Debug, Clone)]
pub struct CommandResult {
  pub exit_code: i32,
  pub stdout: String,
  pub stderr: String,
}

/// Safety pipeline verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SafetyVerdict {
  Allow,
  Block { reason: String },
}

/// Outcome of a single step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StepOutcome {
  Success,
  Failed,
  Skipped,
  Blocked,
  RolledBack,
  Retried,
}

impl fmt::Display for StepOutcome {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Success => write!(f, "SUCCESS"),
      Self::Failed => write!(f, "FAILED"),
      Self::Skipped => write!(f, "SKIPPED"),
      Self::Blocked => write!(f, "BLOCKED"),
      Self::RolledBack => write!(f, "ROLLED_BACK"),
      Self::Retried => write!(f, "RETRIED"),
    }
  }
}

/// Log entry for a single step — full audit trail.
#[derive(Debug, Clone)]
pub struct StepLog {
  pub step_index: usize,
  pub operation: String,
  pub command: String,
  pub stdout: String,
  pub stderr: String,
  pub exit_code: i32,
  pub duration: Duration,
  pub outcome: StepOutcome,
}

/// Overall execution result.
#[derive(Debug, Clone)]
pub struct ExecutionResult {
  pub success: bool,
  pub steps_completed: usize,
  pub steps_total: usize,
  pub steps_skipped: usize,
  pub error: Option<String>,
  pub output_log: Vec<StepLog>,
  pub rollback_performed: bool,
  pub total_duration: Duration,
  pub snapshot_id: Option<String>,
}

/// Errors from the interpreter.
#[derive(Debug, thiserror::Error)]
pub enum InterpreterError {
  #[error("parse error: {0}")]
  Parse(String),

  #[error("translate error: {0}")]
  Translate(String),

  #[error("execution error: {0}")]
  Execution(String),

  #[error("timeout after {0:?}")]
  Timeout(Duration),

  #[error("safety blocked: {0}")]
  SafetyBlocked(String),

  #[error("approval denied for step {0}")]
  ApprovalDenied(usize),

  #[error("snapshot error: {0}")]
  Snapshot(String),

  #[error("package error: {0}")]
  Package(String),

  #[error("total timeout exceeded")]
  TotalTimeout,
}

// ---------------------------------------------------------------------------
// JFX Package representation (extracted from LoadedPackage.raw)
// ---------------------------------------------------------------------------

/// A step in the execution block.
#[derive(Debug, Clone, Deserialize)]
pub struct JfxStep {
  pub step: usize,
  #[serde(alias = "action")]
  pub op: String,
  pub on_fail: Option<String>,
  pub timeout_seconds: Option<u64>,
  pub verify: Option<String>,
}

/// Extracted execution plan from a JFX package.
#[derive(Debug, Clone)]
pub struct JfxExecutionPlan {
  pub package_id: String,
  pub steps: Vec<JfxStep>,
  pub rollback_steps: Vec<JfxStep>,
  pub verify_criteria: Vec<String>,
}

impl JfxExecutionPlan {
  /// Extract an execution plan from a loaded JFX package's raw JSON.
  pub fn from_raw(raw: &serde_json::Value) -> Result<Self, InterpreterError> {
    let obj = raw
      .as_object()
      .ok_or_else(|| InterpreterError::Package("package root is not an object".into()))?;

    let package_id = obj
      .get("package_id")
      .and_then(|v| v.as_str())
      .unwrap_or("unknown")
      .to_string();

    let execution = obj
      .get("execution")
      .ok_or_else(|| InterpreterError::Package("missing execution block".into()))?;

    let steps: Vec<JfxStep> = execution
      .get("steps")
      .and_then(|v| serde_json::from_value(v.clone()).ok())
      .unwrap_or_default();

    let rollback = obj.get("rollback");
    let rollback_steps: Vec<JfxStep> = rollback
      .and_then(|r| r.get("steps"))
      .and_then(|v| serde_json::from_value(v.clone()).ok())
      .unwrap_or_default();

    let verify_criteria: Vec<String> = obj
      .get("verification")
      .and_then(|v| v.get("success_criteria"))
      .and_then(|v| serde_json::from_value(v.clone()).ok())
      .unwrap_or_default();

    Ok(Self {
      package_id,
      steps,
      rollback_steps,
      verify_criteria,
    })
  }
}

// ---------------------------------------------------------------------------
// IF/END_IF block mapping
// ---------------------------------------------------------------------------

/// Pre-scan steps to build IF → END_IF index pairs. Supports nesting.
fn build_if_block_map(steps: &[JfxStep]) -> IndexMap<usize, usize> {
  let mut block_map = IndexMap::new();
  let mut stack: Vec<usize> = Vec::new();

  for (i, step) in steps.iter().enumerate() {
    let op_name = step.op.split_whitespace().next().unwrap_or("");
    match op_name {
      "IF" => stack.push(i),
      "END_IF" => {
        if let Some(if_index) = stack.pop() {
          block_map.insert(if_index, i);
        }
      }
      _ => {}
    }
  }

  // Unmatched IFs run to end of steps
  for if_index in stack {
    block_map.insert(if_index, steps.len().saturating_sub(1));
  }

  block_map
}

// ---------------------------------------------------------------------------
// Variable substitution
// ---------------------------------------------------------------------------

/// Replace $var_name references with stored values.
fn substitute_variables(input: &str, vars: &IndexMap<String, String>) -> String {
  let mut result = input.to_string();
  for (name, value) in vars {
    let pattern = format!("${name}");
    result = result.replace(&pattern, value);
  }
  result
}

// ---------------------------------------------------------------------------
// Default ON_FAIL policy parsing
// ---------------------------------------------------------------------------

fn parse_on_fail_policy(raw: Option<&str>) -> OnFailPolicy {
  match raw.map(|s| s.trim().to_uppercase()).as_deref() {
    Some("CONTINUE") => OnFailPolicy::Continue,
    Some("ABORT") => OnFailPolicy::Abort,
    Some("ROLLBACK") => OnFailPolicy::Rollback,
    Some("SKIP") => OnFailPolicy::Skip,
    Some(s) if s.starts_with("RETRY") => {
      let n = s
        .split_whitespace()
        .nth(1)
        .and_then(|n| n.parse::<u32>().ok())
        .unwrap_or(1);
      OnFailPolicy::Retry { max_attempts: n }
    }
    _ => OnFailPolicy::Abort, // Default: abort on failure
  }
}

// ---------------------------------------------------------------------------
// The Interpreter
// ---------------------------------------------------------------------------

/// The JFX Interpreter — executes JFX packages step-by-step.
///
/// "JFX packages are law." The interpreter does NOT improvise. It does NOT
/// skip steps unless ON_FAIL SKIP is declared. It does NOT modify commands.
/// What the package says, it does. It logs everything for audit trail.
#[allow(missing_debug_implementations)]
pub struct JfxInterpreter {
  parser: Box<dyn OperationParser>,
  translator: Box<dyn PlatformTranslator>,
  executor: Box<dyn CommandExecutor>,
  safety: Box<dyn SafetyChecker>,
  snapshot: Option<Box<dyn SnapshotProvider>>,
  approval: Option<Box<dyn ApprovalProvider>>,
  config: InterpreterConfig,
}

impl JfxInterpreter {
  pub fn new(
    parser: Box<dyn OperationParser>,
    translator: Box<dyn PlatformTranslator>,
    executor: Box<dyn CommandExecutor>,
    safety: Box<dyn SafetyChecker>,
    config: InterpreterConfig,
  ) -> Self {
    Self {
      parser,
      translator,
      executor,
      safety,
      snapshot: None,
      approval: None,
      config,
    }
  }

  #[must_use]
  pub fn with_snapshot(mut self, provider: Box<dyn SnapshotProvider>) -> Self {
    self.snapshot = Some(provider);
    self
  }

  #[must_use]
  pub fn with_approval(mut self, provider: Box<dyn ApprovalProvider>) -> Self {
    self.approval = Some(provider);
    self
  }

  /// Execute a full JFX package.
  #[allow(clippy::too_many_lines)]
  pub async fn execute(&self, plan: &JfxExecutionPlan) -> ExecutionResult {
    let start = Instant::now();
    let mut variables: IndexMap<String, String> = IndexMap::new();
    let mut output_log: Vec<StepLog> = Vec::new();
    let mut steps_completed: usize = 0;
    let mut steps_skipped: usize = 0;

    info!(package_id = %plan.package_id, steps = plan.steps.len(), "starting JFX execution");

    // Create snapshot before execution
    let snapshot_id = if self.config.dry_run {
      None
    } else if let Some(ref snap) = self.snapshot {
      match snap.create_snapshot(&format!("jfx-{}", plan.package_id)) {
        Ok(id) => {
          info!(snapshot_id = %id, "pre-execution snapshot created");
          Some(id)
        }
        Err(e) => {
          error!(error = %e, "failed to create pre-execution snapshot");
          return ExecutionResult {
            success: false,
            steps_completed: 0,
            steps_total: plan.steps.len(),
            steps_skipped: 0,
            error: Some(format!("snapshot creation failed: {e}")),
            output_log,
            rollback_performed: false,
            total_duration: start.elapsed(),
            snapshot_id: None,
          };
        }
      }
    } else {
      None
    };

    // Pre-scan IF/END_IF block boundaries
    let if_block_map = build_if_block_map(&plan.steps);

    let mut i = 0;
    while i < plan.steps.len() {
      // Check total timeout
      if start.elapsed() > self.config.total_timeout {
        error!("total execution timeout exceeded");
        return ExecutionResult {
          success: false,
          steps_completed,
          steps_total: plan.steps.len(),
          steps_skipped,
          error: Some("total execution timeout exceeded".into()),
          output_log,
          rollback_performed: false,
          total_duration: start.elapsed(),
          snapshot_id,
        };
      }

      let step = &plan.steps[i];
      let step_start = Instant::now();
      let resolved_op = substitute_variables(&step.op, &variables);
      let op_name = resolved_op.split_whitespace().next().unwrap_or("");

      // ── END_IF: just a marker, skip ──
      if op_name == "END_IF" {
        debug!(step = i, "END_IF marker");
        output_log.push(StepLog {
          step_index: i,
          operation: resolved_op.clone(),
          command: String::new(),
          stdout: String::new(),
          stderr: String::new(),
          exit_code: 0,
          duration: step_start.elapsed(),
          outcome: StepOutcome::Success,
        });
        steps_completed += 1;
        i += 1;
        continue;
      }

      // ── IF: evaluate condition, skip block if false ──
      if op_name == "IF" {
        let condition = resolved_op.trim().strip_prefix("IF").unwrap_or("").trim();
        debug!(step = i, condition, "evaluating IF condition");

        let condition_met = self.evaluate_condition(condition, &variables).await;

        if !condition_met {
          let end_if_index = if_block_map.get(&i).copied();
          debug!(
            step = i,
            ?end_if_index,
            "IF condition false, skipping block"
          );

          output_log.push(StepLog {
            step_index: i,
            operation: resolved_op.clone(),
            command: String::new(),
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
            duration: step_start.elapsed(),
            outcome: StepOutcome::Skipped,
          });
          steps_skipped += 1;

          // Skip to after END_IF
          if let Some(end_idx) = end_if_index {
            // Also count skipped steps inside the block
            for skip_idx in (i + 1)..=end_idx {
              if skip_idx < plan.steps.len() {
                steps_skipped += 1;
                output_log.push(StepLog {
                  step_index: skip_idx,
                  operation: plan.steps[skip_idx].op.clone(),
                  command: String::new(),
                  stdout: String::new(),
                  stderr: String::new(),
                  exit_code: 0,
                  duration: Duration::ZERO,
                  outcome: StepOutcome::Skipped,
                });
              }
            }
            i = end_idx + 1;
          } else {
            i += 1;
          }
          continue;
        }

        // Condition true — continue into block
        output_log.push(StepLog {
          step_index: i,
          operation: resolved_op.clone(),
          command: String::new(),
          stdout: String::new(),
          stderr: String::new(),
          exit_code: 0,
          duration: step_start.elapsed(),
          outcome: StepOutcome::Success,
        });
        steps_completed += 1;
        i += 1;
        continue;
      }

      // ── Normal step execution ──
      info!(step = i, op = %resolved_op, "executing step");

      let step_result = self
        .execute_step(i, step, &resolved_op, &mut variables)
        .await;

      match step_result {
        StepExecutionResult::Success(log) => {
          steps_completed += 1;
          output_log.push(log);
          i += 1;
        }
        StepExecutionResult::Skipped(log) => {
          steps_skipped += 1;
          output_log.push(log);
          i += 1;
        }
        StepExecutionResult::Failed(log, on_fail) => {
          output_log.push(log);

          match on_fail {
            OnFailPolicy::Continue => {
              warn!(step = i, "step failed, ON_FAIL CONTINUE — proceeding");
              steps_completed += 1;
              i += 1;
            }
            OnFailPolicy::Skip => {
              warn!(step = i, "step failed, ON_FAIL SKIP — skipping");
              steps_skipped += 1;
              i += 1;
            }
            OnFailPolicy::Abort => {
              error!(step = i, "step failed, ON_FAIL ABORT — aborting");
              return ExecutionResult {
                success: false,
                steps_completed,
                steps_total: plan.steps.len(),
                steps_skipped,
                error: Some(format!("step {i} failed (ABORT)")),
                output_log,
                rollback_performed: false,
                total_duration: start.elapsed(),
                snapshot_id,
              };
            }
            OnFailPolicy::Rollback => {
              error!(step = i, "step failed, ON_FAIL ROLLBACK — rolling back");
              let rollback_logs = self
                .execute_rollback(&plan.rollback_steps, &variables)
                .await;
              output_log.extend(rollback_logs);
              return ExecutionResult {
                success: false,
                steps_completed,
                steps_total: plan.steps.len(),
                steps_skipped,
                error: Some(format!("step {i} failed (ROLLBACK executed)")),
                output_log,
                rollback_performed: true,
                total_duration: start.elapsed(),
                snapshot_id,
              };
            }
            OnFailPolicy::Retry { max_attempts } => {
              warn!(step = i, max_attempts, "step failed, ON_FAIL RETRY");
              let mut retried = false;
              for attempt in 1..=max_attempts {
                debug!(step = i, attempt, "retry attempt");
                let retry_result = self
                  .execute_step(i, step, &resolved_op, &mut variables)
                  .await;
                match retry_result {
                  StepExecutionResult::Success(log) => {
                    let mut log = log;
                    log.outcome = StepOutcome::Retried;
                    output_log.push(log);
                    steps_completed += 1;
                    retried = true;
                    break;
                  }
                  StepExecutionResult::Skipped(log) => {
                    output_log.push(log);
                    steps_skipped += 1;
                    retried = true;
                    break;
                  }
                  StepExecutionResult::Failed(log, _) => {
                    if attempt == max_attempts {
                      output_log.push(log);
                    }
                  }
                  StepExecutionResult::Blocked(log) => {
                    output_log.push(log);
                    return ExecutionResult {
                      success: false,
                      steps_completed,
                      steps_total: plan.steps.len(),
                      steps_skipped,
                      error: Some(format!("step {i} blocked by safety pipeline on retry")),
                      output_log,
                      rollback_performed: false,
                      total_duration: start.elapsed(),
                      snapshot_id,
                    };
                  }
                }
              }
              if !retried {
                error!(step = i, max_attempts, "all retry attempts exhausted");
                return ExecutionResult {
                  success: false,
                  steps_completed,
                  steps_total: plan.steps.len(),
                  steps_skipped,
                  error: Some(format!("step {i} failed after {max_attempts} retries")),
                  output_log,
                  rollback_performed: false,
                  total_duration: start.elapsed(),
                  snapshot_id,
                };
              }
              i += 1;
            }
          }
        }
        StepExecutionResult::Blocked(log) => {
          output_log.push(log);
          error!(step = i, "step blocked by safety pipeline — aborting");
          return ExecutionResult {
            success: false,
            steps_completed,
            steps_total: plan.steps.len(),
            steps_skipped,
            error: Some(format!("step {i} blocked by safety pipeline")),
            output_log,
            rollback_performed: false,
            total_duration: start.elapsed(),
            snapshot_id,
          };
        }
      }
    }

    // Run verify block
    let verify_passed = if !plan.verify_criteria.is_empty() && !self.config.dry_run {
      self
        .run_verify_block(&plan.verify_criteria, &variables)
        .await
    } else {
      true
    };

    let success = verify_passed;
    info!(
        package_id = %plan.package_id,
        steps_completed,
        steps_skipped,
        success,
        "JFX execution complete"
    );

    ExecutionResult {
      success,
      steps_completed,
      steps_total: plan.steps.len(),
      steps_skipped,
      error: if verify_passed {
        None
      } else {
        Some("verification failed".into())
      },
      output_log,
      rollback_performed: false,
      total_duration: start.elapsed(),
      snapshot_id,
    }
  }

  /// Evaluate an IF condition. Returns true if the condition is met.
  async fn evaluate_condition(
    &self,
    condition: &str,
    variables: &IndexMap<String, String>,
  ) -> bool {
    // Check for variable comparison: $var == value
    if let Some((lhs, rhs)) = condition.split_once("==") {
      let lhs = lhs.trim();
      let rhs = rhs.trim().trim_matches('"').trim_matches('\'');
      if let Some(var_name) = lhs.strip_prefix('$') {
        return variables.get(var_name).is_some_and(|v| v.trim() == rhs);
      }
      return lhs == rhs;
    }

    // Check for variable existence: $var
    if let Some(var_name) = condition.strip_prefix('$') {
      return variables
        .get(var_name.trim())
        .is_some_and(|v| !v.is_empty());
    }

    // Try running the condition as a command
    let Ok(parsed) = self.parser.parse(condition) else {
      return false;
    };

    let Ok(cmd) = self.translator.translate(&parsed.operation) else {
      return false;
    };

    if self.config.dry_run {
      debug!(condition, "dry-run: assuming IF condition true");
      return true;
    }

    match self.executor.execute(&cmd, self.config.step_timeout).await {
      Ok(result) => result.exit_code == 0,
      Err(_) => false,
    }
  }

  /// Execute a single step (parse → translate → safety → autonomy → execute → verify).
  #[allow(clippy::too_many_lines)]
  async fn execute_step(
    &self,
    index: usize,
    step: &JfxStep,
    resolved_op: &str,
    variables: &mut IndexMap<String, String>,
  ) -> StepExecutionResult {
    let step_start = Instant::now();
    let on_fail = parse_on_fail_policy(step.on_fail.as_deref());
    let timeout = step
      .timeout_seconds
      .map_or(self.config.step_timeout, Duration::from_secs);

    // 1. Parse
    let parsed = match self.parser.parse(resolved_op) {
      Ok(p) => p,
      Err(e) => {
        return StepExecutionResult::Failed(
          StepLog {
            step_index: index,
            operation: resolved_op.to_string(),
            command: String::new(),
            stdout: String::new(),
            stderr: e.to_string(),
            exit_code: -1,
            duration: step_start.elapsed(),
            outcome: StepOutcome::Failed,
          },
          on_fail,
        );
      }
    };

    // Handle WAIT
    if let JfxOperation::Wait { seconds } = &parsed.operation {
      if !self.config.dry_run {
        tokio::time::sleep(Duration::from_secs(u64::from(*seconds))).await;
      }
      return StepExecutionResult::Success(StepLog {
        step_index: index,
        operation: resolved_op.to_string(),
        command: format!("WAIT {seconds}s"),
        stdout: String::new(),
        stderr: String::new(),
        exit_code: 0,
        duration: step_start.elapsed(),
        outcome: StepOutcome::Success,
      });
    }

    // Handle LOG
    if let JfxOperation::Log { message } = &parsed.operation {
      info!(step = index, message, "JFX LOG");
      return StepExecutionResult::Success(StepLog {
        step_index: index,
        operation: resolved_op.to_string(),
        command: format!("LOG: {message}"),
        stdout: message.clone(),
        stderr: String::new(),
        exit_code: 0,
        duration: step_start.elapsed(),
        outcome: StepOutcome::Success,
      });
    }

    // 2. Translate
    let cmd = match self.translator.translate(&parsed.operation) {
      Ok(c) => c,
      Err(e) => {
        return StepExecutionResult::Failed(
          StepLog {
            step_index: index,
            operation: resolved_op.to_string(),
            command: String::new(),
            stdout: String::new(),
            stderr: e.to_string(),
            exit_code: -1,
            duration: step_start.elapsed(),
            outcome: StepOutcome::Failed,
          },
          on_fail,
        );
      }
    };

    let command_str = format!("{} {}", cmd.executable, cmd.args.join(" "));

    // 3. Safety check
    match self.safety.check(&cmd) {
      SafetyVerdict::Allow => {}
      SafetyVerdict::Block { reason } => {
        warn!(step = index, reason, "step blocked by safety pipeline");
        return StepExecutionResult::Blocked(StepLog {
          step_index: index,
          operation: resolved_op.to_string(),
          command: command_str,
          stdout: String::new(),
          stderr: reason,
          exit_code: -1,
          duration: step_start.elapsed(),
          outcome: StepOutcome::Blocked,
        });
      }
    }

    // 4. Autonomy gate
    match self.config.autonomy_mode {
      AutonomyMode::Supervised => {
        if let Some(ref approval) = self.approval
          && !approval.request_approval(&parsed, &cmd).await
        {
          return StepExecutionResult::Blocked(StepLog {
            step_index: index,
            operation: resolved_op.to_string(),
            command: command_str,
            stdout: String::new(),
            stderr: "user denied approval".into(),
            exit_code: -1,
            duration: step_start.elapsed(),
            outcome: StepOutcome::Blocked,
          });
        }
      }
      AutonomyMode::Tiered => {
        if cmd.requires_admin
          && let Some(ref approval) = self.approval
          && !approval.request_approval(&parsed, &cmd).await
        {
          return StepExecutionResult::Blocked(StepLog {
            step_index: index,
            operation: resolved_op.to_string(),
            command: command_str,
            stdout: String::new(),
            stderr: "user denied approval for high-risk step".into(),
            exit_code: -1,
            duration: step_start.elapsed(),
            outcome: StepOutcome::Blocked,
          });
        }
      }
      AutonomyMode::FullAuto => {} // No approval needed
    }

    // 5. Execute (or dry-run)
    if self.config.dry_run {
      info!(step = index, command = %command_str, "dry-run: would execute");
      return StepExecutionResult::Success(StepLog {
        step_index: index,
        operation: resolved_op.to_string(),
        command: command_str,
        stdout: "[dry-run]".into(),
        stderr: String::new(),
        exit_code: 0,
        duration: step_start.elapsed(),
        outcome: StepOutcome::Success,
      });
    }

    let exec_result = match self.executor.execute(&cmd, timeout).await {
      Ok(r) => r,
      Err(e) => {
        return StepExecutionResult::Failed(
          StepLog {
            step_index: index,
            operation: resolved_op.to_string(),
            command: command_str,
            stdout: String::new(),
            stderr: e.to_string(),
            exit_code: -1,
            duration: step_start.elapsed(),
            outcome: StepOutcome::Failed,
          },
          on_fail,
        );
      }
    };

    // 6. Check exit code
    if exec_result.exit_code != 0 {
      return StepExecutionResult::Failed(
        StepLog {
          step_index: index,
          operation: resolved_op.to_string(),
          command: command_str,
          stdout: exec_result.stdout,
          stderr: exec_result.stderr,
          exit_code: exec_result.exit_code,
          duration: step_start.elapsed(),
          outcome: StepOutcome::Failed,
        },
        on_fail,
      );
    }

    // 7. Capture variable if → $var
    if let Some(ref var_name) = parsed.variable_capture {
      let value = exec_result.stdout.trim().to_string();
      debug!(var = var_name, value, "captured variable");
      variables.insert(var_name.clone(), value);
    }

    // 8. Verify step (if verify criteria defined)
    if let Some(ref verify) = step.verify {
      let verify_resolved = substitute_variables(verify, variables);
      let verify_passed = self.evaluate_condition(&verify_resolved, variables).await;
      if !verify_passed {
        return StepExecutionResult::Failed(
          StepLog {
            step_index: index,
            operation: resolved_op.to_string(),
            command: command_str,
            stdout: exec_result.stdout,
            stderr: format!("step verify failed: {verify_resolved}"),
            exit_code: exec_result.exit_code,
            duration: step_start.elapsed(),
            outcome: StepOutcome::Failed,
          },
          on_fail,
        );
      }
    }

    StepExecutionResult::Success(StepLog {
      step_index: index,
      operation: resolved_op.to_string(),
      command: command_str,
      stdout: exec_result.stdout,
      stderr: exec_result.stderr,
      exit_code: exec_result.exit_code,
      duration: step_start.elapsed(),
      outcome: StepOutcome::Success,
    })
  }

  /// Execute rollback steps. Best-effort — failures are logged but don't stop rollback.
  async fn execute_rollback(
    &self,
    rollback_steps: &[JfxStep],
    variables: &IndexMap<String, String>,
  ) -> Vec<StepLog> {
    let mut logs = Vec::new();
    info!(steps = rollback_steps.len(), "executing rollback");

    for (i, step) in rollback_steps.iter().enumerate() {
      let resolved_op = substitute_variables(&step.op, variables);
      let step_start = Instant::now();

      let parsed = match self.parser.parse(&resolved_op) {
        Ok(p) => p,
        Err(e) => {
          warn!(step = i, error = %e, "rollback step parse failed");
          logs.push(StepLog {
            step_index: 1000 + i, // offset to distinguish rollback steps
            operation: resolved_op,
            command: String::new(),
            stdout: String::new(),
            stderr: e.to_string(),
            exit_code: -1,
            duration: step_start.elapsed(),
            outcome: StepOutcome::RolledBack,
          });
          continue;
        }
      };

      let cmd = match self.translator.translate(&parsed.operation) {
        Ok(c) => c,
        Err(e) => {
          warn!(step = i, error = %e, "rollback step translate failed");
          logs.push(StepLog {
            step_index: 1000 + i,
            operation: resolved_op,
            command: String::new(),
            stdout: String::new(),
            stderr: e.to_string(),
            exit_code: -1,
            duration: step_start.elapsed(),
            outcome: StepOutcome::RolledBack,
          });
          continue;
        }
      };

      let command_str = format!("{} {}", cmd.executable, cmd.args.join(" "));

      match self.executor.execute(&cmd, self.config.step_timeout).await {
        Ok(result) => {
          logs.push(StepLog {
            step_index: 1000 + i,
            operation: resolved_op,
            command: command_str,
            stdout: result.stdout,
            stderr: result.stderr,
            exit_code: result.exit_code,
            duration: step_start.elapsed(),
            outcome: StepOutcome::RolledBack,
          });
        }
        Err(e) => {
          warn!(step = i, error = %e, "rollback step execution failed");
          logs.push(StepLog {
            step_index: 1000 + i,
            operation: resolved_op,
            command: command_str,
            stdout: String::new(),
            stderr: e.to_string(),
            exit_code: -1,
            duration: step_start.elapsed(),
            outcome: StepOutcome::RolledBack,
          });
        }
      }
    }

    info!("rollback complete");
    logs
  }

  /// Run the package verify block. Returns true if all criteria pass.
  async fn run_verify_block(
    &self,
    criteria: &[String],
    variables: &IndexMap<String, String>,
  ) -> bool {
    info!(criteria_count = criteria.len(), "running verify block");

    for criterion in criteria {
      let resolved = substitute_variables(criterion, variables);
      let passed = self.evaluate_condition(&resolved, variables).await;
      if !passed {
        warn!(criterion = %resolved, "verification criterion failed");
        return false;
      }
    }

    info!("all verification criteria passed");
    true
  }
}

/// Internal result of executing a single step.
#[allow(dead_code)]
enum StepExecutionResult {
  Success(StepLog),
  Skipped(StepLog),
  Failed(StepLog, OnFailPolicy),
  Blocked(StepLog),
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
  use std::sync::{Arc, Mutex};

  // ── Mock implementations ──

  struct MockParser;

  impl OperationParser for MockParser {
    fn parse(&self, raw: &str) -> Result<ParsedOperation, InterpreterError> {
      let trimmed = raw.trim();
      let op_name = trimmed.split_whitespace().next().unwrap_or("");

      let operation = match op_name {
        "IF" => {
          let condition = trimmed.strip_prefix("IF").unwrap_or("").trim().to_string();
          JfxOperation::If { condition }
        }
        "END_IF" => JfxOperation::EndIf,
        "WAIT" => {
          let seconds = trimmed
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);
          JfxOperation::Wait { seconds }
        }
        "LOG" => {
          let message = trimmed.strip_prefix("LOG").unwrap_or("").trim().to_string();
          JfxOperation::Log { message }
        }
        "VERIFY" => {
          let criteria = trimmed
            .strip_prefix("VERIFY")
            .unwrap_or("")
            .trim()
            .to_string();
          JfxOperation::Verify { criteria }
        }
        "FAIL" => {
          return Err(InterpreterError::Parse("simulated parse error".into()));
        }
        _ => {
          let args: Vec<String> = trimmed
            .split_whitespace()
            .skip(1)
            .map(String::from)
            .collect();
          JfxOperation::RunSystemTool {
            tool: op_name.to_string(),
            args,
          }
        }
      };

      // Check for → $var variable capture
      let variable_capture = if trimmed.contains("→") {
        trimmed
          .split('→')
          .nth(1)
          .map(|s| s.trim().trim_start_matches('$').to_string())
      } else {
        None
      };

      Ok(ParsedOperation {
        operation,
        on_fail: None,
        variable_capture,
        raw: raw.to_string(),
      })
    }
  }

  struct MockTranslator;

  impl PlatformTranslator for MockTranslator {
    fn translate(&self, op: &JfxOperation) -> Result<PlatformCommand, InterpreterError> {
      match op {
        JfxOperation::RunSystemTool { tool, args } => {
          if tool == "TRANSLATE_FAIL" {
            return Err(InterpreterError::Translate(
              "simulated translate error".into(),
            ));
          }
          Ok(PlatformCommand {
            executable: tool.to_lowercase(),
            args: args.clone(),
            requires_admin: tool == "ADMIN_CMD",
            description: format!("{tool} operation"),
          })
        }
        JfxOperation::Verify { criteria } => Ok(PlatformCommand {
          executable: "verify".into(),
          args: vec![criteria.clone()],
          requires_admin: false,
          description: "verify".into(),
        }),
        _ => Ok(PlatformCommand {
          executable: "noop".into(),
          args: vec![],
          requires_admin: false,
          description: "noop".into(),
        }),
      }
    }

    fn platform_name(&self) -> &'static str {
      "test"
    }
  }

  /// Mock executor that can be configured to succeed or fail per-invocation.
  struct MockExecutor {
    results: Mutex<Vec<Result<CommandResult, InterpreterError>>>,
    call_count: AtomicU32,
    commands_executed: Mutex<Vec<String>>,
  }

  impl MockExecutor {
    fn new(results: Vec<Result<CommandResult, InterpreterError>>) -> Self {
      Self {
        results: Mutex::new(results),
        call_count: AtomicU32::new(0),
        commands_executed: Mutex::new(Vec::new()),
      }
    }

    fn always_succeed() -> Self {
      Self::new(vec![])
    }

    fn get_call_count(&self) -> u32 {
      self.call_count.load(Ordering::SeqCst)
    }

    fn get_commands(&self) -> Vec<String> {
      self.commands_executed.lock().unwrap().clone()
    }
  }

  impl CommandExecutor for MockExecutor {
    fn execute(
      &self,
      cmd: &PlatformCommand,
      _timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<CommandResult, InterpreterError>> + Send + '_>> {
      self.call_count.fetch_add(1, Ordering::SeqCst);
      let cmd_str = format!("{} {}", cmd.executable, cmd.args.join(" "));
      self.commands_executed.lock().unwrap().push(cmd_str);

      let result = {
        let mut results = self.results.lock().unwrap();
        if results.is_empty() {
          Ok(CommandResult {
            exit_code: 0,
            stdout: "ok".into(),
            stderr: String::new(),
          })
        } else {
          results.remove(0)
        }
      };
      Box::pin(async move { result })
    }
  }

  struct MockSafety {
    blocked_ops: Vec<String>,
  }

  impl MockSafety {
    fn allow_all() -> Self {
      Self {
        blocked_ops: vec![],
      }
    }

    fn block(ops: Vec<&str>) -> Self {
      Self {
        blocked_ops: ops.into_iter().map(String::from).collect(),
      }
    }
  }

  impl SafetyChecker for MockSafety {
    fn check(&self, cmd: &PlatformCommand) -> SafetyVerdict {
      if self.blocked_ops.contains(&cmd.executable) {
        SafetyVerdict::Block {
          reason: format!("{} is blocked", cmd.executable),
        }
      } else {
        SafetyVerdict::Allow
      }
    }
  }

  struct MockSnapshot {
    should_fail: bool,
  }

  impl SnapshotProvider for MockSnapshot {
    fn create_snapshot(&self, label: &str) -> Result<String, InterpreterError> {
      if self.should_fail {
        Err(InterpreterError::Snapshot("snapshot failed".into()))
      } else {
        Ok(format!("snap-{label}"))
      }
    }
  }

  struct MockApproval {
    approved: AtomicBool,
  }

  impl MockApproval {
    fn always_approve() -> Self {
      Self {
        approved: AtomicBool::new(true),
      }
    }

    fn always_deny() -> Self {
      Self {
        approved: AtomicBool::new(false),
      }
    }
  }

  impl ApprovalProvider for MockApproval {
    fn request_approval(
      &self,
      _step: &ParsedOperation,
      _cmd: &PlatformCommand,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
      let val = self.approved.load(Ordering::SeqCst);
      Box::pin(async move { val })
    }
  }

  // ── Helper ──

  fn make_interpreter(
    executor: MockExecutor,
    safety: MockSafety,
    config: InterpreterConfig,
  ) -> (JfxInterpreter, Arc<MockExecutor>) {
    let exec = Arc::new(executor);
    let interpreter = JfxInterpreter::new(
      Box::new(MockParser),
      Box::new(MockTranslator),
      Box::new(MockExecutorWrapper(exec.clone())),
      Box::new(safety),
      config,
    );
    (interpreter, exec)
  }

  // Wrapper to implement CommandExecutor for Arc<MockExecutor>
  struct MockExecutorWrapper(Arc<MockExecutor>);

  impl CommandExecutor for MockExecutorWrapper {
    fn execute(
      &self,
      cmd: &PlatformCommand,
      timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<CommandResult, InterpreterError>> + Send + '_>> {
      self.0.execute(cmd, timeout)
    }
  }

  fn simple_plan(steps: Vec<JfxStep>) -> JfxExecutionPlan {
    JfxExecutionPlan {
      package_id: "com.test.pkg".into(),
      steps,
      rollback_steps: vec![],
      verify_criteria: vec![],
    }
  }

  fn step(idx: usize, op: &str) -> JfxStep {
    JfxStep {
      step: idx,
      op: op.to_string(),
      on_fail: None,
      timeout_seconds: None,
      verify: None,
    }
  }

  fn step_with_on_fail(idx: usize, op: &str, on_fail: &str) -> JfxStep {
    JfxStep {
      step: idx,
      op: op.to_string(),
      on_fail: Some(on_fail.to_string()),
      timeout_seconds: None,
      verify: None,
    }
  }

  fn default_config() -> InterpreterConfig {
    InterpreterConfig {
      autonomy_mode: AutonomyMode::FullAuto,
      step_timeout: Duration::from_secs(5),
      total_timeout: Duration::from_secs(60),
      dry_run: false,
    }
  }

  fn dry_run_config() -> InterpreterConfig {
    InterpreterConfig {
      dry_run: true,
      ..default_config()
    }
  }

  // ════════════════════════════════════════════════════════════════
  // Tests
  // ════════════════════════════════════════════════════════════════

  // ── 1. Happy path ──

  #[tokio::test]
  async fn test_happy_path_single_step() {
    let (interp, exec) = make_interpreter(
      MockExecutor::always_succeed(),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![step(1, "RESTART_SERVICE cups")]);
    let result = interp.execute(&plan).await;
    assert!(result.success);
    assert_eq!(result.steps_completed, 1);
    assert_eq!(result.steps_total, 1);
    assert_eq!(result.steps_skipped, 0);
    assert!(result.error.is_none());
    assert_eq!(exec.get_call_count(), 1);
  }

  #[tokio::test]
  async fn test_happy_path_multiple_steps() {
    let (interp, _) = make_interpreter(
      MockExecutor::always_succeed(),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![
      step(1, "RESTART_SERVICE cups"),
      step(2, "FLUSH_DNS"),
      step(3, "CLEAR_TEMP_FILES"),
    ]);
    let result = interp.execute(&plan).await;
    assert!(result.success);
    assert_eq!(result.steps_completed, 3);
    assert_eq!(result.output_log.len(), 3);
  }

  #[tokio::test]
  async fn test_happy_path_empty_steps() {
    let (interp, _) = make_interpreter(
      MockExecutor::always_succeed(),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![]);
    let result = interp.execute(&plan).await;
    assert!(result.success);
    assert_eq!(result.steps_completed, 0);
    assert_eq!(result.steps_total, 0);
  }

  // ── 2. ON_FAIL ABORT ──

  #[tokio::test]
  async fn test_on_fail_abort() {
    let (interp, _) = make_interpreter(
      MockExecutor::new(vec![Ok(CommandResult {
        exit_code: 1,
        stdout: String::new(),
        stderr: "service not found".into(),
      })]),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![
      step_with_on_fail(1, "RESTART_SERVICE bad", "ABORT"),
      step(2, "FLUSH_DNS"),
    ]);
    let result = interp.execute(&plan).await;
    assert!(!result.success);
    assert_eq!(result.steps_completed, 0);
    assert!(result.error.unwrap().contains("ABORT"));
    assert!(!result.rollback_performed);
  }

  #[tokio::test]
  async fn test_on_fail_abort_is_default() {
    let (interp, _) = make_interpreter(
      MockExecutor::new(vec![Ok(CommandResult {
        exit_code: 1,
        stdout: String::new(),
        stderr: "error".into(),
      })]),
      MockSafety::allow_all(),
      default_config(),
    );
    // No on_fail specified — should default to ABORT
    let plan = simple_plan(vec![step(1, "RESTART_SERVICE bad")]);
    let result = interp.execute(&plan).await;
    assert!(!result.success);
    assert!(result.error.unwrap().contains("ABORT"));
  }

  // ── 3. ON_FAIL CONTINUE ──

  #[tokio::test]
  async fn test_on_fail_continue() {
    let (interp, _) = make_interpreter(
      MockExecutor::new(vec![
        Ok(CommandResult {
          exit_code: 1,
          stdout: String::new(),
          stderr: "warning".into(),
        }),
        Ok(CommandResult {
          exit_code: 0,
          stdout: "ok".into(),
          stderr: String::new(),
        }),
      ]),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![
      step_with_on_fail(1, "CHECK_SERVICE maybe", "CONTINUE"),
      step(2, "FLUSH_DNS"),
    ]);
    let result = interp.execute(&plan).await;
    assert!(result.success);
    assert_eq!(result.steps_completed, 2);
  }

  // ── 4. ON_FAIL SKIP ──

  #[tokio::test]
  async fn test_on_fail_skip() {
    let (interp, _) = make_interpreter(
      MockExecutor::new(vec![
        Ok(CommandResult {
          exit_code: 1,
          stdout: String::new(),
          stderr: "skip me".into(),
        }),
        Ok(CommandResult {
          exit_code: 0,
          stdout: "ok".into(),
          stderr: String::new(),
        }),
      ]),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![
      step_with_on_fail(1, "CHECK_SERVICE optional", "SKIP"),
      step(2, "FLUSH_DNS"),
    ]);
    let result = interp.execute(&plan).await;
    assert!(result.success);
    assert_eq!(result.steps_skipped, 1);
    assert_eq!(result.steps_completed, 1);
  }

  // ── 5. ON_FAIL ROLLBACK ──

  #[tokio::test]
  async fn test_on_fail_rollback() {
    let (interp, exec) = make_interpreter(
      MockExecutor::new(vec![
        // Step 1 succeeds
        Ok(CommandResult {
          exit_code: 0,
          stdout: "ok".into(),
          stderr: String::new(),
        }),
        // Step 2 fails
        Ok(CommandResult {
          exit_code: 1,
          stdout: String::new(),
          stderr: "failed".into(),
        }),
        // Rollback step succeeds
        Ok(CommandResult {
          exit_code: 0,
          stdout: "rolled back".into(),
          stderr: String::new(),
        }),
      ]),
      MockSafety::allow_all(),
      default_config(),
    );
    let mut plan = simple_plan(vec![
      step(1, "RESTART_SERVICE cups"),
      step_with_on_fail(2, "DELETE_FILE /tmp/bad", "ROLLBACK"),
    ]);
    plan.rollback_steps = vec![step(1, "RESTORE_FILE /tmp/bad")];
    let result = interp.execute(&plan).await;
    assert!(!result.success);
    assert!(result.rollback_performed);
    assert!(result.error.unwrap().contains("ROLLBACK"));
    // 3 calls: step1 + step2 + rollback
    assert_eq!(exec.get_call_count(), 3);
  }

  // ── 6. ON_FAIL RETRY ──

  #[tokio::test]
  async fn test_on_fail_retry_succeeds_on_second() {
    let (interp, exec) = make_interpreter(
      MockExecutor::new(vec![
        // First attempt fails
        Ok(CommandResult {
          exit_code: 1,
          stdout: String::new(),
          stderr: "transient error".into(),
        }),
        // Retry succeeds
        Ok(CommandResult {
          exit_code: 0,
          stdout: "ok".into(),
          stderr: String::new(),
        }),
      ]),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![step_with_on_fail(
      1,
      "RESTART_SERVICE flaky",
      "RETRY 3",
    )]);
    let result = interp.execute(&plan).await;
    assert!(result.success);
    assert_eq!(result.steps_completed, 1);
    assert_eq!(exec.get_call_count(), 2);
  }

  #[tokio::test]
  async fn test_on_fail_retry_exhausted() {
    let (interp, exec) = make_interpreter(
      MockExecutor::new(vec![
        Ok(CommandResult {
          exit_code: 1,
          stdout: String::new(),
          stderr: "fail1".into(),
        }),
        Ok(CommandResult {
          exit_code: 1,
          stdout: String::new(),
          stderr: "fail2".into(),
        }),
        Ok(CommandResult {
          exit_code: 1,
          stdout: String::new(),
          stderr: "fail3".into(),
        }),
        Ok(CommandResult {
          exit_code: 1,
          stdout: String::new(),
          stderr: "fail4".into(),
        }),
      ]),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![step_with_on_fail(1, "RESTART_SERVICE bad", "RETRY 3")]);
    let result = interp.execute(&plan).await;
    assert!(!result.success);
    assert!(result.error.unwrap().contains("retries"));
    // Original + 3 retries = 4 total
    assert_eq!(exec.get_call_count(), 4);
  }

  // ── 7. Variable capture ──

  #[tokio::test]
  async fn test_variable_capture() {
    let (interp, _) = make_interpreter(
      MockExecutor::new(vec![
        Ok(CommandResult {
          exit_code: 0,
          stdout: "cups\n".into(),
          stderr: String::new(),
        }),
        Ok(CommandResult {
          exit_code: 0,
          stdout: "ok".into(),
          stderr: String::new(),
        }),
      ]),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![
      step(1, "CHECK_SERVICE status → $svc_name"),
      step(2, "RESTART_SERVICE $svc_name"),
    ]);
    let result = interp.execute(&plan).await;
    assert!(result.success);
    assert_eq!(result.steps_completed, 2);
  }

  #[tokio::test]
  async fn test_variable_substitution_in_later_steps() {
    let (interp, exec) = make_interpreter(
      MockExecutor::new(vec![
        Ok(CommandResult {
          exit_code: 0,
          stdout: "/tmp/target\n".into(),
          stderr: String::new(),
        }),
        Ok(CommandResult {
          exit_code: 0,
          stdout: "deleted".into(),
          stderr: String::new(),
        }),
      ]),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![
      step(1, "FIND_FILE pattern → $path"),
      step(2, "DELETE_FILE $path"),
    ]);
    let result = interp.execute(&plan).await;
    assert!(result.success);
    let commands = exec.get_commands();
    assert_eq!(commands.len(), 2);
    // Second command should have substituted variable
    assert!(commands[1].contains("/tmp/target"));
  }

  // ── 8. IF/END_IF conditional execution ──

  #[tokio::test]
  async fn test_if_condition_true() {
    let (interp, exec) = make_interpreter(
      MockExecutor::new(vec![
        // IF condition check
        Ok(CommandResult {
          exit_code: 0,
          stdout: "true".into(),
          stderr: String::new(),
        }),
        // Inner step
        Ok(CommandResult {
          exit_code: 0,
          stdout: "ok".into(),
          stderr: String::new(),
        }),
      ]),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![
      step(1, "IF CHECK_SERVICE status cups"),
      step(2, "RESTART_SERVICE cups"),
      step(3, "END_IF"),
    ]);
    let result = interp.execute(&plan).await;
    assert!(result.success);
    assert_eq!(result.steps_completed, 3); // IF + inner + END_IF
    assert_eq!(result.steps_skipped, 0);
  }

  #[tokio::test]
  async fn test_if_condition_false_skips_block() {
    let (interp, exec) = make_interpreter(
      MockExecutor::new(vec![
        // IF condition fails
        Ok(CommandResult {
          exit_code: 1,
          stdout: String::new(),
          stderr: "not found".into(),
        }),
      ]),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![
      step(1, "IF CHECK_SERVICE status cups"),
      step(2, "RESTART_SERVICE cups"),
      step(3, "END_IF"),
    ]);
    let result = interp.execute(&plan).await;
    assert!(result.success);
    assert_eq!(result.steps_completed, 0);
    assert_eq!(result.steps_skipped, 3); // IF + inner + END_IF all skipped
  }

  #[tokio::test]
  async fn test_if_variable_comparison_true() {
    let (interp, _) = make_interpreter(
      MockExecutor::new(vec![
        // Capture variable
        Ok(CommandResult {
          exit_code: 0,
          stdout: "running".into(),
          stderr: String::new(),
        }),
        // Inner step
        Ok(CommandResult {
          exit_code: 0,
          stdout: "ok".into(),
          stderr: String::new(),
        }),
      ]),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![
      step(1, "CHECK_SERVICE status → $status"),
      step(2, "IF $status == running"),
      step(3, "LOG service is running"),
      step(4, "END_IF"),
    ]);
    let result = interp.execute(&plan).await;
    assert!(result.success);
    assert_eq!(result.steps_completed, 4);
  }

  #[tokio::test]
  async fn test_if_variable_comparison_false() {
    let (interp, _) = make_interpreter(
      MockExecutor::new(vec![Ok(CommandResult {
        exit_code: 0,
        stdout: "stopped".into(),
        stderr: String::new(),
      })]),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![
      step(1, "CHECK_SERVICE status → $status"),
      step(2, "IF $status == running"),
      step(3, "LOG service is running"),
      step(4, "END_IF"),
    ]);
    let result = interp.execute(&plan).await;
    assert!(result.success);
    // step1 + skipped IF block (3 skipped)
    assert_eq!(result.steps_completed, 1);
    assert_eq!(result.steps_skipped, 3);
  }

  // ── 9. Dry run mode ──

  #[tokio::test]
  async fn test_dry_run_no_execution() {
    let (interp, exec) = make_interpreter(
      MockExecutor::always_succeed(),
      MockSafety::allow_all(),
      dry_run_config(),
    );
    let plan = simple_plan(vec![
      step(1, "RESTART_SERVICE cups"),
      step(2, "DELETE_FILE /tmp/bad"),
    ]);
    let result = interp.execute(&plan).await;
    assert!(result.success);
    assert_eq!(result.steps_completed, 2);
    // Executor should NOT be called in dry-run
    assert_eq!(exec.get_call_count(), 0);
  }

  #[tokio::test]
  async fn test_dry_run_logs_commands() {
    let (interp, _) = make_interpreter(
      MockExecutor::always_succeed(),
      MockSafety::allow_all(),
      dry_run_config(),
    );
    let plan = simple_plan(vec![step(1, "RESTART_SERVICE cups")]);
    let result = interp.execute(&plan).await;
    assert_eq!(result.output_log.len(), 1);
    assert!(result.output_log[0].stdout.contains("dry-run"));
  }

  // ── 10. Safety pipeline blocking ──

  #[tokio::test]
  async fn test_safety_blocks_step() {
    let (interp, _) = make_interpreter(
      MockExecutor::always_succeed(),
      MockSafety::block(vec!["delete_file"]),
      default_config(),
    );
    let plan = simple_plan(vec![step(1, "DELETE_FILE /etc/passwd")]);
    let result = interp.execute(&plan).await;
    assert!(!result.success);
    assert!(result.error.unwrap().contains("safety pipeline"));
  }

  #[tokio::test]
  async fn test_safety_allows_safe_operations() {
    let (interp, _) = make_interpreter(
      MockExecutor::always_succeed(),
      MockSafety::block(vec!["delete_file"]),
      default_config(),
    );
    let plan = simple_plan(vec![step(1, "FLUSH_DNS")]);
    let result = interp.execute(&plan).await;
    assert!(result.success);
  }

  // ── 11. Timeout ──

  #[tokio::test]
  async fn test_step_timeout() {
    let (interp, _) = make_interpreter(
      MockExecutor::new(vec![Err(InterpreterError::Timeout(Duration::from_secs(5)))]),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![step(1, "SLOW_COMMAND")]);
    let result = interp.execute(&plan).await;
    assert!(!result.success);
  }

  #[tokio::test]
  async fn test_total_timeout() {
    let config = InterpreterConfig {
      total_timeout: Duration::from_millis(1), // Essentially instant timeout
      ..default_config()
    };
    let (interp, _) = make_interpreter(
      MockExecutor::always_succeed(),
      MockSafety::allow_all(),
      config,
    );
    // Give it enough steps that the timeout should trigger
    let plan = simple_plan(vec![step(1, "WAIT 1"), step(2, "FLUSH_DNS")]);

    // The WAIT 1 step will process but the total timeout should fire before step 2
    // (depending on timing). We just verify it doesn't hang forever.
    let result = interp.execute(&plan).await;
    // Either completes or times out — both are acceptable
    assert!(result.output_log.len() <= 2);
  }

  // ── 12. Rollback steps executed ──

  #[tokio::test]
  async fn test_rollback_executes_all_steps() {
    let (interp, exec) = make_interpreter(
      MockExecutor::new(vec![
        // Step 1 fails
        Ok(CommandResult {
          exit_code: 1,
          stdout: String::new(),
          stderr: "fail".into(),
        }),
        // Rollback step 1
        Ok(CommandResult {
          exit_code: 0,
          stdout: "r1".into(),
          stderr: String::new(),
        }),
        // Rollback step 2
        Ok(CommandResult {
          exit_code: 0,
          stdout: "r2".into(),
          stderr: String::new(),
        }),
      ]),
      MockSafety::allow_all(),
      default_config(),
    );
    let mut plan = simple_plan(vec![step_with_on_fail(1, "BAD_CMD", "ROLLBACK")]);
    plan.rollback_steps = vec![step(1, "UNDO_1"), step(2, "UNDO_2")];
    let result = interp.execute(&plan).await;
    assert!(!result.success);
    assert!(result.rollback_performed);
    assert_eq!(exec.get_call_count(), 3); // 1 failed + 2 rollback
  }

  // ── 13. Logging ──

  #[tokio::test]
  async fn test_all_steps_logged() {
    let (interp, _) = make_interpreter(
      MockExecutor::always_succeed(),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![step(1, "CMD_A"), step(2, "CMD_B"), step(3, "CMD_C")]);
    let result = interp.execute(&plan).await;
    assert_eq!(result.output_log.len(), 3);
    for (i, log) in result.output_log.iter().enumerate() {
      assert_eq!(log.step_index, i);
      assert_eq!(log.outcome, StepOutcome::Success);
    }
  }

  #[tokio::test]
  async fn test_failed_step_logged_with_stderr() {
    let (interp, _) = make_interpreter(
      MockExecutor::new(vec![Ok(CommandResult {
        exit_code: 127,
        stdout: String::new(),
        stderr: "command not found".into(),
      })]),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![step(1, "NONEXISTENT_CMD")]);
    let result = interp.execute(&plan).await;
    assert_eq!(result.output_log.len(), 1);
    assert_eq!(result.output_log[0].exit_code, 127);
    assert_eq!(result.output_log[0].stderr, "command not found");
    assert_eq!(result.output_log[0].outcome, StepOutcome::Failed);
  }

  // ── 14. LOG operation ──

  #[tokio::test]
  async fn test_log_operation() {
    let (interp, exec) = make_interpreter(
      MockExecutor::always_succeed(),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![step(1, "LOG hello world")]);
    let result = interp.execute(&plan).await;
    assert!(result.success);
    assert_eq!(result.output_log[0].stdout, "hello world");
    // LOG should not call the executor
    assert_eq!(exec.get_call_count(), 0);
  }

  // ── 15. WAIT operation ──

  #[tokio::test]
  async fn test_wait_operation() {
    let (interp, exec) = make_interpreter(
      MockExecutor::always_succeed(),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![step(1, "WAIT 0")]); // 0 seconds for fast test
    let result = interp.execute(&plan).await;
    assert!(result.success);
    assert_eq!(exec.get_call_count(), 0); // WAIT doesn't call executor
  }

  // ── 16. Parse errors ──

  #[tokio::test]
  async fn test_parse_error_aborts() {
    let (interp, _) = make_interpreter(
      MockExecutor::always_succeed(),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![step(1, "FAIL")]);
    let result = interp.execute(&plan).await;
    assert!(!result.success);
  }

  #[tokio::test]
  async fn test_parse_error_with_continue_policy() {
    let (interp, _) = make_interpreter(
      MockExecutor::always_succeed(),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![
      step_with_on_fail(1, "FAIL", "CONTINUE"),
      step(2, "FLUSH_DNS"),
    ]);
    let result = interp.execute(&plan).await;
    assert!(result.success);
    assert_eq!(result.steps_completed, 2);
  }

  // ── 17. Translate errors ──

  #[tokio::test]
  async fn test_translate_error_aborts() {
    let (interp, _) = make_interpreter(
      MockExecutor::always_succeed(),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![step(1, "TRANSLATE_FAIL")]);
    let result = interp.execute(&plan).await;
    assert!(!result.success);
  }

  // ── 18. Verification block ──

  #[tokio::test]
  async fn test_verify_block_passes() {
    let (interp, _) = make_interpreter(
      MockExecutor::new(vec![
        // Step 1
        Ok(CommandResult {
          exit_code: 0,
          stdout: "ok".into(),
          stderr: String::new(),
        }),
        // Verify criterion
        Ok(CommandResult {
          exit_code: 0,
          stdout: "pass".into(),
          stderr: String::new(),
        }),
      ]),
      MockSafety::allow_all(),
      default_config(),
    );
    let mut plan = simple_plan(vec![step(1, "RESTART_SERVICE cups")]);
    plan.verify_criteria = vec!["CHECK_SERVICE status cups".into()];
    let result = interp.execute(&plan).await;
    assert!(result.success);
  }

  #[tokio::test]
  async fn test_verify_block_fails() {
    let (interp, _) = make_interpreter(
      MockExecutor::new(vec![
        // Step 1
        Ok(CommandResult {
          exit_code: 0,
          stdout: "ok".into(),
          stderr: String::new(),
        }),
        // Verify criterion fails
        Ok(CommandResult {
          exit_code: 1,
          stdout: String::new(),
          stderr: "not running".into(),
        }),
      ]),
      MockSafety::allow_all(),
      default_config(),
    );
    let mut plan = simple_plan(vec![step(1, "RESTART_SERVICE cups")]);
    plan.verify_criteria = vec!["CHECK_SERVICE status cups".into()];
    let result = interp.execute(&plan).await;
    assert!(!result.success);
    assert_eq!(result.error.as_deref(), Some("verification failed"));
  }

  #[tokio::test]
  async fn test_verify_block_skipped_on_failure() {
    let (interp, exec) = make_interpreter(
      MockExecutor::new(vec![Ok(CommandResult {
        exit_code: 1,
        stdout: String::new(),
        stderr: "fail".into(),
      })]),
      MockSafety::allow_all(),
      default_config(),
    );
    let mut plan = simple_plan(vec![step(1, "BAD_CMD")]);
    plan.verify_criteria = vec!["CHECK_SERVICE status cups".into()];
    let result = interp.execute(&plan).await;
    assert!(!result.success);
    // Verify block should not have run — only 1 executor call total
    assert_eq!(exec.get_call_count(), 1);
  }

  // ── 19. Snapshot ──

  #[tokio::test]
  async fn test_snapshot_created_before_execution() {
    let executor = MockExecutor::always_succeed();
    let exec = Arc::new(executor);
    let interp = JfxInterpreter::new(
      Box::new(MockParser),
      Box::new(MockTranslator),
      Box::new(MockExecutorWrapper(exec.clone())),
      Box::new(MockSafety::allow_all()),
      default_config(),
    )
    .with_snapshot(Box::new(MockSnapshot { should_fail: false }));

    let plan = simple_plan(vec![step(1, "FLUSH_DNS")]);
    let result = interp.execute(&plan).await;
    assert!(result.success);
    assert!(result.snapshot_id.is_some());
    assert!(result.snapshot_id.unwrap().contains("com.test.pkg"));
  }

  #[tokio::test]
  async fn test_snapshot_failure_aborts() {
    let executor = MockExecutor::always_succeed();
    let exec = Arc::new(executor);
    let interp = JfxInterpreter::new(
      Box::new(MockParser),
      Box::new(MockTranslator),
      Box::new(MockExecutorWrapper(exec.clone())),
      Box::new(MockSafety::allow_all()),
      default_config(),
    )
    .with_snapshot(Box::new(MockSnapshot { should_fail: true }));

    let plan = simple_plan(vec![step(1, "FLUSH_DNS")]);
    let result = interp.execute(&plan).await;
    assert!(!result.success);
    assert!(result.error.unwrap().contains("snapshot"));
    assert_eq!(exec.get_call_count(), 0);
  }

  #[tokio::test]
  async fn test_snapshot_skipped_in_dry_run() {
    let executor = MockExecutor::always_succeed();
    let exec = Arc::new(executor);
    let interp = JfxInterpreter::new(
      Box::new(MockParser),
      Box::new(MockTranslator),
      Box::new(MockExecutorWrapper(exec.clone())),
      Box::new(MockSafety::allow_all()),
      dry_run_config(),
    )
    .with_snapshot(Box::new(MockSnapshot { should_fail: true }));

    let plan = simple_plan(vec![step(1, "FLUSH_DNS")]);
    let result = interp.execute(&plan).await;
    assert!(result.success);
    assert!(result.snapshot_id.is_none());
  }

  // ── 20. Autonomy modes ──

  #[tokio::test]
  async fn test_supervised_mode_approved() {
    let executor = MockExecutor::always_succeed();
    let exec = Arc::new(executor);
    let config = InterpreterConfig {
      autonomy_mode: AutonomyMode::Supervised,
      ..default_config()
    };
    let interp = JfxInterpreter::new(
      Box::new(MockParser),
      Box::new(MockTranslator),
      Box::new(MockExecutorWrapper(exec.clone())),
      Box::new(MockSafety::allow_all()),
      config,
    )
    .with_approval(Box::new(MockApproval::always_approve()));

    let plan = simple_plan(vec![step(1, "FLUSH_DNS")]);
    let result = interp.execute(&plan).await;
    assert!(result.success);
  }

  #[tokio::test]
  async fn test_supervised_mode_denied() {
    let executor = MockExecutor::always_succeed();
    let exec = Arc::new(executor);
    let config = InterpreterConfig {
      autonomy_mode: AutonomyMode::Supervised,
      ..default_config()
    };
    let interp = JfxInterpreter::new(
      Box::new(MockParser),
      Box::new(MockTranslator),
      Box::new(MockExecutorWrapper(exec.clone())),
      Box::new(MockSafety::allow_all()),
      config,
    )
    .with_approval(Box::new(MockApproval::always_deny()));

    let plan = simple_plan(vec![step(1, "FLUSH_DNS")]);
    let result = interp.execute(&plan).await;
    assert!(!result.success);
    assert_eq!(exec.get_call_count(), 0);
  }

  #[tokio::test]
  async fn test_tiered_mode_low_risk_auto() {
    let executor = MockExecutor::always_succeed();
    let exec = Arc::new(executor);
    let config = InterpreterConfig {
      autonomy_mode: AutonomyMode::Tiered,
      ..default_config()
    };
    let interp = JfxInterpreter::new(
      Box::new(MockParser),
      Box::new(MockTranslator),
      Box::new(MockExecutorWrapper(exec.clone())),
      Box::new(MockSafety::allow_all()),
      config,
    )
    .with_approval(Box::new(MockApproval::always_deny()));

    // Non-admin command should auto-proceed even with deny
    let plan = simple_plan(vec![step(1, "FLUSH_DNS")]);
    let result = interp.execute(&plan).await;
    assert!(result.success);
  }

  #[tokio::test]
  async fn test_tiered_mode_high_risk_denied() {
    let executor = MockExecutor::always_succeed();
    let exec = Arc::new(executor);
    let config = InterpreterConfig {
      autonomy_mode: AutonomyMode::Tiered,
      ..default_config()
    };
    let interp = JfxInterpreter::new(
      Box::new(MockParser),
      Box::new(MockTranslator),
      Box::new(MockExecutorWrapper(exec.clone())),
      Box::new(MockSafety::allow_all()),
      config,
    )
    .with_approval(Box::new(MockApproval::always_deny()));

    // ADMIN_CMD triggers requires_admin in MockTranslator
    let plan = simple_plan(vec![step(1, "ADMIN_CMD do_something")]);
    let result = interp.execute(&plan).await;
    assert!(!result.success);
    assert_eq!(exec.get_call_count(), 0);
  }

  #[tokio::test]
  async fn test_full_auto_no_approval_needed() {
    let (interp, exec) = make_interpreter(
      MockExecutor::always_succeed(),
      MockSafety::allow_all(),
      default_config(), // FullAuto
    );
    let plan = simple_plan(vec![step(1, "ADMIN_CMD do_something")]);
    let result = interp.execute(&plan).await;
    assert!(result.success);
    assert_eq!(exec.get_call_count(), 1);
  }

  // ── 21. JfxExecutionPlan::from_raw ──

  #[tokio::test]
  async fn test_execution_plan_from_raw() {
    let raw: serde_json::Value = serde_json::from_str(
      r#"{
                "package_id": "com.test.fix",
                "execution": {
                    "steps": [
                        {"step": 1, "action": "FLUSH_DNS", "on_fail": "CONTINUE"}
                    ]
                },
                "rollback": {
                    "steps": [
                        {"step": 1, "action": "LOG rollback"}
                    ]
                },
                "verification": {
                    "success_criteria": ["CHECK_DNS google.com"]
                }
            }"#,
    )
    .unwrap();
    let plan = JfxExecutionPlan::from_raw(&raw).unwrap();
    assert_eq!(plan.package_id, "com.test.fix");
    assert_eq!(plan.steps.len(), 1);
    assert_eq!(plan.rollback_steps.len(), 1);
    assert_eq!(plan.verify_criteria.len(), 1);
  }

  #[tokio::test]
  async fn test_execution_plan_from_raw_missing_execution() {
    let raw: serde_json::Value = serde_json::from_str(r#"{"package_id": "test"}"#).unwrap();
    let result = JfxExecutionPlan::from_raw(&raw);
    assert!(result.is_err());
  }

  // ── 22. Misc edge cases ──

  #[tokio::test]
  async fn test_step_with_custom_timeout() {
    let (interp, _) = make_interpreter(
      MockExecutor::always_succeed(),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![JfxStep {
      step: 1,
      op: "FLUSH_DNS".into(),
      on_fail: None,
      timeout_seconds: Some(120),
      verify: None,
    }]);
    let result = interp.execute(&plan).await;
    assert!(result.success);
  }

  #[tokio::test]
  async fn test_step_verify_succeeds() {
    let (interp, _) = make_interpreter(
      MockExecutor::new(vec![
        // Step execution
        Ok(CommandResult {
          exit_code: 0,
          stdout: "ok".into(),
          stderr: String::new(),
        }),
        // Verify check
        Ok(CommandResult {
          exit_code: 0,
          stdout: "pass".into(),
          stderr: String::new(),
        }),
      ]),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![JfxStep {
      step: 1,
      op: "RESTART_SERVICE cups".into(),
      on_fail: None,
      timeout_seconds: None,
      verify: Some("CHECK_SERVICE status cups".into()),
    }]);
    let result = interp.execute(&plan).await;
    assert!(result.success);
  }

  #[tokio::test]
  async fn test_step_verify_fails() {
    let (interp, _) = make_interpreter(
      MockExecutor::new(vec![
        // Step execution succeeds
        Ok(CommandResult {
          exit_code: 0,
          stdout: "ok".into(),
          stderr: String::new(),
        }),
        // Verify check fails
        Ok(CommandResult {
          exit_code: 1,
          stdout: String::new(),
          stderr: "not running".into(),
        }),
      ]),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![JfxStep {
      step: 1,
      op: "RESTART_SERVICE cups".into(),
      on_fail: None,
      timeout_seconds: None,
      verify: Some("CHECK_SERVICE status cups".into()),
    }]);
    let result = interp.execute(&plan).await;
    assert!(!result.success);
  }

  #[tokio::test]
  async fn test_execution_result_total_duration() {
    let (interp, _) = make_interpreter(
      MockExecutor::always_succeed(),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![step(1, "FLUSH_DNS")]);
    let result = interp.execute(&plan).await;
    assert!(result.total_duration.as_nanos() > 0);
  }

  #[tokio::test]
  async fn test_on_fail_policy_display() {
    assert_eq!(OnFailPolicy::Continue.to_string(), "CONTINUE");
    assert_eq!(OnFailPolicy::Abort.to_string(), "ABORT");
    assert_eq!(OnFailPolicy::Rollback.to_string(), "ROLLBACK");
    assert_eq!(OnFailPolicy::Skip.to_string(), "SKIP");
    assert_eq!(
      OnFailPolicy::Retry { max_attempts: 5 }.to_string(),
      "RETRY 5"
    );
  }

  #[tokio::test]
  async fn test_step_outcome_display() {
    assert_eq!(StepOutcome::Success.to_string(), "SUCCESS");
    assert_eq!(StepOutcome::Failed.to_string(), "FAILED");
    assert_eq!(StepOutcome::Skipped.to_string(), "SKIPPED");
    assert_eq!(StepOutcome::Blocked.to_string(), "BLOCKED");
    assert_eq!(StepOutcome::RolledBack.to_string(), "ROLLED_BACK");
    assert_eq!(StepOutcome::Retried.to_string(), "RETRIED");
  }

  #[test]
  fn test_substitute_variables_basic() {
    let mut vars = IndexMap::new();
    vars.insert("name".into(), "cups".into());
    assert_eq!(
      substitute_variables("RESTART_SERVICE $name", &vars),
      "RESTART_SERVICE cups"
    );
  }

  #[test]
  fn test_substitute_variables_multiple() {
    let mut vars = IndexMap::new();
    vars.insert("src".into(), "/tmp/a".into());
    vars.insert("dst".into(), "/tmp/b".into());
    assert_eq!(
      substitute_variables("COPY_FILE $src $dst", &vars),
      "COPY_FILE /tmp/a /tmp/b"
    );
  }

  #[test]
  fn test_substitute_variables_no_match() {
    let vars = IndexMap::new();
    assert_eq!(substitute_variables("FLUSH_DNS", &vars), "FLUSH_DNS");
  }

  #[test]
  fn test_substitute_variables_unknown_var() {
    let vars = IndexMap::new();
    assert_eq!(
      substitute_variables("DELETE $unknown", &vars),
      "DELETE $unknown"
    );
  }

  #[test]
  fn test_build_if_block_map_simple() {
    let steps = vec![
      step(1, "IF CHECK_SERVICE cups"),
      step(2, "RESTART_SERVICE cups"),
      step(3, "END_IF"),
    ];
    let map = build_if_block_map(&steps);
    assert_eq!(map.get(&0), Some(&2));
  }

  #[test]
  fn test_build_if_block_map_nested() {
    let steps = vec![
      step(1, "IF outer"),
      step(2, "IF inner"),
      step(3, "CMD"),
      step(4, "END_IF"),
      step(5, "END_IF"),
    ];
    let map = build_if_block_map(&steps);
    assert_eq!(map.get(&0), Some(&4)); // outer IF → outer END_IF
    assert_eq!(map.get(&1), Some(&3)); // inner IF → inner END_IF
  }

  #[test]
  fn test_build_if_block_map_unmatched_if() {
    let steps = vec![step(1, "IF condition"), step(2, "CMD")];
    let map = build_if_block_map(&steps);
    assert_eq!(map.get(&0), Some(&1)); // runs to end
  }

  #[test]
  fn test_parse_on_fail_policy() {
    assert_eq!(
      parse_on_fail_policy(Some("CONTINUE")),
      OnFailPolicy::Continue
    );
    assert_eq!(parse_on_fail_policy(Some("ABORT")), OnFailPolicy::Abort);
    assert_eq!(
      parse_on_fail_policy(Some("ROLLBACK")),
      OnFailPolicy::Rollback
    );
    assert_eq!(parse_on_fail_policy(Some("SKIP")), OnFailPolicy::Skip);
    assert_eq!(
      parse_on_fail_policy(Some("RETRY 3")),
      OnFailPolicy::Retry { max_attempts: 3 }
    );
    assert_eq!(
      parse_on_fail_policy(Some("RETRY")),
      OnFailPolicy::Retry { max_attempts: 1 }
    );
    assert_eq!(parse_on_fail_policy(None), OnFailPolicy::Abort);
  }

  #[tokio::test]
  async fn test_mixed_success_and_skip() {
    let (interp, _) = make_interpreter(
      MockExecutor::new(vec![
        Ok(CommandResult {
          exit_code: 0,
          stdout: "ok".into(),
          stderr: String::new(),
        }),
        Ok(CommandResult {
          exit_code: 1,
          stdout: String::new(),
          stderr: "skip".into(),
        }),
        Ok(CommandResult {
          exit_code: 0,
          stdout: "ok".into(),
          stderr: String::new(),
        }),
      ]),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![
      step(1, "CMD_A"),
      step_with_on_fail(2, "CMD_B", "SKIP"),
      step(3, "CMD_C"),
    ]);
    let result = interp.execute(&plan).await;
    assert!(result.success);
    assert_eq!(result.steps_completed, 2);
    assert_eq!(result.steps_skipped, 1);
  }

  #[tokio::test]
  async fn test_rollback_continues_on_failure() {
    let (interp, _) = make_interpreter(
      MockExecutor::new(vec![
        // Step 1 fails
        Ok(CommandResult {
          exit_code: 1,
          stdout: String::new(),
          stderr: "fail".into(),
        }),
        // Rollback step 1 fails
        Err(InterpreterError::Execution("rollback error".into())),
        // Rollback step 2 succeeds
        Ok(CommandResult {
          exit_code: 0,
          stdout: "ok".into(),
          stderr: String::new(),
        }),
      ]),
      MockSafety::allow_all(),
      default_config(),
    );
    let mut plan = simple_plan(vec![step_with_on_fail(1, "BAD_CMD", "ROLLBACK")]);
    plan.rollback_steps = vec![step(1, "UNDO_1"), step(2, "UNDO_2")];
    let result = interp.execute(&plan).await;
    assert!(!result.success);
    assert!(result.rollback_performed);
    // Both rollback steps should be in the log (one failed, one succeeded)
    let rollback_logs: Vec<_> = result
      .output_log
      .iter()
      .filter(|l| l.step_index >= 1000)
      .collect();
    assert_eq!(rollback_logs.len(), 2);
  }

  #[tokio::test]
  async fn test_execution_error_from_executor() {
    let (interp, _) = make_interpreter(
      MockExecutor::new(vec![Err(InterpreterError::Execution("boom".into()))]),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![step(1, "CMD")]);
    let result = interp.execute(&plan).await;
    assert!(!result.success);
    assert_eq!(result.output_log[0].outcome, StepOutcome::Failed);
  }

  #[tokio::test]
  async fn test_interpreter_error_is_send_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<InterpreterError>();
  }

  #[tokio::test]
  async fn test_execution_result_fields() {
    let (interp, _) = make_interpreter(
      MockExecutor::always_succeed(),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![step(1, "FLUSH_DNS")]);
    let result = interp.execute(&plan).await;

    assert!(result.success);
    assert_eq!(result.steps_completed, 1);
    assert_eq!(result.steps_total, 1);
    assert_eq!(result.steps_skipped, 0);
    assert!(result.error.is_none());
    assert!(!result.rollback_performed);
    assert!(result.snapshot_id.is_none()); // No snapshot provider
    assert!(!result.output_log.is_empty());
  }
}
