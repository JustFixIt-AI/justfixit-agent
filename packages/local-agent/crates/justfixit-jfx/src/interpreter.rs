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
use super::operations::{JfxOperation, is_known_operation};
use super::parser::{OnFailPolicy, ParsedOperation};
use super::platform::{
  PlatformCommand, validate_windows_registry_path, validate_windows_registry_token,
};
use super::predicate::{
  DiagnosticCommandOutput, evaluate_predicate_comparison,
  evaluate_predicate_comparison_with_disk_threshold, is_valid_var_name, normalize_diagnostic_value,
  parse_condition_predicate, parse_safe_scalar_literal,
};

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
  pub pre_flight: Vec<JfxStep>,
  pub steps: Vec<JfxStep>,
  pub rollback_steps: Vec<JfxStep>,
  pub verify_criteria: Vec<String>,
}

fn parse_pre_flight_steps(
  raw: Option<&serde_json::Value>,
) -> Result<Vec<JfxStep>, InterpreterError> {
  let Some(raw_val) = raw else {
    return Ok(Vec::new());
  };
  if raw_val.is_null() {
    return Ok(Vec::new());
  }
  let arr = raw_val
    .as_array()
    .ok_or_else(|| InterpreterError::Package("execution.pre_flight must be an array".into()))?;
  let mut steps = Vec::with_capacity(arr.len());
  for (idx, item) in arr.iter().enumerate() {
    if let Some(op) = item.as_str() {
      steps.push(JfxStep {
        step: idx + 1,
        op: op.to_string(),
        on_fail: None,
        timeout_seconds: None,
        verify: None,
      });
    } else {
      let step = serde_json::from_value::<JfxStep>(item.clone()).map_err(|e| {
        InterpreterError::Package(format!("invalid execution.pre_flight[{idx}]: {e}"))
      })?;
      steps.push(step);
    }
  }
  Ok(steps)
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

    let pre_flight = parse_pre_flight_steps(execution.get("pre_flight"))?;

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
      pre_flight,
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

/// Characters forbidden inside runtime variable values substituted into
/// non-`LOG` operations (prevents second-order command/argument injection, #187, #188).
const FORBIDDEN_SUBSTITUTION_CHARS: &[char] = &[
  '\0', '\r', '\n', ';', '|', '&', '`', '$', '(', ')', '<', '>', '\'', '"', '{', '}', '!', '^',
  '%', '→',
];

/// Extract a single datum from Windows `reg.exe query` stdout when exactly
/// one `REG_<TYPE>` line is present; otherwise return trimmed stdout verbatim.
pub fn parse_reg_query_value_stdout(raw: &str) -> String {
  const REG_TYPES: [&str; 7] = [
    "REG_EXPAND_SZ",
    "REG_MULTI_SZ",
    "REG_DWORD",
    "REG_QWORD",
    "REG_BINARY",
    "REG_NONE",
    "REG_SZ",
  ];
  let mut matches = Vec::new();
  for raw_line in raw.lines() {
    let line = raw_line.trim_end();
    if !(line.starts_with(' ') || line.starts_with('\t')) {
      continue;
    }
    let trimmed_start = line.trim_start();
    if trimmed_start.is_empty() {
      continue;
    }
    for ty in REG_TYPES {
      if let Some(pos) = trimmed_start.find(ty)
        && pos > 0
      {
        let before = &trimmed_start[..pos];
        let after = &trimmed_start[pos + ty.len()..];
        let valid_sep_before = before.ends_with("  ") || before.ends_with('\t');
        let valid_sep_after = after.is_empty() || after.starts_with(' ') || after.starts_with('\t');
        if valid_sep_before && valid_sep_after {
          let data = after.trim();
          matches.push(if data == "(value not set)" {
            String::new()
          } else {
            data.to_string()
          });
          break;
        }
      }
    }
  }
  if matches.len() == 1 {
    return matches.into_iter().next().unwrap_or_default();
  }
  raw.trim().to_string()
}

fn substitute_segment_checked(
  segment: &str,
  vars: &IndexMap<String, String>,
  allow_tainted: bool,
) -> Result<String, String> {
  let bytes = segment.as_bytes();
  let mut out = String::with_capacity(segment.len());
  let mut i = 0;

  while i < bytes.len() {
    if bytes[i] == b'$' {
      let start = i + 1;
      let mut end = start;
      while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
        end += 1;
      }
      if end > start {
        let name = &segment[start..end];
        if let Some(value) = vars.get(name) {
          if !allow_tainted
            && (value.chars().any(|c| {
              c.is_control() || c.is_whitespace() || FORBIDDEN_SUBSTITUTION_CHARS.contains(&c)
            }) || value.contains("->"))
          {
            return Err(format!(
              "refusing to substitute tainted variable `${name}` containing unsafe characters or whitespace"
            ));
          }
          out.push_str(value);
          i = end;
          continue;
        }
      }
    }
    let Some(ch) = segment[i..].chars().next() else {
      break;
    };
    out.push(ch);
    i += ch.len_utf8();
  }

  Ok(out)
}

/// Replace `$var_name` references in operation arguments with stored values in
/// a single left-to-right pass.
///
/// Never substitutes inside the leading operation name (token 0) so variables
/// cannot mutate opcodes. Uses full identifier-boundary matching (`[A-Za-z0-9_]+`)
/// so `$a` never collides with `$ab` and substituted text is never re-scanned.
///
/// For non-`LOG` operations, rejects any referenced variable whose runtime value
/// contains control chars, whitespace (prevents second-order argument splitting),
/// variable-capture arrows (`→` / `->`), or shell/quoting metacharacters (#187, #188).
fn substitute_variables_checked(
  input: &str,
  vars: &IndexMap<String, String>,
) -> Result<String, String> {
  let bytes = input.as_bytes();
  let mut op_start = 0;
  while op_start < bytes.len() && bytes[op_start].is_ascii_whitespace() {
    op_start += 1;
  }
  let mut op_end = op_start;
  while op_end < bytes.len() && !bytes[op_end].is_ascii_whitespace() {
    op_end += 1;
  }
  let op_name = &input[op_start..op_end];
  let is_log = op_name.eq_ignore_ascii_case("LOG");

  let mut out = String::with_capacity(input.len() + 16);
  // Preserve leading whitespace and opcode untouched.
  out.push_str(&input[..op_end]);
  let resolved_body = substitute_segment_checked(&input[op_end..], vars, is_log)?;
  out.push_str(&resolved_body);
  Ok(out)
}

/// Legacy unchecked substitution retained for `$var` comparisons and unit tests.
#[cfg(test)]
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
    Some("CONTINUE" | "LOG_WARNING") => OnFailPolicy::Continue,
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

    // Execute pre_flight steps BEFORE main steps so captured `$var`s flow into
    // `steps` and `rollback_steps`, honoring `IF`/`END_IF` and `ON_FAIL CONTINUE/SKIP`.
    if !plan.pre_flight.is_empty() {
      let pre_if_map = build_if_block_map(&plan.pre_flight);
      let mut pi = 0;
      while pi < plan.pre_flight.len() {
        let pstep = &plan.pre_flight[pi];
        let step_start = Instant::now();
        let raw_op_name = pstep.op.split_whitespace().next().unwrap_or("");

        if raw_op_name == "END_IF" {
          pi += 1;
          continue;
        }
        if raw_op_name == "IF" {
          let raw_condition = pstep.op.trim().strip_prefix("IF").unwrap_or("").trim();
          if self.evaluate_condition(raw_condition, &variables).await {
            pi += 1;
          } else {
            pi = pre_if_map.get(&pi).map_or(pi + 1, |&end| end + 1);
          }
          continue;
        }

        let resolved_pair = if raw_op_name == "VERIFY" {
          self
            .parser
            .parse(&pstep.op)
            .map(|parsed| (pstep.op.clone(), parsed))
        } else {
          self.resolve_and_parse_step(&pstep.op, &variables)
        };
        let (resolved_op, pre_parsed) = match resolved_pair {
          Ok(pair) => pair,
          Err(InterpreterError::Parse(message)) => {
            output_log.push(StepLog {
              step_index: pi,
              operation: pstep.op.clone(),
              command: String::new(),
              stdout: String::new(),
              stderr: message.clone(),
              exit_code: -1,
              duration: step_start.elapsed(),
              outcome: StepOutcome::Failed,
            });
            return ExecutionResult {
              success: false,
              steps_completed: 0,
              steps_total: plan.steps.len(),
              steps_skipped: 0,
              error: Some(message),
              output_log,
              rollback_performed: false,
              total_duration: start.elapsed(),
              snapshot_id,
            };
          }
          Err(e) => {
            let reason = e.to_string();
            output_log.push(StepLog {
              step_index: pi,
              operation: pstep.op.clone(),
              command: String::new(),
              stdout: String::new(),
              stderr: reason.clone(),
              exit_code: -1,
              duration: step_start.elapsed(),
              outcome: StepOutcome::Blocked,
            });
            return ExecutionResult {
              success: false,
              steps_completed: 0,
              steps_total: plan.steps.len(),
              steps_skipped: 0,
              error: Some(reason),
              output_log,
              rollback_performed: false,
              total_duration: start.elapsed(),
              snapshot_id,
            };
          }
        };

        match self
          .execute_step(pi, pstep, &resolved_op, pre_parsed, &mut variables)
          .await
        {
          StepExecutionResult::Success(log) | StepExecutionResult::Skipped(log) => {
            output_log.push(log);
            pi += 1;
          }
          StepExecutionResult::Failed(log, OnFailPolicy::Continue | OnFailPolicy::Skip) => {
            warn!(
              step = pi,
              "pre_flight step failed with CONTINUE/SKIP — proceeding"
            );
            output_log.push(log);
            pi += 1;
          }
          StepExecutionResult::Failed(log, _) => {
            output_log.push(log);
            return ExecutionResult {
              success: false,
              steps_completed: 0,
              steps_total: plan.steps.len(),
              steps_skipped: 0,
              error: Some(format!("pre_flight step {pi} failed")),
              output_log,
              rollback_performed: false,
              total_duration: start.elapsed(),
              snapshot_id,
            };
          }
          StepExecutionResult::Blocked(log) => {
            output_log.push(log);
            return ExecutionResult {
              success: false,
              steps_completed: 0,
              steps_total: plan.steps.len(),
              steps_skipped: 0,
              error: Some(format!("pre_flight step {pi} blocked by safety pipeline")),
              output_log,
              rollback_performed: false,
              total_duration: start.elapsed(),
              snapshot_id,
            };
          }
        }
      }
    }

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
      let raw_op_name = step.op.split_whitespace().next().unwrap_or("");

      // ── END_IF: just a marker, skip ──
      if raw_op_name == "END_IF" {
        debug!(step = i, "END_IF marker");
        output_log.push(StepLog {
          step_index: i,
          operation: step.op.clone(),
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

      // ── IF: evaluate raw condition so `$var` / `$var == rhs` are resolved directly without executing captured text (#188) ──
      if raw_op_name == "IF" {
        let raw_condition = step.op.trim().strip_prefix("IF").unwrap_or("").trim();
        debug!(
          step = i,
          condition = raw_condition,
          "evaluating IF condition"
        );

        let condition_met = self.evaluate_condition(raw_condition, &variables).await;

        if !condition_met {
          let end_if_index = if_block_map.get(&i).copied();
          debug!(
            step = i,
            ?end_if_index,
            "IF condition false, skipping block"
          );

          output_log.push(StepLog {
            step_index: i,
            operation: step.op.clone(),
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
          operation: step.op.clone(),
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

      // Preserve raw VERIFY operations so `$var` predicates are evaluated directly
      // inside `evaluate_condition` without pre-substitution mangling or execution.
      let resolved_pair = if raw_op_name == "VERIFY" {
        self
          .parser
          .parse(&step.op)
          .map(|parsed| (step.op.clone(), parsed))
      } else {
        self.resolve_and_parse_step(&step.op, &variables)
      };
      let (resolved_op, pre_parsed) = match resolved_pair {
        Ok(pair) => pair,
        Err(InterpreterError::Parse(message)) => {
          output_log.push(StepLog {
            step_index: i,
            operation: step.op.clone(),
            command: String::new(),
            stdout: String::new(),
            stderr: message.clone(),
            exit_code: -1,
            duration: step_start.elapsed(),
            outcome: StepOutcome::Failed,
          });
          // Let explicit ON_FAIL SKIP / CONTINUE / ROLLBACK apply cleanly on parse errors.
          let on_fail = parse_on_fail_policy(step.on_fail.as_deref());
          match on_fail {
            OnFailPolicy::Continue => {
              steps_completed += 1;
              i += 1;
              continue;
            }
            OnFailPolicy::Skip => {
              steps_skipped += 1;
              i += 1;
              continue;
            }
            OnFailPolicy::Rollback => {
              self
                .execute_rollback(&plan.rollback_steps, &variables)
                .await;
              return ExecutionResult {
                success: false,
                steps_completed,
                steps_total: plan.steps.len(),
                steps_skipped,
                error: Some(message),
                output_log,
                rollback_performed: true,
                total_duration: start.elapsed(),
                snapshot_id,
              };
            }
            _ => {
              return ExecutionResult {
                success: false,
                steps_completed,
                steps_total: plan.steps.len(),
                steps_skipped,
                error: Some(message),
                output_log,
                rollback_performed: false,
                total_duration: start.elapsed(),
                snapshot_id,
              };
            }
          }
        }
        Err(err) => {
          let reason = err.to_string();
          warn!(step = i, %reason, "blocked tainted variable substitution");
          output_log.push(StepLog {
            step_index: i,
            operation: step.op.clone(),
            command: String::new(),
            stdout: String::new(),
            stderr: reason.clone(),
            exit_code: -1,
            duration: step_start.elapsed(),
            outcome: StepOutcome::Blocked,
          });
          return ExecutionResult {
            success: false,
            steps_completed,
            steps_total: plan.steps.len(),
            steps_skipped,
            error: Some(reason),
            output_log,
            rollback_performed: false,
            total_duration: start.elapsed(),
            snapshot_id,
          };
        }
      };

      // ── Normal step execution ──
      info!(step = i, op = %resolved_op, "executing step");

      let step_result = self
        .execute_step(i, step, &resolved_op, pre_parsed.clone(), &mut variables)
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
                  .execute_step(i, step, &resolved_op, pre_parsed.clone(), &mut variables)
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

  /// Enforce autonomy mode approval gate (fail-closed if approval provider is absent, #188).
  async fn check_autonomy(
    &self,
    step_index: usize,
    parsed: &ParsedOperation,
    cmd: &PlatformCommand,
  ) -> Result<(), String> {
    match self.config.autonomy_mode {
      AutonomyMode::Supervised => {
        let Some(ref approval) = self.approval else {
          warn!(
            step = step_index,
            "supervised mode requires an approval provider; failing closed"
          );
          return Err("approval provider required in supervised mode".into());
        };
        if !approval.request_approval(parsed, cmd).await {
          return Err("user denied approval".into());
        }
        Ok(())
      }
      AutonomyMode::Tiered => {
        if cmd.requires_admin {
          let Some(ref approval) = self.approval else {
            warn!(
              step = step_index,
              "tiered mode requires an approval provider for admin steps; failing closed"
            );
            return Err("approval provider required for admin step in tiered mode".into());
          };
          if !approval.request_approval(parsed, cmd).await {
            return Err("user denied approval for high-risk step".into());
          }
        }
        Ok(())
      }
      AutonomyMode::FullAuto => Ok(()),
    }
  }

  /// Resolve `$var` references and parse an operation into a `ParsedOperation`.
  ///
  /// For `SET_REGISTRY`, parses before substitution so single `$var` registry data
  /// containing printable spaces (e.g. `"Program Files"`) binds cleanly into the
  /// data slot after `validate_windows_registry_token`, while keeping `path`/`key` strict.
  fn resolve_and_parse_step(
    &self,
    raw_op: &str,
    variables: &IndexMap<String, String>,
  ) -> Result<(String, ParsedOperation), InterpreterError> {
    let trimmed = raw_op.trim();
    let head = trimmed.split_whitespace().next().unwrap_or("");
    if head.eq_ignore_ascii_case("SET_REGISTRY") {
      let mut parsed = self.parser.parse(trimmed)?;
      if let JfxOperation::SetRegistry {
        ref mut path,
        ref mut key,
        ref mut value,
      } = parsed.operation
      {
        *path = substitute_segment_checked(path, variables, false)
          .map_err(InterpreterError::SafetyBlocked)?;
        *key = substitute_segment_checked(key, variables, false)
          .map_err(InterpreterError::SafetyBlocked)?;
        if let Some(var_name) = value.strip_prefix('$')
          && is_valid_var_name(var_name)
          && let Some(captured) = variables.get(var_name)
        {
          validate_windows_registry_token(captured, true, "value")
            .map_err(|e| InterpreterError::SafetyBlocked(e.to_string()))?;
          *value = captured.clone();
        } else {
          *value = substitute_segment_checked(value, variables, false)
            .map_err(InterpreterError::SafetyBlocked)?;
        }
        let display_op = format!("SET_REGISTRY '{path}' '{key}' '{value}'");
        return Ok((display_op, parsed));
      }
      return Ok((trimmed.to_string(), parsed));
    }

    let resolved =
      substitute_variables_checked(raw_op, variables).map_err(InterpreterError::SafetyBlocked)?;
    let parsed = self.parser.parse(&resolved)?;
    Ok((resolved, parsed))
  }

  /// Evaluate an IF / VERIFY / `step.verify` / `verification.success_criteria`
  /// condition. Returns `true` iff the condition is met (fail-closed).
  ///
  /// Supports:
  /// - Direct `$var` existence checks and `$var` comparisons (`==`, `!=`, `in`,
  ///   `not in`, `>`, `>=`, `<`, `<=`) evaluated against `variables` BEFORE any
  ///   substitution so captured text can never be executed as a JFX op (#188).
  /// - Read-only diagnostic JFX operations (`CHECK_SERVICE`, `CHECK_PROCESS`,
  ///   `CHECK_FILE`, `CHECK_DISK`, `CHECK_NETWORK`, `CHECK_REGISTRY`,
  ///   `CHECK_DNS`, `CHECK_PORT`, `GET_OS_VERSION`, etc.), both bare (exit code 0)
  ///   and with comparison predicates evaluated against normalized stdout/status.
  /// - Simple scalar literal comparisons (e.g. `'ok' == 'ok'`, `10 > 5`).
  ///
  /// Unrecognized operations, non-read-only operations, tainted variables, safety
  /// blocks, and execution errors always return `false`.
  async fn evaluate_condition(
    &self,
    condition: &str,
    variables: &IndexMap<String, String>,
  ) -> bool {
    let predicate = match parse_condition_predicate(condition) {
      Ok(p) => p,
      Err(reason) => {
        warn!(condition, reason, "invalid IF/VERIFY condition predicate");
        return false;
      }
    };

    let lhs = predicate.lhs.trim();

    // 1. Direct `$var` lookup BEFORE any substitution (never executes variable values)
    if let Some(var_name) = lhs.strip_prefix('$') {
      if !is_valid_var_name(var_name) {
        return false;
      }
      let actual = variables.get(var_name).map(|v| v.trim());
      return evaluate_predicate_comparison(None, actual, None, &predicate);
    }

    // 2. Known JFX operation on LHS: must be read-only diagnostic, executed zero-shell
    let first_token = lhs.split_whitespace().next().unwrap_or("");
    if is_known_operation(first_token) {
      let Ok(resolved_lhs) = substitute_variables_checked(lhs, variables) else {
        warn!(condition, "blocked tainted variable in IF/VERIFY condition");
        return false;
      };

      let Ok(parsed) = self.parser.parse(&resolved_lhs) else {
        return false;
      };

      if !crate::operations::is_read_only(&parsed.operation) {
        warn!(
          operation = parsed.operation.operation_name(),
          "blocked non-read-only operation inside IF/VERIFY condition"
        );
        return false;
      }

      let Ok(cmd) = self.translator.translate(&parsed.operation) else {
        return false;
      };

      if cmd.executable == "noop" {
        warn!(
          operation = parsed.operation.operation_name(),
          "diagnostic operation translated to noop; failing closed"
        );
        return false;
      }

      if let SafetyVerdict::Block { reason } = self.safety.check(&cmd) {
        warn!(%reason, "condition/verify command blocked by safety pipeline");
        return false;
      }

      if self.config.dry_run {
        debug!(condition = %resolved_lhs, "dry-run: assuming IF/VERIFY condition true");
        return true;
      }

      let Ok(result) = self.executor.execute(&cmd, self.config.step_timeout).await else {
        return false;
      };

      let op_name = parsed.operation.operation_name();
      let disk_min_gb = match &parsed.operation {
        JfxOperation::CheckDisk { min_gb, .. } => min_gb.map(f64::from),
        _ => None,
      };
      let normalized = normalize_diagnostic_value(
        op_name,
        DiagnosticCommandOutput {
          exit_code: result.exit_code,
          stdout: &result.stdout,
          stderr: &result.stderr,
        },
      );
      return evaluate_predicate_comparison_with_disk_threshold(
        Some(op_name),
        Some(&normalized),
        Some(result.exit_code),
        disk_min_gb,
        &predicate,
      );
    }

    // 3. Simple scalar literal comparison (unrecognized multi-word ops fail closed)
    if predicate.operator.is_some() {
      if let Ok((lhs_val, _)) = parse_safe_scalar_literal(lhs) {
        return evaluate_predicate_comparison(None, Some(&lhs_val), None, &predicate);
      }
    }

    false
  }

  /// Execute a single step (translate → safety → autonomy → execute → verify).
  #[allow(clippy::too_many_lines)]
  async fn execute_step(
    &self,
    index: usize,
    step: &JfxStep,
    resolved_op: &str,
    parsed: ParsedOperation,
    variables: &mut IndexMap<String, String>,
  ) -> StepExecutionResult {
    let step_start = Instant::now();
    let timeout = step
      .timeout_seconds
      .map_or(self.config.step_timeout, Duration::from_secs);

    // Prefer step.on_fail when explicitly set; fall back to inline ON_FAIL from op string.
    let on_fail = match step.on_fail.as_deref() {
      Some(raw) => parse_on_fail_policy(Some(raw)),
      None => parsed.on_fail.clone().unwrap_or(OnFailPolicy::Abort),
    };

    // Handle VERIFY inline by evaluating the read-only predicate expression
    if let JfxOperation::Verify { criteria } = &parsed.operation {
      let verify_ok = self.evaluate_condition(criteria, variables).await;
      if verify_ok {
        return StepExecutionResult::Success(StepLog {
          step_index: index,
          operation: resolved_op.to_string(),
          command: format!("VERIFY {criteria}"),
          stdout: "true".into(),
          stderr: String::new(),
          exit_code: 0,
          duration: step_start.elapsed(),
          outcome: StepOutcome::Success,
        });
      }
      return StepExecutionResult::Failed(
        StepLog {
          step_index: index,
          operation: resolved_op.to_string(),
          command: format!("VERIFY {criteria}"),
          stdout: String::new(),
          stderr: format!("VERIFY failed: {criteria}"),
          exit_code: 1,
          duration: step_start.elapsed(),
          outcome: StepOutcome::Failed,
        },
        on_fail,
      );
    }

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

    // 4. Autonomy gate (fail-closed if approval provider is absent, #188)
    if let Err(reason) = self.check_autonomy(index, &parsed, &cmd).await {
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

    let mut exec_result = match self.executor.execute(&cmd, timeout).await {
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

    // Fallback for `READ_REGISTRY '<Key>\<ValueName>'`: if `reg.exe query <path>` fails,
    // split the trailing leaf as a registry value name and retry `reg.exe query <parent> /v <value>`.
    if exec_result.exit_code != 0
      && self.translator.platform_name() == "windows"
      && let JfxOperation::ReadRegistry { path } = &parsed.operation
      && let Some((parent_key, value_name)) = path.rsplit_once('\\')
      && !parent_key.is_empty()
      && !value_name.is_empty()
      && let Ok(valid_parent) = validate_windows_registry_path(parent_key)
      && let Ok(valid_name) = validate_windows_registry_token(value_name, false, "value_name")
    {
      let fallback_cmd = PlatformCommand {
        executable: "reg.exe".into(),
        args: vec![
          "query".into(),
          valid_parent.to_string(),
          "/v".into(),
          valid_name.to_string(),
        ],
        requires_admin: false,
        description: format!("Read registry value {valid_parent}\\{valid_name}"),
      };
      if self.safety.check(&fallback_cmd) == SafetyVerdict::Allow
        && let Ok(fallback_res) = self.executor.execute(&fallback_cmd, timeout).await
        && fallback_res.exit_code == 0
      {
        exec_result = fallback_res;
      }
    }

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
      let value = if matches!(parsed.operation, JfxOperation::ReadRegistry { .. }) {
        parse_reg_query_value_stdout(&exec_result.stdout)
      } else {
        exec_result.stdout.trim().to_string()
      };
      debug!(var = var_name, value, "captured variable");
      variables.insert(var_name.clone(), value);
    }

    // 8. Verify step (if verify criteria defined; evaluate_condition handles $var directly)
    if let Some(ref verify) = step.verify {
      let verify_passed = self.evaluate_condition(verify, variables).await;
      if !verify_passed {
        return StepExecutionResult::Failed(
          StepLog {
            step_index: index,
            operation: resolved_op.to_string(),
            command: command_str,
            stdout: exec_result.stdout,
            stderr: format!("step verify failed: {verify}"),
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
  /// Enforces safe variable substitution, safety pipeline checks, and dry-run mode (#188).
  async fn execute_rollback(
    &self,
    rollback_steps: &[JfxStep],
    variables: &IndexMap<String, String>,
  ) -> Vec<StepLog> {
    let mut logs = Vec::new();
    info!(steps = rollback_steps.len(), "executing rollback");

    let if_block_map = build_if_block_map(rollback_steps);
    let mut i = 0;
    while i < rollback_steps.len() {
      let step = &rollback_steps[i];
      let step_start = Instant::now();
      let raw_op_name = step.op.split_whitespace().next().unwrap_or("");

      if raw_op_name.eq_ignore_ascii_case("END_IF") {
        i += 1;
        continue;
      }
      if raw_op_name.eq_ignore_ascii_case("IF") {
        let raw_condition = step
          .op
          .trim()
          .strip_prefix(raw_op_name)
          .unwrap_or("")
          .trim();
        if self.evaluate_condition(raw_condition, variables).await {
          i += 1;
        } else {
          i = if_block_map.get(&i).map_or(i + 1, |&end| end + 1);
        }
        continue;
      }

      let (resolved_op, parsed) = match self.resolve_and_parse_step(&step.op, variables) {
        Ok(pair) => pair,
        Err(InterpreterError::Parse(message)) => {
          warn!(step = i, error = %message, "rollback step parse failed");
          logs.push(StepLog {
            step_index: 1000 + i, // offset to distinguish rollback steps
            operation: step.op.clone(),
            command: String::new(),
            stdout: String::new(),
            stderr: message,
            exit_code: -1,
            duration: step_start.elapsed(),
            outcome: StepOutcome::RolledBack,
          });
          i += 1;
          continue;
        }
        Err(err) => {
          let reason = err.to_string();
          warn!(step = i, %reason, "rollback step blocked: tainted variable substitution");
          logs.push(StepLog {
            step_index: 1000 + i,
            operation: step.op.clone(),
            command: String::new(),
            stdout: String::new(),
            stderr: reason,
            exit_code: -1,
            duration: step_start.elapsed(),
            outcome: StepOutcome::Blocked,
          });
          i += 1;
          continue;
        }
      };

      // Advance index by default for loop iterations below; any early continue
      // jumps to the next step cleanly.
      let step_idx = i;
      i += 1;

      // Handle WAIT / LOG inline in rollback just as in execute_step
      if let JfxOperation::Wait { seconds } = &parsed.operation {
        if !self.config.dry_run {
          tokio::time::sleep(Duration::from_secs(u64::from(*seconds))).await;
        }
        logs.push(StepLog {
          step_index: 1000 + step_idx,
          operation: resolved_op,
          command: format!("WAIT {seconds}s"),
          stdout: String::new(),
          stderr: String::new(),
          exit_code: 0,
          duration: step_start.elapsed(),
          outcome: StepOutcome::RolledBack,
        });
        continue;
      }
      if let JfxOperation::Log { message } = &parsed.operation {
        info!(step = 1000 + step_idx, message, "JFX rollback LOG");
        logs.push(StepLog {
          step_index: 1000 + step_idx,
          operation: resolved_op,
          command: format!("LOG: {message}"),
          stdout: message.clone(),
          stderr: String::new(),
          exit_code: 0,
          duration: step_start.elapsed(),
          outcome: StepOutcome::RolledBack,
        });
        continue;
      }

      let cmd = match self.translator.translate(&parsed.operation) {
        Ok(c) => c,
        Err(e) => {
          warn!(step = step_idx, error = %e, "rollback step translate failed");
          logs.push(StepLog {
            step_index: 1000 + step_idx,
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

      // Enforce safety pipeline on rollback steps (#188)
      if let SafetyVerdict::Block { reason } = self.safety.check(&cmd) {
        warn!(step = step_idx, %reason, "rollback step blocked by safety pipeline");
        logs.push(StepLog {
          step_index: 1000 + step_idx,
          operation: resolved_op,
          command: command_str,
          stdout: String::new(),
          stderr: reason,
          exit_code: -1,
          duration: step_start.elapsed(),
          outcome: StepOutcome::Blocked,
        });
        continue;
      }

      // Enforce autonomy gate on rollback steps (#188 — prevents Supervised/Tiered bypass)
      if let Err(reason) = self.check_autonomy(1000 + step_idx, &parsed, &cmd).await {
        warn!(step = step_idx, %reason, "rollback step blocked by autonomy gate");
        logs.push(StepLog {
          step_index: 1000 + step_idx,
          operation: resolved_op,
          command: command_str,
          stdout: String::new(),
          stderr: reason,
          exit_code: -1,
          duration: step_start.elapsed(),
          outcome: StepOutcome::Blocked,
        });
        continue;
      }

      // Honor dry-run mode on rollback steps (#188)
      if self.config.dry_run {
        info!(step = step_idx, command = %command_str, "dry-run: would execute rollback step");
        logs.push(StepLog {
          step_index: 1000 + step_idx,
          operation: resolved_op,
          command: command_str,
          stdout: "[dry-run]".into(),
          stderr: String::new(),
          exit_code: 0,
          duration: step_start.elapsed(),
          outcome: StepOutcome::RolledBack,
        });
        continue;
      }

      match self.executor.execute(&cmd, self.config.step_timeout).await {
        Ok(result) => {
          logs.push(StepLog {
            step_index: 1000 + step_idx,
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
          warn!(step = step_idx, error = %e, "rollback step execution failed");
          logs.push(StepLog {
            step_index: 1000 + step_idx,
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
      let passed = self.evaluate_condition(criterion, variables).await;
      if !passed {
        warn!(criterion = %criterion, "verification criterion failed");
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
        "CHECK_SERVICE" => {
          let name = trimmed
            .split_whitespace()
            .last()
            .unwrap_or("service")
            .to_string();
          JfxOperation::CheckService { name }
        }
        "DELETE_FILE" => {
          let path = trimmed
            .split_whitespace()
            .nth(1)
            .unwrap_or("/tmp/file")
            .to_string();
          JfxOperation::DeleteFile { path }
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
        JfxOperation::CheckService { name } => Ok(PlatformCommand {
          executable: "check_service".into(),
          args: vec![name.clone()],
          requires_admin: false,
          description: format!("CHECK_SERVICE {name}"),
        }),
        JfxOperation::DeleteFile { path } => Ok(PlatformCommand {
          executable: "delete_file".into(),
          args: vec![path.clone()],
          requires_admin: false,
          description: format!("DELETE_FILE {path}"),
        }),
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
      pre_flight: vec![],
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
          stdout: "running".into(),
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
          stdout: "running".into(),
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

  // ── Security regressions (#188) ──

  #[tokio::test]
  async fn sec188_if_condition_blocks_mutating_op_without_executing() {
    let (interp, exec) = make_interpreter(
      MockExecutor::always_succeed(),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![
      step(1, "IF DELETE_FILE /tmp/victim"),
      step(2, "FLUSH_DNS"),
      step(3, "END_IF"),
    ]);
    let result = interp.execute(&plan).await;
    assert!(result.success);
    assert_eq!(
      exec.get_call_count(),
      0,
      "mutating op in IF must never execute"
    );
    assert_eq!(result.steps_skipped, 3);
  }

  #[tokio::test]
  async fn sec188_step_verify_blocks_mutating_op_without_executing() {
    let (interp, exec) = make_interpreter(
      MockExecutor::always_succeed(),
      MockSafety::allow_all(),
      default_config(),
    );
    let mut s = step(1, "FLUSH_DNS");
    s.verify = Some("DELETE_FILE /tmp/victim".into());
    let plan = simple_plan(vec![s]);
    let result = interp.execute(&plan).await;
    assert!(!result.success);
    // Only FLUSH_DNS executes; DELETE_FILE in step.verify must NOT execute.
    assert_eq!(exec.get_call_count(), 1);
  }

  #[tokio::test]
  async fn sec188_if_condition_enforces_safety_checker() {
    let (interp, exec) = make_interpreter(
      MockExecutor::always_succeed(),
      MockSafety::block(vec!["check_service"]),
      default_config(),
    );
    let plan = simple_plan(vec![
      step(1, "IF CHECK_SERVICE cups"),
      step(2, "FLUSH_DNS"),
      step(3, "END_IF"),
    ]);
    let result = interp.execute(&plan).await;
    assert!(result.success);
    assert_eq!(
      exec.get_call_count(),
      0,
      "blocked condition command must not execute"
    );
    assert_eq!(result.steps_skipped, 3);
  }

  #[tokio::test]
  async fn sec188_supervised_and_tiered_fail_closed_without_approval_provider() {
    let (interp_sup, exec_sup) = make_interpreter(
      MockExecutor::always_succeed(),
      MockSafety::allow_all(),
      InterpreterConfig {
        autonomy_mode: AutonomyMode::Supervised,
        ..default_config()
      },
    );
    let plan = simple_plan(vec![step(1, "FLUSH_DNS")]);
    let res_sup = interp_sup.execute(&plan).await;
    assert!(
      !res_sup.success,
      "Supervised without approval provider must fail closed"
    );
    assert_eq!(exec_sup.get_call_count(), 0);
    assert_eq!(res_sup.output_log[0].outcome, StepOutcome::Blocked);

    let (interp_tiered, exec_tiered) = make_interpreter(
      MockExecutor::always_succeed(),
      MockSafety::allow_all(),
      InterpreterConfig {
        autonomy_mode: AutonomyMode::Tiered,
        ..default_config()
      },
    );
    let admin_plan = simple_plan(vec![step(1, "ADMIN_CMD restart")]);
    let res_tiered = interp_tiered.execute(&admin_plan).await;
    assert!(
      !res_tiered.success,
      "Tiered admin step without approval provider must fail closed"
    );
    assert_eq!(exec_tiered.get_call_count(), 0);
    assert_eq!(res_tiered.output_log[0].outcome, StepOutcome::Blocked);
  }

  #[tokio::test]
  async fn sec188_rollback_enforces_safety_and_dry_run() {
    // 1. Safety block during rollback
    let (interp, exec) = make_interpreter(
      MockExecutor::new(vec![Ok(CommandResult {
        exit_code: 1,
        stdout: String::new(),
        stderr: "boom".into(),
      })]),
      MockSafety::block(vec!["delete_file"]),
      default_config(),
    );
    let mut plan = simple_plan(vec![step_with_on_fail(1, "BAD_CMD", "ROLLBACK")]);
    plan.rollback_steps = vec![step(1, "DELETE_FILE /etc/passwd")];
    let result = interp.execute(&plan).await;
    assert!(!result.success);
    assert!(result.rollback_performed);
    assert_eq!(
      exec.get_call_count(),
      1,
      "blocked rollback step must not execute"
    );
    assert!(
      result
        .output_log
        .iter()
        .any(|l| l.step_index == 1000 && l.outcome == StepOutcome::Blocked)
    );

    // 2. Dry-run suppresses real execution in execute_rollback
    let (interp_dry, exec_dry) = make_interpreter(
      MockExecutor::always_succeed(),
      MockSafety::allow_all(),
      dry_run_config(),
    );
    let mut dry_plan = simple_plan(vec![step_with_on_fail(1, "FAIL", "ROLLBACK")]);
    dry_plan.rollback_steps = vec![step(1, "UNDO_CMD")];
    let dry_res = interp_dry.execute(&dry_plan).await;
    assert!(!dry_res.success);
    assert!(dry_res.rollback_performed);
    assert_eq!(
      exec_dry.get_call_count(),
      0,
      "dry-run must not execute rollback commands"
    );
  }

  #[tokio::test]
  async fn sec188_tainted_variable_substitution_is_blocked() {
    let (interp, exec) = make_interpreter(
      MockExecutor::new(vec![Ok(CommandResult {
        exit_code: 0,
        stdout: "/tmp/a; rm -rf /\n".into(),
        stderr: String::new(),
      })]),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![
      step(1, "FIND_FILE pattern → $path"),
      step(2, "DELETE_FILE $path"),
    ]);
    let result = interp.execute(&plan).await;
    assert!(!result.success, "tainted $path with ';' must block step 2");
    assert_eq!(exec.get_call_count(), 1);
    assert_eq!(result.output_log[1].outcome, StepOutcome::Blocked);
  }

  #[tokio::test]
  async fn sec188_rollback_enforces_supervised_and_tiered_autonomy() {
    // Supervised without approval provider: failing translate triggers ROLLBACK,
    // which MUST fail closed and never execute rollback commands.
    let (interp_sup, exec_sup) = make_interpreter(
      MockExecutor::always_succeed(),
      MockSafety::allow_all(),
      InterpreterConfig {
        autonomy_mode: AutonomyMode::Supervised,
        ..default_config()
      },
    );
    let mut plan = simple_plan(vec![step_with_on_fail(1, "TRANSLATE_FAIL", "ROLLBACK")]);
    plan.rollback_steps = vec![step(1, "ADMIN_CMD reboot")];
    let res_sup = interp_sup.execute(&plan).await;
    assert!(!res_sup.success);
    assert!(res_sup.rollback_performed);
    assert_eq!(
      exec_sup.get_call_count(),
      0,
      "rollback must not bypass Supervised approval gate"
    );
    assert!(
      res_sup
        .output_log
        .iter()
        .any(|l| l.step_index == 1000 && l.outcome == StepOutcome::Blocked)
    );

    // Tiered without approval provider: non-admin failing step triggers ROLLBACK
    // containing an admin rollback step, which MUST fail closed.
    let (interp_tiered, exec_tiered) = make_interpreter(
      MockExecutor::new(vec![Ok(CommandResult {
        exit_code: 1,
        stdout: String::new(),
        stderr: "failed".into(),
      })]),
      MockSafety::allow_all(),
      InterpreterConfig {
        autonomy_mode: AutonomyMode::Tiered,
        ..default_config()
      },
    );
    let mut tiered_plan = simple_plan(vec![step_with_on_fail(1, "CHECK_SERVICE cups", "ROLLBACK")]);
    tiered_plan.rollback_steps = vec![step(1, "ADMIN_CMD reboot")];
    let res_tiered = interp_tiered.execute(&tiered_plan).await;
    assert!(!res_tiered.success);
    assert!(res_tiered.rollback_performed);
    assert_eq!(
      exec_tiered.get_call_count(),
      1,
      "admin rollback step must not bypass Tiered approval gate"
    );
    assert!(
      res_tiered
        .output_log
        .iter()
        .any(|l| l.step_index == 1000 && l.outcome == StepOutcome::Blocked)
    );
  }

  #[tokio::test]
  async fn sec188_if_var_checks_existence_without_executing_captured_command() {
    let (interp, exec) = make_interpreter(
      MockExecutor::new(vec![Ok(CommandResult {
        exit_code: 0,
        stdout: "CHECK_SERVICE cups\n".into(),
        stderr: String::new(),
      })]),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![
      step(1, "FIND_FILE pattern → $var"),
      step(2, "IF $var"),
      step(3, "LOG existed"),
      step(4, "END_IF"),
    ]);
    let result = interp.execute(&plan).await;
    assert!(result.success);
    // Only step 1 executes; IF $var checks non-empty existence and NEVER parses/executes $var!
    assert_eq!(exec.get_call_count(), 1);
    assert_eq!(result.steps_completed, 4);
  }

  #[tokio::test]
  async fn sec188_whitespace_and_prefix_collision_in_variable_substitution() {
    // 1. Whitespace in captured variable blocked for non-LOG ops (prevents arg splitting)
    let (interp, exec) = make_interpreter(
      MockExecutor::new(vec![Ok(CommandResult {
        exit_code: 0,
        stdout: "/tmp/a /etc/cron.d/evil\n".into(),
        stderr: String::new(),
      })]),
      MockSafety::allow_all(),
      default_config(),
    );
    let plan = simple_plan(vec![
      step(1, "FIND_FILE pattern → $src"),
      step(2, "DELETE_FILE $src"),
    ]);
    let result = interp.execute(&plan).await;
    assert!(
      !result.success,
      "whitespace arg splitting in $src must be blocked"
    );
    assert_eq!(exec.get_call_count(), 1);
    assert_eq!(result.output_log[1].outcome, StepOutcome::Blocked);

    // 2. Prefix collision: $a must not corrupt $ab
    let mut vars = IndexMap::new();
    vars.insert("a".to_string(), "short".to_string());
    vars.insert("ab".to_string(), "full_value".to_string());
    let resolved = substitute_variables_checked("DELETE_FILE /tmp/$ab/$a", &vars).unwrap();
    assert_eq!(resolved, "DELETE_FILE /tmp/full_value/short");
  }

  // ── VERIFY & diagnostic comparison predicates ──

  struct RealParser;

  impl OperationParser for RealParser {
    fn parse(&self, raw: &str) -> Result<ParsedOperation, InterpreterError> {
      crate::parser::parse_operation(raw).map_err(|e| InterpreterError::Parse(e.to_string()))
    }
  }

  struct DiagMockTranslator;

  impl PlatformTranslator for DiagMockTranslator {
    fn translate(&self, op: &JfxOperation) -> Result<PlatformCommand, InterpreterError> {
      let (executable, args) = match op {
        JfxOperation::CheckService { name } => ("check_service", vec![name.clone()]),
        JfxOperation::CheckProcess { name } => ("check_process", vec![name.clone()]),
        JfxOperation::CheckFile { path } => ("check_file", vec![path.clone()]),
        JfxOperation::CheckDisk { path, .. } => (
          "check_disk",
          vec![path.clone().unwrap_or_else(|| "/".into())],
        ),
        JfxOperation::CheckNetwork { target } => (
          "check_network",
          vec![target.clone().unwrap_or_else(|| "8.8.8.8".into())],
        ),
        JfxOperation::CheckDns { domain } => (
          "check_dns",
          vec![domain.clone().unwrap_or_else(|| "example.com".into())],
        ),
        JfxOperation::CheckPort { port } => ("check_port", vec![port.to_string()]),
        JfxOperation::GetOsVersion => ("get_os_version", vec![]),
        JfxOperation::RestartService { name } => ("restart_service", vec![name.clone()]),
        JfxOperation::StartService { name } => ("start_service", vec![name.clone()]),
        JfxOperation::FlushDns => ("flush_dns", vec![]),
        JfxOperation::DeleteFile { path } => ("delete_file", vec![path.clone()]),
        _ => ("noop", vec![]),
      };
      Ok(PlatformCommand {
        executable: executable.into(),
        args,
        requires_admin: false,
        description: op.operation_name().into(),
      })
    }

    fn platform_name(&self) -> &'static str {
      "test"
    }
  }

  fn make_real_interpreter(
    executor: MockExecutor,
    safety: MockSafety,
    config: InterpreterConfig,
  ) -> (JfxInterpreter, Arc<MockExecutor>) {
    let exec = Arc::new(executor);
    let interpreter = JfxInterpreter::new(
      Box::new(RealParser),
      Box::new(DiagMockTranslator),
      Box::new(MockExecutorWrapper(exec.clone())),
      Box::new(safety),
      config,
    );
    (interpreter, exec)
  }

  #[tokio::test]
  async fn bug108_verify_step_passes_and_fails_with_rollback() {
    // 1. Passing VERIFY with Windows sc.exe style output
    let (interp_pass, exec_pass) = make_real_interpreter(
      MockExecutor::new(vec![Ok(CommandResult {
        exit_code: 0,
        stdout: "SERVICE_NAME: WinDefend\n        STATE              : 4  RUNNING\n".into(),
        stderr: String::new(),
      })]),
      MockSafety::allow_all(),
      default_config(),
    );
    let pass_plan = simple_plan(vec![step_with_on_fail(
      1,
      "VERIFY CHECK_SERVICE status 'WinDefend' == 'running' ON_FAIL ROLLBACK",
      "ROLLBACK",
    )]);
    let pass_res = interp_pass.execute(&pass_plan).await;
    assert!(pass_res.success);
    assert!(!pass_res.rollback_performed);
    assert_eq!(exec_pass.get_commands(), vec!["check_service WinDefend"]);

    // 2. Failing VERIFY (exit 0, stdout 'stopped') triggers ON_FAIL ROLLBACK
    let (interp_fail, exec_fail) = make_real_interpreter(
      MockExecutor::new(vec![
        // RESTART_SERVICE Spooler
        Ok(CommandResult {
          exit_code: 0,
          stdout: "ok".into(),
          stderr: String::new(),
        }),
        // VERIFY CHECK_SERVICE status 'Spooler' == 'running' -> returns 'stopped'
        Ok(CommandResult {
          exit_code: 0,
          stdout: "stopped".into(),
          stderr: String::new(),
        }),
        // Rollback START_SERVICE Spooler
        Ok(CommandResult {
          exit_code: 0,
          stdout: "started".into(),
          stderr: String::new(),
        }),
      ]),
      MockSafety::allow_all(),
      default_config(),
    );
    let mut fail_plan = simple_plan(vec![
      step_with_on_fail(1, "RESTART_SERVICE 'Spooler'", "ABORT"),
      step_with_on_fail(
        2,
        "VERIFY CHECK_SERVICE status 'Spooler' == 'running' ON_FAIL ROLLBACK",
        "ROLLBACK",
      ),
      step(3, "LOG 'must not run'"),
    ]);
    fail_plan.rollback_steps = vec![step(1, "START_SERVICE 'Spooler'")];
    let fail_res = interp_fail.execute(&fail_plan).await;
    assert!(!fail_res.success);
    assert!(fail_res.rollback_performed);
    assert_eq!(fail_res.steps_completed, 1);
    assert_eq!(
      exec_fail.get_commands(),
      vec![
        "restart_service Spooler",
        "check_service Spooler",
        "start_service Spooler"
      ]
    );
  }

  #[tokio::test]
  async fn bug108_if_and_verify_evaluate_diagnostic_predicates_eq_ne_in_and_numeric() {
    let (interp, exec) = make_real_interpreter(
      MockExecutor::new(vec![
        // IF CHECK_SERVICE status 'WinDefend' == 'running' -> true
        Ok(CommandResult {
          exit_code: 0,
          stdout: "running".into(),
          stderr: String::new(),
        }),
        // Inner step 1: FLUSH_DNS
        Ok(CommandResult {
          exit_code: 0,
          stdout: "ok".into(),
          stderr: String::new(),
        }),
        // IF CHECK_SERVICE status 'Spooler' != 'stopped' -> false (is stopped)
        Ok(CommandResult {
          exit_code: 0,
          stdout: "stopped".into(),
          stderr: String::new(),
        }),
        // IF GET_OS_VERSION in ['windows-10', 'windows-11'] -> true
        Ok(CommandResult {
          exit_code: 0,
          stdout: "windows-11".into(),
          stderr: String::new(),
        }),
        // Inner step 2: START_SERVICE MatchedIn
        Ok(CommandResult {
          exit_code: 0,
          stdout: "ok".into(),
          stderr: String::new(),
        }),
        // IF CHECK_DISK space / > 10 -> true (stdout 25)
        Ok(CommandResult {
          exit_code: 0,
          stdout: "25".into(),
          stderr: String::new(),
        }),
        // Inner step 3: START_SERVICE MatchedGt
        Ok(CommandResult {
          exit_code: 0,
          stdout: "ok".into(),
          stderr: String::new(),
        }),
        // IF CHECK_DISK space / < 10 -> false (stdout 25)
        Ok(CommandResult {
          exit_code: 0,
          stdout: "25".into(),
          stderr: String::new(),
        }),
        // VERIFY CHECK_PROCESS running 'Mail' == false -> exit 1 means not running => true
        Ok(CommandResult {
          exit_code: 1,
          stdout: String::new(),
          stderr: String::new(),
        }),
      ]),
      MockSafety::allow_all(),
      default_config(),
    );

    let plan = simple_plan(vec![
      step(1, "IF CHECK_SERVICE status 'WinDefend' == 'running'"),
      step(2, "FLUSH_DNS"),
      step(3, "END_IF"),
      step(4, "IF CHECK_SERVICE status 'Spooler' != 'stopped'"),
      step(5, "START_SERVICE 'ShouldBeSkipped'"),
      step(6, "END_IF"),
      step(7, "IF GET_OS_VERSION in ['windows-10', 'windows-11']"),
      step(8, "START_SERVICE 'MatchedIn'"),
      step(9, "END_IF"),
      step(10, "IF CHECK_DISK space / > 10"),
      step(11, "START_SERVICE 'MatchedGt'"),
      step(12, "END_IF"),
      step(13, "IF CHECK_DISK space / < 10"),
      step(14, "START_SERVICE 'ShouldSkipLt'"),
      step(15, "END_IF"),
      step_with_on_fail(16, "VERIFY CHECK_PROCESS running 'Mail' == false", "ABORT"),
    ]);

    let result = interp.execute(&plan).await;
    assert!(result.success, "error: {:?}", result.error);
    let cmds = exec.get_commands();
    assert!(cmds.iter().any(|c| c == "flush_dns "));
    assert!(cmds.iter().any(|c| c == "start_service MatchedIn"));
    assert!(cmds.iter().any(|c| c == "start_service MatchedGt"));
    assert!(!cmds.iter().any(|c| c.contains("ShouldBeSkipped")));
    assert!(!cmds.iter().any(|c| c.contains("ShouldSkipLt")));
  }

  #[tokio::test]
  async fn bug108_verification_success_criteria_executes_diagnostic_predicates() {
    // Passing verification criteria
    let (interp_ok, exec_ok) = make_real_interpreter(
      MockExecutor::new(vec![
        // Step 1
        Ok(CommandResult {
          exit_code: 0,
          stdout: "ok".into(),
          stderr: String::new(),
        }),
        // Criterion 1: CHECK_SERVICE status 'WinDefend' == 'running'
        Ok(CommandResult {
          exit_code: 0,
          stdout: "running".into(),
          stderr: String::new(),
        }),
        // Criterion 2: CHECK_PROCESS running 'MsMpEng.exe' == true
        Ok(CommandResult {
          exit_code: 0,
          stdout: "MsMpEng.exe 1234".into(),
          stderr: String::new(),
        }),
      ]),
      MockSafety::allow_all(),
      default_config(),
    );
    let mut ok_plan = simple_plan(vec![step(1, "RESTART_SERVICE 'WinDefend'")]);
    ok_plan.verify_criteria = vec![
      "CHECK_SERVICE status 'WinDefend' == 'running'".into(),
      "CHECK_PROCESS running 'MsMpEng.exe' == true".into(),
    ];
    let ok_res = interp_ok.execute(&ok_plan).await;
    assert!(ok_res.success);
    assert_eq!(exec_ok.get_call_count(), 3);

    // Failing verification criterion even with exit_code == 0
    let (interp_fail, _) = make_real_interpreter(
      MockExecutor::new(vec![
        Ok(CommandResult {
          exit_code: 0,
          stdout: "ok".into(),
          stderr: String::new(),
        }),
        Ok(CommandResult {
          exit_code: 0,
          stdout: "stopped".into(),
          stderr: String::new(),
        }),
      ]),
      MockSafety::allow_all(),
      default_config(),
    );
    let mut fail_plan = simple_plan(vec![step(1, "RESTART_SERVICE 'WinDefend'")]);
    fail_plan.verify_criteria = vec!["CHECK_SERVICE status 'WinDefend' == 'running'".into()];
    let fail_res = interp_fail.execute(&fail_plan).await;
    assert!(!fail_res.success);
    assert_eq!(fail_res.error.as_deref(), Some("verification failed"));
  }

  #[tokio::test]
  async fn bug108_predicates_fail_closed_on_unrecognized_mutating_missing_and_error_cases() {
    // 1. Mutating op with predicate in VERIFY must NEVER execute
    let (interp_mut, exec_mut) = make_real_interpreter(
      MockExecutor::always_succeed(),
      MockSafety::allow_all(),
      default_config(),
    );
    let mut_plan = simple_plan(vec![step_with_on_fail(
      1,
      "VERIFY DELETE_FILE '/tmp/evil' == 'ok'",
      "ABORT",
    )]);
    let mut_res = interp_mut.execute(&mut_plan).await;
    assert!(!mut_res.success);
    assert_eq!(exec_mut.get_call_count(), 0);

    // 2. Unrecognized op in IF fails closed without executing
    let (interp_unk, exec_unk) = make_real_interpreter(
      MockExecutor::always_succeed(),
      MockSafety::allow_all(),
      default_config(),
    );
    let unk_plan = simple_plan(vec![
      step(1, "IF BOGUS_OP foo == 'bar'"),
      step(2, "FLUSH_DNS"),
      step(3, "END_IF"),
    ]);
    let unk_res = interp_unk.execute(&unk_plan).await;
    assert!(unk_res.success);
    assert_eq!(exec_unk.get_call_count(), 0);
    assert_eq!(unk_res.steps_skipped, 3);

    // 3. Executor error fails closed even for `!=` and `== false`
    let (interp_err, _) = make_real_interpreter(
      MockExecutor::new(vec![Err(InterpreterError::Execution(
        "spawn failed".into(),
      ))]),
      MockSafety::allow_all(),
      default_config(),
    );
    let err_plan = simple_plan(vec![step_with_on_fail(
      1,
      "VERIFY CHECK_SERVICE status 'WinDefend' != 'stopped'",
      "ABORT",
    )]);
    let err_res = interp_err.execute(&err_plan).await;
    assert!(!err_res.success);

    // 4. Empty / non-numeric output fails closed on numeric `< 10`
    let (interp_nan, _) = make_real_interpreter(
      MockExecutor::new(vec![Ok(CommandResult {
        exit_code: 0,
        stdout: String::new(),
        stderr: String::new(),
      })]),
      MockSafety::allow_all(),
      default_config(),
    );
    let nan_plan = simple_plan(vec![step_with_on_fail(
      1,
      "VERIFY CHECK_DISK space / < 10",
      "ABORT",
    )]);
    let nan_res = interp_nan.execute(&nan_plan).await;
    assert!(!nan_res.success);

    // 5. Variable & simple literal comparisons still work; unset $var fails closed for `!=`
    let (interp_var, _) = make_real_interpreter(
      MockExecutor::new(vec![Ok(CommandResult {
        exit_code: 0,
        stdout: "15".into(),
        stderr: String::new(),
      })]),
      MockSafety::allow_all(),
      default_config(),
    );
    let var_plan = simple_plan(vec![
      step(1, "GET_OS_VERSION → $ver"),
      step(2, "IF $ver >= 10"),
      step(3, "IF 'ok' == 'ok'"),
      step(4, "LOG matched"),
      step(5, "END_IF"),
      step(6, "END_IF"),
      step(7, "IF $missing != 'stopped'"),
      step(8, "LOG should_skip"),
      step(9, "END_IF"),
    ]);
    let var_res = interp_var.execute(&var_plan).await;
    assert!(var_res.success);
    assert_eq!(var_res.steps_completed, 6);
    assert_eq!(var_res.steps_skipped, 3);
  }

  #[tokio::test]
  async fn bug108_check_dns_empty_exit_zero_and_check_disk_real_df_table_fail_closed() {
    // 1. `dig +short bad.example` exits 0 with empty stdout -> MUST fail VERIFY and trigger ROLLBACK
    let (interp_dns, exec_dns) = make_real_interpreter(
      MockExecutor::new(vec![
        // CHECK_DNS resolves 'bad.example' -> exit 0, empty stdout (NXDOMAIN)
        Ok(CommandResult {
          exit_code: 0,
          stdout: String::new(),
          stderr: String::new(),
        }),
        // Rollback FLUSH_DNS
        Ok(CommandResult {
          exit_code: 0,
          stdout: "ok".into(),
          stderr: String::new(),
        }),
      ]),
      MockSafety::allow_all(),
      default_config(),
    );
    let mut dns_plan = simple_plan(vec![step_with_on_fail(
      1,
      "VERIFY CHECK_DNS resolves 'bad.example' == true ON_FAIL ROLLBACK",
      "ROLLBACK",
    )]);
    dns_plan.rollback_steps = vec![step(1, "FLUSH_DNS")];
    let dns_res = interp_dns.execute(&dns_plan).await;
    assert!(
      !dns_res.success,
      "empty dig +short stdout with exit 0 must not pass CHECK_DNS == true"
    );
    assert!(dns_res.rollback_performed);
    assert_eq!(
      exec_dns.get_commands(),
      vec!["check_dns bad.example", "flush_dns "]
    );

    // 2. Real multi-line `df -g /` table: 2 GiB free fails `CHECK_DISK space / 50 == true` and rolls back
    let df_low = "Filesystem     1G-blocks Used Available Capacity iused ifree %iused  Mounted on\n\
                  /dev/disk3s1s1       460  458         2    99%    404k  2.2G    0%   /";
    let (interp_low, exec_low) = make_real_interpreter(
      MockExecutor::new(vec![
        Ok(CommandResult {
          exit_code: 0,
          stdout: df_low.into(),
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
    let mut low_plan = simple_plan(vec![step_with_on_fail(
      1,
      "VERIFY CHECK_DISK space / 50 == true ON_FAIL ROLLBACK",
      "ROLLBACK",
    )]);
    low_plan.rollback_steps = vec![step(1, "FLUSH_DNS")];
    let low_res = interp_low.execute(&low_plan).await;
    assert!(!low_res.success);
    assert!(low_res.rollback_performed);
    assert_eq!(exec_low.get_commands(), vec!["check_disk /", "flush_dns "]);

    // 3. Real multi-line `df -g /` table: 215 GiB free passes `CHECK_DISK space / 50 == true` and `> 100`
    let df_high = "Filesystem     1G-blocks Used Available Capacity iused ifree %iused  Mounted on\n\
                   /dev/disk3s1s1       460   10       215     5%    404k  2.2G    0%   /";
    let (interp_high, _) = make_real_interpreter(
      MockExecutor::new(vec![
        Ok(CommandResult {
          exit_code: 0,
          stdout: df_high.into(),
          stderr: String::new(),
        }),
        Ok(CommandResult {
          exit_code: 0,
          stdout: df_high.into(),
          stderr: String::new(),
        }),
      ]),
      MockSafety::allow_all(),
      default_config(),
    );
    let high_plan = simple_plan(vec![
      step_with_on_fail(
        1,
        "VERIFY CHECK_DISK space / 50 == true ON_FAIL ABORT",
        "ABORT",
      ),
      step_with_on_fail(2, "VERIFY CHECK_DISK space / > 100 ON_FAIL ABORT", "ABORT"),
    ]);
    let high_res = interp_high.execute(&high_plan).await;
    assert!(high_res.success, "error: {:?}", high_res.error);
  }

  #[tokio::test]
  async fn bug108_bare_check_dns_empty_exit_zero_fails_closed_and_rolls_back() {
    let (interp, exec) = make_real_interpreter(
      MockExecutor::new(vec![
        // Bare `VERIFY CHECK_DNS resolves 'bad.example'` -> dig +short exit 0 + empty stdout
        Ok(CommandResult {
          exit_code: 0,
          stdout: String::new(),
          stderr: String::new(),
        }),
        // Rollback FLUSH_DNS
        Ok(CommandResult {
          exit_code: 0,
          stdout: "ok".into(),
          stderr: String::new(),
        }),
      ]),
      MockSafety::allow_all(),
      default_config(),
    );
    let mut plan = simple_plan(vec![step_with_on_fail(
      1,
      "VERIFY CHECK_DNS resolves 'bad.example' ON_FAIL ROLLBACK",
      "ROLLBACK",
    )]);
    plan.rollback_steps = vec![step(1, "FLUSH_DNS")];

    let res = interp.execute(&plan).await;
    assert!(
      !res.success,
      "bare VERIFY CHECK_DNS with empty exit-0 stdout must fail closed"
    );
    assert!(res.rollback_performed);
    assert_eq!(
      exec.get_commands(),
      vec!["check_dns bad.example", "flush_dns "]
    );
  }

  #[tokio::test]
  async fn from_raw_parses_and_executes_pre_flight_with_if_and_continue() {
    let raw = serde_json::json!({
      "package_id": "com.test.preflight",
      "execution": {
        "pre_flight": [
          { "step": 1, "op": "IF CHECK_FILE exists '/tmp/nonexistent-preflight.conf'", "on_fail": "CONTINUE" },
          { "step": 2, "op": "LOG 'inside-if'", "on_fail": "CONTINUE" },
          { "step": 3, "op": "END_IF", "on_fail": "CONTINUE" },
          { "step": 4, "op": "READ_REGISTRY 'HKLM\\SOFTWARE\\JustFixIt\\Test' → $prev_reg_1", "on_fail": "CONTINUE" }
        ],
        "steps": [
          { "step": 1, "op": "FLUSH_DNS", "on_fail": "ROLLBACK" }
        ]
      },
      "rollback": { "steps": [{ "step": 1, "op": "LOG 'rollback'", "on_fail": "LOG_WARNING" }] }
    });
    let plan = JfxExecutionPlan::from_raw(&raw).expect("valid plan");
    assert_eq!(plan.pre_flight.len(), 4);

    let (interp, exec) = make_real_interpreter(
      MockExecutor::new(vec![
        // step 1 IF CHECK_FILE -> missing (exit 1) -> skips LOG inside IF
        Ok(CommandResult {
          exit_code: 1,
          stdout: String::new(),
          stderr: String::new(),
        }),
        // step 4 READ_REGISTRY missing (exit 1) -> allowed because on_fail: CONTINUE
        Ok(CommandResult {
          exit_code: 1,
          stdout: String::new(),
          stderr: "not found".into(),
        }),
        // main step 1 FLUSH_DNS
        Ok(CommandResult {
          exit_code: 0,
          stdout: "ok".into(),
          stderr: String::new(),
        }),
      ]),
      MockSafety::allow_all(),
      default_config(),
    );

    let res = interp.execute(&plan).await;
    assert!(res.success, "error: {:?}", res.error);
    assert_eq!(res.steps_completed, 1);
    assert!(exec.get_commands().iter().any(|c| c.contains("flush_dns")));

    // Malformed or step-less object entries in execution.pre_flight must fail closed.
    let malformed_pf = serde_json::json!({
      "package_id": "com.test.bad-preflight",
      "execution": {
        "pre_flight": [{ "op": "LOG 'missing-step-number'" }],
        "steps": [{ "step": 1, "op": "FLUSH_DNS", "on_fail": "ROLLBACK" }]
      }
    });
    assert!(
      JfxExecutionPlan::from_raw(&malformed_pf).is_err(),
      "pre_flight object missing required step field must fail closed"
    );
  }

  struct RealWindowsTranslator;
  impl PlatformTranslator for RealWindowsTranslator {
    fn translate(&self, op: &JfxOperation) -> Result<PlatformCommand, InterpreterError> {
      crate::platform::PlatformTranslator::translate(
        &crate::platform::windows::WindowsTranslator,
        op,
      )
      .map_err(|e| InterpreterError::Translate(e.to_string()))
    }
    fn platform_name(&self) -> &'static str {
      "windows"
    }
  }

  #[tokio::test]
  async fn test_rollback_honors_if_guards_and_windows_read_set_registry_value_roundtrip() {
    let executor = Arc::new(MockExecutor::new(vec![
      // 1. pre_flight READ_REGISTRY without /v fails (value target, not subkey)
      Ok(CommandResult {
        exit_code: 1,
        stdout: String::new(),
        stderr: "ERROR: unable to find registry key or value".into(),
      }),
      // 2. fallback READ_REGISTRY with /v returns formatted reg.exe output with spaces
      Ok(CommandResult {
        exit_code: 0,
        stdout:
          "HKEY_CURRENT_USER\\Software\\TestApp\r\n    InstallRoot    REG_SZ    Program Files\r\n"
            .into(),
        stderr: String::new(),
      }),
      // 3. main step FLUSH_DNS fails to trigger rollback
      Ok(CommandResult {
        exit_code: 1,
        stdout: String::new(),
        stderr: "forced failure".into(),
      }),
      // 4. rollback IF CHECK_FILE -> missing (exit 1) -> must skip RESTORE_FILE
      Ok(CommandResult {
        exit_code: 1,
        stdout: String::new(),
        stderr: "missing".into(),
      }),
      // 5. rollback SET_REGISTRY restores captured "Program Files" value
      Ok(CommandResult {
        exit_code: 0,
        stdout: "The operation completed successfully.".into(),
        stderr: String::new(),
      }),
    ]));

    let interpreter = JfxInterpreter::new(
      Box::new(RealParser),
      Box::new(RealWindowsTranslator),
      Box::new(MockExecutorWrapper(Arc::clone(&executor))),
      Box::new(MockSafety::allow_all()),
      default_config(),
    );

    let raw = serde_json::json!({
      "package_id": "com.test.rollback-if-registry",
      "execution": {
        "pre_flight": [
          {
            "step": 1,
            "op": "READ_REGISTRY 'HKCU\\Software\\TestApp\\InstallRoot' → $prev_reg_1",
            "on_fail": "CONTINUE"
          }
        ],
        "steps": [
          { "step": 1, "op": "FLUSH_DNS", "on_fail": "ROLLBACK" }
        ]
      },
      "rollback": {
        "supported": true,
        "steps": [
          { "step": 1, "op": "IF CHECK_FILE exists 'C:\\Temp\\demo.cfg.bak'" },
          { "step": 2, "op": "RESTORE_FILE 'C:\\Temp\\demo.cfg' 'C:\\Temp\\demo.cfg.bak'" },
          { "step": 3, "op": "END_IF" },
          { "step": 4, "op": "IF $prev_reg_1" },
          { "step": 5, "op": "SET_REGISTRY 'HKCU\\Software\\TestApp' 'InstallRoot' '$prev_reg_1'" },
          { "step": 6, "op": "END_IF" },
          { "step": 7, "op": "IF $unset_reg" },
          { "step": 8, "op": "DELETE_FILE 'C:\\Temp\\demo.cfg'" },
          { "step": 9, "op": "END_IF" }
        ]
      }
    });
    let plan = JfxExecutionPlan::from_raw(&raw).expect("valid plan");
    let res = interpreter.execute(&plan).await;
    assert!(!res.success);
    assert!(res.rollback_performed);

    let cmds = executor.get_commands();
    assert!(
      cmds
        .iter()
        .any(|c| c == "reg.exe query HKCU\\Software\\TestApp /v InstallRoot"),
      "expected fallback reg.exe /v query, got {cmds:?}"
    );
    assert!(
      cmds
        .iter()
        .any(|c| c == "reg.exe add HKCU\\Software\\TestApp /v InstallRoot /d Program Files /f"),
      "expected rollback SET_REGISTRY restoring 'Program Files', got {cmds:?}"
    );
    assert!(
      !cmds
        .iter()
        .any(|c| c.contains("restore-file") || c.contains("del ")),
      "false IF rollback blocks must be skipped, got {cmds:?}"
    );
  }
}
