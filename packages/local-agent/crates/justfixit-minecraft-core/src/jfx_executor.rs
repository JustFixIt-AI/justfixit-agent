//! Deterministic JFX package executor.
//!
//! Executes JFX packages through a strict pipeline:
//! 1. Pre-validate all operations and arguments
//! 2. Run pre-flight checks
//! 3. Execute main steps with rollback-on-failure
//! 4. Run post-flight steps
//! 5. Run verification steps
//!
//! All filesystem access goes through the `FileSystem` trait for WASM compatibility.
//! Operations that need native I/O return `JfxError::RequiresNative`.

use crate::jfx_ops::{JfxError, JfxValue, OpContext, execute_op, lookup_op, resolve_vars};
use crate::{ArchiveReader, FileSystem};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tracing::{debug, error, info, warn};

// ---------------------------------------------------------------------------
// Changed-path tracking
// ---------------------------------------------------------------------------

/// Context variable holding the absolute paths this run changed.
///
/// MR !67 QA Defect B1 (issue #1): `changed_paths` came back `[]` after a
/// loader-mismatch run that swapped a jar and rewrote `launcher_profiles.json`.
///
/// Two writers append to it, in order and without duplicates:
/// - the executor itself, for every core file op that succeeded (see
///   [`changed_paths_of_op`]), e.g. `JSON_SET` on `launcher_profiles.json`;
/// - native handlers, which know the exact files behind a directory-level
///   op (the jar `REPLACE_MISMATCHED_MODS` swapped, the jar
///   `RESOLVE_MISSING_DEPS` installed). Their `mods_dir`/`mc_dir` path args
///   are deliberately NOT recorded: that would turn a one-jar change into a
///   whole-folder restore.
pub const CHANGED_PATHS_VAR: &str = "_changed_paths";

/// Append `paths` to [`CHANGED_PATHS_VAR`] in `ctx`, skipping duplicates.
pub fn record_changed_paths<I, S>(ctx: &mut HashMap<String, JfxValue>, paths: I)
where
  I: IntoIterator<Item = S>,
  S: Into<String>,
{
  let entry = ctx
    .entry(CHANGED_PATHS_VAR.to_string())
    .or_insert_with(|| JfxValue::List(Vec::new()));
  if !matches!(entry, JfxValue::List(_)) {
    *entry = JfxValue::List(Vec::new());
  }
  if let JfxValue::List(list) = entry {
    for p in paths {
      let p = p.into();
      if !p.is_empty() && !list.contains(&p) {
        list.push(p);
      }
    }
  }
}

/// The path args of a core file op that name something the op changed.
///
/// Sources of copies/backups are only read, so they are not listed; both ends
/// of a move/rename change. Native mod ops return nothing here (see
/// [`CHANGED_PATHS_VAR`]).
fn changed_paths_of_op(op: &str) -> &'static [&'static str] {
  match op {
    "JSON_SET" => &["file"],
    "WRITE_FILE" | "DELETE_FILE" | "CREATE_DIR" | "DELETE_DIR" => &["path"],
    "BACKUP_DIR" | "BACKUP_FILE" | "COPY_FILE" => &["dest"],
    "MOVE_FILE" | "RENAME_DIR" => &["source", "dest"],
    _ => &[],
  }
}

// ---------------------------------------------------------------------------
// Path safety
// ---------------------------------------------------------------------------

const DENIED_PREFIXES: &[&str] = &[
  "/etc",
  "/private/etc",
  "/System",
  "/usr",
  "/bin",
  "/sbin",
  "/var",
  "/private/var",
  "/Library/LaunchDaemons",
  "/Library/LaunchAgents",
  "C:\\Windows",
  "C:\\Program Files",
  "C:\\Program Files (x86)",
];

fn normalize_lexical_path(raw: &str) -> Result<String, JfxError> {
  if raw.is_empty() || raw.chars().any(|c| c.is_control()) {
    return Err(JfxError::PathDenied {
      path: raw.to_string(),
      prefix: "control-or-empty".to_string(),
    });
  }
  // Normalize backslashes FIRST so mixed-slash UNC/device paths (`\/host\share`,
  // `/\?\C:\...`, `\??\...`) are caught uniformly before segment parsing (#196).
  let replaced = raw.replace('\\', "/");
  if replaced.starts_with("//") || replaced.starts_with("/??/") {
    return Err(JfxError::PathDenied {
      path: raw.to_string(),
      prefix: "unc-or-device".to_string(),
    });
  }
  // Reject colons everywhere except a valid absolute Windows drive prefix `X:/...`
  // (blocks drive-relative `C:foo` and NTFS Alternate Data Streams `file:stream`).
  let bytes = replaced.as_bytes();
  let has_drive_prefix =
    bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/';
  let colon_scan_from = if has_drive_prefix { 2 } else { 0 };
  if replaced[colon_scan_from..].contains(':') {
    return Err(JfxError::PathDenied {
      path: raw.to_string(),
      prefix: "invalid-colon".to_string(),
    });
  }
  // Reject parent traversal (`..`) and Windows trailing dot/space segments
  // (`C:\Windows.\System32` would otherwise bypass lexical prefix checks).
  for seg in replaced.split('/') {
    if seg == ".." {
      return Err(JfxError::PathDenied {
        path: raw.to_string(),
        prefix: "..".to_string(),
      });
    }
    if !seg.is_empty() && seg != "." && (seg.ends_with('.') || seg.ends_with(' ')) {
      return Err(JfxError::PathDenied {
        path: raw.to_string(),
        prefix: "trailing-dot-or-space".to_string(),
      });
    }
  }
  // Collapse redundant slashes and `.` segments while preserving leading `/` or drive prefix.
  let is_abs = replaced.starts_with('/');
  let mut parts: Vec<&str> = Vec::new();
  for seg in replaced.split('/') {
    if seg.is_empty() || seg == "." {
      continue;
    }
    parts.push(seg);
  }
  let mut out = if is_abs {
    format!("/{}", parts.join("/"))
  } else {
    parts.join("/")
  };
  if out.is_empty() && is_abs {
    out.push('/');
  }
  Ok(out)
}

fn path_has_boundary_prefix(path: &str, prefix: &str, case_insensitive: bool) -> bool {
  let p_trim = prefix.trim_end_matches('/');
  if p_trim.is_empty() {
    return false;
  }
  let (a, b) = if case_insensitive {
    (path.to_ascii_lowercase(), p_trim.to_ascii_lowercase())
  } else {
    (path.to_string(), p_trim.to_string())
  };
  a == b || a.starts_with(&format!("{b}/"))
}

/// True only if `path` is a strict descendant (at least one child segment) of `dir`.
fn is_strict_child_of(path: &str, dir: &str) -> bool {
  let p = dir.trim_end_matches('/');
  path
    .strip_prefix(p)
    .and_then(|rest| rest.strip_prefix('/'))
    .is_some_and(|child| !child.is_empty())
}

/// True only for an anchored Windows per-user temp descendant:
/// `<drive>:/users/<single-user-segment>/appdata/local/temp/<child>` (#196).
fn is_anchored_windows_temp_child(normalized: &str) -> bool {
  let lower = normalized.to_ascii_lowercase();
  let bytes = lower.as_bytes();
  if !(bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/') {
    return false;
  }
  let Some(after_users) = lower[3..].strip_prefix("users/") else {
    return false;
  };
  let Some((user_seg, rest)) = after_users.split_once('/') else {
    return false;
  };
  if user_seg.is_empty() || user_seg == "." || user_seg == ".." {
    return false;
  }
  rest
    .strip_prefix("appdata/local/temp/")
    .is_some_and(|child| !child.is_empty())
}

fn is_macos_var_folders_temp_child(normalized: &str) -> bool {
  is_strict_child_of(normalized, "/var/folders")
    || is_strict_child_of(normalized, "/private/var/folders")
}

fn validate_path(path: &str, instance_path: &str) -> Result<(), JfxError> {
  let normalized = normalize_lexical_path(path)?;

  // Strict temp descendant checks (never matching root temp dirs themselves or
  // unanchored substrings like `/etc/AppData/Local/Temp/x`, #196).
  let is_var_folders_temp = is_macos_var_folders_temp_child(&normalized);
  let is_temp = is_strict_child_of(&normalized, "/tmp")
    || is_strict_child_of(&normalized, "/private/tmp")
    || is_var_folders_temp
    || is_anchored_windows_temp_child(&normalized);

  // Enforce DENIED_PREFIXES unconditionally (exempting only `/var` & `/private/var`
  // for macOS per-user `/var/folders/...` temp paths).
  for prefix in DENIED_PREFIXES {
    if is_var_folders_temp && (*prefix == "/var" || *prefix == "/private/var") {
      continue;
    }
    let norm_prefix = prefix.replace('\\', "/");
    if path_has_boundary_prefix(&normalized, &norm_prefix, true) {
      return Err(JfxError::PathDenied {
        path: path.to_string(),
        prefix: prefix.to_string(),
      });
    }
  }

  // Fail closed when instance_path is empty; otherwise require path to be within
  // instance_path (component-boundary matched) or a strict system temp child.
  if instance_path.is_empty() {
    if !is_temp {
      return Err(JfxError::PathOutsideInstance {
        path: path.to_string(),
        instance: instance_path.to_string(),
      });
    }
    return Ok(());
  }

  let norm_instance = normalize_lexical_path(instance_path)?;
  let is_windows_like = norm_instance.len() >= 2 && norm_instance.as_bytes()[1] == b':';
  let is_within_instance = path_has_boundary_prefix(&normalized, &norm_instance, is_windows_like);

  if !is_within_instance && !is_temp {
    return Err(JfxError::PathOutsideInstance {
      path: path.to_string(),
      instance: instance_path.to_string(),
    });
  }

  Ok(())
}

// ---------------------------------------------------------------------------
// JFX step and package types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JfxStep {
  pub step: u32,
  pub op: String,
  pub args: HashMap<String, String>,
  pub capture: Option<String>,
  pub on_fail: OnFail,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum OnFail {
  #[default]
  Rollback,
  Continue,
  LogWarning,
  Abort,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JfxPackageSpec {
  pub jfx_version: String,
  pub package_id: String,
  pub version: String,
  pub metadata: serde_json::Value,
  pub signatures: serde_json::Value,
  pub pre_flight: Vec<JfxStep>,
  pub steps: Vec<JfxStep>,
  pub post_flight: Vec<JfxStep>,
  pub rollback: Vec<JfxStep>,
  pub verification: Vec<JfxStep>,
}

// ---------------------------------------------------------------------------
// Execution outcome
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
// Four independent facts about one run, serialized as-is into IPC outcomes;
// an enum would lose combinations the orchestrator needs (ADR 0001 §4a).
#[allow(clippy::struct_excessive_bools)]
pub struct ExecutionOutcome {
  pub success: bool,
  pub steps_completed: usize,
  pub steps_total: usize,
  pub rollback_performed: bool,
  pub log: Vec<StepLog>,
  pub error: Option<String>,
  /// True when the package stopped in `pre_flight`, i.e. before any main
  /// step ran. Pre-flight only detects and checks, so such a package made no
  /// changes; callers must not treat it as a reason to roll back other,
  /// independent fixes (see ADR 0001, "Pre-flight failures are skips").
  #[serde(default)]
  pub preflight_failed: bool,
  /// True when any non-read-only op was attempted for real. A package that
  /// failed with `changes_attempted == false` left the instance untouched.
  #[serde(default)]
  pub changes_attempted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepLog {
  pub step: u32,
  pub op: String,
  pub status: StepStatus,
  pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum StepStatus {
  Success,
  Failed,
  Skipped,
  RolledBack,
}

// ---------------------------------------------------------------------------
// Validation result
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct ValidationResult {
  pub valid: bool,
  pub errors: Vec<String>,
}

// ---------------------------------------------------------------------------
// Native operation handler
// ---------------------------------------------------------------------------

/// Trait for handling operations that need native (non-WASM) capabilities.
///
/// The CLI crate implements this to provide file deletion, renaming, network
/// access, and system scanning that the core crate cannot do via FileSystem.
pub trait NativeOpHandler {
  fn execute_native(
    &self,
    op: &str,
    args: &HashMap<String, String>,
    ctx: &mut HashMap<String, JfxValue>,
  ) -> Result<Option<JfxValue>, JfxError>;
}

/// No-op native handler that rejects all native operations.
pub struct NoNativeHandler;

impl NativeOpHandler for NoNativeHandler {
  fn execute_native(
    &self,
    op: &str,
    _args: &HashMap<String, String>,
    _ctx: &mut HashMap<String, JfxValue>,
  ) -> Result<Option<JfxValue>, JfxError> {
    Err(JfxError::RequiresNative(op.to_string()))
  }
}

// ---------------------------------------------------------------------------
// Executor
// ---------------------------------------------------------------------------

pub struct JfxExecutor<'a> {
  context: HashMap<String, JfxValue>,
  fs: &'a dyn FileSystem,
  ar: &'a dyn ArchiveReader,
  instance_path: String,
  system_ram: u64,
  dry_run: bool,
  guide_mode: bool,
  execution_log: Vec<StepLog>,
  native_handler: &'a dyn NativeOpHandler,
  /// Set once a non-read-only op has been *attempted* for real (not dry run /
  /// guide mode). Conservative: an op that failed half-way still counts.
  changes_attempted: bool,
  /// Artifact paths this run had to move to a unique name because the
  /// package's fixed name was already taken by something of the user's
  /// (requested -> actual). Applied to every later path arg of this package,
  /// rollback included. See [`Self::claim_artifact_path`].
  path_redirects: Vec<(String, String)>,
  /// Artifact paths this run created itself (never redirected again).
  claimed: std::collections::HashSet<String>,
  /// Which phase is running; artifact names are claimed only in `Main`.
  phase: Phase,
  /// Virtual files created by earlier `Main` steps during dry-run.
  dry_run_virtual_files: std::collections::HashSet<String>,
  /// Files deleted/moved away by earlier `Main` steps during dry-run.
  dry_run_deleted_files: std::collections::HashSet<String>,
}

/// Executor phase, as far as artifact-name claiming cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
  Main,
  Other,
}

impl<'a> JfxExecutor<'a> {
  pub fn new(
    fs: &'a dyn FileSystem,
    ar: &'a dyn ArchiveReader,
    instance_path: &str,
    system_ram: u64,
  ) -> Self {
    Self {
      context: HashMap::new(),
      fs,
      ar,
      instance_path: instance_path.to_string(),
      system_ram,
      dry_run: false,
      guide_mode: false,
      execution_log: Vec::new(),
      native_handler: &NoNativeHandler,
      changes_attempted: false,
      path_redirects: Vec::new(),
      claimed: std::collections::HashSet::new(),
      phase: Phase::Other,
      dry_run_virtual_files: std::collections::HashSet::new(),
      dry_run_deleted_files: std::collections::HashSet::new(),
    }
  }

  pub fn with_dry_run(mut self, dry_run: bool) -> Self {
    self.dry_run = dry_run;
    self
  }

  pub fn with_guide_mode(mut self, guide_mode: bool) -> Self {
    self.guide_mode = guide_mode;
    self
  }

  pub fn with_native_handler(mut self, handler: &'a dyn NativeOpHandler) -> Self {
    self.native_handler = handler;
    self
  }

  pub fn set_variable(&mut self, name: &str, value: JfxValue) {
    self.context.insert(name.to_string(), value);
  }

  pub fn get_variable(&self, name: &str) -> Option<&JfxValue> {
    self.context.get(name)
  }

  pub fn context(&self) -> &HashMap<String, JfxValue> {
    &self.context
  }

  pub fn execution_log(&self) -> &[StepLog] {
    &self.execution_log
  }

  // -----------------------------------------------------------------------
  // Pre-validation
  // -----------------------------------------------------------------------

  pub fn pre_validate(&self, package: &JfxPackageSpec) -> ValidationResult {
    let mut errors = Vec::new();

    let all_phases: Vec<(&str, &[JfxStep])> = vec![
      ("pre_flight", &package.pre_flight),
      ("steps", &package.steps),
      ("post_flight", &package.post_flight),
      ("rollback", &package.rollback),
      ("verification", &package.verification),
    ];

    for (phase_name, steps) in &all_phases {
      for step in *steps {
        // Check op is known
        let spec = match lookup_op(&step.op) {
          Some(s) => s,
          None => {
            errors.push(format!(
              "{phase_name} step {}: unknown operation '{}'",
              step.step, step.op
            ));
            continue;
          }
        };

        // Check required args present (may contain $var refs, but key must exist)
        for &required in spec.required_args {
          if !step.args.contains_key(required) {
            errors.push(format!(
              "{phase_name} step {}: operation '{}' missing required arg '{}'",
              step.step, step.op, required
            ));
          }
        }

        // Validate capture makes sense
        if step.capture.is_some() && !spec.produces_value {
          errors.push(format!(
            "{phase_name} step {}: operation '{}' does not produce a value but has capture",
            step.step, step.op
          ));
        }
      }
    }

    // Verify rollback section exists if there are modifying steps
    let has_modifying_steps = package.steps.iter().any(|s| {
      matches!(
        s.op.as_str(),
        "WRITE_FILE"
          | "COPY_FILE"
          | "MOVE_FILE"
          | "DELETE_FILE"
          | "CREATE_DIR"
          | "DELETE_DIR"
          | "RENAME_DIR"
          | "JSON_SET"
          | "BACKUP_DIR"
          | "BACKUP_FILE"
          | "DISABLE_MISMATCHED_MODS"
          | "REPLACE_MISMATCHED_MODS"
          | "DEDUPLICATE_MODS"
          | "DISABLE_SUSPECTED_MODS"
          | "RESOLVE_MISSING_DEPS"
          | "UPDATE_MODS"
      )
    });

    if has_modifying_steps && package.rollback.is_empty() {
      errors.push("package has modifying steps but no rollback section".to_string());
    }

    ValidationResult {
      valid: errors.is_empty(),
      errors,
    }
  }

  /// Validate the package AND whether it applies to this instance: static
  /// `pre_validate`, then the `pre_flight` phase forced into dry-run. Only
  /// read-only ops (detection and REQUIRE_* gates) really run, so nothing on
  /// disk changes. A healthy instance with no problem signal is refused
  /// with the failing gate as the error. Captured variables stay in the
  /// executor context, the same as after a dry-run pre-flight.
  pub fn validate_applicability(&mut self, package: &JfxPackageSpec) -> ValidationResult {
    let v = self.pre_validate(package);
    if !v.valid {
      return v;
    }
    let saved = self.dry_run;
    self.dry_run = true;
    let r = self.run_phase("pre_flight", &package.pre_flight);
    self.dry_run = saved;
    match r {
      Ok(()) => ValidationResult {
        valid: true,
        errors: Vec::new(),
      },
      Err(e) => ValidationResult {
        valid: false,
        errors: vec![format!("not applicable (pre_flight gate): {e}")],
      },
    }
  }

  // -----------------------------------------------------------------------
  // Execution
  // -----------------------------------------------------------------------

  pub fn execute(&mut self, package: &JfxPackageSpec) -> ExecutionOutcome {
    info!(
        package_id = %package.package_id,
        version = %package.version,
        "starting JFX package execution"
    );

    // Pre-validate
    let validation = self.pre_validate(package);
    if !validation.valid {
      let msg = validation.errors.join("; ");
      error!(errors = %msg, "JFX package validation failed");
      return ExecutionOutcome {
        success: false,
        steps_completed: 0,
        steps_total: self.total_steps(package),
        rollback_performed: false,
        log: self.execution_log.clone(),
        error: Some(format!("Validation failed: {msg}")),
        changes_attempted: self.changes_attempted,
        preflight_failed: true,
      };
    }

    let total = self.total_steps(package);

    // Pre-flight
    if let Err(e) = self.run_phase("pre_flight", &package.pre_flight) {
      error!(error = %e, "pre-flight failed");
      return ExecutionOutcome {
        success: false,
        steps_completed: self.count_completed(),
        steps_total: total,
        rollback_performed: false,
        log: self.execution_log.clone(),
        error: Some(format!("Pre-flight failed: {e}")),
        changes_attempted: self.changes_attempted,
        preflight_failed: true,
      };
    }

    // Main steps
    let main_result = self.run_main_steps(&package.steps);
    if let Err(e) = main_result {
      error!(error = %e, "main steps failed, initiating rollback");
      let rollback_ok = self.run_rollback(&package.rollback);
      return ExecutionOutcome {
        success: false,
        steps_completed: self.count_completed(),
        steps_total: total,
        rollback_performed: rollback_ok,
        log: self.execution_log.clone(),
        error: Some(format!("Execution failed: {e}")),
        changes_attempted: self.changes_attempted,
        preflight_failed: false,
      };
    }

    // Post-flight
    if let Err(e) = self.run_phase("post_flight", &package.post_flight) {
      warn!(error = %e, "post-flight failed (non-fatal)");
    }

    // Verification
    if let Err(e) = self.run_phase("verification", &package.verification) {
      warn!(error = %e, "verification step failed");
      return ExecutionOutcome {
        success: false,
        steps_completed: self.count_completed(),
        steps_total: total,
        rollback_performed: false,
        log: self.execution_log.clone(),
        error: Some(format!("Verification failed: {e}")),
        changes_attempted: self.changes_attempted,
        preflight_failed: false,
      };
    }

    info!(
        package_id = %package.package_id,
        steps = self.count_completed(),
        "JFX package execution complete"
    );

    ExecutionOutcome {
      success: true,
      steps_completed: self.count_completed(),
      steps_total: total,
      rollback_performed: false,
      log: self.execution_log.clone(),
      error: None,
      changes_attempted: self.changes_attempted,
      preflight_failed: false,
    }
  }

  // -----------------------------------------------------------------------
  // Phase runners
  // -----------------------------------------------------------------------

  fn run_phase(&mut self, phase_name: &str, steps: &[JfxStep]) -> Result<(), JfxError> {
    for step in steps {
      debug!(phase = phase_name, step = step.step, op = %step.op, "executing step");
      self.execute_step(step)?;
    }
    Ok(())
  }

  fn run_main_steps(&mut self, steps: &[JfxStep]) -> Result<(), JfxError> {
    self.phase = Phase::Main;
    self.dry_run_virtual_files.clear();
    self.dry_run_deleted_files.clear();
    let result = self.run_main_steps_inner(steps);
    self.phase = Phase::Other;
    result
  }

  fn run_main_steps_inner(&mut self, steps: &[JfxStep]) -> Result<(), JfxError> {
    for step in steps {
      debug!(step = step.step, op = %step.op, "executing main step");
      match self.execute_step(step) {
        Ok(()) => {}
        Err(e) => match step.on_fail {
          OnFail::Rollback | OnFail::Abort => {
            self.execution_log.push(StepLog {
              step: step.step,
              op: step.op.clone(),
              status: StepStatus::Failed,
              message: e.to_string(),
            });
            return Err(e);
          }
          OnFail::Continue => {
            warn!(step = step.step, error = %e, "step failed, continuing");
            self.execution_log.push(StepLog {
              step: step.step,
              op: step.op.clone(),
              status: StepStatus::Failed,
              message: format!("Failed (continued): {e}"),
            });
          }
          OnFail::LogWarning => {
            warn!(step = step.step, error = %e, "step failed, logged as warning");
            self.execution_log.push(StepLog {
              step: step.step,
              op: step.op.clone(),
              status: StepStatus::Failed,
              message: format!("Warning: {e}"),
            });
          }
        },
      }
    }
    Ok(())
  }

  fn run_rollback(&mut self, steps: &[JfxStep]) -> bool {
    info!(steps = steps.len(), "running rollback");
    let mut all_ok = true;
    for step in steps {
      debug!(step = step.step, op = %step.op, "executing rollback step");
      match self.execute_step(step) {
        Ok(()) => {
          self.execution_log.push(StepLog {
            step: step.step,
            op: step.op.clone(),
            status: StepStatus::RolledBack,
            message: "rollback step completed".to_string(),
          });
        }
        Err(e) => {
          error!(step = step.step, error = %e, "rollback step failed");
          self.execution_log.push(StepLog {
            step: step.step,
            op: step.op.clone(),
            status: StepStatus::Failed,
            message: format!("Rollback failed: {e}"),
          });
          all_ok = false;
        }
      }
    }
    all_ok
  }

  // -----------------------------------------------------------------------
  // Step execution
  // -----------------------------------------------------------------------

  fn execute_step(&mut self, step: &JfxStep) -> Result<(), JfxError> {
    let spec = lookup_op(&step.op).ok_or_else(|| JfxError::UnknownOp(step.op.clone()))?;

    // Resolve args with variable substitution
    let mut resolved_args = HashMap::new();
    for (key, val) in &step.args {
      resolved_args.insert(key.clone(), resolve_vars(val, &self.context)?);
    }

    // Artifact names already taken by the user: redirect (see claim_artifact_path)
    for &path_arg in spec.path_args {
      if let Some(v) = resolved_args.get_mut(path_arg) {
        *v = self.apply_redirects(v);
      }
    }
    if self.phase == Phase::Main && !self.dry_run && !self.guide_mode {
      self.claim_artifact_path(&step.op, &mut resolved_args);
    }
    // Keep user-facing messages truthful about where things went.
    if step.op == "LOG"
      && let Some(m) = resolved_args.get_mut("message")
    {
      *m = self.redirect_in_text(m);
    }

    // Validate path args
    for &path_arg in spec.path_args {
      if let Some(path_val) = resolved_args.get(path_arg) {
        validate_path(path_val, &self.instance_path)?;
      }
    }

    // Guide mode: print template instead of executing
    if self.guide_mode || (spec.requires_elevation && self.dry_run) {
      let guide_msg = render_guide_template(spec.guide_template, &resolved_args);
      info!(guide = %guide_msg, "guide mode step");
      self.execution_log.push(StepLog {
        step: step.step,
        op: step.op.clone(),
        status: StepStatus::Skipped,
        message: format!("Guide: {guide_msg}"),
      });
      self.bind_placeholder_capture(step, "guide mode");
      return Ok(());
    }

    // Dry run: validate file-op sources in Main phase to match real execution,
    // then log without mutating disk — unless the op is read-only (pure
    // detection/computation), in which case it always runs for real so
    // later steps that reference its captured `$variable` still resolve.
    if self.dry_run && !spec.read_only {
      if self.phase == Phase::Main {
        self.validate_and_track_dry_run_step(&step.op, &resolved_args)?;
      }
      let guide_msg = render_guide_template(spec.guide_template, &resolved_args);
      self.execution_log.push(StepLog {
        step: step.step,
        op: step.op.clone(),
        status: StepStatus::Skipped,
        message: format!("Dry run: {guide_msg}"),
      });
      self.bind_placeholder_capture(step, "dry run");
      return Ok(());
    }

    if !spec.read_only {
      self.changes_attempted = true;
    }

    // Try core execution first; on RequiresNative, delegate to native handler
    let result = {
      let mut oc = OpContext {
        ctx: &mut self.context,
        fs: self.fs,
        ar: self.ar,
        instance_path: &self.instance_path,
        system_ram_bytes: self.system_ram,
      };
      execute_op(&step.op, &resolved_args, &mut oc)
    };

    let value = match result {
      Ok(v) => v,
      Err(JfxError::RequiresNative(_)) => {
        self
          .native_handler
          .execute_native(&step.op, &resolved_args, &mut self.context)?
      }
      Err(e) => return Err(e),
    };

    // Record what this op changed (QA Defect B1). Only reached for a real,
    // successful, non-read-only op: dry run and guide mode returned above.
    let touched: Vec<String> = changed_paths_of_op(&step.op)
      .iter()
      .filter_map(|arg| resolved_args.get(*arg).cloned())
      .collect();
    if !touched.is_empty() {
      record_changed_paths(&mut self.context, touched);
    }

    // Capture output variable
    if let Some(capture_name) = &step.capture
      && let Some(val) = value
    {
      self.context.insert(capture_name.clone(), val);
    }

    self.execution_log.push(StepLog {
      step: step.step,
      op: step.op.clone(),
      status: StepStatus::Success,
      message: "completed".to_string(),
    });

    Ok(())
  }

  // -----------------------------------------------------------------------
  // Helpers
  // -----------------------------------------------------------------------

  /// Match real execution's source-existence checks for `BACKUP_FILE`,
  /// `COPY_FILE`, and `MOVE_FILE` during `Main` dry-run so missing-source
  /// failures are never masked by dry-run skipping.
  fn validate_and_track_dry_run_step(
    &mut self,
    op: &str,
    resolved_args: &HashMap<String, String>,
  ) -> Result<(), JfxError> {
    match op {
      "BACKUP_FILE" | "COPY_FILE" => {
        if let Some(source) = resolved_args.get("source") {
          let exists = (self.fs.path_exists(source)
            && !self.dry_run_deleted_files.contains(source))
            || self.dry_run_virtual_files.contains(source);
          if !exists {
            return Err(JfxError::Io(format!("source file not found: {source}")));
          }
        }
        if let Some(dest) = resolved_args.get("dest") {
          self.dry_run_deleted_files.remove(dest);
          self.dry_run_virtual_files.insert(dest.clone());
        }
      }
      "MOVE_FILE" => {
        if let Some(source) = resolved_args.get("source") {
          let exists = (self.fs.path_exists(source)
            && !self.dry_run_deleted_files.contains(source))
            || self.dry_run_virtual_files.contains(source);
          if !exists {
            return Err(JfxError::Io(format!("source file not found: {source}")));
          }
          self.dry_run_virtual_files.remove(source);
          self.dry_run_deleted_files.insert(source.clone());
        }
        if let Some(dest) = resolved_args.get("dest") {
          self.dry_run_deleted_files.remove(dest);
          self.dry_run_virtual_files.insert(dest.clone());
        }
      }
      "WRITE_FILE" => {
        if let Some(path) = resolved_args.get("path") {
          self.dry_run_deleted_files.remove(path);
          self.dry_run_virtual_files.insert(path.clone());
        }
      }
      "DELETE_FILE" => {
        if let Some(path) = resolved_args.get("path") {
          self.dry_run_virtual_files.remove(path);
          self.dry_run_deleted_files.insert(path.clone());
        }
      }
      _ => {}
    }
    Ok(())
  }

  /// Rewrite `path` (or anything under it) through this run's redirects.
  fn apply_redirects(&self, path: &str) -> String {
    for (from, to) in &self.path_redirects {
      if path == from {
        return to.clone();
      }
      if let Some(rest) = path.strip_prefix(from.as_str())
        && (rest.starts_with('/') || rest.starts_with('\\'))
      {
        return format!("{to}{rest}");
      }
    }
    path.to_string()
  }

  /// Replace whole-path mentions of a redirected artifact inside free text.
  fn redirect_in_text(&self, text: &str) -> String {
    let mut out = text.to_string();
    for (from, to) in &self.path_redirects {
      let mut result = String::with_capacity(out.len());
      let mut rest = out.as_str();
      while let Some(i) = rest.find(from.as_str()) {
        let after = &rest[i + from.len()..];
        let boundary = after
          .chars()
          .next()
          .is_none_or(|c| !(c.is_alphanumeric() || matches!(c, '.' | '-' | '_')));
        result.push_str(&rest[..i]);
        result.push_str(if boundary { to } else { from });
        rest = after;
      }
      result.push_str(rest);
      out = result;
    }
    out
  }

  /// Packages write their safety copies to FIXED names next to the original
  /// (`mods` -> `mods.backup`, `launcher_profiles.json` -> `...json.backup`,
  /// Safe Mode's `mods` -> `mods.jfx-safe-mode`). When the user already has
  /// something at that name, a file or a folder, writing there either failed
  /// (`BACKUP_DIR` onto a plain file: os error 17, QA 0.1.3 issue #3) or,
  /// worse, overwrote/merged into the user's own data, and the package's
  /// rollback then renamed the user's entry over `mods`.
  ///
  /// So a forward step that creates such an artifact and finds the name
  /// taken (by anything this run did not create) uses a fresh sibling
  /// `<name>.jfx-<n>` instead and records the redirect; every later path arg
  /// of this package, including its rollback, follows it. The user's entry is
  /// never touched. Covered ops: `BACKUP_DIR`/`BACKUP_FILE` (dest), and a
  /// sideline `RENAME_DIR` whose dest is `<source>.<suffix>`. Restores
  /// (`X.backup -> X`) never match, so a live name is never redirected.
  fn claim_artifact_path(&mut self, op: &str, args: &mut HashMap<String, String>) {
    let Some(dest) = args.get("dest").cloned() else {
      return;
    };
    let claims = match op {
      "BACKUP_DIR" | "BACKUP_FILE" => true,
      "RENAME_DIR" => args.get("source").is_some_and(|src| {
        let base = |p: &str| p.rsplit(['/', '\\']).next().unwrap_or("").to_string();
        let (s, d) = (base(src), base(&dest));
        !s.is_empty()
          && d.len() > s.len() + 1
          && d.starts_with(&format!("{s}."))
          && self.fs.path_exists(src)
      }),
      _ => false,
    };
    if !claims {
      return;
    }
    if self.claimed.contains(&dest) || !self.fs.path_exists(&dest) {
      self.claimed.insert(dest);
      return;
    }
    let mut n = 1u32;
    let mut actual = format!("{dest}.jfx-{n}");
    while self.fs.path_exists(&actual) || self.claimed.contains(&actual) {
      n += 1;
      actual = format!("{dest}.jfx-{n}");
    }
    warn!(
      op = op,
      requested = %dest,
      actual = %actual,
      "artifact name already taken by the user's own file or folder; using a unique name and leaving theirs untouched"
    );
    self.claimed.insert(actual.clone());
    self.path_redirects.push((dest, actual.clone()));
    args.insert("dest".to_string(), actual);
  }

  /// A step that is skipped (dry run / guide mode) never produces its value,
  /// but later steps may still reference its `capture`. Without a binding
  /// they fail with "variable not found" (QA 0.1.3: loader-mismatch step 5
  /// `LOG ... $fix_result`). Bind a clearly-labelled placeholder so the
  /// preview renders; a real value from an earlier step is never overwritten.
  fn bind_placeholder_capture(&mut self, step: &JfxStep, mode: &str) {
    if let Some(capture_name) = &step.capture
      && !self.context.contains_key(capture_name)
    {
      self.context.insert(
        capture_name.clone(),
        JfxValue::String(format!("({mode}: {} not executed)", step.op)),
      );
    }
  }

  fn total_steps(&self, package: &JfxPackageSpec) -> usize {
    package.pre_flight.len()
      + package.steps.len()
      + package.post_flight.len()
      + package.verification.len()
  }

  fn count_completed(&self) -> usize {
    self
      .execution_log
      .iter()
      .filter(|l| l.status == StepStatus::Success || l.status == StepStatus::RolledBack)
      .count()
  }
}

fn render_guide_template(template: &str, args: &HashMap<String, String>) -> String {
  let mut result = template.to_string();
  for (key, val) in args {
    result = result.replace(&format!("{{{key}}}"), val);
  }
  result
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use crate::test_support::{NativeArchive, NativeFs};

  /// MR !67 QA Defect B1: core file ops record what they changed; reads and
  /// copy sources do not.
  #[test]
  fn changed_paths_are_recorded_without_duplicates() {
    assert_eq!(changed_paths_of_op("JSON_SET"), &["file"]);
    assert_eq!(changed_paths_of_op("BACKUP_FILE"), &["dest"]);
    assert_eq!(changed_paths_of_op("MOVE_FILE"), &["source", "dest"]);
    assert!(changed_paths_of_op("JSON_READ").is_empty());
    assert!(changed_paths_of_op("REPLACE_MISMATCHED_MODS").is_empty());

    let mut ctx = HashMap::new();
    record_changed_paths(&mut ctx, ["/i/a", "/i/b"]);
    record_changed_paths(&mut ctx, ["/i/b", "", "/i/c"]);
    assert_eq!(
      ctx.get(CHANGED_PATHS_VAR),
      Some(&JfxValue::List(vec![
        "/i/a".to_string(),
        "/i/b".to_string(),
        "/i/c".to_string()
      ]))
    );
  }

  fn make_package(steps: Vec<JfxStep>) -> JfxPackageSpec {
    JfxPackageSpec {
      jfx_version: "1.0".to_string(),
      package_id: "com.test.example".to_string(),
      version: "0.1.0".to_string(),
      metadata: serde_json::json!({}),
      signatures: serde_json::json!({}),
      pre_flight: Vec::new(),
      steps,
      post_flight: Vec::new(),
      rollback: Vec::new(),
      verification: Vec::new(),
    }
  }

  fn step(num: u32, op: &str, args: Vec<(&str, &str)>) -> JfxStep {
    JfxStep {
      step: num,
      op: op.to_string(),
      args: args
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect(),
      capture: None,
      on_fail: OnFail::Rollback,
    }
  }

  fn step_capture(num: u32, op: &str, args: Vec<(&str, &str)>, capture: &str) -> JfxStep {
    JfxStep {
      step: num,
      op: op.to_string(),
      args: args
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect(),
      capture: Some(capture.to_string()),
      on_fail: OnFail::Rollback,
    }
  }

  #[test]
  fn test_validate_empty_package() {
    let fs = NativeFs;
    let ar = NativeArchive;
    let executor = JfxExecutor::new(&fs, &ar, "/tmp/mc", 16 * 1024 * 1024 * 1024);
    let package = make_package(Vec::new());
    let result = executor.pre_validate(&package);
    assert!(result.valid);
    assert!(result.errors.is_empty());
  }

  #[test]
  fn test_validate_unknown_op() {
    let fs = NativeFs;
    let ar = NativeArchive;
    let executor = JfxExecutor::new(&fs, &ar, "/tmp/mc", 16 * 1024 * 1024 * 1024);
    let package = make_package(vec![step(1, "BOGUS_OP", vec![])]);
    let result = executor.pre_validate(&package);
    assert!(!result.valid);
    assert!(result.errors[0].contains("unknown operation"));
  }

  #[test]
  fn test_validate_missing_required_arg() {
    let fs = NativeFs;
    let ar = NativeArchive;
    let executor = JfxExecutor::new(&fs, &ar, "/tmp/mc", 16 * 1024 * 1024 * 1024);
    let package = make_package(vec![step(1, "COUNT_MODS", vec![])]);
    let result = executor.pre_validate(&package);
    assert!(!result.valid);
    assert!(result.errors[0].contains("missing required arg 'dir'"));
  }

  #[test]
  fn test_validate_modifying_without_rollback() {
    let fs = NativeFs;
    let ar = NativeArchive;
    let executor = JfxExecutor::new(&fs, &ar, "/tmp/mc", 16 * 1024 * 1024 * 1024);
    let package = make_package(vec![step(
      1,
      "WRITE_FILE",
      vec![("path", "/tmp/mc/test.txt"), ("content", "hello")],
    )]);
    let result = executor.pre_validate(&package);
    assert!(!result.valid);
    assert!(result.errors[0].contains("no rollback section"));
  }

  #[test]
  fn test_validate_capture_on_non_producing_op() {
    let fs = NativeFs;
    let ar = NativeArchive;
    let executor = JfxExecutor::new(&fs, &ar, "/tmp/mc", 16 * 1024 * 1024 * 1024);
    let package = make_package(vec![step_capture(
      1,
      "LOG",
      vec![("message", "hello")],
      "result",
    )]);
    let result = executor.pre_validate(&package);
    assert!(!result.valid);
    assert!(result.errors[0].contains("does not produce a value"));
  }

  #[test]
  fn test_path_validation_denied() {
    let result = validate_path("/etc/passwd", "/home/user/.minecraft");
    assert!(result.is_err());
    match result.unwrap_err() {
      JfxError::PathDenied { prefix, .. } => assert_eq!(prefix, "/etc"),
      other => panic!("expected PathDenied, got: {other}"),
    }
  }

  #[test]
  fn test_path_validation_outside_instance() {
    let result = validate_path("/home/other/file.txt", "/home/user/.minecraft");
    assert!(result.is_err());
    assert!(matches!(
      result.unwrap_err(),
      JfxError::PathOutsideInstance { .. }
    ));
  }

  #[test]
  fn test_path_validation_within_instance() {
    let result = validate_path(
      "/home/user/.minecraft/mods/test.jar",
      "/home/user/.minecraft",
    );
    assert!(result.is_ok());
  }

  #[test]
  fn test_path_validation_temp() {
    let result = validate_path("/tmp/jfx-work/file.txt", "/home/user/.minecraft");
    assert!(result.is_ok());
  }

  #[test]
  fn test_execute_log_step() {
    let fs = NativeFs;
    let ar = NativeArchive;
    let tmp = tempfile::TempDir::new().expect("create temp dir");
    let path = tmp.path().display().to_string();
    let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * 1024 * 1024 * 1024);

    let mut package = make_package(vec![step(1, "LOG", vec![("message", "hello from JFX")])]);
    package.rollback = vec![step(1, "LOG", vec![("message", "rolling back")])];

    let outcome = executor.execute(&package);
    assert!(outcome.success);
    assert_eq!(outcome.steps_completed, 1);
  }

  #[test]
  fn test_execute_detect_mc_dir() {
    let fs = NativeFs;
    let ar = NativeArchive;
    let tmp = tempfile::TempDir::new().expect("create temp dir");
    let path = tmp.path().display().to_string();
    let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * 1024 * 1024 * 1024);

    let package = make_package(vec![step_capture(1, "DETECT_MC_DIR", vec![], "mc_dir")]);

    let outcome = executor.execute(&package);
    assert!(outcome.success);
    assert_eq!(
      executor.get_variable("mc_dir"),
      Some(&JfxValue::String(path.clone()))
    );
  }

  #[test]
  fn test_execute_variable_chaining() {
    let fs = NativeFs;
    let ar = NativeArchive;
    let tmp = tempfile::TempDir::new().expect("create temp dir");
    let path = tmp.path().display().to_string();
    let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * 1024 * 1024 * 1024);

    let package = make_package(vec![
      step_capture(1, "GET_SYSTEM_RAM", vec![], "ram_mb"),
      step_capture(
        2,
        "CALCULATE_HEAP",
        vec![("ram_mb", "$ram_mb"), ("mod_count", "50")],
        "xmx_mb",
      ),
    ]);

    let outcome = executor.execute(&package);
    assert!(outcome.success);
    assert!(executor.get_variable("ram_mb").is_some());
    assert!(executor.get_variable("xmx_mb").is_some());
  }

  #[test]
  fn test_execute_write_and_read_file() {
    let fs = NativeFs;
    let ar = NativeArchive;
    let tmp = tempfile::TempDir::new().expect("create temp dir");
    let path = tmp.path().display().to_string();
    let test_file = format!("{path}/test.txt");
    let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * 1024 * 1024 * 1024);

    let mut package = make_package(vec![
      step(
        1,
        "WRITE_FILE",
        vec![("path", &test_file), ("content", "hello world")],
      ),
      step_capture(2, "READ_FILE", vec![("path", &test_file)], "content"),
    ]);
    package.rollback = vec![step(1, "LOG", vec![("message", "rollback")])];

    let outcome = executor.execute(&package);
    assert!(outcome.success, "error: {:?}", outcome.error);
    assert_eq!(
      executor.get_variable("content"),
      Some(&JfxValue::String("hello world".to_string()))
    );
  }

  #[test]
  fn test_execute_check_file() {
    let fs = NativeFs;
    let ar = NativeArchive;
    let tmp = tempfile::TempDir::new().expect("create temp dir");
    let path = tmp.path().display().to_string();
    let existing = format!("{path}/exists.txt");
    std::fs::write(&existing, b"data").expect("write file");

    let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * 1024 * 1024 * 1024);

    let package = make_package(vec![
      step_capture(1, "CHECK_FILE", vec![("path", &existing)], "exists"),
      step_capture(
        2,
        "CHECK_FILE",
        vec![("path", &format!("{path}/nope.txt"))],
        "not_exists",
      ),
    ]);

    let outcome = executor.execute(&package);
    assert!(outcome.success);
    assert_eq!(executor.get_variable("exists"), Some(&JfxValue::Bool(true)));
    assert_eq!(
      executor.get_variable("not_exists"),
      Some(&JfxValue::Bool(false))
    );
  }

  #[test]
  fn test_execute_json_read_write() {
    let fs = NativeFs;
    let ar = NativeArchive;
    let tmp = tempfile::TempDir::new().expect("create temp dir");
    let path = tmp.path().display().to_string();
    let json_file = format!("{path}/config.json");
    std::fs::write(&json_file, r#"{"jvm": {"memory": "2G", "gc": "G1GC"}}"#).expect("write json");

    let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * 1024 * 1024 * 1024);

    let mut package = make_package(vec![
      step_capture(
        1,
        "JSON_READ",
        vec![("file", &json_file), ("pointer", "/jvm/memory")],
        "old_memory",
      ),
      step(
        2,
        "JSON_SET",
        vec![
          ("file", &json_file),
          ("pointer", "/jvm/memory"),
          ("value", "\"8G\""),
        ],
      ),
      step_capture(
        3,
        "JSON_READ",
        vec![("file", &json_file), ("pointer", "/jvm/memory")],
        "new_memory",
      ),
    ]);
    package.rollback = vec![step(1, "LOG", vec![("message", "rollback json")])];

    let outcome = executor.execute(&package);
    assert!(outcome.success, "error: {:?}", outcome.error);
    assert_eq!(
      executor.get_variable("old_memory"),
      Some(&JfxValue::Json(serde_json::json!("2G")))
    );
    assert_eq!(
      executor.get_variable("new_memory"),
      Some(&JfxValue::Json(serde_json::json!("8G")))
    );
  }

  #[test]
  fn test_execute_dry_run() {
    let fs = NativeFs;
    let ar = NativeArchive;
    let tmp = tempfile::TempDir::new().expect("create temp dir");
    let path = tmp.path().display().to_string();
    let test_file = format!("{path}/should-not-exist.txt");
    let mut executor =
      JfxExecutor::new(&fs, &ar, &path, 16 * 1024 * 1024 * 1024).with_dry_run(true);

    let mut package = make_package(vec![step(
      1,
      "WRITE_FILE",
      vec![("path", &test_file), ("content", "should not be written")],
    )]);
    package.rollback = vec![step(1, "LOG", vec![("message", "rollback")])];

    let outcome = executor.execute(&package);
    assert!(outcome.success);
    assert!(!std::path::Path::new(&test_file).exists());
    assert_eq!(outcome.log[0].status, StepStatus::Skipped);
  }

  #[test]
  fn test_execute_on_fail_continue() {
    let fs = NativeFs;
    let ar = NativeArchive;
    let tmp = tempfile::TempDir::new().expect("create temp dir");
    let path = tmp.path().display().to_string();
    let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * 1024 * 1024 * 1024);

    let missing_file = format!("{path}/does-not-exist.txt");
    let mut package = make_package(vec![
      JfxStep {
        step: 1,
        op: "READ_FILE".to_string(),
        args: [("path".to_string(), missing_file)].into(),
        capture: Some("content".to_string()),
        on_fail: OnFail::Continue,
      },
      step(2, "LOG", vec![("message", "this should still run")]),
    ]);
    package.rollback = vec![step(1, "LOG", vec![("message", "rollback")])];

    let outcome = executor.execute(&package);
    assert!(outcome.success);
    assert_eq!(outcome.log.len(), 2);
  }

  #[test]
  fn test_execute_on_fail_rollback() {
    let fs = NativeFs;
    let ar = NativeArchive;
    let tmp = tempfile::TempDir::new().expect("create temp dir");
    let path = tmp.path().display().to_string();
    let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * 1024 * 1024 * 1024);

    let missing_file = format!("{path}/does-not-exist.txt");
    let mut package = make_package(vec![JfxStep {
      step: 1,
      op: "READ_FILE".to_string(),
      args: [("path".to_string(), missing_file)].into(),
      capture: Some("content".to_string()),
      on_fail: OnFail::Rollback,
    }]);
    package.rollback = vec![step(1, "LOG", vec![("message", "rolling back")])];

    let outcome = executor.execute(&package);
    assert!(!outcome.success);
    assert!(outcome.rollback_performed);
  }

  #[test]
  fn test_execute_count_mods() {
    let fs = NativeFs;
    let ar = NativeArchive;
    let tmp = tempfile::TempDir::new().expect("create temp dir");
    let path = tmp.path().display().to_string();
    let mods_dir = format!("{path}/mods");
    std::fs::create_dir(&mods_dir).expect("create mods dir");
    std::fs::write(format!("{mods_dir}/mod1.jar"), b"fake").expect("write");
    std::fs::write(format!("{mods_dir}/mod2.jar"), b"fake").expect("write");
    std::fs::write(format!("{mods_dir}/readme.txt"), b"not a mod").expect("write");

    let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * 1024 * 1024 * 1024);
    let package = make_package(vec![step_capture(
      1,
      "COUNT_MODS",
      vec![("dir", &mods_dir)],
      "count",
    )]);

    let outcome = executor.execute(&package);
    assert!(outcome.success);
    assert_eq!(executor.get_variable("count"), Some(&JfxValue::Number(2)));
  }

  #[test]
  fn test_execute_set_variable() {
    let fs = NativeFs;
    let ar = NativeArchive;
    let tmp = tempfile::TempDir::new().expect("create temp dir");
    let path = tmp.path().display().to_string();
    let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * 1024 * 1024 * 1024);

    let package = make_package(vec![
      step(
        1,
        "SET_VARIABLE",
        vec![("name", "greeting"), ("value", "hello")],
      ),
      step_capture(
        2,
        "CHECK_STRING",
        vec![("var", "$greeting"), ("contains", "hell")],
        "found",
      ),
    ]);

    let outcome = executor.execute(&package);
    assert!(outcome.success);
    assert_eq!(
      executor.get_variable("greeting"),
      Some(&JfxValue::String("hello".to_string()))
    );
    assert_eq!(executor.get_variable("found"), Some(&JfxValue::Bool(true)));
  }

  #[test]
  fn test_execute_build_jvm_args() {
    let fs = NativeFs;
    let ar = NativeArchive;
    let tmp = tempfile::TempDir::new().expect("create temp dir");
    let path = tmp.path().display().to_string();
    let mut executor = JfxExecutor::new(&fs, &ar, &path, 16 * 1024 * 1024 * 1024);

    let package = make_package(vec![step_capture(
      1,
      "BUILD_JVM_ARGS",
      vec![("xmx_mb", "4096")],
      "jvm_args",
    )]);

    let outcome = executor.execute(&package);
    assert!(outcome.success);
    let jvm_args = executor.get_variable("jvm_args").expect("jvm_args set");
    let s = jvm_args.as_str().expect("is string");
    assert!(s.contains("-Xmx4096M"));
    assert!(s.contains("-XX:+UseG1GC"));
  }

  #[test]
  fn test_render_guide_template() {
    let mut args = HashMap::new();
    args.insert("source".to_string(), "/home/.minecraft/mods".to_string());
    args.insert("dest".to_string(), "/tmp/backup".to_string());
    let result = render_guide_template("Back up directory {source} to {dest}", &args);
    assert_eq!(
      result,
      "Back up directory /home/.minecraft/mods to /tmp/backup"
    );
  }

  #[test]
  fn test_on_fail_default() {
    let on_fail = OnFail::default();
    assert_eq!(on_fail, OnFail::Rollback);
  }

  #[test]
  fn test_step_status_serialization() {
    let log = StepLog {
      step: 1,
      op: "LOG".to_string(),
      status: StepStatus::Success,
      message: "ok".to_string(),
    };
    let json = serde_json::to_string(&log).expect("serialize");
    assert!(json.contains("Success"));
  }

  #[test]
  fn test_validate_path_rejects_traversal_sibling_and_unc() {
    assert!(validate_path("/home/user/.minecraft/mods/a.jar", "/home/user/.minecraft").is_ok());
    // Sibling prefix bypass must be rejected
    assert!(validate_path("/home/user/.minecraft-evil/a.jar", "/home/user/.minecraft").is_err());
    // Traversal out of instance or temp must be rejected
    assert!(
      validate_path(
        "/home/user/.minecraft/../../etc/passwd",
        "/home/user/.minecraft"
      )
      .is_err()
    );
    assert!(validate_path("/tmp/../etc/passwd", "/home/user/.minecraft").is_err());
    // macOS /private/etc and Windows UNC / case-insensitive denied prefixes
    assert!(validate_path("/private/etc/passwd", "/home/user/.minecraft").is_err());
    assert!(validate_path("c:\\windows\\system32\\cmd.exe", "C:\\Users\\a\\.minecraft").is_err());
    assert!(validate_path("\\\\attacker\\share\\evil.jar", "C:\\Users\\a\\.minecraft").is_err());
    // Mixed-slash UNC/device, unanchored AppData/Local/Temp, trailing dots, ADS, drive-relative, root temp
    assert!(validate_path("\\/attacker\\share\\evil.jar", "C:\\Users\\a\\.minecraft").is_err());
    assert!(validate_path("/\\attacker\\share\\evil.jar", "C:\\Users\\a\\.minecraft").is_err());
    assert!(validate_path("/etc/AppData/Local/Temp/evil", "/home/user/.minecraft").is_err());
    assert!(
      validate_path(
        "C:\\Windows\\System32\\AppData\\Local\\Temp\\evil.dll",
        "C:\\Users\\a\\.minecraft"
      )
      .is_err()
    );
    assert!(
      validate_path(
        "C:\\Windows.\\System32\\cmd.exe",
        "C:\\Users\\a\\.minecraft"
      )
      .is_err()
    );
    assert!(validate_path("C:evil.jar", "C:\\Users\\a\\.minecraft").is_err());
    assert!(
      validate_path(
        "C:\\Users\\a\\.minecraft\\mods\\a.jar:ads",
        "C:\\Users\\a\\.minecraft"
      )
      .is_err()
    );
    assert!(validate_path("/tmp", "/home/user/.minecraft").is_err());
    assert!(validate_path("/var/folders", "/home/user/.minecraft").is_err());
    assert!(validate_path("/home/user/other", "").is_err());
    // Legitimate temp children still pass
    assert!(validate_path("/tmp/jfx-backup/mod.jar", "/home/user/.minecraft").is_ok());
    assert!(
      validate_path(
        "C:\\Users\\alice\\AppData\\Local\\Temp\\jfx-test\\mod.jar",
        "C:\\Users\\alice\\.minecraft"
      )
      .is_ok()
    );
  }

  #[test]
  fn dry_run_validates_backup_copy_and_move_source_existence() {
    use crate::test_support::{NativeArchive, NativeFs};
    use tempfile::TempDir;

    let tmp = TempDir::new().expect("temp dir");
    let root = tmp.path().display().to_string();
    let fs = NativeFs;
    let ar = NativeArchive;

    let pkg_missing = JfxPackageSpec {
      jfx_version: "1.0".to_string(),
      package_id: "test.missing.source".to_string(),
      version: "1.0.0".to_string(),
      metadata: serde_json::json!({}),
      signatures: serde_json::json!({}),
      pre_flight: vec![],
      steps: vec![JfxStep {
        step: 1,
        op: "BACKUP_FILE".to_string(),
        args: HashMap::from([
          ("source".to_string(), format!("{root}/does-not-exist.jar")),
          ("dest".to_string(), format!("{root}/does-not-exist.jar.bak")),
        ]),
        capture: None,
        on_fail: OnFail::Abort,
      }],
      post_flight: vec![],
      rollback: vec![JfxStep {
        step: 1,
        op: "LOG".to_string(),
        args: HashMap::from([("message".to_string(), "rollback".to_string())]),
        capture: None,
        on_fail: OnFail::Continue,
      }],
      verification: vec![],
    };

    let dry = JfxExecutor::new(&fs, &ar, &root, 8 * 1024 * 1024 * 1024)
      .with_dry_run(true)
      .execute(&pkg_missing);
    assert!(
      !dry.success,
      "dry-run must fail when BACKUP_FILE source is missing"
    );
    assert!(
      dry
        .error
        .as_deref()
        .unwrap_or("")
        .contains("source file not found"),
      "{dry:?}"
    );

    let real = JfxExecutor::new(&fs, &ar, &root, 8 * 1024 * 1024 * 1024)
      .with_dry_run(false)
      .execute(&pkg_missing);
    assert!(!real.success);
    assert!(
      real
        .error
        .as_deref()
        .unwrap_or("")
        .contains("source file not found"),
      "{real:?}"
    );

    // Earlier virtual WRITE_FILE makes subsequent COPY_FILE valid in dry-run.
    let pkg_virtual = JfxPackageSpec {
      jfx_version: "1.0".to_string(),
      package_id: "test.virtual.source".to_string(),
      version: "1.0.0".to_string(),
      metadata: serde_json::json!({}),
      signatures: serde_json::json!({}),
      pre_flight: vec![],
      steps: vec![
        JfxStep {
          step: 1,
          op: "WRITE_FILE".to_string(),
          args: HashMap::from([
            ("path".to_string(), format!("{root}/generated.txt")),
            ("content".to_string(), "ok".to_string()),
          ]),
          capture: None,
          on_fail: OnFail::Rollback,
        },
        JfxStep {
          step: 2,
          op: "COPY_FILE".to_string(),
          args: HashMap::from([
            ("source".to_string(), format!("{root}/generated.txt")),
            ("dest".to_string(), format!("{root}/copied.txt")),
          ]),
          capture: None,
          on_fail: OnFail::Rollback,
        },
      ],
      post_flight: vec![],
      rollback: vec![JfxStep {
        step: 1,
        op: "LOG".to_string(),
        args: HashMap::from([("message".to_string(), "rollback".to_string())]),
        capture: None,
        on_fail: OnFail::Continue,
      }],
      verification: vec![],
    };

    let virtual_dry = JfxExecutor::new(&fs, &ar, &root, 8 * 1024 * 1024 * 1024)
      .with_dry_run(true)
      .execute(&pkg_virtual);
    assert!(virtual_dry.success, "{virtual_dry:?}");
    assert!(!tmp.path().join("generated.txt").exists());
    assert!(!tmp.path().join("copied.txt").exists());
  }
}
