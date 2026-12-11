//! Pre-flight validation gate for JFX packages.
//!
//! Runs before execution to reject packages that would fail or cause harm.
//! Complementary to `dry_run.rs` (preview/risk scoring) — this module
//! has authority to REJECT packages. dry_run only previews them.

use serde::{Deserialize, Serialize};

use crate::LoadedPackage;
use crate::platform::PlatformTranslator;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorSeverity {
  Fatal,
  Safety,
  Platform,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightWarning {
  pub step_index: usize,
  pub code: String,
  pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightError {
  pub step_index: usize,
  pub code: String,
  pub message: String,
  pub severity: ErrorSeverity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightReport {
  pub passed: bool,
  pub warnings: Vec<PreflightWarning>,
  pub errors: Vec<PreflightError>,
  pub steps_validated: usize,
  /// Whether any translated execution step requires administrator / root privileges,
  /// computed directly from operations rather than trusting package metadata alone.
  #[serde(default)]
  pub requires_admin: bool,
  /// Number of execution steps that require administrator / root privileges.
  #[serde(default)]
  pub admin_step_count: usize,
  pub duration_ms: u64,
}

/// Pre-flight validate a JFX package without executing anything.
pub fn preflight(package: &LoadedPackage, translator: &dyn PlatformTranslator) -> PreflightReport {
  let start = std::time::Instant::now();
  let warnings = Vec::new();
  let mut errors = Vec::new();

  let steps = package
    .raw
    .pointer("/execution/steps")
    .or_else(|| package.raw.get("steps"))
    .and_then(|s| s.as_array())
    .cloned()
    .unwrap_or_default();

  let steps_validated = steps.len();

  // Run all checks
  check_step_completeness(&steps, &mut errors);
  check_placeholders(&steps, &mut errors);
  check_platform_match(package, translator, &mut errors);
  check_platform_commands(package, &steps, &mut errors);
  check_rollback_coverage(package, &steps, &mut errors);

  // Derive privilege requirements directly from translated operations across
  // `execution.{pre_flight,steps,post_flight}` and `rollback.steps` (handling
  // both raw string ops and `{ op | action }` objects, stripping trailing
  // `-> $var` / `→ $var` captures, checking system-owned file paths, and
  // failing closed on unparseable steps) so a package cannot hide admin
  // requirements by omitting metadata flags.
  let mut admin_step_count = 0usize;
  let mut inspect_steps: Vec<&serde_json::Value> = ["pre_flight", "steps", "post_flight"]
    .iter()
    .flat_map(|key| {
      package
        .raw
        .get("execution")
        .and_then(|e| e.get(*key))
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
    })
    .collect();
  if inspect_steps.is_empty() {
    inspect_steps.extend(steps.iter());
  }
  if let Some(rb_steps) = package
    .raw
    .pointer("/rollback/steps")
    .or_else(|| package.raw.get("rollback_steps"))
    .or_else(|| package.raw.get("rollback").filter(|v| v.is_array()))
    .and_then(|v| v.as_array())
  {
    inspect_steps.extend(rb_steps.iter());
  }

  for step in inspect_steps {
    let raw_op = step.as_str().or_else(|| {
      step
        .get("op")
        .or_else(|| step.get("action"))
        .and_then(|v| v.as_str())
    });
    if let Some(op_str) = raw_op {
      let cleaned = strip_capture_suffix(op_str);
      if cleaned.is_empty() {
        continue;
      }
      if step_op_requires_admin(cleaned, translator) {
        admin_step_count += 1;
      }
    } else if step.get("action").is_some_and(serde_json::Value::is_object) {
      // Legacy typed `StepAction` JSON object (e.g., RestartService, RegistrySet, Command)
      // — extract its canonical action string and classify fail-closed.
      let action_str = step_action_string(step);
      let cleaned = strip_capture_suffix(&action_str);
      if !cleaned.is_empty() && step_op_requires_admin(cleaned, translator) {
        admin_step_count += 1;
      }
    }
  }
  let requires_admin = admin_step_count > 0;

  let passed = errors.is_empty();
  #[allow(clippy::cast_possible_truncation)]
  let duration_ms = start.elapsed().as_millis() as u64;

  PreflightReport {
    passed,
    warnings,
    errors,
    steps_validated,
    requires_admin,
    admin_step_count,
    duration_ms,
  }
}

/// Placeholder patterns that indicate unfinished package content.
const PLACEHOLDER_PATTERNS: &[&str] = &["TODO", "FIXME", "CHANGEME", "PLACEHOLDER", "XXX"];

/// Strip a trailing variable-capture suffix (`-> $var` or Unicode `→ $var`)
/// from a JFX operation string.
fn strip_capture_suffix(op_str: &str) -> &str {
  let trimmed = op_str.trim();
  trimmed
    .rsplit_once("->")
    .or_else(|| trimmed.rsplit_once('→'))
    .map_or(trimmed, |(lhs, _)| lhs.trim())
}

/// Evaluate whether a single JFX operation expression requires administrator
/// privileges, failing closed (`true`) when the operation cannot be parsed.
fn step_op_requires_admin(cleaned_op: &str, translator: &dyn PlatformTranslator) -> bool {
  let Ok(parsed) = crate::parser::parse_operation(cleaned_op) else {
    // Fail closed: an unparseable step cannot be proven unprivileged.
    return true;
  };
  if let crate::JfxOperation::If { condition } = &parsed.operation {
    // Inspect any inline `IF <cond> THEN <action>` branch recursively.
    let upper = condition.to_ascii_uppercase();
    if let Some(pos) = upper.find(" THEN ") {
      let then_branch = condition[pos + " THEN ".len()..].trim();
      if !then_branch.is_empty()
        && step_op_requires_admin(strip_capture_suffix(then_branch), translator)
      {
        return true;
      }
    }
  }
  let translated_admin = translator
    .translate(&parsed.operation)
    .is_ok_and(|cmd| cmd.requires_admin);
  let path_admin = operation_mutates_system_path(&parsed.operation);
  translated_admin || path_admin
}

/// Returns true when a file-mutating JFX operation targets a system-owned path
/// outside the user's home directory (matching `elevated_runner::planner`).
fn operation_mutates_system_path(op: &crate::JfxOperation) -> bool {
  match op {
    crate::JfxOperation::DeleteFile { path }
    | crate::JfxOperation::CreateDirectory { path }
    | crate::JfxOperation::ModifyConfig { path, .. }
    | crate::JfxOperation::SetPermission { path, .. }
    | crate::JfxOperation::SetPermissions { path, .. } => is_system_owned_path(path),
    crate::JfxOperation::CopyFile { source, dest }
    | crate::JfxOperation::MoveFile { source, dest } => {
      is_system_owned_path(source) || is_system_owned_path(dest)
    }
    crate::JfxOperation::BackupFile { path, dest }
    | crate::JfxOperation::RestoreFile { path, dest } => {
      is_system_owned_path(path) || dest.as_deref().is_some_and(is_system_owned_path)
    }
    _ => false,
  }
}

fn is_world_or_user_writable_posix_tmp(lower: &str) -> bool {
  const TMP_ROOTS: &[&str] = &[
    "/var/tmp",
    "/private/var/tmp",
    "/var/folders",
    "/private/var/folders",
    "/tmp",
    "/private/tmp",
  ];
  TMP_ROOTS.iter().any(|dir| {
    lower == *dir
      || lower
        .strip_prefix(dir)
        .is_some_and(|rest| rest.starts_with('/'))
  })
}

fn is_system_owned_path(path: &str) -> bool {
  let trimmed = path.trim();
  if trimmed.is_empty()
    || trimmed.starts_with("~/")
    || trimmed.contains("$HOME")
    || trimmed.to_ascii_lowercase().contains("%userprofile%")
    || trimmed.to_ascii_lowercase().contains("%localappdata%")
    || trimmed.to_ascii_lowercase().contains("%appdata%")
  {
    return false;
  }
  let lower = trimmed.to_ascii_lowercase();
  if is_world_or_user_writable_posix_tmp(&lower) {
    return false;
  }
  lower.starts_with("/library/")
    || lower == "/library"
    || lower.starts_with("/system/")
    || lower == "/system"
    || lower.starts_with("/applications/")
    || lower == "/applications"
    || lower.starts_with("/etc/")
    || lower == "/etc"
    || lower.starts_with("/private/etc/")
    || lower == "/private/etc"
    || lower.starts_with("/var/")
    || lower == "/var"
    || lower.starts_with("/private/var/")
    || lower == "/private/var"
    || lower.starts_with("/usr/")
    || lower == "/usr"
    || lower.starts_with("/opt/")
    || lower == "/opt"
    || lower.starts_with("c:\\windows\\")
    || lower.starts_with("c:/windows/")
    || lower.starts_with("c:\\programdata\\")
    || lower.starts_with("c:/programdata/")
    || lower.starts_with("c:\\program files")
    || lower.starts_with("c:/program files")
    || lower.starts_with("%systemroot%")
    || lower.starts_with("%windir%")
    || lower.starts_with("%programdata%")
    || lower.starts_with("%programfiles%")
    || lower.starts_with("%programfiles(x86)%")
}

/// Extract the action string from a step.
///
/// Supports four formats:
/// 1. Bare string step: `"LOG hello"`
/// 2. JFX raw object: `"action": "LOG hello"` or `"op": "LOG hello"` (string)
/// 3. Typed: `"action": {"Command": {"cmd": "echo", "args": ["hello"]}}` (object)
/// 4. Typed with args: `"op": "BACKUP_DIR"` + `"args": {...}` (object)
fn step_action_string(step: &serde_json::Value) -> String {
  if let Some(s) = step.as_str() {
    return s.to_string();
  }
  let action_val = step.get("action").or_else(|| step.get("op"));

  match action_val {
    Some(v) if v.is_string() => v.as_str().unwrap_or("").to_string(),
    Some(v) if v.is_object() => {
      // Typed StepAction: {"Command": {"cmd": "echo", "args": ["hello"]}}
      if let Some(obj) = v.as_object() {
        if let Some((variant, inner)) = obj.iter().next() {
          match variant.as_str() {
            "Command" => {
              let cmd = inner.get("cmd").and_then(|c| c.as_str()).unwrap_or("");
              let args = inner
                .get("args")
                .and_then(|a| a.as_array())
                .map(|arr| {
                  arr
                    .iter()
                    .filter_map(|a| a.as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
                })
                .unwrap_or_default();
              if args.is_empty() {
                format!("EXECUTE {cmd}")
              } else {
                format!("EXECUTE {cmd} {args}")
              }
            }
            "WriteFile" => {
              let path = inner.get("path").and_then(|p| p.as_str()).unwrap_or("");
              format!("WRITE_FILE {path}")
            }
            "DeletePath" => {
              let path = inner.get("path").and_then(|p| p.as_str()).unwrap_or("");
              format!("DELETE_FILE {path}")
            }
            "RestartService" => {
              let name = inner.get("name").and_then(|n| n.as_str()).unwrap_or("");
              format!("RESTART_SERVICE {name}")
            }
            "RegistrySet" => {
              let key = inner.get("key").and_then(|k| k.as_str()).unwrap_or("");
              format!("SET_REGISTRY {key}")
            }
            _ => variant.clone(),
          }
        } else {
          String::new()
        }
      } else {
        String::new()
      }
    }
    _ => String::new(),
  }
}

/// Check that every step has a non-empty action and an on_fail policy.
fn check_step_completeness(steps: &[serde_json::Value], errors: &mut Vec<PreflightError>) {
  for (i, step) in steps.iter().enumerate() {
    let action = step_action_string(step);
    if action.trim().is_empty() {
      errors.push(PreflightError {
        step_index: i,
        code: "EMPTY_ACTION".into(),
        message: format!("step {i} has an empty action"),
        severity: ErrorSeverity::Fatal,
      });
    }

    if step.get("on_fail").is_none() {
      errors.push(PreflightError {
        step_index: i,
        code: "MISSING_ON_FAIL".into(),
        message: format!("step {i} is missing on_fail policy"),
        severity: ErrorSeverity::Fatal,
      });
    }
  }
}

/// Detect placeholder/template strings in step actions.
fn check_placeholders(steps: &[serde_json::Value], errors: &mut Vec<PreflightError>) {
  for (i, step) in steps.iter().enumerate() {
    let action = step_action_string(step);

    // Check for mustache-style templates: {{...}}
    if action.contains("{{") && action.contains("}}") {
      errors.push(PreflightError {
        step_index: i,
        code: "PLACEHOLDER_DETECTED".into(),
        message: format!("step {i} contains template placeholder: {action}"),
        severity: ErrorSeverity::Fatal,
      });
      continue;
    }

    // Check for keyword placeholders (case-insensitive)
    let upper = action.to_uppercase();
    for pattern in PLACEHOLDER_PATTERNS {
      if upper.contains(pattern) {
        errors.push(PreflightError {
          step_index: i,
          code: "PLACEHOLDER_DETECTED".into(),
          message: format!("step {i} contains placeholder keyword '{pattern}': {action}"),
          severity: ErrorSeverity::Fatal,
        });
        break;
      }
    }
  }
}

/// Verify the package's declared platform matches the current translator.
fn check_platform_match(
  pkg: &LoadedPackage,
  translator: &dyn PlatformTranslator,
  errors: &mut Vec<PreflightError>,
) {
  let current = translator.platform_name();

  // Look for platform in metadata.platform (array) or top-level platform (string)
  let platforms: Vec<String> = pkg
    .raw
    .pointer("/metadata/platform")
    .and_then(|v| {
      if let Some(arr) = v.as_array() {
        Some(
          arr
            .iter()
            .filter_map(|p| p.as_str().map(str::to_lowercase))
            .collect(),
        )
      } else {
        v.as_str().map(|s| vec![s.to_lowercase()])
      }
    })
    .or_else(|| {
      pkg
        .raw
        .get("platform")
        .and_then(|v| v.as_str().map(|s| vec![s.to_lowercase()]))
    })
    .unwrap_or_default();

  // If no platform is declared, skip the check (universal package)
  if platforms.is_empty() {
    return;
  }

  // Check if current platform is in the declared list
  if !platforms.iter().any(|p| p == current) {
    errors.push(PreflightError {
      step_index: 0,
      code: "PLATFORM_MISMATCH".into(),
      message: format!("package targets {platforms:?} but current platform is '{current}'"),
      severity: ErrorSeverity::Platform,
    });
  }
}

/// Platform-specific commands that should NOT appear in packages targeting other platforms.
const MACOS_ONLY_COMMANDS: &[&str] = &[
  "launchctl",
  "defaults",
  "open",
  "brew",
  "diskutil",
  "dscl",
  "systemsetup",
  "tmutil",
  "nvram",
  "csrutil",
  "spctl",
  "osascript",
  "softwareupdate",
  "pmset",
  "scutil",
];

const WINDOWS_ONLY_COMMANDS: &[&str] = &[
  "sc",
  "reg",
  "netsh",
  "wmic",
  "sfc",
  "dism",
  "bcdedit",
  "chkdsk",
  "chkntfs",
  "mpcmdrun",
  "mpcmdrun.exe",
  "officeclicktorun",
  "officeclicktorun.exe",
  "reset_windows_update_cache",
  "clear_print_queue",
  "powershell",
  "cmd",
  "msiexec",
  "wevtutil",
  "gpupdate",
  "taskkill",
  "tasklist",
];

const LINUX_ONLY_COMMANDS: &[&str] = &[
  "systemctl",
  "apt",
  "apt-get",
  "dnf",
  "yum",
  "dpkg",
  "rpm",
  "journalctl",
  "timedatectl",
  "hostnamectl",
  "loginctl",
  "snap",
  "pacman",
  "zypper",
];

/// Detect platform confusion: commands that don't match the declared platform.
fn check_platform_commands(
  pkg: &LoadedPackage,
  steps: &[serde_json::Value],
  errors: &mut Vec<PreflightError>,
) {
  // Get declared platforms
  let platforms: Vec<String> = pkg
    .raw
    .pointer("/metadata/platform")
    .and_then(|v| {
      if let Some(arr) = v.as_array() {
        Some(
          arr
            .iter()
            .filter_map(|p| p.as_str().map(str::to_lowercase))
            .collect(),
        )
      } else {
        v.as_str().map(|s| vec![s.to_lowercase()])
      }
    })
    .or_else(|| {
      pkg
        .raw
        .get("platform")
        .and_then(|v| v.as_str().map(|s| vec![s.to_lowercase()]))
    })
    .unwrap_or_default();

  // No platform declared or cross-platform — skip
  if platforms.is_empty() || platforms.iter().any(|p| p == "cross-platform") {
    return;
  }

  let targets_macos = platforms.iter().any(|p| p == "macos");
  let targets_windows = platforms.iter().any(|p| p == "windows");
  let targets_linux = platforms.iter().any(|p| p == "linux");

  for (i, step) in steps.iter().enumerate() {
    let action = step_action_string(step);
    let action_lower = action.to_lowercase();

    // Extract command tokens from the action; skip prose-only `LOG` steps so
    // English words like "defaults" or "open" in status messages do not trip
    // platform CLI checks.
    let tokens: Vec<&str> = action_lower.split_whitespace().collect();
    if tokens.first().copied() == Some("log") {
      continue;
    }

    for token in &tokens {
      // Strip quotes
      let cmd = token.trim_matches(|c: char| c == '\'' || c == '"');

      if !targets_macos && MACOS_ONLY_COMMANDS.contains(&cmd) {
        errors.push(PreflightError {
          step_index: i,
          code: "PLATFORM_COMMAND_MISMATCH".into(),
          message: format!(
            "step {i} uses macOS-only command '{cmd}' but package targets {platforms:?}"
          ),
          severity: ErrorSeverity::Platform,
        });
        break;
      }
      if !targets_windows && WINDOWS_ONLY_COMMANDS.contains(&cmd) {
        errors.push(PreflightError {
          step_index: i,
          code: "PLATFORM_COMMAND_MISMATCH".into(),
          message: format!(
            "step {i} uses Windows-only command '{cmd}' but package targets {platforms:?}"
          ),
          severity: ErrorSeverity::Platform,
        });
        break;
      }
      if !targets_linux && LINUX_ONLY_COMMANDS.contains(&cmd) {
        errors.push(PreflightError {
          step_index: i,
          code: "PLATFORM_COMMAND_MISMATCH".into(),
          message: format!(
            "step {i} uses Linux-only command '{cmd}' but package targets {platforms:?}"
          ),
          severity: ErrorSeverity::Platform,
        });
        break;
      }
    }
  }
}

/// Determine whether an execution step represents a destructive operation
/// using the canonical [`crate::operations::is_destructive`] classifier.
fn step_is_destructive(step: &serde_json::Value) -> Option<String> {
  let action = step_action_string(step);
  let cleaned = strip_capture_suffix(&action);
  if cleaned.is_empty() {
    return None;
  }
  if let Ok(parsed) = crate::parser::parse_operation(cleaned) {
    if crate::operations::is_destructive(&parsed.operation) {
      return Some(parsed.operation.operation_name().to_string());
    }
    return None;
  }
  // Legacy typed StepAction fallback (e.g., `WriteFile` or partial `DeletePath`/`RegistrySet`
  // objects whose synthetic action string does not carry all JFX positional args).
  let head = cleaned
    .split_whitespace()
    .next()
    .unwrap_or("")
    .to_ascii_uppercase();
  if matches!(
    head.as_str(),
    "WRITE_FILE" | "DELETE_FILE" | "SET_REGISTRY" | "DELETE_REGISTRY" | "REBOOT"
  ) {
    return Some(head);
  }
  None
}

/// Fail closed when destructive steps exist in `execution.{pre_flight,steps,post_flight}`
/// (or top-level `steps`) without restorative rollback coverage (matching `validator.rs`).
fn check_rollback_coverage(
  pkg: &LoadedPackage,
  steps: &[serde_json::Value],
  errors: &mut Vec<PreflightError>,
) {
  // Check rollback steps from rollback.steps, top-level rollback_steps, or direct-array rollback
  let rollback_steps = pkg
    .raw
    .pointer("/rollback/steps")
    .or_else(|| pkg.raw.get("rollback_steps"))
    .or_else(|| pkg.raw.get("rollback").filter(|v| v.is_array()))
    .and_then(|v| v.as_array());

  let has_rollback = rollback_steps.is_some_and(|arr| {
    arr.iter().any(|s| {
      let action = step_action_string(s);
      let cleaned = strip_capture_suffix(&action);
      if cleaned.is_empty() {
        return false;
      }
      crate::parser::parse_operation(cleaned)
        .is_ok_and(|p| crate::operations::is_restorative(&p.operation))
    })
  });

  if has_rollback {
    return;
  }

  let mut inspect_steps: Vec<(usize, &serde_json::Value)> = Vec::new();
  if let Some(exec_obj) = pkg.raw.get("execution").and_then(|v| v.as_object()) {
    for key in ["pre_flight", "steps", "post_flight"] {
      if let Some(arr) = exec_obj.get(key).and_then(|v| v.as_array()) {
        for (i, step) in arr.iter().enumerate() {
          inspect_steps.push((i, step));
        }
      }
    }
  } else {
    for (i, step) in steps.iter().enumerate() {
      inspect_steps.push((i, step));
    }
  }

  for (i, step) in inspect_steps {
    if let Some(op) = step_is_destructive(step) {
      errors.push(PreflightError {
        step_index: i,
        code: "MISSING_ROLLBACK".into(),
        message: format!(
          "step {i} uses destructive operation '{op}' but no restorative rollback steps are defined"
        ),
        severity: ErrorSeverity::Safety,
      });
    }
  }
}
