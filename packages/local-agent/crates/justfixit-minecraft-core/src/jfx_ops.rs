//! JFX operation definitions and implementations.
//!
//! Defines all 28 operations that a JFX package can invoke. Each operation has:
//! - A static `OpSpec` describing its validation requirements
//! - A handler function that executes against `&dyn FileSystem`
//!
//! Operations that need native I/O (network, system scanning, file deletion)
//! return `JfxError::RequiresNative` so the CLI executor can delegate.

use crate::crash_parser;
use crate::launcher_version::{DETECTED_LOADER_HINT_VAR, normalize_launcher_version_id};
use crate::memory_tuner::MemoryTuner;
use crate::mod_scanner::ModScanner;
use crate::{ArchiveReader, FileSystem};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tracing::{debug, info, warn};

// ---------------------------------------------------------------------------
// Value type
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum JfxValue {
  String(String),
  Number(u64),
  Bool(bool),
  List(Vec<String>),
  Json(serde_json::Value),
}

impl std::fmt::Display for JfxValue {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::String(s) => write!(f, "{s}"),
      Self::Number(n) => write!(f, "{n}"),
      Self::Bool(b) => write!(f, "{b}"),
      Self::List(items) => write!(f, "[{}]", items.join(", ")),
      Self::Json(v) => write!(f, "{v}"),
    }
  }
}

impl JfxValue {
  pub fn as_str(&self) -> Option<&str> {
    match self {
      Self::String(s) => Some(s),
      _ => None,
    }
  }

  pub fn as_u64(&self) -> Option<u64> {
    match self {
      Self::Number(n) => Some(*n),
      Self::String(s) => s.parse().ok(),
      _ => None,
    }
  }

  pub fn as_bool(&self) -> Option<bool> {
    match self {
      Self::Bool(b) => Some(*b),
      Self::String(s) => match s.as_str() {
        "true" | "1" | "yes" => Some(true),
        "false" | "0" | "no" => Some(false),
        _ => None,
      },
      _ => None,
    }
  }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum JfxError {
  #[error("missing required argument: {arg} for operation {op}")]
  MissingArg { op: String, arg: String },

  #[error("invalid argument value for {arg} in {op}: {reason}")]
  InvalidArg {
    op: String,
    arg: String,
    reason: String,
  },

  #[error("unknown operation: {0}")]
  UnknownOp(String),

  #[error("path denied: {path} matches blocked prefix {prefix}")]
  PathDenied { path: String, prefix: String },

  #[error("path outside instance: {path} not within {instance}")]
  PathOutsideInstance { path: String, instance: String },

  #[error("I/O error: {0}")]
  Io(String),

  #[error(
    "operation {0} requires native executor (network, system access, or missing trait method)"
  )]
  RequiresNative(String),

  #[error("variable not found: {0}")]
  VariableNotFound(String),

  #[error("JSON error: {0}")]
  Json(String),

  #[error("operation failed: {op}: {reason}")]
  OpFailed { op: String, reason: String },
}

// ---------------------------------------------------------------------------
// Operation spec (static metadata)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)] // static op-metadata table, not stateful flags
pub struct OpSpec {
  pub name: &'static str,
  pub required_args: &'static [&'static str],
  pub optional_args: &'static [&'static str],
  pub produces_value: bool,
  pub path_args: &'static [&'static str],
  pub requires_elevation: bool,
  pub requires_native: bool,
  /// True for ops that only read/compute and never mutate real system state
  /// (detection, checks, pure computation). These always execute for real,
  /// even under `dry_run`, so later steps that reference their captured
  /// `$variable` still resolve. Mutating ops (writes, deletes, native
  /// installs) must stay `false` so dry_run continues to skip them.
  pub read_only: bool,
  pub guide_template: &'static str,
}

pub static KNOWN_OPS: &[OpSpec] = &[
  OpSpec {
    name: "DETECT_MC_DIR",
    required_args: &[],
    optional_args: &[],
    produces_value: true,
    path_args: &[],
    requires_elevation: false,
    requires_native: false,
    read_only: true,
    guide_template: "Detect Minecraft directory",
  },
  OpSpec {
    name: "DETECT_MC_VERSION",
    required_args: &["mc_dir"],
    optional_args: &[],
    produces_value: true,
    path_args: &[],
    requires_elevation: false,
    requires_native: false,
    read_only: true,
    guide_template: "Detect Minecraft version",
  },
  OpSpec {
    name: "DETECT_LOADER",
    required_args: &["mc_dir"],
    optional_args: &[],
    produces_value: true,
    path_args: &[],
    requires_elevation: false,
    requires_native: false,
    read_only: true,
    guide_template: "Detect mod loader type",
  },
  OpSpec {
    name: "GET_SYSTEM_RAM",
    required_args: &[],
    optional_args: &[],
    produces_value: true,
    path_args: &[],
    requires_elevation: false,
    requires_native: false,
    read_only: true,
    guide_template: "Get system RAM",
  },
  OpSpec {
    name: "COUNT_MODS",
    required_args: &["dir"],
    optional_args: &[],
    produces_value: true,
    path_args: &["dir"],
    requires_elevation: false,
    requires_native: false,
    read_only: true,
    guide_template: "Count mods in {dir}",
  },
  OpSpec {
    name: "CALCULATE_HEAP",
    required_args: &["ram_mb", "mod_count"],
    optional_args: &[],
    produces_value: true,
    path_args: &[],
    requires_elevation: false,
    requires_native: false,
    read_only: true,
    guide_template: "Calculate optimal heap size",
  },
  OpSpec {
    name: "SCAN_MODS",
    required_args: &["mods_dir"],
    optional_args: &[],
    produces_value: true,
    path_args: &["mods_dir"],
    requires_elevation: false,
    requires_native: false,
    read_only: true,
    guide_template: "Scan mods in {mods_dir}",
  },
  OpSpec {
    name: "RESOLVE_MISSING_DEPS",
    required_args: &["mc_dir", "mc_version", "loader"],
    optional_args: &[],
    produces_value: true,
    path_args: &["mc_dir"],
    requires_elevation: false,
    requires_native: true,
    read_only: false,
    guide_template: "Resolve missing mod dependencies",
  },
  OpSpec {
    name: "DISABLE_MISMATCHED_MODS",
    required_args: &["mods_dir", "loader"],
    optional_args: &[],
    produces_value: true,
    path_args: &["mods_dir"],
    requires_elevation: false,
    requires_native: true,
    read_only: false,
    guide_template: "Disable mods for wrong loader",
  },
  OpSpec {
    name: "REPLACE_MISMATCHED_MODS",
    required_args: &["mods_dir", "loader", "mc_version"],
    optional_args: &[],
    produces_value: true,
    path_args: &["mods_dir"],
    requires_elevation: false,
    requires_native: true,
    read_only: false,
    guide_template: "Replace mismatched mods with correct loader versions from Modrinth",
  },
  OpSpec {
    name: "DEDUPLICATE_MODS",
    required_args: &["mods_dir", "mc_version", "loader"],
    optional_args: &[],
    produces_value: true,
    path_args: &["mods_dir"],
    requires_elevation: false,
    requires_native: true,
    read_only: false,
    guide_template: "Remove duplicate mods, keeping the best version for current MC version and loader",
  },
  OpSpec {
    name: "DISABLE_SUSPECTED_MODS",
    required_args: &["mods_dir", "suspects"],
    optional_args: &[],
    produces_value: true,
    path_args: &["mods_dir"],
    requires_elevation: false,
    requires_native: true,
    read_only: false,
    guide_template: "Disable suspected crash-causing mods",
  },
  OpSpec {
    name: "BACKUP_DIR",
    required_args: &["source", "dest"],
    optional_args: &[],
    produces_value: false,
    path_args: &["source", "dest"],
    requires_elevation: false,
    requires_native: false,
    read_only: false,
    guide_template: "Back up directory {source} to {dest}",
  },
  OpSpec {
    name: "BACKUP_FILE",
    required_args: &["source", "dest"],
    optional_args: &[],
    produces_value: false,
    path_args: &["source", "dest"],
    requires_elevation: false,
    requires_native: false,
    read_only: false,
    guide_template: "Back up file {source} to {dest}",
  },
  OpSpec {
    name: "JSON_READ",
    required_args: &["file", "pointer"],
    optional_args: &[],
    produces_value: true,
    path_args: &["file"],
    requires_elevation: false,
    requires_native: false,
    read_only: true,
    guide_template: "Read JSON value from {file}",
  },
  OpSpec {
    name: "JSON_SET",
    required_args: &["file", "pointer", "value"],
    optional_args: &[],
    produces_value: false,
    path_args: &["file"],
    requires_elevation: false,
    requires_native: false,
    read_only: false,
    guide_template: "Set JSON value in {file}",
  },
  OpSpec {
    name: "WRITE_FILE",
    required_args: &["path", "content"],
    optional_args: &[],
    produces_value: false,
    path_args: &["path"],
    requires_elevation: false,
    requires_native: false,
    read_only: false,
    guide_template: "Write content to {path}",
  },
  OpSpec {
    name: "MOVE_FILE",
    required_args: &["source", "dest"],
    optional_args: &[],
    produces_value: false,
    path_args: &["source", "dest"],
    requires_elevation: false,
    requires_native: true,
    read_only: false,
    guide_template: "Move {source} to {dest}",
  },
  OpSpec {
    name: "COPY_FILE",
    required_args: &["source", "dest"],
    optional_args: &[],
    produces_value: false,
    path_args: &["source", "dest"],
    requires_elevation: false,
    requires_native: false,
    read_only: false,
    guide_template: "Copy {source} to {dest}",
  },
  OpSpec {
    name: "DELETE_FILE",
    required_args: &["path"],
    optional_args: &[],
    produces_value: false,
    path_args: &["path"],
    requires_elevation: false,
    requires_native: true,
    read_only: false,
    guide_template: "Delete file {path}",
  },
  OpSpec {
    name: "CREATE_DIR",
    required_args: &["path"],
    optional_args: &[],
    produces_value: false,
    path_args: &["path"],
    requires_elevation: false,
    requires_native: false,
    read_only: false,
    guide_template: "Create directory {path}",
  },
  OpSpec {
    name: "DELETE_DIR",
    required_args: &["path"],
    optional_args: &[],
    produces_value: false,
    path_args: &["path"],
    requires_elevation: false,
    requires_native: true,
    read_only: false,
    guide_template: "Delete directory {path}",
  },
  OpSpec {
    name: "RENAME_DIR",
    required_args: &["source", "dest"],
    optional_args: &[],
    produces_value: false,
    path_args: &["source", "dest"],
    requires_elevation: false,
    requires_native: true,
    read_only: false,
    guide_template: "Rename {source} to {dest}",
  },
  OpSpec {
    name: "LOG",
    required_args: &["message"],
    optional_args: &[],
    produces_value: false,
    path_args: &[],
    requires_elevation: false,
    requires_native: false,
    read_only: true,
    guide_template: "{message}",
  },
  OpSpec {
    name: "REQUIRE_FILE",
    required_args: &["path"],
    optional_args: &[],
    produces_value: false,
    path_args: &["path"],
    requires_elevation: false,
    requires_native: false,
    read_only: true,
    guide_template: "Require that {path} exists",
  },
  OpSpec {
    name: "REQUIRE_LOG_MATCH",
    required_args: &["path", "any_of"],
    optional_args: &["since_last"],
    produces_value: false,
    path_args: &["path"],
    requires_elevation: false,
    requires_native: false,
    read_only: true,
    guide_template: "Require that {path} contains one of: {any_of}",
  },
  OpSpec {
    name: "REQUIRE_PROPERTIES_INVALID",
    required_args: &["path"],
    optional_args: &["log", "log_any_of", "since_last"],
    produces_value: false,
    path_args: &["path", "log"],
    requires_elevation: false,
    requires_native: false,
    read_only: true,
    guide_template: "Require that {path} fails a basic properties parse",
  },
  OpSpec {
    name: "REQUIRE_NBT_PARSES",
    required_args: &["path"],
    optional_args: &[],
    produces_value: false,
    path_args: &["path"],
    requires_elevation: false,
    requires_native: false,
    read_only: true,
    guide_template: "Require that {path} is a readable gzip NBT file",
  },
  OpSpec {
    name: "REQUIRE_NBT_PARSE_FAIL",
    required_args: &["path"],
    optional_args: &[],
    produces_value: false,
    path_args: &["path"],
    requires_elevation: false,
    requires_native: false,
    read_only: true,
    guide_template: "Require that {path} exists but is NOT a readable gzip NBT file",
  },
  OpSpec {
    name: "CHECK_FILE",
    required_args: &["path"],
    optional_args: &[],
    produces_value: true,
    path_args: &[],
    requires_elevation: false,
    requires_native: false,
    read_only: true,
    guide_template: "Check if {path} exists",
  },
  OpSpec {
    name: "CHECK_STRING",
    required_args: &["var", "contains"],
    optional_args: &[],
    produces_value: true,
    path_args: &[],
    requires_elevation: false,
    requires_native: false,
    read_only: true,
    guide_template: "Check if variable contains string",
  },
  OpSpec {
    name: "SET_VARIABLE",
    required_args: &["name", "value"],
    optional_args: &[],
    produces_value: false,
    path_args: &[],
    requires_elevation: false,
    requires_native: false,
    read_only: true,
    guide_template: "Set variable {name}",
  },
  OpSpec {
    name: "BUILD_JVM_ARGS",
    required_args: &["xmx_mb"],
    optional_args: &[],
    produces_value: true,
    path_args: &[],
    requires_elevation: false,
    requires_native: false,
    read_only: true,
    guide_template: "Build JVM arguments with Aikar flags",
  },
  OpSpec {
    name: "PARSE_CRASH_LOG",
    required_args: &["log_path"],
    optional_args: &[],
    produces_value: true,
    path_args: &["log_path"],
    requires_elevation: false,
    requires_native: false,
    read_only: true,
    guide_template: "Parse crash log at {log_path}",
  },
  OpSpec {
    name: "READ_FILE",
    required_args: &["path"],
    optional_args: &[],
    produces_value: true,
    path_args: &["path"],
    requires_elevation: false,
    requires_native: false,
    read_only: true,
    guide_template: "Read file {path}",
  },
  OpSpec {
    name: "CHECK_JAVA_VERSION",
    required_args: &["mc_version"],
    optional_args: &[],
    produces_value: true,
    path_args: &[],
    requires_elevation: true,
    requires_native: true,
    read_only: false,
    guide_template: "Check Java version compatibility",
  },
  OpSpec {
    name: "UPDATE_MODS",
    required_args: &["mc_dir", "mc_version", "loader"],
    optional_args: &[],
    produces_value: true,
    path_args: &["mc_dir"],
    requires_elevation: false,
    requires_native: true,
    read_only: false,
    guide_template: "Update outdated mods for current Minecraft version",
  },
  OpSpec {
    name: "DETECT_CORRUPT_WORLD",
    required_args: &["mc_dir"],
    optional_args: &[],
    produces_value: true,
    path_args: &["mc_dir"],
    requires_elevation: false,
    requires_native: false,
    read_only: true,
    guide_template: "Detect corrupted world save in {mc_dir}",
  },
];

// ---------------------------------------------------------------------------
// Lookup
// ---------------------------------------------------------------------------

pub fn lookup_op(name: &str) -> Option<&'static OpSpec> {
  KNOWN_OPS.iter().find(|op| op.name == name)
}

// ---------------------------------------------------------------------------
// Argument resolution helpers
// ---------------------------------------------------------------------------

fn resolve_arg(
  key: &str,
  args: &HashMap<String, String>,
  ctx: &HashMap<String, JfxValue>,
) -> Result<String, JfxError> {
  let raw = args.get(key).ok_or_else(|| JfxError::MissingArg {
    op: String::new(),
    arg: key.to_string(),
  })?;
  resolve_vars(raw, ctx)
}

#[allow(dead_code)]
fn resolve_arg_optional(
  key: &str,
  args: &HashMap<String, String>,
  ctx: &HashMap<String, JfxValue>,
) -> Result<Option<String>, JfxError> {
  match args.get(key) {
    Some(raw) => Ok(Some(resolve_vars(raw, ctx)?)),
    None => Ok(None),
  }
}

/// Resolve `$var` references in a string against the context.
pub fn resolve_vars(input: &str, ctx: &HashMap<String, JfxValue>) -> Result<String, JfxError> {
  let mut result = String::with_capacity(input.len());
  let mut chars = input.chars().peekable();

  while let Some(ch) = chars.next() {
    if ch == '$' {
      let mut var_name = String::new();
      while let Some(&next) = chars.peek() {
        if next.is_alphanumeric() || next == '_' {
          var_name.push(next);
          chars.next();
        } else {
          break;
        }
      }
      if var_name.is_empty() {
        result.push('$');
      } else {
        let val = ctx
          .get(&var_name)
          .ok_or_else(|| JfxError::VariableNotFound(var_name.clone()))?;
        result.push_str(&val.to_string());
      }
    } else {
      result.push(ch);
    }
  }

  Ok(result)
}

// ---------------------------------------------------------------------------
// Operation handlers
// ---------------------------------------------------------------------------

/// Context passed to operation handlers.
pub struct OpContext<'a> {
  pub ctx: &'a mut HashMap<String, JfxValue>,
  pub fs: &'a dyn FileSystem,
  pub ar: &'a dyn ArchiveReader,
  pub instance_path: &'a str,
  pub system_ram_bytes: u64,
}

pub fn execute_op(
  op_name: &str,
  args: &HashMap<String, String>,
  oc: &mut OpContext<'_>,
) -> Result<Option<JfxValue>, JfxError> {
  match op_name {
    "DETECT_MC_DIR" => op_detect_mc_dir(oc),
    "DETECT_MC_VERSION" => op_detect_mc_version(args, oc),
    "DETECT_LOADER" => op_detect_loader(args, oc),
    "GET_SYSTEM_RAM" => op_get_system_ram(oc),
    "COUNT_MODS" => op_count_mods(args, oc),
    "CALCULATE_HEAP" => op_calculate_heap(args, oc),
    "SCAN_MODS" => op_scan_mods(args, oc),
    "BUILD_JVM_ARGS" => op_build_jvm_args(args, oc),
    "PARSE_CRASH_LOG" => op_parse_crash_log(args, oc),
    "BACKUP_DIR" => op_backup_dir(args, oc),
    "BACKUP_FILE" => op_backup_file(args, oc),
    "JSON_READ" => op_json_read(args, oc),
    "JSON_SET" => op_json_set(args, oc),
    "WRITE_FILE" => op_write_file(args, oc),
    "COPY_FILE" => op_copy_file(args, oc),
    "CREATE_DIR" => op_create_dir(args, oc),
    "READ_FILE" => op_read_file(args, oc),
    "LOG" => op_log(args, oc),
    "CHECK_FILE" => op_check_file(args, oc),
    "CHECK_STRING" => op_check_string(args, oc),
    "REQUIRE_FILE" => op_require_file(args, oc),
    "REQUIRE_LOG_MATCH" => op_require_log_match(args, oc),
    "REQUIRE_PROPERTIES_INVALID" => op_require_properties_invalid(args, oc),
    "REQUIRE_NBT_PARSES" => op_require_nbt(args, oc, true),
    "REQUIRE_NBT_PARSE_FAIL" => op_require_nbt(args, oc, false),
    "SET_VARIABLE" => op_set_variable(args, oc),
    "DETECT_CORRUPT_WORLD" => op_detect_corrupt_world(args, oc),
    "MOVE_FILE"
    | "DELETE_FILE"
    | "DELETE_DIR"
    | "RENAME_DIR"
    | "RESOLVE_MISSING_DEPS"
    | "DISABLE_MISMATCHED_MODS"
    | "REPLACE_MISMATCHED_MODS"
    | "DEDUPLICATE_MODS"
    | "DISABLE_SUSPECTED_MODS"
    | "CHECK_JAVA_VERSION"
    | "UPDATE_MODS" => Err(JfxError::RequiresNative(op_name.to_string())),
    _ => Err(JfxError::UnknownOp(op_name.to_string())),
  }
}

// ---------------------------------------------------------------------------
// Individual operation implementations
// ---------------------------------------------------------------------------

fn op_detect_mc_dir(oc: &mut OpContext<'_>) -> Result<Option<JfxValue>, JfxError> {
  // The executor is initialized with a known instance_path from the CLI.
  // DETECT_MC_DIR returns it.
  if oc.instance_path.is_empty() {
    return Err(JfxError::OpFailed {
      op: "DETECT_MC_DIR".to_string(),
      reason: "no instance path configured on executor".to_string(),
    });
  }
  debug!(mc_dir = %oc.instance_path, "detected Minecraft directory");
  Ok(Some(JfxValue::String(oc.instance_path.to_string())))
}

fn op_detect_mc_version(
  args: &HashMap<String, String>,
  oc: &mut OpContext<'_>,
) -> Result<Option<JfxValue>, JfxError> {
  let mc_dir = resolve_arg("mc_dir", args, oc.ctx)?;

  // Strategy 1: Read from launcher_profiles.json
  let profiles_path = format!("{mc_dir}/launcher_profiles.json");
  if let Some(text) = oc.fs.read_file_text(&profiles_path)
    && let Ok(json) = serde_json::from_str::<serde_json::Value>(&text)
    && let Some(profiles) = json.get("profiles").and_then(|p| p.as_object())
  {
    let mut best_version: Option<String> = None;
    let mut best_time: Option<&str> = None;
    for (_key, profile) in profiles {
      let last_used = profile.get("lastUsed").and_then(|v| v.as_str());
      let version = profile.get("lastVersionId").and_then(|v| v.as_str());
      if let Some(ver) = version
        && (best_time.is_none() || last_used > best_time)
      {
        best_version = Some(ver.to_string());
        best_time = last_used;
      }
    }
    if let Some(ver) = best_version {
      return Ok(Some(finish_detected_version(oc, &ver, "launcher_profiles")));
    }
  }

  // Strategy 2: Look for version directories
  let versions_dir = format!("{mc_dir}/versions");
  if let Ok(entries) = oc.fs.list_directory(&versions_dir) {
    let mut versions: Vec<String> = entries
      .iter()
      .filter(|e| e.is_dir)
      .map(|e| e.name.clone())
      .collect();
    versions.sort();
    if let Some(latest) = versions.last() {
      return Ok(Some(finish_detected_version(oc, latest, "versions_dir")));
    }
  }

  // Strategy 3: Check crash reports for version info
  let crash_dir = format!("{mc_dir}/crash-reports");
  if oc.fs.is_directory(&crash_dir)
    && let Ok(reports) = crash_parser::parse_crash_directory(&crash_dir, oc.fs)
  {
    for report in &reports {
      if let Some(ver) = &report.minecraft_version {
        return Ok(Some(finish_detected_version(oc, ver, "crash_report")));
      }
    }
  }

  warn!(mc_dir = %mc_dir, "could not detect Minecraft version");
  Ok(Some(JfxValue::String("unknown".to_string())))
}

/// Strip loader-qualified launcher ids to a plain MC version and stash any
/// loader hint for `DETECT_LOADER` / Modrinth facets (QA defect #1 on !67).
fn finish_detected_version(oc: &mut OpContext<'_>, raw: &str, source: &str) -> JfxValue {
  let (mc, loader_hint) = normalize_launcher_version_id(raw);
  if let Some(loader) = loader_hint {
    oc.ctx.insert(
      DETECTED_LOADER_HINT_VAR.to_string(),
      JfxValue::String(loader),
    );
  }
  debug!(raw = %raw, version = %mc, source = %source, "detected MC version");
  JfxValue::String(mc)
}

fn op_detect_loader(
  args: &HashMap<String, String>,
  oc: &mut OpContext<'_>,
) -> Result<Option<JfxValue>, JfxError> {
  let mc_dir = resolve_arg("mc_dir", args, oc.ctx)?;

  // Prefer loader encoded in launcher lastVersionId (same profile DETECT_MC_VERSION
  // uses). Marker files are absent on a fresh install before the first launch.
  let profiles_path = format!("{mc_dir}/launcher_profiles.json");
  if let Some(text) = oc.fs.read_file_text(&profiles_path)
    && let Ok(json) = serde_json::from_str::<serde_json::Value>(&text)
    && let Some(profiles) = json.get("profiles").and_then(|p| p.as_object())
  {
    let mut best_version: Option<String> = None;
    let mut best_time: Option<&str> = None;
    for (_key, profile) in profiles {
      let last_used = profile.get("lastUsed").and_then(|v| v.as_str());
      let version = profile.get("lastVersionId").and_then(|v| v.as_str());
      if let Some(ver) = version
        && (best_time.is_none() || last_used > best_time)
      {
        best_version = Some(ver.to_string());
        best_time = last_used;
      }
    }
    if let Some(ver) = best_version {
      let (_, loader_hint) = normalize_launcher_version_id(&ver);
      if let Some(loader) = loader_hint {
        debug!(loader = %loader, source = "launcher_profiles", "detected loader");
        return Ok(Some(JfxValue::String(loader)));
      }
    }
  }

  // Hint left by DETECT_MC_VERSION when it ran earlier in the same package.
  if let Some(JfxValue::String(hint)) = oc.ctx.get(DETECTED_LOADER_HINT_VAR) {
    debug!(loader = %hint, source = "detect_mc_version_hint", "detected loader");
    return Ok(Some(JfxValue::String(hint.clone())));
  }

  let mods_dir = format!("{mc_dir}/mods");

  if !oc.fs.is_directory(&mods_dir) {
    return Ok(Some(JfxValue::String("vanilla".to_string())));
  }

  // Check for loader-specific markers
  let fabric_json = format!("{mc_dir}/.fabric");
  let forge_marker = format!("{mc_dir}/config/forge.cfg");
  let neoforge_marker = format!("{mc_dir}/config/neoforge-common.toml");

  if oc.fs.path_exists(&neoforge_marker) {
    return Ok(Some(JfxValue::String("neoforge".to_string())));
  }
  if oc.fs.path_exists(&forge_marker) {
    return Ok(Some(JfxValue::String("forge".to_string())));
  }
  if oc.fs.path_exists(&fabric_json) {
    return Ok(Some(JfxValue::String("fabric".to_string())));
  }

  // Scan mods to determine loader by majority
  let scanner = ModScanner::new();
  if let Ok(mods) = scanner.scan_directory(&mods_dir, oc.fs, oc.ar) {
    let mut fabric_count = 0usize;
    let mut forge_count = 0usize;
    for m in &mods {
      match m.loader.as_str() {
        "fabric" => fabric_count += 1,
        "forge" | "neoforge" => forge_count += 1,
        _ => {}
      }
    }
    if fabric_count > forge_count {
      return Ok(Some(JfxValue::String("fabric".to_string())));
    }
    if forge_count > 0 {
      return Ok(Some(JfxValue::String("forge".to_string())));
    }
  }

  Ok(Some(JfxValue::String("unknown".to_string())))
}

fn op_get_system_ram(oc: &mut OpContext<'_>) -> Result<Option<JfxValue>, JfxError> {
  let ram_mb = oc.system_ram_bytes / (1024 * 1024);
  debug!(ram_mb = ram_mb, "reported system RAM");
  Ok(Some(JfxValue::Number(ram_mb)))
}

fn op_count_mods(
  args: &HashMap<String, String>,
  oc: &mut OpContext<'_>,
) -> Result<Option<JfxValue>, JfxError> {
  let dir = resolve_arg("dir", args, oc.ctx)?;

  if !oc.fs.is_directory(&dir) {
    return Ok(Some(JfxValue::Number(0)));
  }

  let entries = oc.fs.list_directory(&dir).map_err(JfxError::Io)?;
  let count = entries
    .iter()
    .filter(|e| e.is_file && (e.name.ends_with(".jar") || e.name.ends_with(".jar.disabled")))
    .count();

  debug!(dir = %dir, count = count, "counted mods");
  Ok(Some(JfxValue::Number(count as u64)))
}

fn op_calculate_heap(
  args: &HashMap<String, String>,
  oc: &mut OpContext<'_>,
) -> Result<Option<JfxValue>, JfxError> {
  let ram_mb_str = resolve_arg("ram_mb", args, oc.ctx)?;
  let mod_count_str = resolve_arg("mod_count", args, oc.ctx)?;

  let ram_mb: u64 = ram_mb_str.parse().map_err(|_| JfxError::InvalidArg {
    op: "CALCULATE_HEAP".to_string(),
    arg: "ram_mb".to_string(),
    reason: format!("not a valid number: {ram_mb_str}"),
  })?;
  let mod_count: usize = mod_count_str.parse().map_err(|_| JfxError::InvalidArg {
    op: "CALCULATE_HEAP".to_string(),
    arg: "mod_count".to_string(),
    reason: format!("not a valid number: {mod_count_str}"),
  })?;

  let ram_bytes = ram_mb * 1024 * 1024;
  let tuner = MemoryTuner::new();
  let rec = tuner.recommend(mod_count, ram_bytes);

  debug!(
    xmx_mb = rec.xmx_mb,
    mod_count = mod_count,
    "calculated heap"
  );
  Ok(Some(JfxValue::Number(rec.xmx_mb)))
}

fn op_scan_mods(
  args: &HashMap<String, String>,
  oc: &mut OpContext<'_>,
) -> Result<Option<JfxValue>, JfxError> {
  let mods_dir = resolve_arg("mods_dir", args, oc.ctx)?;

  let scanner = ModScanner::new();
  let mods = scanner
    .scan_directory(&mods_dir, oc.fs, oc.ar)
    .map_err(|e| JfxError::Io(e.to_string()))?;

  let mod_ids: Vec<String> = mods.iter().map(|m| m.id.clone()).collect();
  let json_val = serde_json::to_value(&mods).map_err(|e| JfxError::Json(e.to_string()))?;

  // Store scan results in context for downstream ops
  oc.ctx
    .insert("_scanned_mods".to_string(), JfxValue::Json(json_val));
  oc.ctx
    .insert("_scanned_mod_ids".to_string(), JfxValue::List(mod_ids));

  info!(mods_dir = %mods_dir, count = mods.len(), "scanned mods");
  Ok(Some(JfxValue::Number(mods.len() as u64)))
}

fn op_build_jvm_args(
  args: &HashMap<String, String>,
  oc: &mut OpContext<'_>,
) -> Result<Option<JfxValue>, JfxError> {
  let xmx_str = resolve_arg("xmx_mb", args, oc.ctx)?;
  let xmx_mb: u64 = xmx_str.parse().map_err(|_| JfxError::InvalidArg {
    op: "BUILD_JVM_ARGS".to_string(),
    arg: "xmx_mb".to_string(),
    reason: format!("not a valid number: {xmx_str}"),
  })?;

  let flags = MemoryTuner::aikars_flags(xmx_mb);
  let joined = flags.join(" ");

  debug!(xmx_mb = xmx_mb, flags = %joined, "built JVM args");
  Ok(Some(JfxValue::String(joined)))
}

/// Context variable `PARSE_CRASH_LOG` fills with the dependency ids the crash
/// report says are missing (see `crash_parser::extract_missing_dependencies`).
/// Read by the native `RESOLVE_MISSING_DEPS` op.
pub const CRASH_MISSING_DEPS_VAR: &str = "_crash_missing_deps";

fn op_parse_crash_log(
  args: &HashMap<String, String>,
  oc: &mut OpContext<'_>,
) -> Result<Option<JfxValue>, JfxError> {
  let log_path = resolve_arg("log_path", args, oc.ctx)?;

  // A missing log is not an error: an instance that has never been launched
  // (or whose launcher rotated logs away) simply has no crash evidence. QA on
  // 0.1.3 hit this with a fresh instance and the whole fix run aborted in
  // pre-flight. Treat "no file" as "no suspected mods"; a file that exists but
  // cannot be read is still a real I/O failure.
  if !oc.fs.path_exists(&log_path) {
    info!(log_path = %log_path, "no crash log present; treating as no crash evidence");
    return Ok(Some(JfxValue::List(Vec::new())));
  }

  let content = oc
    .fs
    .read_file_text(&log_path)
    .ok_or_else(|| JfxError::Io(format!("failed to read crash log: {log_path}")))?;

  let report = crash_parser::parse_crash_report(&content, Some(&log_path)).map_err(|e| {
    JfxError::OpFailed {
      op: "PARSE_CRASH_LOG".to_string(),
      reason: e.to_string(),
    }
  })?;

  // The ids the loader said are missing ("Mod 'create' requires 'flywheel'")
  // go into a side variable that RESOLVE_MISSING_DEPS reads, so packages that
  // capture this op's result as crash suspects keep getting suspects only.
  debug!(
    log_path = %log_path,
    suspects = report.suspected_mods.len(),
    missing_dependencies = report.missing_dependencies.len(),
    "parsed crash log"
  );
  oc.ctx.insert(
    CRASH_MISSING_DEPS_VAR.to_string(),
    JfxValue::List(report.missing_dependencies),
  );
  let missing_mods = report.suspected_mods;
  Ok(Some(JfxValue::List(missing_mods)))
}

fn op_backup_dir(
  args: &HashMap<String, String>,
  oc: &mut OpContext<'_>,
) -> Result<Option<JfxValue>, JfxError> {
  let source = resolve_arg("source", args, oc.ctx)?;
  let dest = resolve_arg("dest", args, oc.ctx)?;

  if !oc.fs.is_directory(&source) {
    return Err(JfxError::Io(format!(
      "source directory not found: {source}"
    )));
  }

  oc.fs.create_dir_all(&dest).map_err(JfxError::Io)?;

  let entries = oc.fs.list_directory(&source).map_err(JfxError::Io)?;
  let mut count = 0u64;
  for entry in &entries {
    if entry.is_file {
      let dest_path = format!("{}/{}", dest, entry.name);
      oc.fs
        .copy_file(&entry.path, &dest_path)
        .map_err(JfxError::Io)?;
      count += 1;
    }
  }

  info!(source = %source, dest = %dest, files = count, "backed up directory");
  Ok(None)
}

fn op_backup_file(
  args: &HashMap<String, String>,
  oc: &mut OpContext<'_>,
) -> Result<Option<JfxValue>, JfxError> {
  let source = resolve_arg("source", args, oc.ctx)?;
  let dest = resolve_arg("dest", args, oc.ctx)?;

  if !oc.fs.path_exists(&source) {
    return Err(JfxError::Io(format!("source file not found: {source}")));
  }

  // Create parent directory for dest
  if let Some(last_slash) = dest.rfind('/') {
    let parent = &dest[..last_slash];
    oc.fs.create_dir_all(parent).map_err(JfxError::Io)?;
  }

  oc.fs.copy_file(&source, &dest).map_err(JfxError::Io)?;

  info!(source = %source, dest = %dest, "backed up file");
  Ok(None)
}

fn op_json_read(
  args: &HashMap<String, String>,
  oc: &mut OpContext<'_>,
) -> Result<Option<JfxValue>, JfxError> {
  let file = resolve_arg("file", args, oc.ctx)?;
  let pointer = resolve_arg("pointer", args, oc.ctx)?;

  let content = oc
    .fs
    .read_file_text(&file)
    .ok_or_else(|| JfxError::Io(format!("failed to read JSON file: {file}")))?;

  let json: serde_json::Value =
    serde_json::from_str(&content).map_err(|e| JfxError::Json(format!("{file}: {e}")))?;

  let value = json
    .pointer(&pointer)
    .ok_or_else(|| JfxError::Json(format!("pointer {pointer} not found in {file}")))?;

  debug!(file = %file, pointer = %pointer, "read JSON value");
  Ok(Some(JfxValue::Json(value.clone())))
}

fn op_json_set(
  args: &HashMap<String, String>,
  oc: &mut OpContext<'_>,
) -> Result<Option<JfxValue>, JfxError> {
  let file = resolve_arg("file", args, oc.ctx)?;
  let pointer = resolve_arg("pointer", args, oc.ctx)?;
  let value_str = resolve_arg("value", args, oc.ctx)?;

  let content = oc
    .fs
    .read_file_text(&file)
    .ok_or_else(|| JfxError::Io(format!("failed to read JSON file: {file}")))?;

  let mut json: serde_json::Value =
    serde_json::from_str(&content).map_err(|e| JfxError::Json(format!("{file}: {e}")))?;

  // Parse the new value as JSON, or treat as string
  let new_value: serde_json::Value = serde_json::from_str(&value_str)
    .unwrap_or_else(|_| serde_json::Value::String(value_str.clone()));

  // Navigate to the pointer target and set it
  let parts: Vec<&str> = pointer.trim_start_matches('/').split('/').collect();

  if parts.is_empty() || (parts.len() == 1 && parts[0].is_empty()) {
    return Err(JfxError::Json("empty JSON pointer".to_string()));
  }

  set_json_pointer(&mut json, &parts, new_value)
    .map_err(|e| JfxError::Json(format!("failed to set {pointer} in {file}: {e}")))?;

  let output = serde_json::to_string_pretty(&json)
    .map_err(|e| JfxError::Json(format!("failed to serialize JSON: {e}")))?;

  oc.fs
    .write_file(&file, output.as_bytes())
    .map_err(JfxError::Io)?;

  info!(file = %file, pointer = %pointer, "set JSON value");
  Ok(None)
}

fn set_json_pointer(
  root: &mut serde_json::Value,
  parts: &[&str],
  value: serde_json::Value,
) -> Result<(), String> {
  if parts.is_empty() {
    return Err("empty pointer path".to_string());
  }

  let mut current = root;
  for (i, part) in parts.iter().enumerate() {
    if i == parts.len() - 1 {
      // Last part: set the value
      match current {
        serde_json::Value::Object(map) => {
          map.insert((*part).to_string(), value);
          return Ok(());
        }
        serde_json::Value::Array(arr) => {
          let idx: usize = part
            .parse()
            .map_err(|_| format!("invalid array index: {part}"))?;
          if idx < arr.len() {
            arr[idx] = value;
            return Ok(());
          }
          return Err(format!("array index {idx} out of bounds"));
        }
        _ => return Err(format!("cannot index into {}", current)),
      }
    } else {
      // Navigate deeper, creating objects if needed
      match current {
        serde_json::Value::Object(map) => {
          current = map
            .entry((*part).to_string())
            .or_insert(serde_json::Value::Object(serde_json::Map::new()));
        }
        serde_json::Value::Array(arr) => {
          let idx: usize = part
            .parse()
            .map_err(|_| format!("invalid array index: {part}"))?;
          current = arr
            .get_mut(idx)
            .ok_or_else(|| format!("array index {idx} out of bounds"))?;
        }
        _ => return Err(format!("cannot navigate into {}", current)),
      }
    }
  }

  Err("unreachable".to_string())
}

fn op_write_file(
  args: &HashMap<String, String>,
  oc: &mut OpContext<'_>,
) -> Result<Option<JfxValue>, JfxError> {
  let path = resolve_arg("path", args, oc.ctx)?;
  let content = resolve_arg("content", args, oc.ctx)?;

  // Create parent directory
  if let Some(last_slash) = path.rfind('/') {
    let parent = &path[..last_slash];
    oc.fs.create_dir_all(parent).map_err(JfxError::Io)?;
  }

  oc.fs
    .write_file(&path, content.as_bytes())
    .map_err(JfxError::Io)?;

  info!(path = %path, bytes = content.len(), "wrote file");
  Ok(None)
}

fn op_copy_file(
  args: &HashMap<String, String>,
  oc: &mut OpContext<'_>,
) -> Result<Option<JfxValue>, JfxError> {
  let source = resolve_arg("source", args, oc.ctx)?;
  let dest = resolve_arg("dest", args, oc.ctx)?;

  if !oc.fs.path_exists(&source) {
    return Err(JfxError::Io(format!("source file not found: {source}")));
  }

  // Create parent directory for dest
  if let Some(last_slash) = dest.rfind('/') {
    let parent = &dest[..last_slash];
    oc.fs.create_dir_all(parent).map_err(JfxError::Io)?;
  }

  oc.fs.copy_file(&source, &dest).map_err(JfxError::Io)?;

  info!(source = %source, dest = %dest, "copied file");
  Ok(None)
}

fn op_create_dir(
  args: &HashMap<String, String>,
  oc: &mut OpContext<'_>,
) -> Result<Option<JfxValue>, JfxError> {
  let path = resolve_arg("path", args, oc.ctx)?;

  oc.fs.create_dir_all(&path).map_err(JfxError::Io)?;

  info!(path = %path, "created directory");
  Ok(None)
}

fn op_read_file(
  args: &HashMap<String, String>,
  oc: &mut OpContext<'_>,
) -> Result<Option<JfxValue>, JfxError> {
  let path = resolve_arg("path", args, oc.ctx)?;

  let content = oc
    .fs
    .read_file_text(&path)
    .ok_or_else(|| JfxError::Io(format!("failed to read file: {path}")))?;

  debug!(path = %path, bytes = content.len(), "read file");
  Ok(Some(JfxValue::String(content)))
}

fn op_log(
  args: &HashMap<String, String>,
  oc: &mut OpContext<'_>,
) -> Result<Option<JfxValue>, JfxError> {
  let message = resolve_arg("message", args, oc.ctx)?;
  info!(jfx_log = %message);
  Ok(None)
}

fn op_check_file(
  args: &HashMap<String, String>,
  oc: &mut OpContext<'_>,
) -> Result<Option<JfxValue>, JfxError> {
  let path = resolve_arg("path", args, oc.ctx)?;
  let exists = oc.fs.path_exists(&path);
  debug!(path = %path, exists = exists, "checked file existence");
  Ok(Some(JfxValue::Bool(exists)))
}

/// Gate op: fails (so an `ABORT` pre-flight stops the package) unless `path`
/// exists. Read-only, so it runs in dry-run too and dry-run matches apply.
fn op_require_file(
  args: &HashMap<String, String>,
  oc: &mut OpContext<'_>,
) -> Result<Option<JfxValue>, JfxError> {
  let path = resolve_arg("path", args, oc.ctx)?;
  if oc.fs.path_exists(&path) {
    Ok(None)
  } else {
    Err(JfxError::OpFailed {
      op: "REQUIRE_FILE".to_string(),
      reason: format!("required path not found: {path}"),
    })
  }
}

/// Gate op: fails unless the text file at `path` (typically
/// `logs/latest.log`) contains at least one of the `||`-separated needles in
/// `any_of`. A missing or unreadable file fails too: no evidence, no fix.
fn op_require_log_match(
  args: &HashMap<String, String>,
  oc: &mut OpContext<'_>,
) -> Result<Option<JfxValue>, JfxError> {
  let path = resolve_arg("path", args, oc.ctx)?;
  let any_of = resolve_arg("any_of", args, oc.ctx)?;
  let since = resolve_arg_optional("since_last", args, oc.ctx)?;
  log_matches_since(oc, "REQUIRE_LOG_MATCH", &path, &any_of, since.as_deref())
}

/// Shared log gate. With `since_last`, only the text after the LAST
/// occurrence of the marker counts (errors from before a restart that has
/// since succeeded are ignored). The marker is then REQUIRED: a log without
/// it cannot be attributed to the current run and the gate refuses.
fn log_matches_since(
  oc: &OpContext<'_>,
  op: &str,
  path: &str,
  any_of: &str,
  since_last: Option<&str>,
) -> Result<Option<JfxValue>, JfxError> {
  let fail = |reason: String| JfxError::OpFailed {
    op: op.to_string(),
    reason,
  };
  let needles: Vec<&str> = any_of
    .split("||")
    .map(str::trim)
    .filter(|n| !n.is_empty())
    .collect();
  if needles.is_empty() {
    return Err(fail("any_of has no non-empty needles".to_string()));
  }
  let text = oc
    .fs
    .read_file_text(path)
    .ok_or_else(|| fail(format!("log not found or unreadable: {path}")))?;
  let text = match since_last.map(str::trim).filter(|m| !m.is_empty()) {
    Some(marker) => match text.rfind(marker) {
      Some(i) => text[i..].to_string(),
      None => {
        return Err(fail(format!(
          "startup marker '{marker}' not found in {path}; cannot tell which run the log is from"
        )));
      }
    },
    None => text,
  };
  match needles.iter().find(|n| text.contains(*n)) {
    Some(hit) => {
      debug!(path = %path, needle = %hit, "log signature matched");
      Ok(None)
    }
    None => Err(fail(format!("no matching signature in {path}"))),
  }
}

/// Why a server.properties file fails a basic parse, if it does: a
/// non-comment line with no `=`/`:` separator, or a `server-port` that is
/// not a number in 1..=65535.
pub fn server_properties_problem(text: &str) -> Option<String> {
  let mut continued = false;
  for (n, raw) in text.lines().enumerate() {
    let line = raw.trim();
    let was_continued = continued;
    continued = line.ends_with('\\') && !line.ends_with("\\\\");
    if was_continued || line.is_empty() || line.starts_with('#') || line.starts_with('!') {
      continue;
    }
    let Some(sep) = line.find(['=', ':']) else {
      return Some(format!("line {}: no '=' separator: {line}", n + 1));
    };
    let (key, value) = (line[..sep].trim(), line[sep + 1..].trim());
    if key.is_empty() {
      return Some(format!("line {}: empty key", n + 1));
    }
    if key == "server-port" && !matches!(value.parse::<u16>(), Ok(p) if p > 0) {
      return Some(format!("server-port is not a valid port: '{value}'"));
    }
  }
  None
}

/// Gate: proceed only if `path` exists and fails [`server_properties_problem`],
/// OR (when `log` + `log_any_of` are given) the log shows one of those errors
/// since the last `since_last` marker (e.g. a bind error caused by a
/// well-formed but wrong `server-ip`).
fn op_require_properties_invalid(
  args: &HashMap<String, String>,
  oc: &mut OpContext<'_>,
) -> Result<Option<JfxValue>, JfxError> {
  const OP: &str = "REQUIRE_PROPERTIES_INVALID";
  let path = resolve_arg("path", args, oc.ctx)?;
  let text = oc
    .fs
    .read_file_text(&path)
    .ok_or_else(|| JfxError::OpFailed {
      op: OP.to_string(),
      reason: format!("file not found or unreadable: {path}"),
    })?;
  if let Some(problem) = server_properties_problem(&text) {
    debug!(path = %path, problem = %problem, "properties parse problem");
    return Ok(None);
  }
  let log = resolve_arg_optional("log", args, oc.ctx)?;
  let any_of = resolve_arg_optional("log_any_of", args, oc.ctx)?;
  let since = resolve_arg_optional("since_last", args, oc.ctx)?;
  match (log, any_of) {
    (Some(log), Some(any_of)) => log_matches_since(oc, OP, &log, &any_of, since.as_deref())
      .map_err(|e| JfxError::OpFailed {
        op: OP.to_string(),
        reason: format!("{path} parses cleanly and no log fallback matched ({e})"),
      }),
    _ => Err(JfxError::OpFailed {
      op: OP.to_string(),
      reason: format!("{path} parses cleanly"),
    }),
  }
}

/// Read-only gate on Minecraft gzip-compressed NBT (level.dat and friends).
/// `want_ok = true`: the file must exist and parse completely.
/// `want_ok = false`: the file must exist and must NOT parse.
fn op_require_nbt(
  args: &HashMap<String, String>,
  oc: &mut OpContext<'_>,
  want_ok: bool,
) -> Result<Option<JfxValue>, JfxError> {
  let op = if want_ok {
    "REQUIRE_NBT_PARSES"
  } else {
    "REQUIRE_NBT_PARSE_FAIL"
  };
  let path = resolve_arg("path", args, oc.ctx)?;
  let bytes = oc.fs.read_file(&path).ok_or_else(|| JfxError::OpFailed {
    op: op.to_string(),
    reason: format!("file not found or unreadable: {path}"),
  })?;
  let parsed = parse_gzip_nbt(&bytes);
  debug!(path = %path, ok = parsed.is_ok(), "NBT parse check");
  match (want_ok, parsed) {
    (true, Ok(())) | (false, Err(_)) => Ok(None),
    (true, Err(e)) => Err(JfxError::OpFailed {
      op: op.to_string(),
      reason: format!("{path} does not parse as gzip NBT: {e}"),
    }),
    (false, Ok(())) => Err(JfxError::OpFailed {
      op: op.to_string(),
      reason: format!("{path} parses as valid gzip NBT; not corrupt"),
    }),
  }
}

/// Hard cap on decompressed (and compressed) NBT size. Real level.dat files
/// are a few KB; 4 MiB leaves ample headroom while bounding memory/CPU.
pub const NBT_MAX_DECOMPRESSED: u64 = 4 * 1024 * 1024;

/// Decompress gzip and walk one complete named root compound tag, requiring
/// every byte to be consumed. Pure structure check (no allocation of values).
pub fn parse_gzip_nbt(bytes: &[u8]) -> Result<(), String> {
  use std::io::Read;
  if bytes.len() as u64 > NBT_MAX_DECOMPRESSED {
    return Err(format!(
      "compressed size {} exceeds the {NBT_MAX_DECOMPRESSED}-byte NBT limit",
      bytes.len()
    ));
  }
  let mut raw = Vec::new();
  // Read at most limit+1 bytes so an oversized stream is detected and
  // refused, never silently truncated (decompression-bomb guard).
  flate2::read::GzDecoder::new(bytes)
    .take(NBT_MAX_DECOMPRESSED + 1)
    .read_to_end(&mut raw)
    .map_err(|e| format!("gzip: {e}"))?;
  if raw.len() as u64 > NBT_MAX_DECOMPRESSED {
    return Err(format!(
      "decompressed NBT exceeds the {NBT_MAX_DECOMPRESSED}-byte limit (possible gzip bomb)"
    ));
  }
  let mut r = NbtReader { b: &raw, i: 0 };
  if r.u8()? != 10 {
    return Err("root tag is not a compound".to_string());
  }
  let name_len = usize::from(r.u16()?);
  r.skip(name_len)?;
  r.payload(10, 0)?;
  if r.i != raw.len() {
    return Err(format!("{} trailing bytes after root tag", raw.len() - r.i));
  }
  Ok(())
}

struct NbtReader<'b> {
  b: &'b [u8],
  i: usize,
}

impl NbtReader<'_> {
  fn take(&mut self, n: usize) -> Result<&[u8], String> {
    let end = self.i.checked_add(n).filter(|&e| e <= self.b.len());
    let end = end.ok_or_else(|| "unexpected end of data".to_string())?;
    let s = &self.b[self.i..end];
    self.i = end;
    Ok(s)
  }
  fn skip(&mut self, n: usize) -> Result<(), String> {
    self.take(n).map(|_| ())
  }
  fn u8(&mut self) -> Result<u8, String> {
    Ok(self.take(1)?[0])
  }
  fn u16(&mut self) -> Result<u16, String> {
    let s = self.take(2)?;
    Ok(u16::from_be_bytes([s[0], s[1]]))
  }
  fn len(&mut self) -> Result<usize, String> {
    let s = self.take(4)?;
    let n = i32::from_be_bytes([s[0], s[1], s[2], s[3]]);
    usize::try_from(n).map_err(|_| format!("negative length {n}"))
  }
  fn payload(&mut self, tag: u8, depth: usize) -> Result<(), String> {
    if depth > 512 {
      return Err("nesting too deep".to_string());
    }
    match tag {
      1 => self.skip(1),
      2 => self.skip(2),
      3 | 5 => self.skip(4),
      4 | 6 => self.skip(8),
      7 => {
        let n = self.len()?;
        self.skip(n)
      }
      8 => {
        let n = usize::from(self.u16()?);
        self.skip(n)
      }
      9 => {
        let inner = self.u8()?;
        let n = self.len()?;
        if inner == 0 || inner > 12 {
          return if n == 0 {
            Ok(())
          } else {
            Err(format!("bad list tag {inner}"))
          };
        }
        for _ in 0..n {
          self.payload(inner, depth + 1)?;
        }
        Ok(())
      }
      10 => loop {
        let t = self.u8()?;
        if t == 0 {
          return Ok(());
        }
        if t > 12 {
          return Err(format!("bad tag id {t}"));
        }
        let n = usize::from(self.u16()?);
        self.skip(n)?;
        self.payload(t, depth + 1)?;
      },
      11 => {
        let n = self.len()?;
        self.skip(n.checked_mul(4).ok_or("overflow")?)
      }
      12 => {
        let n = self.len()?;
        self.skip(n.checked_mul(8).ok_or("overflow")?)
      }
      t => Err(format!("bad tag id {t}")),
    }
  }
}

fn op_check_string(
  args: &HashMap<String, String>,
  oc: &mut OpContext<'_>,
) -> Result<Option<JfxValue>, JfxError> {
  let var = resolve_arg("var", args, oc.ctx)?;
  let contains = resolve_arg("contains", args, oc.ctx)?;
  let result = var.contains(&*contains);
  debug!(var_len = var.len(), needle = %contains, result = result, "checked string contains");
  Ok(Some(JfxValue::Bool(result)))
}

fn op_detect_corrupt_world(
  args: &HashMap<String, String>,
  oc: &mut OpContext<'_>,
) -> Result<Option<JfxValue>, JfxError> {
  let mc_dir = resolve_arg("mc_dir", args, oc.ctx)?;
  let saves_dir = format!("{mc_dir}/saves");

  if !oc.fs.is_directory(&saves_dir) {
    return Err(JfxError::OpFailed {
      op: "DETECT_CORRUPT_WORLD".to_string(),
      reason: format!("saves directory not found: {saves_dir}"),
    });
  }

  let entries = oc.fs.list_directory(&saves_dir).map_err(JfxError::Io)?;

  // Check each world directory for corrupt level.dat
  for entry in &entries {
    if !entry.is_dir {
      continue;
    }
    let level_dat = format!("{}/level.dat", entry.path);
    let level_dat_old = format!("{}/level.dat_old", entry.path);

    // A world is "corrupt" if level.dat is missing/empty/truncated AND level.dat_old exists
    let is_corrupt = if oc.fs.path_exists(&level_dat) {
      let size = oc.fs.file_size(&level_dat).unwrap_or(0);
      // level.dat under 64 bytes is almost certainly corrupt (valid NBT is much larger)
      size < 64
    } else {
      true
    };

    if is_corrupt && oc.fs.path_exists(&level_dat_old) {
      info!(world = %entry.name, "detected corrupt world with available backup");
      return Ok(Some(JfxValue::String(entry.path.clone())));
    }
  }

  // If no corrupt world with backup found, check for any corrupt world
  for entry in &entries {
    if !entry.is_dir {
      continue;
    }
    let level_dat = format!("{}/level.dat", entry.path);
    let is_corrupt = if oc.fs.path_exists(&level_dat) {
      let size = oc.fs.file_size(&level_dat).unwrap_or(0);
      size < 64
    } else {
      true
    };

    if is_corrupt {
      warn!(world = %entry.name, "detected corrupt world without backup");
      return Ok(Some(JfxValue::String(entry.path.clone())));
    }
  }

  warn!(mc_dir = %mc_dir, "no corrupt worlds detected in saves directory");
  Err(JfxError::OpFailed {
    op: "DETECT_CORRUPT_WORLD".to_string(),
    reason: "no corrupt worlds found".to_string(),
  })
}

fn op_set_variable(
  args: &HashMap<String, String>,
  oc: &mut OpContext<'_>,
) -> Result<Option<JfxValue>, JfxError> {
  let name = resolve_arg("name", args, oc.ctx)?;
  let value = resolve_arg("value", args, oc.ctx)?;

  // Try parsing as number or bool first
  let jfx_val = if let Ok(n) = value.parse::<u64>() {
    JfxValue::Number(n)
  } else if value == "true" {
    JfxValue::Bool(true)
  } else if value == "false" {
    JfxValue::Bool(false)
  } else {
    JfxValue::String(value.clone())
  };

  oc.ctx.insert(name.clone(), jfx_val);
  debug!(name = %name, value = %value, "set variable");
  Ok(None)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  fn run_gate(op: &str, pairs: &[(&str, &str)]) -> Result<Option<JfxValue>, JfxError> {
    let fs = crate::test_support::NativeFs;
    let ar = crate::test_support::NativeArchive;
    let mut ctx = HashMap::new();
    let mut oc = OpContext {
      ctx: &mut ctx,
      fs: &fs,
      ar: &ar,
      instance_path: "/tmp",
      system_ram_bytes: 0,
    };
    let args: HashMap<String, String> = pairs
      .iter()
      .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
      .collect();
    execute_op(op, &args, &mut oc)
  }

  fn names_contain_nbt() -> bool {
    ["REQUIRE_NBT_PARSES", "REQUIRE_NBT_PARSE_FAIL"]
      .iter()
      .all(|n| lookup_op(n).is_some_and(|s| s.read_only))
  }

  fn gz(raw: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(raw).expect("gz");
    e.finish().expect("gz")
  }

  fn level_nbt() -> Vec<u8> {
    // {"": {"Data": {"LevelName": "world", "DataVersion": 3953}}}
    let mut v = vec![10, 0, 0, 10, 0, 4];
    v.extend_from_slice(b"Data");
    v.extend_from_slice(&[8, 0, 9]);
    v.extend_from_slice(b"LevelName");
    v.extend_from_slice(&[0, 5]);
    v.extend_from_slice(b"world");
    v.extend_from_slice(&[3, 0, 11]);
    v.extend_from_slice(b"DataVersion");
    v.extend_from_slice(&3953i32.to_be_bytes());
    v.extend_from_slice(&[0, 0]);
    v
  }

  #[test]
  fn nbt_gate_refuses_gzip_bomb_over_cap() {
    // Highly compressible zeros just over the cap: a few KB compressed.
    let cap = usize::try_from(NBT_MAX_DECOMPRESSED).expect("cap fits usize");
    let bomb = gz(&vec![0u8; cap + 1]);
    assert!(bomb.len() < 64 * 1024, "bomb should be small on disk");
    let err = parse_gzip_nbt(&bomb).expect_err("bomb must be refused");
    assert!(err.contains("limit"), "unexpected error: {err}");
    let dir = tempfile::tempdir().expect("tempdir");
    let p = dir.path().join("level.dat");
    std::fs::write(&p, &bomb).expect("w");
    let p = p.to_str().expect("utf8");
    assert!(run_gate("REQUIRE_NBT_PARSES", &[("path", p)]).is_err());
  }

  #[test]
  fn nbt_gates_tell_valid_from_corrupt_level_dat() {
    let good = gz(&level_nbt());
    assert!(parse_gzip_nbt(&good).is_ok());
    assert!(
      parse_gzip_nbt(&good[..good.len() / 2]).is_err(),
      "truncated gzip"
    );
    assert!(parse_gzip_nbt(b"TRUNCATED").is_err(), "not gzip");
    let raw = level_nbt();
    assert!(
      parse_gzip_nbt(&gz(&raw[..raw.len() - 3])).is_err(),
      "truncated NBT"
    );
    let dir = tempfile::tempdir().expect("tempdir");
    let (g, b) = (dir.path().join("good.dat"), dir.path().join("bad.dat"));
    std::fs::write(&g, &good).expect("w");
    std::fs::write(&b, b"garbage").expect("w");
    let (g, b) = (g.to_str().expect("utf8"), b.to_str().expect("utf8"));
    let m = dir.path().join("missing.dat");
    let m = m.to_str().expect("utf8");
    assert!(run_gate("REQUIRE_NBT_PARSES", &[("path", g)]).is_ok());
    assert!(run_gate("REQUIRE_NBT_PARSES", &[("path", b)]).is_err());
    assert!(run_gate("REQUIRE_NBT_PARSES", &[("path", m)]).is_err());
    assert!(run_gate("REQUIRE_NBT_PARSE_FAIL", &[("path", b)]).is_ok());
    assert!(run_gate("REQUIRE_NBT_PARSE_FAIL", &[("path", g)]).is_err());
    assert!(run_gate("REQUIRE_NBT_PARSE_FAIL", &[("path", m)]).is_err());
  }

  #[test]
  fn require_log_match_since_last_ignores_errors_before_the_last_start() {
    let dir = tempfile::tempdir().expect("tempdir");
    let log = dir.path().join("latest.log");
    let p = log.to_str().expect("utf8");
    let args = |since: &'static str| {
      vec![
        ("path", p),
        ("any_of", "Failed to load level.dat"),
        ("since_last", since),
      ]
    };
    std::fs::write(
      &log,
      "Starting minecraft server\nFailed to load level.dat\nStarting minecraft server\nDone (3.1s)!\n",
    )
    .expect("w");
    assert!(run_gate("REQUIRE_LOG_MATCH", &args("Starting minecraft server")).is_err());
    assert!(
      run_gate(
        "REQUIRE_LOG_MATCH",
        &[("path", p), ("any_of", "Failed to load level.dat")]
      )
      .is_ok()
    );
    std::fs::write(
      &log,
      "Starting minecraft server\nDone\nStarting minecraft server\nFailed to load level.dat\n",
    )
    .expect("w");
    assert!(run_gate("REQUIRE_LOG_MATCH", &args("Starting minecraft server")).is_ok());
  }

  #[test]
  fn require_log_match_since_last_refuses_when_marker_absent() {
    let dir = tempfile::tempdir().expect("tempdir");
    let log = dir.path().join("latest.log");
    std::fs::write(&log, "Failed to load properties from file\n").expect("w");
    let p = log.to_str().expect("utf8");
    let a = [("path", p), ("any_of", "Failed to load properties")];
    assert!(run_gate("REQUIRE_LOG_MATCH", &a).is_ok());
    let b = [a[0], a[1], ("since_last", "Starting minecraft server")];
    assert!(run_gate("REQUIRE_LOG_MATCH", &b).is_err());
  }

  #[test]
  fn properties_gate_needs_a_parse_problem_or_a_recent_log_error() {
    assert!(server_properties_problem("#c\nserver-port=25565\nmotd=Hi\n\n").is_none());
    assert!(server_properties_problem("motd=a \\\n  continued\nserver-port: 1\n").is_none());
    assert!(server_properties_problem("server-port=25565x\n").is_some());
    assert!(server_properties_problem("server-port=0\n").is_some());
    assert!(server_properties_problem("server-port=70000\n").is_some());
    assert!(server_properties_problem("motd=ok\ngarbage line\n").is_some());
    let dir = tempfile::tempdir().expect("tempdir");
    let (props, log) = (
      dir.path().join("server.properties"),
      dir.path().join("latest.log"),
    );
    let (pp, lp) = (props.to_str().expect("utf8"), log.to_str().expect("utf8"));
    std::fs::write(&props, "server-port=25565\nserver-ip=203.0.113.77\n").expect("w");
    assert!(run_gate("REQUIRE_PROPERTIES_INVALID", &[("path", pp)]).is_err());
    let with_log = |marker| {
      [
        ("path", pp),
        ("log", lp),
        ("log_any_of", "Cannot assign requested address"),
        ("since_last", marker),
      ]
    };
    std::fs::write(
      &log,
      "Starting minecraft server\nCannot assign requested address\n",
    )
    .expect("w");
    assert!(
      run_gate(
        "REQUIRE_PROPERTIES_INVALID",
        &with_log("Starting minecraft server")
      )
      .is_ok()
    );
    std::fs::write(&log, "Cannot assign requested address\n").expect("w");
    assert!(
      run_gate(
        "REQUIRE_PROPERTIES_INVALID",
        &with_log("Starting minecraft server")
      )
      .is_err()
    );
    std::fs::write(&props, "server-port=25565x\n").expect("w");
    assert!(run_gate("REQUIRE_PROPERTIES_INVALID", &[("path", pp)]).is_ok());
    assert!(run_gate("REQUIRE_PROPERTIES_INVALID", &[("path", "/nonexistent/x")]).is_err());
  }

  #[test]
  fn require_file_passes_only_when_path_exists() {
    let dir = tempfile::tempdir().expect("tempdir");
    let f = dir.path().join("present.txt");
    std::fs::write(&f, "x").expect("write");
    let missing = dir.path().join("missing.txt");
    assert!(run_gate("REQUIRE_FILE", &[("path", f.to_str().expect("utf8"))]).is_ok());
    assert!(run_gate("REQUIRE_FILE", &[("path", missing.to_str().expect("utf8"))]).is_err());
    let spec = lookup_op("REQUIRE_FILE").expect("spec");
    assert!(spec.read_only, "gate must run under dry-run");
  }

  #[test]
  fn require_log_match_needs_a_signature_in_an_existing_log() {
    let dir = tempfile::tempdir().expect("tempdir");
    let log = dir.path().join("latest.log");
    std::fs::write(&log, "[WARN]: Failed to load level.dat from world\n").expect("write");
    let p = log.to_str().expect("utf8");
    assert!(
      run_gate(
        "REQUIRE_LOG_MATCH",
        &[("path", p), ("any_of", "nope || Failed to load level.dat")]
      )
      .is_ok()
    );
    assert!(
      run_gate(
        "REQUIRE_LOG_MATCH",
        &[("path", p), ("any_of", "Ambiguous plugin name")]
      )
      .is_err()
    );
    assert!(run_gate("REQUIRE_LOG_MATCH", &[("path", p), ("any_of", " || ")]).is_err());
    let missing = dir.path().join("none.log");
    assert!(
      run_gate(
        "REQUIRE_LOG_MATCH",
        &[("path", missing.to_str().expect("utf8")), ("any_of", "x")]
      )
      .is_err()
    );
    assert!(lookup_op("REQUIRE_LOG_MATCH").expect("spec").read_only);
  }

  use super::*;

  #[test]
  fn test_lookup_known_op() {
    let op = lookup_op("DETECT_MC_DIR");
    assert!(op.is_some());
    let spec = op.expect("op exists");
    assert_eq!(spec.name, "DETECT_MC_DIR");
    assert!(spec.produces_value);
    assert!(!spec.requires_elevation);
  }

  /// Issue #1 follow-up: PARSE_CRASH_LOG hands the "requires" ids to
  /// RESOLVE_MISSING_DEPS and still returns only the suspects.
  #[test]
  fn parse_crash_log_records_missing_dependencies() {
    let tmp = tempfile::TempDir::new().expect("temp dir");
    let log = tmp.path().join("latest.log");
    std::fs::write(
      &log,
      "---- Minecraft Crash Report ----\nDescription: Mod loading error has occurred\n\
       \tMod 'Create' (create) requires 'flywheel' version [0.6.10,)\n",
    )
    .expect("write log");
    let mut ctx = HashMap::new();
    let fs = crate::test_support::NativeFs;
    let ar = crate::test_support::NativeArchive;
    let root = tmp.path().display().to_string();
    let mut oc = OpContext {
      ctx: &mut ctx,
      fs: &fs,
      ar: &ar,
      instance_path: &root,
      system_ram_bytes: 0,
    };
    let mut args = HashMap::new();
    args.insert("log_path".to_string(), log.display().to_string());
    let out = execute_op("PARSE_CRASH_LOG", &args, &mut oc).expect("op runs");
    assert!(
      matches!(&out, Some(JfxValue::List(v)) if !v.contains(&"flywheel".to_string())),
      "{out:?}"
    );
    assert_eq!(
      ctx.get(CRASH_MISSING_DEPS_VAR),
      Some(&JfxValue::List(vec!["flywheel".to_string()]))
    );
  }

  /// QA defect #1 on !67: fabric-loader-…-1.20.4 must yield game_version 1.20.4
  /// and loader fabric for Modrinth facets.
  #[test]
  fn detect_mc_version_strips_fabric_loader_prefix() {
    let tmp = tempfile::TempDir::new().expect("temp dir");
    let mc_dir = tmp.path().display().to_string();
    std::fs::create_dir_all(format!("{mc_dir}/mods")).unwrap();
    std::fs::write(
      format!("{mc_dir}/launcher_profiles.json"),
      r#"{"profiles":{"f":{"name":"f","type":"custom","lastVersionId":"fabric-loader-0.15.7-1.20.4","lastUsed":"2026-10-17T10:00:00.000Z"}}}"#,
    )
    .unwrap();
    let mut ctx = HashMap::new();
    let fs = crate::test_support::NativeFs;
    let ar = crate::test_support::NativeArchive;
    let mut oc = OpContext {
      ctx: &mut ctx,
      fs: &fs,
      ar: &ar,
      instance_path: &mc_dir,
      system_ram_bytes: 0,
    };
    let mut args = HashMap::new();
    args.insert("mc_dir".to_string(), mc_dir.clone());
    let out = execute_op("DETECT_MC_VERSION", &args, &mut oc).expect("op runs");
    assert_eq!(out, Some(JfxValue::String("1.20.4".into())));
    let loader = execute_op("DETECT_LOADER", &args, &mut oc).expect("loader op");
    assert_eq!(loader, Some(JfxValue::String("fabric".into())));
    assert_eq!(
      ctx.get(DETECTED_LOADER_HINT_VAR),
      Some(&JfxValue::String("fabric".into()))
    );
  }

  #[test]
  fn test_lookup_unknown_op() {
    assert!(lookup_op("DOES_NOT_EXIST").is_none());
  }

  #[test]
  fn test_all_ops_present() {
    assert_eq!(KNOWN_OPS.len(), 38);
    assert!(names_contain_nbt());
    let names: Vec<&str> = KNOWN_OPS.iter().map(|op| op.name).collect();
    assert!(names.contains(&"DETECT_MC_DIR"));
    assert!(names.contains(&"DETECT_MC_VERSION"));
    assert!(names.contains(&"DETECT_LOADER"));
    assert!(names.contains(&"GET_SYSTEM_RAM"));
    assert!(names.contains(&"COUNT_MODS"));
    assert!(names.contains(&"CALCULATE_HEAP"));
    assert!(names.contains(&"SCAN_MODS"));
    assert!(names.contains(&"RESOLVE_MISSING_DEPS"));
    assert!(names.contains(&"DISABLE_MISMATCHED_MODS"));
    assert!(names.contains(&"REPLACE_MISMATCHED_MODS"));
    assert!(names.contains(&"DEDUPLICATE_MODS"));
    assert!(names.contains(&"DISABLE_SUSPECTED_MODS"));
    assert!(names.contains(&"BACKUP_DIR"));
    assert!(names.contains(&"BACKUP_FILE"));
    assert!(names.contains(&"JSON_READ"));
    assert!(names.contains(&"JSON_SET"));
    assert!(names.contains(&"WRITE_FILE"));
    assert!(names.contains(&"MOVE_FILE"));
    assert!(names.contains(&"COPY_FILE"));
    assert!(names.contains(&"DELETE_FILE"));
    assert!(names.contains(&"CREATE_DIR"));
    assert!(names.contains(&"DELETE_DIR"));
    assert!(names.contains(&"RENAME_DIR"));
    assert!(names.contains(&"LOG"));
    assert!(names.contains(&"CHECK_FILE"));
    assert!(names.contains(&"CHECK_STRING"));
    assert!(names.contains(&"REQUIRE_FILE"));
    assert!(names.contains(&"REQUIRE_LOG_MATCH"));
    assert!(names.contains(&"SET_VARIABLE"));
    assert!(names.contains(&"BUILD_JVM_ARGS"));
    assert!(names.contains(&"PARSE_CRASH_LOG"));
    assert!(names.contains(&"READ_FILE"));
    assert!(names.contains(&"CHECK_JAVA_VERSION"));
    assert!(names.contains(&"UPDATE_MODS"));
    assert!(names.contains(&"DETECT_CORRUPT_WORLD"));
  }

  #[test]
  fn test_resolve_vars_simple() {
    let mut ctx = HashMap::new();
    ctx.insert(
      "mc_dir".to_string(),
      JfxValue::String("/home/user/.minecraft".to_string()),
    );
    let result = resolve_vars("$mc_dir/mods", &ctx).expect("resolve");
    assert_eq!(result, "/home/user/.minecraft/mods");
  }

  #[test]
  fn test_resolve_vars_multiple() {
    let mut ctx = HashMap::new();
    ctx.insert("a".to_string(), JfxValue::String("hello".to_string()));
    ctx.insert("b".to_string(), JfxValue::String("world".to_string()));
    let result = resolve_vars("$a $b!", &ctx).expect("resolve");
    assert_eq!(result, "hello world!");
  }

  #[test]
  fn test_resolve_vars_no_vars() {
    let ctx = HashMap::new();
    let result = resolve_vars("plain text", &ctx).expect("resolve");
    assert_eq!(result, "plain text");
  }

  #[test]
  fn test_resolve_vars_missing() {
    let ctx = HashMap::new();
    let result = resolve_vars("$missing_var", &ctx);
    assert!(result.is_err());
  }

  #[test]
  fn test_resolve_vars_number() {
    let mut ctx = HashMap::new();
    ctx.insert("count".to_string(), JfxValue::Number(42));
    let result = resolve_vars("total: $count mods", &ctx).expect("resolve");
    assert_eq!(result, "total: 42 mods");
  }

  #[test]
  fn test_jfx_value_display() {
    assert_eq!(JfxValue::String("hello".to_string()).to_string(), "hello");
    assert_eq!(JfxValue::Number(42).to_string(), "42");
    assert_eq!(JfxValue::Bool(true).to_string(), "true");
    assert_eq!(
      JfxValue::List(vec!["a".to_string(), "b".to_string()]).to_string(),
      "[a, b]"
    );
  }

  #[test]
  fn test_jfx_value_conversions() {
    let s = JfxValue::String("test".to_string());
    assert_eq!(s.as_str(), Some("test"));
    assert_eq!(s.as_u64(), None);

    let n = JfxValue::Number(100);
    assert_eq!(n.as_u64(), Some(100));
    assert_eq!(n.as_str(), None);

    let b = JfxValue::Bool(true);
    assert_eq!(b.as_bool(), Some(true));

    let sn = JfxValue::String("42".to_string());
    assert_eq!(sn.as_u64(), Some(42));

    let sb = JfxValue::String("true".to_string());
    assert_eq!(sb.as_bool(), Some(true));
  }

  #[test]
  fn test_native_ops_require_native() {
    for name in &[
      "MOVE_FILE",
      "DELETE_FILE",
      "DELETE_DIR",
      "RENAME_DIR",
      "RESOLVE_MISSING_DEPS",
      "DISABLE_MISMATCHED_MODS",
      "REPLACE_MISMATCHED_MODS",
      "DEDUPLICATE_MODS",
      "DISABLE_SUSPECTED_MODS",
      "CHECK_JAVA_VERSION",
      "UPDATE_MODS",
    ] {
      let spec = lookup_op(name).unwrap_or_else(|| panic!("op {name} not found"));
      assert!(spec.requires_native, "{name} should require native");
    }
  }

  #[test]
  fn test_elevation_ops() {
    let spec = lookup_op("CHECK_JAVA_VERSION").expect("op exists");
    assert!(spec.requires_elevation);

    let spec = lookup_op("COUNT_MODS").expect("op exists");
    assert!(!spec.requires_elevation);
  }

  #[test]
  fn test_dollar_sign_without_var() {
    let ctx = HashMap::new();
    let result = resolve_vars("cost is $", &ctx).expect("resolve");
    assert_eq!(result, "cost is $");
  }
}
