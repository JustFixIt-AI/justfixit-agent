#![cfg_attr(not(test), deny(clippy::unwrap_used))]
#![cfg_attr(
  test,
  allow(clippy::unwrap_used, clippy::panic, clippy::uninlined_format_args)
)]
#![cfg_attr(not(test), deny(clippy::panic))]
//! justfixit-types: Shared domain types for justfixit.AI
//!
//! This crate contains the core domain types used across the justfixit.AI
//! local agent and related crates.

use chrono::{DateTime, Utc};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Shared domain types used across modules
// ---------------------------------------------------------------------------

/// Overall system state snapshot returned by diagnostics collection.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub struct SystemState {
  pub id: Uuid,
  pub collected_at: DateTime<Utc>,
  pub os_info: OsInfo,
  pub cpu: CpuMetrics,
  pub memory: MemoryMetrics,
  pub disks: Vec<DiskMetrics>,
  pub network: Vec<NetworkInterface>,
  pub processes: Vec<ProcessInfo>,
  pub services: Vec<ServiceInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub struct OsInfo {
  pub name: String,
  pub version: String,
  pub arch: String,
  pub hostname: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub struct CpuMetrics {
  pub usage_percent: f32,
  pub core_count: usize,
  #[cfg_attr(feature = "ts-export", ts(type = "number"))]
  pub frequency_mhz: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub struct MemoryMetrics {
  #[cfg_attr(feature = "ts-export", ts(type = "number"))]
  pub total_bytes: u64,
  #[cfg_attr(feature = "ts-export", ts(type = "number"))]
  pub used_bytes: u64,
  #[cfg_attr(feature = "ts-export", ts(type = "number"))]
  pub available_bytes: u64,
  pub usage_percent: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub struct DiskMetrics {
  pub name: String,
  pub mount_point: String,
  #[cfg_attr(feature = "ts-export", ts(type = "number"))]
  pub total_bytes: u64,
  #[cfg_attr(feature = "ts-export", ts(type = "number"))]
  pub available_bytes: u64,
  pub usage_percent: f32,
  pub fs_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub struct NetworkInterface {
  pub name: String,
  pub ip_addresses: Vec<String>,
  pub mac_address: String,
  pub is_up: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub struct ProcessInfo {
  pub pid: u32,
  pub name: String,
  pub cpu_usage: f32,
  #[cfg_attr(feature = "ts-export", ts(type = "number"))]
  pub memory_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub struct ServiceInfo {
  pub name: String,
  pub status: ServiceStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub enum ServiceStatus {
  Running,
  Stopped,
  Unknown,
}

// ---------------------------------------------------------------------------
// Health score
// ---------------------------------------------------------------------------

/// A health score in the range 0..=100 where 100 is perfectly healthy.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub struct HealthScore(u8);

impl HealthScore {
  pub fn new(value: u8) -> Self {
    Self(value.min(100))
  }

  pub const fn value(self) -> u8 {
    self.0
  }

  /// Returns true when the score indicates an anomaly (below threshold).
  pub const fn is_anomalous(self, threshold: u8) -> bool {
    self.0 < threshold
  }
}

impl Default for HealthScore {
  fn default() -> Self {
    Self(100)
  }
}

// ---------------------------------------------------------------------------
// JFX package types
// ---------------------------------------------------------------------------

/// A JFX (justfixit eXecutable) package — the domain-specific fix container.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub struct JfxPackage {
  pub id: Uuid,
  pub name: String,
  pub version: String,
  pub description: String,
  pub author: String,
  pub tier: FixTier,
  pub signature: String,
  pub prerequisites: Vec<Prerequisite>,
  pub steps: Vec<FixStep>,
  pub on_fail: FailurePolicy,
  pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub enum FixTier {
  /// Vendor-certified, cryptographically signed
  #[serde(alias = "vendor", alias = "Vendor", alias = "safe")]
  Safe,
  /// Community-validated with minimum trust score
  #[serde(alias = "community")]
  Community,
  /// Experimental / AI-generated, requires explicit opt-in
  #[serde(alias = "experimental")]
  Experimental,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub struct Prerequisite {
  pub check: PrerequisiteCheck,
  pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub enum PrerequisiteCheck {
  OsType(String),
  MinDiskSpaceMb(#[cfg_attr(feature = "ts-export", ts(type = "number"))] u64),
  ServiceRunning(String),
  FileExists(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub struct FixStep {
  pub order: u32,
  pub description: String,
  pub action: StepAction,
  #[cfg_attr(feature = "ts-export", ts(type = "number"))]
  pub timeout_seconds: u64,
  pub on_fail: FailurePolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub enum StepAction {
  /// Run a constrained system tool command (argv-only; never a shell)
  Command { cmd: String, args: Vec<String> },
  /// Write content to a file
  WriteFile { path: String, content: String },
  /// Delete a file or directory
  DeletePath { path: String },
  /// Restart a system service
  RestartService { name: String },
  /// Modify a registry key (Windows only)
  RegistrySet {
    key: String,
    value_name: String,
    value: String,
  },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub enum FailurePolicy {
  Rollback,
  Skip,
  Abort,
  Retry { max_attempts: u32 },
}

/// Outcome of a single fix execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub struct ExecutionOutcome {
  pub package_id: Uuid,
  pub started_at: DateTime<Utc>,
  pub completed_at: DateTime<Utc>,
  pub status: ExecutionStatus,
  pub steps_completed: u32,
  pub steps_total: u32,
  pub error: Option<String>,
  pub health_before: HealthScore,
  pub health_after: HealthScore,
  pub rolled_back: bool,
  /// Absolute file paths modified during fix execution.
  /// Used by manual rollback to restore specific files from the APFS snapshot.
  #[serde(default)]
  pub changed_paths: Vec<String>,
  /// Handle for manual Undo (`rollback_fix`) when the fix ran on a file
  /// backup because no system snapshot could be taken (non-admin Windows).
  #[serde(default, skip_serializing_if = "Option::is_none")]
  #[cfg_attr(feature = "ts-export", ts(optional))]
  pub undo_handle: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub enum ExecutionStatus {
  Success,
  PartialSuccess,
  Failed,
  RolledBack,
  Aborted,
}

// ---------------------------------------------------------------------------
// Snapshot types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub struct SnapshotInfo {
  pub id: Uuid,
  pub created_at: DateTime<Utc>,
  pub description: String,
  pub platform_id: String,
}

// ---------------------------------------------------------------------------
// Wire format types — match JSON Schema (jfx-package.schema.json) exactly
// ---------------------------------------------------------------------------

/// Wire-format JFX package matching the canonical JSON Schema.
///
/// Use `TryFrom<WireJfxPackage>` to convert into a domain `JfxPackage` (failing
/// closed on forbidden or unsupported operations) and `From<JfxPackage>` to
/// serialize back to wire format.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub struct WireJfxPackage {
  pub jfx_version: String,
  pub package_id: String,
  pub version: String,
  pub metadata: WireJfxMetadata,
  pub signatures: WireJfxSignatures,
  pub diagnostics: WireJfxDiagnostics,
  pub prerequisites: Vec<String>,
  pub execution: WireJfxExecution,
  pub rollback: WireJfxRollback,
  pub verification: WireJfxVerification,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub struct WireJfxMetadata {
  pub name: String,
  pub description: String,
  pub author: String,
  pub platform: Vec<String>,
  pub category: WireProblemCategory,
  pub risk_level: WireRiskLevel,
  pub estimated_time_minutes: f64,
  pub requires_reboot: bool,
  pub tags: Vec<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  #[cfg_attr(feature = "ts-export", ts(optional))]
  pub tier: Option<WirePackageTier>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub struct WireJfxSignatures {
  #[serde(skip_serializing_if = "Option::is_none")]
  #[cfg_attr(feature = "ts-export", ts(optional))]
  pub vendor: Option<WireJfxSignature>,
  #[serde(skip_serializing_if = "Option::is_none")]
  #[cfg_attr(feature = "ts-export", ts(optional))]
  pub platform: Option<WireJfxSignature>,
  pub content_hash: String,
  #[serde(skip_serializing_if = "Option::is_none")]
  #[cfg_attr(feature = "ts-export", ts(optional))]
  pub signature_format: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub struct WireJfxSignature {
  pub signer: String,
  pub signature: String,
  pub certificate: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub struct WireJfxDiagnostics {
  pub detection_rules: Vec<String>,
  pub applies_when: WireAppliesWhen,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub struct WireJfxExecution {
  #[serde(skip_serializing_if = "Option::is_none")]
  #[cfg_attr(feature = "ts-export", ts(optional))]
  pub pre_flight: Option<Vec<WireJfxStep>>,
  pub steps: Vec<WireJfxStep>,
  #[serde(skip_serializing_if = "Option::is_none")]
  #[cfg_attr(feature = "ts-export", ts(optional))]
  pub post_flight: Option<Vec<WireJfxStep>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub struct WireJfxStep {
  pub step: u32,
  pub op: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  #[cfg_attr(feature = "ts-export", ts(optional))]
  pub args: Option<IndexMap<String, String>>,
  #[serde(skip_serializing_if = "Option::is_none")]
  #[cfg_attr(feature = "ts-export", ts(optional))]
  pub capture: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  #[cfg_attr(feature = "ts-export", ts(optional, type = "number | null"))]
  pub timeout_seconds: Option<u64>,
  pub on_fail: WireOnFail,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub struct WireJfxRollback {
  pub steps: Vec<WireJfxStep>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub struct WireJfxVerification {
  pub success_criteria: Vec<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  #[cfg_attr(feature = "ts-export", ts(optional))]
  pub verification_steps: Option<Vec<WireJfxStep>>,
  #[serde(skip_serializing_if = "Option::is_none")]
  #[cfg_attr(feature = "ts-export", ts(optional))]
  pub timeout_minutes: Option<f64>,
}

// ---------------------------------------------------------------------------
// Wire format enums
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub enum WireOnFail {
  Rollback,
  Continue,
  Abort,
  LogWarning,
  Retry,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub enum WireProblemCategory {
  Printer,
  Network,
  Performance,
  Update,
  Storage,
  Display,
  Audio,
  Security,
  Application,
  Gaming,
  Hardware,
  Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub enum WirePackageTier {
  Vendor,
  Community,
  Experimental,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub enum WireRiskLevel {
  Low,
  Medium,
  High,
  Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts-export", derive(ts_rs::TS))]
#[cfg_attr(
  feature = "ts-export",
  ts(export, export_to = "../../../../shared-types/src/generated/")
)]
pub enum WireAppliesWhen {
  ALL,
  ANY,
}

// ---------------------------------------------------------------------------
// Wire ↔ Domain conversions
// ---------------------------------------------------------------------------

const JFX_UUID_NAMESPACE: Uuid = Uuid::from_bytes([
  0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
]);

impl From<WirePackageTier> for FixTier {
  fn from(t: WirePackageTier) -> Self {
    match t {
      WirePackageTier::Vendor => FixTier::Safe,
      WirePackageTier::Community => FixTier::Community,
      WirePackageTier::Experimental => FixTier::Experimental,
    }
  }
}

impl From<FixTier> for WirePackageTier {
  fn from(t: FixTier) -> Self {
    match t {
      FixTier::Safe => WirePackageTier::Vendor,
      FixTier::Community => WirePackageTier::Community,
      FixTier::Experimental => WirePackageTier::Experimental,
    }
  }
}

impl From<WireOnFail> for FailurePolicy {
  fn from(f: WireOnFail) -> Self {
    match f {
      WireOnFail::Rollback => FailurePolicy::Rollback,
      WireOnFail::Continue | WireOnFail::LogWarning => FailurePolicy::Skip,
      WireOnFail::Abort => FailurePolicy::Abort,
      WireOnFail::Retry => FailurePolicy::Retry { max_attempts: 3 },
    }
  }
}

impl From<FailurePolicy> for WireOnFail {
  fn from(f: FailurePolicy) -> Self {
    match f {
      FailurePolicy::Rollback => WireOnFail::Rollback,
      FailurePolicy::Skip => WireOnFail::Continue,
      FailurePolicy::Abort => WireOnFail::Abort,
      FailurePolicy::Retry { .. } => WireOnFail::Retry,
    }
  }
}

/// Error returned when converting a [`WireJfxPackage`] or [`WireJfxStep`] into
/// domain execution types fails closed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WireConversionError {
  /// The wire step requested `RUN_COMMAND` (forbidden arbitrary shell execution).
  #[error("step {step}: forbidden wire operation '{op}' is not permitted")]
  ForbiddenOperation { step: u32, op: String },
  /// The wire step operation is not a recognized typed domain operation.
  #[error("step {step}: unsupported wire operation '{op}'")]
  UnsupportedOperation { step: u32, op: String },
  /// A required argument for a typed wire operation is missing or blank.
  #[error("step {step} ({op}): missing required argument '{arg}'")]
  MissingRequiredArg {
    step: u32,
    op: String,
    arg: &'static str,
  },
  /// An argument for a typed wire operation failed safety/shape validation.
  #[error("step {step} ({op}): invalid argument '{arg}': {reason}")]
  InvalidArg {
    step: u32,
    op: String,
    arg: &'static str,
    reason: &'static str,
  },
}

fn require_non_empty_arg(
  ws: &WireJfxStep,
  args: &IndexMap<String, String>,
  key: &'static str,
) -> Result<String, WireConversionError> {
  let Some(value) = args.get(key) else {
    return Err(WireConversionError::MissingRequiredArg {
      step: ws.step,
      op: ws.op.clone(),
      arg: key,
    });
  };
  let trimmed = value.trim();
  if trimmed.is_empty() {
    return Err(WireConversionError::MissingRequiredArg {
      step: ws.step,
      op: ws.op.clone(),
      arg: key,
    });
  }
  Ok(trimmed.to_string())
}

/// Shell and script interpreters that wire `RUN_SYSTEM_TOOL` must never invoke.
const FORBIDDEN_WIRE_SHELL_INTERPRETERS: &[&str] = &[
  "sh",
  "bash",
  "zsh",
  "dash",
  "fish",
  "csh",
  "tcsh",
  "ksh",
  "cmd",
  "powershell",
  "pwsh",
  "wscript",
  "cscript",
  "mshta",
  "osascript",
];

fn is_forbidden_run_command_op(op: &str) -> bool {
  op.split_whitespace()
    .next()
    .is_some_and(|head| head.eq_ignore_ascii_case("RUN_COMMAND"))
}

fn reject_forbidden_run_command(steps: &[WireJfxStep]) -> Result<(), WireConversionError> {
  for ws in steps {
    if is_forbidden_run_command_op(&ws.op) {
      return Err(WireConversionError::ForbiddenOperation {
        step: ws.step,
        op: ws.op.clone(),
      });
    }
  }
  Ok(())
}

fn validate_wire_system_tool(ws: &WireJfxStep, raw_tool: &str) -> Result<(), WireConversionError> {
  if raw_tool
    .chars()
    .any(|c| c.is_whitespace() || c.is_control())
  {
    return Err(WireConversionError::InvalidArg {
      step: ws.step,
      op: ws.op.clone(),
      arg: "tool",
      reason: "tool identifier must not contain whitespace or control characters",
    });
  }
  if raw_tool.contains('/') || raw_tool.contains('\\') {
    return Err(WireConversionError::InvalidArg {
      step: ws.step,
      op: ws.op.clone(),
      arg: "tool",
      reason: "tool identifier must be a bare executable name without path separators",
    });
  }
  if raw_tool.starts_with('-') {
    return Err(WireConversionError::InvalidArg {
      step: ws.step,
      op: ws.op.clone(),
      arg: "tool",
      reason: "tool identifier must not start with '-'",
    });
  }
  let lower = raw_tool.to_ascii_lowercase();
  let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
  if FORBIDDEN_WIRE_SHELL_INTERPRETERS.contains(&stem) {
    return Err(WireConversionError::InvalidArg {
      step: ws.step,
      op: ws.op.clone(),
      arg: "tool",
      reason: "shell and script interpreters are forbidden in RUN_SYSTEM_TOOL",
    });
  }
  Ok(())
}

fn wire_step_to_fix_step(ws: &WireJfxStep) -> Result<FixStep, WireConversionError> {
  let empty_args = IndexMap::new();
  let args = ws.args.as_ref().unwrap_or(&empty_args);
  let op_trimmed = ws.op.trim();

  // Explicitly fail closed on `RUN_COMMAND` (arbitrary shell/command execution is forbidden).
  if is_forbidden_run_command_op(op_trimmed) {
    return Err(WireConversionError::ForbiddenOperation {
      step: ws.step,
      op: ws.op.clone(),
    });
  }

  let action = match op_trimmed {
    "RUN_SYSTEM_TOOL" => {
      let raw_tool = args
        .get("tool")
        .or_else(|| args.get("cmd"))
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| WireConversionError::MissingRequiredArg {
          step: ws.step,
          op: ws.op.clone(),
          arg: "tool",
        })?;
      validate_wire_system_tool(ws, raw_tool)?;
      StepAction::Command {
        cmd: raw_tool.to_string(),
        args: args
          .get("args")
          .map(|a| a.split_whitespace().map(String::from).collect())
          .unwrap_or_default(),
      }
    }
    "WRITE_FILE" => StepAction::WriteFile {
      path: require_non_empty_arg(ws, args, "path")?,
      content: args.get("content").cloned().unwrap_or_default(),
    },
    "DELETE_FILE" | "DELETE_PATH" => StepAction::DeletePath {
      path: require_non_empty_arg(ws, args, "path")?,
    },
    "RESTART_SERVICE" => StepAction::RestartService {
      name: require_non_empty_arg(ws, args, "name")?,
    },
    "REGISTRY_SET" | "SET_REGISTRY" => StepAction::RegistrySet {
      key: require_non_empty_arg(ws, args, "key")?,
      value_name: require_non_empty_arg(ws, args, "value_name")?,
      value: args.get("value").cloned().unwrap_or_default(),
    },
    _ => {
      return Err(WireConversionError::UnsupportedOperation {
        step: ws.step,
        op: ws.op.clone(),
      });
    }
  };

  Ok(FixStep {
    order: ws.step,
    description: format!("{op_trimmed} step {}", ws.step),
    action,
    timeout_seconds: ws.timeout_seconds.unwrap_or(30),
    on_fail: ws.on_fail.into(),
  })
}

impl TryFrom<&WireJfxStep> for FixStep {
  type Error = WireConversionError;

  fn try_from(ws: &WireJfxStep) -> Result<Self, Self::Error> {
    wire_step_to_fix_step(ws)
  }
}

impl TryFrom<WireJfxStep> for FixStep {
  type Error = WireConversionError;

  fn try_from(ws: WireJfxStep) -> Result<Self, Self::Error> {
    wire_step_to_fix_step(&ws)
  }
}

fn fix_step_to_wire_step(fs: &FixStep) -> WireJfxStep {
  let (op, args) = match &fs.action {
    StepAction::Command { cmd, args: a } => {
      let mut m = IndexMap::new();
      m.insert("tool".to_string(), cmd.clone());
      if !a.is_empty() {
        m.insert("args".to_string(), a.join(" "));
      }
      ("RUN_SYSTEM_TOOL".to_string(), m)
    }
    StepAction::WriteFile { path, content } => {
      let mut m = IndexMap::new();
      m.insert("path".to_string(), path.clone());
      m.insert("content".to_string(), content.clone());
      ("WRITE_FILE".to_string(), m)
    }
    StepAction::DeletePath { path } => {
      let mut m = IndexMap::new();
      m.insert("path".to_string(), path.clone());
      ("DELETE_PATH".to_string(), m)
    }
    StepAction::RestartService { name } => {
      let mut m = IndexMap::new();
      m.insert("name".to_string(), name.clone());
      ("RESTART_SERVICE".to_string(), m)
    }
    StepAction::RegistrySet {
      key,
      value_name,
      value,
    } => {
      let mut m = IndexMap::new();
      m.insert("key".to_string(), key.clone());
      m.insert("value_name".to_string(), value_name.clone());
      m.insert("value".to_string(), value.clone());
      ("REGISTRY_SET".to_string(), m)
    }
  };

  WireJfxStep {
    step: fs.order,
    op,
    args: Some(args),
    capture: None,
    timeout_seconds: Some(fs.timeout_seconds),
    on_fail: fs.on_fail.clone().into(),
  }
}

impl TryFrom<WireJfxPackage> for JfxPackage {
  type Error = WireConversionError;

  fn try_from(w: WireJfxPackage) -> Result<Self, Self::Error> {
    if let Some(pre) = &w.execution.pre_flight {
      reject_forbidden_run_command(pre)?;
    }
    if let Some(post) = &w.execution.post_flight {
      reject_forbidden_run_command(post)?;
    }
    reject_forbidden_run_command(&w.rollback.steps)?;
    if let Some(verify) = &w.verification.verification_steps {
      reject_forbidden_run_command(verify)?;
    }

    let id = Uuid::new_v5(&JFX_UUID_NAMESPACE, w.package_id.as_bytes());
    let tier = w.metadata.tier.map_or(FixTier::Community, FixTier::from);
    let steps: Vec<FixStep> = w
      .execution
      .steps
      .iter()
      .map(wire_step_to_fix_step)
      .collect::<Result<Vec<_>, _>>()?;
    let on_fail = steps
      .first()
      .map_or(FailurePolicy::Rollback, |s| s.on_fail.clone());
    let prerequisites = w
      .prerequisites
      .iter()
      .map(|p| Prerequisite {
        check: PrerequisiteCheck::FileExists(p.clone()),
        description: p.clone(),
      })
      .collect();

    Ok(JfxPackage {
      id,
      name: w.metadata.name,
      version: w.version,
      description: w.metadata.description,
      author: w.metadata.author,
      tier,
      signature: w
        .signatures
        .vendor
        .as_ref()
        .map(|s| s.signature.clone())
        .unwrap_or_default(),
      prerequisites,
      steps,
      on_fail,
      sha256: w.signatures.content_hash,
    })
  }
}

impl From<JfxPackage> for WireJfxPackage {
  fn from(p: JfxPackage) -> Self {
    let tier: WirePackageTier = p.tier.clone().into();
    let steps: Vec<WireJfxStep> = p.steps.iter().map(fix_step_to_wire_step).collect();
    let rollback_steps = Vec::new();

    WireJfxPackage {
      jfx_version: "1.0".to_string(),
      package_id: p.id.to_string(),
      version: p.version.clone(),
      metadata: WireJfxMetadata {
        name: p.name.clone(),
        description: p.description.clone(),
        author: p.author.clone(),
        platform: vec![],
        category: WireProblemCategory::Other,
        risk_level: WireRiskLevel::Medium,
        estimated_time_minutes: 0.0,
        requires_reboot: false,
        tags: vec![],
        tier: Some(tier),
      },
      signatures: WireJfxSignatures {
        vendor: if p.signature.is_empty() {
          None
        } else {
          Some(WireJfxSignature {
            signer: p.author.clone(),
            signature: p.signature.clone(),
            certificate: String::new(),
          })
        },
        platform: None,
        content_hash: p.sha256.clone(),
        signature_format: None,
      },
      diagnostics: WireJfxDiagnostics {
        detection_rules: vec![],
        applies_when: WireAppliesWhen::ALL,
      },
      prerequisites: p
        .prerequisites
        .iter()
        .map(|pr| pr.description.clone())
        .collect(),
      execution: WireJfxExecution {
        pre_flight: None,
        steps,
        post_flight: None,
      },
      rollback: WireJfxRollback {
        steps: rollback_steps,
      },
      verification: WireJfxVerification {
        success_criteria: vec![],
        verification_steps: None,
        timeout_minutes: None,
      },
    }
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod wire_tests {
  use super::*;

  fn sample_wire_json() -> &'static str {
    r#"{
            "jfx_version": "1.0",
            "package_id": "com.example.test-fix",
            "version": "1.0.0",
            "metadata": {
                "name": "Test Fix",
                "description": "A test fix package",
                "author": "justfixit.ai",
                "platform": ["windows", "macos"],
                "category": "network",
                "risk_level": "low",
                "estimated_time_minutes": 5,
                "requires_reboot": false,
                "tags": ["test", "example"],
                "tier": "vendor"
            },
            "signatures": {
                "vendor": {
                    "signer": "justfixit.ai",
                    "signature": "test-sig-base64",
                    "certificate": "test-cert-pem"
                },
                "content_hash": "sha256:abcdef1234567890"
            },
            "diagnostics": {
                "detection_rules": ["CHECK_SERVICE status 'test' == 'stopped'"],
                "applies_when": "ANY"
            },
            "prerequisites": ["Windows 10 or later"],
            "execution": {
                "pre_flight": [
                    {"step": 1, "op": "LOG", "args": {"message": "Starting"}, "on_fail": "CONTINUE"}
                ],
                "steps": [
                    {"step": 1, "op": "RESTART_SERVICE", "args": {"name": "spooler"}, "on_fail": "ROLLBACK", "timeout_seconds": 30},
                    {"step": 2, "op": "RUN_SYSTEM_TOOL", "args": {"tool": "ipconfig", "args": "/flushdns"}, "on_fail": "ABORT"}
                ],
                "post_flight": [
                    {"step": 1, "op": "LOG", "args": {"message": "Done"}, "on_fail": "CONTINUE"}
                ]
            },
            "rollback": {
                "steps": [
                    {"step": 1, "op": "RESTART_SERVICE", "args": {"name": "spooler"}, "on_fail": "LOG_WARNING"}
                ]
            },
            "verification": {
                "success_criteria": ["Service is running"],
                "timeout_minutes": 5
            }
        }"#
  }

  #[test]
  fn deserialize_wire_package() {
    let wire: WireJfxPackage =
      serde_json::from_str(sample_wire_json()).expect("failed to deserialize");
    assert_eq!(wire.package_id, "com.example.test-fix");
    assert_eq!(wire.metadata.name, "Test Fix");
    assert_eq!(wire.metadata.category, WireProblemCategory::Network);
    assert_eq!(wire.metadata.risk_level, WireRiskLevel::Low);
    assert_eq!(wire.metadata.tier, Some(WirePackageTier::Vendor));
    assert_eq!(wire.execution.steps.len(), 2);
    assert_eq!(wire.execution.steps[0].op, "RESTART_SERVICE");
    assert_eq!(wire.execution.steps[0].on_fail, WireOnFail::Rollback);
    assert_eq!(wire.execution.steps[1].on_fail, WireOnFail::Abort);
    assert_eq!(wire.rollback.steps.len(), 1);
    assert_eq!(wire.rollback.steps[0].on_fail, WireOnFail::LogWarning);
  }

  #[test]
  fn wire_to_domain_conversion() {
    let wire: WireJfxPackage =
      serde_json::from_str(sample_wire_json()).expect("failed to deserialize");
    let domain = JfxPackage::try_from(wire).expect("typed wire package must convert");

    let expected_id = Uuid::new_v5(&JFX_UUID_NAMESPACE, b"com.example.test-fix");
    assert_eq!(domain.id, expected_id);
    assert_eq!(domain.name, "Test Fix");
    assert_eq!(domain.description, "A test fix package");
    assert_eq!(domain.author, "justfixit.ai");
    assert_eq!(domain.tier, FixTier::Safe);
    assert_eq!(domain.sha256, "sha256:abcdef1234567890");
    assert_eq!(domain.signature, "test-sig-base64");
    assert_eq!(domain.steps.len(), 2);

    match &domain.steps[0].action {
      StepAction::RestartService { name } => assert_eq!(name, "spooler"),
      other => panic!("expected RestartService, got {:?}", other),
    }
    match &domain.steps[1].action {
      StepAction::Command { cmd, args } => {
        assert_eq!(cmd, "ipconfig");
        assert_eq!(args, &["/flushdns"]);
      }
      other => panic!("expected Command, got {:?}", other),
    }
  }

  #[test]
  fn domain_to_wire_roundtrip() {
    let wire: WireJfxPackage =
      serde_json::from_str(sample_wire_json()).expect("failed to deserialize");
    let original_name = wire.metadata.name.clone();
    let original_hash = wire.signatures.content_hash.clone();

    let domain = JfxPackage::try_from(wire).expect("typed wire package must convert");
    let back: WireJfxPackage = domain.into();

    assert_eq!(back.metadata.name, original_name);
    assert_eq!(back.signatures.content_hash, original_hash);
    assert_eq!(back.execution.steps.len(), 2);
    assert_eq!(back.execution.steps[0].op, "RESTART_SERVICE");
    assert_eq!(back.execution.steps[1].op, "RUN_SYSTEM_TOOL");
    assert_eq!(
      back.execution.steps[1]
        .args
        .as_ref()
        .and_then(|m| m.get("tool"))
        .map(String::as_str),
      Some("ipconfig")
    );
  }

  #[test]
  fn rejects_wire_run_command_operation() {
    for forbidden_op in ["RUN_COMMAND", "run_command", "RUN_COMMAND echo hi"] {
      let mut wire: WireJfxPackage =
        serde_json::from_str(sample_wire_json()).expect("failed to deserialize");
      let mut args = IndexMap::new();
      args.insert("cmd".to_string(), "sh".to_string());
      args.insert("args".to_string(), "-c id".to_string());
      wire.execution.steps = vec![WireJfxStep {
        step: 1,
        op: forbidden_op.to_string(),
        args: Some(args),
        capture: None,
        timeout_seconds: Some(15),
        on_fail: WireOnFail::Abort,
      }];

      let err = JfxPackage::try_from(wire).expect_err("RUN_COMMAND must fail closed");
      assert_eq!(
        err,
        WireConversionError::ForbiddenOperation {
          step: 1,
          op: forbidden_op.to_string(),
        }
      );
    }
  }

  #[test]
  fn rejects_unknown_wire_operation_without_command_fallback() {
    for unknown_op in ["EXEC_SHELL", "EVAL", "BASH", "", "UNKNOWN_FUTURE_OP"] {
      let step = WireJfxStep {
        step: 2,
        op: unknown_op.to_string(),
        args: Some(IndexMap::from([("x".to_string(), "y".to_string())])),
        capture: None,
        timeout_seconds: Some(10),
        on_fail: WireOnFail::Abort,
      };
      let err = FixStep::try_from(&step).expect_err("unknown wire op must fail closed");
      assert_eq!(
        err,
        WireConversionError::UnsupportedOperation {
          step: 2,
          op: unknown_op.to_string(),
        }
      );
    }
  }

  #[test]
  fn rejects_typed_wire_ops_missing_or_invalid_args() {
    let missing_tool = WireJfxStep {
      step: 1,
      op: "RUN_SYSTEM_TOOL".to_string(),
      args: None,
      capture: None,
      timeout_seconds: None,
      on_fail: WireOnFail::Abort,
    };
    assert_eq!(
      FixStep::try_from(&missing_tool).expect_err("missing tool must fail"),
      WireConversionError::MissingRequiredArg {
        step: 1,
        op: "RUN_SYSTEM_TOOL".to_string(),
        arg: "tool",
      }
    );

    let shell_like_tool = WireJfxStep {
      step: 1,
      op: "RUN_SYSTEM_TOOL".to_string(),
      args: Some(IndexMap::from([(
        "tool".to_string(),
        "cmd /c whoami".to_string(),
      )])),
      capture: None,
      timeout_seconds: None,
      on_fail: WireOnFail::Abort,
    };
    assert!(matches!(
      FixStep::try_from(&shell_like_tool),
      Err(WireConversionError::InvalidArg { arg: "tool", .. })
    ));

    let missing_path = WireJfxStep {
      step: 3,
      op: "DELETE_FILE".to_string(),
      args: Some(IndexMap::from([("path".to_string(), "   ".to_string())])),
      capture: None,
      timeout_seconds: None,
      on_fail: WireOnFail::Rollback,
    };
    assert_eq!(
      FixStep::try_from(&missing_path).expect_err("blank path must fail"),
      WireConversionError::MissingRequiredArg {
        step: 3,
        op: "DELETE_FILE".to_string(),
        arg: "path",
      }
    );
  }

  #[test]
  fn converts_all_supported_typed_wire_operations() {
    let cases = [
      (
        "DELETE_FILE",
        IndexMap::from([("path".to_string(), "/tmp/cache.tmp".to_string())]),
      ),
      (
        "WRITE_FILE",
        IndexMap::from([
          ("path".to_string(), "/tmp/cfg.ini".to_string()),
          ("content".to_string(), "ok=1".to_string()),
        ]),
      ),
      (
        "REGISTRY_SET",
        IndexMap::from([
          ("key".to_string(), r"HKCU\Software\Example".to_string()),
          ("value_name".to_string(), "Enabled".to_string()),
          ("value".to_string(), "1".to_string()),
        ]),
      ),
    ];
    for (step_num, (op, args)) in (1_u32..).zip(cases) {
      let step = WireJfxStep {
        step: step_num,
        op: op.to_string(),
        args: Some(args),
        capture: None,
        timeout_seconds: Some(20),
        on_fail: WireOnFail::Rollback,
      };
      let converted = FixStep::try_from(&step).expect("supported typed op must convert");
      assert_eq!(converted.timeout_seconds, 20);
    }
  }

  #[test]
  fn rejects_paths_flags_and_shell_interpreters_in_run_system_tool() {
    for forbidden_tool in [
      "/bin/sh",
      "cmd.exe",
      "CMD.EXE",
      "powershell.exe",
      "pwsh",
      "bash",
      "osascript",
      "../tool",
      r"C:\Windows\System32\ipconfig.exe",
      "-flag",
    ] {
      let step = WireJfxStep {
        step: 1,
        op: "RUN_SYSTEM_TOOL".to_string(),
        args: Some(IndexMap::from([(
          "tool".to_string(),
          forbidden_tool.to_string(),
        )])),
        capture: None,
        timeout_seconds: Some(10),
        on_fail: WireOnFail::Abort,
      };
      let err =
        FixStep::try_from(&step).expect_err(&format!("tool '{forbidden_tool}' must be rejected"));
      assert!(
        matches!(err, WireConversionError::InvalidArg { arg: "tool", .. }),
        "expected InvalidArg for '{forbidden_tool}', got {err:?}"
      );
    }
  }

  #[test]
  fn rejects_run_command_in_preflight_postflight_rollback_and_verification() {
    let forbidden_step = WireJfxStep {
      step: 9,
      op: "RUN_COMMAND".to_string(),
      args: Some(IndexMap::from([("cmd".to_string(), "id".to_string())])),
      capture: None,
      timeout_seconds: Some(10),
      on_fail: WireOnFail::Abort,
    };

    for section in ["pre_flight", "post_flight", "rollback", "verification"] {
      let mut wire: WireJfxPackage =
        serde_json::from_str(sample_wire_json()).expect("failed to deserialize");
      match section {
        "pre_flight" => wire.execution.pre_flight = Some(vec![forbidden_step.clone()]),
        "post_flight" => wire.execution.post_flight = Some(vec![forbidden_step.clone()]),
        "rollback" => wire.rollback.steps = vec![forbidden_step.clone()],
        "verification" => wire.verification.verification_steps = Some(vec![forbidden_step.clone()]),
        _ => unreachable!(),
      }
      let err = JfxPackage::try_from(wire)
        .expect_err(&format!("RUN_COMMAND in {section} must fail closed"));
      assert_eq!(
        err,
        WireConversionError::ForbiddenOperation {
          step: 9,
          op: "RUN_COMMAND".to_string(),
        }
      );
    }
  }

  #[test]
  fn enum_serialization_matches_schema() {
    assert_eq!(
      serde_json::to_string(&WireOnFail::Rollback).unwrap(),
      "\"ROLLBACK\""
    );
    assert_eq!(
      serde_json::to_string(&WireOnFail::LogWarning).unwrap(),
      "\"LOG_WARNING\""
    );
    assert_eq!(
      serde_json::to_string(&WireProblemCategory::Printer).unwrap(),
      "\"printer\""
    );
    assert_eq!(
      serde_json::to_string(&WirePackageTier::Vendor).unwrap(),
      "\"vendor\""
    );
    assert_eq!(
      serde_json::to_string(&WireRiskLevel::Critical).unwrap(),
      "\"critical\""
    );
    assert_eq!(
      serde_json::to_string(&WireAppliesWhen::ALL).unwrap(),
      "\"ALL\""
    );
    assert_eq!(
      serde_json::to_string(&WireAppliesWhen::ANY).unwrap(),
      "\"ANY\""
    );
  }

  #[test]
  fn tier_conversion_roundtrip() {
    assert_eq!(FixTier::from(WirePackageTier::Vendor), FixTier::Safe);
    assert_eq!(
      FixTier::from(WirePackageTier::Community),
      FixTier::Community
    );
    assert_eq!(
      FixTier::from(WirePackageTier::Experimental),
      FixTier::Experimental
    );
    assert_eq!(
      WirePackageTier::from(FixTier::Safe),
      WirePackageTier::Vendor
    );
    assert_eq!(
      WirePackageTier::from(FixTier::Community),
      WirePackageTier::Community
    );
    assert_eq!(
      WirePackageTier::from(FixTier::Experimental),
      WirePackageTier::Experimental
    );
  }

  #[test]
  fn fix_tier_accepts_wire_aliases() {
    assert_eq!(
      serde_json::from_str::<FixTier>("\"vendor\"").unwrap(),
      FixTier::Safe
    );
    assert_eq!(
      serde_json::from_str::<FixTier>("\"Vendor\"").unwrap(),
      FixTier::Safe
    );
    assert_eq!(
      serde_json::from_str::<FixTier>("\"Safe\"").unwrap(),
      FixTier::Safe
    );
    assert_eq!(
      serde_json::from_str::<FixTier>("\"community\"").unwrap(),
      FixTier::Community
    );
    assert_eq!(
      serde_json::from_str::<FixTier>("\"experimental\"").unwrap(),
      FixTier::Experimental
    );
  }

  #[cfg(feature = "ts-export")]
  #[test]
  fn export_bindings_index() {
    use std::fmt::Write as _;

    let out_dir =
      std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../shared-types/src/generated");
    std::fs::create_dir_all(&out_dir).expect("create generated dir");

    let type_names = [
      "CpuMetrics",
      "DiskMetrics",
      "ExecutionOutcome",
      "ExecutionStatus",
      "FailurePolicy",
      "FixStep",
      "FixTier",
      "HealthScore",
      "JfxPackage",
      "MemoryMetrics",
      "NetworkInterface",
      "OsInfo",
      "Prerequisite",
      "PrerequisiteCheck",
      "ProcessInfo",
      "ServiceInfo",
      "ServiceStatus",
      "SnapshotInfo",
      "StepAction",
      "SystemState",
      "WireAppliesWhen",
      "WireJfxDiagnostics",
      "WireJfxExecution",
      "WireJfxMetadata",
      "WireJfxPackage",
      "WireJfxRollback",
      "WireJfxSignature",
      "WireJfxSignatures",
      "WireJfxStep",
      "WireJfxVerification",
      "WireOnFail",
      "WirePackageTier",
      "WireProblemCategory",
      "WireRiskLevel",
    ];

    let mut content = String::from(
      "// Auto-generated by `cargo test -p justfixit-types --features ts-export`. Do not edit manually.\n",
    );
    for name in type_names {
      let _ = writeln!(content, "export type {{ {name} }} from \"./{name}\";");
    }
    std::fs::write(out_dir.join("index.ts"), content).expect("write generated index.ts");
  }
}
