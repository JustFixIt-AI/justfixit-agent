//! Dry-run mode — human-readable execution preview without running anything.
//!
//! Takes a `LoadedPackage` and translates every step into a preview showing:
//! - What the step does (human description)
//! - What command would run (platform-specific)
//! - Risk level (low/medium/high/critical)
//! - Whether admin privileges are required
//! - Estimated duration

use serde::{Deserialize, Serialize};

use crate::LoadedPackage;
use crate::platform::{self, JfxOperation, PlatformTranslator, TranslateError};

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DryRunRiskLevel {
  Low,
  Medium,
  High,
  Critical,
}

impl DryRunRiskLevel {
  const fn weight(self) -> u32 {
    match self {
      Self::Low => 5,
      Self::Medium => 15,
      Self::High => 30,
      Self::Critical => 50,
    }
  }
}

impl std::fmt::Display for DryRunRiskLevel {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Low => write!(f, "low"),
      Self::Medium => write!(f, "medium"),
      Self::High => write!(f, "high"),
      Self::Critical => write!(f, "critical"),
    }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DryRunStep {
  pub step_number: usize,
  pub action_raw: String,
  pub operation_name: String,
  pub command_preview: Option<String>,
  pub description: String,
  pub risk_level: DryRunRiskLevel,
  pub requires_admin: bool,
  pub on_fail: String,
  pub estimated_seconds: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DryRunResult {
  pub valid: bool,
  pub validation_errors: Vec<String>,
  pub plan: Vec<DryRunStep>,
  pub risk_score: u32,
  pub aggregate_risk: DryRunRiskLevel,
  pub estimated_duration_seconds: u32,
  pub requires_admin: bool,
}

// ---------------------------------------------------------------------------
// Risk classification
// ---------------------------------------------------------------------------

const fn classify_operation_risk(op: &JfxOperation) -> DryRunRiskLevel {
  match op {
    // Diagnostic, logging, control flow, cache clearing, DNS flush — low risk
    JfxOperation::CheckService { .. }
    | JfxOperation::CheckProcess { .. }
    | JfxOperation::CheckFile { .. }
    | JfxOperation::CheckDisk { .. }
    | JfxOperation::CheckNetwork { .. }
    | JfxOperation::CheckDns { .. }
    | JfxOperation::CheckPort { .. }
    | JfxOperation::CheckRegistry { .. }
    | JfxOperation::ReadRegistry { .. }
    | JfxOperation::ReadFileContent { .. }
    | JfxOperation::ListInstalledSoftware
    | JfxOperation::GetOsVersion
    | JfxOperation::GetSystemInfo
    | JfxOperation::CheckPermission { .. }
    | JfxOperation::Log { .. }
    | JfxOperation::Wait { .. }
    | JfxOperation::If { .. }
    | JfxOperation::EndIf
    | JfxOperation::Verify { .. }
    | JfxOperation::ClearBrowserCache { .. }
    | JfxOperation::ClearTempFiles
    | JfxOperation::ClearThumbnailCache
    | JfxOperation::FlushDns => DryRunRiskLevel::Low,

    // Service management, process, file operations, network — medium risk
    JfxOperation::RestartService { .. }
    | JfxOperation::StartService { .. }
    | JfxOperation::StopService { .. }
    | JfxOperation::EnableService { .. }
    | JfxOperation::DisableService { .. }
    | JfxOperation::KillProcess { .. }
    | JfxOperation::WaitForProcess { .. }
    | JfxOperation::StopProcess { .. }
    | JfxOperation::DeleteFile { .. }
    | JfxOperation::CopyFile { .. }
    | JfxOperation::MoveFile { .. }
    | JfxOperation::CreateDirectory { .. }
    | JfxOperation::SetPermissions { .. }
    | JfxOperation::BackupFile { .. }
    | JfxOperation::RestoreFile { .. }
    | JfxOperation::ModifyConfig { .. }
    | JfxOperation::SetPermission { .. }
    | JfxOperation::ResetNetworkAdapter { .. }
    | JfxOperation::SetDnsServer { .. }
    | JfxOperation::ResetWindowsUpdateCache
    | JfxOperation::ClearPrintQueue => DryRunRiskLevel::Medium,

    // Software, registry, system tools — high risk
    JfxOperation::InstallPackage { .. }
    | JfxOperation::UninstallPackage { .. }
    | JfxOperation::UpdatePackage { .. }
    | JfxOperation::RepairPackage { .. }
    | JfxOperation::SetRegistry { .. }
    | JfxOperation::DeleteRegistry { .. }
    | JfxOperation::RunSystemTool { .. } => DryRunRiskLevel::High,

    // System — critical
    JfxOperation::Reboot => DryRunRiskLevel::Critical,
  }
}

const fn estimated_seconds_for_op(op: &JfxOperation) -> u32 {
  match op {
    JfxOperation::Wait { seconds } => *seconds,
    JfxOperation::Reboot => 60,
    JfxOperation::InstallPackage { .. }
    | JfxOperation::UpdatePackage { .. }
    | JfxOperation::RepairPackage { .. } => 120,
    JfxOperation::ResetNetworkAdapter { .. } | JfxOperation::ResetWindowsUpdateCache => 10,
    JfxOperation::ClearBrowserCache { .. }
    | JfxOperation::ClearTempFiles
    | JfxOperation::ClearThumbnailCache => 3,
    JfxOperation::KillProcess { .. } | JfxOperation::FlushDns => 2,
    _ => 5,
  }
}

fn describe_operation(op: &JfxOperation) -> String {
  match op {
    JfxOperation::CheckService { name } => format!("Check service '{name}' status"),
    JfxOperation::CheckProcess { name } => format!("Check if process '{name}' is running"),
    JfxOperation::CheckFile { path } => format!("Check file '{path}'"),
    JfxOperation::CheckDisk { path, .. } => {
      format!(
        "Check disk space{}",
        path
          .as_deref()
          .map(|p| format!(" on '{p}'"))
          .unwrap_or_default()
      )
    }
    JfxOperation::CheckNetwork { target } => {
      format!(
        "Check network connectivity{}",
        target
          .as_deref()
          .map(|t| format!(" to '{t}'"))
          .unwrap_or_default()
      )
    }
    JfxOperation::CheckDns { domain } => {
      format!(
        "Check DNS resolution{}",
        domain
          .as_deref()
          .map(|d| format!(" for '{d}'"))
          .unwrap_or_default()
      )
    }
    JfxOperation::CheckPort { port } => format!("Check if port {port} is open"),
    JfxOperation::CheckRegistry { path } => format!("Check registry key '{path}'"),
    JfxOperation::ReadRegistry { path } => format!("Read registry value '{path}'"),
    JfxOperation::ReadFileContent { path } => format!("Read contents of '{path}'"),
    JfxOperation::ListInstalledSoftware => "List installed software".to_string(),
    JfxOperation::GetOsVersion => "Get OS version".to_string(),
    JfxOperation::GetSystemInfo => "Get system information".to_string(),
    JfxOperation::CheckPermission { path } => format!("Check permission of '{path}'"),
    JfxOperation::RestartService { name } => format!("Restart service '{name}'"),
    JfxOperation::StartService { name } => format!("Start service '{name}'"),
    JfxOperation::StopService { name } => format!("Stop service '{name}'"),
    JfxOperation::EnableService { name } => format!("Enable service '{name}'"),
    JfxOperation::DisableService { name } => format!("Disable service '{name}'"),
    JfxOperation::KillProcess { name } => format!("Terminate process '{name}'"),
    JfxOperation::WaitForProcess { name, timeout_secs } => {
      format!(
        "Wait for process '{name}'{}",
        timeout_secs
          .map(|t| format!(" (timeout: {t}s)"))
          .unwrap_or_default()
      )
    }
    JfxOperation::StopProcess { name } => format!("Gracefully stop process '{name}'"),
    JfxOperation::DeleteFile { path } => format!("Delete file '{path}'"),
    JfxOperation::CopyFile { source, dest } => format!("Copy '{source}' to '{dest}'"),
    JfxOperation::MoveFile { source, dest } => format!("Move '{source}' to '{dest}'"),
    JfxOperation::CreateDirectory { path } => format!("Create directory '{path}'"),
    JfxOperation::SetPermissions { path, mode } => format!("Set permissions '{mode}' on '{path}'"),
    JfxOperation::BackupFile { path, dest } => format!(
      "Backup '{path}'{}",
      dest
        .as_deref()
        .map(|d| format!(" to '{d}'"))
        .unwrap_or_default()
    ),
    JfxOperation::RestoreFile { path, dest } => format!(
      "Restore '{path}'{}",
      dest
        .as_deref()
        .map(|d| format!(" from '{d}'"))
        .unwrap_or_default()
    ),
    JfxOperation::ModifyConfig { path, key, value } => {
      format!("Modify config '{path}': {key}={value}")
    }
    JfxOperation::SetPermission { path, mode } => format!("Set permission '{mode}' on '{path}'"),
    JfxOperation::SetRegistry { path, .. } => format!("Set registry value at '{path}'"),
    JfxOperation::DeleteRegistry { path } => format!("Delete registry key '{path}'"),
    JfxOperation::FlushDns => "Flush DNS cache".to_string(),
    JfxOperation::ResetNetworkAdapter { name } => format!("Reset network adapter '{name}'"),
    JfxOperation::SetDnsServer { adapter, server } => {
      format!("Set DNS server for '{adapter}' to '{server}'")
    }
    JfxOperation::InstallPackage { name, .. } => format!("Install package '{name}'"),
    JfxOperation::UninstallPackage { name } => format!("Uninstall package '{name}'"),
    JfxOperation::UpdatePackage { name, .. } => format!("Update package '{name}'"),
    JfxOperation::RepairPackage { name } => format!("Repair package '{name}'"),
    JfxOperation::ClearBrowserCache { browser } => format!("Clear browser cache for '{browser}'"),
    JfxOperation::ClearTempFiles => "Clear temporary files".to_string(),
    JfxOperation::ClearThumbnailCache => "Clear thumbnail cache".to_string(),
    JfxOperation::ResetWindowsUpdateCache => {
      "Reset Windows Update cache (SoftwareDistribution\\Download and catroot2)".to_string()
    }
    JfxOperation::ClearPrintQueue => {
      "Clear pending print jobs from Windows Print Spooler queue".to_string()
    }
    JfxOperation::Reboot => "Reboot the system".to_string(),
    JfxOperation::RunSystemTool { tool, args } => {
      format!("Run system tool '{tool}' with args: {}", args.join(" "))
    }
    JfxOperation::If { condition } => format!("Evaluate condition: {condition}"),
    JfxOperation::EndIf => "End of conditional block".to_string(),
    JfxOperation::Wait { seconds } => format!("Wait {seconds} seconds"),
    JfxOperation::Log { message } => format!("Log: {message}"),
    JfxOperation::Verify { criteria } => format!("Verify: {criteria}"),
  }
}

const fn operation_name(op: &JfxOperation) -> &'static str {
  match op {
    JfxOperation::CheckService { .. } => "CHECK_SERVICE",
    JfxOperation::CheckProcess { .. } => "CHECK_PROCESS",
    JfxOperation::CheckFile { .. } => "CHECK_FILE",
    JfxOperation::CheckDisk { .. } => "CHECK_DISK",
    JfxOperation::CheckNetwork { .. } => "CHECK_NETWORK",
    JfxOperation::CheckDns { .. } => "CHECK_DNS",
    JfxOperation::CheckPort { .. } => "CHECK_PORT",
    JfxOperation::CheckRegistry { .. } => "CHECK_REGISTRY",
    JfxOperation::ReadRegistry { .. } => "READ_REGISTRY",
    JfxOperation::ReadFileContent { .. } => "READ_FILE_CONTENT",
    JfxOperation::ListInstalledSoftware => "LIST_INSTALLED_SOFTWARE",
    JfxOperation::GetOsVersion => "GET_OS_VERSION",
    JfxOperation::GetSystemInfo => "GET_SYSTEM_INFO",
    JfxOperation::CheckPermission { .. } => "CHECK_PERMISSION",
    JfxOperation::RestartService { .. } => "RESTART_SERVICE",
    JfxOperation::StartService { .. } => "START_SERVICE",
    JfxOperation::StopService { .. } => "STOP_SERVICE",
    JfxOperation::EnableService { .. } => "ENABLE_SERVICE",
    JfxOperation::DisableService { .. } => "DISABLE_SERVICE",
    JfxOperation::KillProcess { .. } => "KILL_PROCESS",
    JfxOperation::WaitForProcess { .. } => "WAIT_FOR_PROCESS",
    JfxOperation::StopProcess { .. } => "STOP_PROCESS",
    JfxOperation::DeleteFile { .. } => "DELETE_FILE",
    JfxOperation::CopyFile { .. } => "COPY_FILE",
    JfxOperation::MoveFile { .. } => "MOVE_FILE",
    JfxOperation::CreateDirectory { .. } => "CREATE_DIRECTORY",
    JfxOperation::SetPermissions { .. } => "SET_PERMISSIONS",
    JfxOperation::BackupFile { .. } => "BACKUP_FILE",
    JfxOperation::RestoreFile { .. } => "RESTORE_FILE",
    JfxOperation::ModifyConfig { .. } => "MODIFY_CONFIG",
    JfxOperation::SetPermission { .. } => "SET_PERMISSION",
    JfxOperation::SetRegistry { .. } => "SET_REGISTRY",
    JfxOperation::DeleteRegistry { .. } => "DELETE_REGISTRY",
    JfxOperation::FlushDns => "FLUSH_DNS",
    JfxOperation::ResetNetworkAdapter { .. } => "RESET_NETWORK_ADAPTER",
    JfxOperation::SetDnsServer { .. } => "SET_DNS_SERVER",
    JfxOperation::InstallPackage { .. } => "INSTALL_PACKAGE",
    JfxOperation::UninstallPackage { .. } => "UNINSTALL_PACKAGE",
    JfxOperation::UpdatePackage { .. } => "UPDATE_PACKAGE",
    JfxOperation::RepairPackage { .. } => "REPAIR_PACKAGE",
    JfxOperation::ClearBrowserCache { .. } => "CLEAR_BROWSER_CACHE",
    JfxOperation::ClearTempFiles => "CLEAR_TEMP_FILES",
    JfxOperation::ClearThumbnailCache => "CLEAR_THUMBNAIL_CACHE",
    JfxOperation::ResetWindowsUpdateCache => "RESET_WINDOWS_UPDATE_CACHE",
    JfxOperation::ClearPrintQueue => "CLEAR_PRINT_QUEUE",
    JfxOperation::Reboot => "REBOOT",
    JfxOperation::RunSystemTool { .. } => "RUN_SYSTEM_TOOL",
    JfxOperation::If { .. } => "IF",
    JfxOperation::EndIf => "END_IF",
    JfxOperation::Wait { .. } => "WAIT",
    JfxOperation::Log { .. } => "LOG",
    JfxOperation::Verify { .. } => "VERIFY",
  }
}

// ---------------------------------------------------------------------------
// Step parsing from JFX package JSON
// ---------------------------------------------------------------------------

struct RawStep {
  step: usize,
  action: String,
  on_fail: String,
}

fn extract_steps(pkg: &LoadedPackage) -> Vec<RawStep> {
  let mut result = Vec::new();

  let steps_array = pkg
    .raw
    .pointer("/execution/steps")
    .or_else(|| pkg.raw.get("steps"))
    .and_then(serde_json::Value::as_array);

  if let Some(steps) = steps_array {
    for (i, step) in steps.iter().enumerate() {
      #[allow(clippy::cast_possible_truncation)]
      let step_num = step
        .get("step")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or((i + 1) as u64) as usize;
      let action = step
        .get("action")
        .or_else(|| step.get("op"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
      let on_fail = step
        .get("on_fail")
        .and_then(|v| v.as_str())
        .unwrap_or("ABORT")
        .to_string();

      result.push(RawStep {
        step: step_num,
        action,
        on_fail,
      });
    }
  }

  result
}

fn parse_action_to_operation(action: &str) -> Result<JfxOperation, String> {
  if action.trim().is_empty() {
    return Err("empty action".to_string());
  }
  // Prefer the full JFX DSL parser so quoted paths, ON_FAIL suffixes, and
  // variable captures (`→ $var`) parse identically to runtime execution.
  if let Ok(parsed) = crate::parser::parse_operation(action) {
    return Ok(parsed.operation);
  }
  let parts: Vec<&str> = action.split_whitespace().collect();
  if parts.is_empty() {
    return Err("empty action".to_string());
  }

  let op_name = parts[0].to_uppercase();
  match op_name.as_str() {
    "CHECK_SERVICE" => Ok(JfxOperation::CheckService {
      name: parts.get(1).unwrap_or(&"unknown").to_string(),
    }),
    "CHECK_PROCESS" => Ok(JfxOperation::CheckProcess {
      name: parts.get(1).unwrap_or(&"unknown").to_string(),
    }),
    "CHECK_FILE" => Ok(JfxOperation::CheckFile {
      path: parts.get(1).unwrap_or(&"unknown").to_string(),
    }),
    "CHECK_DISK" => Ok(JfxOperation::CheckDisk {
      path: parts.get(1).map(ToString::to_string),
      min_gb: None,
    }),
    "CHECK_NETWORK" => Ok(JfxOperation::CheckNetwork {
      target: parts.get(1).map(ToString::to_string),
    }),
    "CHECK_DNS" => Ok(JfxOperation::CheckDns {
      domain: parts.get(1).map(ToString::to_string),
    }),
    "CHECK_PORT" => {
      let port = parts
        .get(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
      Ok(JfxOperation::CheckPort { port })
    }
    "CHECK_REGISTRY" => Ok(JfxOperation::CheckRegistry {
      path: parts.get(1).unwrap_or(&"").to_string(),
    }),
    "READ_REGISTRY" => Ok(JfxOperation::ReadRegistry {
      path: parts.get(1).unwrap_or(&"").to_string(),
    }),
    "READ_FILE_CONTENT" => Ok(JfxOperation::ReadFileContent {
      path: parts.get(1).unwrap_or(&"").to_string(),
    }),
    "LIST_INSTALLED_SOFTWARE" => Ok(JfxOperation::ListInstalledSoftware),
    "GET_OS_VERSION" => Ok(JfxOperation::GetOsVersion),
    "GET_SYSTEM_INFO" => Ok(JfxOperation::GetSystemInfo),
    "CHECK_PERMISSION" => Ok(JfxOperation::CheckPermission {
      path: parts.get(1).unwrap_or(&"").to_string(),
    }),
    "RESTART_SERVICE" => Ok(JfxOperation::RestartService {
      name: parts.get(1).unwrap_or(&"unknown").to_string(),
    }),
    "START_SERVICE" => Ok(JfxOperation::StartService {
      name: parts.get(1).unwrap_or(&"unknown").to_string(),
    }),
    "STOP_SERVICE" => Ok(JfxOperation::StopService {
      name: parts.get(1).unwrap_or(&"unknown").to_string(),
    }),
    "ENABLE_SERVICE" => Ok(JfxOperation::EnableService {
      name: parts.get(1).unwrap_or(&"unknown").to_string(),
    }),
    "DISABLE_SERVICE" => Ok(JfxOperation::DisableService {
      name: parts.get(1).unwrap_or(&"unknown").to_string(),
    }),
    "KILL_PROCESS" => Ok(JfxOperation::KillProcess {
      name: parts.get(1).unwrap_or(&"unknown").to_string(),
    }),
    "WAIT_FOR_PROCESS" => Ok(JfxOperation::WaitForProcess {
      name: parts.get(1).unwrap_or(&"unknown").to_string(),
      timeout_secs: parts.get(2).and_then(|s| s.parse().ok()),
    }),
    "STOP_PROCESS" => Ok(JfxOperation::StopProcess {
      name: parts.get(1).unwrap_or(&"unknown").to_string(),
    }),
    "DELETE_FILE" => Ok(JfxOperation::DeleteFile {
      path: parts.get(1).unwrap_or(&"").to_string(),
    }),
    "COPY_FILE" => Ok(JfxOperation::CopyFile {
      source: parts.get(1).unwrap_or(&"").to_string(),
      dest: parts.get(2).unwrap_or(&"").to_string(),
    }),
    "MOVE_FILE" => Ok(JfxOperation::MoveFile {
      source: parts.get(1).unwrap_or(&"").to_string(),
      dest: parts.get(2).unwrap_or(&"").to_string(),
    }),
    "CREATE_DIRECTORY" => Ok(JfxOperation::CreateDirectory {
      path: parts.get(1).unwrap_or(&"").to_string(),
    }),
    "SET_PERMISSIONS" => Ok(JfxOperation::SetPermissions {
      path: parts.get(1).unwrap_or(&"").to_string(),
      mode: parts.get(2).unwrap_or(&"644").to_string(),
    }),
    "BACKUP_FILE" => Ok(JfxOperation::BackupFile {
      path: parts.get(1).unwrap_or(&"").to_string(),
      dest: parts.get(2).map(ToString::to_string),
    }),
    "RESTORE_FILE" => Ok(JfxOperation::RestoreFile {
      path: parts.get(1).unwrap_or(&"").to_string(),
      dest: parts.get(2).map(ToString::to_string),
    }),
    "MODIFY_CONFIG" => Ok(JfxOperation::ModifyConfig {
      path: parts.get(1).unwrap_or(&"").to_string(),
      key: parts.get(2).unwrap_or(&"").to_string(),
      value: parts.get(3).unwrap_or(&"").to_string(),
    }),
    "SET_PERMISSION" => Ok(JfxOperation::SetPermission {
      path: parts.get(1).unwrap_or(&"").to_string(),
      mode: parts.get(2).unwrap_or(&"644").to_string(),
    }),
    "SET_REGISTRY" => Ok(JfxOperation::SetRegistry {
      path: parts.get(1).unwrap_or(&"").to_string(),
      key: parts.get(2).unwrap_or(&"").to_string(),
      value: parts.get(3).unwrap_or(&"").to_string(),
    }),
    "DELETE_REGISTRY" => Ok(JfxOperation::DeleteRegistry {
      path: parts.get(1).unwrap_or(&"").to_string(),
    }),
    "FLUSH_DNS" => Ok(JfxOperation::FlushDns),
    "RESET_NETWORK_ADAPTER" => Ok(JfxOperation::ResetNetworkAdapter {
      name: parts.get(1).unwrap_or(&"default").to_string(),
    }),
    "SET_DNS_SERVER" => Ok(JfxOperation::SetDnsServer {
      adapter: parts.get(1).unwrap_or(&"").to_string(),
      server: parts.get(2).unwrap_or(&"").to_string(),
    }),
    "INSTALL_PACKAGE" => Ok(JfxOperation::InstallPackage {
      name: parts.get(1).unwrap_or(&"").to_string(),
      version: parts.get(2).map(ToString::to_string),
    }),
    "UNINSTALL_PACKAGE" => Ok(JfxOperation::UninstallPackage {
      name: parts.get(1).unwrap_or(&"").to_string(),
    }),
    "UPDATE_PACKAGE" => Ok(JfxOperation::UpdatePackage {
      name: parts.get(1).unwrap_or(&"").to_string(),
      version: parts.get(2).map(ToString::to_string),
    }),
    "REPAIR_PACKAGE" => Ok(JfxOperation::RepairPackage {
      name: parts.get(1).unwrap_or(&"").to_string(),
    }),
    "CLEAR_BROWSER_CACHE" => Ok(JfxOperation::ClearBrowserCache {
      browser: parts.get(1).unwrap_or(&"all").to_string(),
    }),
    "CLEAR_TEMP_FILES" => Ok(JfxOperation::ClearTempFiles),
    "CLEAR_THUMBNAIL_CACHE" => Ok(JfxOperation::ClearThumbnailCache),
    "RESET_WINDOWS_UPDATE_CACHE" => Ok(JfxOperation::ResetWindowsUpdateCache),
    "CLEAR_PRINT_QUEUE" => Ok(JfxOperation::ClearPrintQueue),
    "REBOOT" => Ok(JfxOperation::Reboot),
    "RUN_SYSTEM_TOOL" => Ok(JfxOperation::RunSystemTool {
      tool: parts.get(1).unwrap_or(&"").to_string(),
      args: parts[2..].iter().map(ToString::to_string).collect(),
    }),
    "IF" => Ok(JfxOperation::If {
      condition: parts[1..].join(" "),
    }),
    "END_IF" | "ENDIF" => Ok(JfxOperation::EndIf),
    "WAIT" => Ok(JfxOperation::Wait {
      seconds: parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(5),
    }),
    "LOG" => Ok(JfxOperation::Log {
      message: parts[1..].join(" ").trim_matches('\'').to_string(),
    }),
    "VERIFY" => Ok(JfxOperation::Verify {
      criteria: parts[1..].join(" "),
    }),
    _ => Err(format!("unknown operation: {}", parts[0])),
  }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

pub fn dry_run_package(pkg: &LoadedPackage) -> DryRunResult {
  let translator = platform::detect_platform();
  dry_run_with_translator(pkg, translator.as_ref())
}

pub fn dry_run_with_translator(
  pkg: &LoadedPackage,
  translator: &dyn PlatformTranslator,
) -> DryRunResult {
  let raw_steps = extract_steps(pkg);
  let mut validation_errors = Vec::new();
  let mut plan = Vec::new();
  let mut total_risk: u32 = 0;
  let mut total_time: u32 = 0;
  let mut max_risk = DryRunRiskLevel::Low;
  let mut any_admin = false;

  for raw in &raw_steps {
    let op = match parse_action_to_operation(&raw.action) {
      Ok(op) => op,
      Err(e) => {
        validation_errors.push(format!("Step {}: parse error — {e}", raw.step));
        continue;
      }
    };

    let risk = classify_operation_risk(&op);
    let est_secs = estimated_seconds_for_op(&op);
    let desc = describe_operation(&op);
    let op_name = operation_name(&op).to_string();

    let (cmd_preview, translated_requires_admin) = match translator.translate(&op) {
      Ok(cmd) => {
        if cmd.requires_admin {
          any_admin = true;
        }
        (
          Some(format!("{} {}", cmd.executable, cmd.args.join(" "))),
          cmd.requires_admin,
        )
      }
      Err(TranslateError::UnsupportedOperation(_)) => (None, false),
      Err(e) => {
        validation_errors.push(format!("Step {}: translate error — {e}", raw.step));
        (None, false)
      }
    };

    let requires_admin = translated_requires_admin
      || cmd_preview.as_ref().is_some_and(|c| c.contains("sudo"))
      || matches!(
        op,
        JfxOperation::RestartService { .. }
          | JfxOperation::StartService { .. }
          | JfxOperation::StopService { .. }
          | JfxOperation::Reboot
          | JfxOperation::SetRegistry { .. }
          | JfxOperation::DeleteRegistry { .. }
          | JfxOperation::InstallPackage { .. }
          | JfxOperation::UninstallPackage { .. }
          | JfxOperation::ResetWindowsUpdateCache
          | JfxOperation::ClearPrintQueue
          | JfxOperation::RunSystemTool { .. }
      );

    if requires_admin {
      any_admin = true;
    }

    total_risk += risk.weight();
    total_time += est_secs;
    if risk > max_risk {
      max_risk = risk;
    }

    plan.push(DryRunStep {
      step_number: raw.step,
      action_raw: raw.action.clone(),
      operation_name: op_name,
      command_preview: cmd_preview,
      description: desc,
      risk_level: risk,
      requires_admin,
      on_fail: raw.on_fail.clone(),
      estimated_seconds: est_secs,
    });
  }

  let risk_score = total_risk.min(100);

  DryRunResult {
    valid: validation_errors.is_empty(),
    validation_errors,
    plan,
    risk_score,
    aggregate_risk: max_risk,
    estimated_duration_seconds: total_time,
    requires_admin: any_admin,
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  fn make_package(steps_json: &str) -> LoadedPackage {
    let raw: serde_json::Value = serde_json::from_str(&format!(
      r#"{{
        "jfx_version": "1.0",
        "package_id": "com.test.dry-run",
        "version": "1.0.0",
        "metadata": {{"name": "Test", "platform": ["macos"]}},
        "execution": {{"steps": {steps_json}}},
        "rollback": {{"steps": [{{"step": 1, "action": "LOG 'rollback'"}}]}}
      }}"#
    ))
    .unwrap();

    LoadedPackage {
      package_id: "com.test.dry-run".to_string(),
      version: "1.0.0".to_string(),
      jfx_version: "1.0".to_string(),
      raw,
    }
  }

  #[test]
  fn dry_run_check_service_is_low_risk() {
    let pkg =
      make_package(r#"[{"step": 1, "action": "CHECK_SERVICE cups", "on_fail": "CONTINUE"}]"#);
    let result = dry_run_package(&pkg);
    assert!(result.valid);
    assert_eq!(result.plan.len(), 1);
    assert_eq!(result.plan[0].risk_level, DryRunRiskLevel::Low);
    assert_eq!(result.plan[0].operation_name, "CHECK_SERVICE");
  }

  #[test]
  fn dry_run_restart_service_is_medium_risk() {
    let pkg =
      make_package(r#"[{"step": 1, "action": "RESTART_SERVICE cups", "on_fail": "ABORT"}]"#);
    let result = dry_run_package(&pkg);
    assert!(result.valid);
    assert_eq!(result.plan[0].risk_level, DryRunRiskLevel::Medium);
    assert!(result.plan[0].requires_admin);
  }

  #[test]
  fn dry_run_install_package_is_high_risk() {
    let pkg =
      make_package(r#"[{"step": 1, "action": "INSTALL_PACKAGE wget", "on_fail": "ABORT"}]"#);
    let result = dry_run_package(&pkg);
    assert!(result.valid);
    assert_eq!(result.plan[0].risk_level, DryRunRiskLevel::High);
  }

  #[test]
  fn dry_run_reboot_is_critical_risk() {
    let pkg = make_package(r#"[{"step": 1, "action": "REBOOT", "on_fail": "ABORT"}]"#);
    let result = dry_run_package(&pkg);
    assert!(result.valid);
    assert_eq!(result.plan[0].risk_level, DryRunRiskLevel::Critical);
    assert_eq!(result.aggregate_risk, DryRunRiskLevel::Critical);
  }

  #[test]
  fn dry_run_aggregate_risk_is_max() {
    let pkg = make_package(
      r#"[
      {"step": 1, "action": "LOG hello", "on_fail": "CONTINUE"},
      {"step": 2, "action": "RESTART_SERVICE cups", "on_fail": "ABORT"},
      {"step": 3, "action": "INSTALL_PACKAGE wget", "on_fail": "ABORT"}
    ]"#,
    );
    let result = dry_run_package(&pkg);
    assert_eq!(result.aggregate_risk, DryRunRiskLevel::High);
  }

  #[test]
  fn dry_run_risk_score_capped_at_100() {
    let steps: Vec<String> = (1..=10)
      .map(|i| format!(r#"{{"step": {i}, "action": "REBOOT", "on_fail": "ABORT"}}"#))
      .collect();
    let pkg = make_package(&format!("[{}]", steps.join(",")));
    let result = dry_run_package(&pkg);
    assert!(result.risk_score <= 100);
  }

  #[test]
  fn dry_run_estimated_duration_accumulates() {
    let pkg = make_package(
      r#"[
      {"step": 1, "action": "WAIT 10", "on_fail": "CONTINUE"},
      {"step": 2, "action": "WAIT 20", "on_fail": "CONTINUE"}
    ]"#,
    );
    let result = dry_run_package(&pkg);
    assert_eq!(result.estimated_duration_seconds, 30);
  }

  #[test]
  fn dry_run_invalid_operation_produces_error() {
    let pkg =
      make_package(r#"[{"step": 1, "action": "EXPLODE_COMPUTER now", "on_fail": "ABORT"}]"#);
    let result = dry_run_package(&pkg);
    assert!(!result.valid);
    assert_ne!(result.validation_errors, Vec::<String>::new());
    assert!(result.validation_errors[0].contains("unknown operation"));
  }

  #[test]
  fn dry_run_empty_action_produces_error() {
    let pkg = make_package(r#"[{"step": 1, "action": "", "on_fail": "ABORT"}]"#);
    let result = dry_run_package(&pkg);
    assert!(!result.valid);
    assert!(result.validation_errors[0].contains("empty action"));
  }

  #[test]
  fn dry_run_flush_dns_is_low_risk() {
    let pkg = make_package(r#"[{"step": 1, "action": "FLUSH_DNS", "on_fail": "CONTINUE"}]"#);
    let result = dry_run_package(&pkg);
    assert!(result.valid);
    assert_eq!(result.plan[0].risk_level, DryRunRiskLevel::Low);
    assert_eq!(result.plan[0].operation_name, "FLUSH_DNS");
  }

  #[test]
  fn dry_run_delete_file_is_medium_risk() {
    #[cfg(windows)]
    let action =
      r#"[{"step": 1, "action": "DELETE_FILE C:\\Temp\\test.txt", "on_fail": "CONTINUE"}]"#;
    #[cfg(not(windows))]
    let action = r#"[{"step": 1, "action": "DELETE_FILE /tmp/test.txt", "on_fail": "CONTINUE"}]"#;
    let pkg = make_package(action);
    let result = dry_run_package(&pkg);
    assert!(result.valid, "errors: {:?}", result.validation_errors);
    assert_eq!(result.plan[0].risk_level, DryRunRiskLevel::Medium);
  }

  #[test]
  fn dry_run_delete_file_windows_translator_enforces_windows_path_rules() {
    let valid_win = make_package(
      r#"[{"step": 1, "action": "DELETE_FILE C:\\Temp\\test.txt", "on_fail": "CONTINUE"}]"#,
    );
    let ok_res = dry_run_with_translator(&valid_win, &platform::windows::WindowsTranslator);
    assert!(ok_res.valid, "errors: {:?}", ok_res.validation_errors);
    assert_eq!(ok_res.plan[0].risk_level, DryRunRiskLevel::Medium);

    let unix_path_on_win = make_package(
      r#"[{"step": 1, "action": "DELETE_FILE /tmp/test.txt", "on_fail": "CONTINUE"}]"#,
    );
    let err_res = dry_run_with_translator(&unix_path_on_win, &platform::windows::WindowsTranslator);
    assert!(
      !err_res.valid,
      "WindowsTranslator must reject leading-'/' paths to block icacls option-flag injection"
    );
  }

  #[test]
  fn dry_run_clear_temp_files_is_low_risk() {
    let pkg = make_package(r#"[{"step": 1, "action": "CLEAR_TEMP_FILES", "on_fail": "CONTINUE"}]"#);
    let result = dry_run_package(&pkg);
    assert!(result.valid);
    assert_eq!(result.plan[0].risk_level, DryRunRiskLevel::Low);
  }

  #[test]
  fn dry_run_log_is_low_risk() {
    let pkg =
      make_package(r#"[{"step": 1, "action": "LOG 'hello world'", "on_fail": "CONTINUE"}]"#);
    let result = dry_run_package(&pkg);
    assert!(result.valid);
    assert_eq!(result.plan[0].risk_level, DryRunRiskLevel::Low);
    assert!(result.plan[0].description.contains("hello world"));
  }

  #[test]
  fn dry_run_command_preview_populated() {
    let pkg = make_package(r#"[{"step": 1, "action": "FLUSH_DNS", "on_fail": "CONTINUE"}]"#);
    let result = dry_run_package(&pkg);
    assert!(result.plan[0].command_preview.is_some());
  }

  #[test]
  fn dry_run_on_fail_preserved() {
    let pkg = make_package(r#"[{"step": 1, "action": "LOG test", "on_fail": "RETRY 3"}]"#);
    let result = dry_run_package(&pkg);
    assert_eq!(result.plan[0].on_fail, "RETRY 3");
  }

  #[test]
  fn dry_run_multiple_steps_numbered() {
    let pkg = make_package(
      r#"[
      {"step": 1, "action": "STOP_SERVICE cups", "on_fail": "ABORT"},
      {"step": 2, "action": "CLEAR_TEMP_FILES", "on_fail": "CONTINUE"},
      {"step": 3, "action": "START_SERVICE cups", "on_fail": "ABORT"}
    ]"#,
    );
    let result = dry_run_package(&pkg);
    assert_eq!(result.plan.len(), 3);
    assert_eq!(result.plan[0].step_number, 1);
    assert_eq!(result.plan[1].step_number, 2);
    assert_eq!(result.plan[2].step_number, 3);
  }

  #[test]
  fn dry_run_requires_admin_detected() {
    let pkg = make_package(
      r#"[
      {"step": 1, "action": "LOG safe", "on_fail": "CONTINUE"},
      {"step": 2, "action": "RESTART_SERVICE cups", "on_fail": "ABORT"}
    ]"#,
    );
    let result = dry_run_package(&pkg);
    assert!(result.requires_admin);
  }

  #[test]
  fn dry_run_no_admin_for_readonly() {
    let pkg = make_package(
      r#"[
      {"step": 1, "action": "LOG hello", "on_fail": "CONTINUE"},
      {"step": 2, "action": "WAIT 5", "on_fail": "CONTINUE"}
    ]"#,
    );
    let result = dry_run_package(&pkg);
    assert!(!result.requires_admin);
  }

  #[test]
  fn dry_run_set_registry_is_high_risk() {
    let pkg = make_package(
      r#"[{"step": 1, "action": "SET_REGISTRY HKLM\\Software\\Test val data", "on_fail": "ABORT"}]"#,
    );
    let result = dry_run_package(&pkg);
    assert!(result.valid);
    assert_eq!(result.plan[0].risk_level, DryRunRiskLevel::High);
  }

  #[test]
  fn dry_run_kill_process_is_medium_risk() {
    let pkg =
      make_package(r#"[{"step": 1, "action": "KILL_PROCESS stuck_app", "on_fail": "CONTINUE"}]"#);
    let result = dry_run_package(&pkg);
    assert!(result.valid);
    assert_eq!(result.plan[0].risk_level, DryRunRiskLevel::Medium);
  }

  #[test]
  fn dry_run_run_system_tool_is_high_risk() {
    let pkg = make_package(
      r#"[{"step": 1, "action": "RUN_SYSTEM_TOOL diskutil repairDisk disk0", "on_fail": "ABORT"}]"#,
    );
    let result = dry_run_package(&pkg);
    assert!(result.valid);
    assert_eq!(result.plan[0].risk_level, DryRunRiskLevel::High);
  }

  #[test]
  fn risk_level_ordering() {
    assert!(DryRunRiskLevel::Low < DryRunRiskLevel::Medium);
    assert!(DryRunRiskLevel::Medium < DryRunRiskLevel::High);
    assert!(DryRunRiskLevel::High < DryRunRiskLevel::Critical);
  }

  #[test]
  fn risk_level_display() {
    assert_eq!(DryRunRiskLevel::Low.to_string(), "low");
    assert_eq!(DryRunRiskLevel::Critical.to_string(), "critical");
  }

  #[test]
  fn classify_all_diagnostic_ops_low() {
    let ops = vec![
      JfxOperation::CheckService { name: "x".into() },
      JfxOperation::CheckProcess { name: "x".into() },
      JfxOperation::GetOsVersion,
      JfxOperation::GetSystemInfo,
      JfxOperation::ReadFileContent {
        path: "/tmp/x".into(),
      },
    ];
    for op in ops {
      assert_eq!(
        classify_operation_risk(&op),
        DryRunRiskLevel::Low,
        "failed for {op:?}"
      );
    }
  }

  #[test]
  fn parse_action_all_basic_operations() {
    assert!(parse_action_to_operation("RESTART_SERVICE cups").is_ok());
    assert!(parse_action_to_operation("FLUSH_DNS").is_ok());
    assert!(parse_action_to_operation("REBOOT").is_ok());
    assert!(parse_action_to_operation("LOG hello").is_ok());
    assert!(parse_action_to_operation("WAIT 5").is_ok());
    assert!(parse_action_to_operation("VERIFY service running").is_ok());
    assert!(parse_action_to_operation("DELETE_FILE /tmp/x").is_ok());
    assert!(parse_action_to_operation("COPY_FILE /a /b").is_ok());
    assert!(parse_action_to_operation("MOVE_FILE /a /b").is_ok());
    assert!(parse_action_to_operation("CREATE_DIRECTORY /tmp/new").is_ok());
    assert!(parse_action_to_operation("KILL_PROCESS stuck").is_ok());
    assert!(parse_action_to_operation("INSTALL_PACKAGE wget").is_ok());
    assert!(parse_action_to_operation("CLEAR_TEMP_FILES").is_ok());
    assert!(parse_action_to_operation("CLEAR_BROWSER_CACHE chrome").is_ok());
  }

  #[test]
  fn parse_action_unknown_fails() {
    assert!(parse_action_to_operation("NUKE_FROM_ORBIT").is_err());
  }
}
