//! JFX Operations Registry — 52 operations across 10 categories.
//!
//! Single source of truth for every operation the JFX language supports.
//! Ported from `archive/jfx-lang-typescript/src/operations/*.ts`.

use std::fmt;

/// All 52 JFX operations, organized by category.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JfxOperation {
  // ── Diagnostic (read-only, always safe) ──────────────────────
  CheckService {
    name: String,
  },
  CheckProcess {
    name: String,
  },
  CheckRegistry {
    path: String,
  },
  CheckFile {
    path: String,
  },
  CheckDisk {
    path: Option<String>,
    min_gb: Option<u32>,
  },
  CheckNetwork {
    target: Option<String>,
  },
  CheckDns {
    domain: Option<String>,
  },
  CheckPort {
    port: u16,
  },
  ReadRegistry {
    path: String,
  },
  ReadFileContent {
    path: String,
  },
  ListInstalledSoftware,
  GetOsVersion,
  GetSystemInfo,
  CheckPermission {
    path: String,
  },

  // ── Service ──────────────────────────────────────────────────
  RestartService {
    name: String,
  },
  StartService {
    name: String,
  },
  StopService {
    name: String,
  },
  EnableService {
    name: String,
  },
  DisableService {
    name: String,
  },

  // ── Process ──────────────────────────────────────────────────
  KillProcess {
    name: String,
  },
  WaitForProcess {
    name: String,
    timeout_secs: Option<u32>,
  },
  StopProcess {
    name: String,
  },

  // ── File ─────────────────────────────────────────────────────
  DeleteFile {
    path: String,
  },
  CopyFile {
    source: String,
    dest: String,
  },
  MoveFile {
    source: String,
    dest: String,
  },
  CreateDirectory {
    path: String,
  },
  SetPermissions {
    path: String,
    mode: String,
  },
  BackupFile {
    path: String,
    dest: Option<String>,
  },
  RestoreFile {
    path: String,
    dest: Option<String>,
  },
  ModifyConfig {
    path: String,
    key: String,
    value: String,
  },
  SetPermission {
    path: String,
    mode: String,
  },

  // ── Registry (Windows) ───────────────────────────────────────
  SetRegistry {
    path: String,
    key: String,
    value: String,
  },
  DeleteRegistry {
    path: String,
  },

  // ── Network ──────────────────────────────────────────────────
  FlushDns,
  ResetNetworkAdapter {
    name: String,
  },
  SetDnsServer {
    adapter: String,
    server: String,
  },

  // ── Software ─────────────────────────────────────────────────
  InstallPackage {
    name: String,
    version: Option<String>,
  },
  UninstallPackage {
    name: String,
  },
  UpdatePackage {
    name: String,
    version: Option<String>,
  },
  RepairPackage {
    name: String,
  },

  // ── Cache ────────────────────────────────────────────────────
  ClearBrowserCache {
    browser: String,
  },
  ClearTempFiles,
  ClearThumbnailCache,
  /// Clear `%SystemRoot%\SoftwareDistribution\Download` and safely reset
  /// `%SystemRoot%\System32\catroot2` on Windows (pure-Rust native op).
  ResetWindowsUpdateCache,
  /// Delete pending `.SPL` and `.SHD` spool jobs inside
  /// `%SystemRoot%\System32\spool\PRINTERS` on Windows (pure-Rust native op).
  ClearPrintQueue,

  // ── System ───────────────────────────────────────────────────
  Reboot,
  RunSystemTool {
    tool: String,
    args: Vec<String>,
  },

  // ── Flow Control ─────────────────────────────────────────────
  If {
    condition: String,
  },
  EndIf,
  Wait {
    seconds: u32,
  },
  Log {
    message: String,
  },
  Verify {
    criteria: String,
  },
}

impl fmt::Display for JfxOperation {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "{}", self.operation_name())
  }
}

/// Only these tools may be invoked via RUN_SYSTEM_TOOL.
///
/// NOTE: `launchctl` and `winget` are intentionally excluded because they have
/// typed JFX operations (`START_SERVICE`/`RESTART_SERVICE`, `INSTALL_PACKAGE`/
/// `UPDATE_PACKAGE`); exposing them raw via `RUN_SYSTEM_TOOL` would permit
/// `launchctl submit` / `winget configure` arbitrary code execution.
pub const WHITELISTED_SYSTEM_TOOLS: &[&str] = &[
  // Windows
  "sfc",
  "dism",
  "chkdsk",
  "chkntfs",
  "diskcleanup",
  "cleanmgr",
  "ipconfig",
  "netsh",
  "wsreset",
  "mpcmdrun",
  "officeclicktorun",
  // macOS (mutating tools enforced by per-tool subcommand/domain/server
  // allowlists in `justfixit-agent::security::command_whitelist`)
  "dscacheutil",
  "tmutil",
  "diskutil",
  "sw_vers",
  "system_profiler",
  "mdutil",
  "softwareupdate",
  "networksetup",
  "spctl",
  "purge",
  "nvram",
  "pmset",
  "socketfilterfw",
  "systemsetup",
  "sntp",
  "fdesetup",
  "defaults",
  // Linux
  "systemctl",
  "journalctl",
  "lsblk",
  "uname",
];

/// All 52 operation names recognized by the JFX language.
pub const ALL_OPERATION_NAMES: &[&str] = &[
  // Diagnostic (14)
  "CHECK_SERVICE",
  "CHECK_PROCESS",
  "CHECK_REGISTRY",
  "CHECK_FILE",
  "CHECK_DISK",
  "CHECK_NETWORK",
  "CHECK_DNS",
  "CHECK_PORT",
  "READ_REGISTRY",
  "READ_FILE_CONTENT",
  "LIST_INSTALLED_SOFTWARE",
  "GET_OS_VERSION",
  "GET_SYSTEM_INFO",
  "CHECK_PERMISSION",
  // Service (5)
  "RESTART_SERVICE",
  "START_SERVICE",
  "STOP_SERVICE",
  "ENABLE_SERVICE",
  "DISABLE_SERVICE",
  // Process (3)
  "KILL_PROCESS",
  "WAIT_FOR_PROCESS",
  "STOP_PROCESS",
  // File (9)
  "DELETE_FILE",
  "COPY_FILE",
  "MOVE_FILE",
  "CREATE_DIRECTORY",
  "SET_PERMISSIONS",
  "BACKUP_FILE",
  "RESTORE_FILE",
  "MODIFY_CONFIG",
  "SET_PERMISSION",
  // Registry (2)
  "SET_REGISTRY",
  "DELETE_REGISTRY",
  // Network (3)
  "FLUSH_DNS",
  "RESET_NETWORK_ADAPTER",
  "SET_DNS_SERVER",
  // Software (4)
  "INSTALL_PACKAGE",
  "UNINSTALL_PACKAGE",
  "UPDATE_PACKAGE",
  "REPAIR_PACKAGE",
  // Cache (5)
  "CLEAR_BROWSER_CACHE",
  "CLEAR_TEMP_FILES",
  "CLEAR_THUMBNAIL_CACHE",
  "RESET_WINDOWS_UPDATE_CACHE",
  "CLEAR_PRINT_QUEUE",
  // System (2)
  "REBOOT",
  "RUN_SYSTEM_TOOL",
  // Flow (5)
  "IF",
  "END_IF",
  "WAIT",
  "LOG",
  "VERIFY",
];

/// Returns true if the given name is a known JFX operation.
pub fn is_known_operation(name: &str) -> bool {
  ALL_OPERATION_NAMES.contains(&name)
}

/// Returns the category string for a given operation.
pub const fn operation_category(op: &JfxOperation) -> &'static str {
  match op {
    JfxOperation::CheckService { .. }
    | JfxOperation::CheckProcess { .. }
    | JfxOperation::CheckRegistry { .. }
    | JfxOperation::CheckFile { .. }
    | JfxOperation::CheckDisk { .. }
    | JfxOperation::CheckNetwork { .. }
    | JfxOperation::CheckDns { .. }
    | JfxOperation::CheckPort { .. }
    | JfxOperation::ReadRegistry { .. }
    | JfxOperation::ReadFileContent { .. }
    | JfxOperation::ListInstalledSoftware
    | JfxOperation::GetOsVersion
    | JfxOperation::GetSystemInfo
    | JfxOperation::CheckPermission { .. } => "diagnostic",

    JfxOperation::RestartService { .. }
    | JfxOperation::StartService { .. }
    | JfxOperation::StopService { .. }
    | JfxOperation::EnableService { .. }
    | JfxOperation::DisableService { .. } => "service",

    JfxOperation::KillProcess { .. }
    | JfxOperation::WaitForProcess { .. }
    | JfxOperation::StopProcess { .. } => "process",

    JfxOperation::DeleteFile { .. }
    | JfxOperation::CopyFile { .. }
    | JfxOperation::MoveFile { .. }
    | JfxOperation::CreateDirectory { .. }
    | JfxOperation::SetPermissions { .. }
    | JfxOperation::BackupFile { .. }
    | JfxOperation::RestoreFile { .. }
    | JfxOperation::ModifyConfig { .. }
    | JfxOperation::SetPermission { .. } => "file",

    JfxOperation::SetRegistry { .. } | JfxOperation::DeleteRegistry { .. } => "registry",

    JfxOperation::FlushDns
    | JfxOperation::ResetNetworkAdapter { .. }
    | JfxOperation::SetDnsServer { .. } => "network",

    JfxOperation::InstallPackage { .. }
    | JfxOperation::UninstallPackage { .. }
    | JfxOperation::UpdatePackage { .. }
    | JfxOperation::RepairPackage { .. } => "software",

    JfxOperation::ClearBrowserCache { .. }
    | JfxOperation::ClearTempFiles
    | JfxOperation::ClearThumbnailCache
    | JfxOperation::ResetWindowsUpdateCache
    | JfxOperation::ClearPrintQueue => "cache",

    JfxOperation::Reboot | JfxOperation::RunSystemTool { .. } => "system",

    JfxOperation::If { .. }
    | JfxOperation::EndIf
    | JfxOperation::Wait { .. }
    | JfxOperation::Log { .. }
    | JfxOperation::Verify { .. } => "flow",
  }
}

/// Returns true if the operation is read-only (diagnostic category).
pub fn is_read_only(op: &JfxOperation) -> bool {
  operation_category(op) == "diagnostic"
}

/// Returns true if a `RUN_SYSTEM_TOOL` invocation is a strictly idempotent
/// read-only scan or self-healing repair command that does not require a
/// separate restorative rollback step under VAL-02:
///   - `sfc /scannow`, `sfc /verifyonly`
///   - `dism /Online /Cleanup-Image /CheckHealth|/ScanHealth|/RestoreHealth`
///   - `chkdsk [drive:] /scan [read-only display flags]` (never `/f`, `/r`, `/x`, `/spotfix`)
///   - `ipconfig /flushdns`
///
/// All other `RUN_SYSTEM_TOOL` invocations fail closed as destructive.
pub fn is_idempotent_system_tool(tool: &str, args: &[String]) -> bool {
  let trimmed = tool.trim().to_ascii_lowercase();
  let canonical = trimmed.strip_suffix(".exe").unwrap_or(&trimmed);
  let expanded: Vec<String> = args
    .iter()
    .flat_map(|arg| arg.split_whitespace())
    .map(str::to_ascii_lowercase)
    .collect();
  let refs: Vec<&str> = expanded.iter().map(String::as_str).collect();

  match canonical {
    "sfc" => matches!(refs.as_slice(), ["/scannow" | "/verifyonly"]),
    "dism" => matches!(
      refs.as_slice(),
      [
        "/online",
        "/cleanup-image",
        "/checkhealth" | "/scanhealth" | "/restorehealth"
      ]
    ),
    "chkdsk" => {
      let has_scan = refs.contains(&"/scan");
      let has_mutating = refs
        .iter()
        .any(|a| matches!(*a, "/f" | "/r" | "/x" | "/spotfix"));
      let all_safe = refs.iter().all(|a| {
        matches!(*a, "/scan" | "/v" | "/i" | "/c" | "/b" | "/perf")
          || (a.len() == 2 && a.as_bytes()[0].is_ascii_alphabetic() && a.as_bytes()[1] == b':')
      });
      has_scan && !has_mutating && all_safe
    }
    "ipconfig" => matches!(refs.as_slice(), ["/flushdns"]),
    _ => false,
  }
}

/// Returns true if the operation mutates persistent system state in a way
/// that requires a rollback path to be recoverable.
///
/// Destructive operations include:
/// - All `file`, `registry`, `software`, and `system` category operations
///   (altering on-disk data, the Windows registry, installed packages, or
///   running system tools / rebooting), EXCEPT strictly idempotent scan/repair
///   `RUN_SYSTEM_TOOL` commands (`is_idempotent_system_tool`).
/// - Persistent state-changing service and network operations:
///   `STOP_SERVICE`, `DISABLE_SERVICE`, and `SET_DNS_SERVER`.
///
/// Transient, self-recovering operations (`RESTART_SERVICE`, `START_SERVICE`,
/// `ENABLE_SERVICE`, `KILL_PROCESS`, `FLUSH_DNS`, `RESET_NETWORK_ADAPTER`,
/// `cache` ops) and read/flow operations (`diagnostic`, `LOG`, `WAIT`, `IF`,
/// `END_IF`, `VERIFY`) are NOT considered destructive.
///
/// Used by both the validator (VAL-02) and preflight (`preflight.rs`) to
/// require restorative rollback coverage whenever a package performs a
/// destructive operation.
pub fn is_destructive(op: &JfxOperation) -> bool {
  if let JfxOperation::RunSystemTool { tool, args } = op {
    return !is_idempotent_system_tool(tool, args);
  }
  matches!(
    operation_category(op),
    "file" | "registry" | "software" | "system"
  ) || matches!(
    op,
    JfxOperation::StopService { .. }
      | JfxOperation::DisableService { .. }
      | JfxOperation::SetDnsServer { .. }
  )
}

/// Returns true if the operation can serve as a restorative rollback step.
///
/// I.e. it actually performs a recovery action rather than merely logging,
/// waiting, or inspecting. Any non-`flow`, non-`diagnostic` operation counts.
pub fn is_restorative(op: &JfxOperation) -> bool {
  !matches!(operation_category(op), "flow" | "diagnostic")
}

impl JfxOperation {
  /// The canonical operation name (e.g. "RESTART_SERVICE").
  pub const fn operation_name(&self) -> &'static str {
    match self {
      Self::CheckService { .. } => "CHECK_SERVICE",
      Self::CheckProcess { .. } => "CHECK_PROCESS",
      Self::CheckRegistry { .. } => "CHECK_REGISTRY",
      Self::CheckFile { .. } => "CHECK_FILE",
      Self::CheckDisk { .. } => "CHECK_DISK",
      Self::CheckNetwork { .. } => "CHECK_NETWORK",
      Self::CheckDns { .. } => "CHECK_DNS",
      Self::CheckPort { .. } => "CHECK_PORT",
      Self::ReadRegistry { .. } => "READ_REGISTRY",
      Self::ReadFileContent { .. } => "READ_FILE_CONTENT",
      Self::ListInstalledSoftware => "LIST_INSTALLED_SOFTWARE",
      Self::GetOsVersion => "GET_OS_VERSION",
      Self::GetSystemInfo => "GET_SYSTEM_INFO",
      Self::CheckPermission { .. } => "CHECK_PERMISSION",
      Self::RestartService { .. } => "RESTART_SERVICE",
      Self::StartService { .. } => "START_SERVICE",
      Self::StopService { .. } => "STOP_SERVICE",
      Self::EnableService { .. } => "ENABLE_SERVICE",
      Self::DisableService { .. } => "DISABLE_SERVICE",
      Self::KillProcess { .. } => "KILL_PROCESS",
      Self::WaitForProcess { .. } => "WAIT_FOR_PROCESS",
      Self::StopProcess { .. } => "STOP_PROCESS",
      Self::DeleteFile { .. } => "DELETE_FILE",
      Self::CopyFile { .. } => "COPY_FILE",
      Self::MoveFile { .. } => "MOVE_FILE",
      Self::CreateDirectory { .. } => "CREATE_DIRECTORY",
      Self::SetPermissions { .. } => "SET_PERMISSIONS",
      Self::BackupFile { .. } => "BACKUP_FILE",
      Self::RestoreFile { .. } => "RESTORE_FILE",
      Self::ModifyConfig { .. } => "MODIFY_CONFIG",
      Self::SetPermission { .. } => "SET_PERMISSION",
      Self::SetRegistry { .. } => "SET_REGISTRY",
      Self::DeleteRegistry { .. } => "DELETE_REGISTRY",
      Self::FlushDns => "FLUSH_DNS",
      Self::ResetNetworkAdapter { .. } => "RESET_NETWORK_ADAPTER",
      Self::SetDnsServer { .. } => "SET_DNS_SERVER",
      Self::InstallPackage { .. } => "INSTALL_PACKAGE",
      Self::UninstallPackage { .. } => "UNINSTALL_PACKAGE",
      Self::UpdatePackage { .. } => "UPDATE_PACKAGE",
      Self::RepairPackage { .. } => "REPAIR_PACKAGE",
      Self::ClearBrowserCache { .. } => "CLEAR_BROWSER_CACHE",
      Self::ClearTempFiles => "CLEAR_TEMP_FILES",
      Self::ClearThumbnailCache => "CLEAR_THUMBNAIL_CACHE",
      Self::ResetWindowsUpdateCache => "RESET_WINDOWS_UPDATE_CACHE",
      Self::ClearPrintQueue => "CLEAR_PRINT_QUEUE",
      Self::Reboot => "REBOOT",
      Self::RunSystemTool { .. } => "RUN_SYSTEM_TOOL",
      Self::If { .. } => "IF",
      Self::EndIf => "END_IF",
      Self::Wait { .. } => "WAIT",
      Self::Log { .. } => "LOG",
      Self::Verify { .. } => "VERIFY",
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn all_operation_names_count() {
    assert_eq!(ALL_OPERATION_NAMES.len(), 52);
  }

  #[test]
  fn is_known_operation_valid() {
    assert!(is_known_operation("CHECK_SERVICE"));
    assert!(is_known_operation("RESTART_SERVICE"));
    assert!(is_known_operation("FLUSH_DNS"));
    assert!(is_known_operation("RESET_WINDOWS_UPDATE_CACHE"));
    assert!(is_known_operation("CLEAR_PRINT_QUEUE"));
    assert!(is_known_operation("REBOOT"));
    assert!(is_known_operation("IF"));
    assert!(is_known_operation("VERIFY"));
  }

  #[test]
  fn is_known_operation_invalid() {
    assert!(!is_known_operation("HACK_SYSTEM"));
    assert!(!is_known_operation(""));
    assert!(!is_known_operation("check_service"));
    assert!(!is_known_operation("RESTART_SERVICES"));
  }

  #[test]
  fn category_diagnostic() {
    let ops = vec![
      JfxOperation::CheckService {
        name: "cups".into(),
      },
      JfxOperation::CheckProcess {
        name: "nginx".into(),
      },
      JfxOperation::CheckFile {
        path: "/tmp/x".into(),
      },
      JfxOperation::CheckDisk {
        path: None,
        min_gb: None,
      },
      JfxOperation::CheckNetwork { target: None },
      JfxOperation::CheckDns { domain: None },
      JfxOperation::CheckPort { port: 80 },
      JfxOperation::CheckRegistry {
        path: "HKLM\\...".into(),
      },
      JfxOperation::ReadRegistry {
        path: "HKLM\\...".into(),
      },
      JfxOperation::ReadFileContent {
        path: "/etc/hosts".into(),
      },
      JfxOperation::ListInstalledSoftware,
      JfxOperation::GetOsVersion,
      JfxOperation::GetSystemInfo,
    ];
    for op in &ops {
      assert_eq!(operation_category(op), "diagnostic", "failed for {op:?}");
    }
  }

  #[test]
  fn category_service() {
    assert_eq!(
      operation_category(&JfxOperation::RestartService {
        name: "cups".into()
      }),
      "service"
    );
  }

  #[test]
  fn category_process() {
    assert_eq!(
      operation_category(&JfxOperation::KillProcess {
        name: "nginx".into()
      }),
      "process"
    );
  }

  #[test]
  fn category_file() {
    assert_eq!(
      operation_category(&JfxOperation::DeleteFile {
        path: "/tmp/x".into()
      }),
      "file"
    );
  }

  #[test]
  fn category_registry() {
    assert_eq!(
      operation_category(&JfxOperation::SetRegistry {
        path: "HKLM\\...".into(),
        key: "foo".into(),
        value: "bar".into()
      }),
      "registry"
    );
  }

  #[test]
  fn category_network() {
    assert_eq!(operation_category(&JfxOperation::FlushDns), "network");
  }

  #[test]
  fn category_software() {
    assert_eq!(
      operation_category(&JfxOperation::InstallPackage {
        name: "vim".into(),
        version: None
      }),
      "software"
    );
  }

  #[test]
  fn category_cache() {
    assert_eq!(operation_category(&JfxOperation::ClearTempFiles), "cache");
  }

  #[test]
  fn category_system() {
    assert_eq!(operation_category(&JfxOperation::Reboot), "system");
  }

  #[test]
  fn category_flow() {
    assert_eq!(
      operation_category(&JfxOperation::Log {
        message: "hi".into()
      }),
      "flow"
    );
  }

  #[test]
  fn is_read_only_diagnostic() {
    assert!(is_read_only(&JfxOperation::CheckService {
      name: "cups".into()
    }));
    assert!(is_read_only(&JfxOperation::GetOsVersion));
    assert!(is_read_only(&JfxOperation::ReadFileContent {
      path: "/etc/hosts".into()
    }));
  }

  #[test]
  fn is_read_only_non_diagnostic() {
    assert!(!is_read_only(&JfxOperation::RestartService {
      name: "cups".into()
    }));
    assert!(!is_read_only(&JfxOperation::DeleteFile {
      path: "/tmp/x".into()
    }));
    assert!(!is_read_only(&JfxOperation::Reboot));
    assert!(!is_read_only(&JfxOperation::FlushDns));
    assert!(!is_read_only(&JfxOperation::If {
      condition: "true".into()
    }));
  }

  #[test]
  fn operation_name_roundtrip() {
    let op = JfxOperation::RestartService {
      name: "cups".into(),
    };
    assert_eq!(op.operation_name(), "RESTART_SERVICE");
    assert!(is_known_operation(op.operation_name()));
  }

  #[test]
  fn display_impl() {
    let op = JfxOperation::FlushDns;
    assert_eq!(format!("{op}"), "FLUSH_DNS");
  }

  #[test]
  fn whitelisted_tools_contains_expected() {
    assert!(WHITELISTED_SYSTEM_TOOLS.contains(&"sfc"));
    assert!(WHITELISTED_SYSTEM_TOOLS.contains(&"mpcmdrun"));
    assert!(WHITELISTED_SYSTEM_TOOLS.contains(&"officeclicktorun"));
    assert!(WHITELISTED_SYSTEM_TOOLS.contains(&"diskutil"));
    assert!(WHITELISTED_SYSTEM_TOOLS.contains(&"socketfilterfw"));
    assert!(WHITELISTED_SYSTEM_TOOLS.contains(&"systemsetup"));
    assert!(WHITELISTED_SYSTEM_TOOLS.contains(&"sntp"));
    assert!(WHITELISTED_SYSTEM_TOOLS.contains(&"fdesetup"));
    assert!(WHITELISTED_SYSTEM_TOOLS.contains(&"defaults"));
    assert!(WHITELISTED_SYSTEM_TOOLS.contains(&"systemctl"));
    assert!(!WHITELISTED_SYSTEM_TOOLS.contains(&"rm"));
    assert!(!WHITELISTED_SYSTEM_TOOLS.contains(&"curl"));
  }

  #[test]
  fn new_cache_ops_category_and_name() {
    assert_eq!(
      operation_category(&JfxOperation::ResetWindowsUpdateCache),
      "cache"
    );
    assert_eq!(
      JfxOperation::ResetWindowsUpdateCache.operation_name(),
      "RESET_WINDOWS_UPDATE_CACHE"
    );
    assert_eq!(operation_category(&JfxOperation::ClearPrintQueue), "cache");
    assert_eq!(
      JfxOperation::ClearPrintQueue.operation_name(),
      "CLEAR_PRINT_QUEUE"
    );
  }

  #[test]
  fn every_name_maps_to_known() {
    for name in ALL_OPERATION_NAMES {
      assert!(is_known_operation(name), "name not found: {name}");
    }
  }

  #[test]
  fn clone_and_eq() {
    let op = JfxOperation::CheckPort { port: 443 };
    let op2 = op.clone();
    assert_eq!(op, op2);
  }

  #[test]
  fn is_destructive_covers_persistent_service_and_dns_mutations() {
    assert!(is_destructive(&JfxOperation::StopService {
      name: "Spooler".into()
    }));
    assert!(is_destructive(&JfxOperation::DisableService {
      name: "SysMain".into()
    }));
    assert!(is_destructive(&JfxOperation::SetDnsServer {
      adapter: "Wi-Fi".into(),
      server: "1.1.1.1".into()
    }));
    assert!(is_destructive(&JfxOperation::DeleteFile {
      path: "/tmp/x".into()
    }));
    assert!(is_destructive(&JfxOperation::SetRegistry {
      path: r"HKCU\Software\Test".into(),
      key: "k".into(),
      value: "v".into()
    }));
    assert!(is_destructive(&JfxOperation::Reboot));

    // Read-only, flow, and transient self-recovering ops remain non-destructive.
    assert!(!is_destructive(&JfxOperation::CheckService {
      name: "Spooler".into()
    }));
    assert!(!is_destructive(&JfxOperation::Log {
      message: "hi".into()
    }));
    assert!(!is_destructive(&JfxOperation::Wait { seconds: 5 }));
    assert!(!is_destructive(&JfxOperation::FlushDns));
    assert!(!is_destructive(&JfxOperation::RestartService {
      name: "Spooler".into()
    }));
    assert!(!is_destructive(&JfxOperation::KillProcess {
      name: "chrome".into()
    }));

    // Idempotent scan/repair RUN_SYSTEM_TOOL invocations are non-destructive for VAL-02.
    for (tool, args) in [
      ("sfc", vec!["/scannow"]),
      ("sfc", vec!["/verifyonly"]),
      ("dism", vec!["/Online", "/Cleanup-Image", "/CheckHealth"]),
      ("dism", vec!["/Online", "/Cleanup-Image", "/ScanHealth"]),
      ("dism", vec!["/Online", "/Cleanup-Image", "/RestoreHealth"]),
      ("chkdsk", vec!["/scan"]),
      ("chkdsk", vec!["C:", "/scan"]),
      ("ipconfig", vec!["/flushdns"]),
    ] {
      assert!(
        !is_destructive(&JfxOperation::RunSystemTool {
          tool: tool.into(),
          args: args.into_iter().map(str::to_string).collect(),
        }),
        "expected idempotent RUN_SYSTEM_TOOL {tool} to be non-destructive"
      );
    }

    // Mutating RUN_SYSTEM_TOOL invocations remain destructive (fail-closed).
    for (tool, args) in [
      (
        "dism",
        vec!["/Online", "/Cleanup-Image", "/StartComponentCleanup"],
      ),
      ("chkdsk", vec!["C:", "/f"]),
      ("chkdsk", vec!["/scan", "/spotfix"]),
      ("ipconfig", vec!["/release"]),
      ("netsh", vec!["winsock", "reset"]),
      ("cleanmgr", vec!["/d", "C:"]),
    ] {
      assert!(
        is_destructive(&JfxOperation::RunSystemTool {
          tool: tool.into(),
          args: args.into_iter().map(str::to_string).collect(),
        }),
        "expected mutating RUN_SYSTEM_TOOL {tool} to be destructive"
      );
    }
  }
}
