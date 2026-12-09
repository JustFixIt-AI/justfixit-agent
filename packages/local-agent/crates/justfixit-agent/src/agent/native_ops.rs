//! Pure-Rust native JFX action implementations (Windows first, macOS second, Linux fallback).
//!
//! Eliminates shell and `powershell.exe` child-process fallbacks in `jfx_runner.rs`
//! using safe, in-process OS APIs with zero `unsafe` code:
//! - **Cross-platform:** `CHECK_DISK` (`platform::disks`), `CHECK_PORT` (`tokio::net::TcpStream`),
//!   `CHECK_DNS` (`tokio::net::lookup_host`), `CHECK_PROCESS` / `WAIT_FOR_PROCESS` /
//!   `STOP_PROCESS` / `KILL_PROCESS` (`sysinfo`), `CHECK_PERMISSION`, `SET_PERMISSIONS` (Unix
//!   `O_NOFOLLOW` + `fchmod`), `LIST_INSTALLED_SOFTWARE` (`winreg` on Windows, `/Applications` on
//!   macOS).
//! - **Windows Registry (`winreg`):** `CHECK_REGISTRY`, `READ_REGISTRY`, `SET_REGISTRY`,
//!   `DELETE_REGISTRY` with strict hive/ControlSet/AV-disable/Services guards, transactional
//!   rollback capture (values, newly created keys, and deleted leaf keys), and exact-spec UAC
//!   `reg.exe` fallback on `ERROR_ACCESS_DENIED`.
//! - **Windows SCM (`windows-service`):** `CHECK_SERVICE`, `START_SERVICE`, `STOP_SERVICE`,
//!   `RESTART_SERVICE` with state-transition polling, critical-service guards, and automatic
//!   `AccessDenied` fallback to UAC elevation when running as a standard desktop user;
//!   `ENABLE_SERVICE` / `DISABLE_SERVICE` enforce critical/AV-disable guards and invoke
//!   `sc.exe config <name> start= auto|disabled` so `lpBinaryPathName` on `svchost.exe` services
//!   is never altered.

#[cfg(any(windows, target_os = "macos"))]
use std::collections::BTreeSet;
use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use justfixit_jfx::platform::{
  PlatformCommand, validate_hostname_or_ip, validate_windows_registry_path,
  validate_windows_registry_token,
};
use justfixit_jfx::security::denied_paths::DeniedPathsConfig;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, Signal, System};

use crate::platform::disks;
use crate::security::command_whitelist;

/// Maximum duration (seconds) honored for `WAIT_FOR_PROCESS`.
const MAX_PROCESS_WAIT_SECS: u32 = 300;

/// Maximum entries returned by `LIST_INSTALLED_SOFTWARE`.
#[cfg(any(windows, target_os = "macos"))]
const MAX_SOFTWARE_ENTRIES: usize = 500;

/// Maximum wait for localhost TCP port probe.
const PORT_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Maximum wait for DNS lookup.
const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum parent-chain depth walked when excluding ancestor processes.
const MAX_ANCESTOR_DEPTH: usize = 64;

/// Critical OS and security processes that `STOP_PROCESS` and `KILL_PROCESS` must NEVER terminate.
/// Stored lowercase without `.exe` suffix for normalized cross-OS comparison.
const PROTECTED_PROCESSES: &[&str] = &[
  // Windows kernel / session / security processes
  "system",
  "smss",
  "csrss",
  "wininit",
  "services",
  "lsass",
  "lsaiso",
  "winlogon",
  "svchost",
  "dwm",
  "fontdrvhost",
  "registry",
  "memory compression",
  "ntoskrnl",
  "msmpeng",
  "nissrv",
  "securityhealthservice",
  // macOS / Unix kernel / session / security daemons
  "kernel_task",
  "launchd",
  "windowserver",
  "loginwindow",
  "opendirectoryd",
  "securityd",
  "init",
  "systemd",
  "sshd",
  // Self-protection (including 15-char Linux /proc/<pid>/comm truncation)
  "justfixit-agent",
  "justfixit-desktop",
  "justfixit-deskt",
];

/// Critical OS services that `STOP_SERVICE`, `RESTART_SERVICE`, and `DISABLE_SERVICE` must NEVER
/// stop, restart, or disable. Stored lowercase for case-insensitive comparison.
const PROTECTED_SERVICES: &[&str] = &[
  // Windows core boot, RPC, event logging, firewall & agent
  "rpcss",
  "dcomlaunch",
  "lsm",
  "samss",
  "eventlog",
  "bfe",
  "mpssvc",
  "plugplay",
  "power",
  "profsvc",
  "brokerinfrastructure",
  "systemeventsbroker",
  "gpsvc",
  "userenv",
  "justfixitagent",
  // macOS / Linux core daemons
  "com.apple.windowserver",
  "com.apple.loginwindow",
  "com.apple.opendirectoryd",
  "com.apple.securityd",
  "sshd",
  "systemd-journald",
  "dbus",
];

/// Security/AV services that may be stopped/restarted by certified repair packages
/// (e.g. `com.microsoft.defender.repair`) but must NEVER be permanently disabled.
const PROTECTED_DISABLE_ONLY_SERVICES: &[&str] =
  &["windefend", "wdnissvc", "securityhealthservice", "sense"];

/// Sensitive Windows registry subkey prefixes blocked for ALL operations (read & write).
/// Paths are normalized (`ControlSet001`..`ControlSet999` -> `CurrentControlSet`) before matching.
const SENSITIVE_REGISTRY_PREFIXES: &[(&str, &str)] = &[
  ("HKLM", "SAM"),
  ("HKLM", "SECURITY"),
  ("HKLM", "SYSTEM\\CURRENTCONTROLSET\\CONTROL\\LSA"),
  ("HKLM", "SYSTEM\\CURRENTCONTROLSET\\SERVICES\\NTDS"),
];

/// Protected Windows registry subkey/value prefixes blocked for ALL mutations
/// (`SET_REGISTRY` / `DELETE_REGISTRY`). Checked against BOTH `subkey` and `subkey\value_name`.
const PROTECTED_REGISTRY_MUTATION_PREFIXES: &[(&str, &str)] = &[
  (
    "HKLM",
    "SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\IMAGE FILE EXECUTION OPTIONS",
  ),
  (
    "HKLM",
    "SOFTWARE\\WOW6432NODE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\IMAGE FILE EXECUTION OPTIONS",
  ),
  (
    "HKLM",
    "SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\SILENTPROCESSEXIT",
  ),
  (
    "HKLM",
    "SOFTWARE\\WOW6432NODE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\SILENTPROCESSEXIT",
  ),
  (
    "HKLM",
    "SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\WINLOGON",
  ),
  (
    "HKLM",
    "SOFTWARE\\WOW6432NODE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\WINLOGON",
  ),
  (
    "HKLM",
    "SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\WINDOWS",
  ),
  (
    "HKLM",
    "SOFTWARE\\WOW6432NODE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\WINDOWS",
  ),
  ("HKLM", "SYSTEM\\CURRENTCONTROLSET\\CONTROL\\SAFEBOOT"),
  (
    "HKLM",
    "SYSTEM\\CURRENTCONTROLSET\\CONTROL\\SECURITYPROVIDERS",
  ),
  (
    "HKLM",
    "SYSTEM\\CURRENTCONTROLSET\\CONTROL\\SESSION MANAGER\\BOOTEXECUTE",
  ),
  (
    "HKLM",
    "SYSTEM\\CURRENTCONTROLSET\\CONTROL\\SESSION MANAGER\\APPCERTDLLS",
  ),
  (
    "HKLM",
    "SYSTEM\\CURRENTCONTROLSET\\CONTROL\\SESSION MANAGER\\KNOWNDLLS",
  ),
  // Direct service registry tampering bypasses `PROTECTED_SERVICES`; services must be managed via
  // typed JFX service operations instead.
  ("HKLM", "SYSTEM\\CURRENTCONTROLSET\\SERVICES"),
  // UAC disablement & Defender exclusion tampering
  (
    "HKLM",
    "SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\POLICIES\\SYSTEM\\ENABLELUA",
  ),
  (
    "HKLM",
    "SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\POLICIES\\SYSTEM\\CONSENTPROMPTBEHAVIORADMIN",
  ),
  ("HKLM", "SOFTWARE\\MICROSOFT\\WINDOWS DEFENDER\\EXCLUSIONS"),
];

/// Antivirus/Defender disablement registry value names (mirrored from Layer 1 `safety_policy.toml`).
/// Writing `"0"` is permitted so `com.microsoft.defender.repair` can re-enable Defender; any other
/// value is rejected.
const AV_DISABLE_REGISTRY_VALUES: &[&str] = &[
  "disableantispyware",
  "disableantivirus",
  "disablerealtimemonitoring",
  "disablebehaviormonitoring",
  "disableonaccessprotection",
  "disableioavprotection",
  "disablescriptscanning",
];

// ---------------------------------------------------------------------------
// Process Validation & Protection
// ---------------------------------------------------------------------------

/// Validate a process name for `CHECK_PROCESS`, `WAIT_FOR_PROCESS`, `STOP_PROCESS`, `KILL_PROCESS`.
///
/// Permits spaces (for macOS app names like `Google Chrome`) and dots/hyphens/underscores
/// (e.g. `chrome.exe`, `node-helper`), while rejecting empty strings, control chars,
/// path separators, `..`, wildcards, and leading option dashes.
pub fn validate_process_name(raw: &str) -> Result<&str, String> {
  let trimmed = raw.trim();
  if trimmed.is_empty()
    || trimmed.len() > 128
    || trimmed.starts_with('-')
    || trimmed.contains("..")
    || !trimmed
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b' '))
  {
    return Err(format!("invalid process name: {raw}"));
  }
  Ok(trimmed)
}

/// Normalize a process name for protection checks (lowercase, strip trailing `.exe`).
fn normalize_process_token(name: &str) -> String {
  let lower = name.trim().to_ascii_lowercase();
  lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
}

/// Returns `true` if terminating this process would destabilize the OS or kill the agent itself.
pub fn is_protected_process(name: &str) -> bool {
  let norm = normalize_process_token(name);
  PROTECTED_PROCESSES.contains(&norm.as_str())
}

/// Returns `true` if stopping or restarting this service would break core OS boot/security/agent.
pub fn is_protected_service(name: &str) -> bool {
  let lower = name.trim().to_ascii_lowercase();
  PROTECTED_SERVICES.contains(&lower.as_str()) || command_whitelist::is_protected_systemd_unit(name)
}

/// Returns `true` if disabling this service is forbidden (includes core + AV/Defender services).
pub fn is_protected_disable_service(name: &str) -> bool {
  let lower = name.trim().to_ascii_lowercase();
  PROTECTED_SERVICES.contains(&lower.as_str())
    || PROTECTED_DISABLE_ONLY_SERVICES.contains(&lower.as_str())
    || command_whitelist::is_protected_systemd_unit(name)
}

/// Match a `sysinfo::Process` name against a validated target process name.
///
/// Uses strict exact-name comparison (never substring matching). On Windows, matching
/// is case-insensitive and treats `chrome` and `chrome.exe` equivalently.
fn process_name_matches(proc_name: &str, target: &str) -> bool {
  #[cfg(windows)]
  {
    normalize_process_token(proc_name) == normalize_process_token(target)
  }
  #[cfg(not(windows))]
  {
    proc_name == target || proc_name.strip_suffix(".exe") == Some(target)
  }
}

/// Collect the agent's own PID and its full ancestor chain (bounded) so signals never kill self/parent/session.
fn collect_ancestor_pids(sys: &System) -> HashSet<Pid> {
  let mut protected = HashSet::new();
  let mut cursor = Some(Pid::from_u32(std::process::id()));
  for _ in 0..MAX_ANCESTOR_DEPTH {
    let Some(pid) = cursor else {
      break;
    };
    if !protected.insert(pid) {
      break;
    }
    cursor = sys.process(pid).and_then(sysinfo::Process::parent);
  }
  protected
}

/// Collect PIDs matching `target`, optionally excluding this agent process and its ancestor chain.
fn find_matching_pids(sys: &mut System, target: &str, exclude_ancestors: bool) -> Vec<Pid> {
  sys.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::new());
  let ancestors = if exclude_ancestors {
    collect_ancestor_pids(sys)
  } else {
    HashSet::new()
  };

  sys
    .processes()
    .iter()
    .filter_map(|(pid, proc_info)| {
      if exclude_ancestors && ancestors.contains(pid) {
        return None;
      }
      let pname = proc_info.name().to_string_lossy();
      if process_name_matches(&pname, target) {
        Some(*pid)
      } else {
        None
      }
    })
    .collect()
}

/// Native `CHECK_PROCESS`: verifies at least one matching process is currently running.
/// Offloaded via `spawn_blocking` so Tokio worker threads never block on OS process enumeration.
pub async fn check_process_native(name: &str) -> Result<String, String> {
  let clean = validate_process_name(name)?.to_string();
  let probe = clean.clone();
  let count = tokio::task::spawn_blocking(move || {
    let mut sys = System::new();
    find_matching_pids(&mut sys, &probe, false).len()
  })
  .await
  .map_err(|e| format!("process check task failed: {e}"))?;

  if count == 0 {
    Err(format!("process '{clean}' is not running"))
  } else {
    Ok(format!("running ({count} pids)"))
  }
}

/// Native `WAIT_FOR_PROCESS`: polls via `sysinfo` until all matching processes exit or timeout elapses.
pub async fn wait_for_process_native(
  name: &str,
  timeout_secs: Option<u32>,
) -> Result<String, String> {
  let clean = validate_process_name(name)?.to_string();
  let max_secs = timeout_secs.unwrap_or(60).min(MAX_PROCESS_WAIT_SECS);
  let deadline = Instant::now() + Duration::from_secs(u64::from(max_secs));

  loop {
    let probe_name = clean.clone();
    let count = tokio::task::spawn_blocking(move || {
      let mut sys = System::new();
      find_matching_pids(&mut sys, &probe_name, true).len()
    })
    .await
    .map_err(|e| format!("process poll task failed: {e}"))?;

    if count == 0 {
      return Ok(format!("process '{clean}' is not running"));
    }
    if Instant::now() >= deadline {
      return Err(format!(
        "timed out after {max_secs}s waiting for process '{clean}' ({count} still running)"
      ));
    }
    tokio::time::sleep(Duration::from_millis(250)).await;
  }
}

/// Outcome for `stop_process_native` so Windows can gracefully fall back to non-force `taskkill.exe /PID`.
#[derive(Debug, PartialEq, Eq)]
pub enum ProcessStopOutcome {
  Completed(String),
  /// On Windows, `sysinfo::Process::kill_with(Signal::Term)` is not supported; caller
  /// should issue graceful non-force `taskkill.exe /PID <pid>` for these ancestor-filtered PIDs.
  NeedsGracefulWindowsFallback(Vec<u32>),
}

/// Native `STOP_PROCESS`: sends graceful `SIGTERM` on Unix/macOS; returns filtered PIDs on Windows.
pub async fn stop_process_native(name: &str) -> Result<ProcessStopOutcome, String> {
  let clean = validate_process_name(name)?.to_string();
  if is_protected_process(&clean) {
    return Err(format!(
      "refusing to stop protected system process '{clean}'"
    ));
  }

  tokio::task::spawn_blocking(move || {
    let mut sys = System::new();
    let pids = find_matching_pids(&mut sys, &clean, true);
    if pids.is_empty() {
      return Ok(ProcessStopOutcome::Completed(format!(
        "process '{clean}' already stopped"
      )));
    }

    #[cfg(windows)]
    {
      let raw_pids: Vec<u32> = pids.into_iter().map(Pid::as_u32).collect();
      Ok(ProcessStopOutcome::NeedsGracefulWindowsFallback(raw_pids))
    }

    #[cfg(not(windows))]
    {
      let mut signaled = 0usize;
      for pid in &pids {
        if let Some(proc_info) = sys.process(*pid)
          && proc_info.kill_with(Signal::Term).unwrap_or(false)
        {
          signaled += 1;
        }
      }
      if signaled == 0 {
        return Err(format!(
          "failed to signal process '{clean}' ({} matching pids; may require elevation)",
          pids.len()
        ));
      }
      Ok(ProcessStopOutcome::Completed(format!(
        "sent SIGTERM to {signaled} process(es) named '{clean}'"
      )))
    }
  })
  .await
  .map_err(|e| format!("process stop task failed: {e}"))?
}

/// Native `KILL_PROCESS`: terminates matching non-protected processes via `sysinfo` (`SIGKILL` / `TerminateProcess`).
pub async fn kill_process_native(name: &str) -> Result<String, String> {
  let clean = validate_process_name(name)?.to_string();
  if is_protected_process(&clean) {
    return Err(format!(
      "refusing to kill protected system process '{clean}'"
    ));
  }

  tokio::task::spawn_blocking(move || {
    let mut sys = System::new();
    let pids = find_matching_pids(&mut sys, &clean, true);
    if pids.is_empty() {
      return Ok(format!("process '{clean}' already stopped"));
    }

    let mut killed = 0usize;
    for pid in &pids {
      if let Some(proc_info) = sys.process(*pid) {
        let ok = proc_info
          .kill_with(Signal::Kill)
          .unwrap_or_else(|| proc_info.kill());
        if ok {
          killed += 1;
        }
      }
    }

    if killed == 0 {
      return Err(format!(
        "failed to kill process '{clean}' ({} matching pids; may require elevation)",
        pids.len()
      ));
    }
    Ok(format!("terminated {killed} process(es) named '{clean}'"))
  })
  .await
  .map_err(|e| format!("process kill task failed: {e}"))?
}

// ---------------------------------------------------------------------------
// Disk, Network, Permission & Software Diagnostics (Pure Rust)
// ---------------------------------------------------------------------------

/// Returns `true` if `meta` is a symlink or (on Windows) a reparse point / junction.
pub fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
  if meta.file_type().is_symlink() {
    return true;
  }
  #[cfg(windows)]
  {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
  }
  #[cfg(not(windows))]
  {
    false
  }
}

/// Returns `true` if `raw` is a bare volume mount root (`/`, `C:`, `C:\`, `C:/`),
/// which is a safe read-only stat target for `CHECK_DISK` (not a credential file).
pub fn is_bare_volume_root(raw: &str) -> bool {
  let trimmed = raw.trim();
  if trimmed == "/" {
    return true;
  }
  let bytes = trimmed.as_bytes();
  (bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
    || (bytes.len() == 3
      && bytes[0].is_ascii_alphabetic()
      && bytes[1] == b':'
      && matches!(bytes[2], b'\\' | b'/'))
}

fn join_relative_tail_checked(base: PathBuf, raw_tail: &str) -> Result<PathBuf, String> {
  if raw_tail.is_empty() {
    return Ok(base);
  }
  if raw_tail.starts_with('/') || raw_tail.starts_with('\\') {
    return Err(format!(
      "expanded path tail must not start with a root separator: {raw_tail}"
    ));
  }
  let mut out = base;
  for comp in Path::new(raw_tail).components() {
    match comp {
      Component::Normal(seg) => {
        let seg_str = seg.to_string_lossy();
        if seg_str.contains(':') {
          return Err(format!("invalid path segment containing ':': {seg_str}"));
        }
        out.push(seg);
      }
      Component::CurDir => {}
      Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
        return Err(format!(
          "expanded path tail escapes base directory: {raw_tail}"
        ));
      }
    }
  }
  Ok(out)
}

fn strip_env_prefix_ci<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
  let head = path.get(..prefix.len())?;
  if !head.eq_ignore_ascii_case(prefix) {
    return None;
  }
  let rest = path.get(prefix.len()..)?;
  if rest.is_empty() {
    Some(rest)
  } else {
    rest.strip_prefix('\\').or_else(|| rest.strip_prefix('/'))
  }
}

/// Normalize a read-only `CHECK_DISK` path (supports `/`, `C:`, `C:\`, `~`, `%TEMP%`,
/// `%LOCALAPPDATA%`, `%APPDATA%`), blocking UNC/device prefixes, ADS, `..`, `~//` escapes,
/// and sensitive credential paths both before and after expansion.
pub fn resolve_disk_probe_path(
  raw: Option<&str>,
  denied_cfg: &DeniedPathsConfig,
) -> Result<PathBuf, String> {
  let Some(input) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
    #[cfg(windows)]
    return Ok(PathBuf::from("C:\\"));
    #[cfg(not(windows))]
    return Ok(PathBuf::from("/"));
  };

  if input.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
    return Err("control character in CHECK_DISK path".to_string());
  }
  if input.contains("..") || input.contains('*') || input.contains('?') {
    return Err(format!("unsafe path in CHECK_DISK: {input}"));
  }

  // Reject UNC paths (`\\server\share`) and Win32 device prefixes (`\\.\`, `\\?\`).
  let slash_norm = input.replace('\\', "/");
  if slash_norm.starts_with("//") {
    return Err(format!(
      "UNC or Win32 device path not allowed in CHECK_DISK: {input}"
    ));
  }

  // Reject NTFS Alternate Data Streams (`:` anywhere except index 1 after drive letter).
  let has_ads_colon = input
    .bytes()
    .enumerate()
    .any(|(idx, b)| b == b':' && !(idx == 1 && input.as_bytes()[0].is_ascii_alphabetic()));
  if has_ads_colon {
    return Err(format!(
      "NTFS alternate data stream not allowed in CHECK_DISK: {input}"
    ));
  }

  // Bare volume mount roots (`/`, `C:`, `C:\`, `D:/`) are valid read-only stat targets.
  if input == "/" {
    return Ok(PathBuf::from("/"));
  }
  if is_bare_volume_root(input) {
    let drive = (input.as_bytes()[0] as char).to_ascii_uppercase();
    return Ok(PathBuf::from(format!("{drive}:\\")));
  }

  let expanded = if input == "~" {
    dirs::home_dir().ok_or_else(|| "cannot resolve user home directory".to_string())?
  } else if let Some(rest) = input
    .strip_prefix("~/")
    .or_else(|| input.strip_prefix("~\\"))
  {
    let home = dirs::home_dir().ok_or_else(|| "cannot resolve user home directory".to_string())?;
    join_relative_tail_checked(home, rest)?
  } else if let Some(rest) = strip_env_prefix_ci(input, "%TEMP%") {
    join_relative_tail_checked(std::env::temp_dir(), rest)?
  } else if let Some(rest) = strip_env_prefix_ci(input, "%LOCALAPPDATA%") {
    let base =
      dirs::data_local_dir().ok_or_else(|| "cannot resolve LOCALAPPDATA directory".to_string())?;
    join_relative_tail_checked(base, rest)?
  } else if let Some(rest) = strip_env_prefix_ci(input, "%APPDATA%") {
    let base = dirs::config_dir().ok_or_else(|| "cannot resolve APPDATA directory".to_string())?;
    join_relative_tail_checked(base, rest)?
  } else {
    // Reject drive-relative paths like `C:foo`.
    if input.len() >= 2
      && input.as_bytes()[0].is_ascii_alphabetic()
      && input.as_bytes()[1] == b':'
      && !matches!(input.as_bytes().get(2), Some(b'\\' | b'/'))
    {
      return Err(format!(
        "drive-relative path not allowed in CHECK_DISK: {input}"
      ));
    }
    PathBuf::from(input)
  };

  if !expanded.is_absolute() {
    return Err(format!("CHECK_DISK requires an absolute path: {input}"));
  }
  if expanded
    .components()
    .any(|c| matches!(c, Component::ParentDir))
  {
    return Err(format!(
      "path traversal '..' not allowed in CHECK_DISK: {input}"
    ));
  }

  // Enforce sensitive credential path checks on BOTH raw input and expanded path.
  let expanded_str = expanded.to_string_lossy();
  let policy = command_whitelist::policy();
  if policy.is_sensitive_read_path(input)
    || policy.is_sensitive_read_path(&expanded_str)
    || denied_cfg.is_denied_read(input)
    || denied_cfg.is_denied_read(&expanded_str)
  {
    return Err(format!("sensitive path denied in CHECK_DISK: {input}"));
  }

  Ok(expanded)
}

/// Windows-safe mount-point prefix matching with explicit `\` separator boundary so
/// `C:\mnt` never falsely matches `C:\mnt2\file`.
pub fn windows_mount_matches(target_lower: &str, mount_lower: &str) -> bool {
  if !target_lower.starts_with(mount_lower) {
    return false;
  }
  target_lower.len() == mount_lower.len()
    || mount_lower.ends_with('\\')
    || target_lower.as_bytes().get(mount_lower.len()) == Some(&b'\\')
}

/// Find the available bytes on the volume matching `target` (case-insensitive drive match on Windows).
fn available_bytes_case_aware(
  all_disks: &[crate::DiskMetrics],
  target: &Path,
) -> Option<(String, u64)> {
  #[cfg(windows)]
  {
    let target_norm = target
      .to_string_lossy()
      .replace('/', "\\")
      .to_ascii_lowercase();
    all_disks
      .iter()
      .filter_map(|d| {
        let mount_norm = d.mount_point.replace('/', "\\").to_ascii_lowercase();
        if windows_mount_matches(&target_norm, &mount_norm) {
          Some((d.mount_point.clone(), d.available_bytes, mount_norm.len()))
        } else {
          None
        }
      })
      .max_by_key(|(_, _, len)| *len)
      .map(|(m, avail, _)| (m, avail))
  }
  #[cfg(not(windows))]
  {
    let avail = disks::available_bytes_for_path(all_disks, target)?;
    let mount = all_disks
      .iter()
      .filter(|d| target.starts_with(&d.mount_point))
      .max_by_key(|d| d.mount_point.len())
      .map_or_else(|| "/".to_string(), |d| d.mount_point.clone());
    Some((mount, avail))
  }
}

/// Native `CHECK_DISK`: queries volume free space in-process without spawning `powershell.exe` or `df`.
pub async fn check_disk_native(
  path: Option<&str>,
  min_gb: Option<u32>,
  denied_cfg: &DeniedPathsConfig,
) -> Result<String, String> {
  let target = resolve_disk_probe_path(path, denied_cfg)?;
  let probe_target = target.clone();
  let (mount, available_bytes) = tokio::task::spawn_blocking(move || {
    let all_disks = disks::list_disks();
    available_bytes_case_aware(&all_disks, &probe_target)
  })
  .await
  .map_err(|e| format!("disk check task failed: {e}"))?
  .ok_or_else(|| format!("no mounted volume found for '{}'", target.display()))?;

  let available_gb = available_bytes / (1024 * 1024 * 1024);
  if let Some(required_gb) = min_gb {
    let required_bytes = u64::from(required_gb).saturating_mul(1024 * 1024 * 1024);
    if available_bytes < required_bytes {
      return Err(format!(
        "insufficient disk space on {mount}: {available_gb}GB free, required at least {required_gb}GB"
      ));
    }
  }
  Ok(format!("{available_gb}GB free on {mount}"))
}

/// Native `CHECK_PORT`: probes localhost (`127.0.0.1`, then `::1`) via `tokio::net::TcpStream`.
pub async fn check_port_native(port: u16, timeout: Duration) -> Result<String, String> {
  if port == 0 {
    return Err("invalid port 0".to_string());
  }
  let per_probe = timeout.min(PORT_PROBE_TIMEOUT);
  if matches!(
    tokio::time::timeout(
      per_probe,
      tokio::net::TcpStream::connect(("127.0.0.1", port))
    )
    .await,
    Ok(Ok(_))
  ) {
    return Ok(format!("port {port} is open on 127.0.0.1"));
  }
  if matches!(
    tokio::time::timeout(per_probe, tokio::net::TcpStream::connect(("::1", port))).await,
    Ok(Ok(_))
  ) {
    return Ok(format!("port {port} is open on ::1"));
  }
  Err(format!("port {port} is not listening on localhost"))
}

/// Native `CHECK_DNS`: resolves a validated hostname via `tokio::net::lookup_host`.
pub async fn check_dns_native(domain: Option<&str>, timeout: Duration) -> Result<String, String> {
  let clean = validate_hostname_or_ip(domain.unwrap_or("www.google.com"), "DNS domain")
    .map_err(|e| e.to_string())?
    .to_string();
  let lookup_timeout = timeout.min(DNS_LOOKUP_TIMEOUT);
  let addrs = tokio::time::timeout(
    lookup_timeout,
    tokio::net::lookup_host((clean.as_str(), 443)),
  )
  .await
  .map_err(|_| format!("DNS lookup timed out for '{clean}'"))?
  .map_err(|e| format!("DNS lookup failed for '{clean}': {e}"))?;

  let ips: Vec<String> = addrs.map(|a| a.ip().to_string()).take(4).collect();
  if ips.is_empty() {
    return Err(format!("DNS lookup returned no addresses for '{clean}'"));
  }
  Ok(format!("{clean} -> {}", ips.join(", ")))
}

/// Native `CHECK_PERMISSION`: inspects file/directory permissions directly via `symlink_metadata`,
/// rejecting symlinks and Windows NTFS reparse points / junctions.
pub fn check_permission_native(resolved: &Path) -> Result<String, String> {
  let meta = std::fs::symlink_metadata(resolved).map_err(|e| {
    format!(
      "cannot inspect permissions for '{}': {e}",
      resolved.display()
    )
  })?;
  if is_symlink_or_reparse(&meta) {
    return Err(format!(
      "refusing to inspect symlink/reparse target permissions: {}",
      resolved.display()
    ));
  }
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o7777;
    Ok(format!("{mode:04o}"))
  }
  #[cfg(not(unix))]
  {
    let readonly = meta.permissions().readonly();
    let kind = if meta.is_dir() { "dir" } else { "file" };
    Ok(format!("kind={kind} readonly={readonly}"))
  }
}

/// Lexically normalize a path string for prefix checks: converts `\` -> `/`, collapses
/// repeated `/` and `.` segments, resolves `..`, and lowercases ASCII characters.
fn lexical_normalize_path_lower(raw: &str) -> String {
  let replaced = raw.trim().replace('\\', "/");
  let is_abs_unix = replaced.starts_with('/');
  let (drive, rest) = if replaced.len() >= 2
    && replaced.as_bytes()[0].is_ascii_alphabetic()
    && replaced.as_bytes()[1] == b':'
  {
    (replaced[..2].to_ascii_lowercase(), &replaced[2..])
  } else {
    (String::new(), replaced.as_str())
  };

  let mut stack: Vec<String> = Vec::new();
  for seg in rest.split('/') {
    match seg {
      "" | "." => {}
      ".." => {
        let _ = stack.pop();
      }
      other => stack.push(other.to_ascii_lowercase()),
    }
  }

  if !drive.is_empty() {
    if stack.is_empty() {
      format!("{drive}/")
    } else {
      format!("{drive}/{}", stack.join("/"))
    }
  } else if is_abs_unix {
    format!("/{}", stack.join("/"))
  } else {
    stack.join("/")
  }
}

fn normalized_path_matches_system_prefix(norm: &str) -> bool {
  let trimmed = norm.trim_end_matches('/');
  if trimmed.is_empty() {
    return true;
  }
  for prefix in [
    "/etc",
    "/private/etc",
    "/system",
    "/usr",
    "/bin",
    "/sbin",
    "/library",
    "/var/db",
    "/private/var/db",
    "c:/windows",
    "c:/program files",
    "c:/program files (x86)",
  ] {
    if trimmed == prefix
      || trimmed
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('/'))
    {
      return true;
    }
  }
  false
}

/// Returns `true` if `path` is a system/OS directory or descendant where `SET_PERMISSIONS`
/// must never modify file modes or ACLs (protects `/etc`, `/private/etc`, `/System`, `/usr`,
/// `/bin`, `/sbin`, `/Library`, `/var/db`, `C:\Windows`, `C:\Program Files*`, while still
/// permitting user paths and `/tmp` / `/var/folders` / `$HOME`).
///
/// Collapses `/./`, repeated `//`, and `..` segments lexically and also checks
/// `std::fs::canonicalize` when the path exists on disk.
pub fn is_system_permission_denied_path(raw: &str) -> bool {
  if justfixit_jfx::platform::is_denied_path(raw) {
    return true;
  }
  let lex = lexical_normalize_path_lower(raw);
  if normalized_path_matches_system_prefix(&lex) {
    return true;
  }
  if let Ok(canon) = std::fs::canonicalize(raw) {
    let canon_lex = lexical_normalize_path_lower(&canon.to_string_lossy());
    if normalized_path_matches_system_prefix(&canon_lex) {
      return true;
    }
  }
  false
}

/// Parse a strict Unix octal file permission mode (`0o0000..=0o0777`), explicitly
/// rejecting setuid (`0o4000`), setgid (`0o2000`), and sticky (`0o1000`) bits.
pub fn parse_safe_unix_mode(raw: &str) -> Result<u32, String> {
  let trimmed = raw.trim();
  if trimmed.len() < 3 || trimmed.len() > 4 || !trimmed.bytes().all(|b| (b'0'..=b'7').contains(&b))
  {
    return Err(format!(
      "invalid Unix octal permission mode (expected 3-4 octal digits): {raw}"
    ));
  }
  let mode = u32::from_str_radix(trimmed, 8)
    .map_err(|_| format!("invalid Unix octal permission mode: {raw}"))?;
  if mode > 0o0777 {
    return Err(format!(
      "refusing special permission bits (setuid/setgid/sticky) in mode: {raw}"
    ));
  }
  Ok(mode)
}

/// Validate a Windows `icacls.exe /grant` permission specification (`<principal>:<rights>`).
///
/// For broad/world principals (`Everyone`, `Users`, `Authenticated Users`, `Guests`,
/// `Anonymous Logon`, and their well-known SIDs), allows ONLY read/execute/inheritance
/// permission tokens (`R`, `RX`, `GR`, `GE`, `RD`, `REA`, `RA`, `RC`, `OI`, `CI`, `IO`, `NP`)
/// and refuses all write/modify/full/ownership/ACL-change tokens regardless of syntax variant.
pub fn validate_windows_acl_grant(raw: &str) -> Result<&str, String> {
  let trimmed = raw.trim();
  if trimmed.is_empty()
    || trimmed.len() > 128
    || trimmed.starts_with('/')
    || trimmed.starts_with('-')
    || !trimmed.bytes().all(|b| {
      b.is_ascii_alphanumeric()
        || matches!(
          b,
          b':' | b'(' | b')' | b',' | b'_' | b'-' | b'\\' | b'.' | b'*' | b' '
        )
    })
  {
    return Err(format!("invalid Windows ACL grant specification: {raw}"));
  }

  let (raw_principal, raw_rights) = trimmed
    .split_once(':')
    .ok_or_else(|| format!("Windows ACL grant must be '<principal>:<rights>': {raw}"))?;
  let principal_norm = raw_principal
    .trim()
    .trim_start_matches('*')
    .to_ascii_lowercase();
  let principal_short = principal_norm
    .strip_prefix("builtin\\")
    .or_else(|| principal_norm.strip_prefix("nt authority\\"))
    .unwrap_or(&principal_norm);
  let rights_trim = raw_rights.trim();
  if principal_short.is_empty() || rights_trim.is_empty() {
    return Err(format!(
      "empty principal or rights in Windows ACL grant: {raw}"
    ));
  }

  const BROAD_PRINCIPALS: &[&str] = &[
    "everyone",
    "world",
    "s-1-1-0",
    "users",
    "s-1-5-32-545",
    "authenticated users",
    "s-1-5-11",
    "guests",
    "s-1-5-32-546",
    "anonymous logon",
    "s-1-5-7",
  ];
  const SAFE_READ_RIGHTS: &[&str] = &[
    "r", "rx", "gr", "ge", "rd", "rea", "ra", "rc", "oi", "ci", "io", "np",
  ];

  if BROAD_PRINCIPALS.contains(&principal_short) {
    let mut saw_token = false;
    for tok in rights_trim.split(['(', ')', ',', ' ']) {
      let clean = tok.trim().to_ascii_lowercase();
      if clean.is_empty() {
        continue;
      }
      saw_token = true;
      if !SAFE_READ_RIGHTS.contains(&clean.as_str()) {
        return Err(format!(
          "refusing write/modify/full Windows ACL right '{tok}' for broad principal '{raw_principal}': {raw}"
        ));
      }
    }
    if !saw_token {
      return Err(format!("empty rights in Windows ACL grant: {raw}"));
    }
  }

  Ok(trimmed)
}

/// Native Unix/macOS `SET_PERMISSIONS` / `SET_PERMISSION` using `O_NOFOLLOW | O_NONBLOCK` +
/// `fchmod` (`File::set_permissions`), closing TOCTOU symlink races and FIFO deadlocks with
/// zero `unsafe` code.
#[cfg(unix)]
pub fn set_permissions_unix_native(resolved: &Path, mode_str: &str) -> Result<String, String> {
  use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
  let mode = parse_safe_unix_mode(mode_str)?;
  // Self-defending symlink & special-file (FIFO/device/socket) check before opening.
  let meta = std::fs::symlink_metadata(resolved)
    .map_err(|e| format!("cannot stat '{}': {e}", resolved.display()))?;
  if is_symlink_or_reparse(&meta) {
    return Err(format!(
      "refusing to change permissions on symlink: {}",
      resolved.display()
    ));
  }
  if !meta.is_file() && !meta.is_dir() {
    return Err(format!(
      "refusing to change permissions on non-regular/non-directory special file: {}",
      resolved.display()
    ));
  }
  let file = std::fs::OpenOptions::new()
    .read(true)
    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
    .open(resolved)
    .map_err(|e| {
      format!(
        "failed to open '{}' with O_NOFOLLOW|O_NONBLOCK: {e}",
        resolved.display()
      )
    })?;
  file
    .set_permissions(std::fs::Permissions::from_mode(mode))
    .map_err(|e| {
      format!(
        "failed to set mode {mode:04o} on '{}': {e}",
        resolved.display()
      )
    })?;
  Ok(format!("set mode {mode:04o} on {}", resolved.display()))
}

/// Native `LIST_INSTALLED_SOFTWARE`:
/// - **Windows:** reads Uninstall registry keys via `winreg` (zero `powershell.exe`).
/// - **macOS:** lists `/Applications` and `~/Applications` `.app` bundles (works without Homebrew).
/// - **Linux:** returns `None` so caller falls back to whitelisted `PlatformTranslator`.
pub async fn list_installed_software_native() -> Option<Result<String, String>> {
  #[cfg(windows)]
  {
    let res = tokio::task::spawn_blocking(list_windows_installed_software)
      .await
      .map_err(|e| format!("installed software scan task failed: {e}"))
      .and_then(|inner| inner);
    Some(res)
  }
  #[cfg(target_os = "macos")]
  {
    let res = tokio::task::spawn_blocking(list_macos_applications)
      .await
      .map_err(|e| format!("application scan task failed: {e}"))
      .and_then(|inner| inner);
    Some(res)
  }
  #[cfg(all(not(windows), not(target_os = "macos")))]
  {
    None
  }
}

#[cfg(target_os = "macos")]
fn list_macos_applications() -> Result<String, String> {
  let mut apps = BTreeSet::new();
  let mut roots = vec![PathBuf::from("/Applications")];
  if let Some(home) = dirs::home_dir() {
    roots.push(home.join("Applications"));
  }
  for root in roots {
    let Ok(entries) = std::fs::read_dir(&root) else {
      continue;
    };
    for entry in entries.flatten() {
      let name = entry.file_name().to_string_lossy().to_string();
      if let Some(app_name) = name.strip_suffix(".app") {
        apps.insert(app_name.to_string());
        if apps.len() >= MAX_SOFTWARE_ENTRIES {
          break;
        }
      }
    }
  }
  Ok(apps.into_iter().collect::<Vec<_>>().join("\n"))
}

#[cfg(windows)]
fn list_windows_installed_software() -> Result<String, String> {
  use winreg::RegKey;
  use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};

  let mut apps = BTreeSet::new();
  let locations = [
    (
      HKEY_LOCAL_MACHINE,
      r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    ),
    (
      HKEY_LOCAL_MACHINE,
      r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    ),
    (
      HKEY_CURRENT_USER,
      r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
    ),
  ];

  for (hive, subkey_path) in locations {
    let root = RegKey::predef(hive);
    let Ok(uninstall_key) = root.open_subkey_with_flags(subkey_path, KEY_READ) else {
      continue;
    };
    for subkey_name in uninstall_key.enum_keys().flatten() {
      if apps.len() >= MAX_SOFTWARE_ENTRIES {
        break;
      }
      if let Ok(entry) = uninstall_key.open_subkey_with_flags(&subkey_name, KEY_READ)
        && let Ok(display_name) = entry.get_value::<String, _>("DisplayName")
      {
        let trimmed = display_name.trim();
        if trimmed.is_empty() {
          continue;
        }
        let formatted = match entry.get_value::<String, _>("DisplayVersion") {
          Ok(ver) if !ver.trim().is_empty() => format!("{trimmed} ({})", ver.trim()),
          _ => trimmed.to_string(),
        };
        apps.insert(formatted);
      }
    }
  }

  Ok(apps.into_iter().collect::<Vec<_>>().join("\n"))
}

// ---------------------------------------------------------------------------
// Native Windows Registry Policy, Parsing & Rollback (Cross-Platform Tested!)
// ---------------------------------------------------------------------------

/// Supported Windows registry root hives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryHive {
  Hklm,
  Hkcu,
  Hkcr,
  Hku,
  Hkcc,
}

impl RegistryHive {
  pub fn short_name(self) -> &'static str {
    match self {
      Self::Hklm => "HKLM",
      Self::Hkcu => "HKCU",
      Self::Hkcr => "HKCR",
      Self::Hku => "HKU",
      Self::Hkcc => "HKCC",
    }
  }

  pub fn from_short_name(name: &str) -> Option<Self> {
    match name.trim().to_ascii_uppercase().as_str() {
      "HKLM" | "HKEY_LOCAL_MACHINE" => Some(Self::Hklm),
      "HKCU" | "HKEY_CURRENT_USER" => Some(Self::Hkcu),
      "HKCR" | "HKEY_CLASSES_ROOT" => Some(Self::Hkcr),
      "HKU" | "HKEY_USERS" => Some(Self::Hku),
      "HKCC" | "HKEY_CURRENT_CONFIG" => Some(Self::Hkcc),
      _ => None,
    }
  }
}

/// Supported Windows registry value types for `SET_REGISTRY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryValueKind {
  Sz,
  ExpandSz,
  Dword,
  Qword,
  MultiSz,
}

impl RegistryValueKind {
  pub fn reg_exe_type(self) -> &'static str {
    match self {
      Self::Sz => "REG_SZ",
      Self::ExpandSz => "REG_EXPAND_SZ",
      Self::Dword => "REG_DWORD",
      Self::Qword => "REG_QWORD",
      Self::MultiSz => "REG_MULTI_SZ",
    }
  }
}

/// Normalized target for `SET_REGISTRY`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetRegistrySpec {
  pub hive: RegistryHive,
  pub subkey: String,
  pub value_name: String,
  pub kind: Option<RegistryValueKind>,
  pub data: String,
}

/// Parse a Windows registry path into `(RegistryHive, normalized_subkey)`.
pub fn parse_registry_path(raw: &str) -> Result<(RegistryHive, String), String> {
  let clean = validate_windows_registry_path(raw.trim()).map_err(|e| e.to_string())?;
  let normalized = clean.replace('/', "\\");
  let (hive_tok, rest) = normalized
    .split_once('\\')
    .ok_or_else(|| format!("Windows registry path missing subkey: {raw}"))?;
  let hive = match hive_tok.to_ascii_uppercase().as_str() {
    "HKLM" | "HKEY_LOCAL_MACHINE" => RegistryHive::Hklm,
    "HKCU" | "HKEY_CURRENT_USER" => RegistryHive::Hkcu,
    "HKCR" | "HKEY_CLASSES_ROOT" => RegistryHive::Hkcr,
    "HKU" | "HKEY_USERS" => RegistryHive::Hku,
    "HKCC" | "HKEY_CURRENT_CONFIG" => RegistryHive::Hkcc,
    _ => return Err(format!("unsupported Windows registry hive: {hive_tok}")),
  };
  let subkey = rest.trim_matches('\\').to_string();
  if subkey.is_empty() || subkey.split('\\').any(|seg| seg.is_empty() || seg == "..") {
    return Err(format!("invalid Windows registry subkey: {raw}"));
  }
  Ok((hive, subkey))
}

/// Normalize `SYSTEM\CONTROLSET[0-9]{3}` -> `SYSTEM\CURRENTCONTROLSET` so Windows
/// `ControlSet001`/`ControlSet002` aliases cannot bypass registry policy tables.
fn normalize_registry_subkey_for_policy(subkey: &str) -> String {
  let upper = subkey.to_ascii_uppercase();
  if let Some(rest) = upper.strip_prefix("SYSTEM\\CONTROLSET") {
    let bytes = rest.as_bytes();
    if bytes.len() >= 3
      && bytes[0].is_ascii_digit()
      && bytes[1].is_ascii_digit()
      && bytes[2].is_ascii_digit()
      && (bytes.len() == 3 || bytes[3] == b'\\')
    {
      return format!("SYSTEM\\CURRENTCONTROLSET{}", &rest[3..]);
    }
  }
  upper
}

fn reg_prefix_matches(upper_subkey: &str, prefix: &str) -> bool {
  upper_subkey == prefix
    || upper_subkey
      .strip_prefix(prefix)
      .is_some_and(|rest| rest.starts_with('\\'))
}

/// Returns `true` if the registry path accesses sensitive security/credential hives or keys.
pub fn is_sensitive_registry_path(hive: RegistryHive, subkey: &str) -> bool {
  let upper = normalize_registry_subkey_for_policy(subkey);
  let hive_name = hive.short_name();
  if SENSITIVE_REGISTRY_PREFIXES
    .iter()
    .any(|(h, pref)| *h == hive_name && reg_prefix_matches(&upper, pref))
  {
    return true;
  }
  if upper.contains("PROTECTED STORAGE SYSTEM PROVIDER") {
    return true;
  }
  upper
    .split('\\')
    .any(|seg| matches!(seg, "CREDENTIALS" | "VAULT"))
}

fn is_protected_registry_mutation_target(hive: RegistryHive, subkey_or_full: &str) -> bool {
  let upper = normalize_registry_subkey_for_policy(subkey_or_full);
  let hive_name = hive.short_name();
  PROTECTED_REGISTRY_MUTATION_PREFIXES
    .iter()
    .any(|(h, pref)| *h == hive_name && reg_prefix_matches(&upper, pref))
}

/// Validate a Windows registry path against sensitive and protected mutation policies.
///
/// Called both at static preflight (`validate_plan_steps`) and immediately before execution.
pub fn validate_registry_operation_policy(
  raw_path: &str,
  is_mutation: bool,
  is_delete: bool,
) -> Result<(RegistryHive, String), String> {
  let (hive, subkey) = parse_registry_path(raw_path)?;
  if is_sensitive_registry_path(hive, &subkey) {
    return Err(format!(
      "refusing access to sensitive Windows registry path: {raw_path}"
    ));
  }
  if is_mutation {
    if is_protected_registry_mutation_target(hive, &subkey) {
      return Err(format!(
        "refusing mutation of protected Windows registry key: {raw_path}"
      ));
    }
    let depth = subkey.split('\\').count();
    if is_delete && depth < 3 {
      return Err(format!(
        "refusing shallow DELETE_REGISTRY (depth {depth} < 3): {raw_path}"
      ));
    }
    if depth < 2 {
      return Err(format!(
        "refusing top-level registry mutation (depth {depth} < 2): {raw_path}"
      ));
    }
  }
  Ok((hive, subkey))
}

fn parse_reg_value_kind(token: &str) -> Option<RegistryValueKind> {
  match token.trim().to_ascii_uppercase().as_str() {
    "REG_SZ" => Some(RegistryValueKind::Sz),
    "REG_EXPAND_SZ" => Some(RegistryValueKind::ExpandSz),
    "REG_DWORD" => Some(RegistryValueKind::Dword),
    "REG_QWORD" => Some(RegistryValueKind::Qword),
    "REG_MULTI_SZ" => Some(RegistryValueKind::MultiSz),
    _ => None,
  }
}

/// Parse BOTH JFX `SET_REGISTRY` shapes and enforce all mutation & AV-disable guards:
/// 1. Standard 3-arg: `SET_REGISTRY 'HKCU\Software\App' 'ValueName' 'data'`
/// 2. Typed fixture 3-arg: `SET_REGISTRY 'HKLM\...\Key\ValueName' 'REG_DWORD' '1'`
pub fn parse_set_registry_spec(
  raw_path: &str,
  raw_key: &str,
  raw_value: &str,
) -> Result<SetRegistrySpec, String> {
  let key_clean =
    validate_windows_registry_token(raw_key, false, "key").map_err(|e| e.to_string())?;
  let value_clean =
    validate_windows_registry_token(raw_value, true, "value").map_err(|e| e.to_string())?;

  let spec = if let Some(kind) = parse_reg_value_kind(key_clean) {
    let (hive, full_subkey) = validate_registry_operation_policy(raw_path, true, false)?;
    let (parent_subkey, value_name) = full_subkey.rsplit_once('\\').ok_or_else(|| {
      format!("typed SET_REGISTRY path must include parent key and value name: {raw_path}")
    })?;
    let val_clean = validate_windows_registry_token(value_name, false, "value name")
      .map_err(|e| e.to_string())?;
    let parent_full = format!("{}\\{parent_subkey}", hive.short_name());
    let _ = validate_registry_operation_policy(&parent_full, true, false)?;
    SetRegistrySpec {
      hive,
      subkey: parent_subkey.to_string(),
      value_name: val_clean.to_string(),
      kind: Some(kind),
      data: value_clean.to_string(),
    }
  } else {
    let (hive, subkey) = validate_registry_operation_policy(raw_path, true, false)?;
    SetRegistrySpec {
      hive,
      subkey,
      value_name: key_clean.to_string(),
      kind: None,
      data: value_clean.to_string(),
    }
  };

  // Validate combined `subkey\value_name` against sensitive & protected targets (blocks standard
  // 3-arg writes like `SET_REGISTRY 'HKLM\...\Session Manager' 'BootExecute' 'evil'`).
  let combined = format!("{}\\{}", spec.subkey, spec.value_name);
  if is_sensitive_registry_path(spec.hive, &combined)
    || is_protected_registry_mutation_target(spec.hive, &combined)
  {
    return Err(format!(
      "refusing mutation of protected Windows registry value: {}\\{combined}",
      spec.hive.short_name()
    ));
  }

  // Enforce Layer-1 AV-disable policy natively (mirrors `safety_policy.toml`): allow setting
  // `"0"` (re-enabling Defender in `com.microsoft.defender.repair`), reject any other value.
  let val_lower = spec.value_name.trim().to_ascii_lowercase();
  if AV_DISABLE_REGISTRY_VALUES.contains(&val_lower.as_str()) && spec.data.trim() != "0" {
    return Err(format!(
      "refusing to disable antivirus/Defender via registry value '{}={}'",
      spec.value_name, spec.data
    ));
  }

  Ok(spec)
}

/// Build an exact UAC-elevated `reg.exe add` command directly from a parsed `SetRegistrySpec`,
/// preserving `/t <REG_TYPE>`. For `REG_MULTI_SZ`, encodes `;`-separated elements using
/// `reg.exe`'s built-in `\0` separator (avoiding `;` shell metacharacters rejected by
/// `command_whitelist`).
pub fn build_windows_reg_add_command(spec: &SetRegistrySpec) -> PlatformCommand {
  let key_path = format!("{}\\{}", spec.hive.short_name(), spec.subkey);
  let mut args = vec![
    "add".to_string(),
    key_path.clone(),
    "/v".to_string(),
    spec.value_name.clone(),
  ];
  let encoded_data = if let Some(kind) = spec.kind {
    args.push("/t".to_string());
    args.push(kind.reg_exe_type().to_string());
    if kind == RegistryValueKind::MultiSz {
      spec.data.replace(';', "\\0")
    } else {
      spec.data.clone()
    }
  } else {
    spec.data.clone()
  };
  args.push("/d".to_string());
  args.push(encoded_data);
  args.push("/f".to_string());
  PlatformCommand {
    executable: "reg.exe".into(),
    args,
    requires_admin: true,
    description: format!("Set registry {key_path}\\{}", spec.value_name),
  }
}

/// Build an exact UAC-elevated `reg.exe delete <hive>\<parent> /v <value> /f` command for a single
/// named value (never recursive key deletion).
pub fn build_windows_reg_delete_value_command(
  hive: RegistryHive,
  parent_subkey: &str,
  value_name: &str,
) -> PlatformCommand {
  let key_path = format!("{}\\{parent_subkey}", hive.short_name());
  PlatformCommand {
    executable: "reg.exe".into(),
    args: vec![
      "delete".into(),
      key_path.clone(),
      "/v".into(),
      value_name.into(),
      "/f".into(),
    ],
    requires_admin: true,
    description: format!("Delete registry value {key_path}\\{value_name}"),
  }
}

/// Build an exact UAC-elevated `reg.exe query` command for either a key or `parent\value`.
pub fn build_windows_reg_query_command(
  hive: RegistryHive,
  subkey: &str,
  value_name: Option<&str>,
) -> PlatformCommand {
  let key_path = format!("{}\\{subkey}", hive.short_name());
  let mut args = vec!["query".to_string(), key_path.clone()];
  if let Some(val) = value_name {
    args.push("/v".to_string());
    args.push(val.to_string());
  }
  PlatformCommand {
    executable: "reg.exe".into(),
    args,
    requires_admin: true,
    description: match value_name {
      Some(v) => format!("Query registry value {key_path}\\{v}"),
      None => format!("Query registry key {key_path}"),
    },
  }
}

/// JSON-serializable Windows registry undo entry persisted in `UndoRecord`
/// so manual desktop `rollback_fix` can revert registry mutations after a fix
/// succeeds (not only during automatic mid-run rollback).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PersistedRegistryUndoEntry {
  ValueMutation {
    hive: String,
    subkey: String,
    value_name: String,
    previous_type: Option<u32>,
    previous_bytes_hex: Option<String>,
    created_new_key: bool,
  },
  DeletedLeafKey {
    hive: String,
    subkey: String,
    values: Vec<(String, u32, String)>,
  },
  UntrackedUacMutation {
    target: String,
  },
}

#[cfg(windows)]
fn reg_type_to_u32(t: winreg::enums::RegType) -> u32 {
  use winreg::enums::RegType;
  match t {
    RegType::REG_NONE => 0,
    RegType::REG_SZ => 1,
    RegType::REG_EXPAND_SZ => 2,
    RegType::REG_BINARY => 3,
    RegType::REG_DWORD => 4,
    RegType::REG_DWORD_BIG_ENDIAN => 5,
    RegType::REG_LINK => 6,
    RegType::REG_MULTI_SZ => 7,
    RegType::REG_RESOURCE_LIST => 8,
    RegType::REG_FULL_RESOURCE_DESCRIPTOR => 9,
    RegType::REG_RESOURCE_REQUIREMENTS_LIST => 10,
    RegType::REG_QWORD => 11,
  }
}

#[cfg(windows)]
fn u32_to_reg_type(code: u32) -> Result<winreg::enums::RegType, String> {
  use winreg::enums::RegType;
  match code {
    0 => Ok(RegType::REG_NONE),
    1 => Ok(RegType::REG_SZ),
    2 => Ok(RegType::REG_EXPAND_SZ),
    3 => Ok(RegType::REG_BINARY),
    4 => Ok(RegType::REG_DWORD),
    5 => Ok(RegType::REG_DWORD_BIG_ENDIAN),
    6 => Ok(RegType::REG_LINK),
    7 => Ok(RegType::REG_MULTI_SZ),
    8 => Ok(RegType::REG_RESOURCE_LIST),
    9 => Ok(RegType::REG_FULL_RESOURCE_DESCRIPTOR),
    10 => Ok(RegType::REG_RESOURCE_REQUIREMENTS_LIST),
    11 => Ok(RegType::REG_QWORD),
    other => Err(format!("unsupported Windows RegType code: {other}")),
  }
}

/// Encode bytes as lowercase hex without requiring an external `hex` crate.
pub(crate) fn encode_hex(bytes: &[u8]) -> String {
  const LUT: &[u8; 16] = b"0123456789abcdef";
  let mut out = String::with_capacity(bytes.len() * 2);
  for &b in bytes {
    out.push(LUT[(b >> 4) as usize] as char);
    out.push(LUT[(b & 0x0f) as usize] as char);
  }
  out
}

/// Decode a hex string into bytes, rejecting odd lengths or non-hex digits.
pub(crate) fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
  let bytes = s.as_bytes();
  if !bytes.len().is_multiple_of(2) {
    return Err("hex string has odd length".to_string());
  }
  let mut out = Vec::with_capacity(bytes.len() / 2);
  for pair in bytes.chunks_exact(2) {
    let hi = (pair[0] as char)
      .to_digit(16)
      .ok_or_else(|| format!("invalid hex character '{}'", pair[0] as char))?;
    let lo = (pair[1] as char)
      .to_digit(16)
      .ok_or_else(|| format!("invalid hex character '{}'", pair[1] as char))?;
    out.push(((hi << 4) | lo) as u8);
  }
  Ok(out)
}

/// Validate a persisted registry undo entry's value name, combined target path,
/// and (when restoring a previous value) ensure AV-disable values cannot be
/// restored to a non-zero / disabling state.
pub(crate) fn validate_persisted_registry_target(
  hive: RegistryHive,
  subkey: &str,
  value_name: &str,
  previous: Option<(u32, &[u8])>,
) -> Result<(), String> {
  let clean_val =
    validate_windows_registry_token(value_name, false, "value name").map_err(|e| e.to_string())?;
  let combined = format!("{subkey}\\{clean_val}");
  if is_sensitive_registry_path(hive, &combined)
    || is_protected_registry_mutation_target(hive, &combined)
  {
    return Err(format!(
      "refusing persisted undo replay of protected Windows registry value: {}\\{combined}",
      hive.short_name()
    ));
  }
  let val_lower = clean_val.trim().to_ascii_lowercase();
  if AV_DISABLE_REGISTRY_VALUES.contains(&val_lower.as_str())
    && let Some((reg_type, bytes)) = previous
  {
    let is_safe_zero = match reg_type {
      4 => bytes.len() == 4 && bytes.iter().all(|&b| b == 0), // REG_DWORD == 0
      11 => bytes.len() == 8 && bytes.iter().all(|&b| b == 0), // REG_QWORD == 0
      1 | 2 => {
        // REG_SZ / REG_EXPAND_SZ: UTF-16LE "0" (with optional NUL) or UTF-8 "0"
        if bytes.len().is_multiple_of(2) {
          let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
          let decoded = String::from_utf16(&units)
            .unwrap_or_default()
            .trim_end_matches('\0')
            .trim()
            .to_string();
          decoded == "0"
        } else {
          std::str::from_utf8(bytes)
            .ok()
            .is_some_and(|s| s.trim_end_matches('\0').trim() == "0")
        }
      }
      _ => false,
    };
    if !is_safe_zero {
      return Err(format!(
        "refusing persisted undo replay that disables antivirus/Defender via '{clean_val}'"
      ));
    }
  }
  Ok(())
}

/// Validate a persisted `PersistedRegistryUndoEntry` cross-platform before replay
/// (enforcing delete-depth when `created_new_key = true`, value-level sensitive/protected
/// paths, type codes, hex decoding, and AV-disable zero-only policy).
pub fn validate_persisted_registry_undo_entry(
  entry: &PersistedRegistryUndoEntry,
) -> Result<(), String> {
  match entry {
    PersistedRegistryUndoEntry::ValueMutation {
      hive,
      subkey,
      value_name,
      previous_type,
      previous_bytes_hex,
      created_new_key,
    } => {
      let parsed_hive = RegistryHive::from_short_name(hive)
        .ok_or_else(|| format!("unknown registry hive in undo record: {hive}"))?;
      validate_registry_operation_policy(&format!("{hive}\\{subkey}"), true, *created_new_key)?;
      match (previous_type, previous_bytes_hex) {
        (Some(code), Some(hex_str)) => {
          if *code > 11 {
            return Err(format!("unsupported Windows RegType code: {code}"));
          }
          let bytes =
            decode_hex(hex_str).map_err(|e| format!("corrupt registry undo bytes: {e}"))?;
          validate_persisted_registry_target(parsed_hive, subkey, value_name, Some((*code, &bytes)))
        }
        (None, None) => validate_persisted_registry_target(parsed_hive, subkey, value_name, None),
        _ => Err("inconsistent registry undo value metadata".to_string()),
      }
    }
    PersistedRegistryUndoEntry::DeletedLeafKey {
      hive,
      subkey,
      values,
    } => {
      let parsed_hive = RegistryHive::from_short_name(hive)
        .ok_or_else(|| format!("unknown registry hive in undo record: {hive}"))?;
      validate_registry_operation_policy(&format!("{hive}\\{subkey}"), true, false)?;
      for (name, code, hex_str) in values {
        if *code > 11 {
          return Err(format!("unsupported Windows RegType code: {code}"));
        }
        let bytes =
          decode_hex(hex_str).map_err(|e| format!("corrupt registry undo key bytes: {e}"))?;
        validate_persisted_registry_target(parsed_hive, subkey, name, Some((*code, &bytes)))?;
      }
      Ok(())
    }
    PersistedRegistryUndoEntry::UntrackedUacMutation { .. } => Ok(()),
  }
}

/// Transactional undo log for Windows registry mutations captured during a Wire JFX run.
#[derive(Debug, Default)]
pub struct RegistryUndoLog {
  #[cfg(windows)]
  entries: Vec<WindowsRegistryUndoEntry>,
}

#[cfg(windows)]
#[derive(Debug)]
enum WindowsRegistryUndoEntry {
  ValueMutation {
    hive: RegistryHive,
    subkey: String,
    value_name: String,
    previous: Option<winreg::RegValue>,
    created_new_key: bool,
  },
  DeletedLeafKey {
    hive: RegistryHive,
    subkey: String,
    values: Vec<(String, winreg::RegValue)>,
  },
  UntrackedUacMutation {
    target: String,
  },
}

impl RegistryUndoLog {
  pub fn new() -> Self {
    Self::default()
  }

  /// Whether any registry mutations have been recorded.
  pub fn is_empty(&self) -> bool {
    #[cfg(windows)]
    {
      self.entries.is_empty()
    }
    #[cfg(not(windows))]
    {
      true
    }
  }

  /// Export recorded registry undo entries into a JSON-serializable list for `UndoRecord`.
  pub fn to_persisted(&self) -> Vec<PersistedRegistryUndoEntry> {
    #[cfg(windows)]
    {
      self
        .entries
        .iter()
        .map(|entry| match entry {
          WindowsRegistryUndoEntry::ValueMutation {
            hive,
            subkey,
            value_name,
            previous,
            created_new_key,
          } => PersistedRegistryUndoEntry::ValueMutation {
            hive: hive.short_name().to_string(),
            subkey: subkey.clone(),
            value_name: value_name.clone(),
            previous_type: previous.as_ref().map(|v| reg_type_to_u32(v.vtype.clone())),
            previous_bytes_hex: previous.as_ref().map(|v| encode_hex(&v.bytes)),
            created_new_key: *created_new_key,
          },
          WindowsRegistryUndoEntry::DeletedLeafKey {
            hive,
            subkey,
            values,
          } => PersistedRegistryUndoEntry::DeletedLeafKey {
            hive: hive.short_name().to_string(),
            subkey: subkey.clone(),
            values: values
              .iter()
              .map(|(n, v)| {
                (
                  n.clone(),
                  reg_type_to_u32(v.vtype.clone()),
                  encode_hex(&v.bytes),
                )
              })
              .collect(),
          },
          WindowsRegistryUndoEntry::UntrackedUacMutation { target } => {
            PersistedRegistryUndoEntry::UntrackedUacMutation {
              target: target.clone(),
            }
          }
        })
        .collect()
    }
    #[cfg(not(windows))]
    {
      Vec::new()
    }
  }

  /// Rehydrate a `RegistryUndoLog` from persisted `UndoRecord` entries for manual Undo.
  pub fn from_persisted(entries: &[PersistedRegistryUndoEntry]) -> Result<Self, String> {
    for entry in entries {
      validate_persisted_registry_undo_entry(entry)?;
    }

    #[cfg(windows)]
    {
      let mut log = Self::new();
      for entry in entries {
        match entry {
          PersistedRegistryUndoEntry::ValueMutation {
            hive,
            subkey,
            value_name,
            previous_type,
            previous_bytes_hex,
            created_new_key,
          } => {
            let parsed_hive = RegistryHive::from_short_name(hive)
              .ok_or_else(|| format!("unknown registry hive in undo record: {hive}"))?;
            let previous = match (previous_type, previous_bytes_hex) {
              (Some(code), Some(hex_str)) => {
                let bytes =
                  decode_hex(hex_str).map_err(|e| format!("corrupt registry undo bytes: {e}"))?;
                Some(winreg::RegValue {
                  vtype: u32_to_reg_type(*code)?,
                  bytes,
                })
              }
              (None, None) => None,
              _ => return Err("inconsistent registry undo value metadata".to_string()),
            };
            log.record_value(
              parsed_hive,
              subkey.clone(),
              value_name.clone(),
              previous,
              *created_new_key,
            );
          }
          PersistedRegistryUndoEntry::DeletedLeafKey {
            hive,
            subkey,
            values,
          } => {
            let parsed_hive = RegistryHive::from_short_name(hive)
              .ok_or_else(|| format!("unknown registry hive in undo record: {hive}"))?;
            let mut decoded = Vec::with_capacity(values.len());
            for (name, code, hex_str) in values {
              let bytes =
                decode_hex(hex_str).map_err(|e| format!("corrupt registry undo key bytes: {e}"))?;
              decoded.push((
                name.clone(),
                winreg::RegValue {
                  vtype: u32_to_reg_type(*code)?,
                  bytes,
                },
              ));
            }
            log.record_deleted_leaf_key(parsed_hive, subkey.clone(), decoded);
          }
          PersistedRegistryUndoEntry::UntrackedUacMutation { target } => {
            log.record_untracked_uac_mutation(target.clone());
          }
        }
      }
      Ok(log)
    }
    #[cfg(not(windows))]
    {
      if entries.is_empty() {
        Ok(Self::new())
      } else {
        Err("Windows registry undo entries cannot be replayed on non-Windows hosts".to_string())
      }
    }
  }

  /// Record a UAC-elevated `reg.exe` fallback mutation that cannot be reverted in-process so
  /// `rollback_all()` returns `Err` instead of falsely reporting `ExecutionStatus::RolledBack`.
  #[cfg(windows)]
  pub fn record_untracked_uac_mutation(&mut self, target: String) {
    self
      .entries
      .push(WindowsRegistryUndoEntry::UntrackedUacMutation { target });
  }

  #[cfg(windows)]
  fn record_value(
    &mut self,
    hive: RegistryHive,
    subkey: String,
    value_name: String,
    previous: Option<winreg::RegValue>,
    created_new_key: bool,
  ) {
    self.entries.push(WindowsRegistryUndoEntry::ValueMutation {
      hive,
      subkey,
      value_name,
      previous,
      created_new_key,
    });
  }

  #[cfg(windows)]
  fn record_deleted_leaf_key(
    &mut self,
    hive: RegistryHive,
    subkey: String,
    values: Vec<(String, winreg::RegValue)>,
  ) {
    self.entries.push(WindowsRegistryUndoEntry::DeletedLeafKey {
      hive,
      subkey,
      values,
    });
  }

  /// Replay captured registry undo entries in reverse order on rollback using minimal access masks.
  pub fn rollback_all(&mut self) -> Result<(), String> {
    #[cfg(windows)]
    {
      use winreg::RegKey;
      use winreg::enums::KEY_SET_VALUE;

      let mut errors = Vec::new();
      while let Some(entry) = self.entries.pop() {
        match entry {
          WindowsRegistryUndoEntry::ValueMutation {
            hive,
            subkey,
            value_name,
            previous,
            created_new_key,
          } => {
            let root = RegKey::predef(windows_reg::hive_to_hkey(hive));
            match previous {
              Some(prev_val) => match root.create_subkey_with_flags(&subkey, KEY_SET_VALUE) {
                Ok((key, _)) => {
                  if let Err(e) = key.set_raw_value(&value_name, &prev_val) {
                    errors.push(format!(
                      "restore {}\\{}\\{}: {e}",
                      hive.short_name(),
                      subkey,
                      value_name
                    ));
                  }
                }
                Err(e) => errors.push(format!(
                  "open {}\\{} for restore: {e}",
                  hive.short_name(),
                  subkey
                )),
              },
              None => {
                match root.open_subkey_with_flags(&subkey, KEY_SET_VALUE) {
                  Ok(key) => {
                    if let Err(e) = key.delete_value(&value_name)
                      && e.kind() != std::io::ErrorKind::NotFound
                    {
                      errors.push(format!(
                        "delete {}\\{}\\{}: {e}",
                        hive.short_name(),
                        subkey,
                        value_name
                      ));
                    }
                  }
                  Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                  Err(e) => errors.push(format!(
                    "open {}\\{} for delete: {e}",
                    hive.short_name(),
                    subkey
                  )),
                }
                if created_new_key {
                  let _ = root.delete_subkey(&subkey);
                }
              }
            }
          }
          WindowsRegistryUndoEntry::DeletedLeafKey {
            hive,
            subkey,
            values,
          } => {
            let root = RegKey::predef(windows_reg::hive_to_hkey(hive));
            match root.create_subkey_with_flags(&subkey, KEY_SET_VALUE) {
              Ok((key, _)) => {
                for (name, val) in values {
                  if let Err(e) = key.set_raw_value(&name, &val) {
                    errors.push(format!(
                      "restore deleted key value {}\\{}\\{}: {e}",
                      hive.short_name(),
                      subkey,
                      name
                    ));
                  }
                }
              }
              Err(e) => errors.push(format!(
                "recreate deleted key {}\\{}: {e}",
                hive.short_name(),
                subkey
              )),
            }
          }
          WindowsRegistryUndoEntry::UntrackedUacMutation { target } => {
            errors.push(format!(
              "cannot automatically roll back UAC-elevated registry mutation: {target}"
            ));
          }
        }
      }
      if !errors.is_empty() {
        return Err(errors.join("; "));
      }
    }
    Ok(())
  }
}

/// Result of a native Windows Registry or SCM action, distinguishing `AccessDenied`
/// so non-elevated Windows desktop sessions can seamlessly fall back to UAC elevation.
#[derive(Debug)]
pub enum NativeWindowsOutcome {
  Ok(String),
  AccessDenied,
  /// Specific `AccessDenied` on a registry value (`parent\value_name`) so fallback emits `/v`.
  AccessDeniedValue {
    hive: RegistryHive,
    parent_subkey: String,
    value_name: String,
  },
  Err(String),
}

// ---------------------------------------------------------------------------
// Windows-Only Native `winreg` Registry Implementation (Zero `unsafe`)
// ---------------------------------------------------------------------------

#[cfg(windows)]
pub mod windows_reg {
  #[cfg(test)]
  use super::parse_set_registry_spec;
  use super::{
    NativeWindowsOutcome, RegistryHive, RegistryUndoLog, RegistryValueKind, SetRegistrySpec,
    validate_registry_operation_policy,
  };
  use winreg::enums::{
    HKEY_CLASSES_ROOT, HKEY_CURRENT_CONFIG, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS,
    KEY_READ, KEY_SET_VALUE, KEY_WRITE, REG_CREATED_NEW_KEY, RegType,
  };
  use winreg::{HKEY, RegKey, RegValue};

  pub(super) fn hive_to_hkey(hive: RegistryHive) -> HKEY {
    match hive {
      RegistryHive::Hklm => HKEY_LOCAL_MACHINE,
      RegistryHive::Hkcu => HKEY_CURRENT_USER,
      RegistryHive::Hkcr => HKEY_CLASSES_ROOT,
      RegistryHive::Hku => HKEY_USERS,
      RegistryHive::Hkcc => HKEY_CURRENT_CONFIG,
    }
  }

  fn is_access_denied(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::PermissionDenied || e.raw_os_error() == Some(5)
  }

  fn format_reg_value(val: &RegValue) -> String {
    match val.vtype {
      RegType::REG_DWORD if val.bytes.len() >= 4 => {
        let n = u32::from_le_bytes([val.bytes[0], val.bytes[1], val.bytes[2], val.bytes[3]]);
        n.to_string()
      }
      RegType::REG_QWORD if val.bytes.len() >= 8 => {
        let n = u64::from_le_bytes([
          val.bytes[0],
          val.bytes[1],
          val.bytes[2],
          val.bytes[3],
          val.bytes[4],
          val.bytes[5],
          val.bytes[6],
          val.bytes[7],
        ]);
        n.to_string()
      }
      RegType::REG_SZ | RegType::REG_EXPAND_SZ => {
        let u16s: Vec<u16> = val
          .bytes
          .chunks_exact(2)
          .map(|c| u16::from_le_bytes([c[0], c[1]]))
          .collect();
        String::from_utf16_lossy(&u16s)
          .trim_end_matches('\0')
          .to_string()
      }
      RegType::REG_MULTI_SZ => {
        let u16s: Vec<u16> = val
          .bytes
          .chunks_exact(2)
          .map(|c| u16::from_le_bytes([c[0], c[1]]))
          .collect();
        String::from_utf16_lossy(&u16s)
          .split('\0')
          .filter(|s| !s.is_empty())
          .collect::<Vec<_>>()
          .join(";")
      }
      _ => format!("({:?}, {} bytes)", val.vtype, val.bytes.len()),
    }
  }

  /// Native Windows `CHECK_REGISTRY`: checks existence of either a key OR `ParentKey\ValueName`.
  pub fn check_registry_native(raw_path: &str) -> NativeWindowsOutcome {
    let (hive, subkey) = match validate_registry_operation_policy(raw_path, false, false) {
      Ok(v) => v,
      Err(e) => return NativeWindowsOutcome::Err(e),
    };
    let root = RegKey::predef(hive_to_hkey(hive));
    match root.open_subkey_with_flags(&subkey, KEY_READ) {
      Ok(_) => return NativeWindowsOutcome::Ok(format!("key exists: {raw_path}")),
      Err(e) if is_access_denied(&e) => return NativeWindowsOutcome::AccessDenied,
      Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
        return NativeWindowsOutcome::Err(format!("CHECK_REGISTRY failed for '{raw_path}': {e}"));
      }
      Err(_) => {}
    }

    if let Some((parent, val_name)) = subkey.rsplit_once('\\') {
      match root.open_subkey_with_flags(parent, KEY_READ) {
        Ok(parent_key) => match parent_key.get_raw_value(val_name) {
          Ok(_) => return NativeWindowsOutcome::Ok(format!("value exists: {raw_path}")),
          Err(e) if is_access_denied(&e) => {
            return NativeWindowsOutcome::AccessDeniedValue {
              hive,
              parent_subkey: parent.to_string(),
              value_name: val_name.to_string(),
            };
          }
          Err(_) => {}
        },
        Err(e) if is_access_denied(&e) => {
          return NativeWindowsOutcome::AccessDeniedValue {
            hive,
            parent_subkey: parent.to_string(),
            value_name: val_name.to_string(),
          };
        }
        Err(_) => {}
      }
    }

    NativeWindowsOutcome::Err(format!("registry path does not exist: {raw_path}"))
  }

  /// Native Windows `READ_REGISTRY`: reads either a value (`ParentKey\ValueName`) or enumerates a key's values.
  pub fn read_registry_native(raw_path: &str) -> NativeWindowsOutcome {
    let (hive, subkey) = match validate_registry_operation_policy(raw_path, false, false) {
      Ok(v) => v,
      Err(e) => return NativeWindowsOutcome::Err(e),
    };
    let root = RegKey::predef(hive_to_hkey(hive));

    match root.open_subkey_with_flags(&subkey, KEY_READ) {
      Ok(key) => {
        let mut lines = Vec::new();
        for (name, val) in key.enum_values().flatten().take(128) {
          lines.push(format!("{name}={}", format_reg_value(&val)));
        }
        return NativeWindowsOutcome::Ok(lines.join("\n"));
      }
      Err(e) if is_access_denied(&e) => return NativeWindowsOutcome::AccessDenied,
      Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
        return NativeWindowsOutcome::Err(format!("READ_REGISTRY failed for '{raw_path}': {e}"));
      }
      Err(_) => {}
    }

    if let Some((parent, val_name)) = subkey.rsplit_once('\\') {
      match root.open_subkey_with_flags(parent, KEY_READ) {
        Ok(parent_key) => match parent_key.get_raw_value(val_name) {
          Ok(val) => return NativeWindowsOutcome::Ok(format_reg_value(&val)),
          Err(e) if is_access_denied(&e) => {
            return NativeWindowsOutcome::AccessDeniedValue {
              hive,
              parent_subkey: parent.to_string(),
              value_name: val_name.to_string(),
            };
          }
          Err(e) => {
            return NativeWindowsOutcome::Err(format!(
              "READ_REGISTRY value '{raw_path}' failed: {e}"
            ));
          }
        },
        Err(e) if is_access_denied(&e) => {
          return NativeWindowsOutcome::AccessDeniedValue {
            hive,
            parent_subkey: parent.to_string(),
            value_name: val_name.to_string(),
          };
        }
        Err(_) => {}
      }
    }

    NativeWindowsOutcome::Err(format!("registry path not found: {raw_path}"))
  }

  /// Native Windows `SET_REGISTRY` with prior-value & new-key capture for automatic rollback.
  pub fn set_registry_native(
    spec: &SetRegistrySpec,
    undo_log: &mut RegistryUndoLog,
    changed_paths: &mut Vec<String>,
  ) -> NativeWindowsOutcome {
    let root = RegKey::predef(hive_to_hkey(spec.hive));
    let (key, disp) = match root.create_subkey_with_flags(&spec.subkey, KEY_READ | KEY_WRITE) {
      Ok(pair) => pair,
      Err(e) if is_access_denied(&e) => return NativeWindowsOutcome::AccessDenied,
      Err(e) => {
        return NativeWindowsOutcome::Err(format!(
          "SET_REGISTRY cannot open/create '{}\\{}': {e}",
          spec.hive.short_name(),
          spec.subkey
        ));
      }
    };

    let created_new_key = disp == REG_CREATED_NEW_KEY;
    let previous = key.get_raw_value(&spec.value_name).ok();
    let effective_kind = spec.kind.unwrap_or_else(|| match &previous {
      Some(prev) if prev.vtype == RegType::REG_DWORD && spec.data.parse::<u32>().is_ok() => {
        RegistryValueKind::Dword
      }
      Some(prev) if prev.vtype == RegType::REG_QWORD && spec.data.parse::<u64>().is_ok() => {
        RegistryValueKind::Qword
      }
      _ => RegistryValueKind::Sz,
    });

    let write_res = match effective_kind {
      RegistryValueKind::Sz => key.set_value(&spec.value_name, &spec.data),
      RegistryValueKind::ExpandSz => {
        let mut wide: Vec<u16> = spec.data.encode_utf16().collect();
        wide.push(0);
        let bytes: Vec<u8> = wide.into_iter().flat_map(u16::to_le_bytes).collect();
        key.set_raw_value(
          &spec.value_name,
          &RegValue {
            bytes,
            vtype: RegType::REG_EXPAND_SZ,
          },
        )
      }
      RegistryValueKind::Dword => match spec.data.parse::<u32>() {
        Ok(num) => key.set_value(&spec.value_name, &num),
        Err(_) => {
          return NativeWindowsOutcome::Err(format!(
            "invalid REG_DWORD value '{}' for '{}'",
            spec.data, spec.value_name
          ));
        }
      },
      RegistryValueKind::Qword => match spec.data.parse::<u64>() {
        Ok(num) => key.set_value(&spec.value_name, &num),
        Err(_) => {
          return NativeWindowsOutcome::Err(format!(
            "invalid REG_QWORD value '{}' for '{}'",
            spec.data, spec.value_name
          ));
        }
      },
      RegistryValueKind::MultiSz => {
        let parts: Vec<String> = spec.data.split(';').map(str::to_string).collect();
        key.set_value(&spec.value_name, &parts)
      }
    };

    match write_res {
      Ok(()) => {
        let full_id = format!(
          "{}\\{}\\{}",
          spec.hive.short_name(),
          spec.subkey,
          spec.value_name
        );
        undo_log.record_value(
          spec.hive,
          spec.subkey.clone(),
          spec.value_name.clone(),
          previous,
          created_new_key,
        );
        changed_paths.push(format!("registry:{full_id}"));
        NativeWindowsOutcome::Ok(format!("set {full_id}"))
      }
      Err(e) if is_access_denied(&e) => NativeWindowsOutcome::AccessDenied,
      Err(e) => NativeWindowsOutcome::Err(format!("SET_REGISTRY write failed: {e}")),
    }
  }

  /// Helper for `set_registry_native` from raw strings (used by tests).
  #[cfg(test)]
  pub fn set_registry_raw_native(
    raw_path: &str,
    raw_key: &str,
    raw_value: &str,
    undo_log: &mut RegistryUndoLog,
    changed_paths: &mut Vec<String>,
  ) -> NativeWindowsOutcome {
    let spec = match parse_set_registry_spec(raw_path, raw_key, raw_value) {
      Ok(s) => s,
      Err(e) => return NativeWindowsOutcome::Err(e),
    };
    set_registry_native(&spec, undo_log, changed_paths)
  }

  /// Native Windows `DELETE_REGISTRY`: deletes a named value (with rollback capture) or a
  /// childless leaf subkey (capturing all values for rollback). On `AccessDenied` for a named
  /// value, returns `AccessDeniedValue` so caller emits single-value `reg.exe delete /v`; on
  /// `AccessDenied` for a subkey, returns `AccessDenied` and caller fails closed rather than
  /// performing a recursive `reg.exe delete`.
  pub fn delete_registry_native(
    raw_path: &str,
    undo_log: &mut RegistryUndoLog,
    changed_paths: &mut Vec<String>,
  ) -> NativeWindowsOutcome {
    let (hive, subkey) = match validate_registry_operation_policy(raw_path, true, true) {
      Ok(v) => v,
      Err(e) => return NativeWindowsOutcome::Err(e),
    };
    let root = RegKey::predef(hive_to_hkey(hive));

    // 1. Check whether `parent\val_name` is an existing named value (read first so non-elevated
    //    `HKLM` value deletes know it is a value and can fall back to `reg.exe delete /v`).
    if let Some((parent, val_name)) = subkey.rsplit_once('\\') {
      let value_exists = root
        .open_subkey_with_flags(parent, KEY_READ)
        .ok()
        .is_some_and(|pk| pk.get_raw_value(val_name).is_ok());

      if value_exists {
        return match root.open_subkey_with_flags(parent, KEY_READ | KEY_SET_VALUE) {
          Ok(parent_key) => {
            let prev = parent_key.get_raw_value(val_name).ok();
            match parent_key.delete_value(val_name) {
              Ok(()) => {
                undo_log.record_value(hive, parent.to_string(), val_name.to_string(), prev, false);
                changed_paths.push(format!("registry:{raw_path}"));
                NativeWindowsOutcome::Ok(format!("deleted registry value {raw_path}"))
              }
              Err(e) if is_access_denied(&e) => NativeWindowsOutcome::AccessDeniedValue {
                hive,
                parent_subkey: parent.to_string(),
                value_name: val_name.to_string(),
              },
              Err(e) => {
                NativeWindowsOutcome::Err(format!("DELETE_REGISTRY value '{raw_path}' failed: {e}"))
              }
            }
          }
          Err(e) if is_access_denied(&e) => NativeWindowsOutcome::AccessDeniedValue {
            hive,
            parent_subkey: parent.to_string(),
            value_name: val_name.to_string(),
          },
          Err(e) => NativeWindowsOutcome::Err(format!(
            "DELETE_REGISTRY parent key open failed for '{raw_path}': {e}"
          )),
        };
      }
    }

    // 2. Otherwise inspect the target subkey: refuse if it has child subkeys, capture all values
    //    for rollback, and delete non-recursively.
    let saved_values = match root.open_subkey_with_flags(&subkey, KEY_READ) {
      Ok(key) => {
        if key.enum_keys().next().is_some() {
          return NativeWindowsOutcome::Err(format!(
            "refusing recursive DELETE_REGISTRY on non-leaf subkey with child keys: {raw_path}"
          ));
        }
        key.enum_values().flatten().collect::<Vec<_>>()
      }
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
        return NativeWindowsOutcome::Ok(format!("registry path already absent: {raw_path}"));
      }
      Err(e) if is_access_denied(&e) => return NativeWindowsOutcome::AccessDenied,
      Err(e) => return NativeWindowsOutcome::Err(format!("DELETE_REGISTRY open failed: {e}")),
    };

    match root.delete_subkey(&subkey) {
      Ok(()) => {
        undo_log.record_deleted_leaf_key(hive, subkey, saved_values);
        changed_paths.push(format!("registry:{raw_path}"));
        NativeWindowsOutcome::Ok(format!("deleted registry leaf key {raw_path}"))
      }
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
        NativeWindowsOutcome::Ok(format!("registry path already absent: {raw_path}"))
      }
      Err(e) if is_access_denied(&e) => NativeWindowsOutcome::AccessDenied,
      Err(e) => NativeWindowsOutcome::Err(format!("DELETE_REGISTRY key '{raw_path}' failed: {e}")),
    }
  }
}

// ---------------------------------------------------------------------------
// Windows-Only Native SCM Service Control (`windows-service`, Zero `unsafe`)
// ---------------------------------------------------------------------------

#[cfg(windows)]
pub mod windows_scm {
  use super::{NativeWindowsOutcome, is_protected_service};
  use std::time::{Duration, Instant};
  use windows_service::service::{ServiceAccess, ServiceControlAccept, ServiceState};
  use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

  fn is_scm_access_denied(e: &windows_service::Error) -> bool {
    matches!(
      e,
      windows_service::Error::Winapi(io_err)
        if io_err.kind() == std::io::ErrorKind::PermissionDenied
          || io_err.raw_os_error() == Some(5)
    )
  }

  fn is_service_already_stopped(e: &windows_service::Error) -> bool {
    matches!(e, windows_service::Error::Winapi(io_err) if io_err.raw_os_error() == Some(1062))
  }

  fn is_service_cannot_accept_ctrl(e: &windows_service::Error) -> bool {
    matches!(e, windows_service::Error::Winapi(io_err) if io_err.raw_os_error() == Some(1061))
  }

  fn is_invalid_service_control(e: &windows_service::Error) -> bool {
    matches!(e, windows_service::Error::Winapi(io_err) if io_err.raw_os_error() == Some(1052))
  }

  fn is_service_already_running(e: &windows_service::Error) -> bool {
    matches!(e, windows_service::Error::Winapi(io_err) if io_err.raw_os_error() == Some(1056))
  }

  fn poll_until_state(
    service: &windows_service::service::Service,
    desired: ServiceState,
    timeout: Duration,
  ) -> Result<ServiceState, String> {
    let deadline = Instant::now() + timeout;
    loop {
      let status = service
        .query_status()
        .map_err(|e| format!("failed to query service status: {e}"))?;
      if status.current_state == desired {
        return Ok(desired);
      }
      if Instant::now() >= deadline {
        return Err(format!(
          "timed out waiting for service state {desired:?} (current: {:?})",
          status.current_state
        ));
      }
      std::thread::sleep(Duration::from_millis(250));
    }
  }

  /// Native Windows `CHECK_SERVICE`: queries live SCM status without spawning `sc.exe`.
  pub async fn check_service_native(name: &str) -> NativeWindowsOutcome {
    let svc_name = name.to_string();
    match tokio::task::spawn_blocking(move || {
      let mgr = match ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) {
        Ok(m) => m,
        Err(e) if is_scm_access_denied(&e) => return NativeWindowsOutcome::AccessDenied,
        Err(e) => return NativeWindowsOutcome::Err(format!("SCM connect failed: {e}")),
      };
      let svc = match mgr.open_service(&svc_name, ServiceAccess::QUERY_STATUS) {
        Ok(s) => s,
        Err(e) if is_scm_access_denied(&e) => return NativeWindowsOutcome::AccessDenied,
        Err(e) => {
          return NativeWindowsOutcome::Err(format!("failed to open service '{svc_name}': {e}"));
        }
      };
      match svc.query_status() {
        Ok(status) if status.current_state == ServiceState::Running => {
          NativeWindowsOutcome::Ok("running".to_string())
        }
        Ok(status) => NativeWindowsOutcome::Err(format!(
          "service '{svc_name}' is {:?} (not running)",
          status.current_state
        )),
        Err(e) if is_scm_access_denied(&e) => NativeWindowsOutcome::AccessDenied,
        Err(e) => NativeWindowsOutcome::Err(format!("query_status failed for '{svc_name}': {e}")),
      }
    })
    .await
    {
      Ok(outcome) => outcome,
      Err(e) => NativeWindowsOutcome::Err(format!("SCM check task failed: {e}")),
    }
  }

  /// Native Windows `START_SERVICE`: starts service via SCM and polls until `Running`.
  pub async fn start_service_native(name: &str, timeout: Duration) -> NativeWindowsOutcome {
    let svc_name = name.to_string();
    match tokio::task::spawn_blocking(move || {
      let mgr = match ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) {
        Ok(m) => m,
        Err(e) if is_scm_access_denied(&e) => return NativeWindowsOutcome::AccessDenied,
        Err(e) => return NativeWindowsOutcome::Err(format!("SCM connect failed: {e}")),
      };
      // Read-only preflight: if the service is already Running (e.g. WinDefend
      // under Windows 11 Tamper Protection / PPL or an unelevated desktop run),
      // return Ok immediately without triggering an unnecessary UAC prompt.
      if let Ok(ro_svc) = mgr.open_service(&svc_name, ServiceAccess::QUERY_STATUS)
        && let Ok(st) = ro_svc.query_status()
        && st.current_state == ServiceState::Running
      {
        return NativeWindowsOutcome::Ok(format!("service '{svc_name}' already running"));
      }
      let svc = match mgr.open_service(
        &svc_name,
        ServiceAccess::START | ServiceAccess::QUERY_STATUS,
      ) {
        Ok(s) => s,
        Err(e) if is_scm_access_denied(&e) => return NativeWindowsOutcome::AccessDenied,
        Err(e) => {
          return NativeWindowsOutcome::Err(format!("failed to open service '{svc_name}': {e}"));
        }
      };
      if let Ok(st) = svc.query_status() {
        if st.current_state == ServiceState::Running {
          return NativeWindowsOutcome::Ok(format!("service '{svc_name}' already running"));
        }
        if st.current_state == ServiceState::StartPending {
          return match poll_until_state(&svc, ServiceState::Running, timeout) {
            Ok(_) => NativeWindowsOutcome::Ok(format!("started service '{svc_name}'")),
            Err(e) => NativeWindowsOutcome::Err(format!("service '{svc_name}' start: {e}")),
          };
        }
      }
      if let Err(e) = svc.start(&[] as &[&str]) {
        if is_scm_access_denied(&e) {
          return NativeWindowsOutcome::AccessDenied;
        }
        if !is_service_already_running(&e) {
          return NativeWindowsOutcome::Err(format!("failed to start service '{svc_name}': {e}"));
        }
      }
      match poll_until_state(&svc, ServiceState::Running, timeout) {
        Ok(_) => NativeWindowsOutcome::Ok(format!("started service '{svc_name}'")),
        Err(e) => NativeWindowsOutcome::Err(format!("service '{svc_name}' start: {e}")),
      }
    })
    .await
    {
      Ok(outcome) => outcome,
      Err(e) => NativeWindowsOutcome::Err(format!("SCM start task failed: {e}")),
    }
  }

  /// Native Windows `STOP_SERVICE`: guards critical services, stops via SCM, and polls until `Stopped`.
  pub async fn stop_service_native(name: &str, timeout: Duration) -> NativeWindowsOutcome {
    if is_protected_service(name) {
      return NativeWindowsOutcome::Err(format!(
        "refusing to stop protected system service '{name}'"
      ));
    }
    let svc_name = name.to_string();
    match tokio::task::spawn_blocking(move || {
      let mgr = match ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) {
        Ok(m) => m,
        Err(e) if is_scm_access_denied(&e) => return NativeWindowsOutcome::AccessDenied,
        Err(e) => return NativeWindowsOutcome::Err(format!("SCM connect failed: {e}")),
      };
      // Preflight read-only status query (allowed for standard desktop users):
      // avoids pointless UAC prompts on already-stopped services AND on Windows
      // non-stoppable protected services such as `Dnscache` (whose control mask
      // omits `SERVICE_ACCEPT_STOP` and returns ERROR_INVALID_SERVICE_CONTROL 1052
      // even when elevated).
      if let Ok(ro_svc) = mgr.open_service(&svc_name, ServiceAccess::QUERY_STATUS)
        && let Ok(st) = ro_svc.query_status()
      {
        if st.current_state == ServiceState::Stopped {
          return NativeWindowsOutcome::Ok(format!("service '{svc_name}' already stopped"));
        }
        if st.current_state == ServiceState::Running
          && !st.controls_accepted.contains(ServiceControlAccept::STOP)
        {
          return NativeWindowsOutcome::Err(format!(
            "service '{svc_name}' does not accept STOP control on Windows (non-stoppable protected service)"
          ));
        }
      }
      let svc = match mgr.open_service(&svc_name, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)
      {
        Ok(s) => s,
        Err(e) if is_scm_access_denied(&e) => return NativeWindowsOutcome::AccessDenied,
        Err(e) => {
          return NativeWindowsOutcome::Err(format!("failed to open service '{svc_name}': {e}"));
        }
      };
      if let Ok(st) = svc.query_status() {
        if st.current_state == ServiceState::Stopped {
          return NativeWindowsOutcome::Ok(format!("service '{svc_name}' already stopped"));
        }
        if st.current_state == ServiceState::Running
          && !st.controls_accepted.contains(ServiceControlAccept::STOP)
        {
          return NativeWindowsOutcome::Err(format!(
            "service '{svc_name}' does not accept STOP control on Windows (non-stoppable protected service)"
          ));
        }
        if st.current_state == ServiceState::StopPending {
          return match poll_until_state(&svc, ServiceState::Stopped, timeout) {
            Ok(_) => NativeWindowsOutcome::Ok(format!("stopped service '{svc_name}'")),
            Err(e) => NativeWindowsOutcome::Err(format!("service '{svc_name}' stop: {e}")),
          };
        }
      }
      if let Err(e) = svc.stop() {
        if is_scm_access_denied(&e) {
          return NativeWindowsOutcome::AccessDenied;
        }
        if is_invalid_service_control(&e) {
          return NativeWindowsOutcome::Err(format!(
            "service '{svc_name}' does not accept STOP control on Windows: {e}"
          ));
        }
        if !is_service_already_stopped(&e) && !is_service_cannot_accept_ctrl(&e) {
          return NativeWindowsOutcome::Err(format!("failed to stop service '{svc_name}': {e}"));
        }
      }
      match poll_until_state(&svc, ServiceState::Stopped, timeout) {
        Ok(_) => NativeWindowsOutcome::Ok(format!("stopped service '{svc_name}'")),
        Err(e) => NativeWindowsOutcome::Err(format!("service '{svc_name}' stop: {e}")),
      }
    })
    .await
    {
      Ok(outcome) => outcome,
      Err(e) => NativeWindowsOutcome::Err(format!("SCM stop task failed: {e}")),
    }
  }

  /// Native Windows `RESTART_SERVICE`: stops (tolerating already-stopped), polls `Stopped`, starts, polls `Running`.
  pub async fn restart_service_native(name: &str, timeout: Duration) -> NativeWindowsOutcome {
    if is_protected_service(name) {
      return NativeWindowsOutcome::Err(format!(
        "refusing to restart protected system service '{name}'"
      ));
    }
    match stop_service_native(name, timeout).await {
      NativeWindowsOutcome::Ok(_) => {}
      NativeWindowsOutcome::AccessDenied => return NativeWindowsOutcome::AccessDenied,
      NativeWindowsOutcome::AccessDeniedValue { .. } => return NativeWindowsOutcome::AccessDenied,
      NativeWindowsOutcome::Err(e) => return NativeWindowsOutcome::Err(e),
    }
    start_service_native(name, timeout).await
  }
}

// ---------------------------------------------------------------------------
// Unit Tests (Cross-Platform Security Invariants + Live Windows HKCU CRUD)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn process_name_validation_allows_macos_apps_and_blocks_injection() {
    assert!(validate_process_name("Google Chrome").is_ok());
    assert!(validate_process_name("chrome.exe").is_ok());
    assert!(validate_process_name("node-helper_1").is_ok());
    assert!(validate_process_name("").is_err());
    assert!(validate_process_name("-9").is_err());
    assert!(validate_process_name("chrome; rm -rf /").is_err());
    assert!(validate_process_name("../evil").is_err());
    assert!(validate_process_name("foo/bar").is_err());
  }

  #[tokio::test]
  async fn protected_processes_and_services_are_blocked() {
    for proc_name in [
      "lsass.exe",
      "LSASS",
      "csrss.exe",
      "wininit.exe",
      "MsMpEng.exe",
      "WindowServer",
      "launchd",
      "kernel_task",
      "justfixit-agent",
      "justfixit-agent.exe",
      "justfixit-deskt",
    ] {
      assert!(
        is_protected_process(proc_name),
        "expected {proc_name} to be protected"
      );
      assert!(kill_process_native(proc_name).await.is_err());
      assert!(stop_process_native(proc_name).await.is_err());
    }
    assert!(!is_protected_process("chrome.exe"));
    assert!(!is_protected_process("Google Chrome"));

    for svc in [
      "RpcSs",
      "eventlog",
      "mpssvc",
      "JustFixItAgent",
      "sshd",
      "ufw",
      "firewalld.service",
      "auditd",
      "sshd@1.service",
      "justfixit-helper",
    ] {
      assert!(is_protected_service(svc), "expected {svc} to be protected");
      assert!(is_protected_disable_service(svc));
    }
    // Defender services may be stopped/restarted for repair, but NEVER disabled.
    assert!(!is_protected_service("WinDefend"));
    assert!(is_protected_disable_service("WinDefend"));
    assert!(is_protected_disable_service("WdNisSvc"));
    assert!(!is_protected_disable_service("Spooler"));
    assert!(!is_protected_disable_service("SysMain"));
  }

  #[test]
  fn unix_octal_mode_and_windows_acl_grant_block_dangerous_modes() {
    assert_eq!(parse_safe_unix_mode("644").unwrap(), 0o644);
    assert_eq!(parse_safe_unix_mode("0755").unwrap(), 0o755);
    assert_eq!(parse_safe_unix_mode("0600").unwrap(), 0o600);
    assert!(parse_safe_unix_mode("4755").is_err());
    assert!(parse_safe_unix_mode("2755").is_err());
    assert!(parse_safe_unix_mode("1777").is_err());
    assert!(parse_safe_unix_mode("6755").is_err());
    assert!(parse_safe_unix_mode("0899").is_err());
    assert!(parse_safe_unix_mode("u+s").is_err());
    assert!(parse_safe_unix_mode("77").is_err());

    assert!(validate_windows_acl_grant("Users:RX").is_ok());
    assert!(validate_windows_acl_grant(r"BUILTIN\Users:(OI)(CI)RX").is_ok());
    assert!(validate_windows_acl_grant("Everyone:R").is_ok());
    for bad_acl in [
      "Everyone:F",
      "Everyone:(CI)(OI)F",
      "Everyone:(OI)F",
      "Everyone:(F,M)",
      "Everyone:M",
      "Everyone:W",
      "Everyone:(GA)",
      "Everyone:(WDAC,WO)",
      "S-1-1-0:F",
      "*S-1-1-0:(F)",
      "Users:F",
      r"BUILTIN\Users:F",
      "*S-1-5-32-545:F",
      "*S-1-5-11:F",
      "Authenticated Users:M",
      "/grant",
      "Users",
    ] {
      assert!(
        validate_windows_acl_grant(bad_acl).is_err(),
        "expected Windows ACL rejection for {bad_acl}"
      );
    }

    for bad_path in [
      "/etc/hosts",
      "/./etc/hosts",
      "/./private/etc/hosts",
      "/private//etc/hosts",
      "/./Library/Preferences/foo.plist",
      "/./var/db/foo",
      r"C:\.\Program Files (x86)\App\foo.dll",
      r"C:\Windows\.\System32\cmd.exe",
    ] {
      assert!(
        is_system_permission_denied_path(bad_path),
        "expected system permission denial for {bad_path}"
      );
    }
    assert!(!is_system_permission_denied_path("/tmp/safe.txt"));
    assert!(!is_system_permission_denied_path(r"C:\Temp\safe.txt"));
  }

  #[test]
  fn registry_policy_blocks_sensitive_controlset_services_bootexecute_and_av_disable() {
    // Sensitive reads/writes blocked (including ControlSet001 alias and any-SID Protected Storage)
    assert!(validate_registry_operation_policy(r"HKLM\SAM\SAM\Domains", false, false).is_err());
    assert!(validate_registry_operation_policy(r"HKLM\SECURITY\Policy", false, false).is_err());
    assert!(
      validate_registry_operation_policy(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Secrets",
        false,
        false
      )
      .is_err()
    );
    assert!(
      validate_registry_operation_policy(
        r"HKLM\SYSTEM\ControlSet001\Control\Lsa\Secrets",
        false,
        false
      )
      .is_err()
    );
    assert!(
      validate_registry_operation_policy(
        r"HKU\S-1-5-21-1001\Software\Microsoft\Protected Storage System Provider",
        false,
        false
      )
      .is_err()
    );
    assert!(validate_registry_operation_policy(r"HKCU\Credentials", false, false).is_err());
    assert!(validate_registry_operation_policy(r"HKCU\Vault", false, false).is_err());

    // Protected mutations blocked (ControlSet002, Services, BootExecute 3-arg, WOW6432Node, AV-disable)
    assert!(
      validate_registry_operation_policy(
        r"HKLM\SYSTEM\ControlSet002\Control\SafeBoot",
        true,
        false
      )
      .is_err()
    );
    assert!(
      parse_set_registry_spec(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager",
        "BootExecute",
        "evil"
      )
      .is_err()
    );
    assert!(
      parse_set_registry_spec(
        r"HKLM\SYSTEM\CurrentControlSet\Services\JustFixItAgent",
        "ImagePath",
        r"C:\evil.exe"
      )
      .is_err()
    );
    assert!(
      parse_set_registry_spec(
        r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "Shell",
        "evil.exe"
      )
      .is_err()
    );
    assert!(
      parse_set_registry_spec(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender",
        "DisableAntiSpyware",
        "1"
      )
      .is_err()
    );
    // UAC disablement & Defender exclusions blocked
    assert!(
      parse_set_registry_spec(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "EnableLUA",
        "0"
      )
      .is_err()
    );
    assert!(
      parse_set_registry_spec(
        r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths",
        r"C:\evil",
        "0"
      )
      .is_err()
    );
    // Re-enabling Defender (`DisableAntiSpyware = 0`) MUST remain allowed.
    assert!(
      parse_set_registry_spec(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\DisableAntiSpyware",
        "REG_DWORD",
        "0"
      )
      .is_ok()
    );
    // PrefetchParameters under Session Manager (slow-boot.optimize) MUST remain allowed.
    assert!(
      parse_set_registry_spec(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters\EnablePrefetcher",
        "REG_DWORD",
        "3"
      )
      .is_ok()
    );
    // Shallow deletes blocked
    assert!(validate_registry_operation_policy(r"HKCU\Software", true, true).is_err());
    assert!(validate_registry_operation_policy(r"HKLM\SOFTWARE\Microsoft", true, true).is_err());
  }

  #[test]
  fn parse_set_registry_spec_and_uac_fallback_command_preserve_types() {
    let std_spec =
      parse_set_registry_spec(r"HKCU\Software\JustFixIt\Test", "Enabled", "1").unwrap();
    assert_eq!(std_spec.hive, RegistryHive::Hkcu);
    assert_eq!(std_spec.subkey, r"Software\JustFixIt\Test");
    assert_eq!(std_spec.value_name, "Enabled");
    assert_eq!(std_spec.kind, None);

    let typed_spec = parse_set_registry_spec(
      r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\VerboseStatus",
      "REG_DWORD",
      "1",
    )
    .unwrap();
    assert_eq!(typed_spec.hive, RegistryHive::Hklm);
    assert_eq!(
      typed_spec.subkey,
      r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    );
    assert_eq!(typed_spec.value_name, "VerboseStatus");
    assert_eq!(typed_spec.kind, Some(RegistryValueKind::Dword));

    let cmd = build_windows_reg_add_command(&typed_spec);
    assert_eq!(cmd.executable, "reg.exe");
    assert!(cmd.requires_admin);
    assert_eq!(
      cmd.args,
      vec![
        "add",
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "/v",
        "VerboseStatus",
        "/t",
        "REG_DWORD",
        "/d",
        "1",
        "/f",
      ]
    );

    // REG_MULTI_SZ UAC fallback uses `\0` (no `;` metacharacter) so command_whitelist passes.
    let multi_spec = parse_set_registry_spec(
      r"HKCU\Software\JustFixIt\Test\Items",
      "REG_MULTI_SZ",
      "alpha;beta",
    )
    .unwrap();
    let multi_cmd = build_windows_reg_add_command(&multi_spec);
    assert!(!multi_cmd.args.iter().any(|a| a.contains(';')));
    assert!(multi_cmd.args.contains(&r"alpha\0beta".to_string()));
    #[cfg(windows)]
    assert!(command_whitelist::is_command_safe(&multi_cmd.executable, &multi_cmd.args).is_ok());
  }

  #[test]
  fn resolve_disk_probe_path_blocks_tilde_escapes_unc_ads_and_checks_mount_boundaries() {
    let denied = DeniedPathsConfig::default();
    assert_eq!(
      resolve_disk_probe_path(Some("c:"), &denied).unwrap(),
      PathBuf::from("C:\\")
    );
    assert_eq!(
      resolve_disk_probe_path(Some("D:/"), &denied).unwrap(),
      PathBuf::from("D:\\")
    );
    assert!(resolve_disk_probe_path(Some("%TEMP%"), &denied).is_ok());
    assert!(resolve_disk_probe_path(Some("~//etc/shadow"), &denied).is_err());
    assert!(resolve_disk_probe_path(Some(r"\\.\PhysicalDrive0"), &denied).is_err());
    assert!(resolve_disk_probe_path(Some(r"\\server\share"), &denied).is_err());
    assert!(resolve_disk_probe_path(Some(r"C:\Temp\a:ads"), &denied).is_err());
    assert!(resolve_disk_probe_path(Some("/tmp/../etc"), &denied).is_err());
    assert!(resolve_disk_probe_path(Some("~/.ssh/id_rsa"), &denied).is_err());
    assert!(resolve_disk_probe_path(Some("relative/path"), &denied).is_err());

    assert!(windows_mount_matches(r"c:\mnt\sub", r"c:\mnt"));
    assert!(windows_mount_matches(r"c:\mnt", r"c:\mnt"));
    assert!(windows_mount_matches(r"c:\foo", r"c:\"));
    assert!(!windows_mount_matches(r"c:\mnt2\sub", r"c:\mnt"));
  }

  #[tokio::test]
  async fn check_port_detects_live_localhost_listener_and_closed_port() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let res = check_port_native(port, Duration::from_secs(2)).await;
    assert!(res.is_ok(), "expected open port {port}: {res:?}");
    drop(listener);
    assert!(check_port_native(0, Duration::from_secs(1)).await.is_err());
  }

  #[tokio::test]
  async fn check_disk_succeeds_for_default_volume() {
    let denied = DeniedPathsConfig::default();
    let out = check_disk_native(None, Some(0), &denied)
      .await
      .expect("default volume disk check must succeed");
    assert!(out.contains("GB free on"));
  }

  #[tokio::test]
  async fn wait_for_nonexistent_process_returns_immediately() {
    let out = wait_for_process_native("justfixit_definitely_not_running_99999", Some(2))
      .await
      .expect("non-running process must return immediately");
    assert!(out.contains("not running"));
  }

  #[cfg(unix)]
  #[test]
  fn check_and_set_permissions_unix_native_roundtrip_file_dir_and_blocks_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("perm-test.txt");
    let sub = dir.path().join("subdir");
    let link = dir.path().join("link.txt");
    std::fs::write(&file, "hello").unwrap();
    std::fs::create_dir(&sub).unwrap();
    std::os::unix::fs::symlink(&file, &link).unwrap();

    let set_msg = set_permissions_unix_native(&file, "0600").unwrap();
    assert!(set_msg.contains("0600"));
    assert_eq!(check_permission_native(&file).unwrap(), "0600");

    let _ = set_permissions_unix_native(&sub, "0700").unwrap();
    assert_eq!(check_permission_native(&sub).unwrap(), "0700");

    assert!(set_permissions_unix_native(&link, "0644").is_err());
    assert!(check_permission_native(&link).is_err());
  }

  #[cfg(windows)]
  #[test]
  fn windows_native_registry_crud_and_rollback_under_hkcu() {
    let subkey = format!(
      r"HKCU\Software\JustFixIt\NativeOpsTest_{}",
      uuid::Uuid::new_v4()
    );
    let mut undo = RegistryUndoLog::new();
    let mut changed = Vec::new();

    match windows_reg::set_registry_raw_native(
      &format!(r"{subkey}\Counter"),
      "REG_DWORD",
      "42",
      &mut undo,
      &mut changed,
    ) {
      NativeWindowsOutcome::Ok(msg) => assert!(msg.contains("Counter")),
      other => panic!("expected Ok, got {other:?}"),
    }

    match windows_reg::check_registry_native(&format!(r"{subkey}\Counter")) {
      NativeWindowsOutcome::Ok(_) => {}
      other => panic!("expected key/value exists, got {other:?}"),
    }
    match windows_reg::read_registry_native(&format!(r"{subkey}\Counter")) {
      NativeWindowsOutcome::Ok(val) => assert_eq!(val, "42"),
      other => panic!("expected 42, got {other:?}"),
    }

    let mut undo2 = RegistryUndoLog::new();
    match windows_reg::set_registry_raw_native(
      &format!(r"{subkey}\Counter"),
      "REG_DWORD",
      "99",
      &mut undo2,
      &mut changed,
    ) {
      NativeWindowsOutcome::Ok(_) => {}
      other => panic!("expected overwrite Ok, got {other:?}"),
    }
    undo2.rollback_all().expect("rollback must restore 42");
    match windows_reg::read_registry_native(&format!(r"{subkey}\Counter")) {
      NativeWindowsOutcome::Ok(val) => assert_eq!(val, "42"),
      other => panic!("expected restored 42, got {other:?}"),
    }

    // Delete leaf subkey and verify rollback recreates key + restores Counter=42!
    let mut undo3 = RegistryUndoLog::new();
    match windows_reg::delete_registry_native(&subkey, &mut undo3, &mut changed) {
      NativeWindowsOutcome::Ok(_) => {}
      other => panic!("expected leaf delete Ok, got {other:?}"),
    }
    undo3
      .rollback_all()
      .expect("rollback must recreate deleted leaf key and values");
    match windows_reg::read_registry_native(&format!(r"{subkey}\Counter")) {
      NativeWindowsOutcome::Ok(val) => assert_eq!(val, "42"),
      other => panic!("expected restored 42 after leaf-key rollback, got {other:?}"),
    }

    // Final cleanup via original undo (deletes value + newly created key)
    undo.rollback_all().expect("cleanup rollback");
  }

  #[test]
  fn hex_roundtrip_and_persisted_registry_undo_policy_validation() {
    let sample = [0x00u8, 0x01, 0x2a, 0xff];
    let encoded = encode_hex(&sample);
    assert_eq!(encoded, "00012aff");
    assert_eq!(decode_hex(&encoded).unwrap(), sample);
    assert!(decode_hex("abc").is_err());
    assert!(decode_hex("zzzz").is_err());

    // Safe HKCU test entry passes validation + JSON serde round-trip
    let safe_entry = PersistedRegistryUndoEntry::ValueMutation {
      hive: "HKCU".into(),
      subkey: r"Software\JustFixItTest\Run1".into(),
      value_name: "Counter".into(),
      previous_type: Some(4),
      previous_bytes_hex: Some(encode_hex(&42u32.to_le_bytes())),
      created_new_key: true,
    };
    assert!(validate_persisted_registry_undo_entry(&safe_entry).is_ok());
    let json = serde_json::to_string(&safe_entry).unwrap();
    let decoded: PersistedRegistryUndoEntry = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, safe_entry);

    // Value-level UAC bypass (EnableLUA) MUST be rejected
    let uac_entry = PersistedRegistryUndoEntry::ValueMutation {
      hive: "HKLM".into(),
      subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System".into(),
      value_name: "EnableLUA".into(),
      previous_type: Some(4),
      previous_bytes_hex: Some(encode_hex(&0u32.to_le_bytes())),
      created_new_key: false,
    };
    assert!(validate_persisted_registry_undo_entry(&uac_entry).is_err());

    // Shallow created_new_key deletion (depth < 3) MUST be rejected
    let shallow_entry = PersistedRegistryUndoEntry::ValueMutation {
      hive: "HKCU".into(),
      subkey: r"Software\Shallow".into(),
      value_name: "Foo".into(),
      previous_type: None,
      previous_bytes_hex: None,
      created_new_key: true,
    };
    assert!(validate_persisted_registry_undo_entry(&shallow_entry).is_err());

    // Tampered Defender DisableAntiSpyware = 1 MUST be rejected, while = 0 is allowed
    let av_disable = PersistedRegistryUndoEntry::ValueMutation {
      hive: "HKLM".into(),
      subkey: r"SOFTWARE\Policies\Microsoft\Windows Defender".into(),
      value_name: "DisableAntiSpyware".into(),
      previous_type: Some(4),
      previous_bytes_hex: Some(encode_hex(&1u32.to_le_bytes())),
      created_new_key: false,
    };
    assert!(validate_persisted_registry_undo_entry(&av_disable).is_err());

    let av_reenable = PersistedRegistryUndoEntry::ValueMutation {
      hive: "HKLM".into(),
      subkey: r"SOFTWARE\Policies\Microsoft\Windows Defender".into(),
      value_name: "DisableAntiSpyware".into(),
      previous_type: Some(4),
      previous_bytes_hex: Some(encode_hex(&0u32.to_le_bytes())),
      created_new_key: false,
    };
    assert!(validate_persisted_registry_undo_entry(&av_reenable).is_ok());
  }
}
