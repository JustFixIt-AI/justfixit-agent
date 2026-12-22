//! macOS platform command translation.
//!
//! Translates JFX operations into macOS-native commands (launchctl, brew, etc.).

use super::{
  JfxOperation, PlatformCommand, PlatformTranslator, TranslateError, escape_regex_key,
  escape_sed_replacement, is_critical_process, is_critical_service, is_forbidden_systemd_target,
  validate_adapter_name, validate_browser_name, validate_config_key, validate_config_value,
  validate_dns_server, validate_hostname_or_ip, validate_identifier, validate_path_arg,
  validate_read_content_path_arg, validate_readonly_path_arg, validate_system_tool,
  validate_system_tool_invocation,
};

/// Determine whether a macOS `RUN_SYSTEM_TOOL` invocation requires root
/// privileges.
///
/// Keeping per-user (`defaults` on user domains) and strictly read-only
/// inspection tools (`sw_vers`, `system_profiler`, `fdesetup status`,
/// `socketfilterfw --get*`, `diskutil info`/`list`/`verifyVolume`, `mdutil -s`,
/// `pmset -g`, `networksetup -list*`/`-get*`, query-only `sntp`, read-only
/// `nvram`/`tmutil`) unelevated prevents `defaults write` from mutating
/// `/var/root/Library/Preferences/` instead of the logged-in user's preferences
/// and avoids spurious admin prompts on report-only audits.
fn macos_system_tool_requires_admin(canonical: &str, args: &[String]) -> bool {
  match canonical {
    "sw_vers" | "system_profiler" | "uname" | "lsblk" => false,
    "fdesetup" => !args
      .first()
      .is_some_and(|s| matches!(s.to_ascii_lowercase().as_str(), "status" | "isactive")),
    "defaults" => args.iter().any(|a| a.starts_with("/Library")),
    "socketfilterfw" => args
      .iter()
      .any(|a| a.to_ascii_lowercase().starts_with("--set")),
    "sntp" => args
      .iter()
      .any(|a| matches!(a.to_ascii_lowercase().as_str(), "-s" | "-ss")),
    "diskutil" => args.first().is_some_and(|s| {
      matches!(
        s.to_ascii_lowercase().as_str(),
        "repairvolume" | "repairdisk" | "erasedisk" | "erasevolume"
      )
    }),
    "mdutil" => args
      .iter()
      .any(|a| a.starts_with('-') && !a.eq_ignore_ascii_case("-s")),
    "pmset" => args
      .iter()
      .any(|a| matches!(a.as_str(), "-a" | "-b" | "-c" | "-u" | "restoredefaults")),
    "networksetup" => args.iter().any(|a| {
      let lower = a.to_ascii_lowercase();
      lower.starts_with("-set")
        || matches!(
          lower.as_str(),
          "-createnetworkservice"
            | "-removenetworkservice"
            | "-removepreferredwirelessnetwork"
            | "-createlocation"
            | "-deletelocation"
            | "-switchtolocation"
        )
    }),
    "softwareupdate" => args.iter().any(|a| {
      matches!(
        a.as_str(),
        "--install" | "--install-rosetta" | "--background-critical"
      ) || (a.starts_with('-') && !a.starts_with("--") && a.chars().skip(1).any(|c| c == 'i'))
    }),
    "tmutil" => args.first().is_some_and(|s| {
      !matches!(
        s.to_ascii_lowercase().as_str(),
        "status" | "listlocalsnapshots"
      )
    }),
    "nvram" => !args
      .iter()
      .all(|a| matches!(a.as_str(), "-p" | "-x" | "-xp" | "-px")),
    _ => true,
  }
}

/// macOS platform translator.
#[derive(Debug)]
pub struct MacosTranslator;

impl PlatformTranslator for MacosTranslator {
  fn platform_name(&self) -> &'static str {
    "macos"
  }

  #[allow(clippy::too_many_lines)]
  fn translate(&self, op: &JfxOperation) -> Result<PlatformCommand, TranslateError> {
    match op {
      // ── Services ──
      JfxOperation::RestartService { name } => {
        let name_str =
          crate::policy::validate_service_operand(name).map_err(TranslateError::InvalidArgument)?;
        if is_forbidden_systemd_target(&name_str) || is_critical_service(&name_str) {
          return Err(TranslateError::InvalidArgument(format!(
            "RESTART_SERVICE on critical service '{name}' is forbidden"
          )));
        }
        Ok(PlatformCommand {
          executable: "launchctl".into(),
          args: vec![
            "kickstart".into(),
            "-k".into(),
            format!("system/{name_str}"),
          ],
          requires_admin: true,
          description: format!("Restart service {name}"),
        })
      }
      JfxOperation::StartService { name } => {
        let name_str =
          crate::policy::validate_service_operand(name).map_err(TranslateError::InvalidArgument)?;
        if is_forbidden_systemd_target(&name_str) {
          return Err(TranslateError::InvalidArgument(format!(
            "START_SERVICE on forbidden unit/target '{name}' is forbidden"
          )));
        }
        Ok(PlatformCommand {
          executable: "launchctl".into(),
          args: vec!["start".into(), name_str],
          requires_admin: true,
          description: format!("Start service {name}"),
        })
      }
      JfxOperation::StopService { name } => {
        let name_str =
          crate::policy::validate_service_operand(name).map_err(TranslateError::InvalidArgument)?;
        if is_forbidden_systemd_target(&name_str) || is_critical_service(&name_str) {
          return Err(TranslateError::InvalidArgument(format!(
            "STOP_SERVICE on critical service '{name}' is forbidden"
          )));
        }
        Ok(PlatformCommand {
          executable: "launchctl".into(),
          args: vec!["stop".into(), name_str],
          requires_admin: true,
          description: format!("Stop service {name}"),
        })
      }
      JfxOperation::EnableService { name } => {
        let name_str =
          crate::policy::validate_service_operand(name).map_err(TranslateError::InvalidArgument)?;
        if is_forbidden_systemd_target(&name_str) {
          return Err(TranslateError::InvalidArgument(format!(
            "ENABLE_SERVICE on forbidden unit/target '{name}' is forbidden"
          )));
        }
        Ok(PlatformCommand {
          executable: "launchctl".into(),
          args: vec!["enable".into(), format!("system/{name_str}")],
          requires_admin: true,
          description: format!("Enable service {name}"),
        })
      }
      JfxOperation::DisableService { name } => {
        let name_str =
          crate::policy::validate_service_operand(name).map_err(TranslateError::InvalidArgument)?;
        if is_forbidden_systemd_target(&name_str) || is_critical_service(&name_str) {
          return Err(TranslateError::InvalidArgument(format!(
            "DISABLE_SERVICE on critical service '{name}' is forbidden"
          )));
        }
        Ok(PlatformCommand {
          executable: "launchctl".into(),
          args: vec!["disable".into(), format!("system/{name_str}")],
          requires_admin: true,
          description: format!("Disable service {name}"),
        })
      }

      // ── Process ──
      JfxOperation::KillProcess { name } => {
        let proc_name =
          crate::policy::validate_process_name(name).map_err(TranslateError::InvalidArgument)?;
        if is_critical_process(&proc_name) {
          return Err(TranslateError::InvalidArgument(format!(
            "KILL_PROCESS on critical process '{name}' is forbidden"
          )));
        }
        Ok(PlatformCommand {
          executable: "killall".into(),
          args: vec!["--".into(), proc_name],
          requires_admin: false,
          description: format!("Kill process {name}"),
        })
      }
      JfxOperation::WaitForProcess { name, timeout_secs } => {
        let proc_name =
          crate::policy::validate_process_name(name).map_err(TranslateError::InvalidArgument)?;
        let timeout = timeout_secs.unwrap_or(60);
        Ok(PlatformCommand {
          executable: "pgrep".into(),
          args: vec!["-x".into(), "--".into(), proc_name.replace('.', "\\.")],
          requires_admin: false,
          description: format!("Wait for process {name} (timeout {timeout}s)"),
        })
      }
      JfxOperation::StopProcess { name } => {
        let proc_name =
          crate::policy::validate_process_name(name).map_err(TranslateError::InvalidArgument)?;
        if is_critical_process(&proc_name) {
          return Err(TranslateError::InvalidArgument(format!(
            "STOP_PROCESS on critical process '{name}' is forbidden"
          )));
        }
        Ok(PlatformCommand {
          executable: "pkill".into(),
          args: vec![
            "-TERM".into(),
            "-x".into(),
            "--".into(),
            proc_name.replace('.', "\\."),
          ],
          requires_admin: false,
          description: format!("Stop process {name}"),
        })
      }

      // ── Files ──
      JfxOperation::DeleteFile { path } => {
        if path.contains('*') || path.contains('?') {
          return Err(TranslateError::InvalidArgument(format!(
            "wildcard characters ('*' or '?') are forbidden in DELETE_FILE path: {path}"
          )));
        }
        let path = validate_path_arg(path)?;
        Ok(PlatformCommand {
          executable: "rm".into(),
          args: vec!["-f".into(), "--".into(), path.into()],
          requires_admin: false,
          description: format!("Delete file {path}"),
        })
      }
      JfxOperation::CopyFile { source, dest } => {
        let source = validate_path_arg(source)?;
        let dest = validate_path_arg(dest)?;
        Ok(PlatformCommand {
          executable: "cp".into(),
          args: vec!["--".into(), source.into(), dest.into()],
          requires_admin: false,
          description: format!("Copy {source} to {dest}"),
        })
      }
      JfxOperation::MoveFile { source, dest } => {
        let source = validate_path_arg(source)?;
        let dest = validate_path_arg(dest)?;
        Ok(PlatformCommand {
          executable: "mv".into(),
          args: vec!["--".into(), source.into(), dest.into()],
          requires_admin: false,
          description: format!("Move {source} to {dest}"),
        })
      }
      JfxOperation::CreateDirectory { path } => {
        let path = validate_path_arg(path)?;
        Ok(PlatformCommand {
          executable: "mkdir".into(),
          args: vec!["-p".into(), "--".into(), path.into()],
          requires_admin: false,
          description: format!("Create directory {path}"),
        })
      }
      JfxOperation::SetPermissions { path, mode } => {
        let path = validate_path_arg(path)?;
        crate::policy::validate_unix_octal_mode(mode).map_err(TranslateError::InvalidArgument)?;
        let clean_mode = mode.trim();
        Ok(PlatformCommand {
          executable: "chmod".into(),
          args: vec![clean_mode.into(), "--".into(), path.into()],
          requires_admin: false,
          description: format!("Set permissions {clean_mode} on {path}"),
        })
      }
      JfxOperation::BackupFile { path, dest } => {
        let path = validate_path_arg(path)?;
        let fallback = format!("{path}.bak");
        let backup = match dest.as_deref() {
          Some(d) => validate_path_arg(d)?,
          None => fallback.as_str(),
        };
        Ok(PlatformCommand {
          executable: "cp".into(),
          args: vec!["--".into(), path.into(), backup.to_string()],
          requires_admin: false,
          description: format!("Backup {path} to {backup}"),
        })
      }
      JfxOperation::RestoreFile { path, dest } => {
        let path = validate_path_arg(path)?;
        let fallback = format!("{path}.bak");
        let source = match dest.as_deref() {
          Some(d) => validate_path_arg(d)?,
          None => fallback.as_str(),
        };
        Ok(PlatformCommand {
          executable: "cp".into(),
          args: vec!["--".into(), source.to_string(), path.into()],
          requires_admin: false,
          description: format!("Restore {path} from {source}"),
        })
      }
      JfxOperation::ModifyConfig { path, key, value } => {
        let path = validate_path_arg(path)?;
        let key = validate_config_key(key)?;
        let value = validate_config_value(value)?;
        let escaped_key = escape_regex_key(key);
        let escaped = escape_sed_replacement(value);
        Ok(PlatformCommand {
          executable: "sed".into(),
          args: vec![
            "-i".into(),
            String::new(),
            "--".into(),
            format!("s|^{escaped_key}=.*|{key}={escaped}|"),
            path.into(),
          ],
          requires_admin: false,
          description: format!("Modify config {path}: {key}={value}"),
        })
      }
      JfxOperation::SetPermission { path, mode } => {
        let path = validate_path_arg(path)?;
        crate::policy::validate_unix_octal_mode(mode).map_err(TranslateError::InvalidArgument)?;
        let clean_mode = mode.trim();
        Ok(PlatformCommand {
          executable: "chmod".into(),
          args: vec![clean_mode.into(), "--".into(), path.into()],
          requires_admin: false,
          description: format!("Set permission {clean_mode} on {path}"),
        })
      }

      // ── Network ──
      JfxOperation::FlushDns => Ok(PlatformCommand {
        executable: "dscacheutil".into(),
        args: vec!["-flushcache".into()],
        requires_admin: true,
        description: "Flush DNS cache".into(),
      }),
      JfxOperation::ResetNetworkAdapter { name } => {
        let name = validate_adapter_name(name)?;
        Ok(PlatformCommand {
          executable: "networksetup".into(),
          args: vec![
            "-setnetworkserviceenabled".into(),
            name.into(),
            "off".into(),
          ],
          requires_admin: true,
          description: format!("Reset network adapter {name}"),
        })
      }
      JfxOperation::SetDnsServer { adapter, server } => {
        let adapter = validate_adapter_name(adapter)?;
        let server = validate_dns_server(server, true)?;
        Ok(PlatformCommand {
          executable: "networksetup".into(),
          args: vec!["-setdnsservers".into(), adapter.into(), server.into()],
          requires_admin: true,
          description: format!("Set DNS server to {server} on {adapter}"),
        })
      }

      // ── Software ──
      JfxOperation::InstallPackage { name, version } => {
        let name =
          crate::policy::validate_package_operand(name).map_err(TranslateError::InvalidArgument)?;
        if let Some(ver) = version.as_deref() {
          crate::policy::validate_package_version_operand(ver)
            .map_err(TranslateError::InvalidArgument)?;
        }
        Ok(PlatformCommand {
          executable: "brew".into(),
          args: vec!["install".into(), "--".into(), name.clone()],
          requires_admin: false,
          description: format!("Install package {name}"),
        })
      }
      JfxOperation::UninstallPackage { name } => {
        let name =
          crate::policy::validate_package_operand(name).map_err(TranslateError::InvalidArgument)?;
        Ok(PlatformCommand {
          executable: "brew".into(),
          args: vec!["uninstall".into(), "--".into(), name.clone()],
          requires_admin: false,
          description: format!("Uninstall package {name}"),
        })
      }
      JfxOperation::UpdatePackage { name, version } => {
        let name =
          crate::policy::validate_package_operand(name).map_err(TranslateError::InvalidArgument)?;
        if let Some(ver) = version.as_deref() {
          crate::policy::validate_package_version_operand(ver)
            .map_err(TranslateError::InvalidArgument)?;
        }
        Ok(PlatformCommand {
          executable: "brew".into(),
          args: vec!["upgrade".into(), "--".into(), name.clone()],
          requires_admin: false,
          description: format!("Update package {name}"),
        })
      }
      JfxOperation::RepairPackage { name } => {
        let name =
          crate::policy::validate_package_operand(name).map_err(TranslateError::InvalidArgument)?;
        Ok(PlatformCommand {
          executable: "brew".into(),
          args: vec!["reinstall".into(), "--".into(), name.clone()],
          requires_admin: false,
          description: format!("Repair package {name}"),
        })
      }

      // ── Cache ──
      JfxOperation::ClearBrowserCache { browser } => {
        let browser = validate_browser_name(browser)?;
        Ok(PlatformCommand {
          executable: "rm".into(),
          args: vec![
            "-rf".into(),
            "--".into(),
            format!("~/Library/Caches/{browser}"),
          ],
          requires_admin: false,
          description: format!("Clear browser cache for {browser}"),
        })
      }
      JfxOperation::ClearTempFiles => Ok(PlatformCommand {
        executable: "rm".into(),
        args: vec!["-rf".into(), "/tmp/*".into()],
        requires_admin: true,
        description: "Clear temp files".into(),
      }),
      JfxOperation::ClearThumbnailCache => Ok(PlatformCommand {
        executable: "rm".into(),
        args: vec![
          "-rf".into(),
          "~/Library/Caches/com.apple.QuickLook.thumbnailcache".into(),
        ],
        requires_admin: false,
        description: "Clear thumbnail cache".into(),
      }),
      JfxOperation::ResetWindowsUpdateCache => Err(TranslateError::UnsupportedOperation(
        "RESET_WINDOWS_UPDATE_CACHE is Windows-only".into(),
      )),
      JfxOperation::ClearPrintQueue => Err(TranslateError::UnsupportedOperation(
        "CLEAR_PRINT_QUEUE is Windows-only".into(),
      )),

      // ── System ──
      JfxOperation::Reboot => Ok(PlatformCommand {
        executable: "shutdown".into(),
        args: vec!["-r".into(), "now".into()],
        requires_admin: true,
        description: "Reboot system".into(),
      }),
      JfxOperation::RunSystemTool { tool, args } => {
        let canonical = validate_system_tool(tool)?;
        validate_system_tool_invocation(canonical, args)?;
        // Apple's Application Firewall CLI lives outside standard `$PATH`.
        let executable = if canonical == "socketfilterfw" {
          "/usr/libexec/ApplicationFirewall/socketfilterfw"
        } else {
          canonical
        };
        let requires_admin = macos_system_tool_requires_admin(canonical, args);
        Ok(PlatformCommand {
          executable: executable.into(),
          args: args.clone(),
          requires_admin,
          description: format!("Run system tool: {canonical}"),
        })
      }

      // ── Diagnostics ──
      JfxOperation::CheckService { name } => {
        let name = validate_identifier(name, "service name")?;
        Ok(PlatformCommand {
          executable: "launchctl".into(),
          args: vec!["list".into(), name.into()],
          requires_admin: false,
          description: format!("Check service {name}"),
        })
      }
      JfxOperation::CheckProcess { name } => {
        let name = validate_identifier(name, "process name")?;
        Ok(PlatformCommand {
          executable: "pgrep".into(),
          args: vec!["-x".into(), name.into()],
          requires_admin: false,
          description: format!("Check process {name}"),
        })
      }
      JfxOperation::CheckFile { path } => {
        let path = validate_readonly_path_arg(path)?;
        Ok(PlatformCommand {
          executable: "test".into(),
          args: vec!["-f".into(), path.into()],
          requires_admin: false,
          description: format!("Check file exists: {path}"),
        })
      }
      JfxOperation::CheckDisk { path, .. } => {
        let target = validate_readonly_path_arg(path.as_deref().unwrap_or("/"))?;
        Ok(PlatformCommand {
          executable: "df".into(),
          args: vec!["-g".into(), target.into()],
          requires_admin: false,
          description: format!("Check disk space for {target}"),
        })
      }
      JfxOperation::CheckNetwork { target } => {
        let host =
          validate_hostname_or_ip(target.as_deref().unwrap_or("8.8.8.8"), "network target")?;
        Ok(PlatformCommand {
          executable: "ping".into(),
          args: vec!["-c".into(), "1".into(), host.into()],
          requires_admin: false,
          description: format!("Check network connectivity to {host}"),
        })
      }
      JfxOperation::CheckDns { domain } => {
        let host =
          validate_hostname_or_ip(domain.as_deref().unwrap_or("google.com"), "DNS domain")?;
        Ok(PlatformCommand {
          executable: "dig".into(),
          args: vec!["+short".into(), host.into()],
          requires_admin: false,
          description: format!("Check DNS resolution for {host}"),
        })
      }
      JfxOperation::CheckPort { port } => Ok(PlatformCommand {
        executable: "nc".into(),
        args: vec!["-z".into(), "localhost".into(), port.to_string()],
        requires_admin: false,
        description: format!("Check port {port}"),
      }),
      JfxOperation::CheckRegistry { .. }
      | JfxOperation::ReadRegistry { .. }
      | JfxOperation::SetRegistry { .. }
      | JfxOperation::DeleteRegistry { .. } => Err(TranslateError::UnsupportedOperation(
        "Registry operations are Windows-only".into(),
      )),
      JfxOperation::ReadFileContent { path } => {
        let path = validate_read_content_path_arg(path)?;
        Ok(PlatformCommand {
          executable: "cat".into(),
          args: vec![path.into()],
          requires_admin: false,
          description: format!("Read file content: {path}"),
        })
      }
      JfxOperation::ListInstalledSoftware => Ok(PlatformCommand {
        executable: "brew".into(),
        args: vec!["list".into(), "--versions".into()],
        requires_admin: false,
        description: "List installed software".into(),
      }),
      JfxOperation::GetOsVersion => Ok(PlatformCommand {
        executable: "sw_vers".into(),
        args: vec![],
        requires_admin: false,
        description: "Get macOS version".into(),
      }),
      JfxOperation::GetSystemInfo => Ok(PlatformCommand {
        executable: "system_profiler".into(),
        args: vec!["SPSoftwareDataType".into()],
        requires_admin: false,
        description: "Get system info".into(),
      }),
      JfxOperation::CheckPermission { path } => {
        let path = validate_readonly_path_arg(path)?;
        Ok(PlatformCommand {
          executable: "test".into(),
          args: vec!["-r".into(), path.into()],
          requires_admin: false,
          description: format!("Check permission of {path}"),
        })
      }

      // ── Flow Control ──
      JfxOperation::Wait { seconds } => Ok(PlatformCommand {
        executable: "sleep".into(),
        args: vec![seconds.to_string()],
        requires_admin: false,
        description: format!("Wait {seconds} seconds"),
      }),
      JfxOperation::Log { message } => Ok(PlatformCommand {
        executable: "echo".into(),
        args: vec![message.clone()],
        requires_admin: false,
        description: format!("Log: {message}"),
      }),
      JfxOperation::Verify { .. } | JfxOperation::If { .. } | JfxOperation::EndIf => {
        Ok(PlatformCommand {
          executable: "noop".into(),
          args: vec![],
          requires_admin: false,
          description: "Flow control (handled by interpreter)".into(),
        })
      }
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn t() -> MacosTranslator {
    MacosTranslator
  }

  #[test]
  fn platform_name() {
    assert_eq!(t().platform_name(), "macos");
  }

  // ── Services ──

  #[test]
  fn restart_service() {
    let cmd = t()
      .translate(&JfxOperation::RestartService {
        name: "cups".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "launchctl");
    assert_eq!(cmd.args, ["kickstart", "-k", "system/cups"]);
    assert!(cmd.requires_admin);
  }

  #[test]
  fn start_service() {
    let cmd = t()
      .translate(&JfxOperation::StartService {
        name: "com.apple.ftp-proxy".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "launchctl");
    assert_eq!(cmd.args, ["start", "com.apple.ftp-proxy"]);
    assert!(cmd.requires_admin);
  }

  #[test]
  fn stop_service() {
    let cmd = t()
      .translate(&JfxOperation::StopService {
        name: "cups".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "launchctl");
    assert_eq!(cmd.args, ["stop", "cups"]);
    assert!(cmd.requires_admin);

    // Critical services and processes are rejected fail-closed by MacosTranslator.
    assert!(
      t()
        .translate(&JfxOperation::StopService {
          name: "sshd".into(),
        })
        .is_err()
    );
    assert!(
      t()
        .translate(&JfxOperation::DisableService {
          name: "com.apple.endpointsecurity".into(),
        })
        .is_err()
    );
    assert!(
      t()
        .translate(&JfxOperation::StopProcess {
          name: "securityd".into(),
        })
        .is_err()
    );
    assert!(
      t()
        .translate(&JfxOperation::KillProcess {
          name: "launchd".into(),
        })
        .is_err()
    );
  }

  #[test]
  fn enable_service() {
    let cmd = t()
      .translate(&JfxOperation::EnableService {
        name: "com.apple.ftpd".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "launchctl");
    assert_eq!(cmd.args, ["enable", "system/com.apple.ftpd"]);
    assert!(cmd.requires_admin);
  }

  #[test]
  fn disable_service() {
    let cmd = t()
      .translate(&JfxOperation::DisableService {
        name: "com.apple.ftpd".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "launchctl");
    assert_eq!(cmd.args, ["disable", "system/com.apple.ftpd"]);
  }

  // ── Process ──

  #[test]
  fn kill_process() {
    let cmd = t()
      .translate(&JfxOperation::KillProcess {
        name: "Safari".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "killall");
    assert_eq!(cmd.args, ["--", "Safari"]);
    assert!(!cmd.requires_admin);
  }

  #[test]
  fn wait_for_process_default_timeout() {
    let cmd = t()
      .translate(&JfxOperation::WaitForProcess {
        name: "Finder".into(),
        timeout_secs: None,
      })
      .unwrap();
    assert_eq!(cmd.executable, "pgrep");
    assert_eq!(cmd.args, ["-x", "--", "Finder"]);
    assert!(cmd.description.contains("60"));
  }

  #[test]
  fn wait_for_process_custom_timeout() {
    let cmd = t()
      .translate(&JfxOperation::WaitForProcess {
        name: "node".into(),
        timeout_secs: Some(30),
      })
      .unwrap();
    assert_eq!(cmd.executable, "pgrep");
    assert_eq!(cmd.args, ["-x", "--", "node"]);
    assert!(cmd.description.contains("30"));
  }

  // ── Files ──

  #[test]
  fn delete_file() {
    let cmd = t()
      .translate(&JfxOperation::DeleteFile {
        path: "/tmp/junk.txt".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "rm");
    assert_eq!(cmd.args, ["-f", "--", "/tmp/junk.txt"]);
  }

  #[test]
  fn delete_file_denied_root() {
    let err = t()
      .translate(&JfxOperation::DeleteFile { path: "/".into() })
      .unwrap_err();
    assert_eq!(err, TranslateError::DeniedPath("/".into()));
  }

  #[test]
  fn delete_file_denied_system() {
    let err = t()
      .translate(&JfxOperation::DeleteFile {
        path: "/System".into(),
      })
      .unwrap_err();
    assert_eq!(err, TranslateError::DeniedPath("/System".into()));
  }

  #[test]
  fn delete_file_denied_usr() {
    let err = t()
      .translate(&JfxOperation::DeleteFile {
        path: "/usr".into(),
      })
      .unwrap_err();
    assert_eq!(err, TranslateError::DeniedPath("/usr".into()));
  }

  #[test]
  fn copy_file() {
    let cmd = t()
      .translate(&JfxOperation::CopyFile {
        source: "/tmp/a".into(),
        dest: "/tmp/b".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "cp");
    assert_eq!(cmd.args, ["--", "/tmp/a", "/tmp/b"]);
  }

  #[test]
  fn move_file() {
    let cmd = t()
      .translate(&JfxOperation::MoveFile {
        source: "/tmp/a".into(),
        dest: "/tmp/b".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "mv");
    assert_eq!(cmd.args, ["--", "/tmp/a", "/tmp/b"]);
  }

  #[test]
  fn create_directory() {
    let cmd = t()
      .translate(&JfxOperation::CreateDirectory {
        path: "/tmp/new dir".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "mkdir");
    assert_eq!(cmd.args, ["-p", "--", "/tmp/new dir"]);
  }

  #[test]
  fn set_permissions() {
    let cmd = t()
      .translate(&JfxOperation::SetPermissions {
        path: "/tmp/script.sh".into(),
        mode: "755".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "chmod");
    assert_eq!(cmd.args, ["755", "--", "/tmp/script.sh"]);
  }

  // ── Network ──

  #[test]
  fn flush_dns() {
    let cmd = t().translate(&JfxOperation::FlushDns).unwrap();
    assert_eq!(cmd.executable, "dscacheutil");
    assert_eq!(cmd.args, ["-flushcache"]);
    assert!(cmd.requires_admin);
  }

  #[test]
  fn reset_network_adapter() {
    let cmd = t()
      .translate(&JfxOperation::ResetNetworkAdapter {
        name: "Wi-Fi".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "networksetup");
    assert!(cmd.args.contains(&"Wi-Fi".to_string()));
    assert!(cmd.requires_admin);
  }

  #[test]
  fn set_dns_server() {
    let cmd = t()
      .translate(&JfxOperation::SetDnsServer {
        adapter: "Wi-Fi".into(),
        server: "8.8.8.8".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "networksetup");
    assert_eq!(cmd.args, ["-setdnsservers", "Wi-Fi", "8.8.8.8"]);
    assert!(cmd.requires_admin);
  }

  // ── Software ──

  #[test]
  fn install_package() {
    let cmd = t()
      .translate(&JfxOperation::InstallPackage {
        name: "wget".into(),
        version: None,
      })
      .unwrap();
    assert_eq!(cmd.executable, "brew");
    assert_eq!(cmd.args, ["install", "--", "wget"]);
    assert!(!cmd.requires_admin);
  }

  #[test]
  fn uninstall_package() {
    let cmd = t()
      .translate(&JfxOperation::UninstallPackage {
        name: "wget".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "brew");
    assert_eq!(cmd.args, ["uninstall", "--", "wget"]);
  }

  #[test]
  fn update_package() {
    let cmd = t()
      .translate(&JfxOperation::UpdatePackage {
        name: "git".into(),
        version: None,
      })
      .unwrap();
    assert_eq!(cmd.executable, "brew");
    assert_eq!(cmd.args, ["upgrade", "--", "git"]);
  }

  #[test]
  fn repair_package() {
    let cmd = t()
      .translate(&JfxOperation::RepairPackage {
        name: "node".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "brew");
    assert_eq!(cmd.args, ["reinstall", "--", "node"]);
  }

  // ── Cache ──

  #[test]
  fn clear_browser_cache() {
    let cmd = t()
      .translate(&JfxOperation::ClearBrowserCache {
        browser: "com.google.Chrome".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "rm");
    assert_eq!(
      cmd.args,
      ["-rf", "--", "~/Library/Caches/com.google.Chrome"]
    );
  }

  #[test]
  fn clear_temp_files() {
    let cmd = t().translate(&JfxOperation::ClearTempFiles).unwrap();
    assert_eq!(cmd.executable, "rm");
    assert_eq!(cmd.args, ["-rf", "/tmp/*"]);
    assert!(cmd.requires_admin);
  }

  #[test]
  fn clear_thumbnail_cache() {
    let cmd = t().translate(&JfxOperation::ClearThumbnailCache).unwrap();
    assert_eq!(cmd.executable, "rm");
    assert!(cmd.args[1].contains("QuickLook"));
  }

  // ── System ──

  #[test]
  fn reboot() {
    let cmd = t().translate(&JfxOperation::Reboot).unwrap();
    assert_eq!(cmd.executable, "shutdown");
    assert_eq!(cmd.args, ["-r", "now"]);
    assert!(cmd.requires_admin);
  }

  #[test]
  fn run_system_tool() {
    let verify = t()
      .translate(&JfxOperation::RunSystemTool {
        tool: "diskutil".into(),
        args: vec!["verifyVolume".into(), "/".into()],
      })
      .unwrap();
    assert_eq!(verify.executable, "diskutil");
    assert_eq!(verify.args, ["verifyVolume", "/"]);
    assert!(!verify.requires_admin);

    let repair = t()
      .translate(&JfxOperation::RunSystemTool {
        tool: "diskutil".into(),
        args: vec!["repairVolume".into(), "/".into()],
      })
      .unwrap();
    assert_eq!(repair.executable, "diskutil");
    assert_eq!(repair.args, ["repairVolume", "/"]);
    assert!(repair.requires_admin);
  }

  // ── Diagnostics ──

  #[test]
  fn check_service() {
    let cmd = t()
      .translate(&JfxOperation::CheckService {
        name: "com.apple.ftp-proxy".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "launchctl");
    assert_eq!(cmd.args, ["list", "com.apple.ftp-proxy"]);
    assert!(!cmd.requires_admin);
  }

  #[test]
  fn check_process() {
    let cmd = t()
      .translate(&JfxOperation::CheckProcess {
        name: "Finder".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "pgrep");
    assert_eq!(cmd.args, ["-x", "Finder"]);
  }

  #[test]
  fn check_file() {
    let cmd = t()
      .translate(&JfxOperation::CheckFile {
        path: "/etc/hosts".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "test");
    assert_eq!(cmd.args, ["-f", "/etc/hosts"]);
  }

  #[test]
  fn check_disk_default() {
    let cmd = t()
      .translate(&JfxOperation::CheckDisk {
        path: None,
        min_gb: None,
      })
      .unwrap();
    assert_eq!(cmd.executable, "df");
    assert_eq!(cmd.args, ["-g", "/"]);
  }

  #[test]
  fn check_disk_custom_path() {
    let cmd = t()
      .translate(&JfxOperation::CheckDisk {
        path: Some("/Volumes/Data".into()),
        min_gb: Some(10),
      })
      .unwrap();
    assert_eq!(cmd.args, ["-g", "/Volumes/Data"]);
  }

  #[test]
  fn check_network_default() {
    let cmd = t()
      .translate(&JfxOperation::CheckNetwork { target: None })
      .unwrap();
    assert_eq!(cmd.executable, "ping");
    assert_eq!(cmd.args, ["-c", "1", "8.8.8.8"]);
  }

  #[test]
  fn check_dns() {
    let cmd = t()
      .translate(&JfxOperation::CheckDns {
        domain: Some("example.com".into()),
      })
      .unwrap();
    assert_eq!(cmd.executable, "dig");
    assert_eq!(cmd.args, ["+short", "example.com"]);
  }

  #[test]
  fn check_port() {
    let cmd = t()
      .translate(&JfxOperation::CheckPort { port: 8080 })
      .unwrap();
    assert_eq!(cmd.executable, "nc");
    assert_eq!(cmd.args, ["-z", "localhost", "8080"]);
  }

  #[test]
  fn check_registry_unsupported() {
    let err = t()
      .translate(&JfxOperation::CheckRegistry {
        path: "HKLM\\Software".into(),
      })
      .unwrap_err();
    assert!(matches!(err, TranslateError::UnsupportedOperation(_)));
  }

  #[test]
  fn set_registry_unsupported() {
    let err = t()
      .translate(&JfxOperation::SetRegistry {
        path: "HKLM\\Software".into(),
        key: "foo".into(),
        value: "bar".into(),
      })
      .unwrap_err();
    assert!(matches!(err, TranslateError::UnsupportedOperation(_)));
  }

  #[test]
  fn read_file_content() {
    let cmd = t()
      .translate(&JfxOperation::ReadFileContent {
        path: "/etc/hosts".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "cat");
    assert_eq!(cmd.args, ["/etc/hosts"]);
  }

  #[test]
  fn list_installed_software() {
    let cmd = t().translate(&JfxOperation::ListInstalledSoftware).unwrap();
    assert_eq!(cmd.executable, "brew");
    assert_eq!(cmd.args, ["list", "--versions"]);
  }

  #[test]
  fn get_os_version() {
    let cmd = t().translate(&JfxOperation::GetOsVersion).unwrap();
    assert_eq!(cmd.executable, "sw_vers");
    assert_eq!(cmd.args, Vec::<String>::new());
  }

  #[test]
  fn get_system_info() {
    let cmd = t().translate(&JfxOperation::GetSystemInfo).unwrap();
    assert_eq!(cmd.executable, "system_profiler");
    assert_eq!(cmd.args, ["SPSoftwareDataType"]);
  }

  // ── Flow ──

  #[test]
  fn wait() {
    let cmd = t().translate(&JfxOperation::Wait { seconds: 5 }).unwrap();
    assert_eq!(cmd.executable, "sleep");
    assert_eq!(cmd.args, ["5"]);
  }

  #[test]
  fn log() {
    let cmd = t()
      .translate(&JfxOperation::Log {
        message: "hello world".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "echo");
    assert_eq!(cmd.args, ["hello world"]);
  }

  #[test]
  fn verify_noop() {
    let cmd = t()
      .translate(&JfxOperation::Verify {
        criteria: "service running".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "noop");
  }

  #[test]
  fn if_noop() {
    let cmd = t()
      .translate(&JfxOperation::If {
        condition: "true".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "noop");
  }

  #[test]
  fn endif_noop() {
    let cmd = t().translate(&JfxOperation::EndIf).unwrap();
    assert_eq!(cmd.executable, "noop");
  }

  // ── Edge Cases ──

  #[test]
  fn service_name_with_dots() {
    let cmd = t()
      .translate(&JfxOperation::RestartService {
        name: "com.apple.ftp-proxy".into(),
      })
      .unwrap();
    assert_eq!(cmd.args[2], "system/com.apple.ftp-proxy");
  }

  #[test]
  fn path_with_spaces() {
    let cmd = t()
      .translate(&JfxOperation::DeleteFile {
        path: "/Users/alice/My Documents/file.txt".into(),
      })
      .unwrap();
    assert_eq!(cmd.args[2], "/Users/alice/My Documents/file.txt");
  }

  // ── Security regressions (#187) ──

  #[test]
  fn sec187_rejects_shell_injection_in_process_and_config_ops() {
    assert!(matches!(
      t().translate(&JfxOperation::WaitForProcess {
        name: "foo; id".into(),
        timeout_secs: Some(5),
      }),
      Err(TranslateError::InvalidArgument(_))
    ));
    assert!(matches!(
      t().translate(&JfxOperation::StopProcess {
        name: "foo' ; rm -rf / #".into(),
      }),
      Err(TranslateError::InvalidArgument(_))
    ));
    assert!(matches!(
      t().translate(&JfxOperation::ModifyConfig {
        path: "/tmp/app.conf".into(),
        key: "foo".into(),
        value: "bar; $(whoami)".into(),
      }),
      Err(TranslateError::InvalidArgument(_))
    ));
  }

  #[test]
  fn sec187_modify_config_and_stop_process_never_invoke_shell() {
    let stop = t()
      .translate(&JfxOperation::StopProcess {
        name: "Safari".into(),
      })
      .unwrap();
    assert_eq!(stop.executable, "pkill");
    assert_eq!(stop.args, ["-TERM", "-x", "--", "Safari"]);

    let cfg = t()
      .translate(&JfxOperation::ModifyConfig {
        path: "/tmp/app.conf".into(),
        key: "max_conn".into(),
        value: "128".into(),
      })
      .unwrap();
    assert_eq!(cfg.executable, "sed");
    assert_eq!(
      cfg.args,
      [
        "-i",
        "",
        "--",
        "s|^max_conn=.*|max_conn=128|",
        "/tmp/app.conf"
      ]
    );
  }

  #[test]
  fn sec187_run_system_tool_rejects_non_whitelisted_and_paths() {
    assert!(matches!(
      t().translate(&JfxOperation::RunSystemTool {
        tool: "bash".into(),
        args: vec!["-c".into(), "id".into()],
      }),
      Err(TranslateError::DisallowedTool(_))
    ));
    assert!(matches!(
      t().translate(&JfxOperation::RunSystemTool {
        tool: "/usr/sbin/diskutil".into(),
        args: vec![],
      }),
      Err(TranslateError::DisallowedTool(_))
    ));
    assert!(matches!(
      t().translate(&JfxOperation::RunSystemTool {
        tool: "diskutil".into(),
        args: vec!["list; id".into()],
      }),
      Err(TranslateError::InvalidArgument(_))
    ));
  }

  #[test]
  fn sec187_rejects_traversal_in_service_and_browser_cache() {
    assert!(matches!(
      t().translate(&JfxOperation::EnableService {
        name: "../../tmp/evil".into(),
      }),
      Err(TranslateError::InvalidArgument(_))
    ));
    assert!(matches!(
      t().translate(&JfxOperation::ClearBrowserCache {
        browser: "../../.ssh".into(),
      }),
      Err(TranslateError::InvalidArgument(_))
    ));
    assert!(matches!(
      t().translate(&JfxOperation::ClearBrowserCache {
        browser: ".".into(),
      }),
      Err(TranslateError::InvalidArgument(_))
    ));
    assert!(matches!(
      t().translate(&JfxOperation::ClearBrowserCache {
        browser: "   ".into(),
      }),
      Err(TranslateError::InvalidArgument(_))
    ));
    assert!(matches!(
      t().translate(&JfxOperation::DeleteFile {
        path: "/tmp/../System".into(),
      }),
      Err(TranslateError::DeniedPath(_))
    ));
    assert!(matches!(
      t().translate(&JfxOperation::CheckDns {
        domain: Some("@127.0.0.1".into()),
      }),
      Err(TranslateError::InvalidArgument(_))
    ));
    assert!(matches!(
      t().translate(&JfxOperation::CheckDns {
        domain: Some("+trace".into()),
      }),
      Err(TranslateError::InvalidArgument(_))
    ));
  }

  #[test]
  fn feat003_macos_system_tools_translate_cleanly() {
    let fw_get = t()
      .translate(&JfxOperation::RunSystemTool {
        tool: "socketfilterfw".into(),
        args: vec!["--getglobalstate".into()],
      })
      .expect("socketfilterfw --getglobalstate should translate");
    assert_eq!(
      fw_get.executable,
      "/usr/libexec/ApplicationFirewall/socketfilterfw"
    );
    assert_eq!(fw_get.args, vec!["--getglobalstate"]);
    assert!(
      !fw_get.requires_admin,
      "read-only socketfilterfw --getglobalstate must stay unelevated"
    );

    let fw_set = t()
      .translate(&JfxOperation::RunSystemTool {
        tool: "socketfilterfw".into(),
        args: vec!["--setglobalstate".into(), "on".into()],
      })
      .expect("socketfilterfw --setglobalstate on should translate");
    assert_eq!(
      fw_set.executable,
      "/usr/libexec/ApplicationFirewall/socketfilterfw"
    );
    assert!(
      fw_set.requires_admin,
      "mutating socketfilterfw --setglobalstate on must require admin"
    );

    for (tool, args, expected_admin) in [
      ("systemsetup", vec!["-getusingnetworktime".into()], true),
      ("sntp", vec!["-sS".into(), "time.apple.com".into()], true),
      ("sntp", vec!["time.apple.com".into()], false),
      ("fdesetup", vec!["status".into()], false),
      ("sw_vers", vec![], false),
      ("system_profiler", vec!["SPHardwareDataType".into()], false),
      ("softwareupdate", vec!["--background-critical".into()], true),
      (
        "defaults",
        vec![
          "write".into(),
          "com.apple.universalaccess".into(),
          "reduceTransparency".into(),
          "-bool".into(),
          "true".into(),
        ],
        false,
      ),
      (
        "defaults",
        vec![
          "read".into(),
          "com.apple.universalaccess".into(),
          "reduceTransparency".into(),
        ],
        false,
      ),
    ] {
      let cmd = t()
        .translate(&JfxOperation::RunSystemTool {
          tool: tool.into(),
          args: args.clone(),
        })
        .unwrap_or_else(|e| panic!("{tool} should translate: {e}"));
      assert_eq!(cmd.executable, tool);
      assert_eq!(cmd.args, args);
      assert_eq!(
        cmd.requires_admin, expected_admin,
        "unexpected requires_admin for {tool} {args:?}"
      );
    }
  }
}
