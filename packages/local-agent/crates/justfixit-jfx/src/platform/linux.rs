//! Linux platform command translation.
//!
//! Translates JFX operations into Linux-native commands (systemctl, apt-get, etc.).

use super::{
  JfxOperation, PlatformCommand, PlatformTranslator, TranslateError, escape_regex_key,
  escape_sed_replacement, is_critical_process, is_critical_service, is_forbidden_systemd_target,
  is_protected_systemd_unit, validate_adapter_name, validate_browser_name, validate_config_key,
  validate_config_value, validate_dns_server, validate_hostname_or_ip, validate_identifier,
  validate_path_arg, validate_read_content_path_arg, validate_readonly_path_arg,
  validate_system_tool, validate_system_tool_invocation,
};

/// Linux platform translator.
#[derive(Debug)]
pub struct LinuxTranslator;

impl PlatformTranslator for LinuxTranslator {
  fn platform_name(&self) -> &'static str {
    "linux"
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
            "RESTART_SERVICE on protected service/target '{name}' is forbidden"
          )));
        }
        Ok(PlatformCommand {
          executable: "systemctl".into(),
          args: vec!["restart".into(), "--".into(), name_str],
          requires_admin: true,
          description: format!("Restart service {name}"),
        })
      }
      JfxOperation::StartService { name } => {
        let name_str =
          crate::policy::validate_service_operand(name).map_err(TranslateError::InvalidArgument)?;
        if is_forbidden_systemd_target(&name_str) {
          return Err(TranslateError::InvalidArgument(format!(
            "START_SERVICE on forbidden systemd target '{name}' is forbidden"
          )));
        }
        Ok(PlatformCommand {
          executable: "systemctl".into(),
          args: vec!["start".into(), "--".into(), name_str],
          requires_admin: true,
          description: format!("Start service {name}"),
        })
      }
      JfxOperation::StopService { name } => {
        let name_str =
          crate::policy::validate_service_operand(name).map_err(TranslateError::InvalidArgument)?;
        if is_forbidden_systemd_target(&name_str) || is_protected_systemd_unit(&name_str) {
          return Err(TranslateError::InvalidArgument(format!(
            "STOP_SERVICE on protected service/target '{name}' is forbidden"
          )));
        }
        Ok(PlatformCommand {
          executable: "systemctl".into(),
          args: vec!["stop".into(), "--".into(), name_str],
          requires_admin: true,
          description: format!("Stop service {name}"),
        })
      }
      JfxOperation::EnableService { name } => {
        let name_str =
          crate::policy::validate_service_operand(name).map_err(TranslateError::InvalidArgument)?;
        if is_forbidden_systemd_target(&name_str) {
          return Err(TranslateError::InvalidArgument(format!(
            "ENABLE_SERVICE on forbidden systemd target '{name}' is forbidden"
          )));
        }
        Ok(PlatformCommand {
          executable: "systemctl".into(),
          args: vec!["enable".into(), "--".into(), name_str],
          requires_admin: true,
          description: format!("Enable service {name}"),
        })
      }
      JfxOperation::DisableService { name } => {
        let name_str =
          crate::policy::validate_service_operand(name).map_err(TranslateError::InvalidArgument)?;
        if is_forbidden_systemd_target(&name_str) || is_protected_systemd_unit(&name_str) {
          return Err(TranslateError::InvalidArgument(format!(
            "DISABLE_SERVICE on protected service/target '{name}' is forbidden"
          )));
        }
        Ok(PlatformCommand {
          executable: "systemctl".into(),
          args: vec!["disable".into(), "--".into(), name_str],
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
        // `pgrep -x` interprets the operand as an anchored ERE; escape literal '.'
        // so e.g. `s.stemd` never acts as a single-character regex wildcard.
        let regex_pattern = proc_name.replace('.', "\\.");
        Ok(PlatformCommand {
          executable: "pgrep".into(),
          args: vec!["-x".into(), "--".into(), regex_pattern],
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
        // `pkill -x` interprets the operand as an anchored ERE; escape literal '.'
        // so `s.stemd` / `ss.d` cannot match critical daemons.
        let regex_pattern = proc_name.replace('.', "\\.");
        Ok(PlatformCommand {
          executable: "pkill".into(),
          args: vec!["-TERM".into(), "-x".into(), "--".into(), regex_pattern],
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

      // ── Registry (Windows-only) ──
      JfxOperation::SetRegistry { .. }
      | JfxOperation::DeleteRegistry { .. }
      | JfxOperation::CheckRegistry { .. }
      | JfxOperation::ReadRegistry { .. } => Err(TranslateError::UnsupportedOperation(
        "Registry operations are Windows-only".into(),
      )),

      // ── Network ──
      JfxOperation::FlushDns => Ok(PlatformCommand {
        executable: "systemd-resolve".into(),
        args: vec!["--flush-caches".into()],
        requires_admin: true,
        description: "Flush DNS cache".into(),
      }),
      JfxOperation::ResetNetworkAdapter { name } => {
        let iface = if name.is_empty() {
          "eth0"
        } else {
          validate_adapter_name(name)?
        };
        Ok(PlatformCommand {
          executable: "ip".into(),
          args: vec!["link".into(), "set".into(), iface.into(), "down".into()],
          requires_admin: true,
          description: format!("Reset network adapter {iface}"),
        })
      }
      JfxOperation::SetDnsServer { adapter, server } => {
        let server = validate_dns_server(server, false)?;
        let iface = if adapter.is_empty() {
          "eth0"
        } else {
          validate_adapter_name(adapter)?
        };
        Ok(PlatformCommand {
          executable: "resolvectl".into(),
          args: vec!["dns".into(), iface.into(), server.into()],
          requires_admin: true,
          description: format!("Set DNS server to {server} on {iface}"),
        })
      }

      // ── Software (apt-get default, detect dnf at runtime) ──
      JfxOperation::InstallPackage { name, version } => {
        let name =
          crate::policy::validate_package_operand(name).map_err(TranslateError::InvalidArgument)?;
        if let Some(ver) = version.as_deref() {
          crate::policy::validate_package_version_operand(ver)
            .map_err(TranslateError::InvalidArgument)?;
        }
        Ok(PlatformCommand {
          executable: "apt-get".into(),
          args: vec!["install".into(), "-y".into(), "--".into(), name.clone()],
          requires_admin: true,
          description: format!("Install package {name}"),
        })
      }
      JfxOperation::UninstallPackage { name } => {
        let name =
          crate::policy::validate_package_operand(name).map_err(TranslateError::InvalidArgument)?;
        Ok(PlatformCommand {
          executable: "apt-get".into(),
          args: vec!["remove".into(), "-y".into(), "--".into(), name.clone()],
          requires_admin: true,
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
          executable: "apt-get".into(),
          args: vec![
            "install".into(),
            "--only-upgrade".into(),
            "-y".into(),
            "--".into(),
            name.clone(),
          ],
          requires_admin: true,
          description: format!("Update package {name}"),
        })
      }
      JfxOperation::RepairPackage { name } => {
        let name =
          crate::policy::validate_package_operand(name).map_err(TranslateError::InvalidArgument)?;
        Ok(PlatformCommand {
          executable: "apt-get".into(),
          args: vec![
            "install".into(),
            "--reinstall".into(),
            "-y".into(),
            "--".into(),
            name.clone(),
          ],
          requires_admin: true,
          description: format!("Repair package {name}"),
        })
      }

      // ── Cache ──
      JfxOperation::ClearBrowserCache { browser } => {
        let browser = validate_browser_name(browser)?;
        Ok(PlatformCommand {
          executable: "rm".into(),
          args: vec!["-rf".into(), "--".into(), format!("~/.cache/{browser}")],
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
        args: vec!["-rf".into(), "~/.cache/thumbnails".into()],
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
        Ok(PlatformCommand {
          executable: canonical.into(),
          args: args.clone(),
          requires_admin: true,
          description: format!("Run system tool: {canonical}"),
        })
      }

      // ── Diagnostics ──
      JfxOperation::CheckService { name } => {
        let name = validate_identifier(name, "service name")?;
        Ok(PlatformCommand {
          executable: "systemctl".into(),
          args: vec!["is-active".into(), name.into()],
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
          args: vec!["--block-size=G".into(), target.into()],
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
        executable: "ss".into(),
        args: vec!["-tlnp".into(), format!("sport = :{port}")],
        requires_admin: false,
        description: format!("Check port {port}"),
      }),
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
        executable: "dpkg".into(),
        args: vec!["-l".into()],
        requires_admin: false,
        description: "List installed software".into(),
      }),
      JfxOperation::GetOsVersion => Ok(PlatformCommand {
        executable: "cat".into(),
        args: vec!["/etc/os-release".into()],
        requires_admin: false,
        description: "Get OS version".into(),
      }),
      JfxOperation::GetSystemInfo => Ok(PlatformCommand {
        executable: "uname".into(),
        args: vec!["-a".into()],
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

  fn t() -> LinuxTranslator {
    LinuxTranslator
  }

  #[test]
  fn platform_name() {
    assert_eq!(t().platform_name(), "linux");
  }

  // ── Services ──

  #[test]
  fn restart_service() {
    let cmd = t()
      .translate(&JfxOperation::RestartService {
        name: "nginx".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "systemctl");
    assert_eq!(cmd.args, ["restart", "--", "nginx"]);
    assert!(cmd.requires_admin);
  }

  #[test]
  fn start_service() {
    let cmd = t()
      .translate(&JfxOperation::StartService {
        name: "docker".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "systemctl");
    assert_eq!(cmd.args, ["start", "--", "docker"]);
  }

  #[test]
  fn stop_service() {
    let cmd = t()
      .translate(&JfxOperation::StopService {
        name: "apache2".into(),
      })
      .unwrap();
    assert_eq!(cmd.args, ["stop", "--", "apache2"]);
  }

  #[test]
  fn enable_service() {
    let cmd = t()
      .translate(&JfxOperation::EnableService {
        name: "sshd".into(),
      })
      .unwrap();
    assert_eq!(cmd.args, ["enable", "--", "sshd"]);
  }

  #[test]
  fn disable_service() {
    let cmd = t()
      .translate(&JfxOperation::DisableService {
        name: "cups".into(),
      })
      .unwrap();
    assert_eq!(cmd.args, ["disable", "--", "cups"]);
  }

  // ── Process ──

  #[test]
  fn kill_process() {
    let cmd = t()
      .translate(&JfxOperation::KillProcess {
        name: "firefox".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "killall");
    assert_eq!(cmd.args, ["--", "firefox"]);
    assert!(!cmd.requires_admin);
  }

  #[test]
  fn wait_for_process() {
    let cmd = t()
      .translate(&JfxOperation::WaitForProcess {
        name: "node".into(),
        timeout_secs: Some(45),
      })
      .unwrap();
    assert_eq!(cmd.executable, "pgrep");
    assert_eq!(cmd.args, ["-x", "--", "node"]);
    assert!(cmd.description.contains("45"));
  }

  // ── Files ──

  #[test]
  fn delete_file() {
    let cmd = t()
      .translate(&JfxOperation::DeleteFile {
        path: "/tmp/junk.log".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "rm");
    assert_eq!(cmd.args, ["-f", "--", "/tmp/junk.log"]);
  }

  #[test]
  fn delete_file_denied_root() {
    let err = t()
      .translate(&JfxOperation::DeleteFile { path: "/".into() })
      .unwrap_err();
    assert_eq!(err, TranslateError::DeniedPath("/".into()));
  }

  #[test]
  fn delete_file_denied_etc() {
    let err = t()
      .translate(&JfxOperation::DeleteFile {
        path: "/etc".into(),
      })
      .unwrap_err();
    assert!(matches!(err, TranslateError::DeniedPath(_)));
  }

  #[test]
  fn delete_file_denied_var() {
    let err = t()
      .translate(&JfxOperation::DeleteFile {
        path: "/var".into(),
      })
      .unwrap_err();
    assert!(matches!(err, TranslateError::DeniedPath(_)));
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
        source: "/home/user/a".into(),
        dest: "/home/user/b".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "mv");
  }

  #[test]
  fn create_directory() {
    let cmd = t()
      .translate(&JfxOperation::CreateDirectory {
        path: "/home/user/new dir".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "mkdir");
    assert_eq!(cmd.args, ["-p", "--", "/home/user/new dir"]);
  }

  #[test]
  fn set_permissions() {
    let cmd = t()
      .translate(&JfxOperation::SetPermissions {
        path: "/home/user/script.sh".into(),
        mode: "755".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "chmod");
    assert_eq!(cmd.args, ["755", "--", "/home/user/script.sh"]);
  }

  // ── Registry (unsupported) ──

  #[test]
  fn registry_unsupported() {
    let err = t()
      .translate(&JfxOperation::SetRegistry {
        path: "HKLM".into(),
        key: "foo".into(),
        value: "bar".into(),
      })
      .unwrap_err();
    assert!(matches!(err, TranslateError::UnsupportedOperation(_)));
  }

  #[test]
  fn check_registry_unsupported() {
    let err = t()
      .translate(&JfxOperation::CheckRegistry {
        path: "HKLM".into(),
      })
      .unwrap_err();
    assert!(matches!(err, TranslateError::UnsupportedOperation(_)));
  }

  // ── Network ──

  #[test]
  fn flush_dns() {
    let cmd = t().translate(&JfxOperation::FlushDns).unwrap();
    assert_eq!(cmd.executable, "systemd-resolve");
    assert_eq!(cmd.args, ["--flush-caches"]);
    assert!(cmd.requires_admin);
  }

  #[test]
  fn reset_network_adapter_default() {
    let cmd = t()
      .translate(&JfxOperation::ResetNetworkAdapter { name: "".into() })
      .unwrap();
    assert_eq!(cmd.executable, "ip");
    assert_eq!(cmd.args, ["link", "set", "eth0", "down"]);
    assert!(cmd.requires_admin);
  }

  #[test]
  fn reset_network_adapter_named() {
    let cmd = t()
      .translate(&JfxOperation::ResetNetworkAdapter {
        name: "wlan0".into(),
      })
      .unwrap();
    assert_eq!(cmd.args, ["link", "set", "wlan0", "down"]);
  }

  #[test]
  fn set_dns_server() {
    let cmd = t()
      .translate(&JfxOperation::SetDnsServer {
        adapter: "eth0".into(),
        server: "1.1.1.1".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "resolvectl");
    assert_eq!(cmd.args, ["dns", "eth0", "1.1.1.1"]);
  }

  // ── Software ──

  #[test]
  fn install_package() {
    let cmd = t()
      .translate(&JfxOperation::InstallPackage {
        name: "curl".into(),
        version: None,
      })
      .unwrap();
    assert_eq!(cmd.executable, "apt-get");
    assert_eq!(cmd.args, ["install", "-y", "--", "curl"]);
    assert!(cmd.requires_admin);
  }

  #[test]
  fn uninstall_package() {
    let cmd = t()
      .translate(&JfxOperation::UninstallPackage {
        name: "curl".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "apt-get");
    assert_eq!(cmd.args, ["remove", "-y", "--", "curl"]);
  }

  #[test]
  fn update_package() {
    let cmd = t()
      .translate(&JfxOperation::UpdatePackage {
        name: "git".into(),
        version: None,
      })
      .unwrap();
    assert_eq!(cmd.executable, "apt-get");
    assert_eq!(cmd.args, ["install", "--only-upgrade", "-y", "--", "git"]);
  }

  #[test]
  fn repair_package() {
    let cmd = t()
      .translate(&JfxOperation::RepairPackage { name: "vim".into() })
      .unwrap();
    assert_eq!(cmd.executable, "apt-get");
    assert_eq!(cmd.args, ["install", "--reinstall", "-y", "--", "vim"]);
  }

  // ── Cache ──

  #[test]
  fn clear_browser_cache() {
    let cmd = t()
      .translate(&JfxOperation::ClearBrowserCache {
        browser: "chromium".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "rm");
    assert_eq!(cmd.args, ["-rf", "--", "~/.cache/chromium"]);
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
    assert_eq!(cmd.args, ["-rf", "~/.cache/thumbnails"]);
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
    let cmd = t()
      .translate(&JfxOperation::RunSystemTool {
        tool: "systemctl".into(),
        args: vec!["daemon-reload".into()],
      })
      .unwrap();
    assert_eq!(cmd.executable, "systemctl");
    assert_eq!(cmd.args, ["daemon-reload"]);
  }

  // ── Diagnostics ──

  #[test]
  fn check_service() {
    let cmd = t()
      .translate(&JfxOperation::CheckService {
        name: "nginx".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "systemctl");
    assert_eq!(cmd.args, ["is-active", "nginx"]);
  }

  #[test]
  fn check_process() {
    let cmd = t()
      .translate(&JfxOperation::CheckProcess {
        name: "node".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "pgrep");
    assert_eq!(cmd.args, ["-x", "node"]);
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
  fn check_disk() {
    let cmd = t()
      .translate(&JfxOperation::CheckDisk {
        path: Some("/home".into()),
        min_gb: None,
      })
      .unwrap();
    assert_eq!(cmd.executable, "df");
    assert_eq!(cmd.args, ["--block-size=G", "/home"]);
  }

  #[test]
  fn check_network() {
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
        domain: Some("kernel.org".into()),
      })
      .unwrap();
    assert_eq!(cmd.executable, "dig");
    assert_eq!(cmd.args, ["+short", "kernel.org"]);
  }

  #[test]
  fn check_port() {
    let cmd = t()
      .translate(&JfxOperation::CheckPort { port: 22 })
      .unwrap();
    assert_eq!(cmd.executable, "ss");
    assert_eq!(cmd.args, ["-tlnp", "sport = :22"]);
  }

  #[test]
  fn read_file_content() {
    let cmd = t()
      .translate(&JfxOperation::ReadFileContent {
        path: "/etc/hostname".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "cat");
    assert_eq!(cmd.args, ["/etc/hostname"]);
  }

  #[test]
  fn list_installed_software() {
    let cmd = t().translate(&JfxOperation::ListInstalledSoftware).unwrap();
    assert_eq!(cmd.executable, "dpkg");
    assert_eq!(cmd.args, ["-l"]);
  }

  #[test]
  fn get_os_version() {
    let cmd = t().translate(&JfxOperation::GetOsVersion).unwrap();
    assert_eq!(cmd.executable, "cat");
    assert_eq!(cmd.args, ["/etc/os-release"]);
  }

  #[test]
  fn get_system_info() {
    let cmd = t().translate(&JfxOperation::GetSystemInfo).unwrap();
    assert_eq!(cmd.executable, "uname");
    assert_eq!(cmd.args, ["-a"]);
  }

  // ── Flow ──

  #[test]
  fn wait() {
    let cmd = t().translate(&JfxOperation::Wait { seconds: 3 }).unwrap();
    assert_eq!(cmd.executable, "sleep");
    assert_eq!(cmd.args, ["3"]);
  }

  #[test]
  fn log() {
    let cmd = t()
      .translate(&JfxOperation::Log {
        message: "fixing...".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "echo");
    assert_eq!(cmd.args, ["fixing..."]);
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

  // ── Edge Cases ──

  #[test]
  fn service_name_with_at_sign() {
    let cmd = t()
      .translate(&JfxOperation::RestartService {
        name: "getty@tty1".into(),
      })
      .unwrap();
    assert_eq!(cmd.args, ["restart", "--", "getty@tty1"]);
  }

  #[test]
  fn path_with_spaces() {
    let cmd = t()
      .translate(&JfxOperation::DeleteFile {
        path: "/home/user/my documents/file.txt".into(),
      })
      .unwrap();
    assert_eq!(cmd.args[2], "/home/user/my documents/file.txt");
  }

  // ── Security regressions (#187) ──

  #[test]
  fn sec187_rejects_shell_injection_in_dns_process_and_config() {
    assert!(matches!(
      t().translate(&JfxOperation::SetDnsServer {
        adapter: "eth0".into(),
        server: "1.1.1.1; rm -rf /".into(),
      }),
      Err(TranslateError::InvalidArgument(_))
    ));
    assert!(matches!(
      t().translate(&JfxOperation::WaitForProcess {
        name: "node; id".into(),
        timeout_secs: Some(5),
      }),
      Err(TranslateError::InvalidArgument(_))
    ));
    assert!(matches!(
      t().translate(&JfxOperation::ModifyConfig {
        path: "/tmp/app.conf".into(),
        key: "foo".into(),
        value: "bar$(id)".into(),
      }),
      Err(TranslateError::InvalidArgument(_))
    ));
  }

  #[test]
  fn sec187_rejects_wildcard_and_traversal_in_browser_cache() {
    assert!(matches!(
      t().translate(&JfxOperation::ClearBrowserCache {
        browser: "*".into(),
      }),
      Err(TranslateError::InvalidArgument(_))
    ));
    assert!(matches!(
      t().translate(&JfxOperation::ClearBrowserCache { browser: "".into() }),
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
  fn sec187_rejects_non_whitelisted_system_tool() {
    assert!(matches!(
      t().translate(&JfxOperation::RunSystemTool {
        tool: "fsck".into(),
        args: vec!["-y".into()],
      }),
      Err(TranslateError::DisallowedTool(_))
    ));
    assert!(matches!(
      t().translate(&JfxOperation::RunSystemTool {
        tool: "/bin/sh".into(),
        args: vec![],
      }),
      Err(TranslateError::DisallowedTool(_))
    ));
  }

  #[test]
  fn linux_translator_blocks_power_targets_protected_units_and_critical_processes() {
    for op in [
      JfxOperation::StartService {
        name: "poweroff.target".into(),
      },
      JfxOperation::RestartService {
        name: "reboot.target".into(),
      },
      JfxOperation::EnableService {
        name: "rescue.target".into(),
      },
      JfxOperation::StartService {
        name: "poweroff".into(),
      },
      JfxOperation::StopService {
        name: "sshd".into(),
      },
      JfxOperation::StopService {
        name: "justfixit-agent".into(),
      },
      JfxOperation::DisableService {
        name: "iptables".into(),
      },
      JfxOperation::KillProcess {
        name: "sshd".into(),
      },
      JfxOperation::StopProcess {
        name: "sshd".into(),
      },
    ] {
      assert!(
        t().translate(&op).is_err(),
        "expected LinuxTranslator to reject {op:?}"
      );
    }
  }
}
