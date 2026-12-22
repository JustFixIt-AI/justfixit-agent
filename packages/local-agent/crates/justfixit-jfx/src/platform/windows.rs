//! Windows platform command translation.
//!
//! Translates JFX operations into Windows-native commands (sc.exe, reg.exe, etc.).

use super::system_tool_policy::validate_set_registry_target_with_value;
use super::{
  JfxOperation, PlatformCommand, PlatformTranslator, TranslateError, escape_regex_key,
  is_critical_process, is_critical_service, is_forbidden_systemd_target,
  is_transient_stop_exempt_service, validate_adapter_name, validate_config_key,
  validate_config_value, validate_delete_registry_target, validate_dns_server,
  validate_hostname_or_ip, validate_identifier, validate_system_tool,
  validate_system_tool_invocation, validate_windows_browser_path, validate_windows_drive,
  validate_windows_path_arg, validate_windows_readonly_path_arg, validate_windows_registry_path,
  validate_windows_registry_token,
};

/// Windows platform translator.
#[derive(Debug)]
pub struct WindowsTranslator;

impl PlatformTranslator for WindowsTranslator {
  fn platform_name(&self) -> &'static str {
    "windows"
  }

  #[allow(clippy::too_many_lines)]
  fn translate(&self, op: &JfxOperation) -> Result<PlatformCommand, TranslateError> {
    match op {
      // ── Services ──
      JfxOperation::RestartService { name } => {
        let name_str = crate::policy::validate_service_operand(name)
          .map_err(TranslateError::InvalidArgument)?;
        if is_forbidden_systemd_target(&name_str) {
          return Err(TranslateError::InvalidArgument(format!(
            "RESTART_SERVICE on forbidden unit/target '{name}' is forbidden"
          )));
        }
        if is_critical_service(&name_str) {
          return Err(TranslateError::InvalidArgument(format!(
            "RESTART_SERVICE on critical service '{name}' is forbidden"
          )));
        }
        Ok(PlatformCommand {
          executable: "sc.exe".into(),
          args: vec!["stop".into(), name_str],
          requires_admin: true,
          description: format!("Restart service {name} (stop phase)"),
        })
      }
      JfxOperation::StartService { name } => {
        let name_str = crate::policy::validate_service_operand(name)
          .map_err(TranslateError::InvalidArgument)?;
        if is_forbidden_systemd_target(&name_str) {
          return Err(TranslateError::InvalidArgument(format!(
            "START_SERVICE on forbidden unit/target '{name}' is forbidden"
          )));
        }
        Ok(PlatformCommand {
          executable: "sc.exe".into(),
          args: vec!["start".into(), name_str],
          requires_admin: true,
          description: format!("Start service {name}"),
        })
      }
      JfxOperation::StopService { name } => {
        let name_str = crate::policy::validate_service_operand(name)
          .map_err(TranslateError::InvalidArgument)?;
        if is_forbidden_systemd_target(&name_str) {
          return Err(TranslateError::InvalidArgument(format!(
            "STOP_SERVICE on forbidden unit/target '{name}' is forbidden"
          )));
        }
        if is_critical_service(&name_str) && !is_transient_stop_exempt_service(&name_str) {
          return Err(TranslateError::InvalidArgument(format!(
            "STOP_SERVICE on critical service '{name}' is forbidden"
          )));
        }
        Ok(PlatformCommand {
          executable: "sc.exe".into(),
          args: vec!["stop".into(), name_str],
          requires_admin: true,
          description: format!("Stop service {name}"),
        })
      }
      JfxOperation::EnableService { name } => {
        let name_str = crate::policy::validate_service_operand(name)
          .map_err(TranslateError::InvalidArgument)?;
        if is_forbidden_systemd_target(&name_str) {
          return Err(TranslateError::InvalidArgument(format!(
            "ENABLE_SERVICE on forbidden unit/target '{name}' is forbidden"
          )));
        }
        Ok(PlatformCommand {
          executable: "sc.exe".into(),
          args: vec!["config".into(), name_str, "start=auto".into()],
          requires_admin: true,
          description: format!("Enable service {name}"),
        })
      }
      JfxOperation::DisableService { name } => {
        let name_str = crate::policy::validate_service_operand(name)
          .map_err(TranslateError::InvalidArgument)?;
        if is_forbidden_systemd_target(&name_str) {
          return Err(TranslateError::InvalidArgument(format!(
            "DISABLE_SERVICE on forbidden unit/target '{name}' is forbidden"
          )));
        }
        if is_critical_service(&name_str) {
          return Err(TranslateError::InvalidArgument(format!(
            "DISABLE_SERVICE on critical service '{name}' is forbidden"
          )));
        }
        Ok(PlatformCommand {
          executable: "sc.exe".into(),
          args: vec!["config".into(), name_str, "start=disabled".into()],
          requires_admin: true,
          description: format!("Disable service {name}"),
        })
      }

      // ── Process ──
      JfxOperation::KillProcess { name } => {
        let proc_name = crate::policy::validate_process_name(name)
          .map_err(TranslateError::InvalidArgument)?;
        if is_critical_process(&proc_name) {
          return Err(TranslateError::InvalidArgument(format!(
            "KILL_PROCESS on critical process '{name}' is forbidden"
          )));
        }
        Ok(PlatformCommand {
          executable: "taskkill.exe".into(),
          args: vec!["/F".into(), "/IM".into(), proc_name],
          requires_admin: true,
          description: format!("Kill process {name}"),
        })
      }
      JfxOperation::WaitForProcess { name, timeout_secs } => {
        let proc_name = crate::policy::validate_process_name(name)
          .map_err(TranslateError::InvalidArgument)?;
        let timeout = timeout_secs.unwrap_or(60);
        Ok(PlatformCommand {
          executable: "powershell.exe".into(),
          args: vec![
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-Command".into(),
            format!("Wait-Process -Name '{proc_name}' -Timeout {timeout}"),
          ],
          requires_admin: false,
          description: format!("Wait for process {name} (timeout {timeout}s)"),
        })
      }
      JfxOperation::StopProcess { name } => {
        let proc_name = crate::policy::validate_process_name(name)
          .map_err(TranslateError::InvalidArgument)?;
        if is_critical_process(&proc_name) {
          return Err(TranslateError::InvalidArgument(format!(
            "STOP_PROCESS on critical process '{name}' is forbidden"
          )));
        }
        Ok(PlatformCommand {
          executable: "taskkill.exe".into(),
          args: vec!["/IM".into(), proc_name],
          requires_admin: false,
          description: format!("Stop process {name}"),
        })
      }

      // ── Files (no cmd.exe metacharacter interpretation; strict path validation + single-quoted -LiteralPath) ──
      JfxOperation::DeleteFile { path } => {
        let path = validate_windows_path_arg(path)?;
        Ok(PlatformCommand {
          executable: "powershell.exe".into(),
          args: vec![
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-Command".into(),
            format!("Remove-Item -LiteralPath '{path}' -Force"),
          ],
          requires_admin: false,
          description: format!("Delete file {path}"),
        })
      }
      JfxOperation::CopyFile { source, dest } => {
        let source = validate_windows_path_arg(source)?;
        let dest = validate_windows_path_arg(dest)?;
        Ok(PlatformCommand {
          executable: "powershell.exe".into(),
          args: vec![
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-Command".into(),
            format!("Copy-Item -LiteralPath '{source}' -Destination '{dest}' -Force"),
          ],
          requires_admin: false,
          description: format!("Copy {source} to {dest}"),
        })
      }
      JfxOperation::MoveFile { source, dest } => {
        let source = validate_windows_path_arg(source)?;
        let dest = validate_windows_path_arg(dest)?;
        Ok(PlatformCommand {
          executable: "powershell.exe".into(),
          args: vec![
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-Command".into(),
            format!("Move-Item -LiteralPath '{source}' -Destination '{dest}' -Force"),
          ],
          requires_admin: false,
          description: format!("Move {source} to {dest}"),
        })
      }
      JfxOperation::CreateDirectory { path } => {
        let path = validate_windows_path_arg(path)?;
        Ok(PlatformCommand {
          executable: "powershell.exe".into(),
          args: vec![
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-Command".into(),
            format!("New-Item -ItemType Directory -Path '{path}' -Force | Out-Null"),
          ],
          requires_admin: false,
          description: format!("Create directory {path}"),
        })
      }
      JfxOperation::SetPermissions { path, mode } => {
        let path = validate_windows_path_arg(path)?;
        let mode = validate_identifier(mode, "permission mode")?;
        Ok(PlatformCommand {
          executable: "icacls.exe".into(),
          args: vec![path.into(), "/grant".into(), mode.into()],
          requires_admin: true,
          description: format!("Set permissions on {path}"),
        })
      }
      JfxOperation::BackupFile { path, dest } => {
        let path = validate_windows_path_arg(path)?;
        let fallback = format!("{path}.bak");
        let backup = match dest.as_deref() {
          Some(d) => validate_windows_path_arg(d)?,
          None => fallback.as_str(),
        };
        Ok(PlatformCommand {
          executable: "powershell.exe".into(),
          args: vec![
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-Command".into(),
            format!("Copy-Item -LiteralPath '{path}' -Destination '{backup}' -Force"),
          ],
          requires_admin: false,
          description: format!("Backup {path} to {backup}"),
        })
      }
      JfxOperation::RestoreFile { path, dest } => {
        let path = validate_windows_path_arg(path)?;
        let fallback = format!("{path}.bak");
        let source = match dest.as_deref() {
          Some(d) => validate_windows_path_arg(d)?,
          None => fallback.as_str(),
        };
        Ok(PlatformCommand {
          executable: "powershell.exe".into(),
          args: vec![
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-Command".into(),
            format!("Copy-Item -LiteralPath '{source}' -Destination '{path}' -Force"),
          ],
          requires_admin: false,
          description: format!("Restore {path} from {source}"),
        })
      }
      JfxOperation::ModifyConfig { path, key, value } => {
        let path = validate_windows_path_arg(path)?;
        let key = validate_config_key(key)?;
        let value = validate_config_value(value)?;
        let escaped_key = escape_regex_key(key);
        Ok(PlatformCommand {
          executable: "powershell.exe".into(),
          args: vec![
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-Command".into(),
            format!(
              "(Get-Content -LiteralPath '{path}') -replace '^{escaped_key}=.*', '{key}={value}' | Set-Content -LiteralPath '{path}'"
            ),
          ],
          requires_admin: false,
          description: format!("Modify config {path}: {key}={value}"),
        })
      }
      JfxOperation::SetPermission { path, mode } => {
        let path = validate_windows_path_arg(path)?;
        let mode = validate_identifier(mode, "permission mode")?;
        Ok(PlatformCommand {
          executable: "icacls.exe".into(),
          args: vec![path.into(), "/grant".into(), mode.into()],
          requires_admin: true,
          description: format!("Set permission {mode} on {path}"),
        })
      }

      // ── Registry ──
      JfxOperation::SetRegistry { path, key, value } => {
        let key = validate_windows_registry_token(key, false, "key")?;
        let value = validate_windows_registry_token(value, true, "value")?;
        validate_set_registry_target_with_value(path, key, value)?;
        let path = validate_windows_registry_path(path)?;
        Ok(PlatformCommand {
          executable: "reg.exe".into(),
          args: vec![
            "add".into(),
            path.into(),
            "/v".into(),
            key.into(),
            "/d".into(),
            value.into(),
            "/f".into(),
          ],
          requires_admin: true,
          description: format!("Set registry {path}\\{key} = {value}"),
        })
      }
      JfxOperation::DeleteRegistry { path } => {
        validate_delete_registry_target(path)?;
        let path = validate_windows_registry_path(path)?;
        Ok(PlatformCommand {
          executable: "reg.exe".into(),
          args: vec!["delete".into(), path.into(), "/f".into()],
          requires_admin: true,
          description: format!("Delete registry key {path}"),
        })
      }
      JfxOperation::CheckRegistry { path } => {
        let path = validate_windows_registry_path(path)?;
        Ok(PlatformCommand {
          executable: "reg.exe".into(),
          args: vec!["query".into(), path.into()],
          requires_admin: false,
          description: format!("Check registry key {path}"),
        })
      }
      JfxOperation::ReadRegistry { path } => {
        let path = validate_windows_registry_path(path)?;
        Ok(PlatformCommand {
          executable: "reg.exe".into(),
          args: vec!["query".into(), path.into()],
          requires_admin: false,
          description: format!("Read registry key {path}"),
        })
      }

      // ── Network ──
      // `ipconfig.exe /flushdns` succeeds unprivileged on Windows 10/11 without UAC.
      JfxOperation::FlushDns => Ok(PlatformCommand {
        executable: "ipconfig.exe".into(),
        args: vec!["/flushdns".into()],
        requires_admin: false,
        description: "Flush DNS cache".into(),
      }),
      JfxOperation::ResetNetworkAdapter { name } => {
        let name = validate_adapter_name(name)?;
        Ok(PlatformCommand {
          executable: "netsh.exe".into(),
          args: vec![
            "interface".into(),
            "set".into(),
            "interface".into(),
            name.into(),
            "disable".into(),
          ],
          requires_admin: true,
          description: format!("Reset network adapter {name}"),
        })
      }
      JfxOperation::SetDnsServer { adapter, server } => {
        let adapter = validate_adapter_name(adapter)?;
        let server = validate_dns_server(server, false)?;
        Ok(PlatformCommand {
          executable: "netsh.exe".into(),
          args: vec![
            "interface".into(),
            "ip".into(),
            "set".into(),
            "dns".into(),
            adapter.into(),
            "static".into(),
            server.into(),
          ],
          requires_admin: true,
          description: format!("Set DNS server to {server} on {adapter}"),
        })
      }

      // ── Software ──
      // Pin WinGet install/upgrade/repair to `--exact --source winget --disable-interactivity`
      // so a compromised host with a rogue custom WinGet source or substring match
      // cannot hijack package resolution or hang on interactive prompts.
      JfxOperation::InstallPackage { name, version } => {
        let name = crate::policy::validate_package_operand(name)
          .map_err(TranslateError::InvalidArgument)?;
        if let Some(ver) = version.as_deref() {
          crate::policy::validate_package_version_operand(ver)
            .map_err(TranslateError::InvalidArgument)?;
        }
        Ok(PlatformCommand {
          executable: "winget.exe".into(),
          args: vec![
            "install".into(),
            "--id".into(),
            name.clone(),
            "--exact".into(),
            "--source".into(),
            "winget".into(),
            "--silent".into(),
            "--accept-package-agreements".into(),
            "--disable-interactivity".into(),
          ],
          requires_admin: true,
          description: format!("Install package {name}"),
        })
      }
      JfxOperation::UninstallPackage { name } => {
        let name = crate::policy::validate_package_operand(name)
          .map_err(TranslateError::InvalidArgument)?;
        Ok(PlatformCommand {
          executable: "winget.exe".into(),
          args: vec![
            "uninstall".into(),
            "--id".into(),
            name.clone(),
            "--silent".into(),
          ],
          requires_admin: true,
          description: format!("Uninstall package {name}"),
        })
      }
      JfxOperation::UpdatePackage { name, version } => {
        let name = crate::policy::validate_package_operand(name)
          .map_err(TranslateError::InvalidArgument)?;
        if let Some(ver) = version.as_deref() {
          crate::policy::validate_package_version_operand(ver)
            .map_err(TranslateError::InvalidArgument)?;
        }
        Ok(PlatformCommand {
          executable: "winget.exe".into(),
          args: vec![
            "upgrade".into(),
            "--id".into(),
            name.clone(),
            "--exact".into(),
            "--source".into(),
            "winget".into(),
            "--silent".into(),
            "--accept-package-agreements".into(),
            "--disable-interactivity".into(),
          ],
          requires_admin: true,
          description: format!("Update package {name}"),
        })
      }
      JfxOperation::RepairPackage { name } => {
        let name = crate::policy::validate_package_operand(name)
          .map_err(TranslateError::InvalidArgument)?;
        Ok(PlatformCommand {
          executable: "winget.exe".into(),
          args: vec![
            "upgrade".into(),
            "--id".into(),
            name.clone(),
            "--exact".into(),
            "--source".into(),
            "winget".into(),
            "--force".into(),
            "--silent".into(),
            "--accept-package-agreements".into(),
            "--disable-interactivity".into(),
          ],
          requires_admin: true,
          description: format!("Repair package {name}"),
        })
      }

      // ── Cache ──
      JfxOperation::ClearBrowserCache { browser } => {
        let browser = validate_windows_browser_path(browser)?;
        Ok(PlatformCommand {
          executable: "powershell.exe".into(),
          args: vec![
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-Command".into(),
            format!(
              "Remove-Item -Path (Join-Path $env:LOCALAPPDATA '{browser}\\User Data\\Default\\Cache\\*') -Recurse -Force"
            ),
          ],
          requires_admin: false,
          description: format!("Clear browser cache for {browser}"),
        })
      }
      JfxOperation::ClearTempFiles => Ok(PlatformCommand {
        executable: "powershell.exe".into(),
        args: vec![
          "-NoProfile".into(),
          "-NonInteractive".into(),
          "-Command".into(),
          "Remove-Item -Path (Join-Path $env:TEMP '*') -Recurse -Force -ErrorAction SilentlyContinue"
            .into(),
        ],
        requires_admin: false,
        description: "Clear temp files".into(),
      }),
      JfxOperation::ClearThumbnailCache => Ok(PlatformCommand {
        executable: "powershell.exe".into(),
        args: vec![
          "-NoProfile".into(),
          "-NonInteractive".into(),
          "-Command".into(),
          "Remove-Item -Path (Join-Path $env:LOCALAPPDATA 'Microsoft\\Windows\\Explorer\\thumbcache_*.db') -Force -ErrorAction SilentlyContinue"
            .into(),
        ],
        requires_admin: false,
        description: "Clear thumbnail cache".into(),
      }),
      // Executed natively in pure Rust by `justfixit-agent` without any shell.
      // The sentinel executable name is intentionally absent from the OS command
      // whitelist so accidental subprocess dispatch fails closed.
      JfxOperation::ResetWindowsUpdateCache => Ok(PlatformCommand {
        executable: "justfixit-native".into(),
        args: vec!["reset-windows-update-cache".into()],
        requires_admin: true,
        description: "Reset Windows Update cache (SoftwareDistribution\\Download and catroot2)"
          .into(),
      }),
      JfxOperation::ClearPrintQueue => Ok(PlatformCommand {
        executable: "justfixit-native".into(),
        args: vec!["clear-print-queue".into()],
        requires_admin: true,
        description: "Clear pending print jobs from Windows Print Spooler queue".into(),
      }),

      // ── System ──
      JfxOperation::Reboot => Ok(PlatformCommand {
        executable: "shutdown.exe".into(),
        args: vec!["/r".into(), "/t".into(), "0".into()],
        requires_admin: true,
        description: "Reboot system".into(),
      }),
      JfxOperation::RunSystemTool { tool, args } => {
        let canonical = validate_system_tool(tool)?;
        validate_system_tool_invocation(canonical, args)?;
        let exe_base = if canonical == "diskcleanup" {
          "cleanmgr"
        } else {
          canonical
        };
        Ok(PlatformCommand {
          executable: format!("{exe_base}.exe"),
          args: args.clone(),
          requires_admin: true,
          description: format!("Run system tool: {canonical}"),
        })
      }

      // ── Diagnostics ──
      JfxOperation::CheckService { name } => {
        let name = validate_identifier(name, "service name")?;
        Ok(PlatformCommand {
          executable: "sc.exe".into(),
          args: vec!["query".into(), name.into()],
          requires_admin: false,
          description: format!("Check service {name}"),
        })
      }
      JfxOperation::CheckProcess { name } => {
        let name = validate_identifier(name, "process name")?;
        Ok(PlatformCommand {
          executable: "tasklist.exe".into(),
          args: vec!["/FI".into(), format!("IMAGENAME eq {name}")],
          requires_admin: false,
          description: format!("Check process {name}"),
        })
      }
      JfxOperation::CheckFile { path } => {
        let path = validate_windows_readonly_path_arg(path)?;
        Ok(PlatformCommand {
          executable: "powershell.exe".into(),
          args: vec![
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-Command".into(),
            format!("if (Test-Path -LiteralPath '{path}') {{ Write-Output 'EXISTS' }}"),
          ],
          requires_admin: false,
          description: format!("Check file exists: {path}"),
        })
      }
      JfxOperation::CheckDisk { path, .. } => {
        let drive_letter = validate_windows_drive(path.as_deref().unwrap_or("C:"))?;
        Ok(PlatformCommand {
          executable: "powershell.exe".into(),
          args: vec![
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-Command".into(),
            format!("Get-PSDrive -Name '{drive_letter}' | Select-Object Free"),
          ],
          requires_admin: false,
          description: format!("Check disk space for {drive_letter}:"),
        })
      }
      JfxOperation::CheckNetwork { target } => {
        let host =
          validate_hostname_or_ip(target.as_deref().unwrap_or("8.8.8.8"), "network target")?;
        Ok(PlatformCommand {
          executable: "ping.exe".into(),
          args: vec!["-n".into(), "1".into(), host.into()],
          requires_admin: false,
          description: format!("Check network connectivity to {host}"),
        })
      }
      JfxOperation::CheckDns { domain } => {
        let host = validate_hostname_or_ip(domain.as_deref().unwrap_or("google.com"), "DNS domain")?;
        Ok(PlatformCommand {
          executable: "nslookup.exe".into(),
          args: vec![host.into()],
          requires_admin: false,
          description: format!("Check DNS resolution for {host}"),
        })
      }
      JfxOperation::CheckPort { port } => Ok(PlatformCommand {
        executable: "powershell.exe".into(),
        args: vec![
          "-NoProfile".into(),
          "-NonInteractive".into(),
          "-Command".into(),
          format!("Test-NetConnection -Port {port} -InformationLevel Quiet"),
        ],
        requires_admin: false,
        description: format!("Check port {port}"),
      }),
      JfxOperation::ReadFileContent { path } => {
        super::validate_read_content_path_arg(path)?;
        let path = validate_windows_path_arg(path)?;
        Ok(PlatformCommand {
          executable: "powershell.exe".into(),
          args: vec![
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-Command".into(),
            format!("Get-Content -LiteralPath '{path}' -Raw"),
          ],
          requires_admin: false,
          description: format!("Read file content: {path}"),
        })
      }
      JfxOperation::ListInstalledSoftware => Ok(PlatformCommand {
        executable: "powershell.exe".into(),
        args: vec![
          "-NoProfile".into(),
          "-NonInteractive".into(),
          "-Command".into(),
          "Get-Package | Select-Object Name,Version".into(),
        ],
        requires_admin: false,
        description: "List installed software".into(),
      }),
      JfxOperation::GetOsVersion => Ok(PlatformCommand {
        executable: "powershell.exe".into(),
        args: vec![
          "-NoProfile".into(),
          "-NonInteractive".into(),
          "-Command".into(),
          "[System.Environment]::OSVersion.VersionString".into(),
        ],
        requires_admin: false,
        description: "Get Windows version".into(),
      }),
      JfxOperation::GetSystemInfo => Ok(PlatformCommand {
        executable: "systeminfo.exe".into(),
        args: vec![],
        requires_admin: false,
        description: "Get system info".into(),
      }),
      JfxOperation::CheckPermission { path } => {
        let path = validate_windows_readonly_path_arg(path)?;
        Ok(PlatformCommand {
          executable: "icacls.exe".into(),
          args: vec![path.into()],
          requires_admin: false,
          description: format!("Check permission of {path}"),
        })
      }

      // ── Flow Control ──
      JfxOperation::Wait { seconds } => Ok(PlatformCommand {
        executable: "powershell.exe".into(),
        args: vec![
          "-NoProfile".into(),
          "-NonInteractive".into(),
          "-Command".into(),
          format!("Start-Sleep -Seconds {seconds}"),
        ],
        requires_admin: false,
        description: format!("Wait {seconds} seconds"),
      }),
      JfxOperation::Log { message } => Ok(PlatformCommand {
        executable: "noop".into(),
        args: vec![],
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

  fn t() -> WindowsTranslator {
    WindowsTranslator
  }

  #[test]
  fn platform_name() {
    assert_eq!(t().platform_name(), "windows");
  }

  // ── Services ──

  #[test]
  fn restart_service() {
    let cmd = t()
      .translate(&JfxOperation::RestartService {
        name: "Spooler".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "sc.exe");
    assert_eq!(cmd.args, ["stop", "Spooler"]);
    assert!(cmd.requires_admin);
  }

  #[test]
  fn start_service() {
    let cmd = t()
      .translate(&JfxOperation::StartService {
        name: "wuauserv".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "sc.exe");
    assert_eq!(cmd.args, ["start", "wuauserv"]);
    assert!(cmd.requires_admin);
  }

  #[test]
  fn stop_service() {
    let cmd = t()
      .translate(&JfxOperation::StopService {
        name: "wuauserv".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "sc.exe");
    assert_eq!(cmd.args, ["stop", "wuauserv"]);
  }

  #[test]
  fn enable_service() {
    let cmd = t()
      .translate(&JfxOperation::EnableService {
        name: "Spooler".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "sc.exe");
    assert_eq!(cmd.args, ["config", "Spooler", "start=auto"]);
  }

  #[test]
  fn disable_service() {
    let cmd = t()
      .translate(&JfxOperation::DisableService {
        name: "Spooler".into(),
      })
      .unwrap();
    assert_eq!(cmd.args, ["config", "Spooler", "start=disabled"]);
  }

  // ── Process ──

  #[test]
  fn kill_process() {
    let cmd = t()
      .translate(&JfxOperation::KillProcess {
        name: "notepad.exe".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "taskkill.exe");
    assert_eq!(cmd.args, ["/F", "/IM", "notepad.exe"]);
    assert!(cmd.requires_admin);
  }

  #[test]
  fn wait_for_process() {
    let cmd = t()
      .translate(&JfxOperation::WaitForProcess {
        name: "explorer".into(),
        timeout_secs: Some(30),
      })
      .unwrap();
    assert_eq!(cmd.executable, "powershell.exe");
    assert_eq!(cmd.args[0], "-NoProfile");
    assert_eq!(cmd.args[1], "-NonInteractive");
    assert_eq!(cmd.args[2], "-Command");
    assert!(cmd.args[3].contains("Wait-Process"));
    assert!(cmd.args[3].contains("30"));
  }

  // ── Files ──

  #[test]
  fn delete_file() {
    let cmd = t()
      .translate(&JfxOperation::DeleteFile {
        path: "C:\\Temp\\junk.txt".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "powershell.exe");
    assert_eq!(
      cmd.args,
      [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "Remove-Item -LiteralPath 'C:\\Temp\\junk.txt' -Force"
      ]
    );
  }

  #[test]
  fn delete_file_denied_windows() {
    let err = t()
      .translate(&JfxOperation::DeleteFile {
        path: "C:\\Windows".into(),
      })
      .unwrap_err();
    assert_eq!(err, TranslateError::DeniedPath("C:\\Windows".into()));
  }

  #[test]
  fn delete_file_denied_system32() {
    let err = t()
      .translate(&JfxOperation::DeleteFile {
        path: "C:\\Windows\\System32".into(),
      })
      .unwrap_err();
    assert!(matches!(err, TranslateError::DeniedPath(_)));
  }

  #[test]
  fn delete_file_denied_program_files() {
    let err = t()
      .translate(&JfxOperation::DeleteFile {
        path: "C:\\Program Files".into(),
      })
      .unwrap_err();
    assert!(matches!(err, TranslateError::DeniedPath(_)));
  }

  #[test]
  fn copy_file() {
    let cmd = t()
      .translate(&JfxOperation::CopyFile {
        source: "C:\\a.txt".into(),
        dest: "C:\\b.txt".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "powershell.exe");
    assert_eq!(
      cmd.args,
      [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "Copy-Item -LiteralPath 'C:\\a.txt' -Destination 'C:\\b.txt' -Force"
      ]
    );
  }

  #[test]
  fn move_file() {
    let cmd = t()
      .translate(&JfxOperation::MoveFile {
        source: "C:\\a.txt".into(),
        dest: "C:\\b.txt".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "powershell.exe");
    assert_eq!(
      cmd.args,
      [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "Move-Item -LiteralPath 'C:\\a.txt' -Destination 'C:\\b.txt' -Force"
      ]
    );
  }

  #[test]
  fn create_directory() {
    let cmd = t()
      .translate(&JfxOperation::CreateDirectory {
        path: "C:\\NewDir".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "powershell.exe");
    assert!(cmd.args[3].contains("New-Item -ItemType Directory -Path 'C:\\NewDir'"));
  }

  #[test]
  fn set_permissions() {
    let cmd = t()
      .translate(&JfxOperation::SetPermissions {
        path: "C:\\file.txt".into(),
        mode: "Users:F".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "icacls.exe");
    assert_eq!(cmd.args, ["C:\\file.txt", "/grant", "Users:F"]);
    assert!(cmd.requires_admin);
  }

  // ── Registry ──

  #[test]
  fn set_registry() {
    let cmd = t()
      .translate(&JfxOperation::SetRegistry {
        path: "HKLM\\Software\\Test".into(),
        key: "MyValue".into(),
        value: "123".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "reg.exe");
    assert_eq!(
      cmd.args,
      [
        "add",
        "HKLM\\Software\\Test",
        "/v",
        "MyValue",
        "/d",
        "123",
        "/f"
      ]
    );
    assert!(cmd.requires_admin);
  }

  #[test]
  fn delete_registry() {
    assert!(matches!(
      t().translate(&JfxOperation::DeleteRegistry {
        path: "HKLM\\Software\\Test".into(),
      }),
      Err(TranslateError::InvalidArgument(_))
    ));
    let cmd = t()
      .translate(&JfxOperation::DeleteRegistry {
        path: "HKLM\\Software\\JustFixItTest\\SubKey".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "reg.exe");
    assert_eq!(
      cmd.args,
      ["delete", "HKLM\\Software\\JustFixItTest\\SubKey", "/f"]
    );
  }

  #[test]
  fn check_registry() {
    let cmd = t()
      .translate(&JfxOperation::CheckRegistry {
        path: "HKLM\\Software".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "reg.exe");
    assert_eq!(cmd.args, ["query", "HKLM\\Software"]);
  }

  #[test]
  fn read_registry() {
    let cmd = t()
      .translate(&JfxOperation::ReadRegistry {
        path: "HKCU\\Software".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "reg.exe");
    assert_eq!(cmd.args, ["query", "HKCU\\Software"]);
  }

  // ── Network ──

  #[test]
  fn flush_dns() {
    let cmd = t().translate(&JfxOperation::FlushDns).unwrap();
    assert_eq!(cmd.executable, "ipconfig.exe");
    assert_eq!(cmd.args, ["/flushdns"]);
    assert!(!cmd.requires_admin);
  }

  #[test]
  fn reset_network_adapter() {
    let cmd = t()
      .translate(&JfxOperation::ResetNetworkAdapter {
        name: "Wi-Fi".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "netsh.exe");
    assert!(cmd.args.contains(&"Wi-Fi".to_string()));
    assert!(cmd.requires_admin);
  }

  #[test]
  fn set_dns_server() {
    let cmd = t()
      .translate(&JfxOperation::SetDnsServer {
        adapter: "Ethernet".into(),
        server: "8.8.8.8".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "netsh.exe");
    assert!(cmd.args.contains(&"8.8.8.8".to_string()));
  }

  // ── Software ──

  #[test]
  fn install_package() {
    let cmd = t()
      .translate(&JfxOperation::InstallPackage {
        name: "Mozilla.Firefox".into(),
        version: None,
      })
      .unwrap();
    assert_eq!(cmd.executable, "winget.exe");
    assert_eq!(
      cmd.args,
      vec![
        "install",
        "--id",
        "Mozilla.Firefox",
        "--exact",
        "--source",
        "winget",
        "--silent",
        "--accept-package-agreements",
        "--disable-interactivity",
      ]
    );
    assert!(cmd.requires_admin);
  }

  #[test]
  fn uninstall_package() {
    let cmd = t()
      .translate(&JfxOperation::UninstallPackage {
        name: "Mozilla.Firefox".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "winget.exe");
    assert_eq!(cmd.args[0], "uninstall");
  }

  #[test]
  fn update_package() {
    let cmd = t()
      .translate(&JfxOperation::UpdatePackage {
        name: "Git.Git".into(),
        version: None,
      })
      .unwrap();
    assert_eq!(cmd.executable, "winget.exe");
    assert_eq!(
      cmd.args,
      vec![
        "upgrade",
        "--id",
        "Git.Git",
        "--exact",
        "--source",
        "winget",
        "--silent",
        "--accept-package-agreements",
        "--disable-interactivity",
      ]
    );
    assert!(cmd.requires_admin);
  }

  #[test]
  fn repair_package() {
    let cmd = t()
      .translate(&JfxOperation::RepairPackage {
        name: "SomeApp".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "winget.exe");
    assert_eq!(
      cmd.args,
      vec![
        "upgrade",
        "--id",
        "SomeApp",
        "--exact",
        "--source",
        "winget",
        "--force",
        "--silent",
        "--accept-package-agreements",
        "--disable-interactivity",
      ]
    );
    assert!(cmd.requires_admin);
  }

  // ── Cache ──

  #[test]
  fn clear_browser_cache() {
    let cmd = t()
      .translate(&JfxOperation::ClearBrowserCache {
        browser: "Google\\Chrome".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "powershell.exe");
    assert!(cmd.args[3].contains("Remove-Item"));
    assert!(cmd.args[3].contains("Google\\Chrome"));
  }

  #[test]
  fn clear_temp_files() {
    let cmd = t().translate(&JfxOperation::ClearTempFiles).unwrap();
    assert_eq!(cmd.executable, "powershell.exe");
    assert!(cmd.args[3].contains("$env:TEMP"));
  }

  #[test]
  fn clear_thumbnail_cache() {
    let cmd = t().translate(&JfxOperation::ClearThumbnailCache).unwrap();
    assert_eq!(cmd.executable, "powershell.exe");
    assert!(cmd.args[3].contains("thumbcache_"));
  }

  // ── System ──

  #[test]
  fn reboot() {
    let cmd = t().translate(&JfxOperation::Reboot).unwrap();
    assert_eq!(cmd.executable, "shutdown.exe");
    assert_eq!(cmd.args, ["/r", "/t", "0"]);
    assert!(cmd.requires_admin);
  }

  #[test]
  fn run_system_tool() {
    let cmd = t()
      .translate(&JfxOperation::RunSystemTool {
        tool: "sfc".into(),
        args: vec!["/scannow".into()],
      })
      .unwrap();
    assert_eq!(cmd.executable, "sfc.exe");
    assert_eq!(cmd.args, ["/scannow"]);
  }

  // ── Diagnostics ──

  #[test]
  fn check_service() {
    let cmd = t()
      .translate(&JfxOperation::CheckService {
        name: "Spooler".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "sc.exe");
    assert_eq!(cmd.args, ["query", "Spooler"]);
  }

  #[test]
  fn check_process() {
    let cmd = t()
      .translate(&JfxOperation::CheckProcess {
        name: "explorer.exe".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "tasklist.exe");
    assert!(cmd.args[1].contains("explorer.exe"));
  }

  #[test]
  fn check_file() {
    let cmd = t()
      .translate(&JfxOperation::CheckFile {
        path: "C:\\test.txt".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "powershell.exe");
    assert!(cmd.args[3].contains("Test-Path -LiteralPath 'C:\\test.txt'"));
  }

  #[test]
  fn check_disk() {
    let cmd = t()
      .translate(&JfxOperation::CheckDisk {
        path: Some("C:".into()),
        min_gb: None,
      })
      .unwrap();
    assert_eq!(cmd.executable, "powershell.exe");
    assert!(cmd.args[3].contains("Get-PSDrive"));
  }

  #[test]
  fn check_network() {
    let cmd = t()
      .translate(&JfxOperation::CheckNetwork { target: None })
      .unwrap();
    assert_eq!(cmd.executable, "ping.exe");
    assert_eq!(cmd.args, ["-n", "1", "8.8.8.8"]);
  }

  #[test]
  fn check_dns() {
    let cmd = t()
      .translate(&JfxOperation::CheckDns {
        domain: Some("example.com".into()),
      })
      .unwrap();
    assert_eq!(cmd.executable, "nslookup.exe");
    assert_eq!(cmd.args, ["example.com"]);
  }

  #[test]
  fn check_port() {
    let cmd = t()
      .translate(&JfxOperation::CheckPort { port: 443 })
      .unwrap();
    assert_eq!(cmd.executable, "powershell.exe");
    assert!(cmd.args[3].contains("Test-NetConnection"));
    assert!(cmd.args[3].contains("443"));
  }

  #[test]
  fn read_file_content() {
    let cmd = t()
      .translate(&JfxOperation::ReadFileContent {
        path: "C:\\test.txt".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "powershell.exe");
    assert_eq!(
      cmd.args,
      [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "Get-Content -LiteralPath 'C:\\test.txt' -Raw"
      ]
    );
  }

  #[test]
  fn list_installed_software() {
    let cmd = t().translate(&JfxOperation::ListInstalledSoftware).unwrap();
    assert_eq!(cmd.executable, "powershell.exe");
    assert!(cmd.args[3].contains("Get-Package"));
  }

  #[test]
  fn get_os_version() {
    let cmd = t().translate(&JfxOperation::GetOsVersion).unwrap();
    assert_eq!(cmd.executable, "powershell.exe");
    assert!(cmd.args[3].contains("OSVersion"));
  }

  #[test]
  fn get_system_info() {
    let cmd = t().translate(&JfxOperation::GetSystemInfo).unwrap();
    assert_eq!(cmd.executable, "systeminfo.exe");
  }

  // ── Flow ──

  #[test]
  fn wait() {
    let cmd = t().translate(&JfxOperation::Wait { seconds: 10 }).unwrap();
    assert_eq!(cmd.executable, "powershell.exe");
    assert!(cmd.args[3].contains("Start-Sleep"));
    assert!(cmd.args[3].contains("10"));
  }

  #[test]
  fn log() {
    let cmd = t()
      .translate(&JfxOperation::Log {
        message: "hello".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "noop");
    assert_eq!(cmd.args, Vec::<String>::new());
  }

  #[test]
  fn verify_noop() {
    let cmd = t()
      .translate(&JfxOperation::Verify {
        criteria: "test".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "noop");
  }

  // ── Edge Cases ──

  #[test]
  fn windows_backslash_path() {
    let cmd = t()
      .translate(&JfxOperation::DeleteFile {
        path: "C:\\Users\\alice\\Desktop\\file.txt".into(),
      })
      .unwrap();
    assert!(cmd.args[3].contains("C:\\Users\\alice\\Desktop\\file.txt"));
  }

  #[test]
  fn path_with_spaces_windows() {
    assert!(matches!(
      t().translate(&JfxOperation::DeleteFile {
        path: "C:\\Program Files (x86)\\App\\file.txt".into(),
      }),
      Err(TranslateError::DeniedPath(_))
    ));
    let cmd = t()
      .translate(&JfxOperation::DeleteFile {
        path: "C:\\Users\\alice\\My Documents\\file.txt".into(),
      })
      .unwrap();
    assert!(cmd.args[3].contains("C:\\Users\\alice\\My Documents\\file.txt"));
  }

  // ── Security regressions (#187) ──

  #[test]
  fn sec187_rejects_cmd_and_powershell_injection_on_windows() {
    assert!(matches!(
      t().translate(&JfxOperation::DeleteFile {
        path: "C:\\Temp\\a.txt & calc.exe".into(),
      }),
      Err(TranslateError::InvalidArgument(_))
    ));
    assert!(matches!(
      t().translate(&JfxOperation::DeleteFile {
        path: "C:\\Temp\\a'; Start-Process calc; '".into(),
      }),
      Err(TranslateError::InvalidArgument(_))
    ));
    assert!(matches!(
      t().translate(&JfxOperation::WaitForProcess {
        name: "explorer'; calc.exe #".into(),
        timeout_secs: Some(5),
      }),
      Err(TranslateError::InvalidArgument(_))
    ));
    assert!(matches!(
      t().translate(&JfxOperation::RepairPackage {
        name: "App'; Start-Process calc #".into(),
      }),
      Err(TranslateError::InvalidArgument(_))
    ));
    assert!(matches!(
      t().translate(&JfxOperation::ClearBrowserCache {
        browser: "..\\..\\Windows".into(),
      }),
      Err(TranslateError::InvalidArgument(_))
    ));
    assert!(matches!(
      t().translate(&JfxOperation::CheckDisk {
        path: Some("C'; Start-Process calc #".into()),
        min_gb: None,
      }),
      Err(TranslateError::InvalidArgument(_))
    ));
    assert!(matches!(
      t().translate(&JfxOperation::RunSystemTool {
        tool: "powershell".into(),
        args: vec![],
      }),
      Err(TranslateError::DisallowedTool(_))
    ));
    // PowerShell treats Unicode right single quotation mark (U+2019) as a string delimiter
    assert!(matches!(
      t().translate(&JfxOperation::DeleteFile {
        path: "C:\\Temp\\a\u{2019} ; Start-Process calc ; \u{2019}".into(),
      }),
      Err(TranslateError::InvalidArgument(_))
    ));
    assert!(matches!(
      t().translate(&JfxOperation::ModifyConfig {
        path: "C:\\Temp\\app.ini".into(),
        key: "mode".into(),
        value: "ok\u{2019}; calc.exe".into(),
      }),
      Err(TranslateError::InvalidArgument(_))
    ));
    assert!(matches!(
      t().translate(&JfxOperation::SetRegistry {
        path: "/f".into(),
        key: "k".into(),
        value: "v".into(),
      }),
      Err(TranslateError::InvalidArgument(_))
    ));
    // Forward-slash & traversal denied-path bypasses + icacls leading '/' option injection
    assert!(matches!(
      t().translate(&JfxOperation::DeleteFile {
        path: "C:/Windows".into(),
      }),
      Err(TranslateError::DeniedPath(_))
    ));
    assert!(matches!(
      t().translate(&JfxOperation::DeleteFile {
        path: "C:\\Temp\\..\\Windows\\System32".into(),
      }),
      Err(TranslateError::DeniedPath(_))
    ));
    assert!(matches!(
      t().translate(&JfxOperation::CheckPermission {
        path: "/reset".into(),
      }),
      Err(TranslateError::InvalidArgument(_))
    ));
    assert!(matches!(
      t().translate(&JfxOperation::SetPermissions {
        path: "C:\\Users\\*".into(),
        mode: "Users:F".into(),
      }),
      Err(TranslateError::InvalidArgument(_))
    ));
  }

  #[test]
  fn windows_translator_blocks_critical_services_and_processes() {
    assert!(
      t()
        .translate(&JfxOperation::StopService {
          name: "WinDefend".into(),
        })
        .is_err()
    );
    assert!(
      t()
        .translate(&JfxOperation::DisableService {
          name: "cryptsvc".into(),
        })
        .is_err()
    );
    // Transient `STOP_SERVICE 'cryptsvc'` remains allowed for Windows Update cache reset
    assert!(
      t()
        .translate(&JfxOperation::StopService {
          name: "cryptsvc".into(),
        })
        .is_ok()
    );
    assert!(
      t()
        .translate(&JfxOperation::KillProcess {
          name: "lsass.exe".into(),
        })
        .is_err()
    );
    assert!(
      t()
        .translate(&JfxOperation::StopProcess {
          name: "lsass.exe".into(),
        })
        .is_err()
    );
  }
}
