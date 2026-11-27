//! Windows platform command translation.
//!
//! Translates JFX operations into Windows-native commands (sc.exe, reg.exe, etc.).

use super::{JfxOperation, PlatformCommand, PlatformTranslator, TranslateError, is_denied_path};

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
      JfxOperation::RestartService { name } => Ok(PlatformCommand {
        executable: "sc.exe".into(),
        args: vec!["stop".into(), name.clone()],
        requires_admin: true,
        description: format!("Restart service {name} (stop phase)"),
      }),
      JfxOperation::StartService { name } => Ok(PlatformCommand {
        executable: "sc.exe".into(),
        args: vec!["start".into(), name.clone()],
        requires_admin: true,
        description: format!("Start service {name}"),
      }),
      JfxOperation::StopService { name } => Ok(PlatformCommand {
        executable: "sc.exe".into(),
        args: vec!["stop".into(), name.clone()],
        requires_admin: true,
        description: format!("Stop service {name}"),
      }),
      JfxOperation::EnableService { name } => Ok(PlatformCommand {
        executable: "sc.exe".into(),
        args: vec!["config".into(), name.clone(), "start=auto".into()],
        requires_admin: true,
        description: format!("Enable service {name}"),
      }),
      JfxOperation::DisableService { name } => Ok(PlatformCommand {
        executable: "sc.exe".into(),
        args: vec!["config".into(), name.clone(), "start=disabled".into()],
        requires_admin: true,
        description: format!("Disable service {name}"),
      }),

      // ── Process ──
      JfxOperation::KillProcess { name } => Ok(PlatformCommand {
        executable: "taskkill.exe".into(),
        args: vec!["/F".into(), "/IM".into(), name.clone()],
        requires_admin: true,
        description: format!("Kill process {name}"),
      }),
      JfxOperation::WaitForProcess { name, timeout_secs } => {
        let timeout = timeout_secs.unwrap_or(60);
        Ok(PlatformCommand {
          executable: "powershell.exe".into(),
          args: vec![
            "-Command".into(),
            format!("Wait-Process -Name \"{name}\" -Timeout {timeout}"),
          ],
          requires_admin: false,
          description: format!("Wait for process {name} (timeout {timeout}s)"),
        })
      }
      JfxOperation::StopProcess { name } => Ok(PlatformCommand {
        executable: "taskkill.exe".into(),
        args: vec!["/IM".into(), name.clone()],
        requires_admin: false,
        description: format!("Stop process {name}"),
      }),

      // ── Files ──
      JfxOperation::DeleteFile { path } => {
        if is_denied_path(path) {
          return Err(TranslateError::DeniedPath(path.clone()));
        }
        Ok(PlatformCommand {
          executable: "cmd.exe".into(),
          args: vec!["/c".into(), "del".into(), "/F".into(), path.clone()],
          requires_admin: false,
          description: format!("Delete file {path}"),
        })
      }
      JfxOperation::CopyFile { source, dest } => Ok(PlatformCommand {
        executable: "cmd.exe".into(),
        args: vec![
          "/c".into(),
          "copy".into(),
          "/Y".into(),
          source.clone(),
          dest.clone(),
        ],
        requires_admin: false,
        description: format!("Copy {source} to {dest}"),
      }),
      JfxOperation::MoveFile { source, dest } => Ok(PlatformCommand {
        executable: "cmd.exe".into(),
        args: vec![
          "/c".into(),
          "move".into(),
          "/Y".into(),
          source.clone(),
          dest.clone(),
        ],
        requires_admin: false,
        description: format!("Move {source} to {dest}"),
      }),
      JfxOperation::CreateDirectory { path } => Ok(PlatformCommand {
        executable: "cmd.exe".into(),
        args: vec!["/c".into(), "mkdir".into(), path.clone()],
        requires_admin: false,
        description: format!("Create directory {path}"),
      }),
      JfxOperation::SetPermissions { path, mode } => Ok(PlatformCommand {
        executable: "icacls.exe".into(),
        args: vec![path.clone(), "/grant".into(), mode.clone()],
        requires_admin: true,
        description: format!("Set permissions on {path}"),
      }),
      JfxOperation::BackupFile { path, dest } => {
        let fallback = format!("{path}.bak");
        let backup = dest.as_deref().unwrap_or(&fallback);
        Ok(PlatformCommand {
          executable: "cmd.exe".into(),
          args: vec![
            "/c".into(),
            "copy".into(),
            "/Y".into(),
            path.clone(),
            backup.to_string(),
          ],
          requires_admin: false,
          description: format!("Backup {path} to {backup}"),
        })
      }
      JfxOperation::RestoreFile { path, dest } => {
        let fallback = format!("{path}.bak");
        let source = dest.as_deref().unwrap_or(&fallback);
        Ok(PlatformCommand {
          executable: "cmd.exe".into(),
          args: vec![
            "/c".into(),
            "copy".into(),
            "/Y".into(),
            source.to_string(),
            path.clone(),
          ],
          requires_admin: false,
          description: format!("Restore {path} from {source}"),
        })
      }
      JfxOperation::ModifyConfig { path, key, value } => Ok(PlatformCommand {
        executable: "powershell.exe".into(),
        args: vec![
          "-Command".into(),
          format!(
            "(Get-Content \"{path}\") -replace '^{key}=.*', '{key}={value}' | Set-Content \"{path}\""
          ),
        ],
        requires_admin: false,
        description: format!("Modify config {path}: {key}={value}"),
      }),
      JfxOperation::SetPermission { path, mode } => Ok(PlatformCommand {
        executable: "icacls.exe".into(),
        args: vec![path.clone(), "/grant".into(), mode.clone()],
        requires_admin: true,
        description: format!("Set permission {mode} on {path}"),
      }),

      // ── Registry ──
      JfxOperation::SetRegistry { path, key, value } => Ok(PlatformCommand {
        executable: "reg.exe".into(),
        args: vec![
          "add".into(),
          path.clone(),
          "/v".into(),
          key.clone(),
          "/d".into(),
          value.clone(),
          "/f".into(),
        ],
        requires_admin: true,
        description: format!("Set registry {path}\\{key} = {value}"),
      }),
      JfxOperation::DeleteRegistry { path } => Ok(PlatformCommand {
        executable: "reg.exe".into(),
        args: vec!["delete".into(), path.clone(), "/f".into()],
        requires_admin: true,
        description: format!("Delete registry key {path}"),
      }),
      JfxOperation::CheckRegistry { path } => Ok(PlatformCommand {
        executable: "reg.exe".into(),
        args: vec!["query".into(), path.clone()],
        requires_admin: false,
        description: format!("Check registry key {path}"),
      }),
      JfxOperation::ReadRegistry { path } => Ok(PlatformCommand {
        executable: "reg.exe".into(),
        args: vec!["query".into(), path.clone()],
        requires_admin: false,
        description: format!("Read registry key {path}"),
      }),

      // ── Network ──
      JfxOperation::FlushDns => Ok(PlatformCommand {
        executable: "ipconfig.exe".into(),
        args: vec!["/flushdns".into()],
        requires_admin: true,
        description: "Flush DNS cache".into(),
      }),
      JfxOperation::ResetNetworkAdapter { name } => Ok(PlatformCommand {
        executable: "netsh.exe".into(),
        args: vec![
          "interface".into(),
          "set".into(),
          "interface".into(),
          format!("\"{name}\""),
          "disable".into(),
        ],
        requires_admin: true,
        description: format!("Reset network adapter {name}"),
      }),
      JfxOperation::SetDnsServer { adapter, server } => Ok(PlatformCommand {
        executable: "netsh.exe".into(),
        args: vec![
          "interface".into(),
          "ip".into(),
          "set".into(),
          "dns".into(),
          format!("\"{adapter}\""),
          "static".into(),
          server.clone(),
        ],
        requires_admin: true,
        description: format!("Set DNS server to {server} on {adapter}"),
      }),

      // ── Software ──
      JfxOperation::InstallPackage { name, .. } => Ok(PlatformCommand {
        executable: "winget.exe".into(),
        args: vec![
          "install".into(),
          "--id".into(),
          name.clone(),
          "--silent".into(),
          "--accept-package-agreements".into(),
        ],
        requires_admin: true,
        description: format!("Install package {name}"),
      }),
      JfxOperation::UninstallPackage { name } => Ok(PlatformCommand {
        executable: "winget.exe".into(),
        args: vec![
          "uninstall".into(),
          "--id".into(),
          name.clone(),
          "--silent".into(),
        ],
        requires_admin: true,
        description: format!("Uninstall package {name}"),
      }),
      JfxOperation::UpdatePackage { name, .. } => Ok(PlatformCommand {
        executable: "winget.exe".into(),
        args: vec![
          "upgrade".into(),
          "--id".into(),
          name.clone(),
          "--silent".into(),
          "--accept-package-agreements".into(),
        ],
        requires_admin: true,
        description: format!("Update package {name}"),
      }),
      JfxOperation::RepairPackage { name } => Ok(PlatformCommand {
        executable: "powershell.exe".into(),
        args: vec![
          "-Command".into(),
          format!(
            "Get-Package \"{name}\" | ForEach-Object {{ & $_.Meta.Attributes[\"UninstallString\"] /repair }}"
          ),
        ],
        requires_admin: true,
        description: format!("Repair package {name}"),
      }),

      // ── Cache ──
      JfxOperation::ClearBrowserCache { browser } => Ok(PlatformCommand {
        executable: "powershell.exe".into(),
        args: vec![
          "-Command".into(),
          format!(
            "Remove-Item -Path \"$env:LOCALAPPDATA\\{browser}\\User Data\\Default\\Cache\\*\" -Recurse -Force"
          ),
        ],
        requires_admin: false,
        description: format!("Clear browser cache for {browser}"),
      }),
      JfxOperation::ClearTempFiles => Ok(PlatformCommand {
        executable: "cmd.exe".into(),
        args: vec![
          "/c".into(),
          "del".into(),
          "/q/f/s".into(),
          "%TEMP%\\*".into(),
        ],
        requires_admin: false,
        description: "Clear temp files".into(),
      }),
      JfxOperation::ClearThumbnailCache => Ok(PlatformCommand {
        executable: "cmd.exe".into(),
        args: vec![
          "/c".into(),
          "del".into(),
          "/f/s/q".into(),
          "%LOCALAPPDATA%\\Microsoft\\Windows\\Explorer\\thumbcache_*.db".into(),
        ],
        requires_admin: false,
        description: "Clear thumbnail cache".into(),
      }),

      // ── System ──
      JfxOperation::Reboot => Ok(PlatformCommand {
        executable: "shutdown.exe".into(),
        args: vec!["/r".into(), "/t".into(), "0".into()],
        requires_admin: true,
        description: "Reboot system".into(),
      }),
      JfxOperation::RunSystemTool { tool, args } => Ok(PlatformCommand {
        executable: format!("{tool}.exe"),
        args: args.clone(),
        requires_admin: true,
        description: format!("Run system tool: {tool}"),
      }),

      // ── Diagnostics ──
      JfxOperation::CheckService { name } => Ok(PlatformCommand {
        executable: "sc.exe".into(),
        args: vec!["query".into(), name.clone()],
        requires_admin: false,
        description: format!("Check service {name}"),
      }),
      JfxOperation::CheckProcess { name } => Ok(PlatformCommand {
        executable: "tasklist.exe".into(),
        args: vec!["/FI".into(), format!("IMAGENAME eq {name}")],
        requires_admin: false,
        description: format!("Check process {name}"),
      }),
      JfxOperation::CheckFile { path } => Ok(PlatformCommand {
        executable: "cmd.exe".into(),
        args: vec![
          "/c".into(),
          "if".into(),
          "exist".into(),
          path.clone(),
          "echo".into(),
          "EXISTS".into(),
        ],
        requires_admin: false,
        description: format!("Check file exists: {path}"),
      }),
      JfxOperation::CheckDisk { path, .. } => {
        let drive = path.as_deref().unwrap_or("C:");
        Ok(PlatformCommand {
          executable: "powershell.exe".into(),
          args: vec![
            "-Command".into(),
            format!("Get-PSDrive {drive} | Select-Object Free"),
          ],
          requires_admin: false,
          description: format!("Check disk space for {drive}"),
        })
      }
      JfxOperation::CheckNetwork { target } => {
        let host = target.as_deref().unwrap_or("8.8.8.8");
        Ok(PlatformCommand {
          executable: "ping.exe".into(),
          args: vec!["-n".into(), "1".into(), host.into()],
          requires_admin: false,
          description: format!("Check network connectivity to {host}"),
        })
      }
      JfxOperation::CheckDns { domain } => {
        let host = domain.as_deref().unwrap_or("google.com");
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
          "-Command".into(),
          format!("Test-NetConnection -Port {port} -InformationLevel Quiet"),
        ],
        requires_admin: false,
        description: format!("Check port {port}"),
      }),
      JfxOperation::ReadFileContent { path } => Ok(PlatformCommand {
        executable: "cmd.exe".into(),
        args: vec!["/c".into(), "type".into(), path.clone()],
        requires_admin: false,
        description: format!("Read file content: {path}"),
      }),
      JfxOperation::ListInstalledSoftware => Ok(PlatformCommand {
        executable: "powershell.exe".into(),
        args: vec![
          "-Command".into(),
          "Get-Package | Select-Object Name,Version".into(),
        ],
        requires_admin: false,
        description: "List installed software".into(),
      }),
      JfxOperation::GetOsVersion => Ok(PlatformCommand {
        executable: "powershell.exe".into(),
        args: vec![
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
      JfxOperation::CheckPermission { path } => Ok(PlatformCommand {
        executable: "powershell.exe".into(),
        args: vec![
          "-Command".into(),
          format!("Test-Path -Path \"{path}\" -IsValid"),
        ],
        requires_admin: false,
        description: format!("Check permission of {path}"),
      }),

      // ── Flow Control ──
      JfxOperation::Wait { seconds } => Ok(PlatformCommand {
        executable: "powershell.exe".into(),
        args: vec!["-Command".into(), format!("Start-Sleep -Seconds {seconds}")],
        requires_admin: false,
        description: format!("Wait {seconds} seconds"),
      }),
      JfxOperation::Log { message } => Ok(PlatformCommand {
        executable: "cmd.exe".into(),
        args: vec!["/c".into(), "echo".into(), message.clone()],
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
    assert!(cmd.args[1].contains("Wait-Process"));
    assert!(cmd.args[1].contains("30"));
  }

  // ── Files ──

  #[test]
  fn delete_file() {
    let cmd = t()
      .translate(&JfxOperation::DeleteFile {
        path: "C:\\Temp\\junk.txt".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "cmd.exe");
    assert_eq!(cmd.args, ["/c", "del", "/F", "C:\\Temp\\junk.txt"]);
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
    assert_eq!(cmd.executable, "cmd.exe");
    assert_eq!(cmd.args, ["/c", "copy", "/Y", "C:\\a.txt", "C:\\b.txt"]);
  }

  #[test]
  fn move_file() {
    let cmd = t()
      .translate(&JfxOperation::MoveFile {
        source: "C:\\a.txt".into(),
        dest: "C:\\b.txt".into(),
      })
      .unwrap();
    assert_eq!(cmd.args, ["/c", "move", "/Y", "C:\\a.txt", "C:\\b.txt"]);
  }

  #[test]
  fn create_directory() {
    let cmd = t()
      .translate(&JfxOperation::CreateDirectory {
        path: "C:\\NewDir".into(),
      })
      .unwrap();
    assert_eq!(cmd.args, ["/c", "mkdir", "C:\\NewDir"]);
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
    let cmd = t()
      .translate(&JfxOperation::DeleteRegistry {
        path: "HKLM\\Software\\Test".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "reg.exe");
    assert_eq!(cmd.args, ["delete", "HKLM\\Software\\Test", "/f"]);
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
    assert!(cmd.requires_admin);
  }

  #[test]
  fn reset_network_adapter() {
    let cmd = t()
      .translate(&JfxOperation::ResetNetworkAdapter {
        name: "Wi-Fi".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "netsh.exe");
    assert!(cmd.args.contains(&"\"Wi-Fi\"".to_string()));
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
    assert!(cmd.args.contains(&"Mozilla.Firefox".to_string()));
    assert!(cmd.args.contains(&"--silent".to_string()));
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
    assert_eq!(cmd.args[0], "upgrade");
  }

  #[test]
  fn repair_package() {
    let cmd = t()
      .translate(&JfxOperation::RepairPackage {
        name: "SomeApp".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "powershell.exe");
    assert!(cmd.args[1].contains("Get-Package"));
    assert!(cmd.args[1].contains("/repair"));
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
    assert!(cmd.args[1].contains("Remove-Item"));
    assert!(cmd.args[1].contains("Google\\Chrome"));
  }

  #[test]
  fn clear_temp_files() {
    let cmd = t().translate(&JfxOperation::ClearTempFiles).unwrap();
    assert_eq!(cmd.executable, "cmd.exe");
    assert!(cmd.args.contains(&"%TEMP%\\*".to_string()));
  }

  #[test]
  fn clear_thumbnail_cache() {
    let cmd = t().translate(&JfxOperation::ClearThumbnailCache).unwrap();
    assert_eq!(cmd.executable, "cmd.exe");
    assert!(cmd.args.iter().any(|a| a.contains("thumbcache_")));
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
    assert_eq!(cmd.executable, "cmd.exe");
    assert!(cmd.args.contains(&"C:\\test.txt".to_string()));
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
    assert!(cmd.args[1].contains("Get-PSDrive"));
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
    assert!(cmd.args[1].contains("Test-NetConnection"));
    assert!(cmd.args[1].contains("443"));
  }

  #[test]
  fn read_file_content() {
    let cmd = t()
      .translate(&JfxOperation::ReadFileContent {
        path: "C:\\test.txt".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "cmd.exe");
    assert_eq!(cmd.args, ["/c", "type", "C:\\test.txt"]);
  }

  #[test]
  fn list_installed_software() {
    let cmd = t().translate(&JfxOperation::ListInstalledSoftware).unwrap();
    assert_eq!(cmd.executable, "powershell.exe");
    assert!(cmd.args[1].contains("Get-Package"));
  }

  #[test]
  fn get_os_version() {
    let cmd = t().translate(&JfxOperation::GetOsVersion).unwrap();
    assert_eq!(cmd.executable, "powershell.exe");
    assert!(cmd.args[1].contains("OSVersion"));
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
    assert!(cmd.args[1].contains("Start-Sleep"));
    assert!(cmd.args[1].contains("10"));
  }

  #[test]
  fn log() {
    let cmd = t()
      .translate(&JfxOperation::Log {
        message: "hello".into(),
      })
      .unwrap();
    assert_eq!(cmd.executable, "cmd.exe");
    assert_eq!(cmd.args, ["/c", "echo", "hello"]);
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
    assert_eq!(cmd.args[3], "C:\\Users\\alice\\Desktop\\file.txt");
  }

  #[test]
  fn path_with_spaces_windows() {
    let cmd = t()
      .translate(&JfxOperation::DeleteFile {
        path: "C:\\Program Files (x86)\\App\\file.txt".into(),
      })
      .unwrap();
    assert_eq!(cmd.args[3], "C:\\Program Files (x86)\\App\\file.txt");
  }
}
