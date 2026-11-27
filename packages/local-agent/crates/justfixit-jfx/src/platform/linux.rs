//! Linux platform command translation.
//!
//! Translates JFX operations into Linux-native commands (systemctl, apt-get, etc.).

use super::{JfxOperation, PlatformCommand, PlatformTranslator, TranslateError, is_denied_path};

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
      JfxOperation::RestartService { name } => Ok(PlatformCommand {
        executable: "systemctl".into(),
        args: vec!["restart".into(), name.clone()],
        requires_admin: true,
        description: format!("Restart service {name}"),
      }),
      JfxOperation::StartService { name } => Ok(PlatformCommand {
        executable: "systemctl".into(),
        args: vec!["start".into(), name.clone()],
        requires_admin: true,
        description: format!("Start service {name}"),
      }),
      JfxOperation::StopService { name } => Ok(PlatformCommand {
        executable: "systemctl".into(),
        args: vec!["stop".into(), name.clone()],
        requires_admin: true,
        description: format!("Stop service {name}"),
      }),
      JfxOperation::EnableService { name } => Ok(PlatformCommand {
        executable: "systemctl".into(),
        args: vec!["enable".into(), name.clone()],
        requires_admin: true,
        description: format!("Enable service {name}"),
      }),
      JfxOperation::DisableService { name } => Ok(PlatformCommand {
        executable: "systemctl".into(),
        args: vec!["disable".into(), name.clone()],
        requires_admin: true,
        description: format!("Disable service {name}"),
      }),

      // ── Process ──
      JfxOperation::KillProcess { name } => Ok(PlatformCommand {
        executable: "killall".into(),
        args: vec![name.clone()],
        requires_admin: false,
        description: format!("Kill process {name}"),
      }),
      JfxOperation::WaitForProcess { name, timeout_secs } => {
        let timeout = timeout_secs.unwrap_or(60);
        Ok(PlatformCommand {
          executable: "bash".into(),
          args: vec![
            "-c".into(),
            format!(
              "timeout {timeout} bash -c 'while ! pgrep -x \"{name}\" > /dev/null; do sleep 1; done'"
            ),
          ],
          requires_admin: false,
          description: format!("Wait for process {name} (timeout {timeout}s)"),
        })
      }
      JfxOperation::StopProcess { name } => Ok(PlatformCommand {
        executable: "bash".into(),
        args: vec![
          "-c".into(),
          format!("kill \"$(pgrep -x '{name}')\" 2>/dev/null || killall -9 \"{name}\""),
        ],
        requires_admin: false,
        description: format!("Stop process {name}"),
      }),

      // ── Files ──
      JfxOperation::DeleteFile { path } => {
        if is_denied_path(path) {
          return Err(TranslateError::DeniedPath(path.clone()));
        }
        Ok(PlatformCommand {
          executable: "rm".into(),
          args: vec!["-f".into(), path.clone()],
          requires_admin: false,
          description: format!("Delete file {path}"),
        })
      }
      JfxOperation::CopyFile { source, dest } => Ok(PlatformCommand {
        executable: "cp".into(),
        args: vec![source.clone(), dest.clone()],
        requires_admin: false,
        description: format!("Copy {source} to {dest}"),
      }),
      JfxOperation::MoveFile { source, dest } => Ok(PlatformCommand {
        executable: "mv".into(),
        args: vec![source.clone(), dest.clone()],
        requires_admin: false,
        description: format!("Move {source} to {dest}"),
      }),
      JfxOperation::CreateDirectory { path } => Ok(PlatformCommand {
        executable: "mkdir".into(),
        args: vec!["-p".into(), path.clone()],
        requires_admin: false,
        description: format!("Create directory {path}"),
      }),
      JfxOperation::SetPermissions { path, mode } => Ok(PlatformCommand {
        executable: "chmod".into(),
        args: vec![mode.clone(), path.clone()],
        requires_admin: false,
        description: format!("Set permissions {mode} on {path}"),
      }),
      JfxOperation::BackupFile { path, dest } => {
        let fallback = format!("{path}.bak");
        let backup = dest.as_deref().unwrap_or(&fallback);
        Ok(PlatformCommand {
          executable: "cp".into(),
          args: vec![path.clone(), backup.to_string()],
          requires_admin: false,
          description: format!("Backup {path} to {backup}"),
        })
      }
      JfxOperation::RestoreFile { path, dest } => {
        let fallback = format!("{path}.bak");
        let source = dest.as_deref().unwrap_or(&fallback);
        Ok(PlatformCommand {
          executable: "cp".into(),
          args: vec![source.to_string(), path.clone()],
          requires_admin: false,
          description: format!("Restore {path} from {source}"),
        })
      }
      JfxOperation::ModifyConfig { path, key, value } => Ok(PlatformCommand {
        executable: "bash".into(),
        args: vec![
          "-c".into(),
          format!("sed -i 's|^{key}=.*|{key}={value}|' \"{path}\""),
        ],
        requires_admin: false,
        description: format!("Modify config {path}: {key}={value}"),
      }),
      JfxOperation::SetPermission { path, mode } => Ok(PlatformCommand {
        executable: "chmod".into(),
        args: vec![mode.clone(), path.clone()],
        requires_admin: false,
        description: format!("Set permission {mode} on {path}"),
      }),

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
          name.as_str()
        };
        Ok(PlatformCommand {
          executable: "ip".into(),
          args: vec!["link".into(), "set".into(), iface.into(), "down".into()],
          requires_admin: true,
          description: format!("Reset network adapter {iface}"),
        })
      }
      JfxOperation::SetDnsServer { adapter: _, server } => Ok(PlatformCommand {
        executable: "bash".into(),
        args: vec![
          "-c".into(),
          format!("echo \"nameserver {server}\" > /etc/resolv.conf"),
        ],
        requires_admin: true,
        description: format!("Set DNS server to {server}"),
      }),

      // ── Software (apt-get default, detect dnf at runtime) ──
      JfxOperation::InstallPackage { name, .. } => Ok(PlatformCommand {
        executable: "apt-get".into(),
        args: vec!["install".into(), "-y".into(), name.clone()],
        requires_admin: true,
        description: format!("Install package {name}"),
      }),
      JfxOperation::UninstallPackage { name } => Ok(PlatformCommand {
        executable: "apt-get".into(),
        args: vec!["remove".into(), "-y".into(), name.clone()],
        requires_admin: true,
        description: format!("Uninstall package {name}"),
      }),
      JfxOperation::UpdatePackage { name, .. } => Ok(PlatformCommand {
        executable: "apt-get".into(),
        args: vec![
          "install".into(),
          "--only-upgrade".into(),
          "-y".into(),
          name.clone(),
        ],
        requires_admin: true,
        description: format!("Update package {name}"),
      }),
      JfxOperation::RepairPackage { name } => Ok(PlatformCommand {
        executable: "apt-get".into(),
        args: vec![
          "install".into(),
          "--reinstall".into(),
          "-y".into(),
          name.clone(),
        ],
        requires_admin: true,
        description: format!("Repair package {name}"),
      }),

      // ── Cache ──
      JfxOperation::ClearBrowserCache { browser } => {
        let target = if browser.is_empty() {
          "*"
        } else {
          browser.as_str()
        };
        Ok(PlatformCommand {
          executable: "rm".into(),
          args: vec!["-rf".into(), format!("~/.cache/{target}")],
          requires_admin: false,
          description: format!("Clear browser cache for {target}"),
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

      // ── System ──
      JfxOperation::Reboot => Ok(PlatformCommand {
        executable: "shutdown".into(),
        args: vec!["-r".into(), "now".into()],
        requires_admin: true,
        description: "Reboot system".into(),
      }),
      JfxOperation::RunSystemTool { tool, args } => Ok(PlatformCommand {
        executable: tool.clone(),
        args: args.clone(),
        requires_admin: true,
        description: format!("Run system tool: {tool}"),
      }),

      // ── Diagnostics ──
      JfxOperation::CheckService { name } => Ok(PlatformCommand {
        executable: "systemctl".into(),
        args: vec!["is-active".into(), name.clone()],
        requires_admin: false,
        description: format!("Check service {name}"),
      }),
      JfxOperation::CheckProcess { name } => Ok(PlatformCommand {
        executable: "pgrep".into(),
        args: vec!["-x".into(), name.clone()],
        requires_admin: false,
        description: format!("Check process {name}"),
      }),
      JfxOperation::CheckFile { path } => Ok(PlatformCommand {
        executable: "test".into(),
        args: vec!["-f".into(), path.clone()],
        requires_admin: false,
        description: format!("Check file exists: {path}"),
      }),
      JfxOperation::CheckDisk { path, .. } => {
        let target = path.as_deref().unwrap_or("/");
        Ok(PlatformCommand {
          executable: "df".into(),
          args: vec!["--block-size=G".into(), target.into()],
          requires_admin: false,
          description: format!("Check disk space for {target}"),
        })
      }
      JfxOperation::CheckNetwork { target } => {
        let host = target.as_deref().unwrap_or("8.8.8.8");
        Ok(PlatformCommand {
          executable: "ping".into(),
          args: vec!["-c".into(), "1".into(), host.into()],
          requires_admin: false,
          description: format!("Check network connectivity to {host}"),
        })
      }
      JfxOperation::CheckDns { domain } => {
        let host = domain.as_deref().unwrap_or("google.com");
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
      JfxOperation::ReadFileContent { path } => Ok(PlatformCommand {
        executable: "cat".into(),
        args: vec![path.clone()],
        requires_admin: false,
        description: format!("Read file content: {path}"),
      }),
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
      JfxOperation::CheckPermission { path } => Ok(PlatformCommand {
        executable: "test".into(),
        args: vec!["-r".into(), path.clone()],
        requires_admin: false,
        description: format!("Check permission of {path}"),
      }),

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
    assert_eq!(cmd.args, ["restart", "nginx"]);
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
    assert_eq!(cmd.args, ["start", "docker"]);
  }

  #[test]
  fn stop_service() {
    let cmd = t()
      .translate(&JfxOperation::StopService {
        name: "apache2".into(),
      })
      .unwrap();
    assert_eq!(cmd.args, ["stop", "apache2"]);
  }

  #[test]
  fn enable_service() {
    let cmd = t()
      .translate(&JfxOperation::EnableService {
        name: "sshd".into(),
      })
      .unwrap();
    assert_eq!(cmd.args, ["enable", "sshd"]);
  }

  #[test]
  fn disable_service() {
    let cmd = t()
      .translate(&JfxOperation::DisableService {
        name: "cups".into(),
      })
      .unwrap();
    assert_eq!(cmd.args, ["disable", "cups"]);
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
    assert_eq!(cmd.args, ["firefox"]);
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
    assert_eq!(cmd.executable, "bash");
    assert!(cmd.args[1].contains("pgrep"));
    assert!(cmd.args[1].contains("45"));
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
    assert_eq!(cmd.args, ["-f", "/tmp/junk.log"]);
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
    assert_eq!(cmd.args, ["/tmp/a", "/tmp/b"]);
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
    assert_eq!(cmd.args, ["-p", "/home/user/new dir"]);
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
    assert_eq!(cmd.args, ["755", "/home/user/script.sh"]);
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
    assert_eq!(cmd.executable, "bash");
    assert!(cmd.args[1].contains("nameserver 1.1.1.1"));
    assert!(cmd.args[1].contains("/etc/resolv.conf"));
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
    assert_eq!(cmd.args, ["install", "-y", "curl"]);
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
    assert_eq!(cmd.args, ["remove", "-y", "curl"]);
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
    assert_eq!(cmd.args, ["install", "--only-upgrade", "-y", "git"]);
  }

  #[test]
  fn repair_package() {
    let cmd = t()
      .translate(&JfxOperation::RepairPackage { name: "vim".into() })
      .unwrap();
    assert_eq!(cmd.executable, "apt-get");
    assert_eq!(cmd.args, ["install", "--reinstall", "-y", "vim"]);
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
    assert_eq!(cmd.args, ["-rf", "~/.cache/chromium"]);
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
        tool: "fsck".into(),
        args: vec!["-y".into(), "/dev/sda1".into()],
      })
      .unwrap();
    assert_eq!(cmd.executable, "fsck");
    assert_eq!(cmd.args, ["-y", "/dev/sda1"]);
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
    assert_eq!(cmd.args, ["restart", "getty@tty1"]);
  }

  #[test]
  fn path_with_spaces() {
    let cmd = t()
      .translate(&JfxOperation::DeleteFile {
        path: "/home/user/my documents/file.txt".into(),
      })
      .unwrap();
    assert_eq!(cmd.args[1], "/home/user/my documents/file.txt");
  }
}
