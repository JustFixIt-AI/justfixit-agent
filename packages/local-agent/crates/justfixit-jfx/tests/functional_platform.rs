#![allow(clippy::unwrap_used, clippy::panic, clippy::missing_const_for_fn)]
#![allow(clippy::uninlined_format_args, clippy::manual_string_new)]
#![allow(clippy::needless_collect, unused_variables, unused_imports)]
//! FEATURE 3: Platform translators produce correct commands.
//!
//! For each of the 10 most common operations, verify macOS produces launchctl/killall,
//! Windows produces sc.exe/taskkill.exe, and Linux produces systemctl/pkill commands.

use justfixit_jfx::JfxOperation;
use justfixit_jfx::platform::{
  PlatformTranslator, linux::LinuxTranslator, macos::MacosTranslator, windows::WindowsTranslator,
};

// ---------------------------------------------------------------------------
// Helper
// ---------------------------------------------------------------------------

fn macos() -> MacosTranslator {
  MacosTranslator
}
fn windows() -> WindowsTranslator {
  WindowsTranslator
}
fn linux() -> LinuxTranslator {
  LinuxTranslator
}

// ---------------------------------------------------------------------------
// 1. RESTART_SERVICE
// ---------------------------------------------------------------------------

#[test]
fn restart_service_macos() {
  let cmd = macos()
    .translate(&JfxOperation::RestartService {
      name: "com.apple.mDNSResponder".into(),
    })
    .unwrap();
  assert_eq!(cmd.executable, "launchctl");
  assert!(
    cmd
      .args
      .iter()
      .any(|a| a.contains("system/com.apple.mDNSResponder"))
  );
  assert!(cmd.requires_admin);
}

#[test]
fn restart_service_windows() {
  let cmd = windows()
    .translate(&JfxOperation::RestartService {
      name: "Spooler".into(),
    })
    .unwrap();
  assert_eq!(cmd.executable, "sc.exe");
  assert!(cmd.args.contains(&"Spooler".to_string()));
  assert!(cmd.requires_admin);
}

#[test]
fn restart_service_linux() {
  let cmd = linux()
    .translate(&JfxOperation::RestartService {
      name: "nginx".into(),
    })
    .unwrap();
  assert_eq!(cmd.executable, "systemctl");
  assert!(cmd.args.contains(&"restart".to_string()));
  assert!(cmd.args.contains(&"nginx".to_string()));
  assert!(cmd.requires_admin);
}

// ---------------------------------------------------------------------------
// 2. KILL_PROCESS
// ---------------------------------------------------------------------------

#[test]
fn kill_process_macos() {
  let cmd = macos()
    .translate(&JfxOperation::KillProcess {
      name: "Safari".into(),
    })
    .unwrap();
  assert_eq!(cmd.executable, "killall");
  assert!(cmd.args.contains(&"Safari".to_string()));
}

#[test]
fn kill_process_windows() {
  let cmd = windows()
    .translate(&JfxOperation::KillProcess {
      name: "notepad.exe".into(),
    })
    .unwrap();
  assert_eq!(cmd.executable, "taskkill.exe");
  assert!(cmd.args.contains(&"/F".to_string()));
  assert!(cmd.args.contains(&"/IM".to_string()));
}

#[test]
fn kill_process_linux() {
  let cmd = linux()
    .translate(&JfxOperation::KillProcess {
      name: "firefox".into(),
    })
    .unwrap();
  assert_eq!(cmd.executable, "killall");
  assert!(cmd.args.contains(&"firefox".to_string()));
}

// ---------------------------------------------------------------------------
// 3. FLUSH_DNS
// ---------------------------------------------------------------------------

#[test]
fn flush_dns_macos() {
  let cmd = macos().translate(&JfxOperation::FlushDns).unwrap();
  assert_eq!(cmd.executable, "dscacheutil");
  assert!(cmd.args.contains(&"-flushcache".to_string()));
}

#[test]
fn flush_dns_windows() {
  let cmd = windows().translate(&JfxOperation::FlushDns).unwrap();
  assert_eq!(cmd.executable, "ipconfig.exe");
  assert!(cmd.args.contains(&"/flushdns".to_string()));
}

#[test]
fn flush_dns_linux() {
  let cmd = linux().translate(&JfxOperation::FlushDns).unwrap();
  assert_eq!(cmd.executable, "systemd-resolve");
  assert!(cmd.args.contains(&"--flush-caches".to_string()));
}

// ---------------------------------------------------------------------------
// 4. DELETE_FILE (safe path)
// ---------------------------------------------------------------------------

#[test]
fn delete_file_macos() {
  let cmd = macos()
    .translate(&JfxOperation::DeleteFile {
      path: "/tmp/cache.db".into(),
    })
    .unwrap();
  assert_eq!(cmd.executable, "rm");
  assert!(cmd.args.contains(&"/tmp/cache.db".to_string()));
}

#[test]
fn delete_file_windows() {
  let cmd = windows()
    .translate(&JfxOperation::DeleteFile {
      path: "C:\\Temp\\cache.db".into(),
    })
    .unwrap();
  assert_eq!(cmd.executable, "powershell.exe");
  assert!(cmd.args[3].contains("Remove-Item -LiteralPath 'C:\\Temp\\cache.db'"));
}

#[test]
fn delete_file_linux() {
  let cmd = linux()
    .translate(&JfxOperation::DeleteFile {
      path: "/tmp/cache.db".into(),
    })
    .unwrap();
  assert_eq!(cmd.executable, "rm");
  assert!(cmd.args.contains(&"/tmp/cache.db".to_string()));
}

// ---------------------------------------------------------------------------
// 5. CHECK_SERVICE
// ---------------------------------------------------------------------------

#[test]
fn check_service_macos() {
  let cmd = macos()
    .translate(&JfxOperation::CheckService {
      name: "sshd".into(),
    })
    .unwrap();
  assert_eq!(cmd.executable, "launchctl");
}

#[test]
fn check_service_windows() {
  let cmd = windows()
    .translate(&JfxOperation::CheckService {
      name: "Spooler".into(),
    })
    .unwrap();
  assert_eq!(cmd.executable, "sc.exe");
  assert!(cmd.args.contains(&"query".to_string()));
}

#[test]
fn check_service_linux() {
  let cmd = linux()
    .translate(&JfxOperation::CheckService {
      name: "sshd".into(),
    })
    .unwrap();
  assert_eq!(cmd.executable, "systemctl");
  assert!(cmd.args.contains(&"is-active".to_string()));
}

// ---------------------------------------------------------------------------
// 6. STOP_SERVICE
// ---------------------------------------------------------------------------

#[test]
fn stop_service_macos() {
  let cmd = macos()
    .translate(&JfxOperation::StopService {
      name: "cups".into(),
    })
    .unwrap();
  assert_eq!(cmd.executable, "launchctl");
  assert!(cmd.args.contains(&"stop".to_string()));
  assert!(
    macos()
      .translate(&JfxOperation::StopService {
        name: "sshd".into(),
      })
      .is_err()
  );
}

#[test]
fn stop_service_windows() {
  let cmd = windows()
    .translate(&JfxOperation::StopService {
      name: "Spooler".into(),
    })
    .unwrap();
  assert_eq!(cmd.executable, "sc.exe");
  assert!(cmd.args.contains(&"stop".to_string()));
}

#[test]
fn stop_service_linux() {
  let cmd = linux()
    .translate(&JfxOperation::StopService {
      name: "nginx".into(),
    })
    .unwrap();
  assert_eq!(cmd.executable, "systemctl");
  assert!(cmd.args.contains(&"stop".to_string()));
  assert!(
    linux()
      .translate(&JfxOperation::StopService {
        name: "sshd".into(),
      })
      .is_err()
  );
}

// ---------------------------------------------------------------------------
// 7. COPY_FILE
// ---------------------------------------------------------------------------

#[test]
fn copy_file_macos() {
  let cmd = macos()
    .translate(&JfxOperation::CopyFile {
      source: "/a".into(),
      dest: "/b".into(),
    })
    .unwrap();
  assert_eq!(cmd.executable, "cp");
}

#[test]
fn copy_file_windows() {
  let cmd = windows()
    .translate(&JfxOperation::CopyFile {
      source: "C:\\a".into(),
      dest: "C:\\b".into(),
    })
    .unwrap();
  assert_eq!(cmd.executable, "powershell.exe");
  assert!(cmd.args[3].contains("Copy-Item -LiteralPath 'C:\\a' -Destination 'C:\\b'"));
}

#[test]
fn copy_file_linux() {
  let cmd = linux()
    .translate(&JfxOperation::CopyFile {
      source: "/a".into(),
      dest: "/b".into(),
    })
    .unwrap();
  assert_eq!(cmd.executable, "cp");
}

// ---------------------------------------------------------------------------
// 8. CREATE_DIRECTORY
// ---------------------------------------------------------------------------

#[test]
fn create_directory_macos() {
  let cmd = macos()
    .translate(&JfxOperation::CreateDirectory {
      path: "/tmp/work".into(),
    })
    .unwrap();
  assert_eq!(cmd.executable, "mkdir");
  assert!(cmd.args.contains(&"-p".to_string()));
}

#[test]
fn create_directory_linux() {
  let cmd = linux()
    .translate(&JfxOperation::CreateDirectory {
      path: "/tmp/work".into(),
    })
    .unwrap();
  assert_eq!(cmd.executable, "mkdir");
  assert!(cmd.args.contains(&"-p".to_string()));
}

// ---------------------------------------------------------------------------
// 9. CLEAR_TEMP_FILES
// ---------------------------------------------------------------------------

#[test]
fn clear_temp_files_macos() {
  let cmd = macos().translate(&JfxOperation::ClearTempFiles).unwrap();
  assert_ne!(cmd.executable, "");
}

#[test]
fn clear_temp_files_windows() {
  let cmd = windows().translate(&JfxOperation::ClearTempFiles).unwrap();
  assert_ne!(cmd.executable, "");
}

#[test]
fn clear_temp_files_linux() {
  let cmd = linux().translate(&JfxOperation::ClearTempFiles).unwrap();
  assert_ne!(cmd.executable, "");
}

// ---------------------------------------------------------------------------
// 10. INSTALL_PACKAGE
// ---------------------------------------------------------------------------

#[test]
fn install_package_macos() {
  let cmd = macos()
    .translate(&JfxOperation::InstallPackage {
      name: "wget".into(),
      version: None,
    })
    .unwrap();
  assert_eq!(cmd.executable, "brew");
  assert!(cmd.args.contains(&"install".to_string()));
}

#[test]
fn install_package_linux() {
  let cmd = linux()
    .translate(&JfxOperation::InstallPackage {
      name: "wget".into(),
      version: None,
    })
    .unwrap();
  // Should use apt-get or similar
  assert_ne!(cmd.executable, "");
}

// ---------------------------------------------------------------------------
// Platform names are correct
// ---------------------------------------------------------------------------

#[test]
fn platform_names() {
  assert_eq!(macos().platform_name(), "macos");
  assert_eq!(windows().platform_name(), "windows");
  assert_eq!(linux().platform_name(), "linux");
}

// ---------------------------------------------------------------------------
// Denied path enforcement in translators
// ---------------------------------------------------------------------------

#[test]
fn delete_root_blocked_macos() {
  let err = macos().translate(&JfxOperation::DeleteFile { path: "/".into() });
  assert!(err.is_err(), "DELETE_FILE / should be blocked");
}

#[test]
fn delete_system_blocked_windows() {
  let err = windows().translate(&JfxOperation::DeleteFile {
    path: "C:\\Windows".into(),
  });
  assert!(err.is_err(), "DELETE_FILE C:\\Windows should be blocked");
}

#[test]
fn delete_usr_blocked_linux() {
  let err = linux().translate(&JfxOperation::DeleteFile {
    path: "/usr".into(),
  });
  assert!(err.is_err(), "DELETE_FILE /usr should be blocked");
}
