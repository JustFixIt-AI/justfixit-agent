#![allow(clippy::unwrap_used, clippy::panic, clippy::missing_const_for_fn)]
#![allow(clippy::uninlined_format_args, clippy::manual_string_new)]
#![allow(clippy::needless_collect, unused_variables, unused_imports)]
//! Snapshot tests for platform command translation using insta.
//!
//! These tests lock down the exact command output for each platform,
//! catching unintended changes to command translations. If a translation
//! changes intentionally, run `cargo insta review` to approve new snapshots.

use justfixit_jfx::platform::*;

/// Helper: translate an operation and format as a snapshot-friendly string.
fn snapshot_cmd(translator: &dyn PlatformTranslator, op: &JfxOperation) -> String {
  match translator.translate(op) {
    Ok(cmd) => {
      format!(
        "executable: {}\nargs: [{}]\nrequires_admin: {}\ndescription: {}",
        cmd.executable,
        cmd
          .args
          .iter()
          .map(|a| format!("{a:?}"))
          .collect::<Vec<_>>()
          .join(", "),
        cmd.requires_admin,
        cmd.description,
      )
    }
    Err(e) => format!("ERROR: {e}"),
  }
}

// ─── 5 key operations per platform ──────────────────────────────────────────

// macOS
#[test]
fn macos_restart_service() {
  let t = macos::MacosTranslator;
  let op = JfxOperation::RestartService {
    name: "cups".into(),
  };
  insta::assert_snapshot!(snapshot_cmd(&t, &op));
}

#[test]
fn macos_flush_dns() {
  let t = macos::MacosTranslator;
  insta::assert_snapshot!(snapshot_cmd(&t, &JfxOperation::FlushDns));
}

#[test]
fn macos_install_package() {
  let t = macos::MacosTranslator;
  let op = JfxOperation::InstallPackage {
    name: "wget".into(),
    version: None,
  };
  insta::assert_snapshot!(snapshot_cmd(&t, &op));
}

#[test]
fn macos_delete_file() {
  let t = macos::MacosTranslator;
  let op = JfxOperation::DeleteFile {
    path: "/tmp/junk.log".into(),
  };
  insta::assert_snapshot!(snapshot_cmd(&t, &op));
}

#[test]
fn macos_check_disk() {
  let t = macos::MacosTranslator;
  let op = JfxOperation::CheckDisk {
    path: None,
    min_gb: None,
  };
  insta::assert_snapshot!(snapshot_cmd(&t, &op));
}

// Windows
#[test]
fn windows_restart_service() {
  let t = windows::WindowsTranslator;
  let op = JfxOperation::RestartService {
    name: "Spooler".into(),
  };
  insta::assert_snapshot!(snapshot_cmd(&t, &op));
}

#[test]
fn windows_flush_dns() {
  let t = windows::WindowsTranslator;
  insta::assert_snapshot!(snapshot_cmd(&t, &JfxOperation::FlushDns));
}

#[test]
fn windows_install_package() {
  let t = windows::WindowsTranslator;
  let op = JfxOperation::InstallPackage {
    name: "Mozilla.Firefox".into(),
    version: None,
  };
  insta::assert_snapshot!(snapshot_cmd(&t, &op));
}

#[test]
fn windows_set_registry() {
  let t = windows::WindowsTranslator;
  let op = JfxOperation::SetRegistry {
    path: r"HKLM\Software\Test".into(),
    key: "MyValue".into(),
    value: "123".into(),
  };
  insta::assert_snapshot!(snapshot_cmd(&t, &op));
}

#[test]
fn windows_check_disk() {
  let t = windows::WindowsTranslator;
  let op = JfxOperation::CheckDisk {
    path: Some("C:".into()),
    min_gb: None,
  };
  insta::assert_snapshot!(snapshot_cmd(&t, &op));
}

// Linux
#[test]
fn linux_restart_service() {
  let t = linux::LinuxTranslator;
  let op = JfxOperation::RestartService {
    name: "nginx".into(),
  };
  insta::assert_snapshot!(snapshot_cmd(&t, &op));
}

#[test]
fn linux_flush_dns() {
  let t = linux::LinuxTranslator;
  insta::assert_snapshot!(snapshot_cmd(&t, &JfxOperation::FlushDns));
}

#[test]
fn linux_install_package() {
  let t = linux::LinuxTranslator;
  let op = JfxOperation::InstallPackage {
    name: "curl".into(),
    version: None,
  };
  insta::assert_snapshot!(snapshot_cmd(&t, &op));
}

#[test]
fn linux_delete_file() {
  let t = linux::LinuxTranslator;
  let op = JfxOperation::DeleteFile {
    path: "/tmp/junk.log".into(),
  };
  insta::assert_snapshot!(snapshot_cmd(&t, &op));
}

#[test]
fn linux_check_disk() {
  let t = linux::LinuxTranslator;
  let op = JfxOperation::CheckDisk {
    path: Some("/home".into()),
    min_gb: None,
  };
  insta::assert_snapshot!(snapshot_cmd(&t, &op));
}
