#![allow(clippy::unwrap_used, clippy::panic, clippy::uninlined_format_args)]
#![allow(clippy::print_stderr, clippy::needless_raw_string_hashes)]
#![allow(
  clippy::cast_possible_truncation,
  clippy::cast_sign_loss,
  clippy::cast_lossless
)]
#![allow(clippy::cast_precision_loss, clippy::single_char_pattern)]
#![allow(clippy::manual_string_new, clippy::redundant_closure)]
#![allow(clippy::stable_sort_primitive, clippy::format_collect)]
#![allow(unused_variables, unused_imports, dead_code)]
#![allow(unused_qualifications, clippy::assertions_on_constants)]
#![allow(
  clippy::absurd_extreme_comparisons,
  clippy::used_underscore_binding,
  unused_comparisons
)]
#![allow(clippy::needless_borrows_for_generic_args)]
#![allow(clippy::field_reassign_with_default, clippy::unreadable_literal)]
#![allow(clippy::or_fun_call, clippy::map_unwrap_or)]
#![allow(clippy::items_after_statements, clippy::map_clone)]
#![allow(clippy::disallowed_types, clippy::ignore_without_reason)]
#![allow(clippy::expect_fun_call, clippy::manual_let_else)]
#![allow(clippy::single_match_else, clippy::used_underscore_items)]
#![allow(clippy::redundant_closure_for_method_calls)]
//! End-to-end lifecycle integration tests.
//!
//! Tests the command whitelist, egress filter, and denied path enforcement
//! at the Rust level. These complement the TypeScript E2E tests.

use justfixit_agent::privacy::egress_filter::{
  TransmittableSystemState, redact_mount_point, redact_process_name, sanitize,
};
use justfixit_agent::security::command_whitelist;
use justfixit_agent::*;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Phase 1: Command whitelist tests
// ---------------------------------------------------------------------------

#[test]
fn command_whitelist_blocks_shell_interpreters() {
  let p = command_whitelist::policy();
  assert!(!p.is_command_allowed("bash"), "bash must be blocked");
  assert!(!p.is_command_allowed("sh"), "sh must be blocked");
  assert!(!p.is_command_allowed("zsh"), "zsh must be blocked");
  assert!(
    !p.is_command_allowed("powershell"),
    "powershell must be blocked"
  );
  assert!(
    !p.is_command_allowed("powershell.exe"),
    "powershell.exe must be blocked"
  );
  assert!(!p.is_command_allowed("cmd.exe"), "cmd.exe must be blocked");
  assert!(!p.is_command_allowed("python3"), "python3 must be blocked");
  assert!(!p.is_command_allowed("node"), "node must be blocked");
  assert!(!p.is_command_allowed("ruby"), "ruby must be blocked");
  assert!(!p.is_command_allowed("perl"), "perl must be blocked");
  assert!(
    !p.is_command_allowed("osascript"),
    "osascript must be blocked"
  );
}

#[test]
fn command_whitelist_blocks_full_paths_to_shells() {
  let p = command_whitelist::policy();
  assert!(!p.is_command_allowed("/bin/bash"));
  assert!(!p.is_command_allowed("/usr/bin/python3"));
  assert!(!p.is_command_allowed("C:\\Windows\\System32\\cmd.exe"));
  assert!(!p.is_command_allowed("/usr/local/bin/node"));
}

#[test]
fn command_whitelist_blocks_unlisted_commands() {
  let p = command_whitelist::policy();
  assert!(!p.is_command_allowed("curl"), "curl must be blocked");
  assert!(!p.is_command_allowed("wget"), "wget must be blocked");
  assert!(!p.is_command_allowed("ssh"), "ssh must be blocked");
  assert!(!p.is_command_allowed("scp"), "scp must be blocked");
  assert!(!p.is_command_allowed("ftp"), "ftp must be blocked");
}

#[cfg(target_os = "macos")]
#[test]
fn command_whitelist_allows_macos_tools() {
  let p = command_whitelist::policy();
  assert!(p.is_command_allowed("launchctl"));
  assert!(p.is_command_allowed("cat"));
  assert!(p.is_command_allowed("echo"));
  assert!(p.is_command_allowed("rm"));
  assert!(p.is_command_allowed("cp"));
  assert!(p.is_command_allowed("mv"));
  assert!(p.is_command_allowed("mkdir"));
  assert!(p.is_command_allowed("chmod"));
  assert!(p.is_command_allowed("dscacheutil"));
  assert!(p.is_command_allowed("brew"));
  assert!(p.is_command_allowed("ping"));
}

#[test]
fn denied_paths_block_system_files() {
  let p = command_whitelist::policy();
  assert!(p.is_denied_path("/etc/shadow"));
  assert!(p.is_denied_path("/etc/passwd"));
  assert!(p.is_denied_path("/etc/sudoers"));
  assert!(p.is_denied_path("/boot/grub/grub.cfg"));
  assert!(p.is_denied_path("C:\\Windows\\System32\\config\\SAM"));
  assert!(p.is_denied_path("/System/Library/Extensions"));
}

#[test]
fn denied_paths_allow_normal_files() {
  let p = command_whitelist::policy();
  assert!(!p.is_denied_path("/tmp/foo.txt"));
  assert!(!p.is_denied_path("/var/log/syslog"));
  assert!(!p.is_denied_path("/etc/hosts"));
  assert!(!p.is_denied_path("C:\\Users\\alice\\AppData\\Local\\Temp\\test.txt"));
  assert!(p.is_denied_path("C:\\Windows\\Temp\\test.txt"));
}

// ---------------------------------------------------------------------------
// Phase 2: Egress filter tests
// ---------------------------------------------------------------------------

fn sample_state() -> SystemState {
  SystemState {
    id: Uuid::new_v4(),
    collected_at: chrono::Utc::now(),
    os_info: OsInfo {
      name: "macOS".into(),
      version: "14.2".into(),
      arch: "arm64".into(),
      hostname: "alices-macbook-pro.local".into(),
    },
    cpu: CpuMetrics {
      usage_percent: 25.0,
      core_count: 10,
      frequency_mhz: 3200,
    },
    memory: MemoryMetrics {
      total_bytes: 16_000_000_000,
      used_bytes: 8_000_000_000,
      available_bytes: 8_000_000_000,
      usage_percent: 50.0,
    },
    disks: vec![DiskMetrics {
      name: "Macintosh HD".into(),
      mount_point: "/Users/alice/data".into(),
      total_bytes: 500_000_000_000,
      available_bytes: 200_000_000_000,
      usage_percent: 60.0,
      fs_type: "apfs".into(),
    }],
    network: vec![NetworkInterface {
      name: "en0".into(),
      ip_addresses: vec!["192.168.1.100".into(), "fe80::1".into()],
      mac_address: "AA:BB:CC:DD:EE:FF".into(),
      is_up: true,
    }],
    processes: vec![
      ProcessInfo {
        pid: 1234,
        name: "/usr/bin/firefox".into(),
        cpu_usage: 5.0,
        memory_bytes: 500_000_000,
      },
      ProcessInfo {
        pid: 5678,
        name: "C:\\Program Files\\Chrome\\chrome.exe".into(),
        cpu_usage: 3.0,
        memory_bytes: 300_000_000,
      },
    ],
    services: vec![ServiceInfo {
      name: "com.apple.ftp-proxy".into(),
      status: ServiceStatus::Running,
    }],
  }
}

#[test]
fn sanitize_removes_hostname() {
  let safe = sanitize(&sample_state());
  let json = serde_json::to_string(&safe).unwrap();
  assert!(!json.contains("alices-macbook-pro"), "hostname leaked");
  assert!(!json.contains("hostname"), "hostname field present");
}

#[test]
fn sanitize_removes_mac_address() {
  let safe = sanitize(&sample_state());
  let json = serde_json::to_string(&safe).unwrap();
  assert!(!json.contains("AA:BB:CC:DD:EE:FF"), "MAC address leaked");
  assert!(!json.contains("mac_address"), "mac_address field present");
}

#[test]
fn sanitize_removes_ip_addresses() {
  let safe = sanitize(&sample_state());
  let json = serde_json::to_string(&safe).unwrap();
  assert!(!json.contains("192.168.1.100"), "IP leaked");
  assert!(!json.contains("fe80::1"), "IPv6 leaked");
  assert!(!json.contains("ip_address"), "ip_addresses field present");
}

#[test]
fn sanitize_strips_process_paths() {
  let safe = sanitize(&sample_state());
  assert_eq!(safe.processes[0].name, "firefox");
  assert_eq!(safe.processes[1].name, "chrome.exe");
  let json = serde_json::to_string(&safe).unwrap();
  assert!(!json.contains("/usr/bin/firefox"), "process path leaked");
  assert!(!json.contains("C:\\Program Files"), "process path leaked");
}

#[test]
fn sanitize_redacts_mount_points() {
  let safe = sanitize(&sample_state());
  assert_eq!(safe.disks[0].mount_point, "/[redacted]");
  let json = serde_json::to_string(&safe).unwrap();
  assert!(!json.contains("/Users/alice"), "user path leaked");
}

#[test]
fn sanitize_preserves_non_pii() {
  let safe = sanitize(&sample_state());
  assert_eq!(safe.os_info.name, "macOS");
  assert_eq!(safe.os_info.version, "14.2");
  assert_eq!(safe.os_info.arch, "arm64");
  assert_eq!(safe.cpu.core_count, 10);
  assert_eq!(safe.memory.total_bytes, 16_000_000_000);
  assert_eq!(safe.services[0].name, "com.apple.ftp-proxy");
}

#[test]
fn redact_process_name_strips_paths() {
  assert_eq!(redact_process_name("/usr/bin/firefox"), "firefox");
  assert_eq!(redact_process_name("/sbin/launchd"), "launchd");
  assert_eq!(redact_process_name("C:\\Program Files\\app.exe"), "app.exe");
  assert_eq!(redact_process_name("firefox"), "firefox");
}

#[test]
fn redact_mount_point_preserves_roots() {
  assert_eq!(redact_mount_point("/"), "/");
  assert_eq!(redact_mount_point("C:\\"), "C:\\");
  assert_eq!(redact_mount_point("/boot"), "/boot");
}

#[test]
fn redact_mount_point_hides_user_paths() {
  assert_eq!(redact_mount_point("/Users/alice/data"), "/[redacted]");
  assert_eq!(redact_mount_point("/home/user/media"), "/[redacted]");
  assert_eq!(redact_mount_point("D:\\Users\\data"), "D:\\[redacted]");
}

// ---------------------------------------------------------------------------
// Phase 3: Sensitive read path tests (Rust-side mirror of TS)
// ---------------------------------------------------------------------------

#[test]
fn sensitive_read_paths_block_ssh_keys() {
  let p = command_whitelist::policy();
  assert!(p.is_sensitive_read_path("~/.ssh/id_rsa"));
  assert!(p.is_sensitive_read_path("~/.ssh/id_ed25519"));
  assert!(p.is_sensitive_read_path("/root/.ssh/authorized_keys"));
}

#[test]
fn sensitive_read_paths_block_cloud_credentials() {
  let p = command_whitelist::policy();
  assert!(p.is_sensitive_read_path("~/.aws/credentials"));
  assert!(p.is_sensitive_read_path("~/.config/gcloud/application_default_credentials.json"));
  assert!(p.is_sensitive_read_path("~/.kube/config"));
  assert!(p.is_sensitive_read_path("~/.docker/config.json"));
}

#[test]
fn sensitive_read_paths_block_env_and_keys() {
  let p = command_whitelist::policy();
  assert!(p.is_sensitive_read_path("/home/user/.env"));
  assert!(p.is_sensitive_read_path("/app/server.pem"));
  assert!(p.is_sensitive_read_path("/etc/ssl/private/server.key"));
  assert!(p.is_sensitive_read_path("/home/user/credentials.json"));
}

#[test]
fn sensitive_read_paths_allow_legitimate_diagnostics() {
  let p = command_whitelist::policy();
  assert!(!p.is_sensitive_read_path("/etc/hosts"));
  assert!(!p.is_sensitive_read_path("/var/log/syslog"));
  assert!(!p.is_sensitive_read_path("/tmp/diagnostics.txt"));
  assert!(!p.is_sensitive_read_path("C:\\Users\\alice\\AppData\\Local\\Temp\\diagnostics.txt"));
  assert!(!p.is_sensitive_stat_path("C:\\Windows\\System32\\drivers\\etc\\hosts"));
}

// ---------------------------------------------------------------------------
// Compile-time type safety test
// ---------------------------------------------------------------------------

/// This function exists purely to verify at compile time that
/// `TransmittableSystemState` is a different type from `SystemState`.
/// If someone tried to pass raw `SystemState` where `TransmittableSystemState`
/// is expected, the code wouldn't compile.
fn _compile_time_type_check(safe: &TransmittableSystemState) -> String {
  serde_json::to_string(safe).unwrap()
}

#[test]
fn transmittable_type_is_distinct() {
  let state = sample_state();
  let safe = sanitize(&state);
  // This compiles because we pass the correct type
  let json = _compile_time_type_check(&safe);
  assert!(!json.is_empty());
}
