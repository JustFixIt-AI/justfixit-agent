//! Egress filter — sanitizes `SystemState` and cloud-bound symptoms into
//! transmission-safe forms.
//!
//! Key structural egress wrappers:
//! - [`TransmittableSystemState`]: omits hostname, MAC addresses, IP addresses,
//!   and full file paths.
//! - [`TransmittableSymptoms`]: produced exclusively by
//!   [`sanitize_symptoms_for_cloud`], structurally preventing raw `&[String]`
//!   from compiling against [`crate::routing::traits::CloudDiagnostics::diagnose`].
//!
//! Transformation rules are driven by the privacy manifest config.

use crate::privacy::manifest::PrivacyManifest;
use crate::privacy::sensitive_detector::redact_secrets;
use crate::{CpuMetrics, MemoryMetrics, ServiceInfo, SystemState};
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::net::Ipv6Addr;
use std::sync::LazyLock;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Transmittable types — PII fields are structurally absent
// ---------------------------------------------------------------------------

/// System state safe to transmit to the cloud.
/// No hostname, no MAC addresses, no IP addresses, no full file paths.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransmittableSystemState {
  pub id: Uuid,
  pub collected_at: DateTime<Utc>,
  pub os_info: TransmittableOsInfo,
  pub cpu: CpuMetrics,
  pub memory: MemoryMetrics,
  pub disks: Vec<TransmittableDiskMetrics>,
  pub network: Vec<TransmittableNetworkInfo>,
  pub processes: Vec<TransmittableProcessInfo>,
  pub services: Vec<ServiceInfo>,
}

/// OS info without hostname.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransmittableOsInfo {
  pub name: String,
  pub version: String,
  pub arch: String,
  // hostname: intentionally absent — PII
}

/// Network interface without MAC or IP addresses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransmittableNetworkInfo {
  pub name: String,
  pub is_up: bool,
  // mac_address: intentionally absent — PII
  // ip_addresses: intentionally absent — PII
}

/// Process info with path-stripped name.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransmittableProcessInfo {
  pub pid: u32,
  /// Process name with directory path stripped.
  /// `/usr/bin/firefox` → `firefox`, `C:\Program Files\app.exe` → `app.exe`
  pub name: String,
  pub cpu_usage: f32,
  pub memory_bytes: u64,
}

/// Disk metrics with redacted mount point.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransmittableDiskMetrics {
  pub name: String,
  /// Mount point with user-specific paths redacted.
  /// `/Users/alice/data` → `/[redacted]`, `D:\` → `D:\`
  pub mount_point: String,
  pub total_bytes: u64,
  pub available_bytes: u64,
  pub usage_percent: f32,
  pub fs_type: String,
}

// ---------------------------------------------------------------------------
// Sanitize function
// ---------------------------------------------------------------------------

/// Convert a raw SystemState into a TransmittableSystemState.
/// This is the single gateway for all data egress — call this before
/// sending anything to the cloud.
pub fn sanitize(state: &SystemState) -> TransmittableSystemState {
  TransmittableSystemState {
    id: state.id,
    collected_at: state.collected_at,
    os_info: TransmittableOsInfo {
      name: state.os_info.name.clone(),
      version: state.os_info.version.clone(),
      arch: state.os_info.arch.clone(),
    },
    cpu: state.cpu.clone(),
    memory: state.memory.clone(),
    disks: state
      .disks
      .iter()
      .map(|d| TransmittableDiskMetrics {
        name: d.name.clone(),
        mount_point: redact_mount_point(&d.mount_point),
        total_bytes: d.total_bytes,
        available_bytes: d.available_bytes,
        usage_percent: d.usage_percent,
        fs_type: d.fs_type.clone(),
      })
      .collect(),
    network: state
      .network
      .iter()
      .map(|n| TransmittableNetworkInfo {
        name: n.name.clone(),
        is_up: n.is_up,
      })
      .collect(),
    processes: state
      .processes
      .iter()
      .map(|p| TransmittableProcessInfo {
        pid: p.pid,
        name: redact_process_name(&p.name),
        cpu_usage: p.cpu_usage,
        memory_bytes: p.memory_bytes,
      })
      .collect(),
    services: state.services.clone(),
  }
}

// ---------------------------------------------------------------------------
// Redaction helpers
// ---------------------------------------------------------------------------

/// Strip directory path from a process name.
/// `/usr/bin/firefox` → `firefox`
/// `C:\Program Files\app.exe` → `app.exe`
/// `firefox` → `firefox` (already just a name)
pub fn redact_process_name(name: &str) -> String {
  name.rsplit(['/', '\\']).next().unwrap_or(name).to_string()
}

/// Redact mount point to remove user-specific path information.
/// `/Users/alice/data` → `/[redacted]`
/// `/` → `/`
/// `C:\` → `C:\`
/// `/home/user/media` → `/[redacted]`
pub fn redact_mount_point(mount: &str) -> String {
  // Keep root mount points as-is
  if mount == "/" || mount == "\\" {
    return mount.to_string();
  }

  // Windows drive letters: keep just the drive (C:\, D:\)
  if mount.len() >= 2 && mount.as_bytes()[1] == b':' {
    let drive = &mount[..2];
    if mount.len() <= 3 {
      return mount.to_string(); // "C:\" or "C:"
    }
    return format!("{}\\[redacted]", drive);
  }

  // Unix paths: keep only the first component
  if mount.starts_with('/') {
    let parts: Vec<&str> = mount.trim_start_matches('/').split('/').collect();
    if parts.len() <= 1 {
      return mount.to_string(); // e.g., "/boot"
    }
    return "/[redacted]".to_string();
  }

  // Fallback: redact entirely
  "[redacted]".to_string()
}

// ---------------------------------------------------------------------------
// TransmittableSymptoms — structural cloud egress boundary for symptoms
// ---------------------------------------------------------------------------

/// Symptom strings sanitized and cleared for cloud diagnostic egress.
///
/// The inner `Vec<String>` is private so callers can only construct this type
/// via [`sanitize_symptoms_for_cloud`]. This makes raw `&[String]` fail to
/// compile against [`crate::routing::traits::CloudDiagnostics::diagnose`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct TransmittableSymptoms(Vec<String>);

impl TransmittableSymptoms {
  /// View the sanitized symptom strings.
  pub fn as_slice(&self) -> &[String] {
    &self.0
  }

  /// Returns `true` when zero transmittable symptoms remain after filtering.
  pub fn is_empty(&self) -> bool {
    self.0.is_empty()
  }

  /// Number of transmittable symptom strings.
  pub fn len(&self) -> usize {
    self.0.len()
  }

  /// Iterate over sanitized symptom strings.
  pub fn iter(&self) -> std::slice::Iter<'_, String> {
    self.0.iter()
  }

  /// Consume the wrapper and return the sanitized `Vec<String>`.
  pub fn into_inner(self) -> Vec<String> {
    self.0
  }
}

impl<'a> IntoIterator for &'a TransmittableSymptoms {
  type Item = &'a String;
  type IntoIter = std::slice::Iter<'a, String>;

  fn into_iter(self) -> Self::IntoIter {
    self.iter()
  }
}

static URL_ORIGIN_RE: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(r#"(?i)\b(?:https?|wss?|file)://[^\s"'<>)\]]+"#)
    .expect("URL origin regex must compile")
});

static BROWSER_PROFILE_RE: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(r#"(?i)\bprofile\s*[:=]\s*(?:"[^"\r\n]*"|'[^'\r\n]*'|[^,\)\];\r\n]+)"#)
    .expect("browser profile regex must compile")
});

static EMAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(r"(?i)\b[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}\b").expect("email regex must compile")
});

static SSN_RE: LazyLock<Regex> =
  LazyLock::new(|| Regex::new(r"\b\d{3}-\d{2}-\d{4}\b").expect("SSN regex must compile"));

static SID_RE: LazyLock<Regex> =
  LazyLock::new(|| Regex::new(r"(?i)\bS-1-\d+(?:-\d+)+\b").expect("SID regex must compile"));

static MAC_RE: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b").expect("MAC regex must compile")
});

static IPV6_CANDIDATE_RE: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(r"\[[0-9A-Fa-f:.]+(?:%[0-9A-Za-z._-]+)?\]|[0-9A-Fa-f:.]{2,}(?:%[0-9A-Za-z._-]+)?")
    .expect("IPv6 candidate regex must compile")
});

static IPV4_RE: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(r"\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b")
    .expect("IPv4 regex must compile")
});

static QUOTED_USER_HOME_RE: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(
    r#"(?i)"(?:(?:/Users|/home)/[^"\r\n]+|[A-Za-z]:(?:\\\\|\\|/)Users(?:\\\\|\\|/)[^"\r\n]+)"|'(?:(?:/Users|/home)/[^'\r\n]+|[A-Za-z]:(?:\\\\|\\|/)Users(?:\\\\|\\|/)[^'\r\n]+)'"#,
  )
  .expect("quoted user home regex must compile")
});

static UNQUOTED_USER_HOME_RE: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(
    r#"(?i)(^|[\s(=:,\[])(?:(?:/Users|/home)/(?:[^\s"'`,;)}\]\\/:]+(?:[ \t]+[^\s"'`,;)}\]\\/:]+)*/)*[^\s"'`,;)}\]]+|[A-Za-z]:(?:\\\\|\\|/)Users(?:\\\\|\\|/)(?:[^\s"'`,;)}\]\\/:]+(?:[ \t]+[^\s"'`,;)}\]\\/:]+)*(?:\\\\|\\|/))*[^\s"'`,;)}\]]+)"#,
  )
  .expect("unquoted user home regex must compile")
});

static DOUBLE_QUOTED_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(r#""((?:[A-Za-z]:(?:\\\\|\\|/)|\\\\|/)[^"\r\n]+)""#)
    .expect("double-quoted path regex must compile")
});

static SINGLE_QUOTED_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(r"'((?:[A-Za-z]:(?:\\\\|\\|/)|\\\\|/)[^'\r\n]+)'")
    .expect("single-quoted path regex must compile")
});

static UNQUOTED_WIN_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(
    r#"(?P<prefix>^|[\s(=:,\[])(?P<path>(?:[A-Za-z]:(?:\\\\|\\|/)|\\\\)(?:[^\s"'`,;)}\]\\/]+(?:[ \t]+[^\s"'`,;)}\]\\/]+)*(?:\\\\|\\|/))*[^\s"'`,;)}\]]*)"#,
  )
  .expect("unquoted Windows path regex must compile")
});

static UNQUOTED_UNIX_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(r#"(?P<prefix>^|[\s(=:,\[])(?P<path>/(?:[^\s"'`,;)}\]/]+/)+[^\s"'`,;)}\]/]+)"#)
    .expect("unquoted Unix path regex must compile")
});

fn is_identifier_boundary_byte(b: u8) -> bool {
  !(b.is_ascii_alphanumeric() || b == b'_')
}

/// Match `needle` inside `lower_haystack` at identifier boundaries.
fn contains_marker_token(lower_haystack: &str, needle: &str) -> bool {
  if needle.is_empty() {
    return false;
  }
  let bytes = lower_haystack.as_bytes();
  let mut start = 0;
  while let Some(rel) = lower_haystack[start..].find(needle) {
    let idx = start + rel;
    let end = idx + needle.len();
    let left_ok = idx == 0 || is_identifier_boundary_byte(bytes[idx - 1]);
    let right_ok =
      needle.ends_with(['=', ':']) || end == bytes.len() || is_identifier_boundary_byte(bytes[end]);
    if left_ok && right_ok {
      return true;
    }
    start = idx + 1;
  }
  false
}

/// Return `true` when a line is tagged `local_only:` or carries a `[local_only]`
/// marker declared in `manifest`.
fn is_local_only_tagged_line(line: &str, manifest: &PrivacyManifest) -> bool {
  let lower = line.trim().to_ascii_lowercase();
  if lower.starts_with("local_only:")
    || lower.contains(" local_only:")
    || lower.contains("[local_only]")
  {
    return true;
  }

  for key in &manifest.local_only_fields {
    let key_lower = key.to_ascii_lowercase();
    if contains_marker_token(&lower, &key_lower) {
      return true;
    }
    if let Some((section, field)) = key_lower.split_once('.') {
      if contains_marker_token(&lower, &format!("{section}:{field}"))
        || contains_marker_token(&lower, &format!("{field}="))
        || contains_marker_token(&lower, &format!("{field}:"))
      {
        return true;
      }
      // Multi-word snake_case manifest fields (e.g. `notification_origins`,
      // `notification_profiles`, `mac_address`, `ip_addresses`, `mount_point`)
      // are hard-dropped whenever referenced as tokens.
      if (section == "browser" || field.contains('_')) && contains_marker_token(&lower, field) {
        return true;
      }
    }
  }

  false
}

fn path_basename(raw_path: &str) -> &str {
  raw_path
    .trim_end_matches(['/', '\\'])
    .rsplit(['/', '\\'])
    .find(|seg| !seg.is_empty())
    .unwrap_or(raw_path)
}

fn scrub_ipv6_addresses(input: &str) -> String {
  IPV6_CANDIDATE_RE
    .replace_all(input, |caps: &regex::Captures<'_>| {
      let token = caps.get(0).map_or("", |m| m.as_str());
      if token.matches(':').count() < 2 {
        return token.to_string();
      }
      let unbracketed = token
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(token);
      let addr_part = unbracketed.split('%').next().unwrap_or(unbracketed);
      if addr_part.parse::<Ipv6Addr>().is_ok() {
        "[ip-redacted]".to_string()
      } else {
        token.to_string()
      }
    })
    .into_owned()
}

fn scrub_symptom_line(line: &str) -> String {
  // 1. Secrets first so embedded tokens/keys never survive partial rewrites.
  let mut out = redact_secrets(line);

  // 2. Strip full URLs / origins (`http(s)://...`, `ws(s)://...`, `file://...`).
  out = URL_ORIGIN_RE
    .replace_all(&out, |caps: &regex::Captures<'_>| {
      let matched = caps.get(0).map_or("", |m| m.as_str());
      let trimmed = matched.trim_end_matches([',', ';', '.']);
      let suffix = &matched[trimmed.len()..];
      format!("[origin-redacted]{suffix}")
    })
    .into_owned();

  // 3. Strip browser profile names (`profile: ...` -> `profile: [redacted]`).
  out = BROWSER_PROFILE_RE
    .replace_all(&out, "profile: [redacted]")
    .into_owned();

  // 4. Scrub PII: emails, SSNs, Windows SIDs, MACs, IPv6, IPv4.
  out = EMAIL_RE.replace_all(&out, "[email-redacted]").into_owned();
  out = SSN_RE.replace_all(&out, "[ssn-redacted]").into_owned();
  out = SID_RE.replace_all(&out, "[sid-redacted]").into_owned();
  out = MAC_RE.replace_all(&out, "[mac-redacted]").into_owned();
  out = scrub_ipv6_addresses(&out);
  out = IPV4_RE.replace_all(&out, "[ip-redacted]").into_owned();

  // 5. Scrub user home paths (`/Users/...`, `/home/...`, `C:\Users\...`) before
  //    general path basename extraction so usernames are never exposed as basenames.
  out = QUOTED_USER_HOME_RE
    .replace_all(&out, |caps: &regex::Captures<'_>| {
      let full = caps.get(0).map_or("", |m| m.as_str());
      if full.starts_with('\'') {
        "'[path-redacted]'".to_string()
      } else {
        "\"[path-redacted]\"".to_string()
      }
    })
    .into_owned();
  out = UNQUOTED_USER_HOME_RE
    .replace_all(&out, "${1}[path-redacted]")
    .into_owned();

  // 6. Reduce quoted and CLI non-user paths to basenames only.
  out = DOUBLE_QUOTED_PATH_RE
    .replace_all(&out, |caps: &regex::Captures<'_>| {
      let inner = caps.get(1).map_or("", |m| m.as_str());
      format!("\"{}\"", path_basename(inner))
    })
    .into_owned();
  out = SINGLE_QUOTED_PATH_RE
    .replace_all(&out, |caps: &regex::Captures<'_>| {
      let inner = caps.get(1).map_or("", |m| m.as_str());
      format!("'{}'", path_basename(inner))
    })
    .into_owned();
  out = UNQUOTED_WIN_PATH_RE
    .replace_all(&out, |caps: &regex::Captures<'_>| {
      let prefix = caps.name("prefix").map_or("", |m| m.as_str());
      let path = caps.name("path").map_or("", |m| m.as_str());
      format!("{prefix}{}", path_basename(path))
    })
    .into_owned();
  out = UNQUOTED_UNIX_PATH_RE
    .replace_all(&out, |caps: &regex::Captures<'_>| {
      let prefix = caps.name("prefix").map_or("", |m| m.as_str());
      let path = caps.name("path").map_or("", |m| m.as_str());
      format!("{prefix}{}", path_basename(path))
    })
    .into_owned();

  // 7. Strip ASCII control chars other than tab and collapse whitespace ends.
  out
    .chars()
    .filter(|c| !c.is_control() || *c == '\t')
    .collect::<String>()
    .trim()
    .to_string()
}

/// Sanitize a single raw diagnostic string before cloud egress, enforcing
/// `manifest` `[local_only]` markers and scrubbing PII, secrets, URLs/origins,
/// browser profiles, and full filesystem paths.
pub fn sanitize_symptom_entry(entry: &str, manifest: &PrivacyManifest) -> Option<String> {
  let mut kept_lines = Vec::new();
  for line in entry.lines() {
    if is_local_only_tagged_line(line, manifest) {
      continue;
    }
    let scrubbed = scrub_symptom_line(line);
    if !scrubbed.is_empty() {
      kept_lines.push(scrubbed);
    }
  }
  (!kept_lines.is_empty()).then(|| kept_lines.join("\n"))
}

/// Sanitize raw diagnostic symptoms before cloud egress, enforcing `manifest`
/// `[local_only]` markers and scrubbing PII, secrets, URLs/origins, browser
/// profiles, and full filesystem paths.
pub fn sanitize_symptoms_for_cloud(
  raw: &[String],
  manifest: &PrivacyManifest,
) -> TransmittableSymptoms {
  let sanitized = raw
    .iter()
    .filter_map(|entry| sanitize_symptom_entry(entry, manifest))
    .collect();
  TransmittableSymptoms(sanitized)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use crate::*;

  fn sample_system_state() -> SystemState {
    SystemState {
      id: Uuid::new_v4(),
      collected_at: Utc::now(),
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
      processes: vec![ProcessInfo {
        pid: 1234,
        name: "/usr/bin/firefox".into(),
        cpu_usage: 5.0,
        memory_bytes: 500_000_000,
      }],
      services: vec![ServiceInfo {
        name: "com.apple.ftp-proxy".into(),
        status: ServiceStatus::Running,
      }],
    }
  }

  #[test]
  fn sanitize_removes_hostname() {
    let state = sample_system_state();
    let safe = sanitize(&state);
    let json = serde_json::to_string(&safe).unwrap();
    assert!(!json.contains("alices-macbook-pro"));
    assert!(!json.contains("hostname"));
  }

  #[test]
  fn sanitize_removes_mac_address() {
    let state = sample_system_state();
    let safe = sanitize(&state);
    let json = serde_json::to_string(&safe).unwrap();
    assert!(!json.contains("AA:BB:CC:DD:EE:FF"));
    assert!(!json.contains("mac_address"));
  }

  #[test]
  fn sanitize_removes_ip_addresses() {
    let state = sample_system_state();
    let safe = sanitize(&state);
    let json = serde_json::to_string(&safe).unwrap();
    assert!(!json.contains("192.168.1.100"));
    assert!(!json.contains("fe80::1"));
    assert!(!json.contains("ip_address"));
  }

  #[test]
  fn sanitize_strips_process_paths() {
    let state = sample_system_state();
    let safe = sanitize(&state);
    assert_eq!(safe.processes[0].name, "firefox");
    let json = serde_json::to_string(&safe).unwrap();
    assert!(!json.contains("/usr/bin/firefox"));
  }

  #[test]
  fn sanitize_redacts_mount_points() {
    let state = sample_system_state();
    let safe = sanitize(&state);
    assert_eq!(safe.disks[0].mount_point, "/[redacted]");
    let json = serde_json::to_string(&safe).unwrap();
    assert!(!json.contains("/Users/alice"));
  }

  #[test]
  fn sanitize_preserves_non_pii_fields() {
    let state = sample_system_state();
    let safe = sanitize(&state);
    assert_eq!(safe.os_info.name, "macOS");
    assert_eq!(safe.os_info.version, "14.2");
    assert_eq!(safe.os_info.arch, "arm64");
    assert_eq!(safe.cpu.core_count, 10);
    assert_eq!(safe.memory.total_bytes, 16_000_000_000);
    assert_eq!(safe.services[0].name, "com.apple.ftp-proxy");
  }

  #[test]
  fn redact_process_name_unix() {
    assert_eq!(redact_process_name("/usr/bin/firefox"), "firefox");
    assert_eq!(redact_process_name("/sbin/launchd"), "launchd");
    assert_eq!(redact_process_name("firefox"), "firefox");
  }

  #[test]
  fn redact_process_name_windows() {
    assert_eq!(redact_process_name("C:\\Program Files\\app.exe"), "app.exe");
    assert_eq!(
      redact_process_name("C:\\Windows\\System32\\svchost.exe"),
      "svchost.exe"
    );
  }

  #[test]
  fn redact_mount_point_root() {
    assert_eq!(redact_mount_point("/"), "/");
    assert_eq!(redact_mount_point("C:\\"), "C:\\");
  }

  #[test]
  fn redact_mount_point_user_paths() {
    assert_eq!(redact_mount_point("/Users/alice/data"), "/[redacted]");
    assert_eq!(redact_mount_point("/home/user/media"), "/[redacted]");
    assert_eq!(redact_mount_point("D:\\Users\\data"), "D:\\[redacted]");
  }

  #[test]
  fn redact_mount_point_shallow() {
    assert_eq!(redact_mount_point("/boot"), "/boot");
  }

  #[test]
  fn no_hostname_mac_ip_regex_in_json() {
    let state = sample_system_state();
    let safe = sanitize(&state);
    let json = serde_json::to_string(&safe).unwrap();

    // No MAC address pattern (XX:XX:XX:XX:XX:XX)
    let mac_re = regex_lite::Regex::new(
      r"[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}",
    )
    .unwrap();
    assert!(!mac_re.is_match(&json), "JSON contains MAC address pattern");

    // No private IPv4 pattern
    assert!(!json.contains("192.168."));
    assert!(!json.contains("10.0."));
  }

  #[test]
  fn sanitize_symptoms_drops_local_only_and_manifest_markers() {
    let manifest = crate::privacy::manifest::manifest();
    let raw = vec![
      "local_only: https://secret-browsing.example".to_string(),
      "  LOCAL_ONLY: personal note".to_string(),
      "browser.notification_origins=https://evil.example".to_string(),
      "notification_profiles: WorkProfile".to_string(),
      "os.hostname=alices-macbook.local".to_string(),
      "network.mac_address=AA:BB:CC:DD:EE:FF".to_string(),
      "keep this line\nlocal_only: drop this second line".to_string(),
      "chrome:notification_spam_origin".to_string(),
    ];

    let sanitized = sanitize_symptoms_for_cloud(&raw, manifest);
    assert_eq!(
      sanitized.as_slice(),
      &[
        "keep this line".to_string(),
        "chrome:notification_spam_origin".to_string(),
      ]
    );
  }

  #[test]
  fn sanitize_symptoms_scrubs_urls_profiles_pii_secrets_and_paths() {
    let manifest = crate::privacy::manifest::manifest();
    let raw = vec![
      "Origin https://evil-scam.example:443/path?tok=1 and wss://ws.example/feed and file:///etc/passwd".to_string(),
      "chrome:notification_spam_origin (browser: Chrome, profile: Work Profile 2, score: 90)".to_string(),
      "User alice@example.com SSN 123-45-6789 SID S-1-5-21-100-200-300-1001".to_string(),
      "Host 192.168.1.42 and fe80::1ff:fe23:4567:890a%en0 MAC AA:BB:CC:DD:EE:FF".to_string(),
      r#"Crash in "/Users/alice/Documents/secret.txt" and '/home/bob/.ssh/id_rsa' and C:\Users\carol\AppData\Local\Temp\evil.exe plus unquoted C:\Users\Jane Doe\AppData\Local\Temp\evil.exe and /Users/Jane Doe/Documents/report.txt"#.to_string(),
      r#"Failed running "/Applications/My App/Contents/MacOS/helper" --cfg=/etc/my/app.conf C:\Program Files\Acme\tool.exe"#.to_string(),
      "API error sk-ant-api03-abcdef123456789012345678901234567890".to_string(),
      "19820 errors from syspolicyd (time 12:34:56, version 1.2.3)".to_string(),
    ];

    let sanitized = sanitize_symptoms_for_cloud(&raw, manifest);
    let out = sanitized.as_slice();
    assert_eq!(out.len(), 8);

    // URLs / origins
    assert!(!out[0].contains("evil-scam.example"), "{}", out[0]);
    assert!(!out[0].contains("ws.example"), "{}", out[0]);
    assert!(!out[0].contains("/etc/passwd"), "{}", out[0]);
    assert_eq!(out[0].matches("[origin-redacted]").count(), 3, "{}", out[0]);

    // Browser profiles
    assert!(!out[1].contains("Work Profile 2"), "{}", out[1]);
    assert!(out[1].contains("profile: [redacted]"), "{}", out[1]);
    assert!(out[1].contains("browser: Chrome"), "{}", out[1]);

    // Email, SSN, SID
    assert!(!out[2].contains("alice@example.com"), "{}", out[2]);
    assert!(!out[2].contains("123-45-6789"), "{}", out[2]);
    assert!(!out[2].contains("S-1-5-21"), "{}", out[2]);
    assert!(out[2].contains("[email-redacted]"), "{}", out[2]);
    assert!(out[2].contains("[ssn-redacted]"), "{}", out[2]);
    assert!(out[2].contains("[sid-redacted]"), "{}", out[2]);

    // IPv4, IPv6, MAC
    assert!(!out[3].contains("192.168.1.42"), "{}", out[3]);
    assert!(!out[3].contains("fe80::"), "{}", out[3]);
    assert!(!out[3].contains("AA:BB:CC:DD:EE:FF"), "{}", out[3]);
    assert_eq!(out[3].matches("[ip-redacted]").count(), 2, "{}", out[3]);
    assert!(out[3].contains("[mac-redacted]"), "{}", out[3]);

    // User home paths (including unquoted space-containing Windows & macOS user dirs)
    assert!(!out[4].contains("alice"), "{}", out[4]);
    assert!(!out[4].contains("bob"), "{}", out[4]);
    assert!(!out[4].contains("carol"), "{}", out[4]);
    assert!(!out[4].contains("Jane"), "{}", out[4]);
    assert!(!out[4].contains("Doe"), "{}", out[4]);
    assert!(!out[4].contains("AppData"), "{}", out[4]);
    assert!(!out[4].contains("report.txt"), "{}", out[4]);
    assert_eq!(out[4].matches("[path-redacted]").count(), 5, "{}", out[4]);

    // Non-user quoted/CLI paths reduced to basenames only
    assert!(!out[5].contains("/Applications/My App"), "{}", out[5]);
    assert!(!out[5].contains("/etc/my/"), "{}", out[5]);
    assert!(!out[5].contains("Program Files"), "{}", out[5]);
    assert!(out[5].contains("\"helper\""), "{}", out[5]);
    assert!(out[5].contains("--cfg=app.conf"), "{}", out[5]);
    assert!(out[5].contains("tool.exe"), "{}", out[5]);

    // Secrets
    assert!(!out[6].contains("sk-ant-"), "{}", out[6]);
    assert!(out[6].contains("[REDACTED]"), "{}", out[6]);

    // Benign diagnostic text, timestamps, and 3-part versions preserved
    assert_eq!(
      out[7],
      "19820 errors from syspolicyd (time 12:34:56, version 1.2.3)"
    );
  }
}
