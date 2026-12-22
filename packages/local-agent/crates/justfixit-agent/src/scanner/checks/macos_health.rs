//! macOS system health check: DNS resolution vs IP connectivity, Wi-Fi
//! disconnect storms, stuck Spotlight indexing (`mds`/`mds_stores`), boot disk
//! pressure, and degraded battery health.
//!
//! Acquisition is macOS-only (using absolute system paths, bounded subprocess
//! timeouts, and `platform::disks::list_disks()` to avoid `sysinfo::Disks`
//! CacheDelete unified-log noise); analysis is pure and unit-tested on all OSes.

use crate::scanner::Issue;
use crate::scanner::checks::CheckOutcome;

/// Minimum free percentage on `/` before flagging macOS storage pressure.
const LOW_DISK_FREE_PCT: f64 = 10.0;

/// Minimum Wi-Fi disassociate/deauthenticate events in the last 1 hour to flag
/// active instability (matches `log_errors::LOG_SNAPSHOT_WINDOW` to keep
/// `/usr/bin/log show` fast).
const WIFI_DISCONNECT_THRESHOLD: usize = 8;

/// Raw per-core `ps` `pcpu` threshold for stuck Spotlight indexer (`mds` / `mds_stores`).
const SPOTLIGHT_CPU_THRESHOLD: f64 = 80.0;

/// Minimum elapsed time (minutes) for Spotlight high CPU so brief normal
/// post-update indexing does not false-positive.
const SPOTLIGHT_MIN_ELAPSED_MINUTES: u64 = 2;

/// Battery maximum capacity percentage below which battery health is degraded.
const BATTERY_DEGRADED_PCT: u8 = 80;

/// Maximum wall-clock time allowed for any single macOS probe subprocess.
#[cfg(target_os = "macos")]
const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(6);

/// Point-in-time macOS health observations.
#[derive(Debug, Clone, Default)]
pub struct MacosHealthSnapshot {
  /// Percentage of free space on `/`, if queried.
  pub root_disk_free_pct: Option<f64>,
  /// `true` when raw IP TCP reachability works (`1.1.1.1:443` / `8.8.8.8:443`).
  pub raw_ip_reachable: bool,
  /// `true` when hostname DNS resolution (`www.google.com`) succeeded.
  pub dns_resolves: bool,
  /// Wi-Fi disconnect/deauth event count over the past hour.
  pub wifi_disconnects_1h: usize,
  /// Highest sustained per-core CPU percentage of `mds` / `mds_stores`
  /// (running >= [`SPOTLIGHT_MIN_ELAPSED_MINUTES`]), if observed.
  pub spotlight_max_cpu_pct: Option<f64>,
  /// Battery condition string reported by macOS (e.g. `"Service Recommended"`).
  pub battery_condition: Option<String>,
  /// Battery maximum capacity percentage, if available.
  pub battery_max_capacity_pct: Option<u8>,
}

/// Pure analyzer mapping macOS health observations into actionable [`Issue`]s
/// with real verified catalog `fix_package_id`s.
pub fn analyze_macos_health(snapshot: &MacosHealthSnapshot) -> Vec<Issue> {
  let mut issues = Vec::new();

  if snapshot.raw_ip_reachable && !snapshot.dns_resolves {
    issues.push(Issue {
      id: "macos-dns-resolution".into(),
      title: "DNS resolution is failing".into(),
      description: "Your Mac can reach the internet by IP address, but website domain names are not resolving. Flushing the macOS DNS cache and restarting mDNSResponder usually restores browsing.".into(),
      severity: 0,
      category: "network".into(),
      fix_package_id: Some("com.generic.macos-dns.flush".into()),
      evidence: vec![
        "Direct IP connectivity succeeded (1.1.1.1/8.8.8.8:443), but DNS lookup for www.google.com failed".into(),
      ],
      local_details: Vec::new(),
    });
  }

  if snapshot.wifi_disconnects_1h >= WIFI_DISCONNECT_THRESHOLD {
    issues.push(Issue {
      id: "macos-wifi-disconnects".into(),
      title: "Wi-Fi keeps disconnecting".into(),
      description: format!(
        "macOS logged {} Wi-Fi disconnect events in the past hour. Resetting the Wi-Fi interface and flushing network caches can stabilize the connection.",
        snapshot.wifi_disconnects_1h
      ),
      severity: 1,
      category: "network".into(),
      fix_package_id: Some("com.generic.macos-wifi.fix".into()),
      evidence: vec![format!(
        "{} com.apple.wifi disassociate/deauth events in 1h",
        snapshot.wifi_disconnects_1h
      )],
      local_details: Vec::new(),
    });
  }

  if let Some(cpu) = snapshot.spotlight_max_cpu_pct
    && cpu >= SPOTLIGHT_CPU_THRESHOLD
  {
    issues.push(Issue {
      id: "macos-spotlight-stuck".into(),
      title: "Spotlight indexing is consuming excessive CPU".into(),
      description: format!(
        "Spotlight's indexer (mds/mds_stores) has been using {cpu:.0}% CPU. Rebuilding the Spotlight index usually stops runaway indexing loops."
      ),
      severity: 1,
      category: "performance".into(),
      fix_package_id: Some("com.apple.spotlight.rebuild".into()),
      evidence: vec![format!("mds/mds_stores sustained CPU usage: {cpu:.0}%")],
      local_details: Vec::new(),
    });
  }

  if let Some(free_pct) = snapshot.root_disk_free_pct
    && free_pct < LOW_DISK_FREE_PCT
  {
    issues.push(Issue {
      id: "macos-disk-pressure".into(),
      title: "Startup disk is running low on free space".into(),
      description: format!(
        "Your Mac's startup volume has only {free_pct:.1}% free space remaining, which can slow down macOS and cause app crashes. Reclaiming caches and temporary storage can help."
      ),
      severity: 0,
      category: "storage".into(),
      fix_package_id: Some("com.apple.macos-storage.reclaimer".into()),
      evidence: vec![format!("Root volume '/' free space: {free_pct:.1}%")],
      local_details: Vec::new(),
    });
  }

  let battery_service = snapshot.battery_condition.as_deref().is_some_and(|cond| {
    let lower = cond.to_ascii_lowercase();
    lower.contains("service") || lower.contains("replace") || lower.contains("poor")
  });
  let battery_low_cap = snapshot
    .battery_max_capacity_pct
    .is_some_and(|pct| pct < BATTERY_DEGRADED_PCT);
  if battery_service || battery_low_cap {
    let mut evidence = Vec::new();
    if let Some(cond) = &snapshot.battery_condition {
      evidence.push(format!("Battery condition: {cond}"));
    }
    if let Some(pct) = snapshot.battery_max_capacity_pct {
      evidence.push(format!("Maximum battery capacity: {pct}%"));
    }
    issues.push(Issue {
      id: "macos-battery-health".into(),
      title: "Mac battery health is degraded".into(),
      description: "Your Mac's battery capacity is reduced or flagged for service, which can cause unexpected shutdowns and performance throttling.".into(),
      severity: 2,
      category: "hardware".into(),
      fix_package_id: None,
      evidence,
      local_details: Vec::new(),
    });
  }

  issues
}

/// Count discrete timestamped event lines in `/usr/bin/log show --style compact`
/// output, skipping `Filtering...`, `Timestamp...` header lines, blank lines,
/// and multi-line continuation bodies.
pub fn parse_wifi_disconnect_count(output: &str) -> usize {
  output
    .lines()
    .filter(|line| {
      let trimmed = line.trim_start();
      if trimmed.is_empty() || trimmed.starts_with("Filtering") || trimmed.starts_with("Timestamp")
      {
        return false;
      }
      // Compact log lines begin with an ISO date stamp `YYYY-MM-DD HH:MM:SS`
      let b = trimmed.as_bytes();
      b.len() >= 10
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == b'-'
        && b[8..10].iter().all(u8::is_ascii_digit)
    })
    .count()
}

/// Parse `ps` `etime` (`MM:SS`, `HH:MM:SS`, or `D-HH:MM:SS`) into whole minutes.
pub fn parse_ps_etime_minutes(etime: &str) -> u64 {
  if let Some((days_s, rest)) = etime.split_once('-') {
    let days = days_s.parse::<u64>().unwrap_or(0);
    let hms: Vec<&str> = rest.split(':').collect();
    let extra = match hms.len() {
      3 => hms[0].parse::<u64>().unwrap_or(0) * 60 + hms[1].parse::<u64>().unwrap_or(0),
      2 => hms[0].parse::<u64>().unwrap_or(0),
      _ => 0,
    };
    return days * 24 * 60 + extra;
  }
  let parts: Vec<&str> = etime.split(':').collect();
  match parts.len() {
    3 => parts[0].parse::<u64>().unwrap_or(0) * 60 + parts[1].parse::<u64>().unwrap_or(0),
    2 => parts[0].parse::<u64>().unwrap_or(0),
    _ => 0,
  }
}

/// Parse `/bin/ps -eo pcpu,etime,comm` output for the highest sustained raw
/// per-core CPU percentage of `mds` / `mds_stores` running at least
/// [`SPOTLIGHT_MIN_ELAPSED_MINUTES`].
pub fn parse_spotlight_max_cpu(ps_output: &str) -> Option<f64> {
  let mut max_cpu: Option<f64> = None;
  for line in ps_output.lines().skip(1) {
    let mut parts = line.split_whitespace();
    let Some(cpu_s) = parts.next() else {
      continue;
    };
    let Some(etime_s) = parts.next() else {
      continue;
    };
    let Some(comm) = parts.next() else {
      continue;
    };
    let base = comm.rsplit('/').next().unwrap_or(comm);
    if matches!(base, "mds" | "mds_stores")
      && parse_ps_etime_minutes(etime_s) >= SPOTLIGHT_MIN_ELAPSED_MINUTES
      && let Ok(raw_cpu) = cpu_s.parse::<f64>()
    {
      max_cpu = Some(max_cpu.map_or(raw_cpu, |cur| cur.max(raw_cpu)));
    }
  }
  max_cpu
}

/// Parse `system_profiler SPPowerDataType` output into `(condition, max_capacity_pct)`.
pub fn parse_battery_power_profile(output: &str) -> (Option<String>, Option<u8>) {
  let mut condition = None;
  let mut max_cap = None;
  for line in output.lines() {
    let trimmed = line.trim();
    if let Some(val) = trimmed.strip_prefix("Condition:") {
      let c = val.trim();
      if !c.is_empty() {
        condition = Some(c.to_string());
      }
    } else if let Some(val) = trimmed.strip_prefix("Maximum Capacity:") {
      if let Ok(pct) = val.trim().trim_end_matches('%').trim().parse::<u8>() {
        max_cap = Some(pct);
      }
    }
  }
  (condition, max_cap)
}

/// Run a read-only probe command with a strict wall-clock timeout and bounded
/// stdout capture, killing the child if it exceeds `timeout`.
#[cfg(target_os = "macos")]
fn run_probe_bounded(program: &str, args: &[&str], timeout: std::time::Duration) -> Option<String> {
  use std::io::Read;
  use std::process::{Command, Stdio};
  use std::time::Instant;

  const MAX_PROBE_BYTES: u64 = 512 * 1024;

  let mut child = Command::new(program)
    .args(args)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null())
    .spawn()
    .ok()?;

  let stdout = child.stdout.take()?;
  let reader = std::thread::spawn(move || {
    let mut buf = Vec::new();
    let _ = stdout.take(MAX_PROBE_BYTES).read_to_end(&mut buf);
    buf
  });

  let deadline = Instant::now() + timeout;
  loop {
    match child.try_wait() {
      Ok(Some(status)) => {
        let bytes = reader.join().ok()?;
        return status
          .success()
          .then(|| String::from_utf8_lossy(&bytes).into_owned());
      }
      Ok(None) => {
        if Instant::now() >= deadline {
          let _ = child.kill();
          let _ = child.wait();
          return None;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
      }
      Err(_) => {
        let _ = child.kill();
        let _ = child.wait();
        return None;
      }
    }
  }
}

#[cfg(target_os = "macos")]
fn dns_resolves_bounded(host: &'static str, port: u16) -> bool {
  use std::net::ToSocketAddrs;
  use std::sync::mpsc;
  use std::time::Duration;

  let (tx, rx) = mpsc::channel();
  std::thread::spawn(move || {
    let ok = (host, port)
      .to_socket_addrs()
      .is_ok_and(|mut it| it.next().is_some());
    let _ = tx.send(ok);
  });
  rx.recv_timeout(Duration::from_secs(3)).unwrap_or(false)
}

#[cfg(target_os = "macos")]
fn collect() -> MacosHealthSnapshot {
  use std::net::{SocketAddr, TcpStream};
  use std::time::Duration;

  let mut snap = MacosHealthSnapshot::default();

  // 1. Root startup disk free percentage via `platform::disks::list_disks()`
  //    (uses POSIX `statfs`, avoiding `sysinfo::Disks` CacheDelete log noise).
  for disk in crate::platform::disks::list_disks() {
    if disk.mount_point == "/" && disk.total_bytes > 0 {
      snap.root_disk_free_pct =
        Some((disk.available_bytes as f64 / disk.total_bytes as f64) * 100.0);
      break;
    }
  }

  // 2. Raw IP connectivity vs bounded DNS resolution
  let probes: [SocketAddr; 2] = [
    SocketAddr::from(([1, 1, 1, 1], 443)),
    SocketAddr::from(([8, 8, 8, 8], 443)),
  ];
  snap.raw_ip_reachable = probes
    .iter()
    .any(|addr| TcpStream::connect_timeout(addr, Duration::from_secs(2)).is_ok());
  if snap.raw_ip_reachable {
    snap.dns_resolves = dns_resolves_bounded("www.google.com", 443);
  }

  // 3. Wi-Fi disconnect events over the last 1h (bounded timeout, timestamp-only counting)
  if let Some(text) = run_probe_bounded(
    "/usr/bin/log",
    &[
      "show",
      "--predicate",
      "subsystem == \"com.apple.wifi\" AND (eventMessage contains \"disassociated\" OR eventMessage contains \"deauthenticated\")",
      "--last",
      "1h",
      "--style",
      "compact",
    ],
    PROBE_TIMEOUT,
  ) {
    snap.wifi_disconnects_1h = parse_wifi_disconnect_count(&text);
  }

  // 4. Spotlight (mds / mds_stores) sustained raw per-core CPU check
  if let Some(text) = run_probe_bounded("/bin/ps", &["-eo", "pcpu,etime,comm"], PROBE_TIMEOUT) {
    snap.spotlight_max_cpu_pct = parse_spotlight_max_cpu(&text);
  }

  // 5. Battery health (bounded timeout; desktops have no Condition / Maximum Capacity)
  if let Some(text) = run_probe_bounded(
    "/usr/sbin/system_profiler",
    &["SPPowerDataType"],
    PROBE_TIMEOUT,
  ) {
    let (cond, cap) = parse_battery_power_profile(&text);
    snap.battery_condition = cond;
    snap.battery_max_capacity_pct = cap;
  }

  snap
}

pub fn outcome() -> CheckOutcome {
  #[cfg(target_os = "macos")]
  {
    CheckOutcome::ran("macos_health", analyze_macos_health(&collect()))
  }
  #[cfg(not(target_os = "macos"))]
  {
    CheckOutcome::unsupported("macos_health")
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn healthy_macos_snapshot_produces_no_issues() {
    let snap = MacosHealthSnapshot {
      root_disk_free_pct: Some(52.0),
      raw_ip_reachable: true,
      dns_resolves: true,
      wifi_disconnects_1h: 2,
      spotlight_max_cpu_pct: Some(4.5),
      battery_condition: Some("Normal".into()),
      battery_max_capacity_pct: Some(93),
    };
    assert!(analyze_macos_health(&snap).is_empty());
  }

  #[test]
  fn offline_mac_does_not_false_positive_on_dns() {
    let snap = MacosHealthSnapshot {
      root_disk_free_pct: Some(50.0),
      raw_ip_reachable: false,
      dns_resolves: false,
      ..MacosHealthSnapshot::default()
    };
    assert!(analyze_macos_health(&snap).is_empty());
  }

  #[test]
  fn broken_dns_wifi_spotlight_disk_and_battery_map_to_real_catalog_packages() {
    let snap = MacosHealthSnapshot {
      root_disk_free_pct: Some(6.5),
      raw_ip_reachable: true,
      dns_resolves: false,
      wifi_disconnects_1h: 12,
      spotlight_max_cpu_pct: Some(115.0),
      battery_condition: Some("Service Recommended".into()),
      battery_max_capacity_pct: Some(74),
    };
    let issues = analyze_macos_health(&snap);
    assert!(issues.iter().any(|i| {
      i.id == "macos-dns-resolution"
        && i.fix_package_id.as_deref() == Some("com.generic.macos-dns.flush")
    }));
    assert!(issues.iter().any(|i| {
      i.id == "macos-wifi-disconnects"
        && i.fix_package_id.as_deref() == Some("com.generic.macos-wifi.fix")
    }));
    assert!(issues.iter().any(|i| {
      i.id == "macos-spotlight-stuck"
        && i.fix_package_id.as_deref() == Some("com.apple.spotlight.rebuild")
    }));
    assert!(issues.iter().any(|i| {
      i.id == "macos-disk-pressure"
        && i.fix_package_id.as_deref() == Some("com.apple.macos-storage.reclaimer")
    }));
    assert!(
      issues
        .iter()
        .any(|i| i.id == "macos-battery-health" && i.fix_package_id.is_none())
    );
  }

  #[test]
  fn wifi_log_parser_ignores_headers_and_continuation_lines() {
    let empty_log = "\
Filtering the log data using \"subsystem == \\\"com.apple.wifi\\\"\"
Timestamp               Ty Process[PID:TID]
";
    assert_eq!(parse_wifi_disconnect_count(empty_log), 0);

    let with_events = "\
Filtering the log data using \"subsystem == \\\"com.apple.wifi\\\"\"
Timestamp               Ty Process[PID:TID]
2026-11-27 10:01:02.123 Df airportd[120:456] disassociated from SSID
    continuation detail line
2026-11-27 10:02:15.456 Df airportd[120:456] deauthenticated reason=3
";
    assert_eq!(parse_wifi_disconnect_count(with_events), 2);
  }

  #[test]
  fn spotlight_cpu_parser_uses_raw_pcpu_and_requires_min_elapsed_time() {
    let ps_out = "\
%CPU     ELAPSED COMM
98.4       00:45 /System/Library/Frameworks/CoreServices.framework/mds_stores
112.5      05:12 /System/Library/Frameworks/CoreServices.framework/mds
14.2       10:00 /usr/bin/other
";
    // 00:45 mds_stores is ignored (< 2 min); 05:12 mds at 112.5% raw pcpu is reported un-divided.
    assert_eq!(parse_spotlight_max_cpu(ps_out), Some(112.5));
  }

  #[test]
  fn parses_system_profiler_battery_output() {
    let sample = r#"
Power:
    Battery Information:
      Health Information:
        Cycle Count: 612
        Condition: Service Recommended
        Maximum Capacity: 77%
"#;
    let (cond, cap) = parse_battery_power_profile(sample);
    assert_eq!(cond.as_deref(), Some("Service Recommended"));
    assert_eq!(cap, Some(77));
  }
}
