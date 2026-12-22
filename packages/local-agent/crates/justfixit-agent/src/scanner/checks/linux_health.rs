//! Linux read-only system health diagnostics:
//!
//! 1. **DNS resolver & `/etc/resolv.conf` check** — parses nameserver/search
//!    configuration and compares raw IP reachability against bounded hostname
//!    DNS resolution without false positives on offline systems.
//! 2. **Root filesystem (`/`) disk pressure check** — evaluates `/` free
//!    space percentage against validated warning and critical thresholds.
//! 3. **Broken package database check (`dpkg --audit`)** — parses `dpkg --audit`
//!    output (and non-zero audit failure) for half-installed, unconfigured, or
//!    trigger-pending packages.
//!
//! All detectors are **strictly read-only diagnostics** (`fix_package_id: None`).
//! Acquisition uses absolute system paths, bounded reads, and timeout-guarded
//! argv-only subprocesses (zero shell execution) on Linux; all parsing,
//! configuration validation, and analysis logic is pure Rust and unit-tested
//! cross-platform.

use crate::scanner::Issue;
use crate::scanner::checks::CheckOutcome;

/// Canonical check identifier emitted in [`CheckOutcome::name`].
pub const CHECK_NAME: &str = "linux_health";

/// Default warning free-space percentage threshold on `/`.
pub const DEFAULT_ROOT_DISK_WARNING_FREE_PCT: f64 = 10.0;

/// Default critical free-space percentage threshold on `/`.
pub const DEFAULT_ROOT_DISK_CRITICAL_FREE_PCT: f64 = 5.0;

/// Default wall-clock timeout in seconds for any single read-only Linux probe.
pub const DEFAULT_PROBE_TIMEOUT_SECS: u64 = 6;

/// Default maximum stdout/stderr bytes captured from a read-only probe (1 MiB).
pub const DEFAULT_MAX_PROBE_OUTPUT_BYTES: usize = 1024 * 1024;

/// Default maximum `/etc/resolv.conf` file size read (64 KiB).
pub const DEFAULT_MAX_RESOLV_CONF_BYTES: usize = 64 * 1024;

/// Default maximum evidence entries attached per emitted [`Issue`].
pub const DEFAULT_MAX_EVIDENCE_ITEMS: usize = 5;

/// Absolute trusted locations for `dpkg` on Debian/Ubuntu Linux (never `PATH`).
#[cfg(target_os = "linux")]
const TRUSTED_DPKG_PATHS: &[&str] = &["/usr/bin/dpkg", "/bin/dpkg"];

/// Validated configuration bounds for [`linux_health`] probes and analyzers.
#[derive(Debug, Clone, PartialEq)]
pub struct LinuxHealthConfig {
  /// Root volume (`/`) free-space percentage below which a warning is emitted.
  pub root_disk_warning_free_pct: f64,
  /// Root volume (`/`) free-space percentage below which severity escalates to critical (`0`).
  pub root_disk_critical_free_pct: f64,
  /// Maximum seconds allowed for a bounded read-only probe command.
  pub probe_timeout_secs: u64,
  /// Maximum bytes captured from read-only probe stdout/stderr.
  pub max_probe_output_bytes: usize,
  /// Maximum bytes read from `/etc/resolv.conf`.
  pub max_resolv_conf_bytes: usize,
  /// Maximum evidence lines attached per emitted [`Issue`].
  pub max_evidence_items: usize,
}

impl Default for LinuxHealthConfig {
  fn default() -> Self {
    Self {
      root_disk_warning_free_pct: DEFAULT_ROOT_DISK_WARNING_FREE_PCT,
      root_disk_critical_free_pct: DEFAULT_ROOT_DISK_CRITICAL_FREE_PCT,
      probe_timeout_secs: DEFAULT_PROBE_TIMEOUT_SECS,
      max_probe_output_bytes: DEFAULT_MAX_PROBE_OUTPUT_BYTES,
      max_resolv_conf_bytes: DEFAULT_MAX_RESOLV_CONF_BYTES,
      max_evidence_items: DEFAULT_MAX_EVIDENCE_ITEMS,
    }
  }
}

impl LinuxHealthConfig {
  /// Validate all configuration thresholds and resource caps fail-closed.
  pub fn validate(&self) -> Result<(), String> {
    if !self.root_disk_warning_free_pct.is_finite()
      || self.root_disk_warning_free_pct <= 0.0
      || self.root_disk_warning_free_pct > 50.0
    {
      return Err(format!(
        "root_disk_warning_free_pct {} out of allowed range (0.0, 50.0]",
        self.root_disk_warning_free_pct
      ));
    }
    if !self.root_disk_critical_free_pct.is_finite()
      || self.root_disk_critical_free_pct <= 0.0
      || self.root_disk_critical_free_pct > self.root_disk_warning_free_pct
    {
      return Err(format!(
        "root_disk_critical_free_pct {} must be in (0.0, root_disk_warning_free_pct ({})]",
        self.root_disk_critical_free_pct, self.root_disk_warning_free_pct
      ));
    }
    if self.probe_timeout_secs == 0 || self.probe_timeout_secs > 60 {
      return Err(format!(
        "probe_timeout_secs {} out of allowed range [1, 60]",
        self.probe_timeout_secs
      ));
    }
    if self.max_probe_output_bytes < 4096 || self.max_probe_output_bytes > 16 * 1024 * 1024 {
      return Err(format!(
        "max_probe_output_bytes {} out of allowed range [4096, 16777216]",
        self.max_probe_output_bytes
      ));
    }
    if self.max_resolv_conf_bytes < 1024 || self.max_resolv_conf_bytes > 1024 * 1024 {
      return Err(format!(
        "max_resolv_conf_bytes {} out of allowed range [1024, 1048576]",
        self.max_resolv_conf_bytes
      ));
    }
    if self.max_evidence_items == 0 || self.max_evidence_items > 32 {
      return Err(format!(
        "max_evidence_items {} out of allowed range [1, 32]",
        self.max_evidence_items
      ));
    }
    Ok(())
  }
}

/// Parsed summary of `/etc/resolv.conf`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvConfSummary {
  /// `true` when `/etc/resolv.conf` was opened and read successfully.
  pub present: bool,
  /// Error description when `/etc/resolv.conf` is missing, a dangling symlink, or unreadable.
  pub unreadable_reason: Option<String>,
  /// Configured `nameserver` addresses in order of appearance.
  pub nameservers: Vec<String>,
  /// Configured `search` or `domain` entries.
  pub search_domains: Vec<String>,
}

/// A single broken or unconfigured package entry parsed from `dpkg --audit`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpkgBrokenPackage {
  /// Debian package name reported by `dpkg --audit`.
  pub package: String,
  /// Short status/description line reported next to the package.
  pub detail: String,
}

/// Summary of `dpkg --audit` inspection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DpkgAuditSummary {
  /// `true` on Debian/Ubuntu hosts where `/var/lib/dpkg/status` and `dpkg` exist.
  pub dpkg_present: bool,
  /// Parsed broken/half-configured/unpacked packages from `dpkg --audit` stdout.
  pub broken_packages: Vec<DpkgBrokenPackage>,
  /// Non-zero exit or parse failure message if `dpkg --audit` itself failed.
  pub audit_error: Option<String>,
}

/// Point-in-time Linux health observations collected natively.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LinuxHealthSnapshot {
  /// Free space percentage on root filesystem `/`, if queried.
  pub root_disk_free_pct: Option<f64>,
  /// Available bytes on `/`, if queried.
  pub root_disk_available_bytes: Option<u64>,
  /// Total bytes on `/`, if queried.
  pub root_disk_total_bytes: Option<u64>,
  /// `true` when direct TCP IP reachability succeeded (`1.1.1.1:443` / `8.8.8.8:443`).
  pub raw_ip_reachable: bool,
  /// `true` when DNS hostname lookup (`www.google.com`) succeeded.
  pub dns_resolves: bool,
  /// Parsed `/etc/resolv.conf` summary.
  pub resolv_conf: ResolvConfSummary,
  /// `dpkg --audit` summary (empty/not-present on non-dpkg distros).
  pub dpkg_audit: DpkgAuditSummary,
}

/// Parse `/etc/resolv.conf` text into a [`ResolvConfSummary`].
///
/// Strips `#` and `;` comments and extracts `nameserver`, `search`, and
/// `domain` directives cleanly.
pub fn parse_resolv_conf(raw: &str) -> ResolvConfSummary {
  let mut summary = ResolvConfSummary {
    present: true,
    ..ResolvConfSummary::default()
  };

  for line in raw.lines() {
    let without_hash = line.split('#').next().unwrap_or("");
    let clean = without_hash.split(';').next().unwrap_or("").trim();
    if clean.is_empty() {
      continue;
    }
    let mut tokens = clean.split_whitespace();
    let Some(directive) = tokens.next() else {
      continue;
    };
    if directive.eq_ignore_ascii_case("nameserver") {
      if let Some(addr) = tokens.next()
        && !addr.is_empty()
        && !summary.nameservers.iter().any(|existing| existing == addr)
      {
        summary.nameservers.push(addr.to_string());
      }
    } else if directive.eq_ignore_ascii_case("search") || directive.eq_ignore_ascii_case("domain") {
      for dom in tokens {
        if !dom.is_empty()
          && !summary
            .search_domains
            .iter()
            .any(|existing| existing == dom)
        {
          summary.search_domains.push(dom.to_string());
        }
      }
    }
  }

  summary
}

/// Parse `dpkg --audit` output into discrete [`DpkgBrokenPackage`] items.
///
/// `dpkg --audit` prints descriptive section headings starting at column 0
/// followed by indented lines formatted as `" <pkg_name>  <description>"`.
pub fn parse_dpkg_audit(output: &str) -> Vec<DpkgBrokenPackage> {
  let mut out = Vec::new();
  for line in output.lines() {
    if line.trim().is_empty() {
      continue;
    }
    // Package entries under `dpkg --audit` are always indented by leading whitespace.
    let starts_indented = line.starts_with(' ') || line.starts_with('\t');
    if !starts_indented {
      continue;
    }
    let trimmed = line.trim();
    let mut parts = trimmed.splitn(2, char::is_whitespace);
    let Some(pkg) = parts.next().map(str::trim).filter(|s| !s.is_empty()) else {
      continue;
    };
    // Debian package names only contain [a-z0-9+.-] (plus optional :arch qualifier).
    if !pkg
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-' | b':'))
    {
      continue;
    }
    let detail = parts.next().map_or("", str::trim).to_string();
    if !out
      .iter()
      .any(|existing: &DpkgBrokenPackage| existing.package == pkg)
    {
      out.push(DpkgBrokenPackage {
        package: pkg.to_string(),
        detail,
      });
    }
  }
  out
}

/// Pure analyzer for Linux DNS resolution and `/etc/resolv.conf` health.
///
/// Zero false positives on offline/airgapped hosts: only reports DNS breakage
/// when direct IP connectivity works yet hostname lookup fails, OR when
/// `/etc/resolv.conf` itself is unreadable/dangling or lacks nameservers while
/// IP connectivity is active. Always sets `fix_package_id: None`.
pub fn analyze_linux_dns(snapshot: &LinuxHealthSnapshot, cfg: &LinuxHealthConfig) -> Vec<Issue> {
  let missing_resolv_with_network =
    snapshot.raw_ip_reachable && snapshot.resolv_conf.unreadable_reason.is_some();
  let empty_nameservers_with_network = snapshot.raw_ip_reachable
    && snapshot.resolv_conf.present
    && snapshot.resolv_conf.nameservers.is_empty();
  let dns_failed_with_ip = snapshot.raw_ip_reachable && !snapshot.dns_resolves;

  if !(dns_failed_with_ip || missing_resolv_with_network || empty_nameservers_with_network) {
    return Vec::new();
  }

  let mut evidence = Vec::new();
  if dns_failed_with_ip {
    evidence.push(
      "Direct IP connectivity succeeded (1.1.1.1/8.8.8.8:443), but DNS lookup for www.google.com failed".into(),
    );
  }
  if let Some(reason) = &snapshot.resolv_conf.unreadable_reason {
    evidence.push(format!("/etc/resolv.conf unreadable: {reason}"));
  } else if snapshot.resolv_conf.present {
    if snapshot.resolv_conf.nameservers.is_empty() {
      evidence.push("/etc/resolv.conf contains 0 nameserver entries".into());
    } else {
      evidence.push(format!(
        "/etc/resolv.conf nameservers: {}",
        snapshot.resolv_conf.nameservers.join(", ")
      ));
    }
  }
  evidence.truncate(cfg.max_evidence_items);

  vec![Issue {
    id: "linux-dns-resolution".into(),
    title: "Linux DNS resolution is failing".into(),
    description: "Direct IP connectivity works, but DNS name resolution or /etc/resolv.conf configuration is failing. Inspect /etc/resolv.conf, systemd-resolved, or NetworkManager DNS settings.".into(),
    severity: 0,
    category: "network".into(),
    fix_package_id: None,
    evidence,
    local_details: Vec::new(),
  }]
}

/// Pure analyzer for Linux root filesystem (`/`) disk pressure.
///
/// Emits severity `0` below `cfg.root_disk_critical_free_pct` and severity `1`
/// below `cfg.root_disk_warning_free_pct`. Always sets `fix_package_id: None`.
#[allow(clippy::cast_precision_loss)]
pub fn analyze_linux_root_disk(
  snapshot: &LinuxHealthSnapshot,
  cfg: &LinuxHealthConfig,
) -> Vec<Issue> {
  let Some(free_pct) = snapshot.root_disk_free_pct else {
    return Vec::new();
  };
  if !free_pct.is_finite() || free_pct >= cfg.root_disk_warning_free_pct {
    return Vec::new();
  }

  let critical = free_pct < cfg.root_disk_critical_free_pct;
  let severity = u8::from(!critical);
  let mut evidence = vec![format!(
    "Root filesystem '/' has {free_pct:.1}% free space (warning < {:.1}%, critical < {:.1}%)",
    cfg.root_disk_warning_free_pct, cfg.root_disk_critical_free_pct
  )];
  if let (Some(avail), Some(total)) = (
    snapshot.root_disk_available_bytes,
    snapshot.root_disk_total_bytes,
  ) {
    let avail_gib = avail as f64 / (1024.0 * 1024.0 * 1024.0);
    let total_gib = total as f64 / (1024.0 * 1024.0 * 1024.0);
    evidence.push(format!(
      "Available on '/': {avail_gib:.2} GiB / {total_gib:.2} GiB"
    ));
  }
  evidence.truncate(cfg.max_evidence_items);

  vec![Issue {
    id: "linux-root-disk-pressure".into(),
    title: if critical {
      "Linux root filesystem '/' is critically low on free space".into()
    } else {
      "Linux root filesystem '/' is running low on free space".into()
    },
    description: format!(
      "The root filesystem '/' has only {free_pct:.1}% free space remaining, which can cause package upgrades, logs, and services to fail. Review large files under /var/log, /var/cache, and container storage."
    ),
    severity,
    category: "storage".into(),
    fix_package_id: None,
    evidence,
    local_details: Vec::new(),
  }]
}

/// Pure analyzer for `dpkg --audit` broken package database findings.
///
/// Reports broken/unconfigured Debian packages or `dpkg --audit` execution errors
/// as read-only diagnostic issues (`fix_package_id: None`).
pub fn analyze_linux_dpkg(audit: &DpkgAuditSummary, cfg: &LinuxHealthConfig) -> Vec<Issue> {
  if !audit.dpkg_present {
    return Vec::new();
  }
  if audit.broken_packages.is_empty() && audit.audit_error.is_none() {
    return Vec::new();
  }

  let mut evidence = Vec::new();
  if let Some(err) = &audit.audit_error {
    evidence.push(format!("dpkg --audit failed: {err}"));
  }
  for item in audit
    .broken_packages
    .iter()
    .take(cfg.max_evidence_items.saturating_sub(evidence.len()))
  {
    if item.detail.is_empty() {
      evidence.push(format!("dpkg --audit: {}", item.package));
    } else {
      evidence.push(format!("dpkg --audit: {} ({})", item.package, item.detail));
    }
  }
  evidence.truncate(cfg.max_evidence_items);

  let severity = u8::from(audit.audit_error.is_none());
  let count = audit.broken_packages.len();
  let description = if count > 0 {
    format!(
      "dpkg --audit reported {count} broken or unconfigured package(s). Run 'dpkg --audit' and 'sudo apt-get check' to review and repair package state."
    )
  } else {
    "dpkg --audit failed to inspect the local Debian package database. Check /var/lib/dpkg/status and dpkg logs for corruption or active locks.".to_string()
  };

  vec![Issue {
    id: "linux-dpkg-broken-packages".into(),
    title: "Linux package database has broken or unconfigured packages".into(),
    description,
    severity,
    category: "errors".into(),
    fix_package_id: None,
    evidence,
    local_details: Vec::new(),
  }]
}

/// Pure analyzer mapping Linux health observations into read-only diagnostic
/// [`Issue`]s using [`LinuxHealthConfig::default`].
pub fn analyze_linux_health(snapshot: &LinuxHealthSnapshot) -> Vec<Issue> {
  analyze_linux_health_with_config(snapshot, &LinuxHealthConfig::default())
}

/// Pure analyzer mapping Linux health observations into read-only diagnostic
/// [`Issue`]s using an explicit validated [`LinuxHealthConfig`].
pub fn analyze_linux_health_with_config(
  snapshot: &LinuxHealthSnapshot,
  cfg: &LinuxHealthConfig,
) -> Vec<Issue> {
  let effective_cfg = if cfg.validate().is_ok() {
    cfg.clone()
  } else {
    LinuxHealthConfig::default()
  };
  let mut issues = Vec::new();
  issues.extend(analyze_linux_dns(snapshot, &effective_cfg));
  issues.extend(analyze_linux_root_disk(snapshot, &effective_cfg));
  issues.extend(analyze_linux_dpkg(&snapshot.dpkg_audit, &effective_cfg));
  issues
}

#[cfg(target_os = "linux")]
fn read_resolv_conf_bounded(max_bytes: usize) -> ResolvConfSummary {
  use std::io::Read as _;

  let path = std::path::Path::new("/etc/resolv.conf");
  // Note: /etc/resolv.conf is legitimately a symlink to /run/systemd/resolve/... on
  // many Linux distributions; we open normally with bounded read and report dangling
  // symlinks or missing files via unreadable_reason.
  let file = match std::fs::File::open(path) {
    Ok(f) => f,
    Err(e) => {
      return ResolvConfSummary {
        present: false,
        unreadable_reason: Some(e.to_string()),
        ..ResolvConfSummary::default()
      };
    }
  };
  let mut buf = Vec::new();
  if let Err(e) = file.take((max_bytes + 1) as u64).read_to_end(&mut buf) {
    return ResolvConfSummary {
      present: false,
      unreadable_reason: Some(e.to_string()),
      ..ResolvConfSummary::default()
    };
  }
  if buf.len() > max_bytes {
    return ResolvConfSummary {
      present: false,
      unreadable_reason: Some(format!(
        "/etc/resolv.conf exceeded {max_bytes} byte read limit"
      )),
      ..ResolvConfSummary::default()
    };
  }
  let text = String::from_utf8_lossy(&buf);
  parse_resolv_conf(&text)
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
fn find_trusted_dpkg() -> Option<&'static str> {
  TRUSTED_DPKG_PATHS.iter().copied().find(|p| {
    std::fs::symlink_metadata(p)
      .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
  })
}

#[cfg(target_os = "linux")]
fn run_dpkg_audit_bounded(cfg: &LinuxHealthConfig) -> DpkgAuditSummary {
  use std::io::Read as _;
  use std::process::{Command, Stdio};
  use std::time::{Duration, Instant};

  if !std::path::Path::new("/var/lib/dpkg/status").exists() {
    return DpkgAuditSummary::default();
  }
  let Some(dpkg_bin) = find_trusted_dpkg() else {
    return DpkgAuditSummary::default();
  };

  let mut summary = DpkgAuditSummary {
    dpkg_present: true,
    ..DpkgAuditSummary::default()
  };

  let mut child = match Command::new(dpkg_bin)
    .arg("--audit")
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
  {
    Ok(c) => c,
    Err(e) => {
      summary.audit_error = Some(format!("failed to launch {dpkg_bin}: {e}"));
      return summary;
    }
  };

  let max_bytes = cfg.max_probe_output_bytes as u64;
  let stdout_pipe = child.stdout.take();
  let stderr_pipe = child.stderr.take();
  let out_reader = std::thread::spawn(move || {
    let mut buf = Vec::new();
    if let Some(out) = stdout_pipe {
      let _ = out.take(max_bytes).read_to_end(&mut buf);
    }
    buf
  });
  let err_reader = std::thread::spawn(move || {
    let mut buf = Vec::new();
    if let Some(err) = stderr_pipe {
      let _ = err.take(64 * 1024).read_to_end(&mut buf);
    }
    buf
  });

  let deadline = Instant::now() + Duration::from_secs(cfg.probe_timeout_secs);
  let status = loop {
    match child.try_wait() {
      Ok(Some(st)) => break Some(st),
      Ok(None) => {
        if Instant::now() >= deadline {
          let _ = child.kill();
          let _ = child.wait();
          summary.audit_error = Some(format!(
            "{dpkg_bin} --audit timed out after {}s",
            cfg.probe_timeout_secs
          ));
          return summary;
        }
        std::thread::sleep(Duration::from_millis(25));
      }
      Err(e) => {
        let _ = child.kill();
        let _ = child.wait();
        summary.audit_error = Some(format!("wait failed for {dpkg_bin} --audit: {e}"));
        return summary;
      }
    }
  };

  let stdout_bytes = out_reader.join().unwrap_or_default();
  let stderr_bytes = err_reader.join().unwrap_or_default();
  let stdout_text = String::from_utf8_lossy(&stdout_bytes);
  let stderr_text = String::from_utf8_lossy(&stderr_bytes);

  summary.broken_packages = parse_dpkg_audit(&stdout_text);
  if let Some(st) = status
    && !st.success()
    && summary.broken_packages.is_empty()
  {
    let err_detail = stderr_text.trim();
    summary.audit_error = Some(if err_detail.is_empty() {
      format!("{dpkg_bin} --audit exited with status {st}")
    } else {
      err_detail.chars().take(240).collect()
    });
  }

  summary
}

#[cfg(target_os = "linux")]
#[allow(clippy::cast_precision_loss)]
fn collect(cfg: &LinuxHealthConfig) -> LinuxHealthSnapshot {
  use std::net::{SocketAddr, TcpStream};
  use std::time::Duration;

  let mut snap = LinuxHealthSnapshot::default();

  for disk in crate::platform::disks::list_disks() {
    if disk.mount_point == "/" && disk.total_bytes > 0 {
      snap.root_disk_available_bytes = Some(disk.available_bytes);
      snap.root_disk_total_bytes = Some(disk.total_bytes);
      snap.root_disk_free_pct =
        Some((disk.available_bytes as f64 / disk.total_bytes as f64) * 100.0);
      break;
    }
  }

  snap.resolv_conf = read_resolv_conf_bounded(cfg.max_resolv_conf_bytes);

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

  snap.dpkg_audit = run_dpkg_audit_bounded(cfg);

  snap
}

/// Run the read-only Linux health check.
pub fn outcome() -> CheckOutcome {
  #[cfg(target_os = "linux")]
  {
    let cfg = LinuxHealthConfig::default();
    if let Err(err) = cfg.validate() {
      return CheckOutcome::error(CHECK_NAME, err);
    }
    CheckOutcome::ran(
      CHECK_NAME,
      analyze_linux_health_with_config(&collect(&cfg), &cfg),
    )
  }
  #[cfg(not(target_os = "linux"))]
  {
    CheckOutcome::unsupported(CHECK_NAME)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn linux_health_config_validates_bounds_fail_closed() {
    assert!(LinuxHealthConfig::default().validate().is_ok());

    let bad_warn = LinuxHealthConfig {
      root_disk_warning_free_pct: 0.0,
      ..LinuxHealthConfig::default()
    };
    assert!(bad_warn.validate().is_err());

    let bad_crit = LinuxHealthConfig {
      root_disk_warning_free_pct: 10.0,
      root_disk_critical_free_pct: 12.0,
      ..LinuxHealthConfig::default()
    };
    assert!(bad_crit.validate().is_err());

    let bad_timeout = LinuxHealthConfig {
      probe_timeout_secs: 0,
      ..LinuxHealthConfig::default()
    };
    assert!(bad_timeout.validate().is_err());
  }

  #[test]
  fn healthy_and_offline_linux_snapshots_produce_zero_issues() {
    let healthy = LinuxHealthSnapshot {
      root_disk_free_pct: Some(42.0),
      root_disk_available_bytes: Some(42 * 1024 * 1024 * 1024),
      root_disk_total_bytes: Some(100 * 1024 * 1024 * 1024),
      raw_ip_reachable: true,
      dns_resolves: true,
      resolv_conf: parse_resolv_conf("nameserver 127.0.0.53\nsearch lan\n"),
      dpkg_audit: DpkgAuditSummary {
        dpkg_present: true,
        broken_packages: vec![],
        audit_error: None,
      },
    };
    assert_eq!(analyze_linux_health(&healthy).len(), 0);

    // Offline machine with no resolv.conf nameservers and failed DNS probe must not false-positive.
    let offline = LinuxHealthSnapshot {
      root_disk_free_pct: Some(55.0),
      raw_ip_reachable: false,
      dns_resolves: false,
      resolv_conf: parse_resolv_conf("# empty while offline\n"),
      dpkg_audit: DpkgAuditSummary::default(),
      ..LinuxHealthSnapshot::default()
    };
    assert_eq!(analyze_linux_health(&offline).len(), 0);
  }

  #[test]
  fn parses_resolv_conf_and_flags_dns_and_missing_nameservers_as_readonly() {
    let parsed = parse_resolv_conf(
      "\
# Generated by systemd-resolved
; comment line
nameserver 1.1.1.1
nameserver 1.1.1.1
nameserver 8.8.8.8 # inline comment
search corp.example home.arpa
",
    );
    assert!(parsed.present);
    assert_eq!(parsed.nameservers, vec!["1.1.1.1", "8.8.8.8"]);
    assert_eq!(parsed.search_domains, vec!["corp.example", "home.arpa"]);

    let broken_dns = LinuxHealthSnapshot {
      root_disk_free_pct: Some(50.0),
      raw_ip_reachable: true,
      dns_resolves: false,
      resolv_conf: parsed,
      ..LinuxHealthSnapshot::default()
    };
    let issues = analyze_linux_health(&broken_dns);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].id, "linux-dns-resolution");
    assert_eq!(issues[0].severity, 0);
    assert_eq!(issues[0].category, "network");
    assert!(issues[0].fix_package_id.is_none());
    assert!(issues[0].evidence.iter().any(|e| e.contains("1.1.1.1")));

    // Missing/dangling /etc/resolv.conf with active IP connectivity also triggers diagnostic.
    let dangling_resolv = LinuxHealthSnapshot {
      root_disk_free_pct: Some(50.0),
      raw_ip_reachable: true,
      dns_resolves: true,
      resolv_conf: ResolvConfSummary {
        present: false,
        unreadable_reason: Some("No such file or directory".into()),
        ..ResolvConfSummary::default()
      },
      ..LinuxHealthSnapshot::default()
    };
    let dangling_issues = analyze_linux_health(&dangling_resolv);
    assert_eq!(dangling_issues.len(), 1);
    assert_eq!(dangling_issues[0].id, "linux-dns-resolution");
    assert!(dangling_issues[0].fix_package_id.is_none());
  }

  #[test]
  fn root_disk_pressure_respects_warning_and_critical_thresholds_and_is_readonly() {
    let custom_cfg = LinuxHealthConfig {
      root_disk_warning_free_pct: 15.0,
      root_disk_critical_free_pct: 5.0,
      ..LinuxHealthConfig::default()
    };

    let warn_snap = LinuxHealthSnapshot {
      root_disk_free_pct: Some(11.5),
      root_disk_available_bytes: Some(11_500_000_000),
      root_disk_total_bytes: Some(100_000_000_000),
      ..LinuxHealthSnapshot::default()
    };
    let warn_issues = analyze_linux_health_with_config(&warn_snap, &custom_cfg);
    assert_eq!(warn_issues.len(), 1);
    assert_eq!(warn_issues[0].id, "linux-root-disk-pressure");
    assert_eq!(warn_issues[0].severity, 1);
    assert_eq!(warn_issues[0].category, "storage");
    assert!(warn_issues[0].fix_package_id.is_none());

    let crit_snap = LinuxHealthSnapshot {
      root_disk_free_pct: Some(3.2),
      ..LinuxHealthSnapshot::default()
    };
    let crit_issues = analyze_linux_health_with_config(&crit_snap, &custom_cfg);
    assert_eq!(crit_issues.len(), 1);
    assert_eq!(crit_issues[0].severity, 0);
    assert!(crit_issues[0].fix_package_id.is_none());
  }

  #[test]
  fn dpkg_audit_parser_and_analyzer_extract_broken_packages_and_errors_readonly() {
    assert_eq!(parse_dpkg_audit("").len(), 0);

    let sample = "\
The following packages have been unpacked but not yet configured.
They must be configured using dpkg --configure or the configure
menu option in dselect for them to work:
 libssl3:amd64        Secure Sockets Layer toolkit - shared libraries
 nginx-core           nginx web/proxy server (standard version)

The following packages are only half configured, probably due to problems
configuring them the first time.  The configuration should be retried using
dpkg --configure <package> or the configure menu option in dselect:
 ca-certificates      Common CA certificates
";
    let parsed = parse_dpkg_audit(sample);
    assert_eq!(parsed.len(), 3);
    assert_eq!(parsed[0].package, "libssl3:amd64");
    assert_eq!(parsed[1].package, "nginx-core");
    assert_eq!(parsed[2].package, "ca-certificates");

    let snap = LinuxHealthSnapshot {
      root_disk_free_pct: Some(60.0),
      dpkg_audit: DpkgAuditSummary {
        dpkg_present: true,
        broken_packages: parsed,
        audit_error: None,
      },
      ..LinuxHealthSnapshot::default()
    };
    let issues = analyze_linux_health(&snap);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].id, "linux-dpkg-broken-packages");
    assert_eq!(issues[0].severity, 1);
    assert_eq!(issues[0].category, "errors");
    assert!(issues[0].fix_package_id.is_none());
    assert!(
      issues[0]
        .evidence
        .iter()
        .any(|e| e.contains("libssl3:amd64"))
    );

    let corrupt_snap = LinuxHealthSnapshot {
      root_disk_free_pct: Some(60.0),
      dpkg_audit: DpkgAuditSummary {
        dpkg_present: true,
        broken_packages: vec![],
        audit_error: Some("dpkg: error: parsing file '/var/lib/dpkg/status'".into()),
      },
      ..LinuxHealthSnapshot::default()
    };
    let corrupt_issues = analyze_linux_health(&corrupt_snap);
    assert_eq!(corrupt_issues.len(), 1);
    assert_eq!(corrupt_issues[0].severity, 0);
    assert!(corrupt_issues[0].fix_package_id.is_none());
  }
}
