//! Linux `journalctl` log scanner check.
//!
//! Acquisition executes a single read-only, bounded `journalctl` query on Linux
//! (`-p err -n 500 --since "24 hours ago" --no-pager --output=short-iso`).
//! Line parsing and error classification (systemd unit failures, OOM killer,
//! disk/ext4/NVMe I/O errors, NetworkManager/systemd-resolved DNS errors, and
//! GPU/DRM errors) are pure Rust and unit-tested on all OSes.

use crate::scanner::Issue;
use crate::scanner::checks::CheckOutcome;

/// Default maximum journal lines requested from `journalctl`.
pub const DEFAULT_MAX_LINES: usize = 500;

/// Default maximum stdout bytes read from `journalctl` (2 MiB safety cap).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 2 * 1024 * 1024;

/// Default maximum wall-clock wait time for `journalctl` execution (15 seconds).
pub const DEFAULT_TIMEOUT_SECS: u64 = 15;

/// Absolute trusted candidate locations for `journalctl` on Linux (never `PATH`).
pub const TRUSTED_JOURNALCTL_PATHS: &[&str] = &["/usr/bin/journalctl", "/bin/journalctl"];

/// Maximum evidence lines attached per journal issue.
const MAX_EVIDENCE_LINES: usize = 5;

/// Maximum characters preserved per evidence line.
const MAX_EVIDENCE_CHARS: usize = 200;

/// Validated configuration for Linux `journalctl` acquisition and analysis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxJournalConfig {
  /// Maximum journal lines passed to `journalctl -n`.
  pub max_lines: usize,
  /// Lookback specification passed to `journalctl --since=<since>`.
  pub since: String,
  /// Maximum stdout bytes accepted from `journalctl`.
  pub max_output_bytes: usize,
  /// Maximum seconds to wait for `journalctl` before terminating and failing.
  pub timeout_secs: u64,
  /// Minimum NetworkManager / systemd-resolved errors before alerting.
  pub network_dns_threshold: usize,
}

impl Default for LinuxJournalConfig {
  fn default() -> Self {
    Self {
      max_lines: DEFAULT_MAX_LINES,
      since: "24 hours ago".to_string(),
      max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
      timeout_secs: DEFAULT_TIMEOUT_SECS,
      network_dns_threshold: 3,
    }
  }
}

impl LinuxJournalConfig {
  /// Validate configuration bounds fail-closed.
  pub fn validate(&self) -> Result<(), String> {
    if self.max_lines == 0 || self.max_lines > 5000 {
      return Err(format!(
        "max_lines {} out of allowed range [1, 5000]",
        self.max_lines
      ));
    }
    let since_trimmed = self.since.trim();
    if since_trimmed.is_empty()
      || since_trimmed.len() > 64
      || since_trimmed.starts_with('-')
      || since_trimmed.chars().any(char::is_control)
    {
      return Err(
        "since window must be a non-empty printable string <= 64 chars not starting with '-'"
          .into(),
      );
    }
    if self.max_output_bytes < 4096 || self.max_output_bytes > 16 * 1024 * 1024 {
      return Err(format!(
        "max_output_bytes {} out of allowed range [4096, 16777216]",
        self.max_output_bytes
      ));
    }
    if self.timeout_secs == 0 || self.timeout_secs > 120 {
      return Err(format!(
        "timeout_secs {} out of allowed range [1, 120]",
        self.timeout_secs
      ));
    }
    if self.network_dns_threshold == 0 {
      return Err("network_dns_threshold must be >= 1".into());
    }
    Ok(())
  }
}

/// A parsed `journalctl --output=short-iso` log line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalEntry {
  /// ISO-8601 timestamp token from the journal line.
  pub timestamp: String,
  /// Source unit or process tag without `[pid]`.
  pub unit: String,
  /// Log message payload after the `unit[pid]: ` separator.
  pub message: String,
}

fn truncate(line: &str) -> String {
  let t = line.trim();
  if t.len() <= MAX_EVIDENCE_CHARS {
    t.to_string()
  } else {
    let mut end = MAX_EVIDENCE_CHARS;
    while end > 0 && !t.is_char_boundary(end) {
      end -= 1;
    }
    t[..end].to_string()
  }
}

/// Parse a single `journalctl --output=short-iso` line into a [`JournalEntry`].
///
/// Expected shape:
/// `2026-12-09T14:22:01+0000 linux-host-01 systemd[1]: Failed to start foo.service.`
/// Returns `None` for blank lines or `-- No entries --` / `-- Boot ... --`
/// separator lines.
pub fn parse_journal_line(line: &str) -> Option<JournalEntry> {
  let trimmed = line.trim();
  if trimmed.is_empty() || trimmed.starts_with("-- ") {
    return None;
  }

  let mut parts = trimmed.splitn(3, char::is_whitespace);
  let timestamp = parts.next()?.trim();
  let _host = parts.next()?.trim();
  let rest = parts.next()?.trim_start();

  let (tag_raw, message) = rest.split_once(':')?;
  let unit = tag_raw.split_once('[').map_or(tag_raw, |(u, _)| u).trim();
  let msg = message.trim();
  if unit.is_empty() || msg.is_empty() {
    return None;
  }

  Some(JournalEntry {
    timestamp: timestamp.to_string(),
    unit: unit.to_string(),
    message: msg.to_string(),
  })
}

fn is_oom_entry(entry: &JournalEntry) -> bool {
  let m = entry.message.to_ascii_lowercase();
  m.contains("out of memory: killed process")
    || m.contains("invoked oom-killer")
    || m.contains("oom-killer")
    || m.contains("oom_reaper")
    || (m.contains("killed process") && m.contains("anon-rss"))
}

fn has_ata_device_token(msg_lower: &str) -> bool {
  let bytes = msg_lower.as_bytes();
  let mut search_from = 0usize;
  while let Some(rel_idx) = msg_lower[search_from..].find("ata") {
    let start = search_from + rel_idx;
    let left_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
    if left_ok && bytes.get(start + 3).is_some_and(u8::is_ascii_digit) {
      let mut end = start + 3;
      while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
      }
      if end + 1 < bytes.len() && bytes[end] == b'.' && bytes[end + 1].is_ascii_digit() {
        end += 1;
        while end < bytes.len() && bytes[end].is_ascii_digit() {
          end += 1;
        }
      }
      if end == bytes.len() || !bytes[end].is_ascii_alphanumeric() {
        return true;
      }
    }
    search_from = start + 3;
  }
  false
}

fn is_disk_io_entry(entry: &JournalEntry) -> bool {
  let m = entry.message.to_ascii_lowercase();
  m.contains("ext4-fs error")
    || m.contains("btrfs error")
    || (m.contains("xfs (")
      && (m.contains("error") || m.contains("corruption") || m.contains("shutdown")))
    || m.contains("blk_update_request: i/o error")
    || m.contains("buffer i/o error")
    || m.contains("i/o error, dev ")
    || (m.contains("nvme")
      && (m.contains("i/o")
        || m.contains("controller is down")
        || m.contains("resetting controller")
        || m.contains("media error")))
    || (entry.unit.eq_ignore_ascii_case("kernel")
      && has_ata_device_token(&m)
      && m.contains("failed command"))
}

fn is_systemd_unit_failure(entry: &JournalEntry) -> bool {
  let u = entry.unit.to_ascii_lowercase();
  let m = entry.message.to_ascii_lowercase();
  (u == "systemd" || u.starts_with("systemd-"))
    && (m.contains("failed to start")
      || m.contains("entered failed state")
      || m.contains("failed with result"))
}

fn is_network_or_dns_error(entry: &JournalEntry) -> bool {
  let u = entry.unit.to_ascii_lowercase();
  let m = entry.message.to_ascii_lowercase();
  if u.contains("systemd-resolved") {
    return m.contains("dns")
      || m.contains("degraded feature set")
      || m.contains("server returned error")
      || m.contains("name resolution")
      || m.contains("timed out")
      || m.contains("error")
      || m.contains("failed");
  }
  if u.contains("networkmanager") {
    return m.contains("activation")
      || m.contains("dhcp")
      || m.contains("failed")
      || m.contains("dns")
      || m.contains("link")
      || m.contains("timed out");
  }
  false
}

fn is_gpu_drm_error(entry: &JournalEntry) -> bool {
  let u = entry.unit.to_ascii_lowercase();
  let m = entry.message.to_ascii_lowercase();
  (m.contains("drm:") && (m.contains("error") || m.contains("*error*")))
    || (m.contains("amdgpu")
      && (m.contains("gpu reset")
        || m.contains("ring ")
        || m.contains("timeout")
        || m.contains("error")))
    || (m.contains("i915") && (m.contains("gpu hang") || m.contains("error")))
    || (m.contains("nouveau")
      && (m.contains("gpu lockup") || m.contains("error") || m.contains("failed")))
    || m.contains("nvrm: xid")
    || m.contains("nvidia-modeset: error")
    || (u.contains("nvidia") && m.contains("error"))
}

/// Parse raw `journalctl --output=short-iso` output and classify Linux system
/// errors into actionable [`Issue`]s using default [`LinuxJournalConfig`].
pub fn parse_and_classify_journal_lines(raw: &str) -> Vec<Issue> {
  parse_and_classify_journal_lines_with_config(raw, &LinuxJournalConfig::default())
}

/// Parse and classify `journalctl --output=short-iso` output with an explicit
/// [`LinuxJournalConfig`].
pub fn parse_and_classify_journal_lines_with_config(
  raw: &str,
  cfg: &LinuxJournalConfig,
) -> Vec<Issue> {
  let mut oom_lines: Vec<String> = Vec::new();
  let mut disk_lines: Vec<String> = Vec::new();
  let mut systemd_lines: Vec<String> = Vec::new();
  let mut network_lines: Vec<String> = Vec::new();
  let mut gpu_lines: Vec<String> = Vec::new();

  let mut oom_count = 0usize;
  let mut disk_count = 0usize;
  let mut systemd_count = 0usize;
  let mut network_count = 0usize;
  let mut gpu_count = 0usize;

  for line in raw.lines().take(cfg.max_lines) {
    let Some(entry) = parse_journal_line(line) else {
      continue;
    };
    let summary = truncate(&format!("{}: {}", entry.unit, entry.message));

    if is_oom_entry(&entry) {
      oom_count += 1;
      if oom_lines.len() < MAX_EVIDENCE_LINES {
        oom_lines.push(summary);
      }
    } else if is_disk_io_entry(&entry) {
      disk_count += 1;
      if disk_lines.len() < MAX_EVIDENCE_LINES {
        disk_lines.push(summary);
      }
    } else if is_systemd_unit_failure(&entry) {
      systemd_count += 1;
      if systemd_lines.len() < MAX_EVIDENCE_LINES {
        systemd_lines.push(summary);
      }
    } else if is_network_or_dns_error(&entry) {
      network_count += 1;
      if network_lines.len() < MAX_EVIDENCE_LINES {
        network_lines.push(summary);
      }
    } else if is_gpu_drm_error(&entry) {
      gpu_count += 1;
      if gpu_lines.len() < MAX_EVIDENCE_LINES {
        gpu_lines.push(summary);
      }
    }
  }

  let mut issues = Vec::new();

  if oom_count >= 1 {
    issues.push(Issue {
      id: "journal-oom-killer".into(),
      title: "Linux Out-of-Memory (OOM) killer terminated processes".into(),
      description: format!(
        "The Linux kernel OOM killer logged {oom_count} event(s) in the past 24 hours. Memory exhaustion can cause abrupt application and service crashes."
      ),
      severity: 0,
      category: "errors".into(),
      fix_package_id: None,
      evidence: oom_lines,
      local_details: Vec::new(),
    });
  }

  if disk_count >= 1 {
    issues.push(Issue {
      id: "journal-disk-io".into(),
      title: "Disk or filesystem I/O errors detected".into(),
      description: format!(
        "The Linux journal recorded {disk_count} disk, NVMe, or filesystem I/O error(s) in the past 24 hours. Back up important data and check drive SMART health."
      ),
      severity: 0,
      category: "errors".into(),
      fix_package_id: None,
      evidence: disk_lines,
      local_details: Vec::new(),
    });
  }

  if systemd_count >= 1 {
    issues.push(Issue {
      id: "journal-systemd-unit-failure".into(),
      title: "Systemd service unit failure detected".into(),
      description: format!(
        "systemd logged {systemd_count} unit failure event(s) in the past 24 hours."
      ),
      severity: 1,
      category: "errors".into(),
      fix_package_id: None,
      evidence: systemd_lines,
      local_details: Vec::new(),
    });
  }

  if network_count >= cfg.network_dns_threshold {
    issues.push(Issue {
      id: "journal-network-dns".into(),
      title: "NetworkManager or DNS resolver errors detected".into(),
      description: format!(
        "The Linux journal recorded {network_count} NetworkManager/systemd-resolved error(s) in the past 24 hours."
      ),
      severity: 1,
      category: "network".into(),
      fix_package_id: None,
      evidence: network_lines,
      local_details: Vec::new(),
    });
  }

  if gpu_count >= 1 {
    issues.push(Issue {
      id: "journal-gpu-drm".into(),
      title: "Linux GPU or DRM driver errors detected".into(),
      description: format!(
        "The kernel DRM/GPU driver logged {gpu_count} error event(s) in the past 24 hours."
      ),
      severity: 1,
      category: "errors".into(),
      fix_package_id: None,
      evidence: gpu_lines,
      local_details: Vec::new(),
    });
  }

  issues
}

/// Resolve the first existing trusted `journalctl` binary path from `candidates`.
///
/// Fails closed (`None`) rather than falling back to `PATH` lookup when no
/// trusted absolute binary exists.
pub fn resolve_trusted_bin<'a>(candidates: &[&'a str]) -> Option<&'a str> {
  candidates
    .iter()
    .copied()
    .find(|candidate| std::path::Path::new(candidate).is_file())
}

/// Execute a read-only command with a hard stdout byte cap and wall-clock
/// timeout. When stdout exceeds `max_output_bytes`, the child is cleanly
/// terminated and reaped and the bounded prefix is returned instead of failing
/// on `SIGPIPE`.
#[cfg(unix)]
fn run_bounded_command(
  bin: &str,
  args: &[String],
  max_output_bytes: usize,
  timeout: std::time::Duration,
) -> Result<Option<String>, String> {
  use std::io::Read;
  use std::process::{Command, Stdio};
  use std::sync::Arc;
  use std::sync::atomic::{AtomicBool, Ordering};
  use std::time::{Duration, Instant};

  let mut child = match Command::new(bin)
    .args(args)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
  {
    Ok(c) => c,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
    Err(e) => return Err(format!("failed to invoke {bin}: {e}")),
  };

  let truncated = Arc::new(AtomicBool::new(false));
  let truncated_reader = Arc::clone(&truncated);
  let stdout_pipe = child.stdout.take();
  let stdout_handle = std::thread::spawn(move || {
    let mut buf = Vec::new();
    if let Some(stdout) = stdout_pipe {
      let mut limited = stdout.take((max_output_bytes as u64).saturating_add(1));
      let _ = limited.read_to_end(&mut buf);
      if buf.len() > max_output_bytes {
        truncated_reader.store(true, Ordering::SeqCst);
        buf.truncate(max_output_bytes);
      }
    }
    buf
  });

  let stderr_pipe = child.stderr.take();
  let stderr_handle = std::thread::spawn(move || {
    let mut err_buf = Vec::new();
    if let Some(stderr) = stderr_pipe {
      let mut limited = stderr.take(4096);
      let _ = limited.read_to_end(&mut err_buf);
    }
    err_buf
  });

  let deadline = Instant::now() + timeout;
  let mut exit_status = None;
  let mut timed_out = false;

  loop {
    if truncated.load(Ordering::SeqCst) {
      // Output cap reached: terminate & reap the child cleanly so SIGPIPE /
      // truncated stream closure is treated as a valid bounded scan.
      let _ = child.kill();
      let _ = child.wait();
      break;
    }
    match child.try_wait() {
      Ok(Some(st)) => {
        exit_status = Some(st);
        break;
      }
      Ok(None) => {
        if Instant::now() >= deadline {
          timed_out = true;
          let _ = child.kill();
          let _ = child.wait();
          break;
        }
        std::thread::sleep(Duration::from_millis(25));
      }
      Err(e) => {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("failed waiting for {bin}: {e}"));
      }
    }
  }

  let buf = stdout_handle.join().unwrap_or_default();
  let err_buf = stderr_handle.join().unwrap_or_default();

  if truncated.load(Ordering::SeqCst) {
    return Ok(Some(String::from_utf8_lossy(&buf).into_owned()));
  }
  if timed_out {
    return Err(format!("{bin} timed out after {}s", timeout.as_secs()));
  }
  if let Some(status) = exit_status
    && !status.success()
  {
    let stderr_text = String::from_utf8_lossy(&err_buf).trim().to_string();
    return Err(if stderr_text.is_empty() {
      format!("{bin} exited with status {status}")
    } else {
      format!("{bin} exited with status {status}: {stderr_text}")
    });
  }

  Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

#[cfg(target_os = "linux")]
fn collect(cfg: &LinuxJournalConfig) -> Result<Option<String>, String> {
  cfg.validate()?;
  let Some(bin) = resolve_trusted_bin(TRUSTED_JOURNALCTL_PATHS) else {
    return Ok(None);
  };
  let args = vec![
    "-p".to_string(),
    "err".to_string(),
    "-n".to_string(),
    cfg.max_lines.to_string(),
    format!("--since={}", cfg.since.trim()),
    "--no-pager".to_string(),
    "--output=short-iso".to_string(),
  ];
  run_bounded_command(
    bin,
    &args,
    cfg.max_output_bytes,
    std::time::Duration::from_secs(cfg.timeout_secs),
  )
}

/// Run the Linux `journalctl` log scanner check.
///
/// Returns `CheckOutcome::unsupported("log_errors")` on non-Linux hosts or
/// minimal Linux environments where `journalctl` is absent.
pub fn outcome() -> CheckOutcome {
  #[cfg(target_os = "linux")]
  {
    let cfg = LinuxJournalConfig::default();
    match collect(&cfg) {
      Ok(Some(raw)) => CheckOutcome::ran(
        "log_errors",
        parse_and_classify_journal_lines_with_config(&raw, &cfg),
      ),
      Ok(None) => CheckOutcome::unsupported("log_errors"),
      Err(msg) => CheckOutcome::error("log_errors", msg),
    }
  }
  #[cfg(not(target_os = "linux"))]
  {
    CheckOutcome::unsupported("log_errors")
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn config_validation_enforces_bounds() {
    let cfg = LinuxJournalConfig::default();
    assert_eq!(cfg.max_lines, 500);
    assert_eq!(cfg.timeout_secs, 15);
    assert!(cfg.validate().is_ok());

    let mut bad = cfg.clone();
    bad.max_lines = 0;
    assert!(bad.validate().is_err());

    let mut bad_since_ctrl = cfg.clone();
    bad_since_ctrl.since = "24 hours ago\n--evil".into();
    assert!(bad_since_ctrl.validate().is_err());

    let mut bad_since_flag = cfg.clone();
    bad_since_flag.since = "--unit=ssh".into();
    assert!(
      bad_since_flag.validate().is_err(),
      "leading '-' in since must be rejected fail-closed"
    );

    let mut bad_timeout = cfg;
    bad_timeout.timeout_secs = 0;
    assert!(bad_timeout.validate().is_err());
  }

  #[test]
  fn resolve_trusted_bin_fails_closed_without_path_fallback() {
    assert_eq!(
      resolve_trusted_bin(&["/nonexistent/bin/journalctl", "/also-missing/journalctl"]),
      None
    );
  }

  #[cfg(unix)]
  #[test]
  fn run_bounded_command_handles_output_truncation_and_timeout_cleanly() {
    // Verify bounded truncation returns Ok(Some(prefix)) instead of failing on SIGPIPE.
    if let Some(yes_bin) = resolve_trusted_bin(&["/usr/bin/yes", "/bin/yes"]) {
      let out = run_bounded_command(
        yes_bin,
        &["2026-12-09T10:00:01+0000 linux-host-01 kernel: test".to_string()],
        1024,
        std::time::Duration::from_secs(5),
      )
      .expect("bounded truncation must return Ok rather than failing on SIGPIPE")
      .expect("binary exists");
      assert_eq!(out.len(), 1024);
    }

    // Verify a wedged child is terminated and returns a timeout Err.
    if let Some(sleep_bin) = resolve_trusted_bin(&["/bin/sleep", "/usr/bin/sleep"]) {
      let res = run_bounded_command(
        sleep_bin,
        &["10".to_string()],
        1024,
        std::time::Duration::from_millis(150),
      );
      assert!(res.is_err(), "wedged command must fail with timeout error");
    }
  }

  #[test]
  fn parses_short_iso_journal_lines_and_skips_separators() {
    assert!(parse_journal_line("-- No entries --").is_none());
    assert!(parse_journal_line("   ").is_none());

    let line = "2026-12-09T14:22:01+0000 linux-host-01 systemd[1]: Failed to start nginx.service.";
    let entry = parse_journal_line(line).expect("valid short-iso line should parse");
    assert_eq!(entry.timestamp, "2026-12-09T14:22:01+0000");
    assert_eq!(entry.unit, "systemd");
    assert_eq!(entry.message, "Failed to start nginx.service.");
  }

  #[test]
  fn classifies_systemd_oom_disk_network_and_gpu_journal_errors() {
    let sample = "\
2026-12-09T10:00:01+0000 linux-host-01 kernel: Out of memory: Killed process 4210 (python3) total-vm:8192000kB, anon-rss:7100000kB
2026-12-09T10:01:02+0000 linux-host-01 kernel: EXT4-fs error (device nvme0n1p2): ext4_find_entry:1663: inode #2: comm ls: reading directory lblock 0
2026-12-09T10:02:03+0000 linux-host-01 systemd[1]: Failed to start postgresql.service - PostgreSQL RDBMS.
2026-12-09T10:03:01+0000 linux-host-01 systemd-resolved[512]: Using degraded feature set UDP instead of UDP+EDNS0 for DNS server 192.0.2.53.
2026-12-09T10:03:05+0000 linux-host-01 systemd-resolved[512]: Server returned error NXDOMAIN, mitigating potential DNS violation.
2026-12-09T10:03:09+0000 linux-host-01 NetworkManager[610]: <error> [1700000] dhcp4 (eth0): request timed out, activation failed
2026-12-09T10:04:01+0000 linux-host-01 kernel: [drm:amdgpu_job_timedout [amdgpu]] *ERROR* ring gfx_0.0.0 timeout, signaled seq=12
";

    let issues = parse_and_classify_journal_lines(sample);
    assert_eq!(issues.len(), 5);

    let oom = issues
      .iter()
      .find(|i| i.id == "journal-oom-killer")
      .expect("OOM killer issue expected");
    assert_eq!(oom.severity, 0);

    let disk = issues
      .iter()
      .find(|i| i.id == "journal-disk-io")
      .expect("disk I/O issue expected");
    assert_eq!(disk.severity, 0);

    let systemd = issues
      .iter()
      .find(|i| i.id == "journal-systemd-unit-failure")
      .expect("systemd failure issue expected");
    assert_eq!(systemd.severity, 1);

    let net = issues
      .iter()
      .find(|i| i.id == "journal-network-dns")
      .expect("network/DNS issue expected");
    assert_eq!(net.category, "network");

    let gpu = issues
      .iter()
      .find(|i| i.id == "journal-gpu-drm")
      .expect("GPU/DRM issue expected");
    assert_eq!(gpu.severity, 1);
  }

  #[test]
  fn quiet_or_below_threshold_journal_produces_no_issues() {
    let quiet = "\
-- No entries --
2026-12-09T10:03:01+0000 linux-host-01 systemd-resolved[512]: Server returned error transient
2026-12-09T10:03:02+0000 linux-host-01 sshd[100]: Disconnected from user tester
";
    assert!(parse_and_classify_journal_lines(quiet).is_empty());
  }

  #[test]
  fn ata_failed_command_requires_kernel_unit_and_ata_digit_token() {
    // Non-kernel unit and words merely containing "ata" ("metadata", "data") must not trigger.
    let benign = "\
2026-12-09T10:00:01+0000 linux-host-01 kernel: metadata sync hit failed command retry
2026-12-09T10:00:02+0000 linux-host-01 kernel: data1 failed command check skipped
2026-12-09T10:00:03+0000 linux-host-01 backupd[412]: ata1.00: failed command simulated log
2026-12-09T10:00:04+0000 linux-host-01 kernel: ata_piix failed command probe
";
    assert!(
      parse_and_classify_journal_lines(benign).is_empty(),
      "non-kernel or non-ata<digit> lines must not trigger journal-disk-io"
    );

    // Genuine kernel ata<digit> failed command DOES trigger journal-disk-io.
    let real_ata = "\
2026-12-09T10:05:01+0000 linux-host-01 kernel: ata2.00: failed command: READ FPDMA QUEUED
";
    let issues = parse_and_classify_journal_lines(real_ata);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].id, "journal-disk-io");
    assert_eq!(issues[0].severity, 0);
  }
}
