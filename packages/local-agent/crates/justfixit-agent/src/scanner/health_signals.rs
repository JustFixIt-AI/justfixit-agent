//! Process-health signals for JFX-Diagnostic rules: crash reports, abnormal
//! launchd exits and sustained CPU.
//!
//! A noisy log alone is not a symptom (healthy daemons log thousands of
//! errors and faults per hour). These are the signals that say a process is
//! actually failing. Each one is collected lazily and at most once per scan.

use regex::Regex;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{LazyLock, OnceLock};
use std::time::{Duration, SystemTime};
use tracing::debug;

/// Crash reports. `.diag` files in the same folders are resource reports
/// (CPU, disk writes, wakeups), not crashes.
const CRASH_EXTENSIONS: &[&str] = &["ips", "crash", "panic"];
const CRASH_REPORT_MAX_AGE: Duration = Duration::from_secs(7 * 86_400);
const IPS_HEADER_MAX_BYTES: usize = 4096;
const CPU_SAMPLE_GAP: Duration = Duration::from_secs(1);

/// Signals that mean a process crashed, as opposed to being stopped.
const CRASH_SIGNALS: &[&str] = &["SIGSEGV", "SIGABRT", "SIGBUS", "SIGILL", "SIGTRAP"];

const LAUNCHD_EXIT_PREDICATE: &str = "process == \"launchd\" AND (eventMessage CONTAINS \"exited due to\" OR eventMessage CONTAINS \"Service only ran for\" OR eventMessage CONTAINS \"abnormal code\")";

static REPORT_NAME_RE: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(r"^(.+?)[-_]\d{4}-\d{2}-\d{2}-\d{6}").expect("valid report name regex")
});

/// `launchd[1:tid] [domain/label [pid]:] message`
static LAUNCHD_ENTRY_RE: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(r"launchd\[\d+:[0-9a-fA-F]+\]\s+\[(\S+?)(?:\s+\[\d+\])?:\]\s+(.*)$")
    .expect("valid launchd entry regex")
});

static EXIT_SIGNAL_RE: LazyLock<Regex> =
  LazyLock::new(|| Regex::new(r"exited due to (SIG[A-Z0-9]+)").expect("valid signal regex"));

static EXIT_CODE_RE: LazyLock<Regex> =
  LazyLock::new(|| Regex::new(r"exited due to exit\((\d+)\)").expect("valid exit code regex"));

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashReport {
  pub process: String,
  pub modified: SystemTime,
  pub file: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbnormalExit {
  /// launchd service label without its domain (`com.apple.syspolicyd`).
  pub label: String,
  pub reason: String,
}

#[derive(Debug, Default)]
pub struct HealthSignals {
  live: bool,
  crash_reports: OnceLock<Vec<CrashReport>>,
  abnormal_exits: OnceLock<Vec<AbnormalExit>>,
  cpu: OnceLock<HashMap<String, f64>>,
}

impl HealthSignals {
  /// Reads this machine, each signal on first use.
  pub fn live() -> Self {
    Self {
      live: true,
      ..Self::default()
    }
  }

  /// Fixed signals (tests, replays). Nothing is read from the machine.
  pub fn fixed(
    crash_reports: Vec<CrashReport>,
    abnormal_exits: Vec<AbnormalExit>,
    cpu: HashMap<String, f64>,
  ) -> Self {
    Self {
      live: false,
      crash_reports: OnceLock::from(crash_reports),
      abnormal_exits: OnceLock::from(abnormal_exits),
      cpu: OnceLock::from(cpu),
    }
  }

  fn crash_reports(&self) -> &[CrashReport] {
    self.crash_reports.get_or_init(|| {
      if self.live {
        read_crash_reports(&crash_report_dirs(), SystemTime::now())
      } else {
        Vec::new()
      }
    })
  }

  fn abnormal_exits(&self) -> &[AbnormalExit] {
    self.abnormal_exits.get_or_init(|| {
      if self.live {
        collect_abnormal_exits()
      } else {
        Vec::new()
      }
    })
  }

  pub fn crash_count(&self, process: &str, window: Duration) -> usize {
    let cutoff = SystemTime::now().checked_sub(window);
    self
      .crash_reports()
      .iter()
      .filter(|r| r.process.eq_ignore_ascii_case(process))
      .filter(|r| cutoff.is_none_or(|c| r.modified >= c))
      .count()
  }

  /// One reason per abnormal exit of the process's launchd service.
  pub fn abnormal_exit_reasons(&self, process: &str) -> Vec<String> {
    self
      .abnormal_exits()
      .iter()
      .filter(|e| label_matches_process(&e.label, process))
      .map(|e| e.reason.clone())
      .collect()
  }

  /// CPU the process used in every sample (the lowest sample of its busiest
  /// instance). `None` if it was not running in all samples.
  pub fn sustained_cpu(&self, process: &str) -> Option<f64> {
    self
      .cpu
      .get_or_init(|| {
        if self.live {
          sample_sustained_cpu()
        } else {
          HashMap::new()
        }
      })
      .get(process)
      .copied()
  }
}

fn crash_report_dirs() -> Vec<PathBuf> {
  let mut dirs = Vec::new();
  if let Ok(home) = std::env::var("HOME") {
    dirs.push(PathBuf::from(home).join("Library/Logs/DiagnosticReports"));
  }
  dirs.push(PathBuf::from("/Library/Logs/DiagnosticReports"));
  dirs
}

/// Process name from a report file name: `Safari-2026-10-04-101500.ips`,
/// `Google Chrome_2026-09-28-074934_Host.crash`.
fn process_from_file_name(file_name: &str) -> Option<String> {
  REPORT_NAME_RE
    .captures(file_name)
    .and_then(|c| c.get(1))
    .map(|m| m.as_str().to_string())
}

enum IpsHeader {
  /// The first line is not readable JSON: fall back to the file name.
  Unreadable,
  /// Not a crash of a process: a simulated crash (`is_simulated: 1`, e.g.
  /// `ExcUserFault_*`: the process kept running) or a report with no process
  /// name (e.g. `JetsamEvent`).
  NotACrash,
  Crashed(String),
}

/// The first line of an `.ips` report is a JSON header.
fn read_ips_header(path: &Path) -> IpsHeader {
  use std::io::Read;
  let mut buf = vec![0u8; IPS_HEADER_MAX_BYTES];
  let Some(n) = std::fs::File::open(path)
    .ok()
    .and_then(|mut f| f.read(&mut buf).ok())
  else {
    return IpsHeader::Unreadable;
  };
  let text = String::from_utf8_lossy(&buf[..n]);
  let Some(header) = text
    .lines()
    .next()
    .and_then(|line| serde_json::from_str::<serde_json::Value>(line).ok())
  else {
    return IpsHeader::Unreadable;
  };
  if header.get("is_simulated").and_then(|v| v.as_i64()) == Some(1) {
    return IpsHeader::NotACrash;
  }
  ["name", "app_name"]
    .iter()
    .find_map(|k| header.get(k).and_then(|v| v.as_str()))
    .filter(|n| !n.is_empty())
    .map_or(IpsHeader::NotACrash, |n| IpsHeader::Crashed(n.to_string()))
}

/// Crash reports (`.ips`, `.crash`, `.panic`) directly inside `dirs`, at most
/// a week old. `.diag` resource reports and everything else are ignored.
pub fn read_crash_reports(dirs: &[PathBuf], now: SystemTime) -> Vec<CrashReport> {
  let oldest = now.checked_sub(CRASH_REPORT_MAX_AGE);
  let mut reports = Vec::new();

  for dir in dirs {
    let Ok(entries) = std::fs::read_dir(dir) else {
      continue;
    };
    for entry in entries.flatten() {
      let path = entry.path();
      let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        continue;
      };
      if !CRASH_EXTENSIONS.contains(&ext) {
        continue;
      }
      let Ok(meta) = entry.metadata() else {
        continue;
      };
      if !meta.is_file() {
        continue;
      }
      let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
      if oldest.is_some_and(|o| modified < o) {
        continue;
      }
      let file = entry.file_name().to_string_lossy().to_string();
      let process = match ext {
        "panic" => Some("kernel".to_string()),
        "ips" => match read_ips_header(&path) {
          IpsHeader::Crashed(process) => Some(process),
          IpsHeader::NotACrash => None,
          IpsHeader::Unreadable => process_from_file_name(&file),
        },
        _ => process_from_file_name(&file),
      };
      let Some(process) = process else {
        continue;
      };
      reports.push(CrashReport {
        process,
        modified,
        file,
      });
    }
  }

  reports
}

/// Why launchd considers this exit abnormal, or `None` for a normal one.
///
/// Normal: `exit(0)`, SIGTERM, SIGKILL (sent by the parent, mds, runningboardd
/// or launchd itself), jetsam idle exits, RunningBoard task completion.
/// Abnormal: a crash signal, a non-zero exit code, a respawn throttle
/// ("Service only ran for N seconds"), or the older "abnormal code" wording.
fn abnormal_exit_reason(message: &str) -> Option<String> {
  // launchd logs the xpcproxy stub's exit and the service's exit for the same pid.
  if message.starts_with("xpcproxy exited") {
    return None;
  }
  if let Some(signal) = EXIT_SIGNAL_RE
    .captures(message)
    .and_then(|c| c.get(1))
    .map(|m| m.as_str())
  {
    return CRASH_SIGNALS.contains(&signal).then(|| signal.to_string());
  }
  if let Some(code) = EXIT_CODE_RE
    .captures(message)
    .and_then(|c| c.get(1))
    .and_then(|m| m.as_str().parse::<u32>().ok())
  {
    return (code != 0).then(|| format!("exit({code})"));
  }
  if message.contains("Service only ran for") {
    return Some("respawn throttled".to_string());
  }
  if message.contains("abnormal code") {
    return Some("abnormal exit code".to_string());
  }
  None
}

/// Parse `log show --style compact` lines from launchd into abnormal exits.
pub fn parse_abnormal_exits(output: &str) -> Vec<AbnormalExit> {
  output
    .lines()
    .filter_map(|line| {
      let caps = LAUNCHD_ENTRY_RE.captures(line)?;
      let reason = abnormal_exit_reason(caps.get(2)?.as_str())?;
      let service = caps.get(1)?.as_str();
      Some(AbnormalExit {
        label: service.rsplit('/').next().unwrap_or(service).to_string(),
        reason,
      })
    })
    .collect()
}

/// A launchd label belongs to a process when one of its dot-separated parts
/// is the process name (`com.apple.syspolicyd` ↔ `syspolicyd`).
pub fn label_matches_process(label: &str, process: &str) -> bool {
  !process.is_empty()
    && (label.eq_ignore_ascii_case(process)
      || label
        .split('.')
        .any(|part| part.eq_ignore_ascii_case(process)))
}

#[cfg(target_os = "macos")]
fn collect_abnormal_exits() -> Vec<AbnormalExit> {
  let output = Command::new("/usr/bin/log")
    .args([
      "show",
      "--predicate",
      LAUNCHD_EXIT_PREDICATE,
      "--last",
      super::jfx_scanner::LOG_SNAPSHOT_WINDOW,
      "--style",
      "compact",
    ])
    .output();
  let Ok(output) = output else {
    return Vec::new();
  };
  let exits = parse_abnormal_exits(&String::from_utf8_lossy(&output.stdout));
  debug!(abnormal_exits = exits.len(), "launchd exits collected");
  exits
}

#[cfg(not(target_os = "macos"))]
fn collect_abnormal_exits() -> Vec<AbnormalExit> {
  Vec::new()
}

/// Highest `%CPU` per process name from `ps -axo pcpu=,comm=` output.
fn parse_ps_cpu(output: &str) -> HashMap<String, f64> {
  let mut cpu: HashMap<String, f64> = HashMap::new();
  for line in output.lines() {
    let line = line.trim_start();
    let Some((pcpu, comm)) = line.split_once(char::is_whitespace) else {
      continue;
    };
    let Ok(pcpu) = pcpu.parse::<f64>() else {
      continue;
    };
    let comm = comm.trim();
    let name = comm.rsplit('/').next().unwrap_or(comm);
    let slot = cpu.entry(name.to_string()).or_insert(0.0);
    *slot = slot.max(pcpu);
  }
  cpu
}

/// Per process, the lower of two samples: only CPU use that holds across
/// both counts, so a momentary spike is not flagged.
fn sustained(first: &HashMap<String, f64>, second: &HashMap<String, f64>) -> HashMap<String, f64> {
  first
    .iter()
    .filter_map(|(name, a)| second.get(name).map(|b| (name.clone(), a.min(*b))))
    .collect()
}

#[cfg(unix)]
fn sample_sustained_cpu() -> HashMap<String, f64> {
  let sample = || {
    Command::new("ps")
      .args(["-axo", "pcpu=,comm="])
      .output()
      .map(|o| parse_ps_cpu(&String::from_utf8_lossy(&o.stdout)))
      .unwrap_or_default()
  };
  let first = sample();
  std::thread::sleep(CPU_SAMPLE_GAP);
  sustained(&first, &sample())
}

#[cfg(not(unix))]
fn sample_sustained_cpu() -> HashMap<String, f64> {
  HashMap::new()
}

#[cfg(test)]
mod tests {
  use super::*;

  /// REAL lines captured on the owner's Mac (2026-10-03/04) with
  /// `/usr/bin/log show --predicate 'process == "launchd" AND ...' --style compact`.
  const REAL_LAUNCHD_LINES: &str = "\
Timestamp               Ty Process[PID:TID]
2026-10-04 08:04:40.824 Df launchd[1:6e259f] [user/501/com.apple.mdworker.shared.05000000-0100-0000-0000-000000000000 [70371]:] exited due to SIGKILL | sent by mds[375], ran for 118488ms
2026-10-04 08:04:40.824 Df launchd[1:6e259f] [user/501/com.apple.mdworker.shared.05000000-0100-0000-0000-000000000000 [70371]:] service state: exited
2026-10-03 18:48:31.429 Df launchd[1:62a03f] [pid/73631/com.apple.ReportCrashService.446EC949-4025-4C1E-8A4F-0F56A689501D [82034]:] exited due to exit(0), ran for 288ms
2026-10-03 19:12:48.832 Df launchd[1:631b06] [pid/75480/com.apple.lighthouse.IFTelemetrySELFIngestor [75485]:] exited due to SIGKILL | sent by launchd[1] during teardown of process-scoped services after host exited, ran for 5891594ms
2026-10-03 22:17:21.485 Df launchd[1:671e0c] [gui/501/application.ai.justfixit.desktop.22916449.22916456 [47452]:] exited due to SIGTERM | sent by pkill[10662], ran for 26149441ms
2026-10-04 00:32:36.963 Df launchd[1:68bf29] [gui/501/com.apple.spotlightknowledged [19099]:] exited with exit reason (namespace: 1 code: 0x7) - JETSAM_REASON_MEMORY_PERPROCESSLIMIT, ran for 3618809ms
2026-10-03 19:15:33.606 Df launchd[1:63301f] [gui/501/com.apple.Siri.agent [38471]:] exited due to exit(1), ran for 98866574ms
2026-10-03 21:51:10.299 Df launchd[1:661a2f] [pid/787/com.apple.audio.CarbonComponentScanner.x86-64 [788]:] xpcproxy exited due to exit(78)
2026-10-03 21:51:10.299 Df launchd[1:661a2f] [pid/787/com.apple.audio.CarbonComponentScanner.x86-64 [788]:] exited due to exit(78), ran for 24ms
";

  /// CONSTRUCTED: the owner's Mac logged no crash-signal exit and no respawn
  /// throttle in 24 hours. These reuse the real line format above with only
  /// the service label and exit reason changed.
  const CONSTRUCTED_CRASH_LINES: &str = "\
2026-10-04 09:01:02.003 Df launchd[1:6fbe8c] [system/com.apple.syspolicyd [412]:] exited due to SIGSEGV | sent by exc handler[412], ran for 175ms
2026-10-04 09:01:12.103 Df launchd[1:6fbe8c] [system/com.apple.syspolicyd [433]:] exited due to SIGABRT | sent by syspolicyd[433], ran for 96ms
2026-10-04 09:01:12.104 Df launchd[1:6fbe8c] [system/com.apple.syspolicyd [433]:] Service only ran for 0 seconds. Pushing respawn out by 10 seconds.
";

  #[test]
  fn real_normal_exits_are_not_abnormal() {
    let exits = parse_abnormal_exits(REAL_LAUNCHD_LINES);
    let labels: Vec<(&str, &str)> = exits
      .iter()
      .map(|e| (e.label.as_str(), e.reason.as_str()))
      .collect();
    assert_eq!(
      labels,
      vec![
        ("com.apple.Siri.agent", "exit(1)"),
        ("com.apple.audio.CarbonComponentScanner.x86-64", "exit(78)"),
      ],
      "exit(0), SIGKILL by mds/launchd, SIGTERM and jetsam are normal; xpcproxy is not double counted"
    );
  }

  #[test]
  fn crash_signals_and_respawn_throttle_are_abnormal() {
    let exits = parse_abnormal_exits(CONSTRUCTED_CRASH_LINES);
    let reasons: Vec<&str> = exits.iter().map(|e| e.reason.as_str()).collect();
    assert_eq!(reasons, vec!["SIGSEGV", "SIGABRT", "respawn throttled"]);
    assert!(exits.iter().all(|e| e.label == "com.apple.syspolicyd"));

    let signals = HealthSignals::fixed(Vec::new(), exits, HashMap::new());
    assert_eq!(signals.abnormal_exit_reasons("syspolicyd").len(), 3);
    assert!(signals.abnormal_exit_reasons("kernel").is_empty());
  }

  #[test]
  fn labels_match_on_whole_parts_only() {
    assert!(label_matches_process("com.apple.syspolicyd", "syspolicyd"));
    assert!(label_matches_process("com.apple.Siri.agent", "siri"));
    assert!(!label_matches_process("com.apple.mdworker.shared", "mds"));
    assert!(!label_matches_process("com.apple.syspolicyd", ""));
  }

  fn touch(dir: &Path, name: &str, content: &str) {
    std::fs::write(dir.join(name), content).unwrap();
  }

  #[test]
  fn crash_reports_ignore_diag_resource_reports() {
    let dir = tempfile::TempDir::new().unwrap();
    touch(
      dir.path(),
      "Google Chrome_2026-09-28-074934_Test-Mac.diag",
      "Date/Time: x",
    );
    touch(
      dir.path(),
      "syspolicyd_2026-10-04-101500_Test-Mac.diag",
      "Date/Time: x",
    );
    touch(
      dir.path(),
      "syspolicyd-2026-10-04-101500.ips",
      "{\"app_name\":\"syspolicyd\",\"bug_type\":\"309\",\"name\":\"syspolicyd\"}\n{}",
    );
    touch(
      dir.path(),
      "Notes_2026-10-04-101501_Host.crash",
      "Process: Notes",
    );
    touch(
      dir.path(),
      "panic-full-2026-10-04-101502.panic",
      "panic(cpu 0)",
    );
    touch(
      dir.path(),
      "JetsamEvent-2026-10-04-003236.ips",
      "{\"bug_type\":\"298\",\"timestamp\":\"2026-10-04 00:32:36.00 -0700\"}\n{}",
    );
    touch(
      dir.path(),
      "ExcUserFault_nsattributedstringagent-2026-10-03-154908.ips",
      "{\"is_simulated\":1,\"app_name\":\"nsattributedstringagent\",\"bug_type\":\"309\",\"name\":\"nsattributedstringagent\"}\n{}",
    );
    std::fs::create_dir(dir.path().join("Retired")).unwrap();

    let mut reports = read_crash_reports(&[dir.path().to_path_buf()], SystemTime::now());
    reports.sort_by(|a, b| a.process.cmp(&b.process));
    let processes: Vec<&str> = reports.iter().map(|r| r.process.as_str()).collect();
    assert_eq!(processes, vec!["Notes", "kernel", "syspolicyd"]);

    let signals = HealthSignals::fixed(reports, Vec::new(), HashMap::new());
    let hour = Duration::from_secs(3600);
    assert_eq!(signals.crash_count("syspolicyd", hour), 1);
    assert_eq!(
      signals.crash_count("Google Chrome", hour),
      0,
      ".diag is not a crash"
    );
    assert_eq!(
      signals.crash_count("nsattributedstringagent", hour),
      0,
      "simulated"
    );
  }

  #[test]
  fn crash_count_respects_the_window() {
    let old = SystemTime::now() - Duration::from_secs(3 * 3600);
    let signals = HealthSignals::fixed(
      vec![
        CrashReport {
          process: "Notes".into(),
          modified: old,
          file: "a.ips".into(),
        },
        CrashReport {
          process: "Notes".into(),
          modified: SystemTime::now(),
          file: "b.ips".into(),
        },
      ],
      Vec::new(),
      HashMap::new(),
    );
    assert_eq!(signals.crash_count("Notes", Duration::from_secs(3600)), 1);
    assert_eq!(signals.crash_count("Notes", Duration::from_secs(86_400)), 2);
  }

  #[test]
  fn sustained_cpu_takes_the_lower_sample() {
    let first = parse_ps_cpu(
      "  0.0 /usr/libexec/syspolicyd\n 98.5 /Applications/Foo.app/Contents/MacOS/Foo\n 97.0 /usr/bin/spiky\n",
    );
    let second = parse_ps_cpu(
      "  0.1 /usr/libexec/syspolicyd\n 99.0 /Applications/Foo.app/Contents/MacOS/Foo\n  2.0 /usr/bin/spiky\n",
    );
    let cpu = sustained(&first, &second);
    assert_eq!(cpu.get("Foo"), Some(&98.5));
    assert_eq!(
      cpu.get("spiky"),
      Some(&2.0),
      "a one-sample spike is not sustained"
    );
    assert_eq!(cpu.get("syspolicyd"), Some(&0.0));
  }
}
