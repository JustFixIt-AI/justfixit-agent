//! Windows crash evidence scanner: `%LOCALAPPDATA%\CrashDumps\*.dmp` and WER
//! `ReportArchive`/`ReportQueue` `Report.wer` files (UTF-16LE or UTF-8 INI).
//!
//! Detects recurring `APPCRASH`/`BEX64`/`BEX` application crashes, recurring
//! `crashpad_log` reports (mapping EdgeUpdate to `com.microsoft.edge-update.repair`),
//! and recurring `StoreAgentInstallFailure1` reports (mapping to
//! `com.microsoft.store.reset`).
//!
//! Acquisition is Windows-only; parsing and classification are pure Rust and
//! unit-tested across all OSes.

use crate::scanner::Issue;
use crate::scanner::checks::CheckOutcome;
use std::collections::HashMap;
use std::time::{Duration, SystemTime};

/// Lookback window for WER and CrashDumps evidence (7 days).
pub const WINDOW: Duration = Duration::from_secs(7 * 24 * 3600);

/// Minimum `APPCRASH`/`BEX64`/`BEX` + `.dmp` count within [`WINDOW`] to raise an issue.
pub const CRASH_THRESHOLD: usize = 3;

/// Minimum `crashpad_log` report count within [`WINDOW`] to raise an issue.
pub const CRASHPAD_THRESHOLD: usize = 5;

/// Minimum `StoreAgentInstallFailure1` report count within [`WINDOW`] to raise an issue.
pub const STORE_AGENT_FAILURE_THRESHOLD: usize = 2;

/// Maximum bytes read from a single `Report.wer` file (256 KiB safety cap).
pub const MAX_WER_REPORT_BYTES: usize = 256 * 1024;

/// Maximum directory entries inspected per CrashDumps or WER folder.
pub const MAX_CRASH_DIR_ENTRIES: usize = 500;

/// Parsed fields from a Windows Error Reporting (`Report.wer`) file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WerReport {
  /// WER `EventType` (e.g., `APPCRASH`, `BEX64`, `BEX`, `crashpad_log`, `StoreAgentInstallFailure1`).
  pub event_type: String,
  /// Application name from `AppName=` (or fallback signature/default when absent).
  pub app_name: String,
  /// Optional executable path from `AppPath=`.
  pub app_path: Option<String>,
}

fn decode_utf16le(bytes: &[u8]) -> Option<String> {
  let body = bytes.strip_prefix(&[0xFF, 0xFE])?;
  let units: Vec<u16> = body
    .chunks_exact(2)
    .map(|c| u16::from_le_bytes([c[0], c[1]]))
    .collect();
  Some(String::from_utf16_lossy(&units))
}

fn slug(s: &str) -> String {
  s.to_ascii_lowercase()
    .chars()
    .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
    .collect()
}

/// WER dump names look like `"app.exe.1234.dmp"`: strip the `".dmp"` suffix,
/// then strip one trailing `".<digits>"` (PID) segment if present. Falls back
/// to the full file name if nothing remains.
fn dump_app_name(file_name: &str) -> String {
  let stem = file_name.strip_suffix(".dmp").unwrap_or(file_name);
  let trimmed = match stem.rsplit_once('.') {
    Some((rest, suffix)) if !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()) => {
      rest
    }
    _ => stem,
  };
  if trimmed.is_empty() {
    file_name.to_string()
  } else {
    trimmed.to_string()
  }
}

/// Parse a `Report.wer` payload (UTF-16LE with BOM or UTF-8) into a structured
/// [`WerReport`] for supported event types (`APPCRASH`, `BEX64`, `BEX`,
/// `crashpad_log`, `StoreAgentInstallFailure1`).
///
/// Returns `None` for unsupported event types or unreadable payloads.
pub fn parse_report_wer_full(bytes: &[u8]) -> Option<WerReport> {
  let text = decode_utf16le(bytes).or_else(|| String::from_utf8(bytes.to_vec()).ok())?;
  let mut event_type: Option<String> = None;
  let mut app_name: Option<String> = None;
  let mut app_path: Option<String> = None;
  let mut sig0: Option<String> = None;

  for line in text.lines() {
    let trimmed = line.trim();
    if let Some(v) = trimmed.strip_prefix("EventType=") {
      event_type = Some(v.trim().to_string());
    } else if let Some(v) = trimmed.strip_prefix("AppName=") {
      let val = v.trim();
      if !val.is_empty() {
        app_name = Some(val.to_string());
      }
    } else if let Some(v) = trimmed.strip_prefix("AppPath=") {
      let val = v.trim();
      if !val.is_empty() {
        app_path = Some(val.to_string());
      }
    } else if let Some(v) = trimmed.strip_prefix("Sig[0].Value=") {
      let val = v.trim();
      if !val.is_empty() {
        sig0 = Some(val.to_string());
      }
    }
  }

  let ev = event_type?;
  let ev_lower = ev.to_ascii_lowercase();
  match ev_lower.as_str() {
    "appcrash" | "bex64" | "bex" => Some(WerReport {
      event_type: ev,
      app_name: app_name?,
      app_path,
    }),
    "crashpad_log" => Some(WerReport {
      event_type: ev,
      app_name: app_name.or(sig0).unwrap_or_else(|| "unknown".to_string()),
      app_path,
    }),
    "storeagentinstallfailure1" => Some(WerReport {
      event_type: ev,
      app_name: app_name
        .or(sig0)
        .unwrap_or_else(|| "Microsoft Store".to_string()),
      app_path,
    }),
    _ => None,
  }
}

/// Legacy helper returning `AppName` for `APPCRASH`, `BEX64`, and `BEX` WER reports.
pub fn parse_report_wer(bytes: &[u8]) -> Option<String> {
  let report = parse_report_wer_full(bytes)?;
  match report.event_type.to_ascii_uppercase().as_str() {
    "APPCRASH" | "BEX64" | "BEX" => Some(report.app_name),
    _ => None,
  }
}

fn is_edge_update_report(report: &WerReport) -> bool {
  let name = report.app_name.to_ascii_lowercase();
  if name.contains("edgeupdate") || name.contains("microsoftedgeupdate") {
    return true;
  }
  report.app_path.as_deref().is_some_and(|p| {
    let lower = p.to_ascii_lowercase();
    lower.contains("edgeupdate") || lower.contains("microsoftedgeupdate")
  })
}

fn within_window(now: SystemTime, when: SystemTime) -> bool {
  now
    .duration_since(when)
    .map(|d| d <= WINDOW)
    .unwrap_or(true)
}

/// Analyze local crash dumps and structured WER reports collected within the
/// past 7 days into actionable [`Issue`]s.
pub fn analyze_wer_reports(
  dumps: &[(String, SystemTime)],
  reports: &[(WerReport, SystemTime)],
) -> Vec<Issue> {
  let now = SystemTime::now();
  let mut app_crash_counts: HashMap<String, usize> = HashMap::new();
  let mut edge_update_crashpad_count = 0usize;
  let mut other_crashpad_counts: HashMap<String, usize> = HashMap::new();
  let mut store_agent_failure_count = 0usize;

  for (app, when) in dumps {
    if within_window(now, *when) && !app.is_empty() {
      *app_crash_counts
        .entry(app.to_ascii_lowercase())
        .or_insert(0) += 1;
    }
  }

  for (report, when) in reports {
    if !within_window(now, *when) {
      continue;
    }
    match report.event_type.to_ascii_lowercase().as_str() {
      "appcrash" | "bex64" | "bex" => {
        if !report.app_name.is_empty() {
          *app_crash_counts
            .entry(report.app_name.to_ascii_lowercase())
            .or_insert(0) += 1;
        }
      }
      "crashpad_log" => {
        if is_edge_update_report(report) {
          edge_update_crashpad_count += 1;
        } else {
          *other_crashpad_counts
            .entry(report.app_name.to_ascii_lowercase())
            .or_insert(0) += 1;
        }
      }
      "storeagentinstallfailure1" => {
        store_agent_failure_count += 1;
      }
      _ => {}
    }
  }

  let mut issues: Vec<Issue> = app_crash_counts
    .into_iter()
    .filter(|(_, n)| *n >= CRASH_THRESHOLD)
    .map(|(app, n)| Issue {
      id: format!("crash-{}", app.replace('.', "-")),
      title: format!("\"{app}\" keeps crashing"),
      description: format!(
        "\"{app}\" crashed {n} times in the past 7 days. It may be broken, incompatible with a recent update, or missing something it needs."
      ),
      severity: 1,
      category: "crashes".into(),
      fix_package_id: None,
      evidence: vec![format!("{n} crash reports in 7 days")],
      local_details: Vec::new(),
    })
    .collect();

  if edge_update_crashpad_count >= CRASHPAD_THRESHOLD {
    issues.push(Issue {
      id: "wer-edge-update-crashpad".into(),
      title: "Microsoft Edge Update keeps generating crashpad reports".into(),
      description: format!(
        "Windows Error Reporting logged {edge_update_crashpad_count} EdgeUpdate crashpad_log reports in the past 7 days. Repairing Microsoft Edge Update can stop background crash loops."
      ),
      severity: 1,
      category: "crashes".into(),
      fix_package_id: Some("com.microsoft.edge-update.repair".into()),
      evidence: vec![format!(
        "{edge_update_crashpad_count} WER crashpad_log reports for EdgeUpdate in 7 days"
      )],
      local_details: Vec::new(),
    });
  }

  for (app, n) in other_crashpad_counts {
    if n >= CRASHPAD_THRESHOLD {
      issues.push(Issue {
        id: format!("wer-crashpad-{}", slug(&app)),
        title: format!("\"{app}\" keeps logging crashpad errors"),
        description: format!(
          "Windows Error Reporting recorded {n} crashpad_log reports for \"{app}\" in the past 7 days."
        ),
        severity: 1,
        category: "crashes".into(),
        fix_package_id: None,
        evidence: vec![format!("{n} WER crashpad_log reports for {app} in 7 days")],
        local_details: Vec::new(),
      });
    }
  }

  if store_agent_failure_count >= STORE_AGENT_FAILURE_THRESHOLD {
    issues.push(Issue {
      id: "wer-store-agent-install-failure".into(),
      title: "Microsoft Store app installations keep failing".into(),
      description: format!(
        "Windows Error Reporting logged {store_agent_failure_count} StoreAgentInstallFailure1 reports in the past 7 days. Resetting the Microsoft Store cache can clear stuck installs."
      ),
      severity: 1,
      category: "crashes".into(),
      fix_package_id: Some("com.microsoft.store.reset".into()),
      evidence: vec![format!(
        "{store_agent_failure_count} WER StoreAgentInstallFailure1 reports in 7 days"
      )],
      local_details: Vec::new(),
    });
  }

  issues.sort_by(|a, b| a.id.cmp(&b.id));
  issues
}

/// Analyze local crash dumps and `APPCRASH` application-name pairs within the
/// past 7 days.
pub fn analyze_crashes(
  dumps: &[(String, SystemTime)],
  wer_apps: &[(String, SystemTime)],
) -> Vec<Issue> {
  let reports: Vec<(WerReport, SystemTime)> = wer_apps
    .iter()
    .map(|(app, when)| {
      (
        WerReport {
          event_type: "APPCRASH".into(),
          app_name: app.clone(),
          app_path: None,
        },
        *when,
      )
    })
    .collect();
  analyze_wer_reports(dumps, &reports)
}

fn is_symlink_or_reparse_point(meta: &std::fs::Metadata) -> bool {
  if meta.file_type().is_symlink() {
    return true;
  }
  #[cfg(windows)]
  {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
      return true;
    }
  }
  false
}

/// Safely read and parse a single `Report.wer` file with symlink/reparse-point
/// rejection, pre-open [`WINDOW`] `mtime` filtering, and a strict
/// [`MAX_WER_REPORT_BYTES`] read cap.
pub fn read_wer_report_bounded(
  path: &std::path::Path,
  now: SystemTime,
) -> Option<(WerReport, SystemTime)> {
  use std::io::Read;

  let meta = std::fs::symlink_metadata(path).ok()?;
  if is_symlink_or_reparse_point(&meta) || !meta.file_type().is_file() {
    return None;
  }
  let mtime = meta.modified().ok()?;
  if !within_window(now, mtime) {
    return None;
  }
  let file = std::fs::File::open(path).ok()?;
  let mut bytes = Vec::with_capacity(
    usize::try_from(meta.len().min(MAX_WER_REPORT_BYTES as u64)).unwrap_or(MAX_WER_REPORT_BYTES),
  );
  file
    .take(MAX_WER_REPORT_BYTES as u64)
    .read_to_end(&mut bytes)
    .ok()?;
  let parsed = parse_report_wer_full(&bytes)?;
  Some((parsed, mtime))
}

#[cfg(windows)]
fn collect() -> (Vec<(String, SystemTime)>, Vec<(WerReport, SystemTime)>) {
  let now = SystemTime::now();
  let mut dumps = Vec::new();
  if let Some(local) = std::env::var_os("LOCALAPPDATA") {
    let dir = std::path::PathBuf::from(local).join("CrashDumps");
    if let Ok(dir_meta) = std::fs::symlink_metadata(&dir)
      && !is_symlink_or_reparse_point(&dir_meta)
      && dir_meta.file_type().is_dir()
      && let Ok(rd) = std::fs::read_dir(&dir)
    {
      for e in rd.flatten().take(MAX_CRASH_DIR_ENTRIES) {
        let p = e.path();
        if p.extension().and_then(|x| x.to_str()) != Some("dmp") {
          continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
          continue;
        };
        if is_symlink_or_reparse_point(&meta) || !meta.file_type().is_file() {
          continue;
        }
        let Ok(mtime) = meta.modified() else {
          continue;
        };
        if !within_window(now, mtime) {
          continue;
        }
        let app = p
          .file_name()
          .and_then(|n| n.to_str())
          .map(dump_app_name)
          .unwrap_or_default();
        dumps.push((app, mtime));
      }
    }
  }

  let mut wer = Vec::new();
  let program_data = std::env::var_os("ProgramData")
    .map(std::path::PathBuf::from)
    .unwrap_or_else(|| std::path::PathBuf::from(r"C:\ProgramData"));
  let wer_root = program_data.join("Microsoft").join("Windows").join("WER");
  for sub in ["ReportArchive", "ReportQueue"] {
    let dir = wer_root.join(sub);
    let Ok(dir_meta) = std::fs::symlink_metadata(&dir) else {
      continue;
    };
    if is_symlink_or_reparse_point(&dir_meta) || !dir_meta.file_type().is_dir() {
      continue;
    }
    let Ok(rd) = std::fs::read_dir(&dir) else {
      continue;
    };
    for e in rd.flatten().take(MAX_CRASH_DIR_ENTRIES) {
      let entry_path = e.path();
      let Ok(entry_meta) = std::fs::symlink_metadata(&entry_path) else {
        continue;
      };
      if is_symlink_or_reparse_point(&entry_meta) || !entry_meta.file_type().is_dir() {
        continue;
      }
      let report = entry_path.join("Report.wer");
      if let Some(parsed) = read_wer_report_bounded(&report, now) {
        wer.push(parsed);
      }
    }
  }
  (dumps, wer)
}

/// Run the Windows crash-reports scanner check.
pub fn outcome() -> CheckOutcome {
  #[cfg(windows)]
  {
    let (dumps, wer) = collect();
    CheckOutcome::ran("crash_reports", analyze_wer_reports(&dumps, &wer))
  }
  #[cfg(not(windows))]
  {
    CheckOutcome::unsupported("crash_reports")
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::time::{Duration, SystemTime};

  fn utf16le(s: &str) -> Vec<u8> {
    let mut b = vec![0xFF, 0xFE];
    for u in s.encode_utf16() {
      b.extend_from_slice(&u.to_le_bytes());
    }
    b
  }

  #[test]
  fn parses_appname_from_utf16_report() {
    let wer = utf16le(
      "Version=1\r\nEventType=APPCRASH\r\nAppName=javaw.exe\r\nAppPath=C:\\j\\javaw.exe\r\n",
    );
    assert_eq!(parse_report_wer(&wer).as_deref(), Some("javaw.exe"));
  }

  #[test]
  fn parses_crashpad_log_and_store_agent_install_failure_reports() {
    let cp = utf16le(
      "Version=1\r\nEventType=crashpad_log\r\nAppName=MicrosoftEdgeUpdate.exe\r\nAppPath=C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\MicrosoftEdgeUpdate.exe\r\n",
    );
    let parsed_cp = parse_report_wer_full(&cp).expect("crashpad_log should parse");
    assert_eq!(parsed_cp.event_type, "crashpad_log");
    assert_eq!(parsed_cp.app_name, "MicrosoftEdgeUpdate.exe");
    assert!(is_edge_update_report(&parsed_cp));

    let store = utf16le(
      "Version=1\r\nEventType=StoreAgentInstallFailure1\r\nSig[0].Value=InstallFailure\r\n",
    );
    let parsed_store =
      parse_report_wer_full(&store).expect("StoreAgentInstallFailure1 should parse");
    assert_eq!(parsed_store.event_type, "StoreAgentInstallFailure1");
  }

  #[test]
  fn non_supported_reports_ignored() {
    let wer = utf16le("EventType=WindowsUpdateFailure3\r\nAppName=svchost.exe\r\n");
    assert_eq!(parse_report_wer(&wer), None);
    assert_eq!(parse_report_wer_full(&wer), None);
  }

  #[test]
  fn three_crashes_same_app_is_warning() {
    let now = SystemTime::now();
    let recent = |d: u64| now - Duration::from_secs(d * 3600);
    let dumps = vec![
      ("game.exe".to_string(), recent(1)),
      ("game.exe".to_string(), recent(20)),
    ];
    let wer = vec![("game.exe".to_string(), recent(48))];
    let issues = analyze_crashes(&dumps, &wer);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].severity, 1);
    assert!(issues[0].title.contains("game.exe"));
  }

  #[test]
  fn recurring_edge_update_crashpad_maps_to_edge_update_repair() {
    let now = SystemTime::now();
    let recent = |h: u64| now - Duration::from_secs(h * 3600);
    let mk_edge = || WerReport {
      event_type: "crashpad_log".into(),
      app_name: "MicrosoftEdgeUpdate.exe".into(),
      app_path: Some(r"C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe".into()),
    };

    // 4 reports (below threshold of 5) must not alert.
    let four: Vec<_> = (1..=4).map(|h| (mk_edge(), recent(h))).collect();
    assert!(analyze_wer_reports(&[], &four).is_empty());

    // 5 reports within 7 days maps to com.microsoft.edge-update.repair.
    let five: Vec<_> = (1..=5).map(|h| (mk_edge(), recent(h))).collect();
    let issues = analyze_wer_reports(&[], &five);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].id, "wer-edge-update-crashpad");
    assert_eq!(
      issues[0].fix_package_id.as_deref(),
      Some("com.microsoft.edge-update.repair")
    );
  }

  #[test]
  fn recurring_store_agent_install_failure_maps_to_store_reset() {
    let now = SystemTime::now();
    let recent = |h: u64| now - Duration::from_secs(h * 3600);
    let mk_store = || WerReport {
      event_type: "StoreAgentInstallFailure1".into(),
      app_name: "WinStore.App.exe".into(),
      app_path: None,
    };

    // 1 report (below threshold of 2) must not alert.
    assert!(analyze_wer_reports(&[], &[(mk_store(), recent(2))]).is_empty());

    // 2 reports within 7 days maps to com.microsoft.store.reset.
    let two = vec![(mk_store(), recent(2)), (mk_store(), recent(24))];
    let issues = analyze_wer_reports(&[], &two);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].id, "wer-store-agent-install-failure");
    assert_eq!(
      issues[0].fix_package_id.as_deref(),
      Some("com.microsoft.store.reset")
    );
  }

  #[test]
  fn old_or_sparse_crashes_ignored() {
    let now = SystemTime::now();
    let old = now - Duration::from_secs(30 * 24 * 3600);
    let issues = analyze_crashes(&[("a.exe".into(), old)], &[("b.exe".into(), now)]);
    assert!(issues.is_empty());
  }

  #[test]
  fn window_filter_isolates_in_window_crashes() {
    let now = SystemTime::now();
    let recent = |h: u64| now - Duration::from_secs(h * 3600);
    let old = now - Duration::from_secs(30 * 24 * 3600);

    let below_threshold = vec![
      ("oldgame.exe".to_string(), recent(1)),
      ("oldgame.exe".to_string(), recent(2)),
      ("oldgame.exe".to_string(), old),
      ("oldgame.exe".to_string(), old - Duration::from_secs(3600)),
    ];
    let issues = analyze_crashes(&below_threshold, &[]);
    assert!(
      issues.is_empty(),
      "4 total crashes but only 2 in-window must not trigger an issue"
    );

    let mut at_threshold = below_threshold;
    at_threshold.push(("oldgame.exe".to_string(), recent(3)));
    let issues = analyze_crashes(&at_threshold, &[]);
    assert_eq!(issues.len(), 1);
    assert!(issues[0].title.contains("oldgame.exe"));
  }

  #[test]
  fn dump_app_name_strips_pid_and_dmp_suffix() {
    assert_eq!(dump_app_name("game.exe.4242.dmp"), "game.exe");
    assert_eq!(dump_app_name("weird.dmp"), "weird");
    assert_eq!(dump_app_name("noext.1234.dmp"), "noext");
    assert_eq!(dump_app_name("svchost.exe.dmp"), "svchost.exe");
  }

  #[test]
  fn read_wer_report_bounded_parses_recent_and_enforces_size_and_window_caps() {
    let tmp = tempfile::tempdir().expect("tempdir should be created");
    let report_path = tmp.path().join("Report.wer");
    let now = SystemTime::now();

    // Valid recent report within size cap.
    std::fs::write(
      &report_path,
      utf16le("Version=1\r\nEventType=StoreAgentInstallFailure1\r\nAppName=WinStore.App.exe\r\n"),
    )
    .expect("write valid report");
    let (parsed, _mtime) =
      read_wer_report_bounded(&report_path, now).expect("recent valid Report.wer should parse");
    assert_eq!(parsed.event_type, "StoreAgentInstallFailure1");

    // Stale window check (simulating `now` 10 days after file mtime) skips before parsing.
    let ten_days_later = now + Duration::from_secs(10 * 24 * 3600);
    assert!(
      read_wer_report_bounded(&report_path, ten_days_later).is_none(),
      "reports older than WINDOW must be skipped before reading"
    );

    // Oversized report where EventType appears only past MAX_WER_REPORT_BYTES is truncated.
    let mut huge = vec![b' '; MAX_WER_REPORT_BYTES + 1024];
    huge.extend_from_slice(b"\nEventType=APPCRASH\nAppName=late.exe\n");
    std::fs::write(&report_path, &huge).expect("write oversized report");
    assert!(
      read_wer_report_bounded(&report_path, now).is_none(),
      "content beyond MAX_WER_REPORT_BYTES must never be read"
    );
  }

  #[cfg(unix)]
  #[test]
  fn read_wer_report_bounded_rejects_symlinks() {
    let tmp = tempfile::tempdir().expect("tempdir should be created");
    let target = tmp.path().join("real.wer");
    let link = tmp.path().join("Report.wer");
    std::fs::write(&target, b"EventType=APPCRASH\nAppName=linked.exe\n").expect("write target");
    std::os::unix::fs::symlink(&target, &link).expect("create symlink");

    assert!(
      read_wer_report_bounded(&link, SystemTime::now()).is_none(),
      "symlinked Report.wer must be rejected fail-closed"
    );
  }
}
