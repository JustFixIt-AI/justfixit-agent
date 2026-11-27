//! Windows crash evidence: %LOCALAPPDATA%\CrashDumps\*.dmp and WER
//! ReportArchive/ReportQueue Report.wer files (UTF-16LE ini-style).
//! Acquisition is Windows-only; analysis is pure and tested on all OSes.

use crate::scanner::Issue;
use crate::scanner::checks::CheckOutcome;
use std::time::{Duration, SystemTime};

const WINDOW: Duration = Duration::from_secs(7 * 24 * 3600);
const CRASH_THRESHOLD: usize = 3;

fn decode_utf16le(bytes: &[u8]) -> Option<String> {
  let body = bytes.strip_prefix(&[0xFF, 0xFE])?;
  let units: Vec<u16> = body
    .chunks_exact(2)
    .map(|c| u16::from_le_bytes([c[0], c[1]]))
    .collect();
  Some(String::from_utf16_lossy(&units))
}

/// WER dump names look like "app.exe.1234.dmp": strip the ".dmp" suffix, then
/// strip one trailing ".<digits>" (PID) segment if present. Falls back to the
/// full file name if nothing remains.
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

pub fn parse_report_wer(bytes: &[u8]) -> Option<String> {
  let text = decode_utf16le(bytes).or_else(|| String::from_utf8(bytes.to_vec()).ok())?;
  let mut event_type = None;
  let mut app_name = None;
  for line in text.lines() {
    if let Some(v) = line.strip_prefix("EventType=") {
      event_type = Some(v.trim().to_string());
    } else if let Some(v) = line.strip_prefix("AppName=") {
      app_name = Some(v.trim().to_string());
    }
  }
  match event_type.as_deref() {
    Some("APPCRASH" | "BEX64" | "BEX") => app_name,
    _ => None,
  }
}

pub fn analyze_crashes(
  dumps: &[(String, SystemTime)],
  wer_apps: &[(String, SystemTime)],
) -> Vec<Issue> {
  use std::collections::HashMap;
  let now = SystemTime::now();
  let mut counts: HashMap<String, usize> = HashMap::new();

  for (app, when) in dumps.iter().chain(wer_apps.iter()) {
    if now
      .duration_since(*when)
      .map(|d| d <= WINDOW)
      .unwrap_or(true)
    {
      *counts.entry(app.to_lowercase()).or_insert(0) += 1;
    }
  }

  let mut issues: Vec<Issue> = counts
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
    })
    .collect();
  issues.sort_by(|a, b| a.id.cmp(&b.id));
  issues
}

#[cfg(windows)]
fn collect() -> (Vec<(String, SystemTime)>, Vec<(String, SystemTime)>) {
  let mut dumps = Vec::new();
  if let Some(local) = std::env::var_os("LOCALAPPDATA") {
    let dir = std::path::PathBuf::from(local).join("CrashDumps");
    if let Ok(rd) = std::fs::read_dir(dir) {
      for e in rd.flatten() {
        let p = e.path();
        if p.extension().and_then(|x| x.to_str()) == Some("dmp") {
          let app = p
            .file_name()
            .and_then(|n| n.to_str())
            .map(dump_app_name)
            .unwrap_or_default();
          if let Ok(mtime) = p.metadata().and_then(|m| m.modified()) {
            dumps.push((app, mtime));
          }
        }
      }
    }
  }

  let mut wer = Vec::new();
  for sub in ["ReportArchive", "ReportQueue"] {
    let dir = std::path::PathBuf::from(r"C:\ProgramData\Microsoft\Windows\WER").join(sub);
    let Ok(rd) = std::fs::read_dir(dir) else {
      continue;
    };
    for e in rd.flatten().take(500) {
      let report = e.path().join("Report.wer");
      let Ok(mtime) = report.metadata().and_then(|m| m.modified()) else {
        continue;
      };
      let Ok(bytes) = std::fs::read(&report) else {
        continue;
      };
      if let Some(app) = parse_report_wer(&bytes) {
        wer.push((app, mtime));
      }
    }
  }
  (dumps, wer)
}

pub fn outcome() -> CheckOutcome {
  #[cfg(windows)]
  {
    let (dumps, wer) = collect();
    CheckOutcome::ran("crash_reports", analyze_crashes(&dumps, &wer))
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
  fn non_appcrash_reports_ignored() {
    let wer = utf16le("EventType=WindowsUpdateFailure3\r\nAppName=svchost.exe\r\n");
    assert_eq!(parse_report_wer(&wer), None);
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
}
