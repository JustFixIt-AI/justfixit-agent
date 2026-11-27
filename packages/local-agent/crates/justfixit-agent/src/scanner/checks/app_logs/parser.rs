//! Pure log-content analysis — no filesystem access. Fixture-tested on all OSes.

use crate::scanner::Issue;

pub const MAX_EVIDENCE_LINES: usize = 5;
pub const MAX_EVIDENCE_CHARS: usize = 200;
pub const ERROR_VOLUME_THRESHOLD: usize = 25;

const FATAL_PATTERNS: &[&str] = &[
  "OutOfMemoryError",
  "EXCEPTION_ACCESS_VIOLATION",
  "StackOverflowError",
  "FATAL",
  "MixinApplyError",
  "UnsupportedClassVersionError",
];

const ERROR_MARKERS: &[&str] = &["ERROR", "SEVERE", "Exception", "Traceback"];

fn truncate(line: &str) -> String {
  let t = line.trim();
  if t.len() <= MAX_EVIDENCE_CHARS {
    t.to_string()
  } else {
    let mut end = MAX_EVIDENCE_CHARS;
    while !t.is_char_boundary(end) {
      end -= 1;
    }
    t[..end].to_string()
  }
}

fn slug(s: &str) -> String {
  s.to_lowercase()
    .chars()
    .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
    .collect()
}

pub fn analyze_log(app: &str, path: &str, content: &str) -> Option<Issue> {
  let mut fatal_lines: Vec<String> = Vec::new();
  let mut error_count = 0usize;

  for line in content.lines() {
    if FATAL_PATTERNS.iter().any(|p| line.contains(p)) {
      if fatal_lines.len() < MAX_EVIDENCE_LINES {
        fatal_lines.push(truncate(line));
      }
      error_count += 1;
    } else if ERROR_MARKERS.iter().any(|p| line.contains(p)) {
      error_count += 1;
    }
  }

  if !fatal_lines.is_empty() {
    return Some(Issue {
      id: format!("applog-{}-fatal", slug(app)),
      title: format!("\"{app}\" hit a fatal error"),
      description: format!(
        "The log for \"{app}\" contains a crash-level error (out of memory, access violation, or similar). The application is likely crashing or failing to start."
      ),
      severity: 1,
      category: "app_logs".into(),
      fix_package_id: None,
      evidence: {
        let mut ev = vec![path.to_string()];
        ev.extend(fatal_lines);
        ev.truncate(MAX_EVIDENCE_LINES);
        ev
      },
    });
  }

  if error_count >= ERROR_VOLUME_THRESHOLD {
    return Some(Issue {
      id: format!("applog-{}-errors", slug(app)),
      title: format!("\"{app}\" is logging many errors"),
      description: format!(
        "The log for \"{app}\" contains {error_count} error lines. Something is repeatedly failing."
      ),
      severity: 2,
      category: "app_logs".into(),
      fix_package_id: None,
      evidence: vec![path.to_string()],
    });
  }

  None
}

#[cfg(test)]
mod tests {
  use super::*;

  fn mc_fatal_log() -> String {
    let mut s = String::from("[12:00:00] [main/INFO]: Loading Minecraft 1.21.4\n");
    s.push_str("[12:00:05] [main/ERROR]: java.lang.OutOfMemoryError: Java heap space\n");
    s
  }

  #[test]
  fn fatal_pattern_yields_warning_issue() {
    let issue = analyze_log("minecraft", "C:\\x\\latest.log", &mc_fatal_log()).expect("issue");
    assert_eq!(issue.severity, 1);
    assert_eq!(issue.category, "app_logs");
    assert!(issue.id.starts_with("applog-minecraft-"));
    assert!(
      issue
        .evidence
        .iter()
        .any(|e| e.contains("OutOfMemoryError"))
    );
  }

  #[test]
  fn error_volume_yields_info_issue() {
    let mut s = String::new();
    for i in 0..30 {
      s.push_str(&format!("[12:00:{i:02}] [main/ERROR]: request failed\n"));
    }
    let issue = analyze_log("discord", "/x/app.log", &s).expect("issue");
    assert_eq!(issue.severity, 2);
    assert!(issue.description.contains("30"));
  }

  #[test]
  fn quiet_log_yields_nothing() {
    assert!(analyze_log("steam", "/x/ok.log", "[INFO] all good\n[WARN] meh\n").is_none());
  }

  #[test]
  fn evidence_is_bounded() {
    // FATAL lines land in evidence — verify truncation and line cap.
    let long_line = format!("FATAL: {}\n", "x".repeat(1000));
    let content = long_line.repeat(40);
    let issue = analyze_log("app", "/x/a.log", &content).expect("issue");
    assert!(issue.evidence.len() <= MAX_EVIDENCE_LINES);
    assert!(issue.evidence.iter().all(|e| e.len() <= MAX_EVIDENCE_CHARS));
  }
}
