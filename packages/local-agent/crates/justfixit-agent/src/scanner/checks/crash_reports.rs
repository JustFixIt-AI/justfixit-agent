//! Scan for app crash reports — something IS broken.
//!
//! Checks ~/Library/Logs/DiagnosticReports for recent .ips/.crash files.
//! Flags apps that crash repeatedly (3+ times in a week).

use crate::scanner::Issue;
use std::collections::HashMap;
use tracing::debug;

pub fn check() -> Vec<Issue> {
  let mut issues = Vec::new();
  let home = match std::env::var("HOME") {
    Ok(h) => h,
    Err(_) => return issues,
  };

  let reports_dir = std::path::PathBuf::from(&home).join("Library/Logs/DiagnosticReports");
  if !reports_dir.exists() {
    return issues;
  }

  let one_week_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(7 * 86400);
  let mut crash_counts: HashMap<String, Vec<String>> = HashMap::new();

  let entries = match std::fs::read_dir(&reports_dir) {
    Ok(e) => e,
    Err(_) => return issues,
  };

  for entry in entries.flatten() {
    let path = entry.path();
    let name = match path.file_name() {
      Some(n) => n.to_string_lossy().to_string(),
      None => continue,
    };

    if !name.ends_with(".ips") && !name.ends_with(".crash") {
      continue;
    }

    let modified = entry
      .metadata()
      .and_then(|m| m.modified())
      .unwrap_or(std::time::UNIX_EPOCH);

    if modified < one_week_ago {
      continue;
    }

    // Extract app name from filename: "AppName-2026-03-26-123456.ips"
    let app_name = name
      .split('-')
      .next()
      .or_else(|| name.split('_').next())
      .unwrap_or(&name)
      .to_string();

    // Don't flag our own crashes
    if app_name.to_lowercase().contains("justfixit") {
      continue;
    }

    crash_counts.entry(app_name).or_default().push(name);
  }

  // Flag apps with 3+ crashes in a week — that's broken
  for (app, crashes) in &crash_counts {
    if crashes.len() >= 3 {
      debug!(app = %app, count = crashes.len(), "repeat crasher detected");
      issues.push(Issue {
                id: format!("crash-{}", app.to_lowercase().replace(' ', "-")),
                title: format!("{} keeps crashing", app),
                description: format!(
                    "{} has crashed {} times in the past week. This usually means the app is broken, corrupted, or incompatible with your macOS version.",
                    app, crashes.len()
                ),
                severity: 1, // warning
                category: "stability".into(),
                // Route through JFX index / externalized AI fallback rather than a
                // nonexistent hardcoded package ID.
                fix_package_id: None,
                evidence: crashes.iter().take(3).cloned().collect(),
              local_details: Vec::new(),
            });
    }
  }

  // Also flag if MANY different apps are crashing (system-level issue)
  let total_crashing_apps = crash_counts.iter().filter(|(_, v)| v.len() >= 2).count();

  if total_crashing_apps >= 5 {
    issues.push(Issue {
            id: "crash-system-wide".into(),
            title: "Multiple apps crashing".into(),
            description: format!(
                "{} different apps have crashed multiple times this week. This could indicate a system-level problem like a bad macOS update, disk issue, or memory problem.",
                total_crashing_apps
            ),
            severity: 0, // critical
            category: "stability".into(),
            fix_package_id: None,
            evidence: crash_counts.keys().take(5).cloned().collect(),
          local_details: Vec::new(),
        });
  }

  issues
}
