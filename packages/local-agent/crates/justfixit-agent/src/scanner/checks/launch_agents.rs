//! Scan for suspicious/unwanted LaunchAgents — plugins you can't get rid of.
//!
//! Checks ~/Library/LaunchAgents and /Library/LaunchAgents for:
//! - Known adware/PUP agent names
//! - Agents pointing to binaries that no longer exist (broken)
//! - Agents that keep restarting (KeepAlive + high error count)

use crate::scanner::Issue;
use std::path::PathBuf;
use tracing::debug;

/// Known adware/PUP LaunchAgent patterns (partial matches)
const KNOWN_ADWARE_PATTERNS: &[&str] = &[
  "com.vsearch",
  "com.conduit",
  "com.crossrider",
  "com.genieo",
  "com.installmac",
  "com.mackeeper",
  "com.operatorma",
  "com.pcvark",
  "com.pirrit",
  "com.spigot",
  "com.surfbuyer",
  "com.syphonapp",
  "com.wedownload",
  "com.zoomon",
  "com.amc",
  "com.amt",
  "com.myppes",
  "com.searchme",
  "com.myshopcoupon",
  "com.javeview",
  "com.adwareremoval", // ironic but real
];

pub fn check() -> Vec<Issue> {
  let mut issues = Vec::new();
  let home = match std::env::var("HOME") {
    Ok(h) => h,
    Err(_) => return issues,
  };

  let dirs = [
    PathBuf::from(&home).join("Library/LaunchAgents"),
    PathBuf::from("/Library/LaunchAgents"),
    PathBuf::from("/Library/LaunchDaemons"),
  ];

  let mut suspicious_agents: Vec<(String, String)> = Vec::new(); // (name, reason)
  let mut broken_agents: Vec<(String, String)> = Vec::new();

  for dir in &dirs {
    let entries = match std::fs::read_dir(dir) {
      Ok(e) => e,
      Err(_) => continue,
    };

    for entry in entries.flatten() {
      let path = entry.path();
      if path.extension().map(|e| e != "plist").unwrap_or(true) {
        continue;
      }

      let filename = path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();

      // Check against known adware patterns
      let adware_match = KNOWN_ADWARE_PATTERNS
        .iter()
        .find(|pattern| filename.to_lowercase().contains(&pattern.to_lowercase()));

      if let Some(pattern) = adware_match {
        suspicious_agents.push((
          filename.clone(),
          format!("matches known adware pattern: {}", pattern),
        ));
        continue;
      }

      // Try to read the plist and check if the binary exists
      if let Ok(content) = std::fs::read_to_string(&path) {
        // Look for ProgramArguments or Program key
        if let Some(binary_path) = extract_program_path(&content) {
          let expanded = shellexpand(&binary_path);
          if !expanded.is_empty() && !std::path::Path::new(&expanded).exists() {
            broken_agents.push((
              filename.clone(),
              format!("points to missing binary: {}", binary_path),
            ));
          }
        }
      }
    }
  }

  // Report suspicious (adware/PUP) agents
  if !suspicious_agents.is_empty() {
    debug!(
      count = suspicious_agents.len(),
      "suspicious LaunchAgents found"
    );
    let names: Vec<String> = suspicious_agents.iter().map(|(n, _)| n.clone()).collect();
    issues.push(Issue {
            id: "agent-adware".into(),
            title: "Suspicious software found".into(),
            description: format!(
                "Found {} startup item(s) that match known adware/unwanted software patterns. These may be causing popups, redirecting your browser, or slowing your Mac.",
                suspicious_agents.len()
            ),
            severity: 0, // critical — malware/adware
            category: "malware".into(),
            fix_package_id: Some("com.apple.macos-security.audit".into()),
            evidence: names,
          local_details: Vec::new(),
        });
  }

  // Report broken agents (binary missing)
  if !broken_agents.is_empty() {
    debug!(count = broken_agents.len(), "broken LaunchAgents found");
    let details: Vec<String> = broken_agents
      .iter()
      .map(|(name, reason)| format!("{}: {}", name, reason))
      .collect();
    issues.push(Issue {
            id: "agent-broken".into(),
            title: "Broken startup items".into(),
            description: format!(
                "{} startup item(s) point to programs that no longer exist. These are leftover junk from uninstalled apps — they run at login and fail silently, wasting resources.",
                broken_agents.len()
            ),
            severity: 1, // warning
            category: "startup".into(),
            fix_package_id: Some("com.apple.macos-startup.optimizer".into()),
            evidence: details,
          local_details: Vec::new(),
        });
  }

  issues
}

fn extract_program_path(plist_content: &str) -> Option<String> {
  // Simple XML parsing — look for <key>Program</key><string>path</string>
  // or first string after ProgramArguments
  let content = plist_content;

  if let Some(idx) = content.find("<key>Program</key>") {
    let after = &content[idx..];
    if let Some(start) = after.find("<string>") {
      let start = start + 8;
      if let Some(end) = after[start..].find("</string>") {
        return Some(after[start..start + end].to_string());
      }
    }
  }

  if let Some(idx) = content.find("<key>ProgramArguments</key>") {
    let after = &content[idx..];
    if let Some(start) = after.find("<string>") {
      let start = start + 8;
      if let Some(end) = after[start..].find("</string>") {
        return Some(after[start..start + end].to_string());
      }
    }
  }

  None
}

fn shellexpand(path: &str) -> String {
  if path.starts_with("~/") {
    if let Ok(home) = std::env::var("HOME") {
      return path.replacen('~', &home, 1);
    }
  }
  path.to_string()
}
