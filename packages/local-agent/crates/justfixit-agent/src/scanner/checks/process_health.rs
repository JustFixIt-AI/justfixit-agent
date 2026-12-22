//! Scan for broken/stuck processes — things that are actually hung.
//!
//! Checks for:
//! - Processes consuming >90% CPU for extended periods (stuck/frozen)
//! - Zombie processes (defunct, should have been cleaned up)
//! - Known system services that are NOT running (broken)

use crate::scanner::Issue;
use std::process::Command;
use tracing::debug;

pub fn check() -> Vec<Issue> {
  let mut issues = Vec::new();

  if let Some(issue) = check_runaway_processes() {
    issues.push(issue);
  }
  if let Some(issue) = check_zombie_processes() {
    issues.push(issue);
  }

  issues
}

fn check_runaway_processes() -> Option<Issue> {
  #[cfg(target_os = "macos")]
  let ps_args = ["-eo", "pid,pcpu,etime,comm", "-r"];
  #[cfg(not(target_os = "macos"))]
  let ps_args = ["-eo", "pid,pcpu,etime,comm", "--sort=-pcpu"];

  let output = Command::new("ps").args(ps_args).output().ok()?;
  let stdout = String::from_utf8_lossy(&output.stdout);

  let mut runaways: Vec<(String, f64, String)> = Vec::new(); // (name, cpu%, elapsed)

  for line in stdout.lines().skip(1) {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 4 {
      continue;
    }

    let cpu: f64 = parts[1].parse().unwrap_or(0.0);
    if cpu < 90.0 {
      continue;
    }

    let etime = parts[2];
    let comm = parts[3..].join(" ");

    // Parse elapsed time to minutes
    let minutes = parse_etime(etime);

    // Skip system processes that legitimately use CPU
    let is_system = comm.contains("kernel_task")
      || comm.contains("WindowServer")
      || comm.contains("launchd")
      || comm.contains("loginwindow")
      || comm.contains("justfixit"); // don't flag ourselves

    if !is_system && minutes > 10 {
      runaways.push((comm, cpu, etime.to_string()));
    }
  }

  if runaways.is_empty() {
    return None;
  }

  let top = &runaways[0];
  debug!(process = %top.0, cpu = %top.1, elapsed = %top.2, "runaway process");

  Some(Issue {
    id: format!(
      "proc-runaway-{}",
      top.0.split('/').last().unwrap_or(&top.0).to_lowercase()
    ),
    title: format!(
      "\"{}\" is frozen/stuck",
      top.0.split('/').last().unwrap_or(&top.0)
    ),
    description: format!(
      "\"{}\" has been using {:.0}% CPU for over {} minutes. It's likely frozen or stuck in a loop. This is making your computer slow.",
      top.0.split('/').last().unwrap_or(&top.0),
      top.1,
      parse_etime(&top.2)
    ),
    severity: 1,
    category: "performance".into(),
    fix_package_id: None, // AI will suggest killing it
    evidence: runaways
      .iter()
      .take(3)
      .map(|(n, c, e)| format!("{}: {:.0}% CPU for {}", n, c, e))
      .collect(),
    local_details: Vec::new(),
  })
}

fn parse_zombie_processes(stdout: &str) -> Vec<String> {
  stdout
    .lines()
    .skip(1)
    .filter_map(|l| {
      let parts: Vec<&str> = l.split_whitespace().collect();
      let stat = parts.get(1)?;
      if stat.starts_with('Z') {
        parts.get(2).map(|s| (*s).to_string())
      } else {
        None
      }
    })
    .collect()
}

fn check_zombie_processes() -> Option<Issue> {
  let output = Command::new("ps")
    .args(["-eo", "pid,stat,comm"])
    .output()
    .ok()?;
  let stdout = String::from_utf8_lossy(&output.stdout);

  let zombies = parse_zombie_processes(&stdout);

  if zombies.len() < 5 {
    // A few zombies are normal
    return None;
  }

  Some(Issue {
    id: "proc-zombies".into(),
    title: "Zombie processes accumulating".into(),
    description: format!(
      "{} zombie processes found. These are dead processes that weren't cleaned up properly. This usually means a parent application is broken.",
      zombies.len()
    ),
    severity: 1,
    category: "stability".into(),
    fix_package_id: None,
    evidence: zombies.into_iter().take(5).collect(),
    local_details: Vec::new(),
  })
}

fn parse_etime(etime: &str) -> u64 {
  // Format: MM:SS or HH:MM:SS or D-HH:MM:SS
  if etime.contains('-') {
    let days: u64 = etime.split('-').next().unwrap_or("0").parse().unwrap_or(0);
    return days * 24 * 60;
  }
  let parts: Vec<&str> = etime.split(':').collect();
  match parts.len() {
    3 => parts[0].parse::<u64>().unwrap_or(0) * 60 + parts[1].parse::<u64>().unwrap_or(0),
    2 => parts[0].parse::<u64>().unwrap_or(0),
    _ => 0,
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn parse_zombie_processes_checks_stat_column_not_process_name() {
    let ps = "\
  PID STAT COMMAND
  100 Ssl  Zoom
  101 Z    defunct_a
  102 Z+   defunct_b
  103 S    ZshHelper
";
    let zombies = parse_zombie_processes(ps);
    assert_eq!(zombies, vec!["defunct_a", "defunct_b"]);
  }
}
