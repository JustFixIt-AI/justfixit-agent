//! Scan the macOS unified log for errors — collector + classifier.
//!
//! 1. Collect error-level entries ONCE per scan (`log show`, last hour).
//! 2. Group them into clusters by (process, subsystem, message template) —
//!    numbers, hex addresses and UUIDs are normalized away.
//! 3. Specific log-signature packages (`type: log` rules naming a process)
//!    claim the clusters they recognize. `info` packages claim silently
//!    (known-benign noise); any other severity becomes an Issue.
//! 4. Per-process packages (`process: "*"`) are then evaluated for each
//!    remaining process. They only fire on a real symptom (crash report,
//!    abnormal exits, sustained CPU).
//! 5. A process that is still noisy but shows no symptom is recorded as
//!    `healthy_noisy`. Unknown is not broken: it never becomes an Issue.

use crate::scanner::Issue;
use crate::scanner::health_signals::HealthSignals;
use crate::scanner::jfx_scanner::{self, EvalContext, JfxDiagnosticPackage, LogCluster};
use regex::Regex;
use serde::Serialize;
use std::collections::HashMap;
use std::process::Command;
use std::sync::{LazyLock, Mutex};
use tracing::{debug, info};

/// A process is "noisy" from this many unclaimed error entries per hour.
/// Used only when no per-process package supplies its own `min_count`.
const NOISY_PROCESS_MIN_ENTRIES: usize = 50;
const TOP_TEMPLATES: usize = 3;
const SAMPLE_MAX_CHARS: usize = 200;
const MATCH_MAX_CHARS: usize = 4096;
const TEMPLATE_MAX_CHARS: usize = 300;

static ENTRY_RE: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(
    r"^\d{4}-\d{2}-\d{2} \S+\s+\S+\s+(.+?)\[\d+:[0-9a-fA-F]+\]\s+(?:\[([^\]:]*)(?::[^\]]*)?\]\s+)?(.*)$",
  )
  .expect("valid log entry regex")
});

static UUID_RE: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
    .expect("valid uuid regex")
});

static HEX_RE: LazyLock<Regex> =
  LazyLock::new(|| Regex::new(r"0x[0-9a-fA-F]+").expect("valid hex regex"));

static NUM_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d+").expect("valid number regex"));

static WS_RE: LazyLock<Regex> =
  LazyLock::new(|| Regex::new(r"\s+").expect("valid whitespace regex"));

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClaimSummary {
  pub package_id: String,
  #[serde(rename = "severity")]
  pub level: String,
  pub entries: usize,
  pub clusters: usize,
}

/// A process that logs many errors but shows no symptom of being broken.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HealthyNoisy {
  pub process: String,
  pub entries: usize,
  pub top_template: String,
}

#[derive(Debug, Clone, Default)]
pub struct Classification {
  pub issues: Vec<Issue>,
  pub total_entries: usize,
  pub claims: Vec<ClaimSummary>,
  pub unclaimed_entries: usize,
  /// Unclaimed entry counts per process, highest first.
  pub unclaimed_by_process: Vec<(String, usize)>,
  pub healthy_noisy: Vec<HealthyNoisy>,
}

static LAST_CLASSIFICATION: Mutex<Option<Classification>> = Mutex::new(None);

/// The most recent log classification of this agent process.
pub fn last_classification() -> Option<Classification> {
  LAST_CLASSIFICATION.lock().ok().and_then(|g| g.clone())
}

struct LogEntry<'a> {
  process: &'a str,
  subsystem: &'a str,
  message: &'a str,
}

/// Parse one `log show --style compact` line. Header and continuation lines
/// (multi-line messages) return `None`.
fn parse_entry(line: &str) -> Option<LogEntry<'_>> {
  let caps = ENTRY_RE.captures(line)?;
  Some(LogEntry {
    process: caps.get(1)?.as_str().trim(),
    subsystem: caps.get(2).map_or("", |m| m.as_str()),
    message: caps.get(3).map_or("", |m| m.as_str()).trim(),
  })
}

pub fn normalize_message(message: &str) -> String {
  let s = UUID_RE.replace_all(message, "<uuid>");
  let s = HEX_RE.replace_all(&s, "<hex>");
  let s = NUM_RE.replace_all(&s, "<n>");
  WS_RE.replace_all(s.trim(), " ").into_owned()
}

fn truncate(s: &str, max_chars: usize) -> String {
  match s.char_indices().nth(max_chars) {
    Some((idx, _)) => format!("{}…", &s[..idx]),
    None => s.to_string(),
  }
}

pub fn cluster_entries(output: &str) -> Vec<LogCluster> {
  let mut index: HashMap<(String, String, String), usize> = HashMap::new();
  let mut clusters: Vec<LogCluster> = Vec::new();

  for entry in output.lines().filter_map(parse_entry) {
    let template = truncate(&normalize_message(entry.message), TEMPLATE_MAX_CHARS);
    let key = (
      entry.process.to_string(),
      entry.subsystem.to_string(),
      template,
    );
    if let Some(&i) = index.get(&key) {
      clusters[i].count += 1;
      continue;
    }
    clusters.push(LogCluster {
      process: key.0.clone(),
      subsystem: key.1.clone(),
      template: key.2.clone(),
      sample: truncate(entry.message, MATCH_MAX_CHARS),
      count: 1,
    });
    index.insert(key, clusters.len() - 1);
  }

  clusters
}

fn top_clusters<'a>(clusters: impl Iterator<Item = &'a LogCluster>) -> Vec<&'a LogCluster> {
  let mut sorted: Vec<&LogCluster> = clusters.collect();
  sorted.sort_by(|a, b| {
    b.count
      .cmp(&a.count)
      .then_with(|| a.template.cmp(&b.template))
  });
  sorted.truncate(TOP_TEMPLATES);
  sorted
}

fn claim_evidence(clusters: &[LogCluster], claimed: &[usize]) -> Vec<String> {
  top_clusters(claimed.iter().map(|&i| &clusters[i]))
    .into_iter()
    .map(|c| {
      format!(
        "{} × {}: {}",
        c.count,
        c.process,
        truncate(&c.sample, SAMPLE_MAX_CHARS)
      )
    })
    .collect()
}

/// Unclaimed entry counts per process, highest first.
fn unclaimed_by_process(clusters: &[LogCluster], claimed: &[bool]) -> Vec<(String, usize)> {
  let mut by_process: HashMap<&str, usize> = HashMap::new();
  for (c, _) in clusters.iter().zip(claimed).filter(|(_, done)| !**done) {
    *by_process.entry(c.process.as_str()).or_insert(0) += c.count;
  }
  let mut sorted: Vec<(String, usize)> = by_process
    .into_iter()
    .map(|(name, count)| (name.to_string(), count))
    .collect();
  sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
  sorted
}

/// Classify clusters: specific signature packages first, then per-process
/// packages for each remaining process. What is left is never an Issue.
pub fn classify(
  clusters: &[LogCluster],
  packages: &[JfxDiagnosticPackage],
  signals: &HealthSignals,
) -> Classification {
  let mut out = Classification {
    total_entries: clusters.iter().map(|c| c.count).sum(),
    ..Classification::default()
  };
  let mut claimed = vec![false; clusters.len()];
  let log_packages: Vec<&JfxDiagnosticPackage> = packages
    .iter()
    .filter(|p| jfx_scanner::is_log_package(p))
    .collect();

  for pkg in log_packages
    .iter()
    .filter(|p| !jfx_scanner::is_per_process_package(p))
  {
    let ctx = EvalContext {
      logs: Some(clusters),
      signals: Some(signals),
      ..EvalContext::default()
    };
    let Some(detection) = jfx_scanner::evaluate_package_in(pkg, &ctx) else {
      continue;
    };
    for &i in &detection.claimed {
      claimed[i] = true;
    }
    let entries: usize = detection.claimed.iter().map(|&i| clusters[i].count).sum();
    out.claims.push(ClaimSummary {
      package_id: pkg.id.clone(),
      level: pkg.severity.level.clone(),
      entries,
      clusters: detection.claimed.len(),
    });

    if jfx_scanner::is_info(pkg) {
      info!(id = %pkg.id, entries, clusters = detection.claimed.len(), "log errors recognized as benign — no user alert");
      continue;
    }

    let mut evidence = detection.evidence;
    evidence.extend(claim_evidence(clusters, &detection.claimed));
    info!(id = %pkg.id, entries, "log signature detected issue");
    out
      .issues
      .push(jfx_scanner::issue_from_package(pkg, evidence));
  }

  for pkg in log_packages
    .iter()
    .filter(|p| jfx_scanner::is_per_process_package(p))
  {
    for (process, _) in unclaimed_by_process(clusters, &claimed) {
      if process.is_empty() {
        continue;
      }
      let ctx = EvalContext {
        logs: Some(clusters),
        claimed: Some(&claimed),
        signals: Some(signals),
        process: Some(&process),
      };
      let Some(detection) = jfx_scanner::evaluate_package_in(pkg, &ctx) else {
        continue;
      };
      for &i in &detection.claimed {
        claimed[i] = true;
      }
      let entries: usize = detection.claimed.iter().map(|&i| clusters[i].count).sum();
      out.claims.push(ClaimSummary {
        package_id: pkg.id.clone(),
        level: pkg.severity.level.clone(),
        entries,
        clusters: detection.claimed.len(),
      });
      if jfx_scanner::is_info(pkg) {
        continue;
      }
      let mut evidence = detection.evidence;
      evidence.extend(claim_evidence(clusters, &detection.claimed));
      info!(id = %pkg.id, process = %process, entries, symptoms = ?detection.symptoms, "process health issue detected");
      out.issues.push(jfx_scanner::issue_for_process(
        pkg,
        &process,
        &detection.symptoms,
        evidence,
      ));
    }
  }

  out.unclaimed_by_process = unclaimed_by_process(clusters, &claimed);
  out.unclaimed_entries = out.unclaimed_by_process.iter().map(|(_, n)| n).sum();

  let noisy_from = log_packages
    .iter()
    .find_map(|p| jfx_scanner::per_process_min_count(p))
    .unwrap_or(NOISY_PROCESS_MIN_ENTRIES);
  out.healthy_noisy = out
    .unclaimed_by_process
    .iter()
    .filter(|(process, entries)| *entries >= noisy_from && !process.is_empty())
    .map(|(process, entries)| HealthyNoisy {
      process: process.clone(),
      entries: *entries,
      top_template: top_clusters(
        clusters
          .iter()
          .zip(&claimed)
          .filter(|(c, done)| !**done && &c.process == process)
          .map(|(c, _)| c),
      )
      .first()
      .map(|c| truncate(&c.template, SAMPLE_MAX_CHARS))
      .unwrap_or_default(),
    })
    .collect();
  for noisy in &out.healthy_noisy {
    debug!(process = %noisy.process, entries = noisy.entries, "noisy process shows no symptom — not a problem");
  }

  out
}

/// Collect the last hour of error-level log entries and classify them.
pub fn run() -> Classification {
  let output = Command::new("/usr/bin/log")
    .args([
      "show",
      "--predicate",
      "messageType == error",
      "--last",
      jfx_scanner::LOG_SNAPSHOT_WINDOW,
      "--style",
      "compact",
    ])
    .output();

  let Ok(output) = output else {
    return Classification::default();
  };
  let stdout = String::from_utf8_lossy(&output.stdout);
  let clusters = cluster_entries(&stdout);
  let packages = jfx_scanner::log_signature_packages(&jfx_scanner::diagnostics_dir());
  let result = classify(&clusters, &packages, &HealthSignals::live());
  if let Ok(mut last) = LAST_CLASSIFICATION.lock() {
    *last = Some(result.clone());
  }
  result
}

pub fn check() -> Vec<Issue> {
  run().issues
}

#[cfg(test)]
mod tests {
  use super::*;

  const FIXTURE: &str = include_str!("../../../tests/fixtures/log_show_compact_cfprefsd.txt");

  fn fixture_lines(needle: &str) -> Vec<&'static str> {
    FIXTURE.lines().filter(|l| l.contains(needle)).collect()
  }

  fn repeat(line: &str, n: usize) -> String {
    let mut s = String::with_capacity((line.len() + 1) * n);
    for _ in 0..n {
      s.push_str(line);
      s.push('\n');
    }
    s
  }

  /// SYNTHETIC: no real permission-denied line was captured; derived from the
  /// real ENOENT line by swapping only the errno text.
  fn permission_denied_line() -> String {
    fixture_lines("No such file")[0].replace("No such file or directory", "Permission denied")
  }

  fn builtins() -> Vec<JfxDiagnosticPackage> {
    jfx_scanner::builtin_packages()
  }

  fn no_signals() -> HealthSignals {
    HealthSignals::fixed(Vec::new(), Vec::new(), HashMap::new())
  }

  fn crashed(process: &str, times: usize) -> HealthSignals {
    use crate::scanner::health_signals::CrashReport;
    HealthSignals::fixed(
      (0..times)
        .map(|i| CrashReport {
          process: process.to_string(),
          modified: std::time::SystemTime::now(),
          file: format!("{process}-2026-10-04-10150{i}.ips"),
        })
        .collect(),
      Vec::new(),
      HashMap::new(),
    )
  }

  /// 13.5k ENOENT + sandbox read/write lines, as seen on the owner's Mac (16k/h).
  fn cfprefsd_storm() -> String {
    let enoent = fixture_lines("No such file");
    let mut out = String::from("Timestamp               Ty Process[PID:TID]\n");
    for (i, line) in enoent.iter().enumerate() {
      out.push_str(&repeat(line, if i == 0 { 13_000 } else { 250 }));
    }
    for line in fixture_lines("rejecting") {
      out.push_str(&repeat(line, 900));
    }
    out
  }

  #[test]
  fn parses_compact_lines() {
    let lines: Vec<&str> = FIXTURE.lines().collect();
    assert!(parse_entry(lines[0]).is_none(), "header line");
    let e = parse_entry(lines[1]).unwrap();
    assert_eq!(e.process, "cfprefsd");
    assert_eq!(e.subsystem, "com.apple.defaults");
    assert_eq!(
      e.message,
      "Couldn't open <private> due to No such file or directory"
    );

    let drive = parse_entry(fixture_lines("Google Drive[")[0]).unwrap();
    assert_eq!(drive.process, "Google Drive");
    assert_eq!(drive.subsystem, "com.apple.WebKit");

    let kernel = parse_entry(fixture_lines("kernel[0:")[0]).unwrap();
    assert_eq!(kernel.process, "kernel");
    assert!(kernel.message.starts_with("(Sandbox)"));

    assert!(parse_entry("    NSInferMappingModelAutomaticallyOption = 1;").is_none());
  }

  #[test]
  fn normalization_collapses_fixture_lines() {
    let clusters = cluster_entries(FIXTURE);
    let cfp: Vec<&LogCluster> = clusters
      .iter()
      .filter(|c| c.process == "cfprefsd")
      .collect();

    let enoent: Vec<_> = cfp
      .iter()
      .filter(|c| c.template.contains("No such file"))
      .collect();
    assert_eq!(
      enoent.len(),
      1,
      "ENOENT lines from two cfprefsd pids collapse"
    );
    assert_eq!(enoent[0].count, 3);

    let reads: Vec<_> = cfp
      .iter()
      .filter(|c| c.template.starts_with("rejecting read"))
      .collect();
    assert_eq!(reads.len(), 2, "one cluster per requesting process");
    assert!(reads.iter().all(|c| !c.template.contains("0x78e5115220")));
    assert!(reads.iter().any(|c| c.template.contains("biomesyncd[<n>]")));

    assert_eq!(
      normalize_message("x 0xDEADbeef pid 4711 id 3F2504E0-4F89-11D3-9A0C-0305E82C3301"),
      "x <hex> pid <n> id <uuid>"
    );
  }

  #[test]
  fn benign_package_claims_cfprefsd_storm_without_issue() {
    let storm = cfprefsd_storm();
    let clusters = cluster_entries(&storm);
    assert!(clusters.iter().map(|c| c.count).sum::<usize>() > 16_000);

    let without_packages = classify(&clusters, &[], &no_signals());
    assert!(
      without_packages.issues.is_empty(),
      "noise alone is never an issue"
    );
    assert_eq!(without_packages.healthy_noisy[0].process, "cfprefsd");

    let result = classify(&clusters, &builtins(), &no_signals());
    assert!(result.issues.is_empty(), "{:?}", result.issues);
    assert_eq!(result.unclaimed_entries, 0);
    assert!(result.healthy_noisy.is_empty());
    assert_eq!(result.claims.len(), 1);
    assert_eq!(
      result.claims[0].package_id,
      "jfxd-justfixit-logs-cfprefsd-benign"
    );
    assert_eq!(result.claims[0].entries, result.total_entries);
  }

  #[test]
  fn permission_denied_above_min_count_yields_unreadable_plist_issue() {
    let input = repeat(&permission_denied_line(), 7);
    let result = classify(&cluster_entries(&input), &builtins(), &no_signals());
    assert_eq!(result.issues.len(), 1, "{:?}", result.issues);
    let issue = &result.issues[0];
    assert_eq!(issue.id, "jfxd-justfixit-logs-cfprefsd-unreadable-plist");
    assert_eq!(issue.severity, 1);
    assert_eq!(issue.category, "software-repair");
    assert_eq!(issue.fix_package_id, None);
    assert!(issue.description.contains("settings"));
    assert!(
      issue
        .evidence
        .iter()
        .any(|e| e.starts_with("7 × cfprefsd: Couldn't open <private> due to Permission denied"))
    );
  }

  #[test]
  fn permission_denied_below_min_count_yields_nothing() {
    let input = repeat(&permission_denied_line(), 4);
    let result = classify(&cluster_entries(&input), &builtins(), &no_signals());
    assert!(result.issues.is_empty());
    assert!(result.claims.is_empty());
    assert!(result.healthy_noisy.is_empty());
    assert_eq!(result.unclaimed_entries, 4);
  }

  /// The owner's Mac, 2026-10-04: syspolicyd and kernel log thousands of
  /// errors an hour and are healthy.
  fn noisy_healthy_log() -> String {
    let mut input = cfprefsd_storm();
    input.push_str(&repeat(fixture_lines("kernel[0:")[0], 800));
    input.push_str(&repeat(fixture_lines("Google Drive[")[0], 60));
    input.push_str(&repeat(
      "2026-10-03 16:53:34.209 E  Google Drive[66819:30066f] [com.apple.WebKit:Loading] load failed 3",
      5,
    ));
    input.push_str(&repeat(
      "2026-10-03 16:53:35.001 E  quietd[412:30066f] [com.example:x] one-off failure",
      49,
    ));
    input
  }

  #[test]
  fn noisy_process_without_symptom_is_healthy_noisy_not_an_issue() {
    let result = classify(
      &cluster_entries(&noisy_healthy_log()),
      &builtins(),
      &no_signals(),
    );
    assert!(result.issues.is_empty(), "{:?}", result.issues);

    let noisy: Vec<(&str, usize)> = result
      .healthy_noisy
      .iter()
      .map(|n| (n.process.as_str(), n.entries))
      .collect();
    assert_eq!(
      noisy,
      vec![("kernel", 800), ("Google Drive", 65)],
      "49 entries is below the 50 threshold; cfprefsd is claimed"
    );
    assert!(
      result.healthy_noisy[0]
        .top_template
        .starts_with("(Sandbox)")
    );
    assert!(
      result.healthy_noisy[1]
        .top_template
        .starts_with("WebContent[<n>]")
    );
    assert_eq!(result.unclaimed_entries, 800 + 65 + 49);
    assert!(
      result
        .claims
        .iter()
        .all(|c| c.package_id == "jfxd-justfixit-logs-cfprefsd-benign")
    );
  }

  #[test]
  fn noisy_process_with_crash_report_is_an_issue() {
    let clusters = cluster_entries(&noisy_healthy_log());
    let result = classify(&clusters, &builtins(), &crashed("Google Drive", 3));
    assert_eq!(result.issues.len(), 1, "{:?}", result.issues);
    let issue = &result.issues[0];
    assert_eq!(issue.id, "jfxd-justfixit-logs-process-health-google-drive");
    assert_eq!(issue.title, "\"Google Drive\" isn't working properly");
    assert!(
      issue
        .description
        .starts_with("\"Google Drive\" crashed 3 times in the last hour."),
      "{}",
      issue.description
    );
    assert_eq!(issue.severity, 1);
    assert_eq!(issue.fix_package_id, None);
    assert!(
      issue
        .evidence
        .iter()
        .any(|e| e.starts_with("65 Google Drive log errors in the last 1h (threshold 50)"))
    );
    assert!(
      issue
        .evidence
        .iter()
        .any(|e| e.contains("3 crash reports for Google Drive in the last 1h")),
      "{:?}",
      issue.evidence
    );
    assert!(
      issue
        .evidence
        .iter()
        .all(|e| e.chars().count() < 2 * SAMPLE_MAX_CHARS + 40)
    );

    let noisy: Vec<&str> = result
      .healthy_noisy
      .iter()
      .map(|n| n.process.as_str())
      .collect();
    assert_eq!(
      noisy,
      vec!["kernel"],
      "the flagged process is no longer listed as healthy"
    );
    let claim = result
      .claims
      .iter()
      .find(|c| c.package_id == "jfxd-justfixit-logs-process-health")
      .unwrap();
    assert_eq!(
      (claim.entries, claim.clusters, claim.level.as_str()),
      (65, 2, "medium")
    );
  }

  #[test]
  fn crash_of_a_quiet_process_is_not_a_log_issue() {
    let result = classify(
      &cluster_entries(&noisy_healthy_log()),
      &builtins(),
      &crashed("quietd", 2),
    );
    assert!(
      result.issues.is_empty(),
      "49 log errors is below the threshold"
    );
  }

  #[test]
  fn repeated_abnormal_exits_or_stuck_cpu_flag_a_noisy_process() {
    use crate::scanner::health_signals::AbnormalExit;
    let clusters = cluster_entries(&noisy_healthy_log());
    let exit = |reason: &str| AbnormalExit {
      label: "com.apple.kernel".into(),
      reason: reason.into(),
    };

    let once = HealthSignals::fixed(Vec::new(), vec![exit("SIGSEGV")], HashMap::new());
    assert!(
      classify(&clusters, &builtins(), &once).issues.is_empty(),
      "one abnormal exit is below min 2"
    );

    let twice = HealthSignals::fixed(
      Vec::new(),
      vec![exit("SIGSEGV"), exit("exit(78)")],
      HashMap::new(),
    );
    let result = classify(&clusters, &builtins(), &twice);
    assert_eq!(result.issues.len(), 1);
    assert!(
      result.issues[0]
        .description
        .contains("quit unexpectedly twice in the last hour"),
      "{}",
      result.issues[0].description
    );

    let stuck = HealthSignals::fixed(
      Vec::new(),
      Vec::new(),
      HashMap::from([
        ("Google Drive".to_string(), 97.4),
        ("kernel".to_string(), 12.0),
      ]),
    );
    let result = classify(&clusters, &builtins(), &stuck);
    assert_eq!(result.issues.len(), 1);
    assert_eq!(
      result.issues[0].id,
      "jfxd-justfixit-logs-process-health-google-drive"
    );
    assert!(
      result.issues[0]
        .description
        .contains("has been using 97% of the processor")
    );
  }

  #[test]
  fn classification_serializes_for_knowledge_status() {
    let result = classify(
      &cluster_entries(&noisy_healthy_log()),
      &builtins(),
      &no_signals(),
    );
    let claims = serde_json::to_value(&result.claims).unwrap();
    assert_eq!(
      claims[0]["package_id"],
      "jfxd-justfixit-logs-cfprefsd-benign"
    );
    assert_eq!(claims[0]["severity"], "info");
    assert!(claims[0]["entries"].is_u64() && claims[0]["clusters"].is_u64());
    let noisy = serde_json::to_value(&result.healthy_noisy).unwrap();
    assert_eq!(noisy[0]["process"], "kernel");
    assert_eq!(noisy[0]["entries"], 800);
    assert!(noisy[0]["top_template"].is_string());
  }

  #[test]
  #[ignore = "reads this Mac's real unified log (slow); run with --ignored --nocapture"]
  #[allow(clippy::print_stdout)]
  fn live_log_classification() {
    let result = run();
    println!("total error entries (1h): {}", result.total_entries);
    for claim in &result.claims {
      println!(
        "claimed by {} [{}]: {} entries in {} clusters",
        claim.package_id, claim.level, claim.entries, claim.clusters
      );
    }
    println!("unclaimed entries: {}", result.unclaimed_entries);
    println!("healthy_noisy: {}", result.healthy_noisy.len());
    for noisy in &result.healthy_noisy {
      println!(
        "  {} — {} entries — top: {}",
        noisy.process,
        noisy.entries,
        truncate(&noisy.top_template, 100)
      );
    }
    println!("issues: {}", result.issues.len());
    for issue in &result.issues {
      println!("- [{}] {} (sev {})", issue.id, issue.title, issue.severity);
      println!("    {}", issue.description);
      for e in &issue.evidence {
        println!("    {e}");
      }
    }
    assert!(
      !result.issues.iter().any(|i| i.id.starts_with("logerr-")),
      "generic log-volume cards must not exist"
    );
  }
}
