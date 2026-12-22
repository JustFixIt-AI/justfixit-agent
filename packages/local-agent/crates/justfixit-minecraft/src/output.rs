use colored::Colorize;
use justfixit_minecraft_core::{
  DiagnosticIssue, DiagnosticReport, IssueCategory, IssueSeverity, RepairSuggestion,
};
use justfixit_minecraft_native::instance_detector::MinecraftInstance;
use justfixit_minecraft_native::repair::{FixVerdict, PostFixCheck, RepairOutcome};

pub fn print_header(text: &str) {
  println!("\n{}", text.bold().white());
  println!("{}", "-".repeat(text.len()));
}

pub fn print_issue(issue: &DiagnosticIssue) {
  let (icon, colored_icon) = match issue.severity {
    IssueSeverity::Critical => ("X", "X".bold().red()),
    IssueSeverity::Warning => ("!", "!".bold().yellow()),
    IssueSeverity::Info => ("i", "i".bold().cyan()),
  };
  let _ = icon;

  println!(
    "  {} [{}] {}",
    colored_icon, issue.category, issue.description
  );

  if !issue.affected_mods.is_empty() {
    println!("    Affected: {}", issue.affected_mods.join(", ").dimmed());
  }
}

pub fn print_suggestion(s: &RepairSuggestion) {
  let auto_tag = if s.automated {
    " [auto]".green().to_string()
  } else {
    " [manual]".yellow().to_string()
  };
  println!("  [P{}]{} {}", s.priority, auto_tag, s.description);
}

pub fn print_instance_row(inst: &MinecraftInstance) {
  let mc_ver = inst.minecraft_version.as_deref().unwrap_or("unknown");
  let crash_status = if inst.has_crash_reports {
    "has crashes".red().to_string()
  } else {
    "ok".green().to_string()
  };

  println!(
    "  {} | {} | {} | {} | {} mods | {}",
    inst.name.bold(),
    inst.launcher,
    mc_ver,
    inst.loader_type,
    inst.mod_count,
    crash_status,
  );
}

pub fn print_scan_summary(report: &DiagnosticReport) {
  print_header("Scan Summary");

  let critical = report
    .issues
    .iter()
    .filter(|i| i.severity == IssueSeverity::Critical)
    .count();
  let warnings = report
    .issues
    .iter()
    .filter(|i| i.severity == IssueSeverity::Warning)
    .count();
  let info = report
    .issues
    .iter()
    .filter(|i| i.severity == IssueSeverity::Info)
    .count();

  println!("  Total issues:          {}", report.issues.len());
  println!(
    "  Critical:              {}",
    if critical > 0 {
      critical.to_string().red().to_string()
    } else {
      "0".to_string()
    }
  );
  println!(
    "  Warnings:              {}",
    if warnings > 0 {
      warnings.to_string().yellow().to_string()
    } else {
      "0".to_string()
    }
  );
  println!("  Info:                  {}", info);
  println!("  Mods scanned:          {}", report.mods_scanned);
  println!(
    "  Crash reports analyzed: {}",
    report.crash_reports_analyzed
  );
}

/// One-line verdict for a real fix run. `check` is the post-fix re-scan
/// comparison; `None` means the re-scan could not run.
pub fn fix_summary_line(outcome: &RepairOutcome, check: Option<&PostFixCheck>) -> String {
  let Some(check) = check else {
    return "NOT CONFIRMED: the instance could not be re-scanned after the fix.".to_string();
  };
  let still = check.still_reported.len();
  match check.verdict {
    FixVerdict::Fixed => format!(
      "All issues resolved. A re-scan no longer reports the {} detected issue(s).",
      check.issues_before
    ),
    FixVerdict::NotFixed => format!(
      "NOT FIXED: a re-scan still reports all {} detected issue(s).",
      check.issues_before
    ),
    FixVerdict::PartiallyFixed if still > 0 => format!(
      "PARTIALLY FIXED: a re-scan still reports {still} of {} detected issue(s).",
      check.issues_before
    ),
    FixVerdict::PartiallyFixed => format!(
      "PARTIALLY FIXED: a re-scan no longer reports the detected issue(s), but {} fix(es) failed and {} were skipped or need manual action.",
      outcome.packages_failed, outcome.packages_skipped
    ),
  }
}

pub fn print_fix_summary(outcome: &RepairOutcome, check: Option<&PostFixCheck>) {
  println!();
  let line = fix_summary_line(outcome, check);
  let fixed = check.is_some_and(|c| c.verdict == FixVerdict::Fixed);
  let status = if fixed {
    line.green().bold().to_string()
  } else {
    line.yellow().bold().to_string()
  };
  println!("  Fix summary: {}", status);
  println!(
    "  Fix packages: {} ran, {} failed, {} skipped or need manual action",
    outcome.packages_succeeded, outcome.packages_failed, outcome.packages_skipped
  );
  if let Some(check) = check
    && !check.still_reported.is_empty()
  {
    print_header("Still Reported After Fix");
    for issue in &check.still_reported {
      print_issue(issue);
    }
    if check
      .still_reported
      .iter()
      .any(|i| i.category == IssueCategory::CrashDetected)
    {
      println!(
        "  Note: crash issues are read from existing crash reports and logs, which stay until the game is launched again."
      );
    }
  }
}

pub fn print_dry_run_summary(would_run: usize, failed: usize, skipped: usize) {
  println!();
  println!(
    "  Dry run: nothing was changed. {} fix package(s) would run, {} failed validation, {} skipped or need manual action.",
    would_run, failed, skipped
  );
}
