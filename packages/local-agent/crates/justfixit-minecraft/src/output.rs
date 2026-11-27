use colored::Colorize;
use justfixit_minecraft_core::{
  DiagnosticIssue, DiagnosticReport, IssueSeverity, RepairSuggestion,
};
use justfixit_minecraft_native::instance_detector::MinecraftInstance;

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

pub fn print_fix_summary(resolved: usize, failed: usize, manual: usize) {
  println!();
  let status = if failed == 0 && manual == 0 {
    "All issues resolved.".green().bold().to_string()
  } else {
    format!(
      "{} resolved, {} failed, {} require manual action",
      resolved.to_string().green(),
      failed.to_string().red(),
      manual.to_string().yellow(),
    )
  };
  println!("  Fix summary: {}", status);
}
