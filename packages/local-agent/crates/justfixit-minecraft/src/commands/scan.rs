use crate::cli::Cli;
use crate::output;
use justfixit_minecraft_core::{DiagnosticReport, IssueSeverity};
use justfixit_minecraft_native::instance_detector::InstanceDetector;
use justfixit_minecraft_native::java_detector::JavaDetector;
use justfixit_minecraft_native::{NativeArchiveReader, NativeFileSystem};
use std::path::Path;

pub struct ScanResult {
  pub report: DiagnosticReport,
  pub instance_path: String,
  pub system_ram: u64,
}

pub fn run_scan(path_arg: Option<&str>) -> Result<ScanResult, i32> {
  let instance_path = match resolve_instance_path(path_arg) {
    Some(p) => p,
    None => return Err(2),
  };

  let p = Path::new(&instance_path);
  if !p.exists() || !p.is_dir() {
    eprintln!("error: path does not exist or is not a directory: {instance_path}");
    return Err(2);
  }

  if InstanceDetector::is_bedrock_path(p) {
    println!(
      "{}",
      justfixit_minecraft_native::instance_detector::BEDROCK_REJECTION_MESSAGE
    );
    return Err(0);
  }

  let fs = NativeFileSystem;
  let ar = NativeArchiveReader;

  let mut sys = sysinfo::System::new_all();
  sys.refresh_memory();
  let system_ram = sys.total_memory();

  let report = justfixit_minecraft_core::orchestrator::MinecraftDiagnostics::diagnose(
    &instance_path,
    system_ram,
    &fs,
    &ar,
  );

  Ok(ScanResult {
    report,
    instance_path,
    system_ram,
  })
}

pub fn run(cli: &Cli, path_arg: Option<&str>, severity_filter: Option<&str>) -> i32 {
  let scan = match run_scan(path_arg) {
    Ok(s) => s,
    Err(code) => return code,
  };

  let mut report = scan.report;

  // Java compatibility check
  let java_detector = JavaDetector::new();
  let java_installs = java_detector.detect_installations();
  if let Some(ref mc_version) = report.minecraft_version {
    let compat = java_detector.check_compatibility(mc_version, &java_installs);
    if !compat.compatible {
      let steps = JavaDetector::generate_fix_steps(&compat);
      if !cli.json {
        output::print_header("Java Compatibility");
        for step in &steps {
          println!("  {} ({})", step.description, step.action);
        }
      }
    }
  }

  // Apply severity filter
  if let Some(level) = severity_filter {
    let min_severity = match level.to_lowercase().as_str() {
      "critical" => 0,
      "warning" => 1,
      "info" => 2,
      other => {
        eprintln!("error: unknown severity level '{other}'. Use: critical, warning, info");
        return 2;
      }
    };
    report.issues.retain(|issue| {
      let issue_level = match issue.severity {
        IssueSeverity::Critical => 0,
        IssueSeverity::Warning => 1,
        IssueSeverity::Info => 2,
      };
      issue_level <= min_severity
    });
  }

  if cli.json {
    match serde_json::to_string_pretty(&report) {
      Ok(json) => println!("{json}"),
      Err(e) => {
        eprintln!("error: failed to serialize report: {e}");
        return 2;
      }
    }
  } else {
    output::print_header("Scan Results");
    if report.issues.is_empty() {
      println!("  No issues found.");
    } else {
      for issue in &report.issues {
        output::print_issue(issue);
      }
    }

    if !report.suggestions.is_empty() {
      output::print_header("Suggestions");
      for s in &report.suggestions {
        output::print_suggestion(s);
      }
    }

    output::print_scan_summary(&report);
  }

  if report.issues.is_empty() { 0 } else { 1 }
}

pub(crate) fn resolve_instance_path(path_arg: Option<&str>) -> Option<String> {
  if let Some(p) = path_arg {
    return Some(p.to_string());
  }

  if let Some(dir) = InstanceDetector::official_minecraft_dir()
    && dir.is_dir()
  {
    return Some(dir.display().to_string());
  }

  eprintln!("error: no Minecraft instance found. Use --path to specify one.");
  None
}
