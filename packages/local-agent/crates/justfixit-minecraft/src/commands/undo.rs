use crate::cli::Cli;
use crate::commands::scan;
use crate::output;
use colored::Colorize;
use justfixit_minecraft_native::instance_detector::InstanceDetector;
use justfixit_minecraft_native::repair::undo_fixes;
use std::path::Path;

pub fn run(cli: &Cli, path_arg: Option<&str>) -> i32 {
  let Some(instance_path) = scan::resolve_instance_path(path_arg) else {
    return 2;
  };

  let p = Path::new(&instance_path);
  if !p.exists() || !p.is_dir() {
    eprintln!("error: path does not exist or is not a directory: {instance_path}");
    return 2;
  }

  if InstanceDetector::is_bedrock_path(p) {
    println!(
      "{}",
      justfixit_minecraft_native::instance_detector::BEDROCK_REJECTION_MESSAGE
    );
    return 0;
  }

  match undo_fixes(&instance_path) {
    Ok(report) => {
      if cli.json {
        match serde_json::to_string_pretty(&report) {
          Ok(json) => println!("{json}"),
          Err(e) => {
            eprintln!("error: failed to serialize undo report: {e}");
            return 2;
          }
        }
      } else {
        output::print_header("Undo Repair");
        println!("  Instance:            {}", report.instance_path);
        println!("  Files restored:      {}", report.files_restored);
        println!("  Artifacts removed:   {}", report.artifacts_removed);
        if report.logs_restored > 0 {
          println!("  Logs restored:       {}", report.logs_restored);
        }
        if report.quarantined_restored > 0 {
          println!("  Quarantined restored:{}", report.quarantined_restored);
        }
        if report.verified_clean {
          println!(
            "  Status:              {}",
            "Clean restore verified".green().bold()
          );
        } else {
          println!(
            "  Status:              {}",
            "Restore completed with warnings".yellow().bold()
          );
          for failure in &report.cleanup_failures {
            eprintln!("  warning: {failure}");
          }
        }
      }
      if report.verified_clean { 0 } else { 1 }
    }
    Err(err) => {
      eprintln!("error: {err}");
      if err.contains("nothing to undo") {
        1
      } else {
        2
      }
    }
  }
}
