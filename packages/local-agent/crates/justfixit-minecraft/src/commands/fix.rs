use crate::cli::Cli;
use crate::commands::scan;
use crate::output;
use colored::Colorize;
use justfixit_minecraft_native::repair::{PerPackageStatus, RepairOutcome, apply_fixes};

// ---------------------------------------------------------------------------
// Main entry point
// ---------------------------------------------------------------------------
//
// All JFX-package logic — issue→package selection, JSON parsing, Ed25519
// signature verification, the native-op handler, and the executor-driven
// orchestration — lives in `justfixit_minecraft_native::repair`. This CLI
// entry point handles only:
//   * scan invocation,
//   * user-facing output (headers, per-issue, per-package),
//   * the exit-code contract.
// (RC audit P0-1: extraction to library so the agent can call the same code.)

pub async fn run(cli: &Cli, path_arg: Option<&str>, dry_run: bool, skip_deps: bool) -> i32 {
  let scan_result = match scan::run_scan(path_arg) {
    Ok(s) => s,
    Err(code) => return code,
  };

  let report = &scan_result.report;
  let instance_path = &scan_result.instance_path;
  let system_ram = scan_result.system_ram;

  if report.issues.is_empty() {
    if !cli.json {
      println!("No issues found. Nothing to fix.");
    }
    return 0;
  }

  // Show detected issues
  if !cli.json {
    let prefix = if dry_run {
      format!("{}", "[DRY RUN] ".yellow().bold())
    } else {
      String::new()
    };
    output::print_header(&format!("{prefix}Detected Issues"));
    for issue in &report.issues {
      output::print_issue(issue);
    }
  }

  // Hand off to the library orchestrator.
  let outcome: RepairOutcome =
    apply_fixes(report, instance_path, system_ram, dry_run, skip_deps).await;

  if outcome.per_package.is_empty() {
    if !cli.json {
      println!("\n  No JFX fix packages match the detected issues.");
    }
    return 0;
  }

  // Render per-package outcomes.
  if !cli.json {
    for pkg in &outcome.per_package {
      output::print_header(&format!("Package: {}", pkg.package_name));
      match &pkg.status {
        PerPackageStatus::Success => {
          println!(
            "  {} {} ({}/{})",
            "OK".green().bold(),
            pkg.package_name,
            pkg.steps_completed,
            pkg.steps_total
          );
        }
        PerPackageStatus::Failed => {
          let err_msg = pkg.error.as_deref().unwrap_or("unknown error");
          println!(
            "  {} {} -- {}",
            "FAILED".red().bold(),
            pkg.package_name,
            err_msg
          );
          if pkg.rollback_performed {
            println!("  {} rollback executed", "~".cyan());
          }
        }
        PerPackageStatus::SkippedSigVerify | PerPackageStatus::SkippedSigVerifyMissingKey => {
          println!(
            "  {} skipping {}: signature verification failed (see logs for detail)",
            "[error]".red(),
            pkg.package_name
          );
        }
        PerPackageStatus::SkippedManualRequired => {
          println!(
            "  {} {} -- manual steps required",
            "~".yellow().bold(),
            pkg.package_name
          );
        }
        PerPackageStatus::SkippedEarlierFailure => {
          println!(
            "  {} {} -- not run: an earlier fix on this instance failed",
            "~".yellow().bold(),
            pkg.package_name
          );
        }
        PerPackageStatus::SkippedSafeModeDeferred => {
          println!(
            "  {} {} -- not run: other fixes applied; run Safe Mode on its own if it still crashes",
            "~".yellow().bold(),
            pkg.package_name
          );
        }
        PerPackageStatus::NothingResolved => {
          println!(
            "  {} {} -- ran, but resolved nothing: {}",
            "~".yellow().bold(),
            pkg.package_name,
            pkg
              .error
              .as_deref()
              .unwrap_or("no missing dependency could be installed")
          );
        }
        PerPackageStatus::SkippedPreflightFailed => {
          let err_msg = pkg.error.as_deref().unwrap_or("pre-flight check failed");
          println!(
            "  {} {} -- not applicable here, skipped ({})",
            "~".yellow().bold(),
            pkg.package_name,
            err_msg
          );
        }
        PerPackageStatus::SkippedNoMatchingOp => {
          println!(
            "  {} {} -- no matching op handler",
            "~".yellow(),
            pkg.package_name
          );
        }
      }
    }

    output::print_fix_summary(
      outcome.packages_succeeded,
      outcome.packages_failed,
      outcome.packages_skipped,
    );
  }

  if outcome.packages_failed > 0 {
    2
  } else if outcome.packages_skipped > 0 {
    1
  } else {
    0
  }
}
