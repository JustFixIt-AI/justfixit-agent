use crate::cli::Cli;
use crate::commands::scan;
use crate::output;
use colored::Colorize;
use justfixit_minecraft_native::repair::{
  PerPackageStatus, PostFixCheck, RepairOutcome, apply_fixes, create_instance_backup,
  discard_instance_backup, post_fix_check, undo_fixes,
};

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

  // Create an instance-scoped backup session before mutating disk so `undo`
  // can restore the instance byte-for-byte.
  let backup_session = if dry_run {
    None
  } else {
    match create_instance_backup(instance_path) {
      Ok(path) => Some(path),
      Err(e) => {
        eprintln!("error: could not back up instance before repair: {e}");
        return 2;
      }
    }
  };

  // Hand off to the library orchestrator.
  let outcome: RepairOutcome =
    apply_fixes(report, instance_path, system_ram, dry_run, skip_deps).await;

  if let Some(ref session_path) = backup_session {
    if outcome.rollback_required {
      if let Err(e) = undo_fixes(instance_path) {
        eprintln!("warning: automatic backup restore failed: {e}");
      }
    } else if outcome.packages_succeeded == 0 && outcome.changed_paths.is_empty() {
      discard_instance_backup(session_path);
    }
  }

  if outcome.per_package.is_empty() {
    if !cli.json {
      println!("\n  No JFX fix packages match the detected issues. Nothing was changed.");
    }
    return 1;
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
          if let Some(detail) = &pkg.error {
            println!(
              "  {} {} -- manual steps required: {}",
              "~".yellow().bold(),
              pkg.package_name,
              detail
            );
          } else {
            println!(
              "  {} {} -- manual steps required",
              "~".yellow().bold(),
              pkg.package_name
            );
          }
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
  }

  if dry_run {
    if !cli.json {
      output::print_dry_run_summary(
        outcome.packages_succeeded,
        outcome.packages_failed,
        outcome.packages_skipped,
      );
    }
    return exit_code(&outcome, None, true);
  }

  // The verdict comes from a re-scan of the same instance, never from step
  // counts: a package can run every step and leave the problem in place.
  let check = scan::run_scan(Some(instance_path.as_str()))
    .ok()
    .map(|rescan| post_fix_check(report, &outcome, &rescan.report));
  if !cli.json {
    output::print_fix_summary(&outcome, check.as_ref());
  }
  exit_code(&outcome, check.as_ref(), false)
}

/// Exit-code contract: 2 = a fix failed; 1 = a fix was skipped, the re-scan
/// still reports a detected issue, or the re-scan could not run; 0 otherwise.
fn exit_code(outcome: &RepairOutcome, check: Option<&PostFixCheck>, dry_run: bool) -> i32 {
  let unconfirmed = !dry_run && check.is_none_or(|c| !c.still_reported.is_empty());
  if outcome.packages_failed > 0 {
    2
  } else if outcome.packages_skipped > 0 || unconfirmed {
    1
  } else {
    0
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use justfixit_minecraft_core::{DiagnosticIssue, IssueCategory, IssueSeverity};
  use justfixit_minecraft_native::repair::FixVerdict;

  fn outcome(succeeded: usize, failed: usize, skipped: usize) -> RepairOutcome {
    RepairOutcome {
      packages_attempted: succeeded + failed + skipped,
      packages_succeeded: succeeded,
      packages_failed: failed,
      packages_skipped: skipped,
      per_package: Vec::new(),
      changed_paths: Vec::new(),
      rollback_required: false,
    }
  }

  fn check(verdict: FixVerdict, still: usize) -> PostFixCheck {
    PostFixCheck {
      verdict,
      issues_before: 2,
      still_reported: (0..still)
        .map(|_| DiagnosticIssue {
          severity: IssueSeverity::Critical,
          category: IssueCategory::JavaVersion,
          description: "Java 17 found, 21 required".to_string(),
          affected_mods: Vec::new(),
        })
        .collect(),
    }
  }

  #[test]
  fn all_packages_ok_but_issue_still_reported_exits_non_zero() {
    let c = check(FixVerdict::NotFixed, 2);
    assert_eq!(exit_code(&outcome(1, 0, 0), Some(&c), false), 1);
    assert!(output::fix_summary_line(&outcome(1, 0, 0), Some(&c)).contains("NOT FIXED"));
    assert!(!output::fix_summary_line(&outcome(1, 0, 0), Some(&c)).contains("resolved."));
  }

  #[test]
  fn confirmed_fix_exits_zero() {
    let c = check(FixVerdict::Fixed, 0);
    assert_eq!(exit_code(&outcome(1, 0, 0), Some(&c), false), 0);
    assert!(output::fix_summary_line(&outcome(1, 0, 0), Some(&c)).contains("All issues resolved"));
  }

  #[test]
  fn failed_rescan_is_never_reported_as_resolved() {
    assert_eq!(exit_code(&outcome(1, 0, 0), None, false), 1);
    assert!(output::fix_summary_line(&outcome(1, 0, 0), None).contains("NOT CONFIRMED"));
  }

  #[test]
  fn failed_and_skipped_packages_keep_their_exit_codes() {
    let fixed = check(FixVerdict::PartiallyFixed, 0);
    assert_eq!(exit_code(&outcome(1, 1, 0), Some(&fixed), false), 2);
    assert_eq!(exit_code(&outcome(1, 0, 1), Some(&fixed), false), 1);
    assert!(output::fix_summary_line(&outcome(1, 0, 1), Some(&fixed)).contains("PARTIALLY FIXED"));
    assert_eq!(exit_code(&outcome(1, 0, 0), None, true), 0);
    assert_eq!(exit_code(&outcome(0, 0, 1), None, true), 1);
  }
}
