use crate::cli::Cli;
use crate::commands::scan;
use crate::output;
use colored::Colorize;
use std::collections::HashSet;
use std::path::Path;
use std::time::Instant;

pub async fn run(cli: &Cli, path_arg: Option<&str>, interval: u64, auto_fix: bool) -> i32 {
  let instance_path = match resolve_instance_path(path_arg) {
    Some(p) => p,
    None => return 2,
  };

  let p = Path::new(&instance_path);
  if !p.exists() || !p.is_dir() {
    eprintln!("error: path does not exist or is not a directory: {instance_path}");
    return 2;
  }

  let crash_dir = p.join("crash-reports");
  if !crash_dir.is_dir()
    && let Err(e) = std::fs::create_dir_all(&crash_dir)
  {
    eprintln!("error: failed to create crash-reports directory: {e}");
    return 2;
  }

  let mut known_files = list_crash_files(&crash_dir);
  let mut crash_count: usize = 0;
  let start = Instant::now();

  if !cli.json {
    println!(
      "{}",
      format!(
        "Watching {}/crash-reports/ for new crashes... (Ctrl+C to stop)",
        instance_path
      )
      .bold()
    );
    if auto_fix {
      println!("  {}", "Auto-fix enabled (experimental)".yellow());
    }
    println!();
  }

  let sleep_duration = tokio::time::Duration::from_secs(interval);

  loop {
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            break;
        }
        _ = tokio::time::sleep(sleep_duration) => {
            let current_files = list_crash_files(&crash_dir);
            let new_files: Vec<String> = current_files
                .difference(&known_files)
                .cloned()
                .collect();

            if !new_files.is_empty() {
                for filename in &new_files {
                    crash_count += 1;
                    let timestamp = chrono_now();

                    if cli.json {
                        let event = serde_json::json!({
                            "event": "crash_detected",
                            "timestamp": timestamp,
                            "file": filename,
                            "crash_number": crash_count,
                        });
                        println!("{}", serde_json::to_string(&event).unwrap_or_default());
                    } else {
                        println!(
                            "  {} [{}] New crash detected: {}",
                            "!".bold().red(),
                            timestamp.dimmed(),
                            filename.bold(),
                        );
                    }
                }

                if !cli.json {
                    println!();
                    output::print_header("Running diagnostic scan...");
                }

                match scan::run_scan(Some(&instance_path)) {
                    Ok(scan_result) => {
                        let report = &scan_result.report;
                        if cli.json {
                            if let Ok(json) = serde_json::to_string_pretty(report) {
                                println!("{json}");
                            }
                        } else if report.issues.is_empty() {
                            println!("  No issues detected from crash analysis.");
                        } else {
                            for issue in &report.issues {
                                output::print_issue(issue);
                            }
                            if !report.suggestions.is_empty() {
                                output::print_header("Suggestions");
                                for s in &report.suggestions {
                                    output::print_suggestion(s);
                                }
                            }

                            if auto_fix {
                                println!();
                                println!(
                                    "  {}",
                                    "Auto-fix: running scan-based diagnostics (experimental)"
                                        .yellow()
                                );
                            }
                        }
                        if !cli.json {
                            output::print_scan_summary(report);
                            println!();
                        }
                    }
                    Err(_code) => {
                        if !cli.json {
                            eprintln!("  warning: diagnostic scan failed for this crash");
                        }
                    }
                }

                known_files = current_files;
            }
        }
    }
  }

  let elapsed = start.elapsed();
  let minutes = elapsed.as_secs() / 60;
  let seconds = elapsed.as_secs() % 60;

  if cli.json {
    let summary = serde_json::json!({
        "event": "watch_stopped",
        "duration_seconds": elapsed.as_secs(),
        "crashes_detected": crash_count,
    });
    println!("{}", serde_json::to_string(&summary).unwrap_or_default());
  } else {
    println!();
    output::print_header("Watch Summary");
    println!(
      "  Watched for {}m {}s, detected {} crashes",
      minutes, seconds, crash_count,
    );
  }

  0
}

fn list_crash_files(crash_dir: &Path) -> HashSet<String> {
  let mut files = HashSet::new();
  if let Ok(entries) = std::fs::read_dir(crash_dir) {
    for entry in entries.flatten() {
      if let Some(name) = entry.file_name().to_str()
        && (name.ends_with(".txt") || name.ends_with(".log"))
      {
        files.insert(name.to_string());
      }
    }
  }
  files
}

fn chrono_now() -> String {
  let now = std::time::SystemTime::now();
  let duration = now
    .duration_since(std::time::UNIX_EPOCH)
    .unwrap_or_default();
  let secs = duration.as_secs();
  let hours = (secs % 86400) / 3600;
  let minutes = (secs % 3600) / 60;
  let seconds = secs % 60;
  format!("{hours:02}:{minutes:02}:{seconds:02}")
}

fn resolve_instance_path(path_arg: Option<&str>) -> Option<String> {
  if let Some(p) = path_arg {
    return Some(p.to_string());
  }

  if let Some(dir) =
    justfixit_minecraft_native::instance_detector::InstanceDetector::official_minecraft_dir()
    && dir.is_dir()
  {
    return Some(dir.display().to_string());
  }

  eprintln!("error: no Minecraft instance found. Use --path to specify one.");
  None
}
