#![cfg_attr(not(test), deny(clippy::unwrap_used))]
#![cfg_attr(test, allow(clippy::unwrap_used))]
#![allow(clippy::uninlined_format_args)]
#![allow(clippy::print_stderr)]
#![allow(clippy::print_stdout)]
#![allow(clippy::single_match_else)]
#![allow(clippy::used_underscore_binding)]
//! justfixit-agent binary entry point.
//!
//! Initializes logging, starts the health monitoring loop, and exposes a
//! minimal API surface for the (future) Tauri UI and cloud communication.
//!
//! CLI modes:
//!   - `-h`, `--help`: prints usage help and exits 0
//!   - `-V`, `--version`: prints version and exits 0
//!   - No args / `--daemon`: starts the daemon (health monitor, model manager, etc.)
//!   - `--ipc [socket_path]`: starts the daemon + local JSON-RPC IPC server
//!   - `--mcp-stdio`: starts the native Rust MCP server over stdio (logs to stderr)
//!   - `--fix-file <path> --dry-run [--trusted-key <hex|path>]`: read-only dry-run
//!     validation and execution preview (works in debug and release builds)
//!   - `--debug` or `JUSTFIXIT_DEBUG=true`: enables verbose debug logging
//!     with JSON output to `~/.justfixit/logs/agent-{date}.jsonl`

use justfixit_agent::agent;
use justfixit_agent::logging::{self, LogConfig};
use std::path::PathBuf;
use std::process::ExitCode;
use tracing::{error, info};

/// Initialize Sentry error reporting from SENTRY_DSN env var.
/// Returns a guard that must be held for the lifetime of the program.
/// When dropped, Sentry flushes pending events.
///
/// Resolution order: `SENTRY_DSN` env var (dev/CI override) → a DSN
/// compiled into the binary at build time via `JUSTFIXIT_SENTRY_DSN` →
/// disabled. See `justfixit-desktop/src-tauri/src/main.rs`'s
/// `resolve_sentry_dsn` for the full rationale — same fix, same bug
/// (nothing in the real build/CI pipeline ever set `SENTRY_DSN`, so every
/// shipped build ran with Sentry silently doing nothing).
fn resolve_sentry_dsn() -> Option<String> {
  std::env::var("SENTRY_DSN")
    .ok()
    .or_else(|| option_env!("JUSTFIXIT_SENTRY_DSN").map(str::to_string))
    .filter(|dsn| !dsn.is_empty())
}

/// Crash/error reporting opt-in check. Delegates to the single shared policy in
/// `justfixit_agent::logging::otel::is_telemetry_enabled` (matching desktop
/// `telemetry.rs`, fail-closed OFF unless explicitly opted in).
fn telemetry_enabled() -> bool {
  logging::otel::is_telemetry_enabled()
}

fn init_sentry() -> Option<sentry::ClientInitGuard> {
  if !telemetry_enabled() {
    return None;
  }
  let dsn = resolve_sentry_dsn()?;
  let guard = sentry::init((
    dsn,
    sentry::ClientOptions {
      release: Some(format!("justfixit-agent@{}", env!("CARGO_PKG_VERSION")).into()),
      environment: std::env::var("JUSTFIXIT_ENV")
        .ok()
        .map(std::borrow::Cow::Owned),
      // Errors only; tracing at 1.0 sampled every request (quota).
      traces_sample_rate: 0.0,
      // One session per agent run: release health shows launches and crash
      // rate per version, so a build that reports nothing is visible.
      auto_session_tracking: true,
      session_mode: sentry::SessionMode::Application,
      send_default_pii: false,
      before_send: Some(std::sync::Arc::new(logging::scrub_sentry_event)),
      ..Default::default()
    },
  ));
  Some(guard)
}

const USAGE_TEXT: &str = "Usage: justfixit-agent [OPTIONS]\n\n\
Modes:\n  \
  --daemon                       Run the background daemon (default when no mode is given)\n  \
  --ipc [socket_path]            Enable the local JSON-RPC IPC server (default: ~/.justfixit/agent.sock)\n  \
  --mcp-stdio                    Run the native MCP server over stdio (logs to stderr)\n  \
  --fix-file <path>              Load a JFX package file (use with --dry-run for safe read-only preview)\n  \
  --dry-run                      Preview and validate --fix-file without making system changes\n  \
  --trusted-key <hex|path>       Ed25519 public key (64-char hex or .hex file) for --fix-file --dry-run verification\n  \
  --execute-signed-package <p>   One-shot elevated execution of an Ed25519-signed JFX package\n  \
  --expected-content-hash <h>    Expected sha256:<hex> content hash for --execute-signed-package\n  \
  --result-out <path>            Output path for --execute-signed-package result JSON\n  \
  --steps <csv>                  Optional 1-based step indices for --execute-signed-package\n  \
  --backup-scope <scope>         Backup scope: targeted_files, full_machine, or skip_malware_safe\n  \
  --service                      Run as a Windows SCM-managed service (falls back to --daemon off Windows)\n  \
  --helper-service               Run the signed-package-only privileged helper IPC service\n  \
  --install-service              Register the Windows service\n  \
  --uninstall-service            Stop and remove the Windows service\n\n\
Options:\n  \
  --debug                        Enable verbose debug logging (or JUSTFIXIT_DEBUG=true)\n  \
  -V, --version                  Print version and exit\n  \
  -h, --help                     Print this help text and exit";

/// Parsed CLI arguments.
#[derive(Debug)]
struct CliArgs {
  mode: CliMode,
  debug: bool,
  ipc: Option<PathBuf>,
}

#[derive(Debug, PartialEq)]
enum CliMode {
  /// Print usage help and exit 0 (`-h`, `--help`).
  Help,
  /// Print binary version and exit 0 (`-V`, `--version`).
  Version,
  /// Run the background daemon (default, no args, or --daemon).
  Daemon,
  /// Run the native MCP server over stdio (`--mcp-stdio`).
  McpStdio,
  /// Run as a Windows SCM-managed service (--service).
  /// On non-Windows, falls back to Daemon with a warning.
  Service,
  /// Run ONLY the signed-package-only privileged helper IPC server
  /// (`--helper-service`, used by macOS LaunchDaemon / Linux systemd / standalone).
  HelperService,
  /// Register the Windows `JustFixItAgent` service (`--install-service`).
  InstallService,
  /// Stop and remove the Windows `JustFixItAgent` service (`--uninstall-service`).
  UninstallService,
  /// Preview (`--dry-run`, works in all builds) or execute (`--features dev`)
  /// a single JFX package from a file and exit.
  FixFile {
    path: PathBuf,
    dry_run: bool,
    trusted_key: Option<String>,
  },
  /// Release-safe one-shot elevated execution of an Ed25519-signed JFX package.
  ExecuteSignedPackage {
    pkg_path: PathBuf,
    expected_content_hash: String,
    result_out: PathBuf,
    consent_grant_file: PathBuf,
    steps: Option<Vec<usize>>,
    /// Explicit `--backup-scope` override; `None` defers to the verified signed
    /// package's own `recommend_backup_scope` classification.
    backup_scope: Option<agent::snapshot::BackupScope>,
  },
}

/// Parse args from an explicit slice — the testable core.
///
/// `parse_args()` is a thin wrapper that passes `std::env::args().skip(1)`.
fn parse_args_from(args: &[String]) -> Result<CliArgs, String> {
  let mut fix_file: Option<PathBuf> = None;
  let mut trusted_key: Option<String> = None;
  let mut signed_pkg: Option<PathBuf> = None;
  let mut expected_content_hash: Option<String> = None;
  let mut result_out: Option<PathBuf> = None;
  let mut consent_grant_file: Option<PathBuf> = None;
  let mut steps_csv: Option<String> = None;
  let mut backup_scope_raw: Option<String> = None;
  let mut dry_run = false;
  let mut debug = false;
  let mut ipc: Option<PathBuf> = None;
  let mut explicit_mode: Option<CliMode> = None;
  let mut i = 0;

  while i < args.len() {
    match args[i].as_str() {
      "-h" | "--help" => {
        return Ok(CliArgs {
          mode: CliMode::Help,
          debug: false,
          ipc: None,
        });
      }
      "-V" | "--version" => {
        return Ok(CliArgs {
          mode: CliMode::Version,
          debug: false,
          ipc: None,
        });
      }
      "--daemon" => {
        explicit_mode = Some(CliMode::Daemon);
      }
      "--mcp-stdio" => {
        explicit_mode = Some(CliMode::McpStdio);
      }
      "--service" => {
        explicit_mode = Some(CliMode::Service);
      }
      "--helper-service" => {
        explicit_mode = Some(CliMode::HelperService);
      }
      "--install-service" => {
        explicit_mode = Some(CliMode::InstallService);
      }
      "--uninstall-service" => {
        explicit_mode = Some(CliMode::UninstallService);
      }
      "--fix-file" => {
        i += 1;
        if i >= args.len() {
          return Err("--fix-file requires a path argument".into());
        }
        fix_file = Some(PathBuf::from(&args[i]));
      }
      "--trusted-key" => {
        i += 1;
        if i >= args.len() {
          return Err("--trusted-key requires a 64-char hex key or file path".into());
        }
        trusted_key = Some(args[i].clone());
      }
      "--execute-signed-package" => {
        i += 1;
        if i >= args.len() {
          return Err("--execute-signed-package requires a path argument".into());
        }
        signed_pkg = Some(PathBuf::from(&args[i]));
      }
      "--expected-content-hash" => {
        i += 1;
        if i >= args.len() {
          return Err("--expected-content-hash requires a sha256:<hex> argument".into());
        }
        expected_content_hash = Some(args[i].clone());
      }
      "--result-out" => {
        i += 1;
        if i >= args.len() {
          return Err("--result-out requires a path argument".into());
        }
        result_out = Some(PathBuf::from(&args[i]));
      }
      "--consent-grant-file" => {
        i += 1;
        if i >= args.len() {
          return Err("--consent-grant-file requires a path argument".into());
        }
        consent_grant_file = Some(PathBuf::from(&args[i]));
      }
      "--steps" => {
        i += 1;
        if i >= args.len() {
          return Err("--steps requires a comma-separated 1-based step list".into());
        }
        steps_csv = Some(args[i].clone());
      }
      "--backup-scope" => {
        if backup_scope_raw.is_some() {
          return Err("--backup-scope may only be specified once".into());
        }
        i += 1;
        if i >= args.len() {
          return Err(
            "--backup-scope requires 'targeted_files', 'full_machine', or 'skip_malware_safe'"
              .into(),
          );
        }
        backup_scope_raw = Some(args[i].clone());
      }
      "--dry-run" => {
        dry_run = true;
      }
      "--debug" => {
        debug = true;
      }
      "--ipc" => {
        if i + 1 < args.len() && !args[i + 1].starts_with("--") {
          i += 1;
          ipc = Some(PathBuf::from(&args[i]));
        } else {
          let home = dirs::home_dir().ok_or_else(|| {
            "cannot determine home directory for default IPC socket path".to_string()
          })?;
          ipc = Some(home.join(".justfixit").join("agent.sock"));
        }
      }
      other => {
        return Err(format!("unknown argument: {}", other));
      }
    }
    i += 1;
  }

  let mode = resolve_cli_mode(
    signed_pkg,
    expected_content_hash,
    result_out,
    consent_grant_file,
    steps_csv.as_deref(),
    backup_scope_raw.as_deref(),
    fix_file,
    trusted_key,
    dry_run,
    explicit_mode,
    ipc.is_some(),
  )?;

  Ok(CliArgs { mode, debug, ipc })
}

#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
fn resolve_cli_mode(
  signed_pkg: Option<PathBuf>,
  expected_content_hash: Option<String>,
  result_out: Option<PathBuf>,
  consent_grant_file: Option<PathBuf>,
  steps_csv: Option<&str>,
  backup_scope_raw: Option<&str>,
  fix_file: Option<PathBuf>,
  trusted_key: Option<String>,
  dry_run: bool,
  explicit_mode: Option<CliMode>,
  has_ipc: bool,
) -> Result<CliMode, String> {
  match (signed_pkg, expected_content_hash, result_out, consent_grant_file) {
    (Some(pkg_path), Some(expected_hash), Some(out_path), Some(grant_path)) => {
      if fix_file.is_some()
        || trusted_key.is_some()
        || dry_run
        || explicit_mode.is_some()
        || has_ipc
      {
        return Err(
          "--execute-signed-package cannot be combined with --fix-file, --trusted-key, --dry-run, --daemon, --mcp-stdio, --service, --helper-service, or --ipc"
            .into(),
        );
      }
      let steps = match steps_csv {
        Some(raw) => {
          Some(justfixit_agent::fix::privilege::PrivilegeEscalation::parse_steps_csv(raw)?)
        }
        None => None,
      };
      let backup_scope = match backup_scope_raw {
        Some(raw) => Some(agent::snapshot::BackupScope::parse_strict(raw)?),
        None => None,
      };
      Ok(CliMode::ExecuteSignedPackage {
        pkg_path,
        expected_content_hash: expected_hash,
        result_out: out_path,
        consent_grant_file: grant_path,
        steps,
        backup_scope,
      })
    }
    (None, None, None, None) => {
      if steps_csv.is_some() {
        return Err("--steps requires --execute-signed-package".into());
      }
      if backup_scope_raw.is_some() {
        return Err("--backup-scope requires --execute-signed-package".into());
      }
      match fix_file {
        Some(path) => {
          if let Some(ref mode) = explicit_mode
            && *mode != CliMode::Daemon
          {
            return Err(
              "--fix-file cannot be combined with --mcp-stdio, --service, --helper-service, --install-service, or --uninstall-service"
                .into(),
            );
          }
          if dry_run && has_ipc {
            return Err("--fix-file --dry-run cannot be combined with --ipc".into());
          }
          if trusted_key.is_some() && !dry_run {
            return Err("--trusted-key requires --fix-file with --dry-run".into());
          }
          #[cfg(not(any(debug_assertions, test, feature = "dev")))]
          if !dry_run {
            return Err(
              "--fix-file without --dry-run is disabled in release builds (pass --dry-run to preview, or use --execute-signed-package)"
                .into(),
            );
          }
          Ok(CliMode::FixFile {
            path,
            dry_run,
            trusted_key,
          })
        }
        None => {
          if dry_run {
            return Err("--dry-run requires --fix-file".into());
          }
          if trusted_key.is_some() {
            return Err("--trusted-key requires --fix-file".into());
          }
          let resolved = explicit_mode.unwrap_or(CliMode::Daemon);
          if resolved == CliMode::McpStdio && has_ipc {
            return Err("--mcp-stdio cannot be combined with --ipc".into());
          }
          Ok(resolved)
        }
      }
    }
    _ => Err(
      "--execute-signed-package, --expected-content-hash, --result-out, and --consent-grant-file must be supplied together"
        .into(),
    ),
  }
}

fn parse_args() -> Result<CliArgs, String> {
  let args: Vec<String> = std::env::args().skip(1).collect();
  parse_args_from(&args)
}

#[tokio::main]
async fn main() -> ExitCode {
  let cli = match parse_args() {
    Ok(a) => a,
    Err(e) => {
      eprintln!("error: {}", e);
      eprintln!("{USAGE_TEXT}");
      return ExitCode::from(2);
    }
  };

  // Pure informational / stdout-protocol / privileged modes: bypass user-home
  // file logging so `--help`/`--version`/`--fix-file --dry-run`/`--mcp-stdio`
  // and elevated root/admin processes never create `~/.justfixit/logs` or
  // corrupt stdout JSON-RPC frames. Log to stderr only where applicable.
  match cli.mode {
    CliMode::Help => {
      println!("{USAGE_TEXT}");
      return ExitCode::SUCCESS;
    }
    CliMode::Version => {
      println!("justfixit-agent {}", env!("CARGO_PKG_VERSION"));
      return ExitCode::SUCCESS;
    }
    CliMode::McpStdio => {
      let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init();
      return run_mcp_stdio_mode().await;
    }
    CliMode::FixFile {
      ref path,
      dry_run: true,
      ref trusted_key,
    } => {
      let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init();
      return run_fix_file_dry_run(path, trusted_key.as_deref());
    }
    CliMode::ExecuteSignedPackage {
      ref pkg_path,
      ref expected_content_hash,
      ref result_out,
      ref consent_grant_file,
      ref steps,
      backup_scope,
    } => {
      let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init();
      return run_execute_signed_package(
        pkg_path,
        expected_content_hash,
        result_out,
        consent_grant_file,
        steps.as_deref(),
        backup_scope,
      )
      .await;
    }
    CliMode::HelperService => {
      let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init();
      return run_helper_service_mode().await;
    }
    CliMode::InstallService => {
      let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init();
      return run_install_service_mode();
    }
    CliMode::UninstallService => {
      let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init();
      return run_uninstall_service_mode();
    }
    _ => {}
  }

  // Initialize Sentry before logging so the tracing layer can forward errors.
  // The guard must be held for the lifetime of the program.
  let _sentry_guard = init_sentry();

  // Resolve debug mode: CLI flag OR environment variable
  let debug = cli.debug || logging::debug_from_env();

  // Initialize the logging subsystem before anything else
  let log_config = LogConfig {
    debug,
    log_dir: None,
    retention_days: 7,
  };

  let _otel_guard = match logging::init_logging(&log_config) {
    Ok(guard) => guard,
    Err(e) => {
      eprintln!("fatal: failed to initialize logging: {}", e);
      return ExitCode::FAILURE;
    }
  };

  // Initialize OTel metrics (no-op when OTEL_EXPORTER_OTLP_ENDPOINT is absent)
  if let Some(m) = logging::init_agent_metrics() {
    logging::set_global_metrics(m);
  }

  if debug {
    info!("debug logging enabled (verbose mode)");
  }

  // Load any verified Phase 3 rotated JFX trust anchor written by the desktop
  // shell before starting IPC handlers or daemon loops.
  if let Some(home) = dirs::home_dir() {
    agent::init_trust_key_rotation(&home.join(".justfixit"));
  }

  // ADR-018 Phase 2 (`P1-7`): run the startup A/B crash-loop watchdog
  // synchronously BEFORE binding the IPC server so no early IPC call can read
  // or cache a crash-looping poison generation prior to LKG rollback.
  if matches!(cli.mode, CliMode::Daemon | CliMode::Service) {
    let _ = agent::initialize_startup_watchdog();
  }

  // Start IPC server if requested.
  // In Windows SCM `--service` mode, `platform::windows::service::run_service`
  // owns its own Tokio runtime and IPC server lifecycle so we do not double-bind
  // the named pipe before `service_dispatcher::start`.
  let spawn_outer_ipc = !(cfg!(windows) && cli.mode == CliMode::Service);
  let (_ipc_shutdown_tx, ipc_handle) = if spawn_outer_ipc && let Some(ref socket_path) = cli.ipc {
    if let Some(parent) = socket_path.parent().filter(|p| !p.as_os_str().is_empty()) {
      if let Err(e) = justfixit_agent::comms::ipc_server::ensure_private_dir(parent) {
        error!(error = %e, path = %parent.display(), "failed to create private IPC socket directory");
        return ExitCode::FAILURE;
      }
    }

    let (tx, rx) = tokio::sync::watch::channel(false);
    let path = socket_path.clone();
    let handle = tokio::spawn(async move {
      if let Err(e) = justfixit_agent::comms::ipc_server::run(path, rx).await {
        error!(error = %e, "IPC server error");
      }
    });
    info!(path = %socket_path.display(), "IPC server started");
    (Some(tx), Some(handle))
  } else {
    (None, None)
  };

  let exit_code = match cli.mode {
    CliMode::Help | CliMode::Version => ExitCode::SUCCESS,
    CliMode::Daemon => run_daemon().await,
    CliMode::McpStdio => run_mcp_stdio_mode().await,
    CliMode::Service => run_service_mode().await,
    CliMode::HelperService => run_helper_service_mode().await,
    CliMode::InstallService => run_install_service_mode(),
    CliMode::UninstallService => run_uninstall_service_mode(),
    CliMode::FixFile {
      path,
      dry_run: true,
      trusted_key,
    } => run_fix_file_dry_run(&path, trusted_key.as_deref()),
    CliMode::FixFile {
      path,
      dry_run: false,
      trusted_key: _,
    } => run_fix_file(&path, false).await,
    CliMode::ExecuteSignedPackage {
      pkg_path,
      expected_content_hash,
      result_out,
      consent_grant_file,
      steps,
      backup_scope,
    } => {
      run_execute_signed_package(
        &pkg_path,
        &expected_content_hash,
        &result_out,
        &consent_grant_file,
        steps.as_deref(),
        backup_scope,
      )
      .await
    }
  };

  // Signal IPC shutdown
  if let Some(tx) = _ipc_shutdown_tx {
    let _ = tx.send(true);
  }
  if let Some(handle) = ipc_handle {
    let _ = handle.await;
  }

  exit_code
}

/// Run the full background daemon with health monitoring and model management.
async fn run_daemon() -> ExitCode {
  info!(
    version = env!("CARGO_PKG_VERSION"),
    "justfixit-agent starting"
  );

  // Spawn log upload loop if configured
  let log_dir = dirs::home_dir()
    .unwrap_or_default()
    .join(".justfixit")
    .join("logs");
  if let Some(upload_config) = logging::uploader::LogUploadConfig::from_env(log_dir) {
    tokio::spawn(logging::uploader::run_upload_loop(upload_config));
  }

  match agent::run().await {
    Ok(()) => {
      info!("justfixit-agent shut down cleanly");
      ExitCode::SUCCESS
    }
    Err(e) => {
      error!(error = %e, "justfixit-agent exited with error");
      ExitCode::FAILURE
    }
  }
}

/// Dispatch to the Windows SCM-managed service entrypoint.
///
/// On Windows, hands control to `run_as_service()` which registers with the
/// Service Control Manager.  On other platforms, `--service` is meaningless
/// (the launchd plist only passes `--daemon`), so we warn and fall through to
/// the normal daemon path so a misconfigured plist cannot brick the binary.
// async is only exercised by the non-Windows daemon fallback arm.
#[cfg_attr(windows, allow(clippy::unused_async))]
async fn run_service_mode() -> ExitCode {
  #[cfg(windows)]
  {
    use justfixit_agent::platform::windows::service::run_as_service;
    match run_as_service() {
      Ok(()) => ExitCode::SUCCESS,
      Err(e) => {
        error!(error = %e, "Windows service dispatcher failed");
        ExitCode::FAILURE
      }
    }
  }
  #[cfg(not(windows))]
  {
    tracing::warn!("--service is Windows-only; running as daemon instead");
    run_daemon().await
  }
}

/// Run the native MCP server over stdio (`--mcp-stdio`).
///
/// Logs strictly to stderr so stdout carries only MCP JSON-RPC frames.
/// Fails closed when `JUSTFIXIT_API_URL` is unset or `JUSTFIXIT_LOCAL_ONLY=1`
/// (enforced inside `McpState::from_env`).
async fn run_mcp_stdio_mode() -> ExitCode {
  let state = justfixit_agent::mcp::server::McpState::from_env();
  match justfixit_agent::mcp::server::start_stdio(state).await {
    Ok(()) => ExitCode::SUCCESS,
    Err(e) => {
      error!(error = %e, "MCP stdio server exited with error");
      eprintln!("error: {e}");
      ExitCode::FAILURE
    }
  }
}

/// Read-only dry-run preview of a local JFX package file (`--fix-file <path> --dry-run`).
///
/// Works on standard debug and release builds without mutating the system.
fn run_fix_file_dry_run(path: &std::path::Path, trusted_key: Option<&str>) -> ExitCode {
  info!(
    path = %path.display(),
    has_trusted_key = trusted_key.is_some(),
    "previewing JFX package (dry-run)"
  );

  let report = match agent::dry_run_fix_file(path, trusted_key) {
    Ok(report) => report,
    Err(e) => {
      error!(error = %e, "dry-run failed");
      eprintln!("error: {e}");
      return ExitCode::FAILURE;
    }
  };

  match serde_json::to_string_pretty(&report) {
    Ok(json) => println!("{json}"),
    Err(e) => {
      error!(error = %e, "failed to serialize dry-run report");
      return ExitCode::FAILURE;
    }
  }

  if !report.signature_verified {
    eprintln!(
      "warning: package signature NOT verified ({}); this preview is for an untrusted package and is reported as valid: false",
      report
        .signature_error
        .as_deref()
        .unwrap_or("no trusted key matched")
    );
  }

  if report.valid {
    ExitCode::SUCCESS
  } else {
    ExitCode::FAILURE
  }
}

/// Environment variable that must be exactly `1` before `--fix-file` without
/// `--dry-run` may execute a package with an ephemeral dev keypair.
#[cfg(any(debug_assertions, test, feature = "dev"))]
const DEV_ALLOW_UNSIGNED_EXECUTE_ENV: &str = "JUSTFIXIT_DEV_ALLOW_UNSIGNED_EXECUTE";

/// Phrase the operator must type on an interactive terminal to confirm.
#[cfg(any(debug_assertions, test, feature = "dev"))]
const DEV_UNSIGNED_EXECUTE_CONFIRMATION: &str = "execute unsigned";

/// Runtime opt-in for the developer-only unsigned execution path.
///
/// The `dev` cargo feature alone is not enough: Cargo unifies it into the
/// binary whenever a test target of this crate is built. Execution therefore
/// also requires `JUSTFIXIT_DEV_ALLOW_UNSIGNED_EXECUTE=1` and a typed
/// confirmation on an interactive terminal. Fails closed otherwise.
#[cfg(any(debug_assertions, test, feature = "dev"))]
fn confirm_dev_unsigned_execute(
  env_value: Option<&str>,
  stdin_is_terminal: bool,
  path: &std::path::Path,
  input: &mut dyn std::io::BufRead,
  prompt: &mut dyn std::io::Write,
) -> Result<(), String> {
  if env_value != Some("1") {
    return Err(format!(
      "--fix-file without --dry-run executes the package for real with a throw-away signing key and no consent or kill-switch checks; refusing because {DEV_ALLOW_UNSIGNED_EXECUTE_ENV}=1 is not set (pass --dry-run to preview safely)"
    ));
  }
  if !stdin_is_terminal {
    return Err(
      "--fix-file without --dry-run requires an interactive terminal to confirm; refusing (pass --dry-run to preview safely)"
        .into(),
    );
  }
  let _ = write!(
    prompt,
    "WARNING: this will EXECUTE {} on this machine, re-signed with a throw-away key, with no consent or kill-switch checks.\nType '{DEV_UNSIGNED_EXECUTE_CONFIRMATION}' to continue: ",
    path.display()
  );
  let _ = prompt.flush();
  let mut answer = String::new();
  if input.read_line(&mut answer).is_err() || answer.trim() != DEV_UNSIGNED_EXECUTE_CONFIRMATION {
    return Err("confirmation not given; nothing was executed".into());
  }
  Ok(())
}

/// Load and execute a single JFX package, then exit.
///
/// Uses an ephemeral dev keypair for signature verification. The package is
/// re-signed in memory with the ephemeral key so the full executor pipeline
/// runs end-to-end, including real Ed25519 verification.
#[cfg(any(debug_assertions, test, feature = "dev"))]
async fn run_fix_file(path: &std::path::Path, dry_run: bool) -> ExitCode {
  if !dry_run {
    use std::io::IsTerminal;
    let env_value = std::env::var(DEV_ALLOW_UNSIGNED_EXECUTE_ENV).ok();
    let stdin = std::io::stdin();
    let confirmed = confirm_dev_unsigned_execute(
      env_value.as_deref(),
      stdin.is_terminal(),
      path,
      &mut stdin.lock(),
      &mut std::io::stderr(),
    );
    if let Err(reason) = confirmed {
      error!(reason = %reason, "refusing --fix-file without --dry-run");
      eprintln!("error: {reason}");
      return ExitCode::FAILURE;
    }
  }

  tracing::warn!("using ephemeral dev keypair — real signature verification is not configured");

  info!(
      path = %path.display(),
      dry_run,
      "loading JFX package"
  );

  let outcome = match agent::execute_fix_from_file_dev(path, dry_run).await {
    Ok(outcome) => outcome,
    Err(e) => {
      error!(error = %e, "fix execution failed");
      eprintln!("error: {}", e);
      return ExitCode::FAILURE;
    }
  };

  // Print the outcome as pretty JSON to stdout
  match serde_json::to_string_pretty(&outcome) {
    Ok(json) => println!("{}", json),
    Err(e) => {
      error!(error = %e, "failed to serialize outcome");
      return ExitCode::FAILURE;
    }
  }

  if outcome.status == justfixit_agent::ExecutionStatus::Success {
    ExitCode::SUCCESS
  } else {
    ExitCode::FAILURE
  }
}

#[cfg(not(any(debug_assertions, test, feature = "dev")))]
#[allow(clippy::unused_async)]
async fn run_fix_file(_path: &std::path::Path, _dry_run: bool) -> ExitCode {
  error!("--fix-file is disabled in release builds");
  eprintln!("error: --fix-file is disabled in release builds");
  ExitCode::FAILURE
}

/// Phase 1B standalone privileged helper service (`--helper-service`).
/// Serves ONLY Ed25519-signed JFX execution and helper-owned rollback handles.
async fn run_helper_service_mode() -> ExitCode {
  let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
  let sig_tx = shutdown_tx.clone();
  let signal_task = tokio::spawn(async move {
    #[cfg(unix)]
    {
      match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(mut sigterm) => {
          tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
          }
        }
        Err(_) => {
          let _ = tokio::signal::ctrl_c().await;
        }
      }
    }
    #[cfg(not(unix))]
    {
      let _ = tokio::signal::ctrl_c().await;
    }
    let _ = sig_tx.send(true);
  });

  let res = agent::helper_ipc::run_system_helper_server(shutdown_rx).await;
  signal_task.abort();
  match res {
    Ok(()) => ExitCode::SUCCESS,
    Err(e) => {
      error!(error = %e, "privileged helper service exited with error");
      eprintln!("error: {e}");
      ExitCode::FAILURE
    }
  }
}

fn run_install_service_mode() -> ExitCode {
  #[cfg(windows)]
  {
    match justfixit_agent::platform::windows::service::install_service() {
      Ok(()) => ExitCode::SUCCESS,
      Err(e) => {
        error!(error = %e, "failed to install Windows service");
        eprintln!("error: {e}");
        ExitCode::FAILURE
      }
    }
  }
  #[cfg(not(windows))]
  {
    eprintln!(
      "error: --install-service is Windows-only; use launchd-install.sh / LaunchDaemon on macOS"
    );
    ExitCode::from(2)
  }
}

fn run_uninstall_service_mode() -> ExitCode {
  #[cfg(windows)]
  {
    match justfixit_agent::platform::windows::service::uninstall_service() {
      Ok(()) => ExitCode::SUCCESS,
      Err(e) => {
        error!(error = %e, "failed to uninstall Windows service");
        eprintln!("error: {e}");
        ExitCode::FAILURE
      }
    }
  }
  #[cfg(not(windows))]
  {
    eprintln!("error: --uninstall-service is Windows-only");
    ExitCode::from(2)
  }
}

/// Release-safe one-shot elevated entrypoint (`--execute-signed-package`).
/// Re-verifies Ed25519 signature, expected content_hash, split-privilege safety,
/// and kill switch inside the elevated process.
async fn run_execute_signed_package(
  pkg_path: &std::path::Path,
  expected_content_hash: &str,
  result_out: &std::path::Path,
  consent_grant_file: &std::path::Path,
  steps: Option<&[usize]>,
  backup_scope: Option<agent::snapshot::BackupScope>,
) -> ExitCode {
  match agent::elevated_runner::execute_signed_package_file_with_steps_and_scope(
    pkg_path,
    expected_content_hash,
    result_out,
    consent_grant_file,
    steps,
    backup_scope,
  )
  .await
  {
    Ok(outcome) => {
      if outcome.status == justfixit_agent::ExecutionStatus::Success {
        ExitCode::SUCCESS
      } else {
        ExitCode::FAILURE
      }
    }
    Err(e) => {
      error!(error = %e, "one-shot elevated signed-package execution failed");
      eprintln!("error: {e}");
      ExitCode::FAILURE
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn sv(s: &str) -> String {
    s.to_owned()
  }

  #[test]
  fn daemon_flag_yields_daemon_mode() {
    let args = vec![sv("--daemon")];
    let cli = parse_args_from(&args).expect("parse failed");
    assert_eq!(cli.mode, CliMode::Daemon);
  }

  #[test]
  fn service_flag_yields_service_mode() {
    let args = vec![sv("--service")];
    let cli = parse_args_from(&args).expect("parse failed");
    assert_eq!(cli.mode, CliMode::Service);
  }

  #[test]
  fn no_args_yields_daemon_mode() {
    let args: Vec<String> = vec![];
    let cli = parse_args_from(&args).expect("parse failed");
    assert_eq!(cli.mode, CliMode::Daemon);
  }

  #[test]
  fn unknown_flag_returns_error() {
    let args = vec![sv("--bogus")];
    let err = parse_args_from(&args).expect_err("expected error for unknown flag");
    assert!(err.contains("unknown argument: --bogus"), "got: {err}");
  }

  #[test]
  fn dry_run_without_fix_file_returns_error() {
    let args = vec![sv("--dry-run")];
    let err = parse_args_from(&args).expect_err("expected error for --dry-run without --fix-file");
    assert!(err.contains("--dry-run requires --fix-file"), "got: {err}");
  }

  #[test]
  fn fix_file_takes_precedence_over_daemon() {
    let args = vec![sv("--daemon"), sv("--fix-file"), sv("/tmp/test.jfx")];
    let cli = parse_args_from(&args).expect("parse failed");
    assert!(matches!(cli.mode, CliMode::FixFile { .. }));
  }

  #[test]
  fn execute_signed_package_parses_pair_and_rejects_partial_or_conflicting_flags() {
    let valid_hash = format!("sha256:{}", "a".repeat(64));
    let ok = parse_args_from(&[
      sv("--execute-signed-package"),
      sv("/tmp/run/package.jfx"),
      sv("--expected-content-hash"),
      valid_hash.clone(),
      sv("--result-out"),
      sv("/tmp/run/result.json"),
      sv("--consent-grant-file"),
      sv("/tmp/run/consent-grant.json"),
    ])
    .expect("valid signed-package quadruple");
    assert_eq!(
      ok.mode,
      CliMode::ExecuteSignedPackage {
        pkg_path: PathBuf::from("/tmp/run/package.jfx"),
        expected_content_hash: valid_hash.clone(),
        result_out: PathBuf::from("/tmp/run/result.json"),
        consent_grant_file: PathBuf::from("/tmp/run/consent-grant.json"),
        steps: None,
        backup_scope: None,
      }
    );

    let ok_steps = parse_args_from(&[
      sv("--execute-signed-package"),
      sv("/tmp/run/package.jfx"),
      sv("--expected-content-hash"),
      valid_hash.clone(),
      sv("--result-out"),
      sv("/tmp/run/result.json"),
      sv("--consent-grant-file"),
      sv("/tmp/run/consent-grant.json"),
      sv("--steps"),
      sv("2,3,5"),
    ])
    .expect("valid signed-package with --steps");
    assert_eq!(
      ok_steps.mode,
      CliMode::ExecuteSignedPackage {
        pkg_path: PathBuf::from("/tmp/run/package.jfx"),
        expected_content_hash: valid_hash.clone(),
        result_out: PathBuf::from("/tmp/run/result.json"),
        consent_grant_file: PathBuf::from("/tmp/run/consent-grant.json"),
        steps: Some(vec![2, 3, 5]),
        backup_scope: None,
      }
    );

    let ok_scope = parse_args_from(&[
      sv("--execute-signed-package"),
      sv("/tmp/run/package.jfx"),
      sv("--expected-content-hash"),
      valid_hash.clone(),
      sv("--result-out"),
      sv("/tmp/run/result.json"),
      sv("--consent-grant-file"),
      sv("/tmp/run/consent-grant.json"),
      sv("--backup-scope"),
      sv("skip_malware_safe"),
    ])
    .expect("valid signed-package with --backup-scope");
    assert_eq!(
      ok_scope.mode,
      CliMode::ExecuteSignedPackage {
        pkg_path: PathBuf::from("/tmp/run/package.jfx"),
        expected_content_hash: valid_hash.clone(),
        result_out: PathBuf::from("/tmp/run/result.json"),
        consent_grant_file: PathBuf::from("/tmp/run/consent-grant.json"),
        steps: None,
        backup_scope: Some(agent::snapshot::BackupScope::SkipMalwareSafe),
      }
    );

    // Missing --consent-grant-file must be rejected fail-closed.
    assert!(
      parse_args_from(&[
        sv("--execute-signed-package"),
        sv("/tmp/run/package.jfx"),
        sv("--expected-content-hash"),
        valid_hash.clone(),
        sv("--result-out"),
        sv("/tmp/run/result.json"),
      ])
      .is_err()
    );

    assert!(
      parse_args_from(&[
        sv("--execute-signed-package"),
        sv("/tmp/run/package.jfx"),
        sv("--expected-content-hash"),
        valid_hash.clone(),
        sv("--result-out"),
        sv("/tmp/run/result.json"),
        sv("--consent-grant-file"),
        sv("/tmp/run/consent-grant.json"),
        sv("--backup-scope"),
        sv("bogus_scope"),
      ])
      .is_err()
    );
    assert!(parse_args_from(&[sv("--backup-scope"), sv("targeted_files")]).is_err());
    assert!(
      parse_args_from(&[
        sv("--execute-signed-package"),
        sv("/tmp/run/package.jfx"),
        sv("--expected-content-hash"),
        valid_hash.clone(),
        sv("--result-out"),
        sv("/tmp/run/result.json"),
        sv("--consent-grant-file"),
        sv("/tmp/run/consent-grant.json"),
        sv("--backup-scope"),
        sv("bogus"),
        sv("--backup-scope"),
        sv("full_machine"),
      ])
      .is_err()
    );

    assert_eq!(
      parse_args_from(&[sv("--helper-service")])
        .expect("--helper-service should parse")
        .mode,
      CliMode::HelperService
    );
    assert_eq!(
      parse_args_from(&[sv("--install-service")])
        .expect("--install-service should parse")
        .mode,
      CliMode::InstallService
    );
    assert_eq!(
      parse_args_from(&[sv("--uninstall-service")])
        .expect("--uninstall-service should parse")
        .mode,
      CliMode::UninstallService
    );
    assert!(parse_args_from(&[sv("--steps"), sv("1,2")]).is_err());

    assert!(parse_args_from(&[sv("--execute-signed-package"), sv("/tmp/a.jfx")]).is_err());
    assert!(
      parse_args_from(&[
        sv("--execute-signed-package"),
        sv("/tmp/a.jfx"),
        sv("--result-out"),
        sv("/tmp/out.json"),
      ])
      .is_err()
    );
    assert!(parse_args_from(&[sv("--result-out"), sv("/tmp/out.json")]).is_err());
    assert!(
      parse_args_from(&[
        sv("--execute-signed-package"),
        sv("/tmp/a.jfx"),
        sv("--expected-content-hash"),
        valid_hash.clone(),
        sv("--result-out"),
        sv("/tmp/out.json"),
        sv("--consent-grant-file"),
        sv("/tmp/grant.json"),
        sv("--daemon"),
      ])
      .is_err()
    );
    assert!(
      parse_args_from(&[
        sv("--execute-signed-package"),
        sv("/tmp/a.jfx"),
        sv("--expected-content-hash"),
        valid_hash,
        sv("--result-out"),
        sv("/tmp/out.json"),
        sv("--dry-run"),
      ])
      .is_err()
    );
  }

  #[test]
  fn help_and_version_flags_yield_expected_modes() {
    assert_eq!(
      parse_args_from(&[sv("--help")]).expect("--help").mode,
      CliMode::Help
    );
    assert_eq!(
      parse_args_from(&[sv("-h")]).expect("-h").mode,
      CliMode::Help
    );
    assert_eq!(
      parse_args_from(&[sv("--version")]).expect("--version").mode,
      CliMode::Version
    );
    assert_eq!(
      parse_args_from(&[sv("-V")]).expect("-V").mode,
      CliMode::Version
    );
  }

  #[test]
  fn mcp_stdio_flag_parses_and_rejects_conflicting_flags() {
    assert_eq!(
      parse_args_from(&[sv("--mcp-stdio")])
        .expect("--mcp-stdio")
        .mode,
      CliMode::McpStdio
    );
    assert!(
      parse_args_from(&[sv("--mcp-stdio"), sv("--ipc"), sv("/tmp/a.sock")]).is_err(),
      "--mcp-stdio must reject --ipc"
    );
    assert!(
      parse_args_from(&[sv("--mcp-stdio"), sv("--fix-file"), sv("/tmp/a.json")]).is_err(),
      "--mcp-stdio must reject --fix-file"
    );
  }

  #[test]
  fn fix_file_dry_run_and_trusted_key_parse_cleanly() {
    let cli = parse_args_from(&[
      sv("--fix-file"),
      sv("/tmp/pkg.json"),
      sv("--dry-run"),
      sv("--trusted-key"),
      sv("/tmp/dev.hex"),
    ])
    .expect("valid --fix-file --dry-run --trusted-key");
    assert_eq!(
      cli.mode,
      CliMode::FixFile {
        path: PathBuf::from("/tmp/pkg.json"),
        dry_run: true,
        trusted_key: Some("/tmp/dev.hex".into()),
      }
    );
    assert!(
      parse_args_from(&[sv("--trusted-key"), sv("/tmp/dev.hex")]).is_err(),
      "--trusted-key without --fix-file must fail"
    );
    let err = parse_args_from(&[
      sv("--fix-file"),
      sv("/tmp/pkg.json"),
      sv("--trusted-key"),
      sv("/tmp/dev.hex"),
    ])
    .expect_err("--trusted-key without --dry-run must fail closed");
    assert!(
      err.contains("--trusted-key requires --fix-file with --dry-run"),
      "got: {err}"
    );
    for conflicting in [
      vec![
        sv("--fix-file"),
        sv("/tmp/pkg.json"),
        sv("--dry-run"),
        sv("--service"),
      ],
      vec![
        sv("--fix-file"),
        sv("/tmp/pkg.json"),
        sv("--dry-run"),
        sv("--helper-service"),
      ],
      vec![
        sv("--fix-file"),
        sv("/tmp/pkg.json"),
        sv("--dry-run"),
        sv("--ipc"),
        sv("/tmp/agent.sock"),
      ],
    ] {
      assert!(
        parse_args_from(&conflicting).is_err(),
        "expected conflict error for {conflicting:?}"
      );
    }
  }

  #[test]
  fn dev_unsigned_execute_refused_without_env_opt_in() {
    let path = std::path::Path::new("pkg.json");
    for env_value in [
      None,
      Some(""),
      Some("0"),
      Some("true"),
      Some("yes"),
      Some(" 1"),
    ] {
      let mut input = std::io::Cursor::new(b"execute unsigned\n".to_vec());
      let mut prompt = Vec::new();
      let err = confirm_dev_unsigned_execute(env_value, true, path, &mut input, &mut prompt)
        .expect_err("must refuse without the exact env opt-in");
      assert!(
        err.contains("JUSTFIXIT_DEV_ALLOW_UNSIGNED_EXECUTE=1"),
        "got: {err}"
      );
      assert!(prompt.is_empty(), "must not prompt before the env opt-in");
    }
  }

  #[test]
  fn dev_unsigned_execute_refused_without_terminal() {
    let path = std::path::Path::new("pkg.json");
    let mut input = std::io::Cursor::new(b"execute unsigned\n".to_vec());
    let mut prompt = Vec::new();
    let err = confirm_dev_unsigned_execute(Some("1"), false, path, &mut input, &mut prompt)
      .expect_err("piped stdin must not count as confirmation");
    assert!(err.contains("interactive terminal"), "got: {err}");
    assert!(prompt.is_empty());
  }

  #[test]
  fn dev_unsigned_execute_refused_without_typed_confirmation() {
    let path = std::path::Path::new("pkg.json");
    for answer in [
      "",
      "\n",
      "y\n",
      "yes\n",
      "EXECUTE UNSIGNED\n",
      "execute unsigned please\n",
    ] {
      let mut input = std::io::Cursor::new(answer.as_bytes().to_vec());
      let mut prompt = Vec::new();
      let err = confirm_dev_unsigned_execute(Some("1"), true, path, &mut input, &mut prompt)
        .expect_err("must refuse without the exact phrase");
      assert!(err.contains("nothing was executed"), "got: {err}");
      assert!(String::from_utf8_lossy(&prompt).contains("pkg.json"));
    }
  }

  #[test]
  fn dev_unsigned_execute_allowed_with_env_terminal_and_phrase() {
    let path = std::path::Path::new("pkg.json");
    let mut input = std::io::Cursor::new(b"execute unsigned\n".to_vec());
    let mut prompt = Vec::new();
    confirm_dev_unsigned_execute(Some("1"), true, path, &mut input, &mut prompt)
      .expect("all three conditions met");
  }
}
