#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
// Desktop crate — suppress pedantic lints until stabilized
#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_sign_loss)]
#![allow(clippy::cast_precision_loss)]
#![allow(clippy::items_after_statements)]
#![allow(clippy::map_unwrap_or)]
#![allow(clippy::missing_const_for_fn)]
#![allow(clippy::print_stderr)]
#![allow(clippy::print_stdout)]
#![allow(clippy::single_match_else)]
#![allow(clippy::uninlined_format_args)]
#![allow(clippy::unused_self)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::redundant_closure)]
#![allow(clippy::significant_drop_tightening)]
#![allow(clippy::struct_excessive_bools)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::disallowed_types)]
#![allow(dead_code)]
#![allow(unreachable_pub)]
#![allow(unused_variables)]
#![allow(unused_imports)]

mod auth;
mod billing;
mod bootstrap;
mod catalog;
mod commands;
mod consent;
mod ipc;
mod liveness;
mod logging;
mod manifest;
mod menu;
mod outcome;
mod permissions;
mod platform;
mod process;
mod remote_config;
mod settings;
mod telemetry;
mod tray;
mod updater;
mod webview_guard;

use std::sync::Arc;

use commands::{AgentState, BootstrapState};
use ipc::AgentIpc;
use process::AgentProcess;
use tokio::sync::Mutex;

/// Initialize Sentry error reporting from the `SENTRY_DSN` env var.
/// Returns a guard that must be held for the lifetime of the program —
/// dropping it flushes pending events. Mirrors `justfixit-agent`'s
/// `init_sentry()`. Returns `None` (Sentry disabled, harmless no-op client)
/// when no DSN is configured.
///
/// Resolution order: `SENTRY_DSN` env var (dev/CI override) → a DSN
/// compiled into the binary at build time via `JUSTFIXIT_SENTRY_DSN`
/// (`option_env!` reads whatever was set in the shell that ran `cargo
/// build`/`build-desktop.sh`) → disabled. Before this, `SENTRY_DSN` was
/// the ONLY path, and nothing in the actual build/CI/release pipeline
/// ever set it — every real shipped build had Sentry silently doing
/// nothing, including all the OAuth/crash-path logging work landed
/// earlier this session. A DSN is safe to compile into a distributed
/// binary (Sentry's own documented position: DSNs are write-only, not
/// secrets — https://docs.sentry.io/concepts/key-terms/dsn-explainer/);
/// the env var still lets a real DSN be swapped in without a rebuild.
fn resolve_sentry_dsn() -> Option<String> {
  std::env::var("SENTRY_DSN")
    .ok()
    .or_else(|| option_env!("JUSTFIXIT_SENTRY_DSN").map(str::to_string))
    .filter(|dsn| !dsn.is_empty())
}

fn init_sentry() -> Option<sentry::ClientInitGuard> {
  if !telemetry::enabled() {
    return None;
  }
  let dsn = resolve_sentry_dsn()?;
  Some(sentry::init((
    dsn,
    sentry::ClientOptions {
      release: Some(format!("justfixit-desktop@{}", env!("CARGO_PKG_VERSION")).into()),
      environment: std::env::var("JUSTFIXIT_ENV")
        .ok()
        .map(std::borrow::Cow::Owned),
      // Errors only: performance tracing at 1.0 spent quota on every IPC call.
      traces_sample_rate: 0.0,
      // One session per app run = a "launch check-in". Release health then
      // shows how many 0.1.3 launches happened and how many crashed, which
      // is how a build that silently reports nothing (0.1.2) gets noticed.
      auto_session_tracking: true,
      session_mode: sentry::SessionMode::Application,
      send_default_pii: false,
      ..Default::default()
    },
  )))
}

/// One place for a menu action's answer.
///
/// A modal, not a notification: notification permission can be denied, and an
/// action someone explicitly asked for must not be able to complete invisibly —
/// that silence is the whole reason these menu items did not exist before.
/// Login-item plugin named "JustFixIt" on every OS (see call site).
fn autostart_plugin<R: tauri::Runtime>() -> tauri::plugin::TauriPlugin<R> {
  let builder = tauri_plugin_autostart::Builder::new().app_name("JustFixIt");
  #[cfg(target_os = "macos")]
  let builder = builder.macos_launcher(tauri_plugin_autostart::MacosLauncher::LaunchAgent);
  builder.build()
}

fn show_result(app: &tauri::AppHandle, title: &str, message: &str) {
  use tauri_plugin_dialog::DialogExt;
  app.dialog().message(message).title(title).show(|_| {});
}

#[allow(clippy::too_many_lines)] // linear app wiring; splitting it hides the startup order
fn main() {
  // WebKitGTK only (Linux): its GPU compositing path is a known source of
  // blank windows. Set before any thread exists. A no-op on macOS/Windows,
  // whose defenses are in webview_guard.rs and App.svelte.
  #[cfg(target_os = "linux")]
  if std::env::var_os("WEBKIT_DISABLE_COMPOSITING_MODE").is_none() {
    std::env::set_var("WEBKIT_DISABLE_COMPOSITING_MODE", "1");
  }

  // Must be held for the program's lifetime — dropping flushes+disables Sentry.
  let _sentry_guard = init_sentry();

  // Previously just `env_logger::init()`, which meant every log::info!/warn!/
  // error! call (auth, bootstrap, etc.) was a silent no-op with no Sentry
  // guard held anywhere — regular error-path logs never left this machine
  // even when a DSN was configured (only the manual panic hook below did).
  // SentryLogger wraps the logging::build_base_logger() destination and
  // also forwards records to the active Sentry hub (breadcrumbs below
  // ERROR, events at ERROR+) whenever init_sentry() actually started a
  // client.
  //
  // build_base_logger() always writes to ~/.justfixit/logs/desktop-*.log
  // (tee'd to stderr) at INFO by default — RUST_LOG=off-when-unset would
  // silently re-create the exact no-op this was meant to fix, since
  // log::set_max_level(Off) gates the `log` crate globally and a real user
  // double-clicking the app from /Applications has no attached stderr
  // anyway. JUSTFIXIT_DEBUG=1 bumps to DEBUG; RUST_LOG still overrides both.
  let base_logger = logging::build_base_logger();
  let level = base_logger.filter();
  log::set_boxed_logger(Box::new(
    sentry::integrations::log::SentryLogger::with_dest(base_logger),
  ))
  .expect("logger must only be set once");
  log::set_max_level(level);

  // Crash reporting: panics are forwarded to the agent via IPC (agent has
  // Sentry too) AND now also captured directly by this process's own Sentry
  // client via the "panic" feature's default hook (installed by sentry::init
  // above) — belt-and-suspenders, since the IPC forward depends on the agent
  // being reachable at crash time.
  let default_hook = std::panic::take_hook();
  std::panic::set_hook(Box::new(move |info| {
    let msg = info.to_string();
    log::error!("PANIC in desktop shell: {msg}");
    // Write crash info to disk so agent can report it on next launch
    if let Some(home) = dirs::home_dir() {
      let crash_file = home.join(".justfixit").join("last_crash.txt");
      let _ = std::fs::write(&crash_file, &msg);
    }
    default_hook(info);
  }));

  let (manager, status_rx) = bootstrap::BootstrapManager::new();

  let bootstrap_state = BootstrapState {
    status_rx,
    manager: Arc::new(manager),
    manifest: Arc::new(Mutex::new(None)),
  };

  let home = dirs::home_dir().unwrap_or_else(|| "/tmp".into());
  let justfixit_dir = home.join(".justfixit");
  let socket_path = justfixit_dir.join("agent.sock");

  // The installed name must match what bootstrap writes — on Windows that
  // includes the .exe suffix. Getting only one of the two right means the
  // agent is downloaded successfully and then never found.
  let agent_file = bootstrap::agent_file_name();

  // In debug builds, use the locally-compiled agent binary
  let binary_path = if cfg!(debug_assertions) {
    // Find the workspace target directory (up from src-tauri/)
    let workspace_target = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
      .join("../../target/debug")
      .join(agent_file);
    if workspace_target.exists() {
      println!(
        "[desktop] Using dev agent binary: {}",
        workspace_target.display()
      );
      workspace_target
    } else {
      println!(
        "[desktop] Dev agent binary not found at {}, falling back to ~/.justfixit/bin/",
        workspace_target.display()
      );
      justfixit_dir.join("bin").join(agent_file)
    }
  } else {
    justfixit_dir.join("bin").join(agent_file)
  };

  let agent_state = AgentState {
    ipc: AgentIpc::new(socket_path.clone()),
    process: Mutex::new(AgentProcess::new(binary_path, socket_path)),
  };

  let auth_state = auth::AuthState::new();
  let remote_config_state = remote_config::RemoteConfigManager::new();

  // Before any webview exists: drop a previous version's web cache.
  let cleared = webview_guard::clear_stale_web_cache_on_upgrade();
  if !cleared.is_empty() {
    log::info!(
      "[webview] new version: cleared {} stale web cache dir(s)",
      cleared.len()
    );
  }

  tauri::Builder::default()
    .plugin(tauri_plugin_shell::init())
    .plugin(tauri_plugin_notification::init())
    .plugin(tauri_plugin_updater::Builder::new().build())
    .plugin(tauri_plugin_dialog::init())
    .plugin(tauri_plugin_window_state::Builder::default().build())
    // Registers justfixit-desktop itself (not just the headless agent
    // daemon — see settings.rs's reconcile_autostart_app) as a real login
    // item, via a LaunchAgent plist on macOS (default MacosLauncher::
    // LaunchAgent avoids the AppleScript/System-Events path, which would
    // need its own separate Automation TCC grant on top of the Accessibility
    // one this app already asks for).
    .plugin(autostart_plugin())
    .menu(|handle| menu::build_menu(handle))
    .setup(|app| {
      tray::setup_tray(app.handle())?;
      webview_guard::spawn_watchdog(app.handle());
      // Enforces the persisted "Start on boot" setting on every launch, not
      // just after an explicit Settings save — see sync_autostart_on_startup.
      settings::sync_autostart_on_startup(app.handle());
      // Silent auto-update checker (release builds only)
      #[cfg(not(debug_assertions))]
      updater::spawn_update_checker(app.handle());
      Ok(())
    })
    .on_menu_event(|app, event| {
      match event.id().as_ref() {
        "support" => {
          let _ = open::that("https://justfixit.ai/support");
        }
        "check_updates" => {
          let handle = app.clone();
          tauri::async_runtime::spawn(async move {
            // A debug build has no updater endpoint configured, so say that
            // rather than surfacing a confusing failure.
            if cfg!(debug_assertions) {
              show_result(
                &handle,
                "Check for Updates",
                "Updates are disabled in development builds.",
              );
            } else {
              match updater::check_now(&handle).await {
              Ok(updater::UpdateOutcome::UpToDate(v)) => show_result(
                &handle,
                "Check for Updates",
                &format!("JustFixIt {v} is the latest version."),
              ),
              Ok(updater::UpdateOutcome::Downloaded(v)) => show_result(
                &handle,
                "Update Ready",
                &format!("JustFixIt {v} has been downloaded. It will be installed the next time you quit and reopen the app."),
              ),
              Ok(updater::UpdateOutcome::PlatformUnavailable { current, .. }) => show_result(
                &handle,
                "Check for Updates",
                &format!(
                  "JustFixIt {current} has no update published for this computer yet. (The public feed is Mac-only while Windows builds stay in QA.)"
                ),
              ),
              Err(e) => {
                log::warn!("[updater] manual check failed: {e}");
                show_result(
                  &handle,
                  "Check for Updates",
                  "Couldn't check for updates right now. Please check your internet connection and try again.",
                );
              }
              }
            }
          });
        }
        "update_catalog" => {
          let handle = app.clone();
          tauri::async_runtime::spawn(async move {
            match catalog::refresh().await {
              Ok(info) if info.updated => show_result(
                &handle,
                "Fix Catalog Updated",
                &format!("Updated to {} — {} fixes available.", info.version, info.fixes),
              ),
              Ok(info) => show_result(
                &handle,
                "Fix Catalog",
                &format!("Already up to date — {} fixes available ({}).", info.fixes, info.version),
              ),
              Err(e) => {
                log::warn!("[catalog] manual refresh failed: {e}");
                show_result(&handle, "Fix Catalog", &e.to_string());
              }
            }
          });
        }
        "menu_quit" => {
          // Custom id, not PredefinedMenuItem::quit — see menu.rs for why.
          // Cmd+Q SHOULD quit (standard macOS convention) — this just makes
          // sure it's attributable in the log before it happens, same as
          // the tray's own "quit" item.
          log::warn!("Cmd+Q / app-menu Quit — exiting");
          app.exit(0);
        }
        _ => {}
      }
    })
    .manage(bootstrap_state)
    .manage(agent_state)
    .manage(auth_state)
    .manage(remote_config_state)
    .manage(webview_guard::FrontendReady::default())
    .invoke_handler(tauri::generate_handler![
      commands::get_health,
      commands::diagnose,
      commands::scan_category,
      commands::get_fix_history,
      commands::propose_fix,
      commands::approve_and_execute_fix,
      commands::get_knowledge_status,
      commands::discover_and_fix,
      commands::rollback_fix,
      commands::minecraft_detect_instances,
      commands::minecraft_scan,
      commands::minecraft_check_problems,
      commands::minecraft_check_mods,
      commands::minecraft_fix,
      commands::request_minecraft_consent,
      commands::get_model_status,
      commands::download_model,
      commands::get_bootstrap_status,
      commands::start_bootstrap,
      commands::get_manifest,
      auth::start_oauth,
      auth::get_stored_token,
      auth::refresh_auth_token,
      auth::clear_stored_token,
      auth::get_current_user,
      auth::get_device_name,
      billing::get_billing_info,
      billing::open_billing_portal,
      billing::open_pricing_page,
      consent::save_consent,
      consent::get_consent,
      outcome::record_fix_outcome,
      permissions::get_permission_status,
      permissions::open_system_settings,
      remote_config::get_remote_config,
      settings::get_settings,
      settings::update_settings,
      telemetry::telemetry_enabled,
      webview_guard::frontend_ready,
    ])
    .on_window_event(|window, event| {
      if let tauri::WindowEvent::CloseRequested { api, .. } = event {
        api.prevent_close();
        let _ = window.hide();
      }
    })
    .build(tauri::generate_context!())
    .expect("error building justfixit desktop")
    .run(|_app_handle, event| {
      // Every way this process can end, logged unconditionally — not to
      // prevent any of them (Cmd+Q, Dock Quit, and the tray's Quit should
      // all just quit; that's standard macOS behavior, don't override it —
      // see docs/architecture/DESKTOP_PLATFORM_CONVENTIONS.md), but so an
      // exit is never a silent mystery the way it was before this session.
      match event {
        tauri::RunEvent::ExitRequested { code, .. } => {
          log::warn!("app exit requested (code={code:?})");
        }
        tauri::RunEvent::Exit => {
          log::warn!("app exiting now");
        }
        _ => {}
      }
    });
}
