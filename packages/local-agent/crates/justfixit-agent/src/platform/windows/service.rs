//! Windows service lifecycle management.
//!
//! Provides install, uninstall, and run-as-service entry points using the
//! `windows-service` crate. The agent registers as a Windows service with
//! auto-start and crash recovery for production deployment.

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use tracing::{error, info, warn};
use windows_service::define_windows_service;
use windows_service::service::{
  ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
  ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceStatus,
  ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_dispatcher;
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use super::PlatformError;

const SERVICE_NAME: &str = "JustFixItAgent";
const SERVICE_DISPLAY_NAME: &str = "JustFixIt AI Agent";
const SERVICE_DESCRIPTION: &str =
  "justfixit.AI local agent — system diagnostics, health monitoring, and automated repair";

/// Maximum time to wait for agent tasks and IPC server to shut down cleanly
/// after SCM sends STOP/SHUTDOWN.
const SERVICE_SHUTDOWN_GRACE: Duration = Duration::from_secs(15);

/// Resolve the IPC socket/pipe anchor path for Windows service mode.
///
/// Honors `--ipc <path>` passed via SCM `StartService` arguments OR registered
/// service `ImagePath` CLI arguments (`std::env::args_os()`); otherwise anchors
/// under `%ProgramData%\JustFixIt\agent.sock` (protected with an owner-only +
/// LocalSystem NTFS DACL by `ipc_server::ensure_private_dir`).
///
/// Note on Windows service vs desktop IPC boundary: when running as LocalSystem
/// (`S-1-5-18`), the service runs the autonomous background repair/sync daemon
/// and binds an `S-1-5-18`-scoped named pipe protected to LocalSystem. Interactive
/// desktop sessions run their own per-user SID-scoped agent process so a standard
/// desktop user can never bypass LocalSystem privilege boundaries over IPC.
fn extract_ipc_arg<'a>(mut iter: impl Iterator<Item = &'a std::ffi::OsStr>) -> Option<PathBuf> {
  while let Some(arg) = iter.next() {
    if arg == "--ipc" {
      if let Some(next) = iter.next() {
        let s = next.to_string_lossy();
        if !s.is_empty() && !s.starts_with("--") {
          return Some(PathBuf::from(next));
        }
      }
    }
  }
  None
}

fn resolve_service_ipc_path(arguments: &[OsString]) -> PathBuf {
  if let Some(p) = extract_ipc_arg(arguments.iter().map(OsString::as_os_str)) {
    return p;
  }
  let cli_args: Vec<OsString> = std::env::args_os().skip(1).collect();
  if let Some(p) = extract_ipc_arg(cli_args.iter().map(OsString::as_os_str)) {
    return p;
  }
  if let Some(program_data) = std::env::var_os("ProgramData") {
    return PathBuf::from(program_data)
      .join("JustFixIt")
      .join("agent.sock");
  }
  dirs::home_dir()
    .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
    .join(".justfixit")
    .join("agent.sock")
}

/// Install the justfixit-agent as a Windows service.
///
/// Registers the service with the Service Control Manager (SCM) as an
/// auto-start service that runs under the LocalSystem account.
/// The service binary path is set to the current executable.
pub fn install_service() -> Result<(), PlatformError> {
  info!("installing justfixit-agent as Windows service");

  let manager = ServiceManager::local_computer(
    None::<&str>,
    ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
  )
  .map_err(|e| PlatformError::ServiceFailed(format!("failed to connect to SCM: {e}")))?;

  let raw_exe_path = std::env::current_exe()
    .map_err(|e| PlatformError::ServiceFailed(format!("failed to get exe path: {e}")))?;
  // Fail closed if registering a LocalSystem service from a user-writable,
  // non-agent, UNC, or reparse-point path.
  let service_binary_path =
    crate::fix::privilege::PrivilegeEscalation::verify_windows_trusted_service_exe(&raw_exe_path)
      .map_err(|e| PlatformError::ServiceFailed(format!("untrusted service binary path: {e}")))?;

  let service_info = ServiceInfo {
    name: OsString::from(SERVICE_NAME),
    display_name: OsString::from(SERVICE_DISPLAY_NAME),
    service_type: ServiceType::OWN_PROCESS,
    start_type: ServiceStartType::AutoStart,
    error_control: ServiceErrorControl::Normal,
    executable_path: service_binary_path,
    launch_arguments: vec![OsString::from("--service")],
    dependencies: vec![],
    account_name: None, // LocalSystem
    account_password: None,
  };

  const ERROR_SERVICE_EXISTS: i32 = 1073;
  let service = match manager.create_service(
    &service_info,
    ServiceAccess::CHANGE_CONFIG | ServiceAccess::START,
  ) {
    Ok(svc) => svc,
    Err(windows_service::Error::Winapi(ref io_err))
      if io_err.raw_os_error() == Some(ERROR_SERVICE_EXISTS) =>
    {
      info!("service {SERVICE_NAME} already exists; updating configuration in place");
      let svc = manager
        .open_service(
          SERVICE_NAME,
          ServiceAccess::CHANGE_CONFIG | ServiceAccess::START,
        )
        .map_err(|e| {
          PlatformError::ServiceFailed(format!("failed to open existing service: {e}"))
        })?;
      svc.change_config(&service_info).map_err(|e| {
        PlatformError::ServiceFailed(format!("failed to update existing service config: {e}"))
      })?;
      svc
    }
    Err(e) => {
      return Err(PlatformError::ServiceFailed(format!(
        "failed to create service: {e}"
      )));
    }
  };

  // Set service description
  service
    .set_description(SERVICE_DESCRIPTION)
    .map_err(|e| {
      warn!(error = %e, "failed to set service description");
      e
    })
    .ok();

  // Configure crash recovery: restart after 60s on first two failures,
  // then restart after 300s for subsequent failures
  let recovery_actions = vec![
    windows_service::service::ServiceAction {
      action_type: windows_service::service::ServiceActionType::Restart,
      delay: Duration::from_secs(60),
    },
    windows_service::service::ServiceAction {
      action_type: windows_service::service::ServiceActionType::Restart,
      delay: Duration::from_secs(60),
    },
    windows_service::service::ServiceAction {
      action_type: windows_service::service::ServiceActionType::Restart,
      delay: Duration::from_secs(300),
    },
  ];

  let failure_config = windows_service::service::ServiceFailureActions {
    reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)), // reset failure count after 24h
    reboot_msg: None,
    command: None,
    actions: Some(recovery_actions),
  };

  service
    .update_failure_actions(failure_config)
    .map_err(|e| {
      warn!(error = %e, "failed to set failure recovery actions");
      e
    })
    .ok();

  info!("service installed: {SERVICE_NAME}");
  Ok(())
}

/// Uninstall the justfixit-agent Windows service.
///
/// Stops the service if running, then deletes the service registration.
pub fn uninstall_service() -> Result<(), PlatformError> {
  info!("uninstalling justfixit-agent Windows service");

  let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
    .map_err(|e| PlatformError::ServiceFailed(format!("failed to connect to SCM: {e}")))?;

  let service = manager
    .open_service(
      SERVICE_NAME,
      ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS,
    )
    .map_err(|e| PlatformError::ServiceFailed(format!("failed to open service: {e}")))?;

  // Stop the service if it's running
  let status = service
    .query_status()
    .map_err(|e| PlatformError::ServiceFailed(format!("failed to query service status: {e}")))?;

  if status.current_state != ServiceState::Stopped {
    info!("stopping service before uninstall");
    service
      .stop()
      .map_err(|e| {
        warn!(error = %e, "failed to stop service (may already be stopping)");
        e
      })
      .ok();

    // Wait for the service to stop (up to 30 seconds)
    let mut attempts = 0;
    loop {
      std::thread::sleep(Duration::from_secs(1));
      let status = service.query_status().map_err(|e| {
        PlatformError::ServiceFailed(format!("failed to query status during stop: {e}"))
      })?;
      if status.current_state == ServiceState::Stopped {
        break;
      }
      attempts += 1;
      if attempts >= 30 {
        warn!("service did not stop within 30 seconds -- proceeding with delete");
        break;
      }
    }
  }

  service
    .delete()
    .map_err(|e| PlatformError::ServiceFailed(format!("failed to delete service: {e}")))?;

  info!("service uninstalled: {SERVICE_NAME}");
  Ok(())
}

/// Run the application as a Windows service.
///
/// This is the entry point when the binary is launched by the Service Control
/// Manager. It dispatches the service main function to the SCM.
pub fn run_as_service() -> Result<(), PlatformError> {
  service_dispatcher::start(SERVICE_NAME, ffi_service_main)
    .map_err(|e| PlatformError::ServiceFailed(format!("service dispatcher failed: {e}")))
}

// The service main function called by the Windows service dispatcher.
// This is the FFI entry point required by the windows-service crate.
define_windows_service!(ffi_service_main, service_main);

fn service_main(arguments: Vec<OsString>) {
  if let Err(e) = run_service(arguments) {
    error!(error = %e, "service main failed");
  }
}

fn run_service(arguments: Vec<OsString>) -> Result<(), PlatformError> {
  // Broadcast watch channel bridges SCM stop/shutdown callbacks cleanly into
  // both the IPC server and the full agent lifecycle runtime.
  let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
  let handler_shutdown_tx = shutdown_tx.clone();

  // Register the service control handler
  let event_handler = move |control_event| -> ServiceControlHandlerResult {
    match control_event {
      ServiceControl::Stop | ServiceControl::Shutdown => {
        info!("received service stop/shutdown signal");
        let _ = handler_shutdown_tx.send(true);
        ServiceControlHandlerResult::NoError
      }
      ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
      _ => ServiceControlHandlerResult::NotImplemented,
    }
  };

  let status_handle =
    service_control_handler::register(SERVICE_NAME, event_handler).map_err(|e| {
      PlatformError::ServiceFailed(format!("failed to register control handler: {e}"))
    })?;

  let report_stopped = |code: u32| {
    let _ = status_handle.set_service_status(ServiceStatus {
      service_type: ServiceType::OWN_PROCESS,
      current_state: ServiceState::Stopped,
      controls_accepted: ServiceControlAccept::empty(),
      exit_code: ServiceExitCode::Win32(code),
      checkpoint: 0,
      wait_hint: Duration::default(),
      process_id: None,
    });
  };

  let ipc_path = resolve_service_ipc_path(&arguments);
  if let Some(parent) = ipc_path.parent().filter(|p| !p.as_os_str().is_empty()) {
    if let Err(e) = crate::comms::ipc_server::ensure_private_dir(parent) {
      error!(error = %e, path = %parent.display(), "failed to prepare service IPC directory");
      report_stopped(1);
      return Err(PlatformError::ServiceFailed(format!(
        "failed to prepare service IPC directory: {e}"
      )));
    }
  }

  // Construct the Tokio runtime BEFORE reporting ServiceState::Running so any
  // startup failure reports ServiceState::Stopped cleanly to SCM.
  let rt = match tokio::runtime::Runtime::new() {
    Ok(rt) => rt,
    Err(e) => {
      error!(error = %e, "failed to create tokio runtime for Windows service");
      report_stopped(1);
      return Err(PlatformError::ServiceFailed(format!(
        "failed to create tokio runtime: {e}"
      )));
    }
  };

  // Report service as running
  status_handle
    .set_service_status(ServiceStatus {
      service_type: ServiceType::OWN_PROCESS,
      current_state: ServiceState::Running,
      controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
      exit_code: ServiceExitCode::Win32(0),
      checkpoint: 0,
      wait_hint: Duration::default(),
      process_id: None,
    })
    .map_err(|e| PlatformError::ServiceFailed(format!("failed to set running status: {e}")))?;

  info!(ipc_path = %ipc_path.display(), "justfixit-agent service running");

  let exit_win32_code: u32 = rt.block_on(async {
    // ADR-018 Phase 2 (`P1-7`): run startup A/B crash-loop watchdog BEFORE
    // spawning `ipc_server::run` so no early IPC request reads a poison slot.
    let _ = crate::agent::initialize_startup_watchdog();

    let ipc_shutdown_rx = shutdown_rx.clone();
    let ipc_path_clone = ipc_path.clone();
    let mut ipc_handle = tokio::spawn(async move {
      crate::comms::ipc_server::run(ipc_path_clone, ipc_shutdown_rx)
        .await
        .map_err(|e| e.to_string())
    });

    // Phase 1B: expose the signed-package-only privileged helper named pipe
    // (`\\.\pipe\justfixit-helper-system`) so standard desktop users can run
    // certified system fixes and system Undo with 0 UAC prompts.
    let helper_shutdown_rx = shutdown_rx.clone();
    let mut helper_handle = tokio::spawn(async move {
      crate::agent::helper_ipc::run_system_helper_server(helper_shutdown_rx).await
    });

    let agent_shutdown_rx = shutdown_rx.clone();
    let mut agent_handle = tokio::spawn(async move {
      crate::agent::run_with_shutdown(agent_shutdown_rx)
        .await
        .map_err(|e| e.to_string())
    });

    let mut wait_rx = shutdown_rx.clone();
    let mut ipc_done = false;
    let mut helper_done = false;
    let mut agent_done = false;
    let mut failed = false;

    while !*wait_rx.borrow() {
      tokio::select! {
        _ = wait_rx.changed() => break,
        res = &mut ipc_handle, if !ipc_done => {
          ipc_done = true;
          match res {
            Ok(Ok(())) => warn!("Windows service IPC server exited before SCM stop"),
            Ok(Err(e)) => error!(error = %e, "Windows service IPC server exited with error"),
            Err(e) => error!(error = %e, "Windows service IPC server task panicked"),
          }
          failed = true;
          let _ = shutdown_tx.send(true);
          break;
        }
        res = &mut helper_handle, if !helper_done => {
          helper_done = true;
          // Do NOT tear down the main JustFixItAgent SCM service if the optional
          // helper pipe fails to bind (e.g., transient non-admin pipe squatting);
          // the desktop falls back to Phase 1A one-shot UAC elevation cleanly.
          match res {
            Ok(Ok(())) => warn!("Windows service privileged helper exited before SCM stop"),
            Ok(Err(e)) => error!(error = %e, "Windows service privileged helper exited with error; continuing main agent service"),
            Err(e) => error!(error = %e, "Windows service privileged helper task panicked; continuing main agent service"),
          }
        }
        res = &mut agent_handle, if !agent_done => {
          agent_done = true;
          match res {
            Ok(Ok(())) => warn!("Windows service agent runtime exited before SCM stop"),
            Ok(Err(e)) => error!(error = %e, "Windows service agent runtime exited with error"),
            Err(e) => error!(error = %e, "Windows service agent runtime task panicked"),
          }
          failed = true;
          let _ = shutdown_tx.send(true);
          break;
        }
      }
    }

    // Report StopPending while background tasks flush models & clean up IPC state
    let _ = status_handle.set_service_status(ServiceStatus {
      service_type: ServiceType::OWN_PROCESS,
      current_state: ServiceState::StopPending,
      controls_accepted: ServiceControlAccept::empty(),
      exit_code: ServiceExitCode::Win32(u32::from(failed)),
      checkpoint: 1,
      wait_hint: SERVICE_SHUTDOWN_GRACE,
      process_id: None,
    });

    // Wait boundedly for remaining tasks to shut down cleanly
    let graceful = tokio::time::timeout(SERVICE_SHUTDOWN_GRACE, async {
      if !agent_done {
        let _ = (&mut agent_handle).await;
      }
      if !helper_done {
        let _ = (&mut helper_handle).await;
      }
      if !ipc_done {
        let _ = (&mut ipc_handle).await;
      }
    })
    .await;

    if graceful.is_err() {
      warn!("Windows service shutdown grace period elapsed; aborting remaining tasks");
      if !agent_done {
        agent_handle.abort();
      }
      if !helper_done {
        helper_handle.abort();
      }
      if !ipc_done {
        ipc_handle.abort();
      }
    }
    info!(failed, "agent service runtime stopped");
    u32::from(failed)
  });

  // Report service as stopped (non-zero Win32 exit code triggers SCM crash recovery)
  status_handle
    .set_service_status(ServiceStatus {
      service_type: ServiceType::OWN_PROCESS,
      current_state: ServiceState::Stopped,
      controls_accepted: ServiceControlAccept::empty(),
      exit_code: ServiceExitCode::Win32(exit_win32_code),
      checkpoint: 0,
      wait_hint: Duration::default(),
      process_id: None,
    })
    .map_err(|e| PlatformError::ServiceFailed(format!("failed to set stopped status: {e}")))?;

  if exit_win32_code != 0 {
    return Err(PlatformError::ServiceFailed(
      "Windows service task exited unexpectedly".into(),
    ));
  }

  info!("justfixit-agent service stopped cleanly");
  Ok(())
}

/// Query the current status of the justfixit-agent service.
pub fn query_service_status() -> Result<ServiceState, PlatformError> {
  let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
    .map_err(|e| PlatformError::ServiceFailed(format!("failed to connect to SCM: {e}")))?;

  let service = manager
    .open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS)
    .map_err(|e| PlatformError::ServiceFailed(format!("failed to open service: {e}")))?;

  let status = service
    .query_status()
    .map_err(|e| PlatformError::ServiceFailed(format!("failed to query service status: {e}")))?;

  Ok(status.current_state)
}

/// Start the justfixit-agent service if it is not already running.
pub fn start_service() -> Result<(), PlatformError> {
  info!("starting justfixit-agent service");

  let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
    .map_err(|e| PlatformError::ServiceFailed(format!("failed to connect to SCM: {e}")))?;

  let service = manager
    .open_service(
      SERVICE_NAME,
      ServiceAccess::START | ServiceAccess::QUERY_STATUS,
    )
    .map_err(|e| PlatformError::ServiceFailed(format!("failed to open service: {e}")))?;

  let status = service
    .query_status()
    .map_err(|e| PlatformError::ServiceFailed(format!("failed to query service status: {e}")))?;

  if status.current_state == ServiceState::Running {
    info!("service is already running");
    return Ok(());
  }

  service
    .start::<OsString>(&[])
    .map_err(|e| PlatformError::ServiceFailed(format!("failed to start service: {e}")))?;

  info!("service start requested");
  Ok(())
}

/// Stop the justfixit-agent service.
pub fn stop_service() -> Result<(), PlatformError> {
  info!("stopping justfixit-agent service");

  let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
    .map_err(|e| PlatformError::ServiceFailed(format!("failed to connect to SCM: {e}")))?;

  let service = manager
    .open_service(SERVICE_NAME, ServiceAccess::STOP)
    .map_err(|e| PlatformError::ServiceFailed(format!("failed to open service: {e}")))?;

  service
    .stop()
    .map_err(|e| PlatformError::ServiceFailed(format!("failed to stop service: {e}")))?;

  info!("service stop requested");
  Ok(())
}
