//! Windows service lifecycle management.
//!
//! Provides install, uninstall, and run-as-service entry points using the
//! `windows-service` crate. The agent registers as a Windows service with
//! auto-start and crash recovery for production deployment.

use std::ffi::OsString;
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

  let service_binary_path = std::env::current_exe()
    .map_err(|e| PlatformError::ServiceFailed(format!("failed to get exe path: {e}")))?;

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

  let service = manager
    .create_service(
      &service_info,
      ServiceAccess::CHANGE_CONFIG | ServiceAccess::START,
    )
    .map_err(|e| PlatformError::ServiceFailed(format!("failed to create service: {e}")))?;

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

fn run_service(_arguments: Vec<OsString>) -> Result<(), PlatformError> {
  // Create a channel to receive stop events
  let (shutdown_tx, shutdown_rx) = std::sync::mpsc::channel::<()>();

  // Register the service control handler
  let event_handler = move |control_event| -> ServiceControlHandlerResult {
    match control_event {
      ServiceControl::Stop | ServiceControl::Shutdown => {
        info!("received service stop/shutdown signal");
        let _ = shutdown_tx.send(());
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

  info!("justfixit-agent service running");

  // Build and run the tokio runtime for the agent
  let rt = tokio::runtime::Runtime::new()
    .map_err(|e| PlatformError::ServiceFailed(format!("failed to create tokio runtime: {e}")))?;

  rt.block_on(async {
    // Spawn the agent main loop
    let agent_handle = tokio::spawn(async {
      // The actual agent logic would be called here.
      // For now, we just loop and wait for shutdown.
      info!("agent service loop started");
      loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
      }
    });

    // Wait for shutdown signal
    tokio::task::spawn_blocking(move || {
      let _ = shutdown_rx.recv();
    })
    .await
    .ok();

    // Cancel the agent task
    agent_handle.abort();
    info!("agent service loop stopped");
  });

  // Report service as stopped
  status_handle
    .set_service_status(ServiceStatus {
      service_type: ServiceType::OWN_PROCESS,
      current_state: ServiceState::Stopped,
      controls_accepted: ServiceControlAccept::empty(),
      exit_code: ServiceExitCode::Win32(0),
      checkpoint: 0,
      wait_hint: Duration::default(),
      process_id: None,
    })
    .map_err(|e| PlatformError::ServiceFailed(format!("failed to set stopped status: {e}")))?;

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
