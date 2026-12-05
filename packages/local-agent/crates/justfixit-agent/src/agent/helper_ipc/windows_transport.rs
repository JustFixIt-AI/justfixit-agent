//! Windows named-pipe transport for the Phase 1B privileged helper.
//!
//! Security properties:
//! - Server binds with `PIPE_REJECT_REMOTE_CLIENTS` and a protected SDDL
//!   (`D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)S:(ML;;NWNR;;;ME)` in production)
//!   enforcing Medium+ Mandatory Integrity Level at the kernel boundary.
//! - Server extracts the real OS-verified client SID via
//!   `GetNamedPipeClientProcessId` -> `OpenProcess` -> `OpenProcessToken`
//!   using pointer-aligned `Vec<usize>` + `std::ptr::read_unaligned`.
//! - Client opens with `security_qos_flags(0)` (`SECURITY_ANONYMOUS`) and
//!   verifies the pipe owner SID is `S-1-5-18` (LocalSystem) or
//!   `S-1-5-32-544` (Administrators).

use std::ffi::c_void;
use std::os::windows::io::AsRawHandle;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::windows::named_pipe::{
  ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
};
use tokio::sync::{Mutex, Semaphore, watch};
use tokio::task::JoinSet;
use tracing::{info, warn};
use windows::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, FALSE, HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
  ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
  SDDL_REVISION_1, SE_KERNEL_OBJECT,
};
use windows::Win32::Security::{
  GetTokenInformation, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
  TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows::Win32::System::Pipes::GetNamedPipeClientProcessId;
use windows::Win32::System::Threading::{
  OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::core::{PCWSTR, PWSTR};

use super::HelperServerConfig;
use super::dispatch::{HelperServerState, drain_connections, handle_connection};
use super::protocol::{
  CallerIdentity, HelperRequest, HelperResponse, HelperRuntimeLimits, PerCallerLimiter,
  read_bounded_line, write_frame,
};

struct LocalFreeGuard(*mut c_void);
impl Drop for LocalFreeGuard {
  #[allow(unsafe_code)]
  fn drop(&mut self) {
    if !self.0.is_null() {
      // SAFETY: `self.0` was allocated by a Win32 security API requiring `LocalFree`.
      let _ = unsafe { LocalFree(HLOCAL(self.0)) };
    }
  }
}

struct HandleGuard(HANDLE);
impl Drop for HandleGuard {
  #[allow(unsafe_code)]
  fn drop(&mut self) {
    if !self.0.is_invalid() {
      // SAFETY: `self.0` is an owned Win32 kernel handle.
      let _ = unsafe { CloseHandle(self.0) };
    }
  }
}

/// Resolve the OS-verified caller SID for a connected Windows named pipe via
/// `GetNamedPipeClientProcessId` -> `OpenProcess` -> `OpenProcessToken`.
#[allow(unsafe_code)]
fn extract_pipe_client_sid(server: &NamedPipeServer) -> Result<String, String> {
  const MAX_TOKEN_USER_BYTES: u32 = 16_384;

  let mut pid: u32 = 0;
  // SAFETY: `server.as_raw_handle()` is a live connected named-pipe handle.
  unsafe { GetNamedPipeClientProcessId(HANDLE(server.as_raw_handle()), &mut pid) }
    .map_err(|e| format!("GetNamedPipeClientProcessId failed: {e}"))?;
  if pid == 0 {
    return Err("GetNamedPipeClientProcessId returned PID 0".into());
  }

  // SAFETY: `pid` is a valid local process ID returned by Windows.
  let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
    .map_err(|e| format!("OpenProcess({pid}) failed: {e}"))?;
  let _proc_guard = HandleGuard(proc_handle);

  let mut token = HANDLE::default();
  // SAFETY: `proc_handle` is valid and kept alive by `_proc_guard`.
  unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &mut token) }
    .map_err(|e| format!("OpenProcessToken({pid}) failed: {e}"))?;
  let _tok_guard = HandleGuard(token);

  let mut len: u32 = 0;
  let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut len) };
  if (len as usize) < std::mem::size_of::<TOKEN_USER>() || len > MAX_TOKEN_USER_BYTES {
    return Err(format!("unexpected TokenUser buffer size ({len})"));
  }

  let word_count = (len as usize).div_ceil(std::mem::size_of::<usize>());
  let mut buf = vec![0usize; word_count];
  let buf_bytes = (word_count * std::mem::size_of::<usize>()) as u32;
  // SAFETY: `buf` is pointer-aligned (`usize`) and holds at least `len` bytes.
  unsafe {
    GetTokenInformation(
      token,
      TokenUser,
      Some(buf.as_mut_ptr().cast::<c_void>()),
      buf_bytes,
      &mut len,
    )
  }
  .map_err(|e| format!("GetTokenInformation(TokenUser) failed: {e}"))?;

  // SAFETY: `buf` holds at least `size_of::<TOKEN_USER>()` bytes populated by
  // `GetTokenInformation` and remains alive across `ConvertSidToStringSidW`.
  let token_user = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<TOKEN_USER>()) };
  let mut sid_wstr = PWSTR::null();
  // SAFETY: `token_user.User.Sid` points inside `buf`, which outlives this call.
  unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_wstr) }
    .map_err(|e| format!("ConvertSidToStringSidW failed: {e}"))?;
  let _sid_guard = LocalFreeGuard(sid_wstr.0.cast::<c_void>());
  // SAFETY: `sid_wstr` is a NUL-terminated UTF-16 SID string.
  unsafe { sid_wstr.to_string() }.map_err(|e| format!("invalid UTF-16 client SID: {e}"))
}

/// Create a Windows helper named pipe with `PIPE_REJECT_REMOTE_CLIENTS` and a
/// protected SDDL DACL/SACL.
#[allow(unsafe_code)]
fn create_helper_pipe_instance(
  name: &str,
  first_instance: bool,
  production_mode: bool,
) -> std::io::Result<NamedPipeServer> {
  let sddl = if production_mode {
    "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)S:(ML;;NWNR;;;ME)".to_string()
  } else {
    let sid = crate::comms::ipc_server::current_user_sid_string_for_helper()?;
    format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{sid})")
  };

  let sddl_wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
  let mut sd = PSECURITY_DESCRIPTOR::default();
  // SAFETY: `sddl_wide` is NUL-terminated UTF-16.
  unsafe {
    ConvertStringSecurityDescriptorToSecurityDescriptorW(
      PCWSTR(sddl_wide.as_ptr()),
      SDDL_REVISION_1,
      &mut sd,
      None,
    )
  }
  .map_err(|e| {
    std::io::Error::new(
      std::io::ErrorKind::PermissionDenied,
      format!("ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {e}"),
    )
  })?;
  let _sd_guard = LocalFreeGuard(sd.0);

  let mut sa = SECURITY_ATTRIBUTES {
    nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
    lpSecurityDescriptor: sd.0,
    bInheritHandle: FALSE,
  };

  let mut opts = ServerOptions::new();
  opts.reject_remote_clients(true);
  if first_instance {
    opts.first_pipe_instance(true);
  }
  // SAFETY: `sa` points to a valid `SECURITY_ATTRIBUTES` kept alive across this call.
  unsafe {
    opts.create_with_security_attributes_raw(name, (&mut sa as *mut SECURITY_ATTRIBUTES).cast())
  }
}

/// Verify that the connected named pipe is owned by `LocalSystem` (`S-1-5-18`)
/// or `BUILTIN\Administrators` (`S-1-5-32-544`), or also the current user SID
/// when connecting to an explicit test endpoint (`allow_current_user = true`).
#[allow(unsafe_code)]
fn verify_helper_pipe_owner(
  client: &NamedPipeClient,
  allow_current_user: bool,
) -> Result<(), String> {
  let mut owner_sid = PSID::default();
  let mut sd = PSECURITY_DESCRIPTOR::default();
  // SAFETY: `client.as_raw_handle()` is a live open kernel handle.
  let err = unsafe {
    GetSecurityInfo(
      HANDLE(client.as_raw_handle()),
      SE_KERNEL_OBJECT,
      OWNER_SECURITY_INFORMATION,
      Some(&mut owner_sid),
      None,
      None,
      None,
      Some(&mut sd),
    )
  };
  let _sd_guard = LocalFreeGuard(sd.0);
  if err != ERROR_SUCCESS {
    return Err(format!(
      "GetSecurityInfo failed for helper pipe (error {})",
      err.0
    ));
  }

  let mut sid_wstr = PWSTR::null();
  // SAFETY: `owner_sid` points inside `sd`, kept alive by `_sd_guard`.
  unsafe { ConvertSidToStringSidW(owner_sid, &mut sid_wstr) }
    .map_err(|e| format!("ConvertSidToStringSidW failed: {e}"))?;
  let _sid_guard = LocalFreeGuard(sid_wstr.0.cast::<c_void>());
  // SAFETY: `sid_wstr` is a NUL-terminated UTF-16 string from `ConvertSidToStringSidW`.
  let owner_str = unsafe { sid_wstr.to_string() }
    .map_err(|e| format!("invalid UTF-16 helper pipe owner SID: {e}"))?;

  if owner_str == "S-1-5-18" || owner_str == "S-1-5-32-544" {
    return Ok(());
  }
  if allow_current_user {
    if let Ok(me) = crate::comms::ipc_server::current_user_sid_string_for_helper()
      && owner_str == me
    {
      return Ok(());
    }
  }
  Err(format!(
    "refusing untrusted helper pipe owner SID '{owner_str}'"
  ))
}

pub(super) async fn run_server(
  config: HelperServerConfig,
  mut shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
  let pipe_name = config.endpoint.clone();
  let production_mode = config.production_mode;
  let limits = config.limits.clone();
  let state = Arc::new(HelperServerState {
    config,
    exec_lock: Mutex::new(()),
  });
  let sem = Arc::new(Semaphore::new(limits.max_concurrent_connections));
  let per_caller = Arc::new(PerCallerLimiter::new(limits.max_per_caller_connections));
  let mut tasks: JoinSet<()> = JoinSet::new();

  // Retry initial pipe creation with bounded backoff so transient contention or
  // squatting never crash-loops the enclosing Windows SCM service.
  let mut server = {
    let mut backoff = Duration::from_millis(250);
    loop {
      if *shutdown.borrow() {
        return Ok(());
      }
      match create_helper_pipe_instance(&pipe_name, true, production_mode) {
        Ok(s) => break s,
        Err(e) => {
          if !production_mode {
            return Err(format!(
              "failed to bind Windows helper pipe '{pipe_name}': {e}"
            ));
          }
          warn!(
            pipe = %pipe_name,
            error = %e,
            retry_ms = backoff.as_millis(),
            "privileged helper pipe bind failed; retrying cleanly"
          );
          tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            _ = shutdown.changed() => {
              if *shutdown.borrow() {
                return Ok(());
              }
            }
          }
          backoff = (backoff * 2).min(Duration::from_secs(30));
        }
      }
    }
  };
  info!(pipe = %pipe_name, production_mode, "privileged helper pipe listening");

  loop {
    while tasks.try_join_next().is_some() {}

    if *shutdown.borrow() {
      info!("privileged helper pipe shutting down");
      break;
    }
    tokio::select! {
      res = server.connect() => {
        match res {
          Ok(()) => {
            let connected = server;
            server = loop {
              match create_helper_pipe_instance(&pipe_name, false, production_mode) {
                Ok(next) => break next,
                Err(e) => {
                  warn!(error = %e, "failed to create next helper pipe instance; retrying");
                  if *shutdown.borrow() {
                    drain_connections(&mut tasks, limits.shutdown_drain).await;
                    return Ok(());
                  }
                  tokio::time::sleep(Duration::from_millis(200)).await;
                }
              }
            };
            let caller_sid = match extract_pipe_client_sid(&connected) {
              Ok(sid) => sid,
              Err(e) => {
                warn!(error = %e, "privileged helper rejected client: cannot verify caller SID");
                continue;
              }
            };
            let caller = CallerIdentity { sid: caller_sid };
            let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
              warn!("privileged helper connection limit reached; rejecting client");
              continue;
            };
            let Some(caller_guard) = per_caller.try_acquire(caller.canonical_id()) else {
              warn!(caller = %caller.canonical_id(), "per-caller helper connection limit reached");
              continue;
            };
            let st = Arc::clone(&state);
            tasks.spawn(async move {
              let _permit = permit;
              let _caller_guard = caller_guard;
              handle_connection(connected, st, caller).await;
            });
          }
          Err(e) => {
            warn!(error = %e, "privileged helper pipe accept error; recreating pipe instance");
            // Keep `broken` alive until the replacement pipe instance is created so
            // the kernel named-pipe object and its protected SDDL DACL/SACL never
            // disappear (eliminating both client blackout and pipe-squatting races).
            let broken = server;
            server = loop {
              if *shutdown.borrow() {
                drop(broken);
                drain_connections(&mut tasks, limits.shutdown_drain).await;
                return Ok(());
              }
              match create_helper_pipe_instance(&pipe_name, false, production_mode) {
                Ok(next) => {
                  drop(broken);
                  break next;
                }
                Err(create_err) => {
                  warn!(error = %create_err, "failed to recreate helper pipe instance after accept error; retrying");
                  tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                    _ = shutdown.changed() => {
                      if *shutdown.borrow() {
                        drop(broken);
                        drain_connections(&mut tasks, limits.shutdown_drain).await;
                        return Ok(());
                      }
                    }
                  }
                }
              }
            };
          }
        }
      }
      _ = shutdown.changed() => {
        if *shutdown.borrow() {
          info!("privileged helper pipe received shutdown signal");
          break;
        }
      }
    }
  }

  drain_connections(&mut tasks, limits.shutdown_drain).await;
  Ok(())
}

pub(super) async fn send_request(
  endpoint: &str,
  req: &HelperRequest,
  allow_current_user: bool,
  timeout: Duration,
  limits: &HelperRuntimeLimits,
) -> Result<HelperResponse, String> {
  const ERROR_PIPE_BUSY: i32 = 231;

  let mut client = None;
  for attempt in 0..4 {
    // `security_qos_flags(0)` enforces SECURITY_ANONYMOUS so a rogue pipe
    // listener can never impersonate the connecting desktop/agent user.
    match ClientOptions::new().security_qos_flags(0).open(endpoint) {
      Ok(c) => {
        client = Some(c);
        break;
      }
      Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempt < 3 => {
        tokio::time::sleep(Duration::from_millis(50)).await;
      }
      Err(e) => {
        return Err(format!(
          "privileged helper unavailable at '{endpoint}': {e}"
        ));
      }
    }
  }
  let mut client = client.ok_or_else(|| format!("privileged helper pipe busy at '{endpoint}'"))?;
  verify_helper_pipe_owner(&client, allow_current_user)?;

  let payload =
    serde_json::to_vec(req).map_err(|e| format!("failed to serialize helper request: {e}"))?;
  tokio::time::timeout(timeout, async {
    write_frame(&mut client, &payload).await?;
    let resp_line = read_bounded_line(&mut client, limits.max_response_bytes).await?;
    serde_json::from_str::<HelperResponse>(&resp_line)
      .map_err(|e| format!("invalid helper response JSON: {e}"))
  })
  .await
  .map_err(|_| "privileged helper request timed out".to_string())?
}
