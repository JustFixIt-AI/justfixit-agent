//! Unix domain-socket transport for the Phase 1B privileged helper (macOS & Linux).
//!
//! Security properties:
//! - Server pins the parent directory with an `O_NOFOLLOW` component walk
//!   (`unix_pinned::open_pinned_dir_no_symlink`), requiring `uid 0` and
//!   `(mode & 0o022) == 0` in production mode, and re-verifies the bound socket
//!   inode before `chmod`.
//! - Server authenticates every client via kernel `SO_PEERCRED` / `LOCAL_PEERCRED`
//!   (`stream.peer_cred().uid()`) and, in production mode, serves only `uid 0`
//!   and the user of the active local console session; every other local account
//!   is disconnected before any request is read.
//! - Client refuses symlinks/non-sockets and verifies both socket file owner
//!   and kernel `peer_cred().uid()` are `0` (or current user in test mode).

use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, Semaphore, watch};
use tokio::task::JoinSet;
use tracing::{info, warn};

use crate::agent::elevated_runner;

use super::HelperServerConfig;
use super::dispatch::{HelperServerState, drain_connections, handle_connection};
use super::protocol::{
  CallerIdentity, HelperRequest, HelperResponse, HelperRuntimeLimits, PerCallerLimiter,
  read_bounded_line, write_frame,
};

#[allow(unsafe_code)]
fn current_euid() -> u32 {
  // SAFETY: `geteuid` is a thread-safe POSIX syscall with no preconditions.
  unsafe { libc::geteuid() }
}

/// Parse `ACTIVE_UID=<uid>` from a systemd-logind seat state file.
#[cfg(any(test, all(unix, not(target_os = "macos"))))]
fn parse_logind_active_uid(content: &str) -> Option<u32> {
  content
    .lines()
    .find_map(|line| line.strip_prefix("ACTIVE_UID="))
    .and_then(|v| v.trim().parse::<u32>().ok())
}

/// Uid of the user who owns the active local console session, if any.
///
/// macOS: owner of `/dev/console` (root while the login window is shown).
/// Linux: `ACTIVE_UID` of logind `seat0`, read from a root-owned regular file.
fn active_console_uid() -> Option<u32> {
  #[cfg(target_os = "macos")]
  {
    std::fs::metadata("/dev/console").ok().map(|m| m.uid())
  }
  #[cfg(not(target_os = "macos"))]
  {
    let path = Path::new("/run/systemd/seats/seat0");
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
      return None;
    }
    parse_logind_active_uid(&std::fs::read_to_string(path).ok()?)
  }
}

/// Fail-closed caller policy for the helper socket.
///
/// Production mode serves `uid 0` and the active console user only; when the
/// console user is unknown or root, only `uid 0` is served. Private test
/// endpoints (`0o600` socket) keep serving the socket owner.
fn is_authorized_caller(caller_uid: u32, production_mode: bool, console_uid: Option<u32>) -> bool {
  if caller_uid == 0 || !production_mode {
    return true;
  }
  console_uid == Some(caller_uid)
}

struct SocketFileGuard(PathBuf);
impl Drop for SocketFileGuard {
  fn drop(&mut self) {
    if let Err(e) = std::fs::remove_file(&self.0)
      && e.kind() != std::io::ErrorKind::NotFound
    {
      warn!(path = %self.0.display(), error = %e, "failed to unlink helper socket on shutdown");
    }
  }
}

pub(super) async fn run_server(
  config: HelperServerConfig,
  mut shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
  let sock_path = PathBuf::from(&config.endpoint);
  let production_mode = config.production_mode;
  let limits = config.limits.clone();

  if let Some(parent) = sock_path.parent().filter(|p| !p.as_os_str().is_empty()) {
    if std::fs::symlink_metadata(parent).is_err() {
      let dir_mode = if production_mode { 0o755 } else { 0o700 };
      std::fs::DirBuilder::new()
        .recursive(true)
        .mode(dir_mode)
        .create(parent)
        .map_err(|e| {
          format!(
            "failed to create helper socket dir '{}': {e}",
            parent.display()
          )
        })?;
    }
    // Pin parent directory via O_NOFOLLOW component walk and verify strict
    // ownership + non-group/world-writable mode to defeat symlink/dir-swap attacks.
    let (_dir_fd, dir_stat) =
      elevated_runner::unix_pinned::open_pinned_dir_no_symlink(parent, "helper socket dir")?;
    let expected_uid = if production_mode { 0 } else { current_euid() };
    if dir_stat.st_uid != expected_uid {
      return Err(format!(
        "refusing helper socket dir '{}' owned by uid {} (expected {expected_uid})",
        parent.display(),
        dir_stat.st_uid
      ));
    }
    if (dir_stat.st_mode & 0o022) != 0 {
      return Err(format!(
        "refusing group/world-writable helper socket dir '{}'",
        parent.display()
      ));
    }
  }

  if let Ok(meta) = std::fs::symlink_metadata(&sock_path) {
    if meta.file_type().is_symlink() {
      return Err(format!(
        "refusing symlink at helper socket path '{}'",
        sock_path.display()
      ));
    }
    std::fs::remove_file(&sock_path)
      .map_err(|e| format!("failed to remove stale helper socket: {e}"))?;
  }

  let listener = UnixListener::bind(&sock_path).map_err(|e| {
    format!(
      "failed to bind helper socket '{}': {e}",
      sock_path.display()
    )
  })?;
  let _guard = SocketFileGuard(sock_path.clone());

  // Re-verify the bound path is still a non-symlink socket owned by us before chmod.
  let bound_meta = std::fs::symlink_metadata(&sock_path)
    .map_err(|e| format!("failed to stat bound helper socket: {e}"))?;
  if bound_meta.file_type().is_symlink()
    || !bound_meta.file_type().is_socket()
    || bound_meta.uid() != current_euid()
  {
    return Err("bound helper socket failed post-bind inode verification".into());
  }

  let sock_mode = if production_mode { 0o666 } else { 0o600 };
  std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(sock_mode))
    .map_err(|e| format!("failed to set helper socket permissions: {e}"))?;

  let state = Arc::new(HelperServerState::new(config));
  let sem = Arc::new(Semaphore::new(limits.max_concurrent_connections));
  let per_caller = Arc::new(PerCallerLimiter::new(limits.max_per_caller_connections));
  let mut tasks: JoinSet<()> = JoinSet::new();
  info!(socket = %sock_path.display(), production_mode, "privileged helper unix socket listening");

  loop {
    while tasks.try_join_next().is_some() {}

    if *shutdown.borrow() {
      info!("privileged helper unix socket shutting down");
      break;
    }
    tokio::select! {
      res = listener.accept() => {
        match res {
          Ok((stream, _)) => {
            let Ok(cred) = stream.peer_cred() else {
              warn!("privileged helper rejected client: peer_cred unavailable");
              continue;
            };
            if !is_authorized_caller(cred.uid(), production_mode, active_console_uid()) {
              warn!(
                uid = cred.uid(),
                "privileged helper rejected client: caller is neither root nor the active console user"
              );
              continue;
            }
            let caller = CallerIdentity { uid: cred.uid() };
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
              handle_connection(stream, st, caller).await;
            });
          }
          Err(e) => {
            warn!(error = %e, "privileged helper accept error");
            tokio::time::sleep(Duration::from_millis(50)).await;
          }
        }
      }
      _ = shutdown.changed() => {
        if *shutdown.borrow() {
          info!("privileged helper unix socket received shutdown signal");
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
  let sock_path = Path::new(endpoint);
  let meta = std::fs::symlink_metadata(sock_path)
    .map_err(|e| format!("privileged helper socket unavailable at '{endpoint}': {e}"))?;
  if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
    return Err(format!(
      "refusing non-socket or symlink at helper endpoint '{endpoint}'"
    ));
  }

  let expected_uid = if allow_current_user {
    current_euid()
  } else {
    0
  };
  if meta.uid() != 0 && (!allow_current_user || meta.uid() != expected_uid) {
    return Err(format!(
      "refusing helper socket owned by untrusted uid {}",
      meta.uid()
    ));
  }

  let mut stream = tokio::time::timeout(limits.connect_timeout, UnixStream::connect(sock_path))
    .await
    .map_err(|_| "timed out connecting to privileged helper socket".to_string())?
    .map_err(|e| format!("failed connecting to privileged helper socket: {e}"))?;

  let cred = stream
    .peer_cred()
    .map_err(|e| format!("failed to verify helper peer credentials: {e}"))?;
  if cred.uid() != 0 && (!allow_current_user || cred.uid() != expected_uid) {
    return Err(format!(
      "refusing helper listener running as untrusted uid {}",
      cred.uid()
    ));
  }

  let payload =
    serde_json::to_vec(req).map_err(|e| format!("failed to serialize helper request: {e}"))?;
  tokio::time::timeout(timeout, async {
    write_frame(&mut stream, &payload).await?;
    let resp_line = read_bounded_line(&mut stream, limits.max_response_bytes).await?;
    serde_json::from_str::<HelperResponse>(&resp_line)
      .map_err(|e| format!("invalid helper response JSON: {e}"))
  })
  .await
  .map_err(|_| "privileged helper request timed out".to_string())?
}

#[cfg(test)]
mod tests {
  use super::{is_authorized_caller, parse_logind_active_uid};

  #[test]
  fn production_accepts_root_and_active_console_user() {
    assert!(is_authorized_caller(0, true, Some(501)));
    assert!(is_authorized_caller(0, true, None));
    assert!(is_authorized_caller(501, true, Some(501)));
  }

  #[test]
  fn production_rejects_other_local_users() {
    assert!(!is_authorized_caller(502, true, Some(501)));
    assert!(!is_authorized_caller(65534, true, Some(501)));
  }

  #[test]
  fn production_rejects_non_root_when_console_user_unknown_or_root() {
    assert!(!is_authorized_caller(501, true, None));
    assert!(!is_authorized_caller(501, true, Some(0)));
  }

  #[test]
  fn private_test_endpoint_keeps_serving_socket_owner() {
    assert!(is_authorized_caller(501, false, None));
  }

  #[test]
  fn parses_logind_seat_active_uid() {
    let seat = "IS_SEAT0=1\nACTIVE=3\nACTIVE_UID=1000\nSESSIONS=3\n";
    assert_eq!(parse_logind_active_uid(seat), Some(1000));
    assert_eq!(parse_logind_active_uid("IS_SEAT0=1\nSESSIONS=\n"), None);
    assert_eq!(parse_logind_active_uid("ACTIVE_UID=abc\n"), None);
  }
}
