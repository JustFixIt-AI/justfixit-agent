use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::process::{Child, Command};

pub struct AgentProcess {
  child: Option<Child>,
  binary_path: PathBuf,
  socket_path: PathBuf,
}

impl AgentProcess {
  pub fn new(binary_path: PathBuf, socket_path: PathBuf) -> Self {
    Self {
      child: None,
      binary_path,
      socket_path,
    }
  }

  /// Whether *something* is alive and actually accepting connections on
  /// `path`, checked by connecting to it rather than trusting a stored PID
  /// or mere file existence.
  ///
  /// This is the fix for the zombie-agent bug: a force-quit or crash of the
  /// desktop app delivers no signal `Drop` can react to, so a previous
  /// instance's spawned `justfixit-agent` child can outlive it as an orphan,
  /// still bound to `~/.justfixit/agent.sock` — while a freshly-constructed
  /// `AgentProcess` in the next launch has `child: None` and would otherwise
  /// have no way to know that. PID-file / PID-matching approaches are
  /// fragile across process boundaries (a PID can be reused by an unrelated
  /// process once the original exits), so instead we ask the one question
  /// that can't lie: does connecting to the socket succeed? If yes, a real
  /// listener is on the other end (ours or an orphan's — reuse it, don't
  /// spawn a second one). If it fails (`ECONNREFUSED`, or the path doesn't
  /// exist at all), any file left at `path` is a stale leftover from a
  /// process that's already gone, and is safe to remove.
  ///
  /// Unix domain sockets only — this whole liveness-probe strategy is
  /// macOS/Linux-specific (Windows IPC here uses named pipes, a different
  /// transport entirely; see `justfixit-agent`'s named-pipe JSON-RPC path).
  /// The `#[cfg(not(unix))]` fallback below preserves the pre-fix behavior
  /// (mere file existence) so non-Unix targets keep compiling — this crate
  /// is also built for Windows by `build-windows.yml`. Giving Windows a real
  /// liveness probe of its own is tracked separately, not done here.
  #[cfg(unix)]
  #[allow(unsafe_code)]
  fn current_euid() -> u32 {
    // SAFETY: `geteuid` is a thread-safe POSIX syscall with no preconditions.
    unsafe { libc::geteuid() }
  }

  /// Verify that `path` is a real Unix socket owned by the current effective
  /// UID (not a symlink or another user's socket) before connecting (#193).
  #[cfg(unix)]
  fn socket_owned_by_current_user(path: &Path) -> bool {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let Ok(meta) = std::fs::symlink_metadata(path) else {
      return false;
    };
    !meta.file_type().is_symlink()
      && meta.file_type().is_socket()
      && meta.uid() == Self::current_euid()
  }

  #[cfg(unix)]
  async fn socket_has_listener(path: &Path) -> bool {
    if !Self::socket_owned_by_current_user(path) {
      return false;
    }
    let Ok(stream) = tokio::net::UnixStream::connect(path).await else {
      return false;
    };
    match stream.peer_cred() {
      Ok(cred) => cred.uid() == Self::current_euid(),
      // On macOS, a peer that accepts and immediately closes a liveness-probe
      // connection can cause getpeereid/LOCAL_PEERCRED to return ENOTCONN,
      // EINVAL, ECONNRESET, or EPIPE. We already verified the socket inode is
      // a non-symlink Unix socket owned by current_euid(), so treat an
      // accepted-then-closed probe as live while still rejecting foreign UIDs.
      Err(e)
        if matches!(
          e.kind(),
          std::io::ErrorKind::NotConnected
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::BrokenPipe
        ) || e.raw_os_error() == Some(libc::EINVAL) =>
      {
        true
      }
      Err(_) => false,
    }
  }

  #[cfg(not(unix))]
  async fn socket_has_listener(path: &Path) -> bool {
    path.exists()
  }

  /// Blocking counterpart of [`Self::socket_has_listener`] for use from
  /// `Drop`, which cannot `.await`.
  #[cfg(unix)]
  fn socket_has_listener_blocking(path: &Path) -> bool {
    if !Self::socket_owned_by_current_user(path) {
      return false;
    }
    std::os::unix::net::UnixStream::connect(path).is_ok()
  }

  #[cfg(not(unix))]
  fn socket_has_listener_blocking(path: &Path) -> bool {
    path.exists()
  }

  pub async fn start(&mut self) -> Result<(), String> {
    if self.is_running().await {
      return Ok(());
    }

    // `is_running()` just confirmed nothing answers on `socket_path`, so any
    // file left there is stale (from an agent that has since exited) rather
    // than a live orphan — safe to clear before binding a fresh listener.
    let _ = tokio::fs::remove_file(&self.socket_path).await;

    // Public production API base (same host as billing.rs / remote_config /
    // manifest.repair_api). In release builds (#189), JUSTFIXIT_API_URL env
    // override is ignored so a local process cannot redirect API traffic.
    let api_url = {
      #[cfg(debug_assertions)]
      {
        std::env::var("JUSTFIXIT_API_URL")
          .ok()
          .map(|raw| raw.trim().to_string())
          .filter(|raw| !raw.is_empty())
          .unwrap_or_else(|| "https://api.justfixit.ai".to_string())
      }
      #[cfg(not(debug_assertions))]
      {
        if std::env::var_os("JUSTFIXIT_API_URL").is_some() {
          log::warn!("[process] ignoring JUSTFIXIT_API_URL override in release build");
        }
        "https://api.justfixit.ai".to_string()
      }
    };

    let (stdout, stderr) = crate::logging::agent_output_stdio(&crate::logging::log_dir());
    let mut cmd = Command::new(&self.binary_path);
    cmd
      .arg("--ipc")
      .arg(&self.socket_path)
      .env("JUSTFIXIT_API_URL", &api_url)
      .stdin(Stdio::null())
      .stdout(stdout)
      .stderr(stderr)
      .kill_on_drop(true);
    // Never propagate a runtime trust-anchor override into a release agent child (#189).
    #[cfg(not(debug_assertions))]
    {
      cmd.env_remove("JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX");
    }
    // Catalog base for the agent's package sync. Before 0.1.3 this was only
    // forwarded when JUSTFIXIT_CATALOG_URL happened to be set, so the agent
    // fell back to {api}/api/v1/packages, which answers 401 to an
    // unauthenticated agent, and no package ever synced. Now: explicit
    // override (debug builds only), else the base bootstrap derived from the
    // verified manifest, else the built-in published catalog.
    cmd.env(
      "JUSTFIXIT_CATALOG_URL",
      crate::bootstrap::catalog_base_url(),
    );

    // In release builds (#189), refuse to spawn an on-disk agent binary unless
    // its Ed25519 signature verifies against compiled-in TRUSTED_SIGNING_KEYS.
    // Checked immediately before `spawn()` to minimize TOCTOU window.
    #[cfg(not(debug_assertions))]
    {
      crate::bootstrap::verify_installed_agent_binary(&self.binary_path)?;
    }

    let child = cmd
      .spawn()
      .map_err(|e| format!("failed to spawn agent: {e}"))?;

    self.child = Some(child);

    // Wait for socket to appear
    for _ in 0..10 {
      tokio::time::sleep(std::time::Duration::from_millis(100)).await;
      if self.socket_path.exists() {
        return Ok(());
      }
    }

    // Socket didn't appear but process may still be starting
    if self.is_running().await {
      Ok(())
    } else {
      Err("agent process exited before socket was created".into())
    }
  }

  pub async fn stop(&mut self) {
    if let Some(mut child) = self.child.take() {
      // We spawned this child ourselves, so we can actually kill it — and,
      // since we know it (and only it) owns the socket, it's safe to
      // unconditionally clean up the file afterward.
      let _ = child.kill().await;
      let _ = child.wait().await;
      let _ = tokio::fs::remove_file(&self.socket_path).await;
      return;
    }

    // No child handle: either `start()` was never called on this instance,
    // or `is_running()` adopted an agent this instance didn't spawn (e.g. an
    // orphan left behind by a previous, force-quit app instance). We have no
    // PID for that process and deliberately don't go chase one down (see
    // `socket_has_listener`'s doc comment) — so there's nothing to kill here.
    //
    // What we must NOT do is unconditionally unlink the socket file: if that
    // adopted process is still alive and serving it, deleting the path
    // severs every future client from it while the process itself keeps
    // running — manufacturing a fresh, unreachable orphan and tricking the
    // next `is_running()` into reporting "not running," which would make
    // `start()` spawn a second live agent. Only clean up when nothing
    // actually answers.
    if !Self::socket_has_listener(&self.socket_path).await {
      let _ = tokio::fs::remove_file(&self.socket_path).await;
    }
  }

  pub async fn is_running(&mut self) -> bool {
    if let Some(child) = self.child.as_mut() {
      if child.try_wait().ok().flatten().is_none() {
        return true;
      }
      // Our own spawned child has exited; drop the stale handle and fall
      // through to the socket check below (in case something else is now
      // serving the path).
      self.child = None;
    }
    Self::socket_has_listener(&self.socket_path).await
  }

  pub async fn restart(&mut self) -> Result<(), String> {
    self.stop().await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    self.start().await
  }
}

impl Drop for AgentProcess {
  fn drop(&mut self) {
    if let Some(ref mut child) = self.child {
      let _ = child.start_kill();
      // We spawned this child; safe to unconditionally clean up its socket.
      let _ = std::fs::remove_file(&self.socket_path);
      return;
    }
    // Same reasoning as `stop()`: no child handle means we never spawned
    // whatever (if anything) is serving this socket, so only remove the
    // file if nothing actually answers on it — otherwise we'd sever an
    // adopted orphan from all future clients instead of leaving it reachable
    // for the next `AgentProcess` to adopt in turn.
    if !Self::socket_has_listener_blocking(&self.socket_path) {
      let _ = std::fs::remove_file(&self.socket_path);
    }
  }
}

// Unix-only: these tests directly exercise std::os::unix::net::UnixListener
// to simulate a live/stale socket, which doesn't exist on non-Unix targets.
// The #[cfg(not(unix))] fallback in socket_has_listener above is untested by
// these (tracked separately, see its doc comment).
#[cfg(all(test, unix))]
mod tests {
  use super::*;
  use std::os::unix::net::UnixListener;

  /// Binds a real listener at `path` and accepts connections on it in the
  /// background, standing in for a live agent process (ours or an orphan's)
  /// holding the socket open. Returns the task handle so the caller can keep
  /// it alive for the duration of the test.
  fn spawn_accept_loop(path: &Path) -> tokio::task::JoinHandle<()> {
    let listener = UnixListener::bind(path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let listener = tokio::net::UnixListener::from_std(listener).unwrap();
    tokio::spawn(async move {
      loop {
        if listener.accept().await.is_err() {
          break;
        }
      }
    })
  }

  #[test]
  fn test_process_new() {
    let proc = AgentProcess::new("/tmp/fake-agent".into(), "/tmp/fake.sock".into());
    assert!(proc.child.is_none());
  }

  /// A genuinely stale socket file (nothing listening — e.g. left behind by
  /// a process that has since exited) must be reported as not-running, and
  /// `start()` must be willing to remove it and bind a fresh one rather than
  /// failing because the path already exists.
  #[tokio::test]
  async fn stale_socket_file_is_not_reported_as_running() {
    let dir = tempfile::tempdir().unwrap();
    let socket_path = dir.path().join("agent.sock");

    // Create a listener, capture the path, then drop the listener without
    // unlinking the file — this reproduces a stale socket left by a dead
    // process (the file exists, but nothing answers on it).
    {
      let _listener = UnixListener::bind(&socket_path).unwrap();
    }
    assert!(
      socket_path.exists(),
      "socket file should still exist on disk"
    );

    let mut proc = AgentProcess::new("/bin/does-not-matter".into(), socket_path.clone());
    assert!(
      !proc.is_running().await,
      "a stale socket file with no listener must not be reported as running"
    );
  }

  /// A real listener on the socket path — standing in for an orphaned
  /// `justfixit-agent` from a previous, force-quit app instance — must be
  /// detected as "running" by a brand-new `AgentProcess` that never spawned
  /// it (`child: None`). This is the actual bug: before the fix,
  /// `is_running()` only ever looked at `self.child`, so a fresh instance
  /// had no way to see an orphan and would spawn a second, redundant agent.
  #[tokio::test]
  async fn live_orphan_listener_is_detected_as_running() {
    let dir = tempfile::tempdir().unwrap();
    let socket_path = dir.path().join("agent.sock");

    // Accept connections in the background, exactly like a real agent
    // process holding the socket open.
    let _accept_task = spawn_accept_loop(&socket_path);

    let mut proc = AgentProcess::new("/bin/does-not-matter".into(), socket_path.clone());
    assert!(
      proc.is_running().await,
      "a live listener on the socket must be detected even with no local child handle"
    );
  }

  /// `start()` must not spawn a second agent when one is already live and
  /// serving the socket — it should detect the existing listener and return
  /// early instead. We can't spawn a real `justfixit-agent` binary in this
  /// test, so we assert the observable half of the contract: `start()`
  /// returns `Ok(())` without ever touching `self.child` (which would only
  /// happen via a real `spawn()` call) when a listener is already present.
  #[tokio::test]
  async fn start_does_not_spawn_when_socket_already_live() {
    let dir = tempfile::tempdir().unwrap();
    let socket_path = dir.path().join("agent.sock");

    let _accept_task = spawn_accept_loop(&socket_path);

    // Binary path deliberately invalid — if `start()` tried to spawn it,
    // this would fail with a spawn error instead of returning `Ok(())`.
    let mut proc = AgentProcess::new(
      "/definitely/does/not/exist/justfixit-agent".into(),
      socket_path.clone(),
    );
    let result = proc.start().await;
    assert!(
      result.is_ok(),
      "start() must adopt the live listener instead of trying to spawn: {result:?}"
    );
    assert!(
      proc.child.is_none(),
      "start() must not have attempted to spawn a new child when one was already live"
    );
  }

  /// `stop()` must not delete the socket file out from under a still-live
  /// listener it didn't spawn (adopted orphan case) — doing so would sever
  /// every future client from it while the process itself keeps running,
  /// manufacturing an unreachable zombie and defeating the whole fix.
  #[tokio::test]
  async fn stop_does_not_unlink_socket_of_live_unowned_listener() {
    let dir = tempfile::tempdir().unwrap();
    let socket_path = dir.path().join("agent.sock");

    let _accept_task = spawn_accept_loop(&socket_path);

    let mut proc = AgentProcess::new("/bin/does-not-matter".into(), socket_path.clone());
    assert!(proc.is_running().await); // adopt, without spawning
    assert!(proc.child.is_none());

    proc.stop().await;

    assert!(
      socket_path.exists(),
      "stop() must not delete the socket file of a listener it doesn't own"
    );
  }

  /// `stop()` on a genuinely stale socket (nothing listening, e.g. this
  /// instance's own child already exited) must still clean up the leftover
  /// file — the pre-existing behavior for the case this fix doesn't change.
  #[tokio::test]
  async fn stop_cleans_up_truly_stale_socket() {
    let dir = tempfile::tempdir().unwrap();
    let socket_path = dir.path().join("agent.sock");
    {
      let _listener = UnixListener::bind(&socket_path).unwrap();
    }
    assert!(socket_path.exists());

    let mut proc = AgentProcess::new("/bin/does-not-matter".into(), socket_path.clone());
    proc.stop().await;

    assert!(
      !socket_path.exists(),
      "stop() should remove a genuinely stale socket file"
    );
  }
}
