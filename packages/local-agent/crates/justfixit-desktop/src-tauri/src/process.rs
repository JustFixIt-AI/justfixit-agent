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

  /// True when `meta` describes a symlink or Windows reparse point (junction/symlink).
  fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
      return true;
    }
    #[cfg(windows)]
    {
      use std::os::windows::fs::MetadataExt;
      const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
      if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return true;
      }
    }
    false
  }

  /// Resolve the agent binary to execute at `start()` time.
  ///
  /// In release builds (or when `self.binary_path` does not exist yet in debug
  /// builds), prefers a bootstrap-installed regular, non-symlink/non-reparse
  /// binary under `<base>/bin/<agent_file>` (verifying `<base>/bin` is also not
  /// a symlink/reparse point) ONLY when it passes full `BUG-018` signed release
  /// record + HWM verification. Fails closed (`Err`) if an installed binary
  /// fails verification and no distinct bundled fallback exists (`P1-4`).
  pub(crate) fn resolve_launch_binary(&self) -> Result<PathBuf, String> {
    Self::resolve_launch_binary_for(
      self.socket_path.parent(),
      &self.binary_path,
      !cfg!(debug_assertions),
    )
  }

  pub(crate) fn resolve_launch_binary_for(
    base_dir: Option<&Path>,
    fallback: &Path,
    prefer_installed: bool,
  ) -> Result<PathBuf, String> {
    Self::resolve_launch_binary_for_with_keys(
      base_dir,
      fallback,
      prefer_installed,
      crate::bootstrap::trusted_signing_keys(),
      &crate::platform::detect_platform(),
      crate::bootstrap::AgentLaunchPolicy::default(),
    )
  }

  pub(crate) fn resolve_launch_binary_for_with_keys(
    base_dir: Option<&Path>,
    fallback: &Path,
    prefer_installed: bool,
    trusted_keys: &[[u8; 32]],
    expected_platform: &str,
    policy: crate::bootstrap::AgentLaunchPolicy,
  ) -> Result<PathBuf, String> {
    if !prefer_installed && fallback.is_file() {
      return Ok(fallback.to_path_buf());
    }
    if let Some(base_dir) = base_dir {
      let bin_dir = base_dir.join("bin");
      if let Ok(dir_meta) = std::fs::symlink_metadata(&bin_dir) {
        if dir_meta.file_type().is_dir() && !Self::is_symlink_or_reparse(&dir_meta) {
          let installed = bin_dir.join(crate::bootstrap::agent_file_name());
          if let Ok(meta) = std::fs::symlink_metadata(&installed) {
            if meta.file_type().is_file() && !Self::is_symlink_or_reparse(&meta) {
              // BUG-018 / P1-4: ALWAYS enforce binary signature + signed release
              // record (SHA-256 + platform binding) + bundled floor + monotonic
              // high-water-mark, even on restarts where `installed == fallback`
              // or when no bundled fallback exists!
              match crate::bootstrap::verify_installed_agent_for_launch_with_keys(
                &installed,
                crate::bootstrap::bundled_agent_version(),
                expected_platform,
                trusted_keys,
                policy,
              ) {
                Ok(_) => return Ok(installed),
                Err(reason) => {
                  if installed != fallback && fallback.is_file() {
                    log::warn!(
                      "installed agent failed signed version/downgrade check ({reason}); launching bundled agent"
                    );
                    return Ok(fallback.to_path_buf());
                  }
                  return Err(format!(
                    "installed agent {} failed signed version/downgrade check ({reason}) and no bundled fallback is available",
                    installed.display()
                  ));
                }
              }
            }
          }
        }
      }
    }
    if fallback.as_os_str().is_empty() {
      return Err("no verified agent binary available to launch".into());
    }
    Ok(fallback.to_path_buf())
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
  /// On Unix, connects to the Unix domain socket after verifying it is a
  /// non-symlink socket owned by the current effective UID, then checks
  /// `peer_cred().uid() == current_euid()`.
  ///
  /// On Windows, opens the per-user SID-scoped named pipe with
  /// `SECURITY_ANONYMOUS` SQOS (`security_qos_flags(0)`) and verifies the pipe
  /// owner SID via `ipc::verify_named_pipe_owner` (failing closed on persistent
  /// `ERROR_PIPE_BUSY` so a rogue squatter cannot spoof liveness).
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

  #[cfg(windows)]
  async fn socket_has_listener(path: &Path) -> bool {
    use tokio::net::windows::named_pipe::ClientOptions;

    const ERROR_PIPE_BUSY: i32 = 231;

    let Ok(name) = crate::ipc::pipe_name(path) else {
      return false;
    };

    for attempt in 0..3 {
      // `security_qos_flags(0)` requests SECURITY_ANONYMOUS (Tokio ORs
      // SECURITY_SQOS_PRESENT) so a rogue pipe listener cannot impersonate
      // this client before `verify_named_pipe_owner` executes.
      match ClientOptions::new().security_qos_flags(0).open(&name) {
        Ok(client) => return crate::ipc::verify_named_pipe_owner(&client).is_ok(),
        Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
          // Another client is briefly occupying the pipe instance while the
          // server spins up the next instance. Retry briefly, but fail closed
          // (`false`) if we never obtain an owner-verified handle.
          if attempt < 2 {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            continue;
          }
          return false;
        }
        Err(_) => return false,
      }
    }
    false
  }

  #[cfg(not(any(unix, windows)))]
  async fn socket_has_listener(path: &Path) -> bool {
    path.exists()
  }

  /// Blocking counterpart of [`Self::socket_has_listener`] for use from
  /// `Drop` (Unix socket cleanup only; Windows named pipes are kernel objects).
  #[cfg(unix)]
  fn socket_has_listener_blocking(path: &Path) -> bool {
    if !Self::socket_owned_by_current_user(path) {
      return false;
    }
    std::os::unix::net::UnixStream::connect(path).is_ok()
  }

  pub async fn start(&mut self) -> Result<(), String> {
    if self.is_running().await {
      return Ok(());
    }

    // `is_running()` just confirmed nothing answers on the IPC endpoint, so any
    // leftover `.sock` (Unix) or `.secret` (Unix & Windows) file is stale from a
    // crashed prior run. Refuse symlinks and clear stale files before spawning.
    let secret_path = self.socket_path.with_extension("secret");
    if let Ok(meta) = std::fs::symlink_metadata(&secret_path) {
      if meta.file_type().is_symlink() {
        return Err("refusing to remove symlink at agent secret path".into());
      }
      if meta.file_type().is_file() {
        let _ = tokio::fs::remove_file(&secret_path).await;
      }
    }
    #[cfg(unix)]
    let _ = tokio::fs::remove_file(&self.socket_path).await;

    let local_only = crate::settings::is_local_only_active();
    let child_env = if local_only {
      log::info!(
        "[process] local-only mode enabled — propagating JUSTFIXIT_LOCAL_ONLY=1 and stripping hosted URLs"
      );
      build_agent_child_env(true, "", "", !cfg!(debug_assertions))
    } else {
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
      // Catalog base for the agent's package sync. Explicit override (debug
      // builds only), else the base bootstrap derived from the verified
      // manifest, else the built-in published catalog.
      let catalog_url = crate::bootstrap::catalog_base_url();
      build_agent_child_env(false, &api_url, &catalog_url, !cfg!(debug_assertions))
    };

    let (stdout, stderr) = crate::logging::agent_output_stdio(&crate::logging::log_dir());
    // Re-resolve ~/.justfixit/bin/<agent> dynamically at launch time so a binary
    // downloaded during bootstrap on first run is never shadowed by an older
    // bundled helper resolved before bootstrap ran, and a downgraded/unverified
    // installed binary fails closed (`BUG-018`, `P1-4`).
    let launch_binary = self.resolve_launch_binary()?;
    let mut cmd = Command::new(&launch_binary);
    cmd
      .arg("--ipc")
      .arg(&self.socket_path)
      .stdin(Stdio::null())
      .stdout(stdout)
      .stderr(stderr)
      .kill_on_drop(true);
    // Prevent a black console window from flashing when spawning the agent on Windows.
    #[cfg(windows)]
    {
      const CREATE_NO_WINDOW: u32 = 0x0800_0000;
      cmd.creation_flags(CREATE_NO_WINDOW);
    }
    for (key, value) in &child_env.set {
      cmd.env(key, value);
    }
    for key in &child_env.remove {
      cmd.env_remove(key);
    }

    // In release builds (#189, BUG-018, P1-4), enforce cryptographic
    // verification immediately before `spawn()` to minimize TOCTOU:
    // - Installed `~/.justfixit/bin/<agent>` undergoes full single-read
    //   `verify_installed_agent_for_launch` (binary `.sig` + `.release.json`
    //   SHA-256/platform + bundled floor + monotonic HWM).
    // - Bundled helper undergoes `verify_installed_agent_binary`.
    #[cfg(not(debug_assertions))]
    {
      let installed_path = self
        .socket_path
        .parent()
        .map(|p| p.join("bin").join(crate::bootstrap::agent_file_name()));
      if installed_path.as_deref() == Some(launch_binary.as_path()) {
        crate::bootstrap::verify_installed_agent_for_launch(
          &launch_binary,
          crate::bootstrap::bundled_agent_version(),
          crate::bootstrap::AgentLaunchPolicy::default(),
        )?;
      } else {
        crate::bootstrap::verify_installed_agent_binary(&launch_binary)?;
      }
    }

    let child = cmd
      .spawn()
      .map_err(|e| format!("failed to spawn agent: {e}"))?;

    self.child = Some(child);

    // Wait for BOTH the IPC listener AND a valid private `agent.secret` file
    // (`O_NOFOLLOW`, owner-checked regular file), failing fast if the child exits.
    for _ in 0..30 {
      tokio::time::sleep(std::time::Duration::from_millis(100)).await;
      if Self::socket_has_listener(&self.socket_path).await
        && crate::logging::read_private_string(&secret_path, 1024).is_ok()
      {
        return Ok(());
      }
      if let Some(child) = self.child.as_mut() {
        if child.try_wait().ok().flatten().is_some() {
          self.child = None;
          return Err("agent process exited before IPC listener was ready".into());
        }
      }
    }

    // Listener didn't answer within 3s, but the process may still be finishing startup
    if self.is_running().await {
      Ok(())
    } else {
      Err("agent process exited before IPC listener was created".into())
    }
  }

  pub async fn stop(&mut self) {
    if let Some(mut child) = self.child.take() {
      // We spawned this child ourselves, so we can actually kill it — and,
      // since we know it (and only it) owns the Unix socket, it's safe to
      // unconditionally clean up the file afterward.
      let _ = child.kill().await;
      let _ = child.wait().await;
      #[cfg(unix)]
      let _ = tokio::fs::remove_file(&self.socket_path).await;
      return;
    }

    // No child handle: either `start()` was never called on this instance,
    // or `is_running()` adopted an agent this instance didn't spawn (e.g. an
    // orphan left behind by a previous, force-quit app instance). Only clean
    // up a stale Unix socket file when nothing actually answers.
    #[cfg(unix)]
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
      // through to the socket/pipe check below (in case something else is now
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
      // We spawned this child; safe to unconditionally clean up its Unix socket.
      #[cfg(unix)]
      let _ = std::fs::remove_file(&self.socket_path);
      return;
    }
    // Same reasoning as `stop()`: no child handle means we never spawned
    // whatever (if anything) is serving this Unix socket, so only remove the
    // file if nothing actually answers on it.
    #[cfg(unix)]
    if !Self::socket_has_listener_blocking(&self.socket_path) {
      let _ = std::fs::remove_file(&self.socket_path);
    }
  }
}

/// Environment mutations applied when spawning the `justfixit-agent` child process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AgentChildEnv {
  /// Variables explicitly set via `Command::env`.
  pub set: Vec<(&'static str, String)>,
  /// Variables explicitly stripped via `Command::env_remove`.
  pub remove: Vec<&'static str>,
}

/// Build the child-process environment for `justfixit-agent` (`ISSUE-009`).
///
/// - When `local_only` is `true`: sets `JUSTFIXIT_LOCAL_ONLY=1` and removes
///   `JUSTFIXIT_API_URL` and `JUSTFIXIT_CATALOG_URL` so the spawned agent never
///   receives or inherits hosted endpoints (`api.justfixit.ai` / `updates.justfixit.ai`).
/// - When `local_only` is `false`: preserves standard hosted behavior by setting
///   `JUSTFIXIT_API_URL` and `JUSTFIXIT_CATALOG_URL`.
/// - When `strip_release_overrides` is `true`: strips `JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX`.
pub(crate) fn build_agent_child_env(
  local_only: bool,
  api_url: &str,
  catalog_url: &str,
  strip_release_overrides: bool,
) -> AgentChildEnv {
  let mut set = Vec::new();
  let mut remove = Vec::new();

  if local_only {
    set.push((crate::settings::LOCAL_ONLY_ENV, "1".to_string()));
    remove.push("JUSTFIXIT_API_URL");
    remove.push("JUSTFIXIT_CATALOG_URL");
  } else {
    set.push(("JUSTFIXIT_API_URL", api_url.to_string()));
    set.push(("JUSTFIXIT_CATALOG_URL", catalog_url.to_string()));
  }

  if strip_release_overrides {
    remove.push("JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX");
  }

  AgentChildEnv { set, remove }
}

#[cfg(test)]
mod child_env_tests {
  use super::*;

  #[test]
  fn local_only_child_env_propagates_flag_and_strips_hosted_urls() {
    let local_env = build_agent_child_env(
      true,
      "https://api.justfixit.ai",
      "https://updates.justfixit.ai/releases/catalog-v2026.10.03",
      true,
    );
    assert_eq!(
      local_env.set,
      vec![(crate::settings::LOCAL_ONLY_ENV, "1".to_string())]
    );
    assert!(local_env.remove.contains(&"JUSTFIXIT_API_URL"));
    assert!(local_env.remove.contains(&"JUSTFIXIT_CATALOG_URL"));
    assert!(local_env
      .remove
      .contains(&"JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX"));
    assert!(
      !local_env
        .set
        .iter()
        .any(|(k, _)| *k == "JUSTFIXIT_API_URL" || *k == "JUSTFIXIT_CATALOG_URL"),
      "local_only must never set hosted API or catalog URLs on the child"
    );

    let hosted_env = build_agent_child_env(
      false,
      "https://api.justfixit.ai",
      "https://updates.justfixit.ai/releases/catalog-v2026.10.03",
      false,
    );
    assert_eq!(
      hosted_env.set,
      vec![
        ("JUSTFIXIT_API_URL", "https://api.justfixit.ai".to_string()),
        (
          "JUSTFIXIT_CATALOG_URL",
          "https://updates.justfixit.ai/releases/catalog-v2026.10.03".to_string()
        ),
      ]
    );
    assert!(hosted_env.remove.is_empty());
  }
}

// Unix-only: these tests directly exercise std::os::unix::net::UnixListener
// to simulate a live/stale socket; Windows named-pipe liveness is tested in
// `windows_tests` below.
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

  #[test]
  fn resolve_launch_binary_prefers_installed_bin_over_fallback() {
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};

    let dir = tempfile::tempdir().unwrap();
    let socket_path = dir.path().join("agent.sock");
    let fallback = dir.path().join("bundled-fallback-agent");
    std::fs::write(&fallback, b"#!/bin/sh\n").unwrap();
    let proc = AgentProcess::new(fallback.clone(), socket_path);

    let key = SigningKey::from_bytes(&[0x88u8; 32]);
    let trusted = [key.verifying_key().to_bytes()];
    let platform_key = crate::platform::detect_platform();

    let sign_installed = |path: &Path, bytes: &[u8], version: &str| {
      std::fs::write(path, bytes).unwrap();
      let bin_sig = hex::encode(key.sign(bytes).to_bytes());
      std::fs::write(crate::bootstrap::agent_signature_path(path), bin_sig).unwrap();
      let record = crate::bootstrap::AgentReleaseRecord {
        agent_version: version.to_string(),
        platform: platform_key.clone(),
        sha256: format!("{:x}", Sha256::digest(bytes)),
      };
      let rec_bytes = serde_json::to_vec(&record).unwrap();
      let mut payload =
        Vec::with_capacity(crate::bootstrap::AGENT_RELEASE_SIG_DOMAIN.len() + rec_bytes.len());
      payload.extend_from_slice(crate::bootstrap::AGENT_RELEASE_SIG_DOMAIN);
      payload.extend_from_slice(&rec_bytes);
      let rec_sig = hex::encode(key.sign(&payload).to_bytes());
      std::fs::write(crate::bootstrap::agent_release_record_path(path), rec_bytes).unwrap();
      std::fs::write(crate::bootstrap::agent_release_sig_path(path), rec_sig).unwrap();
    };

    // Before bootstrap installs bin/<agent>, falls back to constructor path.
    assert_eq!(
      AgentProcess::resolve_launch_binary_for_with_keys(
        Some(dir.path()),
        &fallback,
        true,
        &trusted,
        &platform_key,
        crate::bootstrap::AgentLaunchPolicy::default(),
      )
      .unwrap(),
      fallback
    );

    // Once bootstrap writes <base>/bin/<agent>, an unsigned/forged `.version`
    // MUST fail closed and keep the bundled fallback (BUG-018).
    let bin_dir = dir.path().join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let installed = bin_dir.join(crate::bootstrap::agent_file_name());
    std::fs::write(&installed, b"#!/bin/sh\n").unwrap();
    let version_path = crate::bootstrap::agent_version_path(&installed);
    std::fs::write(&version_path, b"9.9.9").unwrap();
    assert_eq!(
      AgentProcess::resolve_launch_binary_for_with_keys(
        Some(dir.path()),
        &fallback,
        true,
        &trusted,
        &platform_key,
        crate::bootstrap::AgentLaunchPolicy::default(),
      )
      .unwrap(),
      fallback
    );

    // Signed older version < bundled floor: fallback wins.
    sign_installed(&installed, b"#!/bin/sh\n# old\n", "0.0.1");
    assert_eq!(
      AgentProcess::resolve_launch_binary_for_with_keys(
        Some(dir.path()),
        &fallback,
        true,
        &trusted,
        &platform_key,
        crate::bootstrap::AgentLaunchPolicy::default(),
      )
      .unwrap(),
      fallback
    );

    // Signed version >= bundled floor: installed wins and advances HWM.
    sign_installed(&installed, b"#!/bin/sh\n# 0.8.0\n", "0.8.0");
    assert_eq!(
      AgentProcess::resolve_launch_binary_for_with_keys(
        Some(dir.path()),
        &fallback,
        true,
        &trusted,
        &platform_key,
        crate::bootstrap::AgentLaunchPolicy::default(),
      )
      .unwrap(),
      installed
    );

    // Downgrade below persisted HWM (0.5.0 < 0.8.0, even though >= bundled 0.1.5) fails closed.
    sign_installed(&installed, b"#!/bin/sh\n# 0.5.0\n", "0.5.0");
    assert_eq!(
      AgentProcess::resolve_launch_binary_for_with_keys(
        Some(dir.path()),
        &fallback,
        true,
        &trusted,
        &platform_key,
        crate::bootstrap::AgentLaunchPolicy::default(),
      )
      .unwrap(),
      fallback
    );

    // P1-4 restart/no-bundle regression: when `fallback == installed` OR when
    // no bundled fallback file exists, a downgraded installed binary MUST return
    // `Err(...)` instead of bypassing HWM verification!
    assert!(
      AgentProcess::resolve_launch_binary_for_with_keys(
        Some(dir.path()),
        &installed,
        true,
        &trusted,
        &platform_key,
        crate::bootstrap::AgentLaunchPolicy::default(),
      )
      .is_err(),
      "restart with downgraded installed binary (fallback == installed) must fail closed"
    );
    let missing_fallback = dir.path().join("no-such-bundled-helper");
    assert!(
      AgentProcess::resolve_launch_binary_for_with_keys(
        Some(dir.path()),
        &missing_fallback,
        true,
        &trusted,
        &platform_key,
        crate::bootstrap::AgentLaunchPolicy::default(),
      )
      .is_err(),
      "downgraded installed binary with missing bundled fallback must fail closed"
    );

    // Explicit local rollback opt-in allows 0.5.0 (>= bundled floor).
    assert_eq!(
      AgentProcess::resolve_launch_binary_for_with_keys(
        Some(dir.path()),
        &fallback,
        true,
        &trusted,
        &platform_key,
        crate::bootstrap::AgentLaunchPolicy {
          allow_local_rollback: true,
        },
      )
      .unwrap(),
      installed
    );

    // In debug builds (`prefer_installed = false`), an existing dev binary is preserved.
    assert_eq!(proc.resolve_launch_binary().unwrap(), fallback);
  }
}

#[cfg(all(test, windows))]
mod windows_tests {
  use super::*;
  use tokio::net::windows::named_pipe::ServerOptions;

  #[tokio::test]
  async fn missing_named_pipe_is_not_reported_as_running() {
    let dir = tempfile::tempdir().unwrap();
    let unique = format!("jfi-absent-{}.sock", std::process::id());
    let socket_path = dir.path().join(unique);
    let mut proc = AgentProcess::new(r"C:\does-not-exist\agent.exe".into(), socket_path);
    assert!(
      !proc.is_running().await,
      "absent Windows named pipe must not be reported as running"
    );
  }

  #[tokio::test]
  async fn live_named_pipe_listener_is_detected_and_adopted_by_start() {
    let dir = tempfile::tempdir().unwrap();
    let unique = format!("jfi-live-{}.sock", std::process::id());
    let socket_path = dir.path().join(unique);
    let pipe = crate::ipc::pipe_name(&socket_path).expect("derive pipe name");

    let server = ServerOptions::new()
      .first_pipe_instance(true)
      .create(&pipe)
      .expect("bind test named pipe");

    // Keep the pipe server accepting connections in the background.
    let accept_task = tokio::spawn(async move {
      let mut current = server;
      for _ in 0..4 {
        if current.connect().await.is_err() {
          break;
        }
        let Ok(next) = ServerOptions::new().create(&pipe) else {
          break;
        };
        current = next;
      }
    });

    let mut proc = AgentProcess::new(
      r"C:\definitely-missing\justfixit-agent.exe".into(),
      socket_path,
    );
    assert!(
      proc.is_running().await,
      "live Windows named pipe listener must be detected even without an on-disk .sock file"
    );
    assert!(
      proc.start().await.is_ok(),
      "start() must adopt an existing live named pipe listener without spawning"
    );
    assert!(proc.child.is_none());

    accept_task.abort();
  }
}
