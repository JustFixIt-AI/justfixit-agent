//! Desktop shell logging: always-on file logging, tee'd to stderr.
//!
//! A GUI app launched by double-clicking in /Applications has no attached
//! terminal — `env_logger`'s stderr target goes nowhere a real user (or a
//! support session) could ever find it. Steam, VS Code, and most shipped
//! desktop apps solve this the same way: write a baseline log to a known
//! file location by default, and expose a debug/verbose toggle as a launch
//! option rather than requiring an env var just to get INFO-level output.
//!
//! `RUST_LOG` still overrides everything here for advanced/dev use.
//! `JUSTFIXIT_DEBUG=1` (same convention as justfixit-agent) bumps the
//! default from INFO to DEBUG without needing RUST_LOG at all.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;

const RETENTION_DAYS: i64 = 7;
const AGENT_OUTPUT_PREFIX: &str = "agent-stderr-";

#[cfg(unix)]
#[allow(unsafe_code)]
pub(crate) fn current_euid() -> u32 {
  // SAFETY: `geteuid` is a thread-safe POSIX syscall with no preconditions.
  unsafe { libc::geteuid() }
}

pub(crate) fn log_dir() -> PathBuf {
  dirs::home_dir()
    .map(|h| h.join(".justfixit").join("logs"))
    .unwrap_or_else(|| PathBuf::from("/nonexistent-justfixit-no-home"))
}

/// Create `dir` with `0o700` permissions on Unix and verify it is a real
/// directory owned by the current effective UID (never a symlink or another
/// local user's directory) (#193, #194).
pub(crate) fn ensure_private_dir(dir: &Path) -> io::Result<()> {
  #[cfg(unix)]
  {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    if fs::symlink_metadata(dir).is_err() {
      fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    }
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
      return Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "refusing to use symlink or non-directory for private state",
      ));
    }
    if meta.uid() != current_euid() {
      return Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "refusing to use private directory owned by another user",
      ));
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
  }
  #[cfg(not(unix))]
  {
    fs::create_dir_all(dir)
  }
}

/// Read a private UTF-8 file using `O_NOFOLLOW` on Unix, rejecting symlinks,
/// foreign-owned files, and files exceeding `max_bytes` (#193, #194).
pub(crate) fn read_private_string(path: &Path, max_bytes: u64) -> io::Result<String> {
  use std::io::Read;
  let meta = fs::symlink_metadata(path)?;
  if meta.file_type().is_symlink() || !meta.file_type().is_file() {
    return Err(io::Error::new(
      io::ErrorKind::InvalidInput,
      "refusing to read symlink or non-regular private file",
    ));
  }
  let mut opts = OpenOptions::new();
  opts.read(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.custom_flags(libc::O_NOFOLLOW);
  }
  let file = opts.open(path)?;
  let fd_meta = file.metadata()?;
  if !fd_meta.file_type().is_file() {
    return Err(io::Error::new(
      io::ErrorKind::InvalidInput,
      "private file target is not a regular file",
    ));
  }
  #[cfg(unix)]
  {
    use std::os::unix::fs::MetadataExt;
    if fd_meta.uid() != current_euid() {
      return Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "refusing to read private file owned by another user",
      ));
    }
  }
  if fd_meta.len() > max_bytes {
    return Err(io::Error::new(
      io::ErrorKind::InvalidData,
      "private file exceeds maximum allowed size",
    ));
  }
  let mut buf = Vec::new();
  file.take(max_bytes + 1).read_to_end(&mut buf)?;
  if buf.len() as u64 > max_bytes {
    return Err(io::Error::new(
      io::ErrorKind::InvalidData,
      "private file exceeds maximum allowed size",
    ));
  }
  String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Open an append-only private file (`0o600` + `O_NOFOLLOW` on Unix) so logs
/// cannot be read by other local users or redirected via symlink (#193).
pub(crate) fn open_private_append(path: &Path) -> io::Result<File> {
  if let Ok(meta) = fs::symlink_metadata(path) {
    if meta.file_type().is_symlink() {
      return Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "refusing to open symlink for private file",
      ));
    }
  }
  let mut opts = OpenOptions::new();
  opts.create(true).append(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
  }
  opts.open(path)
}

/// Atomically write a private file (`0o600` on Unix) in `path`'s parent directory
/// via `tempfile::NamedTempFile`, refusing to replace an existing symlink (#194).
pub(crate) fn write_private_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
  let parent = path.parent().ok_or_else(|| {
    io::Error::new(
      io::ErrorKind::InvalidInput,
      "private file path has no parent directory",
    )
  })?;
  ensure_private_dir(parent)?;
  if let Ok(meta) = fs::symlink_metadata(path) {
    if meta.file_type().is_symlink() {
      return Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "refusing to overwrite symlink",
      ));
    }
  }
  let mut tmp = tempfile::Builder::new()
    .prefix(".jfi-tmp-")
    .tempfile_in(parent)?;
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    tmp
      .as_file()
      .set_permissions(fs::Permissions::from_mode(0o600))?;
  }
  tmp.write_all(bytes)?;
  tmp.as_file().sync_all()?;
  tmp.persist(path).map_err(|e| e.error)?;
  Ok(())
}

fn debug_from_env() -> bool {
  std::env::var("JUSTFIXIT_DEBUG")
    .map(|v| matches!(v.to_lowercase().as_str(), "true" | "1" | "yes"))
    .unwrap_or(false)
}

/// Writes every record to both stderr (visible when run from a terminal)
/// and today's log file (visible regardless of how the app was launched).
struct Tee {
  file: File,
}

impl Write for Tee {
  fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
    let _ = io::stderr().write_all(buf);
    self.file.write_all(buf)?;
    Ok(buf.len())
  }

  fn flush(&mut self) -> io::Result<()> {
    let _ = io::stderr().flush();
    self.file.flush()
  }
}

/// Where the agent child's stdout and stderr go. They used to be pipes that
/// nothing read: once the kernel's pipe buffer filled, the agent blocked on
/// its next log line. A file can't fill that way, and unlike a pipe it stays
/// writable for an agent that outlives the app. Falls back to discarding the
/// output when the file can't be opened — never back to an unread pipe.
pub(crate) fn agent_output_stdio(dir: &Path) -> (Stdio, Stdio) {
  let date = chrono::Utc::now().format("%Y-%m-%d").to_string();
  let path = dir.join(format!("{AGENT_OUTPUT_PREFIX}{date}.log"));
  let opened = ensure_private_dir(dir)
    .and_then(|()| open_private_append(&path))
    .and_then(|out| Ok((out.try_clone()?, out)));
  match opened {
    Ok((out, err)) => (Stdio::from(out), Stdio::from(err)),
    Err(e) => {
      log::warn!("agent output not captured ({}): {e}", path.display());
      (Stdio::null(), Stdio::null())
    }
  }
}

/// Delete log files older than `RETENTION_DAYS`. Best-effort: never blocks
/// or fails startup.
fn rotate(dir: &Path) {
  let cutoff = (chrono::Utc::now() - chrono::Duration::days(RETENTION_DAYS))
    .format("%Y-%m-%d")
    .to_string();
  let Ok(entries) = fs::read_dir(dir) else {
    return;
  };
  for entry in entries.flatten() {
    let name = entry.file_name();
    let name = name.to_string_lossy();
    if let Some(date) = name
      .strip_prefix("desktop-")
      .or_else(|| name.strip_prefix(AGENT_OUTPUT_PREFIX))
      .and_then(|s| s.strip_suffix(".log"))
    {
      if date < cutoff.as_str() {
        let _ = fs::remove_file(entry.path());
      }
    }
  }
}

/// Build the base `env_logger` logger for `main()` to wrap in `SentryLogger`.
///
/// Always targets a dated file under `~/.justfixit/logs/desktop-{date}.log`,
/// tee'd to stderr. Falls back to stderr-only if the log directory or file
/// can't be opened (e.g. disk full, permissions) — logging must never
/// prevent the app from starting.
pub fn build_base_logger() -> env_logger::Logger {
  let default_level = if debug_from_env() { "debug" } else { "info" };
  let env = env_logger::Env::default().default_filter_or(default_level);
  let dir = log_dir();

  if let Err(e) = ensure_private_dir(&dir) {
    eprintln!(
      "warning: could not create log directory {}: {e} (stderr-only logging)",
      dir.display()
    );
    return env_logger::Builder::from_env(env).build();
  }
  rotate(&dir);

  let date = chrono::Utc::now().format("%Y-%m-%d").to_string();
  let path = dir.join(format!("desktop-{date}.log"));
  match open_private_append(&path) {
    Ok(file) => env_logger::Builder::from_env(env)
      .target(env_logger::Target::Pipe(Box::new(Tee { file })))
      .build(),
    Err(e) => {
      eprintln!(
        "warning: could not open log file {}: {e} (stderr-only logging)",
        path.display()
      );
      env_logger::Builder::from_env(env).build()
    }
  }
}

#[cfg(all(test, unix))]
mod tests {
  use super::*;

  fn agent_log(dir: &Path) -> String {
    let entry = fs::read_dir(dir)
      .unwrap()
      .flatten()
      .find(|e| {
        e.file_name()
          .to_string_lossy()
          .starts_with(AGENT_OUTPUT_PREFIX)
      })
      .expect("agent output file");
    fs::read_to_string(entry.path()).unwrap()
  }

  #[test]
  fn agent_stdout_and_stderr_land_in_the_dated_file() {
    let dir = tempfile::tempdir().unwrap();
    let logs = dir.path().join("logs");
    let (out, err) = agent_output_stdio(&logs);
    let status = std::process::Command::new("/bin/sh")
      .args(["-c", "echo to-stdout; echo to-stderr 1>&2"])
      .stdout(out)
      .stderr(err)
      .status()
      .unwrap();
    assert!(status.success());
    let text = agent_log(&logs);
    assert!(text.contains("to-stdout"), "{text}");
    assert!(text.contains("to-stderr"), "{text}");
  }

  /// Far more than a pipe buffer (64 KiB on macOS and Linux). With the old
  /// unread pipes this child would block forever on its write.
  #[test]
  fn output_larger_than_a_pipe_buffer_does_not_block_the_child() {
    let dir = tempfile::tempdir().unwrap();
    let (out, err) = agent_output_stdio(dir.path());
    let status = std::process::Command::new("/bin/sh")
      .args([
        "-c",
        "head -c 1048576 /dev/zero 1>&2; head -c 1048576 /dev/zero",
      ])
      .stdout(out)
      .stderr(err)
      .status()
      .unwrap();
    assert!(status.success());
    assert_eq!(agent_log(dir.path()).len(), 2 * 1_048_576);
  }

  #[test]
  fn an_unwritable_log_dir_discards_output_instead_of_failing() {
    let dir = tempfile::tempdir().unwrap();
    let blocker = dir.path().join("not-a-dir");
    fs::write(&blocker, b"x").unwrap();
    let (out, err) = agent_output_stdio(&blocker.join("logs"));
    let status = std::process::Command::new("/bin/sh")
      .args(["-c", "echo ignored; echo ignored 1>&2"])
      .stdout(out)
      .stderr(err)
      .status()
      .unwrap();
    assert!(status.success());
  }

  #[test]
  fn rotation_removes_old_agent_output_and_keeps_recent() {
    let dir = tempfile::tempdir().unwrap();
    let old = dir.path().join("agent-stderr-2000-01-01.log");
    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    let recent = dir.path().join(format!("agent-stderr-{today}.log"));
    fs::write(&old, b"x").unwrap();
    fs::write(&recent, b"x").unwrap();
    rotate(dir.path());
    assert!(!old.exists());
    assert!(recent.exists());
  }
}
