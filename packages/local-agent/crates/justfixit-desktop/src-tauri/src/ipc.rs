use log::warn;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::net::UnixStream;

/// Underlying IPC transport: Unix domain socket on Unix, named pipe on Windows.
#[cfg(unix)]
type RawStream = UnixStream;
#[cfg(windows)]
type RawStream = tokio::net::windows::named_pipe::NamedPipeClient;

#[cfg(windows)]
#[allow(unsafe_code)]
fn current_user_sid_string() -> std::io::Result<String> {
  use std::ffi::c_void;
  use windows::core::PWSTR;
  use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
  use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
  use windows::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
  use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

  struct HandleGuard(HANDLE);
  impl Drop for HandleGuard {
    fn drop(&mut self) {
      if !self.0.is_invalid() {
        // SAFETY: owned token handle from `OpenProcessToken`.
        let _ = unsafe { CloseHandle(self.0) };
      }
    }
  }
  struct LocalFreeGuard(*mut c_void);
  impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
      if !self.0.is_null() {
        // SAFETY: buffer allocated by Win32 `ConvertSidToStringSidW`.
        let _ = unsafe { LocalFree(HLOCAL(self.0)) };
      }
    }
  }

  let mut token = HANDLE::default();
  // SAFETY: `GetCurrentProcess()` returns a valid pseudo-handle.
  unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.map_err(|e| {
    std::io::Error::new(
      std::io::ErrorKind::PermissionDenied,
      format!("OpenProcessToken failed: {e}"),
    )
  })?;
  let _token_guard = HandleGuard(token);

  let mut needed_len: u32 = 0;
  let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut needed_len) };
  if (needed_len as usize) < std::mem::size_of::<TOKEN_USER>() || needed_len > 64 * 1024 {
    return Err(std::io::Error::new(
      std::io::ErrorKind::PermissionDenied,
      "GetTokenInformation returned invalid buffer length",
    ));
  }
  let mut buf = vec![0usize; (needed_len as usize).div_ceil(std::mem::size_of::<usize>())];
  let buf_bytes = (buf.len() * std::mem::size_of::<usize>()) as u32;
  // SAFETY: `buf` is pointer-aligned and `buf_bytes >= needed_len`.
  unsafe {
    GetTokenInformation(
      token,
      TokenUser,
      Some(buf.as_mut_ptr().cast::<c_void>()),
      buf_bytes,
      &mut needed_len,
    )
  }
  .map_err(|e| {
    std::io::Error::new(
      std::io::ErrorKind::PermissionDenied,
      format!("GetTokenInformation(TokenUser) failed: {e}"),
    )
  })?;

  // SAFETY: `GetTokenInformation` initialized `TOKEN_USER` at the start of `buf`.
  let token_user = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<TOKEN_USER>()) };
  let mut sid_wstr = PWSTR::null();
  // SAFETY: `token_user.User.Sid` points into `buf`, which stays live.
  unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_wstr) }.map_err(|e| {
    std::io::Error::new(
      std::io::ErrorKind::PermissionDenied,
      format!("ConvertSidToStringSidW failed: {e}"),
    )
  })?;
  let _sid_guard = LocalFreeGuard(sid_wstr.0.cast::<c_void>());
  // SAFETY: NUL-terminated UTF-16 string from `ConvertSidToStringSidW`.
  unsafe { sid_wstr.to_string() }.map_err(|e| {
    std::io::Error::new(
      std::io::ErrorKind::InvalidData,
      format!("invalid UTF-16 SID string: {e}"),
    )
  })
}

/// Verify that a connected Windows named pipe is owned by the current user SID
/// or LocalSystem (`S-1-5-18`) before transmitting `agent.secret` (#193).
#[cfg(windows)]
#[allow(unsafe_code)]
pub(crate) fn verify_named_pipe_owner(
  client: &tokio::net::windows::named_pipe::NamedPipeClient,
) -> Result<(), IpcError> {
  use std::ffi::c_void;
  use std::os::windows::io::AsRawHandle;
  use windows::core::PWSTR;
  use windows::Win32::Foundation::{LocalFree, ERROR_SUCCESS, HANDLE, HLOCAL};
  use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetSecurityInfo, SE_KERNEL_OBJECT,
  };
  use windows::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};

  struct LocalFreeGuard(*mut c_void);
  impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
      if !self.0.is_null() {
        let _ = unsafe { LocalFree(HLOCAL(self.0)) };
      }
    }
  }

  let expected_sid = current_user_sid_string()
    .map_err(|e| IpcError::ConnectionFailed(format!("failed to resolve current user SID: {e}")))?;

  let mut owner_sid = PSID::default();
  let mut sd = PSECURITY_DESCRIPTOR::default();
  // SAFETY: `client.as_raw_handle()` is a valid open kernel handle for the duration of this call.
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
    return Err(IpcError::ConnectionFailed(format!(
      "GetSecurityInfo failed for IPC named pipe (error {})",
      err.0
    )));
  }

  let mut sid_wstr = PWSTR::null();
  // SAFETY: `owner_sid` points inside `sd`, which stays alive via `_sd_guard`.
  unsafe { ConvertSidToStringSidW(owner_sid, &mut sid_wstr) }
    .map_err(|e| IpcError::ConnectionFailed(format!("failed to convert pipe owner SID: {e}")))?;
  let _sid_guard = LocalFreeGuard(sid_wstr.0.cast::<c_void>());
  let owner_str = unsafe { sid_wstr.to_string() }
    .map_err(|e| IpcError::ConnectionFailed(format!("invalid UTF-16 pipe owner SID: {e}")))?;

  // Allow current user SID, LocalSystem (`S-1-5-18`), and BUILTIN\Administrators
  // (`S-1-5-32-544`, default `TokenOwner` when running as an elevated admin).
  if owner_str != expected_sid && owner_str != "S-1-5-18" && owner_str != "S-1-5-32-544" {
    return Err(IpcError::ConnectionFailed(
      "IPC named pipe owner SID mismatch — refusing untrusted listener".into(),
    ));
  }
  Ok(())
}

/// Derive the Windows named-pipe name from the socket path, scoped per user SID.
/// MUST match the agent server's derivation in `justfixit-agent`'s `ipc_server::pipe_name`.
#[cfg(windows)]
pub(crate) fn pipe_name(socket_path: &std::path::Path) -> Result<String, IpcError> {
  use sha2::{Digest, Sha256};
  let stem = socket_path
    .file_stem()
    .and_then(|s| s.to_str())
    .unwrap_or("agent");
  let sid = current_user_sid_string()
    .map_err(|e| IpcError::ConnectionFailed(format!("failed to resolve current user SID: {e}")))?;
  let hash: String = Sha256::digest(sid.as_bytes())
    .iter()
    .take(8)
    .map(|b| format!("{b:02x}"))
    .collect();
  Ok(format!(r"\\.\pipe\justfixit-{stem}-{hash}"))
}

#[derive(Debug, thiserror::Error)]
pub enum IpcError {
  #[error("not connected to agent")]
  NotConnected,
  #[error("connection failed: {0}")]
  ConnectionFailed(String),
  #[error("send failed: {0}")]
  SendFailed(String),
  #[error("read failed: {0}")]
  ReadFailed(String),
  #[error("parse error: {0}")]
  ParseError(String),
  #[error("RPC error {code}: {message}")]
  RpcError { code: i32, message: String },
  /// The agent did not answer within the method's budget. The text is shown to
  /// people (commands surface `to_string()`), so it says what happened in
  /// plain words; the method name and budget are for support logs.
  #[error("timed out: the repair engine did not answer in time ({method}, {secs}s). It may be busy — please try again.")]
  Timeout { method: String, secs: u64 },
}

impl IpcError {
  /// Transport failures where the request most likely never reached the agent
  /// (or the connection died), so reconnecting and resending is reasonable.
  fn is_transport(&self) -> bool {
    matches!(
      self,
      Self::NotConnected | Self::ConnectionFailed(_) | Self::SendFailed(_) | Self::ReadFailed(_)
    )
  }
}

/// Methods that change the machine or consume a single-use consent token.
/// They are never resent after the request may have been delivered: a second
/// copy would either run a fix twice or fail with "invalid or expired consent
/// token" and hide the real outcome of the first.
const MUTATING_METHODS: &[&str] = &[
  "minecraft_apply_fix",
  "approve_and_execute_fix",
  "discover_and_fix",
  "rollback_fix",
  "download_model",
];

/// Upper bound on how long the shell waits for the agent to answer `method`.
///
/// Before 0.1.3 there was no bound at all: `read_line` waited forever, and
/// because every call shares one connection behind a mutex, one stuck
/// `minecraft_scan_issues` froze every later call (health polls included) —
/// the UI sat on "Checking..." with no way out. Budgets are per method because
/// a fix legitimately takes minutes and a health check never should.
pub fn timeout_for(method: &str) -> std::time::Duration {
  use std::time::Duration;
  let secs = match method {
    "download_model" => 30 * 60,
    "minecraft_apply_fix" | "approve_and_execute_fix" | "discover_and_fix" | "rollback_fix" => {
      10 * 60
    }
    "diagnose" | "scan" | "propose_fix" | "steam_verify_launch" => 3 * 60,
    "minecraft_scan_issues" | "minecraft_detect_instances" | "steam_scan" | "steam_diagnose" => 60,
    _ => 15,
  };
  Duration::from_secs(secs)
}

#[derive(Serialize)]
struct JsonRpcRequest<'a> {
  jsonrpc: &'static str,
  id: u64,
  method: &'a str,
  #[serde(skip_serializing_if = "Option::is_none")]
  params: Option<Value>,
}

#[derive(Deserialize)]
struct JsonRpcResponse {
  #[allow(dead_code)]
  jsonrpc: String,
  id: Option<u64>,
  result: Option<Value>,
  error: Option<JsonRpcError>,
}

#[derive(Deserialize)]
struct JsonRpcError {
  code: i32,
  message: String,
}

type StreamPair = (
  BufReader<tokio::io::ReadHalf<RawStream>>,
  tokio::io::WriteHalf<RawStream>,
);

pub struct AgentIpc {
  socket_path: PathBuf,
  stream: tokio::sync::Mutex<Option<StreamPair>>,
  next_id: AtomicU64,
  ipc_secret: tokio::sync::Mutex<Option<String>>,
  reconnect_delay: tokio::sync::Mutex<std::time::Duration>,
}

/// Maximum allowed IPC response line length (16 MiB) to prevent OOM from a
/// misbehaving or rogue peer (#193).
const MAX_IPC_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

#[cfg(unix)]
#[allow(unsafe_code)]
fn current_euid() -> u32 {
  // SAFETY: `geteuid` is a thread-safe POSIX syscall with no preconditions.
  unsafe { libc::geteuid() }
}

impl AgentIpc {
  const BACKOFF_INITIAL: std::time::Duration = std::time::Duration::from_millis(100);
  const BACKOFF_MAX: std::time::Duration = std::time::Duration::from_secs(10);

  pub fn new(socket_path: PathBuf) -> Self {
    Self {
      socket_path,
      stream: tokio::sync::Mutex::new(None),
      next_id: AtomicU64::new(1),
      ipc_secret: tokio::sync::Mutex::new(None),
      reconnect_delay: tokio::sync::Mutex::new(Self::BACKOFF_INITIAL),
    }
  }

  /// Read the IPC shared secret from the agent's secret file via `O_NOFOLLOW`
  /// (refusing symlinks, foreign-owned files, and oversized files).
  fn read_ipc_secret(socket_path: &std::path::Path) -> Option<String> {
    let secret_path = socket_path.with_extension("secret");
    match crate::logging::read_private_string(&secret_path, 1024) {
      Ok(s) => Some(s.trim().to_string()),
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
      Err(e) => {
        warn!("[ipc] refusing to read agent secret: {e}");
        None
      }
    }
  }

  async fn open_stream(&self) -> Result<StreamPair, IpcError> {
    #[cfg(unix)]
    let conn = {
      use std::os::unix::fs::{FileTypeExt, MetadataExt};
      let meta = std::fs::symlink_metadata(&self.socket_path)
        .map_err(|e| IpcError::ConnectionFailed(e.to_string()))?;
      if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
        return Err(IpcError::ConnectionFailed(
          "IPC socket path is not a Unix socket".into(),
        ));
      }
      if meta.uid() != current_euid() {
        return Err(IpcError::ConnectionFailed(
          "IPC socket is not owned by the current user".into(),
        ));
      }
      let stream = UnixStream::connect(&self.socket_path)
        .await
        .map_err(|e| IpcError::ConnectionFailed(e.to_string()))?;
      let cred = stream
        .peer_cred()
        .map_err(|e| IpcError::ConnectionFailed(format!("failed to verify IPC peer UID: {e}")))?;
      if cred.uid() != current_euid() {
        return Err(IpcError::ConnectionFailed(
          "IPC peer UID mismatch — refusing untrusted listener".into(),
        ));
      }
      stream
    };

    #[cfg(windows)]
    let conn = {
      use tokio::net::windows::named_pipe::ClientOptions;
      const ERROR_PIPE_BUSY: i32 = 231;
      let name = pipe_name(&self.socket_path)?;
      // SECURITY_ANONYMOUS (`0`, with Tokio applying `SECURITY_SQOS_PRESENT`)
      // prevents a rogue pipe squatter from impersonating this process before
      // `verify_named_pipe_owner` runs. Retry briefly on ERROR_PIPE_BUSY while
      // the agent allocates the next pipe instance under concurrent IPC calls.
      let mut last_err = None;
      let mut opened = None;
      for attempt in 0..5u32 {
        match ClientOptions::new().security_qos_flags(0).open(&name) {
          Ok(client) => {
            opened = Some(client);
            break;
          }
          Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempt < 4 => {
            last_err = Some(e);
            tokio::time::sleep(std::time::Duration::from_millis(
              25 * u64::from(attempt + 1),
            ))
            .await;
          }
          Err(e) => {
            last_err = Some(e);
            break;
          }
        }
      }
      let client = opened.ok_or_else(|| {
        IpcError::ConnectionFailed(
          last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "named pipe busy".to_string()),
        )
      })?;
      verify_named_pipe_owner(&client)?;
      client
    };

    let (read_half, write_half) = tokio::io::split(conn);
    Ok((BufReader::new(read_half), write_half))
  }

  pub async fn connect(&self) -> Result<(), IpcError> {
    let pair = self.open_stream().await?;

    // Read the shared secret on connect/reconnect
    let secret = Self::read_ipc_secret(&self.socket_path);
    *self.ipc_secret.lock().await = secret;

    let mut guard = self.stream.lock().await;
    *guard = Some(pair);
    Ok(())
  }

  pub async fn is_connected(&self) -> bool {
    self.stream.lock().await.is_some()
  }

  pub async fn disconnect(&self) {
    let mut guard = self.stream.lock().await;
    *guard = None;
  }

  pub async fn call(&self, method: &str, params: Option<Value>) -> Result<Value, IpcError> {
    self
      .call_with_timeout(method, params, timeout_for(method))
      .await
  }

  /// [`Self::call`] with an explicit budget (tests use short ones).
  pub async fn call_with_timeout(
    &self,
    method: &str,
    params: Option<Value>,
    budget: std::time::Duration,
  ) -> Result<Value, IpcError> {
    match self.call_inner(method, params.clone(), budget).await {
      (Ok(v), _) => {
        // Reset backoff on success
        *self.reconnect_delay.lock().await = Self::BACKOFF_INITIAL;
        Ok(v)
      }
      // Startup race or agent restart with a rotated `agent.secret`: `-32001`
      // is rejected BEFORE any handler executes, so reloading `agent.secret`
      // and retrying once is safe even for mutating methods. Skip the retry if
      // the on-disk secret is missing or unchanged so we don't burn a second
      // strike against `MAX_CONSECUTIVE_AUTH_FAILURES`.
      (Err(err @ IpcError::RpcError { code: -32001, .. }), _) => {
        let fresh = Self::read_ipc_secret(&self.socket_path);
        let changed = {
          let mut guard = self.ipc_secret.lock().await;
          if fresh.is_some() && *guard != fresh {
            *guard = fresh;
            true
          } else {
            false
          }
        };
        if changed {
          self.call_inner(method, params, budget).await.0
        } else {
          Err(err)
        }
      }
      // Only transport failures are worth a reconnect. An RPC error is the
      // agent's real answer, and a timeout already spent the whole budget.
      (Err(e), used_shared) if e.is_transport() => {
        let may_have_been_delivered = matches!(e, IpcError::ReadFailed(_));
        if may_have_been_delivered && MUTATING_METHODS.contains(&method) {
          if used_shared {
            self.disconnect().await;
          }
          return Err(e);
        }
        // Exponential backoff before reconnect attempt
        let delay = {
          let mut guard = self.reconnect_delay.lock().await;
          let current = *guard;
          *guard = (*guard * 2).min(Self::BACKOFF_MAX);
          current
        };
        tokio::time::sleep(delay).await;

        // Only reset the shared stream if THIS call actually used it; an
        // ephemeral fallback call failing must never block behind a slow
        // call's mutex or disconnect the healthy shared stream.
        if used_shared {
          self.disconnect().await;
          self.connect().await?;
        }
        self.call_inner(method, params, budget).await.0
      }
      (Err(e), _) => Err(e),
    }
  }

  async fn call_inner(
    &self,
    method: &str,
    params: Option<Value>,
    budget: std::time::Duration,
  ) -> (Result<Value, IpcError>, bool) {
    let id = self.next_id.fetch_add(1, Ordering::Relaxed);

    // Inject the IPC shared secret into request params
    let params = {
      let secret_guard = self.ipc_secret.lock().await;
      match secret_guard.as_ref() {
        Some(secret) => {
          let mut obj = match params {
            Some(Value::Object(m)) => m,
            Some(other) => {
              let mut m = serde_json::Map::new();
              m.insert("_params".to_string(), other);
              m
            }
            None => serde_json::Map::new(),
          };
          obj.insert("__ipc_secret".to_string(), Value::String(secret.clone()));
          Some(Value::Object(obj))
        }
        None => params,
      }
    };

    let request = JsonRpcRequest {
      jsonrpc: "2.0",
      id,
      method,
      params,
    };

    let mut payload = match serde_json::to_string(&request) {
      Ok(s) => s,
      Err(e) => return (Err(IpcError::SendFailed(e.to_string())), false),
    };
    payload.push('\n');

    // The shared connection is held for the whole round trip. When another
    // call already holds it (a long fix, a slow scan), use a short-lived
    // connection of our own instead of queueing behind it — the agent serves
    // every connection on its own task.
    if let Ok(mut guard) = self.stream.try_lock() {
      let Some(pair) = guard.as_mut() else {
        return (Err(IpcError::NotConnected), true);
      };
      let result = round_trip(pair, &payload, id, method, budget).await;
      if matches!(
        result,
        Err(IpcError::Timeout { .. } | IpcError::ReadFailed(_) | IpcError::ParseError(_))
      ) {
        // The stream's position is unknown: a late answer to THIS request
        // would otherwise be read as the answer to the next one.
        *guard = None;
      }
      return (result, true);
    }

    let mut pair = match self.open_stream().await {
      Ok(p) => p,
      Err(e) => return (Err(e), false),
    };
    (
      round_trip(&mut pair, &payload, id, method, budget).await,
      false,
    )
  }
}

/// Write one request and read its response, bounded by `budget` end to end.
async fn round_trip(
  pair: &mut StreamPair,
  payload: &str,
  id: u64,
  method: &str,
  budget: std::time::Duration,
) -> Result<Value, IpcError> {
  let (reader, writer) = pair;
  let exchange = async {
    writer
      .write_all(payload.as_bytes())
      .await
      .map_err(|e| IpcError::SendFailed(e.to_string()))?;
    writer
      .flush()
      .await
      .map_err(|e| IpcError::SendFailed(e.to_string()))?;

    use tokio::io::AsyncReadExt;
    let mut raw = Vec::new();
    let limit = (MAX_IPC_RESPONSE_BYTES + 1) as u64;
    let n = reader
      .take(limit)
      .read_until(b'\n', &mut raw)
      .await
      .map_err(|e| IpcError::ReadFailed(e.to_string()))?;
    if n > MAX_IPC_RESPONSE_BYTES {
      return Err(IpcError::ReadFailed(format!(
        "IPC response exceeded {MAX_IPC_RESPONSE_BYTES} bytes"
      )));
    }
    let line = String::from_utf8(raw)
      .map_err(|e| IpcError::ParseError(format!("non-UTF-8 IPC response: {e}")))?;
    Ok::<String, IpcError>(line)
  };

  let line = match tokio::time::timeout(budget, exchange).await {
    Ok(result) => result?,
    Err(_) => {
      log::warn!(
        "[ipc] {method} timed out after {}s; dropping the connection",
        budget.as_secs()
      );
      return Err(IpcError::Timeout {
        method: method.to_string(),
        secs: budget.as_secs(),
      });
    }
  };

  if line.is_empty() {
    return Err(IpcError::ReadFailed("connection closed".into()));
  }

  let response: JsonRpcResponse =
    serde_json::from_str(&line).map_err(|e| IpcError::ParseError(e.to_string()))?;

  if let Some(got) = response.id {
    if got != id {
      return Err(IpcError::ParseError(format!(
        "response id {got} does not match request id {id}"
      )));
    }
  }

  if let Some(err) = response.error {
    // Message only — never log params (may contain consent tokens).
    warn!(
      target: "justfixit_desktop::ipc",
      "[ipc] agent RPC error method={method} code={} message={}",
      err.code, err.message
    );
    return Err(IpcError::RpcError {
      code: err.code,
      message: err.message,
    });
  }

  Ok(response.result.unwrap_or(Value::Null))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn test_ipc_new() {
    let ipc = AgentIpc::new("/tmp/test.sock".into());
    let rt = tokio::runtime::Runtime::new().unwrap();
    let connected = rt.block_on(ipc.is_connected());
    assert!(!connected);
    let secret = rt.block_on(async { ipc.ipc_secret.lock().await.clone() });
    assert!(secret.is_none());
  }

  #[test]
  fn test_read_ipc_secret() {
    let dir = tempfile::TempDir::new().unwrap();
    let sock_path = dir.path().join("agent.sock");
    let secret_path = dir.path().join("agent.secret");
    std::fs::write(&secret_path, "deadbeef1234").unwrap();
    let secret = AgentIpc::read_ipc_secret(&sock_path);
    assert_eq!(secret, Some("deadbeef1234".to_string()));
  }

  #[test]
  fn test_read_ipc_secret_missing() {
    let secret = AgentIpc::read_ipc_secret(std::path::Path::new("/tmp/nonexistent.sock"));
    assert!(secret.is_none());
  }

  #[test]
  fn test_ipc_error_display() {
    let err = IpcError::NotConnected;
    assert_eq!(err.to_string(), "not connected to agent");

    let err = IpcError::RpcError {
      code: -32600,
      message: "invalid request".into(),
    };
    assert_eq!(err.to_string(), "RPC error -32600: invalid request");
  }

  #[test]
  fn every_method_has_a_bounded_timeout() {
    for m in [
      "health",
      "minecraft_scan_issues",
      "minecraft_apply_fix",
      "download_model",
      "some_future_method",
    ] {
      let t = timeout_for(m);
      assert!(t.as_secs() > 0 && t.as_secs() <= 30 * 60, "{m}: {t:?}");
    }
    assert_eq!(timeout_for("health").as_secs(), 15);
    assert_eq!(timeout_for("minecraft_scan_issues").as_secs(), 60);
  }

  #[test]
  fn timeout_message_is_readable() {
    let e = IpcError::Timeout {
      method: "minecraft_scan_issues".into(),
      secs: 60,
    };
    let s = e.to_string();
    assert!(s.starts_with("timed out"), "{s}");
    assert!(s.contains("try again"), "{s}");
  }

  #[cfg(unix)]
  mod with_fake_agent {
    use super::super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    /// A fake agent: answers `ok` with its id, never answers `hang`, and
    /// answers `fail` with an RPC error. Counts requests per connection-less
    /// total so retries are observable.
    fn spawn_fake_agent(dir: &std::path::Path) -> (PathBuf, Arc<AtomicUsize>) {
      let sock = dir.join("agent.sock");
      let listener = UnixListener::bind(&sock).expect("bind");
      let seen = Arc::new(AtomicUsize::new(0));
      let seen2 = seen.clone();
      tokio::spawn(async move {
        loop {
          let Ok((stream, _)) = listener.accept().await else {
            return;
          };
          let seen = seen2.clone();
          tokio::spawn(async move {
            let (r, mut w) = tokio::io::split(stream);
            let mut r = BufReader::new(r);
            let mut line = String::new();
            loop {
              line.clear();
              if r.read_line(&mut line).await.unwrap_or(0) == 0 {
                return;
              }
              seen.fetch_add(1, Ordering::SeqCst);
              let req: Value = serde_json::from_str(&line).expect("json");
              let id = req["id"].clone();
              match req["method"].as_str() {
                Some("hang") => {
                  tokio::time::sleep(Duration::from_secs(3600)).await;
                }
                Some("echo") => {
                  let resp = serde_json::json!({"jsonrpc":"2.0","id":id,"result":req["params"]});
                  let _ = w.write_all(format!("{resp}\n").as_bytes()).await;
                }
                Some("fail") => {
                  let resp = serde_json::json!({"jsonrpc":"2.0","id":id,"error":{"code":-32602,"message":"invalid or expired consent token"}});
                  let _ = w.write_all(format!("{resp}\n").as_bytes()).await;
                }
                Some("auth_check") => {
                  let got_secret = req["params"]["__ipc_secret"].as_str();
                  let resp = if got_secret == Some("fresh-secret-xyz") {
                    serde_json::json!({"jsonrpc":"2.0","id":id,"result":{"authed":true}})
                  } else {
                    serde_json::json!({"jsonrpc":"2.0","id":id,"error":{"code":-32001,"message":"Unauthorized"}})
                  };
                  let _ = w.write_all(format!("{resp}\n").as_bytes()).await;
                }
                _ => {
                  let resp = serde_json::json!({"jsonrpc":"2.0","id":id,"result":{"ok":true}});
                  let _ = w.write_all(format!("{resp}\n").as_bytes()).await;
                }
              }
            }
          });
        }
      });
      (sock, seen)
    }

    #[tokio::test]
    async fn a_hung_call_times_out_instead_of_waiting_forever() {
      let dir = tempfile::TempDir::new().unwrap();
      let (sock, _) = spawn_fake_agent(dir.path());
      let ipc = AgentIpc::new(sock);
      ipc.connect().await.unwrap();

      let started = std::time::Instant::now();
      let err = ipc
        .call_with_timeout("hang", None, Duration::from_millis(300))
        .await
        .expect_err("must time out");
      assert!(matches!(err, IpcError::Timeout { .. }), "{err:?}");
      assert!(started.elapsed() < Duration::from_secs(5));
      assert!(
        !ipc.is_connected().await,
        "a timed-out stream is dropped so a late answer cannot be misread"
      );

      // The next call reconnects and works.
      ipc.connect().await.unwrap();
      let ok = ipc
        .call_with_timeout("ok", None, Duration::from_secs(5))
        .await
        .unwrap();
      assert_eq!(ok["ok"], true);
    }

    #[tokio::test]
    async fn a_slow_call_does_not_block_other_calls() {
      let dir = tempfile::TempDir::new().unwrap();
      let (sock, _) = spawn_fake_agent(dir.path());
      let ipc = Arc::new(AgentIpc::new(sock));
      ipc.connect().await.unwrap();

      let slow = {
        let ipc = ipc.clone();
        tokio::spawn(async move {
          ipc
            .call_with_timeout("hang", None, Duration::from_secs(2))
            .await
        })
      };
      tokio::time::sleep(Duration::from_millis(100)).await;

      let started = std::time::Instant::now();
      let ok = ipc
        .call_with_timeout("ok", None, Duration::from_secs(5))
        .await
        .unwrap();
      assert_eq!(ok["ok"], true);
      assert!(
        started.elapsed() < Duration::from_secs(1),
        "health-style call answered while the slow one was still pending"
      );
      assert!(matches!(slow.await.unwrap(), Err(IpcError::Timeout { .. })));
    }

    #[tokio::test]
    async fn issue_params_reach_the_agent_intact() {
      let dir = tempfile::TempDir::new().unwrap();
      let (sock, _) = spawn_fake_agent(dir.path());
      let ipc = AgentIpc::new(sock);
      ipc.connect().await.unwrap();
      let sent = serde_json::json!({
        "problem_id": "p1",
        "consent_token": "t",
        "title": "Printing keeps failing",
        "description": "d",
        "category": "printing",
        "evidence": ["a", "b"],
        "fix_package_id": "jfx-print-restart",
      });
      let got = ipc
        .call_with_timeout("echo", Some(sent.clone()), Duration::from_secs(5))
        .await
        .unwrap();
      for (key, value) in sent.as_object().unwrap() {
        assert_eq!(&got[key], value, "{key}");
      }
    }

    #[tokio::test]
    async fn rpc_errors_are_not_resent() {
      let dir = tempfile::TempDir::new().unwrap();
      let (sock, seen) = spawn_fake_agent(dir.path());
      let ipc = AgentIpc::new(sock);
      ipc.connect().await.unwrap();
      let err = ipc
        .call_with_timeout("fail", None, Duration::from_secs(5))
        .await
        .expect_err("rpc error");
      assert!(
        matches!(err, IpcError::RpcError { code: -32602, .. }),
        "{err:?}"
      );
      assert_eq!(
        seen.load(Ordering::SeqCst),
        1,
        "the agent's answer is final — resending would burn a second consent token"
      );
    }

    #[tokio::test]
    async fn unauthorized_reloads_secret_file_and_retries_once() {
      let dir = tempfile::TempDir::new().unwrap();
      let (sock, seen) = spawn_fake_agent(dir.path());
      let ipc = AgentIpc::new(sock.clone());
      // Connect BEFORE `agent.secret` exists (reproducing the Unix startup race).
      ipc.connect().await.unwrap();
      // Now the agent finishes writing `agent.secret`.
      std::fs::write(sock.with_extension("secret"), "fresh-secret-xyz").unwrap();

      let resp = ipc
        .call_with_timeout("auth_check", None, Duration::from_secs(5))
        .await
        .expect("should reload agent.secret on -32001 and succeed");
      assert_eq!(resp["authed"], true);
      assert_eq!(seen.load(Ordering::SeqCst), 2);
    }
  }
}
