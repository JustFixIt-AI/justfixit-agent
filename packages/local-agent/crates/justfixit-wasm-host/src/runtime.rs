use crate::error::WasmHostError;
use crate::host_state::{
  HostState, guest_display_path, is_symlink_or_reparse, open_regular_file_nofollow,
};
use crate::linker_setup::{register_host_functions, register_sandboxed_wasi};
use ed25519_dalek::{Signature, VerifyingKey};
use justfixit_minecraft_core::DiagnosticReport;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;
use tracing::info;
use wasmtime::component::{Component, Linker, Val};
use wasmtime::{Config, Engine, Store, Trap};
use wasmtime_wasi::WasiCtxBuilder;
use wasmtime_wasi::p2::pipe::MemoryOutputPipe;

/// Maximum accepted `.wasm` component binary size (64 MiB) (#190).
pub const MAX_WASM_MODULE_BYTES: usize = 64 * 1024 * 1024;

/// Maximum diagnostic JSON report size accepted from a WASM guest (8 MiB) (#190).
pub const MAX_REPORT_BYTES: usize = 8 * 1024 * 1024;

/// Maximum metadata string length (`module-name` / `module-version`) (256 bytes) (#190).
pub const MAX_METADATA_STRING_BYTES: usize = 256;

/// Maximum WASI stdout/stderr buffer per invocation (64 KiB) (#190).
/// Prevents default `SinkOutputStream::write_zeroes(u64::MAX)` host heap OOM.
const MAX_STDIO_BYTES: usize = 64 * 1024;

/// Default CPU instruction fuel budget per WASM guest call (#190).
pub const DEFAULT_FUEL_LIMIT: u64 = 500_000_000;

/// Epoch tick interval in milliseconds for wall-clock interruption (#190).
pub const EPOCH_TICK_INTERVAL_MS: u64 = 50;

/// Default number of epoch ticks before interrupting a call (200 * 50ms = 10s) (#190).
pub const DEFAULT_EPOCH_TICKS: u64 = 200;

/// Maximum sidecar `.sig` file size in bytes.
const MAX_SIG_FILE_BYTES: u64 = 512;

/// Sidecar signature path for a signed WASM module (`<module>.wasm.sig`).
pub fn wasm_signature_path(wasm_path: &Path) -> PathBuf {
  let mut os = wasm_path.as_os_str().to_os_string();
  os.push(".sig");
  PathBuf::from(os)
}

/// Verify an Ed25519 signature over `wasm_bytes` using `verify_strict` (#190).
pub fn verify_wasm_signature(
  wasm_bytes: &[u8],
  sig_hex: &str,
  trusted_pubkey: &[u8; 32],
) -> Result<(), WasmHostError> {
  if wasm_bytes.len() > MAX_WASM_MODULE_BYTES {
    return Err(WasmHostError::ModuleTooLarge {
      size: wasm_bytes.len(),
      max: MAX_WASM_MODULE_BYTES,
    });
  }
  let sig_bytes = hex::decode(sig_hex.trim())
    .map_err(|e| WasmHostError::InvalidSignature(format!("invalid signature hex: {e}")))?;
  let sig = Signature::from_slice(&sig_bytes).map_err(|e| {
    WasmHostError::InvalidSignature(format!("invalid Ed25519 signature length: {e}"))
  })?;
  let verifying_key = VerifyingKey::from_bytes(trusted_pubkey)
    .map_err(|e| WasmHostError::UntrustedKey(format!("invalid Ed25519 public key: {e}")))?;
  verifying_key
    .verify_strict(wasm_bytes, &sig)
    .map_err(|e| WasmHostError::InvalidSignature(format!("Ed25519 verification failed: {e}")))
}

fn read_regular_file_capped(path: &Path, max_bytes: u64) -> Result<Vec<u8>, WasmHostError> {
  let file = open_regular_file_nofollow(path).map_err(|e| WasmHostError::ModuleLoad {
    path: path.display().to_string(),
    source: e,
  })?;
  let fd_meta = file.metadata().map_err(|e| WasmHostError::ModuleLoad {
    path: path.display().to_string(),
    source: e,
  })?;
  if fd_meta.len() > max_bytes {
    return Err(WasmHostError::ModuleTooLarge {
      size: usize::try_from(fd_meta.len()).unwrap_or(usize::MAX),
      max: usize::try_from(max_bytes).unwrap_or(usize::MAX),
    });
  }
  let cap = usize::try_from(fd_meta.len().min(max_bytes)).unwrap_or(0);
  let mut buf = Vec::with_capacity(cap);
  file
    .take(max_bytes.saturating_add(1))
    .read_to_end(&mut buf)
    .map_err(|e| WasmHostError::ModuleLoad {
      path: path.display().to_string(),
      source: e,
    })?;
  if (buf.len() as u64) > max_bytes {
    return Err(WasmHostError::ModuleTooLarge {
      size: buf.len(),
      max: usize::try_from(max_bytes).unwrap_or(usize::MAX),
    });
  }
  Ok(buf)
}

fn validate_metadata_string(label: &str, value: &str) -> Result<String, WasmHostError> {
  if value.len() > MAX_METADATA_STRING_BYTES || value.chars().any(char::is_control) {
    return Err(WasmHostError::InvalidResult(format!(
      "{label} exceeded {MAX_METADATA_STRING_BYTES} bytes or contained control characters"
    )));
  }
  Ok(value.to_string())
}

fn map_call_error(err: wasmtime::Error) -> WasmHostError {
  if let Some(trap) = err.downcast_ref::<Trap>() {
    match trap {
      Trap::OutOfFuel => return WasmHostError::FuelExhausted,
      Trap::Interrupt => return WasmHostError::ExecutionTimeout,
      _ => {}
    }
  }
  WasmHostError::Wasmtime(err)
}

/// Runtime-owned single epoch ticker thread (avoids N× acceleration under concurrent
/// invocations and ignores spurious condvar wakeups) (#190).
struct EpochTicker {
  stop: Arc<(Mutex<bool>, Condvar)>,
  handle: Option<std::thread::JoinHandle<()>>,
}

impl EpochTicker {
  fn start(engine: Engine) -> Result<Self, WasmHostError> {
    let stop = Arc::new((Mutex::new(false), Condvar::new()));
    let thread_stop = Arc::clone(&stop);
    let interval = Duration::from_millis(EPOCH_TICK_INTERVAL_MS);
    let handle = std::thread::Builder::new()
      .name("wasm-epoch-ticker".into())
      .spawn(move || {
        let (lock, cvar) = &*thread_stop;
        let Ok(mut done) = lock.lock() else {
          return;
        };
        while !*done {
          let Ok((guard, wait_res)) = cvar.wait_timeout(done, interval) else {
            return;
          };
          done = guard;
          if !*done && wait_res.timed_out() {
            engine.increment_epoch();
          }
        }
      })
      .map_err(|e| WasmHostError::ModuleLoad {
        path: "wasm-epoch-ticker".into(),
        source: e,
      })?;
    Ok(Self {
      stop,
      handle: Some(handle),
    })
  }
}

impl Drop for EpochTicker {
  fn drop(&mut self) {
    let (lock, cvar) = &*self.stop;
    if let Ok(mut done) = lock.lock() {
      *done = true;
      cvar.notify_all();
    }
    if let Some(handle) = self.handle.take() {
      let _ = handle.join();
    }
  }
}

/// Sandboxed Wasmtime host runtime for verified diagnostic WASM components (#190).
///
/// Uses synchronous Wasmtime/WASI stream execution; callers running inside an
/// async Tokio runtime MUST offload calls via `tokio::task::spawn_blocking`.
pub struct WasmDiagnosticRuntime {
  engine: Engine,
  linker: Linker<HostState>,
  _epoch_ticker: EpochTicker,
  fuel_limit: u64,
  epoch_ticks: u64,
}

impl WasmDiagnosticRuntime {
  /// Create a new sandboxed WASM runtime with fuel metering, epoch interruption,
  /// socket-free non-blocking WASI, and read-only confined host capabilities.
  pub fn new() -> Result<Self, WasmHostError> {
    let mut config = Config::new();
    config.wasm_component_model(true);
    config.consume_fuel(true);
    config.epoch_interruption(true);
    let engine = Engine::new(&config)?;

    let mut linker: Linker<HostState> = Linker::new(&engine);
    register_sandboxed_wasi(&mut linker)?;
    register_host_functions(&mut linker)?;

    let epoch_ticker = EpochTicker::start(engine.clone())?;

    info!("WASM diagnostic runtime initialized (fuel + epoch + read-only FS confinement)");
    Ok(Self {
      engine,
      linker,
      _epoch_ticker: epoch_ticker,
      fuel_limit: DEFAULT_FUEL_LIMIT,
      epoch_ticks: DEFAULT_EPOCH_TICKS,
    })
  }

  /// Configure custom CPU fuel and wall-clock epoch tick budgets.
  #[must_use]
  pub const fn with_limits(mut self, fuel_limit: u64, epoch_ticks: u64) -> Self {
    self.fuel_limit = fuel_limit;
    self.epoch_ticks = epoch_ticks;
    self
  }

  /// Load a WASM component after verifying its Ed25519 signature against the
  /// compiled-in production trust anchor (`justfixit_jfx::trust::resolve_trusted_key`) (#190).
  pub fn load_module(
    &self,
    wasm_bytes: &[u8],
    sig_hex: &str,
  ) -> Result<WasmModule<'_>, WasmHostError> {
    let key_hex = justfixit_jfx::trust::resolve_trusted_key().ok_or_else(|| {
      WasmHostError::UntrustedKey(
        "no trusted Ed25519 signing key configured (or demo key rejected in release build)".into(),
      )
    })?;
    let key_vec = hex::decode(key_hex.trim())
      .map_err(|e| WasmHostError::UntrustedKey(format!("invalid trusted key hex: {e}")))?;
    let trusted_pubkey: [u8; 32] = key_vec
      .try_into()
      .map_err(|_| WasmHostError::UntrustedKey("trusted key must be 32 bytes".into()))?;
    self.load_verified_module(wasm_bytes, sig_hex, &trusted_pubkey)
  }

  /// Load a WASM component after strictly verifying `sig_hex` against `trusted_pubkey`
  /// BEFORE passing bytes to `Component::new` (#190).
  pub fn load_verified_module(
    &self,
    wasm_bytes: &[u8],
    sig_hex: &str,
    trusted_pubkey: &[u8; 32],
  ) -> Result<WasmModule<'_>, WasmHostError> {
    verify_wasm_signature(wasm_bytes, sig_hex, trusted_pubkey)?;
    let component = Component::new(&self.engine, wasm_bytes)?;
    Ok(WasmModule {
      engine: self.engine.clone(),
      linker: &self.linker,
      component,
      fuel_limit: self.fuel_limit,
      epoch_ticks: self.epoch_ticks,
    })
  }

  /// Load a signed WASM component from disk, requiring a valid `<path>.sig` sidecar
  /// verified against the compiled-in production trust anchor (#190).
  pub fn load_module_from_file(&self, path: &Path) -> Result<WasmModule<'_>, WasmHostError> {
    let bytes = read_regular_file_capped(path, MAX_WASM_MODULE_BYTES as u64)?;
    let sig_path = wasm_signature_path(path);
    let sig_bytes = read_regular_file_capped(&sig_path, MAX_SIG_FILE_BYTES).map_err(|e| {
      WasmHostError::InvalidSignature(format!(
        "missing or invalid sidecar signature {}: {e}",
        sig_path.display()
      ))
    })?;
    let sig_hex = String::from_utf8(sig_bytes)
      .map_err(|e| WasmHostError::InvalidSignature(format!("non-UTF-8 sidecar signature: {e}")))?;
    self.load_module(&bytes, &sig_hex)
  }

  /// Load a signed WASM component from disk verified against an explicit `trusted_pubkey`.
  pub fn load_module_from_file_with_key(
    &self,
    path: &Path,
    trusted_pubkey: &[u8; 32],
  ) -> Result<WasmModule<'_>, WasmHostError> {
    let bytes = read_regular_file_capped(path, MAX_WASM_MODULE_BYTES as u64)?;
    let sig_path = wasm_signature_path(path);
    let sig_bytes = read_regular_file_capped(&sig_path, MAX_SIG_FILE_BYTES).map_err(|e| {
      WasmHostError::InvalidSignature(format!(
        "missing or invalid sidecar signature {}: {e}",
        sig_path.display()
      ))
    })?;
    let sig_hex = String::from_utf8(sig_bytes)
      .map_err(|e| WasmHostError::InvalidSignature(format!("non-UTF-8 sidecar signature: {e}")))?;
    self.load_verified_module(&bytes, &sig_hex, trusted_pubkey)
  }
}

/// A verified, instantiated-on-demand WASM diagnostic component.
pub struct WasmModule<'a> {
  engine: Engine,
  linker: &'a Linker<HostState>,
  component: Component,
  fuel_limit: u64,
  epoch_ticks: u64,
}

impl WasmModule<'_> {
  /// Query the guest's `module-name` export with filesystem access completely disabled.
  pub fn module_name(&self) -> Result<String, WasmHostError> {
    let mut store = self.new_store(None)?;
    let instance = self
      .linker
      .instantiate(&mut store, &self.component)
      .map_err(map_call_error)?;

    let func = instance
      .get_func(&mut store, "module-name")
      .ok_or_else(|| WasmHostError::MissingExport("module-name".into()))?;

    let mut results = vec![Val::String(String::new())];
    func
      .call(&mut store, &[], &mut results)
      .map_err(map_call_error)?;

    match results.first() {
      Some(Val::String(s)) => validate_metadata_string("module-name", s),
      other => Err(WasmHostError::InvalidResult(format!(
        "module-name returned {other:?}"
      ))),
    }
  }

  /// Query the guest's `module-version` export with filesystem access completely disabled.
  pub fn module_version(&self) -> Result<String, WasmHostError> {
    let mut store = self.new_store(None)?;
    let instance = self
      .linker
      .instantiate(&mut store, &self.component)
      .map_err(map_call_error)?;

    let func = instance
      .get_func(&mut store, "module-version")
      .ok_or_else(|| WasmHostError::MissingExport("module-version".into()))?;

    let mut results = vec![Val::String(String::new())];
    func
      .call(&mut store, &[], &mut results)
      .map_err(map_call_error)?;

    match results.first() {
      Some(Val::String(s)) => validate_metadata_string("module-version", s),
      other => Err(WasmHostError::InvalidResult(format!(
        "module-version returned {other:?}"
      ))),
    }
  }

  /// Execute `diagnose` with read-only filesystem/archive access strictly confined
  /// to the canonicalized `instance_path` directory (#190).
  pub fn diagnose(
    &self,
    instance_path: &str,
    system_ram_bytes: u64,
  ) -> Result<DiagnosticReport, WasmHostError> {
    let root_meta =
      std::fs::symlink_metadata(instance_path).map_err(|e| WasmHostError::InvalidInstanceRoot {
        path: instance_path.to_string(),
        reason: e.to_string(),
      })?;
    if is_symlink_or_reparse(&root_meta) || !root_meta.file_type().is_dir() {
      return Err(WasmHostError::InvalidInstanceRoot {
        path: instance_path.to_string(),
        reason: "instance root must be a regular non-symlink directory".into(),
      });
    }
    let canonical_root =
      std::fs::canonicalize(instance_path).map_err(|e| WasmHostError::InvalidInstanceRoot {
        path: instance_path.to_string(),
        reason: e.to_string(),
      })?;
    // Pass guest-friendly path (Windows `\\?\` verbatim prefix stripped) so guests
    // joining `format!("{instance_path}/crash-reports")` work identically on all OSes.
    let guest_root = guest_display_path(&canonical_root);

    let mut store = self.new_store(Some(canonical_root))?;
    let instance = self
      .linker
      .instantiate(&mut store, &self.component)
      .map_err(map_call_error)?;

    let func = instance
      .get_func(&mut store, "diagnose")
      .ok_or_else(|| WasmHostError::MissingExport("diagnose".into()))?;

    info!(instance_path = %guest_root, "running sandboxed WASM diagnostic module");

    let mut results = vec![Val::String(String::new())];
    func
      .call(
        &mut store,
        &[Val::String(guest_root), Val::U64(system_ram_bytes)],
        &mut results,
      )
      .map_err(map_call_error)?;

    match results.first() {
      Some(Val::String(json)) => {
        if json.len() > MAX_REPORT_BYTES {
          return Err(WasmHostError::ReportTooLarge {
            size: json.len(),
            max: MAX_REPORT_BYTES,
          });
        }
        let report: DiagnosticReport = serde_json::from_str(json)?;
        Ok(report)
      }
      other => Err(WasmHostError::InvalidResult(format!(
        "diagnose returned {other:?}"
      ))),
    }
  }

  fn new_store(&self, allowed_root: Option<PathBuf>) -> Result<Store<HostState>, WasmHostError> {
    let wasi = WasiCtxBuilder::new()
      .stdout(MemoryOutputPipe::new(MAX_STDIO_BYTES))
      .stderr(MemoryOutputPipe::new(MAX_STDIO_BYTES))
      .build();
    let state = HostState::new(wasi, allowed_root);
    let mut store = Store::new(&self.engine, state);
    store.limiter(|s| s.limits_mut());
    store.set_fuel(self.fuel_limit)?;
    store.set_epoch_deadline(self.epoch_ticks);
    Ok(store)
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use ed25519_dalek::{Signer, SigningKey};

  fn test_keypair() -> (SigningKey, [u8; 32]) {
    let signing = SigningKey::from_bytes(&[0x42u8; 32]);
    let pubkey = signing.verifying_key().to_bytes();
    (signing, pubkey)
  }

  #[test]
  fn verify_wasm_signature_rejects_unsigned_tampered_and_wrong_key() {
    let (signing, pubkey) = test_keypair();
    let payload = b"\0asm\x0d\x00\x01\x00";
    let sig_hex = hex::encode(signing.sign(payload).to_bytes());

    assert!(verify_wasm_signature(payload, &sig_hex, &pubkey).is_ok());

    let mut tampered = payload.to_vec();
    tampered[0] ^= 0xff;
    assert!(matches!(
      verify_wasm_signature(&tampered, &sig_hex, &pubkey),
      Err(WasmHostError::InvalidSignature(_))
    ));

    let wrong_pubkey = SigningKey::from_bytes(&[0x99u8; 32])
      .verifying_key()
      .to_bytes();
    assert!(matches!(
      verify_wasm_signature(payload, &sig_hex, &wrong_pubkey),
      Err(WasmHostError::InvalidSignature(_))
    ));

    assert!(matches!(
      verify_wasm_signature(payload, "", &pubkey),
      Err(WasmHostError::InvalidSignature(_))
    ));
    assert!(matches!(
      verify_wasm_signature(payload, "not-hex", &pubkey),
      Err(WasmHostError::InvalidSignature(_))
    ));
  }

  #[test]
  fn load_module_from_file_requires_valid_sidecar_sig_and_rejects_symlinks() {
    let dir = tempfile::tempdir().expect("dir");
    let wasm_path = dir.path().join("plugin.wasm");
    let payload = b"\0asm\x0d\x00\x01\x00";
    std::fs::write(&wasm_path, payload).expect("write wasm");

    let runtime = WasmDiagnosticRuntime::new().expect("runtime");
    let (signing, pubkey) = test_keypair();

    // Missing .sig sidecar fails closed before Component::new.
    assert!(matches!(
      runtime.load_module_from_file_with_key(&wasm_path, &pubkey),
      Err(WasmHostError::InvalidSignature(_))
    ));

    // Bad .sig sidecar fails closed.
    let sig_path = wasm_signature_path(&wasm_path);
    std::fs::write(&sig_path, "00".repeat(64)).expect("write bad sig");
    assert!(matches!(
      runtime.load_module_from_file_with_key(&wasm_path, &pubkey),
      Err(WasmHostError::InvalidSignature(_))
    ));

    // Valid sidecar signature loads cleanly across all platforms (exercises `signing` on Windows too).
    let valid_sig = hex::encode(signing.sign(payload).to_bytes());
    std::fs::write(&sig_path, &valid_sig).expect("write valid sig");
    assert!(
      runtime
        .load_module_from_file_with_key(&wasm_path, &pubkey)
        .is_ok()
    );

    // Symlinked .wasm and symlinked .sig sidecar both fail closed.
    #[cfg(unix)]
    {
      let link = dir.path().join("link.wasm");
      std::os::unix::fs::symlink(&wasm_path, &link).expect("symlink wasm");
      assert!(matches!(
        runtime.load_module_from_file_with_key(&link, &pubkey),
        Err(WasmHostError::ModuleLoad { .. })
      ));

      let real_sig = dir.path().join("real.sig");
      std::fs::write(&real_sig, &valid_sig).expect("write real sig");
      let _ = std::fs::remove_file(&sig_path);
      std::os::unix::fs::symlink(&real_sig, &sig_path).expect("symlink sig");
      assert!(matches!(
        runtime.load_module_from_file_with_key(&wasm_path, &pubkey),
        Err(WasmHostError::InvalidSignature(_))
      ));
    }
  }

  #[test]
  fn bounded_stdio_pipe_rejects_huge_write_zeroes_without_oom() {
    use wasmtime_wasi::p2::OutputStream;
    let mut pipe = MemoryOutputPipe::new(MAX_STDIO_BYTES);
    assert!(
      pipe.write_zeroes(4_000_000_000).is_err(),
      "huge write_zeroes must trap before allocating"
    );
  }

  #[test]
  fn runtime_enforces_fuel_and_epoch_limits_on_engine_and_store() {
    let runtime = WasmDiagnosticRuntime::new()
      .expect("runtime")
      .with_limits(1_000, 10);
    let minimal_component = b"\0asm\x0d\x00\x01\x00";
    let (signing, pubkey) = test_keypair();
    let sig_hex = hex::encode(signing.sign(minimal_component).to_bytes());
    let module = runtime
      .load_verified_module(minimal_component, &sig_hex, &pubkey)
      .expect("signed minimal component loads");
    let store = module.new_store(None).expect("create store");
    assert_eq!(store.get_fuel().expect("fuel enabled"), 1_000);
  }

  #[test]
  fn metadata_string_validation_bounds_length_and_control_chars() {
    assert!(validate_metadata_string("module-name", "minecraft-diagnostics").is_ok());
    assert!(validate_metadata_string("module-name", &"a".repeat(257)).is_err());
    assert!(validate_metadata_string("module-name", "bad\nline").is_err());
  }

  /// Minimal valid core WASM module exporting `spin: () -> ()` containing `(loop (br 0))`.
  const INFINITE_LOOP_CORE_WASM: &[u8] = &[
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + version 1
    0x01, 0x04, 0x01, 0x60, 0x00, 0x00, // type section: () -> ()
    0x03, 0x02, 0x01, 0x00, // func section: func 0 has type 0
    0x07, 0x08, 0x01, 0x04, b's', b'p', b'i', b'n', 0x00, 0x00, // export "spin"
    0x0a, 0x09, 0x01, 0x07, 0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b, // loop (br 0) end end
  ];

  #[test]
  fn infinite_loop_traps_on_fuel_exhaustion() {
    let runtime = WasmDiagnosticRuntime::new()
      .expect("runtime")
      .with_limits(500, DEFAULT_EPOCH_TICKS);
    let core_module =
      wasmtime::Module::new(&runtime.engine, INFINITE_LOOP_CORE_WASM).expect("compile core wasm");
    let wasi = WasiCtxBuilder::new().build();
    let mut store = Store::new(&runtime.engine, HostState::new(wasi, None));
    store.limiter(|s| s.limits_mut());
    store.set_fuel(500).expect("set fuel");
    store.set_epoch_deadline(DEFAULT_EPOCH_TICKS);
    let instance = wasmtime::Instance::new(&mut store, &core_module, &[]).expect("instantiate");
    let spin = instance
      .get_typed_func::<(), ()>(&mut store, "spin")
      .expect("spin export");
    let err = spin.call(&mut store, ()).expect_err("must trap on fuel");
    assert!(
      matches!(map_call_error(err), WasmHostError::FuelExhausted),
      "expected FuelExhausted trap"
    );
  }

  #[test]
  fn infinite_loop_traps_on_epoch_ticker_timeout() {
    let runtime = WasmDiagnosticRuntime::new()
      .expect("runtime")
      .with_limits(u64::MAX, 2);
    let core_module =
      wasmtime::Module::new(&runtime.engine, INFINITE_LOOP_CORE_WASM).expect("compile core wasm");
    let wasi = WasiCtxBuilder::new().build();
    let mut store = Store::new(&runtime.engine, HostState::new(wasi, None));
    store.limiter(|s| s.limits_mut());
    store.set_fuel(u64::MAX).expect("set fuel");
    store.set_epoch_deadline(2);
    let instance = wasmtime::Instance::new(&mut store, &core_module, &[]).expect("instantiate");
    let spin = instance
      .get_typed_func::<(), ()>(&mut store, "spin")
      .expect("spin export");
    let err = spin.call(&mut store, ()).expect_err("must trap on epoch");
    assert!(
      matches!(map_call_error(err), WasmHostError::ExecutionTimeout),
      "expected ExecutionTimeout trap"
    );
  }

  #[test]
  fn wit_and_guest_bindings_expose_no_write_host_fs_functions() {
    let wit_path = Path::new(justfixit_wit::WIT_DIR).join("world.wit");
    let wit_src = std::fs::read_to_string(&wit_path).expect("read world.wit");
    for forbidden in ["write-file:", "copy-file:", "create-dir-all:"] {
      assert!(
        !wit_src.contains(forbidden),
        "WIT interface must remain strictly read-only; found {forbidden}"
      );
    }
    assert!(
      wit_src.contains("close: func(handle: u64);"),
      "host-archive must expose close(handle)"
    );

    // Verify guest bindings.rs matches the updated read-only + close WIT contract.
    let bindings_path =
      Path::new(env!("CARGO_MANIFEST_DIR")).join("../justfixit-minecraft-wasm/src/bindings.rs");
    let bindings_src = std::fs::read_to_string(&bindings_path).expect("read bindings.rs");
    for forbidden in ["write-file", "copy-file", "create-dir-all"] {
      assert!(
        !bindings_src.contains(forbidden),
        "guest bindings.rs must not reference removed write import {forbidden}"
      );
    }
    assert!(
      bindings_src.contains("pub fn close(handle: u64)"),
      "guest bindings.rs must expose host_archive::close"
    );

    // Validate the embedded __WIT_BINDGEN_COMPONENT_TYPE binary parses cleanly
    // as a valid WebAssembly Component Model binary via Wasmtime's validator.
    let runtime = WasmDiagnosticRuntime::new().expect("runtime");
    let start = bindings_src
      .find("pub static __WIT_BINDGEN_COMPONENT_TYPE")
      .expect("component type static");
    let lit_start = bindings_src[start..]
      .find("*b\"")
      .map(|i| start + i + 3)
      .expect("byte literal start");
    let lit_end = bindings_src[lit_start..]
      .find("\";")
      .map(|i| lit_start + i)
      .expect("byte literal end");
    let raw = bindings_src[lit_start..lit_end]
      .replace("\\\r\n", "")
      .replace("\\\n", "");
    let bytes = {
      let mut out = Vec::new();
      let b = raw.as_bytes();
      let mut i = 0;
      while i < b.len() {
        if b[i] == b'\\' {
          match b.get(i + 1) {
            Some(b'0') => {
              out.push(0);
              i += 2;
            }
            Some(b'x') => {
              let hex_s = std::str::from_utf8(&b[i + 2..i + 4]).expect("hex");
              out.push(u8::from_str_radix(hex_s, 16).expect("parse hex"));
              i += 4;
            }
            Some(c) => {
              out.push(*c);
              i += 2;
            }
            None => break,
          }
        } else {
          out.push(b[i]);
          i += 1;
        }
      }
      out
    };
    assert_eq!(bytes.len(), 822);
    Component::new(&runtime.engine, &bytes)
      .expect("updated __WIT_BINDGEN_COMPONENT_TYPE must be a valid WASM component");
  }
}
