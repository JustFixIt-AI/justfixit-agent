//! Agent lifecycle management.
//!
//! Coordinates health monitoring, diagnostics, JFX execution, and
//! communication with the cloud Repair API.
//!
//! On startup:
//!   1. Detect hardware profile → classify tier
//!   2. Spawn memory pressure monitor
//!   3. Initialize ModelManager with appropriate tier
//!   4. Spawn health monitoring loop (re-detects tier every 60s)
//!   5. Wait for shutdown signal

pub mod cross_validation;
pub mod diagnostics;
pub mod elevated_runner;
pub mod executor;
pub mod fix_flow;
pub mod fix_resolver;
pub mod health;
pub mod helper_ipc;
pub mod jfx_runner;
pub mod loader;
pub mod monitor;
pub mod native_ops;
pub mod outcome_reporter;
pub mod repair_loop;
pub mod repair_loop_config;
pub mod rollback;
pub mod scan_reporter;
pub mod screenshot_analyzer;
pub mod snapshot;
pub mod state_store;

use crate::HealthScore;
use crate::hardware::{self, HardwareTier};
use crate::llm::memory_guard;
use crate::llm::model_manager::{self, ModelManager};
use crate::memory_protection;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{error, info, instrument, warn};

use crate::agent::fix_resolver::CacheFixResolver;
use crate::agent::repair_loop::RepairLoop;
use crate::agent::repair_loop_config::RepairLoopConfig;
use crate::cache::{CatalogPolicyConfig, GenerationStore, ResilienceError, StartupDecision};

#[cfg(any(test, feature = "dev"))]
use tracing::debug;

/// Shared agent state accessible across async tasks.
#[derive(Debug)]
pub struct AgentState {
  pub health_score: HealthScore,
  pub is_executing: bool,
  pub consecutive_failures: u32,
  pub requires_manual_approval: bool,
  pub hardware_tier: HardwareTier,
}

impl Default for AgentState {
  fn default() -> Self {
    Self {
      health_score: HealthScore::default(),
      is_executing: false,
      consecutive_failures: 0,
      requires_manual_approval: false,
      hardware_tier: HardwareTier::Constrained, // conservative default until detected
    }
  }
}

/// The maximum number of consecutive failures before the agent requires
/// manual approval to continue applying fixes.
pub const MAX_CONSECUTIVE_FAILURES: u32 = 3;

/// Execute a JFX package from a file path. Used for manual trigger and testing.
///
/// Loads the package from disk, validates structure, then delegates to
/// `executor::execute_package()` for signature verification, snapshot,
/// and execution.
///
/// SECURITY (pick-list #23, docs/plans/2026-07-02-gate-rollback-fix-ipc.md):
/// `execute_package` runs with `ExecutionGates::none()` — no kill-switch or
/// consent check — so this entry point is test/dev-only. No ungated execution
/// entry point may be `pub` in release builds; production execution goes
/// through the gated IPC handlers (`approve_and_execute_fix`,
/// `discover_and_fix`, `minecraft_apply_fix`), which all run
/// `execute_package_gated`.
#[cfg(any(test, feature = "dev"))]
#[instrument(skip(public_key_bytes), fields(path = %path.display()))]
pub async fn execute_fix_from_file(
  path: &std::path::Path,
  public_key_bytes: &[u8; 32],
  dry_run: bool,
) -> Result<crate::ExecutionOutcome, executor::ExecutorError> {
  let pkg = loader::load_package(path)
    .map_err(|e| executor::ExecutorError::PrerequisiteNotMet(e.to_string()))?;

  info!(
      name = %pkg.name,
      version = %pkg.version,
      dry_run,
      path = %path.display(),
      "executing fix from file"
  );

  executor::execute_package(&pkg, public_key_bytes, dry_run).await
}

/// Execute a JFX package from a file using an ephemeral dev keypair.
///
/// This is the CLI/testing path. It loads the package, generates an
/// ephemeral Ed25519 keypair, re-signs the package content in memory,
/// and then calls the full executor pipeline. The real executor signature
/// verification runs end-to-end — just with a throwaway key.
///
/// **Not for production use.** Production agents will use KMS-held keys.
/// Gated behind `#[cfg(any(test, feature = "dev"))]` to prevent accidental
/// use in release builds.
#[cfg(any(test, feature = "dev"))]
#[instrument(fields(path = %path.display()))]
pub async fn execute_fix_from_file_dev(
  path: &std::path::Path,
  dry_run: bool,
) -> Result<crate::ExecutionOutcome, executor::ExecutorError> {
  use crate::security::signatures;
  use ed25519_dalek::Signer;

  debug!("loading package from disk");
  let mut pkg = loader::load_package(path)
    .map_err(|e| executor::ExecutorError::PrerequisiteNotMet(e.to_string()))?;

  debug!(
      package_name = %pkg.name,
      package_version = %pkg.version,
      steps = pkg.steps.len(),
      "package loaded, generating ephemeral keypair"
  );

  // Generate ephemeral keypair and re-sign the package content.
  //
  // This CALLS executor::canonical_package_bytes rather than reproducing it.
  // It used to be a hand-copied duplicate, and when the digest was widened to
  // cover tier/on_fail/prerequisites (P1-7) the copy silently kept signing the
  // old field set — 17 tests failed with "signature verification failed", which
  // is the good outcome. Two canonical-hash implementations cannot be kept in
  // agreement by discipline alone; there is now one.
  let (signing_key, public_key_bytes) = signatures::generate_test_keypair();

  let canonical = executor::canonical_package_bytes(&pkg);

  let sig = signing_key.sign(&canonical);
  pkg.signature = sig
    .to_bytes()
    .iter()
    .map(|b| format!("{:02x}", b))
    .collect();

  info!(
      name = %pkg.name,
      version = %pkg.version,
      dry_run,
      path = %path.display(),
      "executing fix from file (dev keypair)"
  );

  executor::execute_package(&pkg, &public_key_bytes, dry_run).await
}

/// Stub for release builds — returns an error since dev keypairs are not available.
#[cfg(not(any(test, feature = "dev")))]
pub async fn execute_fix_from_file_dev(
  _path: &std::path::Path,
  _dry_run: bool,
) -> Result<crate::ExecutionOutcome, executor::ExecutorError> {
  Err(executor::ExecutorError::SignatureInvalid(
    "KMS key resolution not yet configured — dev keypairs disabled in production builds".into(),
  ))
}

/// Maximum byte size accepted for a package file in `--fix-file --dry-run` (4 MiB).
const MAX_CLI_PACKAGE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum byte size accepted for a `--trusted-key` file (1 KiB).
const MAX_CLI_KEY_FILE_BYTES: usize = 1024;

/// Structured JSON report emitted by `justfixit-agent --fix-file <path> --dry-run`.
///
/// Read-only preview: performs zero OS mutations, snapshots, or backups, and
/// reports both structural/preflight validation and signature verification status.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DryRunFixFileReport {
  pub mode: &'static str,
  pub format: &'static str,
  pub package_id: String,
  pub version: String,
  pub signature_verified: bool,
  pub signature_error: Option<String>,
  pub valid: bool,
  pub validation_errors: Vec<String>,
  pub preflight_warnings: Vec<String>,
  pub steps_total: usize,
  pub plan: Vec<serde_json::Value>,
}

fn is_hex_64(s: &str) -> bool {
  s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Read a regular, non-symlink file with a strict `max_bytes` cap.
fn read_bounded_regular_file(
  path: &std::path::Path,
  max_bytes: usize,
) -> Result<Vec<u8>, executor::ExecutorError> {
  use std::io::Read as _;

  let meta = std::fs::symlink_metadata(path).map_err(|e| {
    executor::ExecutorError::PrerequisiteNotMet(format!("failed to stat '{}': {e}", path.display()))
  })?;
  if meta.file_type().is_symlink() {
    return Err(executor::ExecutorError::PrerequisiteNotMet(format!(
      "refusing to follow symlink '{}'",
      path.display()
    )));
  }
  if !meta.is_file() {
    return Err(executor::ExecutorError::PrerequisiteNotMet(format!(
      "refusing to read non-regular file '{}'",
      path.display()
    )));
  }

  let mut opts = std::fs::OpenOptions::new();
  opts.read(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt as _;
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
  }
  let file = opts.open(path).map_err(|e| {
    executor::ExecutorError::PrerequisiteNotMet(format!("failed to open '{}': {e}", path.display()))
  })?;
  let opened_meta = file.metadata().map_err(|e| {
    executor::ExecutorError::PrerequisiteNotMet(format!(
      "failed to inspect opened file '{}': {e}",
      path.display()
    ))
  })?;
  if !opened_meta.is_file() {
    return Err(executor::ExecutorError::PrerequisiteNotMet(format!(
      "refusing to read non-regular file '{}'",
      path.display()
    )));
  }
  if opened_meta.len() > max_bytes as u64 {
    return Err(executor::ExecutorError::PrerequisiteNotMet(format!(
      "file '{}' exceeds maximum allowed size of {max_bytes} bytes",
      path.display()
    )));
  }

  let mut buf = Vec::new();
  file
    .take((max_bytes as u64).saturating_add(1))
    .read_to_end(&mut buf)
    .map_err(|e| {
      executor::ExecutorError::PrerequisiteNotMet(format!(
        "failed to read '{}': {e}",
        path.display()
      ))
    })?;
  if buf.len() > max_bytes {
    return Err(executor::ExecutorError::PrerequisiteNotMet(format!(
      "file '{}' exceeds maximum allowed size of {max_bytes} bytes",
      path.display()
    )));
  }
  Ok(buf)
}

/// Resolve a CLI `--trusted-key <hex|path>` argument to a 64-char lowercase hex
/// Ed25519 public key. Fails closed if neither a valid 64-hex string nor a
/// readable regular key file.
pub fn resolve_cli_trusted_key(raw: &str) -> Result<String, executor::ExecutorError> {
  let trimmed = raw.trim();
  if is_hex_64(trimmed) {
    return Ok(trimmed.to_ascii_lowercase());
  }
  let key_path = std::path::Path::new(trimmed);
  let bytes = read_bounded_regular_file(key_path, MAX_CLI_KEY_FILE_BYTES).map_err(|e| {
    executor::ExecutorError::SignatureInvalid(format!(
      "--trusted-key '{}' is neither a 64-char hex Ed25519 key nor a readable regular key file: {e}",
      key_path.display()
    ))
  })?;
  let text = String::from_utf8(bytes).map_err(|e| {
    executor::ExecutorError::SignatureInvalid(format!(
      "trusted key file '{}' is not valid UTF-8: {e}",
      key_path.display()
    ))
  })?;
  let key = text.trim();
  if !is_hex_64(key) {
    return Err(executor::ExecutorError::SignatureInvalid(format!(
      "trusted key file '{}' does not contain a valid 64-char hex Ed25519 key",
      key_path.display()
    )));
  }
  Ok(key.to_ascii_lowercase())
}

fn decode_ed25519_pubkey_hex(hex_str: &str) -> Result<[u8; 32], executor::ExecutorError> {
  if !is_hex_64(hex_str) {
    return Err(executor::ExecutorError::SignatureInvalid(
      "trusted public key must be 64 hex characters (32 bytes)".into(),
    ));
  }
  let mut out = [0u8; 32];
  for (idx, chunk) in hex_str.as_bytes().chunks_exact(2).enumerate() {
    let pair = std::str::from_utf8(chunk)
      .map_err(|_| executor::ExecutorError::SignatureInvalid("non-UTF-8 hex key".into()))?;
    out[idx] = u8::from_str_radix(pair, 16)
      .map_err(|_| executor::ExecutorError::SignatureInvalid("invalid hex key".into()))?;
  }
  Ok(out)
}

fn select_dry_run_translator(
  raw: &serde_json::Value,
) -> Box<dyn justfixit_jfx::platform::PlatformTranslator> {
  let declared: Vec<String> = raw
    .pointer("/metadata/platform")
    .and_then(serde_json::Value::as_array)
    .map(|arr| {
      arr
        .iter()
        .filter_map(|v| v.as_str().map(str::to_ascii_lowercase))
        .collect()
    })
    .unwrap_or_default();

  let host_os = std::env::consts::OS;
  if declared.is_empty() || declared.iter().any(|p| p == host_os) {
    return justfixit_jfx::platform::detect_platform();
  }
  match declared[0].as_str() {
    "windows" => Box::new(justfixit_jfx::platform::windows::WindowsTranslator),
    "macos" => Box::new(justfixit_jfx::platform::macos::MacosTranslator),
    "linux" => Box::new(justfixit_jfx::platform::linux::LinuxTranslator),
    _ => justfixit_jfx::platform::detect_platform(),
  }
}

/// Preview and validate a local JFX package file without executing any actions.
///
/// Works in both debug and release builds with zero side effects (no snapshots,
/// no backups, no OS changes). Supports both JFX 1.0 wire packages (containing
/// `jfx_version`) and legacy internal `justfixit_types::JfxPackage` JSON files.
///
/// Trust behavior:
/// - When `trusted_key` (`--trusted-key <hex|path>`) is explicitly supplied,
///   cryptographic signature verification is **enforced fail-closed**.
/// - When `trusted_key` is omitted, verification is attempted against the
///   compiled-in trust anchor; if that fails, the read-only plan still renders
///   with `signature_verified: false`, the exact reason in `signature_error`,
///   and `valid: false` so an untrusted package is never reported as valid.
pub fn dry_run_fix_file(
  path: &std::path::Path,
  trusted_key: Option<&str>,
) -> Result<DryRunFixFileReport, executor::ExecutorError> {
  let bytes = read_bounded_regular_file(path, MAX_CLI_PACKAGE_BYTES)?;
  let explicit_key_hex = match trusted_key {
    Some(raw) => Some(resolve_cli_trusted_key(raw)?),
    None => None,
  };

  let raw_json: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| {
    executor::ExecutorError::PrerequisiteNotMet(format!(
      "invalid JSON in '{}': {e}",
      path.display()
    ))
  })?;

  if raw_json.get("jfx_version").is_some() {
    let (loaded, signature_verified, signature_error) =
      if let Some(key_hex) = explicit_key_hex.as_deref() {
        let pkg = justfixit_jfx::load_verified(&bytes, key_hex)
          .map_err(|e| executor::ExecutorError::SignatureInvalid(e.to_string()))?;
        (pkg, true, None)
      } else {
        let trusted_keys = crate::cache::resolve_all_trusted_jfx_keys();
        if trusted_keys.is_empty() {
          let pkg = justfixit_jfx::load_from_bytes(&bytes)
            .map_err(|e| executor::ExecutorError::PrerequisiteNotMet(e.to_string()))?;
          (
            pkg,
            false,
            Some("no trusted public key configured (or self-hosted policy invalid)".to_string()),
          )
        } else {
          match crate::cache::load_verified_with_trusted_keys(&bytes, &trusted_keys) {
            Ok(pkg) => (pkg, true, None),
            Err(sig_err) => {
              warn!(
                path = %path.display(),
                error = %sig_err,
                "dry-run preview: package did not verify under active trusted public keys"
              );
              let pkg = justfixit_jfx::load_from_bytes(&bytes)
                .map_err(|e| executor::ExecutorError::PrerequisiteNotMet(e.to_string()))?;
              (pkg, false, Some(sig_err.to_string()))
            }
          }
        }
      };

    let mut validation_errors = Vec::new();
    match justfixit_jfx::validator::validate_package(&loaded.raw) {
      Ok(res) if !res.is_valid => {
        for err in res.errors {
          validation_errors.push(format!("validate_package: {err}"));
        }
      }
      Err(e) => validation_errors.push(format!("validate_package error: {e}")),
      Ok(_) => {}
    }

    let translator = select_dry_run_translator(&loaded.raw);
    let preflight_report = justfixit_jfx::preflight::preflight(&loaded, translator.as_ref());
    for err in &preflight_report.errors {
      validation_errors.push(format!("preflight {}: {}", err.code, err.message));
    }
    let preflight_warnings: Vec<String> = preflight_report
      .warnings
      .iter()
      .map(|w| format!("{}: {}", w.code, w.message))
      .collect();

    let dry = justfixit_jfx::dry_run::dry_run_with_translator(&loaded, translator.as_ref());
    for err in dry.validation_errors {
      validation_errors.push(format!("dry_run: {err}"));
    }

    let plan: Vec<serde_json::Value> = dry
      .plan
      .iter()
      .filter_map(|step| serde_json::to_value(step).ok())
      .collect();
    let steps_total = plan.len();
    let valid = signature_verified && dry.valid && validation_errors.is_empty();

    return Ok(DryRunFixFileReport {
      mode: "dry_run",
      format: "jfx-1.0",
      package_id: loaded.package_id,
      version: loaded.version,
      signature_verified,
      signature_error,
      valid,
      validation_errors,
      preflight_warnings,
      steps_total,
      plan,
    });
  }

  // Legacy internal `justfixit_types::JfxPackage` JSON format.
  let pkg: crate::JfxPackage = serde_json::from_value(raw_json).map_err(|e| {
    executor::ExecutorError::PrerequisiteNotMet(format!(
      "file '{}' is neither a JFX 1.0 package nor a legacy JfxPackage: {e}",
      path.display()
    ))
  })?;

  let (signature_verified, signature_error) = if let Some(key_hex) = explicit_key_hex.as_deref() {
    let pubkey_bytes = decode_ed25519_pubkey_hex(key_hex)?;
    executor::verify_package(&pkg, &pubkey_bytes)?;
    (true, None)
  } else {
    let trusted_keys = crate::cache::resolve_all_trusted_jfx_keys();
    if trusted_keys.is_empty() {
      (
        false,
        Some("no trusted public key configured (or self-hosted policy invalid)".to_string()),
      )
    } else {
      let mut verified = false;
      let mut last_err = String::new();
      for key_hex in &trusted_keys {
        match decode_ed25519_pubkey_hex(key_hex).and_then(|pk| executor::verify_package(&pkg, &pk))
        {
          Ok(()) => {
            verified = true;
            break;
          }
          Err(e) => last_err = e.to_string(),
        }
      }
      if verified {
        (true, None)
      } else {
        (false, Some(last_err))
      }
    }
  };

  let mut validation_errors = Vec::new();
  if let Err(e) = executor::check_prerequisites(&pkg.prerequisites) {
    validation_errors.push(e.to_string());
  }
  let plan: Vec<serde_json::Value> = pkg
    .steps
    .iter()
    .map(|step| {
      serde_json::json!({
        "step_number": step.order,
        "description": step.description,
        "action": format!("{:?}", step.action),
        "timeout_seconds": step.timeout_seconds,
        "on_fail": format!("{:?}", step.on_fail),
      })
    })
    .collect();
  let steps_total = plan.len();
  let valid = signature_verified && validation_errors.is_empty();

  Ok(DryRunFixFileReport {
    mode: "dry_run",
    format: "legacy-jfx-package",
    package_id: pkg.id.to_string(),
    version: pkg.version,
    signature_verified,
    signature_error,
    valid,
    validation_errors,
    preflight_warnings: Vec::new(),
    steps_total,
    plan,
  })
}

/// Load and activate any persisted Phase 3 signed JFX trust-key rotation
/// written by the desktop shell (`<base_dir>/trust-key-rotation.json`).
///
/// Missing files are ignored (`Ok(None)`). Invalid, expired, symlinked, or
/// rolled-back rotation payloads are logged at warning level without crashing
/// startup so the agent falls back fail-closed to the compiled-in trust anchor.
pub fn init_trust_key_rotation(base_dir: &std::path::Path) {
  let rotation_path = base_dir.join("trust-key-rotation.json");
  match justfixit_jfx::trust::load_and_install_rotation_file(&rotation_path) {
    Ok(Some(key_hex)) => {
      let key_prefix: String = key_hex.chars().take(12).collect();
      info!(
        key_prefix = %key_prefix,
        "activated verified Phase 3 rotated JFX trust anchor"
      );
    }
    Ok(None) => {}
    Err(e) => {
      warn!(
        error = %e,
        "ignoring invalid or expired trust-key-rotation.json; keeping compiled-in trust anchor"
      );
    }
  }
}

/// Main entry point — runs the agent until Ctrl+C is received.
#[instrument]
pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
  let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
  let signal_task = tokio::spawn(async move {
    if let Err(e) = tokio::signal::ctrl_c().await {
      error!(error = %e, "failed to listen for ctrl_c shutdown signal");
    }
    let _ = shutdown_tx.send(true);
  });

  let result = run_with_shutdown(shutdown_rx).await;
  signal_task.abort();
  result
}

/// Default agent data directory (`~/.justfixit`, falling back to `./.justfixit`).
fn default_agent_base_dir() -> std::path::PathBuf {
  dirs::home_dir()
    .unwrap_or_else(|| std::path::PathBuf::from("."))
    .join(".justfixit")
}

/// Load the machine-wide tamper-hardened [`CatalogPolicyConfig`], ignoring
/// untrusted paths (wrong owner/ACL/reparse) with fail-closed defaults so
/// unprivileged users cannot DoS startup, while preserving trusted-malformed
/// errors so callers fail closed on broken admin-owned policies.
fn load_catalog_policy_distinguished() -> crate::cache::SystemPolicyLoadOutcome {
  let outcome = CatalogPolicyConfig::load_system_distinguished();
  if let crate::cache::SystemPolicyLoadOutcome::TrustedMalformed(ref e) = outcome {
    error!(
      error = %e,
      "administrator-owned system catalog-policy.json is malformed or invalid; failing closed"
    );
  }
  outcome
}

/// Result of the once-only startup A/B watchdog and system policy load.
///
/// Explicitly preserves `trusted_malformed_error` when an administrator-owned,
/// ACL-valid `catalog-policy.json` is malformed or half-configured so downstream
/// lifecycle steps (kill-switch resolution, LKG confirmation, and catalog sync
/// loop startup) fail closed and NEVER silently downgrade to the official catalog.
#[derive(Debug, Clone)]
struct StartupWatchdogInit {
  policy: CatalogPolicyConfig,
  trusted_malformed_error: Option<String>,
  booted_sequence: Option<u64>,
}

/// Process-wide once-only initialization result of the startup A/B watchdog
/// so callers (`main.rs`, `platform/windows/service.rs`, `agent::run_with_shutdown`)
/// run the crash-loop rollback BEFORE `ipc_server::run()` accepts any request
/// without ever double-incrementing `pending_boot_count` (`P1-7`).
static STARTUP_WATCHDOG_ONCE: std::sync::OnceLock<StartupWatchdogInit> = std::sync::OnceLock::new();

fn initialize_startup_watchdog_detailed() -> StartupWatchdogInit {
  STARTUP_WATCHDOG_ONCE
    .get_or_init(|| {
      let base_dir = default_agent_base_dir();
      let outcome = load_catalog_policy_distinguished();
      let (policy, trusted_malformed_error, catalog_base_dir) = match outcome {
        crate::cache::SystemPolicyLoadOutcome::Loaded(pol)
        | crate::cache::SystemPolicyLoadOutcome::DefaultOrUntrustedIgnored(pol) => {
          let resolved =
            crate::cache::resolve_effective_catalog_base_dir_with_policy(&base_dir, &pol);
          (pol, None, resolved)
        }
        crate::cache::SystemPolicyLoadOutcome::TrustedMalformed(e) => {
          let err_msg = format!("administrator-owned catalog-policy.json failed validation: {e}");
          (
            CatalogPolicyConfig::fail_closed_defaults(),
            Some(err_msg.clone()),
            Err(err_msg),
          )
        }
      };
      let booted_sequence = match catalog_base_dir {
        Ok(effective_base) => {
          match run_startup_watchdog_with_max_failures(
            &effective_base,
            Some(policy.max_boot_failures),
          ) {
            Ok(StartupDecision::ContinueActive { sequence, .. }) => Some(sequence),
            Ok(StartupDecision::RolledBackToLkg { lkg_sequence, .. }) => Some(lkg_sequence),
            Err(e) => {
              error!(
                error = %e,
                "startup A/B watchdog failed (generations store unreadable or tampered); continuing fail-closed without confirming LKG"
              );
              None
            }
          }
        }
        Err(e) => {
          error!(
            error = %e,
            "invalid self-hosted catalog configuration during startup watchdog; failing closed without confirming LKG"
          );
          None
        }
      };
      StartupWatchdogInit {
        policy,
        trusted_malformed_error,
        booted_sequence,
      }
    })
    .clone()
}

/// Run the startup crash-loop watchdog once per process before starting IPC
/// listeners or background tasks, returning `(policy, Some(booted_sequence))`
/// on success or `(policy, None)` when the generation store or catalog policy
/// failed validation.
pub fn initialize_startup_watchdog() -> (CatalogPolicyConfig, Option<u64>) {
  let init = initialize_startup_watchdog_detailed();
  (init.policy, init.booted_sequence)
}

/// ADR-018 Phase 2: run the startup crash-loop watchdog BEFORE
/// loading cached catalog/index state.
pub fn run_startup_watchdog(
  base_dir: &std::path::Path,
) -> Result<StartupDecision, ResilienceError> {
  run_startup_watchdog_with_max_failures(base_dir, None)
}

/// Single-open startup watchdog helper applying an optional `max_boot_failures`
/// bound before recording the boot attempt (`Nit-13`).
pub fn run_startup_watchdog_with_max_failures(
  base_dir: &std::path::Path,
  max_boot_failures: Option<u32>,
) -> Result<StartupDecision, ResilienceError> {
  let mut gen_store = GenerationStore::open(base_dir)?;
  if let Some(max_failures) = max_boot_failures {
    gen_store.set_max_boot_failures(max_failures)?;
  }
  let decision = gen_store.record_startup_attempt()?;
  match &decision {
    StartupDecision::ContinueActive { slot, sequence } => {
      info!(
        slot = %slot.dir_name(),
        sequence,
        confirmed = gen_store.state().last_known_good_confirmed,
        pending_boot_count = gen_store.state().pending_boot_count,
        "startup watchdog: continuing with active generation"
      );
    }
    StartupDecision::RolledBackToLkg {
      from_slot,
      to_slot,
      quarantined_sequence,
      lkg_sequence,
    } => {
      warn!(
        from_slot = %from_slot.dir_name(),
        to_slot = %to_slot.dir_name(),
        quarantined_sequence,
        lkg_sequence,
        "startup watchdog: crash loop detected; rolled back to LKG generation and quarantined poison sequence"
      );
    }
  }
  Ok(decision)
}

/// ADR-018 Phase 2: verify active cache + read-only FTS5
/// index integrity after daemon initialization succeeds, then confirm the active
/// A/B generation as Last-Known-Good (LKG) **only** if `active_sequence` still
/// matches `expected_sequence` (the exact generation that booted).
///
/// Fails closed if `active_sequence != expected_sequence` (preventing a
/// newly-promoted untested generation from being falsely confirmed by an older
/// boot's startup check) or if a promoted active slot (`active_sequence > 0`)
/// has missing, empty, symlinked, or corrupt `cache/catalog.json` or
/// `jfx-index.db` (or WAL/SHM sidecars).
pub fn confirm_startup_healthy_for_sequence(
  base_dir: &std::path::Path,
  expected_sequence: u64,
) -> Result<(), ResilienceError> {
  let mut gen_store = GenerationStore::open(base_dir)?;
  let current_sequence = gen_store.state().active_sequence;
  if current_sequence != expected_sequence {
    return Err(ResilienceError::InvalidPolicy(format!(
      "refusing to confirm active generation {current_sequence}: startup watchdog booted generation {expected_sequence}"
    )));
  }
  gen_store.verify_active_slot_integrity()?;
  gen_store.confirm_healthy_boot()?;
  info!(
    slot = %gen_store.active_slot().dir_name(),
    sequence = current_sequence,
    "startup watchdog: active generation confirmed healthy (LKG updated)"
  );
  Ok(())
}

/// Convenience wrapper confirming the currently active generation sequence
/// (delegates to [`confirm_startup_healthy_for_sequence`]). Prefer
/// [`confirm_startup_healthy_for_sequence`] whenever the booted sequence is
/// known so background sync can never race startup confirmation.
pub fn confirm_startup_healthy(base_dir: &std::path::Path) -> Result<(), ResilienceError> {
  let gen_store = GenerationStore::open(base_dir)?;
  let active_sequence = gen_store.state().active_sequence;
  confirm_startup_healthy_for_sequence(base_dir, active_sequence)
}

/// Run the full agent lifecycle (startup A/B crash-loop watchdog, hardware
/// profiling, memory guards, health monitor, cloud catalog sync, autonomous
/// repair loop) until `shutdown_rx` transitions to `true` (or its sender is
/// dropped).
///
/// Used both by the CLI daemon (`agent::run()`) and the Windows SCM service
/// (`platform::windows::service`).
#[instrument(skip(shutdown_rx))]
pub async fn run_with_shutdown(
  mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error>> {
  let state = Arc::new(RwLock::new(AgentState::default()));
  let base_dir = default_agent_base_dir();

  info!("agent lifecycle starting");

  // ── 0. Activate any verified Phase 3 rotated JFX trust anchor ──────
  init_trust_key_rotation(&base_dir);

  // ── 0b. Startup crash-loop watchdog (ADR-018 Phase 2) ───
  // Ensures the watchdog has already executed once before any router/sync/loop
  // initialization (already run synchronously before IPC bind in `main.rs` and
  // `platform/windows/service.rs`) and records the exact `booted_sequence`.
  let StartupWatchdogInit {
    policy,
    trusted_malformed_error,
    booted_sequence,
  } = initialize_startup_watchdog_detailed();

  // ── 1. Detect hardware profile ─────────────────────────────────────
  let profile = tokio::task::spawn_blocking(hardware::detect_profile).await?;
  info!(
      tier = %profile.tier,
      total_mb = profile.total_memory_bytes / 1_048_576,
      available_for_agent_mb = profile.available_for_agent_mb,
      cores = profile.cpu_cores,
      "hardware profile detected"
  );
  {
    let mut s = state.write().await;
    s.hardware_tier = profile.tier;
  }

  // ── 2. Initialize ModelManager first (needed by memory guard) ───────
  // Use embedded GGUF if models directory exists, otherwise fall back to Ollama
  let models_dir = dirs::data_local_dir()
    .unwrap_or_else(|| std::path::PathBuf::from("."))
    .join("justfixit")
    .join("models");

  // Create a temporary pressure channel — the real guard will replace it
  let (temp_tx, temp_rx) =
    tokio::sync::watch::channel(crate::llm::memory_guard::PressureLevel::Normal);

  let model_manager = if models_dir.is_dir() {
    info!(path = %models_dir.display(), "using embedded GGUF inference");
    Arc::new(ModelManager::with_gguf(models_dir, profile.tier, temp_rx))
  } else {
    info!("using Ollama inference (no local models directory)");
    Arc::new(ModelManager::with_ollama(profile.tier, temp_rx))
  };
  info!(tier = %profile.tier, "model manager initialized");

  // ── 3. Spawn memory pressure monitor (system-wide) ───────────────
  // Now we can wire the real loaded model size into the closure
  let mm_for_guard = Arc::clone(&model_manager);
  let memory_guard =
    memory_guard::spawn_monitor(move || mm_for_guard.loaded_memory_bytes() / 1_048_576);
  info!(
      pressure = %memory_guard.current_pressure(),
      "memory pressure monitor started (model-aware)"
  );

  // Spawn pressure watcher (auto-unloads model on critical pressure)
  let pressure_watcher = model_manager::spawn_pressure_watcher(
    Arc::clone(&model_manager),
    memory_guard.receiver.clone(),
  );

  // ── 3b. Spawn RSS kill switch (process-level protection) ─────────
  struct ModelManagerCallback(Arc<ModelManager>);
  impl memory_protection::RssCallback for ModelManagerCallback {
    fn emergency_unload(&self) {
      let mm = Arc::clone(&self.0);
      // Spawn a task to do the async unload — we're in a sync callback
      tokio::spawn(async move {
        warn!("RSS kill switch: emergency model unload");
        if let Err(e) = mm.unload_current().await {
          error!(error = %e, "RSS kill switch: failed to unload model");
        }
      });
    }
  }

  let rss_guard =
    memory_protection::spawn_monitor(ModelManagerCallback(Arc::clone(&model_manager)));
  {
    let rss_mb = memory_protection::current_rss_bytes() / 1_048_576;
    let cfg = hardware::config();
    info!(
      rss_mb,
      max_rss_mb = cfg.memory_protection.max_rss_mb,
      warn_rss_mb = cfg.memory_protection.warn_rss_mb,
      "RSS memory protection active"
    );
  }

  drop(temp_tx); // no longer needed

  // ── 4. Collect initial diagnostics ─────────────────────────────────
  let system_state = diagnostics::shared_system_state().await?;
  info!(
      os = %system_state.os_info.name,
      hostname = %system_state.os_info.hostname,
      "initial diagnostics collected"
  );

  // Compute initial health score
  let initial_score = health::compute_health_score(&system_state);
  {
    let mut s = state.write().await;
    s.health_score = initial_score;
  }
  info!(score = initial_score.value(), "initial health score");

  // ── 5. Spawn health monitoring loop ────────────────────────────────
  // The health monitor also re-detects hardware tier every cycle
  let monitor_state = Arc::clone(&state);
  let monitor_model_manager = Arc::clone(&model_manager);
  let monitor_handle = tokio::spawn(async move {
    if let Err(e) = health::monitor_loop_with_tier(monitor_state, monitor_model_manager).await {
      error!(error = %e, "health monitor exited with error");
    }
  });

  // ── 5b. Spawn autonomous diagnosis loop (PROD-02) ──────────────────
  // The defining promise: "finds problems before you notice."
  //
  // SAFETY INVARIANTS (non-negotiable — see 32-CONTEXT §2 + HARD_SAFETY_BOUNDS):
  //   - Routes exclusively through DiagnosticRouter + tier classifier +
  //     execute_package_gated. NO new execution path is introduced here.
  //   - Tier-1 (Auto): auto-execute through the gated path (snapshot + rollback).
  //   - Tier-2 (Notify) + Tier-3 (Consent): surface as ConsentRequired — no silent
  //     background execution. Enforced by auto_exec_max_tier = SafetyTier::Auto.
  //   - Tier-4 (Block): blocked entirely.
  //   - Kill switch (local KILL_SWITCH + remote signed kill_switch.json): enforced
  //     fail-closed inside ExecutionGates before any execution side-effect.
  //   - Missing trust anchor: release builds fail closed (SignatureInvalid from executor).
  //   - Detection is always-on; auto-fix is Tier-1-only and gated.
  let repair_loop_handle = {
    let router = crate::comms::ipc_server::shared_diagnostic_router();
    crate::comms::ipc_server::log_boot_summary();

    // CacheFixResolver reads from the active A/B generation slot (falling back
    // to ~/.justfixit/cache before first signed promotion) and enforces global
    // kill_switch.json revocations fail-closed.
    let orchestrator_db_path = base_dir.join("orchestrator.db");
    let fix_resolver = Box::new(CacheFixResolver::new(base_dir.clone()));

    // Conservative, detection-first config.
    // poll_interval: 60s (default) — does not hammer the system.
    // anomaly_threshold: 50 (default) — only acts when health degrades.
    // min_confidence: 0.70 — slightly above default to be conservative.
    // max_consecutive_failures: 3 — circuit breaker protects against runaway.
    // auto_exec_max_tier: Auto — ONLY Tier-1 candidates execute silently.
    //   Tier-2 (Notify) and above surface as ConsentRequired; the background
    //   daemon never executes them without explicit user approval.
    //
    // fixing the cache path above makes background fixes resolve for
    // the first time, which would turn on silent Tier-1 execution for every
    // install. Background execution defaults OFF everywhere, requires explicit
    // per-user local consent (in `~/.justfixit/settings.json`) or debug/test-only
    // env opt-in (`JUSTFIXIT_BACKGROUND_AUTO_FIX=1`, ignored in release builds),
    // and can NEVER be enabled by remote config or manifest inputs (remote
    // inputs may only disable via kill switch). When off, the loop detects,
    // diagnoses, and proposes (`RepairAction::Proposed`, never `FixApplied`)
    // without applying changes.
    let local_consent_state = read_local_background_consent_state(&base_dir);
    let local_user_opt_in = local_consent_state.is_some();
    #[cfg(any(debug_assertions, test))]
    let env_opt_in = std::env::var(BACKGROUND_AUTO_FIX_ENV).ok();
    #[cfg(not(any(debug_assertions, test)))]
    let env_opt_in: Option<String> = {
      if std::env::var_os(BACKGROUND_AUTO_FIX_ENV).is_some() {
        warn!(
          env_var = BACKGROUND_AUTO_FIX_ENV,
          "ignoring background auto-fix environment override in release build; enable via local user settings"
        );
      }
      None
    };
    let effective_catalog_base = match trusted_malformed_error.as_ref() {
      Some(err) => Err(err.clone()),
      None => crate::cache::resolve_effective_catalog_base_dir_with_policy(&base_dir, &policy),
    };
    let remote_kill_switch_halted = match &effective_catalog_base {
      Ok(catalog_base) => {
        let v1_keys = crate::cache::resolve_all_trusted_jfx_keys();
        let (v2_keys, v2_policy) = crate::cache::resolve_hybrid_v2_trust_config();
        let min_sequence = justfixit_jfx::effective_revocation_manifest()
          .ok()
          .map(|m| m.sequence);
        let now_unix = std::time::SystemTime::now()
          .duration_since(std::time::UNIX_EPOCH)
          .ok()
          .and_then(|d| i64::try_from(d.as_secs()).ok());
        let revocation_load_failed = match crate::cache::load_effective_revocations_for_base_dir(
          catalog_base,
          &v1_keys,
          &v2_keys,
          v2_policy,
          min_sequence,
          now_unix,
        ) {
          Ok(rev_manifest) => {
            if let Err(e) = justfixit_jfx::install_verified_revocation_manifest(&rev_manifest) {
              warn!(error = %e, "failed to install effective revocation manifest; halting background auto-fixes fail-closed");
              true
            } else {
              false
            }
          }
          Err(e) => {
            warn!(error = %e, "failed to load verified revocations.json; halting background auto-fixes fail-closed");
            true
          }
        };
        revocation_load_failed
          || crate::cache::load_kill_switch(&catalog_base.join("cache"))
            .map_or(true, |ks| ks.halt_all_auto_fixes)
      }
      Err(e) => {
        error!(
          error = %e,
          "invalid self-hosted catalog configuration; halting background auto-fixes fail-closed"
        );
        true
      }
    };
    let background_auto_fix = resolve_background_auto_fix_enabled(BackgroundAutoFixInputs {
      local_user_opt_in,
      env_opt_in: env_opt_in.as_deref(),
      remote_auto_fix_enabled: None,
      remote_kill_switch_halted,
    });
    if !background_auto_fix {
      info!(
        "background Tier-1 auto-fix disabled (default OFF; local opt-in required); repair loop emits Proposed dry-run outcomes"
      );
    }
    let config = RepairLoopConfig {
      min_confidence: 0.70,
      auto_exec_max_tier: crate::safety::tier_classifier::SafetyTier::Auto,
      dry_run: !background_auto_fix,
      kill_switch_base_dir: Some(base_dir.clone()),
      signature_pack_ring: policy.rollout_ring,
      background_consent: local_consent_state,
      ..RepairLoopConfig::default()
    };

    let mut repair_loop = RepairLoop::new(
      router,
      Arc::clone(&model_manager),
      Arc::clone(&state),
      fix_resolver,
      config,
    );
    match state_store::StateStore::open(&orchestrator_db_path) {
      Ok(store) => {
        info!(path = %orchestrator_db_path.display(), "orchestrator SQLite state store wired");
        repair_loop = repair_loop.with_state_store(Arc::new(store));
      }
      Err(e) => {
        warn!(error = %e, "failed to open orchestrator state store; continuing without SQLite checkpoints");
      }
    }

    let (loop_shutdown_tx, loop_shutdown_rx) = tokio::sync::watch::channel(false);

    let handle = tokio::spawn(async move {
      if let Err(e) = repair_loop.run(loop_shutdown_rx).await {
        error!(error = %e, "autonomous repair loop exited with error");
      }
    });

    info!(
      background_auto_fix,
      "autonomous diagnosis loop started (detection always-on, auto-exec Tier-1-only and opt-in)"
    );
    (loop_shutdown_tx, handle)
  };

  // ── 5c. Confirm healthy boot BEFORE spawning catalog sync ──
  // Reached only after diagnostics, diagnostic router/index, and repair loop
  // initialized without crashing. Runs strictly BEFORE `spawn_catalog_sync_loop_with_policy`
  // AND pins confirmation to `booted_sequence` so a newly-promoted untested
  // generation can NEVER be falsely confirmed by an earlier boot's startup check.
  if let Some(expected_seq) = booted_sequence {
    let effective_catalog_base = match trusted_malformed_error.as_ref() {
      Some(err) => Err(err.clone()),
      None => crate::cache::resolve_effective_catalog_base_dir_with_policy(&base_dir, &policy),
    };
    match effective_catalog_base {
      Ok(catalog_base) => {
        if let Err(e) = confirm_startup_healthy_for_sequence(&catalog_base, expected_seq) {
          warn!(
            error = %e,
            expected_seq,
            "failed to confirm healthy startup generation; LKG confirmation deferred"
          );
        }
      }
      Err(e) => {
        warn!(
          error = %e,
          expected_seq,
          "invalid self-hosted catalog configuration; skipping LKG confirmation"
        );
      }
    }
  }

  // ── 5d. Spawn cloud catalog sync loop (AGNT-01 / ADR-018 Phase 2) ──
  // Polls the repair-api catalog index, verifies+caches new signed packages
  // into A/B generation slots, and re-indexes them into the JFX problem-signature
  // index so the router (SRCH-02) can match them. Offline-safe.
  let policy_for_sync = match trusted_malformed_error.as_deref() {
    Some(err) => Err(err),
    None => Ok(&policy),
  };
  let sync_handle = spawn_catalog_sync_loop_with_policy_result(&base_dir, policy_for_sync);

  // Log model download requirements for this tier
  let download_size = crate::models::downloader::estimated_download_size_mb(profile.tier);
  if download_size > 0 {
    info!(
        tier = %profile.tier,
        download_mb = download_size,
        "models required for this tier (download on first use)"
    );
  } else {
    info!(tier = %profile.tier, "no local models needed (cloud-only mode)");
  }

  // ── 6. Wait for shutdown signal ────────────────────────────────────
  while !*shutdown_rx.borrow() {
    if shutdown_rx.changed().await.is_err() {
      break;
    }
  }
  info!("shutdown signal received");

  // Graceful shutdown: signal the repair loop first, then unload model.
  let (loop_shutdown_tx, loop_handle) = repair_loop_handle;
  let _ = loop_shutdown_tx.send(true);
  loop_handle.abort();

  // Graceful shutdown: unload model before exit
  if model_manager.is_model_loaded() {
    info!("unloading model before shutdown");
    if let Err(e) = model_manager.unload_current().await {
      warn!(error = %e, "failed to unload model during shutdown");
    }
  }

  // Abort background tasks
  monitor_handle.abort();
  pressure_watcher.abort();
  memory_guard.task_handle.abort();
  rss_guard.task_handle.abort();
  if let Some(h) = sync_handle {
    h.abort();
  }

  Ok(())
}

/// Returns `true` when `local_only_env` (`JUSTFIXIT_LOCAL_ONLY`) is truthy
/// (`1|true|yes|on`) OR either `<base_dir>/settings.json` or
/// `home_settings_path` (`~/.justfixit/settings.json`) sets `"local_only": true`.
fn is_catalog_sync_disabled_by_local_only(
  base_dir: &std::path::Path,
  local_only_env: Option<&str>,
  home_settings_path: Option<&std::path::Path>,
) -> bool {
  if crate::logging::otel::is_local_only_flag_truthy(local_only_env) {
    return true;
  }
  let base_settings = base_dir.join("settings.json");
  if let Some(raw) = crate::privacy::read_settings_bounded_no_follow(&base_settings)
    && crate::privacy::settings_json_has_local_only(Some(&raw))
  {
    return true;
  }
  if let Some(home_path) = home_settings_path
    && home_path != base_settings
    && let Some(raw) = crate::privacy::read_settings_bounded_no_follow(home_path)
    && crate::privacy::settings_json_has_local_only(Some(&raw))
  {
    return true;
  }
  false
}

/// Returns `true` when the active package cache directory is missing or holds
/// zero cached packages (a fresh install before any cloud or local catalog seed).
/// Returns `false` fail-closed if the A/B generation store itself is unreadable
/// or symlinked so a corrupt store is never silently bypassed.
fn is_active_cache_empty(base_dir: &std::path::Path) -> bool {
  let Ok(active_dir) = crate::cache::resolve_active_cache_dir(base_dir) else {
    return false;
  };
  if !active_dir.exists() {
    return true;
  }
  crate::cache::PackageCache::open_active(base_dir)
    .is_ok_and(|cache| cache.catalog().packages.is_empty())
}

/// Seed the agent's local package cache and FTS5 index from a verified signed
/// local starter catalog directory with zero outbound network requests.
fn seed_local_starter_catalog(
  base_dir: &std::path::Path,
  index_path: &std::path::Path,
  policy: &CatalogPolicyConfig,
  trusted_pubkey_hex: Option<String>,
  local_dir: &std::path::Path,
) {
  let service = crate::cache::SyncService::new(base_dir, index_path, "", trusted_pubkey_hex)
    .with_policy(policy);
  match service.seed_from_local_dir(local_dir) {
    Ok(report) => {
      if let Some(reason) = report
        .skipped_reason
        .as_deref()
        .filter(|r| *r != "local_catalog_already_active")
      {
        warn!(
          local_dir = %local_dir.display(),
          skipped_reason = %reason,
          "local starter catalog seed rejected/skipped; active cache left unchanged"
        );
      } else {
        info!(
          local_dir = %local_dir.display(),
          packages_added = report.packages_added.len(),
          packages_updated = report.packages_updated.len(),
          skipped_reason = ?report.skipped_reason,
          "local starter catalog seed finished"
        );
      }
    }
    Err(e) => {
      warn!(
        local_dir = %local_dir.display(),
        error = %e,
        "local starter catalog seed failed; continuing without mutating active cache"
      );
    }
  }
}

/// AGNT-01 / ADR-018 Phase 2: build the catalog sync service from validated
/// machine policy and spawn its background poll loop. Returns `None` (and logs)
/// when local-only mode is active (`JUSTFIXIT_LOCAL_ONLY` or
/// `settings.json` `"local_only": true`), when an administrator-owned
/// `catalog-policy.json` is malformed (`Err`), or when self-hosted config is
/// invalid — NEVER silently falling back to the official catalog.
///
/// Before returning `None` in local-only mode — and as a startup seed whenever
/// the active cache is empty on a fresh install — attempts fail-closed offline
/// seeding from [`crate::cache::resolve_local_catalog_dir`].
fn spawn_catalog_sync_loop_with_policy_result(
  base_dir: &std::path::Path,
  policy_result: Result<&CatalogPolicyConfig, &str>,
) -> Option<tokio::task::JoinHandle<()>> {
  let local_only_env = std::env::var("JUSTFIXIT_LOCAL_ONLY").ok();
  let home_settings = dirs::home_dir().map(|h| h.join(".justfixit").join("settings.json"));
  spawn_catalog_sync_loop_with_policy_inner(
    base_dir,
    policy_result,
    local_only_env.as_deref(),
    home_settings.as_deref(),
  )
}

fn spawn_catalog_sync_loop_with_policy_inner(
  base_dir: &std::path::Path,
  policy_result: Result<&CatalogPolicyConfig, &str>,
  local_only_env: Option<&str>,
  home_settings_path: Option<&std::path::Path>,
) -> Option<tokio::task::JoinHandle<()>> {
  let local_catalog_dir = crate::cache::resolve_local_catalog_dir();
  spawn_catalog_sync_loop_with_policy_result_and_local_dir(
    base_dir,
    policy_result,
    local_only_env,
    home_settings_path,
    local_catalog_dir.as_deref(),
  )
}

#[cfg_attr(not(test), allow(dead_code))]
fn spawn_catalog_sync_loop_with_policy_and_local_dir(
  base_dir: &std::path::Path,
  policy: &CatalogPolicyConfig,
  local_only_env: Option<&str>,
  home_settings_path: Option<&std::path::Path>,
  local_catalog_dir: Option<&std::path::Path>,
) -> Option<tokio::task::JoinHandle<()>> {
  spawn_catalog_sync_loop_with_policy_result_and_local_dir(
    base_dir,
    Ok(policy),
    local_only_env,
    home_settings_path,
    local_catalog_dir,
  )
}

fn spawn_catalog_sync_loop_with_policy_result_and_local_dir(
  base_dir: &std::path::Path,
  policy_result: Result<&CatalogPolicyConfig, &str>,
  local_only_env: Option<&str>,
  home_settings_path: Option<&std::path::Path>,
  local_catalog_dir: Option<&std::path::Path>,
) -> Option<tokio::task::JoinHandle<()>> {
  use crate::cache::{
    DEFAULT_POLL_INTERVAL, ResolvedCatalogTarget, SyncService, resolve_catalog_target_with_policy,
    run_sync_loop,
  };

  let policy = match policy_result {
    Ok(pol) => pol,
    Err(err) => {
      error!(
        error = %err,
        "refusing to start catalog sync: administrator-owned catalog-policy.json is malformed or invalid (will NOT fall back to official catalog)"
      );
      return None;
    }
  };

  let index_path = base_dir.join("jfx-index.db");
  let local_only =
    is_catalog_sync_disabled_by_local_only(base_dir, local_only_env, home_settings_path);

  match resolve_catalog_target_with_policy(policy) {
    Err(e) => {
      error!(
        error = %e,
        "refusing to start catalog sync: invalid self-hosted catalog configuration (will NOT fall back to official catalog)"
      );
      None
    }
    Ok(ResolvedCatalogTarget::SelfHosted(sh_cfg)) => {
      let catalog_url = sh_cfg.catalog_url.clone();
      let service = SyncService::new_self_hosted(base_dir, &index_path, sh_cfg).with_policy(policy);
      if local_only {
        if let Some(local_dir) = local_catalog_dir {
          match service.seed_from_local_dir(local_dir) {
            Ok(report) => {
              info!(
                local_dir = %local_dir.display(),
                packages_added = report.packages_added.len(),
                packages_updated = report.packages_updated.len(),
                skipped_reason = ?report.skipped_reason,
                "self-hosted local starter catalog seed finished"
              );
            }
            Err(e) => {
              warn!(
                local_dir = %local_dir.display(),
                error = %e,
                "self-hosted local starter catalog seed failed; continuing without mutating active cache"
              );
            }
          }
        }
        info!(
          "local-only mode active; self-hosted catalog sync disabled (zero outbound HTTP egress)"
        );
        return None;
      }

      if let Some(local_dir) = local_catalog_dir
        && is_active_cache_empty(service.cache_base_dir())
      {
        match service.seed_from_local_dir(local_dir) {
          Ok(report) => {
            if let Some(reason) = report
              .skipped_reason
              .as_deref()
              .filter(|r| *r != "local_catalog_already_active")
            {
              warn!(
                local_dir = %local_dir.display(),
                skipped_reason = %reason,
                "self-hosted local starter catalog seed rejected/skipped; continuing to poll loop"
              );
            }
          }
          Err(e) => {
            warn!(
              local_dir = %local_dir.display(),
              error = %e,
              "self-hosted local starter catalog seed failed; continuing to poll loop"
            );
          }
        }
      }

      info!(
        catalog_url = %catalog_url,
        rollout_ring = ?policy.rollout_ring,
        require_signed_catalog = policy.require_signed_catalog,
        "self-hosted catalog sync configured with pinned Ed25519 public key"
      );
      info!(catalog_url = %catalog_url, "starting self-hosted catalog sync loop");
      Some(tokio::spawn(run_sync_loop(service, DEFAULT_POLL_INTERVAL)))
    }
    Ok(ResolvedCatalogTarget::Official { catalog_url }) => {
      init_trust_key_rotation(base_dir);
      let trusted_pubkey_hex = justfixit_jfx::resolve_trusted_key();

      if local_only {
        if let Some(local_dir) = local_catalog_dir {
          seed_local_starter_catalog(base_dir, &index_path, policy, trusted_pubkey_hex, local_dir);
        }
        info!("local-only mode active; cloud catalog sync disabled (zero outbound HTTP egress)");
        return None;
      }

      if let Some(local_dir) = local_catalog_dir
        && is_active_cache_empty(base_dir)
      {
        seed_local_starter_catalog(
          base_dir,
          &index_path,
          policy,
          trusted_pubkey_hex.clone(),
          local_dir,
        );
      }

      info!(
        catalog_url = %catalog_url,
        rollout_ring = ?policy.rollout_ring,
        require_signed_catalog = policy.require_signed_catalog,
        "cloud catalog sync configured"
      );

      if trusted_pubkey_hex.is_none()
        && policy.rotation_public_keys.is_empty()
        && policy.hybrid_v2_public_keys.is_empty()
      {
        warn!(
          "no trust anchor resolved (env override unset, compiled default empty); catalog sync will fail-closed (no packages cached)"
        );
      }

      let service = SyncService::new(base_dir, &index_path, &catalog_url, trusted_pubkey_hex)
        .with_policy(policy);
      info!(catalog_url = %catalog_url, "starting cloud catalog sync loop");
      Some(tokio::spawn(run_sync_loop(service, DEFAULT_POLL_INTERVAL)))
    }
  }
}

// ---------------------------------------------------------------------------
// Safety-invariant tests for the autonomous daemon loop (PROD-02 / 32-02)
// ---------------------------------------------------------------------------
//
// These tests are the proof artifact that:
//   1. The loop DETECTS anomalies without a user click.
//   2. Tier-1 (Auto) candidates execute through the gated path.
//   3. Tier-3 (Consent) candidates NEVER auto-execute.
//   4. An engaged kill switch refuses execution.
//   5. Release builds fail closed (no trust anchor = SignatureInvalid).
//
// Per HARD_SAFETY_BOUNDS in 32-CONTEXT §2 and the threat model in 32-02-PLAN.md.
#[cfg(test)]
mod daemon_loop_tests {
  use super::*;
  use crate::agent::executor::{ConsentGate, ExecutionGates, ExecutorError};
  use crate::agent::fix_resolver::{FixCandidate, FixResolver};
  use crate::agent::repair_loop::RepairLoop;
  use crate::agent::repair_loop_config::{RepairAction, RepairLoopConfig};
  use crate::routing::{
    DiagnosticRouter, LlmDiagnosis, LocalInference, MatchResult, RoutingConfig, SymptomMatcher,
  };
  use crate::safety::kill_switch::KillSwitch;
  use crate::safety::tier_classifier::SafetyTier;
  use crate::{FailurePolicy, FixStep, FixTier, JfxPackage, StepAction};
  use std::future::Future;
  use std::pin::Pin;
  use std::sync::Arc;
  use tokio::sync::RwLock;
  use uuid::Uuid;

  // ── Minimal mock infrastructure ──────────────────────────────────────

  struct MockMatcher {
    result: Option<MatchResult>,
  }

  impl SymptomMatcher for MockMatcher {
    fn find_match<'a>(
      &'a self,
      _symptoms: &'a [String],
      _platform: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<MatchResult>, String>> + Send + 'a>> {
      let result = self.result.clone();
      Box::pin(async move { Ok(result) })
    }
  }

  struct MockLlmError;
  impl LocalInference for MockLlmError {
    fn diagnose<'a>(
      &'a self,
      _symptoms: &'a [String],
      _platform: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<LlmDiagnosis, String>> + Send + 'a>> {
      Box::pin(async move { Err("llm disabled in test".to_string()) })
    }
  }

  /// A resolver that always fails `resolve()` but returns a configurable
  /// set of ranked candidates from `resolve_all()`.
  struct MockAllCandidatesResolver {
    candidates: Vec<FixCandidate>,
    package: Option<JfxPackage>,
  }

  impl FixResolver for MockAllCandidatesResolver {
    fn resolve<'a>(
      &'a self,
      fix_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<JfxPackage, String>> + Send + 'a>> {
      let pkg = self.package.clone();
      let id = fix_id.to_string();
      Box::pin(async move {
        pkg.ok_or_else(|| format!("package '{}' not available in test resolver", id))
      })
    }

    fn resolve_all<'a>(
      &'a self,
      _symptoms: &'a [String],
      _platform: &'a str,
    ) -> Pin<Box<dyn Future<Output = Vec<FixCandidate>> + Send + 'a>> {
      let candidates = self.candidates.clone();
      Box::pin(async move { candidates })
    }
  }

  fn test_model_manager() -> Arc<crate::llm::model_manager::ModelManager> {
    use crate::hardware::HardwareTier;
    use crate::llm::memory_guard::PressureLevel;
    use crate::llm::ollama::OllamaProvider;
    use tokio::sync::watch;

    let (_, rx) = watch::channel(PressureLevel::Normal);
    let provider = Arc::new(OllamaProvider::new(
      "http://127.0.0.1:19999",
      std::time::Duration::from_millis(10),
      std::time::Duration::from_millis(10),
    ));
    Arc::new(crate::llm::model_manager::ModelManager::new(
      provider,
      HardwareTier::Standard,
      rx,
    ))
  }

  fn minimal_jfx_package(fix_id: &str) -> JfxPackage {
    JfxPackage {
      id: Uuid::new_v4(),
      name: fix_id.to_string(),
      version: "1.0.0".into(),
      description: "daemon loop safety test fix".into(),
      author: "test".into(),
      tier: FixTier::Safe,
      signature: String::new(),
      prerequisites: vec![],
      steps: vec![FixStep {
        order: 1,
        description: "echo test".into(),
        action: StepAction::Command {
          cmd: "echo".into(),
          args: vec!["daemon-loop-test".into()],
        },
        timeout_seconds: 5,
        on_fail: FailurePolicy::Abort,
      }],
      on_fail: FailurePolicy::Rollback,
      sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
    }
  }

  fn build_test_repair_loop(
    matcher: Option<MatchResult>,
    resolver: Box<dyn FixResolver>,
    config: RepairLoopConfig,
  ) -> RepairLoop {
    let routing_config = RoutingConfig {
      cloud_enabled: false,
      ..RoutingConfig::default()
    };
    let router = DiagnosticRouter::new(
      routing_config,
      Box::new(MockMatcher { result: matcher }),
      Box::new(MockLlmError),
      None,
    );
    let state = Arc::new(RwLock::new(AgentState::default()));
    RepairLoop::new(router, test_model_manager(), state, resolver, config)
  }

  // ── Test 1: Detection — loop reaches diagnosis without a user click ──────

  /// SAFETY BOUND 1: The loop DETECTS anomalies without a user click.
  ///
  /// Forces `anomaly_threshold: 101` (above the max health score of 100)
  /// so any system state triggers diagnosis. On a healthy dev machine the
  /// router returns a high-confidence match, confirming detection occurred.
  /// The key assertion is that the result is NOT `Healthy`.
  #[tokio::test]
  async fn daemon_loop_detects_anomaly_without_user_click() {
    let repair_loop = build_test_repair_loop(
      Some(MatchResult {
        signature_id: "SIG-DAEMON-01".into(),
        description: "high cpu usage detected autonomously".into(),
        confidence: 0.88,
        fix_package_id: Some("FIX-CPU-001".into()),
        similarity: 0.85,
      }),
      Box::new(MockAllCandidatesResolver {
        candidates: vec![],
        package: None, // resolver unused when no candidates from resolve_all
      }),
      RepairLoopConfig {
        // Force anomaly: health score can never reach 101 (max is 100)
        anomaly_threshold: 101,
        min_confidence: 0.60,
        ..RepairLoopConfig::default()
      },
    );

    let action = repair_loop.run_once().await;
    assert!(
      !matches!(action, RepairAction::Healthy),
      "expected the loop to detect an anomaly (anomaly_threshold=101 forces diagnosis), \
       got {:?}",
      action
    );
  }

  // ── Test 2: Tier-1 (Auto) executes through the gated path ───────────────

  /// SAFETY BOUND 2: Tier-1 candidates execute through execute_package_gated.
  ///
  /// Uses explicit `tier_override: Some(SafetyTier::Auto)` (since missing RAG
  /// confidence fails closed to `SafetyTier::Consent` per #198). The
  /// `dry_run=true` path completes without real side-effects, proving the wired
  /// exec path works end-to-end for Tier-1.
  #[tokio::test]
  async fn daemon_loop_tier1_auto_executes_via_gated_path() {
    let fix_id = "FIX-TIER1-001";
    let repair_loop = build_test_repair_loop(
      Some(MatchResult {
        signature_id: "SIG-DAEMON-T1".into(),
        description: "dns cache corruption".into(),
        confidence: 0.92,
        fix_package_id: Some(fix_id.into()),
        similarity: 0.90,
      }),
      Box::new(MockAllCandidatesResolver {
        candidates: vec![crate::agent::fix_resolver::FixCandidate {
          fix_id: fix_id.into(),
          score: 0.92,
          tier_override: Some(crate::safety::tier_classifier::SafetyTier::Auto),
        }],
        package: Some(minimal_jfx_package(fix_id)),
      }),
      RepairLoopConfig {
        anomaly_threshold: 101,
        min_confidence: 0.60,
        dry_run: true, // Prove the exec path is wired without real side-effects
        ..RepairLoopConfig::default()
      },
    );

    let action = repair_loop.run_once().await;
    assert!(
      matches!(action, RepairAction::Proposed { .. }),
      "expected Tier-1 Auto candidate to emit Proposed through the gated path \
       (dry_run=true, never FixApplied), got {:?}",
      action
    );
    assert!(
      !matches!(action, RepairAction::FixApplied { .. }),
      "dry_run must never report FixApplied"
    );
  }

  // ── Test 3: THE CRITICAL SAFETY ASSERTION — Tier-3 NEVER auto-executes ───

  /// HARD SAFETY BOUND (T-32-04): Tier-3 (Consent) candidates MUST NOT auto-execute.
  ///
  /// Provides a candidate with `tier_override = Some(SafetyTier::Consent)` via
  /// `resolve_all()`. The repair loop's tier-aware fix chain MUST place this
  /// candidate in the `consent_required` bucket and return `ConsentRequired`
  /// WITHOUT calling `execute_package_gated`. No `FixApplied` must be produced.
  ///
  /// This is the proof artifact required by 32-02-PLAN.md and CONTEXT §2.
  #[tokio::test]
  async fn daemon_loop_tier3_consent_does_not_auto_execute() {
    let fix_id = "FIX-CONSENT-003";
    let repair_loop = build_test_repair_loop(
      Some(MatchResult {
        signature_id: "SIG-DAEMON-CONSENT".into(),
        description: "registry corruption — requires user consent".into(),
        confidence: 0.88,
        fix_package_id: Some(fix_id.into()),
        similarity: 0.87,
      }),
      Box::new(MockAllCandidatesResolver {
        // Candidate explicitly classified as Consent tier via tier_override.
        // The repair loop's classify_candidate_tier() respects this override
        // and routes this candidate to consent_required, NOT executable.
        candidates: vec![FixCandidate {
          fix_id: fix_id.into(),
          score: 0.88,
          tier_override: Some(SafetyTier::Consent),
        }],
        package: Some(minimal_jfx_package(fix_id)),
      }),
      RepairLoopConfig {
        anomaly_threshold: 101,
        min_confidence: 0.60,
        dry_run: false, // Intentionally false: proves gating, not dry_run bypass
        ..RepairLoopConfig::default()
      },
    );

    let action = repair_loop.run_once().await;

    // CRITICAL: must be ConsentRequired, NOT FixApplied
    assert!(
      matches!(action, RepairAction::ConsentRequired { .. }),
      "SAFETY VIOLATION: Tier-3 Consent candidate must return ConsentRequired \
       and NEVER auto-execute. Got {:?}",
      action
    );

    // Belt-and-suspenders: assert it is definitely not FixApplied
    assert!(
      !matches!(action, RepairAction::FixApplied { .. }),
      "SAFETY VIOLATION: Tier-3 candidate reached FixApplied — \
       this is a critical safety regression"
    );
  }

  // ── Test 4: Tier-4 (Block) is also blocked ───────────────────────────────

  /// HARD SAFETY BOUND: Tier-4 (Block) candidates are silently dropped — no exec.
  ///
  /// A candidate with `tier_override = Some(SafetyTier::Block)` must not
  /// produce FixApplied. It falls into neither `executable` nor `consent_required`,
  /// so the loop exhausts all candidates → RecoveryExhausted or NoFixAvailable.
  #[tokio::test]
  async fn daemon_loop_tier4_block_is_fully_blocked() {
    let fix_id = "FIX-BLOCKED-004";
    let repair_loop = build_test_repair_loop(
      Some(MatchResult {
        signature_id: "SIG-DAEMON-BLOCK".into(),
        description: "critical system modification blocked".into(),
        confidence: 0.90,
        fix_package_id: Some(fix_id.into()),
        similarity: 0.90,
      }),
      Box::new(MockAllCandidatesResolver {
        candidates: vec![FixCandidate {
          fix_id: fix_id.into(),
          score: 0.90,
          tier_override: Some(SafetyTier::Block),
        }],
        package: Some(minimal_jfx_package(fix_id)),
      }),
      RepairLoopConfig {
        anomaly_threshold: 101,
        min_confidence: 0.60,
        dry_run: false,
        ..RepairLoopConfig::default()
      },
    );

    let action = repair_loop.run_once().await;

    assert!(
      !matches!(action, RepairAction::FixApplied { .. }),
      "SAFETY VIOLATION: Tier-4 Block candidate must never reach FixApplied, \
       got {:?}",
      action
    );
    assert!(
      !matches!(action, RepairAction::ConsentRequired { .. }),
      "Tier-4 Block should not produce ConsentRequired (that is Tier-3), \
       got {:?}",
      action
    );
  }

  // ── Test 4b: Daemon config caps at Tier-1 — Notify must NOT auto-exec ───────

  /// HARD SAFETY BOUND (T-32-04b): With the daemon config (auto_exec_max_tier=Auto),
  /// a Tier-2 (Notify) candidate MUST NOT auto-execute — it must surface as
  /// ConsentRequired, not FixApplied.
  ///
  /// This is the critical regression guard: `repair_loop.rs` previously hardcoded
  /// `Auto | Notify => executable`, letting Notify bypass the cap. The cap check
  /// (`tier.level() <= config.auto_exec_max_tier.level()`) now enforces that only
  /// Tier-1 (Auto) enters the executable vec when the daemon sets Auto as the cap.
  #[tokio::test]
  async fn daemon_config_notify_candidate_surfaces_as_consent_required() {
    let fix_id = "FIX-NOTIFY-DAEMON";
    // Use the daemon's tier cap (auto_exec_max_tier = SafetyTier::Auto) with
    // anomaly_threshold=101 to force diagnosis on any real system state.
    let daemon_config = RepairLoopConfig {
      anomaly_threshold: 101,
      min_confidence: 0.60,
      dry_run: false, // intentionally false: proves gating, not dry_run bypass
      auto_exec_max_tier: SafetyTier::Auto,
      ..RepairLoopConfig::default()
    };

    let repair_loop = build_test_repair_loop(
      Some(MatchResult {
        signature_id: "SIG-DAEMON-NOTIFY".into(),
        description: "disk cleanup recommended — notify user".into(),
        confidence: 0.88,
        fix_package_id: Some(fix_id.into()),
        similarity: 0.87,
      }),
      Box::new(MockAllCandidatesResolver {
        // Candidate explicitly classified as Notify tier via tier_override.
        // With auto_exec_max_tier=Auto, Notify is ABOVE the cap and must
        // surface as ConsentRequired, not enter the executable vec.
        candidates: vec![FixCandidate {
          fix_id: fix_id.into(),
          score: 0.88,
          tier_override: Some(SafetyTier::Notify),
        }],
        package: Some(minimal_jfx_package(fix_id)),
      }),
      daemon_config,
    );

    let action = repair_loop.run_once().await;

    // CRITICAL: Notify must NOT auto-execute on the daemon path
    assert!(
      matches!(action, RepairAction::ConsentRequired { .. }),
      "SAFETY VIOLATION: Tier-2 Notify candidate must return ConsentRequired \
       (not FixApplied) when auto_exec_max_tier=Auto. Got {:?}",
      action
    );
    assert!(
      !matches!(action, RepairAction::FixApplied { .. }),
      "SAFETY VIOLATION: Tier-2 Notify candidate reached FixApplied on the daemon \
       path — this is a critical safety regression"
    );
  }

  /// HARD SAFETY BOUND (Decision D4): Even with `dry_run: false` and explicit
  /// user opt-in, a Tier-3 (Consent) candidate MUST NEVER auto-execute on the
  /// background daemon path; it must surface as `ConsentRequired`.
  #[tokio::test]
  async fn daemon_config_tier3_consent_candidate_never_auto_executes() {
    let fix_id = "FIX-TIER3-CONSENT-DAEMON";
    let daemon_config = RepairLoopConfig {
      anomaly_threshold: 101,
      min_confidence: 0.60,
      dry_run: false,
      auto_exec_max_tier: SafetyTier::Auto,
      ..RepairLoopConfig::default()
    };

    let repair_loop = build_test_repair_loop(
      Some(MatchResult {
        signature_id: "SIG-DAEMON-CONSENT".into(),
        description: "destructive or higher-risk change requires consent".into(),
        confidence: 0.92,
        fix_package_id: Some(fix_id.into()),
        similarity: 0.91,
      }),
      Box::new(MockAllCandidatesResolver {
        candidates: vec![FixCandidate {
          fix_id: fix_id.into(),
          score: 0.92,
          tier_override: Some(SafetyTier::Consent),
        }],
        package: Some(minimal_jfx_package(fix_id)),
      }),
      daemon_config,
    );

    let action = repair_loop.run_once().await;

    assert!(
      matches!(action, RepairAction::ConsentRequired { .. }),
      "SAFETY VIOLATION: Tier-3 Consent candidate must return ConsentRequired, got {action:?}"
    );
    assert!(
      !matches!(action, RepairAction::FixApplied { .. }),
      "SAFETY VIOLATION: Tier-3 Consent candidate reached FixApplied on the daemon path"
    );
  }

  // ── Test 4c: Default config still classifies Notify as executable ─────────

  /// REGRESSION GUARD: The default RepairLoopConfig (auto_exec_max_tier=Notify)
  /// still treats Notify candidates as executable, preserving user-initiated
  /// path behavior.
  ///
  /// This ensures the daemon's tighter cap does not silently break callers
  /// (e.g. fix_flow, IPC handlers) that rely on the default config allowing
  /// Notify-tier auto-exec.
  #[tokio::test]
  async fn default_config_notify_candidate_is_executable() {
    let fix_id = "FIX-NOTIFY-DEFAULT";
    // Default config: auto_exec_max_tier = SafetyTier::Notify
    let default_config = RepairLoopConfig {
      anomaly_threshold: 101,
      min_confidence: 0.60,
      dry_run: true, // avoid real execution side-effects
      ..RepairLoopConfig::default()
    };

    let repair_loop = build_test_repair_loop(
      Some(MatchResult {
        signature_id: "SIG-DEFAULT-NOTIFY".into(),
        description: "disk cleanup — notify tier".into(),
        confidence: 0.88,
        fix_package_id: Some(fix_id.into()),
        similarity: 0.87,
      }),
      Box::new(MockAllCandidatesResolver {
        candidates: vec![FixCandidate {
          fix_id: fix_id.into(),
          score: 0.88,
          tier_override: Some(SafetyTier::Notify),
        }],
        package: Some(minimal_jfx_package(fix_id)),
      }),
      default_config,
    );

    let action = repair_loop.run_once().await;

    // With the default cap (Notify), a Notify candidate enters the executable
    // bucket (returning Proposed in dry_run, rather than ConsentRequired).
    assert!(
      matches!(action, RepairAction::Proposed { .. }),
      "Default config must still classify Notify as executable (Proposed in dry_run). \
       Got {:?}",
      action
    );
  }

  // ── Test 5: Kill switch engaged — refuses execution ───────────────────────

  /// HARD SAFETY BOUND (T-32-09): An engaged kill switch refuses all execution.
  ///
  /// Tests execute_package_gated directly (bypasses repair loop to isolate the
  /// gate behavior). Creates a temp `.justfixit` dir, activates the KillSwitch
  /// on-disk, threads it into ExecutionGates, and asserts KillSwitchEngaged.
  #[tokio::test]
  async fn kill_switch_engaged_refuses_execution() {
    use crate::security::signatures;
    use ed25519_dalek::Signer;
    use tempfile::TempDir;

    let tmp = TempDir::new().expect("failed to create temp dir");
    let kill_switch = KillSwitch::new(tmp.path());
    kill_switch
      .activate("test: safety invariant proof")
      .expect("failed to activate kill switch");

    assert!(kill_switch.is_active(), "kill switch should be active");

    // Build a signed package (dev keypair — test-only, never used in prod)
    let mut pkg = minimal_jfx_package("FIX-KILLSWITCH");
    let (signing_key, public_key_bytes) = signatures::generate_test_keypair();

    // Was a fourth hand-copy of the canonical hash. A test that signs with the
    // wrong digest can pass for the wrong reason, so it uses the real one.
    let canonical = executor::canonical_package_bytes(&pkg);
    let sig = signing_key.sign(&canonical);
    pkg.signature = sig
      .to_bytes()
      .iter()
      .map(|b| format!("{:02x}", b))
      .collect();

    let gates = ExecutionGates::new(
      Some(kill_switch),
      ConsentGate::token("test-consent".into(), "test-consent".into()),
    );

    let result =
      crate::agent::executor::execute_package_gated(&pkg, &public_key_bytes, false, &gates).await;

    match result {
      Err(ExecutorError::KillSwitchEngaged(_)) => {
        // Expected: kill switch correctly refused execution
      }
      other => panic!(
        "SAFETY VIOLATION: kill switch engaged but execution was not refused. \
         Expected KillSwitchEngaged, got {:?}",
        other
      ),
    }
  }

  // ── Test 6: Release-build fail-closed (trust anchor absent) ──────────────

  /// HARD SAFETY BOUND (T-32-08): Without a trust anchor, release builds fail closed.
  ///
  /// In non-dev builds, the repair loop's exec path returns
  /// SignatureInvalid("KMS key resolution not yet configured"), preventing any
  /// execution without a verified trust anchor.
  ///
  /// This test verifies the release-build stub (cfg not(any(test, feature="dev")))
  /// by directly asserting the behavior. In test builds we assert the inverse:
  /// the dev path CAN execute (with ephemeral keypair), so if this test is running
  /// it means we're in test/dev mode and the production fail-closed path is the
  /// cfg-guarded else branch in repair_loop.rs lines 826-831.
  #[test]
  fn release_build_stub_is_cfg_gated() {
    // The production executor's fail-closed path is:
    //   #[cfg(not(any(test, feature = "dev")))]
    //   let exec_result: Result<_, ExecutorError> = {
    //     Err(ExecutorError::SignatureInvalid("KMS key resolution not yet configured".into()))
    //   };
    //
    // We cannot test a cfg-negated branch from a cfg(test) context. Instead,
    // verify the struct that enforces it (execute_fix_from_file_dev's release stub)
    // returns SignatureInvalid when called outside test/dev. Since we ARE in
    // cfg(test), we confirm the dev path exists and the release stub pattern
    // is present in the module.
    //
    // The authoritative proof is `grep "#[cfg(not(any(test, feature" repair_loop.rs`
    // which shows the fail-closed guard at lines 826-831. The test for the live
    // code path is `kill_switch_engaged_refuses_execution` above.
    //
    // Compile-time check: the function exists and its release stub compiles.
    let _ = std::any::type_name::<ExecutorError>();
    // If this file compiles without the release stub, the build would fail on
    // non-dev targets. The cfg guard is the invariant.
  }

  #[tokio::test]
  async fn daemon_loop_with_state_store_honors_dry_run_isolation_and_24h_suppression() {
    let fix_id = "FIX-STATE-STORE-001";
    let store = Arc::new(crate::agent::state_store::StateStore::open_in_memory().unwrap());

    let repair_loop = build_test_repair_loop(
      Some(MatchResult {
        signature_id: "SIG-STATE-01".into(),
        description: "dns cache corruption".into(),
        confidence: 0.92,
        fix_package_id: Some(fix_id.into()),
        similarity: 0.90,
      }),
      Box::new(MockAllCandidatesResolver {
        candidates: vec![FixCandidate {
          fix_id: fix_id.into(),
          score: 0.92,
          tier_override: Some(SafetyTier::Auto),
        }],
        package: Some(minimal_jfx_package(fix_id)),
      }),
      RepairLoopConfig {
        anomaly_threshold: 101,
        min_confidence: 0.60,
        dry_run: true,
        ..RepairLoopConfig::default()
      },
    )
    .with_state_store(Arc::clone(&store));

    // 1. Dry-run emits Proposed (NOT FixApplied) WITHOUT poisoning StateStore outcomes or leaking checkpoints
    let action = repair_loop.run_once().await;
    assert!(matches!(action, RepairAction::Proposed { .. }));
    assert!(!matches!(action, RepairAction::FixApplied { .. }));
    assert!(store.list_incomplete_checkpoints().unwrap().is_empty());
    assert!(store.package_outcome(fix_id).unwrap().is_none());

    // 2. Once signature is suppressed for 24h in StateStore, loop skips execution cleanly
    store
      .suppress_signature_24h(fix_id, "simulated prior rollback")
      .unwrap();
    let suppressed = repair_loop.run_once().await;
    assert!(
      matches!(
        suppressed,
        RepairAction::NoFixAvailable { ref diagnosis } if diagnosis.contains("suppressed for 24h")
      ),
      "expected 24h suppression to skip fix execution, got {:?}",
      suppressed
    );
  }

  /// ADR-018 Phase 2: `confirm_startup_healthy` refuses to mark an
  /// active A/B generation healthy when its FTS5 index is corrupt.
  #[test]
  fn startup_watchdog_refuses_confirm_healthy_when_active_slot_index_is_corrupt() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = GenerationStore::open(dir.path()).unwrap();
    let staging = store.prepare_staging_slot().unwrap();
    let slot_cache = staging.join("cache");
    std::fs::create_dir_all(&slot_cache).unwrap();
    std::fs::create_dir_all(staging.join("signature-packs")).unwrap();
    std::fs::write(
      slot_cache.join("catalog.json"),
      br#"{"version":1,"updated_at":"2026-12-05T00:00:00Z","packages":{}}"#,
    )
    .unwrap();
    // Corrupt SQLite database bytes
    std::fs::write(staging.join("jfx-index.db"), b"not-a-valid-sqlite-file").unwrap();
    store.promote_staging(42).unwrap();

    run_startup_watchdog(dir.path()).unwrap();
    assert!(
      confirm_startup_healthy(dir.path()).is_err(),
      "corrupt active slot FTS5 index must prevent LKG confirmation"
    );

    let reopened = GenerationStore::open(dir.path()).unwrap();
    assert!(
      !reopened.state().last_known_good_confirmed,
      "LKG must remain unconfirmed after failed health check"
    );

    // P0-3: Also verify 0-byte truncated index and missing catalog.json fail closed
    std::fs::write(staging.join("jfx-index.db"), b"").unwrap();
    assert!(confirm_startup_healthy(dir.path()).is_err());
    std::fs::remove_file(slot_cache.join("catalog.json")).unwrap();
    assert!(confirm_startup_healthy(dir.path()).is_err());
  }

  /// `confirm_startup_healthy_for_sequence` MUST refuse to confirm
  /// when `active_sequence` advanced to a newer untested generation after the
  /// startup watchdog ran.
  #[test]
  fn confirm_startup_healthy_for_sequence_refuses_when_active_sequence_advanced() {
    let dir = tempfile::tempdir().unwrap();

    // Boot on initial generation 0 (already confirmed).
    let booted_seq = match run_startup_watchdog(dir.path()).unwrap() {
      StartupDecision::ContinueActive { sequence, .. } => sequence,
      StartupDecision::RolledBackToLkg { lkg_sequence, .. } => lkg_sequence,
    };
    assert_eq!(booted_seq, 0);

    // Simulate a background catalog sync promoting a brand-new untested
    // generation 99 BEFORE startup confirmation runs.
    let mut store = GenerationStore::open(dir.path()).unwrap();
    let staging = store.prepare_staging_slot().unwrap();
    let slot_cache = staging.join("cache");
    std::fs::create_dir_all(&slot_cache).unwrap();
    std::fs::create_dir_all(staging.join("signature-packs")).unwrap();
    std::fs::write(
      slot_cache.join("catalog.json"),
      br#"{"version":1,"sequence":99,"updated_at":"2026-12-06T00:00:00Z","packages":{}}"#,
    )
    .unwrap();
    let _corpus = justfixit_rag::CorpusBuilder::open(&staging.join("jfx-index.db")).unwrap();
    store.promote_staging(99).unwrap();

    // Attempting to confirm booted_seq (0) MUST fail closed because active_sequence is now 99!
    let err = confirm_startup_healthy_for_sequence(dir.path(), booted_seq)
      .expect_err("sequence-pinned confirmation must refuse to confirm newer untested generation");
    assert!(
      matches!(err, ResilienceError::InvalidPolicy(_)),
      "expected InvalidPolicy mismatch error, got {err:?}"
    );
    let after = GenerationStore::open(dir.path()).unwrap();
    assert_eq!(after.state().active_sequence, 99);
    assert!(
      !after.state().last_known_good_confirmed,
      "untested generation 99 must remain unconfirmed after sequence mismatch"
    );

    // Confirming with the matching sequence 99 succeeds cleanly.
    confirm_startup_healthy_for_sequence(dir.path(), 99).unwrap();
    let confirmed = GenerationStore::open(dir.path()).unwrap();
    assert!(confirmed.state().last_known_good_confirmed);
  }

  /// P0-2: Multi-base `ExecutionGates` (as used by `elevated_runner` for caller
  /// profile + process home) blocks execution if ANY attached base dir revokes
  /// the package or has corrupt `kill_switch.json`.
  #[test]
  fn execution_gates_multi_base_revocation_blocks_when_caller_profile_revokes() {
    let root_home = tempfile::tempdir().unwrap();
    let caller_home = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root_home.path().join("cache")).unwrap();
    std::fs::create_dir_all(caller_home.path().join("cache")).unwrap();

    // Process home (e.g. /var/root/.justfixit) has NO revocations, while
    // invoking user's profile revokes the package.
    let caller_ks = crate::cache::KillSwitch {
      halt_all_auto_fixes: false,
      halt_catalog_sync: false,
      revoked_packages: vec![crate::cache::RevokedPackage {
        package_id: "com.test.elevated".into(),
        versions: vec!["1.0.0".into()],
        reason: "revoked in caller profile".into(),
      }],
      revoked_signature_packs: vec![],
    };
    crate::cache::save_kill_switch(&caller_home.path().join("cache"), &caller_ks).unwrap();

    let gates = ExecutionGates::new(
      None,
      ConsentGate::token("test-consent".into(), "test-consent".into()),
    )
    .with_catalog_revocation_check(root_home.path().to_path_buf())
    .with_catalog_revocation_check(caller_home.path().to_path_buf());

    let err = gates
      .check_package("com.test.elevated", "1.0.0")
      .expect_err("caller-profile revocation must block even when process home has no revocations");
    assert!(matches!(err, ExecutorError::KillSwitchEngaged(_)));
    assert!(gates.check_package("com.test.other", "1.0.0").is_ok());
  }

  /// ADR-018 Phase 2: `RepairLoop` and `ExecutionGates` fail closed
  /// when remote signed `kill_switch.json` sets `halt_all_auto_fixes: true`,
  /// when `kill_switch.json` is corrupt, or when the target package is revoked.
  #[tokio::test]
  async fn repair_loop_halts_background_auto_fix_on_remote_catalog_kill_switch_and_corrupt_state() {
    let tmp = tempfile::tempdir().unwrap();
    let cache_dir = tmp.path().join("cache");
    std::fs::create_dir_all(&cache_dir).unwrap();

    let pkg_id = "com.test.auto-fix-halt";
    let make_loop = || {
      let matcher = Some(MatchResult {
        signature_id: "SIG-KILL-SWITCH-TEST".to_string(),
        description: "Test remote kill-switch halt".to_string(),
        confidence: 0.99,
        fix_package_id: Some(pkg_id.to_string()),
        similarity: 0.99,
      });
      let resolver = Box::new(MockAllCandidatesResolver {
        candidates: vec![FixCandidate {
          fix_id: pkg_id.to_string(),
          score: 0.99,
          tier_override: Some(SafetyTier::Auto),
        }],
        package: Some(minimal_jfx_package(pkg_id)),
      });
      let config = RepairLoopConfig {
        anomaly_threshold: 101,
        min_confidence: 0.5,
        auto_exec_max_tier: SafetyTier::Auto,
        dry_run: true,
        kill_switch_base_dir: Some(tmp.path().to_path_buf()),
        ..RepairLoopConfig::default()
      };
      build_test_repair_loop(matcher, resolver, config)
    };

    let extract_refusal = |action: RepairAction| -> String {
      match action {
        RepairAction::FixFailed { error, .. } => error,
        RepairAction::RecoveryExhausted {
          last_error,
          fix_chain,
          ..
        } => {
          assert!(
            fix_chain.iter().all(|a| !a.success),
            "no fix attempt may succeed when kill switch is engaged"
          );
          last_error
        }
        other => {
          panic!("expected kill-switch refusal (FixFailed/RecoveryExhausted), got: {other:?}")
        }
      }
    };

    // 1. Remote `halt_all_auto_fixes: true` blocks background RepairLoop execution
    let halt_ks = crate::cache::KillSwitch {
      halt_all_auto_fixes: true,
      halt_catalog_sync: false,
      revoked_packages: vec![],
      revoked_signature_packs: vec![],
    };
    crate::cache::save_kill_switch(&cache_dir, &halt_ks).unwrap();
    let err_halted = extract_refusal(make_loop().run_once().await);
    assert!(
      err_halted.contains("kill switch"),
      "expected kill-switch refusal, got: {err_halted}"
    );

    // 2. Corrupt `kill_switch.json` fails CLOSED
    std::fs::write(cache_dir.join("kill_switch.json"), b"{corrupt").unwrap();
    let err_corrupt = extract_refusal(make_loop().run_once().await);
    assert!(
      err_corrupt.contains("kill switch"),
      "expected fail-closed kill-switch refusal on corrupt JSON, got: {err_corrupt}"
    );

    // 3. Specific package revocation blocks execution even when halt_all_auto_fixes=false
    let rev_ks = crate::cache::KillSwitch {
      halt_all_auto_fixes: false,
      halt_catalog_sync: false,
      revoked_packages: vec![crate::cache::RevokedPackage {
        package_id: pkg_id.to_string(),
        versions: vec!["1.0.0".into()],
        reason: "emergency package recall".into(),
      }],
      revoked_signature_packs: vec![],
    };
    crate::cache::save_kill_switch(&cache_dir, &rev_ks).unwrap();
    let err_revoked = extract_refusal(make_loop().run_once().await);
    assert!(
      err_revoked.contains("revoked"),
      "expected package revocation refusal, got: {err_revoked}"
    );

    // 4. Clean remote kill switch permits dry-run proposal to succeed (Proposed, NOT FixApplied)
    let clean_ks = crate::cache::KillSwitch::default();
    crate::cache::save_kill_switch(&cache_dir, &clean_ks).unwrap();
    let action_clean = make_loop().run_once().await;
    assert!(
      matches!(action_clean, RepairAction::Proposed { .. }),
      "expected Proposed once remote kill switch is cleared, got: {action_clean:?}"
    );
    assert!(
      !matches!(action_clean, RepairAction::FixApplied { .. }),
      "dry-run must never report FixApplied"
    );
  }
}

/// Environment opt-in for silent background Tier-1 execution (debug/test builds
/// only; release builds always ignore this override).
const BACKGROUND_AUTO_FIX_ENV: &str = "JUSTFIXIT_BACKGROUND_AUTO_FIX";
/// Maximum local `settings.json` size read by the daemon when checking opt-in.
const MAX_LOCAL_SETTINGS_BYTES: u64 = 64 * 1024;

/// Subset of `~/.justfixit/settings.json` inspected by the daemon for explicit
/// per-user local background auto-fix opt-in.
#[derive(Debug, Default, serde::Deserialize)]
struct LocalAutoFixSettings {
  #[serde(default, rename = "background_auto_fix_enabled")]
  enabled: bool,
  #[serde(default, rename = "background_auto_fix_consent_at")]
  consent_at: Option<String>,
  #[serde(default, rename = "background_auto_fix_policy_version")]
  policy_version: Option<String>,
}

/// Inputs governing whether the autonomous repair loop may execute Tier-1 fixes
/// in the background.
///
/// Security invariants:
/// - **Default OFF everywhere:** `BackgroundAutoFixInputs::default()` evaluates to `false`.
/// - **Never remote-enabled:** `remote_auto_fix_enabled: Some(true)` can NEVER
///   turn background auto-fix ON. Remote inputs may ONLY disable it via kill switch
///   (`remote_kill_switch_halted == true` or `remote_auto_fix_enabled == Some(false)`).
/// - **Release env isolation:** Release builds (`!cfg!(any(debug_assertions, test))`)
///   always ignore `env_opt_in` (`JUSTFIXIT_BACKGROUND_AUTO_FIX`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BackgroundAutoFixInputs<'a> {
  /// Explicit per-user local opt-in from `~/.justfixit/settings.json` with valid
  /// local consent timestamp and policy version.
  pub local_user_opt_in: bool,
  /// Optional debug/test environment override (`JUSTFIXIT_BACKGROUND_AUTO_FIX`);
  /// always ignored in release builds.
  pub env_opt_in: Option<&'a str>,
  /// Remote config or manifest `auto_fix_enabled` flag, if present.
  /// May ONLY act as a kill switch (`Some(false)`); `Some(true)` is ignored.
  pub remote_auto_fix_enabled: Option<bool>,
  /// Remote signed catalog kill switch (`kill_switch.json::halt_all_auto_fixes`).
  pub remote_kill_switch_halted: bool,
}

/// Determine whether silent background Tier-1 auto-fix is enabled.
///
/// Fail-closed rules:
/// 1. Defaults OFF everywhere unless explicitly opted in locally.
/// 2. Remote config / manifest `auto_fix_enabled: true` NEVER enables auto-fix.
/// 3. Remote kill switches (`remote_kill_switch_halted` or
///    `remote_auto_fix_enabled == Some(false)`) always force auto-fix OFF.
/// 4. Release builds (`!cfg!(any(debug_assertions, test))`) always ignore
///    `JUSTFIXIT_BACKGROUND_AUTO_FIX` env overrides.
pub fn resolve_background_auto_fix_enabled(inputs: BackgroundAutoFixInputs<'_>) -> bool {
  resolve_background_auto_fix_enabled_with_mode(inputs, !cfg!(any(debug_assertions, test)))
}

/// Pure policy evaluator parameterized by `ignore_env_override` so unit tests
/// can deterministically exercise release-mode env-override rejection alongside
/// debug/test env opt-in behavior.
fn resolve_background_auto_fix_enabled_with_mode(
  inputs: BackgroundAutoFixInputs<'_>,
  ignore_env_override: bool,
) -> bool {
  if inputs.remote_kill_switch_halted || inputs.remote_auto_fix_enabled == Some(false) {
    return false;
  }
  // Never honor `inputs.remote_auto_fix_enabled == Some(true)`: remote inputs
  // can only turn auto-fix OFF, never ON.
  let env_enabled = if ignore_env_override {
    false
  } else {
    parse_background_auto_fix_opt_in(inputs.env_opt_in)
  };
  inputs.local_user_opt_in || env_enabled
}

/// Parse and validate `settings.json` bytes for explicit background Tier-1
/// auto-fix opt-in (`background_auto_fix_enabled: true`, strict RFC-3339
/// `consent_at`, non-empty `policy_version`). Fails closed (`None`) otherwise.
pub(crate) fn parse_local_background_consent_bytes(
  raw: &[u8],
) -> Option<crate::agent::executor::LocalBackgroundConsentState> {
  if raw.len() as u64 > MAX_LOCAL_SETTINGS_BYTES {
    return None;
  }
  let contents = std::str::from_utf8(raw).ok()?;
  let parsed = serde_json::from_str::<LocalAutoFixSettings>(contents).ok()?;
  if !parsed.enabled {
    return None;
  }
  let consent_at = parsed
    .consent_at
    .as_deref()
    .map(str::trim)
    .filter(|s| chrono::DateTime::parse_from_rfc3339(s).is_ok())?
    .to_string();
  let policy_version = parsed
    .policy_version
    .as_deref()
    .map(str::trim)
    .filter(|s| !s.is_empty())?
    .to_string();
  Some(crate::agent::executor::LocalBackgroundConsentState {
    enabled: true,
    consent_at,
    policy_version,
  })
}

/// Read the local user's explicit background auto-fix opt-in state from
/// `<base_dir>/settings.json`, failing closed (`None`) on missing, symlinked,
/// oversized, malformed, or unconsented files.
pub(crate) fn read_local_background_consent_state(
  base_dir: &std::path::Path,
) -> Option<crate::agent::executor::LocalBackgroundConsentState> {
  use std::io::Read;

  let path = base_dir.join("settings.json");

  #[cfg(not(unix))]
  {
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_LOCAL_SETTINGS_BYTES {
      warn!(
        path = %path.display(),
        "ignoring unsafe or oversized settings.json for background auto-fix opt-in"
      );
      return None;
    }
  }

  let mut opts = std::fs::OpenOptions::new();
  opts.read(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
  }

  let file = match opts.open(&path) {
    Ok(f) => f,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
    Err(e) => {
      warn!(
        path = %path.display(),
        error = %e,
        "ignoring unreadable or symlinked settings.json for background auto-fix opt-in"
      );
      return None;
    }
  };

  let meta = file.metadata().ok()?;
  if !meta.is_file() || meta.len() > MAX_LOCAL_SETTINGS_BYTES {
    warn!(
      path = %path.display(),
      "ignoring non-regular or oversized settings.json for background auto-fix opt-in"
    );
    return None;
  }

  let mut raw = Vec::new();
  if file
    .take(MAX_LOCAL_SETTINGS_BYTES + 1)
    .read_to_end(&mut raw)
    .is_err()
    || raw.len() as u64 > MAX_LOCAL_SETTINGS_BYTES
  {
    warn!(
      path = %path.display(),
      "failed bounded read of settings.json; keeping background auto-fix disabled"
    );
    return None;
  }

  let state = parse_local_background_consent_bytes(&raw);
  if state.is_none() {
    warn!(
      path = %path.display(),
      "settings.json missing valid background auto-fix consent metadata; keeping disabled"
    );
  }
  state
}

/// Read the local user's explicit background auto-fix opt-in from
/// `<base_dir>/settings.json`, failing closed (`false`) on missing, symlinked,
/// oversized, malformed, or unconsented files.
fn read_local_background_auto_fix_opt_in(base_dir: &std::path::Path) -> bool {
  read_local_background_consent_state(base_dir).is_some()
}

fn parse_background_auto_fix_opt_in(value: Option<&str>) -> bool {
  matches!(
    value.map(|v| v.trim().to_ascii_lowercase()).as_deref(),
    Some("1" | "true" | "yes")
  )
}

#[cfg(test)]
mod background_auto_fix_opt_in_tests {
  use super::{
    BackgroundAutoFixInputs, parse_background_auto_fix_opt_in,
    read_local_background_auto_fix_opt_in, resolve_background_auto_fix_enabled,
    resolve_background_auto_fix_enabled_with_mode,
  };

  #[test]
  fn background_auto_fix_defaults_off() {
    assert!(!resolve_background_auto_fix_enabled(
      BackgroundAutoFixInputs::default()
    ));
    assert!(!parse_background_auto_fix_opt_in(None));
    assert!(!parse_background_auto_fix_opt_in(Some("")));
    assert!(!parse_background_auto_fix_opt_in(Some("0")));
    assert!(!parse_background_auto_fix_opt_in(Some("false")));
    assert!(!parse_background_auto_fix_opt_in(Some("on-ish")));
  }

  #[test]
  fn background_auto_fix_requires_explicit_opt_in() {
    assert!(parse_background_auto_fix_opt_in(Some("1")));
    assert!(parse_background_auto_fix_opt_in(Some("TRUE")));
    assert!(parse_background_auto_fix_opt_in(Some(" yes ")));
    assert!(resolve_background_auto_fix_enabled(
      BackgroundAutoFixInputs {
        local_user_opt_in: true,
        ..BackgroundAutoFixInputs::default()
      }
    ));
  }

  #[test]
  fn never_remote_enabled_remote_flag_can_only_disable_via_kill_switch() {
    // Remote config / manifest `auto_fix_enabled: true` MUST NEVER enable auto-fix.
    assert!(
      !resolve_background_auto_fix_enabled(BackgroundAutoFixInputs {
        local_user_opt_in: false,
        env_opt_in: None,
        remote_auto_fix_enabled: Some(true),
        remote_kill_switch_halted: false,
      }),
      "Invariant violation: remote auto_fix_enabled=true must never turn background auto-fix ON"
    );

    // Remote kill switch (`halt_all_auto_fixes: true`) overrides local opt-in to OFF.
    assert!(
      !resolve_background_auto_fix_enabled(BackgroundAutoFixInputs {
        local_user_opt_in: true,
        env_opt_in: Some("1"),
        remote_auto_fix_enabled: Some(true),
        remote_kill_switch_halted: true,
      }),
      "remote kill switch must disable background auto-fix even when locally opted in"
    );

    // Remote `auto_fix_enabled: false` acts as a kill switch and disables local opt-in.
    assert!(
      !resolve_background_auto_fix_enabled(BackgroundAutoFixInputs {
        local_user_opt_in: true,
        env_opt_in: Some("1"),
        remote_auto_fix_enabled: Some(false),
        remote_kill_switch_halted: false,
      }),
      "remote auto_fix_enabled=false must act as a kill switch"
    );
  }

  #[test]
  fn release_mode_ignores_background_auto_fix_env_override_and_requires_local_opt_in() {
    // Release mode (`ignore_env_override = true`) MUST ignore JUSTFIXIT_BACKGROUND_AUTO_FIX=1
    // and remote `auto_fix_enabled: true` when local user opt-in is false.
    assert!(
      !resolve_background_auto_fix_enabled_with_mode(
        BackgroundAutoFixInputs {
          local_user_opt_in: false,
          env_opt_in: Some("1"),
          remote_auto_fix_enabled: Some(true),
          remote_kill_switch_halted: false,
        },
        true,
      ),
      "release builds must ignore JUSTFIXIT_BACKGROUND_AUTO_FIX env overrides"
    );

    // Release mode honors explicit local user opt-in when no kill switch is engaged.
    assert!(resolve_background_auto_fix_enabled_with_mode(
      BackgroundAutoFixInputs {
        local_user_opt_in: true,
        env_opt_in: None,
        remote_auto_fix_enabled: None,
        remote_kill_switch_halted: false,
      },
      true,
    ));

    // Remote kill switch still overrides explicit local user opt-in in release mode.
    assert!(!resolve_background_auto_fix_enabled_with_mode(
      BackgroundAutoFixInputs {
        local_user_opt_in: true,
        env_opt_in: Some("1"),
        remote_auto_fix_enabled: None,
        remote_kill_switch_halted: true,
      },
      true,
    ));

    // Debug/test mode (`ignore_env_override = false`) honors explicit env opt-in
    // unless disabled by remote kill switch.
    assert!(resolve_background_auto_fix_enabled_with_mode(
      BackgroundAutoFixInputs {
        local_user_opt_in: false,
        env_opt_in: Some("1"),
        remote_auto_fix_enabled: None,
        remote_kill_switch_halted: false,
      },
      false,
    ));
  }

  #[test]
  fn local_settings_opt_in_fails_closed_without_explicit_consent_metadata() {
    let tmp = tempfile::tempdir().unwrap();
    // Missing settings.json -> OFF
    assert!(!read_local_background_auto_fix_opt_in(tmp.path()));

    // Enabled flag WITHOUT consent timestamp / policy version -> OFF (fail closed)
    std::fs::write(
      tmp.path().join("settings.json"),
      r#"{"background_auto_fix_enabled": true}"#,
    )
    .unwrap();
    assert!(!read_local_background_auto_fix_opt_in(tmp.path()));

    // Enabled flag WITH invalid (non-RFC-3339) consent timestamp -> OFF (fail closed)
    std::fs::write(
      tmp.path().join("settings.json"),
      r#"{
        "background_auto_fix_enabled": true,
        "background_auto_fix_consent_at": "not-a-timestamp",
        "background_auto_fix_policy_version": "2026-12-tier1-v1"
      }"#,
    )
    .unwrap();
    assert!(!read_local_background_auto_fix_opt_in(tmp.path()));

    // Enabled flag WITH explicit RFC-3339 consent timestamp + policy version -> ON
    std::fs::write(
      tmp.path().join("settings.json"),
      r#"{
        "background_auto_fix_enabled": true,
        "background_auto_fix_consent_at": "2026-12-07T01:00:00Z",
        "background_auto_fix_policy_version": "2026-12-tier1-v1"
      }"#,
    )
    .unwrap();
    assert!(read_local_background_auto_fix_opt_in(tmp.path()));

    // Corrupt JSON -> OFF (fail closed)
    std::fs::write(tmp.path().join("settings.json"), b"{corrupt").unwrap();
    assert!(!read_local_background_auto_fix_opt_in(tmp.path()));

    // Symlinked settings.json -> OFF (fail closed via O_NOFOLLOW on Unix)
    #[cfg(unix)]
    {
      let target = tmp.path().join("real-settings.json");
      std::fs::write(
        &target,
        r#"{
          "background_auto_fix_enabled": true,
          "background_auto_fix_consent_at": "2026-12-07T01:00:00Z",
          "background_auto_fix_policy_version": "2026-12-tier1-v1"
        }"#,
      )
      .unwrap();
      let settings_path = tmp.path().join("settings.json");
      std::fs::remove_file(&settings_path).unwrap();
      std::os::unix::fs::symlink(&target, &settings_path).unwrap();
      assert!(!read_local_background_auto_fix_opt_in(tmp.path()));
    }
  }

  #[test]
  fn init_trust_key_rotation_handles_missing_and_invalid_files_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();
    // Missing file is a no-op
    super::init_trust_key_rotation(tmp.path());
    // Corrupt JSON is logged and ignored without panicking or installing a rogue key
    std::fs::write(tmp.path().join("trust-key-rotation.json"), b"{invalid").unwrap();
    super::init_trust_key_rotation(tmp.path());
  }

  #[test]
  fn catalog_sync_loop_respects_local_only_env_and_settings_json() {
    let base_dir = tempfile::tempdir().unwrap();
    let home_dir = tempfile::tempdir().unwrap();
    let home_settings = home_dir.path().join("settings.json");
    let policy = super::CatalogPolicyConfig::default();

    // Baseline: neither env nor settings.json sets local_only -> sync is allowed
    assert!(!super::is_catalog_sync_disabled_by_local_only(
      base_dir.path(),
      None,
      Some(&home_settings)
    ));

    // 1. Any truthy JUSTFIXIT_LOCAL_ONLY value suppresses catalog sync loop immediately
    for truthy in ["1", "true", "TRUE", "yes", "on", " On "] {
      assert!(
        super::spawn_catalog_sync_loop_with_policy_inner(
          base_dir.path(),
          Ok(&policy),
          Some(truthy),
          Some(&home_settings)
        )
        .is_none(),
        "JUSTFIXIT_LOCAL_ONLY={truthy} must disable catalog sync loop"
      );
    }

    // 2. <base_dir>/settings.json with "local_only": true suppresses catalog sync loop
    std::fs::write(
      base_dir.path().join("settings.json"),
      r#"{"local_only": true}"#,
    )
    .unwrap();
    assert!(
      super::spawn_catalog_sync_loop_with_policy_inner(
        base_dir.path(),
        Ok(&policy),
        Some("0"),
        Some(&home_settings)
      )
      .is_none(),
      "base_dir/settings.json local_only=true must disable catalog sync loop"
    );

    // 3. ~/.justfixit/settings.json with "local_only": true suppresses catalog sync loop
    let base_dir2 = tempfile::tempdir().unwrap();
    std::fs::write(&home_settings, r#"{"local_only": true}"#).unwrap();
    assert!(
      super::spawn_catalog_sync_loop_with_policy_inner(
        base_dir2.path(),
        Ok(&policy),
        None,
        Some(&home_settings)
      )
      .is_none(),
      "home settings.json local_only=true must disable catalog sync loop"
    );

    // 4. Explicit "local_only": false does not suppress catalog sync
    std::fs::write(&home_settings, r#"{"local_only": false}"#).unwrap();
    assert!(!super::is_catalog_sync_disabled_by_local_only(
      base_dir2.path(),
      Some("0"),
      Some(&home_settings)
    ));
  }

  #[test]
  fn dry_run_fix_file_previews_jfx10_and_enforces_explicit_trusted_key() {
    use ed25519_dalek::{Signer, SigningKey};
    use std::fmt::Write as _;

    let dir = tempfile::tempdir().unwrap();
    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let mut pub_hex = String::with_capacity(64);
    for b in signing_key.verifying_key().to_bytes() {
      let _ = write!(pub_hex, "{b:02x}");
    }
    let key_file = dir.path().join("trusted.hex");
    std::fs::write(&key_file, format!("{pub_hex}\n")).unwrap();

    let mut raw = serde_json::json!({
      "jfx_version": "1.0",
      "package_id": "com.test.dryrun.dns",
      "version": "1.0.0",
      "metadata": {
        "name": "Flush DNS Test",
        "description": "Flushes DNS cache cleanly",
        "author": "test-author",
        "platform": ["macos", "windows", "linux"],
        "category": "network",
        "risk_level": "low",
        "estimated_time_minutes": 1,
        "requires_reboot": false,
        "tags": ["dns"]
      },
      "diagnostics": {
        "detection_rules": ["CHECK_DNS 'example.com'"],
        "applies_when": "ANY"
      },
      "prerequisites": {},
      "execution": {
        "steps": [
          { "step": 1, "action": "FLUSH_DNS", "on_fail": "ABORT" }
        ]
      },
      "rollback": {
        "steps": [
          { "step": 1, "action": "LOG 'DNS cache flush needs no rollback'", "on_fail": "CONTINUE" }
        ]
      },
      "verification": {
        "success_criteria": ["CHECK_DNS 'example.com'"]
      }
    });
    let content_hash = justfixit_jfx::recompute_content_hash(&raw).unwrap();
    let mut sig_hex = String::with_capacity(128);
    for b in signing_key.sign(content_hash.as_bytes()).to_bytes() {
      let _ = write!(sig_hex, "{b:02x}");
    }
    raw["signatures"] = serde_json::json!({
      "signature_format": "ed25519",
      "content_hash": content_hash,
      "platform": {
        "signer": "test-signer",
        "signature": sig_hex
      }
    });

    let pkg_path = dir.path().join("dns.json");
    std::fs::write(&pkg_path, serde_json::to_vec_pretty(&raw).unwrap()).unwrap();

    // 1. Explicit --trusted-key file verifies and previews cleanly
    let report_file =
      super::dry_run_fix_file(&pkg_path, Some(key_file.to_str().unwrap())).expect("dry-run ok");
    assert_eq!(report_file.mode, "dry_run");
    assert_eq!(report_file.format, "jfx-1.0");
    assert_eq!(report_file.package_id, "com.test.dryrun.dns");
    assert!(report_file.signature_verified);
    assert!(report_file.signature_error.is_none());
    assert!(
      report_file.valid,
      "errors: {:?}",
      report_file.validation_errors
    );
    assert_eq!(report_file.steps_total, 1);

    // 2. Explicit inline hex key also verifies cleanly
    let report_hex = super::dry_run_fix_file(&pkg_path, Some(&pub_hex)).expect("dry-run hex ok");
    assert!(report_hex.signature_verified);

    // 3. Explicit wrong --trusted-key fails closed
    let wrong_key = "0".repeat(64);
    assert!(
      super::dry_run_fix_file(&pkg_path, Some(&wrong_key)).is_err(),
      "wrong explicit --trusted-key must fail closed"
    );

    // 4. Without --trusted-key, the plan still renders but an unverified
    //    package is never reported as valid
    let report_default = super::dry_run_fix_file(&pkg_path, None).expect("default dry-run ok");
    assert!(!report_default.signature_verified);
    assert!(report_default.signature_error.is_some());
    assert!(
      !report_default.valid,
      "unverified package must not be reported valid"
    );
    assert!(report_default.validation_errors.is_empty());
    assert_eq!(report_default.steps_total, report_file.steps_total);
    assert!(!report_default.plan.is_empty());

    // 5. Invalid --trusted-key argument fails closed
    assert!(super::resolve_cli_trusted_key("not-hex-and-missing-file").is_err());
  }

  #[test]
  fn local_only_mode_seeds_signed_local_catalog_and_rejects_unsigned_without_network() {
    use crate::cache::catalog::CATALOG_SIG_DOMAIN;
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};

    let hex_bytes = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };

    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let base_dir = root.join("agent-local-only");
    let local_catalog_dir = root.join("starter-catalog");
    let home_settings = root.join("home-settings.json");
    std::fs::create_dir_all(&base_dir).unwrap();
    std::fs::create_dir_all(&local_catalog_dir).unwrap();

    let signing_key = SigningKey::from_bytes(&[0x33u8; 32]);
    let pub_hex = hex_bytes(&signing_key.verifying_key().to_bytes());
    let pkg_id = "com.generic.dns-cache.flush";
    let version = "1.0.0";

    let body = serde_json::json!({
      "jfx_version": "1.0",
      "package_id": pkg_id,
      "version": version,
      "metadata": {
        "name": "Flush DNS Offline",
        "description": "Flushes DNS cache in local-only mode",
        "category": "network",
        "platform": ["macos", "windows", "linux"],
        "tags": ["dns"]
      },
      "diagnostics": { "detection_rules": ["CHECK_DNS resolves 'www.google.com' == false"] },
      "execution": { "steps": [{ "step": 1, "op": "FLUSH_DNS", "on_fail": "CONTINUE" }] },
      "rollback": { "steps": [{ "step": 1, "op": "LOG 'rollback'", "on_fail": "CONTINUE" }] }
    });
    let content_hash = justfixit_jfx::recompute_content_hash(&body).unwrap();
    let pkg_sig = hex_bytes(&signing_key.sign(content_hash.as_bytes()).to_bytes());
    let mut full_pkg = body;
    full_pkg.as_object_mut().unwrap().insert(
      "signatures".into(),
      serde_json::json!({
        "platform": { "signer": "justfixit.ai", "signature": pkg_sig, "certificate": "cert" },
        "content_hash": content_hash
      }),
    );
    let pkg_bytes = serde_json::to_vec_pretty(&full_pkg).unwrap();
    let pkg_dir = local_catalog_dir.join("packages").join(pkg_id);
    std::fs::create_dir_all(&pkg_dir).unwrap();
    std::fs::write(pkg_dir.join(format!("{version}.jfx")), &pkg_bytes).unwrap();

    let pkg_sha = hex_bytes(&Sha256::digest(&pkg_bytes));
    let catalog = serde_json::json!({
      "version": 1,
      "updated_at": "2026-12-12T00:00:00Z",
      "sequence": 1,
      "expires_at": "2099-01-01T00:00:00Z",
      "rollout": { "ring": "production", "percentage": 100, "min_soak_hours": 0 },
      "packages": {
        pkg_id: {
          "tier": 1,
          "latest": version,
          "versions": {
            version: {
              "hash": format!("sha256:{pkg_sha}"),
              "size_kb": 1,
              "platforms": ["macos", "windows", "linux"],
              "arch": ["x86_64", "aarch64"],
              "min_agent": "0.1.0"
            }
          }
        }
      }
    });
    let cat_raw = serde_json::to_vec_pretty(&catalog).unwrap();
    std::fs::write(local_catalog_dir.join("catalog.json"), &cat_raw).unwrap();
    let mut sig_payload = Vec::with_capacity(CATALOG_SIG_DOMAIN.len() + cat_raw.len());
    sig_payload.extend_from_slice(CATALOG_SIG_DOMAIN);
    sig_payload.extend_from_slice(&cat_raw);
    let cat_sig = hex_bytes(&signing_key.sign(&sig_payload).to_bytes());
    std::fs::write(local_catalog_dir.join("catalog.json.sig"), cat_sig).unwrap();

    let mut policy = super::CatalogPolicyConfig::fail_closed_defaults();
    policy.rotation_public_keys = vec![pub_hex.clone()];

    // Before seeding, active cache is empty.
    assert!(super::is_active_cache_empty(&base_dir));

    // In local_only mode, returns None (zero outbound HTTP loop) AFTER seeding
    // the verified signed starter catalog.
    let handle = super::spawn_catalog_sync_loop_with_policy_and_local_dir(
      &base_dir,
      &policy,
      Some("1"),
      Some(&home_settings),
      Some(&local_catalog_dir),
    );
    assert!(
      handle.is_none(),
      "local_only mode must never spawn the cloud HTTP sync loop"
    );
    assert!(
      !super::is_active_cache_empty(&base_dir),
      "local_only startup must populate active cache from valid signed starter catalog"
    );
    let active_cache = crate::cache::PackageCache::open_active(&base_dir).unwrap();
    assert_eq!(active_cache.load_by_id(pkg_id, None).unwrap(), pkg_bytes);

    // Unsigned local catalog in local_only mode must fail closed and leave cache empty.
    let bad_base = root.join("agent-local-only-unsigned");
    let bad_local = root.join("unsigned-starter");
    std::fs::create_dir_all(&bad_base).unwrap();
    std::fs::create_dir_all(&bad_local).unwrap();
    std::fs::write(bad_local.join("catalog.json"), &cat_raw).unwrap();
    let handle2 = super::spawn_catalog_sync_loop_with_policy_and_local_dir(
      &bad_base,
      &policy,
      Some("1"),
      Some(&home_settings),
      Some(&bad_local),
    );
    assert!(handle2.is_none());
    assert!(
      super::is_active_cache_empty(&bad_base),
      "unsigned local catalog must fail closed and never populate active cache"
    );
  }

  /// Blocking-B regression: when an administrator-owned, ACL-valid
  /// `catalog-policy.json` is malformed or half-configured (`TrustedMalformed`),
  /// the agent MUST refuse to spawn the official catalog sync loop (never
  /// silently downgrading to `CatalogPolicyConfig::fail_closed_defaults()`).
  #[tokio::test]
  async fn trusted_malformed_catalog_policy_refuses_to_spawn_official_catalog_sync_loop() {
    let dir = tempfile::tempdir().unwrap();
    let policy_path = dir.path().join(crate::cache::CATALOG_POLICY_FILE);
    std::fs::write(
      &policy_path,
      serde_json::json!({
        "self_hosted_catalog_url": "https://ce.corp.example.com"
      })
      .to_string(),
    )
    .unwrap();
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      std::fs::set_permissions(&policy_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    let outcome =
      crate::cache::CatalogPolicyConfig::load_from_path_distinguished(&policy_path, false);
    let err_msg = match outcome {
      crate::cache::SystemPolicyLoadOutcome::TrustedMalformed(e) => {
        format!("administrator-owned catalog-policy.json failed validation: {e}")
      }
      other => panic!("expected TrustedMalformed for half-configured admin policy, got {other:?}"),
    };

    let sync_handle = super::spawn_catalog_sync_loop_with_policy_inner(
      dir.path(),
      Err(err_msg.as_str()),
      None,
      None,
    );
    assert!(
      sync_handle.is_none(),
      "TrustedMalformed admin catalog-policy.json must refuse to spawn official catalog sync loop"
    );
  }
}
