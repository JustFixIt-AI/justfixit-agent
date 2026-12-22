//! Local-only Tauri IPC commands wiring `justfixit-privacy-cleaner` into the
//! desktop application.
//!
//! Security & privacy invariants:
//! - Only desktop UI invokes these commands — constructs `Trigger::LocalUserUi`
//!   exclusively inside the desktop process (never exposed via HTTP or MCP).
//! - All responses returned to the Svelte webview are strictly counts-only
//!   (`CountsOnlyReport`, `VaultSummary`, `CleanupExecutionResult`) — zero file
//!   names, paths, or URLs.
//! - Consults `RemoteConfigManager`'s `compliance_sku` flag and host MDM /
//!   parental-controls posture fail-closed before every operation.
//! - Vault master key is stored in the OS Keychain / Credential Manager via
//!   `keyring` (never written in plaintext to disk).

use crate::remote_config::RemoteConfigManager;
use chrono::{DateTime, Utc};
use justfixit_privacy_cleaner::audit::{AuditAction, AuditEntry};
use justfixit_privacy_cleaner::gates::detect_device_context;
use justfixit_privacy_cleaner::pipeline::{
  CleanupExecutionResult, CleanupSelection, PipelineError, PrivacyCleaner, SnapshotHandle,
  SnapshotProvider,
};
use justfixit_privacy_cleaner::types::{ArtifactCategory, CountsOnlyReport, TimeWindow, Trigger};
use justfixit_privacy_cleaner::vault::VaultError;
use justfixit_privacy_cleaner::{
  AuditLog, InventoryEngine, QuarantineVault, RateLimiter, Scanner, VaultEntryMeta, VaultKey,
  VaultSummary,
};
use serde::Serialize;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
#[cfg(feature = "keychain")]
use zeroize::Zeroize;

#[cfg(feature = "keychain")]
const VAULT_KEYCHAIN_SERVICE: &str = "ai.justfixit.privacy-vault";
#[cfg(feature = "keychain")]
const VAULT_KEYCHAIN_ACCOUNT: &str = "master-key-v1";
#[cfg(feature = "keychain")]
static VAULT_KEY_LOCK: Mutex<()> = Mutex::new(());

/// Sanitize internal errors before returning them to the Svelte webview so raw
/// OS file paths or user directories are never leaked to the UI.
fn sanitize_pipeline_error(err: &PipelineError) -> String {
  match err {
    PipelineError::Blocked(reason) => reason.to_string(),
    PipelineError::EmptySelection => "Select at least one category to clean.".to_string(),
    PipelineError::SnapshotFailed(_) => {
      "Safety snapshot could not be created (cleanup aborted; admin privileges may be required)."
        .to_string()
    }
    PipelineError::Vault(v) => sanitize_vault_error(v),
    PipelineError::Audit(_) => "Privacy audit log could not be updated.".to_string(),
  }
}

fn sanitize_vault_error(err: &VaultError) -> String {
  match err {
    VaultError::NotFound(_) => "Quarantine item token was not found in the vault.".to_string(),
    VaultError::SymlinkRejected => {
      "Refused to quarantine or restore a symbolic link for safety.".to_string()
    }
    VaultError::OutsideRoot => {
      "Refused to quarantine or restore a file outside the authorized user directory.".to_string()
    }
    VaultError::OwnershipMismatch => {
      "Quarantine vault directory ownership check failed.".to_string()
    }
    VaultError::FileTooLarge { .. } => {
      "File exceeds the maximum supported quarantine size.".to_string()
    }
    VaultError::Crypto | VaultError::Kdf(_) => {
      "Quarantine vault encryption/decryption failed.".to_string()
    }
    VaultError::Io(_) | VaultError::Serde(_) => {
      "Quarantine vault storage operation failed.".to_string()
    }
  }
}

/// Shared desktop state for the local-only privacy cleaner.
pub struct PrivacyCleanerState {
  rate_limiter: Arc<RateLimiter>,
}

impl PrivacyCleanerState {
  pub fn new() -> Self {
    Self {
      rate_limiter: Arc::new(RateLimiter::new()),
    }
  }
}

/// Counts-only response returned to the desktop PROPOSE screen.
#[derive(Debug, Clone, Serialize)]
pub struct PrivacyProposeResponse {
  pub session_id: String,
  pub report: CountsOnlyReport,
  pub files_scanned: u64,
  pub finding_count: usize,
}

/// Real OS pre-cleanup snapshot provider (APFS `tmutil localsnapshot` on macOS,
/// VSS on Windows). Fails closed on any snapshot creation error so cleanup
/// never runs without a verified undo point.
struct OsSnapshotProvider;

impl SnapshotProvider for OsSnapshotProvider {
  fn create_snapshot(&self, session_id: &str) -> Result<SnapshotHandle, String> {
    #[cfg(target_os = "macos")]
    {
      let out = std::process::Command::new("/usr/bin/tmutil")
        .arg("localsnapshot")
        .output()
        .map_err(|_| "failed to run macOS tmutil localsnapshot".to_string())?;
      if !out.status.success() {
        return Err("macOS tmutil localsnapshot failed".to_string());
      }
      let stdout = String::from_utf8_lossy(&out.stdout);
      let snap_id = stdout
        .lines()
        .find_map(|l| l.split_whitespace().last())
        .map(str::to_string)
        .unwrap_or_else(|| format!("apfs-{session_id}"));
      Ok(SnapshotHandle {
        snapshot_id: snap_id,
        created_at: Utc::now(),
      })
    }

    #[cfg(target_os = "windows")]
    {
      // Use CIM/PowerShell (`Win32_ShadowCopy::Create`) instead of deprecated `wmic`,
      // failing closed unless ReturnValue == 0 is explicitly observed.
      let ps_script = "$r = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{Volume='C:\\'}; if ($null -eq $r -or $r.ReturnValue -ne 0) { exit 1 }; Write-Output $r.ShadowID";
      let out =
        std::process::Command::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
          .args(["-NoProfile", "-NonInteractive", "-Command", ps_script])
          .output()
          .map_err(|_| "failed to invoke Windows VSS snapshot provider".to_string())?;
      if !out.status.success() {
        return Err("Windows VSS snapshot failed (admin privileges required)".to_string());
      }
      let shadow_id = String::from_utf8_lossy(&out.stdout).trim().to_string();
      let snap_id = if shadow_id.is_empty() {
        format!("vss-{session_id}")
      } else {
        shadow_id
      };
      Ok(SnapshotHandle {
        snapshot_id: snap_id,
        created_at: Utc::now(),
      })
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
      let _ = session_id;
      Err("OS local snapshot provider not available on this platform".to_string())
    }
  }

  fn rollback_snapshot(&self, _handle: &SnapshotHandle) -> Result<(), String> {
    Err("manual OS snapshot rollback is routed through the privileged helper".to_string())
  }
}

/// Parse a UI window string (`"last_hour"`, `"today"`, `"last_24h"`, `"all_time"`,
/// or `"since:<RFC3339>"`) into a typed [`TimeWindow`].
pub fn parse_time_window(raw: &str) -> Result<TimeWindow, String> {
  let trimmed = raw.trim();
  match trimmed.to_ascii_lowercase().as_str() {
    "last_hour" | "1h" => Ok(TimeWindow::LastHour),
    "today" => Ok(TimeWindow::Today),
    "last_24h" | "24h" => Ok(TimeWindow::Last24Hours),
    "all_time" | "all" => Ok(TimeWindow::AllTime),
    _ => {
      if let Some(ts_str) = trimmed.strip_prefix("since:") {
        let dt = DateTime::parse_from_rfc3339(ts_str.trim())
          .map_err(|e| format!("invalid RFC3339 timestamp in window: {e}"))?;
        Ok(TimeWindow::Since(dt.with_timezone(&Utc)))
      } else {
        Err(format!("unsupported time window '{trimmed}'"))
      }
    }
  }
}

fn privacy_data_dir() -> Result<PathBuf, String> {
  let home = dirs::home_dir().ok_or_else(|| "unable to resolve home directory".to_string())?;
  Ok(home.join(".justfixit"))
}

fn load_or_create_vault_key() -> Result<VaultKey, String> {
  #[cfg(feature = "keychain")]
  {
    let _guard = VAULT_KEY_LOCK
      .lock()
      .unwrap_or_else(std::sync::PoisonError::into_inner);
    let entry = keyring::Entry::new(VAULT_KEYCHAIN_SERVICE, VAULT_KEYCHAIN_ACCOUNT)
      .map_err(|_| "OS keystore entry initialization failed".to_string())?;
    match entry.get_password() {
      Ok(mut existing_hex) => {
        let mut bytes = hex::decode(existing_hex.trim())
          .map_err(|_| "corrupt vault key in OS keystore".to_string())?;
        existing_hex.zeroize();
        let arr: [u8; 32] = match bytes.as_slice().try_into() {
          Ok(a) => a,
          Err(_) => {
            bytes.zeroize();
            return Err("vault key in OS keystore has invalid length".to_string());
          }
        };
        bytes.zeroize();
        Ok(VaultKey::from_bytes(arr))
      }
      Err(keyring::Error::NoEntry) => {
        let fresh = VaultKey::generate();
        let mut encoded = hex::encode(fresh.as_bytes());
        let set_res = entry.set_password(&encoded);
        encoded.zeroize();
        set_res.map_err(|_| "failed to persist vault key in OS keystore".to_string())?;
        Ok(fresh)
      }
      Err(_) => Err("OS keystore unavailable".to_string()),
    }
  }

  #[cfg(not(feature = "keychain"))]
  {
    Err("keychain feature disabled — refusing to store vault master key without OS keystore".into())
  }
}

fn open_local_stores() -> Result<(InventoryEngine, QuarantineVault, AuditLog), String> {
  let engine = InventoryEngine::for_current_user()
    .ok_or_else(|| "unable to resolve home directory for inventory".to_string())?;
  let base = privacy_data_dir()?;
  let vault_key = load_or_create_vault_key()?;
  let vault = QuarantineVault::open(
    base.join("privacy-vault"),
    vault_key,
    justfixit_privacy_cleaner::vault::DEFAULT_TTL_DAYS,
  )
  .map_err(|e| sanitize_vault_error(&e))?;
  let audit = AuditLog::open(&base.join("privacy-audit.db"))
    .map_err(|_| "unable to open privacy audit log".to_string())?;
  Ok((engine, vault, audit))
}

/// Resolve the `compliance_sku` gate from verified signed remote config.
///
/// Security policy (strictly fail-closed for cloud/enterprise hosts):
/// - When a fresh verified signed config is available (in-memory, HTTPS, or
///   non-expired signed disk cache), returns its `compliance_sku` flag directly.
/// - When `get_verified_config()` fails (offline, unreachable, expired/deleted
///   cache, or `local_only` mode):
///   - In standard cloud-connected mode (`!is_local_only_active()`): ALWAYS
///     fails closed with [`justfixit_privacy_cleaner::BlockedReason::ComplianceSkuDisabled`]
///     so blocking the network or deleting cache files on an enterprise host can
///     never bypass a compliance lock.
///   - In explicit zero-egress `local_only` consumer/community mode: STILL fails
///     closed if any previously verified signed config (in-memory or on-disk,
///     even expired or under backward clock skew) set `compliance_sku = true`;
///     otherwise returns `Ok(false)` while OS-level MDM and parental-controls
///     checks in `detect_device_context` remain unconditionally fail-closed.
pub async fn resolve_compliance_sku_fail_closed(
  remote_config: &RemoteConfigManager,
) -> Result<bool, justfixit_privacy_cleaner::BlockedReason> {
  resolve_compliance_sku_with_local_only(remote_config, crate::settings::is_local_only_active())
    .await
}

pub(crate) async fn resolve_compliance_sku_with_local_only(
  remote_config: &RemoteConfigManager,
  local_only: bool,
) -> Result<bool, justfixit_privacy_cleaner::BlockedReason> {
  match remote_config.get_verified_config().await {
    Ok(cfg) => Ok(RemoteConfigManager::is_feature_enabled(
      &cfg,
      "compliance_sku",
    )),
    Err(_) => {
      if !local_only {
        return Err(justfixit_privacy_cleaner::BlockedReason::ComplianceSkuDisabled);
      }
      if remote_config.last_known_verified_compliance_sku().await {
        Err(justfixit_privacy_cleaner::BlockedReason::ComplianceSkuDisabled)
      } else {
        Ok(false)
      }
    }
  }
}

/// Tauri command: run read-only `MAP` + `SCAN` and return strictly counts-only totals.
#[tauri::command]
pub async fn privacy_cleaner_propose(
  window: String,
  include_opt_in: bool,
  cleaner_state: tauri::State<'_, PrivacyCleanerState>,
  remote_config: tauri::State<'_, RemoteConfigManager>,
) -> Result<PrivacyProposeResponse, String> {
  let parsed_window = parse_time_window(&window)?;
  let compliance_sku = resolve_compliance_sku_fail_closed(&remote_config)
    .await
    .map_err(|reason| reason.to_string())?;
  let limiter = Arc::clone(&cleaner_state.rate_limiter);

  tokio::task::spawn_blocking(move || {
    let (engine, vault, audit) = open_local_stores()?;
    let scanner = Scanner::new();
    let snapshots = OsSnapshotProvider;
    let cleaner = PrivacyCleaner::new(&engine, &scanner, &vault, &audit, &snapshots, &limiter);
    let device = detect_device_context(compliance_sku);
    let mut selection = CleanupSelection::standard(parsed_window);
    selection.include_opt_in_categories = include_opt_in;

    let (session_id, plan, scan) = cleaner
      .propose(Trigger::LocalUserUi, &device, &selection, Utc::now())
      .map_err(|e| sanitize_pipeline_error(&e))?;

    Ok(PrivacyProposeResponse {
      session_id,
      report: plan.report,
      files_scanned: scan.files_scanned,
      finding_count: scan.findings.len(),
    })
  })
  .await
  .map_err(|e| format!("privacy_cleaner_propose task failed: {e}"))?
}

/// Tauri command: execute snapshot-gated cleanup & quarantine for selected categories.
#[tauri::command]
pub async fn privacy_cleaner_execute(
  window: String,
  enabled_categories: Vec<ArtifactCategory>,
  include_opt_in: bool,
  cleaner_state: tauri::State<'_, PrivacyCleanerState>,
  remote_config: tauri::State<'_, RemoteConfigManager>,
) -> Result<CleanupExecutionResult, String> {
  if enabled_categories.is_empty() {
    return Err("Select at least one category to clean.".to_string());
  }
  let parsed_window = parse_time_window(&window)?;
  let compliance_sku = resolve_compliance_sku_fail_closed(&remote_config)
    .await
    .map_err(|reason| reason.to_string())?;
  let limiter = Arc::clone(&cleaner_state.rate_limiter);

  tokio::task::spawn_blocking(move || {
    let (engine, vault, audit) = open_local_stores()?;
    let scanner = Scanner::new();
    let snapshots = OsSnapshotProvider;
    let cleaner = PrivacyCleaner::new(&engine, &scanner, &vault, &audit, &snapshots, &limiter);
    let device = detect_device_context(compliance_sku);

    let selected: BTreeSet<ArtifactCategory> = enabled_categories.into_iter().collect();

    let selection = CleanupSelection {
      window: parsed_window,
      enabled_categories: selected,
      include_opt_in_categories: include_opt_in,
    };

    cleaner
      .execute(Trigger::LocalUserUi, &device, &selection, Utc::now())
      .map_err(|e| sanitize_pipeline_error(&e))
  })
  .await
  .map_err(|_| "privacy_cleaner_execute task failed".to_string())?
}

/// Tauri command: return counts-only summary of quarantined items in the encrypted vault.
#[tauri::command]
pub async fn privacy_cleaner_vault_summary() -> Result<VaultSummary, String> {
  tokio::task::spawn_blocking(|| {
    let (_engine, vault, _audit) = open_local_stores()?;
    vault
      .counts_only_summary()
      .map_err(|e| sanitize_vault_error(&e))
  })
  .await
  .map_err(|_| "privacy_cleaner_vault_summary task failed".to_string())?
}

/// Tauri command: list persisted non-expired quarantine vault tokens with
/// counts/category/size/timestamps only (zero file names or paths) so the UI
/// can hydrate persistent Restore controls across navigation and app restarts.
#[tauri::command]
pub async fn privacy_cleaner_list_vault_entries() -> Result<Vec<VaultEntryMeta>, String> {
  tokio::task::spawn_blocking(|| {
    let (_engine, vault, _audit) = open_local_stores()?;
    vault
      .list_active_entries(Utc::now())
      .map_err(|e| sanitize_vault_error(&e))
  })
  .await
  .map_err(|_| "privacy_cleaner_list_vault_entries task failed".to_string())?
}

/// Tauri command: restore a quarantined item by opaque vault token.
#[tauri::command]
pub async fn privacy_cleaner_restore(token: String) -> Result<bool, String> {
  let trimmed = token.trim().to_string();
  if trimmed.is_empty() {
    return Err("vault token must not be empty".to_string());
  }
  tokio::task::spawn_blocking(move || {
    let (engine, vault, audit) = open_local_stores()?;
    vault
      .restore_file_within(engine.home_dir(), &trimmed, None)
      .map_err(|e| sanitize_vault_error(&e))?;
    let _ = audit.append(&AuditEntry {
      session_id: trimmed,
      timestamp: Utc::now(),
      action: AuditAction::Rollback,
      category_bitmask: 0,
      item_count: 1,
      quarantined_count: 0,
    });
    Ok(true)
  })
  .await
  .map_err(|_| "privacy_cleaner_restore task failed".to_string())?
}

#[cfg(test)]
mod tests {
  use super::*;
  use justfixit_privacy_cleaner::types::contains_path_like_pattern;
  use std::collections::BTreeMap;

  #[test]
  fn parse_time_window_supports_all_presets_and_rejects_garbage() {
    assert_eq!(
      parse_time_window("last_hour").unwrap(),
      TimeWindow::LastHour
    );
    assert_eq!(parse_time_window("today").unwrap(), TimeWindow::Today);
    assert_eq!(
      parse_time_window("last_24h").unwrap(),
      TimeWindow::Last24Hours
    );
    assert_eq!(parse_time_window("all_time").unwrap(), TimeWindow::AllTime);
    assert!(matches!(
      parse_time_window("since:2026-12-05T00:00:00Z").unwrap(),
      TimeWindow::Since(_)
    ));
    assert!(parse_time_window("invalid_window").is_err());
  }

  #[test]
  fn propose_response_serializes_counts_only_with_zero_paths() {
    let resp = PrivacyProposeResponse {
      session_id: "sess-1".into(),
      report: CountsOnlyReport {
        window: TimeWindow::LastHour,
        generated_at: Utc::now(),
        categories: BTreeMap::new(),
      },
      files_scanned: 12,
      finding_count: 0,
    };
    let json = serde_json::to_string(&resp).unwrap();
    assert!(!contains_path_like_pattern(&json));
  }

  #[tokio::test]
  async fn resolve_compliance_sku_fails_closed_for_cloud_offline_and_allows_unmanaged_local_only() {
    use justfixit_privacy_cleaner::BlockedReason;

    // 1. Standard non-local_only build offline or with deleted cache MUST STILL
    // fail closed with ComplianceSkuDisabled (never fail open on network block).
    let dir = tempfile::tempdir().unwrap();
    let manager =
      RemoteConfigManager::offline_for_test(Some(dir.path().join("missing-cache.json")));
    assert_eq!(
      resolve_compliance_sku_with_local_only(&manager, false).await,
      Err(BlockedReason::ComplianceSkuDisabled),
      "non-local_only offline/deleted-cache host must fail closed"
    );

    // 2. Explicit unmanaged local_only consumer/community mode with no prior
    // enterprise compliance lock operates under safe consumer defaults (`Ok(false)`),
    // while OS MDM / parental-control gates still run fail-closed.
    assert_eq!(
      resolve_compliance_sku_with_local_only(&manager, true).await,
      Ok(false)
    );

    // 3. Expired verified config WITHOUT compliance_sku=true:
    // - non-local_only fails closed
    // - local_only consumer host succeeds
    let expired_consumer_cfg = crate::remote_config::RemoteConfig {
      expires_at_unix: Some(Utc::now().timestamp() - 60),
      ..Default::default()
    };
    manager.seed_verified_for_test(expired_consumer_cfg).await;
    assert_eq!(
      resolve_compliance_sku_with_local_only(&manager, false).await,
      Err(BlockedReason::ComplianceSkuDisabled)
    );
    assert_eq!(
      resolve_compliance_sku_with_local_only(&manager, true).await,
      Ok(false)
    );

    // 4. Expired verified config WITH compliance_sku=true MUST fail closed in
    // BOTH non-local_only AND local_only modes so enabling local_only or going
    // offline cannot bypass an enterprise compliance lock!
    let mut expired_locked_cfg = crate::remote_config::RemoteConfig {
      expires_at_unix: Some(Utc::now().timestamp() - 60),
      ..Default::default()
    };
    expired_locked_cfg
      .feature_flags
      .insert("compliance_sku".to_string(), true);
    manager.seed_verified_for_test(expired_locked_cfg).await;
    assert_eq!(
      resolve_compliance_sku_with_local_only(&manager, false).await,
      Err(BlockedReason::ComplianceSkuDisabled)
    );
    assert_eq!(
      resolve_compliance_sku_with_local_only(&manager, true).await,
      Err(BlockedReason::ComplianceSkuDisabled)
    );

    // 5. Valid verified config with compliance_sku = false allows cleanup
    let mut allowed_cfg = crate::remote_config::RemoteConfig::default();
    allowed_cfg
      .feature_flags
      .insert("compliance_sku".to_string(), false);
    allowed_cfg.expires_at_unix = Some(Utc::now().timestamp() + 3600);
    manager.seed_verified_for_test(allowed_cfg).await;
    assert_eq!(
      resolve_compliance_sku_with_local_only(&manager, false).await,
      Ok(false)
    );
    assert_eq!(
      resolve_compliance_sku_with_local_only(&manager, true).await,
      Ok(false)
    );

    // 6. Valid verified config with compliance_sku = true enforces compliance lock
    let mut locked_cfg = crate::remote_config::RemoteConfig::default();
    locked_cfg
      .feature_flags
      .insert("compliance_sku".to_string(), true);
    locked_cfg.expires_at_unix = Some(Utc::now().timestamp() + 3600);
    manager.seed_verified_for_test(locked_cfg).await;
    assert_eq!(
      resolve_compliance_sku_with_local_only(&manager, false).await,
      Ok(true)
    );
    assert_eq!(
      resolve_compliance_sku_with_local_only(&manager, true).await,
      Ok(true)
    );
  }

  #[tokio::test]
  async fn resolve_compliance_sku_enforces_on_disk_signed_cache_under_expiry_and_backward_clock_skew(
  ) {
    use ed25519_dalek::{Signer, SigningKey};
    use justfixit_privacy_cleaner::BlockedReason;

    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let pubkey = signing_key.verifying_key().to_bytes();
    let now = Utc::now().timestamp();

    // Case A: Expired on-disk signed cache with compliance_sku=true MUST still fail closed
    // even when local_only=true.
    let dir_expired = tempfile::tempdir().unwrap();
    let expired_cache_path = dir_expired.path().join("remote-config-cache.json");
    let expired_body = serde_json::json!({
      "issued_at_unix": now - 7200,
      "expires_at_unix": now - 3600,
      "feature_flags": { "compliance_sku": true }
    })
    .to_string();
    let mut expired_domain_msg = crate::remote_config::REMOTE_CONFIG_DOMAIN_PREFIX.to_vec();
    expired_domain_msg.extend_from_slice(expired_body.as_bytes());
    let expired_sig = hex::encode(signing_key.sign(&expired_domain_msg).to_bytes());
    RemoteConfigManager::save_signed_cache_for_test(
      &expired_cache_path,
      expired_body.as_bytes(),
      &expired_sig,
    );

    let expired_mgr =
      RemoteConfigManager::offline_for_test_with_keys(Some(expired_cache_path), vec![pubkey]);
    assert_eq!(
      resolve_compliance_sku_with_local_only(&expired_mgr, true).await,
      Err(BlockedReason::ComplianceSkuDisabled),
      "expired on-disk signed compliance_sku=true cache must still fail closed in local_only mode"
    );

    // Case B: Backward local clock skew (`now < issued_at_unix - 3600`):
    // Rolling the system clock back by >5 min causes `get_verified_config()` to
    // reject future `issued_at_unix`, yet `last_known_verified_compliance_sku()`
    // MUST still verify the Ed25519 signature and fail closed even in local_only mode!
    let dir_skew = tempfile::tempdir().unwrap();
    let skew_cache_path = dir_skew.path().join("remote-config-cache.json");
    let skew_body = serde_json::json!({
      "issued_at_unix": now + 7200,
      "expires_at_unix": now + 10800,
      "feature_flags": { "compliance_sku": true }
    })
    .to_string();
    let mut skew_domain_msg = crate::remote_config::REMOTE_CONFIG_DOMAIN_PREFIX.to_vec();
    skew_domain_msg.extend_from_slice(skew_body.as_bytes());
    let skew_sig = hex::encode(signing_key.sign(&skew_domain_msg).to_bytes());
    RemoteConfigManager::save_signed_cache_for_test(
      &skew_cache_path,
      skew_body.as_bytes(),
      &skew_sig,
    );

    let skew_mgr =
      RemoteConfigManager::offline_for_test_with_keys(Some(skew_cache_path), vec![pubkey]);
    assert_eq!(
      resolve_compliance_sku_with_local_only(&skew_mgr, true).await,
      Err(BlockedReason::ComplianceSkuDisabled),
      "backward system clock skew must never bypass a signed on-disk compliance_sku=true lock"
    );
  }
}
