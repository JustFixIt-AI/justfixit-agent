//! End-to-end `MAP → SCAN → PROPOSE → EXECUTE → VERIFY` orchestrator.
//!
//! Enforces every non-negotiable safety invariant:
//! - Anti-misuse pre-flight gates run first and log `BLOCKED` attempts.
//! - Pre-cleanup snapshot is mandatory — cleanup aborts fail-closed if
//!   [`SnapshotProvider::create_snapshot`] fails.
//! - Malware findings are moved into the encrypted [`QuarantineVault`] rather
//!   than deleted blindly.
//! - Post-cleanup `VERIFY` re-runs `MAP` + `SCAN` to confirm clean state.

use crate::audit::{AuditAction, AuditEntry, AuditLog};
use crate::fs_guard::{unlink_file_no_follow, verify_contained_no_symlinks};
use crate::gates::{
  BlockedReason, DeviceContext, GateVerdict, MAX_CLEANUPS_PER_HOUR, PreFlightGate, RateLimiter,
};
use crate::inventory::{
  InventoryEngine, InventoryPlan, TargetAction, prune_browser_aux_db_rows,
  prune_browser_history_rows, prune_shell_history_file,
};
use crate::scanner::{ScanReport, Scanner};
use crate::types::{ArtifactCategory, CountsOnlyReport, TimeWindow, Trigger, category_bitmask};
use crate::vault::QuarantineVault;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::path::PathBuf;

/// Opaque snapshot identifier returned by the OS snapshot provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotHandle {
  pub snapshot_id: String,
  pub created_at: DateTime<Utc>,
}

/// Platform snapshot hook (APFS `tmutil localsnapshot` on macOS, VSS on Windows).
pub trait SnapshotProvider: Send + Sync {
  fn create_snapshot(&self, session_id: &str) -> Result<SnapshotHandle, String>;
  fn rollback_snapshot(&self, handle: &SnapshotHandle) -> Result<(), String>;
}

/// User selection on the PROPOSE screen (categories toggled on + opt-in flags).
#[derive(Debug, Clone)]
pub struct CleanupSelection {
  pub window: TimeWindow,
  pub enabled_categories: BTreeSet<ArtifactCategory>,
  pub include_opt_in_categories: bool,
}

impl CleanupSelection {
  /// Standard safe default selection (10 default categories; LLM chat & shell
  /// histories remain OFF unless explicitly enabled).
  pub fn standard(window: TimeWindow) -> Self {
    Self {
      window,
      enabled_categories: ArtifactCategory::default_enabled(),
      include_opt_in_categories: false,
    }
  }
}

/// Counts-only result returned to the UI on the "All clear" screen.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupExecutionResult {
  pub session_id: String,
  pub snapshot_id: String,
  pub removed_count: u64,
  pub quarantined_count: u64,
  pub vault_tokens: Vec<String>,
  pub verified_clean: bool,
  pub remaining_in_window: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum PipelineError {
  #[error("blocked by anti-misuse gate: {0}")]
  Blocked(#[from] BlockedReason),
  #[error("at least one artifact category must be selected")]
  EmptySelection,
  #[error("mandatory pre-cleanup snapshot failed (cleanup aborted): {0}")]
  SnapshotFailed(String),
  #[error("vault error: {0}")]
  Vault(#[from] crate::vault::VaultError),
  #[error("audit error: {0}")]
  Audit(#[from] crate::audit::AuditError),
}

/// Coordinates MAP, SCAN, mandatory snapshot, EXECUTE, quarantine, and VERIFY.
pub struct PrivacyCleaner<'a> {
  inventory: &'a InventoryEngine,
  scanner: &'a Scanner,
  vault: &'a QuarantineVault,
  audit: &'a AuditLog,
  snapshots: &'a dyn SnapshotProvider,
  rate_limiter: &'a RateLimiter,
}

impl std::fmt::Debug for PrivacyCleaner<'_> {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("PrivacyCleaner").finish_non_exhaustive()
  }
}

impl<'a> PrivacyCleaner<'a> {
  pub fn new(
    inventory: &'a InventoryEngine,
    scanner: &'a Scanner,
    vault: &'a QuarantineVault,
    audit: &'a AuditLog,
    snapshots: &'a dyn SnapshotProvider,
    rate_limiter: &'a RateLimiter,
  ) -> Self {
    Self {
      inventory,
      scanner,
      vault,
      audit,
      snapshots,
      rate_limiter,
    }
  }

  /// Run `MAP` + `SCAN` (read-only proposal stage) after enforcing gates.
  ///
  /// Also runs a non-destructive 30-day expired-item purge on the vault.
  pub fn propose(
    &self,
    trigger: Trigger,
    device: &DeviceContext,
    selection: &CleanupSelection,
    now: DateTime<Utc>,
  ) -> Result<(String, InventoryPlan, ScanReport), PipelineError> {
    let session_id = uuid::Uuid::new_v4().to_string();

    // Enforce device gates without consuming rate-limit quota during read-only preview.
    if device.compliance_sku {
      self.record_blocked(&session_id, now)?;
      return Err(PipelineError::Blocked(BlockedReason::ComplianceSkuDisabled));
    }
    if device.mdm_enrolled {
      self.record_blocked(&session_id, now)?;
      return Err(PipelineError::Blocked(BlockedReason::MdmEnrolled));
    }
    if device.parental_controls_active {
      self.record_blocked(&session_id, now)?;
      return Err(PipelineError::Blocked(
        BlockedReason::ParentalControlsActive,
      ));
    }
    match trigger {
      Trigger::LocalUserUi => {}
    }

    let _ = self.vault.purge_expired(now);

    let plan = self
      .inventory
      .map(selection.window, now, selection.include_opt_in_categories);
    self.audit.append(&AuditEntry {
      session_id: session_id.clone(),
      timestamp: now,
      action: AuditAction::Map,
      category_bitmask: plan.report.populated_bitmask(),
      item_count: plan.report.total_items(),
      quarantined_count: 0,
    })?;

    let scan = self.scanner.scan_paths(plan.target_paths());
    self.audit.append(&AuditEntry {
      session_id: session_id.clone(),
      timestamp: now,
      action: AuditAction::Scan,
      category_bitmask: plan.report.populated_bitmask(),
      item_count: scan.files_scanned,
      quarantined_count: u64::try_from(scan.findings.len()).unwrap_or(0),
    })?;

    Ok((session_id, plan, scan))
  }

  /// Execute cleanup: re-verifies ALL anti-misuse gates (including rolling 3/hr
  /// rate limit), takes mandatory snapshot (aborts if snapshot fails),
  /// quarantines scanner-flagged items, deletes remaining selected artifacts,
  /// and runs post-cleanup `VERIFY`.
  pub fn execute(
    &self,
    trigger: Trigger,
    device: &DeviceContext,
    selection: &CleanupSelection,
    now: DateTime<Utc>,
  ) -> Result<CleanupExecutionResult, PipelineError> {
    if selection.enabled_categories.is_empty() {
      return Err(PipelineError::EmptySelection);
    }

    let session_id = uuid::Uuid::new_v4().to_string();

    // Persistent restart-safe hourly rate-limit check backed by audit.db.
    let recent_persisted = self
      .audit
      .count_recent_executions(now - Duration::hours(1))?;
    if recent_persisted >= MAX_CLEANUPS_PER_HOUR {
      self.record_blocked(&session_id, now)?;
      return Err(PipelineError::Blocked(BlockedReason::RateLimited));
    }

    if let GateVerdict::Disabled(reason) =
      PreFlightGate::evaluate(trigger, device, self.rate_limiter, now)
    {
      self.record_blocked(&session_id, now)?;
      return Err(PipelineError::Blocked(reason));
    }

    // Mandatory pre-cleanup snapshot — fail closed on any snapshot error.
    let snapshot = self
      .snapshots
      .create_snapshot(&session_id)
      .map_err(PipelineError::SnapshotFailed)?;

    let plan = self
      .inventory
      .map(selection.window, now, selection.include_opt_in_categories);
    let scan = self.scanner.scan_paths(plan.target_paths());

    let flagged: HashSet<PathBuf> = scan
      .flagged_paths()
      .into_iter()
      .map(Path::to_path_buf)
      .collect();
    let mut vault_tokens = Vec::new();
    let mut removed_count = 0u64;
    let since = selection.window.start_time(now);

    let root = self.inventory.home_dir();
    for target in plan.targets_for_categories(&selection.enabled_categories) {
      // Re-verify full ancestor non-symlink containment under home_dir at EXECUTE time (BUG-030).
      if verify_contained_no_symlinks(root, &target.path).is_err() {
        continue;
      }
      match target.action {
        TargetAction::DeleteFile => {
          if flagged.contains(&target.path) {
            let token = self.vault.quarantine_file_within(
              root,
              &target.path,
              target.category,
              Some(snapshot.snapshot_id.clone()),
              now,
            )?;
            vault_tokens.push(token);
          } else if unlink_file_no_follow(root, &target.path).is_ok() {
            removed_count = removed_count.saturating_add(1);
          }
        }
        TargetAction::PruneBrowserHistory { browser } => {
          if let Ok(pruned) = prune_browser_history_rows(&target.path, browser, since) {
            removed_count = removed_count.saturating_add(pruned);
          }
        }
        TargetAction::PruneBrowserAuxDb { browser, kind } => {
          if let Ok(pruned) = prune_browser_aux_db_rows(&target.path, browser, kind, since) {
            removed_count = removed_count.saturating_add(pruned);
          }
        }
        TargetAction::PruneShellHistory => {
          if let Ok(pruned) = prune_shell_history_file(&target.path, since) {
            removed_count = removed_count.saturating_add(pruned);
          }
        }
      }
    }

    let quarantined_count = u64::try_from(vault_tokens.len()).unwrap_or(0);
    let bitmask = category_bitmask(selection.enabled_categories.iter().copied());

    self.audit.append(&AuditEntry {
      session_id: session_id.clone(),
      timestamp: now,
      action: AuditAction::Execute,
      category_bitmask: bitmask,
      item_count: removed_count,
      quarantined_count,
    })?;

    // VERIFY phase: re-run MAP + SCAN scoped strictly to selected categories.
    let verify_plan =
      self
        .inventory
        .map(selection.window, now, selection.include_opt_in_categories);
    let remaining_in_window: u64 = verify_plan
      .report
      .categories
      .iter()
      .filter(|(cat, _)| selection.enabled_categories.contains(cat))
      .map(|(_, c)| c.item_count)
      .sum();
    let verify_targets: Vec<&Path> = verify_plan
      .targets_for_categories(&selection.enabled_categories)
      .into_iter()
      .map(|t| t.path.as_path())
      .collect();
    let verify_scan = self.scanner.scan_paths(verify_targets);
    let verified_clean = remaining_in_window == 0 && verify_scan.is_clean();

    self.audit.append(&AuditEntry {
      session_id: session_id.clone(),
      timestamp: now,
      action: AuditAction::Verify,
      category_bitmask: bitmask,
      item_count: remaining_in_window,
      quarantined_count: u64::try_from(verify_scan.findings.len()).unwrap_or(0),
    })?;

    Ok(CleanupExecutionResult {
      session_id,
      snapshot_id: snapshot.snapshot_id,
      removed_count,
      quarantined_count,
      vault_tokens,
      verified_clean,
      remaining_in_window,
    })
  }

  /// Convenience accessor ensuring callers can serialize a [`CountsOnlyReport`]
  /// directly to JSON for the desktop UI without leaking any paths.
  pub const fn ui_report(plan: &InventoryPlan) -> &CountsOnlyReport {
    &plan.report
  }

  fn record_blocked(&self, session_id: &str, now: DateTime<Utc>) -> Result<(), PipelineError> {
    self.audit.append(&AuditEntry {
      session_id: session_id.to_string(),
      timestamp: now,
      action: AuditAction::Blocked,
      category_bitmask: 0,
      item_count: 0,
      quarantined_count: 0,
    })?;
    Ok(())
  }
}

use std::path::Path;
