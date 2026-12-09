#![cfg_attr(not(test), deny(clippy::unwrap_used))]
#![cfg_attr(
  test,
  allow(clippy::unwrap_used, clippy::panic, clippy::uninlined_format_args)
)]

//! `justfixit-privacy-cleaner`: Local-only, counts-only, snapshot-gated
//! privacy cleanup engine (see `docs/plans/2026-05-25-privacy-cleaner.md`).
//!
//! Core privacy & safety invariants enforced by construction:
//! 1. **Local-only trigger:** [`types::Trigger`] is intentionally NOT
//!    `Deserialize`, so no remote API, MCP tool, or network payload can invoke
//!    a cleanup session.
//! 2. **Counts-not-contents UI contract:** [`types::CountsOnlyReport`] carries
//!    only category identifiers, integer counts, and byte totals — zero file
//!    paths, file names, or URLs.
//! 3. **Mandatory pre-cleanup snapshot:** [`pipeline::PrivacyCleaner::execute`]
//!    aborts fail-closed if [`pipeline::SnapshotProvider::create_snapshot`]
//!    returns an error.
//! 4. **Anti-misuse guards:** [`gates::PreFlightGate`] fails closed on MDM
//!    enrollment, parental controls / Family Safety, compliance SKU flags, or
//!    exceeding 3 cleanup sessions per rolling hour.
//! 5. **Zero GPL contamination:** Pure-Rust scanning (EICAR + known-bad SHA-256
//!    hash corpus + extensible [`scanner::MalwareRuleEngine`] trait).

pub mod audit;
pub mod fs_guard;
pub mod gates;
pub mod inventory;
pub mod pipeline;
pub mod scanner;
pub mod types;
pub mod vault;

pub use audit::{AuditAction, AuditEntry, AuditLog};
pub use fs_guard::{PathGuardError, verify_contained_no_symlinks};
pub use gates::{BlockedReason, DeviceContext, GateVerdict, PreFlightGate, RateLimiter};
pub use inventory::{BrowserKind, InventoryEngine, InventoryPlan, LockedDbStats};
pub use pipeline::{
  CleanupExecutionResult, CleanupSelection, PrivacyCleaner, SnapshotHandle, SnapshotProvider,
};
pub use scanner::{MalwareRuleEngine, PersistenceDiff, ScanFinding, ScanReport, Scanner};
pub use types::{
  ArtifactCategory, CategoryCount, CountBucket, CountsOnlyReport, TelemetrySummary, TimeWindow,
  Trigger,
};
pub use vault::{QuarantineRecord, QuarantineVault, VaultKey, VaultSummary};
