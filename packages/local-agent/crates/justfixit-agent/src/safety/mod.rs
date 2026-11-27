//! Safety subsystem for the justfixit.AI local agent.
//!
//! Provides critical safety mechanisms that protect the user's system:
//!   - **Kill switch** — global emergency halt that stops all fix execution
//!   - **Encryption detection** — detects FileVault/BitLocker/LUKS before risky fixes
//!   - **Running-app awareness** — detects active calls, unsaved work, conflict risks
//!   - **Audit log** — immutable JSONL audit trail for every fix lifecycle event
//!   - **Consent** — per-fix risk classification and consent record management
//!   - **Backup detection** — checks for Time Machine, iCloud, or third-party backups

pub mod ast_analyzer;
pub mod audit_log;
pub mod backup_detection;
pub mod consent;
pub mod encryption_detection;
pub mod kill_switch;
pub mod llm_analyzer;
pub mod pattern_rules;
pub mod running_apps;
pub mod safety_policy;
pub mod tier_classifier;
