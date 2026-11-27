//! Cloud backup subsystem — EXPERIMENTAL / NOT WIRED (post-launch feature).
//!
//! ## Status: DESCOPED from launch (Phase 32, D-decision-5)
//!
//! This module implements a Backblaze B2 cloud backup pipeline
//! (scanner → encryption → upload → cloud_sync → orchestrator). It is
//! **not wired into the agent run loop, any IPC handler, or any UI path**.
//! There are zero call-sites outside this directory.
//!
//! **This is NOT the pre-fix safety snapshot.** The safety snapshot
//! (APFS on macOS, VSS on Windows) lives in `crate::platform` and runs
//! automatically before every fix execution. That feature ships. Cloud
//! backup does not — it is tracked as a post-launch initiative.
//!
//! Do not add call-sites to this module without a dedicated launch phase
//! that wires auth, user consent, bandwidth throttling, and B2 credentials.

pub mod cloud_sync;
pub mod encryption;
pub mod orchestrator;
pub mod scanner;
pub mod upload;
