//! Native system scanner — finds BROKEN things.
//!
//! Checks for real problems: app crashes, log errors, stuck services,
//! unwanted software, malware indicators. NOT opinions about configuration.
//!
//! Each scanner module is a focused check for a specific class of breakage.
//! Results are matched to JFX-Fix packages for remediation.

pub mod checks;
pub mod detection;
pub mod engine;
pub mod health_signals;
pub mod jfx_scanner;

pub use checks::{CheckOutcome, CheckStatus};
pub use engine::{CheckStatusEntry, Issue, ScanCategory, ScanEngine, ScanResult};
