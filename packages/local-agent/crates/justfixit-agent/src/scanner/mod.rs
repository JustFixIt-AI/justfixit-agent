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
pub mod indicator_registry;
pub mod jfx_scanner;
pub mod signature_eval;

pub use checks::{CheckOutcome, CheckStatus};
pub use engine::{CheckStatusEntry, Issue, ScanCategory, ScanEngine, ScanResult};
pub use indicator_registry::{
  KNOWN_PRODUCER_INDICATORS, PERSISTENCE_PRODUCED_INDICATORS, ProducerIndicator,
  RemediationDisposition, is_known_producer_indicator, producer_for_indicator,
};
pub use signature_eval::{
  EnrichedSignatureMatch, ResolvedRecommendedPackage, collect_indicators_from_issues,
  collect_indicators_from_problem_values, collect_indicators_from_system_state,
  enrich_diagnose_with_signature_packs, enrich_matches_with_catalog_verification,
  enrich_scan_result_with_signature_packs, resolve_device_ring_fail_closed,
  resolve_verified_recommended_package, signature_matches_to_diagnose_problems,
  signature_matches_to_issues, signature_pack_status_summary,
};
