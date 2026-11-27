//! AI-powered fix generation, approval, and execution.
//!
//! When the scanner finds an issue with no matching JFX package, this module
//! wires together the diagnostic router, JFX generator, and safety pipeline
//! to propose an AI-generated fix for user approval.

pub mod ai_fix;
pub mod file_undo;
pub mod fuzzy_match;
pub mod privilege;
