//! JFX security modules.
//!
//! Provides deny-list enforcement for file paths and credential protection.

pub mod denied_paths;

pub use denied_paths::DeniedPathsConfig;
pub use denied_paths::{
  MAX_PATH_LENGTH, PathValidationError, validate_path_ascii, validate_path_length,
};
