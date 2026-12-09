#![cfg_attr(not(test), deny(clippy::unwrap_used))]
#![cfg_attr(test, allow(clippy::unwrap_used))]
#![cfg_attr(not(test), deny(clippy::panic))]
#![cfg_attr(test, allow(clippy::panic))]
#![cfg_attr(
  test,
  allow(clippy::needless_raw_string_hashes, clippy::unreadable_literal)
)]
#![cfg_attr(
  test,
  allow(clippy::items_after_statements, clippy::bool_assert_comparison)
)]
#![cfg_attr(test, allow(clippy::identity_op, clippy::redundant_closure))]
// Minecraft crate is experimental — suppress pedantic lints until feature stabilizes
#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_sign_loss)]
#![allow(clippy::cast_precision_loss)]
#![allow(clippy::missing_const_for_fn)]
#![allow(clippy::needless_pass_by_ref_mut)]
#![allow(clippy::return_self_not_must_use)]
#![allow(clippy::uninlined_format_args)]
#![allow(clippy::redundant_closure_for_method_calls)]
#![allow(clippy::unused_self)]
#![allow(clippy::manual_let_else)]
#![allow(clippy::single_match_else)]
#![allow(clippy::trivially_copy_pass_by_ref)]
#![allow(clippy::needless_pass_by_value)]
#![allow(clippy::unnecessary_wraps)]
#![allow(clippy::match_same_arms)]
#![allow(clippy::redundant_else)]
#![allow(clippy::needless_continue)]
#![allow(clippy::needless_collect)]
#![allow(clippy::similar_names)]
#![allow(clippy::map_unwrap_or)]
#![allow(clippy::case_sensitive_file_extension_comparisons)]
#![allow(missing_debug_implementations)]
#![allow(clippy::derive_partial_eq_without_eq)]
#![allow(clippy::disallowed_types)]
#![allow(clippy::implicit_hasher)]
//! Minecraft diagnostic core — WASM-compatible, I/O trait-based.
//!
//! Pure diagnostic logic for Minecraft Java Edition mod issues.
//! All filesystem and archive operations go through trait abstractions,
//! making this crate compilable to WASM targets.

pub mod crash_monitor;
pub mod crash_parser;
pub mod download_verify;
pub mod file_backup;
pub mod jfx_executor;
pub mod jfx_ops;
pub mod launcher_version;
pub mod log_parser;
pub mod memory_tuner;
pub mod mod_scanner;
pub mod mod_version_updater;
pub mod orchestrator;

#[cfg(test)]
pub mod test_support;

#[cfg(test)]
mod jfx_integration_tests;

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// I/O Traits
// ---------------------------------------------------------------------------

/// Abstraction over filesystem operations for WASM compatibility.
pub trait FileSystem {
  fn read_file(&self, path: &str) -> Option<Vec<u8>>;
  fn read_file_text(&self, path: &str) -> Option<String>;
  fn list_directory(&self, path: &str) -> Result<Vec<DirEntry>, String>;
  fn path_exists(&self, path: &str) -> bool;
  fn is_directory(&self, path: &str) -> bool;
  fn file_size(&self, path: &str) -> Option<u64>;
  fn write_file(&self, path: &str, content: &[u8]) -> Result<(), String>;
  fn copy_file(&self, from: &str, to: &str) -> Result<(), String>;
  fn create_dir_all(&self, path: &str) -> Result<(), String>;
  /// Create `path` only if it does not exist yet, atomically where the
  /// platform allows (parent must exist). `Ok(true)`: created by this call;
  /// `Ok(false)`: it already existed. Default (no atomic primitive, e.g.
  /// WASM): check then create.
  fn create_dir_new(&self, path: &str) -> Result<bool, String> {
    if self.path_exists(path) {
      return Ok(false);
    }
    self.create_dir_all(path).map(|()| true)
  }
  /// Move a file or directory (same filesystem). Used to set an entry aside
  /// instead of deleting it. Default: unsupported (WASM has no rename).
  fn rename(&self, from: &str, to: &str) -> Result<(), String> {
    Err(format!("rename not supported here: {from} -> {to}"))
  }
  /// Returns `true` if `path` is a symbolic link or Windows reparse point
  /// (inspected without following the link). Default: `false` (for virtual/WASM FS).
  fn is_symlink(&self, _path: &str) -> bool {
    false
  }
  /// Ensure `path` exists as a real (non-symlink) directory with owner-only
  /// permissions (`0o700` on Unix) so backup stores never expose user files to
  /// other local accounts (`BUG-037`).
  fn ensure_private_dir(&self, path: &str) -> Result<(), String> {
    if self.is_symlink(path) {
      return Err(format!("refusing symlinked directory: {path}"));
    }
    self.create_dir_all(path)
  }
  /// Return the Unix permission bits (`mode & 0o777`) of a regular non-symlink
  /// file so restores preserve original permissions without widening `0o600`
  /// files (`BUG-037`). Returns `None` on non-Unix or virtual/WASM filesystems.
  fn file_mode(&self, _path: &str) -> Option<u32> {
    None
  }
  /// Compute the lowercase hex SHA-256 digest of a regular file.
  fn sha256_file(&self, path: &str) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    let bytes = self
      .read_file(path)
      .ok_or_else(|| format!("failed to read {path} for SHA-256"))?;
    Ok(format!("{:x}", Sha256::digest(&bytes)))
  }
  /// Copy `from` to `to`, optionally verifying `expected_sha256` against the
  /// exact bytes written (eliminating hash-then-copy TOCTOU and hardlink
  /// in-place clobber on native implementations) (#192).
  fn copy_file_verified(
    &self,
    from: &str,
    to: &str,
    expected_sha256: Option<&str>,
  ) -> Result<(), String> {
    if let Some(expected) = expected_sha256 {
      let actual = self.sha256_file(from)?;
      if actual != expected {
        return Err(format!(
          "backup blob {from} failed SHA-256 verification (expected {expected}, got {actual})"
        ));
      }
    }
    self.copy_file(from, to)
  }
  /// Copy `from` to `to` while enforcing optional SHA-256 verification, a hard
  /// streaming `max_bytes` cap (`Some(limit)` rejects any file whose streamed
  /// size exceeds `limit`), and optional Unix destination permissions
  /// (`unix_mode`, masked to `0o777`; native Unix defaults to `0o600` when
  /// `None`) (`BUG-037`). Returns the exact number of bytes copied.
  fn copy_file_verified_bounded(
    &self,
    from: &str,
    to: &str,
    expected_sha256: Option<&str>,
    max_bytes: Option<u64>,
    _unix_mode: Option<u32>,
  ) -> Result<u64, String> {
    if let Some(limit) = max_bytes
      && let Some(sz) = self.file_size(from)
      && sz > limit
    {
      return Err(format!(
        "file {from} ({sz} bytes) exceeds backup size limit ({limit} bytes)"
      ));
    }
    self.copy_file_verified(from, to, expected_sha256)?;
    let copied = self
      .file_size(to)
      .or_else(|| self.file_size(from))
      .unwrap_or(0);
    if let Some(limit) = max_bytes
      && copied > limit
    {
      return Err(format!(
        "file {from} ({copied} bytes) exceeded backup size limit ({limit} bytes)"
      ));
    }
    Ok(copied)
  }
}

#[derive(Debug, Clone)]
pub struct DirEntry {
  pub name: String,
  pub path: String,
  pub is_file: bool,
  pub is_dir: bool,
}

/// Abstraction over archive (ZIP/JAR) reading.
pub trait ArchiveReader {
  fn open(&self, path: &str) -> Result<ArchiveHandle, String>;
  fn entries(&self, handle: &ArchiveHandle) -> Vec<String>;
  fn read_entry(&self, handle: &ArchiveHandle, name: &str) -> Option<Vec<u8>>;
  fn read_entry_text(&self, handle: &ArchiveHandle, name: &str) -> Option<String>;
  /// Release an open archive handle. Default is a no-op for stateless readers.
  fn close(&self, _handle: &ArchiveHandle) {}
}

#[derive(Debug, Clone)]
pub struct ArchiveHandle {
  pub id: u64,
  pub path: String,
}

// ---------------------------------------------------------------------------
// Diagnostic report types (shared across modules)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticReport {
  pub instance_path: String,
  pub minecraft_version: Option<String>,
  pub loader_type: Option<String>,
  pub issues: Vec<DiagnosticIssue>,
  pub suggestions: Vec<RepairSuggestion>,
  pub crash_reports_analyzed: usize,
  pub mods_scanned: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum IssueSeverity {
  Critical,
  Warning,
  Info,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticIssue {
  pub severity: IssueSeverity,
  pub category: IssueCategory,
  pub description: String,
  pub affected_mods: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum IssueCategory {
  JavaVersion,
  LoaderMismatch,
  MissingDependency,
  ModConflict,
  MixinConflict,
  OutOfMemory,
  VersionIncompatibility,
  CrashDetected,
  UnsupportedEdition,
}

impl std::fmt::Display for IssueCategory {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::JavaVersion => write!(f, "Java Version"),
      Self::LoaderMismatch => write!(f, "Loader Mismatch"),
      Self::MissingDependency => write!(f, "Missing Dependency"),
      Self::ModConflict => write!(f, "Mod Conflict"),
      Self::MixinConflict => write!(f, "Mixin Conflict"),
      Self::OutOfMemory => write!(f, "Out of Memory"),
      Self::VersionIncompatibility => write!(f, "Version Incompatibility"),
      Self::CrashDetected => write!(f, "Crash Detected"),
      Self::UnsupportedEdition => write!(f, "Unsupported Edition"),
    }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepairSuggestion {
  pub priority: u8,
  pub description: String,
  pub automated: bool,
  pub category: IssueCategory,
}
