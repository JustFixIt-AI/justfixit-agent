//! On-device `Phi-4` & local model triage router (`ADR-021` / `FEAT-029`).
//!
//! Responsibilities & security boundaries:
//! - Defines [`LocalModelSpec`] and [`LocalModelCatalog`], including the
//!   `Phi-4` 14B Q4 GGUF and INT4 ONNX entries aligned to
//!   [`HardwareTier::Comfortable`] with a mandatory `available_ram_bytes >= 10 GiB`
//!   gate, plus `Phi-4-mini` 3.8B Q4 GGUF for [`HardwareTier::Standard`].
//! - Verifies local model artifacts before loading via [`verify_local_model_artifact`]:
//!   - Rejects symlinks, Windows reparse points, and non-regular files using
//!     `O_NOFOLLOW | O_NONBLOCK` (Unix) / `FILE_FLAG_OPEN_REPARSE_POINT` (Windows)
//!     plus open-handle metadata re-checks.
//!   - Enforces hard `max_size_bytes` and exact `expected_size_bytes` bounds during
//!     streaming reads to prevent oversized-file DoS or TOCTOU file growth.
//!   - Enforces exact constant-time `SHA-256` (and optional `SHA-384`) verification.
//!   - Supports optional or mandatory `ADR-019` Hybrid v2 (`ML-DSA-87 + ECDSA P-384`)
//!     signature verification over canonical artifact metadata under
//!     [`HybridDomain::Manifest`]. Whenever a Hybrid v2 signature is present on a
//!     spec, it MUST verify (fail closed even if `require_hybrid_v2` is `false`).
//! - Implements [`OnDeviceTriageRouter`] integrating with [`LlmProvider`] for
//!   offline/privacy-first basic triage (`driver`, `network`, `software`,
//!   `storage`, `security`, `unknown`), enforcing strict zero-shell output
//!   validation, mandatory model unload before `RepairPhase::Execution`, and
//!   fail-closed fallback to cloud diagnosis when hardware tier/RAM is insufficient
//!   or artifact verification fails (never egressing in `LocalOnlyStrict` mode).

use super::{
  CompletionRequest, CompletionResponse, LlmError, LlmProvider, Message, MessageRole, RepairPhase,
};
use crate::hardware::HardwareTier;
use justfixit_jfx::{HybridDomain, HybridPublicKeyV2, SignatureEnvelopeV2, verify_hybrid_v2};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tracing::{info, warn};

// ---------------------------------------------------------------------------
// Validated Constants (Zero Bare Magic Literals)
// ---------------------------------------------------------------------------

/// One gibibyte (`1,073,741,824` bytes).
pub const GIB: u64 = 1024 * 1024 * 1024;

/// Mandatory minimum available RAM (`10 GiB`) before loading `Phi-4` 14B Q4 weights (`ADR-021` §2.2).
pub const PHI4_14B_MIN_AVAILABLE_RAM_BYTES: u64 = 10 * GIB;

/// Minimum available RAM (`3 GiB`) before loading `Phi-4-mini` 3.8B Q4 weights.
pub const PHI4_MINI_MIN_AVAILABLE_RAM_BYTES: u64 = 3 * GIB;

/// Default minimum local triage confidence before escalating to cloud (when permitted).
pub const DEFAULT_MIN_TRIAGE_CONFIDENCE: f32 = 0.60;

/// Maximum permitted triage rationale length in bytes.
pub const MAX_TRIAGE_RATIONALE_BYTES: usize = 2_048;

/// Hard maximum raw JSON payload size (`64 KiB`) accepted by `parse_and_validate_triage_output`.
pub const MAX_TRIAGE_RAW_JSON_BYTES: usize = 64 * 1024;

/// Maximum permitted number of candidate catalog IDs emitted by local triage.
pub const MAX_CANDIDATE_CATALOG_IDS: usize = 16;

/// Streaming read buffer size (`64 KiB`) used during artifact digest verification.
const HASH_READ_BUFFER_BYTES: usize = 64 * 1024;

/// Default max tokens requested for on-device JSON triage classification.
const DEFAULT_TRIAGE_MAX_TOKENS: u32 = 512;

/// GBNF grammar constraining on-device local triage strictly to a `TriageClassification` JSON object.
pub const TRIAGE_GBNF_GRAMMAR: &str = r#"root ::= "{" ws "\"category\"" ws ":" ws category "," ws "\"confidence\"" ws ":" ws number "," ws "\"requires_cloud_escalation\"" ws ":" ws boolean "," ws "\"candidate_catalog_ids\"" ws ":" ws string-array "," ws "\"rationale_summary\"" ws ":" ws string ws "}"
category ::= "\"driver\"" | "\"network\"" | "\"software\"" | "\"storage\"" | "\"security\"" | "\"unknown\""
boolean ::= "true" | "false"
number ::= ("0" ("." [0-9]+)?) | ("1" (".0")?)
string-array ::= "[" ws (string (ws "," ws string)*)? ws "]"
string ::= "\"" ([^"\\\x00-\x1f] | "\\" ["\\/bfnrt])* "\""
ws ::= [ \t\n\r]*
"#;

/// System prompt enforcing strict JSON triage output with zero shell commands.
const TRIAGE_SYSTEM_PROMPT: &str = "You are the justfixit.AI offline triage classifier. \
Classify the reported system symptom strictly into JSON matching TriageClassification \
with category in [driver, network, software, storage, security, unknown], confidence in [0.0, 1.0], \
requires_cloud_escalation boolean, candidate_catalog_ids array, and concise rationale_summary. \
NEVER output shell commands, bash, powershell, cmd, or RUN_COMMAND.";

// ---------------------------------------------------------------------------
// Local Model Spec & Catalog
// ---------------------------------------------------------------------------

/// Runtime engine backing on-device inference (zero shell invocation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalRuntimeBackend {
  LlamaCppGguf,
  OnnxRuntimeGenAi,
  LocalOllamaLoopback,
}

/// Cryptographically pinned specification for a local on-device model artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalModelSpec {
  /// Stable catalog identifier (e.g., `"phi-4-14b-q4_k_m"`).
  pub model_id: String,
  /// Human-readable display name.
  pub display_name: String,
  /// Model family identifier (e.g., `"phi-4"`, `"phi-4-mini"`).
  pub family: String,
  /// Permissive open-source license identifier (e.g., `"MIT"`).
  pub license: String,
  /// Local runtime backend executing this artifact.
  pub backend: LocalRuntimeBackend,
  /// Relative filename inside the agent's verified models directory.
  pub filename: String,
  /// Minimum required [`HardwareTier`] (`Constrained`, `Standard`, or `Comfortable`).
  pub min_tier: HardwareTier,
  /// Minimum available system RAM in bytes required before loading this model.
  pub min_available_ram_bytes: u64,
  /// Exact expected file size in bytes (`0` skips exact check while still enforcing `max_size_bytes`).
  pub expected_size_bytes: u64,
  /// Hard maximum file size ceiling in bytes enforced during streaming verification.
  pub max_size_bytes: u64,
  /// Required lowercase 64-hex `SHA-256` digest of the artifact file.
  pub expected_sha256_hex: String,
  /// Optional lowercase 96-hex `SHA-384` digest (`ADR-019` alignment).
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub expected_sha384_hex: Option<String>,
  /// Optional `ADR-019` Hybrid v2 (`ML-DSA-87 + ECDSA P-384`) signature envelope
  /// over [`build_model_artifact_signing_payload`] under [`HybridDomain::Manifest`].
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub hybrid_v2_signature: Option<SignatureEnvelopeV2>,
}

/// Verified catalog of supported on-device models with hardware-tier selection.
#[derive(Debug, Clone)]
pub struct LocalModelCatalog {
  models: Vec<LocalModelSpec>,
}

impl LocalModelCatalog {
  /// Build the default `ADR-021` local model catalog containing `Phi-4` 14B
  /// (GGUF + ONNX, gated on `HardwareTier::Comfortable` and `>= 10 GiB` available RAM)
  /// and `Phi-4-mini` 3.8B Q4 GGUF (`HardwareTier::Standard`, `>= 3 GiB` available RAM).
  ///
  /// Note: Default entries intentionally carry empty `expected_sha256_hex` so
  /// [`verify_local_model_artifact`] fails closed until a signed release manifest
  /// pins real upstream artifact digests.
  pub fn default_catalog() -> Self {
    Self {
      models: vec![
        LocalModelSpec {
          model_id: "phi-4-14b-q4_k_m".to_string(),
          display_name: "Phi-4 14B (Q4_K_M GGUF)".to_string(),
          family: "phi-4".to_string(),
          license: "MIT".to_string(),
          backend: LocalRuntimeBackend::LlamaCppGguf,
          filename: "phi-4-14b-q4_k_m.gguf".to_string(),
          min_tier: HardwareTier::Comfortable,
          min_available_ram_bytes: PHI4_14B_MIN_AVAILABLE_RAM_BYTES,
          expected_size_bytes: 0,
          max_size_bytes: 10 * GIB,
          expected_sha256_hex: String::new(),
          expected_sha384_hex: None,
          hybrid_v2_signature: None,
        },
        LocalModelSpec {
          model_id: "phi-4-14b-int4-onnx".to_string(),
          display_name: "Phi-4 14B (INT4 ONNX)".to_string(),
          family: "phi-4".to_string(),
          license: "MIT".to_string(),
          backend: LocalRuntimeBackend::OnnxRuntimeGenAi,
          filename: "phi-4-14b-int4.onnx".to_string(),
          min_tier: HardwareTier::Comfortable,
          min_available_ram_bytes: PHI4_14B_MIN_AVAILABLE_RAM_BYTES,
          expected_size_bytes: 0,
          max_size_bytes: 10 * GIB,
          expected_sha256_hex: String::new(),
          expected_sha384_hex: None,
          hybrid_v2_signature: None,
        },
        LocalModelSpec {
          model_id: "phi-4-mini-3.8b-q4_k_m".to_string(),
          display_name: "Phi-4-mini 3.8B (Q4_K_M GGUF)".to_string(),
          family: "phi-4-mini".to_string(),
          license: "MIT".to_string(),
          backend: LocalRuntimeBackend::LlamaCppGguf,
          filename: "phi-4-mini-3.8b-q4_k_m.gguf".to_string(),
          min_tier: HardwareTier::Standard,
          min_available_ram_bytes: PHI4_MINI_MIN_AVAILABLE_RAM_BYTES,
          expected_size_bytes: 0,
          max_size_bytes: 4 * GIB,
          expected_sha256_hex: String::new(),
          expected_sha384_hex: None,
          hybrid_v2_signature: None,
        },
      ],
    }
  }

  /// Create a catalog from an explicit list of model specifications.
  pub fn new(models: Vec<LocalModelSpec>) -> Self {
    Self { models }
  }

  /// Return all model specifications in this catalog.
  pub fn models(&self) -> &[LocalModelSpec] {
    &self.models
  }

  /// Look up a model specification by `model_id`.
  pub fn get(&self, model_id: &str) -> Option<&LocalModelSpec> {
    self.models.iter().find(|spec| spec.model_id == model_id)
  }

  /// Insert or replace a model specification keyed by `model_id`.
  pub fn upsert(&mut self, spec: LocalModelSpec) {
    if let Some(existing) = self.models.iter_mut().find(|m| m.model_id == spec.model_id) {
      *existing = spec;
    } else {
      self.models.push(spec);
    }
  }

  /// Select the highest-capability eligible model for the current machine's
  /// `(tier, available_ram_bytes)` and [`RepairPhase`].
  ///
  /// Enforces `ADR-021` §2.2 invariants:
  /// - Returns `None` during [`RepairPhase::Execution`] and [`RepairPhase::Idle`]
  ///   (mandatory memory relief window — local models must stay unloaded).
  /// - `Phi-4` 14B requires BOTH `tier >= HardwareTier::Comfortable` AND
  ///   `available_ram_bytes >= 10 GiB`.
  /// - Falls back cleanly to smaller eligible models (e.g., `Phi-4-mini`) or `None`
  ///   when RAM or tier is insufficient.
  pub fn select_for_hardware(
    &self,
    tier: HardwareTier,
    available_ram_bytes: u64,
    phase: RepairPhase,
  ) -> Option<&LocalModelSpec> {
    if matches!(phase, RepairPhase::Execution | RepairPhase::Idle) {
      return None;
    }

    self
      .models
      .iter()
      .filter(|spec| tier >= spec.min_tier && available_ram_bytes >= spec.min_available_ram_bytes)
      .max_by(|a, b| {
        a.min_tier
          .cmp(&b.min_tier)
          .then_with(|| a.min_available_ram_bytes.cmp(&b.min_available_ram_bytes))
          .then_with(|| backend_priority(a.backend).cmp(&backend_priority(b.backend)))
      })
  }
}

fn backend_priority(backend: LocalRuntimeBackend) -> u8 {
  match backend {
    LocalRuntimeBackend::LlamaCppGguf => 3,
    LocalRuntimeBackend::OnnxRuntimeGenAi => 2,
    LocalRuntimeBackend::LocalOllamaLoopback => 1,
  }
}

// ---------------------------------------------------------------------------
// Cryptographic Artifact Verification (O_NOFOLLOW + SHA-256 + Hybrid v2)
// ---------------------------------------------------------------------------

/// Proof record returned after [`verify_local_model_artifact`] succeeds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedLocalArtifact {
  pub model_id: String,
  pub local_path: PathBuf,
  pub size_bytes: u64,
  pub sha256_hex: String,
  pub sha384_hex: String,
  pub hybrid_v2_verified: bool,
  pub verified_key_id: Option<String>,
}

/// Construct the canonical metadata-bound byte payload signed under
/// [`HybridDomain::Manifest`] (`justfixit-manifest-v2\n`) for a local model artifact.
pub fn build_model_artifact_signing_payload(
  model_id: &str,
  filename: &str,
  size_bytes: u64,
  sha256_hex: &str,
  sha384_hex: &str,
) -> Vec<u8> {
  format!(
    "{model_id}\n{filename}\n{size_bytes}\n{}\n{}\n",
    sha256_hex.to_ascii_lowercase(),
    sha384_hex.to_ascii_lowercase()
  )
  .into_bytes()
}

fn is_valid_hex_digest(hex: &str, expected_len: usize) -> bool {
  hex.len() == expected_len && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn hex_encode_lower(bytes: &[u8]) -> String {
  let mut out = String::with_capacity(bytes.len() * 2);
  for b in bytes {
    out.push_str(&format!("{b:02x}"));
  }
  out
}

fn integrity_err(path: &Path, expected: impl Into<String>, actual: impl Into<String>) -> LlmError {
  LlmError::IntegrityFailed {
    path: path.display().to_string(),
    expected: expected.into(),
    actual: actual.into(),
  }
}

fn is_symlink_or_reparse_point(meta: &std::fs::Metadata) -> bool {
  if meta.file_type().is_symlink() {
    return true;
  }
  #[cfg(windows)]
  {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
      return true;
    }
  }
  false
}

fn contains_ascii_control(s: &str) -> bool {
  s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// Verify a local on-device model artifact fail-closed before loading it into any
/// inference engine.
///
/// Security invariants enforced in order:
/// 1. `spec.model_id` and `spec.filename` must be non-empty and free of ASCII control
///    characters (preventing newline injection into canonical Hybrid v2 signing payloads),
///    `spec.expected_sha256_hex` must be a valid 64-character hex string, and
///    `spec.max_size_bytes > 0` (refuses unpinned specs).
/// 2. Pre-open `symlink_metadata` check rejects symlinks, directories, FIFOs, and
///    Windows reparse points (including NTFS directory junctions).
/// 3. Opens the file with `O_NOFOLLOW | O_NONBLOCK` (Unix) or
///    `FILE_FLAG_OPEN_REPARSE_POINT` (Windows) and re-checks the opened handle's
///    metadata via `is_symlink_or_reparse_point` to close symlink/reparse TOCTOU gaps.
/// 4. Streams file bytes while enforcing `total_bytes <= spec.max_size_bytes` and
///    exact `expected_size_bytes` (when non-zero), computing `SHA-256` and `SHA-384`.
/// 5. Compares digests in constant time (`subtle::ConstantTimeEq`).
/// 6. Verifies `ADR-019` Hybrid v2 (`ML-DSA-87 + ECDSA P-384`) signature under
///    [`HybridDomain::Manifest`] whenever `spec.hybrid_v2_signature` is `Some(_)`
///    or `require_hybrid_v2` is `true`.
pub fn verify_local_model_artifact(
  artifact_path: &Path,
  spec: &LocalModelSpec,
  trusted_hybrid_v2_keys: &[HybridPublicKeyV2],
  require_hybrid_v2: bool,
) -> Result<VerifiedLocalArtifact, LlmError> {
  if spec.model_id.is_empty()
    || contains_ascii_control(&spec.model_id)
    || spec.filename.is_empty()
    || contains_ascii_control(&spec.filename)
  {
    return Err(integrity_err(
      artifact_path,
      "non-empty control-character-free model_id and filename",
      "empty or control-character-bearing model_id/filename",
    ));
  }
  if !is_valid_hex_digest(&spec.expected_sha256_hex, 64) {
    return Err(integrity_err(
      artifact_path,
      "valid 64-hex SHA-256 digest",
      "missing or malformed expected_sha256_hex",
    ));
  }
  if let Some(ref expected_384) = spec.expected_sha384_hex {
    if !is_valid_hex_digest(expected_384, 96) {
      return Err(integrity_err(
        artifact_path,
        "valid 96-hex SHA-384 digest",
        "malformed expected_sha384_hex",
      ));
    }
  }
  if spec.max_size_bytes == 0
    || (spec.expected_size_bytes > 0 && spec.expected_size_bytes > spec.max_size_bytes)
  {
    return Err(integrity_err(
      artifact_path,
      "max_size_bytes >= expected_size_bytes > 0",
      format!(
        "expected_size_bytes={}, max_size_bytes={}",
        spec.expected_size_bytes, spec.max_size_bytes
      ),
    ));
  }

  // 1. Pre-open symlink / reparse-point / non-regular check.
  let pre_meta = std::fs::symlink_metadata(artifact_path)
    .map_err(|e| integrity_err(artifact_path, "existing regular model file", e.to_string()))?;
  if is_symlink_or_reparse_point(&pre_meta) || !pre_meta.file_type().is_file() {
    return Err(integrity_err(
      artifact_path,
      "regular non-symlink/non-reparse file",
      "symlink, reparse point, or non-regular file",
    ));
  }

  // 2. Open atomically without following symlinks/reparse points.
  let mut opts = std::fs::OpenOptions::new();
  opts.read(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
  }
  #[cfg(windows)]
  {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
  }

  let mut file = match opts.open(artifact_path) {
    Ok(f) => f,
    #[cfg(unix)]
    Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
      return Err(integrity_err(
        artifact_path,
        "regular non-symlink file",
        "symlink rejected by O_NOFOLLOW (ELOOP)",
      ));
    }
    Err(e) => {
      return Err(integrity_err(
        artifact_path,
        "readable regular model file",
        e.to_string(),
      ));
    }
  };

  // 3. Re-verify opened file handle metadata (closes TOCTOU swap window).
  let fd_meta = file
    .metadata()
    .map_err(|e| integrity_err(artifact_path, "valid file metadata", e.to_string()))?;
  if is_symlink_or_reparse_point(&fd_meta) {
    return Err(integrity_err(
      artifact_path,
      "regular non-symlink/non-reparse file",
      "symlink or Windows reparse point on open handle",
    ));
  }
  if !fd_meta.file_type().is_file() {
    return Err(integrity_err(
      artifact_path,
      "regular file",
      "non-regular file on open handle",
    ));
  }
  if fd_meta.len() > spec.max_size_bytes {
    return Err(integrity_err(
      artifact_path,
      format!("<= {} bytes", spec.max_size_bytes),
      format!("{} bytes (oversized)", fd_meta.len()),
    ));
  }
  if spec.expected_size_bytes > 0 && fd_meta.len() != spec.expected_size_bytes {
    return Err(integrity_err(
      artifact_path,
      format!("{} bytes", spec.expected_size_bytes),
      format!("{} bytes", fd_meta.len()),
    ));
  }

  // 4. Stream-hash while enforcing hard size ceiling against concurrent file growth.
  let mut sha256_hasher = Sha256::new();
  let mut sha384_hasher = Sha384::new();
  let mut buf = vec![0u8; HASH_READ_BUFFER_BYTES];
  let mut total_bytes: u64 = 0;

  loop {
    let n = file
      .read(&mut buf)
      .map_err(|e| integrity_err(artifact_path, "readable byte stream", e.to_string()))?;
    if n == 0 {
      break;
    }
    total_bytes = total_bytes.saturating_add(n as u64);
    if total_bytes > spec.max_size_bytes {
      return Err(integrity_err(
        artifact_path,
        format!("<= {} bytes", spec.max_size_bytes),
        format!(">{total_bytes} bytes (oversized during read)"),
      ));
    }
    let chunk = &buf[..n];
    sha256_hasher.update(chunk);
    sha384_hasher.update(chunk);
  }

  if spec.expected_size_bytes > 0 && total_bytes != spec.expected_size_bytes {
    return Err(integrity_err(
      artifact_path,
      format!("{} bytes", spec.expected_size_bytes),
      format!("{total_bytes} bytes"),
    ));
  }

  let actual_sha256 = hex_encode_lower(&sha256_hasher.finalize());
  let expected_sha256 = spec.expected_sha256_hex.to_ascii_lowercase();
  if !bool::from(actual_sha256.as_bytes().ct_eq(expected_sha256.as_bytes())) {
    return Err(integrity_err(artifact_path, expected_sha256, actual_sha256));
  }

  let actual_sha384 = hex_encode_lower(&sha384_hasher.finalize());
  if let Some(ref expected_384_raw) = spec.expected_sha384_hex {
    let expected_384 = expected_384_raw.to_ascii_lowercase();
    if !bool::from(actual_sha384.as_bytes().ct_eq(expected_384.as_bytes())) {
      return Err(integrity_err(artifact_path, expected_384, actual_sha384));
    }
  }

  // 5. Optional / required ADR-019 Hybrid v2 (`ML-DSA-87 + ECDSA P-384`) signature check.
  //    If a signature envelope is present, it MUST verify even if `require_hybrid_v2` is false.
  let (hybrid_v2_verified, verified_key_id) = match spec.hybrid_v2_signature.as_ref() {
    Some(envelope) => {
      let payload = build_model_artifact_signing_payload(
        &spec.model_id,
        &spec.filename,
        total_bytes,
        &actual_sha256,
        &actual_sha384,
      );
      let key_id = verify_hybrid_v2(
        HybridDomain::Manifest,
        &payload,
        envelope,
        trusted_hybrid_v2_keys,
      )
      .map_err(|e| {
        integrity_err(
          artifact_path,
          "valid Hybrid v2 (ML-DSA-87 + ECDSA P-384) signature",
          e.to_string(),
        )
      })?;
      (true, Some(key_id))
    }
    None if require_hybrid_v2 => {
      return Err(integrity_err(
        artifact_path,
        "required Hybrid v2 (ML-DSA-87 + ECDSA P-384) signature",
        "missing hybrid_v2_signature",
      ));
    }
    None => (false, None),
  };

  Ok(VerifiedLocalArtifact {
    model_id: spec.model_id.clone(),
    local_path: artifact_path.to_path_buf(),
    size_bytes: total_bytes,
    sha256_hex: actual_sha256,
    sha384_hex: actual_sha384,
    hybrid_v2_verified,
    verified_key_id,
  })
}

// ---------------------------------------------------------------------------
// On-Device Triage Types & Strict Output Validation
// ---------------------------------------------------------------------------

/// Diagnostic triage domains classified locally by `Phi-4` / `Phi-4-mini`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriageCategory {
  Driver,
  Network,
  Software,
  Storage,
  Security,
  Unknown,
}

impl std::fmt::Display for TriageCategory {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Driver => write!(f, "driver"),
      Self::Network => write!(f, "network"),
      Self::Software => write!(f, "software"),
      Self::Storage => write!(f, "storage"),
      Self::Security => write!(f, "security"),
      Self::Unknown => write!(f, "unknown"),
    }
  }
}

/// Strict structured output from on-device triage inference (zero raw shell).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TriageClassification {
  pub category: TriageCategory,
  pub confidence: f32,
  pub requires_cloud_escalation: bool,
  pub candidate_catalog_ids: Vec<String>,
  pub rationale_summary: String,
}

/// Privacy & connectivity policy controlling local-vs-cloud triage routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentInferencePolicy {
  /// Privacy-first strict mode: NEVER fall back or egress to cloud.
  LocalOnlyStrict,
  /// Prefer verified local inference; fail closed to cloud diagnosis when
  /// hardware is insufficient, artifact fails verification, or escalation is needed.
  LocalFirstWithCloudFallback,
  /// Prefer cloud when online; use verified local inference only when offline.
  CloudPrimaryWithLocalOfflineFallback,
}

/// Result of routing a triage request through [`OnDeviceTriageRouter`].
#[derive(Debug, Clone)]
pub enum TriageRouteOutcome {
  /// Handled locally by a verified on-device model.
  Local {
    classification: TriageClassification,
    response: CompletionResponse,
    model_id: String,
    artifact_verified: bool,
  },
  /// Fail-closed fallback to cloud diagnosis (only emitted when policy allows cloud).
  CloudFallback { reason: String },
}

fn contains_forbidden_shell_marker(text: &str) -> bool {
  let lower = text.to_ascii_lowercase();
  const FORBIDDEN_MARKERS: &[&str] = &[
    "run_command",
    "exec_shell",
    "spawn_shell",
    "system_exec",
    "exec_command",
    "run_shell",
    "bash -c",
    "bash -lc",
    "sh -c",
    "sh -ec",
    "zsh -c",
    "/bin/sh",
    "/bin/bash",
    "/usr/bin/sh",
    "/usr/bin/bash",
    "powershell",
    "pwsh",
    "cmd /c",
    "cmd /k",
    "cmd.exe",
    "invoke-expression",
    "$(",
    "`",
  ];
  FORBIDDEN_MARKERS
    .iter()
    .any(|marker| lower.contains(marker))
}

fn is_valid_catalog_id(id: &str) -> bool {
  !id.is_empty()
    && id.len() <= 128
    && !id.contains("..")
    && id
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Parse and strictly validate JSON triage output from an on-device model.
///
/// Fails closed on oversized payloads (`> 64 KiB`), malformed JSON, unknown fields,
/// non-finite or out-of-range confidence, invalid catalog IDs, or any embedded raw
/// shell command markers.
pub fn parse_and_validate_triage_output(raw: &str) -> Result<TriageClassification, LlmError> {
  if raw.len() > MAX_TRIAGE_RAW_JSON_BYTES {
    return Err(LlmError::InferenceFailed(format!(
      "local triage JSON output exceeds maximum size ({} > {MAX_TRIAGE_RAW_JSON_BYTES} bytes)",
      raw.len()
    )));
  }

  let parsed: TriageClassification = serde_json::from_str(raw.trim()).map_err(|e| {
    LlmError::InferenceFailed(format!("invalid local triage classification JSON: {e}"))
  })?;

  if !parsed.confidence.is_finite() || !(0.0..=1.0).contains(&parsed.confidence) {
    return Err(LlmError::InferenceFailed(format!(
      "triage confidence out of range [0.0, 1.0]: {}",
      parsed.confidence
    )));
  }
  if parsed.rationale_summary.trim().is_empty()
    || parsed.rationale_summary.len() > MAX_TRIAGE_RATIONALE_BYTES
  {
    return Err(LlmError::InferenceFailed(
      "triage rationale_summary is empty or exceeds maximum length".into(),
    ));
  }
  if contains_forbidden_shell_marker(&parsed.rationale_summary) {
    return Err(LlmError::InferenceFailed(
      "rejected local triage output containing forbidden shell syntax".into(),
    ));
  }
  if parsed.candidate_catalog_ids.len() > MAX_CANDIDATE_CATALOG_IDS {
    return Err(LlmError::InferenceFailed(format!(
      "too many candidate_catalog_ids ({} > {MAX_CANDIDATE_CATALOG_IDS})",
      parsed.candidate_catalog_ids.len()
    )));
  }
  for id in &parsed.candidate_catalog_ids {
    if !is_valid_catalog_id(id) || contains_forbidden_shell_marker(id) {
      return Err(LlmError::InferenceFailed(format!(
        "rejected invalid candidate_catalog_id '{id}'"
      )));
    }
  }

  Ok(parsed)
}

fn resolve_safe_artifact_path(models_dir: &Path, filename: &str) -> Result<PathBuf, LlmError> {
  if filename.is_empty()
    || filename.chars().any(|c| c.is_control())
    || filename.contains(':')
    || filename.starts_with('/')
    || filename.starts_with('\\')
  {
    return Err(integrity_err(
      models_dir,
      "safe relative model filename",
      format!("invalid filename '{filename}'"),
    ));
  }

  let rel = Path::new(filename);
  if rel.is_absolute() || rel.components().any(|c| !matches!(c, Component::Normal(_))) {
    return Err(integrity_err(
      models_dir,
      "single-level or nested relative normal path",
      format!("path traversal or rooted filename '{filename}'"),
    ));
  }

  // Reject symlinked or NTFS-junction/reparse-point models_dir and intermediate directories.
  if let Ok(meta) = std::fs::symlink_metadata(models_dir) {
    if is_symlink_or_reparse_point(&meta) {
      return Err(integrity_err(
        models_dir,
        "non-symlink/non-reparse models_dir",
        "symlink or reparse point models_dir",
      ));
    }
  }

  let mut cur = models_dir.to_path_buf();
  for comp in rel.components() {
    if let Component::Normal(seg) = comp {
      cur.push(seg);
      if let Ok(meta) = std::fs::symlink_metadata(&cur) {
        if is_symlink_or_reparse_point(&meta) {
          return Err(integrity_err(
            &cur,
            "non-symlink/non-reparse artifact path component",
            "symlink or reparse point path component",
          ));
        }
      }
    }
  }

  Ok(cur)
}

// ---------------------------------------------------------------------------
// OnDeviceTriageRouter
// ---------------------------------------------------------------------------

/// Configuration for [`OnDeviceTriageRouter`].
#[derive(Debug, Clone)]
pub struct OnDeviceRouterConfig {
  pub models_dir: PathBuf,
  pub policy: AgentInferencePolicy,
  pub trusted_hybrid_v2_keys: Vec<HybridPublicKeyV2>,
  pub require_hybrid_v2: bool,
  pub min_confidence_threshold: f32,
}

impl OnDeviceRouterConfig {
  /// Validate configuration fail-closed before constructing [`OnDeviceTriageRouter`].
  pub fn validate(&self) -> Result<(), LlmError> {
    if self.models_dir.as_os_str().is_empty() {
      return Err(LlmError::LoadFailed("models_dir must not be empty".into()));
    }
    if !self.min_confidence_threshold.is_finite()
      || !(0.0..=1.0).contains(&self.min_confidence_threshold)
    {
      return Err(LlmError::LoadFailed(format!(
        "min_confidence_threshold must be in [0.0, 1.0], got {}",
        self.min_confidence_threshold
      )));
    }
    if self.require_hybrid_v2 && self.trusted_hybrid_v2_keys.is_empty() {
      return Err(LlmError::LoadFailed(
        "require_hybrid_v2 is true but no trusted_hybrid_v2_keys were configured".into(),
      ));
    }
    Ok(())
  }
}

/// On-device privacy-first triage router coordinating [`LocalModelCatalog`],
/// cryptographic artifact verification, and an [`LlmProvider`] backend.
pub struct OnDeviceTriageRouter {
  provider: Arc<dyn LlmProvider>,
  catalog: LocalModelCatalog,
  config: OnDeviceRouterConfig,
}

impl std::fmt::Debug for OnDeviceTriageRouter {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("OnDeviceTriageRouter")
      .field("models_dir", &self.config.models_dir)
      .field("policy", &self.config.policy)
      .field("require_hybrid_v2", &self.config.require_hybrid_v2)
      .field("catalog_models", &self.catalog.models().len())
      .finish()
  }
}

impl OnDeviceTriageRouter {
  /// Create a validated [`OnDeviceTriageRouter`], failing closed on unsafe config.
  pub fn new(
    provider: Arc<dyn LlmProvider>,
    catalog: LocalModelCatalog,
    config: OnDeviceRouterConfig,
  ) -> Result<Self, LlmError> {
    config.validate()?;
    Ok(Self {
      provider,
      catalog,
      config,
    })
  }

  /// Return the active privacy/connectivity policy.
  pub const fn policy(&self) -> AgentInferencePolicy {
    self.config.policy
  }

  /// Return the active model catalog.
  pub const fn catalog(&self) -> &LocalModelCatalog {
    &self.catalog
  }

  /// Select the best eligible local model for `(tier, available_ram_bytes, phase)`
  /// and cryptographically verify its on-disk artifact before loading.
  pub fn select_verified_model(
    &self,
    tier: HardwareTier,
    available_ram_bytes: u64,
    phase: RepairPhase,
  ) -> Result<(&LocalModelSpec, VerifiedLocalArtifact), LlmError> {
    let spec = self
      .catalog
      .select_for_hardware(tier, available_ram_bytes, phase)
      .ok_or_else(|| {
        LlmError::CloudFallbackRequired(format!(
          "no eligible local model for tier={tier}, available_ram_mb={}, phase={phase}",
          available_ram_bytes / (1024 * 1024)
        ))
      })?;

    let artifact_path = resolve_safe_artifact_path(&self.config.models_dir, &spec.filename)?;
    let verified = verify_local_model_artifact(
      &artifact_path,
      spec,
      &self.config.trusted_hybrid_v2_keys,
      self.config.require_hybrid_v2,
    )?;

    Ok((spec, verified))
  }

  /// Unload any active on-device model prior to `RepairPhase::Execution` so OS
  /// memory pressure cannot destabilize JFX execution or snapshot rollback (`ADR-021` §2.2).
  pub async fn prepare_for_execution(&self) -> Result<(), LlmError> {
    if self.provider.is_loaded() {
      info!("unloading local on-device model before RepairPhase::Execution");
      self.provider.unload().await?;
    }
    Ok(())
  }

  /// Run offline/privacy-first basic triage (`driver` / `network` / `software` /
  /// `storage` / `security` / `unknown`).
  ///
  /// Fail-closed behavior:
  /// - Never loads a model whose `SHA-256` or Hybrid v2 verification fails.
  /// - In `LocalFirstWithCloudFallback` (or `CloudPrimaryWithLocalOfflineFallback`),
  ///   falls back cleanly to `TriageRouteOutcome::CloudFallback` when hardware tier/RAM
  ///   is insufficient or artifact verification fails and `cloud_reachable` is `true`.
  /// - In `LocalOnlyStrict`, NEVER returns `CloudFallback` — returns the underlying
  ///   [`LlmError`] instead so zero diagnostic data can egress to external APIs.
  pub async fn triage(
    &self,
    symptoms: &str,
    tier: HardwareTier,
    available_ram_bytes: u64,
    cloud_reachable: bool,
  ) -> Result<TriageRouteOutcome, LlmError> {
    let trimmed = symptoms.trim();
    if trimmed.is_empty() {
      return Err(LlmError::InferenceFailed(
        "triage symptom description must not be empty".into(),
      ));
    }

    if self.config.policy == AgentInferencePolicy::CloudPrimaryWithLocalOfflineFallback
      && cloud_reachable
    {
      return Ok(TriageRouteOutcome::CloudFallback {
        reason: "cloud primary policy active while online".to_string(),
      });
    }

    // Step 1: Select model for hardware tier + RAM and verify cryptographic integrity
    // off the async worker thread so multi-GB SHA-256/SHA-384 hashing never starves Tokio.
    let spec = match self
      .catalog
      .select_for_hardware(tier, available_ram_bytes, RepairPhase::Triage)
      .cloned()
    {
      Some(s) => s,
      None => {
        let err = LlmError::CloudFallbackRequired(format!(
          "no eligible local model for tier={tier}, available_ram_mb={}, phase={}",
          available_ram_bytes / (1024 * 1024),
          RepairPhase::Triage
        ));
        warn!(error = %err, tier = %tier, "on-device model selection failed");
        return self.handle_local_failure(err, cloud_reachable);
      }
    };

    let models_dir = self.config.models_dir.clone();
    let trusted_keys = self.config.trusted_hybrid_v2_keys.clone();
    let require_v2 = self.config.require_hybrid_v2;
    let spec_for_verify = spec.clone();
    let verify_result = tokio::task::spawn_blocking(move || {
      let artifact_path = resolve_safe_artifact_path(&models_dir, &spec_for_verify.filename)?;
      verify_local_model_artifact(&artifact_path, &spec_for_verify, &trusted_keys, require_v2)
    })
    .await
    .map_err(|e| LlmError::LoadFailed(format!("artifact verification task failed: {e}")))
    .and_then(|res| res);

    let verified = match verify_result {
      Ok(v) => v,
      Err(err) => {
        warn!(error = %err, tier = %tier, "on-device model verification failed");
        return self.handle_local_failure(err, cloud_reachable);
      }
    };

    // Step 2: Ensure backend availability and load verified artifact.
    if !self.provider.is_available().await {
      let err = LlmError::Unavailable("local LLM provider backend unavailable".into());
      return self.handle_local_failure(err, cloud_reachable);
    }

    let needs_load = self.provider.loaded_model_name().as_deref() != Some(spec.filename.as_str());
    if needs_load {
      if self.provider.is_loaded() {
        self.provider.unload().await?;
      }
      if let Err(err) = self.provider.load(&spec.filename).await {
        warn!(model = %spec.model_id, error = %err, "failed to load verified local model");
        return self.handle_local_failure(err, cloud_reachable);
      }
    }

    // Step 3: Execute GBNF-constrained deterministic triage inference.
    let request = CompletionRequest {
      system: Some(TRIAGE_SYSTEM_PROMPT.to_string()),
      messages: vec![Message {
        role: MessageRole::User,
        content: trimmed.to_string(),
      }],
      max_tokens: DEFAULT_TRIAGE_MAX_TOKENS,
      temperature: 0.0,
      phase: RepairPhase::Triage,
      tier,
      grammar: Some(TRIAGE_GBNF_GRAMMAR.to_string()),
      grammar_root: Some("root".to_string()),
    };

    let response = match self.provider.complete(&request).await {
      Ok(resp) => resp,
      Err(err) => {
        warn!(model = %spec.model_id, error = %err, "local triage inference failed");
        return self.handle_local_failure(err, cloud_reachable);
      }
    };

    // Step 4: Parse and strictly validate JSON triage classification (zero raw shell).
    let classification = match parse_and_validate_triage_output(&response.content) {
      Ok(c) => c,
      Err(err) => {
        warn!(model = %spec.model_id, error = %err, "rejected unsafe or malformed local triage output");
        return self.handle_local_failure(err, cloud_reachable);
      }
    };

    // Step 5: Escalate low-confidence or cloud-requested results when policy permits cloud.
    let should_escalate = classification.requires_cloud_escalation
      || classification.confidence < self.config.min_confidence_threshold;
    if should_escalate
      && self.config.policy != AgentInferencePolicy::LocalOnlyStrict
      && cloud_reachable
    {
      return Ok(TriageRouteOutcome::CloudFallback {
        reason: format!(
          "local triage requested cloud escalation (category={}, confidence={:.2})",
          classification.category, classification.confidence
        ),
      });
    }

    info!(
      model = %verified.model_id,
      category = %classification.category,
      confidence = classification.confidence,
      hybrid_v2 = verified.hybrid_v2_verified,
      "completed verified on-device triage"
    );

    Ok(TriageRouteOutcome::Local {
      classification,
      response,
      model_id: verified.model_id,
      artifact_verified: true,
    })
  }

  fn handle_local_failure(
    &self,
    err: LlmError,
    cloud_reachable: bool,
  ) -> Result<TriageRouteOutcome, LlmError> {
    if self.config.policy == AgentInferencePolicy::LocalOnlyStrict || !cloud_reachable {
      return Err(err);
    }
    Ok(TriageRouteOutcome::CloudFallback {
      reason: err.to_string(),
    })
  }
}

// ---------------------------------------------------------------------------
// Deterministic Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use crate::llm::InferenceSource;
  use justfixit_jfx::{HybridKeyPairV2, sign_hybrid_v2};
  use std::future::Future;
  use std::pin::Pin;
  use std::sync::Mutex;
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

  struct MockLocalProvider {
    available: AtomicBool,
    loaded: AtomicBool,
    loaded_name: Mutex<Option<String>>,
    next_response: Mutex<Result<String, String>>,
    load_calls: AtomicUsize,
    unload_calls: AtomicUsize,
  }

  impl MockLocalProvider {
    fn new(response_json: &str) -> Self {
      Self {
        available: AtomicBool::new(true),
        loaded: AtomicBool::new(false),
        loaded_name: Mutex::new(None),
        next_response: Mutex::new(Ok(response_json.to_string())),
        load_calls: AtomicUsize::new(0),
        unload_calls: AtomicUsize::new(0),
      }
    }
  }

  impl LlmProvider for MockLocalProvider {
    fn load(
      &self,
      model_tag: &str,
    ) -> Pin<Box<dyn Future<Output = Result<(), LlmError>> + Send + '_>> {
      let tag = model_tag.to_string();
      Box::pin(async move {
        self.load_calls.fetch_add(1, Ordering::SeqCst);
        self.loaded.store(true, Ordering::SeqCst);
        *self.loaded_name.lock().expect("lock") = Some(tag);
        Ok(())
      })
    }

    fn unload(&self) -> Pin<Box<dyn Future<Output = Result<(), LlmError>> + Send + '_>> {
      Box::pin(async move {
        self.unload_calls.fetch_add(1, Ordering::SeqCst);
        self.loaded.store(false, Ordering::SeqCst);
        *self.loaded_name.lock().expect("lock") = None;
        Ok(())
      })
    }

    fn complete(
      &self,
      request: &CompletionRequest,
    ) -> Pin<Box<dyn Future<Output = Result<CompletionResponse, LlmError>> + Send + '_>> {
      assert!(request.grammar.is_some(), "triage must pass GBNF grammar");
      let res = self.next_response.lock().expect("lock").clone();
      let model_name = self
        .loaded_name
        .lock()
        .expect("lock")
        .clone()
        .unwrap_or_default();
      Box::pin(async move {
        match res {
          Ok(content) => Ok(CompletionResponse {
            content,
            prompt_tokens: 48,
            completion_tokens: 32,
            duration_ms: 42,
            model_name,
            source: InferenceSource::Local,
          }),
          Err(msg) => Err(LlmError::InferenceFailed(msg)),
        }
      })
    }

    fn memory_bytes(&self) -> u64 {
      if self.loaded.load(Ordering::SeqCst) {
        2 * GIB
      } else {
        0
      }
    }

    fn is_loaded(&self) -> bool {
      self.loaded.load(Ordering::SeqCst)
    }

    fn loaded_model_name(&self) -> Option<String> {
      self.loaded_name.lock().expect("lock").clone()
    }

    fn is_available(&self) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
      let avail = self.available.load(Ordering::SeqCst);
      Box::pin(async move { avail })
    }
  }

  fn write_pinned_test_artifact(
    dir: &Path,
    filename: &str,
    contents: &[u8],
    keypair: Option<&HybridKeyPairV2>,
    min_tier: HardwareTier,
    min_ram: u64,
  ) -> (PathBuf, LocalModelSpec) {
    let path = dir.join(filename);
    std::fs::write(&path, contents).expect("write test artifact");
    let sha256_hex = hex_encode_lower(&Sha256::digest(contents));
    let sha384_hex = hex_encode_lower(&Sha384::digest(contents));
    let model_id = "phi-4-14b-q4_k_m".to_string();
    let sig = keypair.map(|kp| {
      let payload = build_model_artifact_signing_payload(
        &model_id,
        filename,
        contents.len() as u64,
        &sha256_hex,
        &sha384_hex,
      );
      sign_hybrid_v2(HybridDomain::Manifest, &payload, kp).expect("sign hybrid v2")
    });

    let spec = LocalModelSpec {
      model_id,
      display_name: "Phi-4 14B (Q4_K_M GGUF)".to_string(),
      family: "phi-4".to_string(),
      license: "MIT".to_string(),
      backend: LocalRuntimeBackend::LlamaCppGguf,
      filename: filename.to_string(),
      min_tier,
      min_available_ram_bytes: min_ram,
      expected_size_bytes: contents.len() as u64,
      max_size_bytes: 1024 * 1024,
      expected_sha256_hex: sha256_hex,
      expected_sha384_hex: Some(sha384_hex),
      hybrid_v2_signature: sig,
    };
    (path, spec)
  }

  #[test]
  fn default_catalog_aligns_phi4_14b_to_comfortable_and_10gib_ram_gate() {
    let catalog = LocalModelCatalog::default_catalog();
    let phi4 = catalog.get("phi-4-14b-q4_k_m").expect("phi-4 entry");
    assert_eq!(phi4.min_tier, HardwareTier::Comfortable);
    assert_eq!(phi4.min_available_ram_bytes, 10 * GIB);

    // Comfortable + 10 GiB -> selects Phi-4 14B
    let selected = catalog
      .select_for_hardware(HardwareTier::Comfortable, 10 * GIB, RepairPhase::Triage)
      .expect("phi-4 selected");
    assert_eq!(selected.model_id, "phi-4-14b-q4_k_m");

    // Comfortable + 9 GiB (< 10 GiB gate!) -> falls back to Phi-4-mini 3.8B
    let fallback = catalog
      .select_for_hardware(HardwareTier::Comfortable, 9 * GIB, RepairPhase::Triage)
      .expect("phi-4-mini selected");
    assert_eq!(fallback.model_id, "phi-4-mini-3.8b-q4_k_m");

    // Standard + 12 GiB -> still cannot load Phi-4 14B (requires Comfortable), picks mini
    let std_sel = catalog
      .select_for_hardware(HardwareTier::Standard, 12 * GIB, RepairPhase::Triage)
      .expect("phi-4-mini selected on Standard");
    assert_eq!(std_sel.model_id, "phi-4-mini-3.8b-q4_k_m");

    // Constrained -> returns None (cloud fallback required)
    assert!(
      catalog
        .select_for_hardware(HardwareTier::Constrained, 12 * GIB, RepairPhase::Triage)
        .is_none()
    );

    // RepairPhase::Execution -> ALWAYS returns None (mandatory unload / memory relief)
    assert!(
      catalog
        .select_for_hardware(HardwareTier::Comfortable, 32 * GIB, RepairPhase::Execution)
        .is_none()
    );
  }

  #[test]
  fn verify_artifact_succeeds_with_sha256_and_hybrid_v2_signature() {
    let dir = tempfile::tempdir().expect("tempdir");
    let kp = HybridKeyPairV2::generate("model-manifest-v2").expect("keygen");
    let (path, spec) = write_pinned_test_artifact(
      dir.path(),
      "phi-4-14b-q4_k_m.gguf",
      b"GGUF-synthetic-weights-payload",
      Some(&kp),
      HardwareTier::Comfortable,
      10 * GIB,
    );

    let verified =
      verify_local_model_artifact(&path, &spec, std::slice::from_ref(kp.public_key()), true)
        .expect("verified artifact");
    assert_eq!(verified.model_id, "phi-4-14b-q4_k_m");
    assert!(verified.hybrid_v2_verified);
    assert_eq!(
      verified.verified_key_id.as_deref(),
      Some("model-manifest-v2")
    );
  }

  #[test]
  fn verify_artifact_rejects_sha256_mismatch_tampered_sig_and_oversized_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let kp = HybridKeyPairV2::generate("model-manifest-v2").expect("keygen");
    let other_kp = HybridKeyPairV2::generate("other-key").expect("other keygen");
    let (path, mut spec) = write_pinned_test_artifact(
      dir.path(),
      "phi-4-14b-q4_k_m.gguf",
      b"GGUF-original-weights",
      Some(&kp),
      HardwareTier::Comfortable,
      10 * GIB,
    );

    // 1. Untrusted Hybrid v2 key MUST fail closed even when require_hybrid_v2 == false!
    let err_untrusted = verify_local_model_artifact(
      &path,
      &spec,
      std::slice::from_ref(other_kp.public_key()),
      false,
    )
    .unwrap_err();
    assert!(matches!(err_untrusted, LlmError::IntegrityFailed { .. }));

    // 2. Oversized file exceeds max_size_bytes
    spec.max_size_bytes = 8;
    spec.expected_size_bytes = 0;
    let err_oversized =
      verify_local_model_artifact(&path, &spec, std::slice::from_ref(kp.public_key()), false)
        .unwrap_err();
    assert!(matches!(err_oversized, LlmError::IntegrityFailed { .. }));

    // 3. Tampered file fails SHA-256 verification
    spec.max_size_bytes = 1024;
    std::fs::write(&path, b"GGUF-tampered-weights").expect("tamper");
    let err_hash =
      verify_local_model_artifact(&path, &spec, std::slice::from_ref(kp.public_key()), false)
        .unwrap_err();
    assert!(matches!(err_hash, LlmError::IntegrityFailed { .. }));
  }

  #[cfg(unix)]
  #[test]
  fn verify_artifact_rejects_symlink_via_o_nofollow() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().expect("tempdir");
    let (real_path, mut spec) = write_pinned_test_artifact(
      dir.path(),
      "real-model.gguf",
      b"GGUF-real-bytes",
      None,
      HardwareTier::Comfortable,
      10 * GIB,
    );
    let link_path = dir.path().join("linked-model.gguf");
    symlink(&real_path, &link_path).expect("create symlink");
    spec.filename = "linked-model.gguf".to_string();

    let err = verify_local_model_artifact(&link_path, &spec, &[], false).unwrap_err();
    assert!(matches!(err, LlmError::IntegrityFailed { .. }));
  }

  #[tokio::test]
  async fn on_device_router_classifies_offline_triage_and_unloads_for_execution() {
    let dir = tempfile::tempdir().expect("tempdir");
    let kp = HybridKeyPairV2::generate("triage-v2").expect("keygen");
    let (_path, spec) = write_pinned_test_artifact(
      dir.path(),
      "phi-4-14b-q4_k_m.gguf",
      b"GGUF-verified-phi4",
      Some(&kp),
      HardwareTier::Comfortable,
      10 * GIB,
    );

    let triage_json = r#"{"category":"network","confidence":0.92,"requires_cloud_escalation":false,"candidate_catalog_ids":["net.dns.flush-cache"],"rationale_summary":"DNS resolver cache corruption detected on local interface."}"#;
    let provider = Arc::new(MockLocalProvider::new(triage_json));
    let router = OnDeviceTriageRouter::new(
      provider.clone(),
      LocalModelCatalog::new(vec![spec]),
      OnDeviceRouterConfig {
        models_dir: dir.path().to_path_buf(),
        policy: AgentInferencePolicy::LocalFirstWithCloudFallback,
        trusted_hybrid_v2_keys: vec![kp.public_key().clone()],
        require_hybrid_v2: true,
        min_confidence_threshold: DEFAULT_MIN_TRIAGE_CONFIDENCE,
      },
    )
    .expect("router");

    let outcome = router
      .triage(
        "DNS lookups failing while gateway ping succeeds",
        HardwareTier::Comfortable,
        12 * GIB,
        false, // offline!
      )
      .await
      .expect("offline local triage succeeds");

    match outcome {
      TriageRouteOutcome::Local {
        classification,
        model_id,
        artifact_verified,
        ..
      } => {
        assert_eq!(classification.category, TriageCategory::Network);
        assert_eq!(model_id, "phi-4-14b-q4_k_m");
        assert!(artifact_verified);
        assert_eq!(
          classification.candidate_catalog_ids,
          vec!["net.dns.flush-cache"]
        );
      }
      TriageRouteOutcome::CloudFallback { reason } => {
        panic!("expected local triage, got cloud fallback: {reason}");
      }
    }
    assert!(provider.is_loaded());

    // Mandatory unload before RepairPhase::Execution
    router
      .prepare_for_execution()
      .await
      .expect("unload for execution");
    assert!(!provider.is_loaded());
    assert_eq!(provider.unload_calls.load(Ordering::SeqCst), 1);
  }

  #[tokio::test]
  async fn on_device_router_falls_back_to_cloud_on_insufficient_hardware_or_corrupt_artifact() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (path, spec) = write_pinned_test_artifact(
      dir.path(),
      "phi-4-14b-q4_k_m.gguf",
      b"GGUF-verified-phi4",
      None,
      HardwareTier::Comfortable,
      10 * GIB,
    );

    let provider = Arc::new(MockLocalProvider::new(
      r#"{"category":"driver","confidence":0.9,"requires_cloud_escalation":false,"candidate_catalog_ids":[],"rationale_summary":"GPU driver reset"}"#,
    ));
    let router = OnDeviceTriageRouter::new(
      provider.clone(),
      LocalModelCatalog::new(vec![spec]),
      OnDeviceRouterConfig {
        models_dir: dir.path().to_path_buf(),
        policy: AgentInferencePolicy::LocalFirstWithCloudFallback,
        trusted_hybrid_v2_keys: vec![],
        require_hybrid_v2: false,
        min_confidence_threshold: DEFAULT_MIN_TRIAGE_CONFIDENCE,
      },
    )
    .expect("router");

    // 1. Insufficient RAM (< 10 GiB) -> CloudFallback, NEVER loads model
    let ram_outcome = router
      .triage(
        "Display driver stopped responding",
        HardwareTier::Comfortable,
        8 * GIB,
        true,
      )
      .await
      .expect("cloud fallback");
    assert!(matches!(
      ram_outcome,
      TriageRouteOutcome::CloudFallback { .. }
    ));
    assert_eq!(provider.load_calls.load(Ordering::SeqCst), 0);

    // 2. Corrupt on-disk weights -> CloudFallback, NEVER loads unverified weights
    std::fs::write(&path, b"CORRUPTED-WEIGHTS").expect("corrupt file");
    let corrupt_outcome = router
      .triage(
        "Display driver stopped responding",
        HardwareTier::Comfortable,
        16 * GIB,
        true,
      )
      .await
      .expect("cloud fallback on corrupt artifact");
    assert!(matches!(
      corrupt_outcome,
      TriageRouteOutcome::CloudFallback { .. }
    ));
    assert_eq!(provider.load_calls.load(Ordering::SeqCst), 0);
  }

  #[tokio::test]
  async fn local_only_strict_never_falls_back_to_cloud_and_rejects_shell_output() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (_path, spec) = write_pinned_test_artifact(
      dir.path(),
      "phi-4-14b-q4_k_m.gguf",
      b"GGUF-verified-phi4",
      None,
      HardwareTier::Comfortable,
      10 * GIB,
    );

    // Model attempts to smuggle powershell in rationale_summary
    let malicious_json = r#"{"category":"security","confidence":0.95,"requires_cloud_escalation":false,"candidate_catalog_ids":[],"rationale_summary":"Run powershell -EncodedCommand ABC to fix"}"#;
    let provider = Arc::new(MockLocalProvider::new(malicious_json));
    let router = OnDeviceTriageRouter::new(
      provider,
      LocalModelCatalog::new(vec![spec]),
      OnDeviceRouterConfig {
        models_dir: dir.path().to_path_buf(),
        policy: AgentInferencePolicy::LocalOnlyStrict,
        trusted_hybrid_v2_keys: vec![],
        require_hybrid_v2: false,
        min_confidence_threshold: DEFAULT_MIN_TRIAGE_CONFIDENCE,
      },
    )
    .expect("router");

    // 1. Insufficient hardware in LocalOnlyStrict -> returns Err, NEVER CloudFallback
    let err_hw = router
      .triage("Disk SMART error", HardwareTier::Constrained, 2 * GIB, true)
      .await
      .unwrap_err();
    assert!(matches!(err_hw, LlmError::CloudFallbackRequired(_)));

    // 2. Shell output in LocalOnlyStrict -> rejected with InferenceFailed, NEVER returns classification
    let err_shell = router
      .triage(
        "Suspicious process",
        HardwareTier::Comfortable,
        16 * GIB,
        true,
      )
      .await
      .unwrap_err();
    assert!(matches!(err_shell, LlmError::InferenceFailed(_)));
  }

  #[test]
  fn verify_artifact_rejects_control_characters_in_model_id_or_filename() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (path, mut spec) = write_pinned_test_artifact(
      dir.path(),
      "phi-4-14b-q4_k_m.gguf",
      b"GGUF-valid-bytes",
      None,
      HardwareTier::Comfortable,
      10 * GIB,
    );

    spec.model_id = "phi-4\nevil-injected-line".to_string();
    let err_id = verify_local_model_artifact(&path, &spec, &[], false).unwrap_err();
    assert!(matches!(err_id, LlmError::IntegrityFailed { .. }));

    spec.model_id = "phi-4-14b-q4_k_m".to_string();
    spec.filename = "phi-4\nspoofed.gguf".to_string();
    let err_name = verify_local_model_artifact(&path, &spec, &[], false).unwrap_err();
    assert!(matches!(err_name, LlmError::IntegrityFailed { .. }));
  }

  #[test]
  fn parse_triage_output_enforces_size_cap_and_expanded_shell_markers() {
    let oversized = format!(
      r#"{{"category":"network","confidence":0.9,"requires_cloud_escalation":false,"candidate_catalog_ids":[],"rationale_summary":"{}"}}"#,
      "a".repeat(MAX_TRIAGE_RAW_JSON_BYTES + 16)
    );
    assert!(matches!(
      parse_and_validate_triage_output(&oversized),
      Err(LlmError::InferenceFailed(_))
    ));

    for marker in [
      "bash -lc id",
      "sh -ec whoami",
      "cmd /k dir",
      "EXEC_COMMAND",
      "RUN_SHELL",
      "/usr/bin/bash",
      "/usr/bin/sh",
    ] {
      let json = format!(
        r#"{{"category":"security","confidence":0.9,"requires_cloud_escalation":false,"candidate_catalog_ids":[],"rationale_summary":"Try {marker}"}}"#
      );
      assert!(
        matches!(
          parse_and_validate_triage_output(&json),
          Err(LlmError::InferenceFailed(_))
        ),
        "expected marker '{marker}' to be rejected"
      );
    }
  }
}
