//! Embedded GGUF inference provider via `llama-cpp-2`.
//!
//! Implements `LlmProvider` for direct GGUF model loading without an
//! external Ollama server. The model file is loaded from disk into memory,
//! and inference runs in a `spawn_blocking` thread (LlamaContext is !Send).
//!
//! Key design decisions:
//!   - `LlamaBackend` is a process-global singleton via `OnceLock`
//!   - `LlamaModel` is wrapped in `Arc` for cloning into blocking closures
//!   - Windows >4GB models: `with_use_mmap(false)` workaround
//!   - All inference runs inside `tokio::task::spawn_blocking()`
//!   - SHA-256 verification at load time guards against "Mind the Gap" attacks

#[cfg(feature = "local-ml")]
use super::InferenceSource;
use super::{CompletionRequest, CompletionResponse, LlmError, LlmProvider, MessageRole};
#[cfg(feature = "local-ml")]
use llama_cpp_2::context::params::LlamaContextParams;
#[cfg(feature = "local-ml")]
use llama_cpp_2::llama_backend::LlamaBackend;
#[cfg(feature = "local-ml")]
use llama_cpp_2::llama_batch::LlamaBatch;
#[cfg(feature = "local-ml")]
use llama_cpp_2::model::params::LlamaModelParams;
#[cfg(feature = "local-ml")]
use llama_cpp_2::model::{AddBos, LlamaModel};
#[cfg(feature = "local-ml")]
use llama_cpp_2::sampling::LlamaSampler;
#[cfg(feature = "local-ml")]
use llama_cpp_2::token::LlamaToken;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
#[cfg(feature = "local-ml")]
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(feature = "local-ml")]
use std::sync::{Arc, OnceLock};
#[cfg(feature = "local-ml")]
use std::time::Instant;
#[cfg(any(debug_assertions, test))]
use tracing::warn;
use tracing::{debug, info};

// ---------------------------------------------------------------------------
// Backend singleton
// ---------------------------------------------------------------------------

/// Process-global llama.cpp backend. Initialized once, never dropped.
#[cfg(feature = "local-ml")]
static BACKEND: OnceLock<LlamaBackend> = OnceLock::new();

#[cfg(feature = "local-ml")]
fn get_backend() -> Result<&'static LlamaBackend, LlmError> {
  // OnceLock::get_or_try_init is unstable, so use get_or_init with a panic fallback.
  // LlamaBackend::init only fails in pathological environments (no allocator, etc.).
  Ok(BACKEND.get_or_init(|| {
    LlamaBackend::init().expect("llama.cpp backend initialization should not fail")
  }))
}

// ---------------------------------------------------------------------------
// GgufProvider
// ---------------------------------------------------------------------------

/// Embedded GGUF inference provider.
///
/// Loads GGUF model files directly from disk using llama-cpp-2.
/// No external process required — inference happens in-process.
///
/// Before loading any model, computes the file's SHA-256 hash and
/// compares it against the expected hash from the config manifest.
/// This prevents "Mind the Gap" attacks where malicious data is
/// injected into GGUF files between download and load.
pub struct GgufProvider {
  /// Directory containing GGUF model files.
  models_dir: PathBuf,
  /// Currently loaded model (None if no model loaded).
  #[cfg(feature = "local-ml")]
  model: Mutex<Option<Arc<LlamaModel>>>,
  /// Name of the currently loaded model file.
  loaded_model_name: Mutex<Option<String>>,
  /// Memory usage of the loaded model in bytes.
  loaded_memory_bytes: AtomicU64,
  /// Whether a model is currently loaded.
  is_loaded: AtomicBool,
  /// Context window size (tokens).
  context_size: u32,
  /// Number of GPU layers to offload (-1 = all).
  gpu_layers: i32,
  /// Expected SHA-256 hashes keyed by model tag (filename or tag).
  /// If a model tag is present here, its hash MUST match at load time.
  /// If absent, load proceeds with a warning (for backward compatibility).
  expected_hashes: Mutex<HashMap<String, String>>,
}

impl GgufProvider {
  /// Create a new GgufProvider.
  ///
  /// - `models_dir`: directory containing GGUF files
  /// - `context_size`: context window in tokens (default: 4096)
  /// - `gpu_layers`: layers to offload to GPU, -1 = all (Metal/CUDA)
  pub fn new(models_dir: PathBuf, context_size: u32, gpu_layers: i32) -> Self {
    Self {
      models_dir,
      #[cfg(feature = "local-ml")]
      model: Mutex::new(None),
      loaded_model_name: Mutex::new(None),
      loaded_memory_bytes: AtomicU64::new(0),
      is_loaded: AtomicBool::new(false),
      context_size,
      gpu_layers,
      expected_hashes: Mutex::new(HashMap::new()),
    }
  }

  /// Register an expected SHA-256 hash for a model tag.
  ///
  /// The hash must be a lowercase hex string (64 characters for SHA-256).
  /// When `load()` is called with this model tag, the file's hash will
  /// be verified against this value before loading into the inference engine.
  pub fn set_expected_hash(&self, model_tag: &str, sha256_hex: &str) {
    let mut hashes = self.expected_hashes.lock().expect("lock poisoned");
    hashes.insert(model_tag.to_string(), sha256_hex.to_lowercase());
  }

  /// Verify SHA-256 integrity of a GGUF file before loading.
  ///
  /// Reads the file in 8MB chunks to avoid loading multi-GB models
  /// entirely into memory just for hashing. Release builds fail closed when
  /// no expected SHA-256 hash is configured (#197).
  fn verify_integrity(&self, model_path: &Path, model_tag: &str) -> Result<(), LlmError> {
    let meta = std::fs::symlink_metadata(model_path)
      .map_err(|e| LlmError::LoadFailed(format!("cannot open for hash verification: {}", e)))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
      return Err(LlmError::LoadFailed(format!(
        "refusing to load symlink or non-regular GGUF model: {}",
        model_path.display()
      )));
    }
    #[cfg(windows)]
    {
      use std::os::windows::fs::MetadataExt;
      const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
      if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(LlmError::LoadFailed(format!(
          "refusing to load Windows reparse-point GGUF model: {}",
          model_path.display()
        )));
      }
    }

    let hashes = self.expected_hashes.lock().expect("lock poisoned");

    let expected = match hashes.get(model_tag) {
      Some(hash) => hash.clone(),
      None => {
        #[cfg(not(any(debug_assertions, test)))]
        {
          return Err(LlmError::LoadFailed(format!(
            "refusing to load GGUF model '{model_tag}' without a configured expected SHA-256 hash in release build"
          )));
        }
        #[cfg(any(debug_assertions, test))]
        {
          warn!(
              model = %model_tag,
              path = %model_path.display(),
              "no expected SHA-256 hash configured — skipping integrity check in debug/test build."
          );
          return Ok(());
        }
      }
    };
    drop(hashes);

    info!(
        model = %model_tag,
        path = %model_path.display(),
        "verifying GGUF file integrity (SHA-256)"
    );

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
      use std::os::unix::fs::OpenOptionsExt;
      opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts
      .open(model_path)
      .map_err(|e| LlmError::LoadFailed(format!("cannot open for hash verification: {}", e)))?;

    let mut reader = std::io::BufReader::with_capacity(8 * 1024 * 1024, file);
    let mut hasher = Sha256::new();

    std::io::copy(&mut reader, &mut hasher)
      .map_err(|e| LlmError::LoadFailed(format!("hash computation failed: {}", e)))?;

    let actual = format!("{:x}", hasher.finalize());

    if actual != expected {
      return Err(LlmError::IntegrityFailed {
        path: model_path.display().to_string(),
        expected,
        actual,
      });
    }

    info!(
        model = %model_tag,
        "GGUF integrity verified (SHA-256 match)"
    );
    Ok(())
  }

  /// Check if the models directory exists and embedded GGUF inference is compiled in.
  pub fn is_available_sync(&self) -> bool {
    cfg!(feature = "local-ml") && self.models_dir.is_dir()
  }

  /// Resolve and validate a model tag (config key or filename) to a full GGUF path (#197).
  ///
  /// Rejects `..`, control characters, Windows drive-relative/rooted relative
  /// tags (`\evil.gguf`, `D:evil.gguf`), symlinked ancestor directories under
  /// `models_dir`, and out-of-`models_dir` absolute paths in release builds.
  fn resolve_model_path_checked(&self, model_tag: &str) -> Result<PathBuf, LlmError> {
    if model_tag.is_empty() || model_tag.chars().any(|c| c.is_control()) {
      return Err(LlmError::LoadFailed(
        "invalid empty or control-character model tag".into(),
      ));
    }
    let path = Path::new(model_tag);
    if path
      .components()
      .any(|c| matches!(c, std::path::Component::ParentDir))
    {
      return Err(LlmError::LoadFailed(format!(
        "refusing path traversal in GGUF model tag: {model_tag}"
      )));
    }
    let resolved = if path.is_absolute() {
      #[cfg(not(any(debug_assertions, test)))]
      {
        if !path.starts_with(&self.models_dir) {
          return Err(LlmError::LoadFailed(format!(
            "refusing to load GGUF model outside models_dir in release build: {}",
            path.display()
          )));
        }
      }
      path.to_path_buf()
    } else {
      // Relative tags MUST consist solely of Normal/CurDir segments (blocks
      // Windows `\evil.gguf` RootDir and `D:evil.gguf` Prefix where
      // `is_absolute()` is false yet `Path::join` discards `models_dir`).
      if path.components().any(|c| {
        !matches!(
          c,
          std::path::Component::Normal(_) | std::path::Component::CurDir
        )
      }) || model_tag.contains(':')
        || model_tag.starts_with('\\')
        || model_tag.starts_with('/')
      {
        return Err(LlmError::LoadFailed(format!(
          "refusing rooted or drive-relative GGUF model tag: {model_tag}"
        )));
      }
      let joined = self.models_dir.join(path);
      // Verify no intermediate directory under models_dir is a symlink.
      if let Ok(rel) = joined.strip_prefix(&self.models_dir) {
        let mut cur = self.models_dir.clone();
        if let Ok(meta) = std::fs::symlink_metadata(&cur) {
          if meta.file_type().is_symlink() {
            return Err(LlmError::LoadFailed(
              "refusing to load GGUF model through symlinked models_dir".into(),
            ));
          }
        }
        for comp in rel.components() {
          if let std::path::Component::Normal(seg) = comp {
            cur.push(seg);
            if let Ok(meta) = std::fs::symlink_metadata(&cur) {
              if meta.file_type().is_symlink() {
                return Err(LlmError::LoadFailed(format!(
                  "refusing to traverse symlink in GGUF model path: {}",
                  cur.display()
                )));
              }
            }
          }
        }
      }
      joined
    };
    Ok(resolved)
  }

  /// Resolve a model tag (config key or filename) to a full GGUF path.
  #[cfg(test)]
  fn resolve_model_path(&self, model_tag: &str) -> PathBuf {
    self
      .resolve_model_path_checked(model_tag)
      .unwrap_or_else(|_| self.models_dir.join(model_tag))
  }

  /// Build a prompt string from completion request messages.
  #[cfg(any(feature = "local-ml", test))]
  fn build_prompt(request: &CompletionRequest) -> String {
    let mut prompt = String::new();

    if let Some(ref system) = request.system {
      prompt.push_str("<|im_start|>system\n");
      prompt.push_str(system);
      prompt.push_str("<|im_end|>\n");
    }

    for msg in &request.messages {
      let role = match msg.role {
        MessageRole::System => "system",
        MessageRole::User => "user",
        MessageRole::Assistant => "assistant",
      };
      prompt.push_str("<|im_start|>");
      prompt.push_str(role);
      prompt.push('\n');
      prompt.push_str(&msg.content);
      prompt.push_str("<|im_end|>\n");
    }

    // Prompt the model to generate an assistant response
    prompt.push_str("<|im_start|>assistant\n");
    prompt
  }
}

impl std::fmt::Debug for GgufProvider {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    let hash_count = self.expected_hashes.lock().map(|h| h.len()).unwrap_or(0);
    f.debug_struct("GgufProvider")
      .field("models_dir", &self.models_dir)
      .field("is_loaded", &self.is_loaded.load(Ordering::Acquire))
      .field("context_size", &self.context_size)
      .field("gpu_layers", &self.gpu_layers)
      .field("registered_hashes", &hash_count)
      .finish()
  }
}

impl LlmProvider for GgufProvider {
  fn load(
    &self,
    model_tag: &str,
  ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), LlmError>> + Send + '_>> {
    let tag = model_tag.to_string();
    Box::pin(async move {
      let model_path = self.resolve_model_path_checked(&tag)?;

      if !model_path.exists() {
        return Err(LlmError::LoadFailed(format!(
          "GGUF file not found: {}",
          model_path.display()
        )));
      }

      // Verify SHA-256 integrity off the Tokio async worker thread BEFORE
      // loading into the inference engine (multi-GB files would otherwise
      // starve Tokio workers, #204).
      let expected_hash = self
        .expected_hashes
        .lock()
        .expect("lock poisoned")
        .get(&tag)
        .cloned();
      let verify_path = model_path.clone();
      let verify_tag = tag.clone();
      let models_dir_clone = self.models_dir.clone();
      let file_size = tokio::task::spawn_blocking(move || -> Result<u64, LlmError> {
        let tmp_provider = GgufProvider::new(models_dir_clone, 0, 0);
        if let Some(ref h) = expected_hash {
          tmp_provider.set_expected_hash(&verify_tag, h);
        }
        tmp_provider.verify_integrity(&verify_path, &verify_tag)?;
        Ok(
          std::fs::symlink_metadata(&verify_path)
            .map(|m| m.len())
            .unwrap_or(0),
        )
      })
      .await
      .map_err(|e| LlmError::LoadFailed(format!("integrity verification task failed: {e}")))??;

      info!(
          model = %tag,
          path = %model_path.display(),
          size_mb = file_size / 1_048_576,
          "loading GGUF model"
      );

      #[cfg(not(feature = "local-ml"))]
      {
        let _ = (file_size, model_path);
        Err(LlmError::LoadFailed(
          "embedded GGUF inference requires the `local-ml` Cargo feature".into(),
        ))
      }

      #[cfg(feature = "local-ml")]
      {
        let gpu_layers = self.gpu_layers;
        let path_clone = model_path.clone();

        // LlamaModel::load_from_file is blocking — run in spawn_blocking
        let model = tokio::task::spawn_blocking(move || -> Result<LlamaModel, LlmError> {
          let backend = get_backend()?;

          let mut model_params = LlamaModelParams::default();
          model_params = model_params.with_n_gpu_layers(if gpu_layers < 0 {
            u32::MAX
          } else {
            gpu_layers as u32
          });

          // Windows >4GB workaround: disable mmap
          #[cfg(target_os = "windows")]
          {
            if file_size > 4 * 1024 * 1024 * 1024 {
              model_params = model_params.with_use_mmap(false);
            }
          }

          LlamaModel::load_from_file(backend, &path_clone, &model_params)
            .map_err(|e| LlmError::LoadFailed(format!("model load failed: {}", e)))
        })
        .await
        .map_err(|e| LlmError::LoadFailed(format!("spawn_blocking panicked: {}", e)))??;

        // Update state
        let model_arc = Arc::new(model);
        {
          let mut m = self.model.lock().expect("lock poisoned");
          *m = Some(model_arc);
        }
        {
          let mut name = self.loaded_model_name.lock().expect("lock poisoned");
          *name = Some(tag.clone());
        }
        self.loaded_memory_bytes.store(file_size, Ordering::Release);
        self.is_loaded.store(true, Ordering::Release);

        info!(
            model = %tag,
            size_mb = file_size / 1_048_576,
            "GGUF model loaded"
        );
        Ok(())
      }
    })
  }

  fn unload(
    &self,
  ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), LlmError>> + Send + '_>> {
    Box::pin(async move {
      let model_name = {
        let name = self.loaded_model_name.lock().expect("lock poisoned");
        name.clone()
      };

      if let Some(name) = &model_name {
        info!(model = %name, "unloading GGUF model");
      }

      // Drop the model to free memory
      #[cfg(feature = "local-ml")]
      {
        let mut m = self.model.lock().expect("lock poisoned");
        *m = None;
      }
      {
        let mut name = self.loaded_model_name.lock().expect("lock poisoned");
        *name = None;
      }
      self.loaded_memory_bytes.store(0, Ordering::Release);
      self.is_loaded.store(false, Ordering::Release);

      debug!("GGUF model unloaded");
      Ok(())
    })
  }

  fn complete(
    &self,
    request: &CompletionRequest,
  ) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<CompletionResponse, LlmError>> + Send + '_>,
  > {
    #[cfg(not(feature = "local-ml"))]
    {
      let _ = request;
      Box::pin(async { Err(LlmError::NotLoaded("no GGUF model loaded".into())) })
    }

    #[cfg(feature = "local-ml")]
    {
      let model_arc = {
        let m = self.model.lock().expect("lock poisoned");
        m.clone()
      };
      let model_name = {
        let n = self.loaded_model_name.lock().expect("lock poisoned");
        n.clone().unwrap_or_default()
      };
      let req = request.clone();
      let ctx_size = self.context_size;

      Box::pin(async move {
        let model = model_arc.ok_or_else(|| LlmError::NotLoaded("no GGUF model loaded".into()))?;

        let max_tokens = req.max_tokens;
        let temperature = req.temperature;
        let grammar = req.grammar.clone();
        let grammar_root = req.grammar_root.clone();
        let prompt = Self::build_prompt(&req);
        let name = model_name.clone();

        // All llama.cpp inference must run in spawn_blocking (LlamaContext is !Send)
        let start = Instant::now();
        let result =
          tokio::task::spawn_blocking(move || -> Result<(String, u32, u32), LlmError> {
            let backend = get_backend()?;

            // Create context
            let ctx_params = LlamaContextParams::default()
              .with_n_ctx(NonZeroU32::new(ctx_size))
              .with_n_batch(512);

            let mut ctx = model
              .new_context(backend, ctx_params)
              .map_err(|e| LlmError::InferenceFailed(format!("context creation failed: {}", e)))?;

            // Tokenize prompt
            let tokens = model
              .str_to_token(&prompt, AddBos::Always)
              .map_err(|e| LlmError::InferenceFailed(format!("tokenization failed: {}", e)))?;

            let prompt_tokens = tokens.len() as u32;

            // Decode prompt tokens in a batch
            let mut batch = LlamaBatch::new(ctx_size as usize, 1);
            for (i, &token) in tokens.iter().enumerate() {
              let is_last = i == tokens.len() - 1;
              batch
                .add(token, i as i32, &[0], is_last)
                .map_err(|e| LlmError::InferenceFailed(format!("batch add failed: {}", e)))?;
            }

            ctx
              .decode(&mut batch)
              .map_err(|e| LlmError::InferenceFailed(format!("prompt decode failed: {}", e)))?;

            // Set up sampler (with optional grammar constraint)
            let mut sampler = if let Some(ref grammar_str) = grammar {
              let root = grammar_root.as_deref().unwrap_or("root");
              let grammar_sampler =
                LlamaSampler::grammar(&model, grammar_str, root).map_err(|e| {
                  LlmError::InferenceFailed(format!("grammar creation failed: {}", e))
                })?;
              LlamaSampler::chain_simple(vec![
                grammar_sampler,
                LlamaSampler::temp(temperature),
                LlamaSampler::dist(42),
              ])
            } else {
              LlamaSampler::chain_simple([
                LlamaSampler::temp(temperature),
                LlamaSampler::dist(42), // seed for reproducibility
              ])
            };

            // Generate tokens
            let mut output_tokens: Vec<LlamaToken> = Vec::new();

            for (n_decoded, _) in (tokens.len() as i32..).zip(0..max_tokens) {
              let token = sampler.sample(&ctx, -1);

              // Check for EOS
              if model.is_eog_token(token) {
                break;
              }

              output_tokens.push(token);

              // Decode next token
              batch.clear();
              batch
                .add(token, n_decoded, &[0], true)
                .map_err(|e| LlmError::InferenceFailed(format!("batch add failed: {}", e)))?;

              ctx
                .decode(&mut batch)
                .map_err(|e| LlmError::InferenceFailed(format!("decode failed: {}", e)))?;
            }

            // Detokenize output
            let mut output_bytes: Vec<u8> = Vec::with_capacity(output_tokens.len() * 4);
            for token in &output_tokens {
              let piece = model
                .token_to_piece_bytes(*token, 32, false, None)
                .or_else(|_| model.token_to_piece_bytes(*token, 256, false, None))
                .map_err(|e| LlmError::InferenceFailed(format!("detokenize failed: {}", e)))?;
              output_bytes.extend_from_slice(&piece);
            }
            let output = String::from_utf8_lossy(&output_bytes).to_string();

            Ok((output, prompt_tokens, output_tokens.len() as u32))
          })
          .await
          .map_err(|e| LlmError::InferenceFailed(format!("spawn_blocking panicked: {}", e)))??;

        let (content, prompt_tokens, completion_tokens) = result;
        let duration_ms = start.elapsed().as_millis() as u64;

        debug!(
            model = %name,
            prompt_tokens,
            completion_tokens,
            duration_ms,
            "GGUF inference complete"
        );

        Ok(CompletionResponse {
          content,
          prompt_tokens,
          completion_tokens,
          duration_ms,
          model_name: name,
          source: InferenceSource::Local,
        })
      })
    }
  }

  fn memory_bytes(&self) -> u64 {
    self.loaded_memory_bytes.load(Ordering::Acquire)
  }

  fn is_loaded(&self) -> bool {
    self.is_loaded.load(Ordering::Acquire)
  }

  fn loaded_model_name(&self) -> Option<String> {
    self
      .loaded_model_name
      .lock()
      .expect("lock poisoned")
      .clone()
  }

  fn is_available(&self) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + '_>> {
    Box::pin(async move { self.is_available_sync() })
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use crate::hardware::HardwareTier;
  use crate::llm::RepairPhase;

  fn test_provider() -> GgufProvider {
    GgufProvider::new(PathBuf::from("/tmp/justfixit-test-models"), 4096, -1)
  }

  #[test]
  fn initial_state() {
    let provider = test_provider();
    assert!(!provider.is_loaded());
    assert_eq!(provider.memory_bytes(), 0);
    assert!(provider.loaded_model_name().is_none());
  }

  #[test]
  fn is_available_with_nonexistent_dir() {
    let provider = GgufProvider::new(PathBuf::from("/nonexistent/models/dir"), 4096, -1);
    assert!(!provider.is_available_sync());
  }

  #[test]
  fn is_available_with_real_dir() {
    let dir = tempfile::tempdir().unwrap();
    let provider = GgufProvider::new(dir.path().to_path_buf(), 4096, -1);
    assert_eq!(provider.is_available_sync(), cfg!(feature = "local-ml"));
  }

  #[tokio::test]
  async fn load_missing_model_fails() {
    let dir = tempfile::tempdir().unwrap();
    let provider = GgufProvider::new(dir.path().to_path_buf(), 4096, -1);

    let result = provider.load("nonexistent-model.gguf").await;
    assert!(result.is_err());
    match result.unwrap_err() {
      LlmError::LoadFailed(msg) => assert!(msg.contains("not found"), "msg: {}", msg),
      other => panic!("expected LoadFailed, got: {:?}", other),
    }
    assert!(!provider.is_loaded());
  }

  #[tokio::test]
  async fn unload_when_not_loaded() {
    let provider = test_provider();
    let result = provider.unload().await;
    assert!(result.is_ok());
    assert!(!provider.is_loaded());
  }

  #[tokio::test]
  async fn complete_without_model() {
    let provider = test_provider();
    let req = CompletionRequest {
      system: None,
      messages: vec![],
      max_tokens: 100,
      temperature: 0.0,
      phase: RepairPhase::Diagnose,
      tier: HardwareTier::Standard,
      grammar: None,
      grammar_root: None,
    };

    let result = provider.complete(&req).await;
    assert!(result.is_err());
    match result.unwrap_err() {
      LlmError::NotLoaded(_) => {} // expected
      other => panic!("expected NotLoaded, got: {:?}", other),
    }
  }

  #[test]
  fn resolve_model_path_relative() {
    let provider = GgufProvider::new(PathBuf::from("/models"), 4096, -1);
    let path = provider.resolve_model_path("qwen.gguf");
    assert_eq!(path, PathBuf::from("/models/qwen.gguf"));
  }

  #[test]
  fn resolve_model_path_absolute() {
    let provider = GgufProvider::new(PathBuf::from("/models"), 4096, -1);
    let path = provider.resolve_model_path("/other/dir/qwen.gguf");
    assert_eq!(path, PathBuf::from("/other/dir/qwen.gguf"));
  }

  #[test]
  fn resolve_model_path_rejects_traversal() {
    let provider = GgufProvider::new(PathBuf::from("/models"), 4096, -1);
    assert!(provider.resolve_model_path_checked("../evil.gguf").is_err());
    assert!(
      provider
        .resolve_model_path_checked("sub/../../evil.gguf")
        .is_err()
    );
    assert!(provider.resolve_model_path_checked("D:evil.gguf").is_err());
    assert!(provider.resolve_model_path_checked("\\evil.gguf").is_err());
    assert!(provider.resolve_model_path_checked("").is_err());
  }

  #[test]
  fn build_prompt_with_system_and_messages() {
    let req = CompletionRequest {
      system: Some("You are a diagnostic agent.".into()),
      messages: vec![crate::llm::Message {
        role: MessageRole::User,
        content: "My printer is broken.".into(),
      }],
      max_tokens: 100,
      temperature: 0.0,
      phase: RepairPhase::Diagnose,
      tier: HardwareTier::Standard,
      grammar: None,
      grammar_root: None,
    };

    let prompt = GgufProvider::build_prompt(&req);
    assert!(prompt.contains("<|im_start|>system"));
    assert!(prompt.contains("diagnostic agent"));
    assert!(prompt.contains("<|im_start|>user"));
    assert!(prompt.contains("printer is broken"));
    assert!(prompt.ends_with("<|im_start|>assistant\n"));
  }

  #[test]
  fn build_prompt_without_system() {
    let req = CompletionRequest {
      system: None,
      messages: vec![crate::llm::Message {
        role: MessageRole::User,
        content: "hello".into(),
      }],
      max_tokens: 100,
      temperature: 0.0,
      phase: RepairPhase::Triage,
      tier: HardwareTier::Constrained,
      grammar: None,
      grammar_root: None,
    };

    let prompt = GgufProvider::build_prompt(&req);
    assert!(!prompt.contains("<|im_start|>system"));
    assert!(prompt.contains("<|im_start|>user"));
  }

  #[test]
  fn debug_format() {
    let provider = test_provider();
    let debug_str = format!("{:?}", provider);
    assert!(debug_str.contains("GgufProvider"));
    assert!(debug_str.contains("context_size"));
  }

  #[test]
  fn completion_request_grammar_fields() {
    let req = CompletionRequest {
      system: None,
      messages: vec![],
      max_tokens: 100,
      temperature: 0.0,
      phase: RepairPhase::Diagnose,
      tier: HardwareTier::Standard,
      grammar: Some("root ::= \"hello\"".into()),
      grammar_root: Some("root".into()),
    };
    assert!(req.grammar.is_some());
    assert_eq!(req.grammar_root.as_deref(), Some("root"));
  }

  #[test]
  fn completion_request_grammar_none_by_default() {
    let req = CompletionRequest {
      system: None,
      messages: vec![],
      max_tokens: 100,
      temperature: 0.0,
      phase: RepairPhase::Diagnose,
      tier: HardwareTier::Standard,
      grammar: None,
      grammar_root: None,
    };
    assert!(req.grammar.is_none());
    assert!(req.grammar_root.is_none());
  }

  #[cfg(feature = "local-ml")]
  #[test]
  fn backend_initializes() {
    // Verify the llama.cpp backend can be initialized
    let result = get_backend();
    assert!(
      result.is_ok(),
      "backend should initialize: {:?}",
      result.err()
    );
  }

  // -----------------------------------------------------------------------
  // SHA-256 integrity verification tests
  // -----------------------------------------------------------------------

  fn compute_sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    format!("{:x}", hasher.finalize())
  }

  #[test]
  fn verify_integrity_valid_hash_passes() {
    let dir = tempfile::tempdir().unwrap();
    let model_path = dir.path().join("test-model.gguf");
    let content = b"GGUF fake model content for integrity test";
    std::fs::write(&model_path, content).unwrap();

    let expected_hash = compute_sha256_hex(content);
    let provider = GgufProvider::new(dir.path().to_path_buf(), 4096, -1);
    provider.set_expected_hash("test-model.gguf", &expected_hash);

    let result = provider.verify_integrity(&model_path, "test-model.gguf");
    assert!(result.is_ok(), "valid hash should pass: {:?}", result.err());
  }

  #[test]
  fn verify_integrity_tampered_file_fails() {
    let dir = tempfile::tempdir().unwrap();
    let model_path = dir.path().join("tampered.gguf");
    std::fs::write(&model_path, b"original content").unwrap();

    let original_hash = compute_sha256_hex(b"original content");
    let provider = GgufProvider::new(dir.path().to_path_buf(), 4096, -1);
    provider.set_expected_hash("tampered.gguf", &original_hash);

    // Tamper with the file after registering the hash
    std::fs::write(&model_path, b"TAMPERED content - Mind the Gap attack").unwrap();

    let result = provider.verify_integrity(&model_path, "tampered.gguf");
    assert!(result.is_err(), "tampered file should fail verification");
    match result.unwrap_err() {
      LlmError::IntegrityFailed {
        path,
        expected,
        actual,
      } => {
        assert!(path.contains("tampered.gguf"));
        assert_eq!(expected, original_hash);
        assert_ne!(actual, original_hash);
      }
      other => panic!("expected IntegrityFailed, got: {:?}", other),
    }
  }

  #[test]
  fn verify_integrity_no_hash_configured_passes_with_warning() {
    let dir = tempfile::tempdir().unwrap();
    let model_path = dir.path().join("no-hash.gguf");
    std::fs::write(&model_path, b"some content").unwrap();

    let provider = GgufProvider::new(dir.path().to_path_buf(), 4096, -1);
    // Do NOT register any expected hash

    let result = provider.verify_integrity(&model_path, "no-hash.gguf");
    assert!(
      result.is_ok(),
      "missing hash should pass (backward compat): {:?}",
      result.err()
    );
  }

  #[test]
  fn verify_integrity_file_not_found() {
    let dir = tempfile::tempdir().unwrap();
    let model_path = dir.path().join("missing.gguf");

    let provider = GgufProvider::new(dir.path().to_path_buf(), 4096, -1);
    provider.set_expected_hash("missing.gguf", "abc123");

    let result = provider.verify_integrity(&model_path, "missing.gguf");
    assert!(result.is_err());
    match result.unwrap_err() {
      LlmError::LoadFailed(msg) => {
        assert!(msg.contains("cannot open"), "msg: {}", msg);
      }
      other => panic!("expected LoadFailed, got: {:?}", other),
    }
  }

  #[test]
  fn verify_integrity_case_insensitive_hash() {
    let dir = tempfile::tempdir().unwrap();
    let model_path = dir.path().join("case-test.gguf");
    let content = b"case sensitivity test";
    std::fs::write(&model_path, content).unwrap();

    let expected_hash = compute_sha256_hex(content).to_uppercase();
    let provider = GgufProvider::new(dir.path().to_path_buf(), 4096, -1);
    // set_expected_hash lowercases internally
    provider.set_expected_hash("case-test.gguf", &expected_hash);

    let result = provider.verify_integrity(&model_path, "case-test.gguf");
    assert!(
      result.is_ok(),
      "uppercase hash should match: {:?}",
      result.err()
    );
  }

  #[test]
  fn set_expected_hash_overwrites() {
    let provider = test_provider();
    provider.set_expected_hash("model.gguf", "aaaa");
    provider.set_expected_hash("model.gguf", "bbbb");

    let hashes = provider.expected_hashes.lock().unwrap();
    assert_eq!(hashes.get("model.gguf").unwrap(), "bbbb");
  }

  #[tokio::test]
  async fn load_with_valid_hash_proceeds() {
    // This test creates a file that is NOT a valid GGUF, so load will
    // fail at the llama.cpp parse stage — but it should pass the
    // integrity check first.
    let dir = tempfile::tempdir().unwrap();
    let model_path = dir.path().join("fake.gguf");
    let content = b"not a real GGUF file but passes hash check";
    std::fs::write(&model_path, content).unwrap();

    let expected_hash = compute_sha256_hex(content);
    let provider = GgufProvider::new(dir.path().to_path_buf(), 4096, -1);
    provider.set_expected_hash("fake.gguf", &expected_hash);

    let result = provider.load("fake.gguf").await;
    // Should fail at model load (not a real GGUF), NOT at integrity check
    assert!(result.is_err());
    match result.unwrap_err() {
      LlmError::LoadFailed(msg) => {
        assert!(
          !msg.contains("integrity"),
          "should fail at model load, not integrity: {}",
          msg
        );
        #[cfg(not(feature = "local-ml"))]
        assert!(
          msg.contains("local-ml"),
          "without local-ml feature, should fail at feature gate after integrity check: {}",
          msg
        );
      }
      other => panic!("expected LoadFailed from model parse, got: {:?}", other),
    }
  }

  #[tokio::test]
  async fn load_with_wrong_hash_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let model_path = dir.path().join("bad-hash.gguf");
    std::fs::write(&model_path, b"some content").unwrap();

    let provider = GgufProvider::new(dir.path().to_path_buf(), 4096, -1);
    provider.set_expected_hash(
      "bad-hash.gguf",
      "0000000000000000000000000000000000000000000000000000000000000000",
    );

    let result = provider.load("bad-hash.gguf").await;
    assert!(result.is_err());
    match result.unwrap_err() {
      LlmError::IntegrityFailed {
        path,
        expected,
        actual,
      } => {
        assert!(path.contains("bad-hash.gguf"));
        assert_eq!(
          expected,
          "0000000000000000000000000000000000000000000000000000000000000000"
        );
        assert_ne!(actual, expected);
      }
      other => panic!("expected IntegrityFailed, got: {:?}", other),
    }
    assert!(
      !provider.is_loaded(),
      "model should NOT be loaded after integrity failure"
    );
  }

  #[tokio::test]
  async fn load_without_hash_proceeds() {
    // When no hash is registered, load should proceed (backward compat).
    // Will still fail at model parse since it's not a real GGUF.
    let dir = tempfile::tempdir().unwrap();
    let model_path = dir.path().join("no-verify.gguf");
    std::fs::write(&model_path, b"not real GGUF").unwrap();

    let provider = GgufProvider::new(dir.path().to_path_buf(), 4096, -1);
    // No hash registered

    let result = provider.load("no-verify.gguf").await;
    assert!(result.is_err());
    // Should fail at model load stage, not integrity
    match result.unwrap_err() {
      LlmError::LoadFailed(msg) => {
        assert!(
          !msg.contains("integrity"),
          "should not be an integrity error: {}",
          msg
        );
        #[cfg(not(feature = "local-ml"))]
        assert!(
          msg.contains("local-ml"),
          "without local-ml feature, should fail at feature gate: {}",
          msg
        );
      }
      other => panic!("expected LoadFailed, got: {:?}", other),
    }
  }

  #[test]
  fn debug_format_shows_hash_count() {
    let provider = test_provider();
    provider.set_expected_hash("a.gguf", "aaa");
    provider.set_expected_hash("b.gguf", "bbb");
    let debug_str = format!("{:?}", provider);
    assert!(
      debug_str.contains("registered_hashes: 2"),
      "debug: {}",
      debug_str
    );
  }
}
