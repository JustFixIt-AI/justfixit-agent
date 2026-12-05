use std::cmp::Ordering;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use tokio::sync::watch;

use crate::manifest::{self, Manifest, ManifestError};
use crate::platform;

/// Maximum downloaded size for the agent binary (256 MiB) and fix catalog (32 MiB) (#189).
pub const MAX_AGENT_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_CATALOG_BYTES: u64 = 32 * 1024 * 1024;

// Trusted Ed25519 key for agent-binary distribution.
//
// ROTATION COMPLETED 2026-08-24. The 2026-07-18 development key is gone: it was
// accepted for one release so that already-installed shells would keep working,
// and it is removed now because nothing is deployed that still needs it. Its
// private half could sign an agent binary this shell would have executed, which
// is the whole reason not to leave it lying in the trust list.
//
// Private half of the key below: held only in the maintainers' secret store. The
// maintainer-only release script signs official agent binaries with it.
const TRUSTED_SIGNING_KEYS: &[[u8; 32]] = &[PRIMARY_SIGNING_KEY];

/// Production key, generated 2026-08-24.
const PRIMARY_SIGNING_KEY: [u8; 32] = [
  0x14, 0x65, 0x8a, 0x85, 0x0f, 0x4c, 0xfc, 0xcb, 0x26, 0x34, 0xaa, 0x59, 0x6c, 0x4a, 0xf7, 0xb5,
  0x6a, 0x3e, 0xee, 0x7e, 0x11, 0x58, 0x36, 0x0c, 0x96, 0x87, 0x13, 0x8e, 0x0c, 0x69, 0x43, 0xcc,
];
#[derive(Debug, Clone, serde::Serialize)]
pub struct BootstrapStatus {
  pub stage: String,
  pub progress: f64,
  pub message: String,
  pub error: Option<String>,
  /// Where the user should go when the error is one they can act on — today
  /// only "your shell is too old". Comes from the manifest's `update_url`, so
  /// the destination is remote config rather than a constant in the binary
  /// that would need a release to change. `None` for every other state, and
  /// the UI shows no action button when it is `None`.
  pub update_url: Option<String>,
  /// Whether "Try Again" can possibly help. False for failures that are a
  /// property of the machine or the build rather than of this attempt — a shell
  /// below the minimum, a platform we do not ship. Offering a retry there is
  /// worse than offering nothing: it invites someone to sit through the same
  /// failure repeatedly and conclude the app is broken, rather than that their
  /// situation needs something else.
  pub retryable: bool,
  /// Bytes written so far for the download in flight. Zero when nothing is
  /// downloading. The UI shows these directly — a percentage alone cannot
  /// distinguish "stalled" from "slow" on a 15 MB engine download.
  pub downloaded_bytes: u64,
  /// Total expected bytes, or 0 when the server sends no Content-Length (in
  /// which case the UI falls back to showing only what has arrived).
  pub total_bytes: u64,
}

impl Default for BootstrapStatus {
  fn default() -> Self {
    Self {
      stage: "checking".into(),
      progress: 0.0,
      message: "Initializing...".into(),
      error: None,
      update_url: None,
      retryable: true,
      downloaded_bytes: 0,
      total_bytes: 0,
    }
  }
}

#[derive(Debug, thiserror::Error)]
#[allow(dead_code)]
pub enum BootstrapError {
  #[error("Manifest error: {0}")]
  Manifest(#[from] ManifestError),
  #[error("Download failed: {0}")]
  Download(String),
  #[error("SHA-256 verification failed for {0}")]
  ChecksumMismatch(String),
  #[error("Ed25519 signature verification failed for {0}")]
  SignatureMismatch(String),
  #[error("Platform {0} not found in manifest")]
  PlatformNotFound(String),
  #[error("Shell version {current} below minimum {required}")]
  ShellTooOld { current: String, required: String },
  #[error("IO error: {0}")]
  Io(#[from] std::io::Error),
  #[error("HTTP error: {0}")]
  Http(#[from] reqwest::Error),
}

/// URL/redirect trust boundary for a bootstrap component download (ADR-017).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DownloadTrustPolicy {
  /// Strictly first-party (`justfixit.ai` / `*.justfixit.ai`), used for catalogs.
  FirstPartyOnly,
  /// First-party OR scoped `github.com/JustFixIt-AI/.../releases/download/...`
  /// with redirects limited to official GitHub release-asset CDNs, used for
  /// signed binary/model artifacts.
  SignedArtifact,
}

pub struct BootstrapManager {
  status_tx: watch::Sender<BootstrapStatus>,
}

impl BootstrapManager {
  pub fn new() -> (Self, watch::Receiver<BootstrapStatus>) {
    let (tx, rx) = watch::channel(BootstrapStatus::default());
    (Self { status_tx: tx }, rx)
  }

  fn update_status(&self, stage: &str, progress: f64, message: &str) {
    self.emit(stage, progress, message, 0, 0);
  }

  /// Same as `update_status` but carries byte counts for an in-flight download.
  fn update_download_status(
    &self,
    stage: &str,
    progress: f64,
    message: &str,
    downloaded: u64,
    total: u64,
  ) {
    self.emit(stage, progress, message, downloaded, total);
  }

  fn emit(&self, stage: &str, progress: f64, message: &str, downloaded: u64, total: u64) {
    let _ = self.status_tx.send(BootstrapStatus {
      stage: stage.into(),
      progress,
      message: message.into(),
      error: None,
      update_url: None,
      retryable: true,
      downloaded_bytes: downloaded,
      total_bytes: total,
    });
  }

  /// A failure another attempt might get past — a flaky download, a server that
  /// was briefly unreachable.
  fn update_error(&self, message: &str) {
    self.send_error(message, None, true);
  }

  /// A failure no number of retries will change, with nothing to click.
  fn update_error_final(&self, message: &str) {
    self.send_error(message, None, false);
  }

  /// A failure the user can resolve, just not by trying again — so the UI
  /// offers the URL instead of a retry.
  fn update_error_with_action(&self, message: &str, update_url: Option<String>) {
    self.send_error(message, update_url, false);
  }

  fn send_error(&self, message: &str, update_url: Option<String>, retryable: bool) {
    let _ = self.status_tx.send(BootstrapStatus {
      stage: "error".into(),
      progress: 0.0,
      message: message.into(),
      error: Some(message.into()),
      update_url,
      retryable,
      downloaded_bytes: 0,
      total_bytes: 0,
    });
  }

  pub async fn run(&self) -> Result<Manifest, BootstrapError> {
    let res = self.run_inner().await;
    if let Err(ref err) = res {
      // Ensure every early `?` failure (e.g., offline first-launch manifest fetch
      // or filesystem error) emits `stage: "error"` + `error: Some(...)` so
      // Bootstrap.svelte shows an error card with Retry instead of spinning at 10%.
      if self.status_tx.borrow().stage != "error" {
        self.update_error(&format!(
          "Couldn't finish starting up: {err}. Check your connection and try again."
        ));
      }
    }
    res
  }

  async fn run_inner(&self) -> Result<Manifest, BootstrapError> {
    self.update_status("checking", 0.0, "Detecting platform...");

    let platform_key = platform::detect_platform();
    let _tier = platform::detect_hardware_tier();

    self.update_status("checking", 0.1, "Fetching manifest...");
    let manifest = manifest::fetch_or_cached().await?;

    let current_version = env!("CARGO_PKG_VERSION");
    if !version_satisfies(current_version, &manifest.minimum_shell_version) {
      let err = BootstrapError::ShellTooOld {
        current: current_version.into(),
        required: manifest.minimum_shell_version.clone(),
      };
      // The Display impl reads "Shell version 0.1.0 below minimum 0.1.1" — true,
      // and useless to the person looking at it. Send the human sentence and the
      // download URL instead; the error type keeps its precise wording for logs
      // and for callers.
      self.update_error_with_action(
        &shell_too_old_message(
          current_version,
          &manifest.minimum_shell_version,
          manifest.messages.update_required.as_deref(),
        ),
        Some(manifest.update_url.clone()),
      );
      return Err(err);
    }

    if manifest.features.kill_switch {
      self.update_error_final("Service temporarily unavailable");
      return Err(BootstrapError::Download(
        "Kill switch is active — service unavailable".into(),
      ));
    }

    let agent = &manifest.components.agent;
    let platform_download = agent.platforms.get(&platform_key).ok_or_else(|| {
      let err = BootstrapError::PlatformNotFound(platform_key.clone());
      // "Platform macos-x64 not found in manifest" is the log's business. The
      // person reading the screen needs to know their machine is not supported
      // yet, which is a different sentence.
      self.update_error_final(&unsupported_platform_message(&platform_key));
      err
    })?;

    let bin_dir = platform::justfixit_dir().join("bin");
    std::fs::create_dir_all(&bin_dir)?;

    // Windows requires the .exe suffix. Without it the file lands as a
    // bare `justfixit-agent`, which Explorer, PATH lookup, ShellExecute and
    // most AV/allow-list tooling do not treat as an executable — and the
    // Authenticode signature the binary now carries is far less likely to be
    // consulted. Only the extension differs; the downloaded bytes are identical.
    let agent_path = bin_dir.join(agent_file_name());
    // A `placeholder` hash is ONLY honored in debug builds (#189). Release builds
    // always fail closed and require a valid SHA-256 + Ed25519-verified binary.
    let is_dev_mode = cfg!(debug_assertions) && platform_download.sha256.starts_with("placeholder");

    let needs_download = if is_dev_mode {
      // Dev mode (debug builds only): skip download, use locally-built agent binary
      false
    } else if agent_path.exists() {
      let existing_ok = read_verified_file_bytes(
        &agent_path,
        &platform_download.sha256,
        &platform_download.ed25519_sig,
        MAX_AGENT_BYTES,
      )
      .is_some();
      if existing_ok {
        // Ensure sidecar signature file exists so process.rs::start() can verify before spawn.
        write_sidecar_sig(&agent_path, &platform_download.ed25519_sig)?;
        false
      } else {
        true
      }
    } else {
      true
    };

    if needs_download {
      self
        .download_component(
          &platform_download.url,
          &agent_path,
          &platform_download.sha256,
          &platform_download.ed25519_sig,
          MAX_AGENT_BYTES,
          DownloadTrustPolicy::SignedArtifact,
          "downloading_agent",
          "Downloading engine...",
          0.2,
          0.65,
        )
        .await?;
    } else if is_dev_mode {
      self.update_status("checking", 0.5, "Dev mode — skipping agent download");
    }

    // BUG-018: record the manifest version of the verified agent so launch-time
    // resolution can refuse to prefer an older installed agent over a newer
    // bundled helper (version floor).
    if !is_dev_mode {
      write_sidecar_version(&agent_path, &agent.version)?;
    }

    // Model download is opt-in from the UI — just report availability
    self.update_status("checking", 0.7, "Checking fix catalog...");

    let cache_dir = platform::justfixit_dir().join("cache");
    std::fs::create_dir_all(&cache_dir)?;

    let catalog_path = cache_dir.join("catalog.json");
    let catalog = &manifest.components.catalog;
    let catalog_is_dev = cfg!(debug_assertions) && catalog.sha256.starts_with("placeholder");
    let catalog_needs_update = if catalog_is_dev {
      false
    } else if catalog_path.exists() {
      read_verified_file_bytes(
        &catalog_path,
        &catalog.sha256,
        &catalog.ed25519_sig,
        MAX_CATALOG_BYTES,
      )
      .is_none()
    } else {
      true
    };

    if catalog_needs_update {
      self
        .download_component(
          &catalog.url,
          &catalog_path,
          &catalog.sha256,
          &catalog.ed25519_sig,
          MAX_CATALOG_BYTES,
          DownloadTrustPolicy::FirstPartyOnly,
          "downloading_catalog",
          "Updating fix catalog...",
          0.8,
          0.95,
        )
        .await?;
    }

    // Tell the agent where this catalog's packages live (its directory).
    // Written atomically via NamedTempFile so a symlink at CATALOG_BASE_FILE
    // cannot be followed (#189).
    if let Some(base) = catalog_base_from_url(&catalog.url) {
      let base_dir = platform::justfixit_dir();
      let base_path = base_dir.join(CATALOG_BASE_FILE);
      if let Err(e) = write_atomic_text(&base_dir, &base_path, &base) {
        log::warn!("[bootstrap] could not record catalog base: {e}");
      }
    }

    self.update_status("ready", 1.0, "Ready");
    Ok(manifest)
  }

  /// `progress_floor`..`progress_ceiling` is the slice of the overall bar this
  /// download owns, so byte progress maps onto smooth movement rather than the
  /// bar jumping between a handful of fixed stage values.
  #[allow(clippy::too_many_arguments)]
  async fn download_component(
    &self,
    url: &str,
    dest: &Path,
    expected_sha256: &str,
    expected_sig: &str,
    max_bytes: u64,
    trust_policy: DownloadTrustPolicy,
    stage: &str,
    message: &str,
    progress_floor: f64,
    progress_ceiling: f64,
  ) -> Result<(), BootstrapError> {
    let client = match trust_policy {
      DownloadTrustPolicy::FirstPartyOnly => {
        manifest::validate_trusted_https_url(url).map_err(BootstrapError::Download)?;
        manifest::build_hardened_client(300)?
      }
      DownloadTrustPolicy::SignedArtifact => {
        manifest::validate_trusted_artifact_download_url(url).map_err(BootstrapError::Download)?;
        manifest::build_hardened_artifact_client(300)?
      }
    };
    let mut last_err = None;

    for attempt in 0..3u32 {
      if attempt > 0 {
        let delay = std::time::Duration::from_millis(500 * 2u64.pow(attempt));
        tokio::time::sleep(delay).await;
      }

      match self
        .try_download(
          &client,
          url,
          dest,
          expected_sha256,
          expected_sig,
          max_bytes,
          stage,
          message,
          progress_floor,
          progress_ceiling,
        )
        .await
      {
        Ok(()) => return Ok(()),
        Err(e) => {
          last_err = Some(e);
        }
      }
    }

    let err = last_err.unwrap();
    self.update_error(&err.to_string());
    Err(err)
  }

  #[allow(clippy::too_many_arguments)]
  async fn try_download(
    &self,
    client: &reqwest::Client,
    url: &str,
    dest: &Path,
    expected_sha256: &str,
    expected_sig: &str,
    max_bytes: u64,
    stage: &str,
    message: &str,
    progress_floor: f64,
    progress_ceiling: f64,
  ) -> Result<(), BootstrapError> {
    // Download into a unique atomic NamedTempFile in `dest`'s parent directory
    // (eliminates predictable `.part` symlink/clobber TOCTOU, #189), hashing in a
    // single streaming pass and verifying Ed25519 via the open file descriptor
    // before persisting into place.
    let parent = dest
      .parent()
      .ok_or_else(|| BootstrapError::Download("invalid destination path".into()))?;
    std::fs::create_dir_all(parent)?;

    let resp = client
      .get(url)
      .send()
      .await?
      .error_for_status()
      .map_err(|e| BootstrapError::Download(format!("HTTP error downloading {}: {}", url, e)))?;

    let total_size = resp.content_length().unwrap_or(0);
    if total_size > max_bytes {
      return Err(BootstrapError::Download(format!(
        "download {} exceeds maximum allowed size ({} > {} bytes)",
        url, total_size, max_bytes
      )));
    }

    use futures_util::StreamExt;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    let mut hasher = Sha256::new();
    let mut downloaded: u64 = 0;

    let mut last_emit = downloaded;
    let emit_every = if total_size > 0 {
      (total_size / 100).max(256 * 1024)
    } else {
      256 * 1024
    };

    let overall_for = |bytes: u64| {
      let fraction = if total_size > 0 {
        (bytes as f64 / total_size as f64).clamp(0.0, 1.0)
      } else {
        0.0
      };
      (progress_ceiling - progress_floor).mul_add(fraction, progress_floor)
    };

    self.update_download_status(
      stage,
      overall_for(downloaded),
      message,
      downloaded,
      total_size,
    );

    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
      let chunk = chunk.map_err(|e| BootstrapError::Download(format!("{url}: {e}")))?;
      downloaded = downloaded.saturating_add(chunk.len() as u64);
      if downloaded > max_bytes {
        return Err(BootstrapError::Download(format!(
          "download stream {} exceeded maximum allowed size ({} bytes)",
          url, max_bytes
        )));
      }
      hasher.update(&chunk);
      tmp.as_file_mut().write_all(&chunk)?;

      if downloaded - last_emit >= emit_every || downloaded == total_size {
        last_emit = downloaded;
        self.update_download_status(
          stage,
          overall_for(downloaded),
          message,
          downloaded,
          total_size,
        );
      }
    }
    tmp.as_file_mut().flush()?;

    self.update_download_status(
      stage,
      progress_ceiling,
      "Verifying download...",
      downloaded,
      total_size,
    );

    // 1. Verify streaming SHA-256 digest
    let actual_sha256 = format!("{:x}", hasher.finalize());
    if !actual_sha256.eq_ignore_ascii_case(expected_sha256) {
      return Err(BootstrapError::ChecksumMismatch(url.into()));
    }

    // 2. Verify Ed25519 signature over the exact open file descriptor (no path TOCTOU)
    let mut file_data = Vec::with_capacity(downloaded as usize);
    tmp.as_file_mut().seek(SeekFrom::Start(0))?;
    tmp
      .as_file_mut()
      .take(max_bytes.saturating_add(1))
      .read_to_end(&mut file_data)?;
    if file_data.len() as u64 != downloaded {
      return Err(BootstrapError::Download(format!(
        "downloaded file size changed during verification for {url}"
      )));
    }
    if !verify_ed25519_any(&file_data, expected_sig.trim(), TRUSTED_SIGNING_KEYS) {
      // Dev-mode bypass: only in debug builds, never in release.
      #[cfg(debug_assertions)]
      {
        let is_dev = expected_sig.starts_with("placeholder");
        if is_dev {
          tracing_or_eprintln("Ed25519 signature verification skipped (dev/placeholder signature)");
        } else {
          return Err(BootstrapError::SignatureMismatch(url.into()));
        }
      }
      #[cfg(not(debug_assertions))]
      {
        return Err(BootstrapError::SignatureMismatch(url.into()));
      }
    }

    // Set executable bit on Unix for the verified agent binary before persisting.
    #[cfg(unix)]
    if stage == "downloading_agent" {
      use std::os::unix::fs::PermissionsExt;
      tmp
        .as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o755))?;
    }

    tmp.persist(dest).map_err(|e| BootstrapError::Io(e.error))?;

    if stage == "downloading_agent" {
      write_sidecar_sig(dest, expected_sig)?;
    }

    Ok(())
  }
}

/// Same file name the agent reads (`justfixit-agent` cache::CATALOG_BASE_FILE).
pub const CATALOG_BASE_FILE: &str = "catalog-base-url";

/// Fallback when neither an override nor a bootstrap-recorded base exists.
/// Mirrors the agent's `DEFAULT_CATALOG_BASE`.
/// Production-signed (5e6dfb42…) catalog. catalog-v2026.08.24 is demo-signed and
/// stays as is for 0.1.2 clients; 0.1.3 trusts only the production key.
pub const DEFAULT_CATALOG_BASE: &str = "https://updates.justfixit.ai/releases/catalog-v2026.10.03";

/// `https://cdn/releases/catalog-vX/catalog.json` → `https://cdn/releases/catalog-vX`.
/// Enforces HTTPS in release builds (#189).
pub fn catalog_base_from_url(url: &str) -> Option<String> {
  let url = url.trim();
  let allowed_scheme = if cfg!(debug_assertions) {
    url.starts_with("https://") || url.starts_with("http://")
  } else {
    manifest::validate_trusted_https_url(url).is_ok()
  };
  if !allowed_scheme {
    return None;
  }
  let base = url.strip_suffix("/catalog.json")?;
  (!base.is_empty()).then(|| base.to_string())
}

/// Maximum allowed size of `catalog-base-url` file (2 KiB) (#189).
const MAX_CATALOG_BASE_BYTES: u64 = 2048;

/// Atomically write UTF-8 text via a temporary file in `dir` so symlinks at
/// `dest` are replaced rather than followed (#189).
fn write_atomic_text(dir: &Path, dest: &Path, content: &str) -> std::io::Result<()> {
  std::fs::create_dir_all(dir)?;
  let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
  tmp.write_all(content.as_bytes())?;
  tmp.flush()?;
  tmp.persist(dest).map_err(|e| e.error)?;
  Ok(())
}

/// Read a regular, non-symlink file up to `max_bytes`, failing closed on
/// symlinks, special files (FIFOs/devices), or oversized files (#189).
fn read_regular_file_bounded(path: &Path, max_bytes: u64) -> Option<Vec<u8>> {
  let meta = std::fs::symlink_metadata(path).ok()?;
  if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > max_bytes {
    return None;
  }
  let file = std::fs::File::open(path).ok()?;
  let mut buf = Vec::with_capacity(meta.len().min(max_bytes) as usize);
  file
    .take(max_bytes.saturating_add(1))
    .read_to_end(&mut buf)
    .ok()?;
  if buf.len() as u64 > max_bytes {
    return None;
  }
  Some(buf)
}

/// The catalog base handed to the agent: `JUSTFIXIT_CATALOG_URL` in debug builds
/// only (#189), else the base recorded from the last verified manifest, else the
/// built-in one.
pub fn catalog_base_url() -> String {
  let is_valid_base = |s: &str| {
    if cfg!(debug_assertions) {
      s.starts_with("https://") || s.starts_with("http://")
    } else {
      manifest::validate_trusted_https_url(s).is_ok()
    }
  };
  #[cfg(debug_assertions)]
  {
    if let Ok(v) = std::env::var("JUSTFIXIT_CATALOG_URL") {
      let v = v.trim().trim_end_matches('/');
      if !v.is_empty() && is_valid_base(v) {
        return v.strip_suffix("/catalog.json").unwrap_or(v).to_string();
      }
    }
  }
  #[cfg(not(debug_assertions))]
  {
    if std::env::var_os("JUSTFIXIT_CATALOG_URL").is_some() {
      log::warn!("[bootstrap] ignoring JUSTFIXIT_CATALOG_URL override in release build");
    }
  }
  read_regular_file_bounded(
    &platform::justfixit_dir().join(CATALOG_BASE_FILE),
    MAX_CATALOG_BASE_BYTES,
  )
  .and_then(|bytes| String::from_utf8(bytes).ok())
  .map(|s| s.trim().trim_end_matches('/').to_string())
  .filter(|s| is_valid_base(s))
  .unwrap_or_else(|| DEFAULT_CATALOG_BASE.to_string())
}

/// Sidecar signature path for a verified on-disk agent binary (`<binary>.sig`).
pub fn agent_signature_path(binary_path: &Path) -> PathBuf {
  let mut os = binary_path.as_os_str().to_os_string();
  os.push(".sig");
  PathBuf::from(os)
}

/// Sidecar version path for a verified on-disk agent binary (`<binary>.version`).
pub fn agent_version_path(binary_path: &Path) -> PathBuf {
  let mut os = binary_path.as_os_str().to_os_string();
  os.push(".version");
  PathBuf::from(os)
}

/// Atomically persist the manifest version alongside a verified agent binary.
fn write_sidecar_version(artifact_path: &Path, version: &str) -> std::io::Result<()> {
  let version_path = agent_version_path(artifact_path);
  let parent = version_path
    .parent()
    .ok_or_else(|| std::io::Error::other("invalid sidecar version path"))?;
  write_atomic_text(parent, &version_path, version.trim())
}

/// Version of the agent helper bundled inside the desktop app. The helper is
/// built and released in lockstep with the desktop shell, so it shares
/// `CARGO_PKG_VERSION`.
pub fn bundled_agent_version() -> &'static str {
  env!("CARGO_PKG_VERSION")
}

/// Version floor (BUG-018): true only when the bootstrap-installed agent at
/// `binary_path` has a recorded `<binary>.version` that is >= `floor`. A missing,
/// unreadable or empty version counts as unknown and fails the floor, so an
/// older (still validly signed) agent in `~/.justfixit/bin` never shadows a
/// newer bundled helper.
pub fn installed_agent_meets_version_floor(binary_path: &Path, floor: &str) -> bool {
  read_regular_file_bounded(&agent_version_path(binary_path), 64)
    .and_then(|bytes| String::from_utf8(bytes).ok())
    .map(|v| v.trim().to_string())
    .filter(|v| !v.is_empty())
    .is_some_and(|v| version_satisfies(&v, floor))
}

/// Atomically persist the hex Ed25519 signature alongside a verified artifact.
fn write_sidecar_sig(artifact_path: &Path, sig_hex: &str) -> std::io::Result<()> {
  let sig_path = agent_signature_path(artifact_path);
  let parent = sig_path
    .parent()
    .ok_or_else(|| std::io::Error::other("invalid sidecar signature path"))?;
  write_atomic_text(parent, &sig_path, sig_hex.trim())
}

/// Single-read bounded verification of an on-disk file against BOTH expected
/// SHA-256 and [`TRUSTED_SIGNING_KEYS`] Ed25519 signature (#189).
///
/// Rejects symlinks, special files (FIFOs), and files exceeding `max_bytes`.
/// Returns the verified bytes so callers (e.g. `catalog::refresh`) do not need
/// to re-read from disk.
pub fn read_verified_file_bytes(
  path: &Path,
  expected_sha256: &str,
  expected_sig: &str,
  max_bytes: u64,
) -> Option<Vec<u8>> {
  let bytes = read_regular_file_bounded(path, max_bytes)?;
  let actual_sha256 = format!("{:x}", Sha256::digest(&bytes));
  if !actual_sha256.eq_ignore_ascii_case(expected_sha256) {
    return None;
  }
  if !verify_ed25519_any(&bytes, expected_sig.trim(), TRUSTED_SIGNING_KEYS) {
    return None;
  }
  Some(bytes)
}

/// Verify an on-disk file against `expected_sig` under [`TRUSTED_SIGNING_KEYS`],
/// rejecting symlinks, special files, and oversized files (#189).
pub fn verify_file_ed25519(path: &Path, expected_sig: &str, max_bytes: u64) -> bool {
  let Some(bytes) = read_regular_file_bounded(path, max_bytes) else {
    return false;
  };
  verify_ed25519_any(&bytes, expected_sig.trim(), TRUSTED_SIGNING_KEYS)
}

/// Verify an installed `justfixit-agent` binary on disk using its `<binary>.sig`
/// sidecar against the compiled-in [`TRUSTED_SIGNING_KEYS`] before spawning it (#189).
pub fn verify_installed_agent_binary(binary_path: &Path) -> Result<(), String> {
  let sig_path = agent_signature_path(binary_path);
  let sig_bytes = read_regular_file_bounded(&sig_path, 512).ok_or_else(|| {
    format!(
      "missing or invalid agent signature file {}",
      sig_path.display()
    )
  })?;
  let sig_hex = String::from_utf8(sig_bytes)
    .map_err(|e| format!("non-UTF-8 agent signature {}: {e}", sig_path.display()))?;
  if !verify_file_ed25519(binary_path, sig_hex.trim(), MAX_AGENT_BYTES) {
    return Err(format!(
      "agent binary {} failed Ed25519 signature verification against trusted signing keys",
      binary_path.display()
    ));
  }
  Ok(())
}

/// The keys a downloaded artifact must be signed by. Exposed so the catalog
/// refresh applies the same trust anchor as bootstrap rather than growing a
/// second copy of it — one list, one place to rotate.
pub fn trusted_signing_keys() -> &'static [[u8; 32]] {
  TRUSTED_SIGNING_KEYS
}

pub fn verify_sha256(path: &Path, expected: &str) -> bool {
  let Some(data) = read_regular_file_bounded(path, MAX_AGENT_BYTES) else {
    return false;
  };
  let hash = Sha256::digest(&data);
  let hex = format!("{:x}", hash);
  hex.eq_ignore_ascii_case(expected)
}

/// File name the agent is installed as. Windows will not treat an
/// extension-less PE as an executable in most contexts.
pub fn agent_file_name() -> &'static str {
  if cfg!(windows) {
    "justfixit-agent.exe"
  } else {
    "justfixit-agent"
  }
}

/// True if `sig_hex` verifies under ANY trusted key. Needed during rotation:
/// artifacts stay signed with the old key until shells carrying the new one are
/// in the field, so a shell must accept either.
pub fn verify_ed25519_any(data: &[u8], sig_hex: &str, keys: &[[u8; 32]]) -> bool {
  keys.iter().any(|k| verify_ed25519(data, sig_hex, k))
}

pub fn verify_ed25519(data: &[u8], sig_hex: &str, pubkey_bytes: &[u8]) -> bool {
  let Ok(sig_bytes) = hex::decode(sig_hex) else {
    return false;
  };
  let Ok(sig) = Signature::from_slice(&sig_bytes) else {
    return false;
  };
  let Ok(key_bytes): Result<[u8; 32], _> = pubkey_bytes.try_into() else {
    return false;
  };
  let Ok(verifying_key) = VerifyingKey::from_bytes(&key_bytes) else {
    return false;
  };
  verifying_key.verify_strict(data, &sig).is_ok()
}

/// What the user reads when their shell is too old to continue.
///
/// `remote` is the manifest's `messages.update_required`. When set it wins
/// outright: it exists so this text can be changed — for a specific incident,
/// or in a language we do not ship — without cutting a release. When it is
/// absent (the normal case) we build a sentence that names both versions,
/// because "please update" with no version is unactionable in a support thread.
fn shell_too_old_message(current: &str, required: &str, remote: Option<&str>) -> String {
  match remote {
    Some(m) if !m.trim().is_empty() => m.trim().to_string(),
    _ => format!(
      "This version of JustFixIt ({current}) is too old to continue. \
       Version {required} or newer is required."
    ),
  }
}

/// Platform keys as a person would say them, for anything shown on screen.
fn human_platform(platform_key: &str) -> &str {
  match platform_key {
    "macos-arm64" => "Apple Silicon Macs",
    "macos-x64" => "Intel Macs",
    "windows-x64" => "64-bit Windows",
    "linux-x64" => "Linux",
    other => other,
  }
}

/// Shown when the manifest carries no agent for this machine — which is how a
/// platform we do not ship is now expressed.
fn unsupported_platform_message(platform_key: &str) -> String {
  format!(
    "JustFixIt does not support {} yet. See justfixit.ai/download for the platforms that are ready.",
    human_platform(platform_key)
  )
}

/// A version split into its three numeric parts and its prerelease tag.
///
/// `0.1.2-rc1` is `([0, 1, 2], Some("rc1"))`. Build metadata (`+sha`) is
/// dropped, as SemVer says it must be: it never affects precedence.
///
/// Each numeric part takes the leading digits of its component and ignores the
/// rest, so a malformed `0.1.x` reads as `0.1.0` instead of shifting `x` out of
/// existence and turning the version into something shorter.
fn parse_version(v: &str) -> ([u32; 3], Option<String>) {
  let v = v.split('+').next().unwrap_or(v);
  let (core, pre) = match v.split_once('-') {
    Some((core, pre)) if !pre.is_empty() => (core, Some(pre.to_string())),
    _ => (v, None),
  };
  let mut parts = [0u32; 3];
  for (i, component) in core.split('.').take(3).enumerate() {
    let digits: String = component.chars().take_while(char::is_ascii_digit).collect();
    parts[i] = digits.parse().unwrap_or(0);
  }
  (parts, pre)
}

/// Is `current` at least `minimum`?
///
/// SemVer precedence, including the prerelease rule: `0.1.2-rc1` is *older*
/// than `0.1.2`, and two prereleases of the same core compare by their tags.
///
/// The previous implementation collected components with
/// `filter_map(|s| s.parse().ok())`, which silently **dropped** any component
/// that was not a bare integer rather than failing on it. `0.1.2-rc1` became
/// `[0, 1]` — read as 0.1.0 — so a release candidate compared as older than the
/// release it came after, and an `-rc` shell could be refused by a minimum it
/// was comfortably past (`0.1.2-rc1` against a minimum of `0.1.1`). Nothing
/// caught it because no `-rc` has ever shipped; the first one would have been
/// unbootable.
fn version_satisfies(current: &str, minimum: &str) -> bool {
  let (cur, cur_pre) = parse_version(current);
  let (min, min_pre) = parse_version(minimum);

  if cur != min {
    return cur > min;
  }

  // Same numeric version: a prerelease ranks below the release it precedes.
  match (cur_pre, min_pre) {
    // A release satisfies its own version and any prerelease of it.
    (None, _) => true,
    // 0.1.2-rc1 does NOT satisfy a minimum of 0.1.2.
    (Some(_), None) => false,
    (Some(c), Some(m)) => compare_prerelease(&c, &m) != Ordering::Less,
  }
}

/// SemVer prerelease precedence.
///
/// Not a string compare: identifiers are dot-separated, and a numeric one
/// compares *numerically*, so `rc.10` follows `rc.9`. A plain `>=` on the whole
/// tag would put `rc10` before `rc9` and hand the wrong answer to a gate that
/// decides whether the app starts. Numeric identifiers rank below alphanumeric
/// ones, and when every shared identifier is equal the longer tag wins.
fn compare_prerelease(a: &str, b: &str) -> Ordering {
  let mut left = a.split('.');
  let mut right = b.split('.');
  loop {
    match (left.next(), right.next()) {
      (None, None) => return Ordering::Equal,
      (None, Some(_)) => return Ordering::Less,
      (Some(_), None) => return Ordering::Greater,
      (Some(x), Some(y)) => {
        let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
          (Ok(xn), Ok(yn)) => xn.cmp(&yn),
          (Ok(_), Err(_)) => Ordering::Less, // numeric < alphanumeric
          (Err(_), Ok(_)) => Ordering::Greater,
          (Err(_), Err(_)) => x.cmp(y),
        };
        if ord != Ordering::Equal {
          return ord;
        }
      }
    }
  }
}

fn tracing_or_eprintln(msg: &str) {
  eprintln!("[bootstrap] {}", msg);
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn catalog_base_is_the_catalog_directory() {
    assert_eq!(
      catalog_base_from_url(
        "https://updates.justfixit.ai/releases/catalog-v2026.08.24/catalog.json"
      )
      .as_deref(),
      Some("https://updates.justfixit.ai/releases/catalog-v2026.08.24")
    );
    assert_eq!(catalog_base_from_url("https://x.test/other.json"), None);
    assert_eq!(catalog_base_from_url("file:///etc/catalog.json"), None);
    assert!(!DEFAULT_CATALOG_BASE.contains("/api/"));
  }
  use std::io::Write;
  use tempfile::NamedTempFile;

  #[test]
  fn test_verify_sha256_correct() {
    let mut tmp = NamedTempFile::new().unwrap();
    tmp.write_all(b"hello world").unwrap();
    tmp.flush().unwrap();

    // SHA-256 of "hello world"
    let expected = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";
    assert!(verify_sha256(tmp.path(), expected));
  }

  #[test]
  fn test_verify_sha256_incorrect() {
    let mut tmp = NamedTempFile::new().unwrap();
    tmp.write_all(b"hello world").unwrap();
    tmp.flush().unwrap();

    assert!(!verify_sha256(tmp.path(), "0000000000000000"));
  }

  #[test]
  fn agent_file_name_has_exe_suffix_on_windows_only() {
    let name = agent_file_name();
    if cfg!(windows) {
      assert_eq!(name, "justfixit-agent.exe");
    } else {
      assert_eq!(name, "justfixit-agent");
    }
  }

  #[test]
  fn only_the_rotated_key_is_trusted() {
    // The 2026-07-18 dev key must stay gone: its private half is not in
    // the maintainers' secret store and cannot be treated as a controlled signer.
    assert_eq!(TRUSTED_SIGNING_KEYS, &[PRIMARY_SIGNING_KEY]);
    const OLD_DEV_KEY: [u8; 32] = [
      0x94, 0x5e, 0xa5, 0x0a, 0x3d, 0x75, 0x41, 0xa2, 0x48, 0xcf, 0x20, 0xac, 0x6d, 0xee, 0x52,
      0x23, 0x37, 0x80, 0x41, 0xcc, 0x6e, 0x09, 0x33, 0x6c, 0x4b, 0x39, 0xa5, 0x4e, 0xd5, 0x01,
      0x7b, 0x4b,
    ];
    assert!(!TRUSTED_SIGNING_KEYS.contains(&OLD_DEV_KEY));
  }

  #[test]
  fn verify_ed25519_any_rejects_untrusted_signatures() {
    // Garbage signature must not verify under any trusted key.
    assert!(!verify_ed25519_any(
      b"payload",
      &"00".repeat(64),
      TRUSTED_SIGNING_KEYS
    ));
    // Malformed hex must be rejected rather than panicking.
    assert!(!verify_ed25519_any(
      b"payload",
      "not-hex",
      TRUSTED_SIGNING_KEYS
    ));
  }

  #[test]
  fn shell_too_old_message_names_both_versions() {
    let m = shell_too_old_message("0.1.0", "0.1.1", None);
    assert!(m.contains("0.1.0"), "must say which version they have: {m}");
    assert!(m.contains("0.1.1"), "must say which version they need: {m}");
    // The raw Display impl is for logs; the user should not be reading it.
    assert!(
      !m.contains("below minimum"),
      "leaked the internal wording: {m}"
    );
  }

  #[test]
  fn shell_too_old_message_prefers_the_manifest_override() {
    let m = shell_too_old_message("0.1.0", "0.1.1", Some("Update required — see justfixit.ai"));
    assert_eq!(m, "Update required — see justfixit.ai");
  }

  #[test]
  fn shell_too_old_message_ignores_a_blank_override() {
    // An empty string in the manifest is a config mistake, not an instruction
    // to show the user nothing.
    for blank in ["", "   ", "\n"] {
      let m = shell_too_old_message("0.1.0", "0.1.1", Some(blank));
      assert!(
        m.contains("0.1.1"),
        "blank override should fall back, got {m:?}"
      );
    }
  }

  #[test]
  fn a_futile_failure_does_not_offer_a_retry() {
    let (mgr, rx) = BootstrapManager::new();
    assert!(rx.borrow().retryable, "the default state is retryable");

    // A flaky download is worth another go.
    mgr.update_error("Download failed: connection reset");
    assert!(rx.borrow().retryable);

    // An unsupported machine is not. Retrying can only fail the same way.
    mgr.update_error_final(&unsupported_platform_message("macos-x64"));
    assert!(!rx.borrow().retryable);
    assert_eq!(
      rx.borrow().update_url,
      None,
      "nothing to click for this one"
    );

    // Neither is a shell below the minimum — that one has somewhere to send them.
    mgr.update_error_with_action("too old", Some("https://justfixit.ai/download".into()));
    assert!(!rx.borrow().retryable);

    // And an ordinary status puts it back, or the card stays crippled.
    mgr.update_status("checking", 0.0, "Initializing...");
    assert!(rx.borrow().retryable);
  }

  #[test]
  fn only_actionable_errors_carry_an_update_url() {
    let (mgr, rx) = BootstrapManager::new();
    assert_eq!(rx.borrow().update_url, None, "default status has no action");

    mgr.update_error("something went wrong");
    assert_eq!(
      rx.borrow().update_url,
      None,
      "an ordinary failure must not offer an update button"
    );

    mgr.update_error_with_action("too old", Some("https://justfixit.ai/download".into()));
    assert_eq!(
      rx.borrow().update_url.as_deref(),
      Some("https://justfixit.ai/download")
    );

    // A later ordinary status must clear it, or the button outlives its reason.
    mgr.update_status("checking", 0.0, "Initializing...");
    assert_eq!(rx.borrow().update_url, None);
  }

  #[test]
  fn test_version_satisfies() {
    assert!(version_satisfies("0.1.0", "0.1.0"));
    assert!(version_satisfies("0.2.0", "0.1.0"));
    assert!(version_satisfies("1.0.0", "0.9.9"));
    assert!(!version_satisfies("0.0.9", "0.1.0"));
  }

  #[test]
  fn prerelease_is_not_treated_as_an_older_release() {
    // The regression this replaces: `filter_map(parse)` dropped "2-rc1"
    // entirely, so 0.1.2-rc1 read as 0.1.0 and was refused by a minimum it is
    // comfortably past. The first -rc build would have been unbootable.
    assert!(version_satisfies("0.1.2-rc1", "0.1.1"));
    assert!(version_satisfies("1.2.3-rc1", "1.2.1"));
    assert!(version_satisfies("2.0.0-beta.1", "1.9.9"));
  }

  #[test]
  fn a_prerelease_ranks_below_its_own_release() {
    // SemVer: 0.1.2-rc1 < 0.1.2. An rc must not satisfy a minimum set to the
    // release it is a candidate for.
    assert!(!version_satisfies("0.1.2-rc1", "0.1.2"));
    assert!(version_satisfies("0.1.2", "0.1.2-rc1"));
    assert!(version_satisfies("0.1.2-rc1", "0.1.2-rc1"));
  }

  #[test]
  fn prerelease_identifiers_compare_numerically() {
    // A string compare puts rc10 before rc9. This gate decides whether the app
    // starts, so it has to get that right.
    assert!(version_satisfies("0.1.2-rc.10", "0.1.2-rc.9"));
    assert!(!version_satisfies("0.1.2-rc.9", "0.1.2-rc.10"));
    // Numeric identifiers rank below alphanumeric ones.
    assert!(version_satisfies("0.1.2-rc", "0.1.2-1"));
    // All shared identifiers equal: the longer tag wins.
    assert!(version_satisfies("0.1.2-rc.1", "0.1.2-rc"));
    assert!(!version_satisfies("0.1.2-rc", "0.1.2-rc.1"));
  }

  #[test]
  fn build_metadata_never_affects_precedence() {
    assert!(version_satisfies("0.1.2+abc123", "0.1.2"));
    assert!(version_satisfies("0.1.2", "0.1.2+abc123"));
    assert!(!version_satisfies("0.1.1+abc123", "0.1.2"));
  }

  #[test]
  fn a_malformed_component_does_not_shorten_the_version() {
    // "0.1.x" must read as 0.1.0, not as the two-component 0.1 that the old
    // filter_map produced — that is the mechanism that broke prereleases.
    let (parts, pre) = parse_version("0.1.x");
    assert_eq!(parts, [0, 1, 0]);
    assert_eq!(pre, None);
    assert!(version_satisfies("0.2.x", "0.1.9"));
  }

  #[test]
  fn unsupported_platform_message_is_for_a_person() {
    let m = unsupported_platform_message("macos-x64");
    assert!(m.contains("Intel Macs"), "should name the machine: {m}");
    assert!(
      !m.contains("macos-x64"),
      "leaked the manifest key into the UI: {m}"
    );
    assert!(
      m.contains("justfixit.ai/download"),
      "should say where to look: {m}"
    );
    // An unknown key still has to produce something, not panic or go blank.
    assert!(unsupported_platform_message("bsd-riscv").contains("bsd-riscv"));
  }

  #[test]
  fn sec189_verify_installed_agent_binary_rejects_missing_or_tampered_sig() {
    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("justfixit-agent");
    std::fs::write(&bin, b"fake-agent-binary").unwrap();
    // Missing .sig sidecar must fail closed
    assert!(verify_installed_agent_binary(&bin).is_err());

    // Invalid signature in sidecar must fail closed
    let sig_path = agent_signature_path(&bin);
    std::fs::write(&sig_path, "00".repeat(64)).unwrap();
    assert!(verify_installed_agent_binary(&bin).is_err());

    // Symlink binary must fail closed
    #[cfg(unix)]
    {
      let link = dir.path().join("agent-link");
      std::os::unix::fs::symlink(&bin, &link).unwrap();
      assert!(!verify_sha256(
        &link,
        &format!("{:x}", Sha256::digest(b"fake-agent-binary"))
      ));
      assert!(!verify_file_ed25519(
        &link,
        &"00".repeat(64),
        MAX_AGENT_BYTES
      ));
      assert!(read_verified_file_bytes(
        &link,
        &format!("{:x}", Sha256::digest(b"fake-agent-binary")),
        &"00".repeat(64),
        MAX_AGENT_BYTES
      )
      .is_none());
    }

    // Oversized file must fail closed without reading past max_bytes
    assert!(read_regular_file_bounded(&bin, 4).is_none());
    assert!(read_regular_file_bounded(&bin, 1024).is_some());
  }
}
