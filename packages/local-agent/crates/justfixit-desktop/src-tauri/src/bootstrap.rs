use std::cmp::Ordering;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::watch;

use crate::manifest::{self, Manifest, ManifestError};
use crate::platform;

/// Maximum downloaded size for the agent binary (256 MiB) and fix catalog (32 MiB) (#189).
pub const MAX_AGENT_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_CATALOG_BYTES: u64 = 32 * 1024 * 1024;

/// ADR-018 domain-separation prefix signed immediately ahead of raw `catalog.json`
/// bytes so catalog signatures can never collide with agent binaries, remote config,
/// or JFX packages under the shared Ed25519 root key.
///
/// Must stay byte-for-byte identical to `justfixit-agent/src/cache/catalog.rs::CATALOG_SIG_DOMAIN`
/// and `scripts/build-catalog.mjs`.
pub const CATALOG_SIG_DOMAIN: &[u8] = b"justfixit-catalog-v1\n";

/// Domain-separation prefix signed immediately ahead of `<agent>.release.json`
/// bytes. Prevents cross-protocol signature replay with raw binaries,
/// catalogs, or remote config under the shared Ed25519 release root key.
pub const AGENT_RELEASE_SIG_DOMAIN: &[u8] = b"justfixit-agent-release-v1\n";

/// Maximum permitted size for `<agent>.release.json` (64 KiB).
pub const MAX_AGENT_RELEASE_RECORD_BYTES: u64 = 64 * 1024;

/// Maximum permitted size for `<agent>.release.json.sig` (512 bytes).
pub const MAX_AGENT_RELEASE_SIG_BYTES: u64 = 512;

/// Filename for the per-user monotonic verified-agent high-water-mark floor
/// stored inside `~/.justfixit/bin/`.
pub const HIGH_WATER_MARK_FILE: &str = ".verified-agent-floor.json";

/// Maximum permitted size for `.verified-agent-floor.json` (4 KiB).
pub const MAX_HIGH_WATER_MARK_BYTES: u64 = 4 * 1024;

/// Signed release metadata binding an installed `justfixit-agent` binary's
/// semantic version, target platform, and SHA-256 digest.
///
/// Stored beside the installed binary as `<agent>.release.json` with a detached
/// 128-hex Ed25519 signature at `<agent>.release.json.sig` over
/// `AGENT_RELEASE_SIG_DOMAIN || release_json_bytes`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct AgentReleaseRecord {
  pub agent_version: String,
  pub platform: String,
  pub sha256: String,
}

/// Pair of an [`AgentReleaseRecord`] and its detached hex Ed25519 signature.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct SignedAgentReleaseRecord {
  pub record: AgentReleaseRecord,
  pub ed25519_sig: String,
}

/// Per-user monotonic high-water-mark floor persisted at
/// `~/.justfixit/bin/.verified-agent-floor.json`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct VerifiedAgentFloor {
  pub highest_verified_version: String,
  pub platform: String,
  pub updated_at: String,
}

/// Launch-time downgrade policy for installed agent selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AgentLaunchPolicy {
  /// Explicit local UI rollback opt-in. MUST NEVER be enabled by remote
  /// manifest or config input; defaults to `false`.
  pub allow_local_rollback: bool,
}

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
  #[error("Remote bootstrap disabled in local-only mode")]
  LocalOnlyDisabled,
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

  /// Mark bootstrap as immediately ready in Kid Mode without any remote network
  /// fetches (since `start_bootstrap` is blocked while Kid Mode is locked).
  pub(crate) fn mark_ready_for_kid_mode(&self) {
    self.update_status("ready", 1.0, "Ready (Kid Mode)");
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
    self
      .run_with_local_only(crate::settings::is_local_only_active())
      .await
  }

  /// Run bootstrap with an explicit `local_only` flag.
  ///
  /// When `local_only` is `true`, skips all remote manifest and binary/catalog
  /// fetches (zero outbound HTTP attempts) and marks status as `"ready"` so the
  /// desktop shell can operate offline without stalling on an error screen.
  pub async fn run_with_local_only(&self, local_only: bool) -> Result<Manifest, BootstrapError> {
    let res = self.run_inner_with_local_only(local_only).await;
    if let Err(ref err) = res {
      if matches!(err, BootstrapError::LocalOnlyDisabled) {
        return res;
      }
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

  async fn run_inner_with_local_only(&self, local_only: bool) -> Result<Manifest, BootstrapError> {
    self.update_status("checking", 0.0, "Detecting platform...");

    if local_only {
      log::info!(
        "[bootstrap] local-only mode enabled — skipping remote manifest fetch and downloads"
      );
      self.update_status("ready", 1.0, "Ready (local-only mode)");
      return Err(BootstrapError::LocalOnlyDisabled);
    }

    // Fail closed immediately when self-hosted catalog configuration is
    // half-configured, malformed, or supplied via unprivileged env vars in a
    // release build; NEVER silently fall back to the official catalog.
    let self_hosted_catalog = match resolve_effective_self_hosted_catalog() {
      Ok(cfg) => cfg,
      Err(e) => {
        let msg = format!("Invalid self-hosted catalog configuration: {e}");
        log::error!("[bootstrap] {msg}");
        self.update_error_final(&msg);
        return Err(BootstrapError::Download(msg));
      }
    };

    let platform_key = platform::detect_platform();
    let _tier = platform::detect_hardware_tier();

    self.update_status("checking", 0.1, "Fetching manifest...");
    let manifest = manifest::fetch_or_cached_with_local_only(false).await?;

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
          None,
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

    // Keep diagnostic `.version` sidecar and fetch/verify the signed
    // `<agent>.release.json` + `<agent>.release.json.sig` release record when
    // served alongside the binary. Launch-time resolution strictly requires the
    // signed release record and never trusts plain `.version` alone.
    if !is_dev_mode {
      write_sidecar_version(&agent_path, &agent.version)?;
      if let Err(e) =
        fetch_and_store_agent_release_record(&platform_download.url, &agent_path, &platform_key)
          .await
      {
        log::warn!("[bootstrap] signed agent release record not updated: {e}");
      }
    }

    // Model download is opt-in from the UI — just report availability
    if let Some(ref sh_cfg) = self_hosted_catalog {
      log::info!(
        "[bootstrap] self-hosted catalog active ({}) — skipping official catalog download",
        sh_cfg.catalog_url
      );
      self.update_status("ready", 1.0, "Ready (self-hosted catalog)");
      return Ok(manifest);
    }

    self.update_status("checking", 0.7, "Checking fix catalog...");

    let cache_dir = platform::justfixit_dir().join("cache");
    std::fs::create_dir_all(&cache_dir)?;

    let catalog_path = cache_dir.join("catalog.json");
    let catalog = &manifest.components.catalog;
    let catalog_is_dev = cfg!(debug_assertions) && catalog.sha256.starts_with("placeholder");
    let catalog_needs_update = if catalog_is_dev {
      false
    } else if catalog_path.exists() {
      read_verified_catalog_bytes(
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
          Some(CATALOG_SIG_DOMAIN),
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
    sig_domain: Option<&[u8]>,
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
          sig_domain,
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

    let err =
      last_err.unwrap_or_else(|| BootstrapError::Download("download failed after retries".into()));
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
    sig_domain: Option<&[u8]>,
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
    if !verify_ed25519_any_with_domain(
      sig_domain,
      &file_data,
      expected_sig.trim(),
      TRUSTED_SIGNING_KEYS,
    ) {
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

/// True when `meta` describes a symlink or Windows reparse point (junction/symlink).
fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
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

/// Read a regular, non-symlink file up to `max_bytes`, failing closed on
/// symlinks (via `symlink_metadata`, Unix `O_NOFOLLOW`, and post-open
/// `file.metadata()`), Windows reparse points, special files (FIFOs/devices),
/// or oversized files (#189).
fn read_regular_file_bounded(path: &Path, max_bytes: u64) -> Option<Vec<u8>> {
  let meta = std::fs::symlink_metadata(path).ok()?;
  if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() || meta.len() > max_bytes {
    return None;
  }
  let mut opts = std::fs::OpenOptions::new();
  opts.read(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.custom_flags(libc::O_NOFOLLOW);
  }
  let file = opts.open(path).ok()?;
  let fd_meta = file.metadata().ok()?;
  if !fd_meta.file_type().is_file() || fd_meta.len() > max_bytes {
    return None;
  }
  let mut buf = Vec::with_capacity(fd_meta.len().min(max_bytes) as usize);
  file
    .take(max_bytes.saturating_add(1))
    .read_to_end(&mut buf)
    .ok()?;
  if buf.len() as u64 > max_bytes {
    return None;
  }
  Some(buf)
}

const SYSTEM_CATALOG_POLICY_FILE: &str = "catalog-policy.json";
const MAX_SYSTEM_CATALOG_POLICY_BYTES: u64 = 64 * 1024;

#[derive(Debug, Default, serde::Deserialize)]
struct SystemCatalogPolicySelfHosted {
  #[serde(default)]
  self_hosted_catalog_url: Option<String>,
  #[serde(default)]
  self_hosted_public_key: Option<String>,
}

#[allow(clippy::unnecessary_wraps)]
fn system_catalog_policy_path() -> Result<PathBuf, String> {
  #[cfg(windows)]
  {
    use windows::core::PWSTR;
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath, KF_FLAG_DEFAULT};

    struct CoTaskMemGuard(PWSTR);
    impl Drop for CoTaskMemGuard {
      fn drop(&mut self) {
        if !self.0.is_null() {
          // SAFETY: pointer allocated by SHGetKnownFolderPath via COM task allocator.
          #[allow(unsafe_code)]
          unsafe {
            CoTaskMemFree(Some(self.0 .0.cast()));
          }
        }
      }
    }

    // SAFETY: FOLDERID_ProgramData is a static KNOWNFOLDERID GUID.
    #[allow(unsafe_code)]
    let pwstr = unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramData, KF_FLAG_DEFAULT, None) }
      .map_err(|e| format!("failed to resolve Windows ProgramData directory: {e}"))?;
    let _guard = CoTaskMemGuard(pwstr);
    // SAFETY: SHGetKnownFolderPath returns a NUL-terminated UTF-16 string on Ok.
    #[allow(unsafe_code)]
    let program_data =
      unsafe { pwstr.to_string() }.map_err(|e| format!("invalid UTF-16 ProgramData path: {e}"))?;
    Ok(
      PathBuf::from(program_data)
        .join("JustFixItPolicy")
        .join(SYSTEM_CATALOG_POLICY_FILE),
    )
  }
  #[cfg(target_os = "macos")]
  {
    Ok(
      PathBuf::from("/Library/Application Support/JustFixItPolicy")
        .join(SYSTEM_CATALOG_POLICY_FILE),
    )
  }
  #[cfg(all(unix, not(target_os = "macos")))]
  {
    Ok(PathBuf::from("/etc/justfixit").join(SYSTEM_CATALOG_POLICY_FILE))
  }
  #[cfg(not(any(unix, windows)))]
  {
    Err("unsupported platform for system catalog policy".into())
  }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn verify_windows_policy_admin_owned_handle(
  handle: windows::Win32::Foundation::HANDLE,
  path: &Path,
) -> Result<(), String> {
  use std::ffi::c_void;
  use windows::Win32::Foundation::{LocalFree, ERROR_SUCCESS, HLOCAL};
  use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT,
  };
  use windows::Win32::Security::{
    AclSizeInformation, GetAce, GetAclInformation, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
    ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID,
  };

  const ACCESS_ALLOWED_ACE_TYPE_U8: u8 = 0;
  const ACCESS_DENIED_ACE_TYPE_U8: u8 = 1;
  const ACCESS_DENIED_OBJECT_ACE_TYPE_U8: u8 = 6;
  const ACCESS_DENIED_CALLBACK_ACE_TYPE_U8: u8 = 10;
  const ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE_U8: u8 = 12;
  const TRUSTED_INSTALLER_SID: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
  const WRITE_OR_MODIFY_MASK: u32 = 0x0002
    | 0x0004
    | 0x0010
    | 0x0040
    | 0x0100
    | 0x0001_0000
    | 0x0004_0000
    | 0x0008_0000
    | 0x1000_0000
    | 0x4000_0000;

  struct LocalFreeGuard(*mut c_void);
  impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
      if !self.0.is_null() {
        // SAFETY: buffer allocated by Win32 security descriptor / SID API.
        unsafe {
          let _ = LocalFree(HLOCAL(self.0));
        }
      }
    }
  }

  fn sid_to_string(sid: PSID) -> Result<String, String> {
    let mut wstr = windows::core::PWSTR::null();
    // SAFETY: sid points into a live security descriptor or ACE buffer.
    unsafe { ConvertSidToStringSidW(sid, &mut wstr) }
      .map_err(|e| format!("ConvertSidToStringSidW failed: {e}"))?;
    let _guard = LocalFreeGuard(wstr.0.cast::<c_void>());
    // SAFETY: wstr is NUL-terminated UTF-16 allocated by ConvertSidToStringSidW.
    unsafe { wstr.to_string() }.map_err(|e| format!("invalid UTF-16 SID: {e}"))
  }

  let mut owner_sid = PSID::default();
  let mut dacl_ptr: *mut ACL = std::ptr::null_mut();
  let mut sd = PSECURITY_DESCRIPTOR::default();
  // SAFETY: handle is an open Win32 file/directory handle held by the caller.
  let err = unsafe {
    GetSecurityInfo(
      handle,
      SE_FILE_OBJECT,
      OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
      Some(&mut owner_sid),
      None,
      Some(&mut dacl_ptr),
      None,
      Some(&mut sd),
    )
  };
  let _sd_guard = LocalFreeGuard(sd.0);
  if err != ERROR_SUCCESS {
    return Err(format!(
      "GetSecurityInfo failed on {} (error {})",
      path.display(),
      err.0
    ));
  }

  let owner_str = sid_to_string(owner_sid)?;
  if owner_str != "S-1-5-18" && owner_str != "S-1-5-32-544" {
    return Err(format!(
      "Windows policy path {} must be owned by SYSTEM or Administrators, got SID {owner_str}",
      path.display()
    ));
  }
  if dacl_ptr.is_null() {
    return Err(format!(
      "Windows policy path {} has a NULL DACL (world-writable); failing closed",
      path.display()
    ));
  }

  let mut acl_info = ACL_SIZE_INFORMATION::default();
  let acl_info_len = u32::try_from(std::mem::size_of::<ACL_SIZE_INFORMATION>())
    .map_err(|_| "ACL_SIZE_INFORMATION size overflow".to_string())?;
  // SAFETY: dacl_ptr points into sd, kept alive by _sd_guard.
  unsafe {
    GetAclInformation(
      dacl_ptr,
      std::ptr::addr_of_mut!(acl_info).cast::<c_void>(),
      acl_info_len,
      AclSizeInformation,
    )
  }
  .map_err(|e| format!("GetAclInformation failed on {}: {e}", path.display()))?;

  for idx in 0..acl_info.AceCount {
    let mut ace_ptr: *mut c_void = std::ptr::null_mut();
    // SAFETY: idx < acl_info.AceCount and dacl_ptr is alive via _sd_guard.
    unsafe { GetAce(dacl_ptr, idx, &mut ace_ptr) }
      .map_err(|e| format!("GetAce({idx}) failed on {}: {e}", path.display()))?;
    if ace_ptr.is_null() {
      continue;
    }
    // SAFETY: Every ACE starts with ACE_HEADER.
    let header = unsafe { &*(ace_ptr.cast::<ACE_HEADER>()) };
    match header.AceType {
      ACCESS_ALLOWED_ACE_TYPE_U8 => {
        // SAFETY: AceType == ACCESS_ALLOWED_ACE_TYPE guarantees ACCESS_ALLOWED_ACE layout.
        let allow_ace = unsafe { &*(ace_ptr.cast::<ACCESS_ALLOWED_ACE>()) };
        if (allow_ace.Mask & WRITE_OR_MODIFY_MASK) != 0 {
          let ace_sid = PSID(
            std::ptr::addr_of!(allow_ace.SidStart)
              .cast_mut()
              .cast::<c_void>(),
          );
          let ace_sid_str = sid_to_string(ace_sid)?;
          if ace_sid_str != "S-1-5-18"
            && ace_sid_str != "S-1-5-32-544"
            && ace_sid_str != TRUSTED_INSTALLER_SID
          {
            return Err(format!(
              "Windows policy path {} grants write/modify access to non-admin SID {ace_sid_str}",
              path.display()
            ));
          }
        }
      }
      ACCESS_DENIED_ACE_TYPE_U8
      | ACCESS_DENIED_OBJECT_ACE_TYPE_U8
      | ACCESS_DENIED_CALLBACK_ACE_TYPE_U8
      | ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE_U8 => {}
      other => {
        return Err(format!(
          "Windows policy path {} contains unsupported ACE type {other}; failing closed",
          path.display()
        ));
      }
    }
  }
  Ok(())
}

/// Load and validate optional paired self-hosted catalog pin fields from an
/// administrator-owned `catalog-policy.json` file.
///
/// Trust-boundary vs DoS rule (aligned with `justfixit-agent`):
/// - If the parent directory or file fails ownership, ACL/mode, symlink, or
///   reparse-point checks (untrusted path — e.g. an unprivileged user creating
///   `%ProgramData%\JustFixItPolicy`), log a warning and return `Ok(None)` so
///   an unprivileged local user cannot DoS desktop bootstrap.
/// - Once the file is verified admin-owned and ACL-safe, ANY size, JSON, or
///   `self_hosted_*` validation error returns `Err(...)` fail-closed (never
///   silently downgrading an administrator's broken pin to the official catalog).
#[allow(clippy::too_many_lines)]
fn load_system_self_hosted_policy_from_path(
  path: &Path,
  require_admin_owned: bool,
  is_release_prod: bool,
) -> Result<Option<justfixit_jfx::SelfHostedCatalogConfig>, String> {
  let ignore_untrusted =
    |reason: String| -> Result<Option<justfixit_jfx::SelfHostedCatalogConfig>, String> {
      log::warn!(
        "[bootstrap] ignoring untrusted catalog-policy.json ({}): {reason}",
        path.display()
      );
      Ok(None)
    };

  if let Some(parent) = path.parent() {
    match std::fs::symlink_metadata(parent) {
      Ok(parent_meta) => {
        if is_symlink_or_reparse(&parent_meta) || !parent_meta.file_type().is_dir() {
          return ignore_untrusted(format!(
            "refusing symlink or non-directory policy parent {}",
            parent.display()
          ));
        }
        #[cfg(unix)]
        {
          use std::os::unix::fs::MetadataExt;
          if require_admin_owned && parent_meta.uid() != 0 {
            return ignore_untrusted(format!(
              "policy directory {} must be root-owned (uid 0), got uid {}",
              parent.display(),
              parent_meta.uid()
            ));
          }
          if (parent_meta.mode() & 0o022) != 0 {
            return ignore_untrusted(format!(
              "policy directory {} is group/world-writable (mode {:o})",
              parent.display(),
              parent_meta.mode() & 0o777
            ));
          }
        }
        #[cfg(windows)]
        {
          use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
          use std::os::windows::io::AsRawHandle;
          const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
          const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
          const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
          const READ_ATTRS_AND_CONTROL: u32 = 0x0002_0080;
          let dir_handle = match std::fs::OpenOptions::new()
            .access_mode(READ_ATTRS_AND_CONTROL)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(parent)
          {
            Ok(h) => h,
            Err(e) => {
              return ignore_untrusted(format!(
                "failed opening policy directory {}: {e}",
                parent.display()
              ));
            }
          };
          let dir_meta = match dir_handle.metadata() {
            Ok(m) => m,
            Err(e) => {
              return ignore_untrusted(format!(
                "failed stat on policy directory {}: {e}",
                parent.display()
              ));
            }
          };
          if (dir_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return ignore_untrusted(format!(
              "refusing reparse point policy directory {}",
              parent.display()
            ));
          }
          if require_admin_owned {
            if let Err(e) = verify_windows_policy_admin_owned_handle(
              windows::Win32::Foundation::HANDLE(dir_handle.as_raw_handle()),
              parent,
            ) {
              return ignore_untrusted(e);
            }
          }
        }
      }
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
      Err(e) => {
        return ignore_untrusted(format!(
          "failed reading policy directory {}: {e}",
          parent.display()
        ));
      }
    }
  }

  match std::fs::symlink_metadata(path) {
    Ok(meta) => {
      if is_symlink_or_reparse(&meta) {
        return ignore_untrusted(format!("refusing symlink policy file {}", path.display()));
      }
    }
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
    Err(e) => {
      return ignore_untrusted(format!(
        "failed stat on policy file {}: {e}",
        path.display()
      ));
    }
  }

  let mut opts = std::fs::OpenOptions::new();
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.read(true).custom_flags(libc::O_NOFOLLOW);
  }
  #[cfg(windows)]
  {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_GENERIC_READ: u32 = 0x0012_0089;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    opts
      .access_mode(FILE_GENERIC_READ)
      .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
  }
  #[cfg(not(any(unix, windows)))]
  {
    opts.read(true);
  }
  let file = match opts.open(path) {
    Ok(f) => f,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
    Err(e) => {
      return ignore_untrusted(format!(
        "failed opening policy file {}: {e}",
        path.display()
      ));
    }
  };

  let fd_meta = match file.metadata() {
    Ok(m) => m,
    Err(e) => {
      return ignore_untrusted(format!(
        "failed reading policy file metadata {}: {e}",
        path.display()
      ));
    }
  };
  if !fd_meta.is_file() {
    return ignore_untrusted(format!(
      "policy path {} is not a regular file",
      path.display()
    ));
  }
  #[cfg(unix)]
  {
    use std::os::unix::fs::MetadataExt;
    if require_admin_owned && fd_meta.uid() != 0 {
      return ignore_untrusted(format!(
        "policy file {} must be root-owned (uid 0), got uid {}",
        path.display(),
        fd_meta.uid()
      ));
    }
    if (fd_meta.mode() & 0o022) != 0 {
      return ignore_untrusted(format!(
        "policy file {} is group/world-writable (mode {:o})",
        path.display(),
        fd_meta.mode() & 0o777
      ));
    }
  }
  #[cfg(windows)]
  {
    use std::os::windows::fs::MetadataExt;
    use std::os::windows::io::AsRawHandle;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    if (fd_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
      return ignore_untrusted(format!(
        "refusing reparse point policy file {}",
        path.display()
      ));
    }
    if require_admin_owned {
      if let Err(e) = verify_windows_policy_admin_owned_handle(
        windows::Win32::Foundation::HANDLE(file.as_raw_handle()),
        path,
      ) {
        return ignore_untrusted(e);
      }
    }
  }
  #[cfg(not(any(unix, windows)))]
  let _ = require_admin_owned;

  // File is verified admin-owned and ACL-safe: size/JSON/schema errors MUST fail closed.
  if fd_meta.len() > MAX_SYSTEM_CATALOG_POLICY_BYTES {
    return Err(format!(
      "policy file {} exceeds {MAX_SYSTEM_CATALOG_POLICY_BYTES} bytes",
      path.display()
    ));
  }
  let mut buf = Vec::new();
  file
    .take(MAX_SYSTEM_CATALOG_POLICY_BYTES + 1)
    .read_to_end(&mut buf)
    .map_err(|e| format!("failed reading policy file {}: {e}", path.display()))?;
  if (buf.len() as u64) > MAX_SYSTEM_CATALOG_POLICY_BYTES {
    return Err(format!(
      "policy file {} exceeds {MAX_SYSTEM_CATALOG_POLICY_BYTES} bytes",
      path.display()
    ));
  }

  let parsed: SystemCatalogPolicySelfHosted = serde_json::from_slice(&buf)
    .map_err(|e| format!("invalid system catalog-policy.json {}: {e}", path.display()))?;
  justfixit_jfx::validate_self_hosted_catalog_config_with_policy(
    parsed.self_hosted_catalog_url.as_deref(),
    parsed.self_hosted_public_key.as_deref(),
    !is_release_prod,
    is_release_prod,
  )
  .map_err(|e| format!("invalid self-hosted pin in {}: {e}", path.display()))
}

/// Pure core resolving the effective self-hosted catalog pin while enforcing
/// the release privileged trust boundary:
///
/// - **Release builds (`is_release_prod == true`):** self-hosted pinning MUST
///   come from root/admin-owned, ACL-validated `catalog-policy.json`. Setting
///   unprivileged `JUSTFIXIT_SELF_HOSTED_*` env vars without a matching admin
///   policy pin fails closed loudly (never trusts unprivileged env AND never
///   silently falls back to the official catalog).
/// - **Debug / test builds (`is_release_prod == false`):** paired
///   `JUSTFIXIT_SELF_HOSTED_CATALOG_URL` + `JUSTFIXIT_SELF_HOSTED_PUBLIC_KEY`
///   env vars are permitted as a dev convenience (still fail-closed on
///   partial/malformed pairs), falling back to `catalog-policy.json` if unset.
pub fn resolve_effective_self_hosted_catalog_for(
  policy_pin: Result<Option<justfixit_jfx::SelfHostedCatalogConfig>, String>,
  env_url: Option<&str>,
  env_key: Option<&str>,
  is_release_prod: bool,
) -> Result<Option<justfixit_jfx::SelfHostedCatalogConfig>, String> {
  let policy_pin = policy_pin?;
  let has_env_url = env_url.is_some_and(|s| !s.trim().is_empty());
  let has_env_key = env_key.is_some_and(|s| !s.trim().is_empty());

  if is_release_prod {
    if has_env_url || has_env_key {
      let env_cfg = justfixit_jfx::validate_self_hosted_catalog_config_with_policy(
        env_url, env_key, false, true,
      )
      .ok()
      .flatten();
      if let (Some(ref p), Some(ref e)) = (&policy_pin, &env_cfg) {
        if p == e {
          return Ok(policy_pin);
        }
      }
      return Err(format!(
        "unprivileged {} / {} environment variables cannot override the trust anchor in release builds; configure paired self_hosted_catalog_url and self_hosted_public_key in the administrator-owned catalog-policy.json instead",
        justfixit_jfx::SELF_HOSTED_CATALOG_URL_ENV_VAR,
        justfixit_jfx::SELF_HOSTED_PUBLIC_KEY_ENV_VAR
      ));
    }
    return Ok(policy_pin);
  }

  if has_env_url || has_env_key {
    return justfixit_jfx::validate_self_hosted_catalog_config_with_policy(
      env_url, env_key, true, false,
    )
    .map_err(|e| e.to_string());
  }

  Ok(policy_pin)
}

/// Resolve the effective self-hosted catalog pin for the current build profile.
pub fn resolve_effective_self_hosted_catalog(
) -> Result<Option<justfixit_jfx::SelfHostedCatalogConfig>, String> {
  let is_release_prod = !cfg!(any(debug_assertions, test));
  let policy_pin = match system_catalog_policy_path() {
    Ok(path) => load_system_self_hosted_policy_from_path(&path, true, is_release_prod),
    Err(e) => Err(e),
  };
  let env_url = match std::env::var(justfixit_jfx::SELF_HOSTED_CATALOG_URL_ENV_VAR) {
    Ok(v) => Some(v),
    Err(std::env::VarError::NotPresent) => None,
    Err(std::env::VarError::NotUnicode(_)) => {
      return Err(format!(
        "{} is not valid UTF-8",
        justfixit_jfx::SELF_HOSTED_CATALOG_URL_ENV_VAR
      ));
    }
  };
  let env_key = match std::env::var(justfixit_jfx::SELF_HOSTED_PUBLIC_KEY_ENV_VAR) {
    Ok(v) => Some(v),
    Err(std::env::VarError::NotPresent) => None,
    Err(std::env::VarError::NotUnicode(_)) => {
      return Err(format!(
        "{} is not valid UTF-8",
        justfixit_jfx::SELF_HOSTED_PUBLIC_KEY_ENV_VAR
      ));
    }
  };
  resolve_effective_self_hosted_catalog_for(
    policy_pin,
    env_url.as_deref(),
    env_key.as_deref(),
    is_release_prod,
  )
}

/// Resolve the catalog base URL handed to the agent, honoring an active
/// self-hosted catalog pin (administrator-owned `catalog-policy.json` in release
/// builds; paired `JUSTFIXIT_SELF_HOSTED_*` env vars or policy in debug/test).
///
/// **Fail-closed invariant:** if self-hosted configuration is half-configured,
/// malformed, or supplied via unprivileged env vars in a release build, returns
/// `Err(...)` and NEVER silently falls back to the official catalog.
pub fn resolve_catalog_base_url() -> Result<String, String> {
  let self_hosted = resolve_effective_self_hosted_catalog()?;
  Ok(resolve_catalog_base_url_from(
    self_hosted,
    std::env::var("JUSTFIXIT_CATALOG_URL").ok().as_deref(),
    &platform::justfixit_dir(),
    cfg!(debug_assertions),
  ))
}

/// Pure core of [`resolve_catalog_base_url`] for deterministic tests.
pub fn resolve_catalog_base_url_from(
  self_hosted: Option<justfixit_jfx::SelfHostedCatalogConfig>,
  debug_env_override: Option<&str>,
  data_dir: &Path,
  is_debug_build: bool,
) -> String {
  if let Some(cfg) = self_hosted {
    return cfg.catalog_url;
  }
  let is_valid_base = |s: &str| {
    if is_debug_build {
      s.starts_with("https://") || s.starts_with("http://")
    } else {
      manifest::validate_trusted_https_url(s).is_ok()
    }
  };
  if is_debug_build {
    if let Some(v) = debug_env_override {
      let v = v.trim().trim_end_matches('/');
      if !v.is_empty() && is_valid_base(v) {
        return v.strip_suffix("/catalog.json").unwrap_or(v).to_string();
      }
    }
  } else if debug_env_override.is_some() {
    log::warn!("[bootstrap] ignoring JUSTFIXIT_CATALOG_URL override in release build");
  }
  read_regular_file_bounded(&data_dir.join(CATALOG_BASE_FILE), MAX_CATALOG_BASE_BYTES)
    .and_then(|bytes| String::from_utf8(bytes).ok())
    .map(|s| s.trim().trim_end_matches('/').to_string())
    .filter(|s| is_valid_base(s))
    .unwrap_or_else(|| DEFAULT_CATALOG_BASE.to_string())
}

/// Legacy wrapper around [`resolve_catalog_base_url`]. Prefer
/// [`resolve_catalog_base_url`] so misconfigured self-hosted env vars fail
/// closed loudly instead of degrading.
#[allow(dead_code)]
pub fn catalog_base_url() -> String {
  match resolve_catalog_base_url() {
    Ok(url) => url,
    Err(e) => {
      log::error!(
        "[bootstrap] invalid self-hosted catalog configuration: {e}; refusing fallback to official catalog"
      );
      String::new()
    }
  }
}

/// Sidecar signature path for a verified on-disk agent binary (`<binary>.sig`).
pub fn agent_signature_path(binary_path: &Path) -> PathBuf {
  let mut os = binary_path.as_os_str().to_os_string();
  os.push(".sig");
  PathBuf::from(os)
}

/// Sidecar version path for a verified on-disk agent binary (`<binary>.version`).
///
/// Retained strictly as non-authoritative diagnostic metadata; launch-time
/// version floor and downgrade checks require a cryptographically signed
/// [`agent_release_record_path`] + [`agent_release_sig_path`] pair.
pub fn agent_version_path(binary_path: &Path) -> PathBuf {
  let mut os = binary_path.as_os_str().to_os_string();
  os.push(".version");
  PathBuf::from(os)
}

/// Sidecar signed release metadata path for an on-disk agent binary
/// (`<binary>.release.json`).
pub fn agent_release_record_path(binary_path: &Path) -> PathBuf {
  let mut os = binary_path.as_os_str().to_os_string();
  os.push(".release.json");
  PathBuf::from(os)
}

/// Sidecar detached Ed25519 signature path for `<binary>.release.json`
/// (`<binary>.release.json.sig`).
pub fn agent_release_sig_path(binary_path: &Path) -> PathBuf {
  let mut os = binary_path.as_os_str().to_os_string();
  os.push(".release.json.sig");
  PathBuf::from(os)
}

/// Path to the per-user monotonic verified-agent floor file inside `bin_dir`
/// (`<bin_dir>/.verified-agent-floor.json`).
pub fn high_water_mark_path(bin_dir: &Path) -> PathBuf {
  bin_dir.join(HIGH_WATER_MARK_FILE)
}

/// Atomically persist the diagnostic manifest version alongside a verified agent binary.
fn write_sidecar_version(artifact_path: &Path, version: &str) -> std::io::Result<()> {
  let version_path = agent_version_path(artifact_path);
  let parent = version_path
    .parent()
    .ok_or_else(|| std::io::Error::other("invalid sidecar version path"))?;
  write_atomic_text(parent, &version_path, version.trim())
}

/// Atomically persist a verified `<binary>.release.json` and
/// `<binary>.release.json.sig` pair alongside `artifact_path`.
pub fn write_signed_agent_release_record(
  artifact_path: &Path,
  record_json_bytes: &[u8],
  sig_hex: &str,
) -> std::io::Result<()> {
  let record_path = agent_release_record_path(artifact_path);
  let sig_path = agent_release_sig_path(artifact_path);
  let parent = record_path
    .parent()
    .ok_or_else(|| std::io::Error::other("invalid sidecar release record path"))?;
  let record_text = std::str::from_utf8(record_json_bytes)
    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
  write_atomic_text(parent, &record_path, record_text)?;
  write_atomic_text(parent, &sig_path, sig_hex.trim())
}

/// Stream an HTTP response body into memory with a strict hard byte ceiling
/// (`max_bytes`) so a malicious or misconfigured server omitting or spoofing
/// `Content-Length` cannot cause unbounded allocation.
async fn read_bounded_response_bytes(
  resp: reqwest::Response,
  max_bytes: u64,
  label: &str,
) -> Result<Vec<u8>, String> {
  use futures_util::StreamExt;

  if resp.content_length().is_some_and(|len| len > max_bytes) {
    return Err(format!("{label} exceeds {max_bytes} bytes"));
  }
  let cap = resp.content_length().unwrap_or(0).min(max_bytes) as usize;
  let mut out = Vec::with_capacity(cap);
  let mut stream = resp.bytes_stream();
  while let Some(chunk) = stream.next().await {
    let chunk = chunk.map_err(|e| format!("failed streaming {label}: {e}"))?;
    if (out.len() as u64).saturating_add(chunk.len() as u64) > max_bytes {
      return Err(format!("{label} exceeded {max_bytes} bytes during stream"));
    }
    out.extend_from_slice(&chunk);
  }
  Ok(out)
}

/// Fetch `<artifact_url>.release.json` and `<artifact_url>.release.json.sig`,
/// verify the domain-separated Ed25519 signature + platform + binary SHA-256
/// before writing anything to disk, and persist them atomically alongside
/// `agent_path`.
async fn fetch_and_store_agent_release_record(
  artifact_url: &str,
  agent_path: &Path,
  expected_platform: &str,
) -> Result<(), String> {
  let record_url = format!("{artifact_url}.release.json");
  let sig_url = format!("{artifact_url}.release.json.sig");
  manifest::validate_trusted_artifact_download_url(&record_url)?;
  manifest::validate_trusted_artifact_download_url(&sig_url)?;
  let client = manifest::build_hardened_artifact_client(30).map_err(|e| e.to_string())?;

  let record_resp = client
    .get(&record_url)
    .send()
    .await
    .map_err(|e| format!("failed to fetch {record_url}: {e}"))?
    .error_for_status()
    .map_err(|e| format!("HTTP error fetching {record_url}: {e}"))?;
  let record_bytes = read_bounded_response_bytes(
    record_resp,
    MAX_AGENT_RELEASE_RECORD_BYTES,
    "release record",
  )
  .await?;

  let sig_resp = client
    .get(&sig_url)
    .send()
    .await
    .map_err(|e| format!("failed to fetch {sig_url}: {e}"))?
    .error_for_status()
    .map_err(|e| format!("HTTP error fetching {sig_url}: {e}"))?;
  let sig_bytes =
    read_bounded_response_bytes(sig_resp, MAX_AGENT_RELEASE_SIG_BYTES, "release signature").await?;
  let sig_hex = std::str::from_utf8(&sig_bytes)
    .map_err(|e| format!("non-UTF-8 release signature: {e}"))?
    .trim();

  let binary_bytes = read_regular_file_bounded(agent_path, MAX_AGENT_BYTES).ok_or_else(|| {
    format!(
      "cannot read non-symlink agent binary {} for SHA-256 binding check",
      agent_path.display()
    )
  })?;
  verify_signed_agent_release_record_bytes(
    &binary_bytes,
    agent_path,
    &record_bytes,
    sig_hex,
    TRUSTED_SIGNING_KEYS,
    expected_platform,
  )?;

  write_signed_agent_release_record(agent_path, &record_bytes, sig_hex)
    .map_err(|e| format!("failed persisting signed release record: {e}"))
}

/// Strictly validate SemVer 2.0.0 syntax (`MAJOR.MINOR.PATCH[-prerelease][+build]`),
/// including §9 (numeric prerelease identifiers must not include leading zeroes).
///
/// Unlike [`parse_version`] (which tolerates legacy partial version strings for
/// minimum-shell checks), signed agent release records and high-water-mark floors
/// reject malformed versions fail-closed.
pub fn is_valid_semver(version: &str) -> bool {
  if version.is_empty() || version.len() > 128 || version.trim() != version {
    return false;
  }
  let (without_build, build) = match version.split_once('+') {
    Some((head, b)) => (head, Some(b)),
    None => (version, None),
  };
  if let Some(b) = build {
    if b.is_empty()
      || !b.split('.').all(|id| {
        !id.is_empty()
          && id
            .bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == b'-')
      })
    {
      return false;
    }
  }
  let (core, pre) = match without_build.split_once('-') {
    Some((c, p)) => (c, Some(p)),
    None => (without_build, None),
  };
  if let Some(p) = pre {
    if p.is_empty()
      || !p.split('.').all(|id| {
        if id.is_empty()
          || !id
            .bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == b'-')
        {
          return false;
        }
        // SemVer 2.0.0 §9: numeric prerelease identifiers MUST NOT include leading zeroes.
        let is_numeric = id.bytes().all(|ch| ch.is_ascii_digit());
        !is_numeric || id.len() == 1 || !id.starts_with('0')
      })
    {
      return false;
    }
  }
  let mut parts = core.split('.');
  let (Some(major), Some(minor), Some(patch), None) =
    (parts.next(), parts.next(), parts.next(), parts.next())
  else {
    return false;
  };
  [major, minor, patch].iter().all(|seg| {
    !seg.is_empty()
      && seg.bytes().all(|b| b.is_ascii_digit())
      && (seg.len() == 1 || !seg.starts_with('0'))
      && seg.parse::<u32>().is_ok()
  })
}

/// Decode an exact 64-hex-character SHA-256 string into 32 raw bytes.
fn decode_sha256_hex(hex_str: &str) -> Option<[u8; 32]> {
  let trimmed = hex_str.trim();
  if trimmed.len() != 64 {
    return None;
  }
  let decoded = hex::decode(trimmed).ok()?;
  decoded.try_into().ok()
}

/// Verify raw `<agent>.release.json` bytes + detached signature against
/// `trusted_keys`, `expected_platform`, and an already-loaded `binary_bytes`
/// buffer (single-read verification eliminates dual-read TOCTOU).
fn verify_signed_agent_release_record_bytes(
  binary_bytes: &[u8],
  binary_path: &Path,
  record_bytes: &[u8],
  sig_hex: &str,
  trusted_keys: &[[u8; 32]],
  expected_platform: &str,
) -> Result<AgentReleaseRecord, String> {
  if trusted_keys.is_empty() {
    return Err("no trusted signing keys configured".into());
  }
  if expected_platform.trim().is_empty() {
    return Err("expected platform must not be empty".into());
  }
  if record_bytes.len() as u64 > MAX_AGENT_RELEASE_RECORD_BYTES {
    return Err(format!(
      "agent release record exceeds maximum size ({MAX_AGENT_RELEASE_RECORD_BYTES} bytes)"
    ));
  }
  let sig_hex = sig_hex.trim();
  if sig_hex.len() != 128 {
    return Err("agent release signature must be 128 hex characters (64-byte Ed25519)".into());
  }
  if !verify_ed25519_any_with_domain(
    Some(AGENT_RELEASE_SIG_DOMAIN),
    record_bytes,
    sig_hex,
    trusted_keys,
  ) {
    return Err(
      "agent release record failed domain-separated Ed25519 signature verification".into(),
    );
  }

  let record: AgentReleaseRecord = serde_json::from_slice(record_bytes)
    .map_err(|e| format!("invalid agent release record JSON: {e}"))?;

  if record.platform != expected_platform {
    return Err(format!(
      "agent release record platform mismatch: record='{}', expected='{expected_platform}'",
      record.platform
    ));
  }
  if !is_valid_semver(&record.agent_version) {
    return Err(format!(
      "agent release record contains invalid SemVer version '{}'",
      record.agent_version
    ));
  }

  let expected_digest = decode_sha256_hex(&record.sha256)
    .ok_or_else(|| "agent release record sha256 must be 64 hex characters".to_string())?;

  let actual_digest: [u8; 32] = Sha256::digest(binary_bytes).into();
  if !bool::from(actual_digest.ct_eq(&expected_digest)) {
    return Err(format!(
      "agent binary {} SHA-256 does not match signed release record",
      binary_path.display()
    ));
  }

  Ok(record)
}

/// Read `<agent>.release.json` + `<agent>.release.json.sig` beside `binary_path`
/// and verify them against an already-loaded `binary_bytes` buffer.
fn verify_signed_agent_release_record_for_bytes(
  binary_bytes: &[u8],
  binary_path: &Path,
  trusted_keys: &[[u8; 32]],
  expected_platform: &str,
) -> Result<AgentReleaseRecord, String> {
  let record_path = agent_release_record_path(binary_path);
  let sig_path = agent_release_sig_path(binary_path);

  let record_bytes = read_regular_file_bounded(&record_path, MAX_AGENT_RELEASE_RECORD_BYTES)
    .ok_or_else(|| {
      format!(
        "missing, symlinked, or oversized agent release record {}",
        record_path.display()
      )
    })?;
  let sig_bytes =
    read_regular_file_bounded(&sig_path, MAX_AGENT_RELEASE_SIG_BYTES).ok_or_else(|| {
      format!(
        "missing, symlinked, or oversized agent release signature {}",
        sig_path.display()
      )
    })?;
  let sig_hex = String::from_utf8(sig_bytes).map_err(|e| {
    format!(
      "non-UTF-8 agent release signature {}: {e}",
      sig_path.display()
    )
  })?;

  verify_signed_agent_release_record_bytes(
    binary_bytes,
    binary_path,
    &record_bytes,
    sig_hex.trim(),
    trusted_keys,
    expected_platform,
  )
}

/// Verify `<agent>.release.json` + `<agent>.release.json.sig` beside
/// `binary_path` against `trusted_keys` and `expected_platform`.
///
/// Enforces fail-closed:
/// - Rejects symlinks (with Unix `O_NOFOLLOW`), Windows reparse points, and
///   non-regular files on `<agent>.release.json`, `<agent>.release.json.sig`,
///   and `binary_path`.
/// - Caps `<agent>.release.json` at 64 KiB and `<agent>.release.json.sig` at
///   512 bytes (exact 128-hex Ed25519 signature).
/// - Verifies Ed25519 signature over `AGENT_RELEASE_SIG_DOMAIN || bytes`
///   (rejecting raw/cross-domain signatures).
/// - Verifies `record.platform == expected_platform` and strict SemVer syntax.
/// - Recomputes SHA-256 of `binary_path` and checks constant-time equality
///   against `record.sha256`.
pub fn verify_signed_agent_release_record(
  binary_path: &Path,
  trusted_keys: &[[u8; 32]],
  expected_platform: &str,
) -> Result<AgentReleaseRecord, String> {
  let binary_bytes = read_regular_file_bounded(binary_path, MAX_AGENT_BYTES).ok_or_else(|| {
    format!(
      "cannot read non-symlink agent binary {} for SHA-256 binding check",
      binary_path.display()
    )
  })?;
  verify_signed_agent_release_record_for_bytes(
    &binary_bytes,
    binary_path,
    trusted_keys,
    expected_platform,
  )
}

/// Read the persisted per-user verified-agent high-water-mark version from
/// `<bin_dir>/.verified-agent-floor.json`.
///
/// Returns `Ok(None)` only when the floor file does not exist yet. Rejects
/// symlinks, Windows reparse points, oversized files, corrupt JSON, and invalid
/// SemVer strings fail-closed (`Err`).
pub fn read_high_water_mark(bin_dir: &Path) -> Result<Option<String>, String> {
  let floor_path = high_water_mark_path(bin_dir);
  match std::fs::symlink_metadata(&floor_path) {
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
    Err(e) => {
      return Err(format!(
        "cannot stat high-water-mark floor {}: {e}",
        floor_path.display()
      ));
    }
    Ok(meta) => {
      if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
        return Err(format!(
          "refusing symlink or non-regular high-water-mark floor {}",
          floor_path.display()
        ));
      }
      if meta.len() > MAX_HIGH_WATER_MARK_BYTES {
        return Err(format!(
          "high-water-mark floor {} exceeds {MAX_HIGH_WATER_MARK_BYTES} bytes",
          floor_path.display()
        ));
      }
    }
  }

  let bytes =
    read_regular_file_bounded(&floor_path, MAX_HIGH_WATER_MARK_BYTES).ok_or_else(|| {
      format!(
        "failed bounded read of high-water-mark floor {}",
        floor_path.display()
      )
    })?;
  let floor: VerifiedAgentFloor = serde_json::from_slice(&bytes)
    .map_err(|e| format!("invalid high-water-mark floor JSON: {e}"))?;
  if !is_valid_semver(&floor.highest_verified_version) {
    return Err(format!(
      "high-water-mark floor contains invalid SemVer version '{}'",
      floor.highest_verified_version
    ));
  }
  Ok(Some(floor.highest_verified_version))
}

/// Monotonically advance and atomically persist (`0o600`, rejecting symlinks)
/// the per-user verified-agent high-water-mark floor in
/// `<bin_dir>/.verified-agent-floor.json`.
///
/// If an existing floor is already `>= version`, the file is left untouched and
/// the existing higher version is returned.
pub fn record_high_water_mark(
  bin_dir: &Path,
  version: &str,
  platform_key: &str,
) -> Result<String, String> {
  if !is_valid_semver(version) {
    return Err(format!(
      "cannot record invalid SemVer high-water-mark '{version}'"
    ));
  }
  if platform_key.trim().is_empty() {
    return Err("platform must not be empty when recording high-water-mark".into());
  }
  if let Ok(dir_meta) = std::fs::symlink_metadata(bin_dir) {
    if is_symlink_or_reparse(&dir_meta) || !dir_meta.file_type().is_dir() {
      return Err(format!(
        "refusing to write high-water-mark into symlink or non-directory {}",
        bin_dir.display()
      ));
    }
  }

  if let Some(existing) = read_high_water_mark(bin_dir)? {
    if version_satisfies(&existing, version) {
      return Ok(existing);
    }
  }

  let floor_path = high_water_mark_path(bin_dir);
  if let Ok(meta) = std::fs::symlink_metadata(&floor_path) {
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
      return Err(format!(
        "refusing to overwrite symlink or non-regular floor file {}",
        floor_path.display()
      ));
    }
  }

  let floor = VerifiedAgentFloor {
    highest_verified_version: version.to_string(),
    platform: platform_key.to_string(),
    updated_at: chrono::Utc::now().to_rfc3339(),
  };
  let payload = serde_json::to_vec_pretty(&floor)
    .map_err(|e| format!("failed serializing high-water-mark floor: {e}"))?;
  crate::logging::write_private_atomic(&floor_path, &payload)
    .map_err(|e| format!("failed writing high-water-mark floor: {e}"))?;

  Ok(version.to_string())
}

/// Version of the agent helper bundled inside the desktop app. The helper is
/// built and released in lockstep with the desktop shell, so it shares
/// `CARGO_PKG_VERSION`.
pub fn bundled_agent_version() -> &'static str {
  env!("CARGO_PKG_VERSION")
}

/// Verify that an installed agent binary in `~/.justfixit/bin` is eligible to
/// launch ahead of the bundled helper.
///
/// Enforces all four anti-downgrade and integrity gates fail-closed:
/// 1. Binary signature (`<agent>.sig`) verifies against `trusted_keys`.
/// 2. Signed release record (`<agent>.release.json` + `.sig`) verifies over
///    `AGENT_RELEASE_SIG_DOMAIN || bytes`, matches `expected_platform`, carries
///    valid SemVer, and binds the binary's exact SHA-256 digest. A plain-text
///    `.version` sidecar without a valid signed release record fails closed.
/// 3. `record.agent_version >= bundled_floor` AND (unless
///    `policy.allow_local_rollback` is set by an explicit local UI action)
///    `record.agent_version >= high_water_mark`.
/// 4. Advances the monotonic high-water-mark floor when
///    `record.agent_version > current_hwm`.
pub fn verify_installed_agent_for_launch_with_keys(
  binary_path: &Path,
  bundled_floor: &str,
  expected_platform: &str,
  trusted_keys: &[[u8; 32]],
  policy: AgentLaunchPolicy,
) -> Result<AgentReleaseRecord, String> {
  if trusted_keys.is_empty() {
    return Err("no trusted signing keys configured".into());
  }

  // Single-read via `O_NOFOLLOW`: verify BOTH `<agent>.sig` AND
  // `<agent>.release.json` SHA-256 over the exact same byte buffer so a
  // concurrent local swap cannot split the two checks (`P1-4`).
  let binary_bytes = read_regular_file_bounded(binary_path, MAX_AGENT_BYTES).ok_or_else(|| {
    format!(
      "missing, symlinked, or oversized agent binary {}",
      binary_path.display()
    )
  })?;

  let sig_path = agent_signature_path(binary_path);
  let sig_bytes = read_regular_file_bounded(&sig_path, 512).ok_or_else(|| {
    format!(
      "missing or invalid agent signature file {}",
      sig_path.display()
    )
  })?;
  let sig_hex = String::from_utf8(sig_bytes)
    .map_err(|e| format!("non-UTF-8 agent signature {}: {e}", sig_path.display()))?;
  if !verify_ed25519_any(&binary_bytes, sig_hex.trim(), trusted_keys) {
    return Err(format!(
      "agent binary {} failed Ed25519 signature verification against trusted signing keys",
      binary_path.display()
    ));
  }

  let record = verify_signed_agent_release_record_for_bytes(
    &binary_bytes,
    binary_path,
    trusted_keys,
    expected_platform,
  )?;

  if !version_satisfies(&record.agent_version, bundled_floor) {
    return Err(format!(
      "installed agent version {} is below bundled floor {bundled_floor}",
      record.agent_version
    ));
  }

  let bin_dir = binary_path.parent().ok_or_else(|| {
    format!(
      "agent binary {} has no parent directory",
      binary_path.display()
    )
  })?;

  let current_hwm = read_high_water_mark(bin_dir)?;
  if let Some(ref hwm) = current_hwm {
    if !policy.allow_local_rollback && !version_satisfies(&record.agent_version, hwm) {
      return Err(format!(
        "installed agent version {} is below persisted high-water-mark {hwm} (rollback not enabled)",
        record.agent_version
      ));
    }
  }

  let should_advance = match current_hwm.as_deref() {
    None => true,
    Some(hwm) => version_strictly_greater(&record.agent_version, hwm),
  };
  if should_advance {
    record_high_water_mark(bin_dir, &record.agent_version, expected_platform)?;
  }

  Ok(record)
}

/// Launch-time eligibility check using the compiled-in [`TRUSTED_SIGNING_KEYS`]
/// and current runtime platform.
pub fn verify_installed_agent_for_launch(
  binary_path: &Path,
  bundled_floor: &str,
  policy: AgentLaunchPolicy,
) -> Result<AgentReleaseRecord, String> {
  verify_installed_agent_for_launch_with_keys(
    binary_path,
    bundled_floor,
    &platform::detect_platform(),
    TRUSTED_SIGNING_KEYS,
    policy,
  )
}

/// Version floor: true only when the bootstrap-installed agent at
/// `binary_path` passes binary signature verification, domain-separated signed
/// release-record verification (SHA-256 + platform binding), bundled version
/// floor `>= floor`, and the persisted per-user high-water-mark floor.
pub fn installed_agent_meets_version_floor(binary_path: &Path, floor: &str) -> bool {
  verify_installed_agent_for_launch(binary_path, floor, AgentLaunchPolicy::default()).is_ok()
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
/// For raw-signed artifacts such as agent binaries; use
/// [`read_verified_catalog_bytes`] for ADR-018 domain-separated catalogs.
pub fn read_verified_file_bytes(
  path: &Path,
  expected_sha256: &str,
  expected_sig: &str,
  max_bytes: u64,
) -> Option<Vec<u8>> {
  read_verified_file_bytes_with_keys(
    path,
    expected_sha256,
    expected_sig,
    max_bytes,
    None,
    TRUSTED_SIGNING_KEYS,
  )
}

/// Single-read bounded verification of an on-disk `catalog.json` against BOTH
/// raw-byte SHA-256 and ADR-018 domain-separated Ed25519 signature
/// (`CATALOG_SIG_DOMAIN || bytes`) under [`TRUSTED_SIGNING_KEYS`].
///
/// Rejects symlinks, special files (FIFOs), oversized files, and raw
/// un-prefixed signatures fail-closed.
pub fn read_verified_catalog_bytes(
  path: &Path,
  expected_sha256: &str,
  expected_sig: &str,
  max_bytes: u64,
) -> Option<Vec<u8>> {
  read_verified_file_bytes_with_keys(
    path,
    expected_sha256,
    expected_sig,
    max_bytes,
    Some(CATALOG_SIG_DOMAIN),
    TRUSTED_SIGNING_KEYS,
  )
}

fn read_verified_file_bytes_with_keys(
  path: &Path,
  expected_sha256: &str,
  expected_sig: &str,
  max_bytes: u64,
  sig_domain: Option<&[u8]>,
  keys: &[[u8; 32]],
) -> Option<Vec<u8>> {
  let bytes = read_regular_file_bounded(path, max_bytes)?;
  let actual_sha256 = format!("{:x}", Sha256::digest(&bytes));
  if !actual_sha256.eq_ignore_ascii_case(expected_sha256) {
    return None;
  }
  if !verify_ed25519_any_with_domain(sig_domain, &bytes, expected_sig.trim(), keys) {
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
/// sidecar against explicit `trusted_keys` before spawning it (#189).
pub fn verify_installed_agent_binary_with_keys(
  binary_path: &Path,
  trusted_keys: &[[u8; 32]],
) -> Result<(), String> {
  if trusted_keys.is_empty() {
    return Err("no trusted signing keys configured".into());
  }
  let sig_path = agent_signature_path(binary_path);
  let sig_bytes = read_regular_file_bounded(&sig_path, 512).ok_or_else(|| {
    format!(
      "missing or invalid agent signature file {}",
      sig_path.display()
    )
  })?;
  let sig_hex = String::from_utf8(sig_bytes)
    .map_err(|e| format!("non-UTF-8 agent signature {}: {e}", sig_path.display()))?;
  let Some(binary_bytes) = read_regular_file_bounded(binary_path, MAX_AGENT_BYTES) else {
    return Err(format!(
      "missing, symlinked, or oversized agent binary {}",
      binary_path.display()
    ));
  };
  if !verify_ed25519_any(&binary_bytes, sig_hex.trim(), trusted_keys) {
    return Err(format!(
      "agent binary {} failed Ed25519 signature verification against trusted signing keys",
      binary_path.display()
    ));
  }
  Ok(())
}

/// Verify an installed `justfixit-agent` binary on disk using its `<binary>.sig`
/// sidecar against the compiled-in [`TRUSTED_SIGNING_KEYS`] before spawning it (#189).
pub fn verify_installed_agent_binary(binary_path: &Path) -> Result<(), String> {
  verify_installed_agent_binary_with_keys(binary_path, TRUSTED_SIGNING_KEYS)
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

/// Verify a detached Ed25519 signature over `domain || data` (when `domain` is
/// `Some`) or raw `data` (when `domain` is `None`) against ANY key in `keys`.
///
/// Fails closed: when `domain` is `Some(_)`, a signature over raw `data`
/// without the prefix is rejected.
pub fn verify_ed25519_any_with_domain(
  domain: Option<&[u8]>,
  data: &[u8],
  sig_hex: &str,
  keys: &[[u8; 32]],
) -> bool {
  match domain {
    Some(prefix) => {
      let mut msg = Vec::with_capacity(prefix.len().saturating_add(data.len()));
      msg.extend_from_slice(prefix);
      msg.extend_from_slice(data);
      verify_ed25519_any(&msg, sig_hex, keys)
    }
    None => verify_ed25519_any(data, sig_hex, keys),
  }
}

/// Verify an ADR-018 detached Ed25519 catalog signature over
/// `CATALOG_SIG_DOMAIN || data` against ANY key in `keys`.
///
/// Rejects raw un-prefixed signatures fail-closed.
pub fn verify_catalog_ed25519_any(data: &[u8], sig_hex: &str, keys: &[[u8; 32]]) -> bool {
  verify_ed25519_any_with_domain(Some(CATALOG_SIG_DOMAIN), data, sig_hex, keys)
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

/// True iff SemVer `candidate` is strictly newer than `baseline`.
fn version_strictly_greater(candidate: &str, baseline: &str) -> bool {
  version_satisfies(candidate, baseline) && !version_satisfies(baseline, candidate)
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

  #[test]
  fn bug043_catalog_signature_requires_adr018_domain_prefix() {
    use ed25519_dalek::{Signer, SigningKey};

    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let trusted = [signing_key.verifying_key().to_bytes()];
    let catalog_bytes = br#"{"version":1,"sequence":7,"packages":{"demo":{}}}"#;
    let catalog_sha256 = format!("{:x}", Sha256::digest(catalog_bytes));

    let mut prefixed_payload = Vec::with_capacity(CATALOG_SIG_DOMAIN.len() + catalog_bytes.len());
    prefixed_payload.extend_from_slice(CATALOG_SIG_DOMAIN);
    prefixed_payload.extend_from_slice(catalog_bytes);
    let domain_sig_hex = hex::encode(signing_key.sign(&prefixed_payload).to_bytes());
    let raw_sig_hex = hex::encode(signing_key.sign(catalog_bytes).to_bytes());

    let mut wrong_domain_payload = Vec::new();
    wrong_domain_payload.extend_from_slice(b"justfixit-catalog-v2\n");
    wrong_domain_payload.extend_from_slice(catalog_bytes);
    let wrong_domain_sig_hex = hex::encode(signing_key.sign(&wrong_domain_payload).to_bytes());

    // ADR-018 domain-prefixed signature verifies.
    assert!(verify_catalog_ed25519_any(
      catalog_bytes,
      &domain_sig_hex,
      &trusted
    ));
    // Raw un-prefixed signature MUST fail closed.
    assert!(!verify_catalog_ed25519_any(
      catalog_bytes,
      &raw_sig_hex,
      &trusted
    ));
    // Wrong domain prefix MUST fail closed.
    assert!(!verify_catalog_ed25519_any(
      catalog_bytes,
      &wrong_domain_sig_hex,
      &trusted
    ));
    // Cross-protocol separation: domain-prefixed catalog signature MUST NOT verify as a raw artifact.
    assert!(!verify_ed25519_any_with_domain(
      None,
      catalog_bytes,
      &domain_sig_hex,
      &trusted
    ));

    // On-disk cached catalog verification enforces the same domain prefix + raw SHA-256.
    let dir = tempfile::tempdir().unwrap();
    let catalog_path = dir.path().join("catalog.json");
    std::fs::write(&catalog_path, catalog_bytes).unwrap();

    let verified = read_verified_file_bytes_with_keys(
      &catalog_path,
      &catalog_sha256,
      &format!("{domain_sig_hex}\n"),
      MAX_CATALOG_BYTES,
      Some(CATALOG_SIG_DOMAIN),
      &trusted,
    );
    assert_eq!(verified.as_deref(), Some(catalog_bytes.as_slice()));

    // Raw un-prefixed signature against on-disk catalog MUST fail closed.
    assert!(read_verified_file_bytes_with_keys(
      &catalog_path,
      &catalog_sha256,
      &raw_sig_hex,
      MAX_CATALOG_BYTES,
      Some(CATALOG_SIG_DOMAIN),
      &trusted,
    )
    .is_none());

    // Tampered file bytes MUST fail closed even if SHA-256 matches the tampered file.
    let tampered = br#"{"version":1,"sequence":8,"packages":{"demo":{}}}"#;
    let tampered_sha256 = format!("{:x}", Sha256::digest(tampered));
    std::fs::write(&catalog_path, tampered).unwrap();
    assert!(read_verified_file_bytes_with_keys(
      &catalog_path,
      &tampered_sha256,
      &domain_sig_hex,
      MAX_CATALOG_BYTES,
      Some(CATALOG_SIG_DOMAIN),
      &trusted,
    )
    .is_none());
  }

  fn sign_test_agent_bundle(
    binary_path: &Path,
    binary_bytes: &[u8],
    version: &str,
    platform: &str,
    signing_key: &ed25519_dalek::SigningKey,
  ) -> (String, Vec<u8>, String) {
    use ed25519_dalek::Signer;

    std::fs::create_dir_all(binary_path.parent().unwrap()).unwrap();
    std::fs::write(binary_path, binary_bytes).unwrap();

    let bin_sig_hex = hex::encode(signing_key.sign(binary_bytes).to_bytes());
    std::fs::write(agent_signature_path(binary_path), &bin_sig_hex).unwrap();

    let sha256 = format!("{:x}", Sha256::digest(binary_bytes));
    let record = AgentReleaseRecord {
      agent_version: version.to_string(),
      platform: platform.to_string(),
      sha256,
    };
    let record_bytes = serde_json::to_vec(&record).unwrap();
    let mut domain_payload =
      Vec::with_capacity(AGENT_RELEASE_SIG_DOMAIN.len() + record_bytes.len());
    domain_payload.extend_from_slice(AGENT_RELEASE_SIG_DOMAIN);
    domain_payload.extend_from_slice(&record_bytes);
    let record_sig_hex = hex::encode(signing_key.sign(&domain_payload).to_bytes());

    std::fs::write(agent_release_record_path(binary_path), &record_bytes).unwrap();
    std::fs::write(agent_release_sig_path(binary_path), &record_sig_hex).unwrap();
    (bin_sig_hex, record_bytes, record_sig_hex)
  }

  #[test]
  fn bug018_forged_plain_version_without_signed_release_record_fails_closed() {
    use ed25519_dalek::{Signer, SigningKey};

    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("bin").join(agent_file_name());
    std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
    let binary_bytes = b"validly-signed-old-agent-binary";
    std::fs::write(&bin, binary_bytes).unwrap();

    let key = SigningKey::from_bytes(&[0x11u8; 32]);
    let trusted = [key.verifying_key().to_bytes()];
    // Binary itself has a valid Ed25519 `.sig`, and attacker forged `.version` to 9.9.9.
    let bin_sig = hex::encode(key.sign(binary_bytes).to_bytes());
    std::fs::write(agent_signature_path(&bin), bin_sig).unwrap();
    std::fs::write(agent_version_path(&bin), b"9.9.9").unwrap();

    // Without a signed `.release.json` + `.release.json.sig`, launch check MUST fail closed.
    let err = verify_installed_agent_for_launch_with_keys(
      &bin,
      "0.1.5",
      "macos-arm64",
      &trusted,
      AgentLaunchPolicy::default(),
    )
    .unwrap_err();
    assert!(
      err.contains("release record"),
      "expected missing release record error, got: {err}"
    );
  }

  #[test]
  fn bug018_tampered_binary_sha256_mismatch_fails_closed() {
    use ed25519_dalek::{Signer, SigningKey};

    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("bin").join(agent_file_name());
    let key = SigningKey::from_bytes(&[0x22u8; 32]);
    let trusted = [key.verifying_key().to_bytes()];

    sign_test_agent_bundle(&bin, b"agent-v0.2.0", "0.2.0", "macos-arm64", &key);

    // Replace binary with an older validly signed binary + its `.sig` (rollback swap).
    let older_bytes = b"agent-v0.1.0-vulnerable";
    std::fs::write(&bin, older_bytes).unwrap();
    let older_sig = hex::encode(key.sign(older_bytes).to_bytes());
    std::fs::write(agent_signature_path(&bin), older_sig).unwrap();

    let err = verify_signed_agent_release_record(&bin, &trusted, "macos-arm64").unwrap_err();
    assert!(
      err.contains("SHA-256"),
      "expected SHA-256 mismatch error, got: {err}"
    );
  }

  #[test]
  fn bug018_wrong_platform_in_signed_record_fails_closed() {
    use ed25519_dalek::SigningKey;

    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("bin").join(agent_file_name());
    let key = SigningKey::from_bytes(&[0x33u8; 32]);
    let trusted = [key.verifying_key().to_bytes()];

    sign_test_agent_bundle(&bin, b"linux-agent-bytes", "0.2.0", "linux-x64", &key);

    let err = verify_signed_agent_release_record(&bin, &trusted, "macos-arm64").unwrap_err();
    assert!(
      err.contains("platform mismatch"),
      "expected platform mismatch error, got: {err}"
    );
  }

  #[test]
  fn bug018_cross_domain_raw_signature_replay_fails_closed() {
    use ed25519_dalek::{Signer, SigningKey};

    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("bin").join(agent_file_name());
    let key = SigningKey::from_bytes(&[0x44u8; 32]);
    let trusted = [key.verifying_key().to_bytes()];

    let (_, record_bytes, _) =
      sign_test_agent_bundle(&bin, b"agent-v0.2.0", "0.2.0", "windows-x64", &key);

    // Overwrite `.release.json.sig` with a raw signature (missing AGENT_RELEASE_SIG_DOMAIN).
    let raw_sig = hex::encode(key.sign(&record_bytes).to_bytes());
    std::fs::write(agent_release_sig_path(&bin), raw_sig).unwrap();

    let err = verify_signed_agent_release_record(&bin, &trusted, "windows-x64").unwrap_err();
    assert!(
      err.contains("domain-separated"),
      "expected domain-separation verification error, got: {err}"
    );
  }

  #[test]
  fn bug018_high_water_mark_blocks_downgrade_unless_explicit_local_rollback_opt_in() {
    use ed25519_dalek::SigningKey;

    let dir = tempfile::tempdir().unwrap();
    let bin_dir = dir.path().join("bin");
    let bin = bin_dir.join(agent_file_name());
    let key = SigningKey::from_bytes(&[0x55u8; 32]);
    let trusted = [key.verifying_key().to_bytes()];

    // Launch 0.3.0 first -> succeeds and records HWM = 0.3.0.
    sign_test_agent_bundle(&bin, b"agent-v0.3.0", "0.3.0", "macos-arm64", &key);
    let rec = verify_installed_agent_for_launch_with_keys(
      &bin,
      "0.1.5",
      "macos-arm64",
      &trusted,
      AgentLaunchPolicy::default(),
    )
    .expect("0.3.0 should pass and advance HWM");
    assert_eq!(rec.agent_version, "0.3.0");
    assert_eq!(
      read_high_water_mark(&bin_dir).unwrap().as_deref(),
      Some("0.3.0")
    );

    // Attempt downgrade to validly signed 0.2.0 (which is STILL >= bundled 0.1.5!).
    sign_test_agent_bundle(&bin, b"agent-v0.2.0", "0.2.0", "macos-arm64", &key);
    let err = verify_installed_agent_for_launch_with_keys(
      &bin,
      "0.1.5",
      "macos-arm64",
      &trusted,
      AgentLaunchPolicy::default(),
    )
    .unwrap_err();
    assert!(
      err.contains("high-water-mark"),
      "expected high-water-mark downgrade error, got: {err}"
    );

    // Explicit local UI rollback opt-in permits 0.2.0 (>= bundled 0.1.5)
    // WITHOUT lowering the persisted high-water-mark floor (stays 0.3.0).
    let rollback_rec = verify_installed_agent_for_launch_with_keys(
      &bin,
      "0.1.5",
      "macos-arm64",
      &trusted,
      AgentLaunchPolicy {
        allow_local_rollback: true,
      },
    )
    .expect("explicit local rollback should permit 0.2.0 >= bundled 0.1.5");
    assert_eq!(rollback_rec.agent_version, "0.2.0");
    assert_eq!(
      read_high_water_mark(&bin_dir).unwrap().as_deref(),
      Some("0.3.0"),
      "high-water-mark must remain monotonic"
    );
  }

  #[test]
  fn bug018_symlink_and_oversized_release_record_and_floor_fail_closed() {
    use ed25519_dalek::SigningKey;

    let dir = tempfile::tempdir().unwrap();
    let bin_dir = dir.path().join("bin");
    let bin = bin_dir.join(agent_file_name());
    let key = SigningKey::from_bytes(&[0x66u8; 32]);
    let trusted = [key.verifying_key().to_bytes()];

    sign_test_agent_bundle(&bin, b"agent-v0.2.0", "0.2.0", "linux-x64", &key);

    // Oversized release record (> 64 KiB) fails closed.
    let huge = vec![b' '; (MAX_AGENT_RELEASE_RECORD_BYTES + 16) as usize];
    std::fs::write(agent_release_record_path(&bin), huge).unwrap();
    assert!(verify_signed_agent_release_record(&bin, &trusted, "linux-x64").is_err());

    // Restore valid bundle, then test Unix symlinks on `.release.json`, `.release.json.sig`, and HWM floor.
    #[cfg(unix)]
    {
      sign_test_agent_bundle(&bin, b"agent-v0.2.0", "0.2.0", "linux-x64", &key);
      let real_rec = dir.path().join("outside-release.json");
      std::fs::copy(agent_release_record_path(&bin), &real_rec).unwrap();
      std::fs::remove_file(agent_release_record_path(&bin)).unwrap();
      std::os::unix::fs::symlink(&real_rec, agent_release_record_path(&bin)).unwrap();
      assert!(verify_signed_agent_release_record(&bin, &trusted, "linux-x64").is_err());

      sign_test_agent_bundle(&bin, b"agent-v0.2.0", "0.2.0", "linux-x64", &key);
      let real_sig = dir.path().join("outside-release.sig");
      std::fs::copy(agent_release_sig_path(&bin), &real_sig).unwrap();
      std::fs::remove_file(agent_release_sig_path(&bin)).unwrap();
      std::os::unix::fs::symlink(&real_sig, agent_release_sig_path(&bin)).unwrap();
      assert!(verify_signed_agent_release_record(&bin, &trusted, "linux-x64").is_err());

      sign_test_agent_bundle(&bin, b"agent-v0.2.0", "0.2.0", "linux-x64", &key);
      let outside_floor = dir.path().join("outside-floor.json");
      std::fs::write(&outside_floor, br#"{"highest_verified_version":"0.1.0","platform":"linux-x64","updated_at":"2026-12-06T00:00:00Z"}"#).unwrap();
      std::os::unix::fs::symlink(&outside_floor, high_water_mark_path(&bin_dir)).unwrap();
      assert!(read_high_water_mark(&bin_dir).is_err());
      assert!(record_high_water_mark(&bin_dir, "0.2.0", "linux-x64").is_err());
    }
  }

  #[test]
  fn bug018_semver_validation_rejects_malformed_versions() {
    assert!(is_valid_semver("0.1.5"));
    assert!(is_valid_semver("1.2.3-rc.1+build.42"));
    assert!(is_valid_semver("1.2.3-0"));
    assert!(is_valid_semver("1.2.3-01a"));
    assert!(!is_valid_semver(""));
    assert!(!is_valid_semver("0.1"));
    assert!(!is_valid_semver("0.1.x"));
    assert!(!is_valid_semver("01.2.3"));
    assert!(!is_valid_semver("1.2.3-01"));
    assert!(!is_valid_semver("1.2.3-rc.01"));
    assert!(!is_valid_semver("1.2.3-"));
    assert!(!is_valid_semver("1.2.3+"));
    assert!(!is_valid_semver(" 1.2.3 "));
  }

  #[tokio::test]
  async fn local_only_bootstrap_skips_remote_manifest_and_marks_ready() {
    let local_only_settings = crate::settings::Settings {
      local_only: true,
      ..crate::settings::Settings::default()
    };
    let default_settings = crate::settings::Settings::default();

    for (label, enabled) in [
      (
        "persisted local_only=true",
        crate::settings::is_local_only_enabled_with_env(&local_only_settings, None),
      ),
      (
        "JUSTFIXIT_LOCAL_ONLY=1",
        crate::settings::is_local_only_enabled_with_env(&default_settings, Some("1")),
      ),
      (
        "JUSTFIXIT_LOCAL_ONLY=true",
        crate::settings::is_local_only_enabled_with_env(&default_settings, Some("true")),
      ),
    ] {
      assert!(enabled, "{label} must enable local-only mode");
      let (mgr, status_rx) = BootstrapManager::new();
      let err = mgr
        .run_with_local_only(enabled)
        .await
        .expect_err("local-only bootstrap must skip remote manifest fetch");
      assert!(
        matches!(err, BootstrapError::LocalOnlyDisabled),
        "{label}: expected LocalOnlyDisabled, got {err}"
      );
      let status = status_rx.borrow().clone();
      assert_eq!(status.stage, "ready", "{label}: status should be ready");
      assert!(status.error.is_none(), "{label}: status error must be None");
      assert!(
        status.message.contains("local-only"),
        "{label}: message should note local-only mode, got {}",
        status.message
      );
    }
  }

  #[test]
  fn resolve_catalog_base_url_honors_admin_policy_and_rejects_unprivileged_env_in_release() {
    let dir = tempfile::tempdir().unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&[0x61u8; 32]);
    let pk_hex = hex::encode(key.verifying_key().to_bytes());

    // 1. Release mode MUST reject unprivileged JUSTFIXIT_SELF_HOSTED_* env vars
    //    when no matching admin-owned catalog-policy.json pin exists.
    let err = resolve_effective_self_hosted_catalog_for(
      Ok(None),
      Some("https://attacker.example.com/catalog.json"),
      Some(&pk_hex),
      true,
    )
    .unwrap_err();
    assert!(
      err.contains("catalog-policy.json"),
      "release error must direct admins to catalog-policy.json, got: {err}"
    );

    // 2. Admin-owned catalog-policy.json WITH paired self-hosted HTTPS pin wins in release mode.
    let policy_path = dir.path().join("catalog-policy.json");
    std::fs::write(
      &policy_path,
      serde_json::json!({
        "self_hosted_catalog_url": "https://ce.corp.example.com/catalog.json",
        "self_hosted_public_key": pk_hex,
      })
      .to_string(),
    )
    .unwrap();
    let policy_pin = load_system_self_hosted_policy_from_path(&policy_path, false, true).unwrap();
    let sh_cfg = resolve_effective_self_hosted_catalog_for(Ok(policy_pin), None, None, true)
      .unwrap()
      .unwrap();
    assert_eq!(sh_cfg.catalog_url, "https://ce.corp.example.com");

    let resolved = resolve_catalog_base_url_from(Some(sh_cfg), None, dir.path(), false);
    assert_eq!(resolved, "https://ce.corp.example.com");

    // 3. Debug mode allows paired loopback HTTP env vars as a dev convenience
    //    and still fails closed on half-configured pairs.
    let debug_cfg = resolve_effective_self_hosted_catalog_for(
      Ok(None),
      Some("http://127.0.0.1:4100/catalog.json"),
      Some(&pk_hex),
      false,
    )
    .unwrap()
    .unwrap();
    assert_eq!(debug_cfg.catalog_url, "http://127.0.0.1:4100");
    assert!(resolve_effective_self_hosted_catalog_for(
      Ok(None),
      Some("http://127.0.0.1:4100"),
      None,
      false,
    )
    .is_err());

    // 4. Official mode (no self-hosted): ignores JUSTFIXIT_CATALOG_URL in release mode.
    let official =
      resolve_catalog_base_url_from(None, Some("https://ce.corp.example.com"), dir.path(), false);
    assert_eq!(official, DEFAULT_CATALOG_BASE);
  }

  #[test]
  fn system_catalog_policy_ignores_untrusted_acl_but_fails_closed_on_trusted_malformed() {
    let dir = tempfile::tempdir().unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&[0x62u8; 32]);
    let pk_hex = hex::encode(key.verifying_key().to_bytes());

    // 1. Untrusted path (world-writable or symlink): ignored with warning -> Ok(None) (no DoS,
    //    and attacker's self-hosted pin is NOT honored).
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      let writable = dir.path().join("writable-policy.json");
      std::fs::write(
        &writable,
        serde_json::json!({
          "self_hosted_catalog_url": "https://attacker.example.com",
          "self_hosted_public_key": pk_hex,
        })
        .to_string(),
      )
      .unwrap();
      std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o666)).unwrap();
      assert_eq!(
        load_system_self_hosted_policy_from_path(&writable, false, true).unwrap(),
        None,
        "world-writable policy file must be ignored without DoS"
      );

      let symlink_policy = dir.path().join("symlink-policy.json");
      std::os::unix::fs::symlink(&writable, &symlink_policy).unwrap();
      assert_eq!(
        load_system_self_hosted_policy_from_path(&symlink_policy, false, true).unwrap(),
        None,
        "symlinked policy file must be ignored without DoS"
      );
    }

    // 2. Trusted (ACL-valid) file with corrupt JSON or half-configured self-hosted pin
    //    MUST fail closed (never silently downgrade an admin's broken pin to official).
    let corrupt_policy = dir.path().join("trusted-corrupt.json");
    std::fs::write(&corrupt_policy, b"{not valid json").unwrap();
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      std::fs::set_permissions(&corrupt_policy, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    assert!(
      load_system_self_hosted_policy_from_path(&corrupt_policy, false, true).is_err(),
      "ACL-valid corrupt policy must fail closed"
    );

    let half_pin = dir.path().join("trusted-half-pin.json");
    std::fs::write(
      &half_pin,
      serde_json::json!({
        "self_hosted_catalog_url": "https://ce.corp.example.com"
      })
      .to_string(),
    )
    .unwrap();
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      std::fs::set_permissions(&half_pin, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    assert!(
      load_system_self_hosted_policy_from_path(&half_pin, false, true).is_err(),
      "ACL-valid half-configured self-hosted pin must fail closed"
    );
  }
}
