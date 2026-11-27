use std::cmp::Ordering;
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use tokio::sync::watch;

use crate::manifest::{self, Manifest, ManifestError};
use crate::platform;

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
      self.update_status("error", 0.0, "Service temporarily unavailable");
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
    // A `placeholder` hash means "this is a local dev manifest, use whatever
    // agent is already on disk". It must NEVER be used to mean "we do not ship
    // this platform" — it did, for macos-x64 and linux-x64, and the effect was
    // that an unsupported machine skipped the download and carried on with no
    // agent and no error at all. Unsupported platforms are simply absent from
    // the manifest now, which lands on the branch above.
    let is_dev_mode = platform_download.sha256.starts_with("placeholder");

    let needs_download = if is_dev_mode {
      // Dev mode: skip download, use locally-built agent binary if available
      false
    } else if agent_path.exists() {
      !verify_sha256(&agent_path, &platform_download.sha256)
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
          "downloading_agent",
          "Downloading engine...",
          0.2,
          0.65,
        )
        .await?;
    } else if is_dev_mode {
      self.update_status("checking", 0.5, "Dev mode — skipping agent download");
    }

    // Model download is opt-in from the UI — just report availability
    self.update_status("checking", 0.7, "Checking fix catalog...");

    let cache_dir = platform::justfixit_dir().join("cache");
    std::fs::create_dir_all(&cache_dir)?;

    let catalog_path = cache_dir.join("catalog.json");
    let catalog = &manifest.components.catalog;
    let catalog_is_dev = catalog.sha256.starts_with("placeholder");
    let catalog_needs_update = if catalog_is_dev {
      false
    } else if catalog_path.exists() {
      !verify_sha256(&catalog_path, &catalog.sha256)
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
          "downloading_catalog",
          "Updating fix catalog...",
          0.8,
          0.95,
        )
        .await?;
    }

    // Tell the agent where this catalog's packages live (its directory).
    // Written even for a dev-placeholder catalog: the URL is still the right
    // place to look, and the agent verifies every package it downloads.
    if let Some(base) = catalog_base_from_url(&catalog.url) {
      if let Err(e) = std::fs::write(platform::justfixit_dir().join(CATALOG_BASE_FILE), &base) {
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
    stage: &str,
    message: &str,
    progress_floor: f64,
    progress_ceiling: f64,
  ) -> Result<(), BootstrapError> {
    let client = reqwest::Client::new();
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
    stage: &str,
    message: &str,
    progress_floor: f64,
    progress_ceiling: f64,
  ) -> Result<(), BootstrapError> {
    // Download into `<dest>.part` and only rename into place once the bytes
    // have passed both checks. Streaming writes chunks as they arrive, so
    // writing straight to `dest` would leave a truncated artifact there on any
    // mid-flight failure — and `main.rs` builds the AgentProcess from that path
    // unconditionally, so on Windows (where the `chmod` gate below does not
    // exist to stop it) a half-downloaded `.exe` would be launched.
    let part = {
      let mut os = dest.as_os_str().to_os_string();
      os.push(".part");
      PathBuf::from(os)
    };

    let mut request = client.get(url);

    // Resume from the partial file only. Deriving this from `dest` meant a
    // version bump — where the previous COMPLETE binary is still on disk and
    // `needs_download` is true because its hash moved — sent
    // `Range: bytes=<full old length>-`, which any CDN answers with 416. That
    // failed all three attempts identically and nothing deleted the file, so
    // every retry and every relaunch reproduced it forever.
    let existing_len = if part.exists() {
      part.metadata().map(|m| m.len()).unwrap_or(0)
    } else {
      0
    };
    if existing_len > 0 {
      request = request.header("Range", format!("bytes={}-", existing_len));
    }

    let resp = request
      .send()
      .await?
      .error_for_status()
      .map_err(|e| BootstrapError::Download(format!("HTTP error downloading {}: {}", url, e)))?;

    // A server may ignore `Range` and answer 200 with the whole body. Appending
    // that to the partial file corrupts it and makes `total_size` the nonsense
    // `full + existing`, which the byte counters now put on screen. Trust the
    // status, not the request we sent.
    let resumed = resp.status() == reqwest::StatusCode::PARTIAL_CONTENT;
    let base = if resumed { existing_len } else { 0 };

    let total_size = resp.content_length().map(|cl| cl + base).unwrap_or(0);

    // Stream it. `resp.bytes().await` buffers the entire body before returning,
    // which is why this download could report no progress at all: there were no
    // intermediate chunks to count, so a 15 MB engine fetch sat on one static
    // message. Streaming also keeps peak memory at one chunk rather than the
    // whole artifact.
    use futures_util::StreamExt;
    use std::io::Write;

    let mut file = if resumed {
      std::fs::OpenOptions::new().append(true).open(&part)?
    } else {
      std::fs::File::create(&part)?
    };

    let mut downloaded = base;
    // Throttle UI updates: chunks arrive far faster than anyone can read, and
    // every send wakes the frontend poll. Emit on ~1% movement or 256 KB,
    // whichever comes first.
    let mut last_emit = downloaded;
    let emit_every = if total_size > 0 {
      (total_size / 100).max(256 * 1024)
    } else {
      256 * 1024
    };

    // Emit where the bytes actually are, not at the floor: `download_component`
    // calls this up to three times, and a retry that resumed at 60% snapping
    // the bar back to the floor reads as "it started over".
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
      file.write_all(&chunk)?;
      downloaded += chunk.len() as u64;

      if downloaded - last_emit >= emit_every || downloaded == total_size {
        last_emit = downloaded;
        // Map bytes onto the slice of the overall bar this download owns, so
        // the bar advances smoothly instead of jumping between fixed stages.
        self.update_download_status(
          stage,
          overall_for(downloaded),
          message,
          downloaded,
          total_size,
        );
      }
    }
    file.flush()?;
    drop(file);

    self.update_download_status(
      stage,
      progress_ceiling,
      "Verifying download...",
      downloaded,
      total_size,
    );

    if !verify_sha256(&part, expected_sha256) {
      let _ = std::fs::remove_file(&part);
      return Err(BootstrapError::ChecksumMismatch(url.into()));
    }

    let file_data = std::fs::read(&part)?;
    if !verify_ed25519_any(&file_data, expected_sig, TRUSTED_SIGNING_KEYS) {
      // Dev-mode bypass: only in debug builds, never in release.
      #[cfg(debug_assertions)]
      {
        let is_dev = expected_sig.starts_with("placeholder");
        if is_dev {
          tracing_or_eprintln("Ed25519 signature verification skipped (dev/placeholder signature)");
        } else {
          let _ = std::fs::remove_file(&part);
          return Err(BootstrapError::SignatureMismatch(url.into()));
        }
      }
      #[cfg(not(debug_assertions))]
      {
        let _ = std::fs::remove_file(&part);
        return Err(BootstrapError::SignatureMismatch(url.into()));
      }
    }

    // The agent binary must be executable — plain `std::fs::write` creates
    // it `0o644` (no +x), which left every fresh install (and any local
    // rebuild that triggers a re-download because its hash no longer
    // matches the published manifest) with a `justfixit-agent` that
    // `Command::spawn()` can never launch ("Permission denied"), stuck
    // forever on "Starting JustFixIt agent...". Only the agent binary needs
    // this — the catalog download through this same function is JSON.
    #[cfg(unix)]
    if stage == "downloading_agent" {
      use std::os::unix::fs::PermissionsExt;
      std::fs::set_permissions(&part, std::fs::Permissions::from_mode(0o755))?;
    }

    // Only now does the artifact appear at the path the rest of the app reads.
    std::fs::rename(&part, dest)?;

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
pub fn catalog_base_from_url(url: &str) -> Option<String> {
  let url = url.trim();
  if !url.starts_with("https://") && !url.starts_with("http://") {
    return None;
  }
  let base = url.strip_suffix("/catalog.json")?;
  (!base.is_empty()).then(|| base.to_string())
}

/// The catalog base handed to the agent: `JUSTFIXIT_CATALOG_URL` if set, else
/// the base recorded from the last verified manifest, else the built-in one.
pub fn catalog_base_url() -> String {
  if let Ok(v) = std::env::var("JUSTFIXIT_CATALOG_URL") {
    let v = v.trim().trim_end_matches('/');
    if !v.is_empty() {
      return v.strip_suffix("/catalog.json").unwrap_or(v).to_string();
    }
  }
  std::fs::read_to_string(platform::justfixit_dir().join(CATALOG_BASE_FILE))
    .ok()
    .map(|s| s.trim().trim_end_matches('/').to_string())
    .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
    .unwrap_or_else(|| DEFAULT_CATALOG_BASE.to_string())
}

/// The keys a downloaded artifact must be signed by. Exposed so the catalog
/// refresh applies the same trust anchor as bootstrap rather than growing a
/// second copy of it — one list, one place to rotate.
pub fn trusted_signing_keys() -> &'static [[u8; 32]] {
  TRUSTED_SIGNING_KEYS
}

pub fn verify_sha256(path: &Path, expected: &str) -> bool {
  let Ok(data) = std::fs::read(path) else {
    return false;
  };
  let hash = Sha256::digest(&data);
  let hex = format!("{:x}", hash);
  hex == expected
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
  verifying_key.verify(data, &sig).is_ok()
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
}
