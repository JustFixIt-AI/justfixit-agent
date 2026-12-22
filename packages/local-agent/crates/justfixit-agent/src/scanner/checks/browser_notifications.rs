//! Multi-profile browser Web Push notification scareware & popup scanner.
//!
//! Inspects granted desktop notification permissions across all local user
//! profiles for:
//! - Chromium-family browsers (Google Chrome, Microsoft Edge, Brave, Chromium)
//!   via `Preferences` (`profile.content_settings.exceptions.notifications`)
//!   across `Default` and every `Profile *` directory.
//! - Mozilla Firefox via `profiles.ini` and profile directories, reading a
//!   bounded, symlink-safe temporary snapshot of `permissions.sqlite`
//!   (`moz_perms WHERE type = 'desktop-notification' AND permission = 1`) so
//!   live browser locks are never contended or mutated.
//! - macOS Safari via `~/Library/Safari/UserNotificationPermissions.plist`
//!   parsed in-process with the `plist` crate (XML and binary plists, zero
//!   shell execution).
//!
//! # Privacy & Security Invariants
//! - Discovered notification origins and profile names are classified
//!   `local_only` in `config/privacy_manifest.toml` and never leave the device
//!   in anonymized scan reports or cloud telemetry.
//! - Reputation matching uses a transparent productivity-origin allowlist,
//!   structural scareware/push-spam heuristics, and SHA-256 hashed domain
//!   suffixes so signed signature packs can distribute domain reputation lists
//!   without embedding plaintext adult domains in public repositories.
//! - All filesystem reads reject symlinks and non-regular files and enforce
//!   explicit byte, profile, and row ceilings.

use crate::cache::SignaturePack;
use crate::scanner::Issue;
use rusqlite::{Connection, OpenFlags};
use serde_json::Value as JsonValue;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::fs::File;
use std::io::{Cursor, Read};
use std::path::{Component, Path, PathBuf};
use tracing::{debug, warn};

/// Canonical signature-pack indicator for Chrome/Chromium/Brave push spam.
pub const INDICATOR_CHROME_NOTIFICATION_SPAM: &str = "chrome:notification_spam_origin";
/// Canonical signature-pack indicator for Microsoft Edge push spam.
pub const INDICATOR_EDGE_NOTIFICATION_SPAM: &str = "edge:notification_spam_origin";
/// Canonical signature-pack indicator for Mozilla Firefox push spam.
pub const INDICATOR_FIREFOX_NOTIFICATION_SPAM: &str = "firefox:notification_spam_origin";
/// Canonical signature-pack indicator for Apple Safari push spam.
pub const INDICATOR_SAFARI_NOTIFICATION_SPAM: &str = "safari:notification_spam_origin";
/// Canonical signature-pack indicator for fake-AV scareware notification toasts.
pub const INDICATOR_FAKE_AV_SCAREWARE_TOAST: &str = "mcafee-alert-expired-toast";
/// Canonical signature-pack indicator for excessive cross-profile ad/push tracking state.
pub const INDICATOR_EXCESSIVE_AD_TRACKING_STATE: &str = "browser:excessive_ad_tracking_state";

/// Maximum evidence lines emitted per generated [`Issue`] to keep reports bounded.
const MAX_EVIDENCE_ITEMS_PER_ISSUE: usize = 25;

/// Validated limits and heuristic thresholds for the browser notification scanner.
#[derive(Debug, Clone, PartialEq)]
pub struct BrowserNotificationConfig {
  /// Maximum profile directories inspected per browser installation.
  pub max_profiles_per_browser: usize,
  /// Maximum granted notification origins inspected per profile.
  pub max_origins_per_profile: usize,
  /// Maximum size (bytes) accepted for Chromium `Preferences` JSON files.
  pub max_preferences_bytes: u64,
  /// Maximum size (bytes) accepted for Firefox `permissions.sqlite` (and sidecars).
  pub max_sqlite_bytes: u64,
  /// Maximum size (bytes) accepted for Safari `UserNotificationPermissions.plist`
  /// and Firefox `profiles.ini`.
  pub max_plist_bytes: u64,
  /// Minimum count of risk-scored (`score >= burst_origin_min_score`)
  /// non-allowlisted granted origins in a single browser bucket that triggers
  /// an actionable burst push-spam finding.
  pub burst_spam_threshold: usize,
  /// Minimum per-origin risk score required for an origin to count toward
  /// `burst_spam_threshold`.
  pub burst_origin_min_score: u8,
  /// Minimum count of non-allowlisted granted origins in a single browser
  /// bucket that emits a strictly info-only (`severity: 2`, `fix_package_id: None`)
  /// notice when no suspicious or risk-scored burst triggers.
  pub info_burst_threshold: usize,
  /// Minimum total non-allowlisted granted origins across all profiles and
  /// browsers that triggers `browser:excessive_ad_tracking_state`.
  pub excessive_tracking_threshold: usize,
  /// Minimum heuristic score required to flag an individual origin as suspicious.
  pub suspicious_score_threshold: u8,
  /// Shannon entropy floor (bits/char) above which long subdomain labels are
  /// treated as algorithmically generated / high-entropy.
  pub high_entropy_label_threshold: f64,
  /// Maximum DNS label count considered normal before flagging deep subdomain chains.
  pub max_normal_subdomain_depth: usize,
}

impl Default for BrowserNotificationConfig {
  fn default() -> Self {
    Self {
      max_profiles_per_browser: 64,
      max_origins_per_profile: 2048,
      max_preferences_bytes: 16 * 1024 * 1024,
      max_sqlite_bytes: 32 * 1024 * 1024,
      max_plist_bytes: 8 * 1024 * 1024,
      burst_spam_threshold: 5,
      burst_origin_min_score: 20,
      info_burst_threshold: 20,
      excessive_tracking_threshold: 10,
      suspicious_score_threshold: 40,
      high_entropy_label_threshold: 3.6,
      max_normal_subdomain_depth: 4,
    }
  }
}

/// Validation failure returned by [`BrowserNotificationConfig::validate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigValidationError {
  /// Field name that violated its safety ceiling or floor.
  pub field: &'static str,
  /// Human-readable reason for rejection.
  pub message: String,
}

impl fmt::Display for ConfigValidationError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "invalid config field `{}`: {}", self.field, self.message)
  }
}

impl std::error::Error for ConfigValidationError {}

impl BrowserNotificationConfig {
  /// Validate all safety ceilings and heuristic thresholds fail-closed.
  ///
  /// # Errors
  /// Returns [`ConfigValidationError`] if any field is out of safe operational
  /// bounds or contains `NaN` / non-finite floats.
  pub fn validate(&self) -> Result<(), ConfigValidationError> {
    if !(1..=512).contains(&self.max_profiles_per_browser) {
      return Err(ConfigValidationError {
        field: "max_profiles_per_browser",
        message: "must be in 1..=512".into(),
      });
    }
    if !(1..=16_384).contains(&self.max_origins_per_profile) {
      return Err(ConfigValidationError {
        field: "max_origins_per_profile",
        message: "must be in 1..=16384".into(),
      });
    }
    if !(1024..=64 * 1024 * 1024).contains(&self.max_preferences_bytes) {
      return Err(ConfigValidationError {
        field: "max_preferences_bytes",
        message: "must be in 1 KiB..=64 MiB".into(),
      });
    }
    if !(4096..=128 * 1024 * 1024).contains(&self.max_sqlite_bytes) {
      return Err(ConfigValidationError {
        field: "max_sqlite_bytes",
        message: "must be in 4 KiB..=128 MiB".into(),
      });
    }
    if !(512..=32 * 1024 * 1024).contains(&self.max_plist_bytes) {
      return Err(ConfigValidationError {
        field: "max_plist_bytes",
        message: "must be in 512 B..=32 MiB".into(),
      });
    }
    if !(2..=100).contains(&self.burst_spam_threshold) {
      return Err(ConfigValidationError {
        field: "burst_spam_threshold",
        message: "must be in 2..=100".into(),
      });
    }
    if !(1..=100).contains(&self.burst_origin_min_score) {
      return Err(ConfigValidationError {
        field: "burst_origin_min_score",
        message: "must be in 1..=100".into(),
      });
    }
    if !(5..=500).contains(&self.info_burst_threshold) {
      return Err(ConfigValidationError {
        field: "info_burst_threshold",
        message: "must be in 5..=500".into(),
      });
    }
    if !(3..=500).contains(&self.excessive_tracking_threshold) {
      return Err(ConfigValidationError {
        field: "excessive_tracking_threshold",
        message: "must be in 3..=500".into(),
      });
    }
    if !(10..=100).contains(&self.suspicious_score_threshold) {
      return Err(ConfigValidationError {
        field: "suspicious_score_threshold",
        message: "must be in 10..=100".into(),
      });
    }
    if !self.high_entropy_label_threshold.is_finite()
      || !(2.5..=5.5).contains(&self.high_entropy_label_threshold)
    {
      return Err(ConfigValidationError {
        field: "high_entropy_label_threshold",
        message: "must be a finite value in 2.5..=5.5".into(),
      });
    }
    if !(2..=12).contains(&self.max_normal_subdomain_depth) {
      return Err(ConfigValidationError {
        field: "max_normal_subdomain_depth",
        message: "must be in 2..=12".into(),
      });
    }
    Ok(())
  }
}

/// Supported browser families inspected by the notification scanner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BrowserKind {
  /// Google Chrome (or Linux Chromium).
  Chrome,
  /// Microsoft Edge.
  Edge,
  /// Brave Browser (Chromium-based).
  Brave,
  /// Mozilla Firefox.
  Firefox,
  /// Apple Safari (macOS).
  Safari,
}

impl BrowserKind {
  /// Human-readable browser name used in issue descriptions and local evidence.
  pub fn display_name(self) -> &'static str {
    match self {
      Self::Chrome => "Google Chrome",
      Self::Edge => "Microsoft Edge",
      Self::Brave => "Brave Browser",
      Self::Firefox => "Mozilla Firefox",
      Self::Safari => "Apple Safari",
    }
  }

  /// Canonical signature-pack notification-spam indicator for this browser.
  pub fn notification_spam_indicator(self) -> &'static str {
    match self {
      Self::Chrome | Self::Brave => INDICATOR_CHROME_NOTIFICATION_SPAM,
      Self::Edge => INDICATOR_EDGE_NOTIFICATION_SPAM,
      Self::Firefox => INDICATOR_FIREFOX_NOTIFICATION_SPAM,
      Self::Safari => INDICATOR_SAFARI_NOTIFICATION_SPAM,
    }
  }

  /// Grouping bucket matching canonical signature-pack indicators so Chrome
  /// and Brave emit under one deduplicated indicator family without colliding
  /// issue IDs.
  fn indicator_bucket(self) -> BrowserBucket {
    match self {
      Self::Chrome | Self::Brave => BrowserBucket::ChromeFamily,
      Self::Edge => BrowserBucket::Edge,
      Self::Firefox => BrowserBucket::Firefox,
      Self::Safari => BrowserBucket::Safari,
    }
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum BrowserBucket {
  ChromeFamily,
  Edge,
  Firefox,
  Safari,
}

impl BrowserBucket {
  fn issue_id(self) -> &'static str {
    match self {
      Self::ChromeFamily => "browser-notification-spam-chrome",
      Self::Edge => "browser-notification-spam-edge",
      Self::Firefox => "browser-notification-spam-firefox",
      Self::Safari => "browser-notification-spam-safari",
    }
  }

  fn indicator(self) -> &'static str {
    match self {
      Self::ChromeFamily => INDICATOR_CHROME_NOTIFICATION_SPAM,
      Self::Edge => INDICATOR_EDGE_NOTIFICATION_SPAM,
      Self::Firefox => INDICATOR_FIREFOX_NOTIFICATION_SPAM,
      Self::Safari => INDICATOR_SAFARI_NOTIFICATION_SPAM,
    }
  }

  fn title(self) -> &'static str {
    match self {
      Self::ChromeFamily => "Suspicious Chrome/Chromium push notification permissions found",
      Self::Edge => "Suspicious Microsoft Edge push notification permissions found",
      Self::Firefox => "Suspicious Mozilla Firefox push notification permissions found",
      Self::Safari => "Suspicious Safari push notification permissions found",
    }
  }

  fn fix_package_id_for_current_os(self) -> Option<String> {
    match self {
      Self::ChromeFamily => {
        if cfg!(target_os = "windows") {
          Some("com.justfixit.browser.popup-notifications.chrome-reset".into())
        } else {
          None
        }
      }
      Self::Edge => {
        if cfg!(target_os = "windows") {
          Some("com.justfixit.browser.popup-notifications.edge-reset".into())
        } else {
          None
        }
      }
      Self::Firefox => {
        if cfg!(any(target_os = "windows", target_os = "macos")) {
          Some("com.justfixit.browser.popup-notifications.firefox-cleanup".into())
        } else {
          None
        }
      }
      Self::Safari => {
        if cfg!(target_os = "macos") {
          Some("com.justfixit.browser.macos-safari-popup.clean".into())
        } else {
          None
        }
      }
    }
  }
}

/// A granted desktop-notification permission discovered inside a local browser
/// profile.
///
/// Treated as strictly `local_only` per `config/privacy_manifest.toml`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct GrantedNotificationOrigin {
  /// Browser family owning the profile.
  pub browser: BrowserKind,
  /// Profile directory or display identifier (e.g. `Default`, `Profile 1`).
  pub profile: String,
  /// Normalized origin string (`https://host` or `https://host:port`).
  pub origin: String,
  /// Normalized lowercase ASCII hostname without trailing dot.
  pub host: String,
  /// Optional local notification metadata (e.g., plist/notification fields)
  /// checked for fake-AV toast markers.
  pub metadata_text: Option<String>,
}

/// Heuristic / hashed-reputation evaluation result for a single granted origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginAssessment {
  /// Underlying local granted notification record.
  pub granted: GrantedNotificationOrigin,
  /// Accumulated risk score (`0..=255`, saturating).
  pub score: u8,
  /// `true` when fake-antivirus scareware toast indicators were detected.
  pub is_fake_av_scareware: bool,
  /// Leading 16 hex characters of the matched SHA-256 domain suffix, if any.
  pub matched_hash_prefix: Option<String>,
  /// Deterministic structural reasons explaining why the origin was scored.
  pub reasons: Vec<&'static str>,
}

/// Transparent productivity-origin allowlist (exact host or DNS subdomain match).
///
/// Legitimate mail, calendar, chat, and developer collaboration origins are
/// excluded from push-spam heuristics and burst counts.
pub const PRODUCTIVITY_ORIGIN_ALLOWLIST: &[&str] = &[
  "mail.google.com",
  "calendar.google.com",
  "meet.google.com",
  "chat.google.com",
  "drive.google.com",
  "docs.google.com",
  "outlook.office.com",
  "outlook.office365.com",
  "outlook.live.com",
  "teams.microsoft.com",
  "app.slack.com",
  "slack.com",
  "discord.com",
  "github.com",
  "gitlab.com",
  "web.whatsapp.com",
  "zoom.us",
  "notion.so",
  "linear.app",
  "trello.com",
  "mail.proton.me",
  "calendar.proton.me",
  "fastmail.com",
  "icloud.com",
];

/// Official security vendor domains exempted from fake-AV scareware token rules
/// so genuine vendor portals are never misclassified as fake-AV toasts.
const OFFICIAL_SECURITY_VENDOR_DOMAINS: &[&str] = &[
  "mcafee.com",
  "norton.com",
  "nortonlifelock.com",
  "microsoft.com",
  "avast.com",
  "malwarebytes.com",
  "bitdefender.com",
  "kaspersky.com",
];

/// High-confidence compound fake-antivirus scareware token sequences matched
/// on DNS label / hyphen boundaries (or word boundaries in local metadata).
const FAKE_AV_COMPOUND_PHRASES: &[&[&str]] = &[
  &["virus", "alert"],
  &["virusalert"],
  &["virus", "detected"],
  &["malware", "alert"],
  &["system", "alert"],
  &["security", "warning"],
  &["pc", "alert"],
  &["mac", "alert"],
  &["expired", "shield"],
  &["subscription", "expired"],
  &["totalav", "alert"],
];

/// Single-word security brand or threat tokens that indicate fake-AV scareware
/// ONLY when paired with a secondary structural risk signal (suspicious TLD,
/// urgency/number lure, lookalike domain, punycode, or deep/random subdomain).
const FAKE_AV_SINGLE_WORDS: &[&str] = &[
  "mcafee",
  "norton",
  "defender",
  "antivirus",
  "infected",
  "trojan",
];

/// Secondary urgency/scareware action tokens that elevate a single fake-AV
/// brand/threat token to a confirmed fake-AV scareware finding.
const FAKE_AV_SECONDARY_URGENCY_WORDS: &[&str] = &[
  "alert",
  "warning",
  "expired",
  "expire",
  "urgent",
  "immediate",
  "detected",
  "threat",
  "breach",
  "locked",
  "suspended",
  "scam",
  "remove",
  "shield",
  "subscription",
  "renew",
  "renewal",
];

/// High-confidence compound push-spam / fake-CAPTCHA / deceptive-consent
/// token phrases matched on DNS label + hyphen boundaries (`45` points).
const PUSH_SPAM_COMPOUND_LURE_PHRASES: &[&[&str]] = &[
  &["verify", "human"],
  &["verifyhuman"],
  &["not", "a", "robot"],
  &["im", "not", "robot"],
  &["robot", "check"],
  &["click", "allow"],
  &["allow", "continue"],
  &["play", "video"],
  &["unlock", "download"],
  &["browser", "update"],
  &["flash", "update"],
  &["win", "prize"],
  &["claim", "reward"],
  &["dating", "alert"],
  &["adult", "alert"],
  &["cam", "alert"],
  &["live", "cam"],
];

/// Generic single-token push-spam lure words matched strictly on DNS label +
/// hyphen boundaries (`25` points — below `suspicious_score_threshold` unless
/// paired with another structural risk signal such as a suspicious TLD).
const PUSH_SPAM_GENERIC_LURE_TOKENS: &[&str] = &["captcha", "push", "notif", "notify", "alert"];

/// Abuse-heavy TLDs frequently used by disposable push-spam origins.
///
/// Alone a suspicious TLD adds fewer points than `suspicious_score_threshold`,
/// avoiding false positives on legitimate sites unless paired with scareware
/// tokens, punycode, deep subdomains, or high-entropy hostnames.
const SUSPICIOUS_PUSH_TLDS: &[&str] = &[
  "top", "xyz", "click", "buzz", "icu", "gq", "tk", "ml", "cf", "ga", "loan", "work", "rest",
  "monster", "cyou", "cfd", "sbs", "shop", "pro", "bid", "stream", "download", "win", "vip",
];

/// Privacy-preserving SHA-256 hashed domain-suffix matcher.
///
/// Allows signed `.jfxsig.gz` packs or local feeds to distribute reputation
/// blocklists as lowercase 64-character SHA-256 hex digests of normalized
/// domain suffixes (`sha256("example.invalid")`) without embedding plaintext
/// adult or sensitive domains in public repositories.
#[derive(Debug, Clone, Default)]
pub struct HashedDomainMatcher {
  digests: HashSet<String>,
}

impl HashedDomainMatcher {
  /// Build an empty matcher with zero hashed domain entries.
  pub fn empty() -> Self {
    Self::default()
  }

  /// Build a matcher from raw 64-char hex SHA-256 digests or prefixed tokens
  /// (`sha256:<64-hex>`, `domain-sha256:<64-hex>`).
  ///
  /// Malformed or non-64-hex entries are ignored fail-closed.
  pub fn from_hashes<I, S>(entries: I) -> Self
  where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
  {
    let mut digests = HashSet::new();
    for raw in entries {
      if let Some(hex_digest) = normalize_sha256_hex(raw.as_ref()) {
        digests.insert(hex_digest);
      }
    }
    Self { digests }
  }

  /// Extract `domain-sha256:<64-hex>` (or `sha256:<64-hex>`) hashed domain
  /// suffix rules from verified [`SignaturePack`]s.
  pub fn from_signature_packs(packs: &[SignaturePack]) -> Self {
    let mut digests = HashSet::new();
    for pack in packs {
      for rule in &pack.rules {
        let pat = rule.pattern.trim();
        if (pat.starts_with("domain-sha256:") || pat.starts_with("sha256:"))
          && let Some(hex_digest) = normalize_sha256_hex(pat)
        {
          digests.insert(hex_digest);
        }
      }
    }
    Self { digests }
  }

  /// Number of valid SHA-256 domain-suffix digests loaded.
  pub fn len(&self) -> usize {
    self.digests.len()
  }

  /// Returns `true` if no digests are loaded.
  pub fn is_empty(&self) -> bool {
    self.digests.is_empty()
  }

  /// Check `host` and every parent suffix containing at least 2 DNS labels
  /// against the loaded SHA-256 digest set.
  ///
  /// Returns the matched 64-character lowercase hex digest if found, or `None`.
  pub fn matches_host(&self, host: &str) -> Option<String> {
    if self.digests.is_empty() {
      return None;
    }
    let normalized = normalize_host(host)?;
    let labels: Vec<&str> = normalized.split('.').collect();
    if labels.len() < 2 {
      return None;
    }
    // Check full host down to 2-label suffix (never hash single-label TLDs).
    for start in 0..=(labels.len() - 2) {
      let suffix = labels[start..].join(".");
      let digest = sha256_domain_suffix(&suffix);
      if self.digests.contains(&digest) {
        return Some(digest);
      }
    }
    None
  }
}

/// Compute the canonical lowercase 64-character hex SHA-256 digest for a
/// normalized domain suffix.
pub fn sha256_domain_suffix(domain: &str) -> String {
  let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
  let mut hasher = Sha256::new();
  hasher.update(normalized.as_bytes());
  hex::encode(hasher.finalize())
}

fn normalize_sha256_hex(raw: &str) -> Option<String> {
  let trimmed = raw.trim();
  let hex_part = trimmed
    .strip_prefix("domain-sha256:")
    .or_else(|| trimmed.strip_prefix("sha256:"))
    .unwrap_or(trimmed)
    .trim();
  if hex_part.len() == 64 && hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
    Some(hex_part.to_ascii_lowercase())
  } else {
    None
  }
}

/// Errors returned by symlink-safe, bounded local file reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SafeReadError {
  /// Target file or parent directory is a symbolic link (fail closed).
  SymlinkRejected,
  /// Target path is not a regular file (e.g. directory, FIFO, socket, device).
  NotRegularFile,
  /// Target file exceeds the configured byte limit.
  ExceedsSizeLimit { limit: u64 },
  /// Underlying I/O error message.
  Io(String),
}

impl fmt::Display for SafeReadError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::SymlinkRejected => write!(f, "symlink rejected"),
      Self::NotRegularFile => write!(f, "non-regular file rejected"),
      Self::ExceedsSizeLimit { limit } => {
        write!(f, "file exceeds maximum safe read limit ({limit} bytes)")
      }
      Self::Io(msg) => write!(f, "I/O error: {msg}"),
    }
  }
}

impl std::error::Error for SafeReadError {}

/// Check whether `path` is a real (non-symlink) directory.
fn is_safe_directory(path: &Path) -> bool {
  match std::fs::symlink_metadata(path) {
    Ok(meta) => !meta.file_type().is_symlink() && meta.file_type().is_dir(),
    Err(_) => false,
  }
}

/// Read a regular, non-symlink file up to `max_bytes` fail-closed.
///
/// On Unix, opens with `O_NOFOLLOW | O_NONBLOCK` and re-verifies `fstat` on
/// the open file descriptor to prevent symlink TOCTOU swaps and FIFO hangs.
pub fn read_regular_file_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, SafeReadError> {
  let lmeta = std::fs::symlink_metadata(path).map_err(|e| SafeReadError::Io(e.to_string()))?;
  if lmeta.file_type().is_symlink() {
    return Err(SafeReadError::SymlinkRejected);
  }
  if !lmeta.file_type().is_file() {
    return Err(SafeReadError::NotRegularFile);
  }
  if lmeta.len() > max_bytes {
    return Err(SafeReadError::ExceedsSizeLimit { limit: max_bytes });
  }

  let file = open_no_follow(path)?;
  let fmeta = file
    .metadata()
    .map_err(|e| SafeReadError::Io(e.to_string()))?;
  if !fmeta.file_type().is_file() {
    return Err(SafeReadError::NotRegularFile);
  }
  if fmeta.len() > max_bytes {
    return Err(SafeReadError::ExceedsSizeLimit { limit: max_bytes });
  }

  let cap = usize::try_from(fmeta.len().min(max_bytes)).unwrap_or(0);
  let mut buf = Vec::with_capacity(cap);
  file
    .take(max_bytes.saturating_add(1))
    .read_to_end(&mut buf)
    .map_err(|e| SafeReadError::Io(e.to_string()))?;
  if (buf.len() as u64) > max_bytes {
    return Err(SafeReadError::ExceedsSizeLimit { limit: max_bytes });
  }
  Ok(buf)
}

#[cfg(unix)]
fn open_no_follow(path: &Path) -> Result<File, SafeReadError> {
  use std::os::unix::fs::OpenOptionsExt;

  std::fs::OpenOptions::new()
    .read(true)
    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
    .open(path)
    .map_err(|e| {
      if e.raw_os_error() == Some(libc::ELOOP) {
        SafeReadError::SymlinkRejected
      } else {
        SafeReadError::Io(e.to_string())
      }
    })
}

#[cfg(not(unix))]
fn open_no_follow(path: &Path) -> Result<File, SafeReadError> {
  File::open(path).map_err(|e| SafeReadError::Io(e.to_string()))
}

/// Normalize a DNS hostname (`lowercase`, no trailing dot) and validate syntax.
fn normalize_host(raw: &str) -> Option<String> {
  let host = raw.trim().trim_end_matches('.').to_ascii_lowercase();
  if host.is_empty() || host.len() > 253 {
    return None;
  }
  if host == "localhost" || host == "127.0.0.1" || host == "::1" || host.starts_with('[') {
    return None;
  }
  let mut label_count = 0usize;
  for label in host.split('.') {
    if label.is_empty() || label.len() > 63 {
      return None;
    }
    let bytes = label.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
      return None;
    }
    if !bytes
      .iter()
      .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    {
      return None;
    }
    label_count += 1;
  }
  (label_count >= 2).then_some(host)
}

/// Extract a canonical `(origin, host)` pair from a Chromium content-setting
/// key, Firefox `moz_perms` origin (stripping `^OriginAttributes`), or Safari
/// plist origin key.
///
/// Only `http://` and `https://` origins with valid non-loopback hostnames are
/// returned; browser-internal schemes (`chrome://`, `edge://`, `about:`,
/// `file://`) return `None`.
pub fn parse_notification_origin(raw: &str) -> Option<(String, String)> {
  // Chromium exception keys look like `"https://example.com:443,*"`.
  let before_comma = raw.split(',').next()?.trim();
  // Firefox container/partitioned origins append `^userContextId=1&...`.
  let without_attrs = before_comma.split('^').next()?.trim();
  let (scheme_raw, after_scheme) = without_attrs.split_once("://")?;
  let scheme = scheme_raw.to_ascii_lowercase();
  if scheme != "http" && scheme != "https" {
    return None;
  }

  let authority_end = after_scheme
    .find(['/', '\\', '?', '#'])
    .unwrap_or(after_scheme.len());
  let authority = &after_scheme[..authority_end];
  if authority.is_empty() {
    return None;
  }
  let hostport = authority
    .rsplit_once('@')
    .map_or(authority, |(_, rest)| rest);
  if hostport.is_empty() || hostport.starts_with('[') {
    return None;
  }

  let (host_raw, port_opt) = match hostport.rsplit_once(':') {
    Some((h, p)) => {
      if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || p.parse::<u16>().is_err() {
        return None;
      }
      (h, Some(p))
    }
    None => (hostport, None),
  };

  let host = normalize_host(host_raw)?;
  let origin = match port_opt {
    Some("443") if scheme == "https" => format!("{scheme}://{host}"),
    Some("80") if scheme == "http" => format!("{scheme}://{host}"),
    Some(port) => format!("{scheme}://{host}:{port}"),
    None => format!("{scheme}://{host}"),
  };
  Some((origin, host))
}

/// Check strict DNS label-boundary match (`host == domain` or `*.domain`).
fn host_matches_domain_suffix(host_lower: &str, domain_lower: &str) -> bool {
  if host_lower == domain_lower {
    return true;
  }
  host_lower.len() > domain_lower.len()
    && host_lower.ends_with(domain_lower)
    && host_lower.as_bytes()[host_lower.len() - domain_lower.len() - 1] == b'.'
}

/// Returns `true` when `host` matches the transparent productivity allowlist
/// at a strict DNS label boundary.
pub fn is_allowlisted_productivity_host(host: &str) -> bool {
  let Some(normalized) = normalize_host(host) else {
    return false;
  };
  PRODUCTIVITY_ORIGIN_ALLOWLIST
    .iter()
    .any(|allowed| host_matches_domain_suffix(&normalized, allowed))
}

fn is_official_security_vendor(host_lower: &str) -> bool {
  OFFICIAL_SECURITY_VENDOR_DOMAINS
    .iter()
    .any(|vendor| host_matches_domain_suffix(host_lower, vendor))
}

fn shannon_entropy(text: &str) -> f64 {
  if text.is_empty() {
    return 0.0;
  }
  let mut counts = [0u32; 256];
  let total = text.len() as f64;
  for &b in text.as_bytes() {
    counts[usize::from(b)] += 1;
  }
  let mut entropy = 0.0f64;
  for &c in &counts {
    if c > 0 {
      let p = f64::from(c) / total;
      entropy -= p * p.log2();
    }
  }
  entropy
}

fn has_suspicious_random_or_numeric_subdomain(host: &str, entropy_threshold: f64) -> bool {
  let labels: Vec<&str> = host.split('.').collect();
  if labels.len() < 2 {
    return false;
  }
  // Inspect all non-TLD labels; subdomains get stricter digit/length rules
  // while registrable second-level labels require stronger entropy + length.
  let subdomain_count = labels.len().saturating_sub(2);
  for (idx, label) in labels[..labels.len() - 1].iter().enumerate() {
    let digit_count = label.bytes().filter(u8::is_ascii_digit).count();
    let alpha_count = label.bytes().filter(u8::is_ascii_alphabetic).count();
    let is_subdomain = idx < subdomain_count;

    if is_subdomain && label.len() >= 6 && digit_count >= 4 && digit_count * 2 >= label.len() {
      return true;
    }
    if label.len() >= 10
      && digit_count >= 2
      && alpha_count >= 2
      && shannon_entropy(label) >= entropy_threshold
    {
      return true;
    }
    if is_subdomain && label.len() >= 16 && shannon_entropy(label) >= entropy_threshold {
      return true;
    }
  }
  false
}

fn tokenize_host(host_lower: &str) -> Vec<&str> {
  host_lower
    .split(['.', '-'])
    .filter(|tok| !tok.is_empty())
    .collect()
}

fn tokenize_text(text_lower: &str) -> Vec<&str> {
  text_lower
    .split(|c: char| !c.is_ascii_alphanumeric())
    .filter(|tok| !tok.is_empty())
    .collect()
}

fn contains_token_phrase(tokens: &[&str], phrase: &[&str]) -> bool {
  !phrase.is_empty() && tokens.windows(phrase.len()).any(|win| win == phrase)
}

fn contains_any_token(tokens: &[&str], words: &[&str]) -> bool {
  tokens.iter().any(|tok| words.contains(tok))
}

fn has_lookalike_vendor_domain(host_tokens: &[&str]) -> bool {
  OFFICIAL_SECURITY_VENDOR_DOMAINS.iter().any(|vendor| {
    let v_tokens: Vec<&str> = vendor.split('.').collect();
    contains_token_phrase(host_tokens, &v_tokens)
  })
}

fn has_numeric_lure_token(host_tokens: &[&str]) -> bool {
  host_tokens
    .iter()
    .any(|tok| tok.len() >= 3 && tok.bytes().all(|b| b.is_ascii_digit()))
}

/// Score a single granted notification origin using the productivity allowlist,
/// SHA-256 hashed domain-suffix matcher, and structural scareware/spam
/// heuristics.
///
/// Returns `None` if the origin is on the productivity allowlist.
pub fn assess_origin(
  granted: &GrantedNotificationOrigin,
  config: &BrowserNotificationConfig,
  hashed_blocklist: &HashedDomainMatcher,
) -> Option<OriginAssessment> {
  if is_allowlisted_productivity_host(&granted.host) {
    return None;
  }

  let mut score: u8 = 0;
  let mut is_fake_av_scareware = false;
  let mut matched_hash_prefix: Option<String> = None;
  let mut reasons: Vec<&'static str> = Vec::new();

  if let Some(digest) = hashed_blocklist.matches_host(&granted.host) {
    score = score.saturating_add(100);
    matched_hash_prefix = Some(digest[..16].to_string());
    reasons.push("hashed-domain-blocklist");
  }

  let host_lower = granted.host.as_str();
  let host_tokens = tokenize_host(host_lower);
  let meta_lower = granted
    .metadata_text
    .as_deref()
    .map(str::to_ascii_lowercase)
    .unwrap_or_default();
  let meta_tokens = tokenize_text(&meta_lower);

  let labels: Vec<&str> = host_lower.split('.').collect();
  let has_suspicious_tld = labels
    .last()
    .is_some_and(|tld| SUSPICIOUS_PUSH_TLDS.contains(tld));
  let has_punycode = labels.iter().any(|lbl| lbl.starts_with("xn--"));
  let has_deep_subdomain = labels.len() > config.max_normal_subdomain_depth;
  let has_random_or_numeric_sub =
    has_suspicious_random_or_numeric_subdomain(host_lower, config.high_entropy_label_threshold);

  let compound_lure_hit = PUSH_SPAM_COMPOUND_LURE_PHRASES
    .iter()
    .any(|phrase| contains_token_phrase(&host_tokens, phrase));
  let generic_lure_hit =
    !compound_lure_hit && contains_any_token(&host_tokens, PUSH_SPAM_GENERIC_LURE_TOKENS);

  if !is_official_security_vendor(host_lower) {
    let compound_fake_av = FAKE_AV_COMPOUND_PHRASES.iter().any(|phrase| {
      contains_token_phrase(&host_tokens, phrase) || contains_token_phrase(&meta_tokens, phrase)
    });
    let single_fake_av = contains_any_token(&host_tokens, FAKE_AV_SINGLE_WORDS)
      || contains_any_token(&meta_tokens, FAKE_AV_SINGLE_WORDS)
      || contains_token_phrase(&host_tokens, &["anti", "virus"])
      || contains_token_phrase(&meta_tokens, &["anti", "virus"]);

    let has_secondary_structural_signal = has_suspicious_tld
      || has_punycode
      || has_deep_subdomain
      || has_random_or_numeric_sub
      || compound_lure_hit
      || generic_lure_hit
      || has_lookalike_vendor_domain(&host_tokens)
      || has_numeric_lure_token(&host_tokens)
      || contains_any_token(&host_tokens, FAKE_AV_SECONDARY_URGENCY_WORDS)
      || contains_any_token(&meta_tokens, FAKE_AV_SECONDARY_URGENCY_WORDS);

    if compound_fake_av || (single_fake_av && has_secondary_structural_signal) {
      is_fake_av_scareware = true;
      score = score.saturating_add(80);
      reasons.push("fake-av-scareware-token");
    }
  }

  if compound_lure_hit {
    score = score.saturating_add(45);
    reasons.push("push-spam-lure-token");
  } else if generic_lure_hit {
    score = score.saturating_add(25);
    reasons.push("push-spam-generic-lure-token");
  }

  if has_suspicious_tld {
    score = score.saturating_add(20);
    reasons.push("suspicious-tld");
  }

  if has_punycode {
    score = score.saturating_add(30);
    reasons.push("punycode-label");
  }

  if has_deep_subdomain {
    score = score.saturating_add(25);
    reasons.push("deep-subdomain-chain");
  }

  if has_random_or_numeric_sub {
    score = score.saturating_add(25);
    reasons.push("random-or-numeric-subdomain");
  }

  Some(OriginAssessment {
    granted: granted.clone(),
    score,
    is_fake_av_scareware,
    matched_hash_prefix,
    reasons,
  })
}

/// Enumerate all non-symlink Chromium profile directories (`Default` and
/// `Profile *`) inside a browser's `User Data` / application-support directory.
pub fn enumerate_chromium_profiles(user_data_dir: &Path, max_profiles: usize) -> Vec<PathBuf> {
  if max_profiles == 0 || !is_safe_directory(user_data_dir) {
    return Vec::new();
  }
  let Ok(entries) = std::fs::read_dir(user_data_dir) else {
    return Vec::new();
  };

  let mut profiles = Vec::new();
  for entry in entries.flatten() {
    let name_os = entry.file_name();
    let Some(name) = name_os.to_str() else {
      continue;
    };
    if name != "Default" && !name.starts_with("Profile ") {
      continue;
    }
    let path = entry.path();
    if is_safe_directory(&path) {
      profiles.push(path);
    } else {
      debug!(path = %path.display(), "skipping symlink or non-directory Chromium profile");
    }
  }
  profiles.sort();
  profiles.truncate(max_profiles);
  profiles
}

/// Parse a single Chromium `Preferences` JSON file and extract all granted
/// (`setting == 1`) desktop notification origins.
///
/// Fails closed (returns empty vec and logs) on symlinks, oversized files, or
/// malformed JSON.
pub fn scan_chromium_preferences(
  browser: BrowserKind,
  profile_name: &str,
  prefs_path: &Path,
  config: &BrowserNotificationConfig,
) -> Vec<GrantedNotificationOrigin> {
  let bytes = match read_regular_file_bounded(prefs_path, config.max_preferences_bytes) {
    Ok(b) => b,
    Err(err) => {
      debug!(
        path = %prefs_path.display(),
        error = %err,
        "skipping Chromium Preferences file"
      );
      return Vec::new();
    }
  };

  let parsed: JsonValue = match serde_json::from_slice(&bytes) {
    Ok(v) => v,
    Err(err) => {
      debug!(
        path = %prefs_path.display(),
        error = %err,
        "ignoring malformed Chromium Preferences JSON"
      );
      return Vec::new();
    }
  };

  let Some(notifications) = parsed
    .get("profile")
    .and_then(|v| v.get("content_settings"))
    .and_then(|v| v.get("exceptions"))
    .and_then(|v| v.get("notifications"))
    .and_then(JsonValue::as_object)
  else {
    return Vec::new();
  };

  let mut out = Vec::new();
  for (raw_origin, value) in notifications {
    if out.len() >= config.max_origins_per_profile {
      break;
    }
    let setting = value.get("setting").and_then(JsonValue::as_i64);
    if setting != Some(1) {
      continue;
    }
    let Some((origin, host)) = parse_notification_origin(raw_origin) else {
      continue;
    };
    out.push(GrantedNotificationOrigin {
      browser,
      profile: profile_name.to_string(),
      origin,
      host,
      metadata_text: None,
    });
  }
  out
}

/// Scan all profiles (`Default` + `Profile *`) under a Chromium `User Data`
/// directory.
pub fn scan_chromium_user_data_dir(
  browser: BrowserKind,
  user_data_dir: &Path,
  config: &BrowserNotificationConfig,
) -> Vec<GrantedNotificationOrigin> {
  let mut out = Vec::new();
  for profile_dir in enumerate_chromium_profiles(user_data_dir, config.max_profiles_per_browser) {
    let profile_name = profile_dir
      .file_name()
      .and_then(|n| n.to_str())
      .unwrap_or("Default");
    let prefs_path = profile_dir.join("Preferences");
    if prefs_path.exists() {
      out.extend(scan_chromium_preferences(
        browser,
        profile_name,
        &prefs_path,
        config,
      ));
    }
  }
  out
}

/// Validate that a relative path from `profiles.ini` contains only normal
/// components (no `..`, root dir, or Windows prefix escapes).
fn is_safe_relative_subpath(rel: &Path) -> bool {
  !rel.as_os_str().is_empty()
    && rel
      .components()
      .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
}

/// Enumerate Firefox profile directories from `profiles.ini` plus direct
/// `<firefox_root>/Profiles/*` and `<firefox_root>/*` fallback directories,
/// rejecting symlinks and path traversal escapes.
pub fn enumerate_firefox_profiles(
  firefox_root: &Path,
  config: &BrowserNotificationConfig,
) -> Vec<PathBuf> {
  if config.max_profiles_per_browser == 0 || !is_safe_directory(firefox_root) {
    return Vec::new();
  }

  let mut discovered: BTreeSet<PathBuf> = BTreeSet::new();

  // 1. Parse `profiles.ini` when present (bounded, symlink-safe).
  let profiles_ini = firefox_root.join("profiles.ini");
  if profiles_ini.exists() {
    match read_regular_file_bounded(&profiles_ini, config.max_plist_bytes) {
      Ok(raw) => {
        if let Ok(text) = std::str::from_utf8(&raw) {
          let mut in_profile_section = false;
          let mut is_relative = true;
          let mut path_val: Option<String> = None;

          let flush_section = |in_section: bool,
                               rel_flag: bool,
                               path_opt: &mut Option<String>,
                               out: &mut BTreeSet<PathBuf>| {
            if !in_section {
              *path_opt = None;
              return;
            }
            if let Some(p_str) = path_opt.take() {
              let trimmed = p_str.trim();
              if trimmed.is_empty() {
                return;
              }
              let candidate = if rel_flag {
                // Normalize Windows-style backslashes inside profiles.ini when
                // parsed on Unix test/runtime hosts.
                let normalized = trimmed.replace('\\', "/");
                let rel = Path::new(&normalized);
                if !is_safe_relative_subpath(rel) {
                  warn!(path = %trimmed, "rejecting unsafe relative path in Firefox profiles.ini");
                  return;
                }
                firefox_root.join(rel)
              } else {
                let abs = PathBuf::from(trimmed);
                // Only inspect non-symlink existing directories inside or outside
                // firefox_root; never traverse symlinks.
                if !abs.is_absolute() {
                  return;
                }
                abs
              };
              if is_safe_directory(&candidate) {
                out.insert(candidate);
              }
            }
          };

          for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
              continue;
            }
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
              flush_section(
                in_profile_section,
                is_relative,
                &mut path_val,
                &mut discovered,
              );
              let section = &trimmed[1..trimmed.len() - 1];
              in_profile_section = section.starts_with("Profile");
              is_relative = true;
              continue;
            }
            if !in_profile_section {
              continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
              match k.trim() {
                "IsRelative" => is_relative = v.trim() != "0",
                "Path" => path_val = Some(v.trim().to_string()),
                _ => {}
              }
            }
          }
          flush_section(
            in_profile_section,
            is_relative,
            &mut path_val,
            &mut discovered,
          );
        }
      }
      Err(err) => {
        debug!(path = %profiles_ini.display(), error = %err, "skipping Firefox profiles.ini");
      }
    }
  }

  // 2. Supplement with `<firefox_root>/Profiles/*` (macOS/Windows layout) and
  // direct `<firefox_root>/*` (Linux layout) directories containing `permissions.sqlite`.
  let mut search_roots = vec![firefox_root.to_path_buf()];
  let nested_profiles = firefox_root.join("Profiles");
  if is_safe_directory(&nested_profiles) {
    search_roots.push(nested_profiles);
  }

  for root in search_roots {
    let Ok(entries) = std::fs::read_dir(&root) else {
      continue;
    };
    for entry in entries.flatten() {
      let candidate = entry.path();
      if is_safe_directory(&candidate) && candidate.join("permissions.sqlite").exists() {
        discovered.insert(candidate);
      }
    }
  }

  discovered
    .into_iter()
    .take(config.max_profiles_per_browser)
    .collect()
}

/// Copy a Firefox `permissions.sqlite` (and optional `-wal`/`-shm` sidecars)
/// into a temporary directory using bounded, symlink-safe reads, open the
/// snapshot read-only via `rusqlite`, and extract granted `desktop-notification`
/// origins from `moz_perms`.
pub fn scan_firefox_permissions_sqlite(
  profile_name: &str,
  db_path: &Path,
  config: &BrowserNotificationConfig,
) -> Vec<GrantedNotificationOrigin> {
  let db_bytes = match read_regular_file_bounded(db_path, config.max_sqlite_bytes) {
    Ok(b) => b,
    Err(err) => {
      debug!(
        path = %db_path.display(),
        error = %err,
        "skipping Firefox permissions.sqlite"
      );
      return Vec::new();
    }
  };

  let temp_dir = match tempfile::Builder::new().prefix("jfi-ff-perms-").tempdir() {
    Ok(d) => d,
    Err(err) => {
      warn!(error = %err, "failed to create temporary directory for Firefox SQLite snapshot");
      return Vec::new();
    }
  };

  let snapshot_db = temp_dir.path().join("permissions.sqlite");
  if let Err(err) = std::fs::write(&snapshot_db, &db_bytes) {
    warn!(error = %err, "failed to write Firefox SQLite snapshot");
    return Vec::new();
  }

  // Copy optional WAL/SHM sidecars if present so uncheckpointed grants from a
  // running Firefox session are visible without locking the live profile.
  for suffix in ["-wal", "-shm"] {
    let mut sidecar_os = db_path.as_os_str().to_os_string();
    sidecar_os.push(suffix);
    let sidecar_src = PathBuf::from(sidecar_os);
    if std::fs::symlink_metadata(&sidecar_src).is_ok() {
      match read_regular_file_bounded(&sidecar_src, config.max_sqlite_bytes) {
        Ok(bytes) => {
          let snapshot_sidecar = temp_dir.path().join(format!("permissions.sqlite{suffix}"));
          if let Err(err) = std::fs::write(&snapshot_sidecar, bytes) {
            debug!(error = %err, "failed to write Firefox SQLite sidecar snapshot");
          }
        }
        Err(SafeReadError::SymlinkRejected) => {
          warn!(
            path = %sidecar_src.display(),
            "rejecting Firefox profile with symlinked SQLite sidecar"
          );
          return Vec::new();
        }
        Err(err) => {
          debug!(
            path = %sidecar_src.display(),
            error = %err,
            "skipping unreadable Firefox SQLite sidecar"
          );
        }
      }
    }
  }

  let conn = match Connection::open_with_flags(
    &snapshot_db,
    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
  ) {
    Ok(c) => c,
    Err(err) => {
      debug!(
        path = %db_path.display(),
        error = %err,
        "failed to open Firefox permissions.sqlite snapshot"
      );
      return Vec::new();
    }
  };

  let mut stmt = match conn.prepare(
    "SELECT origin FROM moz_perms WHERE type = 'desktop-notification' AND permission = 1 LIMIT ?1",
  ) {
    Ok(s) => s,
    Err(err) => {
      debug!(
        path = %db_path.display(),
        error = %err,
        "Firefox permissions.sqlite missing expected moz_perms schema"
      );
      return Vec::new();
    }
  };

  let limit = i64::try_from(config.max_origins_per_profile).unwrap_or(2048);
  let rows = match stmt.query_map([limit], |row| row.get::<_, String>(0)) {
    Ok(r) => r,
    Err(err) => {
      debug!(error = %err, "failed querying Firefox moz_perms table");
      return Vec::new();
    }
  };

  let mut out = Vec::new();
  for row in rows.flatten() {
    if let Some((origin, host)) = parse_notification_origin(&row) {
      out.push(GrantedNotificationOrigin {
        browser: BrowserKind::Firefox,
        profile: profile_name.to_string(),
        origin,
        host,
        metadata_text: None,
      });
    }
  }
  out
}

/// Scan all Firefox profiles under `firefox_root` (`profiles.ini` + `Profiles/*`).
pub fn scan_firefox_root(
  firefox_root: &Path,
  config: &BrowserNotificationConfig,
) -> Vec<GrantedNotificationOrigin> {
  let mut out = Vec::new();
  for profile_dir in enumerate_firefox_profiles(firefox_root, config) {
    let profile_name = profile_dir
      .file_name()
      .and_then(|n| n.to_str())
      .unwrap_or("default");
    let db_path = profile_dir.join("permissions.sqlite");
    if db_path.exists() {
      out.extend(scan_firefox_permissions_sqlite(
        profile_name,
        &db_path,
        config,
      ));
    }
  }
  out
}

/// Parse macOS Safari `UserNotificationPermissions.plist` (XML or binary plist)
/// via the `plist` crate without invoking external processes.
pub fn scan_safari_notification_plist(
  plist_path: &Path,
  config: &BrowserNotificationConfig,
) -> Vec<GrantedNotificationOrigin> {
  let bytes = match read_regular_file_bounded(plist_path, config.max_plist_bytes) {
    Ok(b) => b,
    Err(err) => {
      debug!(
        path = %plist_path.display(),
        error = %err,
        "skipping Safari UserNotificationPermissions.plist"
      );
      return Vec::new();
    }
  };

  let value = match plist::Value::from_reader(Cursor::new(&bytes)) {
    Ok(v) => v,
    Err(err) => {
      debug!(
        path = %plist_path.display(),
        error = %err,
        "ignoring malformed Safari UserNotificationPermissions.plist"
      );
      return Vec::new();
    }
  };

  let Some(root_dict) = value.as_dictionary() else {
    return Vec::new();
  };

  // Safari stores top-level `{ "<origin>": { "Permission": "Allowed", ... } }`.
  // Also tolerate a nested `"NotificationPermissions"` wrapper dictionary.
  let entries_dict = root_dict
    .get("NotificationPermissions")
    .and_then(plist::Value::as_dictionary)
    .unwrap_or(root_dict);

  let mut out = Vec::new();
  for (raw_origin, entry_val) in entries_dict {
    if out.len() >= config.max_origins_per_profile {
      break;
    }
    let Some(entry_dict) = entry_val.as_dictionary() else {
      continue;
    };
    let allowed = match entry_dict.get("Permission") {
      Some(plist::Value::String(s)) => s.eq_ignore_ascii_case("allowed"),
      Some(plist::Value::Integer(n)) => n.as_signed() == Some(1),
      Some(plist::Value::Boolean(b)) => *b,
      _ => false,
    };
    if !allowed {
      continue;
    }
    let Some((origin, host)) = parse_notification_origin(raw_origin) else {
      continue;
    };

    // Inspect optional local display metadata if present in the plist entry.
    let metadata_text = ["DisplayName", "Title", "WebsiteName", "AlertTitle"]
      .iter()
      .filter_map(|k| entry_dict.get(k).and_then(plist::Value::as_string))
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .collect::<Vec<_>>()
      .join(" ");
    let metadata_text = (!metadata_text.is_empty()).then_some(metadata_text);

    out.push(GrantedNotificationOrigin {
      browser: BrowserKind::Safari,
      profile: "Safari".into(),
      origin,
      host,
      metadata_text,
    });
  }
  out
}

/// Evaluate collected granted notification origins across all browsers/profiles
/// and produce canonical scanner [`Issue`]s aligned with signature packs.
///
/// Emits canonical indicator strings in `Issue::evidence`:
/// - `chrome:notification_spam_origin`
/// - `edge:notification_spam_origin`
/// - `firefox:notification_spam_origin`
/// - `safari:notification_spam_origin`
/// - `mcafee-alert-expired-toast`
/// - `browser:excessive_ad_tracking_state`
pub fn evaluate_granted_origins(
  granted_origins: &[GrantedNotificationOrigin],
  config: &BrowserNotificationConfig,
  hashed_blocklist: &HashedDomainMatcher,
) -> Vec<Issue> {
  evaluate_granted_origins_with_manifest(
    granted_origins,
    config,
    hashed_blocklist,
    crate::privacy::manifest::manifest(),
  )
}

fn evaluate_granted_origins_with_manifest(
  granted_origins: &[GrantedNotificationOrigin],
  config: &BrowserNotificationConfig,
  hashed_blocklist: &HashedDomainMatcher,
  privacy_manifest: &crate::privacy::manifest::PrivacyManifest,
) -> Vec<Issue> {
  if let Err(err) = config.validate() {
    warn!(error = %err, "browser notification scanner config failed validation; failing closed");
    return Vec::new();
  }

  let allow_local_origins = privacy_manifest.is_local_only("browser", "notification_origins");
  let allow_local_profiles = privacy_manifest.is_local_only("browser", "notification_profiles");
  let allow_local_details = allow_local_origins && allow_local_profiles;
  if !allow_local_details {
    tracing::error!(
      notification_origins_local_only = allow_local_origins,
      notification_profiles_local_only = allow_local_profiles,
      "privacy manifest does not classify browser notification_origins/notification_profiles as local_only; omitting origins and profiles fail-closed"
    );
  }

  // Deduplicate identical (browser, profile, origin) observations deterministically.
  let mut deduped: BTreeSet<GrantedNotificationOrigin> = BTreeSet::new();
  for item in granted_origins {
    deduped.insert(item.clone());
  }

  let mut per_bucket_non_allowlisted: BTreeMap<BrowserBucket, Vec<OriginAssessment>> =
    BTreeMap::new();
  let mut fake_av_findings: Vec<OriginAssessment> = Vec::new();
  let mut total_non_allowlisted_origins: BTreeSet<(BrowserKind, String, String)> = BTreeSet::new();
  let mut affected_profiles: BTreeSet<(BrowserKind, String)> = BTreeSet::new();

  for item in &deduped {
    let Some(assessment) = assess_origin(item, config, hashed_blocklist) else {
      continue;
    };
    total_non_allowlisted_origins.insert((item.browser, item.profile.clone(), item.origin.clone()));
    affected_profiles.insert((item.browser, item.profile.clone()));
    if assessment.is_fake_av_scareware {
      fake_av_findings.push(assessment.clone());
    }
    per_bucket_non_allowlisted
      .entry(item.browser.indicator_bucket())
      .or_default()
      .push(assessment);
  }

  let mut issues = Vec::new();

  // 1. Per-browser notification spam issues.
  for (bucket, assessments) in &per_bucket_non_allowlisted {
    let suspicious: Vec<&OriginAssessment> = assessments
      .iter()
      .filter(|a| {
        a.score >= config.suspicious_score_threshold
          || a.is_fake_av_scareware
          || a.matched_hash_prefix.is_some()
      })
      .collect();
    let risk_scored_burst: Vec<&OriginAssessment> = assessments
      .iter()
      .filter(|a| {
        a.score >= config.burst_origin_min_score
          || a.is_fake_av_scareware
          || a.matched_hash_prefix.is_some()
      })
      .collect();
    let scored_burst_triggered = risk_scored_burst.len() >= config.burst_spam_threshold;
    let info_burst_triggered = suspicious.is_empty()
      && !scored_burst_triggered
      && assessments.len() >= config.info_burst_threshold;

    if suspicious.is_empty() && !scored_burst_triggered && !info_burst_triggered {
      continue;
    }

    let mut evidence = Vec::new();
    let mut local_details = Vec::new();
    let mut profiles_seen: BTreeSet<&str> = BTreeSet::new();

    if info_burst_triggered {
      for item in assessments {
        profiles_seen.insert(item.granted.profile.as_str());
      }
      // Info-only high-volume notice intentionally omits canonical spam indicators
      // so signature-pack matching does not attach a mutating fix package.
      evidence.push(format!(
        "info: {} granted non-allowlisted notification origin(s) across {} profile(s) with no individual scareware or spam signals",
        assessments.len(),
        profiles_seen.len().max(1)
      ));
      if allow_local_details {
        for item in assessments.iter().take(MAX_EVIDENCE_ITEMS_PER_ISSUE) {
          local_details.push(format!(
            "origin={} (browser: {}, profile: {})",
            item.granted.origin,
            item.granted.browser.display_name(),
            item.granted.profile
          ));
        }
      }

      issues.push(Issue {
        id: bucket.issue_id().into(),
        title: format!("{} (info-only)", bucket.title()),
        description: format!(
          "Found {} granted non-allowlisted web push notification origin(s) across {} profile(s), without individual scareware or spam risk signals. Reported for review only; no automatic cleanup is attached. Discovered origins remain strictly local_only on this device.",
          assessments.len(),
          profiles_seen.len().max(1),
        ),
        severity: 2,
        category: "browser".into(),
        fix_package_id: None,
        evidence,
        local_details,
      });
      continue;
    }

    let indicator = bucket.indicator();
    let mut evidence = vec![indicator.to_string()];
    let mut local_details = Vec::new();
    let mut profiles_seen: BTreeSet<&str> = BTreeSet::new();
    let mut browsers_seen: BTreeSet<&'static str> = BTreeSet::new();
    let mut signals_seen: BTreeSet<String> = BTreeSet::new();

    if !suspicious.is_empty() {
      for finding in &suspicious {
        profiles_seen.insert(finding.granted.profile.as_str());
        browsers_seen.insert(finding.granted.browser.display_name());
        for reason in &finding.reasons {
          signals_seen.insert((*reason).to_string());
        }
        if let Some(ref prefix) = finding.matched_hash_prefix {
          signals_seen.insert(format!("sha256:{prefix}"));
        }
      }
      if allow_local_details {
        for finding in suspicious.iter().take(MAX_EVIDENCE_ITEMS_PER_ISSUE) {
          let mut reason_parts: Vec<String> =
            finding.reasons.iter().map(|r| (*r).to_string()).collect();
          if let Some(ref prefix) = finding.matched_hash_prefix {
            reason_parts.push(format!("sha256:{prefix}"));
          }
          local_details.push(format!(
            "{indicator}={} (browser: {}, profile: {}, score: {}, signals: {})",
            finding.granted.origin,
            finding.granted.browser.display_name(),
            finding.granted.profile,
            finding.score,
            reason_parts.join(",")
          ));
        }
      }
      let browser_list: Vec<&str> = browsers_seen.iter().copied().collect();
      let signal_list: Vec<String> = signals_seen.iter().cloned().collect();
      evidence.push(format!(
        "{indicator} (browser={}, suspicious_origins={}, total_non_allowlisted={}, profiles={}, signals={})",
        browser_list.join("+"),
        suspicious.len(),
        assessments.len(),
        profiles_seen.len().max(1),
        signal_list.join(","),
      ));
    }

    if scored_burst_triggered {
      for item in &risk_scored_burst {
        profiles_seen.insert(item.granted.profile.as_str());
        browsers_seen.insert(item.granted.browser.display_name());
      }
      let browser_list: Vec<&str> = browsers_seen.iter().copied().collect();
      evidence.push(format!(
        "{indicator} (burst=true, browser={}, scored_burst={}, non_allowlisted_origins={}, profiles={}, signals=non-allowlisted-notification-burst)",
        browser_list.join("+"),
        risk_scored_burst.len(),
        assessments.len(),
        profiles_seen.len().max(1),
      ));
      if suspicious.is_empty() && allow_local_details {
        for item in risk_scored_burst.iter().take(MAX_EVIDENCE_ITEMS_PER_ISSUE) {
          local_details.push(format!(
            "{indicator}={} (browser: {}, profile: {}, score: {}, signals: {})",
            item.granted.origin,
            item.granted.browser.display_name(),
            item.granted.profile,
            item.score,
            item.reasons.join(",")
          ));
        }
      }
    }

    let has_critical_signal = suspicious
      .iter()
      .any(|a| a.is_fake_av_scareware || a.matched_hash_prefix.is_some());
    let severity = u8::from(!has_critical_signal);

    issues.push(Issue {
      id: bucket.issue_id().into(),
      title: bucket.title().into(),
      description: format!(
        "Detected {} suspicious and {} total non-allowlisted granted web push notification origin(s) across {} profile(s). Abused web push permissions are a primary source of fake virus alerts and unwanted desktop popups. Discovered origins remain strictly local_only on this device.",
        suspicious.len(),
        assessments.len(),
        profiles_seen.len().max(1),
      ),
      severity,
      category: "browser".into(),
      fix_package_id: bucket.fix_package_id_for_current_os(),
      evidence,
      local_details,
    });
  }

  // 2. Dedicated fake-AV scareware toast alert issue (`mcafee-alert-expired-toast`).
  if !fake_av_findings.is_empty() {
    let mut fake_av_browsers: BTreeSet<&'static str> = BTreeSet::new();
    let mut fake_av_profiles: BTreeSet<&str> = BTreeSet::new();
    let mut local_details = Vec::new();
    for finding in &fake_av_findings {
      fake_av_browsers.insert(finding.granted.browser.display_name());
      fake_av_profiles.insert(finding.granted.profile.as_str());
    }
    if allow_local_details {
      for finding in fake_av_findings.iter().take(MAX_EVIDENCE_ITEMS_PER_ISSUE) {
        local_details.push(format!(
          "{INDICATOR_FAKE_AV_SCAREWARE_TOAST}={} (browser: {}, profile: {})",
          finding.granted.origin,
          finding.granted.browser.display_name(),
          finding.granted.profile
        ));
      }
    }
    let browser_list: Vec<&str> = fake_av_browsers.iter().copied().collect();
    let evidence = vec![
      INDICATOR_FAKE_AV_SCAREWARE_TOAST.to_string(),
      format!(
        "{INDICATOR_FAKE_AV_SCAREWARE_TOAST} (browser={}, suspicious_origins={}, profiles={})",
        browser_list.join("+"),
        fake_av_findings.len(),
        fake_av_profiles.len().max(1),
      ),
    ];

    let primary_fix = fake_av_findings.first().and_then(|f| {
      f.granted
        .browser
        .indicator_bucket()
        .fix_package_id_for_current_os()
    });

    issues.push(Issue {
      id: "browser-fake-av-scareware-toast".into(),
      title: "Fake antivirus scareware browser notification origin detected".into(),
      description: format!(
        "Found {} granted browser notification origin(s) matching fake antivirus / expired-protection scareware patterns. These browser notifications impersonate security software to trigger panic downloads or tech-support scam calls.",
        fake_av_findings.len()
      ),
      severity: 0,
      category: "browser".into(),
      fix_package_id: primary_fix,
      evidence,
      local_details,
    });
  }

  // 3. Cross-profile excessive ad/push notification tracking state.
  if total_non_allowlisted_origins.len() >= config.excessive_tracking_threshold {
    let mut browser_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for (browser, _, _) in &total_non_allowlisted_origins {
      *browser_counts.entry(browser.display_name()).or_insert(0) += 1;
    }
    let summary_parts: Vec<String> = browser_counts
      .into_iter()
      .map(|(name, count)| format!("{name}={count}"))
      .collect();

    let fix_package_id = if cfg!(target_os = "windows") {
      Some("com.justfixit.browser.privacy-traces.windows-clean".into())
    } else {
      None
    };

    issues.push(Issue {
      id: "browser-excessive-notification-origins".into(),
      title: "Excessive non-allowlisted browser push notification permissions".into(),
      description: format!(
        "Found {} non-allowlisted websites with granted desktop notification permissions across {} browser profile(s). Large numbers of push-enabled third-party origins commonly produce recurring ad popups and background service-worker tracking.",
        total_non_allowlisted_origins.len(),
        affected_profiles.len()
      ),
      severity: 1,
      category: "browser".into(),
      fix_package_id,
      evidence: vec![
        INDICATOR_EXCESSIVE_AD_TRACKING_STATE.to_string(),
        format!(
          "{INDICATOR_EXCESSIVE_AD_TRACKING_STATE} (total_non_allowlisted={}, profiles={}, breakdown={})",
          total_non_allowlisted_origins.len(),
          affected_profiles.len(),
          summary_parts.join(", ")
        ),
      ],
      local_details: Vec::new(),
    });
  }

  issues
}

/// Discover OS-appropriate Chromium `User Data` / application-support roots.
fn chromium_user_data_roots() -> Vec<(BrowserKind, PathBuf)> {
  let mut roots = Vec::new();

  #[cfg(target_os = "macos")]
  if let Some(home) = dirs::home_dir() {
    let app_support = home.join("Library/Application Support");
    roots.push((BrowserKind::Chrome, app_support.join("Google/Chrome")));
    roots.push((BrowserKind::Edge, app_support.join("Microsoft Edge")));
    roots.push((
      BrowserKind::Brave,
      app_support.join("BraveSoftware/Brave-Browser"),
    ));
  }

  #[cfg(target_os = "windows")]
  if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
    let base = PathBuf::from(local_app_data);
    roots.push((BrowserKind::Chrome, base.join(r"Google\Chrome\User Data")));
    roots.push((BrowserKind::Edge, base.join(r"Microsoft\Edge\User Data")));
    roots.push((
      BrowserKind::Brave,
      base.join(r"BraveSoftware\Brave-Browser\User Data"),
    ));
  }

  #[cfg(target_os = "linux")]
  if let Some(home) = dirs::home_dir() {
    let cfg = home.join(".config");
    roots.push((BrowserKind::Chrome, cfg.join("google-chrome")));
    roots.push((BrowserKind::Chrome, cfg.join("chromium")));
    roots.push((BrowserKind::Edge, cfg.join("microsoft-edge")));
    roots.push((BrowserKind::Brave, cfg.join("BraveSoftware/Brave-Browser")));
  }

  roots
}

/// Discover OS-appropriate Firefox profile root directories.
fn firefox_roots() -> Vec<PathBuf> {
  let mut roots = Vec::new();

  #[cfg(target_os = "macos")]
  if let Some(home) = dirs::home_dir() {
    roots.push(home.join("Library/Application Support/Firefox"));
  }

  #[cfg(target_os = "windows")]
  if let Ok(appdata) = std::env::var("APPDATA") {
    roots.push(PathBuf::from(appdata).join(r"Mozilla\Firefox"));
  }

  #[cfg(target_os = "linux")]
  if let Some(home) = dirs::home_dir() {
    roots.push(home.join(".mozilla/firefox"));
  }

  roots
}

/// Discover macOS Safari `UserNotificationPermissions.plist` path.
#[cfg(target_os = "macos")]
fn safari_notification_plist_path() -> Option<PathBuf> {
  dirs::home_dir().map(|home| home.join("Library/Safari/UserNotificationPermissions.plist"))
}

/// Run the live multi-profile browser notification scareware & popup check
/// across all supported browsers on the current platform.
pub fn check() -> Vec<Issue> {
  let config = BrowserNotificationConfig::default();
  check_with_config(&config, &HashedDomainMatcher::empty())
}

/// Run the live multi-profile check with explicit validated configuration and
/// an optional SHA-256 hashed domain-suffix matcher.
pub fn check_with_config(
  config: &BrowserNotificationConfig,
  hashed_blocklist: &HashedDomainMatcher,
) -> Vec<Issue> {
  if let Err(err) = config.validate() {
    warn!(error = %err, "browser notification check skipped due to invalid config");
    return Vec::new();
  }

  // Unconditional runtime defense-in-depth gate: browser notification origins
  // and profile identifiers must remain classified `local_only` in the loaded
  // privacy manifest (`evaluate_granted_origins_with_manifest` omits them
  // fail-closed if not).
  let manifest = crate::privacy::manifest::manifest();
  if !manifest.is_local_only("browser", "notification_origins")
    || !manifest.is_local_only("browser", "notification_profiles")
  {
    tracing::error!(
      notification_origins_local_only = manifest.is_local_only("browser", "notification_origins"),
      notification_profiles_local_only = manifest.is_local_only("browser", "notification_profiles"),
      "privacy manifest missing local_only classification for browser notification data; origins and profiles will be omitted fail-closed"
    );
  }

  let mut collected = Vec::new();

  for (browser, root) in chromium_user_data_roots() {
    if is_safe_directory(&root) {
      collected.extend(scan_chromium_user_data_dir(browser, &root, config));
    }
  }

  for ff_root in firefox_roots() {
    if is_safe_directory(&ff_root) {
      collected.extend(scan_firefox_root(&ff_root, config));
    }
  }

  #[cfg(target_os = "macos")]
  if let Some(safari_plist) = safari_notification_plist_path()
    && safari_plist.exists()
  {
    collected.extend(scan_safari_notification_plist(&safari_plist, config));
  }

  evaluate_granted_origins(&collected, config, hashed_blocklist)
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::agent::scan_reporter::ScanReporter;
  use crate::cache::{SignaturePack, SignatureRule, match_signature_packs};
  use crate::privacy::manifest::{DataClassification, manifest};
  use crate::scanner::signature_eval::collect_indicators_from_issues;
  use crate::scanner::{CheckStatusEntry, ScanResult};

  fn write_chromium_prefs(profile_dir: &Path, notifications_json: &str) {
    std::fs::create_dir_all(profile_dir).unwrap();
    let payload = format!(
      r#"{{"profile":{{"content_settings":{{"exceptions":{{"notifications":{notifications_json}}}}}}}}}"#
    );
    std::fs::write(profile_dir.join("Preferences"), payload).unwrap();
  }

  fn create_firefox_permissions_db(profile_dir: &Path, rows: &[(&str, &str, i64)]) {
    std::fs::create_dir_all(profile_dir).unwrap();
    let db_path = profile_dir.join("permissions.sqlite");
    let conn = Connection::open(&db_path).unwrap();
    conn
      .execute(
        "CREATE TABLE moz_perms (id INTEGER PRIMARY KEY, origin TEXT, type TEXT, permission INTEGER, expireType INTEGER, expireTime INTEGER, modificationTime INTEGER)",
        [],
      )
      .unwrap();
    for (origin, perm_type, perm) in rows {
      conn
        .execute(
          "INSERT INTO moz_perms (origin, type, permission, expireType, expireTime, modificationTime) VALUES (?1, ?2, ?3, 0, 0, 0)",
          rusqlite::params![origin, perm_type, perm],
        )
        .unwrap();
    }
  }

  #[test]
  fn config_validation_rejects_out_of_bounds_values() {
    assert!(BrowserNotificationConfig::default().validate().is_ok());

    let bad_profiles = BrowserNotificationConfig {
      max_profiles_per_browser: 0,
      ..BrowserNotificationConfig::default()
    };
    assert_eq!(
      bad_profiles.validate().unwrap_err().field,
      "max_profiles_per_browser"
    );

    let bad_entropy = BrowserNotificationConfig {
      high_entropy_label_threshold: f64::NAN,
      ..BrowserNotificationConfig::default()
    };
    assert_eq!(
      bad_entropy.validate().unwrap_err().field,
      "high_entropy_label_threshold"
    );

    let bad_bytes = BrowserNotificationConfig {
      max_preferences_bytes: 100,
      ..BrowserNotificationConfig::default()
    };
    assert_eq!(
      bad_bytes.validate().unwrap_err().field,
      "max_preferences_bytes"
    );
  }

  #[test]
  fn chromium_multi_profile_scans_default_and_numbered_profiles_and_ignores_denied() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = BrowserNotificationConfig::default();

    write_chromium_prefs(
      &tmp.path().join("Default"),
      r#"{
        "https://mail.google.com:443,*": {"setting": 1},
        "https://denied-scam.top:443,*": {"setting": 2},
        "chrome-extension://abcdef,*": {"setting": 1}
      }"#,
    );
    write_chromium_prefs(
      &tmp.path().join("Profile 1"),
      r#"{
        "https://verify-human-captcha.top:443,*": {"setting": 1}
      }"#,
    );
    write_chromium_prefs(
      &tmp.path().join("Profile 2"),
      r#"{
        "https://mcafee-virus-alert-check.xyz:443,*": {"setting": 1}
      }"#,
    );

    let granted = scan_chromium_user_data_dir(BrowserKind::Chrome, tmp.path(), &cfg);
    assert_eq!(granted.len(), 3);
    assert!(
      granted
        .iter()
        .any(|g| g.profile == "Default" && g.host == "mail.google.com")
    );
    assert!(
      granted
        .iter()
        .any(|g| g.profile == "Profile 1" && g.host == "verify-human-captcha.top")
    );
    assert!(
      granted
        .iter()
        .any(|g| g.profile == "Profile 2" && g.host == "mcafee-virus-alert-check.xyz")
    );
    assert!(
      !granted.iter().any(|g| g.host == "denied-scam.top"),
      "setting=2 (blocked) must not be treated as granted"
    );

    let issues = evaluate_granted_origins(&granted, &cfg, &HashedDomainMatcher::empty());
    let chrome_issue = issues
      .iter()
      .find(|i| i.id == "browser-notification-spam-chrome")
      .expect("Chrome spam issue expected");
    assert!(chrome_issue.local_details.iter().any(|e| {
      e.contains("chrome:notification_spam_origin=https://verify-human-captcha.top")
        && e.contains("Profile 1")
    }));
    assert!(
      chrome_issue
        .evidence
        .iter()
        .any(|e| e == INDICATOR_CHROME_NOTIFICATION_SPAM)
    );
    assert!(
      chrome_issue
        .evidence
        .iter()
        .any(|e| e.contains("browser=Google Chrome") && e.contains("suspicious_origins=2"))
    );
    assert!(
      !chrome_issue
        .evidence
        .iter()
        .any(|e| e.contains("verify-human-captcha.top") || e.contains("Profile 1")),
      "raw origins and profile names must never appear in issue.evidence: {:?}",
      chrome_issue.evidence
    );
    assert!(
      !chrome_issue
        .evidence
        .iter()
        .any(|e| e.contains("mail.google.com"))
        && !chrome_issue
          .local_details
          .iter()
          .any(|e| e.contains("mail.google.com")),
      "productivity allowlist origin must not be flagged"
    );

    let fake_av = issues
      .iter()
      .find(|i| i.id == "browser-fake-av-scareware-toast")
      .expect("fake-AV scareware toast issue expected");
    assert_eq!(fake_av.severity, 0);
    assert!(
      fake_av
        .evidence
        .iter()
        .any(|e| e == INDICATOR_FAKE_AV_SCAREWARE_TOAST)
    );
    assert!(
      fake_av
        .local_details
        .iter()
        .any(|e| e.contains("mcafee-virus-alert-check.xyz") && e.contains("Profile 2"))
    );
    assert!(
      !fake_av
        .evidence
        .iter()
        .any(|e| e.contains("mcafee-virus-alert-check.xyz") || e.contains("Profile 2")),
      "raw origin and profile name must stay in local_details, never evidence"
    );
  }

  #[test]
  fn firefox_multi_profile_readonly_sqlite_snapshot_and_origin_attributes() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = BrowserNotificationConfig::default();

    std::fs::write(
      tmp.path().join("profiles.ini"),
      "[General]\nStartWithLastProfile=1\n\n[Profile0]\nName=default-release\nIsRelative=1\nPath=Profiles/abc.default-release\n\n[Profile1]\nName=work\nIsRelative=1\nPath=Profiles/def.work\n\n[Profile2]\nName=escape\nIsRelative=1\nPath=../../etc\n",
    )
    .unwrap();

    create_firefox_permissions_db(
      &tmp.path().join("Profiles/abc.default-release"),
      &[
        ("https://calendar.google.com", "desktop-notification", 1),
        (
          "https://push-alert-98123.click^userContextId=2",
          "desktop-notification",
          1,
        ),
        ("https://blocked-site.xyz", "desktop-notification", 2),
        ("https://example.org", "geo", 1),
      ],
    );
    create_firefox_permissions_db(
      &tmp.path().join("Profiles/def.work"),
      &[(
        "https://defender-security-warning.top",
        "desktop-notification",
        1,
      )],
    );

    // Hold an open write connection on profile 0 to simulate a running Firefox
    // process while the scanner reads from its isolated read-only snapshot.
    let live_conn = Connection::open(
      tmp
        .path()
        .join("Profiles/abc.default-release/permissions.sqlite"),
    )
    .unwrap();
    live_conn.execute_batch("PRAGMA journal_mode=WAL;").unwrap();

    let granted = scan_firefox_root(tmp.path(), &cfg);
    assert_eq!(granted.len(), 3);
    assert!(
      granted
        .iter()
        .any(|g| g.profile == "abc.default-release" && g.host == "push-alert-98123.click")
    );
    assert!(
      granted
        .iter()
        .any(|g| g.profile == "def.work" && g.host == "defender-security-warning.top")
    );

    let issues = evaluate_granted_origins(&granted, &cfg, &HashedDomainMatcher::empty());
    assert!(issues.iter().any(|i| {
      i.id == "browser-notification-spam-firefox"
        && i
          .evidence
          .iter()
          .any(|e| e == INDICATOR_FIREFOX_NOTIFICATION_SPAM)
        && !i
          .evidence
          .iter()
          .any(|e| e.contains("push-alert-98123.click") || e.contains("abc.default-release"))
        && i
          .local_details
          .iter()
          .any(|e| e.contains("firefox:notification_spam_origin=https://push-alert-98123.click"))
    }));
    assert!(
      issues
        .iter()
        .any(|i| i.id == "browser-fake-av-scareware-toast"
          && i.evidence.iter().any(|e| e == "mcafee-alert-expired-toast"))
    );
  }

  #[test]
  fn safari_xml_and_binary_plist_parsing_detects_allowed_scareware_origins() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = BrowserNotificationConfig::default();

    let xml_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>https://github.com</key>
  <dict>
    <key>Permission</key>
    <string>Allowed</string>
  </dict>
  <key>https://denied-push.top</key>
  <dict>
    <key>Permission</key>
    <string>Denied</string>
  </dict>
  <key>https://robot-check-verify-human.xyz</key>
  <dict>
    <key>Permission</key>
    <string>Allowed</string>
    <key>DisplayName</key>
    <string>McAfee Subscription Expired</string>
  </dict>
</dict>
</plist>"#;

    let xml_path = tmp.path().join("UserNotificationPermissions.xml.plist");
    std::fs::write(&xml_path, xml_plist).unwrap();

    // Also encode the exact same plist as an Apple binary plist (`bplist00`).
    let plist_val = plist::Value::from_file(&xml_path).unwrap();
    let bin_path = tmp.path().join("UserNotificationPermissions.bin.plist");
    plist_val.to_file_binary(&bin_path).unwrap();

    for path in [&xml_path, &bin_path] {
      let granted = scan_safari_notification_plist(path, &cfg);
      assert_eq!(granted.len(), 2, "path={}", path.display());
      assert!(granted.iter().any(|g| g.host == "github.com"));
      assert!(
        granted
          .iter()
          .any(|g| g.host == "robot-check-verify-human.xyz")
      );
      assert!(!granted.iter().any(|g| g.host == "denied-push.top"));

      let issues = evaluate_granted_origins(&granted, &cfg, &HashedDomainMatcher::empty());
      assert!(issues.iter().any(|i| {
        i.id == "browser-notification-spam-safari"
          && i
            .evidence
            .iter()
            .any(|e| e == INDICATOR_SAFARI_NOTIFICATION_SPAM)
          && !i
            .evidence
            .iter()
            .any(|e| e.contains("robot-check-verify-human.xyz"))
          && i.local_details.iter().any(|e| {
            e.contains("safari:notification_spam_origin=https://robot-check-verify-human.xyz")
          })
      }));
      assert!(
        issues
          .iter()
          .any(|i| i.id == "browser-fake-av-scareware-toast"),
        "plist DisplayName scareware toast metadata must trigger fake-AV indicator"
      );
    }
  }

  #[test]
  fn hashed_domain_suffix_matching_matches_subdomains_without_plaintext_domains() {
    let cfg = BrowserNotificationConfig::default();
    let digest = sha256_domain_suffix("blocked-push-network.example");
    let matcher = HashedDomainMatcher::from_hashes([
      format!("domain-sha256:{digest}"),
      "not-a-valid-hash".to_string(),
    ]);
    assert_eq!(matcher.len(), 1);
    assert!(
      matcher
        .matches_host("cdn42.blocked-push-network.example")
        .is_some()
    );
    assert!(
      matcher
        .matches_host("notblocked-push-network.example")
        .is_none(),
      "must enforce strict DNS label boundary"
    );

    let granted = vec![GrantedNotificationOrigin {
      browser: BrowserKind::Edge,
      profile: "Profile 3".into(),
      origin: "https://cdn42.blocked-push-network.example".into(),
      host: "cdn42.blocked-push-network.example".into(),
      metadata_text: None,
    }];
    let issues = evaluate_granted_origins(&granted, &cfg, &matcher);
    let edge = issues
      .iter()
      .find(|i| i.id == "browser-notification-spam-edge")
      .expect("Edge issue expected for hashed blocklist match");
    assert_eq!(edge.severity, 0);
    assert!(
      edge
        .evidence
        .iter()
        .any(|e| e == INDICATOR_EDGE_NOTIFICATION_SPAM)
    );
    assert!(
      edge
        .evidence
        .iter()
        .any(|e| e.contains("hashed-domain-blocklist"))
    );
    assert!(
      !edge
        .evidence
        .iter()
        .any(|e| e.contains("cdn42.blocked-push-network.example") || e.contains("Profile 3"))
    );
    assert!(edge.local_details.iter().any(|e| {
      e.contains("edge:notification_spam_origin=https://cdn42.blocked-push-network.example")
        && e.contains("hashed-domain-blocklist")
    }));

    // Verify extraction directly from verified SignaturePack rules.
    let pack = SignaturePack {
      schema_version: 1,
      pack_id: "hashed-push-reputation".into(),
      version: "2026.12.12".into(),
      sequence: 1,
      rules: vec![
        SignatureRule {
          id: "hashed.domain.example".into(),
          category: "annoyware".into(),
          severity: "high".into(),
          description: "Hashed push-spam domain suffix".into(),
          pattern: format!("domain-sha256:{digest}"),
          recommended_package_id: None,
          indicator_kind: None,
        },
        SignatureRule {
          id: "non-hash.rule".into(),
          category: "annoyware".into(),
          severity: "high".into(),
          description: "Plaintext indicator rule".into(),
          pattern: INDICATOR_CHROME_NOTIFICATION_SPAM.into(),
          recommended_package_id: None,
          indicator_kind: None,
        },
      ],
    };
    let pack_matcher = HashedDomainMatcher::from_signature_packs(&[pack]);
    assert_eq!(pack_matcher.len(), 1);
    assert!(
      pack_matcher
        .matches_host("push.blocked-push-network.example")
        .is_some()
    );
  }

  #[test]
  fn productivity_allowlist_and_official_av_vendors_prevent_false_positives() {
    let cfg = BrowserNotificationConfig::default();
    let granted: Vec<GrantedNotificationOrigin> = [
      ("mail.google.com", BrowserKind::Chrome),
      ("calendar.google.com", BrowserKind::Chrome),
      ("outlook.office.com", BrowserKind::Edge),
      ("teams.microsoft.com", BrowserKind::Edge),
      ("app.slack.com", BrowserKind::Chrome),
      ("discord.com", BrowserKind::Chrome),
      ("github.com", BrowserKind::Firefox),
      ("web.whatsapp.com", BrowserKind::Chrome),
      ("zoom.us", BrowserKind::Safari),
      ("us04web.zoom.us", BrowserKind::Chrome),
      ("my.mcafee.com", BrowserKind::Chrome),
      ("my.norton.com", BrowserKind::Edge),
    ]
    .into_iter()
    .map(|(host, browser)| GrantedNotificationOrigin {
      browser,
      profile: "Default".into(),
      origin: format!("https://{host}"),
      host: host.into(),
      metadata_text: None,
    })
    .collect();

    let issues = evaluate_granted_origins(&granted, &cfg, &HashedDomainMatcher::empty());
    assert!(
      issues.is_empty(),
      "productivity origins and genuine security vendors must produce zero issues, got {issues:?}"
    );
    // Strict label boundary check: spoofed suffix must NOT be allowlisted.
    assert!(!is_allowlisted_productivity_host("evil-mail.google.com"));
    assert!(!is_allowlisted_productivity_host(
      "mail.google.com.evil.xyz"
    ));
  }

  #[test]
  fn burst_and_excessive_tracking_emit_canonical_indicators_matching_signature_pack() {
    let cfg = BrowserNotificationConfig::default();
    let mut granted = Vec::new();
    for idx in 0..6 {
      granted.push(GrantedNotificationOrigin {
        browser: BrowserKind::Chrome,
        profile: format!("Profile {idx}"),
        origin: format!("https://news-portal-{idx}.top"),
        host: format!("news-portal-{idx}.top"),
        metadata_text: None,
      });
    }
    for idx in 0..5 {
      granted.push(GrantedNotificationOrigin {
        browser: BrowserKind::Edge,
        profile: "Default".into(),
        origin: format!("https://daily-deals-{idx}.xyz"),
        host: format!("daily-deals-{idx}.xyz"),
        metadata_text: None,
      });
    }
    granted.push(GrantedNotificationOrigin {
      browser: BrowserKind::Firefox,
      profile: "default-release".into(),
      origin: "https://verify-human-push.top".into(),
      host: "verify-human-push.top".into(),
      metadata_text: None,
    });
    granted.push(GrantedNotificationOrigin {
      browser: BrowserKind::Safari,
      profile: "Safari".into(),
      origin: "https://mcafee-alert-expired.xyz".into(),
      host: "mcafee-alert-expired.xyz".into(),
      metadata_text: None,
    });

    let issues = evaluate_granted_origins(&granted, &cfg, &HashedDomainMatcher::empty());
    let indicators = collect_indicators_from_issues(&issues);

    // Verify full compatibility with `fixtures/signature-packs/annoyware-browser-popups.json`.
    let pack = SignaturePack {
      schema_version: 1,
      pack_id: "annoyware-browser-popups".into(),
      version: "2026.12.05".into(),
      sequence: 1,
      rules: vec![
        SignatureRule {
          id: "annoyware.chrome.push-notification-spam".into(),
          category: "annoyware".into(),
          severity: "high".into(),
          description: "Chrome push spam".into(),
          pattern: INDICATOR_CHROME_NOTIFICATION_SPAM.into(),
          recommended_package_id: Some(
            "com.justfixit.browser.popup-notifications.chrome-reset".into(),
          ),
          indicator_kind: None,
        },
        SignatureRule {
          id: "annoyware.chrome.fake-av-scareware-toast".into(),
          category: "annoyware".into(),
          severity: "high".into(),
          description: "Fake AV toast".into(),
          pattern: INDICATOR_FAKE_AV_SCAREWARE_TOAST.into(),
          recommended_package_id: Some(
            "com.justfixit.browser.popup-notifications.chrome-reset".into(),
          ),
          indicator_kind: None,
        },
        SignatureRule {
          id: "annoyware.edge.push-notification-spam".into(),
          category: "annoyware".into(),
          severity: "high".into(),
          description: "Edge push spam".into(),
          pattern: INDICATOR_EDGE_NOTIFICATION_SPAM.into(),
          recommended_package_id: Some(
            "com.justfixit.browser.popup-notifications.edge-reset".into(),
          ),
          indicator_kind: None,
        },
        SignatureRule {
          id: "annoyware.firefox.push-notification-spam".into(),
          category: "annoyware".into(),
          severity: "high".into(),
          description: "Firefox push spam".into(),
          pattern: INDICATOR_FIREFOX_NOTIFICATION_SPAM.into(),
          recommended_package_id: Some(
            "com.justfixit.browser.popup-notifications.firefox-cleanup".into(),
          ),
          indicator_kind: None,
        },
        SignatureRule {
          id: "annoyware.safari.macos-popup-hijack".into(),
          category: "annoyware".into(),
          severity: "high".into(),
          description: "Safari push spam".into(),
          pattern: INDICATOR_SAFARI_NOTIFICATION_SPAM.into(),
          recommended_package_id: Some("com.justfixit.browser.macos-safari-popup.clean".into()),
          indicator_kind: None,
        },
        SignatureRule {
          id: "annoyware.browser.ad-injection-tracking-cookies".into(),
          category: "privacy".into(),
          severity: "medium".into(),
          description: "Excessive tracking state".into(),
          pattern: INDICATOR_EXCESSIVE_AD_TRACKING_STATE.into(),
          recommended_package_id: Some("com.justfixit.browser.privacy-traces.windows-clean".into()),
          indicator_kind: None,
        },
      ],
    };

    let matches = match_signature_packs(&[pack], &indicators);
    let matched_ids: BTreeSet<&str> = matches.iter().map(|m| m.rule_id.as_str()).collect();
    assert_eq!(
      matched_ids,
      BTreeSet::from([
        "annoyware.browser.ad-injection-tracking-cookies",
        "annoyware.chrome.fake-av-scareware-toast",
        "annoyware.chrome.push-notification-spam",
        "annoyware.edge.push-notification-spam",
        "annoyware.firefox.push-notification-spam",
        "annoyware.safari.macos-popup-hijack",
      ])
    );
  }

  #[test]
  fn punycode_deep_subdomains_and_high_entropy_labels_are_scored() {
    let cfg = BrowserNotificationConfig::default();
    let punycode = GrantedNotificationOrigin {
      browser: BrowserKind::Chrome,
      profile: "Default".into(),
      origin: "https://xn--mcaf-0oa.top".into(),
      host: "xn--mcaf-0oa.top".into(),
      metadata_text: None,
    };
    let assessment = assess_origin(&punycode, &cfg, &HashedDomainMatcher::empty()).unwrap();
    assert!(assessment.score >= cfg.suspicious_score_threshold);
    assert!(assessment.reasons.contains(&"punycode-label"));
    assert!(assessment.reasons.contains(&"suspicious-tld"));

    let deep_random = GrantedNotificationOrigin {
      browser: BrowserKind::Chrome,
      profile: "Default".into(),
      origin: "https://a9f3k2m8q1.b7x4.c2.d1.pushhub.xyz".into(),
      host: "a9f3k2m8q1.b7x4.c2.d1.pushhub.xyz".into(),
      metadata_text: None,
    };
    let deep_assessment = assess_origin(&deep_random, &cfg, &HashedDomainMatcher::empty()).unwrap();
    assert!(deep_assessment.score >= cfg.suspicious_score_threshold);
    assert!(deep_assessment.reasons.contains(&"deep-subdomain-chain"));
    assert!(
      deep_assessment
        .reasons
        .contains(&"random-or-numeric-subdomain")
    );
  }

  #[test]
  fn bounded_read_rejects_oversized_preferences_and_malformed_json() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = BrowserNotificationConfig {
      max_preferences_bytes: 1024,
      ..BrowserNotificationConfig::default()
    };

    let big_path = tmp.path().join("Preferences");
    std::fs::write(&big_path, vec![b' '; 2048]).unwrap();
    assert_eq!(
      read_regular_file_bounded(&big_path, cfg.max_preferences_bytes),
      Err(SafeReadError::ExceedsSizeLimit { limit: 1024 })
    );
    assert!(scan_chromium_preferences(BrowserKind::Chrome, "Default", &big_path, &cfg).is_empty());

    let corrupt_path = tmp.path().join("CorruptPreferences");
    std::fs::write(&corrupt_path, b"{not valid json").unwrap();
    assert!(
      scan_chromium_preferences(BrowserKind::Chrome, "Default", &corrupt_path, &cfg).is_empty()
    );
  }

  #[cfg(unix)]
  #[test]
  fn symlink_rejection_blocks_symlinked_profiles_preferences_sqlite_and_plist() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let cfg = BrowserNotificationConfig::default();

    // 1. Symlinked Chromium profile directory and symlinked Preferences file.
    let real_profile = outside.path().join("RealProfile");
    write_chromium_prefs(
      &real_profile,
      r#"{"https://verify-human-captcha.top:443,*": {"setting": 1}}"#,
    );
    symlink(&real_profile, tmp.path().join("Profile 1")).unwrap();
    assert!(
      enumerate_chromium_profiles(tmp.path(), cfg.max_profiles_per_browser).is_empty(),
      "symlinked Chromium profile directory must be skipped"
    );

    let real_default = tmp.path().join("Default");
    std::fs::create_dir_all(&real_default).unwrap();
    symlink(
      real_profile.join("Preferences"),
      real_default.join("Preferences"),
    )
    .unwrap();
    assert_eq!(
      read_regular_file_bounded(&real_default.join("Preferences"), cfg.max_preferences_bytes),
      Err(SafeReadError::SymlinkRejected)
    );
    assert!(scan_chromium_user_data_dir(BrowserKind::Chrome, tmp.path(), &cfg).is_empty());

    // 2. Symlinked Firefox permissions.sqlite and symlinked -wal sidecar.
    let ff_real = outside.path().join("ff_real");
    create_firefox_permissions_db(
      &ff_real,
      &[(
        "https://verify-human-captcha.top",
        "desktop-notification",
        1,
      )],
    );
    let ff_link_db = tmp.path().join("permissions.sqlite");
    symlink(ff_real.join("permissions.sqlite"), &ff_link_db).unwrap();
    assert!(scan_firefox_permissions_sqlite("symlinked", &ff_link_db, &cfg).is_empty());

    let ff_wal_profile = tmp.path().join("ff_wal_test");
    create_firefox_permissions_db(
      &ff_wal_profile,
      &[(
        "https://verify-human-captcha.top",
        "desktop-notification",
        1,
      )],
    );
    let target_wal = outside.path().join("fake.wal");
    std::fs::write(&target_wal, b"dummy").unwrap();
    symlink(&target_wal, ff_wal_profile.join("permissions.sqlite-wal")).unwrap();
    assert!(
      scan_firefox_permissions_sqlite(
        "wal-symlink",
        &ff_wal_profile.join("permissions.sqlite"),
        &cfg
      )
      .is_empty(),
      "profile with symlinked WAL sidecar must fail closed"
    );

    // 3. Symlinked Safari plist.
    let real_plist = outside.path().join("real.plist");
    std::fs::write(
      &real_plist,
      r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>https://verify-human-captcha.top</key><dict><key>Permission</key><string>Allowed</string></dict></dict></plist>"#,
    )
    .unwrap();
    let link_plist = tmp.path().join("UserNotificationPermissions.plist");
    symlink(&real_plist, &link_plist).unwrap();
    assert!(scan_safari_notification_plist(&link_plist, &cfg).is_empty());
  }

  #[test]
  fn privacy_manifest_and_scan_report_enforce_local_only_notification_origins() {
    let m = manifest();
    assert!(m.is_local_only("browser", "notification_origins"));
    assert!(!m.is_transmittable("browser", "notification_origins"));
    assert_eq!(
      m.classify("browser", "notification_origins"),
      DataClassification::LocalOnly
    );
    assert!(m.is_local_only("browser", "notification_profiles"));
    assert!(!m.is_transmittable("browser", "notification_profiles"));

    // Verify anonymized cloud ScanReport structurally excludes all discovered
    // origins and profile names.
    let cfg = BrowserNotificationConfig::default();
    let secret_origin = "https://private-verify-human-99421.top";
    let granted = vec![GrantedNotificationOrigin {
      browser: BrowserKind::Chrome,
      profile: "PersonalProfile7".into(),
      origin: secret_origin.into(),
      host: "private-verify-human-99421.top".into(),
      metadata_text: None,
    }];
    let issues = evaluate_granted_origins(&granted, &cfg, &HashedDomainMatcher::empty());
    assert!(!issues.is_empty());

    let scan_result = ScanResult {
      diagnostic_id: "diag-local-only-check".into(),
      issues_found: issues.len(),
      issues,
      checks_run: vec![CheckStatusEntry {
        name: "browser_notifications".into(),
        status: "ran".into(),
        issues_found: 1,
        error: None,
      }],
      scan_duration_ms: 12,
    };
    let reporter = ScanReporter::new(
      "https://api.example.invalid".into(),
      None,
      "test-install-id".into(),
      false,
    );
    let report = reporter.build_report(&scan_result);
    let json = serde_json::to_string(&report).unwrap();
    assert!(
      !json.contains("private-verify-human-99421.top"),
      "anonymized ScanReport must never leak notification origins"
    );
    assert!(
      !json.contains("PersonalProfile7"),
      "anonymized ScanReport must never leak browser profile names"
    );
  }

  #[test]
  fn runtime_manifest_gate_omits_origins_and_profiles_when_not_marked_local_only() {
    use std::collections::{HashMap, HashSet};
    let cfg = BrowserNotificationConfig::default();
    let granted = vec![GrantedNotificationOrigin {
      browser: BrowserKind::Chrome,
      profile: "SecretProfile99".into(),
      origin: "https://mcafee-alert-expired.xyz".into(),
      host: "mcafee-alert-expired.xyz".into(),
      metadata_text: None,
    }];

    // Manifest missing `browser.notification_origins` / `browser.notification_profiles`
    // in `local_only_fields` must fail closed by omitting raw origins/profiles.
    let unsafe_manifest = crate::privacy::manifest::PrivacyManifest {
      classifications: HashMap::new(),
      transmit_fields: HashSet::new(),
      local_only_fields: HashSet::new(),
    };
    let issues = evaluate_granted_origins_with_manifest(
      &granted,
      &cfg,
      &HashedDomainMatcher::empty(),
      &unsafe_manifest,
    );
    assert!(!issues.is_empty());
    for issue in &issues {
      assert!(
        issue.local_details.is_empty(),
        "local_details must be omitted fail-closed when manifest lacks local_only: {:?}",
        issue.local_details
      );
      assert!(
        !issue
          .evidence
          .iter()
          .any(|e| e.contains("mcafee-alert-expired.xyz") || e.contains("SecretProfile99")),
        "evidence must never leak origin/profile: {:?}",
        issue.evidence
      );
    }
  }

  #[test]
  fn fix_package_id_mapping_restricts_safari_package_to_safari_on_macos() {
    let cfg = BrowserNotificationConfig::default();
    let mut granted = Vec::new();
    for idx in 0..10 {
      granted.push(GrantedNotificationOrigin {
        browser: BrowserKind::Chrome,
        profile: format!("Profile {idx}"),
        origin: format!("https://verify-human-push-{idx}.top"),
        host: format!("verify-human-push-{idx}.top"),
        metadata_text: None,
      });
    }
    granted.push(GrantedNotificationOrigin {
      browser: BrowserKind::Brave,
      profile: "Default".into(),
      origin: "https://verify-human-brave.top".into(),
      host: "verify-human-brave.top".into(),
      metadata_text: None,
    });
    granted.push(GrantedNotificationOrigin {
      browser: BrowserKind::Safari,
      profile: "Safari".into(),
      origin: "https://verify-human-safari.top".into(),
      host: "verify-human-safari.top".into(),
      metadata_text: None,
    });
    granted.push(GrantedNotificationOrigin {
      browser: BrowserKind::Firefox,
      profile: "default-release".into(),
      origin: "https://verify-human-firefox.top".into(),
      host: "verify-human-firefox.top".into(),
      metadata_text: None,
    });

    let issues = evaluate_granted_origins(&granted, &cfg, &HashedDomainMatcher::empty());
    let chrome_issue = issues
      .iter()
      .find(|i| i.id == "browser-notification-spam-chrome")
      .expect("Chrome/Brave issue expected");
    let safari_issue = issues
      .iter()
      .find(|i| i.id == "browser-notification-spam-safari")
      .expect("Safari issue expected");
    let firefox_issue = issues
      .iter()
      .find(|i| i.id == "browser-notification-spam-firefox")
      .expect("Firefox issue expected");
    let excessive_issue = issues
      .iter()
      .find(|i| i.id == "browser-excessive-notification-origins")
      .expect("excessive tracking issue expected");

    #[cfg(target_os = "macos")]
    {
      assert_eq!(
        safari_issue.fix_package_id.as_deref(),
        Some("com.justfixit.browser.macos-safari-popup.clean")
      );
      assert_eq!(chrome_issue.fix_package_id, None);
      assert_eq!(excessive_issue.fix_package_id, None);
      assert_eq!(
        firefox_issue.fix_package_id.as_deref(),
        Some("com.justfixit.browser.popup-notifications.firefox-cleanup")
      );
    }
    #[cfg(target_os = "windows")]
    {
      assert_eq!(
        chrome_issue.fix_package_id.as_deref(),
        Some("com.justfixit.browser.popup-notifications.chrome-reset")
      );
      assert_eq!(safari_issue.fix_package_id, None);
      assert_eq!(
        excessive_issue.fix_package_id.as_deref(),
        Some("com.justfixit.browser.privacy-traces.windows-clean")
      );
      assert_eq!(
        firefox_issue.fix_package_id.as_deref(),
        Some("com.justfixit.browser.popup-notifications.firefox-cleanup")
      );
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
      assert_eq!(chrome_issue.fix_package_id, None);
      assert_eq!(safari_issue.fix_package_id, None);
      assert_eq!(firefox_issue.fix_package_id, None);
      assert_eq!(excessive_issue.fix_package_id, None);
    }
  }

  #[test]
  fn tokenization_prevents_substring_false_positives_on_legitimate_domains() {
    let cfg = BrowserNotificationConfig::default();
    let benign_hosts = [
      "support-portal.example",
      "www.nortonhealthcare.com",
      "usctrojans.com",
      "defenders.org",
      "notifications.example-bank.com",
      "autopush.example.org",
    ];

    for host in benign_hosts {
      let granted = GrantedNotificationOrigin {
        browser: BrowserKind::Chrome,
        profile: "Default".into(),
        origin: format!("https://{host}"),
        host: host.into(),
        metadata_text: None,
      };
      let assessment = assess_origin(&granted, &cfg, &HashedDomainMatcher::empty())
        .expect("non-allowlisted host should still return assessment");
      assert_eq!(
        assessment.score, 0,
        "legitimate host `{host}` must score 0, got {:?}",
        assessment
      );
      assert!(
        !assessment.is_fake_av_scareware,
        "legitimate host `{host}` must not set is_fake_av_scareware"
      );
      assert_eq!(assessment.reasons, Vec::<String>::new());

      let issues = evaluate_granted_origins(&[granted], &cfg, &HashedDomainMatcher::empty());
      assert!(
        issues.is_empty(),
        "legitimate host `{host}` must emit 0 issues, got {issues:?}"
      );
    }
  }

  #[test]
  fn fake_av_compound_vs_single_word_requires_secondary_structural_signal() {
    let cfg = BrowserNotificationConfig::default();

    // Single brand/threat word on clean host with no secondary signal -> NOT flagged.
    for clean_single in [
      "defender.org",
      "antivirus-guide.example",
      "trojan-history.example",
      "norton-fans.example",
    ] {
      let origin = GrantedNotificationOrigin {
        browser: BrowserKind::Chrome,
        profile: "Default".into(),
        origin: format!("https://{clean_single}"),
        host: clean_single.into(),
        metadata_text: None,
      };
      let assessment = assess_origin(&origin, &cfg, &HashedDomainMatcher::empty()).unwrap();
      assert!(
        !assessment.is_fake_av_scareware,
        "`{clean_single}` without secondary signal must not trigger fake-AV"
      );
      assert_eq!(assessment.score, 0);
    }

    // Single brand word WITH secondary structural risk signal (suspicious TLD,
    // numeric lure, urgency token, or lookalike domain) -> flagged as fake-AV.
    for risky_single in [
      "mcafee-support.xyz",
      "norton-88412.example",
      "defender-alert.example",
      "norton.com.verify-login.example",
    ] {
      let origin = GrantedNotificationOrigin {
        browser: BrowserKind::Chrome,
        profile: "Default".into(),
        origin: format!("https://{risky_single}"),
        host: risky_single.into(),
        metadata_text: None,
      };
      let assessment = assess_origin(&origin, &cfg, &HashedDomainMatcher::empty()).unwrap();
      assert!(
        assessment.is_fake_av_scareware,
        "`{risky_single}` with secondary risk signal must trigger fake-AV"
      );
      assert!(assessment.score >= 80);
    }

    // Compound fake-AV phrase triggers even without suspicious TLD.
    let compound = GrantedNotificationOrigin {
      browser: BrowserKind::Chrome,
      profile: "Default".into(),
      origin: "https://virus-alert.example".into(),
      host: "virus-alert.example".into(),
      metadata_text: None,
    };
    let compound_assessment =
      assess_origin(&compound, &cfg, &HashedDomainMatcher::empty()).unwrap();
    assert!(compound_assessment.is_fake_av_scareware);
    assert!(compound_assessment.score >= 80);
  }

  #[test]
  fn generic_single_lure_token_weights_25_and_requires_secondary_signal_to_flag() {
    let cfg = BrowserNotificationConfig::default();

    // Generic single lure token alone (e.g. `weather-alert.example.org`) scores 25 (< 40).
    let benign_alert = GrantedNotificationOrigin {
      browser: BrowserKind::Chrome,
      profile: "Default".into(),
      origin: "https://www.weather-alert.example.org".into(),
      host: "www.weather-alert.example.org".into(),
      metadata_text: None,
    };
    let assessment = assess_origin(&benign_alert, &cfg, &HashedDomainMatcher::empty()).unwrap();
    assert_eq!(assessment.score, 25);
    assert!(assessment.reasons.contains(&"push-spam-generic-lure-token"));
    let issues = evaluate_granted_origins(&[benign_alert], &cfg, &HashedDomainMatcher::empty());
    assert!(
      issues.is_empty(),
      "single generic lure token alone (score 25 < 40) must not emit issue"
    );

    // Paired with suspicious TLD (+20) => 45 >= 40 -> flagged.
    let risky_alert = GrantedNotificationOrigin {
      browser: BrowserKind::Chrome,
      profile: "Default".into(),
      origin: "https://push-alert.click".into(),
      host: "push-alert.click".into(),
      metadata_text: None,
    };
    let risky_assessment =
      assess_origin(&risky_alert, &cfg, &HashedDomainMatcher::empty()).unwrap();
    assert_eq!(risky_assessment.score, 45);
    assert!(risky_assessment.score >= cfg.suspicious_score_threshold);
  }

  #[test]
  fn burst_requires_risk_scored_origins_or_emits_info_only_at_20_plus_origins() {
    let cfg = BrowserNotificationConfig::default();

    // 1. 5 benign origins (score 0) -> zero spam issue, zero excessive tracking (< 10).
    let five_benign: Vec<GrantedNotificationOrigin> = (0..5)
      .map(|idx| GrantedNotificationOrigin {
        browser: BrowserKind::Chrome,
        profile: "Default".into(),
        origin: format!("https://social-app-{idx}.example"),
        host: format!("social-app-{idx}.example"),
        metadata_text: None,
      })
      .collect();
    assert!(
      evaluate_granted_origins(&five_benign, &cfg, &HashedDomainMatcher::empty()).is_empty(),
      "5 unscored benign origins must not trigger burst spam"
    );

    // 2. 4 risk-scored origins (score 20) + 1 benign (score 0) -> only 4 >= 20 -> no burst.
    let mut four_scored_one_benign: Vec<GrantedNotificationOrigin> = (0..4)
      .map(|idx| GrantedNotificationOrigin {
        browser: BrowserKind::Chrome,
        profile: "Default".into(),
        origin: format!("https://site-{idx}.top"),
        host: format!("site-{idx}.top"),
        metadata_text: None,
      })
      .collect();
    four_scored_one_benign.push(GrantedNotificationOrigin {
      browser: BrowserKind::Chrome,
      profile: "Default".into(),
      origin: "https://clean-site.example".into(),
      host: "clean-site.example".into(),
      metadata_text: None,
    });
    assert!(
      evaluate_granted_origins(&four_scored_one_benign, &cfg, &HashedDomainMatcher::empty())
        .is_empty(),
      "4 risk-scored origins (< 5) must not trigger scored burst"
    );

    // 3. 5 risk-scored origins (each score >= 20, < 40) -> triggers actionable scored burst.
    let five_scored: Vec<GrantedNotificationOrigin> = (0..5)
      .map(|idx| GrantedNotificationOrigin {
        browser: BrowserKind::Chrome,
        profile: "Default".into(),
        origin: format!("https://site-{idx}.top"),
        host: format!("site-{idx}.top"),
        metadata_text: None,
      })
      .collect();
    let scored_issues = evaluate_granted_origins(&five_scored, &cfg, &HashedDomainMatcher::empty());
    let scored_chrome = scored_issues
      .iter()
      .find(|i| i.id == "browser-notification-spam-chrome")
      .expect("5 origins with score >= 20 should trigger scored burst");
    assert_eq!(scored_chrome.severity, 1);
    assert!(
      scored_chrome
        .evidence
        .iter()
        .any(|e| e.contains(INDICATOR_CHROME_NOTIFICATION_SPAM))
    );

    // 4. 20 benign origins (score 0) -> strictly info-only (severity: 2, fix_package_id: None)
    // and no canonical spam indicator trigger string in evidence.
    let twenty_benign: Vec<GrantedNotificationOrigin> = (0..20)
      .map(|idx| GrantedNotificationOrigin {
        browser: BrowserKind::Chrome,
        profile: "Default".into(),
        origin: format!("https://legit-news-{idx}.example"),
        host: format!("legit-news-{idx}.example"),
        metadata_text: None,
      })
      .collect();
    let info_issues = evaluate_granted_origins(&twenty_benign, &cfg, &HashedDomainMatcher::empty());
    let info_chrome = info_issues
      .iter()
      .find(|i| i.id == "browser-notification-spam-chrome")
      .expect("20 benign origins should emit info-only high-volume notice");
    assert_eq!(info_chrome.severity, 2);
    assert_eq!(info_chrome.fix_package_id, None);
    assert!(
      !info_chrome
        .evidence
        .iter()
        .any(|e| e.contains(INDICATOR_CHROME_NOTIFICATION_SPAM)),
      "info-only notice must not emit canonical spam trigger indicator"
    );
  }
}
