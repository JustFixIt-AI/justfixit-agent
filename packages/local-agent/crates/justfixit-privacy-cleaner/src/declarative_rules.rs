//! Cryptographically signed declarative cleaner-rule schema, fail-closed policy
//! validator, dry-run byte-savings previewer, and vault-backed reversible
//! cleanup integration (`ADR-025`).
//!
//! # Architecture & Safety Invariants
//! 1. **3-tier classification (`CleanerCategory`):**
//!    - [`CleanerCategory::AdwarePup`] (Tier 1): High-confidence bundled PUPs,
//!      adware toolbars, and scareware optimizers.
//!    - [`CleanerCategory::OemBloatwareOptIn`] (Tier 2): Optional OEM
//!      preinstalled software. Enforces `opt_in_required == true` fail-closed
//!      and refuses execution unless the caller passes `explicit_opt_in = true`.
//!    - [`CleanerCategory::TempCacheJunk`] (Tier 3): Declarative temp/cache/junk
//!      rules inspired by `CleanerML` / `Winapp2.ini` with mandatory `detect`
//!      guards, exact dry-run byte-savings previews, and reversible quarantine
//!      vault backup.
//! 2. **Mandatory password & credential preservation:** Every rule MUST declare
//!    `preserves_passwords: true`, and every target or detect path is lexically
//!    and at runtime checked against credential, password, keychain, auth-cookie,
//!    bookmark, and crypto-wallet denylists.
//! 3. **Strict path containment & zero symlinks:** Every target path must be a
//!    relative path anchored inside a caller-verified allowlisted root directory
//!    — rejecting `..`, root paths, absolute paths, OS system directories
//!    (`/System`, `/usr`, `C:\Windows\System32`, Defender/WinSxS), and any
//!    symlink or Windows reparse point on ancestor or leaf components via
//!    [`crate::fs_guard`].
//! 4. **Zero raw `UninstallString` execution:** [`SafeUninstallDescriptor`]
//!    accepts ONLY typed MSI ProductCode GUIDs, Windows AppX Package Family
//!    Names, or non-Apple macOS bundle descriptors, strictly refusing shell
//!    metacharacters and arbitrary command strings.
//! 5. **Domain-separated Ed25519 verification:** Rule packs are verified over
//!    `CLEANER_RULE_PACK_SIG_DOMAIN || payload_bytes` using
//!    `ed25519_dalek::VerifyingKey::verify_strict` before JSON deserialization.

use crate::fs_guard::{
  PathGuardError, is_symlink_or_reparse, verify_contained_no_symlinks,
  verify_no_symlinks_on_existing_ancestors,
};
use crate::types::ArtifactCategory;
use crate::vault::{QuarantineVault, VaultError};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use globset::{GlobBuilder, GlobMatcher};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
#[cfg(unix)]
use std::fs::OpenOptions;
use std::path::{Component, Path, PathBuf};

/// Domain-separation prefix for Ed25519 cleaner rule-pack signatures.
///
/// Prevents cross-protocol signature replay between JFX packages, catalog
/// manifests, signature packs, and declarative cleaner rule packs.
pub const CLEANER_RULE_PACK_SIG_DOMAIN: &[u8] = b"justfixit-cleaner-rules-v1\n";

/// Supported schema version for [`CleanerRulePack`].
pub const CLEANER_RULE_SCHEMA_VERSION: u32 = 1;

/// Maximum accepted raw JSON payload size for a signed rule pack (4 MiB).
pub const MAX_RULE_PACK_BYTES: usize = 4 * 1024 * 1024;

/// Maximum number of rules permitted inside a single [`CleanerRulePack`].
pub const MAX_RULES_PER_PACK: usize = 512;

/// Maximum number of filesystem path targets permitted in a single rule.
pub const MAX_TARGETS_PER_RULE: usize = 64;

/// Maximum directory entries inspected during a single rule preview/execution
/// so huge cache trees never stall the local agent.
pub const MAX_PREVIEW_ENTRIES_PER_RULE: usize = 20_000;

/// Maximum subdirectory traversal depth for recursive targets.
pub const MAX_PREVIEW_DEPTH: usize = 16;

/// Maximum allowed length of a rule identifier.
const MAX_RULE_ID_LEN: usize = 128;

/// Maximum allowed length of a single relative path expression.
const MAX_PATH_LEN: usize = 512;

/// Maximum allowed length of a read-only registry detection key.
const MAX_REGISTRY_KEY_LEN: usize = 256;

/// Forbidden OS/system directory prefixes (ASCII lowercase, forward-slash normalized).
const FORBIDDEN_SYSTEM_PATH_PREFIXES: &[&str] = &[
  "/system",
  "/usr",
  "/bin",
  "/sbin",
  "/etc",
  "/boot",
  "/dev",
  "/proc",
  "/sys",
  "/lib",
  "/lib64",
  "/private/etc",
  "/private/var/db",
  "/library/system",
  "/applications/utilities",
  "c:/windows/system32",
  "c:/windows/syswow64",
  "c:/windows/winsxs",
  "c:/windows/boot",
  "c:/windows/servicing",
  "c:/programdata/microsoft/windows defender",
  "c:/program files/windows defender",
];

/// Forbidden OS/system path fragments rejected even inside relative paths.
const FORBIDDEN_SYSTEM_PATH_FRAGMENTS: &[&str] = &[
  "windows/system32",
  "windows/syswow64",
  "windows/winsxs",
  "windows defender",
  "system volume information",
  "$recycle.bin",
];

/// Forbidden credential, password, keychain, auth-cookie, bookmark, and secret
/// store tokens rejected in both rule validation and runtime file traversal.
const FORBIDDEN_CREDENTIAL_TOKENS: &[&str] = &[
  "login data",
  "login data for account",
  "web data",
  "local state",
  "logins.json",
  "key3.db",
  "key4.db",
  "cert9.db",
  "signons.sqlite",
  "cookies",
  "cookies.sqlite",
  "cookies.binarycookies",
  "cookies-journal",
  "keychain",
  "keychains",
  "login.keychain",
  "login.keychain-db",
  "password",
  "passwords",
  "credential",
  "credentials",
  "microsoft/protect",
  "microsoft/vault",
  "microsoft/crypto",
  ".ssh",
  ".gnupg",
  ".aws",
  ".kube",
  ".netrc",
  ".git-credentials",
  "bookmarks",
  "bookmarks.bak",
  "places.sqlite",
  "wallet.dat",
  "1password",
  "bitwarden",
  "keepass",
  ".kdbx",
  "lastpass",
  "dashlane",
  "auth_token",
  "session_token",
  "local storage",
  "indexeddb",
  "session storage",
  "local extension settings",
  "logins-backup.json",
];

/// Personal user-data, cloud-sync, mail, and repository directory segments
/// strictly forbidden in both static rule validation and runtime traversal.
const FORBIDDEN_USER_DATA_SEGMENTS: &[&str] = &[
  "documents",
  "my documents",
  "desktop",
  "pictures",
  "my pictures",
  "photos",
  "photos library.photoslibrary",
  "movies",
  "videos",
  "my videos",
  "music",
  "my music",
  "downloads",
  "onedrive",
  "dropbox",
  "google drive",
  "icloud drive",
  "mobile documents",
  "clouddocs",
  "saved games",
  "favorites",
  "contacts",
  ".git",
  ".justfixit",
  ".config",
];

/// Personal user-data multi-segment subpaths strictly forbidden in both static
/// rule validation and runtime traversal.
const FORBIDDEN_USER_DATA_SUBPATHS: &[&str] = &[
  "library/mail",
  "library/messages",
  "library/calendars",
  "library/contacts",
  "library/notes",
  "library/application support/mobilesync",
  "appdata/roaming/microsoft/outlook",
  ".local/share/keyrings",
];

/// Shell metacharacters strictly forbidden inside typed uninstall descriptors
/// and registry key identifiers.
const SHELL_METACHARS: &[char] = &[
  ';', '&', '|', '`', '$', '(', ')', '<', '>', '\'', '"', '\n', '\r', '\0',
];

const fn default_true() -> bool {
  true
}

/// Fail-closed validation, verification, and execution errors for declarative
/// cleaner rules.
#[derive(Debug, thiserror::Error)]
pub enum RuleValidationError {
  #[error(
    "unsupported cleaner rule pack schema_version {0} (expected {CLEANER_RULE_SCHEMA_VERSION})"
  )]
  UnsupportedSchemaVersion(u32),
  #[error("rule pack payload is empty or exceeds {MAX_RULE_PACK_BYTES} bytes")]
  PayloadSizeOutOfBounds,
  #[error("invalid identifier '{0}'")]
  InvalidIdentifier(String),
  #[error("rule pack sequence must be >= 1")]
  InvalidSequence,
  #[error("rule pack must declare a non-empty license")]
  MissingLicense,
  #[error("rule pack must contain between 1 and {MAX_RULES_PER_PACK} rules")]
  InvalidRuleCount,
  #[error("duplicate rule id '{0}' in rule pack")]
  DuplicateRuleId(String),
  #[error("rule '{0}' must preserve passwords (preserves_passwords must be true)")]
  PasswordPreservationDisabled(String),
  #[error("rule '{0}' is OEM bloatware and must enforce opt_in_required = true")]
  OemOptInRequired(String),
  #[error("rule '{0}' must enable reversible_vault_backup for filesystem cleanup targets")]
  ReversibleVaultBackupRequired(String),
  #[error("rule '{0}' must define at least one target or safe uninstall descriptor")]
  EmptyRuleAction(String),
  #[error("rule '{0}' exceeds maximum of {MAX_TARGETS_PER_RULE} targets")]
  TooManyTargets(String),
  #[error("rule '{0}' detect guard must specify at least one platform and one detect condition")]
  MissingDetectGuard(String),
  #[error("path traversal ('..') is forbidden in cleaner rule path '{0}'")]
  PathTraversalRejected(String),
  #[error("root or UNC path is forbidden in cleaner rule path '{0}'")]
  RootPathRejected(String),
  #[error("protected OS/system directory is forbidden in cleaner rule path '{0}'")]
  ForbiddenSystemPath(String),
  #[error("credential, password, keychain, bookmark, or auth-cookie path is forbidden: '{0}'")]
  CredentialPathRejected(String),
  #[error("personal user-data directory is forbidden in cleaner rule path '{0}'")]
  UserDataPathRejected(String),
  #[error("invalid cleaner root for {kind:?}: {reason}")]
  InvalidCleanerRoot {
    kind: CleanerRootKind,
    reason: String,
  },
  #[error(
    "absolute path is forbidden in cleaner rule target (use relative path under allowlisted root): '{0}'"
  )]
  AbsolutePathRejected(String),
  #[error("invalid cleaner path or glob '{0}': {1}")]
  InvalidPathOrGlob(String, String),
  #[error("invalid read-only registry detect key '{0}'")]
  InvalidRegistryKey(String),
  #[error("invalid MSI ProductCode GUID '{0}' (expected canonical 8-4-4-4-12 hex GUID)")]
  InvalidMsiGuid(String),
  #[error("invalid AppX PackageFamilyName '{0}'")]
  InvalidAppxPackageFamily(String),
  #[error("invalid macOS bundle descriptor '{0}': {1}")]
  InvalidMacosBundle(String, String),
  #[error("raw UninstallString shell commands are strictly forbidden: '{0}'")]
  RawUninstallStringRejected(String),
  #[error("no trusted Ed25519 public keys configured for cleaner rule verification")]
  NoTrustedKeys,
  #[error("malformed Ed25519 signature or public key hex")]
  MalformedKeyOrSignature,
  #[error("cleaner rule pack Ed25519 signature verification failed")]
  SignatureVerificationFailed,
  #[error("failed to parse or canonicalize cleaner rule pack JSON: {0}")]
  Serde(#[from] serde_json::Error),
  #[error("rule '{0}' requires explicit user opt-in before execution")]
  OptInRequired(String),
  #[error("allowlisted root directory is invalid or a symbolic link")]
  InvalidRoot,
  #[error("refusing to traverse or operate on a symbolic link or reparse point")]
  SymlinkRejected,
  #[error("filesystem guard error: {0}")]
  PathGuard(#[from] PathGuardError),
  #[error("quarantine vault error: {0}")]
  Vault(#[from] VaultError),
  #[error("io error: {0}")]
  Io(#[from] std::io::Error),
}

/// 3-tier classification for PUP, OEM bloatware, and temp/cache junk rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanerCategory {
  /// Tier 1: High-confidence bundled PUPs, adware toolbars, and scareware
  /// optimizers.
  AdwarePup,
  /// Tier 2: Manufacturer-preinstalled software. Strictly opt-in per item;
  /// never auto-removed.
  OemBloatwareOptIn,
  /// Tier 3: Declarative temporary, cache, and privacy junk files with
  /// dry-run byte-savings preview and vault rollback.
  TempCacheJunk,
}

impl CleanerCategory {
  /// Numeric safety tier (`1` = Adware/PUP, `2` = Opt-in OEM bloatware,
  /// `3` = Temp/cache junk).
  pub const fn tier(self) -> u8 {
    match self {
      Self::AdwarePup => 1,
      Self::OemBloatwareOptIn => 2,
      Self::TempCacheJunk => 3,
    }
  }

  /// Return `true` when this category must never be auto-selected and always
  /// requires per-item explicit user opt-in.
  pub const fn requires_explicit_opt_in(self) -> bool {
    matches!(self, Self::OemBloatwareOptIn)
  }

  /// Map this cleaner tier to a [`QuarantineVault`] [`ArtifactCategory`] so
  /// removed files remain auditable and restorable under counts-only reporting.
  pub const fn vault_artifact_category(self) -> ArtifactCategory {
    match self {
      Self::AdwarePup | Self::OemBloatwareOptIn => ArtifactCategory::PupArtifact,
      Self::TempCacheJunk => ArtifactCategory::TempCache,
    }
  }
}

/// Typed allowlisted root directory category for a [`CleanerPathTarget`].
///
/// Prevents rules from being evaluated against broad user containers such as
/// `$HOME`, `%USERPROFILE%`, `~/Library`, `%APPDATA%`, `%LOCALAPPDATA%`, or
/// filesystem roots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanerRootKind {
  /// Per-user cache directory (`~/Library/Caches`, `%LOCALAPPDATA%\Temp`,
  /// `$XDG_CACHE_HOME`, or `~/.cache`).
  UserCacheDir,
  /// Scoped system or per-user temporary directory (user-owned `/tmp/...`,
  /// `C:\Windows\Temp`, or `.../Temp`).
  SystemTempDir,
  /// Known browser cache directory (`Cache`, `Code Cache`, `GPUCache`,
  /// `Service Worker/CacheStorage`, or `cache2`), excluding browser profiles.
  BrowserCacheRoot,
  /// Application crash-dump or diagnostic-report root
  /// (`~/Library/Logs/DiagnosticReports`, `%LOCALAPPDATA%\CrashDumps`, or
  /// `C:\ProgramData\Microsoft\Windows\WER`).
  AppCrashDumpsRoot,
}

/// Supported desktop operating systems for declarative cleaner rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanerPlatform {
  Windows,
  Macos,
  Linux,
}

impl CleanerPlatform {
  /// Compile-time host operating system variant.
  pub const fn current() -> Self {
    #[cfg(target_os = "windows")]
    {
      Self::Windows
    }
    #[cfg(target_os = "macos")]
    {
      Self::Macos
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
      Self::Linux
    }
  }
}

/// Presence guard ensuring a cleaner rule activates only when the target
/// application or artifact is present on the host (`CleanerML` / `Winapp2.ini`
/// `Detect` / `DetectFile` pattern).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CleanerDetectGuard {
  /// Operating systems on which this rule is eligible to run (non-empty).
  pub platforms: Vec<CleanerPlatform>,
  /// Relative paths under the allowlisted root that must exist for this rule
  /// to match (non-symlink check).
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub detect_paths: Vec<String>,
  /// Read-only Windows registry key paths (`HKLM\...` or `HKCU\...`) checked
  /// solely for key existence (never executed).
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub detect_registry_keys: Vec<String>,
  /// macOS bundle identifiers (e.g., `com.vendor.app`) checked in read-only
  /// application or package receipt metadata.
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub detect_bundle_ids: Vec<String>,
}

impl CleanerDetectGuard {
  /// Validate all detect-guard fields fail-closed.
  pub fn validate(&self, rule_id: &str) -> Result<(), RuleValidationError> {
    if self.platforms.is_empty()
      || (self.detect_paths.is_empty()
        && self.detect_registry_keys.is_empty()
        && self.detect_bundle_ids.is_empty())
    {
      return Err(RuleValidationError::MissingDetectGuard(rule_id.to_string()));
    }

    for path in &self.detect_paths {
      validate_cleaner_path(path)?;
    }
    for key in &self.detect_registry_keys {
      validate_registry_detect_key(key)?;
    }
    for bundle_id in &self.detect_bundle_ids {
      validate_macos_bundle_id(bundle_id)?;
    }
    Ok(())
  }
}

/// A single allowlisted relative filesystem cleanup target inside a rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CleanerPathTarget {
  /// Typed allowlisted root directory category that `relative_path` is anchored to.
  pub root_kind: CleanerRootKind,
  /// Relative path under the caller's verified allowlisted root directory.
  pub relative_path: String,
  /// Optional single-segment filename glob filter (e.g. `"*.tmp"`, `"*.log"`).
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub file_glob: Option<String>,
  /// Whether subdirectories under `relative_path` are traversed (bounded by
  /// [`MAX_PREVIEW_DEPTH`] and [`MAX_PREVIEW_ENTRIES_PER_RULE`], zero symlink
  /// following).
  #[serde(default)]
  pub recursive: bool,
}

impl CleanerPathTarget {
  /// Validate path containment, denylist boundaries, and optional filename glob.
  pub fn validate(&self) -> Result<(), RuleValidationError> {
    validate_cleaner_path(&self.relative_path)?;
    if let Some(glob) = &self.file_glob {
      compile_safe_file_glob(glob)?;
    }
    Ok(())
  }
}

/// Strictly typed zero-shell uninstallation descriptor.
///
/// Raw registry `UninstallString` / `QuietUninstallString` shell commands are
/// intentionally unrepresentable in this enum and rejected fail-closed by both
/// `#[serde(deny_unknown_fields)]` and [`SafeUninstallDescriptor::validate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SafeUninstallDescriptor {
  /// Windows Installer (MSI) ProductCode GUID invoked via native MSI APIs
  /// (never shell string concatenation).
  MsiProductCode { product_code: String },
  /// Windows Store / Provisioned AppX PackageFamilyName (`<Name>_<PublisherId>`).
  AppxPackageFamily { package_family_name: String },
  /// macOS third-party application bundle (strictly excluding `com.apple.*`).
  MacosBundle {
    bundle_id: String,
    app_bundle_name: String,
  },
}

impl SafeUninstallDescriptor {
  /// Validate that the descriptor conforms to its strict typed grammar and
  /// contains zero shell metacharacters or protected OS identifiers.
  pub fn validate(&self) -> Result<(), RuleValidationError> {
    match self {
      Self::MsiProductCode { product_code } => {
        validate_msi_product_code(product_code)?;
        Ok(())
      }
      Self::AppxPackageFamily {
        package_family_name,
      } => validate_appx_package_family_name(package_family_name),
      Self::MacosBundle {
        bundle_id,
        app_bundle_name,
      } => {
        validate_macos_bundle_id(bundle_id)?;
        validate_macos_app_bundle_name(app_bundle_name)?;
        Ok(())
      }
    }
  }

  /// Return the canonical braced uppercase MSI GUID (`{XXXXXXXX-...}`) when
  /// this descriptor is [`SafeUninstallDescriptor::MsiProductCode`].
  pub fn canonical_msi_guid(&self) -> Result<Option<String>, RuleValidationError> {
    match self {
      Self::MsiProductCode { product_code } => Ok(Some(validate_msi_product_code(product_code)?)),
      Self::AppxPackageFamily { .. } | Self::MacosBundle { .. } => Ok(None),
    }
  }
}

/// A single declarative cleaner rule inside a signed [`CleanerRulePack`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclarativeCleanerRule {
  /// Stable lowercase rule identifier (e.g. `cleaner.chrome.gpu-cache`).
  pub id: String,
  /// Short user-facing rule title.
  pub name: String,
  /// Concise description of what this rule cleans and why it is safe.
  pub description: String,
  /// Safety tier ([`CleanerCategory`]).
  pub category: CleanerCategory,
  /// Mandatory safety invariant: MUST be `true`. Any rule setting `false`
  /// fails closed in [`DeclarativeCleanerRule::validate`].
  pub preserves_passwords: bool,
  /// Whether per-item user opt-in is required before execution. Mandatory
  /// `true` for [`CleanerCategory::OemBloatwareOptIn`].
  pub opt_in_required: bool,
  /// Whether filesystem removals must be encrypted into [`QuarantineVault`]
  /// prior to unlinking. Defaults to `true` and is required when `targets` is
  /// non-empty.
  #[serde(default = "default_true")]
  pub reversible_vault_backup: bool,
  /// Presence guard (`Detect` / `DetectFile` equivalent).
  pub detect: CleanerDetectGuard,
  /// Allowlisted relative filesystem targets to preview and clean.
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub targets: Vec<CleanerPathTarget>,
  /// Optional typed zero-shell uninstall descriptor.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub uninstall: Option<SafeUninstallDescriptor>,
}

impl DeclarativeCleanerRule {
  /// Validate every security and structural invariant on this rule fail-closed.
  pub fn validate(&self) -> Result<(), RuleValidationError> {
    validate_slug_id(&self.id, MAX_RULE_ID_LEN)?;
    if self.name.trim().is_empty() || self.description.trim().is_empty() {
      return Err(RuleValidationError::InvalidIdentifier(self.id.clone()));
    }
    if !self.preserves_passwords {
      return Err(RuleValidationError::PasswordPreservationDisabled(
        self.id.clone(),
      ));
    }
    if self.category.requires_explicit_opt_in() && !self.opt_in_required {
      return Err(RuleValidationError::OemOptInRequired(self.id.clone()));
    }
    if self.targets.is_empty() && self.uninstall.is_none() {
      return Err(RuleValidationError::EmptyRuleAction(self.id.clone()));
    }
    if self.targets.len() > MAX_TARGETS_PER_RULE {
      return Err(RuleValidationError::TooManyTargets(self.id.clone()));
    }
    if !self.targets.is_empty() && !self.reversible_vault_backup {
      return Err(RuleValidationError::ReversibleVaultBackupRequired(
        self.id.clone(),
      ));
    }

    self.detect.validate(&self.id)?;
    for target in &self.targets {
      target.validate()?;
    }
    if let Some(uninstall) = &self.uninstall {
      uninstall.validate()?;
    }

    Ok(())
  }
}

/// Cryptographically signed container of [`DeclarativeCleanerRule`] entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CleanerRulePack {
  /// Schema version (must equal [`CLEANER_RULE_SCHEMA_VERSION`]).
  pub schema_version: u32,
  /// Pack identifier (e.g. `core-temp-cache-cleaners`).
  pub pack_id: String,
  /// Semantic or calendar version string (e.g. `2026.12.12`).
  pub version: String,
  /// Monotonic anti-rollback sequence number (`>= 1`).
  pub sequence: u64,
  /// SPDX license identifier (e.g. `Apache-2.0`).
  pub license: String,
  /// Validated declarative cleaner rules.
  pub rules: Vec<DeclarativeCleanerRule>,
}

impl CleanerRulePack {
  /// Validate pack metadata and every embedded [`DeclarativeCleanerRule`]
  /// fail-closed.
  pub fn validate(&self) -> Result<(), RuleValidationError> {
    if self.schema_version != CLEANER_RULE_SCHEMA_VERSION {
      return Err(RuleValidationError::UnsupportedSchemaVersion(
        self.schema_version,
      ));
    }
    validate_slug_id(&self.pack_id, 64)?;
    if self.version.trim().is_empty() || self.version.len() > 64 {
      return Err(RuleValidationError::InvalidIdentifier(self.version.clone()));
    }
    if self.sequence == 0 {
      return Err(RuleValidationError::InvalidSequence);
    }
    if self.license.trim().is_empty() {
      return Err(RuleValidationError::MissingLicense);
    }
    if self.rules.is_empty() || self.rules.len() > MAX_RULES_PER_PACK {
      return Err(RuleValidationError::InvalidRuleCount);
    }

    let mut seen_ids = HashSet::with_capacity(self.rules.len());
    for rule in &self.rules {
      rule.validate()?;
      if !seen_ids.insert(rule.id.as_str()) {
        return Err(RuleValidationError::DuplicateRuleId(rule.id.clone()));
      }
    }
    Ok(())
  }
}

/// Counts-only dry-run savings preview for a single [`DeclarativeCleanerRule`].
///
/// Contains zero raw file paths or filenames so previews preserve the crate's
/// counts-not-contents UI privacy contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSavingsPreview {
  pub rule_id: String,
  pub category: CleanerCategory,
  pub detected: bool,
  pub opt_in_required: bool,
  pub matched_files: u64,
  pub estimated_bytes_saved: u64,
  pub symlinks_skipped: u64,
  pub truncated: bool,
}

/// Counts-only result of executing a [`DeclarativeCleanerRule`] with mandatory
/// [`QuarantineVault`] backup prior to unlinking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleCleanupExecution {
  pub rule_id: String,
  pub category: CleanerCategory,
  pub quarantined_files: u64,
  pub reclaimed_bytes: u64,
  pub vault_tokens: Vec<String>,
  pub symlinks_skipped: u64,
}

/// Validate a cleaner rule path string against traversal, root, OS system
/// directory, credential/password-store, and relative-containment invariants.
pub fn validate_cleaner_path(raw: &str) -> Result<(), RuleValidationError> {
  let trimmed = raw.trim();
  if trimmed.is_empty() || trimmed.len() > MAX_PATH_LEN {
    return Err(RuleValidationError::InvalidPathOrGlob(
      raw.to_string(),
      "path must be non-empty and <= 512 bytes".to_string(),
    ));
  }
  if trimmed.chars().any(|c| c.is_control() || c == '\0') {
    return Err(RuleValidationError::InvalidPathOrGlob(
      raw.to_string(),
      "path contains control or NUL characters".to_string(),
    ));
  }
  if trimmed.contains('*') || trimmed.contains('?') {
    return Err(RuleValidationError::InvalidPathOrGlob(
      raw.to_string(),
      "wildcards belong in file_glob, not relative_path".to_string(),
    ));
  }

  let normalized = trimmed.replace('\\', "/");
  let lower = normalized.to_ascii_lowercase();

  // 1. Reject any parent-directory traversal component (`..`) anywhere in path.
  if normalized.split('/').any(|seg| seg == "..") {
    return Err(RuleValidationError::PathTraversalRejected(raw.to_string()));
  }

  // 2. Reject UNC paths and root-only paths (`/`, `\`, `C:`, `C:\`, `C:/`).
  if normalized.starts_with("//") || is_root_only_path(&lower) {
    return Err(RuleValidationError::RootPathRejected(raw.to_string()));
  }

  // 3. Reject protected OS / system directories explicitly before checking
  //    general absolute-path rejection so callers get an exact diagnostic.
  for prefix in FORBIDDEN_SYSTEM_PATH_PREFIXES {
    if lower == *prefix
      || lower
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('/'))
    {
      return Err(RuleValidationError::ForbiddenSystemPath(raw.to_string()));
    }
  }
  for frag in FORBIDDEN_SYSTEM_PATH_FRAGMENTS {
    if lower.contains(frag) {
      return Err(RuleValidationError::ForbiddenSystemPath(raw.to_string()));
    }
  }

  // 4. Reject credential, password, keychain, bookmark, and auth-cookie paths.
  if path_targets_credentials(&lower) {
    return Err(RuleValidationError::CredentialPathRejected(raw.to_string()));
  }

  // 4b. Reject personal user-data, cloud-sync, mail, and repository paths.
  if path_targets_user_data(&lower) {
    return Err(RuleValidationError::UserDataPathRejected(raw.to_string()));
  }

  // 5. Reject any remaining absolute path (`/foo` or `C:/foo`) so every rule
  //    target stays strictly relative to a caller-verified allowlisted root.
  if normalized.starts_with('/') || starts_with_windows_drive_prefix(&lower) {
    return Err(RuleValidationError::AbsolutePathRejected(raw.to_string()));
  }

  // Reject `.` only paths (would target the entire allowlisted root itself).
  if normalized
    .split('/')
    .all(|seg| seg.is_empty() || seg == ".")
  {
    return Err(RuleValidationError::RootPathRejected(raw.to_string()));
  }

  Ok(())
}

/// Validate that `root` is a non-symlink scoped directory matching `root_kind`.
///
/// Rejects filesystem roots, user home directories, `~/Library`, `%APPDATA%`,
/// `%LOCALAPPDATA%`, OS system paths, and personal user-data directories.
/// On Unix, verifies every existing ancestor for symlinks and opens `root` with
/// `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` before canonicalizing.
/// Returns the verified canonical root path on success.
pub fn validate_cleaner_root(
  root: &Path,
  root_kind: CleanerRootKind,
) -> Result<PathBuf, RuleValidationError> {
  let raw_str = root.to_string_lossy();
  let trimmed = raw_str.trim();
  if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c == '\0') {
    return Err(RuleValidationError::InvalidCleanerRoot {
      kind: root_kind,
      reason: "root path is empty or contains control characters".to_string(),
    });
  }
  if root.components().any(|c| matches!(c, Component::ParentDir)) {
    return Err(RuleValidationError::PathTraversalRejected(
      raw_str.to_string(),
    ));
  }
  let raw_norm = normalize_root_for_match(trimmed);
  if !raw_norm.starts_with('/') && !starts_with_windows_drive_prefix(&raw_norm) {
    return Err(RuleValidationError::InvalidCleanerRoot {
      kind: root_kind,
      reason: "root path must be absolute".to_string(),
    });
  }

  validate_root_lexical(&raw_norm, &raw_str, root_kind)?;

  verify_no_symlinks_on_existing_ancestors(root).map_err(|err| match err {
    PathGuardError::SymlinkRejected => RuleValidationError::SymlinkRejected,
    other => RuleValidationError::PathGuard(other),
  })?;

  let meta = fs::symlink_metadata(root).map_err(|_| RuleValidationError::InvalidRoot)?;
  if is_symlink_or_reparse(&meta) {
    return Err(RuleValidationError::SymlinkRejected);
  }
  if !meta.is_dir() {
    return Err(RuleValidationError::InvalidRoot);
  }

  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    let mut opts = OpenOptions::new();
    opts.read(true);
    opts.custom_flags(libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let dir_handle = opts.open(root).map_err(|err| {
      if err.raw_os_error() == Some(libc::ELOOP) {
        RuleValidationError::SymlinkRejected
      } else {
        RuleValidationError::InvalidRoot
      }
    })?;
    let fd_meta = dir_handle
      .metadata()
      .map_err(|_| RuleValidationError::InvalidRoot)?;
    if !fd_meta.is_dir() {
      return Err(RuleValidationError::InvalidRoot);
    }
  }

  let canonical = fs::canonicalize(root)?;
  let canon_str = canonical.to_string_lossy();
  let canon_norm = normalize_root_for_match(&canon_str);
  validate_root_lexical(&canon_norm, &canon_str, root_kind)?;

  if !root_matches_kind(&raw_norm, &canon_norm, root_kind, &meta) {
    return Err(RuleValidationError::InvalidCleanerRoot {
      kind: root_kind,
      reason: "directory does not match the required typed cleaner root scope".to_string(),
    });
  }

  Ok(canonical)
}

/// Validate a Windows Installer ProductCode GUID (`^[0-9A-Fa-f]{8}-...` with
/// optional matching braces `{...}`), strictly refusing shell injection or raw
/// `UninstallString` commands.
///
/// Returns the canonical braced uppercase GUID (`{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`).
pub fn validate_msi_product_code(raw: &str) -> Result<String, RuleValidationError> {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return Err(RuleValidationError::InvalidMsiGuid(raw.to_string()));
  }
  if looks_like_shell_or_uninstall_command(trimmed) {
    return Err(RuleValidationError::RawUninstallStringRejected(
      raw.to_string(),
    ));
  }

  let inner = if let Some(rest) = trimmed.strip_prefix('{') {
    let Some(stripped) = rest.strip_suffix('}') else {
      return Err(RuleValidationError::InvalidMsiGuid(raw.to_string()));
    };
    stripped
  } else if trimmed.ends_with('}') {
    return Err(RuleValidationError::InvalidMsiGuid(raw.to_string()));
  } else {
    trimmed
  };

  if !is_strict_guid_body(inner) {
    return Err(RuleValidationError::InvalidMsiGuid(raw.to_string()));
  }

  Ok(format!("{{{}}}", inner.to_ascii_uppercase()))
}

/// Validate a Windows AppX `PackageFamilyName` (`<Name>_<13-char-PublisherId>`),
/// strictly refusing shell metacharacters and raw command strings.
pub fn validate_appx_package_family_name(raw: &str) -> Result<(), RuleValidationError> {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return Err(RuleValidationError::InvalidAppxPackageFamily(
      raw.to_string(),
    ));
  }
  if looks_like_shell_or_uninstall_command(trimmed) {
    return Err(RuleValidationError::RawUninstallStringRejected(
      raw.to_string(),
    ));
  }

  let Some((name, publisher_id)) = trimmed.rsplit_once('_') else {
    return Err(RuleValidationError::InvalidAppxPackageFamily(
      raw.to_string(),
    ));
  };
  if name.len() < 3
    || name.len() > 50
    || name.starts_with('.')
    || name.ends_with('.')
    || name.contains("..")
    || !name
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
  {
    return Err(RuleValidationError::InvalidAppxPackageFamily(
      raw.to_string(),
    ));
  }
  if publisher_id.len() != 13 || !publisher_id.bytes().all(is_appx_publisher_char) {
    return Err(RuleValidationError::InvalidAppxPackageFamily(
      raw.to_string(),
    ));
  }
  // Reject protected Microsoft / Windows first-party system AppX package families
  // regardless of publisher ID (`8wekyb3d8bbwe`, `cw5n1h2txyewy`, etc.).
  let lower_name = name.to_ascii_lowercase();
  if lower_name.starts_with("microsoft.")
    || lower_name.starts_with("microsoftwindows.")
    || lower_name.starts_with("windows.")
    || publisher_id.eq_ignore_ascii_case("8wekyb3d8bbwe")
    || publisher_id.eq_ignore_ascii_case("cw5n1h2txyewy")
  {
    return Err(RuleValidationError::InvalidAppxPackageFamily(
      raw.to_string(),
    ));
  }
  Ok(())
}

/// Validate a third-party macOS bundle identifier (`com.vendor.app`), rejecting
/// shell metacharacters and Apple OS bundles (`com.apple.*`).
pub fn validate_macos_bundle_id(raw: &str) -> Result<(), RuleValidationError> {
  let trimmed = raw.trim();
  if trimmed.is_empty() || trimmed.len() > 128 {
    return Err(RuleValidationError::InvalidMacosBundle(
      raw.to_string(),
      "bundle_id must be 1..=128 ASCII chars".to_string(),
    ));
  }
  if looks_like_shell_or_uninstall_command(trimmed) {
    return Err(RuleValidationError::RawUninstallStringRejected(
      raw.to_string(),
    ));
  }
  if trimmed.to_ascii_lowercase().starts_with("com.apple.")
    || trimmed.eq_ignore_ascii_case("com.apple")
  {
    return Err(RuleValidationError::InvalidMacosBundle(
      raw.to_string(),
      "Apple OS bundle identifiers are protected".to_string(),
    ));
  }
  let parts: Vec<&str> = trimmed.split('.').collect();
  if parts.len() < 2
    || parts.iter().any(|p| {
      p.is_empty()
        || p.starts_with('-')
        || p.ends_with('-')
        || !p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
  {
    return Err(RuleValidationError::InvalidMacosBundle(
      raw.to_string(),
      "bundle_id must be reverse-DNS with >= 2 labels".to_string(),
    ));
  }
  Ok(())
}

/// Strictly reject raw Windows `UninstallString` / `QuietUninstallString` shell
/// command strings while allowing callers to convert ONLY a bare MSI GUID
/// into a [`SafeUninstallDescriptor::MsiProductCode`].
///
/// Any string containing executables (`msiexec`, `cmd`, `powershell`, `.exe`),
/// paths, flags (`/x`, `/S`, `/quiet`), whitespace, or shell metacharacters is
/// rejected fail-closed with [`RuleValidationError::RawUninstallStringRejected`].
pub fn parse_safe_msi_uninstall_descriptor(
  raw: &str,
) -> Result<SafeUninstallDescriptor, RuleValidationError> {
  let canonical = validate_msi_product_code(raw)?;
  Ok(SafeUninstallDescriptor::MsiProductCode {
    product_code: canonical,
  })
}

/// Serialize a [`CleanerRulePack`] to RFC 8785 canonical JSON (JCS) bytes for
/// deterministic cross-language Ed25519 signing and verification.
pub fn canonical_rule_pack_bytes(pack: &CleanerRulePack) -> Result<Vec<u8>, RuleValidationError> {
  pack.validate()?;
  Ok(serde_jcs::to_vec(pack)?)
}

/// Sign raw rule-pack payload bytes using `CLEANER_RULE_PACK_SIG_DOMAIN || payload_bytes`
/// and return the lowercase hex-encoded 64-byte Ed25519 signature.
pub fn sign_cleaner_rule_pack_payload(signing_key: &SigningKey, payload_bytes: &[u8]) -> String {
  let mut msg = Vec::with_capacity(CLEANER_RULE_PACK_SIG_DOMAIN.len() + payload_bytes.len());
  msg.extend_from_slice(CLEANER_RULE_PACK_SIG_DOMAIN);
  msg.extend_from_slice(payload_bytes);
  hex::encode(signing_key.sign(&msg).to_bytes())
}

/// Verify a detached Ed25519 signature (hex-encoded, 64 bytes) over
/// `CLEANER_RULE_PACK_SIG_DOMAIN || payload_bytes` against `trusted_pubkeys_hex`.
///
/// Uses `VerifyingKey::verify_strict` to reject malleable signatures and fails
/// closed if no trusted keys are configured or payload size is out of bounds.
pub fn verify_cleaner_rule_pack_signature(
  payload_bytes: &[u8],
  signature_hex: &str,
  trusted_pubkeys_hex: &[String],
) -> Result<(), RuleValidationError> {
  if payload_bytes.is_empty() || payload_bytes.len() > MAX_RULE_PACK_BYTES {
    return Err(RuleValidationError::PayloadSizeOutOfBounds);
  }

  let sig_bytes =
    hex::decode(signature_hex.trim()).map_err(|_| RuleValidationError::MalformedKeyOrSignature)?;
  let sig_arr: [u8; 64] = sig_bytes
    .try_into()
    .map_err(|_| RuleValidationError::MalformedKeyOrSignature)?;
  let signature = Signature::from_bytes(&sig_arr);

  let mut verifying_keys = Vec::new();
  for key_hex in trusted_pubkeys_hex {
    let trimmed = key_hex.trim();
    if trimmed.is_empty() {
      continue;
    }
    let key_bytes =
      hex::decode(trimmed).map_err(|_| RuleValidationError::MalformedKeyOrSignature)?;
    let key_arr: [u8; 32] = key_bytes
      .try_into()
      .map_err(|_| RuleValidationError::MalformedKeyOrSignature)?;
    let vk = VerifyingKey::from_bytes(&key_arr)
      .map_err(|_| RuleValidationError::MalformedKeyOrSignature)?;
    verifying_keys.push(vk);
  }
  if verifying_keys.is_empty() {
    return Err(RuleValidationError::NoTrustedKeys);
  }

  let mut msg = Vec::with_capacity(CLEANER_RULE_PACK_SIG_DOMAIN.len() + payload_bytes.len());
  msg.extend_from_slice(CLEANER_RULE_PACK_SIG_DOMAIN);
  msg.extend_from_slice(payload_bytes);

  for vk in &verifying_keys {
    if vk.verify_strict(&msg, &signature).is_ok() {
      return Ok(());
    }
  }
  Err(RuleValidationError::SignatureVerificationFailed)
}

/// Verify Ed25519 signature FIRST, deserialize [`CleanerRulePack`], and enforce
/// every rule invariant fail-closed.
pub fn load_verified_cleaner_rule_pack(
  payload_bytes: &[u8],
  signature_hex: &str,
  trusted_pubkeys_hex: &[String],
) -> Result<CleanerRulePack, RuleValidationError> {
  verify_cleaner_rule_pack_signature(payload_bytes, signature_hex, trusted_pubkeys_hex)?;
  let pack: CleanerRulePack = serde_json::from_slice(payload_bytes)?;
  pack.validate()?;
  Ok(pack)
}

/// Compute a read-only, counts-only byte-savings dry-run preview for `rule`
/// strictly confined under `root`.
///
/// # Security Invariants
/// - Re-validates `rule` fail-closed before touching the filesystem.
/// - Validates `root` via [`validate_cleaner_root`] against every target's
///   [`CleanerRootKind`], rejecting `$HOME`, `%USERPROFILE%`, `/`, `C:\`,
///   `~/Library`, `%APPDATA%`, `%LOCALAPPDATA%`, symlinks, and user-data roots.
/// - Checks every ancestor and leaf under `root` via
///   [`verify_contained_no_symlinks`].
/// - Refuses to follow symbolic links or Windows reparse points (returns
///   [`RuleValidationError::SymlinkRejected`] if a target root itself is a
///   symlink, and counts/skips any symlinked leaf entries encountered inside a
///   directory walk).
/// - Fails closed with [`RuleValidationError::UserDataPathRejected`] if any
///   personal user-data directory is encountered during traversal, and never
///   matches credential/password/keychain/cookie files.
pub fn preview_rule_savings(
  rule: &DeclarativeCleanerRule,
  root: &Path,
) -> Result<RuleSavingsPreview, RuleValidationError> {
  rule.validate()?;
  let canonical_root = validate_rule_roots(rule, root)?;

  if !evaluate_detect_paths_under_root(rule, &canonical_root)? {
    return Ok(RuleSavingsPreview {
      rule_id: rule.id.clone(),
      category: rule.category,
      detected: false,
      opt_in_required: rule.opt_in_required,
      matched_files: 0,
      estimated_bytes_saved: 0,
      symlinks_skipped: 0,
      truncated: false,
    });
  }

  let collected = collect_rule_files(rule, &canonical_root)?;
  let matched_files = u64::try_from(collected.files.len()).unwrap_or(u64::MAX);
  let estimated_bytes_saved = collected
    .files
    .iter()
    .fold(0u64, |acc, (_, size)| acc.saturating_add(*size));

  Ok(RuleSavingsPreview {
    rule_id: rule.id.clone(),
    category: rule.category,
    detected: true,
    opt_in_required: rule.opt_in_required,
    matched_files,
    estimated_bytes_saved,
    symlinks_skipped: collected.symlinks_skipped,
    truncated: collected.truncated,
  })
}

/// Execute a validated [`DeclarativeCleanerRule`] under `root`, encrypting
/// every matched regular file into `vault` BEFORE atomically unlinking it so
/// cleanup is 100% reversible.
///
/// # Security Invariants
/// - Fails closed with [`RuleValidationError::OptInRequired`] when
///   `rule.opt_in_required` or `rule.category.requires_explicit_opt_in()` is
///   true and `explicit_opt_in` is `false`.
/// - Validates `root` via [`validate_cleaner_root`] against every target's
///   [`CleanerRootKind`], rejecting `$HOME`, filesystem roots, and user-data
///   directories.
/// - Rejects symlinks/reparse points, runtime user-data paths, and credential
///   filenames.
/// - Delegates deletion strictly to [`QuarantineVault::quarantine_file_within`]
///   (AES-256-GCM encrypted backup + `O_NOFOLLOW`/`unlinkat`).
pub fn execute_rule_with_vault(
  rule: &DeclarativeCleanerRule,
  root: &Path,
  vault: &QuarantineVault,
  explicit_opt_in: bool,
  snapshot_id: Option<&str>,
  now: DateTime<Utc>,
) -> Result<RuleCleanupExecution, RuleValidationError> {
  rule.validate()?;
  if (rule.opt_in_required || rule.category.requires_explicit_opt_in()) && !explicit_opt_in {
    return Err(RuleValidationError::OptInRequired(rule.id.clone()));
  }
  let canonical_root = validate_rule_roots(rule, root)?;

  if !evaluate_detect_paths_under_root(rule, &canonical_root)? {
    return Ok(RuleCleanupExecution {
      rule_id: rule.id.clone(),
      category: rule.category,
      quarantined_files: 0,
      reclaimed_bytes: 0,
      vault_tokens: Vec::new(),
      symlinks_skipped: 0,
    });
  }

  let collected = collect_rule_files(rule, &canonical_root)?;
  let vault_category = rule.category.vault_artifact_category();
  let mut vault_tokens = Vec::with_capacity(collected.files.len());
  let mut reclaimed_bytes = 0u64;

  for (file_path, size_bytes) in collected.files {
    let token = vault.quarantine_file_within(
      &canonical_root,
      &file_path,
      vault_category,
      snapshot_id.map(str::to_string),
      now,
    )?;
    vault_tokens.push(token);
    reclaimed_bytes = reclaimed_bytes.saturating_add(size_bytes);
  }

  Ok(RuleCleanupExecution {
    rule_id: rule.id.clone(),
    category: rule.category,
    quarantined_files: u64::try_from(vault_tokens.len()).unwrap_or(u64::MAX),
    reclaimed_bytes,
    vault_tokens,
    symlinks_skipped: collected.symlinks_skipped,
  })
}

fn validate_rule_roots(
  rule: &DeclarativeCleanerRule,
  root: &Path,
) -> Result<PathBuf, RuleValidationError> {
  if rule.targets.is_empty() {
    return validate_cleaner_root(root, CleanerRootKind::UserCacheDir);
  }
  let mut canonical: Option<PathBuf> = None;
  for target in &rule.targets {
    let verified = validate_cleaner_root(root, target.root_kind)?;
    if canonical.is_none() {
      canonical = Some(verified);
    }
  }
  canonical.ok_or(RuleValidationError::InvalidRoot)
}

struct CollectedRuleFiles {
  files: Vec<(PathBuf, u64)>,
  symlinks_skipped: u64,
  truncated: bool,
}

fn evaluate_detect_paths_under_root(
  rule: &DeclarativeCleanerRule,
  root: &Path,
) -> Result<bool, RuleValidationError> {
  // Enforce platform applicability fail-closed against the current host OS.
  if !rule.detect.platforms.contains(&CleanerPlatform::current()) {
    return Ok(false);
  }
  // Fail closed when a rule declares only unverifiable registry/bundle guards
  // without any local filesystem path guard that this engine can verify.
  if rule.detect.detect_paths.is_empty() {
    return Ok(false);
  }
  for rel in &rule.detect.detect_paths {
    let candidate = root.join(rel);
    ensure_no_user_data_under_root(root, &candidate)?;
    match verify_contained_no_symlinks(root, &candidate) {
      Ok(()) => {
        if let Ok(meta) = fs::symlink_metadata(&candidate) {
          if is_symlink_or_reparse(&meta) {
            return Err(RuleValidationError::SymlinkRejected);
          }
          return Ok(true);
        }
      }
      Err(PathGuardError::SymlinkRejected) => return Err(RuleValidationError::SymlinkRejected),
      Err(err) => return Err(RuleValidationError::PathGuard(err)),
    }
  }
  Ok(false)
}

fn collect_rule_files(
  rule: &DeclarativeCleanerRule,
  root: &Path,
) -> Result<CollectedRuleFiles, RuleValidationError> {
  let mut out = CollectedRuleFiles {
    files: Vec::new(),
    symlinks_skipped: 0,
    truncated: false,
  };
  let mut seen_paths = HashSet::new();
  let mut visited_entries = 0usize;

  for target in &rule.targets {
    let matcher = target
      .file_glob
      .as_deref()
      .map(compile_safe_file_glob)
      .transpose()?;
    let target_path = root.join(&target.relative_path);
    ensure_no_user_data_under_root(root, &target_path)?;

    match verify_contained_no_symlinks(root, &target_path) {
      Ok(()) => {}
      Err(PathGuardError::SymlinkRejected) => return Err(RuleValidationError::SymlinkRejected),
      Err(err) => return Err(RuleValidationError::PathGuard(err)),
    }

    let meta = match fs::symlink_metadata(&target_path) {
      Ok(m) => m,
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
      Err(e) => return Err(RuleValidationError::Io(e)),
    };
    if is_symlink_or_reparse(&meta) {
      return Err(RuleValidationError::SymlinkRejected);
    }

    if meta.is_file() {
      maybe_record_file(
        root,
        &target_path,
        meta.len(),
        matcher.as_ref(),
        &mut seen_paths,
        &mut out.files,
      )?;
      continue;
    }

    if meta.is_dir() {
      walk_target_dir(
        root,
        &target_path,
        target.recursive,
        0,
        matcher.as_ref(),
        &mut visited_entries,
        &mut seen_paths,
        &mut out,
      )?;
    }
  }

  Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn walk_target_dir(
  root: &Path,
  dir: &Path,
  recursive: bool,
  depth: usize,
  matcher: Option<&GlobMatcher>,
  visited_entries: &mut usize,
  seen_paths: &mut HashSet<PathBuf>,
  out: &mut CollectedRuleFiles,
) -> Result<(), RuleValidationError> {
  ensure_no_user_data_under_root(root, dir)?;
  if depth > MAX_PREVIEW_DEPTH {
    out.truncated = true;
    return Ok(());
  }
  let read_dir = match fs::read_dir(dir) {
    Ok(rd) => rd,
    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return Ok(()),
    Err(e) => return Err(RuleValidationError::Io(e)),
  };

  for entry_res in read_dir {
    if *visited_entries >= MAX_PREVIEW_ENTRIES_PER_RULE {
      out.truncated = true;
      return Ok(());
    }
    *visited_entries += 1;

    let Ok(entry) = entry_res else {
      continue;
    };
    let path = entry.path();
    let Ok(meta) = fs::symlink_metadata(&path) else {
      continue;
    };
    if is_symlink_or_reparse(&meta) {
      out.symlinks_skipped = out.symlinks_skipped.saturating_add(1);
      continue;
    }
    if verify_contained_no_symlinks(root, &path).is_err() {
      out.symlinks_skipped = out.symlinks_skipped.saturating_add(1);
      continue;
    }
    ensure_no_user_data_under_root(root, &path)?;

    if meta.is_file() {
      maybe_record_file(root, &path, meta.len(), matcher, seen_paths, &mut out.files)?;
    } else if meta.is_dir() && recursive {
      // Never recurse into a directory whose name matches a credential store.
      let dir_lower = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
      if path_targets_credentials(&dir_lower) {
        continue;
      }
      walk_target_dir(
        root,
        &path,
        recursive,
        depth + 1,
        matcher,
        visited_entries,
        seen_paths,
        out,
      )?;
    }
  }
  Ok(())
}

fn maybe_record_file(
  root: &Path,
  path: &Path,
  size_bytes: u64,
  matcher: Option<&GlobMatcher>,
  seen_paths: &mut HashSet<PathBuf>,
  files: &mut Vec<(PathBuf, u64)>,
) -> Result<(), RuleValidationError> {
  ensure_no_user_data_under_root(root, path)?;
  let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
    return Ok(());
  };
  let normalized_lower = path
    .to_string_lossy()
    .replace('\\', "/")
    .to_ascii_lowercase();
  if path_targets_credentials(&normalized_lower)
    || path_targets_credentials(&name.to_ascii_lowercase())
  {
    return Ok(());
  }
  if let Some(m) = matcher
    && !m.is_match(name)
  {
    return Ok(());
  }
  if seen_paths.insert(path.to_path_buf()) {
    files.push((path.to_path_buf(), size_bytes));
  }
  Ok(())
}

fn compile_safe_file_glob(glob: &str) -> Result<GlobMatcher, RuleValidationError> {
  let trimmed = glob.trim();
  if trimmed.is_empty()
    || trimmed.len() > 128
    || trimmed.contains('/')
    || trimmed.contains('\\')
    || trimmed.contains("..")
    || trimmed.chars().any(|c| c.is_control() || c == '\0')
  {
    return Err(RuleValidationError::InvalidPathOrGlob(
      glob.to_string(),
      "file_glob must be a single-segment filename pattern".to_string(),
    ));
  }
  if path_targets_credentials(&trimmed.to_ascii_lowercase()) {
    return Err(RuleValidationError::CredentialPathRejected(
      glob.to_string(),
    ));
  }
  GlobBuilder::new(trimmed)
    .literal_separator(true)
    .build()
    .map(|g| g.compile_matcher())
    .map_err(|e| RuleValidationError::InvalidPathOrGlob(glob.to_string(), e.to_string()))
}

fn validate_slug_id(id: &str, max_len: usize) -> Result<(), RuleValidationError> {
  if id.len() < 3 || id.len() > max_len {
    return Err(RuleValidationError::InvalidIdentifier(id.to_string()));
  }
  let bytes = id.as_bytes();
  if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
    return Err(RuleValidationError::InvalidIdentifier(id.to_string()));
  }
  if !bytes
    .iter()
    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
  {
    return Err(RuleValidationError::InvalidIdentifier(id.to_string()));
  }
  Ok(())
}

fn validate_registry_detect_key(key: &str) -> Result<(), RuleValidationError> {
  let trimmed = key.trim();
  if trimmed.is_empty()
    || trimmed.len() > MAX_REGISTRY_KEY_LEN
    || trimmed.chars().any(|c| SHELL_METACHARS.contains(&c))
    || trimmed.contains("..")
  {
    return Err(RuleValidationError::InvalidRegistryKey(key.to_string()));
  }
  let upper = trimmed.to_ascii_uppercase();
  if !(upper.starts_with(r"HKLM\") || upper.starts_with(r"HKCU\")) || trimmed.len() <= 5 {
    return Err(RuleValidationError::InvalidRegistryKey(key.to_string()));
  }
  Ok(())
}

fn validate_macos_app_bundle_name(name: &str) -> Result<(), RuleValidationError> {
  let trimmed = name.trim();
  let has_app_ext = Path::new(trimmed)
    .extension()
    .is_some_and(|ext| ext.eq_ignore_ascii_case("app"));
  if trimmed.is_empty()
    || trimmed.len() > 128
    || !has_app_ext
    || trimmed.contains('/')
    || trimmed.contains('\\')
    || trimmed.contains("..")
    || trimmed.chars().any(|c| SHELL_METACHARS.contains(&c))
  {
    return Err(RuleValidationError::InvalidMacosBundle(
      name.to_string(),
      "app_bundle_name must be a single-segment '<Name>.app' bundle name".to_string(),
    ));
  }
  Ok(())
}

fn is_root_only_path(lower_normalized: &str) -> bool {
  if lower_normalized == "/" || lower_normalized.chars().all(|c| c == '/') {
    return true;
  }
  let bytes = lower_normalized.as_bytes();
  // Match `c:` or `c:/` (with any number of trailing slashes).
  bytes.len() >= 2
    && bytes[0].is_ascii_alphabetic()
    && bytes[1] == b':'
    && bytes[2..].iter().all(|b| *b == b'/')
}

const fn starts_with_windows_drive_prefix(lower_normalized: &str) -> bool {
  let bytes = lower_normalized.as_bytes();
  bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn path_targets_credentials(lower_normalized: &str) -> bool {
  for token in FORBIDDEN_CREDENTIAL_TOKENS {
    if token.contains('/') {
      if lower_normalized.contains(token) {
        return true;
      }
    } else if lower_normalized
      .split('/')
      .any(|seg| seg == *token || seg.contains(token))
    {
      return true;
    }
  }
  false
}

fn path_targets_user_data(lower_normalized: &str) -> bool {
  for seg in lower_normalized.split('/') {
    if seg.is_empty() {
      continue;
    }
    if FORBIDDEN_USER_DATA_SEGMENTS.contains(&seg)
      || seg.starts_with("onedrive - ")
      || seg.ends_with(".photoslibrary")
    {
      return true;
    }
  }
  for subpath in FORBIDDEN_USER_DATA_SUBPATHS {
    if matches_segment_subpath(lower_normalized, subpath) {
      return true;
    }
  }
  false
}

fn matches_segment_subpath(lower_normalized: &str, subpath: &str) -> bool {
  let trimmed = lower_normalized.trim_matches('/');
  trimmed == subpath
    || trimmed.starts_with(&format!("{subpath}/"))
    || trimmed.ends_with(&format!("/{subpath}"))
    || trimmed.contains(&format!("/{subpath}/"))
}

fn ensure_no_user_data_under_root(root: &Path, path: &Path) -> Result<(), RuleValidationError> {
  let rel = if let Ok(r) = path.strip_prefix(root) {
    r
  } else if let Ok(canon_root) = fs::canonicalize(root)
    && let Ok(r) = path.strip_prefix(&canon_root)
  {
    r
  } else {
    path
  };
  let rel_lower = rel
    .to_string_lossy()
    .replace('\\', "/")
    .to_ascii_lowercase();
  if path_targets_user_data(&rel_lower) {
    return Err(RuleValidationError::UserDataPathRejected(
      path.display().to_string(),
    ));
  }
  Ok(())
}

fn normalize_root_for_match(raw: &str) -> String {
  let mut norm = raw.trim().replace('\\', "/").to_ascii_lowercase();
  if let Some(stripped) = norm.strip_prefix("//?/") {
    if let Some(unc) = stripped.strip_prefix("unc/") {
      norm = format!("//{unc}");
    } else {
      norm = stripped.to_string();
    }
  }
  while norm.len() > 1 && norm.ends_with('/') {
    let bytes = norm.as_bytes();
    if bytes.len() == 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
      break;
    }
    norm.pop();
  }
  norm
}

fn user_relative_portion(norm_lower: &str) -> &str {
  // Skip `/users/<username>` or `/home/<username>` or `x:/users/<username>`
  // so an OS account name does not collide with user-data folder names.
  let rest = if let Some(after) = norm_lower.strip_prefix("/users/") {
    after
  } else if let Some(after) = norm_lower.strip_prefix("/home/") {
    after
  } else if starts_with_windows_drive_prefix(norm_lower)
    && norm_lower
      .get(2..)
      .is_some_and(|s| s.starts_with("/users/"))
  {
    &norm_lower[9..]
  } else {
    return norm_lower;
  };
  match rest.find('/') {
    Some(idx) => &rest[idx + 1..],
    None => "",
  }
}

fn validate_root_lexical(
  norm_lower: &str,
  raw_display: &str,
  root_kind: CleanerRootKind,
) -> Result<(), RuleValidationError> {
  if norm_lower.starts_with("//") || is_root_only_path(norm_lower) {
    return Err(RuleValidationError::RootPathRejected(
      raw_display.to_string(),
    ));
  }

  for prefix in FORBIDDEN_SYSTEM_PATH_PREFIXES {
    if norm_lower == *prefix
      || norm_lower
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('/'))
    {
      return Err(RuleValidationError::ForbiddenSystemPath(
        raw_display.to_string(),
      ));
    }
  }
  for frag in FORBIDDEN_SYSTEM_PATH_FRAGMENTS {
    if norm_lower.contains(frag) {
      return Err(RuleValidationError::ForbiddenSystemPath(
        raw_display.to_string(),
      ));
    }
  }

  if is_explicit_broad_or_home_root(norm_lower) {
    return Err(RuleValidationError::InvalidCleanerRoot {
      kind: root_kind,
      reason: "broad filesystem, home, library, or appdata directory cannot be a cleaner root"
        .to_string(),
    });
  }

  let rel_portion = user_relative_portion(norm_lower);
  if path_targets_user_data(rel_portion) {
    return Err(RuleValidationError::UserDataPathRejected(
      raw_display.to_string(),
    ));
  }
  if path_targets_credentials(rel_portion) {
    return Err(RuleValidationError::CredentialPathRejected(
      raw_display.to_string(),
    ));
  }

  // Reject user-data directories reported by the OS (`Documents`, `Desktop`,
  // `Downloads`, `Pictures`, `Videos`, `Music`).
  for user_dir in [
    dirs::document_dir(),
    dirs::desktop_dir(),
    dirs::download_dir(),
    dirs::picture_dir(),
    dirs::video_dir(),
    dirs::audio_dir(),
  ]
  .into_iter()
  .flatten()
  {
    let user_norm = normalize_root_for_match(&user_dir.to_string_lossy());
    if norm_lower == user_norm
      || norm_lower
        .strip_prefix(&user_norm)
        .is_some_and(|rest| rest.starts_with('/'))
    {
      return Err(RuleValidationError::UserDataPathRejected(
        raw_display.to_string(),
      ));
    }
  }

  Ok(())
}

fn is_explicit_broad_or_home_root(norm_lower: &str) -> bool {
  const BROAD_LITERALS: &[&str] = &[
    "/users",
    "/home",
    "/private",
    "/private/var",
    "/var",
    "/tmp",
    "/private/tmp",
    "/var/tmp",
    "/private/var/tmp",
    "/private/var/folders",
    "/library",
    "/library/application support",
    "/library/logs",
    "/applications",
    "/volumes",
    "c:/users",
    "c:/programdata",
    "c:/program files",
    "c:/program files (x86)",
    "c:/windows",
  ];
  const BROAD_CONTAINER_SUFFIXES: &[&str] = &[
    "/library",
    "/library/application support",
    "/library/logs",
    "/appdata",
    "/appdata/roaming",
    "/appdata/local",
    "/appdata/locallow",
    "/.local",
    "/.local/share",
  ];
  if BROAD_LITERALS.contains(&norm_lower) {
    return true;
  }

  // Structural `$HOME` / `%USERPROFILE%`: `/users/<user>`, `/home/<user>`, `<drive>:/users/<user>`.
  if let Some(after) = norm_lower
    .strip_prefix("/users/")
    .or_else(|| norm_lower.strip_prefix("/home/"))
    && !after.is_empty()
    && !after.contains('/')
  {
    return true;
  }
  if starts_with_windows_drive_prefix(norm_lower)
    && let Some(after) = norm_lower.get(2..).and_then(|s| s.strip_prefix("/users/"))
    && !after.is_empty()
    && !after.contains('/')
  {
    return true;
  }

  // Broad `~/Library`, `~/Library/Application Support`, `%APPDATA%`, `%LOCALAPPDATA%`, `~/.local(/share)`.
  if BROAD_CONTAINER_SUFFIXES
    .iter()
    .any(|suffix| norm_lower.ends_with(suffix))
  {
    return true;
  }

  // Reject resolved environment/OS broad directories themselves (and canonical equivalents).
  let mut broad_dirs: Vec<PathBuf> = Vec::new();
  for var in [
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "SystemRoot",
    "WINDIR",
  ] {
    if let Some(val) = std::env::var_os(var)
      && !val.is_empty()
    {
      broad_dirs.push(PathBuf::from(val));
    }
  }
  for opt_dir in [
    dirs::home_dir(),
    dirs::config_dir(),
    dirs::data_dir(),
    dirs::data_local_dir(),
  ]
  .into_iter()
  .flatten()
  {
    broad_dirs.push(opt_dir);
  }
  if let Some(home) = dirs::home_dir() {
    broad_dirs.push(home.join("Library"));
    broad_dirs.push(home.join("Library/Application Support"));
    broad_dirs.push(home.join(".local"));
    broad_dirs.push(home.join(".local/share"));
  }

  for dir in broad_dirs {
    let dir_norm = normalize_root_for_match(&dir.to_string_lossy());
    if norm_lower == dir_norm {
      return true;
    }
    if let Ok(canon) = fs::canonicalize(&dir) {
      let canon_norm = normalize_root_for_match(&canon.to_string_lossy());
      if norm_lower == canon_norm {
        return true;
      }
    }
  }

  false
}

fn root_matches_kind(
  raw_lower: &str,
  canon_lower: &str,
  root_kind: CleanerRootKind,
  meta: &fs::Metadata,
) -> bool {
  let leaf = canon_lower.rsplit('/').next().unwrap_or("");
  match root_kind {
    CleanerRootKind::UserCacheDir => {
      if is_crash_dump_marker(leaf) || is_browser_specific_cache_leaf(leaf) {
        return false;
      }
      // Accept `dirs::cache_dir()` only when it is not `%LOCALAPPDATA%` / `$HOME` itself.
      if let Some(cache_dir) = dirs::cache_dir() {
        let cache_norm = normalize_root_for_match(&cache_dir.to_string_lossy());
        let is_broad = is_explicit_broad_or_home_root(&cache_norm);
        if !is_broad
          && (canon_lower == cache_norm
            || canon_lower
              .strip_prefix(&cache_norm)
              .is_some_and(|rest| rest.starts_with('/')))
        {
          return true;
        }
      }
      if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME") {
        let xdg_norm = normalize_root_for_match(&xdg.to_string_lossy());
        if !xdg_norm.is_empty()
          && !is_explicit_broad_or_home_root(&xdg_norm)
          && (canon_lower == xdg_norm
            || canon_lower
              .strip_prefix(&xdg_norm)
              .is_some_and(|rest| rest.starts_with('/')))
        {
          return true;
        }
      }
      has_path_marker(canon_lower, "library/caches")
        || has_path_marker(canon_lower, "appdata/local/temp")
        || has_path_marker(canon_lower, ".cache")
        || has_path_marker(canon_lower, "caches")
        || leaf == "cache"
    }
    CleanerRootKind::SystemTempDir => {
      if is_crash_dump_marker(leaf)
        || is_browser_specific_cache_leaf(leaf)
        || matches!(leaf, "caches" | "cache" | ".cache")
      {
        return false;
      }
      #[cfg(unix)]
      {
        use std::os::unix::fs::MetadataExt;
        let under_shared_tmp = canon_lower.starts_with("/tmp/")
          || canon_lower.starts_with("/private/tmp/")
          || canon_lower.starts_with("/var/tmp/")
          || canon_lower.starts_with("/private/var/tmp/");
        if under_shared_tmp {
          let euid = crate::fs_guard::current_euid();
          if euid != 0 && meta.uid() != euid {
            return false;
          }
        }
      }
      #[cfg(not(unix))]
      let _ = meta;

      canon_lower == "c:/windows/temp"
        || canon_lower.starts_with("c:/windows/temp/")
        || has_path_marker(canon_lower, "appdata/local/temp")
        || canon_lower.starts_with("/tmp/")
        || canon_lower.starts_with("/private/tmp/")
        || canon_lower.starts_with("/var/tmp/")
        || canon_lower.starts_with("/private/var/tmp/")
        || raw_lower.starts_with("/tmp/")
        || (canon_lower.starts_with("/private/var/folders/")
          && (canon_lower.ends_with("/t") || canon_lower.contains("/t/")))
        || has_path_marker(canon_lower, "temp")
        || has_path_marker(canon_lower, "tmp")
    }
    CleanerRootKind::BrowserCacheRoot => {
      if leaf == "default"
        || leaf.starts_with("profile ")
        || leaf == "user data"
        || canon_lower.ends_with("/application support/google/chrome")
        || canon_lower.ends_with("/application support/firefox")
      {
        return false;
      }
      is_browser_specific_cache_leaf(leaf)
        || leaf == "cache"
        || canon_lower.ends_with("/service worker/cachestorage")
        || canon_lower.ends_with("/cache/cache_data")
        || matches_known_browser_cache_dir(canon_lower)
    }
    CleanerRootKind::AppCrashDumpsRoot => {
      is_crash_dump_marker(leaf)
        || has_path_marker(canon_lower, "library/logs/diagnosticreports")
        || has_path_marker(canon_lower, "programdata/microsoft/windows/wer")
        || has_path_marker(canon_lower, "microsoft/windows/wer")
        || canon_lower == "/var/crash"
        || canon_lower.starts_with("/var/crash/")
    }
  }
}

fn has_path_marker(norm_lower: &str, marker: &str) -> bool {
  norm_lower == marker
    || norm_lower.ends_with(&format!("/{marker}"))
    || norm_lower.contains(&format!("/{marker}/"))
}

fn is_crash_dump_marker(leaf: &str) -> bool {
  matches!(
    leaf,
    "diagnosticreports" | "crashdumps" | "crashpad" | "crash reports" | "wer"
  )
}

fn is_browser_specific_cache_leaf(leaf: &str) -> bool {
  matches!(
    leaf,
    "cache_data"
      | "code cache"
      | "gpucache"
      | "shadercache"
      | "grshadercache"
      | "dawncache"
      | "cachestorage"
      | "cache2"
      | "webkitcache"
      | "mediacache"
  )
}

fn matches_known_browser_cache_dir(canon_lower: &str) -> bool {
  const BROWSER_CACHE_TAILS: &[&str] = &[
    "library/caches/google/chrome",
    "library/caches/com.google.chrome",
    "library/caches/firefox",
    "library/caches/mozilla",
    "library/caches/com.apple.safari",
    "library/caches/microsoft edge",
    "library/caches/com.microsoft.edgemac",
    "library/caches/bravesoftware",
    "library/caches/com.brave.browser",
  ];
  BROWSER_CACHE_TAILS
    .iter()
    .any(|tail| has_path_marker(canon_lower, tail))
}

fn looks_like_shell_or_uninstall_command(s: &str) -> bool {
  if s
    .chars()
    .any(|c| SHELL_METACHARS.contains(&c) || c.is_whitespace())
  {
    return true;
  }
  if s.contains('/') || s.contains('\\') {
    return true;
  }
  let lower = s.to_ascii_lowercase();
  let has_exec_ext = Path::new(&lower).extension().is_some_and(|ext| {
    ext.eq_ignore_ascii_case("exe")
      || ext.eq_ignore_ascii_case("bat")
      || ext.eq_ignore_ascii_case("cmd")
      || ext.eq_ignore_ascii_case("ps1")
  });
  has_exec_ext
    || lower.contains("msiexec")
    || lower.contains("powershell")
    || lower.contains("cmd.exe")
}

fn is_strict_guid_body(s: &str) -> bool {
  let bytes = s.as_bytes();
  if bytes.len() != 36 {
    return false;
  }
  for (idx, b) in bytes.iter().enumerate() {
    if matches!(idx, 8 | 13 | 18 | 23) {
      if *b != b'-' {
        return false;
      }
    } else if !b.is_ascii_hexdigit() {
      return false;
    }
  }
  true
}

const fn is_appx_publisher_char(b: u8) -> bool {
  let lower = b.to_ascii_lowercase();
  matches!(
    lower,
    b'0'..=b'9'
      | b'a'..=b'h'
      | b'j'..=b'k'
      | b'm'..=b'n'
      | b'p'..=b't'
      | b'v'..=b'z'
  )
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::vault::VaultKey;
  use rand::rngs::OsRng;

  fn sample_valid_rule() -> DeclarativeCleanerRule {
    DeclarativeCleanerRule {
      id: "cleaner.browser.gpu-cache".to_string(),
      name: "Browser GPU shader cache".to_string(),
      description: "Reclaims stale GPU shader cache files without touching credentials."
        .to_string(),
      category: CleanerCategory::TempCacheJunk,
      preserves_passwords: true,
      opt_in_required: false,
      reversible_vault_backup: true,
      detect: CleanerDetectGuard {
        platforms: vec![
          CleanerPlatform::Windows,
          CleanerPlatform::Macos,
          CleanerPlatform::Linux,
        ],
        detect_paths: vec!["DemoBrowser".to_string()],
        detect_registry_keys: Vec::new(),
        detect_bundle_ids: Vec::new(),
      },
      targets: vec![CleanerPathTarget {
        root_kind: CleanerRootKind::UserCacheDir,
        relative_path: "DemoBrowser/GPUCache".to_string(),
        file_glob: Some("*.bin".to_string()),
        recursive: true,
      }],
      uninstall: None,
    }
  }

  fn sample_valid_pack() -> CleanerRulePack {
    CleanerRulePack {
      schema_version: CLEANER_RULE_SCHEMA_VERSION,
      pack_id: "core-cleaner-rules".to_string(),
      version: "2026.12.12".to_string(),
      sequence: 1,
      license: "Apache-2.0".to_string(),
      rules: vec![sample_valid_rule()],
    }
  }

  #[test]
  fn valid_rule_pack_passes_validation_and_tier_invariants() {
    let pack = sample_valid_pack();
    assert!(pack.validate().is_ok());
    assert_eq!(CleanerCategory::AdwarePup.tier(), 1);
    assert_eq!(CleanerCategory::OemBloatwareOptIn.tier(), 2);
    assert_eq!(CleanerCategory::TempCacheJunk.tier(), 3);
    assert!(CleanerCategory::OemBloatwareOptIn.requires_explicit_opt_in());
    assert!(!CleanerCategory::TempCacheJunk.requires_explicit_opt_in());
  }

  #[test]
  fn rejects_rule_with_preserves_passwords_false() {
    let mut rule = sample_valid_rule();
    rule.preserves_passwords = false;
    assert!(matches!(
      rule.validate(),
      Err(RuleValidationError::PasswordPreservationDisabled(_))
    ));
  }

  #[test]
  fn rejects_oem_bloatware_rule_without_opt_in_required() {
    let mut rule = sample_valid_rule();
    rule.category = CleanerCategory::OemBloatwareOptIn;
    rule.opt_in_required = false;
    assert!(matches!(
      rule.validate(),
      Err(RuleValidationError::OemOptInRequired(_))
    ));
  }

  #[test]
  fn rejects_credential_password_keychain_and_cookie_paths() {
    let forbidden_paths = [
      "Google/Chrome/Default/Login Data",
      "Google/Chrome/Default/Network/Cookies",
      "Firefox/Profiles/abc/key4.db",
      "Firefox/Profiles/abc/logins.json",
      "Library/Keychains/login.keychain-db",
      "Google/Chrome/Local State",
      ".ssh/id_ed25519",
      "Google/Chrome/Default/Bookmarks",
      "Google/Chrome/Default/Local Storage/leveldb",
      "Google/Chrome/Default/IndexedDB/https_example.indexeddb.leveldb",
      "Google/Chrome/Default/Session Storage/000003.log",
      "Google/Chrome/Default/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn",
      "Firefox/Profiles/abc/logins-backup.json",
    ];
    for path in forbidden_paths {
      assert!(
        matches!(
          validate_cleaner_path(path),
          Err(RuleValidationError::CredentialPathRejected(_))
        ),
        "expected credential rejection for {path}"
      );
    }
  }

  #[test]
  fn rejects_path_traversal_root_paths_and_system_directories() {
    assert!(matches!(
      validate_cleaner_path("Caches/../../etc/passwd"),
      Err(RuleValidationError::PathTraversalRejected(_))
    ));
    assert!(matches!(
      validate_cleaner_path(".."),
      Err(RuleValidationError::PathTraversalRejected(_))
    ));
    for root in ["/", "\\", "C:\\", "C:/", "C:", "\\\\server\\share", "."] {
      assert!(
        matches!(
          validate_cleaner_path(root),
          Err(RuleValidationError::RootPathRejected(_))
        ),
        "expected root rejection for {root}"
      );
    }
    for sys_dir in [
      "/System/Library/CoreServices",
      "/usr/local/bin",
      r"C:\Windows\System32\drivers",
      r"C:\Windows\WinSxS",
      r"C:\ProgramData\Microsoft\Windows Defender\Scans",
      "nested/Windows/System32/config",
    ] {
      assert!(
        matches!(
          validate_cleaner_path(sys_dir),
          Err(RuleValidationError::ForbiddenSystemPath(_))
        ),
        "expected system dir rejection for {sys_dir}"
      );
    }
    assert!(matches!(
      validate_cleaner_path("/tmp/other-app"),
      Err(RuleValidationError::AbsolutePathRejected(_))
    ));
  }

  #[test]
  fn typed_uninstall_descriptors_validate_and_refuse_raw_uninstall_strings() {
    // Valid MSI GUID (braced and unbraced)
    let msi_braced = SafeUninstallDescriptor::MsiProductCode {
      product_code: "{1234abcd-5678-90ef-abcd-1234567890ab}".to_string(),
    };
    assert!(msi_braced.validate().is_ok());
    assert_eq!(
      msi_braced.canonical_msi_guid().unwrap().as_deref(),
      Some("{1234ABCD-5678-90EF-ABCD-1234567890AB}")
    );
    let parsed =
      parse_safe_msi_uninstall_descriptor("1234abcd-5678-90ef-abcd-1234567890ab").unwrap();
    assert_eq!(
      parsed,
      SafeUninstallDescriptor::MsiProductCode {
        product_code: "{1234ABCD-5678-90EF-ABCD-1234567890AB}".to_string(),
      }
    );

    // Valid third-party AppX PackageFamilyName
    let appx = SafeUninstallDescriptor::AppxPackageFamily {
      package_family_name: "Vendor.PromoApp_1a2b3c4d5e6f7".to_string(),
    };
    assert!(appx.validate().is_ok());

    // Protected Microsoft first-party AppX package families MUST be rejected
    for protected_appx in [
      "Microsoft.WindowsStore_8wekyb3d8bbwe",
      "Microsoft.WindowsDefender_8wekyb3d8bbwe",
      "Microsoft.Windows.ShellExperienceHost_cw5n1h2txyewy",
      "MicrosoftWindows.Client.CBS_cw5n1h2txyewy",
      "Windows.CBSPreview_cw5n1h2txyewy",
    ] {
      let desc = SafeUninstallDescriptor::AppxPackageFamily {
        package_family_name: protected_appx.to_string(),
      };
      assert!(
        matches!(
          desc.validate(),
          Err(RuleValidationError::InvalidAppxPackageFamily(_))
        ),
        "expected protected Microsoft AppX rejection for {protected_appx}"
      );
    }

    // Valid third-party macOS bundle
    let mac = SafeUninstallDescriptor::MacosBundle {
      bundle_id: "com.example.adware-helper".to_string(),
      app_bundle_name: "AdwareHelper.app".to_string(),
    };
    assert!(mac.validate().is_ok());

    // Apple OS bundle must be rejected
    let apple_bundle = SafeUninstallDescriptor::MacosBundle {
      bundle_id: "com.apple.Safari".to_string(),
      app_bundle_name: "Safari.app".to_string(),
    };
    assert!(matches!(
      apple_bundle.validate(),
      Err(RuleValidationError::InvalidMacosBundle(_, _))
    ));

    // Malformed MSI GUIDs fail closed
    assert!(matches!(
      validate_msi_product_code("{1234-not-a-guid}"),
      Err(RuleValidationError::InvalidMsiGuid(_))
    ));
    assert!(matches!(
      validate_msi_product_code("{1234abcd-5678-90ef-abcd-1234567890ab"),
      Err(RuleValidationError::InvalidMsiGuid(_))
    ));

    // Shell-injection & raw UninstallString payloads MUST be refused
    let shell_payloads = [
      "msiexec.exe /X {1234ABCD-5678-90EF-ABCD-1234567890AB} /qn",
      r#""C:\Program Files\Adware\unins000.exe" /VERYSILENT"#,
      "{1234ABCD-5678-90EF-ABCD-1234567890AB}; calc.exe",
      "{1234ABCD-5678-90EF-ABCD-1234567890AB} && powershell -enc AAAA",
      "cmd.exe /c del /f /q C:\\*",
    ];
    for payload in shell_payloads {
      assert!(
        matches!(
          parse_safe_msi_uninstall_descriptor(payload),
          Err(RuleValidationError::RawUninstallStringRejected(_))
        ),
        "expected raw UninstallString rejection for {payload}"
      );
    }

    // Serde deny_unknown_fields also blocks raw `uninstall_string` JSON fields
    let raw_json = r#"{"kind":"uninstall_string","command":"cmd /c whoami"}"#;
    assert!(serde_json::from_str::<SafeUninstallDescriptor>(raw_json).is_err());
  }

  #[test]
  fn ed25519_signature_verification_enforces_domain_separation_and_tamper_detection() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let wrong_key = SigningKey::generate(&mut OsRng);
    let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let wrong_pubkey_hex = hex::encode(wrong_key.verifying_key().to_bytes());

    let pack = sample_valid_pack();
    let payload = canonical_rule_pack_bytes(&pack).unwrap();
    let sig_hex = sign_cleaner_rule_pack_payload(&signing_key, &payload);

    // Valid signature + trusted key loads and validates cleanly
    let loaded =
      load_verified_cleaner_rule_pack(&payload, &sig_hex, std::slice::from_ref(&pubkey_hex))
        .unwrap();
    assert_eq!(loaded, pack);

    // Wrong trusted key fails closed
    assert!(matches!(
      load_verified_cleaner_rule_pack(&payload, &sig_hex, &[wrong_pubkey_hex]),
      Err(RuleValidationError::SignatureVerificationFailed)
    ));

    // Empty trusted keys fails closed
    assert!(matches!(
      load_verified_cleaner_rule_pack(&payload, &sig_hex, &[]),
      Err(RuleValidationError::NoTrustedKeys)
    ));

    // Raw undomained signature (missing `justfixit-cleaner-rules-v1\n`) fails closed
    let raw_sig_hex = hex::encode(signing_key.sign(&payload).to_bytes());
    assert!(matches!(
      load_verified_cleaner_rule_pack(&payload, &raw_sig_hex, std::slice::from_ref(&pubkey_hex)),
      Err(RuleValidationError::SignatureVerificationFailed)
    ));

    // Cross-domain signature (e.g. `justfixit-sigpack-v1\n`) fails closed
    let mut wrong_domain_msg = b"justfixit-sigpack-v1\n".to_vec();
    wrong_domain_msg.extend_from_slice(&payload);
    let cross_domain_sig = hex::encode(signing_key.sign(&wrong_domain_msg).to_bytes());
    assert!(matches!(
      load_verified_cleaner_rule_pack(
        &payload,
        &cross_domain_sig,
        std::slice::from_ref(&pubkey_hex),
      ),
      Err(RuleValidationError::SignatureVerificationFailed)
    ));

    // Tampered payload fails closed
    let mut tampered = payload;
    tampered.push(b' ');
    assert!(matches!(
      load_verified_cleaner_rule_pack(&tampered, &sig_hex, &[pubkey_hex]),
      Err(RuleValidationError::SignatureVerificationFailed)
    ));
  }

  #[test]
  fn preview_rule_savings_and_vault_backed_execution_roundtrip_and_preserve_credentials() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("Caches");
    let vault_dir = tempfile::tempdir().unwrap();

    let cache_dir = root.join("DemoBrowser/GPUCache");
    fs::create_dir_all(&cache_dir).unwrap();
    let junk_a = cache_dir.join("shader1.bin");
    let junk_b = cache_dir.join("shader2.bin");
    let ignored_txt = cache_dir.join("notes.txt");
    // Defense-in-depth: even if a credential-named file exists in a cache folder,
    // runtime traversal MUST skip it!
    let misplaced_cred = cache_dir.join("Login Data.bin");
    fs::write(&junk_a, vec![0x11u8; 1024]).unwrap();
    fs::write(&junk_b, vec![0x22u8; 2048]).unwrap();
    fs::write(&ignored_txt, b"keep-me").unwrap();
    fs::write(&misplaced_cred, b"secret-passwords").unwrap();

    let rule = sample_valid_rule();
    let preview = preview_rule_savings(&rule, &root).unwrap();
    assert!(preview.detected);
    assert_eq!(preview.matched_files, 2);
    assert_eq!(preview.estimated_bytes_saved, 3072);
    assert_eq!(preview.symlinks_skipped, 0);
    assert!(!preview.truncated);

    // Execute with encrypted QuarantineVault backup and verify reversibility
    let vault =
      QuarantineVault::open(vault_dir.path().to_path_buf(), VaultKey::generate(), 30).unwrap();
    let now = Utc::now();
    let exec = execute_rule_with_vault(&rule, &root, &vault, false, Some("snap-001"), now).unwrap();
    assert_eq!(exec.quarantined_files, 2);
    assert_eq!(exec.reclaimed_bytes, 3072);
    assert_eq!(exec.vault_tokens.len(), 2);
    assert!(!junk_a.exists());
    assert!(!junk_b.exists());
    assert!(ignored_txt.exists());
    assert!(
      misplaced_cred.exists(),
      "credential file must never be removed"
    );

    // Restore every token back from the vault and verify original bytes
    for token in &exec.vault_tokens {
      vault.restore_file_within(&root, token, None).unwrap();
    }
    assert_eq!(fs::read(&junk_a).unwrap(), vec![0x11u8; 1024]);
    assert_eq!(fs::read(&junk_b).unwrap(), vec![0x22u8; 2048]);
  }

  #[test]
  fn oem_opt_in_rule_refuses_execution_without_explicit_opt_in() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("Caches");
    let vault_dir = tempfile::tempdir().unwrap();
    let cache_dir = root.join("DemoBrowser/GPUCache");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::write(cache_dir.join("promo.bin"), b"oem-trial").unwrap();

    let mut rule = sample_valid_rule();
    rule.category = CleanerCategory::OemBloatwareOptIn;
    rule.opt_in_required = true;

    let vault =
      QuarantineVault::open(vault_dir.path().to_path_buf(), VaultKey::generate(), 30).unwrap();
    assert!(matches!(
      execute_rule_with_vault(&rule, &root, &vault, false, None, Utc::now()),
      Err(RuleValidationError::OptInRequired(_))
    ));
    assert!(cache_dir.join("promo.bin").exists());

    // Succeeds only when caller passes explicit_opt_in = true
    let exec = execute_rule_with_vault(&rule, &root, &vault, true, None, Utc::now()).unwrap();
    assert_eq!(exec.quarantined_files, 1);
  }

  #[cfg(unix)]
  #[test]
  fn preview_and_execute_reject_symlinked_targets_and_skip_symlink_leaves() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("Caches");
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("outside-secret.bin");
    fs::write(&secret, b"must-not-touch").unwrap();

    // Case 1: target directory itself is a symlink escaping root -> fail closed
    let detect_dir = root.join("DemoBrowser");
    fs::create_dir_all(&detect_dir).unwrap();
    let link_target = detect_dir.join("GPUCache");
    symlink(outside.path(), &link_target).unwrap();

    let rule = sample_valid_rule();
    assert!(matches!(
      preview_rule_savings(&rule, &root),
      Err(RuleValidationError::SymlinkRejected)
    ));

    // Case 2: real target directory containing a symlinked leaf -> skip symlink,
    // never touch external target
    fs::remove_file(&link_target).unwrap();
    fs::create_dir_all(&link_target).unwrap();
    symlink(&secret, link_target.join("evil.bin")).unwrap();
    fs::write(link_target.join("real.bin"), b"12345").unwrap();

    let preview = preview_rule_savings(&rule, &root).unwrap();
    assert_eq!(preview.matched_files, 1);
    assert_eq!(preview.estimated_bytes_saved, 5);
    assert_eq!(preview.symlinks_skipped, 1);

    let vault_dir = tempfile::tempdir().unwrap();
    let vault =
      QuarantineVault::open(vault_dir.path().to_path_buf(), VaultKey::generate(), 30).unwrap();
    let exec = execute_rule_with_vault(&rule, &root, &vault, false, None, Utc::now()).unwrap();
    assert_eq!(exec.quarantined_files, 1);
    assert_eq!(exec.symlinks_skipped, 1);
    assert!(
      secret.exists(),
      "symlink destination outside root must remain intact"
    );
  }

  #[test]
  fn preview_and_execute_fail_closed_on_mismatched_platform_and_unverifiable_guards() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("Caches");
    let vault_dir = tempfile::tempdir().unwrap();
    let cache_dir = root.join("DemoBrowser/GPUCache");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::write(cache_dir.join("shader.bin"), b"data").unwrap();

    let other_platform = match CleanerPlatform::current() {
      CleanerPlatform::Windows => CleanerPlatform::Linux,
      CleanerPlatform::Macos | CleanerPlatform::Linux => CleanerPlatform::Windows,
    };

    // Case 1: rule targeting a different OS must not detect or clean files
    let mut wrong_os_rule = sample_valid_rule();
    wrong_os_rule.detect.platforms = vec![other_platform];
    let preview = preview_rule_savings(&wrong_os_rule, &root).unwrap();
    assert!(!preview.detected);
    assert_eq!(preview.matched_files, 0);

    let vault =
      QuarantineVault::open(vault_dir.path().to_path_buf(), VaultKey::generate(), 30).unwrap();
    let exec =
      execute_rule_with_vault(&wrong_os_rule, &root, &vault, false, None, Utc::now()).unwrap();
    assert_eq!(exec.quarantined_files, 0);
    assert!(cache_dir.join("shader.bin").exists());

    // Case 2: rule with only unverifiable registry guard (no detect_paths) fails closed
    let mut reg_only_rule = sample_valid_rule();
    reg_only_rule.detect.detect_paths.clear();
    reg_only_rule
      .detect
      .detect_registry_keys
      .push(r"HKCU\Software\DemoBrowser".to_string());
    let reg_preview = preview_rule_savings(&reg_only_rule, &root).unwrap();
    assert!(!reg_preview.detected);
    assert_eq!(reg_preview.matched_files, 0);
  }

  #[test]
  fn declarative_rules_rejects_documents_desktop_pictures_downloads_cloud_sync_and_mail() {
    // 1. Static validation: every single user-data segment/subpath must be rejected
    //    case-insensitively across POSIX and Windows path separators.
    let forbidden_static_paths = [
      "Documents",
      "documents/tax-2026.pdf",
      "My Documents/work",
      "Desktop/notes.txt",
      "Pictures/family.jpg",
      "My Pictures/scan.png",
      "Photos/album",
      "Photos Library.photoslibrary/originals",
      "Movies/clip.mov",
      "Videos/capture.mp4",
      "My Videos/clip.mkv",
      "Music/track.flac",
      "My Music/album",
      "Downloads/installer.dmg",
      "OneDrive/vault.docx",
      "OneDrive - Personal/taxes",
      "Dropbox/shared",
      "Google Drive/sheet.xlsx",
      "iCloud Drive/contracts",
      "Mobile Documents/com~apple~CloudDocs",
      "CloudDocs/file.pages",
      "Library/Mail/V10",
      "Library/Messages/chat.db",
      "Library/Calendars/cal.ics",
      "Library/Contacts/AddressBook.abcddb",
      "Library/Notes/NoteStore.sqlite",
      "Library/Application Support/MobileSync/Backup",
      r"AppData\Roaming\Microsoft\Outlook\archive.pst",
      "Saved Games/save1.dat",
      "Favorites/links.url",
      "Contacts/person.contact",
      ".git/objects/pack",
      ".justfixit/config.toml",
      ".config/secrets.json",
      ".local/share/keyrings/login.keyring",
    ];
    for path in forbidden_static_paths {
      assert!(
        matches!(
          validate_cleaner_path(path),
          Err(RuleValidationError::UserDataPathRejected(_))
        ),
        "expected static UserDataPathRejected for {path}"
      );
      let upper = path.to_ascii_uppercase();
      assert!(
        matches!(
          validate_cleaner_path(&upper),
          Err(RuleValidationError::UserDataPathRejected(_))
        ),
        "expected case-insensitive UserDataPathRejected for {upper}"
      );
    }

    // 2. Runtime traversal (`walk_target_dir` + `preview_rule_savings` +
    //    `execute_rule_with_vault`): if a user-data directory is discovered
    //    inside a clean cache root at runtime, traversal MUST fail closed with
    //    `UserDataPathRejected` and leave every file untouched.
    let tmp = tempfile::tempdir().unwrap();
    let cache_root = tmp.path().join("Caches");
    let vault_dir = tempfile::tempdir().unwrap();
    let vault =
      QuarantineVault::open(vault_dir.path().to_path_buf(), VaultKey::generate(), 30).unwrap();

    let runtime_user_dirs = [
      "Documents",
      "Desktop",
      "Pictures",
      "Downloads",
      "OneDrive",
      "Library/Mail",
      ".git",
      ".local/share/keyrings",
    ];
    for sub in runtime_user_dirs {
      let app_dir = cache_root.join("DemoApp");
      let nested = app_dir.join(sub);
      fs::create_dir_all(&nested).unwrap();
      let personal_file = nested.join("keep.bin");
      fs::write(&personal_file, b"personal-user-data").unwrap();

      let mut seen = HashSet::new();
      let mut visited = 0usize;
      let mut collected = CollectedRuleFiles {
        files: Vec::new(),
        symlinks_skipped: 0,
        truncated: false,
      };
      let walk_res = walk_target_dir(
        &cache_root,
        &app_dir,
        true,
        0,
        None,
        &mut visited,
        &mut seen,
        &mut collected,
      );
      assert!(
        matches!(walk_res, Err(RuleValidationError::UserDataPathRejected(_))),
        "expected runtime walk_target_dir UserDataPathRejected for {sub}, got {walk_res:?}"
      );

      let rule = DeclarativeCleanerRule {
        id: "cleaner.demo.app-cache".to_string(),
        name: "DemoApp cache".to_string(),
        description: "Test runtime user-data protection".to_string(),
        category: CleanerCategory::TempCacheJunk,
        preserves_passwords: true,
        opt_in_required: false,
        reversible_vault_backup: true,
        detect: CleanerDetectGuard {
          platforms: vec![CleanerPlatform::current()],
          detect_paths: vec!["DemoApp".to_string()],
          detect_registry_keys: Vec::new(),
          detect_bundle_ids: Vec::new(),
        },
        targets: vec![CleanerPathTarget {
          root_kind: CleanerRootKind::UserCacheDir,
          relative_path: "DemoApp".to_string(),
          file_glob: Some("*.bin".to_string()),
          recursive: true,
        }],
        uninstall: None,
      };
      assert!(matches!(
        preview_rule_savings(&rule, &cache_root),
        Err(RuleValidationError::UserDataPathRejected(_))
      ));
      assert!(matches!(
        execute_rule_with_vault(&rule, &cache_root, &vault, false, None, Utc::now()),
        Err(RuleValidationError::UserDataPathRejected(_))
      ));
      assert!(personal_file.exists(), "user file {sub} must stay intact");

      fs::remove_dir_all(&app_dir).unwrap();
    }
  }

  #[test]
  fn declarative_rules_rejects_home_and_root_as_cleaner_root() {
    let tmp = tempfile::tempdir().unwrap();
    let rule = sample_valid_rule();

    // Filesystem roots
    for root in [
      Path::new("/"),
      Path::new(r"C:\"),
      Path::new(r"\\server\share"),
    ] {
      for kind in [
        CleanerRootKind::UserCacheDir,
        CleanerRootKind::SystemTempDir,
        CleanerRootKind::BrowserCacheRoot,
        CleanerRootKind::AppCrashDumpsRoot,
      ] {
        assert!(
          validate_cleaner_root(root, kind).is_err(),
          "root {} must be rejected for {:?}",
          root.display(),
          kind
        );
      }
      assert!(preview_rule_savings(&rule, root).is_err());
    }

    // Broad home, /Users, /home, ~/Library, %APPDATA%, %LOCALAPPDATA% paths
    let mut broad_candidates: Vec<PathBuf> = vec![
      PathBuf::from("/Users"),
      PathBuf::from("/home"),
      PathBuf::from("/Users/alice"),
      PathBuf::from("/home/alice"),
      PathBuf::from("/Users/alice/Library"),
      PathBuf::from(r"C:\Users\alice"),
      PathBuf::from(r"C:\Users\alice\AppData"),
      PathBuf::from(r"C:\Users\alice\AppData\Roaming"),
      PathBuf::from(r"C:\Users\alice\AppData\Local"),
      PathBuf::from("/tmp"),
      PathBuf::from("/var/tmp"),
    ];
    if let Some(home) = dirs::home_dir() {
      broad_candidates.push(home.clone());
      broad_candidates.push(home.join("Library"));
    }
    for var in ["HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA"] {
      if let Some(val) = std::env::var_os(var)
        && !val.is_empty()
      {
        broad_candidates.push(PathBuf::from(val));
      }
    }

    for candidate in &broad_candidates {
      for kind in [
        CleanerRootKind::UserCacheDir,
        CleanerRootKind::SystemTempDir,
        CleanerRootKind::BrowserCacheRoot,
        CleanerRootKind::AppCrashDumpsRoot,
      ] {
        assert!(
          validate_cleaner_root(candidate, kind).is_err(),
          "broad path {} must be rejected for {:?}",
          candidate.display(),
          kind
        );
      }
      assert!(
        preview_rule_savings(&rule, candidate).is_err(),
        "preview_rule_savings must reject broad root {}",
        candidate.display()
      );
    }

    // User-data folders passed as cleaner roots MUST fail closed with UserDataPathRejected
    let docs_dir = tmp.path().join("Documents");
    fs::create_dir_all(&docs_dir).unwrap();
    assert!(matches!(
      validate_cleaner_root(&docs_dir, CleanerRootKind::UserCacheDir),
      Err(RuleValidationError::UserDataPathRejected(_))
    ));

    // Untyped bare temp dir must NOT satisfy UserCacheDir / BrowserCacheRoot / AppCrashDumpsRoot
    for kind in [
      CleanerRootKind::UserCacheDir,
      CleanerRootKind::BrowserCacheRoot,
      CleanerRootKind::AppCrashDumpsRoot,
    ] {
      assert!(
        matches!(
          validate_cleaner_root(tmp.path(), kind),
          Err(RuleValidationError::InvalidCleanerRoot { .. })
        ),
        "bare tempdir must not satisfy {kind:?}"
      );
    }

    // Browser profile root (`Default`) must NOT pass as BrowserCacheRoot
    let profile_dir = tmp.path().join("Chrome/Default");
    fs::create_dir_all(&profile_dir).unwrap();
    assert!(matches!(
      validate_cleaner_root(&profile_dir, CleanerRootKind::BrowserCacheRoot),
      Err(RuleValidationError::InvalidCleanerRoot { .. })
    ));

    // Cross-kind mismatch: CrashDumps dir rejected for UserCacheDir and SystemTempDir
    let crash_dir = tmp.path().join("CrashDumps");
    fs::create_dir_all(&crash_dir).unwrap();
    assert!(matches!(
      validate_cleaner_root(&crash_dir, CleanerRootKind::UserCacheDir),
      Err(RuleValidationError::InvalidCleanerRoot { .. })
    ));
    assert!(matches!(
      validate_cleaner_root(&crash_dir, CleanerRootKind::SystemTempDir),
      Err(RuleValidationError::InvalidCleanerRoot { .. })
    ));

    // Symlinked root must fail closed with SymlinkRejected
    #[cfg(unix)]
    {
      use std::os::unix::fs::symlink;
      let real_caches = tmp.path().join("Caches");
      fs::create_dir_all(&real_caches).unwrap();
      let link_caches = tmp.path().join("CachesLink");
      symlink(&real_caches, &link_caches).unwrap();
      assert!(matches!(
        validate_cleaner_root(&link_caches, CleanerRootKind::UserCacheDir),
        Err(RuleValidationError::SymlinkRejected)
      ));
    }

    // Missing root_kind field in JSON fails closed on deserialization
    let missing_root_kind = r#"{"relative_path":"DemoBrowser/GPUCache","recursive":true}"#;
    assert!(serde_json::from_str::<CleanerPathTarget>(missing_root_kind).is_err());
  }

  #[test]
  fn declarative_rules_allows_typed_cache_root_and_restores_via_vault() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tempfile::tempdir().unwrap();
    let vault =
      QuarantineVault::open(vault_dir.path().to_path_buf(), VaultKey::generate(), 30).unwrap();

    // 1. UserCacheDir
    let user_caches = tmp.path().join("Library/Caches");
    let app_cache = user_caches.join("DemoApp/Temp");
    fs::create_dir_all(&app_cache).unwrap();
    let cache_file = app_cache.join("blob.tmp");
    fs::write(&cache_file, b"cached-payload-1").unwrap();
    assert!(validate_cleaner_root(&user_caches, CleanerRootKind::UserCacheDir).is_ok());

    let cache_rule = DeclarativeCleanerRule {
      id: "cleaner.demo.user-cache".to_string(),
      name: "DemoApp user cache".to_string(),
      description: "Cleans DemoApp temporary cache files.".to_string(),
      category: CleanerCategory::TempCacheJunk,
      preserves_passwords: true,
      opt_in_required: false,
      reversible_vault_backup: true,
      detect: CleanerDetectGuard {
        platforms: vec![CleanerPlatform::current()],
        detect_paths: vec!["DemoApp".to_string()],
        detect_registry_keys: Vec::new(),
        detect_bundle_ids: Vec::new(),
      },
      targets: vec![CleanerPathTarget {
        root_kind: CleanerRootKind::UserCacheDir,
        relative_path: "DemoApp/Temp".to_string(),
        file_glob: Some("*.tmp".to_string()),
        recursive: true,
      }],
      uninstall: None,
    };

    let exec_cache =
      execute_rule_with_vault(&cache_rule, &user_caches, &vault, false, None, Utc::now()).unwrap();
    assert_eq!(exec_cache.quarantined_files, 1);
    assert!(!cache_file.exists());

    // 2. BrowserCacheRoot
    let browser_cache = tmp.path().join("Chrome/Default/GPUCache");
    let gpu_sub = browser_cache.join("GrShader");
    fs::create_dir_all(&gpu_sub).unwrap();
    let shader_file = gpu_sub.join("shader.bin");
    fs::write(&shader_file, b"gpu-shader-data").unwrap();
    assert!(validate_cleaner_root(&browser_cache, CleanerRootKind::BrowserCacheRoot).is_ok());

    let browser_rule = DeclarativeCleanerRule {
      id: "cleaner.chrome.gpu".to_string(),
      name: "Chrome GPU cache".to_string(),
      description: "Cleans GPU shader cache.".to_string(),
      category: CleanerCategory::TempCacheJunk,
      preserves_passwords: true,
      opt_in_required: false,
      reversible_vault_backup: true,
      detect: CleanerDetectGuard {
        platforms: vec![CleanerPlatform::current()],
        detect_paths: vec!["GrShader".to_string()],
        detect_registry_keys: Vec::new(),
        detect_bundle_ids: Vec::new(),
      },
      targets: vec![CleanerPathTarget {
        root_kind: CleanerRootKind::BrowserCacheRoot,
        relative_path: "GrShader".to_string(),
        file_glob: Some("*.bin".to_string()),
        recursive: true,
      }],
      uninstall: None,
    };
    let exec_browser = execute_rule_with_vault(
      &browser_rule,
      &browser_cache,
      &vault,
      false,
      None,
      Utc::now(),
    )
    .unwrap();
    assert_eq!(exec_browser.quarantined_files, 1);
    assert!(!shader_file.exists());

    // 3. SystemTempDir & AppCrashDumpsRoot validation
    let sys_temp = tmp.path().join("Temp");
    fs::create_dir_all(&sys_temp).unwrap();
    assert!(validate_cleaner_root(&sys_temp, CleanerRootKind::SystemTempDir).is_ok());

    let crash_dumps = tmp.path().join("Library/Logs/DiagnosticReports");
    fs::create_dir_all(&crash_dumps).unwrap();
    assert!(validate_cleaner_root(&crash_dumps, CleanerRootKind::AppCrashDumpsRoot).is_ok());

    // 4. Tier 1 AdwarePup uses ArtifactCategory::PupArtifact, Tier 3 uses TempCache
    let pup_dir = user_caches.join("PupLeftover");
    fs::create_dir_all(&pup_dir).unwrap();
    let pup_file = pup_dir.join("adware.dat");
    fs::write(&pup_file, b"pup-artifact").unwrap();
    let pup_rule = DeclarativeCleanerRule {
      id: "cleaner.pup.leftover".to_string(),
      name: "PUP leftover".to_string(),
      description: "Removes PUP cache remnants.".to_string(),
      category: CleanerCategory::AdwarePup,
      preserves_passwords: true,
      opt_in_required: false,
      reversible_vault_backup: true,
      detect: CleanerDetectGuard {
        platforms: vec![CleanerPlatform::current()],
        detect_paths: vec!["PupLeftover".to_string()],
        detect_registry_keys: Vec::new(),
        detect_bundle_ids: Vec::new(),
      },
      targets: vec![CleanerPathTarget {
        root_kind: CleanerRootKind::UserCacheDir,
        relative_path: "PupLeftover".to_string(),
        file_glob: Some("*.dat".to_string()),
        recursive: false,
      }],
      uninstall: None,
    };
    let exec_pup =
      execute_rule_with_vault(&pup_rule, &user_caches, &vault, false, None, Utc::now()).unwrap();
    assert_eq!(exec_pup.quarantined_files, 1);

    let summary = vault.counts_only_summary().unwrap();
    assert_eq!(
      summary.counts_by_category.get(&ArtifactCategory::TempCache),
      Some(&2)
    );
    assert_eq!(
      summary
        .counts_by_category
        .get(&ArtifactCategory::PupArtifact),
      Some(&1)
    );

    // Restore all items via QuarantineVault and verify original payloads
    for tok in &exec_cache.vault_tokens {
      vault.restore_file_within(&user_caches, tok, None).unwrap();
    }
    for tok in &exec_browser.vault_tokens {
      vault
        .restore_file_within(&browser_cache, tok, None)
        .unwrap();
    }
    for tok in &exec_pup.vault_tokens {
      vault.restore_file_within(&user_caches, tok, None).unwrap();
    }
    assert_eq!(fs::read(&cache_file).unwrap(), b"cached-payload-1");
    assert_eq!(fs::read(&shader_file).unwrap(), b"gpu-shader-data");
    assert_eq!(fs::read(&pup_file).unwrap(), b"pup-artifact");
  }
}
