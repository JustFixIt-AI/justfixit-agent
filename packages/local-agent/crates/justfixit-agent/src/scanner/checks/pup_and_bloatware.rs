//! Three-tier PUP, OEM bloatware, and temp/cache junk scanner (`ADR-025`).
//!
//! Performs strictly read-only, zero-shell detection across Windows, macOS, and
//! Linux without ever executing `UninstallString` or invoking shell subprocesses:
//!
//! - **Tier 1 (`Adware/PUP`):** Detects known bundled adware, browser toolbars,
//!   scareware PC optimizers, and leftover remnants via read-only installed-app
//!   registry/bundle/receipt metadata inspection. Emits
//!   `pup:adware_bundle_detected`.
//! - **Tier 2 (`OEM Preinstalled Bloatware — Opt-In`):** Surfaces optional OEM
//!   trialware and promotional packages strictly as `opt-in` informational
//!   findings (`fix_package_id: None`, never auto-removed) while excluding
//!   hardware-control OEM utilities (power, thermal, audio, driver suites).
//! - **Tier 3 (`Temp/Cache Junk`):** Measures bounded temporary/cache bloat,
//!   Windows Storage Sense state alongside low disk free space, macOS browser
//!   privacy cache bloat, runaway `SearchIndexer.exe` CPU usage, and stale
//!   already-installed CCleaner versions (preferring native
//!   `justfixit-privacy-cleaner` or open-source BleachBit; never auto-installing
//!   bundled optimizers). Emits `disk:windows_temp_bloat_high`,
//!   `cleaner:multi_app_junk_detected`, `partner:ccleaner_outdated`,
//!   `macos:privacy_cache_bloat`, `proc:SearchIndexer.exe:cpu_high`, and
//!   `disk:low_free_space_storage_sense_off`.

use crate::scanner::Issue;
use crate::scanner::checks::CheckOutcome;
use std::fs;
use std::path::Path;

/// Canonical signature-pack indicator emitted for Tier 1 bundled adware / PUPs.
pub const INDICATOR_PUP_ADWARE_BUNDLE: &str = "pup:adware_bundle_detected";
/// Canonical signature-pack indicator emitted when Windows temp/crash/DO caches exceed 5 GiB.
pub const INDICATOR_WINDOWS_TEMP_BLOAT: &str = "disk:windows_temp_bloat_high";
/// Canonical signature-pack indicator emitted for multi-application cache/temp junk.
pub const INDICATOR_MULTI_APP_JUNK: &str = "cleaner:multi_app_junk_detected";
/// Canonical signature-pack indicator emitted when an outdated CCleaner install is present.
pub const INDICATOR_CCLEANER_OUTDATED: &str = "partner:ccleaner_outdated";
/// Canonical signature-pack indicator emitted when macOS browser/privacy caches bloat.
pub const INDICATOR_MACOS_PRIVACY_CACHE_BLOAT: &str = "macos:privacy_cache_bloat";
/// Canonical signature-pack indicator emitted when `SearchIndexer.exe` exceeds CPU floor.
pub const INDICATOR_SEARCH_INDEXER_CPU_HIGH: &str = "proc:SearchIndexer.exe:cpu_high";
/// Canonical signature-pack indicator emitted when Windows free space is low and Storage Sense is off.
pub const INDICATOR_LOW_SPACE_STORAGE_SENSE_OFF: &str = "disk:low_free_space_storage_sense_off";

/// Threshold (5 GiB) for Windows temp, crash-dump, and Delivery Optimization bloat.
pub const WINDOWS_TEMP_BLOAT_THRESHOLD_BYTES: u64 = 5 * 1024 * 1024 * 1024;
/// Threshold (512 MiB) for Windows multi-application temporary junk cleanup.
pub const MULTI_APP_JUNK_THRESHOLD_BYTES: u64 = 512 * 1024 * 1024;
/// Higher threshold (2 GiB) for macOS/Linux multi-app cache bloat to avoid false
/// positives on normal developer and browser caches.
pub const NON_WINDOWS_MULTI_APP_JUNK_THRESHOLD_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Minimum distinct applications contributing junk before emitting multi-app junk.
pub const MULTI_APP_JUNK_MIN_APPS: usize = 2;
/// Threshold (4 GiB) for macOS browser cache & privacy trace bloat.
pub const MACOS_PRIVACY_CACHE_BLOAT_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Minimum free percentage on the system drive before flagging low-disk Storage Sense.
pub const LOW_DISK_FREE_PCT: f64 = 10.0;
/// CPU percentage threshold for runaway `SearchIndexer.exe` (normalized across logical CPUs).
pub const SEARCH_INDEXER_HIGH_CPU_PCT: f32 = 50.0;
/// Number of `SearchIndexer.exe` CPU samples collected before flagging sustained load.
pub const SEARCH_INDEXER_SAMPLE_COUNT: usize = 3;
/// Delay in milliseconds between `SearchIndexer.exe` CPU samples.
pub const SEARCH_INDEXER_SAMPLE_INTERVAL_MS: u64 = 500;
/// Minimum process uptime in seconds before `SearchIndexer.exe` CPU load is considered sustained.
pub const SEARCH_INDEXER_MIN_RUN_TIME_SECS: u64 = 120;
/// Major version floor below which an existing CCleaner installation is flagged stale.
pub const MIN_CURRENT_CCLEANER_MAJOR: u32 = 6;

/// Hard cap on evidence items emitted per issue.
const MAX_EVIDENCE_ITEMS: usize = 10;
/// Bounded entry count per directory root so large caches never stall a scan.
const MAX_DIR_ENTRIES_PER_ROOT: usize = 10_000;
/// Bounded recursion depth when sizing cache/temp directories.
const MAX_DIR_DEPTH: usize = 6;

/// Known Tier 1 adware, browser toolbar, bundler, and scareware optimizer tokens
/// (ASCII lowercase substring matches against installed-app display names / remnants).
const TIER1_ADWARE_PUP_PATTERNS: &[(&str, &str)] = &[
  ("conduit", "Conduit browser hijacker / toolbar"),
  ("babylon toolbar", "Babylon toolbar / adware"),
  ("dealply", "DealPly adware bundle"),
  ("sweetpage", "SweetPage browser hijacker"),
  ("mywebsearch", "MyWebSearch / Mindspark toolbar PUP"),
  ("mindspark", "Mindspark toolbar PUP"),
  ("ask toolbar", "Ask Toolbar bundled PUP"),
  ("searchprotect", "SearchProtect browser hijacker"),
  ("web companion", "Lavasoft Web Companion PUP"),
  ("webcompanion", "Lavasoft Web Companion PUP"),
  ("offercore", "OfferCore adware bundler"),
  ("opencandy", "OpenCandy adware bundler"),
  ("installcore", "InstallCore adware bundler"),
  ("driver booster", "Bundled scareware driver updater"),
  ("driverpack", "Bundled driver updater PUP"),
  ("reimage repair", "Scareware PC optimizer PUP"),
  ("restoro", "Scareware PC optimizer PUP"),
  ("advanced mac cleaner", "Advanced Mac Cleaner scareware PUP"),
  ("mackeeper", "MacKeeper aggressive optimizer PUP"),
  ("vsearch", "VSearch macOS adware"),
  ("genieo", "Genieo macOS adware"),
  ("pirrit", "Pirrit macOS adware"),
  ("onesafe pc cleaner", "Scareware PC cleaner PUP"),
  ("pc speed up", "Scareware PC optimizer PUP"),
];

/// Known Tier 2 optional OEM preinstalled trialware / promotional packages.
/// Strictly labeled `opt-in` and never auto-removed.
const TIER2_OEM_TRIALWARE_PATTERNS: &[(&str, &str)] = &[
  ("mcafee livesafe", "OEM trial antivirus promo"),
  ("mcafee webadvisor", "OEM bundled browser toolbar promo"),
  ("wildtangent games", "OEM preinstalled game portal"),
  ("king.com.candycrushsaga", "OEM promotional AppX game"),
  ("candy crush", "OEM promotional game"),
  ("bubble witch", "OEM promotional game"),
  ("farm heroes", "OEM promotional game"),
  ("amazon assistant", "OEM promotional shopping stub"),
  ("booking.com", "OEM promotional travel stub"),
  ("tripadvisor", "OEM promotional travel stub"),
  ("cyberlink powerdirector promo", "OEM trial media bundle"),
  ("dropbox promotion", "OEM promotional cloud stub"),
  ("expressvpn promo", "OEM promotional VPN trial"),
  ("norton studio", "OEM promotional security stub"),
];

/// Hardware-essential OEM utilities explicitly excluded from Tier 2 bloatware
/// flagging so battery, fan, firmware, audio, and driver tools are preserved.
const OEM_HARDWARE_ESSENTIAL_ALLOWLIST: &[&str] = &[
  "dell command",
  "dell power manager",
  "lenovo vantage",
  "lenovo system interface",
  "hp support framework",
  "hp hotkey",
  "hp audio",
  "asus system control",
  "intel graphics",
  "amd software",
  "nvidia",
  "realtek",
  "synaptics",
  "bluetooth",
  "chipset",
  "firmware",
  "thunderbolt",
];

/// Host OS tag for pure cross-platform snapshot evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanOs {
  Windows,
  Macos,
  Linux,
}

impl ScanOs {
  /// Compile-time host OS variant.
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

/// Read-only metadata source from which an installed application was observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppInventorySource {
  WindowsUninstallRegistry,
  WindowsAppxPackage,
  MacosApplicationBundle,
  MacosPkgReceipt,
  AppDataRemnant,
  LinuxDesktopEntry,
}

impl AppInventorySource {
  const fn label(self) -> &'static str {
    match self {
      Self::WindowsUninstallRegistry => "win-uninstall-meta",
      Self::WindowsAppxPackage => "win-appx-meta",
      Self::MacosApplicationBundle => "macos-app-bundle",
      Self::MacosPkgReceipt => "macos-pkg-receipt",
      Self::AppDataRemnant => "remnant-dir",
      Self::LinuxDesktopEntry => "linux-desktop-entry",
    }
  }
}

/// Read-only installed-application metadata record (intentionally omits
/// `UninstallString` so untrusted uninstall commands are never stored or run).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledAppMetadata {
  pub display_name: String,
  pub publisher: Option<String>,
  pub version: Option<String>,
  pub source: AppInventorySource,
  pub location_hint: String,
}

/// Point-in-time read-only observations collected by the 3-tier PUP,
/// bloatware, and temp/cache junk scanner.
#[derive(Debug, Clone)]
pub struct PupAndBloatwareSnapshot {
  pub os: ScanOs,
  pub installed_apps: Vec<InstalledAppMetadata>,
  pub adware_remnants: Vec<String>,
  pub windows_temp_bytes: u64,
  pub multi_app_junk_bytes: u64,
  pub multi_app_junk_app_count: usize,
  pub macos_privacy_cache_bytes: u64,
  pub system_drive_free_pct: Option<f64>,
  pub windows_storage_sense_enabled: Option<bool>,
  pub search_indexer_cpu_pct: Option<f32>,
  pub ccleaner_installed_version: Option<String>,
}

impl Default for PupAndBloatwareSnapshot {
  fn default() -> Self {
    Self {
      os: ScanOs::current(),
      installed_apps: Vec::new(),
      adware_remnants: Vec::new(),
      windows_temp_bytes: 0,
      multi_app_junk_bytes: 0,
      multi_app_junk_app_count: 0,
      macos_privacy_cache_bytes: 0,
      system_drive_free_pct: None,
      windows_storage_sense_enabled: None,
      search_indexer_cpu_pct: None,
      ccleaner_installed_version: None,
    }
  }
}

/// Run the live 3-tier PUP, bloatware, and junk check for the current OS.
pub fn outcome() -> CheckOutcome {
  let snapshot = collect_live_snapshot();
  CheckOutcome::ran("pup_and_bloatware", analyze_pup_and_bloatware(&snapshot))
}

/// Convenience wrapper returning only the detected [`Issue`] list.
pub fn check() -> Vec<Issue> {
  outcome().issues
}

/// Pure, deterministic 3-tier analyzer mapping [`PupAndBloatwareSnapshot`]
/// observations into actionable [`Issue`]s carrying canonical signature-pack
/// indicators.
pub fn analyze_pup_and_bloatware(snapshot: &PupAndBloatwareSnapshot) -> Vec<Issue> {
  let mut issues = Vec::new();

  // ── Tier 1: High-Confidence Adware / Bundled PUPs ─────────────────────────
  let mut installed_tier1_hits = Vec::new();
  for app in &snapshot.installed_apps {
    if let Some(reason) = match_tier1_adware(&app.display_name) {
      installed_tier1_hits.push(format!(
        "{} [{}] ({reason})",
        app.display_name,
        app.source.label()
      ));
    }
  }
  let mut remnant_tier1_hits = Vec::new();
  for remnant in &snapshot.adware_remnants {
    if !remnant.trim().is_empty() {
      remnant_tier1_hits.push(remnant.clone());
    }
  }
  if !installed_tier1_hits.is_empty() || !remnant_tier1_hits.is_empty() {
    let has_corroborating_app = !installed_tier1_hits.is_empty();
    let total_hits = installed_tier1_hits.len() + remnant_tier1_hits.len();
    let mut evidence = vec![
      INDICATOR_PUP_ADWARE_BUNDLE.to_string(),
      "tier:1-adware-pup".to_string(),
    ];
    evidence.extend(
      installed_tier1_hits
        .into_iter()
        .chain(remnant_tier1_hits)
        .take(MAX_EVIDENCE_ITEMS),
    );
    issues.push(Issue {
      id: "pup-tier1-adware-bundle".into(),
      title: "Bundled adware or potentially unwanted program (PUP) detected".into(),
      description: format!(
        "Detected {total_hits} high-confidence adware, toolbar, or scareware optimizer indicator(s) via read-only application metadata. Use verified malware/PUP remediation rather than executing untrusted uninstall scripts."
      ),
      // Bare remnant folders without corroborating installed-app metadata are
      // warning severity (1); active installed PUPs are critical (0).
      severity: u8::from(!has_corroborating_app),
      category: "pup".into(),
      fix_package_id: (snapshot.os == ScanOs::Windows)
        .then(|| "com.justfixit.partner.adwcleaner.install".into()),
      evidence,
      local_details: Vec::new(),
    });
  }

  // ── Tier 2: OEM Preinstalled Bloatware (Strictly Opt-In / Informational) ──
  let mut tier2_hits = Vec::new();
  for app in &snapshot.installed_apps {
    if is_hardware_essential_oem(&app.display_name) {
      continue;
    }
    if let Some(reason) = match_tier2_oem_trialware(&app.display_name) {
      tier2_hits.push(format!(
        "{} [{}] ({reason}, opt-in only)",
        app.display_name,
        app.source.label()
      ));
    }
  }
  if !tier2_hits.is_empty() {
    let mut evidence = vec![
      "tier:2-oem-bloatware-opt-in".to_string(),
      "policy:opt_in_only_never_auto_remove".to_string(),
    ];
    evidence.extend(tier2_hits.iter().take(MAX_EVIDENCE_ITEMS).cloned());
    issues.push(Issue {
      id: "bloatware-tier2-oem-opt-in".into(),
      title: "Optional OEM preinstalled trialware detected (opt-in review)".into(),
      description: format!(
        "Identified {} optional OEM promotional or trialware item(s). These are strictly opt-in and never auto-removed; review each item individually before uninstalling.",
        tier2_hits.len()
      ),
      severity: 2,
      category: "bloatware".into(),
      fix_package_id: None,
      evidence,
      local_details: Vec::new(),
    });
  }

  // ── Tier 3: Temp / Cache / Privacy Junk & Performance Signals ─────────────
  if snapshot.os == ScanOs::Windows
    && snapshot.windows_temp_bytes >= WINDOWS_TEMP_BLOAT_THRESHOLD_BYTES
  {
    let temp_gib = bytes_to_gib(snapshot.windows_temp_bytes);
    issues.push(Issue {
      id: "cleaner-windows-temp-bloat".into(),
      title: "Windows temporary and cache files exceed 5 GB".into(),
      description: format!(
        "Windows temporary directories, crash dumps, and Delivery Optimization caches currently occupy {temp_gib:.2} GiB. Reversible temp cleanup can reclaim disk space safely while preserving passwords and user data."
      ),
      severity: 1,
      category: "cleaner".into(),
      fix_package_id: Some("com.justfixit.performance.windows-disk-deep-clean".into()),
      evidence: vec![
        INDICATOR_WINDOWS_TEMP_BLOAT.to_string(),
        "tier:3-temp-cache-junk".to_string(),
        format!("Windows temp/crash/DO cache size: {temp_gib:.2} GiB"),
      ],
      local_details: Vec::new(),
    });
  }

  let multi_app_threshold = if snapshot.os == ScanOs::Windows {
    MULTI_APP_JUNK_THRESHOLD_BYTES
  } else {
    NON_WINDOWS_MULTI_APP_JUNK_THRESHOLD_BYTES
  };
  if snapshot.multi_app_junk_bytes >= multi_app_threshold
    && snapshot.multi_app_junk_app_count >= MULTI_APP_JUNK_MIN_APPS
  {
    let junk_mib = bytes_to_mib(snapshot.multi_app_junk_bytes);
    issues.push(Issue {
      id: "cleaner-multi-app-junk".into(),
      title: "Accumulated multi-application cache and temporary junk detected".into(),
      description: format!(
        "Found {junk_mib:.0} MiB of reclaimable temporary/cache artifacts across {} application cache locations. Native reversible vault cleanup or open-source BleachBit can reclaim this space while preserving passwords and bookmarks.",
        snapshot.multi_app_junk_app_count
      ),
      severity: 2,
      category: "cleaner".into(),
      fix_package_id: (snapshot.os == ScanOs::Windows)
        .then(|| "com.justfixit.partner.bleachbit.install-ready".into()),
      evidence: vec![
        INDICATOR_MULTI_APP_JUNK.to_string(),
        "tier:3-temp-cache-junk".to_string(),
        format!(
          "{junk_mib:.0} MiB across {} app cache directories",
          snapshot.multi_app_junk_app_count
        ),
      ],
      local_details: Vec::new(),
    });
  }

  if snapshot.os == ScanOs::Macos
    && snapshot.macos_privacy_cache_bytes >= MACOS_PRIVACY_CACHE_BLOAT_BYTES
  {
    let cache_gib = bytes_to_gib(snapshot.macos_privacy_cache_bytes);
    issues.push(Issue {
      id: "cleaner-macos-privacy-cache-bloat".into(),
      title: "macOS browser caches and privacy artifacts exceed 4 GB".into(),
      description: format!(
        "Accumulated macOS browser caches and session artifacts currently occupy {cache_gib:.2} GiB. Review browser caches manually if disk space is needed."
      ),
      severity: 2,
      category: "cleaner".into(),
      fix_package_id: None,
      evidence: vec![
        INDICATOR_MACOS_PRIVACY_CACHE_BLOAT.to_string(),
        "tier:3-temp-cache-junk".to_string(),
        format!("macOS browser/privacy cache size: {cache_gib:.2} GiB"),
      ],
      local_details: Vec::new(),
    });
  }

  if snapshot.os == ScanOs::Windows
    && let Some(free_pct) = snapshot.system_drive_free_pct
    && free_pct < LOW_DISK_FREE_PCT
    && snapshot.windows_storage_sense_enabled == Some(false)
  {
    issues.push(Issue {
      id: "cleaner-windows-storage-sense-off".into(),
      title: "Low system drive free space with Windows Storage Sense disabled".into(),
      description: format!(
        "The Windows system drive has only {free_pct:.1}% free space remaining and automatic Windows Storage Sense cleanup is disabled."
      ),
      severity: 1,
      category: "cleaner".into(),
      fix_package_id: Some("com.justfixit.performance.windows-storage-sense.enable".into()),
      evidence: vec![
        INDICATOR_LOW_SPACE_STORAGE_SENSE_OFF.to_string(),
        "tier:3-temp-cache-junk".to_string(),
        format!("System drive free space: {free_pct:.1}%, Storage Sense: disabled"),
      ],
      local_details: Vec::new(),
    });
  }

  if snapshot.os == ScanOs::Windows
    && let Some(cpu_pct) = snapshot.search_indexer_cpu_pct
    && cpu_pct >= SEARCH_INDEXER_HIGH_CPU_PCT
  {
    issues.push(Issue {
      id: "perf-windows-search-indexer-cpu".into(),
      title: "Windows Search Indexer (SearchIndexer.exe) is consuming high CPU".into(),
      description: format!(
        "SearchIndexer.exe is consuming {cpu_pct:.0}% CPU, which degrades desktop responsiveness. Resetting or repairing Windows Search indexing can restore normal CPU usage."
      ),
      severity: 1,
      category: "performance".into(),
      fix_package_id: Some("com.justfixit.performance.windows-high-cpu-search-and-store".into()),
      evidence: vec![
        INDICATOR_SEARCH_INDEXER_CPU_HIGH.to_string(),
        format!("SearchIndexer.exe CPU usage: {cpu_pct:.1}%"),
      ],
      local_details: Vec::new(),
    });
  }

  if let Some(version) = detect_stale_ccleaner_version(snapshot) {
    issues.push(Issue {
      id: "cleaner-ccleaner-stale".into(),
      title: "Outdated CCleaner installation detected".into(),
      description: format!(
        "Detected an outdated CCleaner installation (version {version}). JustFixIt prefers native reversible vault cleanup or open-source BleachBit and never auto-installs third-party bundled optimizers; review or remove stale installations manually."
      ),
      severity: 2,
      category: "cleaner".into(),
      fix_package_id: None,
      evidence: vec![
        INDICATOR_CCLEANER_OUTDATED.to_string(),
        "tier:3-temp-cache-junk".to_string(),
        "policy:prefer_native_or_bleachbit_never_auto_install_ccleaner".to_string(),
        format!("Installed CCleaner version: {version}"),
      ],
      local_details: Vec::new(),
    });
  }

  issues
}

fn contains_ascii_word_boundary(haystack_lower: &str, needle_lower: &str) -> bool {
  if needle_lower.is_empty() || needle_lower.len() > haystack_lower.len() {
    return false;
  }
  let bytes = haystack_lower.as_bytes();
  let mut search_from = 0usize;
  while let Some(rel_idx) = haystack_lower[search_from..].find(needle_lower) {
    let start = search_from + rel_idx;
    let end = start + needle_lower.len();
    let left_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
    let right_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
    if left_ok && right_ok {
      return true;
    }
    search_from = start + 1;
    while search_from < haystack_lower.len() && !haystack_lower.is_char_boundary(search_from) {
      search_from += 1;
    }
  }
  false
}

fn match_tier1_adware(display_name: &str) -> Option<&'static str> {
  let lower = display_name.to_ascii_lowercase();
  TIER1_ADWARE_PUP_PATTERNS
    .iter()
    .find(|(pat, _)| contains_ascii_word_boundary(&lower, pat))
    .map(|(_, desc)| *desc)
}

fn match_tier2_oem_trialware(display_name: &str) -> Option<&'static str> {
  let lower = display_name.to_ascii_lowercase();
  TIER2_OEM_TRIALWARE_PATTERNS
    .iter()
    .find(|(pat, _)| contains_ascii_word_boundary(&lower, pat))
    .map(|(_, desc)| *desc)
}

fn is_hardware_essential_oem(display_name: &str) -> bool {
  let lower = display_name.to_ascii_lowercase();
  OEM_HARDWARE_ESSENTIAL_ALLOWLIST
    .iter()
    .any(|allow| contains_ascii_word_boundary(&lower, allow))
}

fn detect_stale_ccleaner_version(snapshot: &PupAndBloatwareSnapshot) -> Option<String> {
  // Emit `partner:ccleaner_outdated` ONLY on Windows where a real numeric
  // major version was parsed from installed-app metadata (never on missing
  // macOS/Store versions).
  if snapshot.os != ScanOs::Windows {
    return None;
  }

  let installed_ver = snapshot.ccleaner_installed_version.clone().or_else(|| {
    snapshot.installed_apps.iter().find_map(|app| {
      if contains_ascii_word_boundary(&app.display_name.to_ascii_lowercase(), "ccleaner") {
        app.version.clone()
      } else {
        None
      }
    })
  })?;

  if is_stale_ccleaner_version(&installed_ver) {
    Some(installed_ver)
  } else {
    None
  }
}

/// Return `true` ONLY when `version` parses to a numeric major version strictly
/// below [`MIN_CURRENT_CCLEANER_MAJOR`]. Missing or unparseable version strings
/// return `false` to prevent false positives on macOS/Store bundles.
pub fn is_stale_ccleaner_version(version: &str) -> bool {
  let trimmed = version.trim();
  if trimmed.is_empty() {
    return false;
  }
  let major_str = trimmed
    .trim_start_matches(['v', 'V'])
    .split('.')
    .next()
    .unwrap_or("");
  match major_str.parse::<u32>() {
    Ok(major) => major < MIN_CURRENT_CCLEANER_MAJOR,
    Err(_) => false,
  }
}

#[allow(clippy::cast_precision_loss)]
fn bytes_to_gib(bytes: u64) -> f64 {
  bytes as f64 / (1024.0 * 1024.0 * 1024.0)
}

#[allow(clippy::cast_precision_loss)]
fn bytes_to_mib(bytes: u64) -> f64 {
  bytes as f64 / (1024.0 * 1024.0)
}

/// Bounded, symlink-safe recursive directory byte sizer. Never follows symlinks
/// or Windows reparse points and caps traversal depth and entry counts.
pub fn bounded_dir_size_no_symlinks(root: &Path) -> u64 {
  let Ok(meta) = fs::symlink_metadata(root) else {
    return 0;
  };
  if is_symlink_or_reparse(&meta) {
    return 0;
  }
  if meta.is_file() {
    return meta.len();
  }
  if !meta.is_dir() {
    return 0;
  }

  let mut visited = 0usize;
  let mut total = 0u64;
  size_dir_inner(root, 0, &mut visited, &mut total);
  total
}

fn size_dir_inner(dir: &Path, depth: usize, visited: &mut usize, total: &mut u64) {
  if depth > MAX_DIR_DEPTH || *visited >= MAX_DIR_ENTRIES_PER_ROOT {
    return;
  }
  let Ok(entries) = fs::read_dir(dir) else {
    return;
  };
  for entry in entries.flatten() {
    if *visited >= MAX_DIR_ENTRIES_PER_ROOT {
      break;
    }
    *visited += 1;
    let path = entry.path();
    let Ok(meta) = fs::symlink_metadata(&path) else {
      continue;
    };
    if is_symlink_or_reparse(&meta) {
      continue;
    }
    if meta.is_file() {
      *total = total.saturating_add(meta.len());
    } else if meta.is_dir() {
      size_dir_inner(&path, depth + 1, visited, total);
    }
  }
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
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

/// Platform-neutral scanner for macOS `.app` bundle names and `/var/db/receipts`
/// receipt filenames (read-only directory metadata, zero shell).
pub fn scan_macos_apps_and_receipts(
  app_dirs: &[&Path],
  receipts_dir: Option<&Path>,
) -> Vec<InstalledAppMetadata> {
  let mut apps = Vec::new();
  for dir in app_dirs {
    let Ok(entries) = fs::read_dir(dir) else {
      continue;
    };
    for entry in entries.flatten().take(1_000) {
      let path = entry.path();
      if path.extension().and_then(|e| e.to_str()) != Some("app") {
        continue;
      }
      if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
        apps.push(InstalledAppMetadata {
          display_name: stem.to_string(),
          publisher: None,
          version: None,
          source: AppInventorySource::MacosApplicationBundle,
          location_hint: dir.display().to_string(),
        });
      }
    }
  }

  if let Some(rdir) = receipts_dir
    && let Ok(entries) = fs::read_dir(rdir)
  {
    for entry in entries.flatten().take(2_000) {
      let path = entry.path();
      if path.extension().and_then(|e| e.to_str()) != Some("plist") {
        continue;
      }
      if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
        // Skip Apple system receipts
        if stem.starts_with("com.apple.") {
          continue;
        }
        apps.push(InstalledAppMetadata {
          display_name: stem.to_string(),
          publisher: None,
          version: None,
          source: AppInventorySource::MacosPkgReceipt,
          location_hint: rdir.display().to_string(),
        });
      }
    }
  }
  apps
}

/// Platform-neutral scanner for Linux `.desktop` application entries (`Name=`
/// metadata only, never executing `Exec=`).
pub fn scan_linux_desktop_entries(dirs: &[&Path]) -> Vec<InstalledAppMetadata> {
  let mut apps = Vec::new();
  for dir in dirs {
    let Ok(entries) = fs::read_dir(dir) else {
      continue;
    };
    for entry in entries.flatten().take(1_000) {
      let path = entry.path();
      if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
        continue;
      }
      let Ok(meta) = fs::symlink_metadata(&path) else {
        continue;
      };
      if is_symlink_or_reparse(&meta) || !meta.is_file() || meta.len() > 64 * 1024 {
        continue;
      }
      if let Ok(content) = fs::read_to_string(&path)
        && let Some(name) = content
          .lines()
          .find_map(|line| line.strip_prefix("Name=").map(str::trim))
          .filter(|n| !n.is_empty())
      {
        apps.push(InstalledAppMetadata {
          display_name: name.to_string(),
          publisher: None,
          version: None,
          source: AppInventorySource::LinuxDesktopEntry,
          location_hint: dir.display().to_string(),
        });
      }
    }
  }
  apps
}

/// Platform-neutral helper for summing cache/junk sizes across multiple app
/// cache directories, returning `(total_bytes, contributing_app_count)`.
pub fn measure_multi_app_cache_dirs(dirs: &[&Path]) -> (u64, usize) {
  let mut total = 0u64;
  let mut contributing = 0usize;
  for dir in dirs {
    let bytes = bounded_dir_size_no_symlinks(dir);
    if bytes > 0 {
      total = total.saturating_add(bytes);
      contributing += 1;
    }
  }
  (total, contributing)
}

fn collect_live_snapshot() -> PupAndBloatwareSnapshot {
  #[cfg(target_os = "windows")]
  {
    collect_windows_snapshot()
  }
  #[cfg(target_os = "macos")]
  {
    collect_macos_snapshot()
  }
  #[cfg(not(any(target_os = "windows", target_os = "macos")))]
  {
    collect_linux_snapshot()
  }
}

#[cfg(target_os = "windows")]
fn collect_windows_snapshot() -> PupAndBloatwareSnapshot {
  let mut snap = PupAndBloatwareSnapshot {
    os: ScanOs::Windows,
    ..Default::default()
  };

  collect_windows_installed_apps_and_remnants(&mut snap);
  collect_windows_temp_and_junk(&mut snap);
  collect_windows_storage_and_indexer(&mut snap);

  snap
}

#[cfg(target_os = "windows")]
fn collect_windows_installed_apps_and_remnants(snap: &mut PupAndBloatwareSnapshot) {
  use std::path::PathBuf;
  use winreg::RegKey;
  use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

  // Read-only Uninstall registry metadata (DisplayName, Publisher, DisplayVersion only —
  // NEVER reading or executing UninstallString).
  let uninstall_roots = [
    (
      HKEY_LOCAL_MACHINE,
      r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    ),
    (
      HKEY_LOCAL_MACHINE,
      r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    ),
    (
      HKEY_CURRENT_USER,
      r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    ),
  ];

  for (hive, subkey) in uninstall_roots {
    let root = RegKey::predef(hive);
    let Ok(uninstall_key) = root.open_subkey(subkey) else {
      continue;
    };
    for name in uninstall_key.enum_keys().flatten().take(2_000) {
      let Ok(app_key) = uninstall_key.open_subkey(&name) else {
        continue;
      };
      let Ok(display_name): Result<String, _> = app_key.get_value("DisplayName") else {
        continue;
      };
      let trimmed = display_name.trim();
      if trimmed.is_empty() {
        continue;
      }
      let publisher: Option<String> = app_key.get_value("Publisher").ok();
      let version: Option<String> = app_key.get_value("DisplayVersion").ok();
      snap.installed_apps.push(InstalledAppMetadata {
        display_name: trimmed.to_string(),
        publisher,
        version,
        source: AppInventorySource::WindowsUninstallRegistry,
        location_hint: subkey.to_string(),
      });
    }
  }

  // Read-only AppX package family folder names under %LOCALAPPDATA%\Packages.
  if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
    let packages_dir = PathBuf::from(&local_app_data).join("Packages");
    if let Ok(entries) = fs::read_dir(&packages_dir) {
      for entry in entries.flatten().take(1_000) {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.is_empty() {
          snap.installed_apps.push(InstalledAppMetadata {
            display_name: name,
            publisher: None,
            version: None,
            source: AppInventorySource::WindowsAppxPackage,
            location_hint: r"%LOCALAPPDATA%\Packages".to_string(),
          });
        }
      }
    }
  }

  // Read-only known adware remnant directories.
  const WIN_REMNANTS: &[(&str, &str)] = &[
    ("Conduit", "Conduit remnant folder"),
    ("SweetPage", "SweetPage remnant folder"),
    ("Babylon", "Babylon remnant folder"),
    ("DealPly", "DealPly remnant folder"),
    ("MyWebSearch", "MyWebSearch remnant folder"),
    ("WebCompanion", "Lavasoft Web Companion remnant folder"),
    ("InstallCore", "InstallCore bundler remnant folder"),
  ];
  for env_var in ["LOCALAPPDATA", "APPDATA", "PROGRAMDATA"] {
    if let Ok(base) = std::env::var(env_var) {
      let base_path = PathBuf::from(base);
      for (dir_name, desc) in WIN_REMNANTS {
        let candidate = base_path.join(dir_name);
        if fs::symlink_metadata(&candidate).is_ok_and(|m| !is_symlink_or_reparse(&m)) {
          snap.adware_remnants.push(format!("{dir_name}: {desc}"));
        }
      }
    }
  }
}

#[cfg(target_os = "windows")]
fn collect_windows_temp_and_junk(snap: &mut PupAndBloatwareSnapshot) {
  use std::path::PathBuf;

  let mut temp_total = 0u64;
  if let Ok(temp_dir) = std::env::var("TEMP") {
    temp_total = temp_total.saturating_add(bounded_dir_size_no_symlinks(Path::new(&temp_dir)));
  }
  if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
    let local_base = PathBuf::from(&local_app_data);
    temp_total =
      temp_total.saturating_add(bounded_dir_size_no_symlinks(&local_base.join("CrashDumps")));

    let multi_dirs = [
      local_base.join(r"Google\Chrome\User Data\Default\Cache"),
      local_base.join(r"Microsoft\Edge\User Data\Default\Cache"),
      local_base.join(r"BraveSoftware\Brave-Browser\User Data\Default\Cache"),
      local_base.join("Temp"),
    ];
    let refs: Vec<&Path> = multi_dirs.iter().map(PathBuf::as_path).collect();
    let (bytes, count) = measure_multi_app_cache_dirs(&refs);
    snap.multi_app_junk_bytes = bytes;
    snap.multi_app_junk_app_count = count;
  }
  let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
  let do_cache = PathBuf::from(system_root).join(
    r"ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache",
  );
  temp_total = temp_total.saturating_add(bounded_dir_size_no_symlinks(&do_cache));
  snap.windows_temp_bytes = temp_total;
}

/// Evaluate `SearchIndexer.exe` CPU samples across `cpu_count.max(1)` logical CPUs.
///
/// Requires `run_time_secs >= SEARCH_INDEXER_MIN_RUN_TIME_SECS` (120s), at least
/// `SEARCH_INDEXER_SAMPLE_COUNT` (3) samples, and every normalized sample at or
/// above `SEARCH_INDEXER_HIGH_CPU_PCT` before returning the mean normalized CPU
/// percentage.
#[allow(clippy::cast_precision_loss)]
pub fn evaluate_search_indexer_samples(
  samples: &[f32],
  cpu_count: usize,
  run_time_secs: u64,
) -> Option<f32> {
  if run_time_secs < SEARCH_INDEXER_MIN_RUN_TIME_SECS || samples.len() < SEARCH_INDEXER_SAMPLE_COUNT
  {
    return None;
  }
  let cpus = cpu_count.max(1) as f32;
  let mut sum = 0.0f32;
  for &raw in samples {
    if !raw.is_finite() {
      return None;
    }
    let normalized = raw / cpus;
    if normalized < SEARCH_INDEXER_HIGH_CPU_PCT {
      return None;
    }
    sum += normalized;
  }
  Some(sum / (samples.len() as f32))
}

#[cfg(target_os = "windows")]
fn collect_windows_storage_and_indexer(snap: &mut PupAndBloatwareSnapshot) {
  use std::collections::HashMap;
  use sysinfo::{Pid, ProcessesToUpdate, System};
  use winreg::RegKey;
  use winreg::enums::HKEY_CURRENT_USER;

  // Read-only Storage Sense policy check.
  let hkcu = RegKey::predef(HKEY_CURRENT_USER);
  if let Ok(ss_key) = hkcu
    .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\StorageSense\Parameters\StoragePolicy")
    && let Ok(enabled_flag) = ss_key.get_value::<u32, _>("01")
  {
    snap.windows_storage_sense_enabled = Some(enabled_flag != 0);
  }

  // System drive free space via shared platform disk helper.
  let sys_drive = std::env::var("SystemDrive")
    .unwrap_or_else(|_| "C:".to_string())
    .to_ascii_lowercase();
  for disk in crate::platform::disks::list_disks() {
    if disk
      .mount_point
      .to_ascii_lowercase()
      .starts_with(&sys_drive)
      && disk.total_bytes > 0
    {
      #[allow(clippy::cast_precision_loss)]
      let free_pct = (disk.available_bytes as f64 / disk.total_bytes as f64) * 100.0;
      snap.system_drive_free_pct = Some(free_pct);
      break;
    }
  }

  // Read-only SearchIndexer.exe CPU check via sysinfo: refresh CPU list so
  // `sys.cpus().len().max(1)` is accurate, take a baseline process snapshot,
  // then collect 3 x 500ms delta samples requiring process uptime >= 120s.
  let mut sys = System::new();
  sys.refresh_cpu_all();
  let cpu_count = sys.cpus().len().max(1);
  sys.refresh_processes(ProcessesToUpdate::All, true);

  let sample_wait = sysinfo::MINIMUM_CPU_UPDATE_INTERVAL.max(std::time::Duration::from_millis(
    SEARCH_INDEXER_SAMPLE_INTERVAL_MS,
  ));
  let mut samples_by_pid: HashMap<Pid, (u64, Vec<f32>)> = HashMap::new();

  for _ in 0..SEARCH_INDEXER_SAMPLE_COUNT {
    std::thread::sleep(sample_wait);
    sys.refresh_processes(ProcessesToUpdate::All, true);
    for (&pid, proc_info) in sys.processes() {
      if proc_info
        .name()
        .to_string_lossy()
        .eq_ignore_ascii_case("SearchIndexer.exe")
      {
        let entry = samples_by_pid.entry(pid).or_insert_with(|| {
          (
            proc_info.run_time(),
            Vec::with_capacity(SEARCH_INDEXER_SAMPLE_COUNT),
          )
        });
        entry.0 = proc_info.run_time();
        entry.1.push(proc_info.cpu_usage());
      }
    }
  }

  snap.search_indexer_cpu_pct = samples_by_pid
    .values()
    .filter_map(|(run_time_secs, samples)| {
      evaluate_search_indexer_samples(samples, cpu_count, *run_time_secs)
    })
    .reduce(f32::max);
}

#[cfg(target_os = "macos")]
fn collect_macos_snapshot() -> PupAndBloatwareSnapshot {
  use std::path::PathBuf;

  let mut snap = PupAndBloatwareSnapshot {
    os: ScanOs::Macos,
    ..Default::default()
  };

  let home = dirs::home_dir();
  let mut app_dirs: Vec<PathBuf> = vec![PathBuf::from("/Applications")];
  if let Some(ref h) = home {
    app_dirs.push(h.join("Applications"));
  }
  let app_dir_refs: Vec<&Path> = app_dirs.iter().map(PathBuf::as_path).collect();
  snap.installed_apps =
    scan_macos_apps_and_receipts(&app_dir_refs, Some(Path::new("/var/db/receipts")));

  // Known macOS adware remnants (read-only metadata check, zero shell)
  const MACOS_REMNANTS: &[(&str, &str)] = &[
    ("/Library/Application Support/AMC", "Advanced Mac Cleaner"),
    ("/Library/Application Support/VSearch", "VSearch adware"),
    ("/Library/Application Support/Genieo", "Genieo adware"),
    ("/Library/Application Support/Pirrit", "Pirrit adware"),
    ("/Library/Application Support/Conduit", "Conduit adware"),
  ];
  for (path_str, desc) in MACOS_REMNANTS {
    let p = Path::new(path_str);
    if fs::symlink_metadata(p).is_ok_and(|m| !is_symlink_or_reparse(&m)) {
      snap.adware_remnants.push(format!("{path_str}: {desc}"));
    }
  }

  if let Some(ref h) = home {
    let caches = h.join("Library/Caches");
    let privacy_cache_dirs = [
      caches.join("Google/Chrome"),
      caches.join("com.apple.Safari"),
      caches.join("Firefox"),
      caches.join("com.microsoft.edgemac"),
      caches.join("BraveSoftware"),
    ];
    let mut privacy_total = 0u64;
    for dir in &privacy_cache_dirs {
      privacy_total = privacy_total.saturating_add(bounded_dir_size_no_symlinks(dir));
    }
    snap.macos_privacy_cache_bytes = privacy_total;

    // Multi-app cache sizing across top-level third-party cache dirs
    let mut multi_dirs = Vec::new();
    if let Ok(entries) = fs::read_dir(&caches) {
      for entry in entries.flatten().take(64) {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("com.apple.") {
          continue;
        }
        multi_dirs.push(entry.path());
      }
    }
    let refs: Vec<&Path> = multi_dirs.iter().map(PathBuf::as_path).collect();
    let (bytes, count) = measure_multi_app_cache_dirs(&refs);
    snap.multi_app_junk_bytes = bytes;
    snap.multi_app_junk_app_count = count;
  }

  for disk in crate::platform::disks::list_disks() {
    if disk.mount_point == "/" && disk.total_bytes > 0 {
      #[allow(clippy::cast_precision_loss)]
      let free_pct = (disk.available_bytes as f64 / disk.total_bytes as f64) * 100.0;
      snap.system_drive_free_pct = Some(free_pct);
      break;
    }
  }

  snap
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn collect_linux_snapshot() -> PupAndBloatwareSnapshot {
  use std::path::PathBuf;

  let mut snap = PupAndBloatwareSnapshot {
    os: ScanOs::Linux,
    ..Default::default()
  };

  let home = dirs::home_dir();
  let mut desktop_dirs = vec![PathBuf::from("/usr/share/applications")];
  if let Some(ref h) = home {
    desktop_dirs.push(h.join(".local/share/applications"));
  }
  let desktop_refs: Vec<&Path> = desktop_dirs.iter().map(PathBuf::as_path).collect();
  snap.installed_apps = scan_linux_desktop_entries(&desktop_refs);

  if let Some(ref h) = home {
    let cache_root = h.join(".cache");
    let mut multi_dirs = Vec::new();
    if let Ok(entries) = fs::read_dir(&cache_root) {
      for entry in entries.flatten().take(64) {
        multi_dirs.push(entry.path());
      }
    }
    let refs: Vec<&Path> = multi_dirs.iter().map(PathBuf::as_path).collect();
    let (bytes, count) = measure_multi_app_cache_dirs(&refs);
    snap.multi_app_junk_bytes = bytes;
    snap.multi_app_junk_app_count = count;
  }

  for disk in crate::platform::disks::list_disks() {
    if disk.mount_point == "/" && disk.total_bytes > 0 {
      #[allow(clippy::cast_precision_loss)]
      let free_pct = (disk.available_bytes as f64 / disk.total_bytes as f64) * 100.0;
      snap.system_drive_free_pct = Some(free_pct);
      break;
    }
  }

  snap
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::cache::{SignaturePack, SignatureRule, match_signature_packs};
  use crate::scanner::signature_eval::collect_indicators_from_issues;

  fn app(name: &str, version: Option<&str>, source: AppInventorySource) -> InstalledAppMetadata {
    InstalledAppMetadata {
      display_name: name.to_string(),
      publisher: None,
      version: version.map(str::to_string),
      source,
      location_hint: "test".to_string(),
    }
  }

  #[test]
  fn clean_host_snapshot_produces_zero_issues() {
    let snap = PupAndBloatwareSnapshot {
      os: ScanOs::Windows,
      installed_apps: vec![
        app(
          "Mozilla Firefox",
          Some("130.0"),
          AppInventorySource::WindowsUninstallRegistry,
        ),
        app(
          "Dell Command | Update",
          Some("5.3"),
          AppInventorySource::WindowsUninstallRegistry,
        ),
        app(
          "Lenovo Vantage Service",
          Some("4.0"),
          AppInventorySource::WindowsUninstallRegistry,
        ),
        app(
          "CCleaner",
          Some("6.29.11342"),
          AppInventorySource::WindowsUninstallRegistry,
        ),
      ],
      adware_remnants: Vec::new(),
      windows_temp_bytes: 256 * 1024 * 1024,
      multi_app_junk_bytes: 128 * 1024 * 1024,
      multi_app_junk_app_count: 3,
      macos_privacy_cache_bytes: 0,
      system_drive_free_pct: Some(45.0),
      windows_storage_sense_enabled: Some(true),
      search_indexer_cpu_pct: Some(4.0),
      ccleaner_installed_version: None,
    };

    let issues = analyze_pup_and_bloatware(&snap);
    assert!(issues.is_empty(), "expected no issues, got {issues:?}");
  }

  #[test]
  fn tier1_adware_and_tier2_oem_opt_in_are_separated_and_hardware_utilities_preserved() {
    let snap = PupAndBloatwareSnapshot {
      os: ScanOs::Windows,
      installed_apps: vec![
        app(
          "Conduit Search Protect",
          Some("1.2"),
          AppInventorySource::WindowsUninstallRegistry,
        ),
        app(
          "McAfee LiveSafe",
          Some("16.0"),
          AppInventorySource::WindowsUninstallRegistry,
        ),
        app(
          "King.com.CandyCrushSaga_kgqvnymyfvs32",
          None,
          AppInventorySource::WindowsAppxPackage,
        ),
        // Hardware-essential OEM tools must NEVER be flagged as bloatware
        app(
          "Dell Power Manager",
          Some("3.14"),
          AppInventorySource::WindowsUninstallRegistry,
        ),
        app(
          "NVIDIA GeForce Experience",
          Some("3.28"),
          AppInventorySource::WindowsUninstallRegistry,
        ),
      ],
      ..Default::default()
    };

    let issues = analyze_pup_and_bloatware(&snap);
    let tier1 = issues
      .iter()
      .find(|i| i.id == "pup-tier1-adware-bundle")
      .expect("tier 1 PUP issue");
    assert_eq!(tier1.severity, 0);
    assert_eq!(tier1.category, "pup");
    assert!(
      tier1
        .evidence
        .contains(&INDICATOR_PUP_ADWARE_BUNDLE.to_string())
    );

    let tier2 = issues
      .iter()
      .find(|i| i.id == "bloatware-tier2-oem-opt-in")
      .expect("tier 2 OEM opt-in issue");
    assert_eq!(tier2.severity, 2);
    assert_eq!(tier2.category, "bloatware");
    assert_eq!(
      tier2.fix_package_id, None,
      "OEM bloatware must never be auto-remediated"
    );
    assert!(
      tier2
        .evidence
        .contains(&"policy:opt_in_only_never_auto_remove".to_string())
    );
    assert!(
      !tier2
        .evidence
        .iter()
        .any(|e| e.contains("Dell Power Manager") || e.contains("NVIDIA")),
      "hardware-essential OEM tools must not appear in bloatware findings"
    );
  }

  #[test]
  fn emits_all_seven_canonical_pup_cleaner_junk_signature_pack_indicators() {
    // Mirror the exact 7 patterns from `fixtures/signature-packs/pup-cleaner-junk.json`.
    let pack = SignaturePack {
      schema_version: 1,
      pack_id: "pup-cleaner-junk".to_string(),
      version: "2026.12.05".to_string(),
      sequence: 1,
      rules: vec![
        SignatureRule {
          id: "pup.adware.browser-toolbar-bundle".into(),
          category: "pup".into(),
          severity: "high".into(),
          description: "Adware bundle".into(),
          pattern: INDICATOR_PUP_ADWARE_BUNDLE.into(),
          recommended_package_id: Some("com.justfixit.partner.adwcleaner.install".into()),
          indicator_kind: None,
        },
        SignatureRule {
          id: "cleaner.windows.temp-cache-bloat".into(),
          category: "cleaner".into(),
          severity: "medium".into(),
          description: "Windows temp bloat".into(),
          pattern: INDICATOR_WINDOWS_TEMP_BLOAT.into(),
          recommended_package_id: Some("com.justfixit.performance.windows-disk-deep-clean".into()),
          indicator_kind: None,
        },
        SignatureRule {
          id: "cleaner.windows.bleachbit-community-cleanup".into(),
          category: "cleaner".into(),
          severity: "low".into(),
          description: "Multi-app junk".into(),
          pattern: INDICATOR_MULTI_APP_JUNK.into(),
          recommended_package_id: Some("com.justfixit.partner.bleachbit.install-ready".into()),
          indicator_kind: None,
        },
        SignatureRule {
          id: "cleaner.windows.ccleaner-stale-install".into(),
          category: "cleaner".into(),
          severity: "low".into(),
          description: "Stale CCleaner".into(),
          pattern: INDICATOR_CCLEANER_OUTDATED.into(),
          recommended_package_id: Some("com.justfixit.partner.ccleaner.update-and-prep".into()),
          indicator_kind: None,
        },
        SignatureRule {
          id: "cleaner.macos.privacy-and-cache-bloat".into(),
          category: "cleaner".into(),
          severity: "medium".into(),
          description: "macOS privacy cache bloat".into(),
          pattern: INDICATOR_MACOS_PRIVACY_CACHE_BLOAT.into(),
          recommended_package_id: Some("com.apple.macos-privacy.cleaner".into()),
          indicator_kind: None,
        },
        SignatureRule {
          id: "perf.windows.search-indexer-runaway-cpu".into(),
          category: "performance".into(),
          severity: "medium".into(),
          description: "SearchIndexer runaway CPU".into(),
          pattern: INDICATOR_SEARCH_INDEXER_CPU_HIGH.into(),
          recommended_package_id: Some(
            "com.justfixit.performance.windows-high-cpu-search-and-store".into(),
          ),
          indicator_kind: None,
        },
        SignatureRule {
          id: "cleaner.windows.storage-sense-disabled-low-disk".into(),
          category: "cleaner".into(),
          severity: "medium".into(),
          description: "Storage Sense off low disk".into(),
          pattern: INDICATOR_LOW_SPACE_STORAGE_SENSE_OFF.into(),
          recommended_package_id: Some(
            "com.justfixit.performance.windows-storage-sense.enable".into(),
          ),
          indicator_kind: None,
        },
      ],
    };

    let win_snap = PupAndBloatwareSnapshot {
      os: ScanOs::Windows,
      installed_apps: vec![
        app(
          "DealPly Adware",
          Some("2.0"),
          AppInventorySource::WindowsUninstallRegistry,
        ),
        app(
          "CCleaner",
          Some("5.92.9652"),
          AppInventorySource::WindowsUninstallRegistry,
        ),
      ],
      adware_remnants: Vec::new(),
      windows_temp_bytes: WINDOWS_TEMP_BLOAT_THRESHOLD_BYTES + 1024,
      multi_app_junk_bytes: MULTI_APP_JUNK_THRESHOLD_BYTES + 4096,
      multi_app_junk_app_count: 3,
      macos_privacy_cache_bytes: 0,
      system_drive_free_pct: Some(6.5),
      windows_storage_sense_enabled: Some(false),
      search_indexer_cpu_pct: Some(82.4),
      ccleaner_installed_version: None,
    };

    let mac_snap = PupAndBloatwareSnapshot {
      os: ScanOs::Macos,
      macos_privacy_cache_bytes: MACOS_PRIVACY_CACHE_BLOAT_BYTES + 2048,
      ..Default::default()
    };

    let mut all_issues = analyze_pup_and_bloatware(&win_snap);
    all_issues.extend(analyze_pup_and_bloatware(&mac_snap));

    let indicators = collect_indicators_from_issues(&all_issues);
    let matches = match_signature_packs(&[pack], &indicators);
    assert_eq!(
      matches.len(),
      7,
      "all 7 pup-cleaner-junk rules must match live scanner indicators; matched: {matches:?}"
    );

    // Stale CCleaner must NOT auto-recommend installing CCleaner directly
    let ccleaner_issue = all_issues
      .iter()
      .find(|i| i.id == "cleaner-ccleaner-stale")
      .expect("stale ccleaner issue");
    assert_eq!(ccleaner_issue.fix_package_id, None);
  }

  #[test]
  fn scans_macos_apps_receipts_and_linux_desktop_entries_read_only() {
    let dir = tempfile::tempdir().unwrap();
    let apps_dir = dir.path().join("Applications");
    let receipts_dir = dir.path().join("receipts");
    let desktop_dir = dir.path().join("desktop");
    fs::create_dir_all(apps_dir.join("MacKeeper.app")).unwrap();
    fs::create_dir_all(&receipts_dir).unwrap();
    fs::create_dir_all(&desktop_dir).unwrap();
    fs::write(receipts_dir.join("com.apple.pkg.Core.plist"), b"").unwrap();
    fs::write(receipts_dir.join("com.vsearch.agent.plist"), b"").unwrap();
    fs::write(
      desktop_dir.join("cleaner.desktop"),
      "[Desktop Entry]\nName=BleachBit\nExec=/usr/bin/bleachbit\n",
    )
    .unwrap();

    let mac_apps = scan_macos_apps_and_receipts(&[apps_dir.as_path()], Some(&receipts_dir));
    assert_eq!(mac_apps.len(), 2);
    assert!(mac_apps.iter().any(|a| a.display_name == "MacKeeper"));
    assert!(
      mac_apps
        .iter()
        .any(|a| a.display_name == "com.vsearch.agent")
    );
    assert!(
      !mac_apps
        .iter()
        .any(|a| a.display_name.starts_with("com.apple."))
    );

    let linux_apps = scan_linux_desktop_entries(&[desktop_dir.as_path()]);
    assert_eq!(linux_apps.len(), 1);
    assert_eq!(linux_apps[0].display_name, "BleachBit");
  }

  #[cfg(unix)]
  #[test]
  fn bounded_dir_size_skips_symlinks_without_following_external_files() {
    use std::os::unix::fs::symlink;

    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let big_outside = outside.path().join("big.bin");
    fs::write(&big_outside, vec![0xAAu8; 4096]).unwrap();

    fs::write(root.path().join("local.tmp"), vec![0xBBu8; 512]).unwrap();
    symlink(&big_outside, root.path().join("link.tmp")).unwrap();

    assert_eq!(bounded_dir_size_no_symlinks(root.path()), 512);
  }

  #[test]
  fn word_boundary_matching_avoids_devsearch_false_positive_and_lowers_bare_remnant_severity() {
    // "DevSearch" contains substring "vsearch" but must NEVER match word-boundary PUP rules
    let benign_snap = PupAndBloatwareSnapshot {
      os: ScanOs::Macos,
      installed_apps: vec![app(
        "DevSearch",
        Some("1.4.0"),
        AppInventorySource::MacosApplicationBundle,
      )],
      ..Default::default()
    };
    assert!(
      analyze_pup_and_bloatware(&benign_snap).is_empty(),
      "DevSearch must not trigger vsearch PUP detection"
    );

    // Corroborated receipt `com.vsearch.agent` DOES match at dot word boundaries,
    // and macOS/Linux PUP hits must NOT attach the Windows-only AdwCleaner package ID.
    let mac_pup_snap = PupAndBloatwareSnapshot {
      os: ScanOs::Macos,
      installed_apps: vec![app(
        "com.vsearch.agent",
        None,
        AppInventorySource::MacosPkgReceipt,
      )],
      ..Default::default()
    };
    let mac_issues = analyze_pup_and_bloatware(&mac_pup_snap);
    assert_eq!(mac_issues.len(), 1);
    assert_eq!(mac_issues[0].severity, 0);
    assert_eq!(mac_issues[0].fix_package_id, None);

    let linux_pup_snap = PupAndBloatwareSnapshot {
      os: ScanOs::Linux,
      installed_apps: vec![app(
        "Conduit Toolbar",
        None,
        AppInventorySource::LinuxDesktopEntry,
      )],
      ..Default::default()
    };
    let linux_issues = analyze_pup_and_bloatware(&linux_pup_snap);
    assert_eq!(linux_issues.len(), 1);
    assert_eq!(linux_issues[0].fix_package_id, None);

    // Bare remnant folder without corroborating installed-app metadata is warning (severity 1)
    let remnant_only_snap = PupAndBloatwareSnapshot {
      os: ScanOs::Windows,
      adware_remnants: vec!["Conduit: Conduit remnant folder".to_string()],
      ..Default::default()
    };
    let remnant_issues = analyze_pup_and_bloatware(&remnant_only_snap);
    assert_eq!(remnant_issues.len(), 1);
    assert_eq!(remnant_issues[0].severity, 1);
    assert_eq!(
      remnant_issues[0].fix_package_id.as_deref(),
      Some("com.justfixit.partner.adwcleaner.install")
    );
  }

  #[test]
  fn macos_ccleaner_without_version_and_normal_non_windows_caches_do_not_false_positive() {
    // macOS CCleaner bundle (`version: None`) and normal 600 MiB ~/Library/Caches
    // must NOT trigger `partner:ccleaner_outdated` or `cleaner:multi_app_junk_detected`.
    let mac_snap = PupAndBloatwareSnapshot {
      os: ScanOs::Macos,
      installed_apps: vec![app(
        "CCleaner",
        None,
        AppInventorySource::MacosApplicationBundle,
      )],
      multi_app_junk_bytes: 600 * 1024 * 1024,
      multi_app_junk_app_count: 4,
      ..Default::default()
    };
    let mac_issues = analyze_pup_and_bloatware(&mac_snap);
    assert!(
      mac_issues.is_empty(),
      "macOS CCleaner with None version and 600 MiB caches must not false-positive: {mac_issues:?}"
    );

    // Windows CCleaner with missing/unparseable version must also NOT false-positive
    let win_unknown_ver = PupAndBloatwareSnapshot {
      os: ScanOs::Windows,
      installed_apps: vec![app(
        "CCleaner",
        None,
        AppInventorySource::WindowsUninstallRegistry,
      )],
      ..Default::default()
    };
    assert!(analyze_pup_and_bloatware(&win_unknown_ver).is_empty());

    // Large (>= 2 GiB) non-Windows multi-app cache emits indicator with `fix_package_id: None`
    let linux_large_cache = PupAndBloatwareSnapshot {
      os: ScanOs::Linux,
      multi_app_junk_bytes: NON_WINDOWS_MULTI_APP_JUNK_THRESHOLD_BYTES + 1024,
      multi_app_junk_app_count: 3,
      ..Default::default()
    };
    let linux_issues = analyze_pup_and_bloatware(&linux_large_cache);
    assert_eq!(linux_issues.len(), 1);
    assert_eq!(linux_issues[0].id, "cleaner-multi-app-junk");
    assert_eq!(linux_issues[0].fix_package_id, None);
  }

  #[test]
  fn updated_windows_temp_and_macos_privacy_cache_thresholds_are_info_only_without_cleaner_pkg() {
    assert_eq!(WINDOWS_TEMP_BLOAT_THRESHOLD_BYTES, 5 * 1024 * 1024 * 1024);
    assert_eq!(MACOS_PRIVACY_CACHE_BLOAT_BYTES, 4 * 1024 * 1024 * 1024);

    // 3 GiB Windows temp is below the 5 GiB floor.
    let win_3g = PupAndBloatwareSnapshot {
      os: ScanOs::Windows,
      windows_temp_bytes: 3 * 1024 * 1024 * 1024,
      ..Default::default()
    };
    assert_eq!(analyze_pup_and_bloatware(&win_3g).len(), 0);

    // 2 GiB macOS privacy cache is below the 4 GiB floor.
    let mac_2g = PupAndBloatwareSnapshot {
      os: ScanOs::Macos,
      macos_privacy_cache_bytes: 2 * 1024 * 1024 * 1024,
      ..Default::default()
    };
    assert_eq!(analyze_pup_and_bloatware(&mac_2g).len(), 0);

    // 4.5 GiB macOS privacy cache emits info-only (severity 2, fix_package_id: None).
    let mac_4_5g = PupAndBloatwareSnapshot {
      os: ScanOs::Macos,
      macos_privacy_cache_bytes: 4_831_838_208,
      ..Default::default()
    };
    let issues = analyze_pup_and_bloatware(&mac_4_5g);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].id, "cleaner-macos-privacy-cache-bloat");
    assert_eq!(issues[0].severity, 2);
    assert_eq!(issues[0].fix_package_id, None);
    assert!(
      issues[0]
        .evidence
        .contains(&INDICATOR_MACOS_PRIVACY_CACHE_BLOAT.to_string())
    );
  }

  #[test]
  fn search_indexer_cpu_requires_normalization_three_samples_and_two_minute_uptime() {
    // 1. Short-lived process (< 120s) is ignored even under heavy CPU.
    assert_eq!(
      evaluate_search_indexer_samples(&[400.0, 420.0, 440.0], 8, 90),
      None
    );

    // 2. Fewer than 3 samples is ignored.
    assert_eq!(
      evaluate_search_indexer_samples(&[500.0, 500.0], 8, 300),
      None
    );

    // 3. Single-core saturation (100% raw on 8 CPUs = 12.5% normalized) is ignored.
    assert_eq!(
      evaluate_search_indexer_samples(&[100.0, 100.0, 100.0], 8, 300),
      None
    );

    // 4. Transient spike (one sample drops below 50% normalized) is ignored.
    assert_eq!(
      evaluate_search_indexer_samples(&[600.0, 600.0, 160.0], 8, 300),
      None
    );

    // 5. Sustained >= 50% normalized across all 3 samples with >= 120s uptime triggers.
    let avg = evaluate_search_indexer_samples(&[480.0, 520.0, 440.0], 8, 120)
      .expect("sustained high CPU should return normalized average");
    assert!((avg - 60.0).abs() < 0.01);

    // 6. cpu_count == 0 safely clamps to 1 without NaN/div-by-zero.
    let single = evaluate_search_indexer_samples(&[60.0, 70.0, 80.0], 0, 120)
      .expect("zero cpu_count should clamp to 1");
    assert!((single - 70.0).abs() < 0.01);
  }
}
