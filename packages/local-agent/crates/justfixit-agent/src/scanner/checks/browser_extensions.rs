//! Scan for malicious browser extensions, settings hijacks, unauthorized
//! enterprise browser policies, and rogue system/browser proxies across
//! Chromium (Chrome, Edge, Brave, Chromium) and Firefox profiles.
//!
//! # Capabilities
//! - Multi-profile Chromium discovery (`Default` and `Profile *`) with
//!   structured `serde_json` parsing of `manifest.json` and `Preferences`.
//! - Chrome i18n `_locales/<default_locale>/messages.json` `__MSG_*__` name
//!   resolution and non-official-store `update_url` detection.
//! - Firefox `extensions.json`, `distribution/policies.json`, and `user.js`
//!   inspection across discovered profiles.
//! - Read-only, zero-shell enterprise browser policy and proxy/PAC inspection
//!   (Windows Registry via `winreg`, macOS `/Library/Managed Preferences` XML
//!   plists and `/usr/sbin/scutil --proxy`).
//! - **Corporate MDM / AD / Entra false-positive guardrail:** distinguishes
//!   unmanaged consumer devices from enterprise-managed devices so consumer
//!   policy hijacks emit critical findings and canonical signature-pack
//!   indicators while managed corporate devices emit informational read-only
//!   notices (`severity: 2`, `fix_package_id: None`) and never recommend
//!   stripping IT policies.
//!
//! # Security Invariants (Fail-Closed)
//! - Bounded regular-file reads rejecting symlinks and Windows reparse points.
//! - Safe locale directory validation preventing path traversal out of `_locales`.
//! - Bounded timeouts and output caps on read-only macOS system probes using
//!   absolute binary paths.

use crate::scanner::Issue;
use crate::scanner::checks::plist_xml::{PlistValue, parse_xml_plist};
use serde_json::Value;
use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use tracing::debug;

/// Maximum JSON / text config file size read by browser inspection (8 MiB).
const MAX_BROWSER_CONFIG_BYTES: u64 = 8 * 1024 * 1024;

/// Maximum Chromium profiles inspected per browser user-data directory.
const MAX_PROFILES_PER_BROWSER: usize = 32;

/// Maximum version subdirectories inspected per extension ID.
const MAX_VERSIONS_PER_EXTENSION: usize = 16;

/// Known malicious/adware extension name and compound ID patterns (lowercase).
///
/// Overly broad bare tokens such as `"coupon"` or `"istart"` are avoided so
/// legitimate retailer coupon helpers and innocent extension names do not
/// trigger false positives; compound adware family names are used instead.
const KNOWN_BAD_EXTENSIONS: &[&str] = &[
  "superfish",
  "searchme",
  "ask toolbar",
  "conduit",
  "babylon",
  "mywebsearch",
  "sweetpage",
  "istartsurf",
  "istart.webssearches",
  "istartpageing",
  "dealply",
  "coupondrop",
  "coupon dropdown",
  "coupon server",
  "couponbar",
  "couponpeak",
  "couponmarvel",
  "coupondownloader",
  "couponsaver",
  "coupon companion",
  "supercoupon",
  "browse2save",
  "savefrom",
  "hola vpn", // known to sell bandwidth
  "web companion",
  "avast online security", // known to collect excessive data
  "myway",
  "mindspark",
  "searchmarquis",
  "searchbaron",
  "trovi",
  "delta search",
  "snap.do",
];

/// Exact known malicious extension/add-on IDs (lowercase).
const KNOWN_BAD_EXTENSION_IDS: &[&str] = &[];

/// Known browser search/homepage hijacker URL substrings (lowercase).
const KNOWN_HIJACK_URL_PATTERNS: &[&str] = &[
  "search.myway.com",
  "myway.com",
  "search.yahoo.com/yhs",
  "search.conduit",
  "conduit.com",
  "mysearch",
  "searchme",
  "mywebsearch",
  "ask.com/web",
  "babylon",
  "searchmarquis",
  "searchbaron",
  "trovi.com",
  "sweetpage",
  "sweet-page",
  "istartsurf",
  "delta-homes",
  "snap.do",
  "mindspark",
];

/// Official Chromium/Edge/Brave/Opera extension store update URL prefixes (lowercase).
const OFFICIAL_CHROMIUM_UPDATE_URL_PREFIXES: &[&str] = &[
  "https://clients2.google.com/service/update2/crx",
  "https://edge.microsoft.com/extensionwebstorebase/v1/crx",
  "https://go-updater.brave.com/extensions",
  "https://extensions.brave.com/",
  "https://extension-updates.opera.com/",
];

/// Official Mozilla Firefox add-on update URL hosts (lowercase).
const OFFICIAL_FIREFOX_UPDATE_HOSTS: &[&str] = &[
  "addons.mozilla.org",
  "versioncheck.addons.mozilla.org",
  "aus5.mozilla.org",
];

/// Canonical signature-pack indicator for unauthorized Chrome `ExtensionInstallForcelist`.
pub const INDICATOR_CHROME_FORCELIST: &str =
  r"HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist";

/// Canonical signature-pack indicator for unauthorized Edge `ExtensionInstallForcelist`.
pub const INDICATOR_EDGE_FORCELIST: &str =
  r"HKLM\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist";

/// Canonical signature-pack indicator for rogue loopback WinINET / PAC proxy.
pub const INDICATOR_ROGUE_LOOPBACK_PAC: &str = r"Internet Settings\AutoConfigURL=http://127.0.0.1";

/// High-risk Chromium/Edge/Brave enterprise policy keys inspected for hijacking.
const MONITORED_CHROMIUM_POLICY_KEYS: &[&str] = &[
  "ExtensionInstallForcelist",
  "ExtensionSettings",
  "HomepageLocation",
  "HomepageIsNewTabPage",
  "DefaultSearchProviderEnabled",
  "DefaultSearchProviderSearchURL",
  "DefaultSearchProviderName",
  "CloudManagementEnrollmentToken",
  "RestoreOnStartup",
  "RestoreOnStartupURLs",
  "NewTabPageLocation",
];

/// Exact `HKCU\Software\Policies\Google\Chrome` values removed by
/// `com.justfixit.browser.chrome-policies.unhijack`.
const CHROME_UNHIJACK_HKCU_KEYS: &[&str] = &[
  "HomepageLocation",
  "HomepageIsNewTabPage",
  "RestoreOnStartup",
  "DefaultSearchProviderSearchURL",
];

/// Exact `HKCU\Software\Policies\Microsoft\Edge` values removed by
/// `com.justfixit.browser.edge-policies.unhijack`.
const EDGE_UNHIJACK_HKCU_KEYS: &[&str] = &[
  "HomepageLocation",
  "RestoreOnStartup",
  "DefaultSearchProviderSearchURL",
];

/// Enterprise device management posture used to prevent stripping legitimate IT
/// policies on corporate-managed endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceManagementStatus {
  /// Consumer / personal unmanaged device.
  Unmanaged,
  /// Device is domain-joined, Entra-joined, or MDM-enrolled.
  Managed {
    /// Human-readable management sources detected on the device.
    sources: Vec<String>,
  },
}

impl DeviceManagementStatus {
  /// Returns `true` when the device is enterprise-managed.
  pub fn is_managed(&self) -> bool {
    matches!(self, Self::Managed { .. })
  }
}

/// A single browser enterprise policy observation collected from Windows
/// Registry, macOS `/Library/Managed Preferences`, or Firefox `policies.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserPolicyEntry {
  /// Normalized browser name (`"chrome"`, `"edge"`, `"brave"`, `"firefox"`).
  pub browser: String,
  /// Source hive or file path (e.g. `HKLM\SOFTWARE\Policies\Google\Chrome`).
  pub source: String,
  /// Policy key name (e.g. `ExtensionInstallForcelist`, `HomepageLocation`).
  pub key_name: String,
  /// Observed policy value summary.
  pub value: String,
}

/// System/WinINET/macOS proxy and PAC configuration snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProxySnapshot {
  /// Configured PAC URL (`AutoConfigURL` / `ProxyAutoConfigURLString`), if active.
  pub auto_config_url: Option<String>,
  /// `true` when an explicit HTTP/HTTPS proxy server is enabled.
  pub proxy_enabled: bool,
  /// Configured proxy server address (`host:port` or similar), if present.
  pub proxy_server: Option<String>,
}

fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
  if meta.file_type().is_symlink() {
    return true;
  }
  #[cfg(target_os = "windows")]
  {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
      return true;
    }
  }
  false
}

/// Read a regular UTF-8 file up to `max_bytes`, failing closed on symlinks,
/// Windows reparse points, non-regular files, or oversize payloads.
fn read_bounded_string(path: &Path, max_bytes: u64) -> Option<String> {
  let meta = std::fs::symlink_metadata(path).ok()?;
  if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() || meta.len() > max_bytes {
    return None;
  }
  let file = std::fs::File::open(path).ok()?;
  let mut buf = Vec::with_capacity(meta.len().min(max_bytes) as usize);
  file.take(max_bytes + 1).read_to_end(&mut buf).ok()?;
  if buf.len() as u64 > max_bytes {
    return None;
  }
  let text = String::from_utf8(buf).ok()?;
  Some(text.strip_prefix('\u{FEFF}').unwrap_or(&text).to_string())
}

/// Discover Chromium profile directories (`Default` and `Profile *`) inside a
/// browser's `User Data` (or macOS/Linux config) root directory, skipping
/// symlinks and bounding the count.
pub fn discover_chromium_profiles(user_data_dir: &Path) -> Vec<PathBuf> {
  let Ok(root_meta) = std::fs::symlink_metadata(user_data_dir) else {
    return Vec::new();
  };
  if is_symlink_or_reparse(&root_meta) || !root_meta.file_type().is_dir() {
    return Vec::new();
  }

  let Ok(entries) = std::fs::read_dir(user_data_dir) else {
    return Vec::new();
  };

  let mut profiles = Vec::new();
  for entry in entries.flatten() {
    let name = entry.file_name().to_string_lossy().into_owned();
    if name != "Default" && !name.starts_with("Profile ") {
      continue;
    }
    let path = entry.path();
    let Ok(meta) = std::fs::symlink_metadata(&path) else {
      continue;
    };
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
      continue;
    }
    profiles.push(path);
  }

  profiles.sort();
  profiles.truncate(MAX_PROFILES_PER_BROWSER);
  profiles
}

/// Return OS-appropriate Chromium browser `User Data` root directories.
fn chromium_user_data_dirs() -> Vec<PathBuf> {
  let mut dirs_out = Vec::new();

  #[cfg(target_os = "macos")]
  if let Some(home) = dirs::home_dir() {
    let app_support = home.join("Library/Application Support");
    dirs_out.push(app_support.join("Google/Chrome"));
    dirs_out.push(app_support.join("Microsoft Edge"));
    dirs_out.push(app_support.join("BraveSoftware/Brave-Browser"));
  }

  #[cfg(target_os = "windows")]
  if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
    let base = PathBuf::from(local_app_data);
    dirs_out.push(base.join(r"Google\Chrome\User Data"));
    dirs_out.push(base.join(r"Microsoft\Edge\User Data"));
    dirs_out.push(base.join(r"BraveSoftware\Brave-Browser\User Data"));
  }

  #[cfg(target_os = "linux")]
  if let Some(home) = dirs::home_dir() {
    let cfg = home.join(".config");
    dirs_out.push(cfg.join("google-chrome"));
    dirs_out.push(cfg.join("chromium"));
    dirs_out.push(cfg.join("BraveSoftware/Brave-Browser"));
    dirs_out.push(cfg.join("microsoft-edge"));
  }

  dirs_out
}

/// Discover Firefox profile directories from `profiles.ini` and/or `Profiles/`
/// under a Firefox application data root, rejecting symlinks and traversal.
pub fn discover_firefox_profiles(firefox_root: &Path) -> Vec<PathBuf> {
  let Ok(root_meta) = std::fs::symlink_metadata(firefox_root) else {
    return Vec::new();
  };
  if is_symlink_or_reparse(&root_meta) || !root_meta.file_type().is_dir() {
    return Vec::new();
  }

  let mut discovered = BTreeSet::new();

  // 1. Parse profiles.ini safely
  let ini_path = firefox_root.join("profiles.ini");
  if let Some(content) = read_bounded_string(&ini_path, MAX_BROWSER_CONFIG_BYTES) {
    let mut current_path: Option<String> = None;
    let mut is_relative = true;

    let flush_profile = |rel: bool, path_val: Option<String>, out: &mut BTreeSet<PathBuf>| {
      let Some(raw) = path_val else {
        return;
      };
      if raw.contains("..") {
        return;
      }
      let candidate = if rel {
        firefox_root.join(raw)
      } else {
        PathBuf::from(raw)
      };
      if let Ok(meta) = std::fs::symlink_metadata(&candidate)
        && !is_symlink_or_reparse(&meta)
        && meta.file_type().is_dir()
      {
        out.insert(candidate);
      }
    };

    for line in content.lines() {
      let trimmed = line.trim();
      if trimmed.starts_with('[') && trimmed.ends_with(']') {
        flush_profile(is_relative, current_path.take(), &mut discovered);
        is_relative = true;
      } else if let Some(val) = trimmed.strip_prefix("Path=") {
        current_path = Some(val.trim().to_string());
      } else if let Some(val) = trimmed.strip_prefix("IsRelative=") {
        is_relative = val.trim() != "0";
      }
    }
    flush_profile(is_relative, current_path.take(), &mut discovered);
  }

  // 2. Also inspect `<root>/Profiles/*` if present
  let profiles_sub = firefox_root.join("Profiles");
  if let Ok(meta) = std::fs::symlink_metadata(&profiles_sub)
    && !is_symlink_or_reparse(&meta)
    && meta.file_type().is_dir()
    && let Ok(rd) = std::fs::read_dir(&profiles_sub)
  {
    for entry in rd.flatten() {
      let p = entry.path();
      if let Ok(m) = std::fs::symlink_metadata(&p)
        && !is_symlink_or_reparse(&m)
        && m.file_type().is_dir()
      {
        discovered.insert(p);
      }
    }
  }

  discovered
    .into_iter()
    .take(MAX_PROFILES_PER_BROWSER)
    .collect()
}

fn firefox_root_dirs() -> Vec<PathBuf> {
  let mut dirs_out = Vec::new();
  #[cfg(target_os = "macos")]
  if let Some(home) = dirs::home_dir() {
    dirs_out.push(home.join("Library/Application Support/Firefox"));
  }
  #[cfg(target_os = "windows")]
  if let Ok(appdata) = std::env::var("APPDATA") {
    dirs_out.push(PathBuf::from(appdata).join(r"Mozilla\Firefox"));
  }
  #[cfg(target_os = "linux")]
  if let Some(home) = dirs::home_dir() {
    dirs_out.push(home.join(".mozilla/firefox"));
  }
  dirs_out
}

fn firefox_policy_paths() -> Vec<PathBuf> {
  #[cfg(target_os = "windows")]
  {
    vec![
      PathBuf::from(r"C:\Program Files\Mozilla Firefox\distribution\policies.json"),
      PathBuf::from(r"C:\Program Files (x86)\Mozilla Firefox\distribution\policies.json"),
    ]
  }
  #[cfg(target_os = "macos")]
  {
    vec![PathBuf::from(
      "/Applications/Firefox.app/Contents/Resources/distribution/policies.json",
    )]
  }
  #[cfg(target_os = "linux")]
  {
    vec![
      PathBuf::from("/etc/firefox/policies/policies.json"),
      PathBuf::from("/usr/lib/firefox/distribution/policies.json"),
      PathBuf::from("/usr/lib64/firefox/distribution/policies.json"),
    ]
  }
  #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
  {
    Vec::new()
  }
}

fn is_safe_locale_segment(locale: &str) -> bool {
  !locale.is_empty()
    && locale.len() <= 32
    && locale
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Resolve a Chromium manifest `"name"` value, translating `__MSG_<key>__`
/// placeholders via `<ver_dir>/_locales/<default_locale>/messages.json`.
pub fn resolve_localized_extension_name(
  ver_dir: &Path,
  raw_name: &str,
  default_locale: Option<&str>,
) -> String {
  let trimmed = raw_name.trim();
  let Some(msg_key) = trimmed
    .strip_prefix("__MSG_")
    .and_then(|rest| rest.strip_suffix("__"))
  else {
    return trimmed.to_string();
  };
  if msg_key.is_empty() {
    return trimmed.to_string();
  }

  let mut locales = Vec::new();
  if let Some(loc) = default_locale
    && is_safe_locale_segment(loc)
  {
    locales.push(loc);
  }
  for fallback in ["en", "en_US"] {
    if !locales.contains(&fallback) {
      locales.push(fallback);
    }
  }

  for locale in locales {
    let messages_path = ver_dir.join("_locales").join(locale).join("messages.json");
    let Some(content) = read_bounded_string(&messages_path, MAX_BROWSER_CONFIG_BYTES) else {
      continue;
    };
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&content) else {
      continue;
    };
    // Chrome i18n message keys are matched case-insensitively.
    for (k, v) in &map {
      if k.eq_ignore_ascii_case(msg_key)
        && let Some(msg) = v.get("message").and_then(Value::as_str)
        && !msg.trim().is_empty()
      {
        return msg.trim().to_string();
      }
    }
  }

  trimmed.to_string()
}

fn is_official_chromium_store_update_url(update_url: &str) -> bool {
  let lower = update_url.trim().to_ascii_lowercase();
  OFFICIAL_CHROMIUM_UPDATE_URL_PREFIXES
    .iter()
    .any(|prefix| lower.starts_with(prefix))
}

fn is_non_official_chromium_update_url(update_url: &str) -> bool {
  let trimmed = update_url.trim();
  if trimmed.is_empty() {
    return false;
  }
  let lower = trimmed.to_ascii_lowercase();
  if !lower.starts_with("http://") && !lower.starts_with("https://") {
    return false;
  }
  !is_official_chromium_store_update_url(&lower)
}

fn is_non_official_firefox_update_url(update_url: &str) -> bool {
  let trimmed = update_url.trim();
  if trimmed.is_empty() {
    return false;
  }
  let lower = trimmed.to_ascii_lowercase();
  let rest = lower
    .strip_prefix("https://")
    .or_else(|| lower.strip_prefix("http://"));
  let Some(after_scheme) = rest else {
    return false;
  };
  let host = after_scheme
    .split(['/', ':', '?'])
    .next()
    .unwrap_or_default();
  !host.is_empty() && !OFFICIAL_FIREFOX_UPDATE_HOSTS.contains(&host)
}

fn matches_bad_extension_name(name: &str) -> bool {
  let lower = name.to_ascii_lowercase();
  KNOWN_BAD_EXTENSIONS.iter().any(|pat| lower.contains(pat))
}

fn is_known_bad_extension_id_or_name(ext_id: &str, name: &str) -> bool {
  let id_lower = ext_id.trim().to_ascii_lowercase();
  KNOWN_BAD_EXTENSION_IDS.contains(&id_lower.as_str())
    || matches_bad_extension_name(&id_lower)
    || matches_bad_extension_name(name)
}

fn matches_hijack_url(url: &str) -> bool {
  let lower = url.to_ascii_lowercase();
  KNOWN_HIJACK_URL_PATTERNS
    .iter()
    .any(|pat| lower.contains(pat))
}

fn is_loopback_url_or_host(value: &str) -> bool {
  let lower = value.trim().to_ascii_lowercase();
  lower.starts_with("http://127.0.0.1")
    || lower.starts_with("https://127.0.0.1")
    || lower.starts_with("http://localhost")
    || lower.starts_with("https://localhost")
    || lower.starts_with("127.0.0.1")
    || lower.starts_with("localhost:")
    || lower == "localhost"
    || lower.contains("=127.0.0.1")
    || lower.contains("=localhost")
}

/// Scan a Chromium `Extensions/` directory for known adware/hijacker extensions
/// (resolving `__MSG_*__` localized names via `_locales/*/messages.json`) and
/// extensions declaring non-official-store `update_url` endpoints.
pub fn scan_chromium_extensions(ext_dir: &Path) -> Vec<String> {
  let Ok(root_meta) = std::fs::symlink_metadata(ext_dir) else {
    return Vec::new();
  };
  if is_symlink_or_reparse(&root_meta) || !root_meta.file_type().is_dir() {
    return Vec::new();
  }
  let Ok(entries) = std::fs::read_dir(ext_dir) else {
    return Vec::new();
  };

  let mut bad_extensions: Vec<String> = Vec::new();

  for entry in entries.flatten() {
    let ext_path = entry.path();
    let Ok(ext_meta) = std::fs::symlink_metadata(&ext_path) else {
      continue;
    };
    if is_symlink_or_reparse(&ext_meta) || !ext_meta.file_type().is_dir() {
      continue;
    }

    let ext_id = entry.file_name().to_string_lossy().into_owned();
    let Ok(version_entries) = std::fs::read_dir(&ext_path) else {
      continue;
    };

    let mut version_dirs: Vec<PathBuf> = version_entries
      .flatten()
      .map(|e| e.path())
      .filter(|p| {
        std::fs::symlink_metadata(p)
          .is_ok_and(|m| !is_symlink_or_reparse(&m) && m.file_type().is_dir())
      })
      .collect();
    // Inspect highest version directory first so stale versions are ignored once a valid manifest is parsed.
    version_dirs.sort();
    version_dirs.reverse();

    for ver_dir in version_dirs.into_iter().take(MAX_VERSIONS_PER_EXTENSION) {
      let manifest_path = ver_dir.join("manifest.json");
      let Some(content) = read_bounded_string(&manifest_path, MAX_BROWSER_CONFIG_BYTES) else {
        continue;
      };
      let Ok(manifest) = serde_json::from_str::<Value>(&content) else {
        continue;
      };

      let raw_name = manifest
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default();
      let default_locale = manifest.get("default_locale").and_then(Value::as_str);
      let resolved_name = resolve_localized_extension_name(&ver_dir, raw_name, default_locale);
      let update_url = manifest
        .get("update_url")
        .and_then(Value::as_str)
        .unwrap_or_default();

      let name_bad = is_known_bad_extension_id_or_name(&ext_id, &resolved_name);
      let non_store_update = is_non_official_chromium_update_url(update_url);

      if name_bad && non_store_update {
        bad_extensions.push(format!(
          "{} ({ext_id}) [non-store update_url: {update_url}]",
          resolved_name.to_ascii_lowercase()
        ));
      } else if name_bad {
        bad_extensions.push(format!("{} ({ext_id})", resolved_name.to_ascii_lowercase()));
      } else if non_store_update {
        let display = if resolved_name.is_empty() {
          "unnamed extension"
        } else {
          resolved_name.as_str()
        };
        bad_extensions.push(format!(
          "{display} ({ext_id}) [non-store update_url: {update_url}]"
        ));
      }
      break;
    }
  }

  bad_extensions
}

/// Scan a Chromium `Preferences` JSON file using `serde_json` for known hijacker
/// search engine, homepage, or startup URLs.
pub fn scan_preferences_for_hijack(prefs_path: &Path) -> Vec<String> {
  let Some(content) = read_bounded_string(prefs_path, MAX_BROWSER_CONFIG_BYTES) else {
    return Vec::new();
  };
  let Ok(root) = serde_json::from_str::<Value>(&content) else {
    return Vec::new();
  };

  let mut hijack_signs: Vec<String> = Vec::new();

  // Structured Chromium default search provider path + top-level `search_url` fallback.
  let nested_search_url = root
    .get("default_search_provider_data")
    .and_then(|v| v.get("template_url_data"))
    .and_then(|v| v.get("url"))
    .and_then(Value::as_str);
  let top_search_url = root.get("search_url").and_then(Value::as_str);

  for search_url in [nested_search_url, top_search_url].into_iter().flatten() {
    if matches_hijack_url(search_url) {
      let msg = format!("Search engine hijacked to: {search_url}");
      if !hijack_signs.contains(&msg) {
        hijack_signs.push(msg);
      }
    }
  }

  if let Some(homepage) = root.get("homepage").and_then(Value::as_str)
    && matches_hijack_url(homepage)
  {
    hijack_signs.push(format!("Homepage hijacked to: {homepage}"));
  }

  if let Some(startup_urls) = root
    .get("session")
    .and_then(|s| s.get("startup_urls"))
    .and_then(Value::as_array)
  {
    for url in startup_urls.iter().filter_map(Value::as_str) {
      if matches_hijack_url(url) {
        hijack_signs.push(format!("Startup URL hijacked to: {url}"));
      }
    }
  }

  hijack_signs
}

/// Scan a Firefox profile's `extensions.json` for known adware add-ons or
/// non-Mozilla external `updateURL` endpoints.
pub fn scan_firefox_extensions(extensions_json_path: &Path) -> Vec<String> {
  let Some(content) = read_bounded_string(extensions_json_path, MAX_BROWSER_CONFIG_BYTES) else {
    return Vec::new();
  };
  let Ok(root) = serde_json::from_str::<Value>(&content) else {
    return Vec::new();
  };
  let Some(addons) = root.get("addons").and_then(Value::as_array) else {
    return Vec::new();
  };

  let mut bad = Vec::new();
  for addon in addons {
    // Ignore built-in/system Firefox components (`app-builtin`, `app-system-defaults`).
    let location = addon
      .get("location")
      .and_then(Value::as_str)
      .unwrap_or_default();
    if matches!(location, "app-builtin" | "app-system-defaults") {
      continue;
    }

    let id = addon
      .get("id")
      .and_then(Value::as_str)
      .unwrap_or("unknown-addon");
    let name = addon
      .get("defaultLocale")
      .and_then(|l| l.get("name"))
      .and_then(Value::as_str)
      .or_else(|| addon.get("name").and_then(Value::as_str))
      .unwrap_or_default();
    let update_url = addon
      .get("updateURL")
      .and_then(Value::as_str)
      .unwrap_or_default();

    let name_bad = is_known_bad_extension_id_or_name(id, name);
    let non_official = is_non_official_firefox_update_url(update_url);

    if name_bad && non_official {
      bad.push(format!(
        "Firefox: {} ({id}) [non-store updateURL: {update_url}]",
        name.to_ascii_lowercase()
      ));
    } else if name_bad {
      bad.push(format!("Firefox: {} ({id})", name.to_ascii_lowercase()));
    } else if non_official {
      let display = if name.is_empty() { id } else { name };
      bad.push(format!(
        "Firefox: {display} ({id}) [non-store updateURL: {update_url}]"
      ));
    }
  }

  bad
}

/// Scan a Firefox `distribution/policies.json` file for forced extensions,
/// homepage/search overrides, or proxy policy entries.
pub fn scan_firefox_policies(policies_json_path: &Path) -> Vec<BrowserPolicyEntry> {
  let Some(content) = read_bounded_string(policies_json_path, MAX_BROWSER_CONFIG_BYTES) else {
    return Vec::new();
  };
  let Ok(root) = serde_json::from_str::<Value>(&content) else {
    return Vec::new();
  };
  let Some(policies) = root.get("policies").and_then(Value::as_object) else {
    return Vec::new();
  };

  let source = policies_json_path.display().to_string();
  let mut entries = Vec::new();

  if let Some(ext_settings) = policies.get("ExtensionSettings").and_then(Value::as_object) {
    for (ext_id, cfg) in ext_settings {
      let mode = cfg
        .get("installation_mode")
        .and_then(Value::as_str)
        .unwrap_or_default();
      if matches!(mode, "force_installed" | "normal_installed") {
        let url = cfg
          .get("install_url")
          .and_then(Value::as_str)
          .unwrap_or_default();
        entries.push(BrowserPolicyEntry {
          browser: "firefox".into(),
          source: source.clone(),
          key_name: "ExtensionSettings".into(),
          value: if url.is_empty() {
            format!("{ext_id} ({mode})")
          } else {
            format!("{ext_id} ({mode}: {url})")
          },
        });
      }
    }
  }

  if let Some(install_list) = policies
    .get("Extensions")
    .and_then(|e| e.get("Install"))
    .and_then(Value::as_array)
  {
    for item in install_list.iter().filter_map(Value::as_str) {
      entries.push(BrowserPolicyEntry {
        browser: "firefox".into(),
        source: source.clone(),
        key_name: "Extensions.Install".into(),
        value: item.to_string(),
      });
    }
  }

  if let Some(homepage) = policies
    .get("Homepage")
    .and_then(|h| h.get("URL"))
    .and_then(Value::as_str)
    && !homepage.trim().is_empty()
  {
    entries.push(BrowserPolicyEntry {
      browser: "firefox".into(),
      source: source.clone(),
      key_name: "Homepage.URL".into(),
      value: homepage.to_string(),
    });
  }

  if let Some(default_search) = policies
    .get("SearchEngines")
    .and_then(|s| s.get("Default"))
    .and_then(Value::as_str)
    && !default_search.trim().is_empty()
  {
    entries.push(BrowserPolicyEntry {
      browser: "firefox".into(),
      source: source.clone(),
      key_name: "SearchEngines.Default".into(),
      value: default_search.to_string(),
    });
  }

  if let Some(proxy_obj) = policies.get("Proxy").and_then(Value::as_object) {
    if let Some(pac) = proxy_obj.get("AutoConfigURL").and_then(Value::as_str)
      && !pac.trim().is_empty()
    {
      entries.push(BrowserPolicyEntry {
        browser: "firefox".into(),
        source: source.clone(),
        key_name: "Proxy.AutoConfigURL".into(),
        value: pac.to_string(),
      });
    }
    if let Some(http_proxy) = proxy_obj.get("HTTPProxy").and_then(Value::as_str)
      && !http_proxy.trim().is_empty()
    {
      entries.push(BrowserPolicyEntry {
        browser: "firefox".into(),
        source,
        key_name: "Proxy.HTTPProxy".into(),
        value: http_proxy.to_string(),
      });
    }
  }

  entries
}

/// Extract `(pref_name, raw_value)` from a Firefox `user_pref("key", value);` line.
fn parse_firefox_user_pref_line(line: &str) -> Option<(&str, &str)> {
  let trimmed = line.trim();
  let inner = trimmed
    .strip_prefix("user_pref(")?
    .strip_suffix(");")
    .or_else(|| trimmed.strip_prefix("user_pref(")?.strip_suffix(')'))?;
  let inner = inner.trim();
  let after_open_quote = inner.strip_prefix('"')?;
  let key_end = after_open_quote.find('"')?;
  let key = &after_open_quote[..key_end];
  let rest = after_open_quote[key_end + 1..].trim();
  let val = rest.strip_prefix(',')?.trim();
  Some((key, val))
}

/// Scan a Firefox profile's `user.js` for persistent homepage, search engine,
/// or rogue localhost/PAC proxy overrides.
pub fn scan_firefox_user_js(user_js_path: &Path) -> Vec<String> {
  let Some(content) = read_bounded_string(user_js_path, MAX_BROWSER_CONFIG_BYTES) else {
    return Vec::new();
  };

  let mut findings = Vec::new();
  for line in content.lines() {
    let Some((key, raw_val)) = parse_firefox_user_pref_line(line) else {
      continue;
    };
    let unquoted = raw_val.trim_matches('"');
    match key {
      "browser.startup.homepage" | "keyword.URL" if matches_hijack_url(unquoted) => {
        findings.push(format!("Firefox user.js {key} hijacked to: {unquoted}"));
      }
      "browser.search.defaultenginename" | "browser.search.selectedEngine"
        if matches_hijack_url(unquoted) || matches_bad_extension_name(unquoted) =>
      {
        findings.push(format!("Firefox user.js {key} hijacked to: {unquoted}"));
      }
      "network.proxy.autoconfig_url"
        if is_loopback_url_or_host(unquoted) || matches_hijack_url(unquoted) =>
      {
        findings.push(format!(
          "Firefox user.js network.proxy.autoconfig_url hijacked to: {unquoted}"
        ));
      }
      "network.proxy.http" | "network.proxy.ssl" if is_loopback_url_or_host(unquoted) => {
        findings.push(format!(
          "Firefox user.js {key} points to loopback proxy: {unquoted}"
        ));
      }
      _ => {}
    }
  }

  findings
}

/// Parse macOS `/usr/bin/profiles status -type enrollment` output into a
/// [`DeviceManagementStatus`].
pub fn parse_macos_enrollment_status(stdout: &str) -> DeviceManagementStatus {
  let mut sources = Vec::new();
  for line in stdout.lines() {
    let trimmed = line.trim();
    if let Some(val) = trimmed.strip_prefix("Enrolled via DEP:")
      && val.trim().to_ascii_lowercase().starts_with("yes")
    {
      sources.push("macOS Automated Device Enrollment (DEP)".to_string());
    } else if let Some(val) = trimmed.strip_prefix("MDM enrollment:")
      && val.trim().to_ascii_lowercase().starts_with("yes")
    {
      sources.push("macOS MDM enrollment".to_string());
    }
  }

  if sources.is_empty() {
    DeviceManagementStatus::Unmanaged
  } else {
    DeviceManagementStatus::Managed { sources }
  }
}

/// Pure helper classifying Windows corporate management posture from domain,
/// `Win32_ComputerSystem.DomainRole`, Entra ID join subkeys, and active MDM
/// enrollments (`HKLM\SOFTWARE\Microsoft\Enrollments`).
pub fn classify_windows_management_signals(
  domain_name: Option<&str>,
  domain_role: Option<u16>,
  entra_join_subkeys: usize,
  active_mdm_enrollments: usize,
) -> DeviceManagementStatus {
  let mut sources = Vec::new();

  // Win32_ComputerSystem.DomainRole:
  // 0 = Standalone Workstation, 1 = Member Workstation,
  // 2 = Standalone Server, 3 = Member Server, 4/5 = Domain Controller.
  let role_joined = matches!(domain_role, Some(1 | 3 | 4 | 5));
  let domain_non_empty = domain_name
    .map(str::trim)
    .is_some_and(|d| !d.is_empty() && !d.eq_ignore_ascii_case("WORKGROUP"));
  if role_joined || domain_non_empty {
    sources.push("Active Directory domain join".to_string());
  }
  if entra_join_subkeys > 0 {
    sources.push("Microsoft Entra ID join".to_string());
  }
  if active_mdm_enrollments > 0 {
    sources.push("Windows MDM enrollment".to_string());
  }

  if sources.is_empty() {
    DeviceManagementStatus::Unmanaged
  } else {
    DeviceManagementStatus::Managed { sources }
  }
}

/// Run a read-only macOS probe subprocess with a strict timeout and bounded
/// stdout capture, killing the child if it exceeds `timeout`.
#[cfg(target_os = "macos")]
pub(crate) fn run_macos_probe_bounded(
  program: &str,
  args: &[&str],
  timeout: std::time::Duration,
) -> Option<String> {
  use std::process::{Command, Stdio};
  use std::time::Instant;

  const MAX_PROBE_BYTES: u64 = 1024 * 1024;

  let mut child = Command::new(program)
    .args(args)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null())
    .spawn()
    .ok()?;

  let stdout = child.stdout.take()?;
  let reader = std::thread::spawn(move || {
    let mut buf = Vec::new();
    let _ = stdout.take(MAX_PROBE_BYTES).read_to_end(&mut buf);
    buf
  });

  let deadline = Instant::now() + timeout;
  loop {
    match child.try_wait() {
      Ok(Some(status)) => {
        let bytes = reader.join().ok()?;
        return status
          .success()
          .then(|| String::from_utf8_lossy(&bytes).into_owned());
      }
      Ok(None) => {
        if Instant::now() >= deadline {
          let _ = child.kill();
          let _ = child.wait();
          return None;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
      }
      Err(_) => {
        let _ = child.kill();
        let _ = child.wait();
        return None;
      }
    }
  }
}

/// Detect whether the current host is corporate-managed (Active Directory,
/// Entra ID, or MDM enrolled) using read-only, zero-shell OS queries.
pub fn detect_device_management_status() -> DeviceManagementStatus {
  #[cfg(target_os = "macos")]
  {
    let output = run_macos_probe_bounded(
      "/usr/bin/profiles",
      &["status", "-type", "enrollment"],
      std::time::Duration::from_secs(5),
    );
    match output {
      Some(text) => parse_macos_enrollment_status(&text),
      None => DeviceManagementStatus::Unmanaged,
    }
  }

  #[cfg(target_os = "windows")]
  {
    use winreg::RegKey;
    use winreg::enums::HKEY_LOCAL_MACHINE;

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let domain_name = hklm
      .open_subkey(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters")
      .ok()
      .and_then(|k| k.get_value::<String, _>("Domain").ok());

    let domain_role = crate::platform::windows::wmi_diag::get_computer_system()
      .ok()
      .and_then(|rows| rows.into_iter().next())
      .and_then(|cs| cs.domain_role);

    let entra_join_subkeys = hklm
      .open_subkey(r"SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo")
      .ok()
      .map(|k| k.enum_keys().flatten().count())
      .unwrap_or(0);

    let mut active_mdm_enrollments = 0usize;
    if let Ok(enrollments) = hklm.open_subkey(r"SOFTWARE\Microsoft\Enrollments") {
      for sub_name in enrollments.enum_keys().flatten() {
        if let Ok(sub) = enrollments.open_subkey(&sub_name) {
          let state: u32 = sub.get_value("EnrollmentState").unwrap_or(0);
          let has_identity = sub
            .get_value::<String, _>("UPN")
            .ok()
            .is_some_and(|s| !s.trim().is_empty())
            || sub
              .get_value::<String, _>("ProviderID")
              .ok()
              .is_some_and(|s| !s.trim().is_empty());
          if state == 1 && has_identity {
            active_mdm_enrollments += 1;
          }
        }
      }
    }

    classify_windows_management_signals(
      domain_name.as_deref(),
      domain_role,
      entra_join_subkeys,
      active_mdm_enrollments,
    )
  }

  #[cfg(not(any(target_os = "macos", target_os = "windows")))]
  {
    DeviceManagementStatus::Unmanaged
  }
}

fn is_sensitive_policy_key(key_name: &str) -> bool {
  key_name.eq_ignore_ascii_case("CloudManagementEnrollmentToken")
}

/// Format a [`PlistValue`] into a concise single-line evidence string.
fn summarize_plist_value(val: &PlistValue) -> String {
  match val {
    PlistValue::String(s) | PlistValue::Opaque(s) => s.clone(),
    PlistValue::Integer(n) => n.to_string(),
    PlistValue::Bool(b) => b.to_string(),
    PlistValue::Array(items) => items
      .iter()
      .take(4)
      .map(summarize_plist_value)
      .collect::<Vec<_>>()
      .join(", "),
    PlistValue::Dict(map) => format!("{} key(s)", map.len()),
  }
}

/// Parse an XML plist from macOS `/Library/Managed Preferences` for browser
/// policy hijacking keys.
pub fn parse_macos_managed_prefs_plist(
  browser: &str,
  source: &str,
  xml: &str,
) -> Vec<BrowserPolicyEntry> {
  let Ok(root) = parse_xml_plist(xml) else {
    return Vec::new();
  };
  let Some(dict) = root.as_dict() else {
    return Vec::new();
  };

  let mut entries = Vec::new();
  for key_name in MONITORED_CHROMIUM_POLICY_KEYS {
    let Some(val) = dict.get(*key_name) else {
      continue;
    };
    let is_non_empty = match val {
      PlistValue::String(s) | PlistValue::Opaque(s) => !s.trim().is_empty(),
      PlistValue::Array(arr) => !arr.is_empty(),
      PlistValue::Dict(map) => !map.is_empty(),
      PlistValue::Bool(b) => *b,
      PlistValue::Integer(n) => *n != 0,
    };
    if is_non_empty {
      entries.push(BrowserPolicyEntry {
        browser: browser.to_string(),
        source: source.to_string(),
        key_name: (*key_name).to_string(),
        value: if is_sensitive_policy_key(key_name) {
          "<redacted>".to_string()
        } else {
          summarize_plist_value(val)
        },
      });
    }
  }
  entries
}

/// Parse macOS `/usr/sbin/scutil --proxy` output into a [`ProxySnapshot`].
pub fn parse_macos_scutil_proxy(stdout: &str) -> ProxySnapshot {
  let mut pac_enabled = false;
  let mut pac_url: Option<String> = None;
  let mut http_enabled = false;
  let mut http_host: Option<String> = None;
  let mut http_port: Option<String> = None;
  let mut https_enabled = false;
  let mut https_host: Option<String> = None;
  let mut https_port: Option<String> = None;

  for line in stdout.lines() {
    let Some((k, v)) = line.split_once(':') else {
      continue;
    };
    let key = k.trim();
    let val = v.trim();
    match key {
      "ProxyAutoConfigEnable" => pac_enabled = val == "1",
      "ProxyAutoConfigURLString" if !val.is_empty() => pac_url = Some(val.to_string()),
      "HTTPEnable" => http_enabled = val == "1",
      "HTTPProxy" if !val.is_empty() => http_host = Some(val.to_string()),
      "HTTPPort" if !val.is_empty() => http_port = Some(val.to_string()),
      "HTTPSEnable" => https_enabled = val == "1",
      "HTTPSProxy" if !val.is_empty() => https_host = Some(val.to_string()),
      "HTTPSPort" if !val.is_empty() => https_port = Some(val.to_string()),
      _ => {}
    }
  }

  let proxy_enabled = http_enabled || https_enabled;
  let proxy_server = if http_enabled {
    http_host.map(|h| match http_port {
      Some(p) => format!("{h}:{p}"),
      None => h,
    })
  } else if https_enabled {
    https_host.map(|h| match https_port {
      Some(p) => format!("{h}:{p}"),
      None => h,
    })
  } else {
    None
  };

  ProxySnapshot {
    auto_config_url: if pac_enabled { pac_url } else { None },
    proxy_enabled,
    proxy_server,
  }
}

/// Collect live browser enterprise policies on the current OS (read-only).
fn collect_live_browser_policies() -> Vec<BrowserPolicyEntry> {
  let mut entries = Vec::new();

  // Firefox `distribution/policies.json` (cross-platform)
  for policy_path in firefox_policy_paths() {
    if policy_path.is_file() {
      entries.extend(scan_firefox_policies(&policy_path));
    }
  }

  #[cfg(target_os = "windows")]
  {
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    let targets = [
      (
        "chrome",
        "HKLM",
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Google\Chrome",
      ),
      (
        "chrome",
        "HKCU",
        HKEY_CURRENT_USER,
        r"SOFTWARE\Policies\Google\Chrome",
      ),
      (
        "edge",
        "HKLM",
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Microsoft\Edge",
      ),
      (
        "edge",
        "HKCU",
        HKEY_CURRENT_USER,
        r"SOFTWARE\Policies\Microsoft\Edge",
      ),
      (
        "brave",
        "HKLM",
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\BraveSoftware\Brave",
      ),
      (
        "brave",
        "HKCU",
        HKEY_CURRENT_USER,
        r"SOFTWARE\Policies\BraveSoftware\Brave",
      ),
    ];

    for (browser, hive_label, hive, subkey_path) in targets {
      let Ok(key) = RegKey::predef(hive).open_subkey(subkey_path) else {
        continue;
      };
      let source = format!(r"{hive_label}\{subkey_path}");

      // Subkey-backed list policies (`ExtensionInstallForcelist`, `RestoreOnStartupURLs`)
      for list_subkey in ["ExtensionInstallForcelist", "RestoreOnStartupURLs"] {
        if let Ok(sub) = key.open_subkey(list_subkey) {
          let vals: Vec<String> = sub
            .enum_values()
            .flatten()
            .map(|(_, v)| v.to_string())
            .filter(|s| !s.trim().is_empty())
            .collect();
          if !vals.is_empty() {
            entries.push(BrowserPolicyEntry {
              browser: browser.to_string(),
              source: source.clone(),
              key_name: list_subkey.to_string(),
              value: vals.join(", "),
            });
          }
        }
      }

      // Value-backed policies
      for val_name in [
        "ExtensionSettings",
        "HomepageLocation",
        "DefaultSearchProviderSearchURL",
        "DefaultSearchProviderName",
        "CloudManagementEnrollmentToken",
        "NewTabPageLocation",
      ] {
        if let Ok(val) = key.get_value::<String, _>(val_name)
          && !val.trim().is_empty()
        {
          entries.push(BrowserPolicyEntry {
            browser: browser.to_string(),
            source: source.clone(),
            key_name: val_name.to_string(),
            value: if is_sensitive_policy_key(val_name) {
              "<redacted>".to_string()
            } else {
              val
            },
          });
        }
      }
      for dword_name in [
        "DefaultSearchProviderEnabled",
        "RestoreOnStartup",
        "HomepageIsNewTabPage",
      ] {
        if let Ok(val) = key.get_value::<u32, _>(dword_name)
          && (dword_name != "DefaultSearchProviderEnabled" || val != 0)
        {
          entries.push(BrowserPolicyEntry {
            browser: browser.to_string(),
            source: source.clone(),
            key_name: dword_name.to_string(),
            value: val.to_string(),
          });
        }
      }
    }
  }

  #[cfg(target_os = "macos")]
  {
    let mut managed_dirs = vec![PathBuf::from("/Library/Managed Preferences")];
    if let Ok(user) = std::env::var("USER")
      && is_safe_locale_segment(&user)
    {
      managed_dirs.push(PathBuf::from("/Library/Managed Preferences").join(user));
    }

    let browser_plists = [
      ("chrome", "com.google.Chrome.plist"),
      ("edge", "com.microsoft.Edge.plist"),
      ("brave", "com.brave.Browser.plist"),
      ("firefox", "org.mozilla.firefox.plist"),
    ];

    for dir in managed_dirs {
      for (browser, filename) in browser_plists {
        let path = dir.join(filename);
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
          continue;
        };
        if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
          continue;
        }
        // Prefer direct XML plist read; fall back to bounded `plutil -convert xml1`
        // for binary `bplist00` preference files.
        let xml_opt = read_bounded_string(&path, MAX_BROWSER_CONFIG_BYTES)
          .filter(|s| s.trim_start().starts_with('<'))
          .or_else(|| {
            let path_str = path.to_str()?;
            run_macos_probe_bounded(
              "/usr/bin/plutil",
              &["-convert", "xml1", "-o", "-", path_str],
              std::time::Duration::from_secs(3),
            )
          });
        if let Some(xml) = xml_opt {
          entries.extend(parse_macos_managed_prefs_plist(
            browser,
            &path.display().to_string(),
            &xml,
          ));
        }
      }
    }
  }

  entries
}

/// Collect live system proxy / PAC configuration (read-only).
fn collect_live_proxy_snapshot() -> ProxySnapshot {
  #[cfg(target_os = "windows")]
  {
    use winreg::RegKey;
    use winreg::enums::HKEY_CURRENT_USER;

    let Ok(key) = RegKey::predef(HKEY_CURRENT_USER)
      .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings")
    else {
      return ProxySnapshot::default();
    };
    let auto_config_url = key
      .get_value::<String, _>("AutoConfigURL")
      .ok()
      .map(|s| s.trim().to_string())
      .filter(|s| !s.is_empty());
    let proxy_enabled = key.get_value::<u32, _>("ProxyEnable").unwrap_or(0) != 0;
    let proxy_server = key
      .get_value::<String, _>("ProxyServer")
      .ok()
      .map(|s| s.trim().to_string())
      .filter(|s| !s.is_empty());

    ProxySnapshot {
      auto_config_url,
      proxy_enabled,
      proxy_server,
    }
  }

  #[cfg(target_os = "macos")]
  {
    run_macos_probe_bounded(
      "/usr/sbin/scutil",
      &["--proxy"],
      std::time::Duration::from_secs(3),
    )
    .map(|out| parse_macos_scutil_proxy(&out))
    .unwrap_or_default()
  }

  #[cfg(not(any(target_os = "windows", target_os = "macos")))]
  {
    ProxySnapshot::default()
  }
}

fn is_hkcu_policy_source(source: &str) -> bool {
  let lower = source.trim().to_ascii_lowercase();
  lower.starts_with(r"hkcu\") || lower.starts_with(r"hkey_current_user\")
}

fn has_unhijack_target_hkcu_key(browser: &str, entries: &[&BrowserPolicyEntry]) -> bool {
  let target_keys = match browser {
    "chrome" => CHROME_UNHIJACK_HKCU_KEYS,
    "edge" => EDGE_UNHIJACK_HKCU_KEYS,
    _ => return false,
  };
  entries.iter().any(|entry| {
    is_hkcu_policy_source(&entry.source)
      && target_keys
        .iter()
        .any(|k| entry.key_name.eq_ignore_ascii_case(k))
  })
}

fn forcelist_has_untrusted_or_malicious_entry(value: &str) -> bool {
  for raw_item in value.split(',') {
    let item = raw_item.trim();
    if item.is_empty() {
      continue;
    }
    let (ext_id_raw, update_url_opt) = match item.split_once(';') {
      Some((id, url)) => (id.trim(), Some(url.trim())),
      None => (item, None),
    };
    if is_known_bad_extension_id_or_name(ext_id_raw, "") {
      return true;
    }
    if let Some(url) = update_url_opt
      && !url.is_empty()
      && !is_official_chromium_store_update_url(url)
    {
      return true;
    }
  }
  false
}

fn policy_entry_is_store_hosted_forcelist_only(entry: &BrowserPolicyEntry) -> bool {
  entry
    .key_name
    .eq_ignore_ascii_case("ExtensionInstallForcelist")
    && !forcelist_has_untrusted_or_malicious_entry(&entry.value)
}

fn policy_confirms_active_hijack(entry: &BrowserPolicyEntry) -> bool {
  matches_hijack_url(&entry.value)
    || (entry
      .key_name
      .eq_ignore_ascii_case("ExtensionInstallForcelist")
      && forcelist_has_untrusted_or_malicious_entry(&entry.value))
    || (entry.key_name.eq_ignore_ascii_case("ExtensionSettings")
      && matches_hijack_url(&entry.value))
}

/// Pure analyzer mapping enterprise browser policy observations and proxy
/// snapshots into [`Issue`]s while enforcing the corporate MDM guardrail.
///
/// - On [`DeviceManagementStatus::Unmanaged`] hosts, store-hosted-only
///   `ExtensionInstallForcelist` policies and standalone loopback proxies
///   emit read-only review/info notices (`severity: 2`, `fix_package_id: None`)
///   without canonical hijack trigger strings. Confirmed hijack policies and
///   confirmed hijack/redirect proxies emit `severity: 0`, with `unhijack`
///   or `hijack-proxy.reset` packages attached only when their exact targets
///   are present/confirmed.
/// - On [`DeviceManagementStatus::Managed`] hosts, emits ONLY an informational
///   read-only notice (`severity: 2`, `fix_package_id: None`) and omits consumer
///   hijack trigger strings so downstream signature-pack evaluation never
///   suggests stripping legitimate corporate IT policies.
pub fn analyze_policies_and_proxy(
  management: &DeviceManagementStatus,
  policies: &[BrowserPolicyEntry],
  proxy: &ProxySnapshot,
) -> Vec<Issue> {
  analyze_policies_and_proxy_with_hijack_context(management, policies, proxy, false)
}

/// Internal analyzer allowing [`check`] to pass live `Preferences` / `user.js`
/// hijack confirmation when evaluating loopback proxy configurations.
fn analyze_policies_and_proxy_with_hijack_context(
  management: &DeviceManagementStatus,
  policies: &[BrowserPolicyEntry],
  proxy: &ProxySnapshot,
  active_browser_hijack: bool,
) -> Vec<Issue> {
  let mut issues = Vec::new();

  let rogue_pac_loopback = proxy
    .auto_config_url
    .as_deref()
    .is_some_and(is_loopback_url_or_host);
  let rogue_pac_hijack = proxy
    .auto_config_url
    .as_deref()
    .is_some_and(matches_hijack_url);
  let rogue_proxy_loopback = proxy.proxy_enabled
    && proxy
      .proxy_server
      .as_deref()
      .is_some_and(is_loopback_url_or_host);
  let rogue_proxy_hijack = proxy.proxy_enabled
    && proxy
      .proxy_server
      .as_deref()
      .is_some_and(matches_hijack_url);
  let has_suspicious_proxy =
    rogue_pac_loopback || rogue_pac_hijack || rogue_proxy_loopback || rogue_proxy_hijack;

  if let DeviceManagementStatus::Managed { sources } = management {
    if !policies.is_empty() || has_suspicious_proxy {
      let mut evidence = Vec::new();
      evidence.push(format!(
        "Enterprise management detected: {}",
        sources.join(", ")
      ));
      if !policies.is_empty() {
        let mut browsers: BTreeSet<&str> = BTreeSet::new();
        for p in policies {
          browsers.insert(p.browser.as_str());
        }
        let browser_list: Vec<&str> = browsers.into_iter().collect();
        evidence.push(format!(
          "Observed {} managed browser policy setting(s) across: {}",
          policies.len(),
          browser_list.join(", ")
        ));
      }
      if has_suspicious_proxy {
        evidence.push(
          "Local proxy or PAC configuration is active on a managed device (read-only notice)"
            .to_string(),
        );
      }

      issues.push(Issue {
        id: "browser-enterprise-managed-policies".into(),
        title: "Enterprise-managed browser policies detected (read-only)".into(),
        description: format!(
          "This device is managed by an organization ({}). Browser policies and proxy settings are reported read-only and will not be modified automatically. Contact your IT administrator if these settings look unexpected.",
          sources.join(", ")
        ),
        severity: 2,
        category: "browser".into(),
        fix_package_id: None,
        evidence,
        local_details: Vec::new(),
      });
    }
    return issues;
  }

  // Unmanaged consumer device: group policies by browser and emit actionable issues
  // only when warranted; store-hosted-only ExtensionInstallForcelist stays a review notice.
  for (browser, display_name, issue_id, title, fix_pkg, canonical_forcelist) in [
    (
      "chrome",
      "Chrome",
      "browser-policy-hijack-chrome",
      "Unauthorized Chrome enterprise policies detected",
      Some("com.justfixit.browser.chrome-policies.unhijack"),
      Some(INDICATOR_CHROME_FORCELIST),
    ),
    (
      "edge",
      "Microsoft Edge",
      "browser-policy-hijack-edge",
      "Unauthorized Microsoft Edge enterprise policies detected",
      Some("com.justfixit.browser.edge-policies.unhijack"),
      Some(INDICATOR_EDGE_FORCELIST),
    ),
    (
      "brave",
      "Brave",
      "browser-policy-hijack-brave",
      "Unauthorized Brave enterprise policies detected",
      None,
      None,
    ),
    (
      "firefox",
      "Firefox",
      "browser-policy-hijack-firefox",
      "Unauthorized Firefox enterprise policies detected",
      None,
      None,
    ),
  ] {
    let matched: Vec<&BrowserPolicyEntry> =
      policies.iter().filter(|p| p.browser == browser).collect();
    if matched.is_empty() {
      continue;
    }

    let store_forcelist_only = matched
      .iter()
      .all(|entry| policy_entry_is_store_hosted_forcelist_only(entry));

    let mut evidence = Vec::new();
    let has_forcelist = matched
      .iter()
      .any(|p| p.key_name.eq_ignore_ascii_case("ExtensionInstallForcelist"));
    if !store_forcelist_only
      && has_forcelist
      && let Some(indicator) = canonical_forcelist
    {
      evidence.push(indicator.to_string());
    }
    for entry in &matched {
      if is_sensitive_policy_key(&entry.key_name) {
        evidence.push(format!("{}\\{}=<redacted>", entry.source, entry.key_name));
      } else if store_forcelist_only {
        evidence.push(format!(
          "Policy source {} defines store-hosted extension policy entry: {}",
          entry.source, entry.value
        ));
      } else {
        evidence.push(format!(
          "{}\\{} = {}",
          entry.source, entry.key_name, entry.value
        ));
      }
    }

    if store_forcelist_only {
      issues.push(Issue {
        id: issue_id.into(),
        title: format!(
          "Store-hosted {display_name} extension policy detected (review notice)"
        ),
        description: format!(
          "Found {} store-hosted ExtensionInstallForcelist policy entry(s) on an unmanaged personal computer without sideloaded update URLs or known malicious extension IDs. Reported for review only; no automatic policy removal is attached.",
          matched.len()
        ),
        severity: 2,
        category: "browser".into(),
        fix_package_id: None,
        evidence,
        local_details: Vec::new(),
      });
      continue;
    }

    let gated_fix_pkg = if has_unhijack_target_hkcu_key(browser, &matched) {
      fix_pkg.map(String::from)
    } else {
      None
    };

    issues.push(Issue {
      id: issue_id.into(),
      title: title.into(),
      description: format!(
        "Found {} enterprise policy key(s) locking browser settings on an unmanaged personal computer. Adware commonly abuses these policies to force extensions or lock search/homepage settings ('Managed by your organization').",
        matched.len()
      ),
      severity: 0,
      category: "browser".into(),
      fix_package_id: gated_fix_pkg,
      evidence,
      local_details: Vec::new(),
    });
  }

  if has_suspicious_proxy {
    let confirmed_hijack = rogue_pac_hijack
      || rogue_proxy_hijack
      || active_browser_hijack
      || policies.iter().any(policy_confirms_active_hijack);

    let mut evidence = Vec::new();
    if confirmed_hijack && rogue_pac_loopback {
      evidence.push(INDICATOR_ROGUE_LOOPBACK_PAC.to_string());
    }
    if let Some(pac) = &proxy.auto_config_url
      && (rogue_pac_loopback || rogue_pac_hijack)
    {
      evidence.push(format!("Proxy AutoConfigURL: {pac}"));
    }
    if (rogue_proxy_loopback || rogue_proxy_hijack)
      && let Some(server) = &proxy.proxy_server
    {
      evidence.push(format!("Loopback/hijack ProxyServer enabled: {server}"));
    }

    if confirmed_hijack {
      issues.push(Issue {
        id: "browser-rogue-proxy".into(),
        title: "Suspicious browser/system proxy redirection detected".into(),
        description: "Your system proxy or PAC AutoConfigURL points to a known hijacker endpoint or a loopback proxy paired with active browser hijack indicators. Adware uses rogue proxies to intercept web traffic and inject ads or search redirects.".into(),
        severity: 0,
        category: "browser".into(),
        fix_package_id: Some("com.justfixit.browser.hijack-proxy.reset".into()),
        evidence,
        local_details: Vec::new(),
      });
    } else {
      issues.push(Issue {
        id: "browser-rogue-proxy".into(),
        title: "Local loopback proxy or PAC configuration detected (info-only)".into(),
        description: "Your system proxy or PAC AutoConfigURL points to a local loopback address (127.0.0.1 / localhost) with no confirmed browser hijack indicators. This is common for local VPN clients, debugging proxies, and web filters and will not be modified automatically.".into(),
        severity: 2,
        category: "browser".into(),
        fix_package_id: None,
        evidence,
        local_details: Vec::new(),
      });
    }
  }

  issues
}

fn browser_fix_package_id() -> Option<String> {
  if cfg!(target_os = "macos") {
    Some("com.apple.macos-browser.cleaner".into())
  } else {
    None
  }
}

/// Run the full cross-platform browser extension, hijack, enterprise policy,
/// and rogue proxy check.
pub fn check() -> Vec<Issue> {
  let mut issues = Vec::new();
  let mut bad_extensions = Vec::new();
  let mut hijack_signs = Vec::new();

  // 1. Multi-profile Chromium scanning (`Default` + `Profile *`)
  for user_data_dir in chromium_user_data_dirs() {
    for profile_dir in discover_chromium_profiles(&user_data_dir) {
      let ext_dir = profile_dir.join("Extensions");
      if ext_dir.is_dir() {
        bad_extensions.extend(scan_chromium_extensions(&ext_dir));
      }
      let prefs_path = profile_dir.join("Preferences");
      if prefs_path.is_file() {
        hijack_signs.extend(scan_preferences_for_hijack(&prefs_path));
      }
    }
  }

  // 2. Multi-profile Firefox scanning (`extensions.json` + `user.js`)
  for ff_root in firefox_root_dirs() {
    for profile_dir in discover_firefox_profiles(&ff_root) {
      let ext_json = profile_dir.join("extensions.json");
      if ext_json.is_file() {
        bad_extensions.extend(scan_firefox_extensions(&ext_json));
      }
      let user_js = profile_dir.join("user.js");
      if user_js.is_file() {
        hijack_signs.extend(scan_firefox_user_js(&user_js));
      }
    }
  }

  if !bad_extensions.is_empty() {
    debug!(count = bad_extensions.len(), "bad browser extensions found");
    issues.push(Issue {
      id: "browser-bad-extensions".into(),
      title: "Suspicious browser extensions found".into(),
      description: format!(
        "Found {} browser extension(s) matching known adware patterns or non-official-store update URLs. These may be tracking your browsing, injecting ads, or slowing your browser.",
        bad_extensions.len()
      ),
      severity: 0,
      category: "browser".into(),
      fix_package_id: browser_fix_package_id(),
      evidence: bad_extensions,
      local_details: Vec::new(),
    });
  }

  let active_browser_hijack = !hijack_signs.is_empty();
  if active_browser_hijack {
    issues.push(Issue {
      id: "browser-hijacked".into(),
      title: "Browser settings hijacked".into(),
      description: "Your browser's search engine, homepage, or startup URLs have been changed to a known hijacker site. This is usually caused by unwanted software.".into(),
      severity: 0,
      category: "browser".into(),
      fix_package_id: browser_fix_package_id(),
      evidence: hijack_signs,
      local_details: Vec::new(),
    });
  }

  // 3. Enterprise browser policy & rogue proxy inspection (with corporate MDM guardrail)
  let management = detect_device_management_status();
  let policies = collect_live_browser_policies();
  let proxy = collect_live_proxy_snapshot();
  issues.extend(analyze_policies_and_proxy_with_hijack_context(
    &management,
    &policies,
    &proxy,
    active_browser_hijack,
  ));

  issues
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn discover_chromium_profiles_finds_default_and_numbered_profiles_only() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("Default")).unwrap();
    std::fs::create_dir_all(dir.path().join("Profile 1")).unwrap();
    std::fs::create_dir_all(dir.path().join("Profile 2")).unwrap();
    std::fs::create_dir_all(dir.path().join("Crashpad")).unwrap();
    std::fs::create_dir_all(dir.path().join("System Profile")).unwrap();

    let profiles = discover_chromium_profiles(dir.path());
    let names: Vec<String> = profiles
      .iter()
      .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
      .collect();
    assert_eq!(names, vec!["Default", "Profile 1", "Profile 2"]);
  }

  #[test]
  fn scan_chromium_extensions_resolves_localized_names_and_flags_non_store_update_url() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Localized adware extension (`__MSG_extName__` -> "MyWay Search Toolbar")
    let bad_ver = dir.path().join("abcdef123456").join("1.0.0");
    std::fs::create_dir_all(bad_ver.join("_locales/en")).unwrap();
    std::fs::write(
      bad_ver.join("manifest.json"),
      r#"{
        "name": "__MSG_extName__",
        "default_locale": "en",
        "version": "1.0.0",
        "update_url": "https://clients2.google.com/service/update2/crx"
      }"#,
    )
    .unwrap();
    std::fs::write(
      bad_ver.join("_locales/en/messages.json"),
      "\u{FEFF}{\"extname\": {\"message\": \"MyWay Search Helper\"}}",
    )
    .unwrap();

    // 2. Non-official-store `update_url` extension with benign-looking name
    let sideload_ver = dir.path().join("sideload9999").join("2.1.0");
    std::fs::create_dir_all(&sideload_ver).unwrap();
    std::fs::write(
      sideload_ver.join("manifest.json"),
      r#"{
        "name": "PDF Helper Plus",
        "version": "2.1.0",
        "update_url": "https://updates.rogue-cdn.invalid/ext.xml"
      }"#,
    )
    .unwrap();

    // 3. Clean Chrome Web Store extension
    let good_ver = dir.path().join("zyxwv987654").join("2.3.4");
    std::fs::create_dir_all(&good_ver).unwrap();
    std::fs::write(
      good_ver.join("manifest.json"),
      r#"{
        "name": "uBlock Origin",
        "version": "2.3.4",
        "update_url": "https://clients2.google.com/service/update2/crx"
      }"#,
    )
    .unwrap();

    let found = scan_chromium_extensions(dir.path());
    assert_eq!(found.len(), 2, "expected 2 findings, got {found:?}");
    assert!(
      found
        .iter()
        .any(|f| f.contains("myway search helper") && f.contains("abcdef123456"))
    );
    assert!(
      found
        .iter()
        .any(|f| f.contains("non-store update_url") && f.contains("sideload9999"))
    );
  }

  #[test]
  fn scan_preferences_for_hijack_parses_structured_json_including_myway() {
    let dir = tempfile::tempdir().unwrap();
    let prefs = dir.path().join("Preferences");
    std::fs::write(
      &prefs,
      r#"{
        "default_search_provider_data": {
          "template_url_data": {
            "url": "https://search.myway.com/search/GGmain.jhtml?searchfor={searchTerms}"
          }
        },
        "homepage": "https://www.google.com",
        "session": {
          "startup_urls": ["https://search.conduit.com/?ctid=1"]
        }
      }"#,
    )
    .unwrap();

    let found = scan_preferences_for_hijack(&prefs);
    assert_eq!(found.len(), 2);
    assert!(found.iter().any(|s| s.contains("search.myway.com")));
    assert!(found.iter().any(|s| s.contains("search.conduit.com")));
  }

  #[test]
  fn scan_firefox_extensions_policies_and_user_js_detect_hijacks() {
    let dir = tempfile::tempdir().unwrap();

    let ext_json = dir.path().join("extensions.json");
    std::fs::write(
      &ext_json,
      r#"{
        "addons": [
          {
            "id": "built-in@mozilla.org",
            "location": "app-builtin",
            "defaultLocale": { "name": "Firefox Builtin" },
            "updateURL": "https://evil.invalid/ignored.json"
          },
          {
            "id": "hijack@bad.invalid",
            "location": "app-profile",
            "defaultLocale": { "name": "Ask Toolbar Helper" },
            "updateURL": "https://cdn.bad.invalid/update.json"
          },
          {
            "id": "good@amo.example",
            "location": "app-profile",
            "defaultLocale": { "name": "Bitwarden" },
            "updateURL": "https://versioncheck.addons.mozilla.org/update/VersionCheck.php"
          }
        ]
      }"#,
    )
    .unwrap();
    let ff_exts = scan_firefox_extensions(&ext_json);
    assert_eq!(ff_exts.len(), 1);
    assert!(ff_exts[0].contains("ask toolbar helper"));
    assert!(ff_exts[0].contains("non-store updateURL"));

    let policies_json = dir.path().join("policies.json");
    std::fs::write(
      &policies_json,
      r#"{
        "policies": {
          "ExtensionSettings": {
            "bad@ext.invalid": {
              "installation_mode": "force_installed",
              "install_url": "https://evil.invalid/ext.xpi"
            }
          },
          "Homepage": { "URL": "https://search.myway.com/" },
          "Proxy": { "AutoConfigURL": "http://127.0.0.1:8080/proxy.pac" }
        }
      }"#,
    )
    .unwrap();
    let ff_policies = scan_firefox_policies(&policies_json);
    assert_eq!(ff_policies.len(), 3);
    assert!(
      ff_policies
        .iter()
        .any(|p| p.key_name == "ExtensionSettings")
    );
    assert!(ff_policies.iter().any(|p| p.key_name == "Homepage.URL"));
    assert!(
      ff_policies
        .iter()
        .any(|p| p.key_name == "Proxy.AutoConfigURL")
    );

    let user_js = dir.path().join("user.js");
    std::fs::write(
      &user_js,
      r#"
user_pref("browser.startup.homepage", "https://search.myway.com/");
user_pref("network.proxy.autoconfig_url", "http://127.0.0.1:9000/pac.js");
user_pref("browser.download.dir", "/tmp/downloads");
"#,
    )
    .unwrap();
    let user_js_findings = scan_firefox_user_js(&user_js);
    assert_eq!(user_js_findings.len(), 2);
    assert!(
      user_js_findings
        .iter()
        .any(|s| s.contains("search.myway.com"))
    );
    assert!(user_js_findings.iter().any(|s| s.contains("127.0.0.1")));
  }

  #[test]
  fn unmanaged_device_emits_canonical_signature_pack_indicators_and_remediation_packages() {
    let policies = vec![
      BrowserPolicyEntry {
        browser: "chrome".into(),
        source: r"HKLM\SOFTWARE\Policies\Google\Chrome".into(),
        key_name: "ExtensionInstallForcelist".into(),
        value: "abcdefghijklmnopabcdefghijklmnop;https://evil.invalid/update.xml".into(),
      },
      BrowserPolicyEntry {
        browser: "chrome".into(),
        source: r"HKCU\Software\Policies\Google\Chrome".into(),
        key_name: "HomepageLocation".into(),
        value: "https://search.myway.com/".into(),
      },
      BrowserPolicyEntry {
        browser: "edge".into(),
        source: r"HKLM\SOFTWARE\Policies\Microsoft\Edge".into(),
        key_name: "ExtensionInstallForcelist".into(),
        value: "ponmlkjihgfedcbaponmlkjihgfedcba;https://evil.invalid/edge.xml".into(),
      },
      BrowserPolicyEntry {
        browser: "edge".into(),
        source: r"HKCU\Software\Policies\Microsoft\Edge".into(),
        key_name: "RestoreOnStartup".into(),
        value: "4".into(),
      },
    ];
    let proxy = ProxySnapshot {
      auto_config_url: Some("http://127.0.0.1:8080/proxy.pac".into()),
      proxy_enabled: false,
      proxy_server: None,
    };

    let issues = analyze_policies_and_proxy(&DeviceManagementStatus::Unmanaged, &policies, &proxy);
    assert_eq!(issues.len(), 3);

    let chrome = issues
      .iter()
      .find(|i| i.id == "browser-policy-hijack-chrome")
      .unwrap();
    assert_eq!(chrome.severity, 0);
    assert_eq!(
      chrome.fix_package_id.as_deref(),
      Some("com.justfixit.browser.chrome-policies.unhijack")
    );
    assert!(
      chrome
        .evidence
        .iter()
        .any(|e| e == INDICATOR_CHROME_FORCELIST)
    );

    let edge = issues
      .iter()
      .find(|i| i.id == "browser-policy-hijack-edge")
      .unwrap();
    assert_eq!(edge.severity, 0);
    assert_eq!(
      edge.fix_package_id.as_deref(),
      Some("com.justfixit.browser.edge-policies.unhijack")
    );
    assert!(edge.evidence.iter().any(|e| e == INDICATOR_EDGE_FORCELIST));

    let proxy_issue = issues
      .iter()
      .find(|i| i.id == "browser-rogue-proxy")
      .unwrap();
    assert_eq!(proxy_issue.severity, 0);
    assert_eq!(
      proxy_issue.fix_package_id.as_deref(),
      Some("com.justfixit.browser.hijack-proxy.reset")
    );
    assert!(
      proxy_issue
        .evidence
        .iter()
        .any(|e| e == INDICATOR_ROGUE_LOOPBACK_PAC)
    );
  }

  #[test]
  fn corporate_mdm_guardrail_never_suggests_stripping_it_policies() {
    let managed = DeviceManagementStatus::Managed {
      sources: vec![
        "Active Directory domain join".into(),
        "Windows MDM enrollment".into(),
      ],
    };
    let policies = vec![BrowserPolicyEntry {
      browser: "chrome".into(),
      source: r"HKLM\SOFTWARE\Policies\Google\Chrome".into(),
      key_name: "ExtensionInstallForcelist".into(),
      value: "corpext123;https://clients2.google.com/service/update2/crx".into(),
    }];
    let proxy = ProxySnapshot {
      auto_config_url: Some("http://127.0.0.1:9000/corp.pac".into()),
      proxy_enabled: false,
      proxy_server: None,
    };

    let issues = analyze_policies_and_proxy(&managed, &policies, &proxy);
    assert_eq!(issues.len(), 1);
    let notice = &issues[0];
    assert_eq!(notice.id, "browser-enterprise-managed-policies");
    assert_eq!(notice.severity, 2);
    assert!(notice.fix_package_id.is_none());
    // Must not leak consumer canonical trigger strings that would cause signature-pack
    // auto-remediation proposals on an enterprise-managed device.
    assert!(!notice.evidence.iter().any(
      |e| e.contains("ExtensionInstallForcelist") || e.contains("AutoConfigURL=http://127.0.0.1")
    ));
  }

  #[test]
  fn parses_macos_enrollment_managed_prefs_and_scutil_proxy() {
    let enrolled =
      parse_macos_enrollment_status("Enrolled via DEP: Yes\nMDM enrollment: Yes (User Approved)\n");
    assert!(enrolled.is_managed());

    let personal = parse_macos_enrollment_status("Enrolled via DEP: No\nMDM enrollment: No\n");
    assert_eq!(personal, DeviceManagementStatus::Unmanaged);

    let win_domain = classify_windows_management_signals(Some("corp.example.com"), Some(1), 0, 0);
    assert!(win_domain.is_managed());
    let win_entra = classify_windows_management_signals(Some("WORKGROUP"), Some(0), 1, 0);
    assert!(win_entra.is_managed());
    let win_personal = classify_windows_management_signals(Some("WORKGROUP"), Some(0), 0, 0);
    assert_eq!(win_personal, DeviceManagementStatus::Unmanaged);

    let plist_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>ExtensionInstallForcelist</key>
  <array>
    <string>badext;https://evil.invalid/update.xml</string>
  </array>
  <key>HomepageLocation</key>
  <string>https://search.myway.com/</string>
</dict>
</plist>"#;
    let parsed_policies = parse_macos_managed_prefs_plist(
      "chrome",
      "/Library/Managed Preferences/com.google.Chrome.plist",
      plist_xml,
    );
    assert_eq!(parsed_policies.len(), 2);
    assert!(
      parsed_policies
        .iter()
        .any(|p| p.key_name == "ExtensionInstallForcelist")
    );
    assert!(
      parsed_policies
        .iter()
        .any(|p| p.key_name == "HomepageLocation" && p.value.contains("search.myway.com"))
    );

    let scutil_out = r#"<dictionary> {
  HTTPEnable : 1
  HTTPPort : 8888
  HTTPProxy : 127.0.0.1
  ProxyAutoConfigEnable : 1
  ProxyAutoConfigURLString : http://127.0.0.1:8888/proxy.pac
}"#;
    let proxy = parse_macos_scutil_proxy(scutil_out);
    assert_eq!(
      proxy.auto_config_url.as_deref(),
      Some("http://127.0.0.1:8888/proxy.pac")
    );
    assert!(proxy.proxy_enabled);
    assert_eq!(proxy.proxy_server.as_deref(), Some("127.0.0.1:8888"));
  }

  #[test]
  fn unmanaged_indicators_match_signature_pack_patterns_while_managed_device_stays_read_only() {
    use crate::scanner::collect_indicators_from_issues;

    let policies = vec![
      BrowserPolicyEntry {
        browser: "chrome".into(),
        source: r"HKLM\SOFTWARE\Policies\Google\Chrome".into(),
        key_name: "ExtensionInstallForcelist".into(),
        value: "evil123;https://evil.invalid/ext.xml".into(),
      },
      BrowserPolicyEntry {
        browser: "edge".into(),
        source: r"HKLM\SOFTWARE\Policies\Microsoft\Edge".into(),
        key_name: "ExtensionInstallForcelist".into(),
        value: "evil456;https://evil.invalid/edge.xml".into(),
      },
    ];
    let proxy = ProxySnapshot {
      auto_config_url: Some("http://localhost:8080/proxy.pac".into()),
      proxy_enabled: false,
      proxy_server: None,
    };

    let unmanaged_issues =
      analyze_policies_and_proxy(&DeviceManagementStatus::Unmanaged, &policies, &proxy);
    let unmanaged_indicators = collect_indicators_from_issues(&unmanaged_issues);
    assert!(
      unmanaged_indicators
        .iter()
        .any(|i| i.contains(INDICATOR_CHROME_FORCELIST))
    );
    assert!(
      unmanaged_indicators
        .iter()
        .any(|i| i.contains(INDICATOR_EDGE_FORCELIST))
    );
    assert!(
      unmanaged_indicators
        .iter()
        .any(|i| i.contains(INDICATOR_ROGUE_LOOPBACK_PAC))
    );

    let managed = DeviceManagementStatus::Managed {
      sources: vec!["Microsoft Entra ID join".into()],
    };
    let managed_issues = analyze_policies_and_proxy(&managed, &policies, &proxy);
    let managed_indicators = collect_indicators_from_issues(&managed_issues);
    assert!(
      !managed_indicators
        .iter()
        .any(|i| i.contains(INDICATOR_CHROME_FORCELIST)
          || i.contains(INDICATOR_EDGE_FORCELIST)
          || i.contains(INDICATOR_ROGUE_LOOPBACK_PAC))
    );
  }

  #[test]
  fn cloud_management_enrollment_token_is_redacted_in_plist_and_issue_evidence() {
    let secret_token = "00001111-2222-3333-4444-secret-enrollment-token";

    // 1. Plist parser redacts token immediately on ingestion.
    let plist_xml = format!(
      r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>CloudManagementEnrollmentToken</key>
  <string>{secret_token}</string>
</dict>
</plist>"#
    );
    let parsed = parse_macos_managed_prefs_plist(
      "chrome",
      "/Library/Managed Preferences/com.google.Chrome.plist",
      &plist_xml,
    );
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].value, "<redacted>");

    // 2. Analyzer also redacts even if a raw token value is passed directly.
    let raw_entry = BrowserPolicyEntry {
      browser: "chrome".into(),
      source: r"HKLM\SOFTWARE\Policies\Google\Chrome".into(),
      key_name: "CloudManagementEnrollmentToken".into(),
      value: secret_token.into(),
    };
    let issues = analyze_policies_and_proxy(
      &DeviceManagementStatus::Unmanaged,
      &[raw_entry],
      &ProxySnapshot::default(),
    );
    assert_eq!(issues.len(), 1);
    assert!(
      issues[0]
        .evidence
        .iter()
        .any(|e| e.contains("CloudManagementEnrollmentToken=<redacted>"))
    );
    assert!(!issues[0].evidence.iter().any(|e| e.contains(secret_token)));
    assert!(!issues[0].description.contains(secret_token));
  }

  #[test]
  fn known_bad_extensions_avoids_broad_coupon_and_istart_false_positives() {
    let dir = tempfile::tempdir().unwrap();

    // Legitimate coupon & start-page extensions must NOT be flagged.
    for (ext_id, name) in [
      (
        "aaaaaaaabbbbbbbbccccccccdddddddd",
        "PayPal Honey: Automatic Coupons & Cash Back",
      ),
      (
        "bbbbbbbbccccccccddddddddeeeeeeee",
        "Rakuten: Get Cash Back & Coupons",
      ),
      ("ccccccccddddddddeeeeeeeeffffffff", "iStart Launcher"),
    ] {
      let ver = dir.path().join(ext_id).join("1.0.0");
      std::fs::create_dir_all(&ver).unwrap();
      std::fs::write(
        ver.join("manifest.json"),
        format!(
          r#"{{"name":"{name}","version":"1.0.0","update_url":"https://clients2.google.com/service/update2/crx"}}"#
        ),
      )
      .unwrap();
    }

    // Specific compound adware indicators MUST still be flagged.
    for (ext_id, name) in [
      ("ddddddddeeeeeeeeffffffffgggggggg", "CouponDrop Helper"),
      ("eeeeeeeeffffffffgggggggghhhhhhhh", "iStartSurf Search"),
    ] {
      let ver = dir.path().join(ext_id).join("1.0.0");
      std::fs::create_dir_all(&ver).unwrap();
      std::fs::write(
        ver.join("manifest.json"),
        format!(
          r#"{{"name":"{name}","version":"1.0.0","update_url":"https://clients2.google.com/service/update2/crx"}}"#
        ),
      )
      .unwrap();
    }

    let found = scan_chromium_extensions(dir.path());
    assert_eq!(
      found.len(),
      2,
      "expected only 2 compound adware hits, got {found:?}"
    );
    assert!(found.iter().any(|f| f.contains("coupondrop helper")));
    assert!(found.iter().any(|f| f.contains("istartsurf search")));
    assert!(!found.iter().any(|f| f.contains("honey")));
    assert!(!found.iter().any(|f| f.contains("rakuten")));
    assert!(!found.iter().any(|f| f.contains("istart launcher")));
  }

  #[test]
  fn standalone_loopback_proxy_emits_info_only_without_hijack_reset_package() {
    use crate::scanner::collect_indicators_from_issues;

    let loopback_server = ProxySnapshot {
      auto_config_url: None,
      proxy_enabled: true,
      proxy_server: Some("127.0.0.1:7890".into()),
    };
    let loopback_pac = ProxySnapshot {
      auto_config_url: Some("http://127.0.0.1:9000/localproxy.pac".into()),
      proxy_enabled: false,
      proxy_server: None,
    };

    for proxy in [loopback_server, loopback_pac] {
      let issues = analyze_policies_and_proxy(&DeviceManagementStatus::Unmanaged, &[], &proxy);
      assert_eq!(issues.len(), 1);
      let issue = &issues[0];
      assert_eq!(issue.id, "browser-rogue-proxy");
      assert_eq!(issue.severity, 2);
      assert_eq!(issue.fix_package_id, None);
      let indicators = collect_indicators_from_issues(&issues);
      assert!(
        !indicators
          .iter()
          .any(|i| i.contains(INDICATOR_ROGUE_LOOPBACK_PAC)),
        "standalone loopback proxy must not emit canonical hijack indicator"
      );
    }

    // Confirmed hijack URL directly in PAC -> severity 0 + hijack-proxy.reset.
    let hijack_pac = ProxySnapshot {
      auto_config_url: Some("https://search.myway.com/proxy.pac".into()),
      proxy_enabled: false,
      proxy_server: None,
    };
    let hijack_issues =
      analyze_policies_and_proxy(&DeviceManagementStatus::Unmanaged, &[], &hijack_pac);
    assert_eq!(hijack_issues.len(), 1);
    assert_eq!(hijack_issues[0].severity, 0);
    assert_eq!(
      hijack_issues[0].fix_package_id.as_deref(),
      Some("com.justfixit.browser.hijack-proxy.reset")
    );

    // Loopback proxy paired with active browser hijack context -> severity 0 + hijack-proxy.reset.
    let loopback_with_hijack = ProxySnapshot {
      auto_config_url: Some("http://127.0.0.1:8080/proxy.pac".into()),
      proxy_enabled: false,
      proxy_server: None,
    };
    let ctx_issues = analyze_policies_and_proxy_with_hijack_context(
      &DeviceManagementStatus::Unmanaged,
      &[],
      &loopback_with_hijack,
      true,
    );
    assert_eq!(ctx_issues.len(), 1);
    assert_eq!(ctx_issues[0].severity, 0);
    assert_eq!(
      ctx_issues[0].fix_package_id.as_deref(),
      Some("com.justfixit.browser.hijack-proxy.reset")
    );
  }

  #[test]
  fn store_hosted_forcelist_alone_emits_review_notice_and_unhijack_gates_on_hkcu_keys() {
    use crate::scanner::collect_indicators_from_issues;

    // 1. Store-hosted ExtensionInstallForcelist alone -> review notice (severity 2, fix_package_id: None).
    let store_only = vec![BrowserPolicyEntry {
      browser: "chrome".into(),
      source: r"HKLM\SOFTWARE\Policies\Google\Chrome".into(),
      key_name: "ExtensionInstallForcelist".into(),
      value: "cjpalhdlnbpafiamejdnhcphjbkeiagm;https://clients2.google.com/service/update2/crx"
        .into(),
    }];
    let store_issues = analyze_policies_and_proxy(
      &DeviceManagementStatus::Unmanaged,
      &store_only,
      &ProxySnapshot::default(),
    );
    assert_eq!(store_issues.len(), 1);
    assert_eq!(store_issues[0].id, "browser-policy-hijack-chrome");
    assert_eq!(store_issues[0].severity, 2);
    assert_eq!(store_issues[0].fix_package_id, None);
    let store_indicators = collect_indicators_from_issues(&store_issues);
    assert!(
      !store_indicators
        .iter()
        .any(|i| i.contains(INDICATOR_CHROME_FORCELIST)),
      "store-hosted review notice must not emit canonical forcelist trigger"
    );

    // 2. HKLM-only sideloaded ExtensionInstallForcelist (no HKCU target keys) ->
    // severity 0 finding, but chrome-policies.unhijack is NOT attached.
    let hklm_sideload = vec![BrowserPolicyEntry {
      browser: "chrome".into(),
      source: r"HKLM\SOFTWARE\Policies\Google\Chrome".into(),
      key_name: "ExtensionInstallForcelist".into(),
      value: "abcdefghijklmnopabcdefghijklmnop;https://evil.invalid/update.xml".into(),
    }];
    let hklm_issues = analyze_policies_and_proxy(
      &DeviceManagementStatus::Unmanaged,
      &hklm_sideload,
      &ProxySnapshot::default(),
    );
    assert_eq!(hklm_issues.len(), 1);
    assert_eq!(hklm_issues[0].severity, 0);
    assert_eq!(hklm_issues[0].fix_package_id, None);

    // 3. HKCU key NOT deleted by edge-policies.unhijack (NewTabPageLocation) -> fix_package_id: None.
    let edge_non_target_hkcu = vec![BrowserPolicyEntry {
      browser: "edge".into(),
      source: r"HKCU\Software\Policies\Microsoft\Edge".into(),
      key_name: "NewTabPageLocation".into(),
      value: "https://search.myway.com/".into(),
    }];
    let edge_non_target_issues = analyze_policies_and_proxy(
      &DeviceManagementStatus::Unmanaged,
      &edge_non_target_hkcu,
      &ProxySnapshot::default(),
    );
    assert_eq!(edge_non_target_issues.len(), 1);
    assert_eq!(edge_non_target_issues[0].severity, 0);
    assert_eq!(edge_non_target_issues[0].fix_package_id, None);

    // 4. HKCU key deleted by chrome-policies.unhijack / edge-policies.unhijack -> attached.
    let hkcu_targets = vec![
      BrowserPolicyEntry {
        browser: "chrome".into(),
        source: r"HKCU\Software\Policies\Google\Chrome".into(),
        key_name: "DefaultSearchProviderSearchURL".into(),
        value: "https://search.myway.com/search?q={searchTerms}".into(),
      },
      BrowserPolicyEntry {
        browser: "edge".into(),
        source: r"HKCU\Software\Policies\Microsoft\Edge".into(),
        key_name: "HomepageLocation".into(),
        value: "https://search.myway.com/".into(),
      },
    ];
    let target_issues = analyze_policies_and_proxy(
      &DeviceManagementStatus::Unmanaged,
      &hkcu_targets,
      &ProxySnapshot::default(),
    );
    assert_eq!(target_issues.len(), 2);
    assert_eq!(
      target_issues
        .iter()
        .find(|i| i.id == "browser-policy-hijack-chrome")
        .unwrap()
        .fix_package_id
        .as_deref(),
      Some("com.justfixit.browser.chrome-policies.unhijack")
    );
    assert_eq!(
      target_issues
        .iter()
        .find(|i| i.id == "browser-policy-hijack-edge")
        .unwrap()
        .fix_package_id
        .as_deref(),
      Some("com.justfixit.browser.edge-policies.unhijack")
    );
  }

  #[test]
  fn browser_bad_extensions_and_hijacked_never_attach_hijack_proxy_reset() {
    assert_ne!(
      browser_fix_package_id().as_deref(),
      Some("com.justfixit.browser.hijack-proxy.reset")
    );
  }
}
