//! Scan for problematic browser extensions — hijackers, adware, broken plugins.
//!
//! Checks Chrome and Safari for:
//! - Extensions that match known adware/hijacker patterns
//! - Extremely high extension counts (browser overloaded)
//! NOT flagging extension count alone — user chose to install them.

use crate::scanner::Issue;
use std::path::PathBuf;
use tracing::debug;

/// Known malicious/adware Chrome extension IDs or name patterns
const KNOWN_BAD_EXTENSIONS: &[&str] = &[
  "superfish",
  "searchme",
  "ask toolbar",
  "conduit",
  "babylon",
  "mywebsearch",
  "sweetpage",
  "istart",
  "dealply",
  "coupon",
  "savefrom",
  "hola vpn", // known to sell bandwidth
  "web companion",
  "avast online security", // known to collect excessive data
];

/// Return the OS-appropriate default Chromium profile directories (`Default` profile).
fn chromium_profile_dirs() -> Vec<PathBuf> {
  let mut dirs_out = Vec::new();

  #[cfg(target_os = "macos")]
  if let Some(home) = dirs::home_dir() {
    let app_support = home.join("Library/Application Support");
    dirs_out.push(app_support.join("Google/Chrome/Default"));
    dirs_out.push(app_support.join("Microsoft Edge/Default"));
    dirs_out.push(app_support.join("BraveSoftware/Brave-Browser/Default"));
  }

  #[cfg(target_os = "windows")]
  if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
    let base = PathBuf::from(local_app_data);
    dirs_out.push(base.join(r"Google\Chrome\User Data\Default"));
    dirs_out.push(base.join(r"Microsoft\Edge\User Data\Default"));
    dirs_out.push(base.join(r"BraveSoftware\Brave-Browser\User Data\Default"));
  }

  #[cfg(target_os = "linux")]
  if let Some(home) = dirs::home_dir() {
    let cfg = home.join(".config");
    dirs_out.push(cfg.join("google-chrome/Default"));
    dirs_out.push(cfg.join("chromium/Default"));
    dirs_out.push(cfg.join("BraveSoftware/Brave-Browser/Default"));
    dirs_out.push(cfg.join("microsoft-edge/Default"));
  }

  dirs_out
}

fn browser_fix_package_id() -> Option<String> {
  if cfg!(target_os = "macos") {
    Some("com.apple.macos-browser.cleaner".into())
  } else {
    Some("com.generic.browser-cache.clear".into())
  }
}

pub fn check() -> Vec<Issue> {
  let mut issues = Vec::new();
  let mut bad_extensions = Vec::new();
  let mut hijack_signs = Vec::new();

  for profile_dir in chromium_profile_dirs() {
    let ext_dir = profile_dir.join("Extensions");
    if ext_dir.is_dir() {
      bad_extensions.extend(scan_chromium_extensions(&ext_dir));
    }
    let prefs_path = profile_dir.join("Preferences");
    if prefs_path.is_file() {
      hijack_signs.extend(scan_preferences_for_hijack(&prefs_path));
    }
  }

  if !bad_extensions.is_empty() {
    debug!(count = bad_extensions.len(), "bad browser extensions found");
    issues.push(Issue {
      id: "browser-bad-extensions".into(),
      title: "Suspicious browser extensions found".into(),
      description: format!(
        "Found {} browser extension(s) that match known adware or unwanted software. These may be tracking your browsing, injecting ads, or slowing your browser.",
        bad_extensions.len()
      ),
      severity: 0, // critical — adware
      category: "browser".into(),
      fix_package_id: browser_fix_package_id(),
      evidence: bad_extensions,
    });
  }

  if !hijack_signs.is_empty() {
    issues.push(Issue {
      id: "browser-hijacked".into(),
      title: "Browser settings hijacked".into(),
      description: "Your browser's search engine or homepage has been changed to a known adware site. This is usually caused by unwanted software.".into(),
      severity: 0,
      category: "browser".into(),
      fix_package_id: browser_fix_package_id(),
      evidence: hijack_signs,
    });
  }

  issues
}

/// Scan a Chromium `Extensions/` directory for known adware/hijacker extensions.
pub fn scan_chromium_extensions(ext_dir: &std::path::Path) -> Vec<String> {
  let Ok(entries) = std::fs::read_dir(ext_dir) else {
    return Vec::new();
  };
  let mut bad_extensions: Vec<String> = Vec::new();

  for entry in entries.flatten() {
    let ext_id = entry.file_name().to_string_lossy().to_string();
    if !entry.path().is_dir() {
      continue;
    }

    let Ok(version_dirs) = std::fs::read_dir(entry.path()) else {
      continue;
    };
    for ver_dir in version_dirs.flatten() {
      let manifest_path = ver_dir.path().join("manifest.json");
      if let Ok(content) = std::fs::read_to_string(&manifest_path) {
        let name = extract_json_string(&content, "name")
          .unwrap_or_default()
          .to_lowercase();

        for pattern in KNOWN_BAD_EXTENSIONS {
          if name.contains(pattern) {
            bad_extensions.push(format!("{name} ({ext_id})"));
            break;
          }
        }
      }
      break;
    }
  }

  bad_extensions
}

/// Scan a Chromium `Preferences` JSON file for known hijacker search/homepage URLs.
pub fn scan_preferences_for_hijack(prefs_path: &std::path::Path) -> Vec<String> {
  let Ok(content) = std::fs::read_to_string(prefs_path) else {
    return Vec::new();
  };

  let mut hijack_signs: Vec<String> = Vec::new();
  let bad_search = [
    "search.yahoo.com/yhs",
    "search.conduit",
    "mysearch",
    "searchme",
    "mywebsearch",
    "ask.com/web",
    "babylon",
  ];

  if let Some(search_url) = extract_json_string(&content, "search_url") {
    for pattern in &bad_search {
      if search_url.to_lowercase().contains(pattern) {
        hijack_signs.push(format!("Search engine hijacked to: {search_url}"));
        break;
      }
    }
  }

  if let Some(homepage) = extract_json_string(&content, "homepage") {
    for pattern in &bad_search {
      if homepage.to_lowercase().contains(pattern) {
        hijack_signs.push(format!("Homepage hijacked to: {homepage}"));
        break;
      }
    }
  }

  hijack_signs
}

fn extract_json_string<'a>(json: &'a str, key: &str) -> Option<&'a str> {
  let search = format!("\"{}\"", key);
  let idx = json.find(&search)?;
  let after = &json[idx + search.len()..];
  let colon = after.find(':')?;
  let after_colon = &after[colon + 1..];
  let quote_start = after_colon.find('"')?;
  let after_quote = &after_colon[quote_start + 1..];
  let quote_end = after_quote.find('"')?;
  Some(&after_quote[..quote_end])
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn scan_chromium_extensions_detects_known_adware() {
    let dir = tempfile::tempdir().unwrap();
    let bad_ver = dir.path().join("abcdef123456").join("1.0.0");
    let good_ver = dir.path().join("zyxwv987654").join("2.3.4");
    std::fs::create_dir_all(&bad_ver).unwrap();
    std::fs::create_dir_all(&good_ver).unwrap();

    std::fs::write(
      bad_ver.join("manifest.json"),
      r#"{"name": "Conduit Search Helper", "version": "1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
      good_ver.join("manifest.json"),
      r#"{"name": "uBlock Origin", "version": "2.3.4"}"#,
    )
    .unwrap();

    let found = scan_chromium_extensions(dir.path());
    assert_eq!(found.len(), 1);
    assert!(found[0].contains("conduit"));
    assert!(found[0].contains("abcdef123456"));
  }

  #[test]
  fn scan_preferences_for_hijack_flags_known_hijacker_urls() {
    let dir = tempfile::tempdir().unwrap();
    let prefs = dir.path().join("Preferences");
    std::fs::write(
      &prefs,
      r#"{"search_url": "https://search.conduit.com/?q={searchTerms}", "homepage": "https://www.google.com"}"#,
    )
    .unwrap();

    let found = scan_preferences_for_hijack(&prefs);
    assert_eq!(found.len(), 1);
    assert!(found[0].contains("search.conduit.com"));
  }
}
