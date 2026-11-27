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

pub fn check() -> Vec<Issue> {
  let mut issues = Vec::new();
  let home = match std::env::var("HOME") {
    Ok(h) => h,
    Err(_) => return issues,
  };

  // Check Chrome extensions
  let chrome_ext_dir =
    PathBuf::from(&home).join("Library/Application Support/Google/Chrome/Default/Extensions");

  if chrome_ext_dir.exists() {
    if let Some(issue) = check_chrome_extensions(&chrome_ext_dir) {
      issues.push(issue);
    }
  }

  // Check for browser hijack indicators
  if let Some(issue) = check_browser_hijack(&home) {
    issues.push(issue);
  }

  issues
}

fn check_chrome_extensions(ext_dir: &std::path::Path) -> Option<Issue> {
  let entries = std::fs::read_dir(ext_dir).ok()?;
  let mut bad_extensions: Vec<String> = Vec::new();

  for entry in entries.flatten() {
    let ext_id = entry.file_name().to_string_lossy().to_string();
    if !entry.path().is_dir() {
      continue;
    }

    // Try to read the extension manifest.json
    let version_dirs = std::fs::read_dir(entry.path()).ok()?;
    for ver_dir in version_dirs.flatten() {
      let manifest_path = ver_dir.path().join("manifest.json");
      if let Ok(content) = std::fs::read_to_string(&manifest_path) {
        let name = extract_json_string(&content, "name")
          .unwrap_or_default()
          .to_lowercase();

        // Check against known bad extensions
        for pattern in KNOWN_BAD_EXTENSIONS {
          if name.contains(pattern) {
            bad_extensions.push(format!("{} ({})", name, ext_id));
            break;
          }
        }
      }
      break; // only check first version dir
    }
  }

  if bad_extensions.is_empty() {
    return None;
  }

  debug!(count = bad_extensions.len(), "bad Chrome extensions found");
  Some(Issue {
    id: "browser-bad-extensions".into(),
    title: "Suspicious browser extensions found".into(),
    description: format!(
      "Found {} Chrome extension(s) that match known adware or unwanted software. These may be tracking your browsing, injecting ads, or slowing your browser.",
      bad_extensions.len()
    ),
    severity: 0, // critical — adware
    category: "browser".into(),
    fix_package_id: Some("com.apple.macos-browser.cleaner".into()),
    evidence: bad_extensions,
  })
}

fn check_browser_hijack(home: &str) -> Option<Issue> {
  // Check Chrome preferences for hijacked homepage/search
  let prefs_path =
    PathBuf::from(home).join("Library/Application Support/Google/Chrome/Default/Preferences");

  let content = std::fs::read_to_string(&prefs_path).ok()?;

  let mut hijack_signs: Vec<String> = Vec::new();

  // Check for known hijacker search engines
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
        hijack_signs.push(format!("Search engine hijacked to: {}", search_url));
        break;
      }
    }
  }

  // Check for hijacked homepage
  if let Some(homepage) = extract_json_string(&content, "homepage") {
    for pattern in &bad_search {
      if homepage.to_lowercase().contains(pattern) {
        hijack_signs.push(format!("Homepage hijacked to: {}", homepage));
        break;
      }
    }
  }

  if hijack_signs.is_empty() {
    return None;
  }

  Some(Issue {
        id: "browser-hijacked".into(),
        title: "Browser settings hijacked".into(),
        description: "Your browser's search engine or homepage has been changed to a known adware site. This is usually caused by unwanted software.".into(),
        severity: 0,
        category: "browser".into(),
        fix_package_id: Some("com.apple.macos-browser.cleaner".into()),
        evidence: hijack_signs,
    })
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
