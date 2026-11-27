//! Normalize Minecraft launcher version ids for Modrinth facets.
//!
//! Launcher `lastVersionId` values are often loader-qualified
//! (`fabric-loader-0.15.7-1.20.4`, `1.20.1-forge-47.2.0`). Modrinth's
//! `game_versions` facet expects the plain Minecraft version (`1.20.4`),
//! and the loader belongs in the `loaders` / categories facet.

use regex::Regex;

/// Normalize a launcher `lastVersionId` (or versions-dir name) into a plain
/// Minecraft version plus an optional loader hint for Modrinth.
///
/// Examples:
/// - `fabric-loader-0.15.7-1.20.4` → (`1.20.4`, Some(`fabric`))
/// - `quilt-loader-0.26.0-1.20.4` → (`1.20.4`, Some(`quilt`))
/// - `1.20.1-forge-47.2.0` → (`1.20.1`, Some(`forge`))
/// - `1.21.1-neoforge-21.1.77` → (`1.21.1`, Some(`neoforge`))
/// - `neoforge-21.1.77` → (`neoforge-21.1.77`, Some(`neoforge`)) (no MC in id)
/// - `1.20.4` → (`1.20.4`, None)
pub fn normalize_launcher_version_id(raw: &str) -> (String, Option<String>) {
  let s = raw.trim();
  if s.is_empty() {
    return (s.to_string(), None);
  }
  let lower = s.to_ascii_lowercase();

  if let Some(rest) = lower.strip_prefix("fabric-loader-") {
    if let Some(mc) = trailing_mc_version(rest) {
      return (mc, Some("fabric".into()));
    }
    return (s.to_string(), Some("fabric".into()));
  }

  if let Some(rest) = lower.strip_prefix("quilt-loader-") {
    if let Some(mc) = trailing_mc_version(rest) {
      return (mc, Some("quilt".into()));
    }
    return (s.to_string(), Some("quilt".into()));
  }

  if let Some(idx) = find_loader_suffix(&lower, "-forge") {
    let mc = &s[..idx];
    if is_plain_mc_version(mc) {
      return (mc.to_string(), Some("forge".into()));
    }
  }

  if let Some(idx) = find_loader_suffix(&lower, "-neoforge") {
    let mc = &s[..idx];
    if is_plain_mc_version(mc) {
      return (mc.to_string(), Some("neoforge".into()));
    }
  }

  if lower.starts_with("neoforge-") || lower.starts_with("forge-") {
    let loader = if lower.starts_with("neoforge-") {
      "neoforge"
    } else {
      "forge"
    };
    return (s.to_string(), Some(loader.into()));
  }

  if is_plain_mc_version(s) {
    return (s.to_string(), None);
  }

  // Last resort: first `1.x` / `1.x.y` token (Minecraft versions are 1.*).
  if let Some(mc) = first_mc_1x_version(s) {
    return (mc, None);
  }

  (s.to_string(), None)
}

/// Context variable set by `DETECT_MC_VERSION` when the launcher id encodes a
/// loader. `DETECT_LOADER` reads it as a hint when marker files are absent.
pub const DETECTED_LOADER_HINT_VAR: &str = "_detected_loader_hint";

fn find_loader_suffix(lower: &str, needle: &str) -> Option<usize> {
  lower
    .find(&format!("{needle}-"))
    .or_else(|| lower.find(needle))
}

fn is_plain_mc_version(s: &str) -> bool {
  // Minecraft release versions are 1.N or 1.N.P (snapshots use other shapes).
  static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
  let re = RE.get_or_init(|| Regex::new(r"^1\.\d+(?:\.\d+)?$").expect("valid regex"));
  re.is_match(s)
}

fn trailing_mc_version(s: &str) -> Option<String> {
  s.rsplit('-')
    .find(|seg| is_plain_mc_version(seg))
    .map(|seg| seg.to_string())
}

fn first_mc_1x_version(s: &str) -> Option<String> {
  static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
  let re = RE.get_or_init(|| Regex::new(r"1\.\d+(?:\.\d+)?").expect("valid regex"));
  re.find(s).map(|m| m.as_str().to_string())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn fabric_loader_id() {
    let (mc, loader) = normalize_launcher_version_id("fabric-loader-0.15.7-1.20.4");
    assert_eq!(mc, "1.20.4");
    assert_eq!(loader.as_deref(), Some("fabric"));
  }

  #[test]
  fn quilt_loader_id() {
    let (mc, loader) = normalize_launcher_version_id("quilt-loader-0.26.1-1.20.1");
    assert_eq!(mc, "1.20.1");
    assert_eq!(loader.as_deref(), Some("quilt"));
  }

  #[test]
  fn forge_id() {
    let (mc, loader) = normalize_launcher_version_id("1.20.1-forge-47.2.0");
    assert_eq!(mc, "1.20.1");
    assert_eq!(loader.as_deref(), Some("forge"));
  }

  #[test]
  fn neoforge_prefixed_by_mc() {
    let (mc, loader) = normalize_launcher_version_id("1.21.1-neoforge-21.1.77");
    assert_eq!(mc, "1.21.1");
    assert_eq!(loader.as_deref(), Some("neoforge"));
  }

  #[test]
  fn neoforge_bare_keeps_raw_with_loader_hint() {
    let (mc, loader) = normalize_launcher_version_id("neoforge-21.1.77");
    assert_eq!(mc, "neoforge-21.1.77");
    assert_eq!(loader.as_deref(), Some("neoforge"));
  }

  #[test]
  fn plain_mc_version() {
    let (mc, loader) = normalize_launcher_version_id("1.20.4");
    assert_eq!(mc, "1.20.4");
    assert!(loader.is_none());
  }

  #[test]
  fn does_not_take_loader_semver_as_mc() {
    // Regression: a naive first-`\d+.\d+` match would return "0.15.7".
    let (mc, _) = normalize_launcher_version_id("fabric-loader-0.15.7-1.20.4");
    assert_eq!(mc, "1.20.4");
  }
}
