//! Semver parsing and constraint resolution for JFX package versions.
//!
//! Uses the `semver` crate for correct parsing including pre-release tags
//! and build metadata, and `semver::VersionReq` for constraint matching.

use super::{CatalogEntry, VersionEntry};

#[derive(Debug, thiserror::Error)]
pub enum VersionError {
  #[error("invalid semver: {0}")]
  InvalidSemver(String),

  #[error("invalid constraint: {0}")]
  InvalidConstraint(String),

  #[error("no version satisfies constraint '{constraint}' for package")]
  NoMatch { constraint: String },

  #[error("no version targets os '{os}' / arch '{arch}' (constraint '{constraint}')")]
  NoPlatformMatch {
    os: String,
    arch: String,
    constraint: String,
  },

  #[error("package has no versions")]
  NoVersions,
}

/// SRCH-04: True if a version's declared `platforms`/`arch` target sets are
/// compatible with the running agent's `os` and `arch`.
///
/// An empty target set means "any" — a build that lists no platforms (or no
/// architectures) is treated as universal and matches every agent. This keeps
/// older catalog entries (written before arch targeting existed) installable.
fn targets_platform(entry: &VersionEntry, os: &str, arch: &str) -> bool {
  let os_ok = entry.platforms.is_empty()
    || entry
      .platforms
      .iter()
      .any(|p| p.eq_ignore_ascii_case(os) || p.eq_ignore_ascii_case("any"));
  let arch_ok = entry.arch.is_empty()
    || entry
      .arch
      .iter()
      .any(|a| a.eq_ignore_ascii_case(arch) || a.eq_ignore_ascii_case("any"));
  os_ok && arch_ok
}

/// Parse a semver string into `(major, minor, patch)`.
///
/// Delegates to `semver::Version` for correct parsing (including pre-release
/// and build metadata), but returns only the numeric triple for backward
/// compatibility with existing callers.
pub fn parse_semver(s: &str) -> Result<(u32, u32, u32), VersionError> {
  let v: semver::Version = s
    .parse()
    .map_err(|_| VersionError::InvalidSemver(s.to_string()))?;
  // semver crate uses u64 internally; safe to cast for realistic versions
  let major = u32::try_from(v.major).map_err(|_| VersionError::InvalidSemver(s.to_string()))?;
  let minor = u32::try_from(v.minor).map_err(|_| VersionError::InvalidSemver(s.to_string()))?;
  let patch = u32::try_from(v.patch).map_err(|_| VersionError::InvalidSemver(s.to_string()))?;
  Ok((major, minor, patch))
}

/// Check whether `version` satisfies `constraint`.
///
/// Supported constraint syntax: anything `semver::VersionReq` supports,
/// including `^`, `~`, `>=`, `<`, `=`, and comma-separated ranges.
/// A bare version string like `"1.2.3"` (no operator prefix) is treated
/// as an exact match for backward compatibility.
pub fn satisfies(version: &str, constraint: &str) -> bool {
  let Ok(v) = version.parse::<semver::Version>() else {
    return false;
  };

  // Bare version strings (no operator prefix) should be exact match.
  // The semver crate treats bare "1.2.3" as "^1.2.3", so we detect
  // bare versions and compare directly.
  let trimmed = constraint.trim();
  let first_char = trimmed.chars().next().unwrap_or('0');
  if first_char.is_ascii_digit() {
    // Bare version — exact match
    let Ok(c) = trimmed.parse::<semver::Version>() else {
      return false;
    };
    return v == c;
  }

  let Ok(req) = constraint.parse::<semver::VersionReq>() else {
    return false;
  };
  req.matches(&v)
}

/// Resolve the best version from a catalog entry given an optional constraint.
///
/// If `constraint` is `None`, returns `entry.latest`.
/// Otherwise, finds the highest version that satisfies the constraint.
pub fn resolve_version(
  entry: &CatalogEntry,
  constraint: Option<&str>,
) -> Result<String, VersionError> {
  if entry.versions.is_empty() {
    return Err(VersionError::NoVersions);
  }

  let constraint = match constraint {
    Some(c) if !c.is_empty() => c,
    _ => return Ok(entry.latest.clone()),
  };

  let mut candidates: Vec<(&str, semver::Version)> = entry
    .versions
    .keys()
    .filter_map(|v| {
      if satisfies(v, constraint) {
        let parsed: semver::Version = v.parse().ok()?;
        Some((v.as_str(), parsed))
      } else {
        None
      }
    })
    .collect();

  candidates.sort_by(|a, b| b.1.cmp(&a.1));

  candidates
    .first()
    .map(|(v, _)| (*v).to_string())
    .ok_or(VersionError::NoMatch {
      constraint: constraint.to_string(),
    })
}

/// SRCH-04: Resolve the best version that BOTH satisfies the semver
/// `constraint` AND targets the running agent's `os` + `arch`.
///
/// Versions whose `platforms`/`arch` sets do not include the agent's platform
/// are skipped entirely — a macOS-only build is never selected for a Windows
/// agent, and an aarch64-only build is never selected for an x86_64 agent,
/// even if it is the highest version. Among the remaining platform-compatible
/// versions, the highest one satisfying the constraint wins.
///
/// Returns [`VersionError::NoPlatformMatch`] if no version targets the agent's
/// platform (distinct from [`VersionError::NoMatch`], which means the semver
/// constraint excluded everything).
pub fn resolve_version_for_platform(
  entry: &CatalogEntry,
  constraint: Option<&str>,
  os: &str,
  arch: &str,
) -> Result<String, VersionError> {
  if entry.versions.is_empty() {
    return Err(VersionError::NoVersions);
  }

  let constraint = match constraint {
    Some(c) if !c.is_empty() => Some(c),
    _ => None,
  };

  let mut candidates: Vec<(&str, semver::Version)> = entry
    .versions
    .iter()
    .filter(|(_, ve)| targets_platform(ve, os, arch))
    .filter_map(|(v, _)| {
      let satisfies_constraint = constraint.is_none_or(|c| satisfies(v, c));
      if satisfies_constraint {
        let parsed: semver::Version = v.parse().ok()?;
        Some((v.as_str(), parsed))
      } else {
        None
      }
    })
    .collect();

  candidates.sort_by(|a, b| b.1.cmp(&a.1));

  if let Some((v, _)) = candidates.first() {
    return Ok((*v).to_string());
  }

  // Nothing matched. Distinguish "no platform-compatible build" from
  // "platform matched but the semver constraint excluded it".
  let any_platform_match = entry
    .versions
    .values()
    .any(|ve| targets_platform(ve, os, arch));
  if any_platform_match {
    Err(VersionError::NoMatch {
      constraint: constraint.unwrap_or("").to_string(),
    })
  } else {
    Err(VersionError::NoPlatformMatch {
      os: os.to_string(),
      arch: arch.to_string(),
      constraint: constraint.unwrap_or("").to_string(),
    })
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use crate::cache::catalog::VersionEntry;
  use std::collections::HashMap;

  fn make_entry(versions: &[&str], latest: &str) -> CatalogEntry {
    let mut map = HashMap::new();
    for v in versions {
      map.insert(
        v.to_string(),
        VersionEntry {
          hash: format!("sha256:{v}"),
          size_kb: 10,
          platforms: vec!["windows".to_string()],
          arch: Vec::new(),
          min_agent: "0.1.0".to_string(),
        },
      );
    }
    CatalogEntry {
      latest: latest.to_string(),
      tier: 1,
      vendor: Some("Test".to_string()),
      versions: map,
    }
  }

  /// Build a catalog entry where each version targets a specific
  /// `(platforms, arch)` set. Used to test SRCH-04 platform/arch resolution.
  fn make_targeted_entry(specs: &[(&str, &[&str], &[&str])], latest: &str) -> CatalogEntry {
    let mut map = HashMap::new();
    for (v, platforms, arch) in specs {
      map.insert(
        (*v).to_string(),
        VersionEntry {
          hash: format!("sha256:{v}"),
          size_kb: 10,
          platforms: platforms.iter().map(|s| (*s).to_string()).collect(),
          arch: arch.iter().map(|s| (*s).to_string()).collect(),
          min_agent: "0.1.0".to_string(),
        },
      );
    }
    CatalogEntry {
      latest: latest.to_string(),
      tier: 1,
      vendor: Some("Test".to_string()),
      versions: map,
    }
  }

  // -- parse_semver ---------------------------------------------------------

  #[test]
  fn parse_valid_semver() {
    assert_eq!(parse_semver("1.2.3").unwrap(), (1, 2, 3));
    assert_eq!(parse_semver("0.0.0").unwrap(), (0, 0, 0));
    assert_eq!(parse_semver("10.20.30").unwrap(), (10, 20, 30));
  }

  #[test]
  fn parse_invalid_semver() {
    assert!(parse_semver("1.2").is_err());
    assert!(parse_semver("abc").is_err());
    assert!(parse_semver("1.2.x").is_err());
    assert!(parse_semver("1.2.3.4").is_err());
  }

  #[test]
  fn parse_semver_with_prerelease() {
    assert_eq!(parse_semver("1.2.3-alpha.1").unwrap(), (1, 2, 3));
    assert_eq!(parse_semver("2.0.0-rc.1").unwrap(), (2, 0, 0));
  }

  // -- satisfies ------------------------------------------------------------

  #[test]
  fn satisfies_exact_match() {
    assert!(satisfies("1.2.3", "1.2.3"));
    assert!(!satisfies("1.2.4", "1.2.3"));
  }

  #[test]
  fn satisfies_caret_range() {
    // ^1.2.3 means >=1.2.3 and <2.0.0
    assert!(satisfies("1.2.3", "^1.2.3"));
    assert!(satisfies("1.9.9", "^1.2.3"));
    assert!(!satisfies("2.0.0", "^1.2.3"));
    assert!(!satisfies("1.2.2", "^1.2.3"));
  }

  #[test]
  fn satisfies_caret_zero_major() {
    // ^0.2.3 means >=0.2.3 and <0.3.0 (stricter for 0.x)
    assert!(satisfies("0.2.3", "^0.2.3"));
    assert!(satisfies("0.2.9", "^0.2.3"));
    assert!(!satisfies("0.3.0", "^0.2.3"));
  }

  #[test]
  fn satisfies_tilde_range() {
    // ~1.2.3 means >=1.2.3 and <1.3.0
    assert!(satisfies("1.2.3", "~1.2.3"));
    assert!(satisfies("1.2.9", "~1.2.3"));
    assert!(!satisfies("1.3.0", "~1.2.3"));
    assert!(!satisfies("1.2.2", "~1.2.3"));
  }

  #[test]
  fn satisfies_gte() {
    assert!(satisfies("1.2.3", ">=1.2.3"));
    assert!(satisfies("2.0.0", ">=1.2.3"));
    assert!(!satisfies("1.2.2", ">=1.2.3"));
  }

  #[test]
  fn satisfies_complex_range() {
    // semver crate supports comma-separated ranges
    assert!(satisfies("1.5.0", ">=1.2.0, <2.0.0"));
    assert!(!satisfies("2.0.0", ">=1.2.0, <2.0.0"));
  }

  // -- resolve_version ------------------------------------------------------

  #[test]
  fn resolve_latest_when_no_constraint() {
    let entry = make_entry(&["1.0.0", "1.1.0", "2.0.0"], "2.0.0");
    let result = resolve_version(&entry, None).unwrap();
    assert_eq!(result, "2.0.0");
  }

  #[test]
  fn resolve_latest_when_empty_constraint() {
    let entry = make_entry(&["1.0.0", "1.1.0"], "1.1.0");
    let result = resolve_version(&entry, Some("")).unwrap();
    assert_eq!(result, "1.1.0");
  }

  #[test]
  fn resolve_exact_version() {
    let entry = make_entry(&["1.0.0", "1.1.0", "2.0.0"], "2.0.0");
    let result = resolve_version(&entry, Some("1.0.0")).unwrap();
    assert_eq!(result, "1.0.0");
  }

  #[test]
  fn resolve_caret_picks_highest() {
    let entry = make_entry(&["1.0.0", "1.1.0", "1.5.0", "2.0.0"], "2.0.0");
    let result = resolve_version(&entry, Some("^1.0.0")).unwrap();
    assert_eq!(result, "1.5.0");
  }

  #[test]
  fn resolve_tilde_picks_highest_patch() {
    let entry = make_entry(&["1.2.0", "1.2.5", "1.3.0"], "1.3.0");
    let result = resolve_version(&entry, Some("~1.2.0")).unwrap();
    assert_eq!(result, "1.2.5");
  }

  #[test]
  fn resolve_no_match_errors() {
    let entry = make_entry(&["1.0.0", "1.1.0"], "1.1.0");
    let result = resolve_version(&entry, Some("^2.0.0"));
    assert!(result.is_err());
  }

  #[test]
  fn resolve_empty_versions_errors() {
    let entry = CatalogEntry {
      latest: "1.0.0".to_string(),
      tier: 1,
      vendor: None,
      versions: HashMap::new(),
    };
    let result = resolve_version(&entry, None);
    assert!(matches!(result, Err(VersionError::NoVersions)));
  }

  // -- resolve_version_for_platform (SRCH-04) -------------------------------

  #[test]
  fn platform_resolution_picks_matching_os() {
    // Two versions: 2.0.0 targets macos, 1.0.0 targets windows.
    // A windows agent must get 1.0.0 even though 2.0.0 is higher.
    let entry = make_targeted_entry(
      &[("1.0.0", &["windows"], &[]), ("2.0.0", &["macos"], &[])],
      "2.0.0",
    );
    let result = resolve_version_for_platform(&entry, None, "windows", "x86_64").unwrap();
    assert_eq!(
      result, "1.0.0",
      "windows agent must skip the macos-only 2.0.0"
    );
  }

  #[test]
  fn platform_resolution_rejects_wrong_os() {
    // Only a macos build exists; a windows agent must get NoMatch, not the macos one.
    let entry = make_targeted_entry(&[("1.0.0", &["macos"], &[])], "1.0.0");
    let result = resolve_version_for_platform(&entry, None, "windows", "x86_64");
    assert!(
      matches!(result, Err(VersionError::NoPlatformMatch { .. })),
      "windows agent must reject a macos-only package, got {result:?}"
    );
  }

  #[test]
  fn platform_resolution_rejects_wrong_arch() {
    // macos build exists but only for aarch64; an x86_64 agent must reject it.
    let entry = make_targeted_entry(&[("1.0.0", &["macos"], &["aarch64"])], "1.0.0");
    let result = resolve_version_for_platform(&entry, None, "macos", "x86_64");
    assert!(
      matches!(result, Err(VersionError::NoPlatformMatch { .. })),
      "x86_64 agent must reject an aarch64-only package, got {result:?}"
    );
  }

  #[test]
  fn platform_resolution_picks_matching_arch() {
    // Two macos builds differing only by arch; pick the one matching the agent arch.
    let entry = make_targeted_entry(
      &[
        ("1.0.0", &["macos"], &["x86_64"]),
        ("2.0.0", &["macos"], &["aarch64"]),
      ],
      "2.0.0",
    );
    let result = resolve_version_for_platform(&entry, None, "macos", "x86_64").unwrap();
    assert_eq!(result, "1.0.0", "x86_64 agent must get the x86_64 build");
  }

  #[test]
  fn platform_resolution_empty_targets_match_any() {
    // Empty platforms/arch means "any" — should match regardless of agent.
    let entry = make_targeted_entry(&[("1.0.0", &[], &[])], "1.0.0");
    let result = resolve_version_for_platform(&entry, None, "linux", "aarch64").unwrap();
    assert_eq!(result, "1.0.0");
  }

  #[test]
  fn platform_resolution_honors_semver_constraint() {
    let entry = make_targeted_entry(
      &[
        ("1.0.0", &["windows"], &["x86_64"]),
        ("1.5.0", &["windows"], &["x86_64"]),
        ("2.0.0", &["windows"], &["x86_64"]),
      ],
      "2.0.0",
    );
    let result = resolve_version_for_platform(&entry, Some("^1.0.0"), "windows", "x86_64").unwrap();
    assert_eq!(result, "1.5.0");
  }
}
