//! Core domain types for `justfixit-privacy-cleaner`.
//!
//! All user-facing and telemetry types are structurally counts-only: no file
//! paths, file names, thumbnails, or URLs can be represented in them.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Compile-time local-only trigger proof (anti-misuse guard, OD-5).
///
/// Intentionally does **not** derive `Deserialize`: remote API endpoints, MCP
/// servers, and network messages cannot construct a `Trigger`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
  /// Initiated directly by the local user interacting with the desktop UI.
  LocalUserUi,
}

/// Time window controlling which artifacts are in scope for MAP / EXECUTE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TimeWindow {
  LastHour,
  Today,
  Last24Hours,
  Since(DateTime<Utc>),
  AllTime,
}

impl TimeWindow {
  /// Resolve the inclusive start timestamp for this window relative to `now`.
  /// Returns `None` for [`TimeWindow::AllTime`].
  pub fn start_time(self, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    match self {
      Self::LastHour => Some(now - Duration::hours(1)),
      Self::Today => now
        .date_naive()
        .and_hms_opt(0, 0, 0)
        .map(|naive| naive.and_utc()),
      Self::Last24Hours => Some(now - Duration::hours(24)),
      Self::Since(ts) => Some(ts),
      Self::AllTime => None,
    }
  }

  /// Return `true` when `timestamp` falls inside `[start_time(now), now]`.
  pub fn contains(self, timestamp: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    match self.start_time(now) {
      Some(start) => timestamp >= start && timestamp <= now + Duration::seconds(60),
      None => true,
    }
  }
}

/// All 14 artifact categories covered by the privacy cleaner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactCategory {
  BrowserHistory,
  BrowserCookies,
  BrowserCache,
  BrowserDownloads,
  BrowserSessions,
  BrowserAutofill,
  Thumbnails,
  RecentDocuments,
  Screenshots,
  Downloads,
  /// Opt-in only (OFF by default per OD-2).
  LlmChatHistory,
  /// Opt-in only (OFF by default per OD-3).
  ShellHistory,
  /// Declarative temporary and application cache junk artifacts.
  TempCache,
  /// Potentially unwanted program (PUP) or opt-in bloatware artifacts.
  PupArtifact,
}

impl ArtifactCategory {
  /// All 14 categories in deterministic order.
  pub const ALL: [Self; 14] = [
    Self::BrowserHistory,
    Self::BrowserCookies,
    Self::BrowserCache,
    Self::BrowserDownloads,
    Self::BrowserSessions,
    Self::BrowserAutofill,
    Self::Thumbnails,
    Self::RecentDocuments,
    Self::Screenshots,
    Self::Downloads,
    Self::LlmChatHistory,
    Self::ShellHistory,
    Self::TempCache,
    Self::PupArtifact,
  ];

  /// Default-enabled categories (excludes opt-in LLM chat & shell histories).
  pub fn default_enabled() -> BTreeSet<Self> {
    Self::ALL
      .into_iter()
      .filter(|c| !c.is_opt_in_only())
      .collect()
  }

  /// Whether this category must default OFF and require explicit user opt-in.
  pub const fn is_opt_in_only(self) -> bool {
    matches!(self, Self::LlmChatHistory | Self::ShellHistory)
  }

  /// Stable bitmask position for compact audit and telemetry records.
  pub const fn bit(self) -> u32 {
    match self {
      Self::BrowserHistory => 1 << 0,
      Self::BrowserCookies => 1 << 1,
      Self::BrowserCache => 1 << 2,
      Self::BrowserDownloads => 1 << 3,
      Self::BrowserSessions => 1 << 4,
      Self::BrowserAutofill => 1 << 5,
      Self::Thumbnails => 1 << 6,
      Self::RecentDocuments => 1 << 7,
      Self::Screenshots => 1 << 8,
      Self::Downloads => 1 << 9,
      Self::LlmChatHistory => 1 << 10,
      Self::ShellHistory => 1 << 11,
      Self::TempCache => 1 << 12,
      Self::PupArtifact => 1 << 13,
    }
  }

  /// Human-readable, dignity-first label (no shaming, counts-only UX).
  pub const fn label(self) -> &'static str {
    match self {
      Self::BrowserHistory => "Browsing history",
      Self::BrowserCookies => "Site cookies & sign-in tokens",
      Self::BrowserCache => "Browser temporary cache",
      Self::BrowserDownloads => "Browser download list",
      Self::BrowserSessions => "Open & recent browser tabs",
      Self::BrowserAutofill => "Saved form entries",
      Self::Thumbnails => "Preview thumbnails",
      Self::RecentDocuments => "Recent document shortcuts",
      Self::Screenshots => "Recent screenshots",
      Self::Downloads => "Recent downloads",
      Self::LlmChatHistory => "AI chat history (opt-in)",
      Self::ShellHistory => "Command-line history (opt-in)",
      Self::TempCache => "Temporary & cache junk",
      Self::PupArtifact => "Potentially unwanted program artifacts",
    }
  }
}

/// Compute a stable bitmask for any iterator of categories.
pub fn category_bitmask<I: IntoIterator<Item = ArtifactCategory>>(cats: I) -> u32 {
  cats.into_iter().fold(0u32, |acc, c| acc | c.bit())
}

/// Per-category counts returned to the UI. Contains ZERO file names or paths.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryCount {
  pub item_count: u64,
  pub total_bytes: u64,
}

/// Counts-only MAP output safe to serialize directly to the desktop UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountsOnlyReport {
  pub window: TimeWindow,
  pub generated_at: DateTime<Utc>,
  pub categories: BTreeMap<ArtifactCategory, CategoryCount>,
}

impl CountsOnlyReport {
  /// Total items across all enumerated categories.
  pub fn total_items(&self) -> u64 {
    self.categories.values().map(|c| c.item_count).sum()
  }

  /// Total bytes across all enumerated categories.
  pub fn total_bytes(&self) -> u64 {
    self.categories.values().map(|c| c.total_bytes).sum()
  }

  /// Bitmask of categories with at least one item.
  pub fn populated_bitmask(&self) -> u32 {
    category_bitmask(
      self
        .categories
        .iter()
        .filter(|(_, v)| v.item_count > 0)
        .map(|(k, _)| *k),
    )
  }
}

/// Coarsened count bucket for opt-in telemetry (never exact item counts).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CountBucket {
  Zero,
  OneToTen,
  ElevenToHundred,
  HundredOneToThousand,
  OverThousand,
}

impl CountBucket {
  pub const fn from_count(n: u64) -> Self {
    match n {
      0 => Self::Zero,
      1..=10 => Self::OneToTen,
      11..=100 => Self::ElevenToHundred,
      101..=1000 => Self::HundredOneToThousand,
      _ => Self::OverThousand,
    }
  }
}

/// Privacy-safe opt-in telemetry payload (OD-8: opt-in only, default OFF).
///
/// Contains only hour-bucketed timestamp, coarse OS family, category bitmask,
/// and bucketed counts — zero paths, hostnames, or exact counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetrySummary {
  pub hour_bucket_utc: String,
  pub os_family: String,
  pub category_bitmask: u32,
  pub removed_bucket: CountBucket,
  pub quarantined_bucket: CountBucket,
  pub elapsed_secs_bucket: CountBucket,
}

impl TelemetrySummary {
  /// Build a bucketed telemetry summary and validate it contains no path-like strings.
  pub fn from_run(
    timestamp: DateTime<Utc>,
    os_family: &str,
    bitmask: u32,
    removed: u64,
    quarantined: u64,
    elapsed_secs: u64,
  ) -> Result<Self, String> {
    let summary = Self {
      hour_bucket_utc: timestamp.format("%Y-%m-%dT%H:00:00Z").to_string(),
      os_family: os_family.to_ascii_lowercase(),
      category_bitmask: bitmask,
      removed_bucket: CountBucket::from_count(removed),
      quarantined_bucket: CountBucket::from_count(quarantined),
      elapsed_secs_bucket: CountBucket::from_count(elapsed_secs),
    };
    summary.assert_egress_safe()?;
    Ok(summary)
  }

  /// Fail-closed egress check denying any serialized payload containing path-like tokens.
  pub fn assert_egress_safe(&self) -> Result<(), String> {
    let json = serde_json::to_string(self).map_err(|e| e.to_string())?;
    if contains_path_like_pattern(&json) {
      return Err("telemetry payload rejected by path-egress guard".to_string());
    }
    Ok(())
  }
}

/// Detect POSIX or Windows filesystem path fragments inside a serialized string.
pub fn contains_path_like_pattern(text: &str) -> bool {
  let lower = text.to_ascii_lowercase();
  lower.contains("/users/")
    || lower.contains("/home/")
    || lower.contains("/library/")
    || lower.contains("/private/")
    || lower.contains("c:\\")
    || lower.contains("c:\\\\")
    || lower.contains("\\appdata\\")
    || lower.contains("\\\\appdata\\\\")
    || lower.contains(".sqlite")
    || lower.contains(".plist")
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn opt_in_categories_default_off() {
    let defaults = ArtifactCategory::default_enabled();
    assert!(!defaults.contains(&ArtifactCategory::LlmChatHistory));
    assert!(!defaults.contains(&ArtifactCategory::ShellHistory));
    assert!(defaults.contains(&ArtifactCategory::BrowserHistory));
    assert!(defaults.contains(&ArtifactCategory::TempCache));
    assert!(defaults.contains(&ArtifactCategory::PupArtifact));
    assert_eq!(defaults.len(), 12);
  }

  #[test]
  fn telemetry_summary_buckets_counts_and_rejects_paths() {
    let now = Utc::now();
    let ok = TelemetrySummary::from_run(now, "macos", 0b101, 42, 2, 7).unwrap();
    assert_eq!(ok.removed_bucket, CountBucket::ElevenToHundred);
    assert_eq!(ok.quarantined_bucket, CountBucket::OneToTen);

    let bad = TelemetrySummary::from_run(now, "/Users/alice/macos", 0b1, 1, 0, 1);
    assert!(bad.is_err());
  }
}
