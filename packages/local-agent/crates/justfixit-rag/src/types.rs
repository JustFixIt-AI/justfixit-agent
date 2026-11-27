use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixDocument {
  pub id: String,
  pub name: String,
  pub description: String,
  pub category: String,
  pub platform: String,
  pub detection: String,
  pub steps: String,
  pub risk_level: String,
  pub rollback: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutcomeDocument {
  pub id: String,
  pub problem: String,
  pub fix_id: String,
  pub model: String,
  pub success: bool,
  pub duration_secs: f64,
  pub timestamp: String,
  /// JSON-encoded chain metadata: attempt_number, total_candidates, tier.
  /// Empty string when not part of a fix chain (backward compatible).
  #[serde(default)]
  pub chain_metadata: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrainingPairDocument {
  pub id: String,
  pub problem: String,
  pub fix_id: String,
  pub symptoms: String,
  pub resolution: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureDocument {
  pub id: String,
  pub error_code: String,
  pub symptoms: String,
  pub fix_package_id: String,
  pub platform: String,
  pub category: String,
  pub frequency: u32,
  /// SRCH-04: CPU architecture this package targets (e.g. "x86_64", "aarch64").
  /// "all" means universal — matches any agent architecture.
  /// Defaults to "all" when the manifest omits arch (backward compatible).
  #[serde(default = "default_arch")]
  pub arch: String,
  /// SRCH-04: OS-version constraint (e.g. ">=13.0", ">=10.0,<12.0").
  /// `None` means unconstrained — matches any OS version.
  #[serde(default)]
  pub os_version: Option<String>,
}

fn default_arch() -> String {
  "all".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionMappingDocument {
  pub id: String,
  pub app_name: String,
  pub version: String,
  pub known_conflicts: String,
  pub fix_ids: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResearchDocument {
  pub id: String,
  pub title: String,
  pub content: String,
  pub date: String,
  pub category: String,
  pub source_file: String,
}

#[derive(Debug, Clone, Default)]
pub struct CorpusStats {
  pub fixes: u64,
  pub outcomes: u64,
  pub training_pairs: u64,
  pub signatures: u64,
  pub version_mappings: u64,
  pub research: u64,
}

impl CorpusStats {
  #[must_use]
  pub const fn total(&self) -> u64 {
    self.fixes
      + self.outcomes
      + self.training_pairs
      + self.signatures
      + self.version_mappings
      + self.research
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DocType {
  Fix,
  Outcome,
  TrainingPair,
  Signature,
  VersionMapping,
  Research,
}

impl DocType {
  #[must_use]
  pub const fn table_name(self) -> &'static str {
    match self {
      Self::Fix => "fixes_fts",
      Self::Outcome => "outcomes_fts",
      Self::TrainingPair => "training_pairs_fts",
      Self::Signature => "signatures_fts",
      Self::VersionMapping => "version_mappings_fts",
      Self::Research => "research_fts",
    }
  }

  #[must_use]
  pub const fn label(self) -> &'static str {
    match self {
      Self::Fix => "fix",
      Self::Outcome => "outcome",
      Self::TrainingPair => "training_pair",
      Self::Signature => "signature",
      Self::VersionMapping => "version_mapping",
      Self::Research => "research",
    }
  }

  pub const ALL: [DocType; 6] = [
    Self::Fix,
    Self::Outcome,
    Self::TrainingPair,
    Self::Signature,
    Self::VersionMapping,
    Self::Research,
  ];
}

impl std::fmt::Display for DocType {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str(self.label())
  }
}
