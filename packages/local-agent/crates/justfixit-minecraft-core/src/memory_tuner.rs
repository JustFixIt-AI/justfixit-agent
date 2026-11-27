//! JVM memory optimization for Minecraft instances.
//!
//! Calculates optimal `-Xmx` allocation based on mod count and system RAM,
//! and generates Aikar's GC flags for servers.

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryRecommendation {
  pub xmx_mb: u64,
  pub xms_mb: u64,
  pub mod_count: usize,
  pub system_ram_mb: u64,
  pub jvm_args: Vec<String>,
  pub rationale: String,
}

// ---------------------------------------------------------------------------
// Tuner
// ---------------------------------------------------------------------------

pub struct MemoryTuner;

impl MemoryTuner {
  pub fn new() -> Self {
    Self
  }

  /// Calculate optimal JVM memory allocation.
  ///
  /// - `mod_count`: Number of mods in the instance
  /// - `system_ram_bytes`: Total system RAM in bytes
  pub fn recommend(&self, mod_count: usize, system_ram_bytes: u64) -> MemoryRecommendation {
    let system_ram_mb = system_ram_bytes / (1024 * 1024);

    // Cap at 50% of system RAM, minimum 1GB for the OS
    let max_available_mb = system_ram_mb / 2;

    // Scale within range based on mod count
    let scaled_mb = match mod_count {
      0..=20 => {
        let ratio = mod_count as f64 / 20.0;
        2048 + (ratio * 1024.0) as u64
      }
      21..=50 => {
        let ratio = (mod_count - 20) as f64 / 30.0;
        4096 + (ratio * 2048.0) as u64
      }
      51..=100 => {
        let ratio = (mod_count - 50) as f64 / 50.0;
        6144 + (ratio * 2048.0) as u64
      }
      _ => {
        let ratio = ((mod_count - 100) as f64 / 100.0).min(1.0);
        8192 + (ratio * 2048.0) as u64
      }
    };

    let xmx_mb = scaled_mb.min(max_available_mb).max(1024);

    // For G1GC, Xms == Xmx is best practice
    let xms_mb = xmx_mb;

    let rationale = format!(
      "{} mods detected on system with {}MB RAM. Allocating {}MB ({}% of system RAM). \
             {}.",
      mod_count,
      system_ram_mb,
      xmx_mb,
      (xmx_mb * 100) / system_ram_mb.max(1),
      if mod_count > 100 {
        "Heavy modpack — consider removing unused mods"
      } else if mod_count > 50 {
        "Moderate-heavy modpack"
      } else if mod_count > 20 {
        "Moderate modpack"
      } else {
        "Light modpack"
      }
    );

    let mut jvm_args = vec![format!("-Xmx{}M", xmx_mb), format!("-Xms{}M", xms_mb)];

    // Always add G1GC base flags
    jvm_args.push("-XX:+UseG1GC".to_string());

    MemoryRecommendation {
      xmx_mb,
      xms_mb,
      mod_count,
      system_ram_mb,
      jvm_args,
      rationale,
    }
  }

  /// Generate Aikar's GC flags optimized for Minecraft servers.
  ///
  /// See: <https://docs.papermc.io/paper/aikars-flags/>
  pub fn aikars_flags(xmx_mb: u64) -> Vec<String> {
    let mut flags = vec![
      format!("-Xmx{}M", xmx_mb),
      format!("-Xms{}M", xmx_mb),
      "-XX:+UseG1GC".to_string(),
      "-XX:+ParallelRefProcEnabled".to_string(),
      "-XX:MaxGCPauseMillis=200".to_string(),
      "-XX:+UnlockExperimentalVMOptions".to_string(),
      "-XX:+DisableExplicitGC".to_string(),
      "-XX:+AlwaysPreTouch".to_string(),
      "-XX:G1NewSizePercent=30".to_string(),
      "-XX:G1MaxNewSizePercent=40".to_string(),
      "-XX:G1HeapRegionSize=8M".to_string(),
      "-XX:G1ReservePercent=20".to_string(),
      "-XX:G1HeapWastePercent=5".to_string(),
      "-XX:G1MixedGCCountTarget=4".to_string(),
      "-XX:InitiatingHeapOccupancyPercent=15".to_string(),
      "-XX:G1MixedGCLiveThresholdPercent=90".to_string(),
      "-XX:G1RSetUpdatingPauseTimePercent=5".to_string(),
      "-XX:SurvivorRatio=32".to_string(),
      "-XX:+PerfDisableSharedMem".to_string(),
      "-XX:MaxTenuringThreshold=1".to_string(),
    ];

    // Aikar recommends adjusting these values for 12GB+ heaps
    if xmx_mb >= 12288 {
      flags.retain(|f| {
        !f.starts_with("-XX:G1NewSizePercent")
          && !f.starts_with("-XX:G1MaxNewSizePercent")
          && !f.starts_with("-XX:G1HeapRegionSize")
          && !f.starts_with("-XX:G1ReservePercent")
          && !f.starts_with("-XX:InitiatingHeapOccupancyPercent")
      });
      flags.push("-XX:G1NewSizePercent=40".to_string());
      flags.push("-XX:G1MaxNewSizePercent=50".to_string());
      flags.push("-XX:G1HeapRegionSize=16M".to_string());
      flags.push("-XX:G1ReservePercent=15".to_string());
      flags.push("-XX:InitiatingHeapOccupancyPercent=20".to_string());
    }

    flags
  }

  /// Parse existing JVM arguments to extract current memory settings.
  pub fn parse_current_allocation(jvm_args: &[String]) -> Option<u64> {
    for arg in jvm_args {
      if let Some(val) = arg.strip_prefix("-Xmx") {
        return Self::parse_memory_value(val);
      }
    }
    None
  }

  /// Parse a memory value like "4G", "4096M", "4096m" into megabytes.
  pub fn parse_memory_value(value: &str) -> Option<u64> {
    let value = value.trim();
    if value.is_empty() {
      return None;
    }

    let (number_part, unit) = if value.ends_with('G') || value.ends_with('g') {
      (&value[..value.len() - 1], "G")
    } else if value.ends_with('M') || value.ends_with('m') {
      (&value[..value.len() - 1], "M")
    } else if value.ends_with('K') || value.ends_with('k') {
      (&value[..value.len() - 1], "K")
    } else {
      (value, "B")
    };

    let number: f64 = number_part.parse().ok()?;

    Some(match unit {
      "G" => (number * 1024.0) as u64,
      "M" => number as u64,
      "K" => (number / 1024.0) as u64,
      _ => (number / (1024.0 * 1024.0)) as u64,
    })
  }
}

impl Default for MemoryTuner {
  fn default() -> Self {
    Self::new()
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;

  const GB: u64 = 1024 * 1024 * 1024;

  #[test]
  fn test_recommend_zero_mods() {
    let tuner = MemoryTuner::new();
    let rec = tuner.recommend(0, 16 * GB);

    assert_eq!(rec.xmx_mb, 2048);
    assert_eq!(rec.xms_mb, rec.xmx_mb);
    assert!(rec.rationale.contains("Light modpack"));
  }

  #[test]
  fn test_recommend_10_mods() {
    let tuner = MemoryTuner::new();
    let rec = tuner.recommend(10, 16 * GB);

    assert!(rec.xmx_mb >= 2048);
    assert!(rec.xmx_mb <= 3072);
  }

  #[test]
  fn test_recommend_30_mods() {
    let tuner = MemoryTuner::new();
    let rec = tuner.recommend(30, 16 * GB);

    assert!(rec.xmx_mb >= 4096);
    assert!(rec.xmx_mb <= 6144);
    assert!(rec.rationale.contains("Moderate modpack"));
  }

  #[test]
  fn test_recommend_75_mods() {
    let tuner = MemoryTuner::new();
    let rec = tuner.recommend(75, 16 * GB);

    assert!(rec.xmx_mb >= 6144);
    assert!(rec.xmx_mb <= 8192);
  }

  #[test]
  fn test_recommend_150_mods() {
    let tuner = MemoryTuner::new();
    let rec = tuner.recommend(150, 16 * GB);

    assert!(rec.xmx_mb >= 8192);
    assert!(rec.rationale.contains("Heavy modpack"));
  }

  #[test]
  fn test_recommend_capped_at_50_percent_ram() {
    let tuner = MemoryTuner::new();
    let rec = tuner.recommend(200, 4 * GB);

    assert!(rec.xmx_mb <= 2048);
  }

  #[test]
  fn test_recommend_minimum_1gb() {
    let tuner = MemoryTuner::new();
    let rec = tuner.recommend(0, 1 * GB);

    assert!(rec.xmx_mb >= 512);
  }

  #[test]
  fn test_xms_equals_xmx() {
    let tuner = MemoryTuner::new();
    let rec = tuner.recommend(50, 16 * GB);
    assert_eq!(rec.xms_mb, rec.xmx_mb);
  }

  #[test]
  fn test_jvm_args_include_g1gc() {
    let tuner = MemoryTuner::new();
    let rec = tuner.recommend(10, 16 * GB);

    assert!(rec.jvm_args.contains(&"-XX:+UseG1GC".to_string()));
    assert!(rec.jvm_args.iter().any(|a| a.starts_with("-Xmx")));
    assert!(rec.jvm_args.iter().any(|a| a.starts_with("-Xms")));
  }

  #[test]
  fn test_aikars_flags_standard() {
    let flags = MemoryTuner::aikars_flags(8192);

    assert!(flags.contains(&"-Xmx8192M".to_string()));
    assert!(flags.contains(&"-Xms8192M".to_string()));
    assert!(flags.contains(&"-XX:+UseG1GC".to_string()));
    assert!(flags.contains(&"-XX:+ParallelRefProcEnabled".to_string()));
    assert!(flags.contains(&"-XX:MaxGCPauseMillis=200".to_string()));
    assert!(flags.contains(&"-XX:G1NewSizePercent=30".to_string()));
    assert!(flags.contains(&"-XX:G1MaxNewSizePercent=40".to_string()));
    assert!(flags.contains(&"-XX:G1HeapRegionSize=8M".to_string()));
  }

  #[test]
  fn test_aikars_flags_large_heap() {
    let flags = MemoryTuner::aikars_flags(16384);

    assert!(flags.contains(&"-XX:G1NewSizePercent=40".to_string()));
    assert!(flags.contains(&"-XX:G1MaxNewSizePercent=50".to_string()));
    assert!(flags.contains(&"-XX:G1HeapRegionSize=16M".to_string()));
    assert!(flags.contains(&"-XX:G1ReservePercent=15".to_string()));
    assert!(flags.contains(&"-XX:InitiatingHeapOccupancyPercent=20".to_string()));
    assert!(!flags.contains(&"-XX:G1NewSizePercent=30".to_string()));
  }

  #[test]
  fn test_parse_current_allocation() {
    let args = vec![
      "-Xms4G".to_string(),
      "-Xmx4G".to_string(),
      "-XX:+UseG1GC".to_string(),
    ];
    assert_eq!(MemoryTuner::parse_current_allocation(&args), Some(4096));

    let empty: Vec<String> = vec![];
    assert_eq!(MemoryTuner::parse_current_allocation(&empty), None);
  }

  #[test]
  fn test_parse_memory_value() {
    assert_eq!(MemoryTuner::parse_memory_value("4G"), Some(4096));
    assert_eq!(MemoryTuner::parse_memory_value("4g"), Some(4096));
    assert_eq!(MemoryTuner::parse_memory_value("4096M"), Some(4096));
    assert_eq!(MemoryTuner::parse_memory_value("4096m"), Some(4096));
    assert_eq!(MemoryTuner::parse_memory_value("2048M"), Some(2048));
    assert_eq!(MemoryTuner::parse_memory_value("0.5G"), Some(512));
    assert_eq!(MemoryTuner::parse_memory_value(""), None);
  }

  #[test]
  fn test_memory_recommendation_serializable() {
    let tuner = MemoryTuner::new();
    let rec = tuner.recommend(50, 16 * GB);

    let json = serde_json::to_string(&rec).expect("serialize");
    let deserialized: MemoryRecommendation = serde_json::from_str(&json).expect("deserialize");

    assert_eq!(deserialized.mod_count, 50);
    assert_eq!(deserialized.xmx_mb, rec.xmx_mb);
  }
}
