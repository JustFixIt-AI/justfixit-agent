//! Minecraft game instance detection.
//!
//! Discovers Minecraft installations across the official launcher, Prism
//! Launcher, MultiMC, ATLauncher, and CurseForge on macOS, Windows, and Linux.

use justfixit_minecraft_core::launcher_version::normalize_launcher_version_id;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use tracing::{debug, info, warn};

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum LauncherType {
  Official,
  PrismLauncher,
  MultiMC,
  ATLauncher,
  CurseForge,
  Unknown,
}

impl std::fmt::Display for LauncherType {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Official => write!(f, "Official Launcher"),
      Self::PrismLauncher => write!(f, "Prism Launcher"),
      Self::MultiMC => write!(f, "MultiMC"),
      Self::ATLauncher => write!(f, "ATLauncher"),
      Self::CurseForge => write!(f, "CurseForge"),
      Self::Unknown => write!(f, "Unknown"),
    }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum LoaderType {
  Vanilla,
  Fabric,
  Forge,
  NeoForge,
  Quilt,
  Unknown,
}

impl std::fmt::Display for LoaderType {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Vanilla => write!(f, "Vanilla"),
      Self::Fabric => write!(f, "Fabric"),
      Self::Forge => write!(f, "Forge"),
      Self::NeoForge => write!(f, "NeoForge"),
      Self::Quilt => write!(f, "Quilt"),
      Self::Unknown => write!(f, "Unknown"),
    }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MinecraftInstance {
  pub path: PathBuf,
  pub launcher: LauncherType,
  pub name: String,
  pub minecraft_version: Option<String>,
  pub loader_type: LoaderType,
  pub mod_count: usize,
  pub has_crash_reports: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BedrockDetection {
  pub path: PathBuf,
  pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DetectionResult {
  JavaEdition(MinecraftInstance),
  BedrockDetected(BedrockDetection),
}

pub const BEDROCK_REJECTION_MESSAGE: &str = "We found Minecraft Bedrock Edition on your computer. \
   justfixit currently supports Minecraft Java Edition only. \
   Bedrock Edition support is coming soon!";

// ---------------------------------------------------------------------------
// Detector
// ---------------------------------------------------------------------------

pub struct InstanceDetector;

impl InstanceDetector {
  pub fn new() -> Self {
    Self
  }

  /// Detect all Minecraft instances on the system.
  pub fn detect_all(&self) -> Vec<MinecraftInstance> {
    let mut instances = Vec::new();

    // Official launcher
    if let Some(path) = Self::official_minecraft_dir() {
      if path.is_dir() {
        if let Some(inst) = self.probe_instance(&path, LauncherType::Official, "Default") {
          info!(path = %path.display(), "found official Minecraft installation");
          instances.push(inst);
        }
      }
    }

    // Prism Launcher
    if let Some(base) = Self::prism_instances_dir() {
      self.scan_launcher_instances(&base, LauncherType::PrismLauncher, &mut instances);
    }

    // MultiMC
    if let Some(base) = Self::multimc_instances_dir() {
      self.scan_launcher_instances(&base, LauncherType::MultiMC, &mut instances);
    }

    // ATLauncher
    if let Some(base) = Self::atlauncher_instances_dir() {
      self.scan_launcher_instances(&base, LauncherType::ATLauncher, &mut instances);
    }

    // CurseForge
    if let Some(base) = Self::curseforge_instances_dir() {
      self.scan_launcher_instances(&base, LauncherType::CurseForge, &mut instances);
    }

    instances
  }

  /// Detect all installations, including Bedrock Edition (returned as
  /// friendly rejection messages rather than errors).
  pub fn detect_all_extended(&self) -> Vec<DetectionResult> {
    let mut results: Vec<DetectionResult> = self
      .detect_all()
      .into_iter()
      .map(DetectionResult::JavaEdition)
      .collect();

    if let Some(bedrock) = self.detect_bedrock() {
      results.push(DetectionResult::BedrockDetected(bedrock));
    }

    results
  }

  /// Check whether Minecraft Bedrock Edition (Windows 10/11) is installed.
  ///
  /// Bedrock Edition is a UWP app and stores its data under `LocalAppData`.
  /// We cannot diagnose or fix it, so we return a friendly message instead.
  pub fn detect_bedrock(&self) -> Option<BedrockDetection> {
    if let Some(path) = Self::bedrock_dir() {
      if path.is_dir() {
        warn!(path = %path.display(), "Bedrock Edition detected — not supported");
        return Some(BedrockDetection {
          path,
          message: BEDROCK_REJECTION_MESSAGE.to_string(),
        });
      }
    }

    None
  }

  /// Probe a specific directory to see if it's a Minecraft instance.
  pub fn probe_instance(
    &self,
    path: &Path,
    launcher: LauncherType,
    name: &str,
  ) -> Option<MinecraftInstance> {
    if !path.is_dir() {
      return None;
    }

    // For third-party launchers, the actual .minecraft content may be
    // inside a `.minecraft` subdirectory
    let mc_dir = if path.join("mods").is_dir() || path.join("versions").is_dir() {
      path.to_path_buf()
    } else if path.join(".minecraft").is_dir() {
      path.join(".minecraft")
    } else {
      // No recognizable MC structure
      return None;
    };

    let mod_count = Self::count_mods(&mc_dir);
    let loader_type = Self::detect_loader(&mc_dir);
    let minecraft_version = Self::detect_mc_version(&mc_dir);
    let has_crash_reports = mc_dir.join("crash-reports").is_dir()
      && std::fs::read_dir(mc_dir.join("crash-reports")).is_ok_and(|rd| rd.count() > 0);

    Some(MinecraftInstance {
      path: mc_dir,
      launcher,
      name: name.to_string(),
      minecraft_version,
      loader_type,
      mod_count,
      has_crash_reports,
    })
  }

  fn scan_launcher_instances(
    &self,
    base_dir: &Path,
    launcher: LauncherType,
    instances: &mut Vec<MinecraftInstance>,
  ) {
    if !base_dir.is_dir() {
      return;
    }

    let entries = match std::fs::read_dir(base_dir) {
      Ok(e) => e,
      Err(_) => return,
    };

    for entry in entries.flatten() {
      let entry_path = entry.path();
      if entry_path.is_dir() {
        let name = entry.file_name().to_str().unwrap_or("unnamed").to_string();

        if let Some(inst) = self.probe_instance(&entry_path, launcher.clone(), &name) {
          debug!(
              launcher = %launcher,
              name = %name,
              path = %entry_path.display(),
              "found launcher instance"
          );
          instances.push(inst);
        }
      }
    }
  }

  fn count_mods(mc_dir: &Path) -> usize {
    let mods_dir = mc_dir.join("mods");
    if !mods_dir.is_dir() {
      return 0;
    }

    std::fs::read_dir(&mods_dir).map_or(0, |entries| {
      entries
        .flatten()
        .filter(|e| e.path().extension().and_then(|ext| ext.to_str()) == Some("jar"))
        .count()
    })
  }

  fn detect_loader(mc_dir: &Path) -> LoaderType {
    let mods_dir = mc_dir.join("mods");
    if !mods_dir.is_dir() {
      return LoaderType::Vanilla;
    }

    // Check for loader-specific files/directories
    if mc_dir.join(".fabric").is_dir()
      || mc_dir
        .join("config")
        .join("fabric_loader.properties")
        .exists()
    {
      return LoaderType::Fabric;
    }

    // Check for Forge-specific indicators
    if mc_dir.join("config").join("forge-client.toml").exists()
      || mc_dir.join("config").join("forge-common.toml").exists()
    {
      return LoaderType::Forge;
    }

    // Check for NeoForge
    if mc_dir.join("config").join("neoforge-client.toml").exists()
      || mc_dir.join("config").join("neoforge-common.toml").exists()
    {
      return LoaderType::NeoForge;
    }

    // Check for Quilt
    if mc_dir
      .join("config")
      .join("quilt-loader.properties")
      .exists()
    {
      return LoaderType::Quilt;
    }

    // If there are mods but we can't identify the loader
    if std::fs::read_dir(&mods_dir).is_ok_and(|rd| rd.count() > 0) {
      return LoaderType::Unknown;
    }

    LoaderType::Vanilla
  }

  fn detect_mc_version(mc_dir: &Path) -> Option<String> {
    // 3-source cascade: launcher_profiles → versions dir → crash reports
    let version_re = Regex::new(r"(\d+\.\d+(?:\.\d+)?)").ok()?;

    // Source 1: launcher_profiles.json
    if let Some(v) = Self::version_from_launcher_profiles(mc_dir, &version_re) {
      debug!(version = %v, "detected MC version from launcher_profiles.json");
      return Some(v);
    }

    // Source 2: versions/<dir>/<dir>.json
    if let Some(v) = Self::version_from_versions_dir(mc_dir, &version_re) {
      debug!(version = %v, "detected MC version from versions directory");
      return Some(v);
    }

    // Source 3: crash reports
    if let Some(v) = Self::version_from_crash_reports(mc_dir) {
      debug!(version = %v, "detected MC version from crash reports");
      return Some(v);
    }

    None
  }

  fn version_from_launcher_profiles(mc_dir: &Path, version_re: &Regex) -> Option<String> {
    let profiles_path = mc_dir.join("launcher_profiles.json");
    let content = std::fs::read_to_string(&profiles_path).ok()?;
    let profiles: LauncherProfiles = serde_json::from_str(&content).ok()?;

    let mut best_version = None;
    let mut best_time = String::new();

    for profile in profiles.profiles.values() {
      if let Some(ref version_id) = profile.last_version_id {
        let last_used = profile.last_used.as_deref().unwrap_or("");
        if last_used >= best_time.as_str() {
          best_time = last_used.to_string();
          // Strip loader-qualified ids (fabric-loader-…-1.21.5 → 1.21.5).
          // Do NOT take the first \d+.\d+ (that is the loader semver).
          let (mc, _) = normalize_launcher_version_id(version_id);
          if version_re.is_match(&mc) {
            best_version = Some(mc);
          }
        }
      }
    }

    best_version
  }

  fn version_from_versions_dir(mc_dir: &Path, version_re: &Regex) -> Option<String> {
    let versions_dir = mc_dir.join("versions");
    if !versions_dir.is_dir() {
      return None;
    }

    let mut best_version = None;
    let mut best_mtime = std::time::SystemTime::UNIX_EPOCH;

    let entries = std::fs::read_dir(&versions_dir).ok()?;
    for entry in entries.flatten() {
      let dir_name = entry.file_name();
      let dir_name_str = dir_name.to_string_lossy();
      let json_path = entry.path().join(format!("{dir_name_str}.json"));

      if !json_path.is_file() {
        continue;
      }

      let mtime = std::fs::metadata(&json_path)
        .and_then(|m| m.modified())
        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);

      if mtime <= best_mtime {
        continue;
      }

      if let Ok(content) = std::fs::read_to_string(&json_path) {
        if let Ok(vj) = serde_json::from_str::<VersionJson>(&content) {
          // Modded versions use inheritsFrom to reference the base MC version
          let raw = vj.inherits_from.as_deref().unwrap_or(&vj.id);
          if let Some(caps) = version_re.captures(raw) {
            best_version = Some(caps[1].to_string());
            best_mtime = mtime;
          }
        }
      }
    }

    best_version
  }

  fn version_from_crash_reports(mc_dir: &Path) -> Option<String> {
    let crash_dir = mc_dir.join("crash-reports");
    if !crash_dir.is_dir() {
      return None;
    }

    let fs = crate::NativeFileSystem;
    let crash_dir_str = crash_dir.to_string_lossy();
    let reports =
      justfixit_minecraft_core::crash_parser::parse_crash_directory(&crash_dir_str, &fs).ok()?;

    // Most recent crash report first (they're sorted by filename descending)
    reports
      .into_iter()
      .filter_map(|r| r.minecraft_version)
      .next()
  }

  // ---------------------------------------------------------------------------
  // Platform-specific paths
  // ---------------------------------------------------------------------------

  pub fn official_minecraft_dir() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
      dirs::home_dir().map(|h| h.join("Library/Application Support/minecraft"))
    }

    #[cfg(target_os = "linux")]
    {
      dirs::home_dir().map(|h| h.join(".minecraft"))
    }

    #[cfg(target_os = "windows")]
    {
      dirs::data_dir().map(|d| d.join(".minecraft"))
    }
  }

  pub fn prism_instances_dir() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
      dirs::home_dir().map(|h| h.join("Library/Application Support/PrismLauncher/instances"))
    }

    #[cfg(target_os = "linux")]
    {
      dirs::data_local_dir().map(|d| d.join("PrismLauncher/instances"))
    }

    #[cfg(target_os = "windows")]
    {
      dirs::data_dir().map(|d| d.join("PrismLauncher/instances"))
    }
  }

  pub fn multimc_instances_dir() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
      dirs::home_dir().map(|h| h.join("Library/Application Support/MultiMC/instances"))
    }

    #[cfg(target_os = "linux")]
    {
      dirs::data_local_dir().map(|d| d.join("multimc/instances"))
    }

    #[cfg(target_os = "windows")]
    {
      dirs::data_dir().map(|d| d.join("MultiMC/instances"))
    }
  }

  pub fn atlauncher_instances_dir() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
      dirs::home_dir().map(|h| h.join("Library/Application Support/ATLauncher/instances"))
    }

    #[cfg(target_os = "linux")]
    {
      dirs::config_dir().map(|d| d.join("ATLauncher/instances"))
    }

    #[cfg(target_os = "windows")]
    {
      dirs::data_dir().map(|d| d.join("ATLauncher/instances"))
    }
  }

  pub fn curseforge_instances_dir() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
      dirs::home_dir().map(|h| h.join("curseforge/minecraft/Instances"))
    }

    #[cfg(target_os = "linux")]
    {
      dirs::home_dir().map(|h| h.join("curseforge/minecraft/Instances"))
    }

    #[cfg(target_os = "windows")]
    {
      dirs::home_dir().map(|h| h.join("curseforge/minecraft/Instances"))
    }
  }

  /// Bedrock Edition (Windows UWP app) data directory.
  ///
  /// On Windows this lives under `%LOCALAPPDATA%\Packages\Microsoft.MinecraftUWP_8wekyb3d8bbwe\LocalState\games\com.mojang`.
  /// On other platforms Bedrock doesn't exist, so we return `None`.
  pub fn bedrock_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
      dirs::data_local_dir().map(|d| {
        d.join("Packages")
          .join("Microsoft.MinecraftUWP_8wekyb3d8bbwe")
          .join("LocalState")
          .join("games")
          .join("com.mojang")
      })
    }

    #[cfg(not(target_os = "windows"))]
    {
      None
    }
  }

  /// Check whether a given path looks like a Bedrock Edition data directory.
  ///
  /// Useful when the user explicitly points us at a path and we want to
  /// detect it as Bedrock rather than silently failing.
  pub fn is_bedrock_path(path: &Path) -> bool {
    let path_str = path.to_string_lossy();
    path_str.contains("Microsoft.MinecraftUWP") && path_str.contains("com.mojang")
  }
}

// ---------------------------------------------------------------------------
// Serde types for version detection
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct LauncherProfiles {
  #[serde(default)]
  profiles: std::collections::HashMap<String, LauncherProfile>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LauncherProfile {
  last_version_id: Option<String>,
  last_used: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VersionJson {
  id: String,
  inherits_from: Option<String>,
}

impl Default for InstanceDetector {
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
  use std::fs;
  use tempfile::TempDir;

  fn create_mock_instance(base: &Path, with_mods: bool, loader_config: Option<&str>) -> PathBuf {
    let mc_dir = base.to_path_buf();
    fs::create_dir_all(&mc_dir).expect("create mc dir");

    if with_mods {
      let mods_dir = mc_dir.join("mods");
      fs::create_dir_all(&mods_dir).expect("create mods dir");

      // Create fake JAR files
      fs::write(mods_dir.join("mod-a.jar"), b"fake jar").expect("write mod");
      fs::write(mods_dir.join("mod-b.jar"), b"fake jar").expect("write mod");
      fs::write(mods_dir.join("readme.txt"), b"not a mod").expect("write readme");
    }

    if let Some(loader) = loader_config {
      let config_dir = mc_dir.join("config");
      fs::create_dir_all(&config_dir).expect("create config dir");
      match loader {
        "fabric" => {
          fs::write(config_dir.join("fabric_loader.properties"), "side=client")
            .expect("write config");
        }
        "forge" => {
          fs::write(config_dir.join("forge-client.toml"), "[general]").expect("write config");
        }
        "neoforge" => {
          fs::write(config_dir.join("neoforge-client.toml"), "[general]").expect("write config");
        }
        "quilt" => {
          fs::write(config_dir.join("quilt-loader.properties"), "env=client")
            .expect("write config");
        }
        _ => {}
      }
    }

    mc_dir
  }

  #[test]
  fn test_probe_vanilla_instance() {
    let tmp = TempDir::new().expect("create temp dir");
    let mc_dir = tmp.path().join("minecraft");
    fs::create_dir_all(mc_dir.join("versions")).expect("create versions dir");

    let detector = InstanceDetector::new();
    let inst = detector.probe_instance(&mc_dir, LauncherType::Official, "Default");

    assert!(inst.is_some());
    let inst = inst.unwrap();
    assert_eq!(inst.launcher, LauncherType::Official);
    assert_eq!(inst.name, "Default");
    assert_eq!(inst.mod_count, 0);
    assert_eq!(inst.loader_type, LoaderType::Vanilla);
    assert!(!inst.has_crash_reports);
  }

  #[test]
  fn test_probe_fabric_instance() {
    let tmp = TempDir::new().expect("create temp dir");
    create_mock_instance(tmp.path(), true, Some("fabric"));

    let detector = InstanceDetector::new();
    let inst = detector.probe_instance(tmp.path(), LauncherType::PrismLauncher, "Fabric Test");

    assert!(inst.is_some());
    let inst = inst.unwrap();
    assert_eq!(inst.loader_type, LoaderType::Fabric);
    assert_eq!(inst.mod_count, 2);
  }

  #[test]
  fn test_probe_forge_instance() {
    let tmp = TempDir::new().expect("create temp dir");
    create_mock_instance(tmp.path(), true, Some("forge"));

    let detector = InstanceDetector::new();
    let inst = detector.probe_instance(tmp.path(), LauncherType::Official, "Forge Test");

    assert!(inst.is_some());
    let inst = inst.unwrap();
    assert_eq!(inst.loader_type, LoaderType::Forge);
  }

  #[test]
  fn test_probe_neoforge_instance() {
    let tmp = TempDir::new().expect("create temp dir");
    create_mock_instance(tmp.path(), true, Some("neoforge"));

    let detector = InstanceDetector::new();
    let inst = detector.probe_instance(tmp.path(), LauncherType::Official, "NeoForge");

    assert!(inst.is_some());
    assert_eq!(inst.unwrap().loader_type, LoaderType::NeoForge);
  }

  #[test]
  fn test_probe_quilt_instance() {
    let tmp = TempDir::new().expect("create temp dir");
    create_mock_instance(tmp.path(), true, Some("quilt"));

    let detector = InstanceDetector::new();
    let inst = detector.probe_instance(tmp.path(), LauncherType::Official, "Quilt");

    assert!(inst.is_some());
    assert_eq!(inst.unwrap().loader_type, LoaderType::Quilt);
  }

  #[test]
  fn test_probe_with_crash_reports() {
    let tmp = TempDir::new().expect("create temp dir");
    create_mock_instance(tmp.path(), true, Some("fabric"));

    let crash_dir = tmp.path().join("crash-reports");
    fs::create_dir_all(&crash_dir).expect("create crash dir");
    fs::write(
      crash_dir.join("crash-2026-03-20_14.23.45-client.txt"),
      "crash data",
    )
    .expect("write crash");

    let detector = InstanceDetector::new();
    let inst = detector
      .probe_instance(tmp.path(), LauncherType::Official, "Test")
      .unwrap();

    assert!(inst.has_crash_reports);
  }

  #[test]
  fn test_probe_nonexistent_directory() {
    let detector = InstanceDetector::new();
    let inst = detector.probe_instance(
      Path::new("/nonexistent/path"),
      LauncherType::Official,
      "Test",
    );
    assert!(inst.is_none());
  }

  #[test]
  fn test_probe_empty_directory() {
    let tmp = TempDir::new().expect("create temp dir");
    let detector = InstanceDetector::new();
    let inst = detector.probe_instance(tmp.path(), LauncherType::Official, "Test");
    assert!(inst.is_none());
  }

  #[test]
  fn test_probe_instance_with_dotminecraft_subdir() {
    let tmp = TempDir::new().expect("create temp dir");
    let inner = tmp.path().join(".minecraft");
    create_mock_instance(&inner, true, Some("fabric"));

    let detector = InstanceDetector::new();
    let inst = detector.probe_instance(tmp.path(), LauncherType::PrismLauncher, "Instance 1");

    assert!(inst.is_some());
    let inst = inst.unwrap();
    assert_eq!(inst.mod_count, 2);
    assert_eq!(inst.loader_type, LoaderType::Fabric);
  }

  #[test]
  fn test_count_mods_only_jars() {
    let tmp = TempDir::new().expect("create temp dir");
    let mods_dir = tmp.path().join("mods");
    fs::create_dir_all(&mods_dir).expect("create mods dir");

    fs::write(mods_dir.join("mod1.jar"), b"jar").expect("write");
    fs::write(mods_dir.join("mod2.jar"), b"jar").expect("write");
    fs::write(mods_dir.join("mod3.jar.disabled"), b"disabled").expect("write");
    fs::write(mods_dir.join("readme.txt"), b"text").expect("write");

    let count = InstanceDetector::count_mods(tmp.path());
    assert_eq!(count, 2);
  }

  #[test]
  fn test_scan_launcher_instances() {
    let tmp = TempDir::new().expect("create temp dir");

    // Create two instances
    let inst1_dir = tmp.path().join("Survival");
    create_mock_instance(&inst1_dir, true, Some("fabric"));

    let inst2_dir = tmp.path().join("Creative");
    create_mock_instance(&inst2_dir, false, None);
    // Creative needs to have something to be detected
    fs::create_dir_all(inst2_dir.join("versions")).expect("create versions");

    let detector = InstanceDetector::new();
    let mut instances = Vec::new();
    detector.scan_launcher_instances(tmp.path(), LauncherType::PrismLauncher, &mut instances);

    assert_eq!(instances.len(), 2);
    assert!(
      instances
        .iter()
        .any(|i| i.name == "Survival" && i.mod_count == 2)
    );
    assert!(
      instances
        .iter()
        .any(|i| i.name == "Creative" && i.mod_count == 0)
    );
  }

  #[test]
  fn test_launcher_type_display() {
    assert_eq!(LauncherType::Official.to_string(), "Official Launcher");
    assert_eq!(LauncherType::PrismLauncher.to_string(), "Prism Launcher");
    assert_eq!(LauncherType::MultiMC.to_string(), "MultiMC");
    assert_eq!(LauncherType::ATLauncher.to_string(), "ATLauncher");
    assert_eq!(LauncherType::CurseForge.to_string(), "CurseForge");
  }

  #[test]
  fn test_loader_type_display() {
    assert_eq!(LoaderType::Vanilla.to_string(), "Vanilla");
    assert_eq!(LoaderType::Fabric.to_string(), "Fabric");
    assert_eq!(LoaderType::Forge.to_string(), "Forge");
    assert_eq!(LoaderType::NeoForge.to_string(), "NeoForge");
    assert_eq!(LoaderType::Quilt.to_string(), "Quilt");
  }

  #[test]
  fn test_official_minecraft_dir_returns_some() {
    // Should always return Some on any platform with a home dir
    let path = InstanceDetector::official_minecraft_dir();
    assert!(path.is_some());
  }

  #[test]
  fn test_prism_instances_dir_returns_some() {
    let path = InstanceDetector::prism_instances_dir();
    assert!(path.is_some());
  }

  #[test]
  fn test_instance_serializable() {
    let inst = MinecraftInstance {
      path: PathBuf::from("/test"),
      launcher: LauncherType::Official,
      name: "Test".to_string(),
      minecraft_version: Some("1.21.5".to_string()),
      loader_type: LoaderType::Fabric,
      mod_count: 42,
      has_crash_reports: true,
    };

    let json = serde_json::to_string(&inst).expect("serialize");
    let deserialized: MinecraftInstance = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(deserialized.name, "Test");
    assert_eq!(deserialized.mod_count, 42);
  }

  // -----------------------------------------------------------------------
  // Version detection tests
  // -----------------------------------------------------------------------

  #[test]
  fn test_version_from_launcher_profiles() {
    let tmp = TempDir::new().expect("create temp dir");
    let mc_dir = tmp.path();
    fs::create_dir_all(mc_dir.join("versions")).expect("create versions dir");

    let profiles_json = r#"{
            "profiles": {
                "default": {
                    "lastVersionId": "1.21.5",
                    "lastUsed": "2026-03-20T10:00:00.000Z"
                },
                "old": {
                    "lastVersionId": "1.20.4",
                    "lastUsed": "2025-01-01T00:00:00.000Z"
                }
            }
        }"#;
    fs::write(mc_dir.join("launcher_profiles.json"), profiles_json).expect("write profiles");

    let version = InstanceDetector::detect_mc_version(mc_dir);
    assert_eq!(version, Some("1.21.5".to_string()));
  }

  #[test]
  fn test_version_from_launcher_profiles_modded() {
    let tmp = TempDir::new().expect("create temp dir");
    let mc_dir = tmp.path();
    fs::create_dir_all(mc_dir.join("versions")).expect("create versions dir");

    let profiles_json = r#"{
            "profiles": {
                "fabric": {
                    "lastVersionId": "fabric-loader-0.16.14-1.21.5",
                    "lastUsed": "2026-03-20T10:00:00.000Z"
                }
            }
        }"#;
    fs::write(mc_dir.join("launcher_profiles.json"), profiles_json).expect("write profiles");

    let version = InstanceDetector::detect_mc_version(mc_dir);
    assert_eq!(version, Some("1.21.5".to_string()));
  }

  #[test]
  fn test_version_from_versions_dir() {
    let tmp = TempDir::new().expect("create temp dir");
    let mc_dir = tmp.path();

    // No launcher_profiles.json — force fallback to versions dir
    let ver_dir = mc_dir.join("versions").join("1.21.5");
    fs::create_dir_all(&ver_dir).expect("create version dir");
    fs::write(ver_dir.join("1.21.5.json"), r#"{"id": "1.21.5"}"#).expect("write version json");

    let version = InstanceDetector::detect_mc_version(mc_dir);
    assert_eq!(version, Some("1.21.5".to_string()));
  }

  #[test]
  fn test_version_from_versions_dir_modded_inherits() {
    let tmp = TempDir::new().expect("create temp dir");
    let mc_dir = tmp.path();

    let ver_dir = mc_dir.join("versions").join("fabric-loader-0.16.14-1.21.5");
    fs::create_dir_all(&ver_dir).expect("create version dir");
    fs::write(
      ver_dir.join("fabric-loader-0.16.14-1.21.5.json"),
      r#"{"id": "fabric-loader-0.16.14-1.21.5", "inheritsFrom": "1.21.5"}"#,
    )
    .expect("write version json");

    let version = InstanceDetector::detect_mc_version(mc_dir);
    assert_eq!(version, Some("1.21.5".to_string()));
  }

  #[test]
  fn test_version_from_crash_report() {
    let tmp = TempDir::new().expect("create temp dir");
    let mc_dir = tmp.path();
    fs::create_dir_all(mc_dir.join("mods")).expect("create mods dir");

    let crash_dir = mc_dir.join("crash-reports");
    fs::create_dir_all(&crash_dir).expect("create crash dir");

    let crash_content = r#"---- Minecraft Crash Report ----
// Why did you do that?

Time: 2026-03-20 14:23:45
Description: Unexpected error

-- System Details --
Details:
    Minecraft Version: 1.21.5
    Minecraft Version ID: 1.21.5
    Operating System: Mac OS X (aarch64) version 15.3
    Java Version: 21.0.6, Azul Systems, Inc.
"#;
    fs::write(
      crash_dir.join("crash-2026-03-20_14.23.45-client.txt"),
      crash_content,
    )
    .expect("write crash");

    let version = InstanceDetector::detect_mc_version(mc_dir);
    assert_eq!(version, Some("1.21.5".to_string()));
  }

  #[test]
  fn test_version_detection_fallback_chain() {
    let tmp = TempDir::new().expect("create temp dir");
    let mc_dir = tmp.path();
    fs::create_dir_all(mc_dir.join("mods")).expect("create mods dir");

    // No launcher_profiles.json, no versions dir, no crash reports
    let version = InstanceDetector::detect_mc_version(mc_dir);
    assert!(version.is_none());
  }

  #[test]
  fn test_version_detection_missing_files_graceful() {
    let tmp = TempDir::new().expect("create temp dir");
    let mc_dir = tmp.path();

    // Create an invalid launcher_profiles.json
    fs::create_dir_all(mc_dir.join("versions")).expect("create versions dir");
    fs::write(mc_dir.join("launcher_profiles.json"), "not json").expect("write bad json");

    // Should gracefully fall through to versions dir
    let ver_dir = mc_dir.join("versions").join("1.20.4");
    fs::create_dir_all(&ver_dir).expect("create version dir");
    fs::write(ver_dir.join("1.20.4.json"), r#"{"id": "1.20.4"}"#).expect("write");

    let version = InstanceDetector::detect_mc_version(mc_dir);
    assert_eq!(version, Some("1.20.4".to_string()));
  }

  #[test]
  fn test_version_launcher_profiles_picks_most_recent() {
    let tmp = TempDir::new().expect("create temp dir");
    let mc_dir = tmp.path();
    fs::create_dir_all(mc_dir.join("versions")).expect("create versions dir");

    let profiles_json = r#"{
            "profiles": {
                "new": {
                    "lastVersionId": "1.21.5",
                    "lastUsed": "2026-03-20T10:00:00.000Z"
                },
                "newer": {
                    "lastVersionId": "1.21.6",
                    "lastUsed": "2026-03-21T10:00:00.000Z"
                },
                "oldest": {
                    "lastVersionId": "1.19.2",
                    "lastUsed": "2024-01-01T00:00:00.000Z"
                }
            }
        }"#;
    fs::write(mc_dir.join("launcher_profiles.json"), profiles_json).expect("write profiles");

    let version = InstanceDetector::detect_mc_version(mc_dir);
    assert_eq!(version, Some("1.21.6".to_string()));
  }

  // -----------------------------------------------------------------------
  // Bedrock Edition detection tests
  // -----------------------------------------------------------------------

  #[test]
  fn test_is_bedrock_path_positive() {
    let bedrock_path = Path::new(
      r"C:\Users\Gamer\AppData\Local\Packages\Microsoft.MinecraftUWP_8wekyb3d8bbwe\LocalState\games\com.mojang",
    );
    assert!(InstanceDetector::is_bedrock_path(bedrock_path));
  }

  #[test]
  fn test_is_bedrock_path_negative_java() {
    let java_path = Path::new(r"C:\Users\Gamer\AppData\Roaming\.minecraft");
    assert!(!InstanceDetector::is_bedrock_path(java_path));
  }

  #[test]
  fn test_is_bedrock_path_negative_random() {
    let random_path = Path::new("/home/user/games/minecraft");
    assert!(!InstanceDetector::is_bedrock_path(random_path));
  }

  #[test]
  fn test_bedrock_detection_returns_friendly_message() {
    // On non-Windows, detect_bedrock always returns None since bedrock_dir() is None.
    // (Bind inside the cfg so `detector` isn't an unused var on Windows.)
    #[cfg(not(target_os = "windows"))]
    {
      let detector = InstanceDetector::new();
      assert!(detector.detect_bedrock().is_none());
    }

    // Verify the message constant is user-friendly
    assert!(BEDROCK_REJECTION_MESSAGE.contains("Bedrock Edition"));
    assert!(BEDROCK_REJECTION_MESSAGE.contains("Java Edition"));
    assert!(BEDROCK_REJECTION_MESSAGE.contains("coming soon"));
  }

  #[test]
  fn test_detect_all_extended_includes_java_instances() {
    let tmp = TempDir::new().expect("create temp dir");
    let mc_dir = tmp.path().join("minecraft");
    fs::create_dir_all(mc_dir.join("versions")).expect("create versions dir");

    let detector = InstanceDetector::new();
    let inst = detector.probe_instance(&mc_dir, LauncherType::Official, "Default");
    assert!(inst.is_some());

    // detect_all_extended wraps Java instances in DetectionResult::JavaEdition
    let results = detector.detect_all_extended();
    for result in &results {
      match result {
        DetectionResult::JavaEdition(_) => {}
        DetectionResult::BedrockDetected(b) => {
          // If Bedrock is detected on this machine, it must have a friendly message
          assert!(b.message.contains("Bedrock Edition"));
        }
      }
    }
  }

  #[test]
  fn test_ms_store_java_edition_uses_standard_path() {
    // MS Store Java Edition still stores game data at %APPDATA%\.minecraft
    // (same as the standalone launcher). Verify official_minecraft_dir covers it.
    let path = InstanceDetector::official_minecraft_dir();
    assert!(path.is_some());

    let p = path.expect("should have a path");
    // On all platforms this should end with a minecraft-related directory name
    let last_component = p.file_name().expect("has filename").to_string_lossy();
    assert!(
      last_component == ".minecraft" || last_component == "minecraft",
      "expected .minecraft or minecraft, got: {last_component}"
    );
  }

  #[test]
  fn test_detection_result_serializable() {
    let java = DetectionResult::JavaEdition(MinecraftInstance {
      path: PathBuf::from("/test/.minecraft"),
      launcher: LauncherType::Official,
      name: "Default".to_string(),
      minecraft_version: Some("1.21.5".to_string()),
      loader_type: LoaderType::Vanilla,
      mod_count: 0,
      has_crash_reports: false,
    });

    let bedrock = DetectionResult::BedrockDetected(BedrockDetection {
      path: PathBuf::from(
        r"C:\Users\Test\AppData\Local\Packages\Microsoft.MinecraftUWP_8wekyb3d8bbwe\LocalState\games\com.mojang",
      ),
      message: BEDROCK_REJECTION_MESSAGE.to_string(),
    });

    let json_java = serde_json::to_string(&java).expect("serialize java");
    assert!(json_java.contains("JavaEdition"));

    let json_bedrock = serde_json::to_string(&bedrock).expect("serialize bedrock");
    assert!(json_bedrock.contains("BedrockDetected"));
    assert!(json_bedrock.contains("Bedrock Edition"));

    // Round-trip
    let deserialized: DetectionResult = serde_json::from_str(&json_java).expect("deserialize");
    match deserialized {
      DetectionResult::JavaEdition(inst) => assert_eq!(inst.name, "Default"),
      DetectionResult::BedrockDetected(_) => panic!("expected JavaEdition variant"),
    }
  }

  #[test]
  fn test_bedrock_dir_on_non_windows() {
    #[cfg(not(target_os = "windows"))]
    {
      assert!(InstanceDetector::bedrock_dir().is_none());
    }
  }
}
