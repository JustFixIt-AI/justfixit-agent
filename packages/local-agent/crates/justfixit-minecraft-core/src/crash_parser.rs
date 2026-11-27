//! Minecraft crash report parser.
//!
//! Parses `crash-reports/*.txt` files in the standard Minecraft crash report
//! format. Extracts timestamp, MC version, Java version, exception type,
//! stack trace, and classifies the failure into known categories.

use crate::FileSystem;
use regex::Regex;
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum CrashReportError {
  #[error("I/O error reading {path}: {message}")]
  Io { path: String, message: String },

  #[error("not a valid Minecraft crash report: missing header")]
  InvalidFormat,
}

// ---------------------------------------------------------------------------
// Failure type classification
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum FailureType {
  ModLoadingException,
  MixinApplyError,
  OutOfMemoryError,
  UnsupportedClassVersionError,
  NoClassDefFoundError,
  Other,
}

impl std::fmt::Display for FailureType {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::ModLoadingException => write!(f, "ModLoadingException"),
      Self::MixinApplyError => write!(f, "MixinApplyError"),
      Self::OutOfMemoryError => write!(f, "OutOfMemoryError"),
      Self::UnsupportedClassVersionError => write!(f, "UnsupportedClassVersionError"),
      Self::NoClassDefFoundError => write!(f, "NoClassDefFoundError"),
      Self::Other => write!(f, "Other"),
    }
  }
}

// ---------------------------------------------------------------------------
// Parsed crash report
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrashReport {
  pub file_path: Option<String>,
  pub timestamp: Option<String>,
  pub description: Option<String>,
  pub minecraft_version: Option<String>,
  pub java_version: Option<String>,
  pub exception_type: Option<String>,
  pub exception_message: Option<String>,
  pub failure_type: FailureType,
  pub suspected_mods: Vec<String>,
  /// Mods the loader said are required but not installed ("Mod 'create'
  /// requires 'flywheel'" and the Forge/NeoForge/Fabric variants, see
  /// [`extract_missing_dependencies`]). Issue #1 follow-up: these were never
  /// parsed, so the missing-dependency fix had nothing to resolve.
  #[serde(default)]
  pub missing_dependencies: Vec<String>,
  pub loaded_mods: Vec<LoadedMod>,
  pub jvm_flags: Vec<String>,
  pub memory_max_bytes: Option<u64>,
  pub stack_trace: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoadedMod {
  pub id: String,
  pub name: String,
  pub version: String,
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

/// Parse all crash report files in a directory (newest first).
pub fn parse_crash_directory(
  dir: &str,
  fs: &dyn FileSystem,
) -> Result<Vec<CrashReport>, CrashReportError> {
  let mut reports = Vec::new();

  let entries = fs.list_directory(dir).map_err(|e| CrashReportError::Io {
    path: dir.to_string(),
    message: e,
  })?;

  let mut crash_files: Vec<String> = entries
    .into_iter()
    .filter(|e| e.is_file && e.name.starts_with("crash-") && e.name.ends_with(".txt"))
    .map(|e| e.path)
    .collect();

  // Sort newest first by path (which includes timestamp)
  crash_files.sort_by(|a, b| b.cmp(a));

  for path in crash_files {
    match parse_crash_file(&path, fs) {
      Ok(report) => reports.push(report),
      Err(e) => {
        warn!(path = %path, error = %e, "skipping unparseable crash report");
      }
    }
  }

  Ok(reports)
}

/// Parse a single crash report file.
pub fn parse_crash_file(path: &str, fs: &dyn FileSystem) -> Result<CrashReport, CrashReportError> {
  let content = fs
    .read_file_text(path)
    .ok_or_else(|| CrashReportError::Io {
      path: path.to_string(),
      message: "failed to read file".to_string(),
    })?;

  parse_crash_report(&content, Some(path))
}

/// Parse crash report content (useful for testing without filesystem).
pub fn parse_crash_report(
  content: &str,
  source_path: Option<&str>,
) -> Result<CrashReport, CrashReportError> {
  // Do not hard-require the classic "Minecraft Crash Report" header. Fabric /
  // Quilt `latest.log` never has it; refusing here made PARSE_CRASH_LOG fail
  // pre-flight (SkippedPreflightFailed) before the scan-id fallback could run
  // (QA defect #3 on !67). Empty input is still invalid.
  if content.trim().is_empty() {
    return Err(CrashReportError::InvalidFormat);
  }

  let timestamp = extract_timestamp(content);
  let description = extract_description(content);
  let (exception_type, exception_message) = extract_exception(content);
  let failure_type = classify_failure(content);
  let suspected_mods = extract_suspected_mods(content);
  let missing_dependencies = extract_missing_dependencies(content);
  let loaded_mods = extract_loaded_mods(content);
  let minecraft_version = extract_mc_version(content);
  let java_version = extract_java_version(content);
  let jvm_flags = extract_jvm_flags(content);
  let memory_max_bytes = extract_memory_max(content);
  let stack_trace = extract_stack_trace(content);

  debug!(
      failure_type = %failure_type,
      mods_suspected = suspected_mods.len(),
      mods_loaded = loaded_mods.len(),
      "parsed crash report"
  );

  Ok(CrashReport {
    file_path: source_path.map(|p| p.to_string()),
    timestamp,
    description,
    minecraft_version,
    java_version,
    exception_type,
    exception_message,
    failure_type,
    suspected_mods,
    missing_dependencies,
    loaded_mods,
    jvm_flags,
    memory_max_bytes,
    stack_trace,
  })
}

// ---------------------------------------------------------------------------
// Extraction helpers
// ---------------------------------------------------------------------------

fn extract_timestamp(content: &str) -> Option<String> {
  let re = Regex::new(r"(?m)^Time:\s*(.+)$").expect("valid regex");
  re.captures(content)
    .and_then(|c| c.get(1))
    .map(|m| m.as_str().trim().to_string())
}

fn extract_description(content: &str) -> Option<String> {
  let re = Regex::new(r"(?m)^Description:\s*(.+)$").expect("valid regex");
  re.captures(content)
    .and_then(|c| c.get(1))
    .map(|m| m.as_str().trim().to_string())
}

fn extract_exception(content: &str) -> (Option<String>, Option<String>) {
  let re = Regex::new(r"(?m)^((?:java|javax|org|com|net)\.\S+(?:Error|Exception))(?::\s*(.*))?$")
    .expect("valid regex");

  if let Some(caps) = re.captures(content) {
    let exc_type = caps.get(1).map(|m| m.as_str().to_string());
    let exc_msg = caps.get(2).map(|m| m.as_str().trim().to_string());
    (exc_type, exc_msg)
  } else {
    (None, None)
  }
}

fn classify_failure(content: &str) -> FailureType {
  if content.contains("OutOfMemoryError") || content.contains("GC overhead limit exceeded") {
    FailureType::OutOfMemoryError
  } else if content.contains("MixinApplyError") || content.contains("org.spongepowered.asm.mixin") {
    FailureType::MixinApplyError
  } else if content.contains("UnsupportedClassVersionError")
    || content.contains("class file version")
  {
    FailureType::UnsupportedClassVersionError
  } else if content.contains("ModLoadingException")
    || content.contains("Incompatible mod set")
    || content.contains("Missing or unsupported mandatory dependencies")
  {
    FailureType::ModLoadingException
  } else if content.contains("NoClassDefFoundError") || content.contains("ClassNotFoundException") {
    FailureType::NoClassDefFoundError
  } else {
    FailureType::Other
  }
}

fn extract_suspected_mods(content: &str) -> Vec<String> {
  let mut mods = Vec::new();

  let re = Regex::new(r"(?m)^\s+at (com|net|org|io|me|dev)\.(\w+)\.(\w+)").expect("valid regex");
  for caps in re.captures_iter(content) {
    if let (Some(domain), Some(author), Some(modname)) = (caps.get(1), caps.get(2), caps.get(3)) {
      let full = format!(
        "{}.{}.{}",
        domain.as_str(),
        author.as_str(),
        modname.as_str()
      );
      if !is_standard_package(&full) && !mods.contains(&modname.as_str().to_string()) {
        mods.push(modname.as_str().to_string());
      }
    }
  }

  let re2 = Regex::new(r"(?i)Mixin apply for mod (\S+) failed").expect("valid regex");
  for caps in re2.captures_iter(content) {
    if let Some(m) = caps.get(1) {
      let mod_id = m.as_str().to_string();
      if !mods.contains(&mod_id) {
        mods.push(mod_id);
      }
    }
  }

  mods
}

/// Ids that a "requires" line can name but that are never a mod to install.
const NOT_A_MISSING_MOD: &[&str] = &[
  "any",
  "version",
  "mod",
  "minecraft",
  "java",
  "forge",
  "neoforge",
  "fabricloader",
  "fabric-loader",
  "fabric",
  "quilt_loader",
  "quilt",
];

/// Ids of mods the loader reported as required but not installed, in the
/// order first seen, lowercased and de-duplicated.
///
/// Recognised forms (Forge, NeoForge, Fabric/Quilt, and the scan's own
/// `MissingDependency` issue description):
///
/// - `Mod 'create' requires 'flywheel' which is not installed` (scan issue)
/// - `Mod 'examplemod' (examplemod) requires 'geckolib' version [4.0,)` (Forge)
/// - `Mod ID: 'flywheel', Requested by: 'create', Expected range: ...` (Forge 1.19+)
/// - `Mod create requires flywheel 1.0.0 or above` (NeoForge)
/// - `Mod 'Foo' requires fabric-api` (loader refusal in `latest.log`)
/// - `Mod 'Create' (create) 0.5.1 requires any version of flywheel, which is missing!` (Fabric)
/// - `... requires version 0.6.0 or later of mod 'Flywheel' (flywheel), which is missing!` (Fabric)
/// - `- Install flywheel, any version.` (Fabric suggested fix)
///
/// "requires minecraft version ..." and loader/Java requirements are not
/// missing mods and are skipped.
pub fn extract_missing_dependencies(content: &str) -> Vec<String> {
  let patterns = [
    // Fabric: "requires [any version|version X (or later)] of mod 'Name' (id)".
    r"(?i)\brequires\s+(?:any version|version\s+\S+(?:\s+or\s+(?:later|earlier))?)\s+of\s+mod\s+'[^']*'\s*\(([a-z0-9_.-]+)\)",
    // Fabric: "requires [any version|version X (or later)] of <id>".
    r"(?i)\brequires\s+(?:any version|version\s+\S+(?:\s+or\s+(?:later|earlier))?)\s+of\s+([a-z0-9_.-]+)",
    // Forge / scan issue: "Mod 'x' [(x)] requires 'y'".
    r"(?i)\bMod\s+'[^']+'(?:\s*\([a-z0-9_.-]+\))?\s+requires\s+'([a-z0-9_.-]+)'",
    // Forge 1.19+ table: "Mod ID: 'y', Requested by: 'x'".
    r"(?i)\bMod ID:\s*'([a-z0-9_.-]+)',\s*Requested by:",
    // NeoForge / loader refusal: "Mod x requires y [1.0 or above]", "Mod 'x' requires y".
    r"(?i)\bMod\s+'?[a-z0-9_.-]+'?(?:\s*\([a-z0-9_.-]+\))?\s+requires\s+([a-z0-9_][a-z0-9_.-]*)",
    // Fabric suggested fix: "- Install y, any version." / "- Install y, version 1.0 or later."
    r"(?im)^\s*-\s*Install\s+([a-z0-9_.-]+),",
  ];
  let mut out: Vec<String> = Vec::new();
  for pat in patterns {
    let re = Regex::new(pat).expect("valid regex");
    for caps in re.captures_iter(content) {
      let Some(m) = caps.get(1) else { continue };
      let id = m.as_str().trim_end_matches(['.', ',']).to_lowercase();
      if id.is_empty() || NOT_A_MISSING_MOD.contains(&id.as_str()) || out.contains(&id) {
        continue;
      }
      out.push(id);
    }
  }
  out
}

fn is_standard_package(pkg: &str) -> bool {
  let standard = [
    "net.minecraft",
    "com.mojang",
    "org.lwjgl",
    "com.google",
    "org.apache",
    "com.sun",
    "net.fabricmc",
    "net.minecraftforge",
    "org.spongepowered",
    "com.electronwill",
  ];
  standard.iter().any(|s| pkg.starts_with(s))
}

fn extract_loaded_mods(content: &str) -> Vec<LoadedMod> {
  let mut mods = Vec::new();

  let re = Regex::new(r"(?m)^\s+(\S+):\s+(.+?)\s+(\d+\.\d+[\w.\-]*)$").expect("valid regex");

  let in_mods_section = content
    .find("Loaded Mods:")
    .or_else(|| content.find("Mod List:"));

  if let Some(start) = in_mods_section {
    let section = &content[start..];
    let end = section
      .find("\n\n")
      .unwrap_or(section.len())
      .min(section.find("\n-- ").unwrap_or(section.len()));
    let mods_section = &section[..end];

    for caps in re.captures_iter(mods_section) {
      if let (Some(id), Some(name), Some(ver)) = (caps.get(1), caps.get(2), caps.get(3)) {
        mods.push(LoadedMod {
          id: id.as_str().to_string(),
          name: name.as_str().trim().to_string(),
          version: ver.as_str().to_string(),
        });
      }
    }
  }

  mods
}

fn extract_mc_version(content: &str) -> Option<String> {
  let re = Regex::new(r"(?m)Minecraft Version:\s*(\S+)").expect("valid regex");
  re.captures(content)
    .and_then(|c| c.get(1))
    .map(|m| m.as_str().to_string())
}

fn extract_java_version(content: &str) -> Option<String> {
  let re = Regex::new(r"(?m)Java Version:\s*(.+)$").expect("valid regex");
  re.captures(content)
    .and_then(|c| c.get(1))
    .map(|m| m.as_str().trim().to_string())
}

fn extract_jvm_flags(content: &str) -> Vec<String> {
  let re = Regex::new(r"(?m)JVM Flags:.*?;\s*(.+)$").expect("valid regex");
  if let Some(caps) = re.captures(content)
    && let Some(flags_str) = caps.get(1)
  {
    return flags_str
      .as_str()
      .split_whitespace()
      .map(|s| s.to_string())
      .collect();
  }
  Vec::new()
}

fn extract_memory_max(content: &str) -> Option<u64> {
  let re = Regex::new(r"up to (\d+) bytes").expect("valid regex");
  re.captures(content)
    .and_then(|c| c.get(1))
    .and_then(|m| m.as_str().parse::<u64>().ok())
}

fn extract_stack_trace(content: &str) -> Vec<String> {
  let mut lines = Vec::new();
  let mut in_trace = false;

  for line in content.lines() {
    let trimmed = line.trim();
    if trimmed.starts_with("at ") || trimmed.starts_with("... ") {
      in_trace = true;
      lines.push(trimmed.to_string());
    } else if in_trace && !trimmed.is_empty() && !trimmed.starts_with("Caused by:") {
      in_trace = false;
    } else if trimmed.starts_with("Caused by:") {
      lines.push(trimmed.to_string());
      in_trace = true;
    }
  }

  lines
}

/// Parse the `logs/latest.log` file for startup errors.
pub fn parse_latest_log(path: &str, fs: &dyn FileSystem) -> Vec<String> {
  let content = match fs.read_file_text(path) {
    Some(c) => c,
    None => {
      warn!(path = %path, "failed to read latest.log");
      return Vec::new();
    }
  };

  let mut errors = Vec::new();
  let error_re = Regex::new(r"(?i)\[(?:\S+/)?(ERROR|FATAL|SEVERE)\]").expect("valid regex");

  for line in content.lines() {
    if error_re.is_match(line) {
      errors.push(line.to_string());
    }
  }

  errors
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use crate::test_support::NativeFs;
  use tempfile::TempDir;

  const MIXIN_CRASH: &str = r#"---- Minecraft Crash Report ----
// Why did you do that?

Time: 2026-03-19 10:15:30
Description: Ticking entity

org.spongepowered.asm.mixin.throwables.MixinApplyError: Mixin apply for mod sodium failed
    at org.spongepowered.asm.mixin.transformer.MixinProcessor.applyMixins(MixinProcessor.java:392)
    at me.jellysquid.mods.sodium.client.render.SodiumWorldRenderer.render(SodiumWorldRenderer.java:112)
    at com.example.conflictmod.MixinWorldRenderer.onRender(MixinWorldRenderer.java:45)
    at net.minecraft.client.renderer.GameRenderer.render(GameRenderer.java:567)

A detailed walkthrough of the error, its code path and all known details is as follows:
---------------------------------------------------------------------------------------

-- System Details --
Details:
    Minecraft Version: 1.21.5
    Minecraft Version ID: 1.21.5
    Operating System: Windows 11 (amd64) version 10.0
    Java Version: 21.0.2, Oracle Corporation
    Java VM Version: Java HotSpot(TM) 64-Bit Server VM (mixed mode)
    Memory: 1500000000 bytes / 4294967296 bytes up to 4294967296 bytes
    JVM Flags: 4 total; -Xmx4G -Xms4G -XX:+UseG1GC -XX:G1NewSizePercent=20

    Loaded Mods:
        fabricloader: Fabric Loader 0.16.10
        minecraft: Minecraft 1.21.5
        sodium: Sodium 0.6.0
        conflictmod: Conflict Mod 1.0.0
"#;

  const OOM_CRASH: &str = r#"---- Minecraft Crash Report ----
// Ooh. Shiny.

Time: 2026-03-18 22:45:10
Description: Rendering entity in world

java.lang.OutOfMemoryError: Java heap space
    at net.minecraft.world.level.chunk.storage.ChunkSerializer.read(ChunkSerializer.java:89)
    at net.minecraft.server.level.ChunkHolder.load(ChunkHolder.java:234)

A detailed walkthrough of the error, its code path and all known details is as follows:
---------------------------------------------------------------------------------------

-- System Details --
Details:
    Minecraft Version: 1.20.4
    Java Version: 17.0.8, Eclipse Adoptium
    Memory: 2000000000 bytes / 2147483648 bytes up to 2147483648 bytes
    JVM Flags: 2 total; -Xmx2G -Xms2G
"#;

  const JAVA_VERSION_CRASH: &str = r#"---- Minecraft Crash Report ----
// Hi. I'm Minecraft, and I'm a crashaholic.

Time: 2026-03-17 08:30:00
Description: Initializing game

java.lang.UnsupportedClassVersionError: net/minecraft/client/main/Main has been compiled by a more recent version of the Java Runtime (class file version 65.0), this version of the Java Runtime only recognizes class file versions up to 61.0
    at java.lang.ClassLoader.defineClass1(Native Method)
    at java.lang.ClassLoader.defineClass(ClassLoader.java:1017)

A detailed walkthrough of the error, its code path and all known details is as follows:
---------------------------------------------------------------------------------------

-- System Details --
Details:
    Minecraft Version: 1.21.10
    Java Version: 17.0.8, Eclipse Adoptium
    Memory: 1000000000 bytes / 2147483648 bytes up to 2147483648 bytes
    JVM Flags: 1 total; -Xmx2G
"#;

  const MOD_LOADING_CRASH: &str = r#"---- Minecraft Crash Report ----
// Don't be sad, have a hug!

Time: 2026-03-16 15:20:00
Description: Mod loading error has occurred

net.minecraftforge.fml.ModLoadingException: Missing or unsupported mandatory dependencies:
    Mod 'examplemod' (examplemod) requires 'geckolib' version [4.0,)
    at net.minecraftforge.fml.ModLoader.gatherAndInitializeMods(ModLoader.java:333)
    at com.example.examplemod.ExampleMod.init(ExampleMod.java:42)

A detailed walkthrough of the error, its code path and all known details is as follows:
---------------------------------------------------------------------------------------

-- System Details --
Details:
    Minecraft Version: 1.20.1
    Java Version: 17.0.8, Eclipse Adoptium
    Memory: 3000000000 bytes / 4294967296 bytes up to 4294967296 bytes
    JVM Flags: 3 total; -Xmx4G -Xms4G -XX:+UseG1GC

    Loaded Mods:
        forge: Minecraft Forge 47.2.0
        minecraft: Minecraft 1.20.1
        examplemod: Example Mod 1.2.3
"#;

  #[test]
  fn test_parse_mixin_crash() {
    let report = parse_crash_report(MIXIN_CRASH, None).expect("parse mixin crash");

    assert_eq!(report.failure_type, FailureType::MixinApplyError);
    assert_eq!(report.timestamp.as_deref(), Some("2026-03-19 10:15:30"));
    assert_eq!(report.description.as_deref(), Some("Ticking entity"));
    assert_eq!(report.minecraft_version.as_deref(), Some("1.21.5"));
    assert_eq!(
      report.java_version.as_deref(),
      Some("21.0.2, Oracle Corporation")
    );
    assert!(report.suspected_mods.contains(&"sodium".to_string()));
    assert_eq!(report.memory_max_bytes, Some(4294967296));
    assert_eq!(report.jvm_flags.len(), 4);
    assert!(report.jvm_flags.contains(&"-Xmx4G".to_string()));
  }

  #[test]
  fn test_parse_oom_crash() {
    let report = parse_crash_report(OOM_CRASH, None).expect("parse OOM crash");

    assert_eq!(report.failure_type, FailureType::OutOfMemoryError);
    assert_eq!(report.minecraft_version.as_deref(), Some("1.20.4"));
    assert_eq!(
      report.exception_type.as_deref(),
      Some("java.lang.OutOfMemoryError")
    );
    assert_eq!(report.exception_message.as_deref(), Some("Java heap space"));
    assert_eq!(report.memory_max_bytes, Some(2147483648));
  }

  #[test]
  fn test_parse_java_version_crash() {
    let report = parse_crash_report(JAVA_VERSION_CRASH, None).expect("parse java version crash");

    assert_eq!(
      report.failure_type,
      FailureType::UnsupportedClassVersionError
    );
    assert_eq!(report.minecraft_version.as_deref(), Some("1.21.10"));
    assert!(
      report
        .exception_type
        .as_deref()
        .unwrap_or("")
        .contains("UnsupportedClassVersionError")
    );
  }

  #[test]
  fn test_parse_mod_loading_crash() {
    let report = parse_crash_report(MOD_LOADING_CRASH, None).expect("parse mod loading crash");

    assert_eq!(report.failure_type, FailureType::ModLoadingException);
    assert_eq!(report.minecraft_version.as_deref(), Some("1.20.1"));
    assert!(report.suspected_mods.contains(&"examplemod".to_string()));
    assert!(
      report
        .loaded_mods
        .iter()
        .any(|m| m.id == "examplemod" && m.version == "1.2.3")
    );
  }

  #[test]
  fn test_parse_loaded_mods() {
    let mods = extract_loaded_mods(MIXIN_CRASH);

    assert_eq!(mods.len(), 4);
    assert!(
      mods
        .iter()
        .any(|m| m.id == "sodium" && m.version == "0.6.0")
    );
    assert!(
      mods
        .iter()
        .any(|m| m.id == "minecraft" && m.version == "1.21.5")
    );
  }

  #[test]
  fn test_classify_failures() {
    assert_eq!(
      classify_failure("java.lang.OutOfMemoryError: Java heap space"),
      FailureType::OutOfMemoryError
    );
    assert_eq!(
      classify_failure("GC overhead limit exceeded"),
      FailureType::OutOfMemoryError
    );
    assert_eq!(
      classify_failure("org.spongepowered.asm.mixin.throwables.MixinApplyError"),
      FailureType::MixinApplyError
    );
    assert_eq!(
      classify_failure("java.lang.UnsupportedClassVersionError"),
      FailureType::UnsupportedClassVersionError
    );
    assert_eq!(
      classify_failure("class file version 65.0"),
      FailureType::UnsupportedClassVersionError
    );
    assert_eq!(
      classify_failure("net.minecraftforge.fml.ModLoadingException"),
      FailureType::ModLoadingException
    );
    assert_eq!(
      classify_failure("Incompatible mod set"),
      FailureType::ModLoadingException
    );
    assert_eq!(
      classify_failure("java.lang.NoClassDefFoundError"),
      FailureType::NoClassDefFoundError
    );
    assert_eq!(
      classify_failure("just some random text"),
      FailureType::Other
    );
  }

  #[test]
  fn test_extract_jvm_flags() {
    let flags = extract_jvm_flags(MIXIN_CRASH);
    assert_eq!(
      flags,
      vec![
        "-Xmx4G",
        "-Xms4G",
        "-XX:+UseG1GC",
        "-XX:G1NewSizePercent=20"
      ]
    );
  }

  #[test]
  fn test_extract_stack_trace() {
    let trace = extract_stack_trace(MIXIN_CRASH);
    assert!(!trace.is_empty());
    assert!(trace[0].starts_with("at "));
  }

  #[test]
  fn test_invalid_format_rejected() {
    let result = parse_crash_report("", None);
    assert!(result.is_err());
    assert!(matches!(result, Err(CrashReportError::InvalidFormat)));
  }

  /// QA defect #3: a normal Fabric latest.log has no crash-report header but
  /// still carries "Mod 'X' requires 'Y'" lines we must parse.
  #[test]
  fn test_latest_log_without_header_parses_missing_deps() {
    let content = "[14:00:00] [main/ERROR] Missing or unsupported mandatory dependencies:
\tMod 'Create' (create) requires 'flywheel' version [0.6.10,)
\tMod 'Foo' requires fabric-api
";
    let report = parse_crash_report(content, Some("latest.log")).expect("parse log");
    assert!(
      report.missing_dependencies.iter().any(|d| d == "flywheel"),
      "{:?}",
      report.missing_dependencies
    );
    assert!(
      report
        .missing_dependencies
        .iter()
        .any(|d| d == "fabric-api"),
      "{:?}",
      report.missing_dependencies
    );
    // Loader id "fabric" must not be treated as a missing mod (defect #6).
    assert!(!report.missing_dependencies.iter().any(|d| d == "fabric"));
  }

  #[test]
  fn test_parse_crash_directory() {
    let fs = NativeFs;
    let tmp = TempDir::new().expect("create temp dir");

    std::fs::write(
      tmp.path().join("crash-2026-03-18_22.45.10-client.txt"),
      OOM_CRASH,
    )
    .expect("write file");

    std::fs::write(
      tmp.path().join("crash-2026-03-19_10.15.30-client.txt"),
      MIXIN_CRASH,
    )
    .expect("write file");

    std::fs::write(tmp.path().join("not-a-crash.txt"), "hello").expect("write file");

    let reports = parse_crash_directory(&tmp.path().display().to_string(), &fs).expect("parse dir");
    assert_eq!(reports.len(), 2);
    assert_eq!(reports[0].failure_type, FailureType::MixinApplyError);
    assert_eq!(reports[1].failure_type, FailureType::OutOfMemoryError);
  }

  #[test]
  fn test_parse_latest_log() {
    let fs = NativeFs;
    let tmp = TempDir::new().expect("create temp dir");
    let log_path = tmp.path().join("latest.log");

    let log_content = "[14:23:45] [main/INFO]: Loading Minecraft 1.21.5
[14:23:46] [main/ERROR]: Failed to load mod sodium: incompatible version
[14:23:46] [main/FATAL]: Crash detected during mod loading
[14:23:47] [main/INFO]: Shutting down
";
    std::fs::write(&log_path, log_content).expect("write log");

    let errors = parse_latest_log(&log_path.display().to_string(), &fs);
    assert_eq!(errors.len(), 2);
    assert!(errors[0].contains("ERROR"));
    assert!(errors[1].contains("FATAL"));
  }

  #[test]
  fn test_failure_type_display() {
    assert_eq!(
      FailureType::OutOfMemoryError.to_string(),
      "OutOfMemoryError"
    );
    assert_eq!(FailureType::MixinApplyError.to_string(), "MixinApplyError");
    assert_eq!(FailureType::Other.to_string(), "Other");
  }

  // Issue #1 follow-up (QA 0.1.7): "Mod X requires Y" was never parsed.

  #[test]
  fn missing_dependencies_forge_quoted() {
    let report = parse_crash_report(MOD_LOADING_CRASH, None).expect("parse");
    assert_eq!(report.missing_dependencies, vec!["geckolib"]);
    // Suspects are unchanged: the disabling fixes still see the same list.
    assert!(report.suspected_mods.contains(&"examplemod".to_string()));
    assert!(!report.suspected_mods.contains(&"geckolib".to_string()));
  }

  #[test]
  fn missing_dependencies_every_loader_variant() {
    let cases: &[(&str, &[&str])] = &[
      // The scan's own MissingDependency description.
      (
        "Mod 'create' requires 'flywheel' which is not installed",
        &["flywheel"],
      ),
      // Forge 1.18-
      (
        "\tMod 'Create' (create) requires 'flywheel' version [0.6.10,)",
        &["flywheel"],
      ),
      // Forge 1.19+ / NeoForge table
      (
        "Mod ID: 'flywheel', Requested by: 'create', Expected range: '[0.6.10,0.6.11)', Actual version: '[MISSING]'",
        &["flywheel"],
      ),
      // NeoForge 20.4+ / unquoted
      ("Mod create requires flywheel 1.0.0 or above", &["flywheel"]),
      ("Mod 'Foo' requires fabric-api", &["fabric-api"]),
      // Fabric
      (
        "- Mod 'Create' (create) 0.5.1 requires any version of flywheel, which is missing!",
        &["flywheel"],
      ),
      (
        "- Mod 'Create' (create) 0.5.1 requires version 0.6.10 or later of mod 'Flywheel' (flywheel), which is missing!",
        &["flywheel"],
      ),
      (
        "\t - Install flywheel, version 0.6.10 or later.\n\t - Install geckolib, any version.",
        &["flywheel", "geckolib"],
      ),
    ];
    for (text, want) in cases {
      assert_eq!(&extract_missing_dependencies(text), want, "for {text:?}");
    }
  }

  #[test]
  fn missing_dependencies_skip_platform_requirements_and_dedup() {
    let text = "Mod 'Create' (create) requires 'minecraft' version [1.20.1]\n\
                Mod 'Create' (create) requires 'forge' version [47,)\n\
                - Mod 'Sodium' (sodium) requires version 0.15 or later of fabricloader, which is missing!\n\
                Mod 'Create' (create) requires 'Flywheel' version [0.6.10,)\n\
                Mod ID: 'flywheel', Requested by: 'create'\n\
                Mod sodium requires java 21 or above";
    assert_eq!(extract_missing_dependencies(text), vec!["flywheel"]);
    assert!(extract_missing_dependencies("Mod loading error has occurred").is_empty());
    assert!(
      extract_missing_dependencies("java.lang.NullPointerException at com.example.Foo").is_empty()
    );
  }

  #[test]
  fn test_suspected_mods_no_duplicates() {
    let content = "---- Minecraft Crash Report ----\n    at com.example.testmod.ClassA.method(ClassA.java:10)\n    at com.example.testmod.ClassB.method(ClassB.java:20)\n    at net.minecraft.world.level.Level.tick(Level.java:100)\n";
    let mods = extract_suspected_mods(content);
    assert_eq!(mods.iter().filter(|m| *m == "testmod").count(), 1);
  }

  #[test]
  fn test_standard_packages_filtered() {
    assert!(is_standard_package("net.minecraft.client"));
    assert!(is_standard_package("com.mojang.blaze3d"));
    assert!(is_standard_package("org.lwjgl.opengl"));
    assert!(is_standard_package("net.minecraftforge.fml"));
    assert!(!is_standard_package("com.example.mymod"));
    assert!(!is_standard_package("me.jellysquid.sodium"));
  }
}
