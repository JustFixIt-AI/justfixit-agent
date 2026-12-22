//! Reading `logs/latest.log` — the evidence that exists when a crash report does not.
//!
//! `MinecraftDiagnostics::diagnose` read only `crash-reports/` and `mods/`. That
//! covers a game which *ran and then died*, because a crash writes a report. It
//! covers nothing about a game that **never starts**: the loader refuses the mod
//! set and exits before any crash report is produced, so the crash directory is
//! empty and the scan finds a healthy instance.
//!
//! `latest.log` is where the refusal is recorded, and it is the same evidence
//! asymmetry as on Steam — the more common complaint is the one with less
//! evidence, and a diagnostic built only around crash reports looks complete
//! while being blind to it.
//!
//! This also connects fix packages that were already shipped: 62 of them carry
//! `CHECK_STRING game_log CONTAINS …` detection rules, and nothing populated
//! `game_log`, so those rules could never fire.

use crate::{DiagnosticIssue, FileSystem, IssueCategory, IssueSeverity};

/// Cap on how much of the log is examined.
///
/// A modded instance can produce a `latest.log` of tens of megabytes, and the
/// startup failure is always near the end — the loader refuses, prints why, and
/// exits. Reading the tail bounds memory without losing the signal.
const MAX_TAIL_BYTES: usize = 512 * 1024;

/// Signatures the loader prints when it refuses to start, paired with what the
/// refusal means. Ordered most-specific first: the first match wins, and a
/// generic pattern placed early would mask a precise one.
const REFUSAL_SIGNATURES: &[(&str, IssueCategory, &str)] = &[
  (
    "Missing or unsupported mandatory dependencies",
    IssueCategory::MissingDependency,
    "A mod needs another mod that is not installed, so the loader stopped before the game opened.",
  ),
  // Fabric Loader 0.14+ prints the generic header "Incompatible mods found!"
  // for EVERY resolution failure (a missing dependency, a conflict, a wrong
  // Minecraft version). It is not a signature on its own (MR !67 QA Defect C:
  // the header alone produced a junk version_incompatibility finding with
  // affected_mods ['incompatible', 'main'], tokens of the header line itself).
  // The detail lines underneath say what actually failed:
  (
    "which is missing!",
    IssueCategory::MissingDependency,
    "A mod needs another mod that is not installed, so the loader stopped before the game opened.",
  ),
  (
    "of minecraft, but only the wrong version is present",
    IssueCategory::VersionIncompatibility,
    "One or more mods are built for a different Minecraft version than this instance.",
  ),
  (
    "Duplicate mod",
    IssueCategory::ModConflict,
    "The same mod is installed twice, usually an old jar left beside a new one after an update.",
  ),
  (
    "Mixin apply failed",
    IssueCategory::MixinConflict,
    "A mod's patches did not apply, which normally means it was built for a different version.",
  ),
  (
    "Critical injection failure",
    IssueCategory::MixinConflict,
    "A mod tried to patch a class that does not exist in this Minecraft version.",
  ),
  (
    "requires minecraft",
    IssueCategory::VersionIncompatibility,
    "A mod declares it needs a different Minecraft version than the one installed.",
  ),
  (
    // Fabric Loader <= 0.13: "x requires {minecraft @ [1.16.5]}".
    "requires {minecraft",
    IssueCategory::VersionIncompatibility,
    "A mod declares it needs a different Minecraft version than the one installed.",
  ),
  (
    "UnsupportedClassVersionError",
    IssueCategory::JavaVersion,
    "The installed Java is older than this Minecraft version requires.",
  ),
  (
    "has been compiled by a more recent version",
    IssueCategory::JavaVersion,
    "The installed Java is older than something the game or a mod was built against.",
  ),
  (
    "java.lang.OutOfMemoryError",
    IssueCategory::OutOfMemory,
    "The game ran out of memory before it finished starting.",
  ),
  (
    "Could not reserve enough space",
    IssueCategory::OutOfMemory,
    "The memory allocation is larger than the RAM actually installed, so the JVM refused to start.",
  ),
];

/// Generic exception wrapper printed by Fabric/Forge for many resolution
/// failures (including duplicates, version mismatches, and corrupt jars).
/// Only emit `MissingDependency` as a fallback when no specific resolution
/// issue was already found and the log does not indicate a corrupt JAR.
const GENERIC_RESOLUTION_FALLBACK: (&str, IssueCategory, &str) = (
  "ModResolutionException",
  IssueCategory::MissingDependency,
  "The loader could not resolve the mod set — usually a missing or wrong-version dependency.",
);

/// Read the tail of `logs/latest.log`, or `None` when there is no log.
///
/// Returned as text so callers can also expose it as the `game_log` variable
/// that package detection rules match against.
pub fn read_latest_log(instance_path: &str, fs: &dyn FileSystem) -> Option<String> {
  let path = format!("{instance_path}/logs/latest.log");
  let bytes = fs.read_file(&path)?;

  let slice = if bytes.len() > MAX_TAIL_BYTES {
    &bytes[bytes.len() - MAX_TAIL_BYTES..]
  } else {
    &bytes[..]
  };

  // Logs carry mod names and chat, so they are not guaranteed valid UTF-8.
  // Lossy decoding keeps the surrounding lines rather than discarding the file.
  Some(String::from_utf8_lossy(slice).into_owned())
}

/// Identify startup refusals recorded in a game log.
///
/// Each signature yields at most one issue: a loader failure repeats the same
/// message for every affected mod, and emitting one issue per line would bury
/// the user in duplicates of a single problem.
pub fn analyze_game_log(log: &str) -> Vec<DiagnosticIssue> {
  let mut issues = Vec::new();
  let mut seen = Vec::new();

  for (needle, category, explanation) in REFUSAL_SIGNATURES {
    if !log.contains(needle) {
      continue;
    }
    if seen.contains(category) {
      continue;
    }
    seen.push(category.clone());

    issues.push(DiagnosticIssue {
      // A refusal means the game does not open at all, so it is never advisory.
      severity: IssueSeverity::Critical,
      category: category.clone(),
      description: (*explanation).to_string(),
      affected_mods: extract_mod_names(log, needle),
    });
  }

  let has_specific_resolution = seen.iter().any(|c| {
    matches!(
      c,
      IssueCategory::MissingDependency
        | IssueCategory::VersionIncompatibility
        | IssueCategory::ModConflict
        | IssueCategory::MixinConflict
        | IssueCategory::LoaderMismatch
    )
  });
  let mentions_corrupt_jar = log.contains("zip END header not found")
    || log.contains("corrupt mod jar")
    || log.contains("truncated zip");
  let (fallback_needle, fallback_category, fallback_explanation) = GENERIC_RESOLUTION_FALLBACK;
  if !has_specific_resolution && !mentions_corrupt_jar && log.contains(fallback_needle) {
    issues.push(DiagnosticIssue {
      severity: IssueSeverity::Critical,
      category: fallback_category,
      description: fallback_explanation.to_string(),
      affected_mods: extract_mod_names(log, fallback_needle),
    });
  }

  issues
}

/// Strip the logger prefix (`[11:04:22] [main/ERROR]:`, `[main/ERROR] (FabricLoader)`)
/// off a log line.
///
/// The prefix names the thread and level, not a mod: tokenising it is how
/// `main` ended up in `affected_mods` (MR !67 QA Defect C).
fn strip_log_prefix(line: &str) -> &str {
  let mut rest = line.trim_start();
  loop {
    if let Some(after) = rest.strip_prefix('[')
      && let Some(end) = after.find(']')
    {
      rest = after[end + 1..].trim_start();
      continue;
    }
    if let Some(after) = rest.strip_prefix(':') {
      rest = after.trim_start();
      continue;
    }
    // Logger name in parentheses, e.g. "(FabricLoader/)".
    if let Some(after) = rest.strip_prefix('(')
      && let Some(end) = after.find(')')
      && after[..end].chars().any(|c| c.is_ascii_uppercase())
    {
      rest = after[end + 1..].trim_start();
      continue;
    }
    return rest;
  }
}

/// True when `t` is written like a mod id (`sodium`, `fabric-api`, `jei_1`).
fn looks_like_mod_id(t: &str) -> bool {
  t.len() >= 2
    && t.len() <= 64
    && t.chars().any(|c| c.is_ascii_lowercase())
    && t
      .chars()
      .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.'))
}

/// Pull probable mod names off the line carrying the refusal.
///
/// Best-effort by design: naming the wrong mod is worse than naming none, so
/// this only accepts tokens that look like mod ids (lowercase, with `-`/`_`) and
/// skips ordinary English words. When the line names mods the loader's way,
/// `Mod 'Sodium' (sodium)`, only the parenthesised ids are taken.
fn extract_mod_names(log: &str, needle: &str) -> Vec<String> {
  const NOISE: &[&str] = &[
    "minecraft",
    "mod",
    "mods",
    "the",
    "and",
    "for",
    "with",
    "requires",
    "missing",
    "unsupported",
    "mandatory",
    "dependencies",
    "found",
    "duplicate",
    "error",
    "failed",
    // Defect C: header and logger words, never mod ids.
    "incompatible",
    "main",
    "info",
    "warn",
    "fatal",
    "debug",
    "thread",
    "fabricloader",
    "version",
    "versions",
    "wrong",
    "present",
    "only",
    "but",
    "any",
    "which",
  ];

  let Some(line) = log.lines().find(|l| l.contains(needle)) else {
    return Vec::new();
  };
  let line = strip_log_prefix(line);

  let mut parenthesised: Vec<String> = Vec::new();
  let mut rest = line;
  while let Some(open) = rest.find('(') {
    let after = &rest[open + 1..];
    let Some(close) = after.find(')') else { break };
    let inner = after[..close].trim();
    if looks_like_mod_id(inner) && !NOISE.contains(&inner) {
      parenthesised.push(inner.to_string());
    }
    rest = &after[close + 1..];
  }
  if !parenthesised.is_empty() {
    parenthesised.sort();
    parenthesised.dedup();
    parenthesised.truncate(8);
    return parenthesised;
  }

  let mut out: Vec<String> = line
    .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
    .filter(|t| t.len() >= 3 && t.len() <= 40)
    .map(str::to_lowercase)
    .filter(|t| !NOISE.contains(&t.as_str()))
    .filter(|t| t.chars().any(|c| c.is_ascii_alphabetic()))
    .filter(|t| !t.chars().all(|c| c.is_ascii_digit()))
    .collect();

  out.sort();
  out.dedup();
  out.truncate(8);
  out
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::test_support::NativeFs;
  use tempfile::TempDir;

  #[test]
  fn a_missing_dependency_refusal_is_found() {
    let log = "[main/ERROR]: Missing or unsupported mandatory dependencies:\n\tMod 'Foo' requires fabric-api";
    let issues = analyze_game_log(log);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].category, IssueCategory::MissingDependency);
    // A refusal means the game does not open — never advisory.
    assert_eq!(issues[0].severity, IssueSeverity::Critical);
  }

  /// MR !67 QA Defect C: Fabric's generic "Incompatible mods found!" header
  /// is not a version incompatibility, and its tokens are not mod names.
  /// It produced `version_incompatibility` with affected_mods
  /// `['incompatible', 'main']`, which ran the mod updater for nothing.
  #[test]
  fn fabric_incompatible_header_alone_is_not_a_version_incompatibility() {
    for log in [
      "[main/ERROR]: Incompatible mods found!",
      "[11:04:22] [main/ERROR]: Incompatible mods found!",
      "[11:04:22] [main/ERROR] (FabricLoader) Incompatible mods found!",
    ] {
      let issues = analyze_game_log(log);
      assert!(
        !issues
          .iter()
          .any(|i| i.category == IssueCategory::VersionIncompatibility),
        "{log}: {issues:?}"
      );
      for i in &issues {
        assert!(
          !i.affected_mods
            .iter()
            .any(|m| m == "incompatible" || m == "main"),
          "junk mod names from {log}: {issues:?}"
        );
      }
    }
  }

  /// The detector still fires on a genuine wrong-Minecraft-version refusal,
  /// and names the mod from its `(id)`, not the line's words.
  #[test]
  fn fabric_wrong_minecraft_version_is_a_version_incompatibility() {
    let log = "[11:04:22] [main/ERROR]: Incompatible mods found!\n\
               [11:04:22] [main/ERROR]: \t- Mod 'Sodium' (sodium) 0.5.8 requires version 1.20.1 of minecraft, but only the wrong version is present: 1.20.4!";
    let issues = analyze_game_log(log);
    let v: Vec<_> = issues
      .iter()
      .filter(|i| i.category == IssueCategory::VersionIncompatibility)
      .collect();
    assert_eq!(v.len(), 1, "{issues:?}");
    assert_eq!(v[0].affected_mods, vec!["sodium"]);
  }

  /// Forge-style and old-Fabric wording are still version incompatibilities.
  #[test]
  fn other_wrong_minecraft_version_wordings_are_detected() {
    for log in [
      "Mod examplemod requires minecraft 1.20.1",
      "[main/ERROR]: Could not find required mod: sodium requires {minecraft @ [1.16.5]}",
    ] {
      let issues = analyze_game_log(log);
      assert!(
        issues
          .iter()
          .any(|i| i.category == IssueCategory::VersionIncompatibility),
        "{log}: {issues:?}"
      );
    }
  }

  /// Fabric's header over a missing-dependency detail is a missing
  /// dependency, not a version incompatibility.
  #[test]
  fn fabric_missing_dependency_detail_is_a_missing_dependency() {
    let log = "[main/ERROR]: Incompatible mods found!\n\
               [main/ERROR]: \t- Mod 'Sodium' (sodium) 0.5.8 requires any version of fabric-api, which is missing!";
    let issues = analyze_game_log(log);
    assert_eq!(issues.len(), 1, "{issues:?}");
    assert_eq!(issues[0].category, IssueCategory::MissingDependency);
    assert_eq!(issues[0].affected_mods, vec!["sodium"]);
  }

  #[test]
  fn log_prefix_is_stripped() {
    assert_eq!(
      strip_log_prefix("[11:04:22] [main/ERROR]: Incompatible mods found!"),
      "Incompatible mods found!"
    );
    assert_eq!(
      strip_log_prefix("[main/ERROR] (FabricLoader) Duplicate mod: a"),
      "Duplicate mod: a"
    );
  }

  #[test]
  fn a_clean_log_produces_nothing() {
    // The scan must not invent problems on a healthy instance.
    let log = "[main/INFO]: Loading 42 mods\n[main/INFO]: Done (12.3s)!";
    assert!(analyze_game_log(log).is_empty());
  }

  #[test]
  fn each_category_is_reported_once_not_once_per_line() {
    // A loader failure repeats the same message for every affected mod; one
    // issue per line would bury the user in duplicates of one problem.
    let log = "Duplicate mod: a\nDuplicate mod: b\nDuplicate mod: c";
    assert_eq!(analyze_game_log(log).len(), 1);
  }

  #[test]
  fn java_and_memory_refusals_are_distinguished() {
    let java = analyze_game_log("java.lang.UnsupportedClassVersionError: net/minecraft/Main");
    assert_eq!(java[0].category, IssueCategory::JavaVersion);
    let mem = analyze_game_log("Error occurred: Could not reserve enough space for object heap");
    assert_eq!(mem[0].category, IssueCategory::OutOfMemory);
  }

  #[test]
  fn mod_names_are_extracted_without_english_noise() {
    let issues = analyze_game_log(
      "[main/ERROR]: Missing or unsupported mandatory dependencies: requires fabric-api",
    );
    let mods = &issues[0].affected_mods;
    assert!(mods.iter().any(|m| m == "fabric-api"), "got: {mods:?}");
    assert!(
      !mods.iter().any(|m| m == "requires"),
      "noise leaked: {mods:?}"
    );
    assert!(
      !mods.iter().any(|m| m == "dependencies"),
      "noise leaked: {mods:?}"
    );
  }

  #[test]
  fn reads_only_the_tail_of_a_huge_log() {
    // Modded instances produce tens of megabytes; the failure is always at the
    // end, so memory is bounded without losing the signal.
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().display().to_string();
    std::fs::create_dir_all(format!("{root}/logs")).unwrap();
    let mut big = "filler line\n".repeat(200_000);
    big.push_str("Missing or unsupported mandatory dependencies\n");
    std::fs::write(format!("{root}/logs/latest.log"), &big).unwrap();

    let log = read_latest_log(&root, &fs).expect("log should be read");
    assert!(log.len() <= MAX_TAIL_BYTES + 64);
    assert!(
      log.contains("Missing or unsupported"),
      "tail must retain the failure"
    );
  }

  #[test]
  fn a_missing_log_is_not_an_error() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    assert!(read_latest_log(&tmp.path().display().to_string(), &fs).is_none());
  }

  #[test]
  fn invalid_utf8_does_not_discard_the_log() {
    // Logs carry mod names and chat and are not guaranteed valid UTF-8;
    // refusing the file would lose the diagnosis over a stray byte.
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().display().to_string();
    std::fs::create_dir_all(format!("{root}/logs")).unwrap();
    std::fs::write(
      format!("{root}/logs/latest.log"),
      b"\xff\xfe Duplicate mod: broken\n",
    )
    .unwrap();
    let log = read_latest_log(&root, &fs).expect("must still read");
    assert!(!analyze_game_log(&log).is_empty());
  }

  #[test]
  fn generic_mod_resolution_exception_does_not_mask_specific_or_corrupt_jar_errors() {
    let dup_log = "[main/ERROR]: Duplicate mod sodium:\n[main/ERROR]: ModResolutionException: Duplicate mod id 'sodium'";
    let dup_issues = analyze_game_log(dup_log);
    assert_eq!(dup_issues.len(), 1, "{dup_issues:?}");
    assert_eq!(dup_issues[0].category, IssueCategory::ModConflict);

    let ver_log = "[main/ERROR]: Mod 'iris' (iris) requires minecraft 1.19.2\n[main/ERROR]: ModResolutionException: Incompatible mods found!";
    let ver_issues = analyze_game_log(ver_log);
    assert_eq!(ver_issues.len(), 1, "{ver_issues:?}");
    assert_eq!(
      ver_issues[0].category,
      IssueCategory::VersionIncompatibility
    );

    let corrupt_log = "[main/ERROR]: Failed to load mod file a.jar: zip END header not found\n[main/ERROR]: ModResolutionException: corrupt mod jars rejected";
    assert_eq!(analyze_game_log(corrupt_log).len(), 0);
  }
}
