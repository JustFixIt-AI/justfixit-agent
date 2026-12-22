//! Windows startup autoruns: HKCU/HKLM Run + RunOnce keys and Startup folders.
//! Acquisition is Windows-only (winreg); analysis is pure.

use crate::scanner::Issue;
use crate::scanner::checks::CheckOutcome;

const CROWDED_THRESHOLD: usize = 15;

#[derive(Debug, Clone)]
pub struct StartupEntry {
  pub name: String,
  pub command: String,
  pub target_exists: bool,
}

pub fn extract_target_path(command: &str) -> String {
  let c = command.trim();
  if let Some(rest) = c.strip_prefix('"') {
    rest.split('"').next().unwrap_or("").to_string()
  } else {
    // Unquoted: take up to the ".exe" that ends a path token (end-of-string
    // or followed by whitespace), matching "C:\path\app.exe -flag". Falls
    // back to the first whitespace-delimited token otherwise.
    match find_exe_token_end(c) {
      Some(end) => c[..end].to_string(),
      None => c.split_whitespace().next().unwrap_or("").to_string(),
    }
  }
}

fn find_exe_token_end(c: &str) -> Option<usize> {
  let len = c.len();
  if len < 4 {
    return None;
  }
  for i in 0..=(len - 4) {
    // `get` returns None if either end of the range falls mid-character,
    // so this is panic-safe on multi-byte UTF-8 input (unlike a direct
    // `c[i..i+4]` slice, which would panic in that case).
    let Some(window) = c.get(i..i + 4) else {
      continue;
    };
    if window.eq_ignore_ascii_case(".exe")
      && c[i + 4..]
        .chars()
        .next()
        .is_none_or(|ch| ch.is_whitespace())
    {
      return Some(i + 4);
    }
  }
  None
}

/// Expands `%NAME%` tokens in `s` via `lookup`, returning `None` if any
/// token can't be resolved (fail-safe: caller should treat unresolved as
/// "can't verify"). A stray/unmatched `%` (no complete `%name%` pair) is
/// also treated as unresolved and returns `None`. Text without `%` passes
/// through unchanged.
pub fn expand_env_tokens(s: &str, lookup: impl Fn(&str) -> Option<String>) -> Option<String> {
  if !s.contains('%') {
    return Some(s.to_string());
  }

  let mut out = String::with_capacity(s.len());
  let mut rest = s;
  loop {
    match rest.find('%') {
      None => {
        out.push_str(rest);
        break;
      }
      Some(start) => {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        // An unmatched trailing '%' is unresolved.
        let end = after.find('%')?;
        let name = &after[..end];
        if name.is_empty() || name.contains(char::is_whitespace) {
          // "100%" or similar: not a token, and we can't confidently
          // skip past it — treat conservatively as unresolved.
          return None;
        }
        let value = lookup(name)?;
        out.push_str(&value);
        rest = &after[end + 1..];
      }
    }
  }
  Some(out)
}

fn slug(s: &str) -> String {
  s.to_lowercase()
    .chars()
    .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
    .collect()
}

pub fn analyze_startup(entries: &[StartupEntry]) -> Vec<Issue> {
  let mut issues = Vec::new();

  for e in entries {
    let target = extract_target_path(&e.command);
    let lower = target.to_lowercase();
    if !e.target_exists {
      issues.push(Issue {
        id: format!("startup-broken-{}", slug(&e.name)),
        title: format!("Broken startup entry \"{}\"", e.name),
        description: format!(
          "A program set to run at startup points at a file that no longer exists ({target}). It slows startup and is usually a leftover from an uninstalled app."
        ),
        severity: 2,
        category: "startup".into(),
        fix_package_id: None,
        evidence: vec![e.command.clone()],
        local_details: Vec::new(),
      });
    } else if lower.contains(r"\temp\") || lower.contains(r"\downloads\") {
      issues.push(Issue {
        id: format!("startup-suspicious-{}", slug(&e.name)),
        title: format!("Startup program running from a temporary folder: \"{}\"", e.name),
        description: format!(
          "\"{}\" starts with Windows but runs from {target}. Legitimate software rarely autostarts from Temp or Downloads — this can indicate unwanted software.",
          e.name
        ),
        severity: 1,
        category: "startup".into(),
        fix_package_id: None,
        evidence: vec![e.command.clone()],
        local_details: Vec::new(),
      });
    }
  }

  if entries.len() > CROWDED_THRESHOLD {
    issues.push(Issue {
      id: "startup-crowded".into(),
      title: format!("{} programs start with Windows", entries.len()),
      description: format!(
        "{} programs are set to run at startup, which slows down boot. Most can be disabled without losing anything.",
        entries.len()
      ),
      severity: 2,
      category: "startup".into(),
      fix_package_id: Some("com.generic.slow-boot.optimize".into()),
      evidence: entries.iter().take(5).map(|e| e.name.clone()).collect(),
      local_details: Vec::new(),
    });
  }

  issues
}

#[cfg(windows)]
fn collect() -> Vec<StartupEntry> {
  use winreg::RegKey;
  use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

  let mut entries = Vec::new();
  let keys = [
    (
      HKEY_CURRENT_USER,
      r"Software\Microsoft\Windows\CurrentVersion\Run",
    ),
    (
      HKEY_CURRENT_USER,
      r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    ),
    (
      HKEY_LOCAL_MACHINE,
      r"Software\Microsoft\Windows\CurrentVersion\Run",
    ),
    (
      HKEY_LOCAL_MACHINE,
      r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    ),
  ];
  for (hive, path) in keys {
    let Ok(key) = RegKey::predef(hive).open_subkey(path) else {
      continue;
    };
    for value in key.enum_values().flatten() {
      let (name, data) = value;
      let command = data.to_string();
      let target = extract_target_path(&command);
      let target_exists = if target.is_empty() {
        false
      } else if target.contains('%') {
        match expand_env_tokens(&target, |name| std::env::var(name).ok()) {
          Some(expanded) => std::path::Path::new(&expanded).exists(),
          // Couldn't resolve a token (e.g. unset/unknown env var): fail-safe,
          // never flag a startup entry we can't actually verify.
          None => true,
        }
      } else {
        std::path::Path::new(&target).exists()
      };
      entries.push(StartupEntry {
        name,
        command,
        target_exists,
      });
    }
  }

  for var in ["APPDATA", "ProgramData"] {
    let Some(base) = std::env::var_os(var) else {
      continue;
    };
    let dir = std::path::PathBuf::from(base).join(r"Microsoft\Windows\Start Menu\Programs\Startup");
    let Ok(rd) = std::fs::read_dir(dir) else {
      continue;
    };
    for e in rd.flatten() {
      let p = e.path();
      if p.is_file() {
        entries.push(StartupEntry {
          name: p
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("?")
            .to_string(),
          command: p.to_string_lossy().into_owned(),
          target_exists: true,
        });
      }
    }
  }
  entries
}

pub fn outcome() -> CheckOutcome {
  #[cfg(windows)]
  {
    CheckOutcome::ran("launch_agents", analyze_startup(&collect()))
  }
  #[cfg(not(windows))]
  {
    CheckOutcome::unsupported("launch_agents")
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn extracts_quoted_and_unquoted_targets() {
    assert_eq!(
      extract_target_path(r#""C:\Program Files\App\app.exe" --minimized"#),
      r"C:\Program Files\App\app.exe"
    );
    assert_eq!(
      extract_target_path(r"C:\Tools\tool.exe -x"),
      r"C:\Tools\tool.exe"
    );
  }

  #[test]
  fn exe_substring_mid_token_is_not_truncated() {
    assert_eq!(
      extract_target_path(r"C:\myexe.exependant\tool.bat -x"),
      r"C:\myexe.exependant\tool.bat"
    );
  }

  #[test]
  fn exe_extension_matches_case_insensitively() {
    assert_eq!(
      extract_target_path(r"C:\Apps\Game.EXE --fullscreen"),
      r"C:\Apps\Game.EXE"
    );
  }

  #[test]
  fn exe_extension_at_end_of_string_is_matched() {
    assert_eq!(extract_target_path(r"C:\a\b.exe"), r"C:\a\b.exe");
  }

  #[test]
  fn multibyte_utf8_path_does_not_panic_and_matches_exe() {
    assert_eq!(
      extract_target_path("C:\\Users\\田中\\app.exe --x"),
      "C:\\Users\\田中\\app.exe"
    );
  }

  #[test]
  fn multibyte_utf8_path_without_exe_boundary_falls_back_to_whitespace_token() {
    assert_eq!(
      extract_target_path("C:\\データ\\tool.bat -x"),
      "C:\\データ\\tool.bat"
    );
  }

  fn entry(name: &str, cmd: &str, exists: bool) -> StartupEntry {
    StartupEntry {
      name: name.into(),
      command: cmd.into(),
      target_exists: exists,
    }
  }

  #[test]
  fn missing_target_is_broken_entry() {
    let issues = analyze_startup(&[entry("Ghost", r"C:\gone\x.exe", false)]);
    assert!(
      issues
        .iter()
        .any(|i| i.id == "startup-broken-ghost" && i.severity == 2)
    );
  }

  #[test]
  fn temp_dir_executable_is_suspicious() {
    let issues = analyze_startup(&[entry(
      "Updater",
      r"C:\Users\a\AppData\Local\Temp\up.exe",
      true,
    )]);
    assert!(
      issues
        .iter()
        .any(|i| i.id == "startup-suspicious-updater" && i.severity == 1)
    );
  }

  #[test]
  fn crowded_startup_is_info() {
    let entries: Vec<StartupEntry> = (0..16)
      .map(|i| entry(&format!("A{i}"), r"C:\ok\a.exe", true))
      .collect();
    let issues = analyze_startup(&entries);
    assert!(issues.iter().any(|i| {
      i.id == "startup-crowded"
        && i.severity == 2
        && i.fix_package_id.as_deref() == Some("com.generic.slow-boot.optimize")
    }));
  }

  #[test]
  fn healthy_startup_is_clean() {
    assert!(analyze_startup(&[entry("OneDrive", r"C:\P\OneDrive.exe", true)]).is_empty());
  }

  fn test_env(name: &str) -> Option<String> {
    match name {
      "windir" => Some(r"C:\Windows".to_string()),
      _ => None,
    }
  }

  #[test]
  fn expand_env_tokens_resolves_known_token() {
    assert_eq!(
      expand_env_tokens(r"%windir%\system32\app.exe", test_env),
      Some(r"C:\Windows\system32\app.exe".to_string())
    );
  }

  #[test]
  fn expand_env_tokens_unknown_token_is_none() {
    assert_eq!(expand_env_tokens(r"%SOMEUNSETVAR%\x.exe", test_env), None);
  }

  #[test]
  fn expand_env_tokens_no_percent_passes_through_unchanged() {
    assert_eq!(
      expand_env_tokens(r"C:\Tools\tool.exe", test_env),
      Some(r"C:\Tools\tool.exe".to_string())
    );
  }

  #[test]
  fn expand_env_tokens_stray_percent_is_none() {
    assert_eq!(expand_env_tokens("100%", test_env), None);
    assert_eq!(expand_env_tokens(r"C:\a 100% done\x.exe", test_env), None);
  }

  #[test]
  fn expand_env_tokens_two_tokens_both_resolve() {
    let lookup = |name: &str| match name {
      "A" => Some(r"C:\a".to_string()),
      "B" => Some("b".to_string()),
      _ => None,
    };
    assert_eq!(
      expand_env_tokens(r"%A%\%B%\x.exe", lookup),
      Some(r"C:\a\b\x.exe".to_string())
    );
  }

  #[test]
  fn unresolvable_env_token_fail_safe_no_broken_entry() {
    // Mirrors what collect() now produces: an unresolved %VAR% target is
    // conservatively recorded as target_exists: true, so analyze_startup
    // must not flag it as a broken startup entry.
    let issues = analyze_startup(&[entry("Ghost", r"%SOMEUNSETVAR%\x.exe", true)]);
    assert!(!issues.iter().any(|i| i.id.starts_with("startup-broken-")));
  }
}
