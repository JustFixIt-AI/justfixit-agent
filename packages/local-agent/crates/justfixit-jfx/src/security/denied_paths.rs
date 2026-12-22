//! Denied paths security module.
//!
//! Loads deny-lists from TOML config or embedded defaults.
//! Prevents JFX operations from accessing sensitive system paths,
//! credential files, and private keys.

use std::path::Path;

#[derive(Debug, Clone)]
pub struct DeniedPathsConfig {
  pub denied_paths: Vec<String>,
  pub denied_read_paths: Vec<String>,
  pub denied_read_extensions: Vec<String>,
  pub denied_read_filenames: Vec<String>,
}

impl Default for DeniedPathsConfig {
  fn default() -> Self {
    if let Ok(pol) = crate::policy::policy() {
      return Self {
        denied_paths: pol.denied_write_paths.clone(),
        denied_read_paths: pol.denied_read_paths.clone(),
        denied_read_extensions: pol.denied_read_extensions.clone(),
        denied_read_filenames: pol.denied_read_filenames.clone(),
      };
    }
    Self {
      denied_paths: vec!["/".into()],
      denied_read_paths: vec!["~/.ssh".into()],
      denied_read_extensions: vec![".env".into(), ".pem".into(), ".key".into()],
      denied_read_filenames: vec![".env".into(), "id_rsa".into()],
    }
  }
}

impl DeniedPathsConfig {
  /// Load config from a TOML file, falling back to defaults for missing sections.
  pub fn from_toml(content: &str) -> Result<Self, toml::de::Error> {
    let raw: toml::Table = toml::from_str(content)?;
    let mut config = Self::default();

    if let Some(dp) = raw.get("denied_paths").and_then(|v| v.get("paths")) {
      if let Some(arr) = dp.as_array() {
        let mut paths: Vec<String> = config.denied_paths.clone();
        for v in arr {
          if let Some(s) = v.as_str() {
            if !paths.contains(&s.to_string()) {
              paths.push(s.to_string());
            }
          }
        }
        config.denied_paths = paths;
      }
    }

    if let Some(drp) = raw.get("denied_read_paths").and_then(|v| v.get("paths")) {
      if let Some(arr) = drp.as_array() {
        let mut paths = config.denied_read_paths.clone();
        for v in arr {
          if let Some(s) = v.as_str() {
            if !paths.contains(&s.to_string()) {
              paths.push(s.to_string());
            }
          }
        }
        config.denied_read_paths = paths;
      }
    }

    if let Some(drpat) = raw.get("denied_read_patterns") {
      if let Some(exts) = drpat.get("extensions").and_then(|v| v.as_array()) {
        let mut extensions = config.denied_read_extensions.clone();
        for v in exts {
          if let Some(s) = v.as_str() {
            if !extensions.contains(&s.to_string()) {
              extensions.push(s.to_string());
            }
          }
        }
        config.denied_read_extensions = extensions;
      }
      if let Some(fns) = drpat.get("filenames").and_then(|v| v.as_array()) {
        let mut filenames = config.denied_read_filenames.clone();
        for v in fns {
          if let Some(s) = v.as_str() {
            if !filenames.contains(&s.to_string()) {
              filenames.push(s.to_string());
            }
          }
        }
        config.denied_read_filenames = filenames;
      }
    }

    Ok(config)
  }

  /// Load from the standard config file path, falling back to defaults.
  pub fn load() -> Self {
    let config_path = Path::new(env!("CARGO_MANIFEST_DIR"))
      .join("config")
      .join("security_policy.toml");

    if let Ok(content) = std::fs::read_to_string(&config_path) {
      Self::from_toml(&content).unwrap_or_default()
    } else {
      Self::default()
    }
  }

  /// Check if a path is on the base deny list (applies to all operations).
  /// Delegates to `crate::policy::is_denied_path` (fixed-point alias unwrapping + syntax gates)
  /// and also enforces custom TOML patterns + symlink resolution.
  pub fn is_denied_path(&self, path: &str) -> bool {
    if crate::policy::is_denied_path(path) {
      return true;
    }

    let normalized = normalize_path(path);
    let rooted_traversal = (path.contains("..")
      && !normalized.starts_with('/')
      && !(normalized.len() >= 2 && normalized.as_bytes()[1] == b':'))
      .then(|| format!("/{normalized}"));

    for denied in &self.denied_paths {
      let denied_norm = normalize_path(denied);
      if path_matches(&normalized, &denied_norm)
        || rooted_traversal
          .as_deref()
          .is_some_and(|r| path_matches(r, &denied_norm))
      {
        return true;
      }
    }

    // If the path exists, resolve symlinks and re-check
    if let Some(resolved) = resolve_symlinks_if_exists(path) {
      if crate::policy::is_denied_path(&resolved) {
        return true;
      }
      let resolved_norm = normalize_path(&resolved);
      if resolved_norm != normalized {
        for denied in &self.denied_paths {
          let denied_norm = normalize_path(denied);
          if path_matches(&resolved_norm, &denied_norm) {
            return true;
          }
        }
      }
    }

    false
  }

  /// Check if a path is denied for read operations.
  /// This includes both base denied paths AND read-specific deny patterns.
  /// Resolves symlinks when the path exists on disk.
  pub fn is_denied_read(&self, path: &str) -> bool {
    if self.is_denied_path(path) || crate::policy::is_sensitive_read_path(path) {
      return true;
    }

    let normalized = normalize_path(path);

    if self.check_read_deny_patterns(&normalized) {
      return true;
    }

    // If the path exists, resolve symlinks and re-check read patterns
    if let Some(resolved) = resolve_symlinks_if_exists(path) {
      if crate::policy::is_sensitive_read_path(&resolved) {
        return true;
      }
      let resolved_norm = normalize_path(&resolved);
      if resolved_norm != normalized {
        if self.check_read_deny_patterns(&resolved_norm) {
          return true;
        }
      }
    }

    false
  }

  /// Internal helper: check read-specific deny patterns against a normalized path.
  fn check_read_deny_patterns(&self, normalized: &str) -> bool {
    for denied in &self.denied_read_paths {
      let denied_norm = normalize_path(denied);
      if path_matches(normalized, &denied_norm) {
        return true;
      }
    }

    let filename = extract_filename(normalized);
    if !filename.is_empty() {
      for ext in &self.denied_read_extensions {
        if filename.ends_with(&ext.to_lowercase()) {
          return true;
        }
      }

      for denied_fn in &self.denied_read_filenames {
        if filename == denied_fn.to_lowercase() {
          return true;
        }
      }
    }

    false
  }

  /// Check if an operation string references any denied path.
  /// Extracts path-like tokens from the operation.
  pub fn operation_references_denied_path(&self, operation: &str) -> bool {
    for token in extract_path_tokens(operation) {
      if self.is_denied_path(&token) {
        return true;
      }
    }
    false
  }

  /// Check if an operation references denied read paths.
  pub fn operation_references_denied_read(&self, operation: &str) -> bool {
    for token in extract_path_tokens(operation) {
      if self.is_denied_read(&token) {
        return true;
      }
    }
    false
  }

  /// Check if a normalized path points to a credential system file
  /// (`/etc/shadow`, `/etc/sudoers`, `/etc/sudoers.d/*`, or Windows registry
  /// hives under `.../system32/config/{sam,system,security}` on any drive/UNC).
  fn is_credential_system_path(normalized: &str) -> bool {
    if path_matches(normalized, "/etc/shadow")
      || path_matches(normalized, "/private/etc/shadow")
      || path_matches(normalized, "/etc/sudoers")
      || path_matches(normalized, "/private/etc/sudoers")
      || path_matches(normalized, "/etc/sudoers.d")
      || path_matches(normalized, "/private/etc/sudoers.d")
      || path_matches(normalized, "/etc/master.passwd")
      || path_matches(normalized, "/private/etc/master.passwd")
      || path_matches(normalized, "/var/db/dslocal")
      || path_matches(normalized, "/private/var/db/dslocal")
    {
      return true;
    }
    for hive in [
      "/system32/config/sam",
      "/system32/config/system",
      "/system32/config/security",
    ] {
      if normalized.ends_with(hive)
        || normalized
          .find(hive)
          .is_some_and(|idx| normalized.as_bytes().get(idx + hive.len()) == Some(&b'/'))
      {
        return true;
      }
    }
    false
  }

  /// Check if a single path references credential/secret read patterns
  /// (`denied_read_paths`, sensitive extensions/filenames, or credential system
  /// files) without flagging generic mount/OS roots like `/`, `/usr`, or
  /// `C:\Windows\System32\sfc.exe`.
  /// Enforces relative `..` rooted-traversal and symlink resolution checks.
  /// Used strictly for stat-only checks (`CHECK_DISK`, `CHECK_FILE`).
  pub fn is_sensitive_stat_path(&self, token: &str) -> bool {
    if crate::policy::is_sensitive_stat_path(token) {
      return true;
    }
    let normalized = normalize_path(token);
    if self.check_read_deny_patterns(&normalized) || Self::is_credential_system_path(&normalized) {
      return true;
    }
    // Mirror is_denied_path's rooted_traversal check for relative `../../etc/shadow`.
    if !normalized.starts_with('/') && token.contains("..") {
      let rooted = format!("/{normalized}");
      if self.check_read_deny_patterns(&rooted) || Self::is_credential_system_path(&rooted) {
        return true;
      }
    }
    if let Some(resolved) = resolve_symlinks_if_exists(token) {
      if crate::policy::is_sensitive_stat_path(&resolved) {
        return true;
      }
      let resolved_norm = normalize_path(&resolved);
      if resolved_norm != normalized
        && (self.check_read_deny_patterns(&resolved_norm)
          || Self::is_credential_system_path(&resolved_norm))
      {
        return true;
      }
    }
    false
  }

  /// Check if an operation references credential/secret read patterns
  /// (`denied_read_paths`, sensitive extensions/filenames, or credential system
  /// files) without flagging generic mount/OS roots like `/` or `C:\Windows`.
  /// Enforces relative `..` rooted-traversal and symlink resolution checks.
  /// Used strictly for stat-only checks (`CHECK_DISK`, `CHECK_FILE`).
  pub fn operation_references_sensitive_stat(&self, operation: &str) -> bool {
    for token in extract_path_tokens(operation) {
      if self.is_sensitive_stat_path(&token) {
        return true;
      }
    }
    false
  }
}

/// Errors from path validation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PathValidationError {
  #[error("path contains non-ASCII characters: {0}")]
  NonAsciiPath(String),
  #[error("path exceeds maximum length of {max} characters")]
  PathTooLong { max: usize },
}

/// Maximum allowed path length (matches Linux PATH_MAX).
pub const MAX_PATH_LENGTH: usize = 4096;

/// Validate that a path contains only ASCII characters.
/// Non-ASCII paths are rejected to prevent Unicode homoglyph attacks.
pub fn validate_path_ascii(path: &str) -> Result<(), PathValidationError> {
  if !path.is_ascii() {
    return Err(PathValidationError::NonAsciiPath(path.to_string()));
  }
  Ok(())
}

/// Validate path length.
pub const fn validate_path_length(path: &str) -> Result<(), PathValidationError> {
  if path.len() > MAX_PATH_LENGTH {
    return Err(PathValidationError::PathTooLong {
      max: MAX_PATH_LENGTH,
    });
  }
  Ok(())
}

fn expand_tilde(path: &str) -> String {
  if path == "~" || path.starts_with("~/") || path.starts_with("~\\") {
    let home = std::env::var("HOME")
      .ok()
      .filter(|s| !s.is_empty())
      .or_else(|| std::env::var("USERPROFILE").ok().filter(|s| !s.is_empty()));
    if let Some(home) = home {
      let home_trimmed = home.trim_end_matches(['/', '\\']);
      if !home_trimmed.is_empty() {
        return format!("{home_trimmed}{}", &path[1..]);
      }
    }
  }
  path.to_string()
}

fn strip_device_and_private_prefix(path: &str) -> String {
  let stripped = if path
    .get(..8)
    .is_some_and(|p| p.eq_ignore_ascii_case("//?/unc/"))
  {
    format!("//{}", &path[8..])
  } else {
    path
      .strip_prefix("//?/")
      .or_else(|| path.strip_prefix("//./"))
      .unwrap_or(path)
      .to_string()
  };
  let lower = stripped.to_ascii_lowercase();
  // Fold macOS APFS Data firmlink prefix (`/System/Volumes/Data/...` -> `/...`)
  let stripped = if lower == "/system/volumes/data" {
    "/".to_string()
  } else if lower.starts_with("/system/volumes/data/") {
    stripped["/system/volumes/data".len()..].to_string()
  } else {
    stripped
  };
  let lower = stripped.to_ascii_lowercase();
  if lower == "/private/etc" || lower.starts_with("/private/etc/") {
    return stripped["/private".len()..].to_string();
  }
  if lower == "/private/var" || lower.starts_with("/private/var/") {
    return stripped["/private".len()..].to_string();
  }
  stripped
}

fn normalize_path(path: &str) -> String {
  let expanded = expand_tilde(path.trim());
  let raw_trimmed = expanded.trim();
  let with_forward_slashes = raw_trimmed.replace('\\', "/");
  // Any all-slash root (`///`, `\\`, `/`) normalizes to `/`
  if !with_forward_slashes.is_empty() && with_forward_slashes.bytes().all(|b| b == b'/') {
    return "/".to_string();
  }
  let stripped = strip_device_and_private_prefix(&with_forward_slashes);
  let resolved = resolve_dot_segments(&stripped);
  let resolved_stripped = strip_device_and_private_prefix(&resolved);
  let result = resolved_stripped.trim_end_matches('/').to_lowercase();
  if result.is_empty() && !with_forward_slashes.is_empty() {
    return "/".to_string();
  }
  result
}

/// Iteratively resolve `.` and `..` segments in a path without touching the filesystem.
/// Strips NTFS Alternate Data Streams (`:stream`) and Win32 trailing dots/spaces per
/// non-dot segment so `SAM::$DATA` and `secret.pem.` match canonical deny rules.
fn resolve_dot_segments(path: &str) -> String {
  let mut segments: Vec<String> = Vec::new();
  let is_absolute = path.starts_with('/');

  // Detect Windows drive prefix like "c:" (both `C:/foo` and drive-relative `C:foo`)
  let (prefix, path_part) =
    if path.len() >= 2 && path.as_bytes()[0].is_ascii_alphabetic() && path.as_bytes()[1] == b':' {
      (&path[..2], &path[2..])
    } else {
      ("", path)
    };

  for segment in path_part.split('/') {
    match segment {
      "" | "." => {}
      ".." => {
        segments.pop();
      }
      s => {
        // Strip NTFS ADS suffix (`file.pem::$DATA` -> `file.pem`) and Win32 trailing dots/spaces
        let without_ads = s.split_once(':').map_or(s, |(name, _)| name);
        let cleaned = without_ads.trim_end_matches(['.', ' ']);
        if !cleaned.is_empty() && cleaned != "." {
          if cleaned == ".." {
            segments.pop();
          } else {
            segments.push(cleaned.to_string());
          }
        }
      }
    }
  }

  let joined = segments.join("/");
  if !prefix.is_empty() {
    if joined.is_empty() {
      format!("{prefix}/")
    } else {
      format!("{prefix}/{joined}")
    }
  } else if is_absolute {
    format!("/{joined}")
  } else {
    joined
  }
}

/// Strip only the OS-added Win32 verbatim wrapper returned by `std::fs::canonicalize`
/// on Windows (`\\?\C:\...` -> `C:\...`, `\\?\UNC\host\share` -> `\\host\share`) while
/// leaving device/volume namespaces (`\\?\Volume{...}`, `\\.\...`) untouched so they still
/// fail closed in `crate::policy::analyze_path`.
fn strip_canonicalize_verbatim_prefix(path: &Path) -> String {
  let lossy = path.to_string_lossy();
  if let Some(rest) = lossy
    .strip_prefix(r"\\?\UNC\")
    .or_else(|| lossy.strip_prefix(r"\\?\unc\"))
    .or_else(|| lossy.strip_prefix("//?/UNC/"))
    .or_else(|| lossy.strip_prefix("//?/unc/"))
  {
    return format!(r"\\{rest}");
  }
  if let Some(rest) = lossy
    .strip_prefix(r"\\?\")
    .or_else(|| lossy.strip_prefix("//?/"))
  {
    let b = rest.as_bytes();
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
    {
      return rest.to_string();
    }
  }
  lossy.into_owned()
}

/// Attempt to resolve symlinks for a path or its nearest existing ancestor (#191).
///
/// Catches chained/dangling direct symlinks (`/tmp/link1 -> link2 -> /etc/shadow`)
/// and symlinked parent directories (`/tmp/dirlink/newfile` where `/tmp/dirlink -> /etc`).
fn resolve_symlinks_if_exists(path: &str) -> Option<String> {
  let expanded = expand_tilde(path.trim());
  let mut current = std::path::PathBuf::from(&expanded);

  // Follow direct symlinks iteratively (handles dangling chains & relative targets)
  for _ in 0..8 {
    if let Ok(resolved) = std::fs::canonicalize(&current) {
      return Some(strip_canonicalize_verbatim_prefix(&resolved));
    }
    match std::fs::read_link(&current) {
      Ok(target) => {
        current = if target.is_absolute() {
          target
        } else if let Some(parent) = current.parent() {
          let base = std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
          base.join(target)
        } else {
          target
        };
      }
      Err(_) => break,
    }
  }

  // If read_link moved us to a dangling target, resolve any existing ancestor of it too
  let mut tail_components = Vec::new();
  let mut cur = current.as_path();
  while let Some(name) = cur.file_name() {
    tail_components.push(name.to_os_string());
    let Some(parent) = cur.parent() else {
      break;
    };
    if parent.as_os_str().is_empty() || parent == Path::new("/") || parent == Path::new("\\") {
      break;
    }
    if let Ok(mut resolved_parent) = std::fs::canonicalize(parent) {
      for comp in tail_components.into_iter().rev() {
        resolved_parent.push(comp);
      }
      return Some(strip_canonicalize_verbatim_prefix(&resolved_parent));
    }
    cur = parent;
  }

  if current.to_string_lossy() != expanded {
    return Some(strip_canonicalize_verbatim_prefix(&current));
  }

  None
}

fn extract_filename(normalized_path: &str) -> String {
  normalized_path.rsplit('/').next().unwrap_or("").to_string()
}

/// Match a path against a deny pattern.
/// Supports:
/// - Exact match (after normalization)
/// - Prefix match (path starts with denied + /)
/// - Wildcard (*) matching in patterns (both exact and nested subpaths)
/// - Component matching (e.g. ".ssh" matches any path containing "/.ssh")
fn path_matches(path: &str, pattern: &str) -> bool {
  if path == pattern {
    return true;
  }

  if pattern == "/" && path == "/" {
    return true;
  }

  if pattern.contains('*') {
    return wildcard_match(path, pattern) || wildcard_match(path, &format!("{pattern}/**"));
  }

  if path.starts_with(pattern) && path[pattern.len()..].starts_with('/') {
    return true;
  }

  if !pattern.starts_with('/') && !pattern.starts_with("c:") && !pattern.starts_with('~') {
    let component = format!("/{pattern}");
    if path.contains(&component) {
      return true;
    }
    if path.ends_with(&format!("/{pattern}")) {
      return true;
    }
  }

  false
}

/// Wildcard matching using the `globset` crate (standard Rust glob library).
fn wildcard_match(text: &str, pattern: &str) -> bool {
  match globset::GlobBuilder::new(pattern)
    .case_insensitive(true)
    .literal_separator(false)
    .build()
  {
    Ok(glob) => glob.compile_matcher().is_match(text),
    Err(_) => false,
  }
}

/// Extract path-like tokens from an operation string (#191).
///
/// Captures quoted strings, POSIX `/`, tilde `~`/`~user`, Windows `X:\`/`X:/`/`X:rel`,
/// UNC/device `\\`, relative paths (`../../etc/shadow`, `.ssh/id_rsa`, `.env`, `server.pem`),
/// `flag=value` RHS, and short-flag attached paths (`-f/etc/shadow`).
pub fn extract_path_tokens(operation: &str) -> Vec<String> {
  let mut tokens = Vec::new();
  let chars: Vec<char> = operation.chars().collect();
  let mut i = 0;
  let mut token_index = 0usize;

  while i < chars.len() {
    if chars[i] == '\'' || chars[i] == '"' {
      let quote = chars[i];
      i += 1;
      let start = i;
      while i < chars.len() && chars[i] != quote {
        i += 1;
      }
      if i > start {
        let token: String = chars[start..i].iter().collect();
        if let Some((_, rhs)) = token.split_once('=') {
          if !rhs.is_empty() {
            tokens.push(rhs.to_string());
          }
        }
        tokens.push(token);
        token_index += 1;
      }
      if i < chars.len() {
        i += 1;
      }
    } else if !chars[i].is_whitespace() {
      let start = i;
      while i < chars.len() && !chars[i].is_whitespace() && chars[i] != '\'' && chars[i] != '"' {
        i += 1;
      }
      let raw: String = chars[start..i].iter().collect();
      let idx = token_index;
      token_index += 1;
      // Skip the leading JFX operation keyword (e.g., READ_FILE_CONTENT, DELETE_FILE)
      if idx == 0 && raw.bytes().all(|b| b.is_ascii_uppercase() || b == b'_') {
        continue;
      }
      let candidate = raw.split_once('=').map_or(raw.as_str(), |(_, rhs)| rhs);
      // Extract path suffix attached to short flags (e.g., `-f/etc/shadow`, `-Ff~/.ssh/id_rsa`)
      if candidate.starts_with('-') && !candidate.starts_with("--") {
        let after_dash = &candidate[1..];
        for (pos, ch) in after_dash.char_indices() {
          if ch.is_ascii_alphanumeric() {
            let rest = &after_dash[pos + ch.len_utf8()..];
            if rest.starts_with('/')
              || rest.starts_with('\\')
              || rest.starts_with('~')
              || (rest.len() >= 2
                && rest.as_bytes()[0].is_ascii_alphabetic()
                && rest.as_bytes()[1] == b':')
            {
              tokens.push(rest.to_string());
              break;
            }
          } else {
            break;
          }
        }
      }
      let is_path_like = candidate.starts_with('/')
        || candidate.starts_with('~')
        || candidate.starts_with(r"\\")
        || candidate.starts_with('.')
        || candidate.contains('/')
        || candidate.contains('\\')
        || candidate.contains('.')
        || (candidate.len() >= 2
          && candidate.as_bytes()[0].is_ascii_alphabetic()
          && candidate.as_bytes()[1] == b':');
      if is_path_like {
        tokens.push(candidate.to_string());
      }
    } else {
      i += 1;
    }
  }

  tokens
}

#[cfg(test)]
mod tests {
  use super::*;

  fn config() -> DeniedPathsConfig {
    DeniedPathsConfig::default()
  }

  // ─── is_denied_path tests ────────────────────────────────────

  #[test]
  fn jfx_security_root_path_denied() {
    assert!(config().is_denied_path("/"));
  }

  #[test]
  fn jfx_security_system_path_denied() {
    assert!(config().is_denied_path("/System"));
  }

  #[test]
  fn jfx_security_system_subpath_denied() {
    assert!(config().is_denied_path("/System/Library/Extensions"));
  }

  #[test]
  fn jfx_security_usr_denied() {
    assert!(config().is_denied_path("/usr"));
  }

  #[test]
  fn jfx_security_bin_denied() {
    assert!(config().is_denied_path("/bin"));
  }

  #[test]
  fn jfx_security_sbin_denied() {
    assert!(config().is_denied_path("/sbin"));
  }

  #[test]
  fn jfx_security_library_apple_denied() {
    assert!(config().is_denied_path("/Library/Apple"));
  }

  #[test]
  fn jfx_security_var_db_denied() {
    assert!(config().is_denied_path("/var/db"));
  }

  #[test]
  fn jfx_security_windows_denied() {
    assert!(config().is_denied_path(r"C:\Windows"));
  }

  #[test]
  fn jfx_security_program_files_denied() {
    assert!(config().is_denied_path(r"C:\Program Files"));
  }

  #[test]
  fn jfx_security_windows_subpath_denied() {
    assert!(config().is_denied_path(r"C:\Windows\System32\drivers"));
  }

  #[test]
  fn jfx_security_safe_path_allowed() {
    assert!(!config().is_denied_path("/tmp/fixme.txt"));
  }

  #[test]
  fn jfx_security_user_home_allowed() {
    assert!(!config().is_denied_path("/Users/alice/Desktop/file.txt"));
  }

  #[test]
  fn jfx_security_library_prefs_allowed() {
    assert!(!config().is_denied_path(
      "/Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist"
    ));
  }

  #[test]
  fn jfx_security_etc_shadow_denied() {
    assert!(config().is_denied_path("/etc/shadow"));
  }

  #[test]
  fn jfx_security_boot_denied() {
    assert!(config().is_denied_path("/boot"));
  }

  // ─── is_denied_read tests ────────────────────────────────────

  #[test]
  fn jfx_security_read_ssh_denied() {
    assert!(config().is_denied_read("/home/user/.ssh/id_rsa"));
  }

  #[test]
  fn jfx_security_read_gnupg_denied() {
    assert!(config().is_denied_read("/home/user/.gnupg/trustdb.gpg"));
  }

  #[test]
  fn jfx_security_read_keychain_denied() {
    assert!(config().is_denied_read("/Users/alice/Library/Keychains/login.keychain-db"));
  }

  #[test]
  fn jfx_security_read_aws_denied() {
    assert!(config().is_denied_read("/home/user/.aws/credentials"));
  }

  #[test]
  fn jfx_security_read_gcloud_denied() {
    assert!(config().is_denied_read("/home/user/.gcloud/config"));
  }

  #[test]
  fn jfx_security_read_pem_extension_denied() {
    assert!(config().is_denied_read("/tmp/server.pem"));
  }

  #[test]
  fn jfx_security_read_key_extension_denied() {
    assert!(config().is_denied_read("/tmp/private.key"));
  }

  #[test]
  fn jfx_security_read_p12_extension_denied() {
    assert!(config().is_denied_read("/tmp/cert.p12"));
  }

  #[test]
  fn jfx_security_read_pfx_extension_denied() {
    assert!(config().is_denied_read("/tmp/cert.pfx"));
  }

  #[test]
  fn jfx_security_read_jks_extension_denied() {
    assert!(config().is_denied_read("/tmp/keystore.jks"));
  }

  #[test]
  fn jfx_security_read_keystore_extension_denied() {
    assert!(config().is_denied_read("/tmp/my.keystore"));
  }

  #[test]
  fn jfx_security_read_env_filename_denied() {
    assert!(config().is_denied_read("/app/.env"));
  }

  #[test]
  fn jfx_security_read_credentials_json_denied() {
    assert!(config().is_denied_read("/tmp/credentials.json"));
  }

  #[test]
  fn jfx_security_read_id_rsa_denied() {
    assert!(config().is_denied_read("/tmp/id_rsa"));
  }

  #[test]
  fn jfx_security_read_id_ed25519_denied() {
    assert!(config().is_denied_read("/tmp/id_ed25519"));
  }

  #[test]
  fn jfx_security_read_netrc_denied() {
    assert!(config().is_denied_read("/home/user/.netrc"));
  }

  #[test]
  fn jfx_security_read_normal_file_allowed() {
    assert!(!config().is_denied_read("/tmp/safe_file.txt"));
  }

  #[test]
  fn jfx_security_read_log_file_allowed() {
    assert!(!config().is_denied_read("/var/log/system.log"));
  }

  // ─── Wildcard and edge cases ─────────────────────────────────

  #[test]
  fn jfx_security_windows_wildcard_match() {
    assert!(config().is_denied_read(r"C:\Users\Admin\AppData\Local\Microsoft\Credentials"));
  }

  #[test]
  fn jfx_security_case_insensitive_windows() {
    assert!(config().is_denied_path(r"c:\windows\system32"));
  }

  #[test]
  fn jfx_security_trailing_slash_ignored() {
    assert!(config().is_denied_path("/System/"));
  }

  #[test]
  fn jfx_security_unicode_path_denied() {
    assert!(config().is_denied_path("/Users/用户/Desktop/文件.txt"));
  }

  #[test]
  fn jfx_security_very_long_path_handled() {
    let long_path = format!("/tmp/{}", "a".repeat(1000));
    assert!(!config().is_denied_path(&long_path));
  }

  #[test]
  fn jfx_security_empty_path_denied() {
    assert!(config().is_denied_path(""));
  }

  // ─── Operation string scanning ──────────────────────────────

  #[test]
  fn jfx_security_operation_delete_root_denied() {
    assert!(config().operation_references_denied_path("DELETE_FILE '/'"));
  }

  #[test]
  fn jfx_security_operation_copy_to_system_denied() {
    assert!(config().operation_references_denied_path("COPY_FILE '/tmp/x' '/System/test'"));
  }

  #[test]
  fn jfx_security_operation_safe_copy_allowed() {
    assert!(
      !config()
        .operation_references_denied_path("COPY_FILE '/tmp/a' '/Library/Preferences/test.plist'")
    );
  }

  #[test]
  fn jfx_security_operation_read_ssh_denied() {
    assert!(
      config().operation_references_denied_read("READ_FILE_CONTENT '/home/user/.ssh/id_rsa'")
    );
  }

  // ─── TOML loading ───────────────────────────────────────────

  #[test]
  fn jfx_security_toml_loads_defaults_on_empty() {
    let config = DeniedPathsConfig::from_toml("").unwrap();
    assert_ne!(config.denied_paths, Vec::<String>::new());
  }

  #[test]
  fn jfx_security_toml_merges_custom_paths() {
    let toml = r#"
[denied_paths]
paths = ["/custom/deny"]
"#;
    let config = DeniedPathsConfig::from_toml(toml).unwrap();
    assert!(config.is_denied_path("/custom/deny"));
    assert!(config.is_denied_path("/System"));
  }

  #[test]
  fn jfx_security_toml_merges_read_patterns() {
    let toml = r#"
[denied_read_patterns]
extensions = [".secret"]
filenames = ["master.key"]
"#;
    let config = DeniedPathsConfig::from_toml(toml).unwrap();
    assert!(config.is_denied_read("/tmp/data.secret"));
    assert!(config.is_denied_read("/tmp/master.key"));
    assert!(config.is_denied_read("/tmp/server.pem"));
  }

  #[test]
  fn jfx_security_azure_denied_read() {
    assert!(config().is_denied_read("/home/user/.azure/credentials"));
  }

  // ─── extract_path_tokens ────────────────────────────────────

  #[test]
  fn jfx_security_extract_quoted_paths() {
    let tokens = extract_path_tokens("COPY_FILE '/src/a' '/dst/b'");
    assert_eq!(tokens, vec!["/src/a", "/dst/b"]);
  }

  #[test]
  fn jfx_security_extract_unquoted_paths() {
    let tokens = extract_path_tokens("DELETE_FILE /tmp/test.txt");
    assert_eq!(tokens, vec!["/tmp/test.txt"]);
  }

  #[test]
  fn jfx_security_extract_windows_paths() {
    let tokens = extract_path_tokens(r"DELETE_FILE C:\Windows\temp.txt");
    assert_eq!(tokens.len(), 1);
    assert!(tokens[0].contains("Windows"));
  }

  // ─── ADVERSARIAL: Path traversal via .. segments ──────────────

  #[test]
  fn adversarial_path_traversal_etc_shadow() {
    assert!(config().is_denied_path("/tmp/../etc/shadow"));
  }

  #[test]
  fn adversarial_path_traversal_etc_passwd() {
    assert!(config().is_denied_path("/tmp/../../etc/passwd"));
  }

  #[test]
  fn adversarial_path_traversal_system() {
    assert!(config().is_denied_path("/tmp/../System/Library"));
  }

  #[test]
  fn adversarial_path_traversal_windows_sam() {
    assert!(config().is_denied_path(r"C:\Users\Admin\..\..\\Windows\System32\config\SAM"));
  }

  #[test]
  fn adversarial_path_traversal_boot() {
    assert!(config().is_denied_path("/var/log/../../boot"));
  }

  #[test]
  fn adversarial_path_traversal_root() {
    assert!(config().is_denied_path("/tmp/.."));
  }

  #[test]
  fn adversarial_path_traversal_deep() {
    assert!(config().is_denied_path("/home/user/../../../../../../etc/shadow"));
  }

  #[test]
  fn adversarial_path_traversal_all_dotdot_rejected() {
    // Lexically all `..` traversal segments are denied fail-closed
    assert!(config().is_denied_path("/home/user/subdir/../file.txt"));
  }

  #[test]
  fn adversarial_dot_segments_single_dot() {
    // /usr/./bin should resolve to /usr/bin (under /usr, denied)
    assert!(config().is_denied_path("/usr/./bin"));
  }

  // ─── ADVERSARIAL: Unicode homoglyph validation ────────────────

  #[test]
  fn adversarial_unicode_cyrillic_path_rejected() {
    // Cyrillic у (U+0443) looks like Latin 'y'
    let path = "/S\u{0443}stem/Library";
    let result = validate_path_ascii(path);
    assert!(result.is_err());
  }

  #[test]
  fn adversarial_unicode_cyrillic_admin_rejected() {
    let path = "/Users/\u{0430}\u{0434}\u{043C}\u{0438}\u{043D}/.ssh";
    let result = validate_path_ascii(path);
    assert!(result.is_err());
  }

  #[test]
  fn adversarial_unicode_ascii_path_accepted() {
    let path = "/Users/admin/Desktop/file.txt";
    let result = validate_path_ascii(path);
    assert!(result.is_ok());
  }

  #[test]
  fn adversarial_unicode_windows_path_accepted() {
    let path = r"C:\Users\Admin\Documents\report.txt";
    let result = validate_path_ascii(path);
    assert!(result.is_ok());
  }

  // ─── ADVERSARIAL: Path length validation ──────────────────────

  #[test]
  fn adversarial_path_length_within_limit() {
    let path = format!("/tmp/{}", "a".repeat(4000));
    assert!(validate_path_length(&path).is_ok());
  }

  #[test]
  fn adversarial_path_length_exceeds_limit() {
    let path = format!("/tmp/{}", "a".repeat(5000));
    assert!(validate_path_length(&path).is_err());
  }

  // ─── ADVERSARIAL: Symlink resolution ──────────────────────────

  #[test]
  fn adversarial_symlink_to_denied_path_caught() {
    // Create a temp dir with a symlink pointing to /etc/shadow
    let tmp = std::env::temp_dir().join("jfx_test_symlink_deny");
    let _ = std::fs::remove_file(&tmp);
    #[cfg(unix)]
    {
      std::os::unix::fs::symlink("/etc/shadow", &tmp).ok();
      if tmp.exists() || tmp.symlink_metadata().is_ok() {
        assert!(
          config().is_denied_path(tmp.to_str().unwrap()),
          "symlink to /etc/shadow should be denied"
        );
        let _ = std::fs::remove_file(&tmp);
      }
    }
  }

  #[test]
  fn adversarial_symlink_to_safe_path_allowed() {
    // Create a symlink to /tmp/something (safe path)
    let target = std::env::temp_dir().join("jfx_test_symlink_target");
    let link = std::env::temp_dir().join("jfx_test_symlink_safe");
    let _ = std::fs::remove_file(&link);
    std::fs::write(&target, "safe").ok();
    #[cfg(unix)]
    {
      std::os::unix::fs::symlink(&target, &link).ok();
      if link.symlink_metadata().is_ok() {
        assert!(!config().is_denied_path(link.to_str().unwrap()));
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&target);
      }
    }
  }

  // ─── resolve_dot_segments unit tests ──────────────────────────

  #[test]
  fn resolve_dots_simple_parent() {
    assert_eq!(resolve_dot_segments("/a/b/../c"), "/a/c");
  }

  #[test]
  fn resolve_dots_root_escape() {
    assert_eq!(resolve_dot_segments("/a/../../b"), "/b");
  }

  #[test]
  fn resolve_dots_double_parent() {
    assert_eq!(resolve_dot_segments("/tmp/../etc/shadow"), "/etc/shadow");
  }

  #[test]
  fn resolve_dots_current_dir() {
    assert_eq!(resolve_dot_segments("/usr/./bin"), "/usr/bin");
  }

  #[test]
  fn resolve_dots_windows_drive() {
    assert_eq!(
      resolve_dot_segments("c:/users/admin/../../windows/system32"),
      "c:/windows/system32"
    );
  }

  #[test]
  fn resolve_dots_root_only() {
    assert_eq!(resolve_dot_segments("/"), "/");
  }

  #[test]
  fn normalization_and_token_extraction_block_bypasses() {
    let cfg = config();
    assert!(cfg.is_denied_path("///"));
    assert!(cfg.is_denied_path(r"C:\Windows\System32\config\SAM::$DATA"));
    assert!(cfg.is_denied_path(r"C:\Windows\System32\config\SAM."));
    assert!(cfg.is_denied_path(r"C:Windows\System32\config\SAM"));
    assert!(cfg.is_denied_read(r"C:\tmp\secret.pem::$DATA"));
    assert!(cfg.is_denied_read(r"C:\tmp\id_rsa. "));
    assert!(cfg.is_denied_read("/System/Volumes/Data/Users/alice/.ssh/id_rsa"));
    // Unquoted relative paths, ~user, and bundled short flags in operations
    assert!(cfg.operation_references_denied_read("READ_FILE_CONTENT .env"));
    assert!(cfg.operation_references_denied_read("READ_FILE_CONTENT server.pem"));
    assert!(cfg.operation_references_denied_read("READ_FILE_CONTENT .ssh/id_rsa"));
    assert!(cfg.operation_references_denied_read("READ_FILE_CONTENT ../../etc/shadow"));
    assert!(cfg.operation_references_denied_read("READ_FILE_CONTENT -f/etc/shadow"));
  }

  #[test]
  fn strip_canonicalize_verbatim_prefix_handles_drives_unc_and_devices() {
    let benign =
      strip_canonicalize_verbatim_prefix(Path::new(r"\\?\C:\Users\alice\Desktop\file.txt"));
    assert_eq!(benign, r"C:\Users\alice\Desktop\file.txt");
    assert!(!crate::policy::is_denied_path(&benign));

    let win_sys = strip_canonicalize_verbatim_prefix(Path::new(r"\\?\C:\Windows\System32\cmd.exe"));
    assert_eq!(win_sys, r"C:\Windows\System32\cmd.exe");
    assert!(crate::policy::is_denied_path(&win_sys));

    let unc = strip_canonicalize_verbatim_prefix(Path::new(r"\\?\UNC\server\c$\Windows"));
    assert_eq!(unc, r"\\server\c$\Windows");
    assert!(crate::policy::is_denied_path(&unc));

    let vol = strip_canonicalize_verbatim_prefix(Path::new(
      r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\Windows",
    ));
    assert_eq!(
      vol,
      r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\Windows"
    );
    assert!(crate::policy::is_denied_path(&vol));

    // User-supplied verbatim paths are still checked raw before symlink resolution and rejected.
    assert!(config().is_denied_path(r"\\?\C:\Users\alice\Desktop\file.txt"));
  }

  #[test]
  fn resolve_symlinks_if_exists_does_not_canonicalize_bare_root() {
    assert_eq!(
      resolve_symlinks_if_exists("/definitely-nonexistent-jfx-root-dir/file.txt"),
      None
    );
  }
}
