//! Pure-Rust `[MS-SHLLINK]` (`.lnk`) binary shortcut inspector for browser
//! shortcut argument injection and wrapper hijacking.
//!
//! Adware and browser hijackers frequently modify Desktop, Start Menu, and
//! Taskbar pinned `.lnk` shortcuts for Chrome, Edge, Brave, Firefox, and Opera
//! by appending `--load-extension=...`, `--proxy-server=...`,
//! `--proxy-pac-url=...`, `--homepage ...`, or unexpected trailing hijack URLs
//! (or by replacing the target with `mshta.exe` / `cmd.exe` / `powershell.exe`).
//!
//! # Why Custom Pure-Rust Parser
//! This module implements a minimal, zero-dependency, read-only `[MS-SHLLINK]`
//! header + `LinkInfo` + `StringData` parser rather than invoking COM, WSH, or
//! PowerShell or adding an unvetted third-party binary parser crate. Avoiding
//! subprocesses and extra native dependencies keeps the privileged/unprivileged
//! scanner attack surface minimal, deterministic, and unit-testable on all OSes.
//!
//! # Security Invariants (Fail-Closed)
//! - Rejects symlinks, Windows reparse points, non-regular files, and files
//!   larger than [`MAX_LNK_FILE_BYTES`] before parsing.
//! - Uses checked integer arithmetic and slice bounds checks everywhere so
//!   malformed or truncated `.lnk` files return structured [`LnkParseError`]
//!   values and never panic.
//! - Preserves benign browser shortcut arguments such as
//!   `--profile-directory="Profile 1"`, `--app=...`, `--new-window`, and
//!   `--incognito` so legitimate multi-profile or PWA shortcuts do not trigger
//!   false positives.

use crate::scanner::Issue;
use crate::scanner::checks::CheckOutcome;
use std::io::Read;
use std::path::Path;
use thiserror::Error;

/// Exact `[MS-SHLLINK]` `ShellLinkHeader` byte size (`0x0000004C`).
pub const SHLLINK_HEADER_SIZE: u32 = 0x0000_004C;

/// Required `[MS-SHLLINK]` `LinkCLSID` (`{00021401-0000-0000-C000-000000000046}`).
pub const SHLLINK_CLSID: [u8; 16] = [
  0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

/// `LinkFlags`: `LinkTargetIDList` structure follows the header.
pub const FLAG_HAS_LINK_TARGET_ID_LIST: u32 = 0x0000_0001;
/// `LinkFlags`: `LinkInfo` structure follows `LinkTargetIDList`.
pub const FLAG_HAS_LINK_INFO: u32 = 0x0000_0002;
/// `LinkFlags`: `NAME_STRING` is present in `StringData`.
pub const FLAG_HAS_NAME: u32 = 0x0000_0004;
/// `LinkFlags`: `RELATIVE_PATH` is present in `StringData`.
pub const FLAG_HAS_RELATIVE_PATH: u32 = 0x0000_0008;
/// `LinkFlags`: `WORKING_DIR` is present in `StringData`.
pub const FLAG_HAS_WORKING_DIR: u32 = 0x0000_0010;
/// `LinkFlags`: `COMMAND_LINE_ARGUMENTS` is present in `StringData`.
pub const FLAG_HAS_ARGUMENTS: u32 = 0x0000_0020;
/// `LinkFlags`: `ICON_LOCATION` is present in `StringData`.
pub const FLAG_HAS_ICON_LOCATION: u32 = 0x0000_0040;
/// `LinkFlags`: `StringData` strings are encoded as UTF-16LE (`CountCharacters * 2` bytes).
pub const FLAG_IS_UNICODE: u32 = 0x0000_0080;

/// Maximum `.lnk` file size accepted by [`parse_lnk_file`] (1 MiB).
pub const MAX_LNK_FILE_BYTES: u64 = 1024 * 1024;

/// Maximum character count accepted for any single `StringData` entry.
pub const MAX_STRING_CHARS: usize = 32_768;

/// Maximum directory recursion depth when enumerating shortcut trees.
pub const MAX_SHORTCUT_DIR_DEPTH: usize = 4;

/// Maximum number of `.lnk` files scanned in one directory walk.
pub const MAX_SHORTCUT_FILES_SCANNED: usize = 2_000;

/// Minimum valid `LinkInfoHeaderSize` per `[MS-SHLLINK]` §2.3.
const MIN_LINK_INFO_HEADER_SIZE: u32 = 0x1C;
/// `LinkInfoHeaderSize` threshold indicating Unicode local-base-path offsets exist.
const UNICODE_LINK_INFO_HEADER_SIZE: u32 = 0x24;
/// `LinkInfoFlags` bit indicating `LocalBasePath` is present.
const LINK_INFO_FLAG_VOLUME_ID_AND_LOCAL_BASE_PATH: u32 = 0x0000_0001;

/// Known browser executable basenames (lowercase) inspected for shortcut hijacking.
const BROWSER_EXECUTABLES: &[&str] = &[
  "chrome.exe",
  "msedge.exe",
  "brave.exe",
  "firefox.exe",
  "opera.exe",
  "launcher.exe",
  "vivaldi.exe",
];

/// Browser display tokens matched against shortcut filenames / icon locations
/// to catch wrapper-script replacement (`cmd.exe` / `mshta.exe` disguised as Chrome).
const BROWSER_SHORTCUT_TOKENS: &[&str] = &[
  "google chrome",
  "chrome",
  "microsoft edge",
  "msedge",
  "brave",
  "mozilla firefox",
  "firefox",
  "opera",
];

/// Script / shell wrapper executables that should never back a browser shortcut.
const WRAPPER_EXECUTABLES: &[&str] = &[
  "cmd.exe",
  "powershell.exe",
  "pwsh.exe",
  "mshta.exe",
  "wscript.exe",
  "cscript.exe",
];

/// Structured error returned when parsing or reading a `.lnk` file fails closed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LnkParseError {
  /// File exceeded [`MAX_LNK_FILE_BYTES`].
  #[error("shortcut file size {size} exceeds maximum {max} bytes")]
  OversizedFile { size: u64, max: u64 },
  /// Path is a symlink or Windows reparse point and was rejected fail-closed.
  #[error("shortcut path is a symlink or reparse point")]
  SymlinkOrReparsePoint,
  /// Path is not a regular file.
  #[error("shortcut path is not a regular file")]
  NotRegularFile,
  /// Buffer is shorter than the 76-byte `ShellLinkHeader`.
  #[error("truncated ShellLinkHeader")]
  TruncatedHeader,
  /// `HeaderSize` did not equal `0x0000004C`.
  #[error("invalid ShellLinkHeader size: 0x{0:08x}")]
  InvalidHeaderSize(u32),
  /// `LinkCLSID` did not match `{00021401-0000-0000-C000-000000000046}`.
  #[error("invalid LinkCLSID")]
  InvalidClsid,
  /// Buffer ended before a declared optional section or string completed.
  #[error("truncated {0} section")]
  TruncatedSection(&'static str),
  /// `LinkInfo` declared an invalid or inconsistent header/total size.
  #[error("invalid LinkInfo sizes (header={header_size}, total={info_size})")]
  InvalidLinkInfoSize { header_size: u32, info_size: u32 },
  /// A `StringData` entry exceeded [`MAX_STRING_CHARS`].
  #[error("StringData length {chars} exceeds maximum {max} characters")]
  StringTooLong { chars: usize, max: usize },
  /// I/O error opening or reading the `.lnk` file.
  #[error("I/O error reading shortcut: {0}")]
  Io(String),
}

/// Extracted fields from a parsed `[MS-SHLLINK]` binary shortcut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLnk {
  /// Raw `LinkFlags` bitmask from `ShellLinkHeader`.
  pub flags: u32,
  /// `LocalBasePath` (or `LocalBasePathUnicode`) extracted from `LinkInfo`, if present.
  pub local_base_path: Option<String>,
  /// `StringData.NAME_STRING`, if `HasName` is set.
  pub name_string: Option<String>,
  /// `StringData.RELATIVE_PATH`, if `HasRelativePath` is set.
  pub relative_path: Option<String>,
  /// `StringData.WORKING_DIR`, if `HasWorkingDir` is set.
  pub working_dir: Option<String>,
  /// `StringData.COMMAND_LINE_ARGUMENTS`, if `HasArguments` is set.
  pub command_line_arguments: Option<String>,
  /// `StringData.ICON_LOCATION`, if `HasIconLocation` is set.
  pub icon_location: Option<String>,
}

/// Result of inspecting a browser shortcut's command-line arguments.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ShortcutArgAnalysis {
  /// Suspicious hijack flags or injected URLs detected.
  pub hijack_reasons: Vec<String>,
  /// Benign arguments preserved untouched (e.g., `--profile-directory=...`).
  pub benign_args: Vec<String>,
}

/// A single detected browser shortcut hijacking finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShortcutHijackFinding {
  /// Path or display name of the `.lnk` shortcut file.
  pub shortcut_path: String,
  /// Resolved browser or wrapper executable target, if present.
  pub target: String,
  /// Raw command-line arguments extracted from the shortcut, if any.
  pub arguments: Option<String>,
  /// Human-readable hijack indicators discovered in this shortcut.
  pub reasons: Vec<String>,
  /// Benign arguments present on the shortcut that a future repair must preserve.
  pub preserved_benign_args: Vec<String>,
}

fn read_u16_le(bytes: &[u8], offset: usize, section: &'static str) -> Result<u16, LnkParseError> {
  let end = offset
    .checked_add(2)
    .ok_or(LnkParseError::TruncatedSection(section))?;
  let slice = bytes
    .get(offset..end)
    .ok_or(LnkParseError::TruncatedSection(section))?;
  Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], offset: usize, section: &'static str) -> Result<u32, LnkParseError> {
  let end = offset
    .checked_add(4)
    .ok_or(LnkParseError::TruncatedSection(section))?;
  let slice = bytes
    .get(offset..end)
    .ok_or(LnkParseError::TruncatedSection(section))?;
  Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Decode a Windows-1252 single-byte buffer without external dependencies.
fn decode_cp1252(raw: &[u8]) -> String {
  const CP1252_HIGH: [char; 32] = [
    '\u{20AC}', '\u{FFFD}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{FFFD}', '\u{017D}', '\u{FFFD}',
    '\u{FFFD}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}', '\u{0153}', '\u{FFFD}', '\u{017E}', '\u{0178}',
  ];
  let mut out = String::with_capacity(raw.len());
  for &b in raw {
    if !(0x80..0xA0).contains(&b) {
      out.push(char::from(b));
    } else {
      out.push(CP1252_HIGH[usize::from(b - 0x80)]);
    }
  }
  out
}

fn read_counted_string(
  bytes: &[u8],
  cursor: &mut usize,
  is_unicode: bool,
  section: &'static str,
) -> Result<String, LnkParseError> {
  let count_chars = usize::from(read_u16_le(bytes, *cursor, section)?);
  if count_chars > MAX_STRING_CHARS {
    return Err(LnkParseError::StringTooLong {
      chars: count_chars,
      max: MAX_STRING_CHARS,
    });
  }
  let start = cursor
    .checked_add(2)
    .ok_or(LnkParseError::TruncatedSection(section))?;
  let byte_len = if is_unicode {
    count_chars
      .checked_mul(2)
      .ok_or(LnkParseError::TruncatedSection(section))?
  } else {
    count_chars
  };
  let end = start
    .checked_add(byte_len)
    .ok_or(LnkParseError::TruncatedSection(section))?;
  let raw = bytes
    .get(start..end)
    .ok_or(LnkParseError::TruncatedSection(section))?;
  *cursor = end;

  if is_unicode {
    let mut units = Vec::with_capacity(count_chars);
    for chunk in raw.chunks_exact(2) {
      units.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    Ok(String::from_utf16_lossy(&units))
  } else {
    Ok(decode_cp1252(raw))
  }
}

fn read_nul_terminated_ansi(slice: &[u8], offset: usize) -> Option<String> {
  let tail = slice.get(offset..)?;
  let nul_pos = tail.iter().position(|&b| b == 0)?;
  if nul_pos > MAX_STRING_CHARS {
    return None;
  }
  Some(decode_cp1252(&tail[..nul_pos]))
}

fn read_nul_terminated_utf16le(slice: &[u8], offset: usize) -> Option<String> {
  let tail = slice.get(offset..)?;
  let mut units = Vec::new();
  for chunk in tail.chunks_exact(2) {
    let u = u16::from_le_bytes([chunk[0], chunk[1]]);
    if u == 0 {
      return Some(String::from_utf16_lossy(&units));
    }
    if units.len() >= MAX_STRING_CHARS {
      return None;
    }
    units.push(u);
  }
  None
}

fn parse_link_info_local_base_path(info: &[u8]) -> Result<Option<String>, LnkParseError> {
  let info_size = info.len() as u32;
  let header_size = read_u32_le(info, 4, "LinkInfo")?;
  if header_size < MIN_LINK_INFO_HEADER_SIZE || header_size > info_size {
    return Err(LnkParseError::InvalidLinkInfoSize {
      header_size,
      info_size,
    });
  }
  let flags = read_u32_le(info, 8, "LinkInfo")?;
  if flags & LINK_INFO_FLAG_VOLUME_ID_AND_LOCAL_BASE_PATH == 0 {
    return Ok(None);
  }

  if header_size >= UNICODE_LINK_INFO_HEADER_SIZE {
    let unicode_offset = read_u32_le(info, 0x1C, "LinkInfo")? as usize;
    if unicode_offset > 0
      && let Some(path) = read_nul_terminated_utf16le(info, unicode_offset)
      && !path.is_empty()
    {
      return Ok(Some(path));
    }
  }

  let ansi_offset = read_u32_le(info, 0x10, "LinkInfo")? as usize;
  if ansi_offset > 0 {
    return Ok(read_nul_terminated_ansi(info, ansi_offset).filter(|s| !s.is_empty()));
  }
  Ok(None)
}

/// Parse raw `[MS-SHLLINK]` bytes into a [`ParsedLnk`].
///
/// Validates `HeaderSize == 0x4C` and `LinkCLSID`, skips optional
/// `LinkTargetIDList` and `LinkInfo` (extracting `LocalBasePath` when present),
/// and reads `StringData` in strict `[MS-SHLLINK]` §2.4 order.
pub fn parse_lnk_bytes(bytes: &[u8]) -> Result<ParsedLnk, LnkParseError> {
  if bytes.len() as u64 > MAX_LNK_FILE_BYTES {
    return Err(LnkParseError::OversizedFile {
      size: bytes.len() as u64,
      max: MAX_LNK_FILE_BYTES,
    });
  }
  if bytes.len() < SHLLINK_HEADER_SIZE as usize {
    return Err(LnkParseError::TruncatedHeader);
  }

  let header_size = read_u32_le(bytes, 0, "ShellLinkHeader")?;
  if header_size != SHLLINK_HEADER_SIZE {
    return Err(LnkParseError::InvalidHeaderSize(header_size));
  }

  if bytes.get(4..20) != Some(SHLLINK_CLSID.as_slice()) {
    return Err(LnkParseError::InvalidClsid);
  }

  let flags = read_u32_le(bytes, 0x14, "ShellLinkHeader")?;
  let mut cursor: usize = SHLLINK_HEADER_SIZE as usize;

  if flags & FLAG_HAS_LINK_TARGET_ID_LIST != 0 {
    let id_list_size = usize::from(read_u16_le(bytes, cursor, "LinkTargetIDList")?);
    let next = cursor
      .checked_add(2)
      .and_then(|v| v.checked_add(id_list_size))
      .ok_or(LnkParseError::TruncatedSection("LinkTargetIDList"))?;
    if next > bytes.len() {
      return Err(LnkParseError::TruncatedSection("LinkTargetIDList"));
    }
    cursor = next;
  }

  let mut local_base_path = None;
  if flags & FLAG_HAS_LINK_INFO != 0 {
    let info_size = read_u32_le(bytes, cursor, "LinkInfo")?;
    if info_size < MIN_LINK_INFO_HEADER_SIZE {
      return Err(LnkParseError::InvalidLinkInfoSize {
        header_size: 0,
        info_size,
      });
    }
    let next = cursor
      .checked_add(info_size as usize)
      .ok_or(LnkParseError::TruncatedSection("LinkInfo"))?;
    let info_slice = bytes
      .get(cursor..next)
      .ok_or(LnkParseError::TruncatedSection("LinkInfo"))?;
    local_base_path = parse_link_info_local_base_path(info_slice)?;
    cursor = next;
  }

  let is_unicode = flags & FLAG_IS_UNICODE != 0;
  let name_string = if flags & FLAG_HAS_NAME != 0 {
    Some(read_counted_string(
      bytes,
      &mut cursor,
      is_unicode,
      "NAME_STRING",
    )?)
  } else {
    None
  };
  let relative_path = if flags & FLAG_HAS_RELATIVE_PATH != 0 {
    Some(read_counted_string(
      bytes,
      &mut cursor,
      is_unicode,
      "RELATIVE_PATH",
    )?)
  } else {
    None
  };
  let working_dir = if flags & FLAG_HAS_WORKING_DIR != 0 {
    Some(read_counted_string(
      bytes,
      &mut cursor,
      is_unicode,
      "WORKING_DIR",
    )?)
  } else {
    None
  };
  let command_line_arguments = if flags & FLAG_HAS_ARGUMENTS != 0 {
    Some(read_counted_string(
      bytes,
      &mut cursor,
      is_unicode,
      "COMMAND_LINE_ARGUMENTS",
    )?)
  } else {
    None
  };
  let icon_location = if flags & FLAG_HAS_ICON_LOCATION != 0 {
    Some(read_counted_string(
      bytes,
      &mut cursor,
      is_unicode,
      "ICON_LOCATION",
    )?)
  } else {
    None
  };

  Ok(ParsedLnk {
    flags,
    local_base_path,
    name_string,
    relative_path,
    working_dir,
    command_line_arguments,
    icon_location,
  })
}

fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
  if meta.file_type().is_symlink() {
    return true;
  }
  #[cfg(target_os = "windows")]
  {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
      return true;
    }
  }
  false
}

/// Read and parse a `.lnk` file from disk fail-closed.
///
/// Rejects symlinks, Windows reparse points, non-regular files, and files
/// exceeding [`MAX_LNK_FILE_BYTES`] before parsing.
pub fn parse_lnk_file(path: &Path) -> Result<ParsedLnk, LnkParseError> {
  let meta = std::fs::symlink_metadata(path).map_err(|e| LnkParseError::Io(e.to_string()))?;
  if is_symlink_or_reparse(&meta) {
    return Err(LnkParseError::SymlinkOrReparsePoint);
  }
  if !meta.file_type().is_file() {
    return Err(LnkParseError::NotRegularFile);
  }
  if meta.len() > MAX_LNK_FILE_BYTES {
    return Err(LnkParseError::OversizedFile {
      size: meta.len(),
      max: MAX_LNK_FILE_BYTES,
    });
  }

  let file = std::fs::File::open(path).map_err(|e| LnkParseError::Io(e.to_string()))?;
  let mut buf = Vec::with_capacity(meta.len().min(MAX_LNK_FILE_BYTES) as usize);
  file
    .take(MAX_LNK_FILE_BYTES + 1)
    .read_to_end(&mut buf)
    .map_err(|e| LnkParseError::Io(e.to_string()))?;

  if buf.len() as u64 > MAX_LNK_FILE_BYTES {
    return Err(LnkParseError::OversizedFile {
      size: buf.len() as u64,
      max: MAX_LNK_FILE_BYTES,
    });
  }

  parse_lnk_bytes(&buf)
}

/// Tokenize Windows shortcut command-line arguments without treating backslashes
/// inside Windows paths (`C:\Users\Public\ext`) as POSIX escape characters.
pub fn tokenize_windows_args(args: &str) -> Vec<String> {
  let mut tokens = Vec::new();
  let mut current = String::new();
  let mut in_quotes = false;
  let mut has_token = false;

  for ch in args.chars() {
    match ch {
      '"' => {
        in_quotes = !in_quotes;
        has_token = true;
      }
      c if c.is_whitespace() && !in_quotes => {
        if has_token {
          tokens.push(std::mem::take(&mut current));
          has_token = false;
        }
      }
      c => {
        current.push(c);
        has_token = true;
      }
    }
  }
  if has_token {
    tokens.push(current);
  }
  tokens
}

fn path_basename_lower(path: &str) -> String {
  path
    .rsplit(['\\', '/'])
    .next()
    .unwrap_or(path)
    .trim()
    .trim_matches('"')
    .to_ascii_lowercase()
}

fn looks_like_browser_name(s: &str) -> bool {
  let lower = s.to_ascii_lowercase();
  BROWSER_SHORTCUT_TOKENS
    .iter()
    .any(|tok| lower.contains(tok))
}

fn is_suspicious_url(token: &str) -> bool {
  let lower = token.trim().to_ascii_lowercase();
  lower.starts_with("http://")
    || lower.starts_with("https://")
    || lower.starts_with("javascript:")
    || lower.starts_with("file:")
    || lower.starts_with("data:")
}

/// Classify a browser shortcut's command-line arguments into hijack indicators
/// and preserved benign arguments (e.g. `--profile-directory=...`).
pub fn inspect_browser_arguments(args: &str) -> ShortcutArgAnalysis {
  let tokens = tokenize_windows_args(args);
  let mut analysis = ShortcutArgAnalysis::default();
  let mut idx = 0;

  while idx < tokens.len() {
    let tok = &tokens[idx];
    let lower = tok.to_ascii_lowercase();

    // Flag=value forms for known hijack switches.
    if let Some(flag) = [
      "--load-extension=",
      "--disable-extensions-except=",
      "--proxy-server=",
      "--proxy-pac-url=",
      "--homepage=",
      "-homepage=",
      "--host-resolver-rules=",
    ]
    .iter()
    .find(|prefix| lower.starts_with(**prefix))
    {
      analysis
        .hijack_reasons
        .push(format!("injected argument ({flag}…): {tok}"));
      idx += 1;
      continue;
    }

    // Two-token hijack switches (`--load-extension <path>`, `--homepage <url>`, etc.).
    if matches!(
      lower.as_str(),
      "--load-extension"
        | "--disable-extensions-except"
        | "--proxy-server"
        | "--proxy-pac-url"
        | "--homepage"
        | "-homepage"
        | "--host-resolver-rules"
    ) {
      let next_val = tokens.get(idx + 1).map(String::as_str);
      if let Some(val) = next_val {
        analysis
          .hijack_reasons
          .push(format!("injected argument: {tok} {val}"));
        idx += 2;
      } else {
        analysis
          .hijack_reasons
          .push(format!("injected argument: {tok}"));
        idx += 1;
      }
      continue;
    }

    // Firefox / Chromium explicit URL-opening flags paired with a URL.
    if matches!(lower.as_str(), "-url" | "--url" | "--new-tab" | "-new-tab")
      && let Some(val) = tokens.get(idx + 1)
      && is_suspicious_url(val)
    {
      analysis
        .hijack_reasons
        .push(format!("injected URL argument: {tok} {val}"));
      idx += 2;
      continue;
    }

    // Firefox two-token profile flags (`-P "Work"`, `--profile <dir>`).
    // Chromium ONLY accepts `--profile-directory=<name>` (`=` form), so a bare
    // `--profile-directory` MUST NOT swallow a following URL or hijack flag.
    // Never swallow a following token that looks like a URL or another flag.
    if matches!(lower.as_str(), "-p" | "--profile") {
      if let Some(val) = tokens.get(idx + 1)
        && !val.starts_with('-')
        && !is_suspicious_url(val)
      {
        analysis.benign_args.push(format!("{tok} {val}"));
        idx += 2;
      } else {
        analysis.benign_args.push(tok.clone());
        idx += 1;
      }
      continue;
    }

    // Bare trailing / positional unexpected URL argument.
    if !tok.starts_with('-') && is_suspicious_url(tok) {
      analysis
        .hijack_reasons
        .push(format!("injected URL argument: {tok}"));
      idx += 1;
      continue;
    }

    // Everything else (e.g. `--profile-directory=Profile 1`, `--app=...`, `--new-window`)
    // is preserved as benign.
    analysis.benign_args.push(tok.clone());
    idx += 1;
  }

  analysis
}

/// Inspect a parsed `.lnk` shortcut for browser argument injection or wrapper hijacking.
///
/// Returns `Some(ShortcutHijackFinding)` only when the shortcut targets a known
/// browser (or disguises a script wrapper as a browser shortcut) AND carries
/// hijack arguments or wrapper redirection.
pub fn analyze_browser_shortcut(
  shortcut_path: &Path,
  parsed: &ParsedLnk,
) -> Option<ShortcutHijackFinding> {
  let target_raw = parsed
    .local_base_path
    .as_deref()
    .or(parsed.relative_path.as_deref())
    .unwrap_or_default();
  let target_exe = path_basename_lower(target_raw);

  let shortcut_stem = shortcut_path
    .file_stem()
    .and_then(|s| s.to_str())
    .unwrap_or_default();

  let is_browser_target = BROWSER_EXECUTABLES.contains(&target_exe.as_str());
  let is_wrapper_target = WRAPPER_EXECUTABLES.contains(&target_exe.as_str());
  let disguised_as_browser = looks_like_browser_name(shortcut_stem)
    || parsed
      .icon_location
      .as_deref()
      .is_some_and(|icon| BROWSER_EXECUTABLES.contains(&path_basename_lower(icon).as_str()));

  if !(is_browser_target || is_wrapper_target && disguised_as_browser) {
    return None;
  }

  let mut reasons = Vec::new();
  if is_wrapper_target && disguised_as_browser {
    reasons.push(format!(
      "browser shortcut target replaced with script/shell wrapper ({target_exe})"
    ));
  }

  let arg_analysis = parsed
    .command_line_arguments
    .as_deref()
    .map(inspect_browser_arguments)
    .unwrap_or_default();
  reasons.extend(arg_analysis.hijack_reasons);

  if reasons.is_empty() {
    return None;
  }

  Some(ShortcutHijackFinding {
    shortcut_path: shortcut_path.display().to_string(),
    target: target_raw.to_string(),
    arguments: parsed.command_line_arguments.clone(),
    reasons,
    preserved_benign_args: arg_analysis.benign_args,
  })
}

/// Scan a directory tree (bounded depth and file count, symlink/reparse-safe)
/// for hijacked browser `.lnk` shortcuts.
pub fn scan_shortcut_dir(root: &Path) -> Vec<ShortcutHijackFinding> {
  let Ok(root_meta) = std::fs::symlink_metadata(root) else {
    return Vec::new();
  };
  if is_symlink_or_reparse(&root_meta) || !root_meta.file_type().is_dir() {
    return Vec::new();
  }

  let mut findings = Vec::new();
  let mut scanned_files = 0usize;
  let mut stack = vec![(root.to_path_buf(), 0usize)];

  while let Some((dir, depth)) = stack.pop() {
    let Ok(entries) = std::fs::read_dir(&dir) else {
      continue;
    };
    for entry in entries.flatten() {
      let path = entry.path();
      let Ok(meta) = std::fs::symlink_metadata(&path) else {
        continue;
      };
      if is_symlink_or_reparse(&meta) {
        continue;
      }
      if meta.file_type().is_dir() {
        if depth < MAX_SHORTCUT_DIR_DEPTH {
          stack.push((path, depth + 1));
        }
        continue;
      }
      if !meta.file_type().is_file() {
        continue;
      }
      let is_lnk = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("lnk"));
      if !is_lnk {
        continue;
      }
      scanned_files += 1;
      if scanned_files > MAX_SHORTCUT_FILES_SCANNED {
        return findings;
      }
      if let Ok(parsed) = parse_lnk_file(&path)
        && let Some(finding) = analyze_browser_shortcut(&path, &parsed)
      {
        findings.push(finding);
      }
    }
  }

  findings
}

/// Convert [`ShortcutHijackFinding`] entries into scanner [`Issue`]s.
pub fn analyze_shortcut_findings(findings: &[ShortcutHijackFinding]) -> Vec<Issue> {
  if findings.is_empty() {
    return Vec::new();
  }

  let evidence: Vec<String> = findings
    .iter()
    .map(|f| {
      format!(
        "{} -> {} ({})",
        f.shortcut_path,
        f.target,
        f.reasons.join("; ")
      )
    })
    .collect();

  vec![Issue {
    id: "browser-shortcut-hijack".into(),
    title: "Browser shortcut hijacked with injected arguments".into(),
    description: format!(
      "Found {} browser shortcut(s) (.lnk) modified to load unauthorized extensions, proxies, wrappers, or hijack URLs at launch.",
      findings.len()
    ),
    severity: 0,
    category: "browser".into(),
    fix_package_id: None,
    evidence,
    local_details: Vec::new(),
  }]
}

/// Enumerate standard Windows shortcut directories (Desktop, Public Desktop,
/// Start Menu, and Taskbar Pinned shortcuts).
#[cfg(target_os = "windows")]
fn windows_shortcut_dirs() -> Vec<std::path::PathBuf> {
  let mut dirs_out = Vec::new();
  if let Ok(profile) = std::env::var("USERPROFILE") {
    dirs_out.push(std::path::PathBuf::from(profile).join("Desktop"));
  }
  if let Ok(public) = std::env::var("PUBLIC") {
    dirs_out.push(std::path::PathBuf::from(public).join("Desktop"));
  }
  if let Ok(appdata) = std::env::var("APPDATA") {
    let base = std::path::PathBuf::from(appdata);
    dirs_out.push(base.join(r"Microsoft\Windows\Start Menu\Programs"));
    dirs_out.push(base.join(r"Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar"));
    dirs_out.push(
      base.join(r"Microsoft\Internet Explorer\Quick Launch\User Pinned\ImplicitAppShortcuts"),
    );
  }
  if let Ok(program_data) = std::env::var("ProgramData") {
    dirs_out
      .push(std::path::PathBuf::from(program_data).join(r"Microsoft\Windows\Start Menu\Programs"));
  }
  dirs_out
}

/// Run the live `.lnk` shortcut hijack scan on Windows (empty on non-Windows).
pub fn check() -> Vec<Issue> {
  #[cfg(target_os = "windows")]
  {
    let mut findings = Vec::new();
    for dir in windows_shortcut_dirs() {
      findings.extend(scan_shortcut_dir(&dir));
    }
    analyze_shortcut_findings(&findings)
  }
  #[cfg(not(target_os = "windows"))]
  {
    Vec::new()
  }
}

/// Return a [`CheckOutcome`] for the shortcut hijack inspector.
pub fn outcome() -> CheckOutcome {
  #[cfg(target_os = "windows")]
  {
    CheckOutcome::ran("shortcut_hijack", check())
  }
  #[cfg(not(target_os = "windows"))]
  {
    CheckOutcome::unsupported("shortcut_hijack")
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// Build a synthetic valid `[MS-SHLLINK]` binary buffer for deterministic unit tests.
  fn build_synthetic_lnk(
    local_base_path: Option<&str>,
    relative_path: Option<&str>,
    arguments: Option<&str>,
    icon_location: Option<&str>,
    unicode: bool,
    include_id_list: bool,
  ) -> Vec<u8> {
    let mut flags: u32 = 0;
    if include_id_list {
      flags |= FLAG_HAS_LINK_TARGET_ID_LIST;
    }
    if local_base_path.is_some() {
      flags |= FLAG_HAS_LINK_INFO;
    }
    if relative_path.is_some() {
      flags |= FLAG_HAS_RELATIVE_PATH;
    }
    if arguments.is_some() {
      flags |= FLAG_HAS_ARGUMENTS;
    }
    if icon_location.is_some() {
      flags |= FLAG_HAS_ICON_LOCATION;
    }
    if unicode {
      flags |= FLAG_IS_UNICODE;
    }

    let mut buf = Vec::new();
    // ShellLinkHeader (76 bytes)
    buf.extend_from_slice(&SHLLINK_HEADER_SIZE.to_le_bytes());
    buf.extend_from_slice(&SHLLINK_CLSID);
    buf.extend_from_slice(&flags.to_le_bytes());
    buf.resize(SHLLINK_HEADER_SIZE as usize, 0);

    if include_id_list {
      // Minimal 2-byte terminal IDList (`0x0000`)
      buf.extend_from_slice(&2u16.to_le_bytes());
      buf.extend_from_slice(&0u16.to_le_bytes());
    }

    if let Some(base_path) = local_base_path {
      // LinkInfo header (0x1C bytes) + NUL-terminated ANSI LocalBasePath + 1-byte empty suffix
      let header_size: u32 = 0x1C;
      let path_offset: u32 = header_size;
      let mut path_bytes = base_path.as_bytes().to_vec();
      path_bytes.push(0);
      let suffix_offset = path_offset + path_bytes.len() as u32;
      let total_size = suffix_offset + 1;

      buf.extend_from_slice(&total_size.to_le_bytes());
      buf.extend_from_slice(&header_size.to_le_bytes());
      buf.extend_from_slice(&LINK_INFO_FLAG_VOLUME_ID_AND_LOCAL_BASE_PATH.to_le_bytes());
      buf.extend_from_slice(&0u32.to_le_bytes()); // VolumeIDOffset
      buf.extend_from_slice(&path_offset.to_le_bytes()); // LocalBasePathOffset
      buf.extend_from_slice(&0u32.to_le_bytes()); // CommonNetworkRelativeLinkOffset
      buf.extend_from_slice(&suffix_offset.to_le_bytes()); // CommonPathSuffixOffset
      buf.extend_from_slice(&path_bytes);
      buf.push(0); // empty CommonPathSuffix
    }

    let push_string_data = |out: &mut Vec<u8>, text: &str, is_utf16: bool| {
      if is_utf16 {
        let units: Vec<u16> = text.encode_utf16().collect();
        out.extend_from_slice(&(units.len() as u16).to_le_bytes());
        for u in units {
          out.extend_from_slice(&u.to_le_bytes());
        }
      } else {
        out.extend_from_slice(&(text.len() as u16).to_le_bytes());
        out.extend_from_slice(text.as_bytes());
      }
    };

    if let Some(rel) = relative_path {
      push_string_data(&mut buf, rel, unicode);
    }
    if let Some(args) = arguments {
      push_string_data(&mut buf, args, unicode);
    }
    if let Some(icon) = icon_location {
      push_string_data(&mut buf, icon, unicode);
    }

    buf
  }

  #[test]
  fn parses_valid_unicode_and_ansi_lnk_with_arguments() {
    let unicode_bytes = build_synthetic_lnk(
      Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
      Some(r"..\..\Program Files\Google\Chrome\Application\chrome.exe"),
      Some(r#"--profile-directory="Profile 1" --load-extension="C:\Users\Public\adext""#),
      None,
      true,
      true,
    );
    let parsed = parse_lnk_bytes(&unicode_bytes).unwrap();
    assert_eq!(
      parsed.local_base_path.as_deref(),
      Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe")
    );
    assert_eq!(
      parsed.relative_path.as_deref(),
      Some(r"..\..\Program Files\Google\Chrome\Application\chrome.exe")
    );
    assert_eq!(
      parsed.command_line_arguments.as_deref(),
      Some(r#"--profile-directory="Profile 1" --load-extension="C:\Users\Public\adext""#)
    );

    let ansi_bytes = build_synthetic_lnk(
      None,
      Some(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
      Some("--proxy-pac-url=http://127.0.0.1:8888/proxy.pac"),
      None,
      false,
      false,
    );
    let parsed_ansi = parse_lnk_bytes(&ansi_bytes).unwrap();
    assert_eq!(
      parsed_ansi.relative_path.as_deref(),
      Some(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
    );
    assert_eq!(
      parsed_ansi.command_line_arguments.as_deref(),
      Some("--proxy-pac-url=http://127.0.0.1:8888/proxy.pac")
    );
  }

  #[test]
  fn flags_hijacked_browser_shortcut_and_preserves_profile_directory() {
    let bytes = build_synthetic_lnk(
      Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
      None,
      Some(
        r#"--profile-directory="Profile 1" --load-extension="C:\Users\Public\ext" --proxy-server=127.0.0.1:8080 https://search.myway.com/?r=1"#,
      ),
      None,
      true,
      true,
    );
    let parsed = parse_lnk_bytes(&bytes).unwrap();
    let finding = analyze_browser_shortcut(Path::new("Google Chrome.lnk"), &parsed).unwrap();

    assert_eq!(finding.reasons.len(), 3);
    assert!(
      finding
        .reasons
        .iter()
        .any(|r| r.contains("--load-extension"))
    );
    assert!(finding.reasons.iter().any(|r| r.contains("--proxy-server")));
    assert!(
      finding
        .reasons
        .iter()
        .any(|r| r.contains("search.myway.com"))
    );
    assert_eq!(
      finding.preserved_benign_args,
      vec!["--profile-directory=Profile 1"]
    );

    let issues = analyze_shortcut_findings(&[finding]);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].id, "browser-shortcut-hijack");
    assert_eq!(issues[0].severity, 0);
    assert!(issues[0].evidence[0].contains("search.myway.com"));
  }

  #[test]
  fn benign_profile_and_pwa_shortcuts_produce_no_findings() {
    let profile_lnk = build_synthetic_lnk(
      Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
      None,
      Some(r#"--profile-directory="Profile 2" --new-window"#),
      None,
      true,
      false,
    );
    let parsed = parse_lnk_bytes(&profile_lnk).unwrap();
    assert!(analyze_browser_shortcut(Path::new("Chrome Work.lnk"), &parsed).is_none());

    let pwa_lnk = build_synthetic_lnk(
      Some(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
      None,
      Some(r#"--profile-directory=Default --app=https://mail.example.com/"#),
      None,
      true,
      false,
    );
    let parsed_pwa = parse_lnk_bytes(&pwa_lnk).unwrap();
    assert!(analyze_browser_shortcut(Path::new("Webmail.lnk"), &parsed_pwa).is_none());

    let non_browser_lnk = build_synthetic_lnk(
      Some(r"C:\Windows\System32\notepad.exe"),
      None,
      Some("https://example.com/readme.txt"),
      None,
      true,
      false,
    );
    let parsed_non_browser = parse_lnk_bytes(&non_browser_lnk).unwrap();
    assert!(analyze_browser_shortcut(Path::new("Notepad.lnk"), &parsed_non_browser).is_none());
  }

  #[test]
  fn detects_wrapper_executable_disguised_as_browser_shortcut() {
    let wrapper_lnk = build_synthetic_lnk(
      Some(r"C:\Windows\System32\mshta.exe"),
      None,
      Some("https://malicious.example/redirect.hta"),
      Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
      true,
      false,
    );
    let parsed = parse_lnk_bytes(&wrapper_lnk).unwrap();
    let finding = analyze_browser_shortcut(Path::new("Google Chrome.lnk"), &parsed).unwrap();
    assert!(finding.reasons.iter().any(|r| r.contains("mshta.exe")));
    assert!(
      finding
        .reasons
        .iter()
        .any(|r| r.contains("malicious.example"))
    );
  }

  #[test]
  fn profile_flag_cannot_mask_trailing_hijack_url_or_switch() {
    // Chromium only takes `--profile-directory=<name>` (`=` form); passing a space-separated
    // URL after `--profile-directory` launches that URL in Chrome and MUST be flagged.
    let chrome_evasion = build_synthetic_lnk(
      Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
      None,
      Some("--profile-directory http://evil.example/hijack"),
      None,
      true,
      false,
    );
    let parsed_chrome = parse_lnk_bytes(&chrome_evasion).unwrap();
    let finding = analyze_browser_shortcut(Path::new("Google Chrome.lnk"), &parsed_chrome).unwrap();
    assert!(
      finding
        .reasons
        .iter()
        .any(|r| r.contains("http://evil.example/hijack"))
    );

    // Firefox `-P` must never swallow a URL or another hijack flag.
    let ff_url_evasion = build_synthetic_lnk(
      Some(r"C:\Program Files\Mozilla Firefox\firefox.exe"),
      None,
      Some("-P https://evil.example/start"),
      None,
      true,
      false,
    );
    let parsed_ff_url = parse_lnk_bytes(&ff_url_evasion).unwrap();
    let ff_finding = analyze_browser_shortcut(Path::new("Firefox.lnk"), &parsed_ff_url).unwrap();
    assert!(
      ff_finding
        .reasons
        .iter()
        .any(|r| r.contains("https://evil.example/start"))
    );

    let ff_flag_evasion = build_synthetic_lnk(
      Some(r"C:\Program Files\Mozilla Firefox\firefox.exe"),
      None,
      Some("-P --proxy-server=127.0.0.1:8888"),
      None,
      true,
      false,
    );
    let parsed_ff_flag = parse_lnk_bytes(&ff_flag_evasion).unwrap();
    let ff_flag_finding =
      analyze_browser_shortcut(Path::new("Firefox.lnk"), &parsed_ff_flag).unwrap();
    assert!(
      ff_flag_finding
        .reasons
        .iter()
        .any(|r| r.contains("--proxy-server"))
    );

    // Legitimate Firefox `-P WorkProfile` remains clean.
    let ff_benign = build_synthetic_lnk(
      Some(r"C:\Program Files\Mozilla Firefox\firefox.exe"),
      None,
      Some(r#"-P "WorkProfile" --private-window"#),
      None,
      true,
      false,
    );
    let parsed_ff_benign = parse_lnk_bytes(&ff_benign).unwrap();
    assert!(analyze_browser_shortcut(Path::new("Firefox Work.lnk"), &parsed_ff_benign).is_none());
  }

  #[test]
  fn rejects_malformed_truncated_oversize_and_symlink_shortcuts_fail_closed() {
    // Truncated header
    assert_eq!(
      parse_lnk_bytes(&[0u8; 10]),
      Err(LnkParseError::TruncatedHeader)
    );

    // Bad header size
    let mut bad_hdr = vec![0u8; 76];
    bad_hdr[0..4].copy_from_slice(&0x50u32.to_le_bytes());
    assert_eq!(
      parse_lnk_bytes(&bad_hdr),
      Err(LnkParseError::InvalidHeaderSize(0x50))
    );

    // Bad CLSID
    let mut bad_clsid = vec![0u8; 76];
    bad_clsid[0..4].copy_from_slice(&SHLLINK_HEADER_SIZE.to_le_bytes());
    assert_eq!(
      parse_lnk_bytes(&bad_clsid),
      Err(LnkParseError::InvalidClsid)
    );

    // Truncated StringData
    let mut truncated_str = vec![0u8; 76];
    truncated_str[0..4].copy_from_slice(&SHLLINK_HEADER_SIZE.to_le_bytes());
    truncated_str[4..20].copy_from_slice(&SHLLINK_CLSID);
    truncated_str[0x14..0x18]
      .copy_from_slice(&(FLAG_HAS_ARGUMENTS | FLAG_IS_UNICODE).to_le_bytes());
    truncated_str.extend_from_slice(&100u16.to_le_bytes()); // claims 100 UTF-16 chars, 0 bytes follow
    assert_eq!(
      parse_lnk_bytes(&truncated_str),
      Err(LnkParseError::TruncatedSection("COMMAND_LINE_ARGUMENTS"))
    );

    // Oversize file on disk
    let dir = tempfile::tempdir().unwrap();
    let big_path = dir.path().join("huge.lnk");
    let big_file = std::fs::File::create(&big_path).unwrap();
    big_file.set_len(MAX_LNK_FILE_BYTES + 16).unwrap();
    assert!(matches!(
      parse_lnk_file(&big_path),
      Err(LnkParseError::OversizedFile { .. })
    ));

    // Symlink rejection on Unix
    #[cfg(unix)]
    {
      let real_lnk = dir.path().join("Chrome.lnk");
      let valid = build_synthetic_lnk(
        Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        None,
        Some("--homepage https://search.myway.com"),
        None,
        true,
        false,
      );
      std::fs::write(&real_lnk, &valid).unwrap();
      let link_path = dir.path().join("ChromeLink.lnk");
      std::os::unix::fs::symlink(&real_lnk, &link_path).unwrap();
      assert_eq!(
        parse_lnk_file(&link_path),
        Err(LnkParseError::SymlinkOrReparsePoint)
      );

      // Directory scan finds the real file and skips the symlink cleanly.
      let found = scan_shortcut_dir(dir.path());
      assert_eq!(found.len(), 1);
      assert!(found[0].shortcut_path.ends_with("Chrome.lnk"));
    }
  }
}
