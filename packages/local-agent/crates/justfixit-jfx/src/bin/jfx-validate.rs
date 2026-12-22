//! Standalone Rust CLI validator for JFX 1.0 fix packages (`jfx-validate`).
//!
//! Validates single `.jfx`/`.json` files or entire directories through the
//! canonical Rust `justfixit-jfx` pipeline: Ed25519 signature verification
//! (fail-closed by default unless `--unsigned` is passed), structural schema
//! validation, execution-plan parsing, platform-specific preflight, and
//! optional dry-run translation.
//!
//! Exit codes:
//!   0 = all packages valid
//!   1 = one or more packages failed validation or signature verification
//!   2 = invalid CLI usage or unreadable input path

#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::collections::HashSet;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use justfixit_jfx::dry_run::dry_run_with_translator;
use justfixit_jfx::interpreter::JfxExecutionPlan;
use justfixit_jfx::platform::PlatformTranslator;
use justfixit_jfx::platform::linux::LinuxTranslator;
use justfixit_jfx::platform::macos::MacosTranslator;
use justfixit_jfx::platform::windows::WindowsTranslator;
use justfixit_jfx::preflight::preflight;
use justfixit_jfx::validator::validate_package;
use justfixit_jfx::{
  load_from_bytes, load_verified, parse_json_no_duplicate_keys, resolve_trusted_key,
};
use serde::Serialize;

/// Maximum byte size accepted for a `--public-key` file (1 KiB).
const MAX_PUBLIC_KEY_FILE_BYTES: usize = 1024;

/// Maximum byte size accepted for a single `.jfx` / `.json` package file (4 MiB).
const MAX_PACKAGE_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum directory recursion depth when walking input directories.
const MAX_DIR_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
  Text,
  Json,
}

#[derive(Debug, PartialEq, Eq)]
struct CliOptions {
  paths: Vec<PathBuf>,
  strict: bool,
  unsigned: bool,
  dry_run: bool,
  format: OutputFormat,
  public_key: Option<String>,
  platform_filter: Option<String>,
}

#[derive(Debug, Serialize)]
struct FileValidationResult {
  path: String,
  package_id: Option<String>,
  version: Option<String>,
  valid: bool,
  signature_verified: bool,
  steps_validated: usize,
  errors: Vec<String>,
  warnings: Vec<String>,
}

#[derive(Debug, Serialize)]
struct ValidationSummary {
  total: usize,
  passed: usize,
  failed: usize,
  strict: bool,
  results: Vec<FileValidationResult>,
}

const USAGE_TEXT: &str = "Usage: jfx-validate <file-or-dir>... [OPTIONS]\n\n\
Options:\n  \
  --strict                  Fail on preflight warnings as well as errors\n  \
  --format <text|json>      Output format (default: text)\n  \
  --public-key <hex|file>   Ed25519 public key hex or path to .hex file\n  \
  --unsigned                Validate unsigned draft packages (skips signature check)\n  \
  --platform <os>           Restrict preflight/dry-run to windows, macos, or linux\n  \
  --dry-run                 Also run platform dry-run translation checks\n  \
  -V, --version             Show version and exit\n  \
  -h, --help                Show this help text\n\n\
Note: When walking directories, catalog index files named `catalog.json` are skipped.";

#[derive(Debug, PartialEq, Eq)]
enum ParsedCli {
  Run(CliOptions),
  Help,
  Version,
}

fn print_usage_stdout() {
  println!("{USAGE_TEXT}");
}

fn print_usage_stderr() {
  eprintln!("{USAGE_TEXT}");
}

fn parse_args() -> Result<ParsedCli, String> {
  let args: Vec<String> = std::env::args().skip(1).collect();
  parse_args_from(&args)
}

fn parse_args_from(raw_args: &[String]) -> Result<ParsedCli, String> {
  let mut args = raw_args.iter();
  let mut paths = Vec::new();
  let mut strict = false;
  let mut unsigned = false;
  let mut dry_run = false;
  let mut format = OutputFormat::Text;
  let mut public_key = None;
  let mut platform_filter = None;

  while let Some(arg) = args.next() {
    match arg.as_str() {
      "-h" | "--help" => {
        return Ok(ParsedCli::Help);
      }
      "-V" | "--version" => {
        return Ok(ParsedCli::Version);
      }
      "--strict" => strict = true,
      "--unsigned" => unsigned = true,
      "--dry-run" => dry_run = true,
      "--format" => {
        let val = args
          .next()
          .ok_or_else(|| "--format requires 'text' or 'json'".to_string())?;
        format = match val.as_str() {
          "text" => OutputFormat::Text,
          "json" => OutputFormat::Json,
          other => {
            return Err(format!(
              "unsupported --format '{other}' (expected text or json)"
            ));
          }
        };
      }
      "--public-key" => {
        let val = args
          .next()
          .ok_or_else(|| "--public-key requires a 64-hex string or file path".to_string())?;
        public_key = Some(val.clone());
      }
      "--platform" => {
        let val = args
          .next()
          .ok_or_else(|| "--platform requires windows, macos, or linux".to_string())?
          .to_ascii_lowercase();
        if !matches!(val.as_str(), "windows" | "macos" | "linux") {
          return Err(format!(
            "unsupported --platform '{val}' (expected windows, macos, or linux)"
          ));
        }
        platform_filter = Some(val);
      }
      other if other.starts_with('-') => {
        return Err(format!("unknown option '{other}'"));
      }
      path => paths.push(PathBuf::from(path)),
    }
  }

  if paths.is_empty() {
    return Err("at least one file or directory path is required".to_string());
  }

  if unsigned && public_key.is_some() {
    return Err("--unsigned and --public-key cannot be combined".to_string());
  }

  Ok(ParsedCli::Run(CliOptions {
    paths,
    strict,
    unsigned,
    dry_run,
    format,
    public_key,
    platform_filter,
  }))
}

fn is_hex_64(s: &str) -> bool {
  s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Read a regular, non-symlink file into memory with a strict `max_bytes` cap.
///
/// Rejects symlinks and non-regular files (such as FIFOs or device nodes) via
/// `symlink_metadata`, opens with `O_NOFOLLOW | O_NONBLOCK` on Unix, re-checks
/// `fstat` (`file.metadata()`) on the opened descriptor, and reads at most
/// `max_bytes + 1` bytes so oversized or growing files fail closed without OOM.
fn read_bounded_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
  let meta =
    fs::symlink_metadata(path).map_err(|e| format!("failed to stat '{}': {e}", path.display()))?;
  if meta.file_type().is_symlink() {
    return Err(format!("refusing to follow symlink '{}'", path.display()));
  }
  if !meta.is_file() {
    return Err(format!(
      "refusing to read non-regular file '{}'",
      path.display()
    ));
  }

  let mut opts = fs::OpenOptions::new();
  opts.read(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt as _;
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
  }
  let file = opts
    .open(path)
    .map_err(|e| format!("failed to open '{}': {e}", path.display()))?;

  let opened_meta = file
    .metadata()
    .map_err(|e| format!("failed to inspect opened file '{}': {e}", path.display()))?;
  if !opened_meta.is_file() {
    return Err(format!(
      "refusing to read non-regular file '{}'",
      path.display()
    ));
  }
  if opened_meta.len() > max_bytes as u64 {
    return Err(format!(
      "file '{}' exceeds maximum allowed size of {max_bytes} bytes",
      path.display()
    ));
  }

  let initial_cap = usize::try_from(opened_meta.len())
    .unwrap_or(max_bytes)
    .min(max_bytes);
  let mut buf = Vec::with_capacity(initial_cap);
  let limit = (max_bytes as u64).saturating_add(1);
  file
    .take(limit)
    .read_to_end(&mut buf)
    .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
  if buf.len() > max_bytes {
    return Err(format!(
      "file '{}' exceeds maximum allowed size of {max_bytes} bytes",
      path.display()
    ));
  }
  Ok(buf)
}

fn resolve_public_key(opt: Option<&str>) -> Result<String, String> {
  if let Some(raw) = opt {
    let trimmed = raw.trim();
    if is_hex_64(trimmed) {
      return Ok(trimmed.to_ascii_lowercase());
    }
    let path = Path::new(trimmed);
    let raw_bytes = read_bounded_file(path, MAX_PUBLIC_KEY_FILE_BYTES).map_err(|e| {
      format!(
        "--public-key '{}' is neither a 64-char hex Ed25519 key nor a readable regular key file: {e}",
        path.display()
      )
    })?;
    let contents = String::from_utf8(raw_bytes).map_err(|e| {
      format!(
        "public key file '{}' is not valid UTF-8: {e}",
        path.display()
      )
    })?;
    let key = contents.trim();
    if !is_hex_64(key) {
      return Err(format!(
        "public key file '{}' does not contain a valid 64-char hex Ed25519 key",
        path.display()
      ));
    }
    return Ok(key.to_ascii_lowercase());
  }
  resolve_trusted_key().ok_or_else(|| {
    "no trusted Ed25519 public key available (configure a production trust anchor or pass --public-key)"
      .to_string()
  })
}

fn collect_files(input: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
  collect_files_inner(input, out, 0)
}

fn collect_files_inner(input: &Path, out: &mut Vec<PathBuf>, depth: usize) -> Result<(), String> {
  if depth > MAX_DIR_DEPTH {
    return Err(format!(
      "directory traversal depth exceeded limit ({MAX_DIR_DEPTH}) at '{}'",
      input.display()
    ));
  }
  let meta = fs::symlink_metadata(input)
    .map_err(|e| format!("path '{}' is not accessible: {e}", input.display()))?;
  if meta.file_type().is_symlink() {
    // Reject symlinks on recursive walks to prevent symlink-cycle stack overflow DoS.
    if depth > 0 {
      return Ok(());
    }
    return Err(format!(
      "refusing to follow symlink input '{}'",
      input.display()
    ));
  }
  if meta.is_file() {
    out.push(input.to_path_buf());
    return Ok(());
  }
  if !meta.is_dir() {
    return Err(format!(
      "path is not a file or directory: {}",
      input.display()
    ));
  }
  let mut entries = Vec::new();
  for entry_res in fs::read_dir(input)
    .map_err(|e| format!("failed to read directory '{}': {e}", input.display()))?
  {
    let entry =
      entry_res.map_err(|e| format!("failed to read entry in '{}': {e}", input.display()))?;
    entries.push(entry.path());
  }
  entries.sort();
  for path in entries {
    let entry_meta = fs::symlink_metadata(&path)
      .map_err(|e| format!("failed to stat '{}': {e}", path.display()))?;
    if entry_meta.file_type().is_symlink() {
      continue;
    }
    if entry_meta.is_dir() {
      collect_files_inner(&path, out, depth + 1)?;
    } else if entry_meta.is_file()
      && let Some(ext) = path.extension().and_then(|e| e.to_str())
      && (ext.eq_ignore_ascii_case("jfx") || ext.eq_ignore_ascii_case("json"))
    {
      // Skip catalog index manifests (`catalog.json`) when walking package trees
      // (e.g., `fixtures/structured/catalog.json` is an index, not a JFX package).
      let is_catalog_index = path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("catalog.json"));
      if !is_catalog_index {
        out.push(path);
      }
    }
  }
  Ok(())
}

fn validate_single_file(
  path: &Path,
  opts: &CliOptions,
  trusted_pub_hex: Option<&str>,
) -> FileValidationResult {
  let display = path.display().to_string();
  let mut errors = Vec::new();
  let mut warnings = Vec::new();

  let bytes = match read_bounded_file(path, MAX_PACKAGE_FILE_BYTES) {
    Ok(b) => b,
    Err(e) => {
      return FileValidationResult {
        path: display,
        package_id: None,
        version: None,
        valid: false,
        signature_verified: false,
        steps_validated: 0,
        errors: vec![format!("read failed: {e}")],
        warnings,
      };
    }
  };

  if let Err(e) = parse_json_no_duplicate_keys(&bytes) {
    return FileValidationResult {
      path: display,
      package_id: None,
      version: None,
      valid: false,
      signature_verified: false,
      steps_validated: 0,
      errors: vec![format!("JSON parse error: {e}")],
      warnings,
    };
  }

  let (loaded, signature_verified) = if opts.unsigned {
    match load_from_bytes(&bytes) {
      Ok(pkg) => (pkg, false),
      Err(e) => {
        return FileValidationResult {
          path: display,
          package_id: None,
          version: None,
          valid: false,
          signature_verified: false,
          steps_validated: 0,
          errors: vec![format!("load_from_bytes: {e}")],
          warnings,
        };
      }
    }
  } else {
    let key = trusted_pub_hex.unwrap_or("");
    match load_verified(&bytes, key) {
      Ok(pkg) => (pkg, true),
      Err(e) => {
        return FileValidationResult {
          path: display,
          package_id: None,
          version: None,
          valid: false,
          signature_verified: false,
          steps_validated: 0,
          errors: vec![format!("signature verification failed: {e}")],
          warnings,
        };
      }
    }
  };

  let package_id = loaded
    .raw
    .get("package_id")
    .and_then(|v| v.as_str())
    .map(ToString::to_string);
  let version = loaded
    .raw
    .get("version")
    .and_then(|v| v.as_str())
    .map(ToString::to_string);

  match validate_package(&loaded.raw) {
    Ok(res) if !res.is_valid => {
      for err in res.errors {
        errors.push(format!("validate_package: {err}"));
      }
    }
    Err(e) => errors.push(format!("validate_package error: {e}")),
    Ok(_) => {}
  }

  let steps_validated = match JfxExecutionPlan::from_raw(&loaded.raw) {
    Ok(plan) => {
      if plan.steps.is_empty() {
        errors.push("execution plan contains 0 steps".to_string());
      }
      plan.steps.len()
    }
    Err(e) => {
      errors.push(format!("execution plan parse error: {e}"));
      0
    }
  };

  let mut seen_platforms = HashSet::new();
  let declared_platforms: Vec<String> = loaded
    .raw
    .pointer("/metadata/platform")
    .and_then(|v| v.as_array())
    .map(|arr| {
      arr
        .iter()
        .filter_map(|p| p.as_str().map(str::to_ascii_lowercase))
        .filter(|p| seen_platforms.insert(p.clone()))
        .collect()
    })
    .unwrap_or_default();

  let platforms_to_check: Vec<String> = if let Some(filter) = &opts.platform_filter {
    vec![filter.clone()]
  } else if declared_platforms.is_empty() {
    errors.push("metadata.platform must declare at least one platform".to_string());
    Vec::new()
  } else {
    declared_platforms
  };

  let win_translator = WindowsTranslator;
  let mac_translator = MacosTranslator;
  let linux_translator = LinuxTranslator;

  for plat in &platforms_to_check {
    let translator: &dyn PlatformTranslator = match plat.as_str() {
      "windows" => &win_translator,
      "macos" => &mac_translator,
      "linux" => &linux_translator,
      other => {
        errors.push(format!("unsupported platform '{other}'"));
        continue;
      }
    };

    let report = preflight(&loaded, translator);
    for err in report.errors {
      errors.push(format!("preflight[{plat}] {}: {}", err.code, err.message));
    }
    for warn in report.warnings {
      warnings.push(format!("preflight[{plat}] {}: {}", warn.code, warn.message));
    }

    if opts.dry_run {
      let dry = dry_run_with_translator(&loaded, translator);
      if !dry.valid || !dry.validation_errors.is_empty() {
        if dry.validation_errors.is_empty() {
          errors.push(format!("dry_run[{plat}]: reported invalid without detail"));
        } else {
          for err in dry.validation_errors {
            errors.push(format!("dry_run[{plat}]: {err}"));
          }
        }
      }
    }
  }

  let valid = errors.is_empty() && (!opts.strict || warnings.is_empty());

  FileValidationResult {
    path: display,
    package_id,
    version,
    valid,
    signature_verified,
    steps_validated,
    errors,
    warnings,
  }
}

fn main() -> ExitCode {
  let opts = match parse_args() {
    Ok(ParsedCli::Run(o)) => o,
    Ok(ParsedCli::Help) => {
      print_usage_stdout();
      return ExitCode::SUCCESS;
    }
    Ok(ParsedCli::Version) => {
      println!("jfx-validate {}", env!("CARGO_PKG_VERSION"));
      return ExitCode::SUCCESS;
    }
    Err(msg) => {
      eprintln!("error: {msg}");
      print_usage_stderr();
      return ExitCode::from(2);
    }
  };

  let trusted_pub = if opts.unsigned {
    None
  } else {
    match resolve_public_key(opts.public_key.as_deref()) {
      Ok(k) => Some(k),
      Err(msg) => {
        eprintln!("error: {msg}");
        return ExitCode::from(2);
      }
    }
  };

  let mut files = Vec::new();
  for input in &opts.paths {
    if let Err(msg) = collect_files(input, &mut files) {
      eprintln!("error: {msg}");
      return ExitCode::from(2);
    }
  }

  if files.is_empty() {
    eprintln!("error: no .jfx or .json files found");
    return ExitCode::from(2);
  }

  let results: Vec<FileValidationResult> = files
    .iter()
    .map(|f| validate_single_file(f, &opts, trusted_pub.as_deref()))
    .collect();

  let passed = results.iter().filter(|r| r.valid).count();
  let failed = results.len() - passed;

  let mut out = std::io::stdout().lock();
  let write_res: std::io::Result<()> = (|| {
    use std::io::Write as _;
    match opts.format {
      OutputFormat::Json => {
        let summary = ValidationSummary {
          total: results.len(),
          passed,
          failed,
          strict: opts.strict,
          results,
        };
        let json = serde_json::to_string_pretty(&summary)
          .map_err(|e| std::io::Error::other(format!("failed to serialize JSON output: {e}")))?;
        writeln!(out, "{json}")?;
      }
      OutputFormat::Text => {
        for r in &results {
          let status = if r.valid { "PASS" } else { "FAIL" };
          let sig = if r.signature_verified {
            "signed"
          } else {
            "unsigned"
          };
          let id = r.package_id.as_deref().unwrap_or("<unknown>");
          writeln!(
            out,
            "[{status}] {id} ({sig}, {} steps) — {}",
            r.steps_validated, r.path
          )?;
          for w in &r.warnings {
            writeln!(out, "  WARN: {w}")?;
          }
          for e in &r.errors {
            writeln!(out, "  ERR:  {e}")?;
          }
        }
        writeln!(
          out,
          "Validated {} package(s): {} passed, {} failed.",
          results.len(),
          passed,
          failed
        )?;
      }
    }
    Ok(())
  })();

  if let Err(err) = write_res
    && err.kind() != std::io::ErrorKind::BrokenPipe
  {
    eprintln!("error: {err}");
    return ExitCode::from(2);
  }

  if failed > 0 {
    ExitCode::from(1)
  } else {
    ExitCode::SUCCESS
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn sv(s: &str) -> String {
    s.to_owned()
  }

  #[test]
  fn parse_args_supports_help_and_version_flags() {
    assert_eq!(
      parse_args_from(&[sv("--help")]).expect("parse --help"),
      ParsedCli::Help
    );
    assert_eq!(
      parse_args_from(&[sv("-h")]).expect("parse -h"),
      ParsedCli::Help
    );
    assert_eq!(
      parse_args_from(&[sv("--version")]).expect("parse --version"),
      ParsedCli::Version
    );
    assert_eq!(
      parse_args_from(&[sv("-V")]).expect("parse -V"),
      ParsedCli::Version
    );
  }

  #[test]
  fn collect_files_skips_catalog_json_in_directory_walks() {
    let dir = tempfile::tempdir().expect("create tempdir");
    let catalog = dir.path().join("catalog.json");
    let pkg = dir.path().join("sample.json");
    let nested_dir = dir.path().join("sub");
    fs::create_dir_all(&nested_dir).expect("create nested dir");
    let nested_catalog = nested_dir.join("CATALOG.JSON");
    let nested_pkg = nested_dir.join("nested.jfx");

    fs::write(&catalog, b"{}").expect("write catalog.json");
    fs::write(&pkg, b"{}").expect("write sample.json");
    fs::write(&nested_catalog, b"{}").expect("write nested CATALOG.JSON");
    fs::write(&nested_pkg, b"{}").expect("write nested.jfx");

    let mut collected = Vec::new();
    collect_files(dir.path(), &mut collected).expect("collect files");
    assert_eq!(collected, vec![pkg, nested_pkg]);
  }
}
