//! Syntax validation for Minecraft mod configuration files (`.json`, `.toml`).
//!
//! Scans `<instance>/config/` using the [`FileSystem`] trait (WASM-compatible)
//! to detect truncated or malformed JSON/TOML files directly without waiting
//! for a crash report.

use crate::FileSystem;

const MAX_CONFIG_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_CONFIG_FILES_SCANNED: usize = 512;
const MAX_CONFIG_DIR_DEPTH: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigFormat {
  Json,
  Toml,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorruptConfigFile {
  pub path: String,
  pub relative_path: String,
  pub format: ConfigFormat,
  pub error: String,
}

/// Validate `.json` and `.toml` files under `<instance_path>/config/`.
///
/// Symlinks, files larger than 4 MiB, and non-JSON/TOML files (such as
/// `.corrupt-backup` or `.properties`) are skipped.
pub fn validate_config_directory(
  instance_path: &str,
  fs: &dyn FileSystem,
) -> Vec<CorruptConfigFile> {
  let clean_root = instance_path.trim_end_matches(['/', '\\']);
  let config_dir = format!("{clean_root}/config");
  if fs.is_symlink(&config_dir) || !fs.is_directory(&config_dir) {
    return Vec::new();
  }

  let mut corrupt = Vec::new();
  let mut scanned = 0usize;
  let mut stack: Vec<(String, String, usize)> = vec![(config_dir, "config".to_string(), 0)];

  while let Some((dir_path, rel_prefix, depth)) = stack.pop() {
    let Ok(mut entries) = fs.list_directory(&dir_path) else {
      continue;
    };
    entries.sort_by(|a, b| a.name.cmp(&b.name));

    for entry in entries {
      if fs.is_symlink(&entry.path) {
        continue;
      }
      let rel_path = format!("{rel_prefix}/{}", entry.name);
      if entry.is_dir {
        if depth < MAX_CONFIG_DIR_DEPTH {
          stack.push((entry.path, rel_path, depth + 1));
        }
        continue;
      }
      if !entry.is_file {
        continue;
      }

      let lower = entry.name.to_ascii_lowercase();
      let format = if lower.ends_with(".json") {
        ConfigFormat::Json
      } else if lower.ends_with(".toml") {
        ConfigFormat::Toml
      } else {
        continue;
      };

      scanned += 1;
      if scanned > MAX_CONFIG_FILES_SCANNED {
        break;
      }

      if fs
        .file_size(&entry.path)
        .is_some_and(|sz| sz > MAX_CONFIG_FILE_BYTES)
      {
        continue;
      }

      let Some(text) = fs.read_file_text(&entry.path) else {
        corrupt.push(CorruptConfigFile {
          path: entry.path,
          relative_path: rel_path,
          format,
          error: "file is unreadable or not valid UTF-8".to_string(),
        });
        continue;
      };

      let parse_err = match format {
        ConfigFormat::Json => serde_json::from_str::<serde_json::Value>(&text)
          .err()
          .map(|e| e.to_string()),
        ConfigFormat::Toml => toml::from_str::<toml::Value>(&text)
          .err()
          .map(|e| e.to_string()),
      };

      if let Some(error) = parse_err {
        corrupt.push(CorruptConfigFile {
          path: entry.path,
          relative_path: rel_path,
          format,
          error,
        });
      }
    }
  }

  corrupt.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
  corrupt
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::test_support::NativeFs;
  use tempfile::TempDir;

  #[test]
  fn detects_truncated_json_and_toml_while_accepting_valid_and_backups() {
    let tmp = TempDir::new().expect("temp dir");
    let config_dir = tmp.path().join("config");
    std::fs::create_dir_all(config_dir.join("nested")).expect("create config dir");

    std::fs::write(
      config_dir.join("sodium-options.json"),
      "{\n  \"quality\": {\n    \"leaves_quality\": ",
    )
    .expect("write bad json");
    std::fs::write(
      config_dir.join("sodium-options.json.corrupt-backup"),
      "{truncated",
    )
    .expect("write backup");
    std::fs::write(config_dir.join("cloth-config.toml"), "enabled = true\n").expect("write toml");
    std::fs::write(config_dir.join("nested/broken.toml"), "title = \"unclosed")
      .expect("write bad toml");
    std::fs::write(config_dir.join("valid.json"), "{\"ok\": true}").expect("write valid json");

    let fs = NativeFs;
    let results = validate_config_directory(&tmp.path().display().to_string(), &fs);
    assert_eq!(results.len(), 2);
    assert_eq!(results[0].relative_path, "config/nested/broken.toml");
    assert_eq!(results[0].format, ConfigFormat::Toml);
    assert_eq!(results[1].relative_path, "config/sodium-options.json");
    assert_eq!(results[1].format, ConfigFormat::Json);
  }
}
