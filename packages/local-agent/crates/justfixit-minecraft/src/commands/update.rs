use crate::cli::Cli;
use crate::output;
use colored::Colorize;
use justfixit_minecraft_core::mod_scanner::ModScanner;
use justfixit_minecraft_native::instance_detector::{InstanceDetector, LauncherType, LoaderType};
use justfixit_minecraft_native::modrinth_api::ModrinthClient;
use justfixit_minecraft_native::{NativeArchiveReader, NativeFileSystem};
use serde::Serialize;
use std::path::Path;
use tracing::warn;

#[derive(Debug, Serialize)]
struct ModUpdate {
  mod_id: String,
  mod_name: String,
  current_version: String,
  latest_version: String,
  download_url: Option<String>,
  #[serde(skip_serializing)]
  filename: Option<String>,
  #[serde(skip_serializing)]
  sha512: Option<String>,
  applied: bool,
}

#[derive(Debug, Serialize)]
struct UpdateReport {
  mods_checked: usize,
  updates_available: usize,
  updates_applied: usize,
  updates: Vec<ModUpdate>,
}

fn loader_to_api_string(loader: &LoaderType) -> &'static str {
  match loader {
    LoaderType::Fabric => "fabric",
    LoaderType::Forge => "forge",
    LoaderType::NeoForge => "neoforge",
    LoaderType::Quilt => "quilt",
    _ => "fabric",
  }
}

pub async fn run(cli: &Cli, path_arg: Option<&str>, apply: bool) -> i32 {
  let instance_path = match resolve_instance_path(path_arg) {
    Some(p) => p,
    None => return 2,
  };

  let p = Path::new(&instance_path);
  if !p.exists() || !p.is_dir() {
    eprintln!("error: path does not exist or is not a directory: {instance_path}");
    return 2;
  }

  let detector = InstanceDetector::new();
  let instance = detector.probe_instance(p, LauncherType::Unknown, "target");
  let (mc_version, loader_type) = match instance {
    Some(ref inst) => (
      inst
        .minecraft_version
        .as_deref()
        .unwrap_or("1.21.5")
        .to_string(),
      inst.loader_type.clone(),
    ),
    None => {
      eprintln!("error: could not detect Minecraft instance at {instance_path}");
      return 2;
    }
  };

  let loader_str = loader_to_api_string(&loader_type);

  let mods_dir = p.join("mods");
  if !mods_dir.is_dir() {
    if !cli.json {
      println!("No mods directory found. Nothing to check.");
    }
    return 0;
  }

  let mods_dir_str = mods_dir.to_string_lossy();
  let scanner = ModScanner::new();
  let mods = match scanner.scan_directory(&mods_dir_str, &NativeFileSystem, &NativeArchiveReader) {
    Ok(m) => m,
    Err(e) => {
      eprintln!("error: failed to scan mods: {e}");
      return 2;
    }
  };

  if mods.is_empty() {
    if !cli.json {
      println!("No mods found. Nothing to check.");
    }
    return 0;
  }

  let client = match ModrinthClient::new() {
    Ok(c) => c,
    Err(e) => {
      eprintln!("error: failed to create Modrinth client: {e}");
      return 2;
    }
  };

  let mut updates: Vec<ModUpdate> = Vec::new();
  let mut checked: usize = 0;

  for mod_info in &mods {
    if mod_info.id.is_empty() {
      continue;
    }

    checked += 1;

    let versions = match client
      .get_versions(&mod_info.id, &mc_version, loader_str)
      .await
    {
      Ok(v) => v,
      Err(e) => {
        warn!(
            mod_id = %mod_info.id,
            error = %e,
            "skipping mod: failed to fetch versions from Modrinth"
        );
        continue;
      }
    };

    let latest = match versions.first() {
      Some(v) => v,
      None => continue,
    };

    if latest.version_number == mod_info.version {
      continue;
    }

    let primary_file = latest
      .files
      .iter()
      .find(|f| f.primary)
      .or(latest.files.first());
    let download_url = primary_file.map(|f| f.url.clone());
    let filename = primary_file.map(|f| f.filename.clone());
    let sha512 = primary_file
      .map(|f| f.hashes.sha512.clone())
      .filter(|h| !h.is_empty());

    updates.push(ModUpdate {
      mod_id: mod_info.id.clone(),
      mod_name: mod_info.name.clone(),
      current_version: mod_info.version.clone(),
      latest_version: latest.version_number.clone(),
      download_url,
      filename,
      sha512,
      applied: false,
    });
  }

  if apply && !updates.is_empty() {
    let backup_dir = mods_dir.join(".backup");
    if let Err(e) = std::fs::create_dir_all(&backup_dir) {
      eprintln!("error: failed to create backup directory: {e}");
      return 2;
    }

    for (idx, update) in updates.iter_mut().enumerate() {
      let url = match update.download_url {
        Some(ref u) => u.clone(),
        None => {
          warn!(
              mod_id = %update.mod_id,
              "skipping apply: no download URL available"
          );
          continue;
        }
      };

      let Some(ref expected_sha512) = update.sha512 else {
        warn!(
          mod_id = %update.mod_id,
          "skipping apply: Modrinth response missing SHA-512 hash"
        );
        continue;
      };

      let filename = update
        .filename
        .as_deref()
        .filter(|n| !n.is_empty())
        .unwrap_or("mod.jar");
      if !justfixit_minecraft_native::modrinth_api::is_safe_mod_filename(filename) {
        warn!(
          mod_id = %update.mod_id,
          filename = %filename,
          "skipping apply: unsafe filename from Modrinth"
        );
        continue;
      }

      let old_jar = mods_dir.join(format!("{}-{}.jar", update.mod_id, update.current_version));
      let old_jar_actual = find_mod_jar(&mods_dir, &update.mod_id);

      if let Some(ref actual) = old_jar_actual {
        let backup_dest = backup_dir.join(
          actual
            .file_name()
            .unwrap_or_else(|| std::ffi::OsStr::new("unknown.jar")),
        );
        let src_is_symlink =
          std::fs::symlink_metadata(actual).is_ok_and(|m| m.file_type().is_symlink());
        let dst_is_symlink =
          std::fs::symlink_metadata(&backup_dest).is_ok_and(|m| m.file_type().is_symlink());
        if src_is_symlink || dst_is_symlink {
          warn!(
            mod_id = %update.mod_id,
            "refusing to copy symlink during backup, skipping update"
          );
          continue;
        }
        if let Err(e) = std::fs::copy(actual, &backup_dest) {
          warn!(
              mod_id = %update.mod_id,
              error = %e,
              "failed to backup old jar, skipping update"
          );
          continue;
        }
      } else {
        let _ = old_jar;
      }

      let dest = mods_dir.join(filename);
      let staging = mods_dir.join(format!(".jfx-update-{}-{idx}.jar.tmp", std::process::id()));

      match client
        .download_file_verified(&url, &staging, Some(expected_sha512))
        .await
      {
        Ok(size) => {
          if let Err(e) = justfixit_minecraft_core::download_verify::full_verify(
            &staging.display().to_string(),
            expected_sha512,
            50 * 1024 * 1024,
            &NativeFileSystem,
            &NativeArchiveReader,
          ) {
            let _ = std::fs::remove_file(&staging);
            warn!(
              mod_id = %update.mod_id,
              error = %e,
              "downloaded update failed JAR/SHA-512 verification; discarding"
            );
            continue;
          }
          if let Err(e) = std::fs::rename(&staging, &dest) {
            let _ = std::fs::remove_file(&staging);
            warn!(
              mod_id = %update.mod_id,
              error = %e,
              "failed to install verified update jar"
            );
            continue;
          }
          if let Some(ref actual) = old_jar_actual
            && *actual != dest
          {
            let _ = std::fs::remove_file(actual);
          }
          update.applied = true;
          if !cli.json {
            println!(
              "  {} {} {} -> {} ({} bytes)",
              "Downloaded:".green(),
              update.mod_name,
              update.current_version.dimmed(),
              update.latest_version.bold(),
              size,
            );
          }
        }
        Err(e) => {
          let _ = std::fs::remove_file(&staging);
          warn!(
              mod_id = %update.mod_id,
              error = %e,
              "failed to download verified update"
          );
        }
      }
    }
  }

  let applied_count = updates.iter().filter(|u| u.applied).count();

  let report = UpdateReport {
    mods_checked: checked,
    updates_available: updates.len(),
    updates_applied: applied_count,
    updates,
  };

  if cli.json {
    match serde_json::to_string_pretty(&report) {
      Ok(json) => println!("{json}"),
      Err(e) => {
        eprintln!("error: failed to serialize report: {e}");
        return 2;
      }
    }
  } else {
    output::print_header("Update Check Results");
    if report.updates.is_empty() {
      println!("  All mods are up to date.");
    } else {
      for u in &report.updates {
        let status = if u.applied {
          "applied".green().to_string()
        } else {
          "available".yellow().to_string()
        };
        println!(
          "  {} {} {} -> {} [{}]",
          u.mod_name.bold(),
          u.current_version.dimmed(),
          "->".dimmed(),
          u.latest_version.bold(),
          status,
        );
      }
    }
    println!();
    println!(
      "  {} mods checked, {} updates available, {} applied",
      report.mods_checked, report.updates_available, report.updates_applied,
    );
  }

  if report.updates_available > 0 && report.updates_applied == 0 {
    1
  } else {
    0
  }
}

fn find_mod_jar(mods_dir: &Path, mod_id: &str) -> Option<std::path::PathBuf> {
  let entries = std::fs::read_dir(mods_dir).ok()?;
  for entry in entries.flatten() {
    let path = entry.path();
    if path.extension().and_then(|e| e.to_str()) == Some("jar") {
      let name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
      if name.starts_with(mod_id) || name.contains(mod_id) {
        return Some(path);
      }
    }
  }
  None
}

fn resolve_instance_path(path_arg: Option<&str>) -> Option<String> {
  if let Some(p) = path_arg {
    return Some(p.to_string());
  }

  if let Some(dir) = InstanceDetector::official_minecraft_dir()
    && dir.is_dir()
  {
    return Some(dir.display().to_string());
  }

  eprintln!("error: no Minecraft instance found. Use --path to specify one.");
  None
}
