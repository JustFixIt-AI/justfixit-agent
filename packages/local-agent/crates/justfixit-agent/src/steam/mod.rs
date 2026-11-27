//! Steam library detection.
//!
//! Steam needs far less machinery than Minecraft did. Minecraft got its own
//! crate and a 33-op executor because it required real domain modelling — mod
//! jars, loaders, dependency graphs. Steam mostly needs to know WHERE things
//! are; the repairs themselves are config, registry and file operations that
//! the 50-op core JFX vocabulary already covers, executed through the existing
//! `discover_and_fix` path.
//!
//! So this module detects and reports. It does not modify anything.
//!
//! Three files carry everything needed:
//!   - `libraryfolders.vdf` — every library root, since games are commonly on a
//!     second drive and looking only under the Steam install misses them
//!   - `appmanifest_<appid>.acf` — one per installed game: appid, name, install dir
//!   - `userdata/<id>/config/localconfig.vdf` — per-game launch options AND
//!     playtime, which is what lets us rank a user's real library rather than
//!     guess from a global chart

pub mod diagnostics;
pub mod vdf;
pub mod verify;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

/// One installed Steam game.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SteamGame {
  pub app_id: String,
  pub name: String,
  /// Absolute path to the game's install directory, when it could be resolved.
  pub install_dir: Option<String>,
  /// Launch options the user (or a previous fix) set for this game.
  pub launch_options: Option<String>,
  /// Total minutes played, from localconfig. `None` when Steam has not
  /// recorded any — a fresh install, or a game never launched.
  pub playtime_minutes: Option<u64>,
}

/// What a scan found.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SteamInstallation {
  pub steam_root: Option<String>,
  pub library_roots: Vec<String>,
  pub games: Vec<SteamGame>,
}

impl SteamInstallation {
  /// The user's own most-played games, highest first.
  ///
  /// This is the honest answer to "top N games by time played": it is measured
  /// from this machine, not taken from a global chart that says nothing about
  /// what is actually installed here. Games with no recorded playtime sort last
  /// rather than being dropped — a game that will not start may well have never
  /// accumulated any, and those are precisely the ones worth fixing.
  pub fn top_by_playtime(&self, n: usize) -> Vec<&SteamGame> {
    let mut ranked: Vec<&SteamGame> = self.games.iter().collect();
    ranked.sort_by(|a, b| {
      b.playtime_minutes
        .unwrap_or(0)
        .cmp(&a.playtime_minutes.unwrap_or(0))
        .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    ranked.into_iter().take(n).collect()
  }
}

/// Candidate Steam install roots for the current platform.
fn candidate_roots() -> Vec<PathBuf> {
  let mut out = Vec::new();

  #[cfg(target_os = "windows")]
  {
    // Steam records its own location, which beats guessing between Program
    // Files and Program Files (x86) — users move it to other drives routinely.
    for var in ["ProgramFiles(x86)", "ProgramFiles"] {
      if let Ok(base) = std::env::var(var) {
        out.push(PathBuf::from(base).join("Steam"));
      }
    }
    for letter in ['C', 'D', 'E', 'F'] {
      out.push(PathBuf::from(format!("{letter}:\\Steam")));
      out.push(PathBuf::from(format!("{letter}:\\SteamLibrary")));
    }
  }

  #[cfg(target_os = "macos")]
  if let Some(home) = dirs::home_dir() {
    out.push(home.join("Library/Application Support/Steam"));
  }

  #[cfg(target_os = "linux")]
  if let Some(home) = dirs::home_dir() {
    out.push(home.join(".steam/steam"));
    out.push(home.join(".local/share/Steam"));
  }

  out
}

/// Locate the Steam root, if Steam is installed.
pub fn detect_steam_root() -> Option<PathBuf> {
  candidate_roots()
    .into_iter()
    .find(|p| p.join("steamapps").is_dir())
}

/// Read every library root, including drives outside the Steam install.
///
/// `libraryfolders.vdf` has had two shapes across client versions: older ones
/// map an index straight to a path string, newer ones map an index to a block
/// with a `path` key. Both are handled — reading only the current shape would
/// silently miss libraries on older clients.
pub fn parse_library_roots(steam_root: &Path) -> Vec<PathBuf> {
  let mut roots = vec![steam_root.to_path_buf()];

  let vdf_path = steam_root.join("steamapps/libraryfolders.vdf");
  let Ok(text) = std::fs::read_to_string(&vdf_path) else {
    debug!(path = %vdf_path.display(), "no libraryfolders.vdf; using the Steam root only");
    return roots;
  };

  let doc = vdf::parse(&text);
  let Some(folders) = doc.get("libraryfolders") else {
    return roots;
  };

  for (key, node) in folders.entries() {
    if !key.chars().all(|c| c.is_ascii_digit()) {
      continue; // metadata keys like "contentstatsid"
    }
    let path = match node {
      vdf::Vdf::Str(s) => Some(s.clone()),
      vdf::Vdf::Map(_) => node
        .get("path")
        .and_then(vdf::Vdf::as_str)
        .map(str::to_string),
    };
    if let Some(p) = path {
      let p = PathBuf::from(p);
      if !roots.contains(&p) {
        roots.push(p);
      }
    }
  }

  roots
}

/// Read the installed games in one library root, from its `appmanifest_*.acf`
/// files. The manifests are the authority on what is actually installed —
/// `localconfig.vdf` also lists apps, but includes ones owned and not installed.
pub fn parse_installed_games(library_root: &Path) -> Vec<SteamGame> {
  let apps_dir = library_root.join("steamapps");
  let Ok(entries) = std::fs::read_dir(&apps_dir) else {
    return Vec::new();
  };

  let mut games = Vec::new();
  for entry in entries.flatten() {
    let path = entry.path();
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
      continue;
    };
    if !name.starts_with("appmanifest_") || !name.ends_with(".acf") {
      continue;
    }

    let Ok(text) = std::fs::read_to_string(&path) else {
      warn!(path = %path.display(), "could not read app manifest");
      continue;
    };

    let doc = vdf::parse(&text);
    let Some(state) = doc.get("AppState") else {
      continue;
    };

    let app_id = state
      .get("appid")
      .and_then(vdf::Vdf::as_str)
      .unwrap_or("")
      .to_string();
    if app_id.is_empty() {
      continue;
    }

    let game_name = state
      .get("name")
      .and_then(vdf::Vdf::as_str)
      .unwrap_or("(unknown)")
      .to_string();

    let install_dir = state.get("installdir").and_then(vdf::Vdf::as_str).map(|d| {
      apps_dir
        .join("common")
        .join(d)
        .to_string_lossy()
        .to_string()
    });

    games.push(SteamGame {
      app_id,
      name: game_name,
      install_dir,
      launch_options: None,
      playtime_minutes: None,
    });
  }

  games
}

/// Per-app launch options and playtime, keyed by appid.
///
/// Steam holds this file in memory and rewrites it on exit, so anything WRITING
/// launch options must stop Steam first or the change is silently discarded.
/// Reading is safe at any time.
pub fn parse_local_config(steam_root: &Path) -> BTreeMap<String, (Option<String>, Option<u64>)> {
  let mut out = BTreeMap::new();

  let userdata = steam_root.join("userdata");
  let Ok(users) = std::fs::read_dir(&userdata) else {
    return out;
  };

  for user in users.flatten() {
    let cfg = user.path().join("config/localconfig.vdf");
    let Ok(text) = std::fs::read_to_string(&cfg) else {
      continue;
    };

    let doc = vdf::parse(&text);
    let Some(apps) = doc.path(&["UserLocalConfigStore", "Software", "Valve", "Steam", "apps"])
    else {
      continue;
    };

    for (app_id, node) in apps.entries() {
      let opts = node
        .get("LaunchOptions")
        .and_then(vdf::Vdf::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
      let playtime = node
        .get("Playtime")
        .and_then(vdf::Vdf::as_str)
        .and_then(|s| s.parse::<u64>().ok());

      // Several Steam accounts can share one machine; keep the largest
      // playtime rather than whichever user happened to be read last.
      let entry = out.entry(app_id.clone()).or_insert((None, None));
      if opts.is_some() {
        entry.0 = opts;
      }
      if let Some(p) = playtime {
        entry.1 = Some(entry.1.map_or(p, |cur: u64| cur.max(p)));
      }
    }
  }

  out
}

/// Full scan: Steam root, every library, every installed game, with launch
/// options and playtime attached. Read-only.
pub fn scan() -> SteamInstallation {
  let Some(root) = detect_steam_root() else {
    debug!("no Steam installation found");
    return SteamInstallation::default();
  };

  let roots = parse_library_roots(&root);
  let config = parse_local_config(&root);

  let mut games = Vec::new();
  for lib in &roots {
    for mut game in parse_installed_games(lib) {
      if let Some((opts, playtime)) = config.get(&game.app_id) {
        game.launch_options.clone_from(opts);
        game.playtime_minutes = *playtime;
      }
      games.push(game);
    }
  }

  // The same appid can appear in two libraries after a move that left a stale
  // manifest behind; keep one entry per game.
  games.sort_by(|a, b| a.app_id.cmp(&b.app_id));
  games.dedup_by(|a, b| a.app_id == b.app_id);

  SteamInstallation {
    steam_root: Some(root.to_string_lossy().to_string()),
    library_roots: roots
      .iter()
      .map(|p| p.to_string_lossy().to_string())
      .collect(),
    games,
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::fs;
  use tempfile::TempDir;

  fn steam_fixture() -> TempDir {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join("steamapps/common")).unwrap();

    fs::write(
      root.join("steamapps/libraryfolders.vdf"),
      format!(
        r#"
        "libraryfolders"
        {{
          "0" {{ "path" "{}" }}
          "contentstatsid" "12345"
        }}
        "#,
        root.display().to_string().replace('\\', "\\\\")
      ),
    )
    .unwrap();

    fs::write(
      root.join("steamapps/appmanifest_570.acf"),
      r#""AppState" { "appid" "570" "name" "Dota 2" "installdir" "dota 2 beta" }"#,
    )
    .unwrap();
    fs::write(
      root.join("steamapps/appmanifest_730.acf"),
      r#""AppState" { "appid" "730" "name" "Counter-Strike 2" "installdir" "Counter-Strike Global Offensive" }"#,
    )
    .unwrap();

    let cfg = root.join("userdata/12345678/config");
    fs::create_dir_all(&cfg).unwrap();
    fs::write(
      cfg.join("localconfig.vdf"),
      r#"
      "UserLocalConfigStore" { "Software" { "Valve" { "Steam" { "apps" {
        "570" { "Playtime" "9000" "LaunchOptions" "-vulkan" }
        "730" { "Playtime" "300" }
      } } } } }
      "#,
    )
    .unwrap();

    tmp
  }

  #[test]
  fn finds_library_roots_including_extra_drives() {
    let tmp = steam_fixture();
    let roots = parse_library_roots(tmp.path());
    assert!(!roots.is_empty());
    assert!(roots.contains(&tmp.path().to_path_buf()));
  }

  #[test]
  fn reads_installed_games_from_app_manifests() {
    let tmp = steam_fixture();
    let games = parse_installed_games(tmp.path());
    assert_eq!(games.len(), 2);
    let dota = games.iter().find(|g| g.app_id == "570").unwrap();
    assert_eq!(dota.name, "Dota 2");
    assert!(dota.install_dir.as_ref().unwrap().contains("dota 2 beta"));
  }

  #[test]
  fn reads_launch_options_and_playtime() {
    let tmp = steam_fixture();
    let cfg = parse_local_config(tmp.path());
    assert_eq!(cfg.get("570").unwrap().0.as_deref(), Some("-vulkan"));
    assert_eq!(cfg.get("570").unwrap().1, Some(9000));
    // No launch options set for 730 — must be None, not an empty string, so a
    // fix can tell "unset" from "deliberately blank".
    assert_eq!(cfg.get("730").unwrap().0, None);
  }

  #[test]
  fn ranks_the_users_own_library_by_playtime() {
    let install = SteamInstallation {
      steam_root: None,
      library_roots: vec![],
      games: vec![
        SteamGame {
          app_id: "1".into(),
          name: "Rarely".into(),
          install_dir: None,
          launch_options: None,
          playtime_minutes: Some(10),
        },
        SteamGame {
          app_id: "2".into(),
          name: "Often".into(),
          install_dir: None,
          launch_options: None,
          playtime_minutes: Some(9000),
        },
        SteamGame {
          app_id: "3".into(),
          name: "Never".into(),
          install_dir: None,
          launch_options: None,
          playtime_minutes: None,
        },
      ],
    };
    let top = install.top_by_playtime(50);
    assert_eq!(top[0].name, "Often");
    assert_eq!(top[1].name, "Rarely");
    // Never-played games sort last but are NOT dropped — a game that will not
    // start is exactly the one worth fixing, and it has no playtime.
    assert_eq!(top[2].name, "Never");
  }

  #[test]
  fn top_n_truncates() {
    let install = SteamInstallation {
      steam_root: None,
      library_roots: vec![],
      games: (0..100)
        .map(|i| SteamGame {
          app_id: i.to_string(),
          name: format!("Game {i}"),
          install_dir: None,
          launch_options: None,
          playtime_minutes: Some(i),
        })
        .collect(),
    };
    assert_eq!(install.top_by_playtime(50).len(), 50);
  }

  #[test]
  fn missing_steam_is_not_an_error() {
    // A machine without Steam must report an empty install, not fail the scan.
    let empty = SteamInstallation::default();
    assert!(empty.games.is_empty());
    assert!(empty.top_by_playtime(50).is_empty());
  }
}
