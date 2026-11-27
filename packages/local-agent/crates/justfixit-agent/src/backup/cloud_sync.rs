//! Cloud sync folder backup backend.
//!
//! Discovers OneDrive, iCloud Drive, and Google Drive sync folders on the
//! local machine and uses them as backup destinations.  Files are written to
//! `{sync_folder}/justfixit-backups/` so they never pollute the user's own
//! data.  The sync client (OneDrive, iCloud, Google Drive) handles actual
//! cloud upload transparently.

use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{debug, info, warn};

use super::upload::{BackupDestination, RemoteFileInfo, StorageUsage, UploadError};

const SUBFOLDER: &str = "justfixit-backups";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CloudSyncProvider {
  OneDrive,
  ICloudDrive,
  GoogleDrive,
}

impl fmt::Display for CloudSyncProvider {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::OneDrive => write!(f, "OneDrive"),
      Self::ICloudDrive => write!(f, "iCloud Drive"),
      Self::GoogleDrive => write!(f, "Google Drive"),
    }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudSyncTarget {
  pub provider: CloudSyncProvider,
  pub sync_folder: PathBuf,
  pub is_running: bool,
}

// ---------------------------------------------------------------------------
// Detection — pure path-building helpers (always testable, no cfg gates)
// ---------------------------------------------------------------------------

/// Build candidate paths for OneDrive on macOS.
pub fn onedrive_macos_candidates(home: &Path) -> Vec<PathBuf> {
  let mut candidates = Vec::new();
  let cloud_storage = home.join("Library/CloudStorage");

  // Personal account
  candidates.push(cloud_storage.join("OneDrive-Personal"));

  // Business accounts: ~/Library/CloudStorage/OneDrive-*/
  if let Ok(entries) = std::fs::read_dir(&cloud_storage) {
    for entry in entries.flatten() {
      let name = entry.file_name();
      let name_str = name.to_string_lossy();
      if name_str.starts_with("OneDrive-") && name_str != "OneDrive-Personal" {
        candidates.push(entry.path());
      }
    }
  }

  candidates
}

/// Build candidate paths for OneDrive on Windows.
pub fn onedrive_windows_candidates(home: &Path) -> Vec<PathBuf> {
  let mut candidates = Vec::new();

  // Check env vars first
  for var in &["ONEDRIVE", "OneDriveConsumer", "OneDrive"] {
    if let Ok(val) = std::env::var(var) {
      if !val.is_empty() {
        candidates.push(PathBuf::from(val));
      }
    }
  }

  // Fallback
  candidates.push(home.join("OneDrive"));
  candidates
}

/// Build candidate path for iCloud Drive on macOS.
pub fn icloud_macos_candidate(home: &Path) -> PathBuf {
  home.join("Library/Mobile Documents/com~apple~CloudDocs")
}

/// Build candidate paths for Google Drive on macOS.
pub fn google_drive_macos_candidates(home: &Path) -> Vec<PathBuf> {
  let mut candidates = Vec::new();

  // Virtual mount (older)
  candidates.push(PathBuf::from("/Volumes/GoogleDrive/My Drive"));

  // Newer macOS integration: ~/Library/CloudStorage/GoogleDrive-*/
  let cloud_storage = home.join("Library/CloudStorage");
  if let Ok(entries) = std::fs::read_dir(&cloud_storage) {
    for entry in entries.flatten() {
      let name = entry.file_name();
      if name.to_string_lossy().starts_with("GoogleDrive-") {
        candidates.push(entry.path());
      }
    }
  }

  candidates
}

/// Build candidate paths for Google Drive on Windows.
pub fn google_drive_windows_candidates() -> Vec<PathBuf> {
  let mut candidates = Vec::new();

  // Virtual drive
  candidates.push(PathBuf::from("G:\\My Drive"));

  // DriveFS settings dir (presence = installed)
  if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
    candidates.push(PathBuf::from(local_app_data).join("Google/DriveFS"));
  }

  candidates
}

// ---------------------------------------------------------------------------
// Process detection
// ---------------------------------------------------------------------------

/// Check whether a process with the given name substring is running.
/// Only the actual sysinfo call is behind a cfg gate.
#[cfg(not(test))]
fn is_process_running(name_substr: &str) -> bool {
  use sysinfo::System;
  let mut sys = System::new();
  sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
  sys.processes().values().any(|p| {
    p.name()
      .to_string_lossy()
      .to_lowercase()
      .contains(&name_substr.to_lowercase())
  })
}

#[cfg(test)]
fn is_process_running(_name_substr: &str) -> bool {
  false
}

/// Check if the OneDrive sync daemon is running.
pub fn is_onedrive_running() -> bool {
  if cfg!(target_os = "windows") || cfg!(target_os = "macos") {
    is_process_running("OneDrive")
  } else {
    false
  }
}

/// Check if the iCloud Drive sync daemon is running (macOS "bird" process).
pub fn is_icloud_running() -> bool {
  if cfg!(target_os = "macos") {
    is_process_running("bird")
  } else {
    false
  }
}

/// Check if the Google Drive sync daemon is running.
pub fn is_google_drive_running() -> bool {
  if cfg!(target_os = "windows") {
    is_process_running("GoogleDriveFS")
  } else if cfg!(target_os = "macos") {
    is_process_running("Google Drive")
  } else {
    false
  }
}

// ---------------------------------------------------------------------------
// Detection entry point
// ---------------------------------------------------------------------------

/// Discover all available cloud sync folders on this machine.
pub fn detect_cloud_sync_targets() -> Vec<CloudSyncTarget> {
  let home = match dirs::home_dir() {
    Some(h) => h,
    None => {
      warn!("cannot determine home directory, skipping cloud sync detection");
      return Vec::new();
    }
  };

  let mut targets = Vec::new();

  // OneDrive
  let onedrive_candidates = if cfg!(target_os = "windows") {
    onedrive_windows_candidates(&home)
  } else {
    onedrive_macos_candidates(&home)
  };
  let onedrive_running = is_onedrive_running();
  for path in onedrive_candidates {
    if path.is_dir() {
      info!(path = %path.display(), running = onedrive_running, "found OneDrive sync folder");
      targets.push(CloudSyncTarget {
        provider: CloudSyncProvider::OneDrive,
        sync_folder: path,
        is_running: onedrive_running,
      });
    }
  }

  // iCloud Drive (macOS only in practice, but the path builder is cross-platform)
  if cfg!(target_os = "macos") {
    let icloud_path = icloud_macos_candidate(&home);
    if icloud_path.is_dir() {
      let running = is_icloud_running();
      info!(path = %icloud_path.display(), running, "found iCloud Drive sync folder");
      targets.push(CloudSyncTarget {
        provider: CloudSyncProvider::ICloudDrive,
        sync_folder: icloud_path,
        is_running: running,
      });
    }
  }

  // Google Drive
  let gdrive_candidates = if cfg!(target_os = "windows") {
    google_drive_windows_candidates()
  } else {
    google_drive_macos_candidates(&home)
  };
  let gdrive_running = is_google_drive_running();
  for path in gdrive_candidates {
    if path.is_dir() {
      info!(path = %path.display(), running = gdrive_running, "found Google Drive sync folder");
      targets.push(CloudSyncTarget {
        provider: CloudSyncProvider::GoogleDrive,
        sync_folder: path,
        is_running: gdrive_running,
      });
    }
  }

  debug!(count = targets.len(), "cloud sync detection complete");
  targets
}

/// Pick the best cloud sync target from a list of detected targets.
///
/// Priority: running > not-running, then platform preference (iCloud on
/// macOS, OneDrive on Windows), then first-found.
pub fn pick_best_cloud_target(targets: &[CloudSyncTarget]) -> Option<&CloudSyncTarget> {
  if targets.is_empty() {
    return None;
  }

  let score = |t: &CloudSyncTarget| -> u8 {
    let mut s: u8 = 0;

    // Prefer running sync processes
    if t.is_running {
      s += 10;
    }

    // Platform preference
    let is_platform_preferred = (cfg!(target_os = "macos")
      && t.provider == CloudSyncProvider::ICloudDrive)
      || (cfg!(target_os = "windows") && t.provider == CloudSyncProvider::OneDrive);
    if is_platform_preferred {
      s += 5;
    }

    // Slight preference order: iCloud > OneDrive > Google Drive
    match t.provider {
      CloudSyncProvider::ICloudDrive => s += 2,
      CloudSyncProvider::OneDrive => s += 1,
      CloudSyncProvider::GoogleDrive => {}
    }

    s
  };

  targets.iter().max_by_key(|t| score(t))
}

// ---------------------------------------------------------------------------
// CloudSyncBackend
// ---------------------------------------------------------------------------

pub struct CloudSyncBackend {
  target: CloudSyncTarget,
  subfolder: String,
}

impl CloudSyncBackend {
  pub fn new(target: CloudSyncTarget) -> Self {
    Self {
      target,
      subfolder: SUBFOLDER.to_string(),
    }
  }

  pub fn with_subfolder(target: CloudSyncTarget, subfolder: &str) -> Self {
    Self {
      target,
      subfolder: subfolder.to_string(),
    }
  }

  pub fn provider(&self) -> CloudSyncProvider {
    self.target.provider
  }

  pub fn sync_folder(&self) -> &Path {
    &self.target.sync_folder
  }

  pub fn base_dir(&self) -> PathBuf {
    self.target.sync_folder.join(&self.subfolder)
  }

  fn file_path(&self, key: &str) -> PathBuf {
    self.base_dir().join(key)
  }

  fn meta_path(&self, key: &str) -> PathBuf {
    self.base_dir().join(format!("{key}.meta.json"))
  }

  fn compute_hash(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    format!("{:x}", hasher.finalize())
  }
}

impl BackupDestination for CloudSyncBackend {
  async fn upload_file(
    &self,
    key: &str,
    data: &[u8],
    content_hash: &str,
  ) -> Result<RemoteFileInfo, UploadError> {
    let path = self.file_path(key);
    if let Some(parent) = path.parent() {
      std::fs::create_dir_all(parent)?;
    }

    std::fs::write(&path, data)?;

    let now = chrono::Utc::now().to_rfc3339();
    let info = RemoteFileInfo {
      key: key.to_string(),
      size_bytes: data.len() as u64,
      content_hash: content_hash.to_string(),
      uploaded_at: now,
    };

    let meta_json =
      serde_json::to_string(&info).map_err(|e| UploadError::UploadFailed(e.to_string()))?;
    std::fs::write(self.meta_path(key), meta_json)?;

    debug!(
        key = %key,
        size = data.len(),
        provider = %self.target.provider,
        "stored to cloud sync folder"
    );
    Ok(info)
  }

  async fn list_files(&self, prefix: Option<&str>) -> Result<Vec<RemoteFileInfo>, UploadError> {
    let base = self.base_dir();
    let mut results = Vec::new();

    if !base.exists() {
      return Ok(results);
    }

    collect_files(&base, &base, prefix, &mut results)?;
    results.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(results)
  }

  async fn delete_file(&self, key: &str) -> Result<(), UploadError> {
    let path = self.file_path(key);
    if path.exists() {
      std::fs::remove_file(&path)?;
    }

    let meta = self.meta_path(key);
    if meta.exists() {
      std::fs::remove_file(&meta)?;
    }

    debug!(
        key = %key,
        provider = %self.target.provider,
        "deleted from cloud sync folder"
    );
    Ok(())
  }

  async fn get_usage(&self) -> Result<StorageUsage, UploadError> {
    let files = self.list_files(None).await?;
    let used_bytes = files.iter().map(|f| f.size_bytes).sum();
    let file_count = files.len() as u64;

    Ok(StorageUsage {
      used_bytes,
      quota_bytes: None,
      file_count,
    })
  }

  async fn file_exists(&self, content_hash: &str) -> Result<bool, UploadError> {
    let files = self.list_files(None).await?;
    Ok(files.iter().any(|f| f.content_hash == content_hash))
  }
}

// ---------------------------------------------------------------------------
// File collection helper (same pattern as LocalBackend in upload.rs)
// ---------------------------------------------------------------------------

fn collect_files(
  base: &Path,
  dir: &Path,
  prefix: Option<&str>,
  results: &mut Vec<RemoteFileInfo>,
) -> Result<(), UploadError> {
  let entries = match std::fs::read_dir(dir) {
    Ok(e) => e,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
    Err(e) => return Err(UploadError::Io(e)),
  };

  for entry in entries {
    let entry = entry?;
    let ft = entry.file_type()?;

    if ft.is_dir() {
      collect_files(base, &entry.path(), prefix, results)?;
    } else if ft.is_file() {
      let path = entry.path();

      // Skip .meta.json sidecar files
      if path
        .file_name()
        .map(|n| n.to_string_lossy().ends_with(".meta.json"))
        .unwrap_or(false)
      {
        continue;
      }

      let rel = path
        .strip_prefix(base)
        .map_err(|e| UploadError::UploadFailed(e.to_string()))?;
      // Keys are canonical forward-slash (as uploaded), so prefix matching and
      // cloud paths are consistent on Windows (where rel uses '\'). Unix keeps
      // names verbatim: `\` is a legal filename character there, and
      // translating it would mangle the key (collision with a real `/` path).
      #[cfg(windows)]
      let key = rel.to_string_lossy().replace('\\', "/");
      #[cfg(not(windows))]
      let key = rel.to_string_lossy().to_string();

      if let Some(pfx) = prefix {
        if !key.starts_with(pfx) {
          continue;
        }
      }

      // Try to load metadata from sidecar
      let meta_path = base.join(format!("{key}.meta.json"));
      if let Ok(meta_str) = std::fs::read_to_string(&meta_path) {
        if let Ok(info) = serde_json::from_str::<RemoteFileInfo>(&meta_str) {
          results.push(info);
          continue;
        }
      }

      // Fallback: compute from file
      let data = std::fs::read(&path)?;
      let hash = CloudSyncBackend::compute_hash(&data);
      results.push(RemoteFileInfo {
        key,
        size_bytes: data.len() as u64,
        content_hash: hash,
        uploaded_at: String::new(),
      });
    }
  }

  Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use sha2::{Digest, Sha256};
  use tempfile::TempDir;

  fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    format!("{:x}", hasher.finalize())
  }

  fn make_target(tmp: &TempDir, provider: CloudSyncProvider, running: bool) -> CloudSyncTarget {
    CloudSyncTarget {
      provider,
      sync_folder: tmp.path().to_path_buf(),
      is_running: running,
    }
  }

  fn make_backend(tmp: &TempDir) -> CloudSyncBackend {
    let target = make_target(tmp, CloudSyncProvider::ICloudDrive, false);
    CloudSyncBackend::new(target)
  }

  // -- Provider Display --

  #[test]
  fn provider_display_onedrive() {
    assert_eq!(CloudSyncProvider::OneDrive.to_string(), "OneDrive");
  }

  #[test]
  fn provider_display_icloud() {
    assert_eq!(CloudSyncProvider::ICloudDrive.to_string(), "iCloud Drive");
  }

  #[test]
  fn provider_display_google_drive() {
    assert_eq!(CloudSyncProvider::GoogleDrive.to_string(), "Google Drive");
  }

  // -- Provider serde --

  #[test]
  fn provider_serde_round_trip() {
    let providers = [
      CloudSyncProvider::OneDrive,
      CloudSyncProvider::ICloudDrive,
      CloudSyncProvider::GoogleDrive,
    ];
    for p in &providers {
      let json = serde_json::to_string(p).unwrap();
      let back: CloudSyncProvider = serde_json::from_str(&json).unwrap();
      assert_eq!(*p, back);
    }
  }

  // -- CloudSyncTarget serde --

  #[test]
  fn cloud_sync_target_serde_round_trip() {
    let target = CloudSyncTarget {
      provider: CloudSyncProvider::OneDrive,
      sync_folder: PathBuf::from("/Users/test/OneDrive"),
      is_running: true,
    };
    let json = serde_json::to_string(&target).unwrap();
    let back: CloudSyncTarget = serde_json::from_str(&json).unwrap();
    assert_eq!(back.provider, CloudSyncProvider::OneDrive);
    assert_eq!(back.sync_folder, PathBuf::from("/Users/test/OneDrive"));
    assert!(back.is_running);
  }

  // -- Detection path helpers --

  #[test]
  fn onedrive_macos_candidates_includes_personal() {
    let home = PathBuf::from("/Users/testuser");
    let candidates = onedrive_macos_candidates(&home);
    assert!(candidates.contains(&PathBuf::from(
      "/Users/testuser/Library/CloudStorage/OneDrive-Personal"
    )));
  }

  #[test]
  fn onedrive_macos_candidates_discovers_business_accounts() {
    let tmp = TempDir::new().unwrap();
    let cloud_storage = tmp.path().join("Library/CloudStorage");
    std::fs::create_dir_all(cloud_storage.join("OneDrive-Contoso")).unwrap();
    std::fs::create_dir_all(cloud_storage.join("OneDrive-Personal")).unwrap();
    std::fs::create_dir_all(cloud_storage.join("SomethingElse")).unwrap();

    let candidates = onedrive_macos_candidates(tmp.path());
    // Should contain Personal (always) and Contoso (discovered)
    let paths: Vec<String> = candidates.iter().map(|p| p.display().to_string()).collect();
    assert!(paths.iter().any(|p| p.contains("OneDrive-Personal")));
    assert!(paths.iter().any(|p| p.contains("OneDrive-Contoso")));
    assert!(!paths.iter().any(|p| p.contains("SomethingElse")));
  }

  #[test]
  fn onedrive_windows_candidates_includes_fallback() {
    let home = PathBuf::from("/Users/testuser");
    let candidates = onedrive_windows_candidates(&home);
    // The fallback is home.join("OneDrive")
    assert!(candidates.contains(&home.join("OneDrive")));
  }

  #[test]
  fn icloud_macos_candidate_path() {
    let home = PathBuf::from("/Users/testuser");
    let path = icloud_macos_candidate(&home);
    assert_eq!(
      path,
      PathBuf::from("/Users/testuser/Library/Mobile Documents/com~apple~CloudDocs")
    );
  }

  #[test]
  fn google_drive_macos_candidates_includes_volumes() {
    let home = PathBuf::from("/Users/testuser");
    let candidates = google_drive_macos_candidates(&home);
    assert!(candidates.contains(&PathBuf::from("/Volumes/GoogleDrive/My Drive")));
  }

  #[test]
  fn google_drive_macos_candidates_discovers_cloud_storage() {
    let tmp = TempDir::new().unwrap();
    let cloud_storage = tmp.path().join("Library/CloudStorage");
    std::fs::create_dir_all(cloud_storage.join("GoogleDrive-user@gmail.com")).unwrap();

    let candidates = google_drive_macos_candidates(tmp.path());
    let paths: Vec<String> = candidates.iter().map(|p| p.display().to_string()).collect();
    assert!(
      paths
        .iter()
        .any(|p| p.contains("GoogleDrive-user@gmail.com"))
    );
  }

  #[test]
  fn google_drive_windows_candidates_includes_g_drive() {
    let candidates = google_drive_windows_candidates();
    assert!(candidates.contains(&PathBuf::from("G:\\My Drive")));
  }

  // -- detect_cloud_sync_targets with mock dirs --

  #[test]
  fn detect_finds_nothing_on_empty_home() {
    // With no real cloud sync folders, detection returns empty or only
    // what actually exists on the test machine. We verify it doesn't panic.
    let targets = detect_cloud_sync_targets();
    // Just verify it returns without error
    assert!(targets.len() < 100); // sanity bound
  }

  // -- pick_best_cloud_target --

  #[test]
  fn pick_best_prefers_running() {
    let targets = vec![
      CloudSyncTarget {
        provider: CloudSyncProvider::OneDrive,
        sync_folder: PathBuf::from("/a"),
        is_running: false,
      },
      CloudSyncTarget {
        provider: CloudSyncProvider::GoogleDrive,
        sync_folder: PathBuf::from("/b"),
        is_running: true,
      },
    ];
    let best = pick_best_cloud_target(&targets).unwrap();
    assert_eq!(best.provider, CloudSyncProvider::GoogleDrive);
    assert!(best.is_running);
  }

  #[test]
  fn pick_best_prefers_icloud_on_macos_when_equal() {
    let targets = vec![
      CloudSyncTarget {
        provider: CloudSyncProvider::OneDrive,
        sync_folder: PathBuf::from("/a"),
        is_running: false,
      },
      CloudSyncTarget {
        provider: CloudSyncProvider::ICloudDrive,
        sync_folder: PathBuf::from("/b"),
        is_running: false,
      },
      CloudSyncTarget {
        provider: CloudSyncProvider::GoogleDrive,
        sync_folder: PathBuf::from("/c"),
        is_running: false,
      },
    ];

    let best = pick_best_cloud_target(&targets).unwrap();
    // On macOS: iCloud gets +5 platform + 2 provider = 7
    // OneDrive gets +1 = 1
    // GoogleDrive gets 0
    if cfg!(target_os = "macos") {
      assert_eq!(best.provider, CloudSyncProvider::ICloudDrive);
    } else if cfg!(target_os = "windows") {
      // OneDrive gets +5 platform + 1 = 6
      assert_eq!(best.provider, CloudSyncProvider::OneDrive);
    } else {
      // iCloud gets +2, OneDrive gets +1
      assert_eq!(best.provider, CloudSyncProvider::ICloudDrive);
    }
  }

  #[test]
  fn pick_best_running_beats_platform_preference() {
    let targets = vec![
      CloudSyncTarget {
        provider: CloudSyncProvider::ICloudDrive,
        sync_folder: PathBuf::from("/a"),
        is_running: false,
      },
      CloudSyncTarget {
        provider: CloudSyncProvider::GoogleDrive,
        sync_folder: PathBuf::from("/b"),
        is_running: true,
      },
    ];
    let best = pick_best_cloud_target(&targets).unwrap();
    // Running (+10) beats platform preference (+5 or +7)
    assert_eq!(best.provider, CloudSyncProvider::GoogleDrive);
  }

  #[test]
  fn pick_best_empty_returns_none() {
    assert!(pick_best_cloud_target(&[]).is_none());
  }

  #[test]
  fn pick_best_single_target() {
    let targets = vec![CloudSyncTarget {
      provider: CloudSyncProvider::OneDrive,
      sync_folder: PathBuf::from("/only"),
      is_running: false,
    }];
    let best = pick_best_cloud_target(&targets).unwrap();
    assert_eq!(best.provider, CloudSyncProvider::OneDrive);
  }

  // -- CloudSyncBackend constructors --

  #[test]
  fn backend_base_dir() {
    let tmp = TempDir::new().unwrap();
    let backend = make_backend(&tmp);
    assert_eq!(backend.base_dir(), tmp.path().join(SUBFOLDER));
  }

  #[test]
  fn backend_custom_subfolder() {
    let tmp = TempDir::new().unwrap();
    let target = make_target(&tmp, CloudSyncProvider::OneDrive, false);
    let backend = CloudSyncBackend::with_subfolder(target, "custom-backups");
    assert_eq!(backend.base_dir(), tmp.path().join("custom-backups"));
  }

  #[test]
  fn backend_provider_accessor() {
    let tmp = TempDir::new().unwrap();
    let target = make_target(&tmp, CloudSyncProvider::GoogleDrive, true);
    let backend = CloudSyncBackend::new(target);
    assert_eq!(backend.provider(), CloudSyncProvider::GoogleDrive);
  }

  #[test]
  fn backend_sync_folder_accessor() {
    let tmp = TempDir::new().unwrap();
    let backend = make_backend(&tmp);
    assert_eq!(backend.sync_folder(), tmp.path());
  }

  // -- CloudSyncBackend CRUD --

  #[tokio::test]
  async fn upload_and_list() {
    let tmp = TempDir::new().unwrap();
    let backend = make_backend(&tmp);

    let data = b"cloud sync payload";
    let hash = sha256_hex(data);

    let info = backend
      .upload_file("docs/file1.enc", data, &hash)
      .await
      .unwrap();
    assert_eq!(info.key, "docs/file1.enc");
    assert_eq!(info.size_bytes, data.len() as u64);
    assert_eq!(info.content_hash, hash);

    let files = backend.list_files(None).await.unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].key, "docs/file1.enc");
  }

  #[tokio::test]
  async fn upload_creates_parent_dirs() {
    let tmp = TempDir::new().unwrap();
    let backend = make_backend(&tmp);

    let data = b"nested";
    let hash = sha256_hex(data);

    backend
      .upload_file("a/b/c/deep.enc", data, &hash)
      .await
      .unwrap();

    let expected = tmp.path().join(SUBFOLDER).join("a/b/c/deep.enc");
    assert!(expected.exists());
  }

  #[tokio::test]
  async fn upload_writes_sidecar() {
    let tmp = TempDir::new().unwrap();
    let backend = make_backend(&tmp);

    let data = b"with sidecar";
    let hash = sha256_hex(data);

    backend.upload_file("test.enc", data, &hash).await.unwrap();

    let meta_path = tmp.path().join(SUBFOLDER).join("test.enc.meta.json");
    assert!(meta_path.exists());

    let meta_str = std::fs::read_to_string(&meta_path).unwrap();
    let meta: RemoteFileInfo = serde_json::from_str(&meta_str).unwrap();
    assert_eq!(meta.key, "test.enc");
    assert_eq!(meta.content_hash, hash);
  }

  #[tokio::test]
  async fn upload_and_delete() {
    let tmp = TempDir::new().unwrap();
    let backend = make_backend(&tmp);

    let data = b"to be deleted";
    let hash = sha256_hex(data);

    backend.upload_file("temp.enc", data, &hash).await.unwrap();

    let files = backend.list_files(None).await.unwrap();
    assert_eq!(files.len(), 1);

    backend.delete_file("temp.enc").await.unwrap();

    let files = backend.list_files(None).await.unwrap();
    assert!(files.is_empty());

    let file_path = tmp.path().join(SUBFOLDER).join("temp.enc");
    let meta_path = tmp.path().join(SUBFOLDER).join("temp.enc.meta.json");
    assert!(!file_path.exists());
    assert!(!meta_path.exists());
  }

  #[tokio::test]
  async fn delete_nonexistent_succeeds() {
    let tmp = TempDir::new().unwrap();
    let backend = make_backend(&tmp);
    let result = backend.delete_file("ghost.enc").await;
    assert!(result.is_ok());
  }

  #[tokio::test]
  async fn file_exists_check() {
    let tmp = TempDir::new().unwrap();
    let backend = make_backend(&tmp);

    let data = b"unique content";
    let hash = sha256_hex(data);

    assert!(!backend.file_exists(&hash).await.unwrap());

    backend.upload_file("check.enc", data, &hash).await.unwrap();

    assert!(backend.file_exists(&hash).await.unwrap());
    assert!(!backend.file_exists("nonexistent_hash").await.unwrap());
  }

  #[tokio::test]
  async fn get_usage_tracking() {
    let tmp = TempDir::new().unwrap();
    let backend = make_backend(&tmp);

    let usage = backend.get_usage().await.unwrap();
    assert_eq!(usage.used_bytes, 0);
    assert_eq!(usage.file_count, 0);

    let data1 = b"first file data";
    let data2 = b"second file payload";
    backend
      .upload_file("a.enc", data1, &sha256_hex(data1))
      .await
      .unwrap();
    backend
      .upload_file("b.enc", data2, &sha256_hex(data2))
      .await
      .unwrap();

    let usage = backend.get_usage().await.unwrap();
    assert_eq!(usage.file_count, 2);
    assert_eq!(usage.used_bytes, (data1.len() + data2.len()) as u64);
    assert!(usage.quota_bytes.is_none());
  }

  #[tokio::test]
  async fn duplicate_upload_overwrites() {
    let tmp = TempDir::new().unwrap();
    let backend = make_backend(&tmp);

    let data_v1 = b"version 1";
    let data_v2 = b"version 2 longer";
    let hash_v1 = sha256_hex(data_v1);
    let hash_v2 = sha256_hex(data_v2);

    backend
      .upload_file("doc.enc", data_v1, &hash_v1)
      .await
      .unwrap();
    backend
      .upload_file("doc.enc", data_v2, &hash_v2)
      .await
      .unwrap();

    let files = backend.list_files(None).await.unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].size_bytes, data_v2.len() as u64);
    assert_eq!(files[0].content_hash, hash_v2);

    let on_disk = std::fs::read(tmp.path().join(SUBFOLDER).join("doc.enc")).unwrap();
    assert_eq!(on_disk, data_v2);
  }

  #[tokio::test]
  async fn list_with_prefix() {
    let tmp = TempDir::new().unwrap();
    let backend = make_backend(&tmp);

    let data = b"x";
    let hash = sha256_hex(data);

    backend
      .upload_file("docs/a.enc", data, &hash)
      .await
      .unwrap();
    backend
      .upload_file("docs/b.enc", data, &hash)
      .await
      .unwrap();
    backend
      .upload_file("pics/c.enc", data, &hash)
      .await
      .unwrap();

    let docs = backend.list_files(Some("docs/")).await.unwrap();
    assert_eq!(docs.len(), 2);

    let pics = backend.list_files(Some("pics/")).await.unwrap();
    assert_eq!(pics.len(), 1);

    let all = backend.list_files(None).await.unwrap();
    assert_eq!(all.len(), 3);
  }

  #[tokio::test]
  async fn list_empty_dir() {
    let tmp = TempDir::new().unwrap();
    let backend = make_backend(&tmp);
    let files = backend.list_files(None).await.unwrap();
    assert!(files.is_empty());
  }

  #[tokio::test]
  async fn list_reads_sidecar_metadata() {
    let tmp = TempDir::new().unwrap();
    let backend = make_backend(&tmp);

    let data = b"sidecar test";
    let hash = sha256_hex(data);
    let uploaded_at = "2026-03-20T12:00:00Z";

    backend.upload_file("meta.enc", data, &hash).await.unwrap();

    // Overwrite the sidecar with a known uploaded_at to verify it's read
    let custom_info = RemoteFileInfo {
      key: "meta.enc".to_string(),
      size_bytes: data.len() as u64,
      content_hash: hash.clone(),
      uploaded_at: uploaded_at.to_string(),
    };
    let meta_json = serde_json::to_string(&custom_info).unwrap();
    std::fs::write(
      tmp.path().join(SUBFOLDER).join("meta.enc.meta.json"),
      meta_json,
    )
    .unwrap();

    let files = backend.list_files(None).await.unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].uploaded_at, uploaded_at);
  }

  #[tokio::test]
  async fn list_falls_back_when_sidecar_missing() {
    let tmp = TempDir::new().unwrap();
    let backend = make_backend(&tmp);

    // Write a file directly without sidecar
    let base = tmp.path().join(SUBFOLDER);
    std::fs::create_dir_all(&base).unwrap();
    let data = b"no sidecar";
    std::fs::write(base.join("orphan.enc"), data).unwrap();

    let files = backend.list_files(None).await.unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].key, "orphan.enc");
    assert_eq!(files[0].size_bytes, data.len() as u64);
    // content_hash should be computed from the file
    assert_eq!(files[0].content_hash, sha256_hex(data));
  }

  // -- compute_hash --

  #[test]
  fn compute_hash_deterministic() {
    let h1 = CloudSyncBackend::compute_hash(b"hello");
    let h2 = CloudSyncBackend::compute_hash(b"hello");
    assert_eq!(h1, h2);
    assert_eq!(h1.len(), 64);
  }

  #[test]
  fn compute_hash_differs_for_different_data() {
    let h1 = CloudSyncBackend::compute_hash(b"a");
    let h2 = CloudSyncBackend::compute_hash(b"b");
    assert_ne!(h1, h2);
  }

  // -- Process detection stubs (in test mode always return false) --

  #[test]
  fn process_detection_returns_false_in_tests() {
    assert!(!is_onedrive_running());
    assert!(!is_icloud_running());
    assert!(!is_google_drive_running());
  }

  // -- env var fallback for OneDrive Windows --

  #[test]
  fn onedrive_windows_env_var_fallback() {
    let home = PathBuf::from("/Users/alice");
    let candidates = onedrive_windows_candidates(&home);
    assert!(!candidates.is_empty());
    // Fallback is always home.join("OneDrive")
    assert!(candidates.iter().any(|p| *p == home.join("OneDrive")));
  }

  // -- Integration-like test: full round trip with all providers --

  #[tokio::test]
  async fn full_round_trip_all_providers() {
    for provider in [
      CloudSyncProvider::OneDrive,
      CloudSyncProvider::ICloudDrive,
      CloudSyncProvider::GoogleDrive,
    ] {
      let tmp = TempDir::new().unwrap();
      let target = CloudSyncTarget {
        provider,
        sync_folder: tmp.path().to_path_buf(),
        is_running: false,
      };
      let backend = CloudSyncBackend::new(target);

      let data = format!("data for {provider}").into_bytes();
      let hash = sha256_hex(&data);

      // Upload
      let info = backend
        .upload_file("round/trip.enc", &data, &hash)
        .await
        .unwrap();
      assert_eq!(info.content_hash, hash);

      // Exists
      assert!(backend.file_exists(&hash).await.unwrap());

      // List
      let files = backend.list_files(None).await.unwrap();
      assert_eq!(files.len(), 1);

      // Usage
      let usage = backend.get_usage().await.unwrap();
      assert_eq!(usage.file_count, 1);
      assert_eq!(usage.used_bytes, data.len() as u64);

      // Delete
      backend.delete_file("round/trip.enc").await.unwrap();
      let files = backend.list_files(None).await.unwrap();
      assert!(files.is_empty());
    }
  }
}
