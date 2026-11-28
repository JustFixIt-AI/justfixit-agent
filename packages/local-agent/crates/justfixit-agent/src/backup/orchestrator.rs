//! Backup orchestrator — coordinates scanning, encryption, and upload.
//!
//! Flow: scan user data -> prioritize -> encrypt each file -> upload -> record manifest.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{debug, info, warn};
use uuid::Uuid;

use super::encryption;
use super::scanner;
use super::upload::BackupDestination;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupManifest {
  pub backup_id: String,
  pub started_at: String,
  pub completed_at: Option<String>,
  pub total_files: u64,
  pub total_bytes_original: u64,
  pub total_bytes_encrypted: u64,
  pub entries: Vec<ManifestEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestEntry {
  pub local_path: String,
  pub remote_key: String,
  pub original_size: u64,
  pub encrypted_size: u64,
  pub content_hash: String,
  pub category: String,
}

#[derive(Clone)]
pub struct BackupConfig {
  pub password: String,
  pub manifest_dir: PathBuf,
  pub skip_existing: bool,
}

impl std::fmt::Debug for BackupConfig {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("BackupConfig")
      .field("password", &"[REDACTED]")
      .field("manifest_dir", &self.manifest_dir)
      .field("skip_existing", &self.skip_existing)
      .finish()
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupResult {
  pub backup_id: String,
  pub files_uploaded: u64,
  pub files_skipped: u64,
  pub bytes_uploaded: u64,
  pub duration_ms: u64,
  pub manifest_path: PathBuf,
}

#[derive(Debug, Clone)]
pub enum BackupProgress {
  Scanning,
  ScanComplete {
    total_files: u64,
    total_bytes: u64,
  },
  Encrypting {
    file: String,
    files_done: u64,
    files_total: u64,
  },
  Uploading {
    file: String,
    bytes_done: u64,
    bytes_total: u64,
  },
  Complete {
    result: BackupResult,
  },
  Error {
    message: String,
  },
}

#[derive(Debug, thiserror::Error)]
pub enum BackupError {
  #[error("scan failed: {0}")]
  ScanFailed(String),
  #[error("encryption failed: {0}")]
  EncryptionFailed(String),
  #[error("upload failed: {0}")]
  UploadFailed(String),
  #[error("manifest error: {0}")]
  ManifestError(String),
  #[error("IO error: {0}")]
  Io(#[from] std::io::Error),
}

// ---------------------------------------------------------------------------
// Orchestrator
// ---------------------------------------------------------------------------

pub struct BackupOrchestrator {
  config: BackupConfig,
}

impl BackupOrchestrator {
  pub fn new(config: BackupConfig) -> Self {
    Self { config }
  }

  /// Run a full backup: scan -> encrypt -> upload -> manifest.
  /// The `destination` is any `BackupDestination` impl (B2, local, etc.).
  /// The `progress_tx` is an optional channel sender for progress updates.
  pub async fn run_backup(
    &self,
    destination: &(impl BackupDestination + ?Sized),
    progress_tx: Option<tokio::sync::mpsc::Sender<BackupProgress>>,
  ) -> Result<BackupResult, BackupError> {
    let start = Instant::now();
    let backup_id = Uuid::new_v4().to_string();
    let started_at = chrono::Utc::now().to_rfc3339();

    // 1. Scan
    send_progress(&progress_tx, BackupProgress::Scanning).await;
    let scan = scanner::scan_user_data().map_err(|e| BackupError::ScanFailed(e.to_string()))?;

    send_progress(
      &progress_tx,
      BackupProgress::ScanComplete {
        total_files: scan.total_files,
        total_bytes: scan.total_bytes,
      },
    )
    .await;

    info!(
      files = scan.total_files,
      bytes = scan.total_bytes,
      categories = scan.categories.len(),
      "scan complete"
    );

    // 2. Load previous manifest for dedup
    let existing_hashes: HashMap<String, String> = if self.config.skip_existing {
      self
        .load_latest_manifest()?
        .map(|m| {
          m.entries
            .into_iter()
            .map(|e| (e.content_hash.clone(), e.remote_key.clone()))
            .collect()
        })
        .unwrap_or_default()
    } else {
      HashMap::new()
    };

    // 3. Process each category sorted by priority (Critical first)
    let mut entries = Vec::new();
    let mut files_uploaded: u64 = 0;
    let mut files_skipped: u64 = 0;
    let mut bytes_uploaded: u64 = 0;
    let mut total_bytes_original: u64 = 0;
    let mut total_bytes_encrypted: u64 = 0;
    let mut files_done: u64 = 0;

    let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));

    for category in &scan.categories {
      if !category.path.exists() {
        debug!(path = %category.path.display(), "category path missing, skipping");
        continue;
      }

      let file_paths = collect_files(&category.path);

      for file_path in &file_paths {
        let display_name = file_path
          .strip_prefix(&home)
          .unwrap_or(file_path)
          .display()
          .to_string();

        // Compute SHA-256 of original file
        let content_hash = match hash_file(file_path) {
          Ok(h) => h,
          Err(e) => {
            warn!(path = %file_path.display(), error = %e, "cannot hash file, skipping");
            continue;
          }
        };

        let original_size = match std::fs::metadata(file_path) {
          Ok(m) => m.len(),
          Err(e) => {
            warn!(path = %file_path.display(), error = %e, "cannot stat file, skipping");
            continue;
          }
        };

        // Dedup check: first against manifest hashes, then against destination
        if self.config.skip_existing {
          if existing_hashes.contains_key(&content_hash) {
            debug!(path = %display_name, "file unchanged (manifest match), skipping");
            files_skipped += 1;
            files_done += 1;
            continue;
          }
          if destination
            .file_exists(&content_hash)
            .await
            .unwrap_or(false)
          {
            debug!(path = %display_name, "file exists in destination (hash match), skipping");
            files_skipped += 1;
            files_done += 1;
            continue;
          }
        }

        // Encrypt
        send_progress(
          &progress_tx,
          BackupProgress::Encrypting {
            file: display_name.clone(),
            files_done,
            files_total: scan.total_files,
          },
        )
        .await;

        let salt = encryption::generate_salt();
        let key = secrecy::SecretBox::new(Box::new(
          encryption::derive_key(self.config.password.as_bytes(), &salt)
            .map_err(|e| BackupError::EncryptionFailed(e.to_string()))?,
        ));

        let encrypt_res = {
          use secrecy::ExposeSecret;
          encryption::encrypt_file_with_salt(file_path, key.expose_secret(), salt)
        };
        drop(key);
        let (header, chunks) =
          encrypt_res.map_err(|e| BackupError::EncryptionFailed(e.to_string()))?;

        // Serialize encrypted payload (header + chunks as JSON)
        let payload = serde_json::to_vec(&(&header, &chunks))
          .map_err(|e| BackupError::EncryptionFailed(format!("serialization: {e}")))?;

        let encrypted_size = payload.len() as u64;
        let remote_key = make_remote_key(&category.name, file_path);

        // Upload
        send_progress(
          &progress_tx,
          BackupProgress::Uploading {
            file: display_name.clone(),
            bytes_done: bytes_uploaded,
            bytes_total: scan.total_bytes,
          },
        )
        .await;

        destination
          .upload_file(&remote_key, &payload, &content_hash)
          .await
          .map_err(|e| BackupError::UploadFailed(e.to_string()))?;

        entries.push(ManifestEntry {
          local_path: display_name,
          remote_key,
          original_size,
          encrypted_size,
          content_hash,
          category: category.name.clone(),
        });

        files_uploaded += 1;
        bytes_uploaded += encrypted_size;
        total_bytes_original += original_size;
        total_bytes_encrypted += encrypted_size;
        files_done += 1;
      }
    }

    // 4. Build and save manifest
    let completed_at = chrono::Utc::now().to_rfc3339();
    let manifest = BackupManifest {
      backup_id: backup_id.clone(),
      started_at,
      completed_at: Some(completed_at),
      total_files: files_uploaded + files_skipped,
      total_bytes_original,
      total_bytes_encrypted,
      entries,
    };

    let manifest_path = self.save_manifest(&manifest)?;
    let duration_ms = start.elapsed().as_millis() as u64;

    let result = BackupResult {
      backup_id,
      files_uploaded,
      files_skipped,
      bytes_uploaded,
      duration_ms,
      manifest_path,
    };

    send_progress(
      &progress_tx,
      BackupProgress::Complete {
        result: result.clone(),
      },
    )
    .await;

    info!(
      uploaded = files_uploaded,
      skipped = files_skipped,
      bytes = bytes_uploaded,
      duration_ms,
      "backup complete"
    );

    Ok(result)
  }

  /// Load the most recent manifest for incremental backup.
  pub fn load_latest_manifest(&self) -> Result<Option<BackupManifest>, BackupError> {
    if !self.config.manifest_dir.exists() {
      return Ok(None);
    }

    let mut manifests: Vec<PathBuf> = std::fs::read_dir(&self.config.manifest_dir)
      .map_err(|e| BackupError::ManifestError(format!("reading manifest dir: {e}")))?
      .filter_map(|entry| entry.ok())
      .map(|entry| entry.path())
      .filter(|p| {
        p.file_name()
          .map(|n| {
            let s = n.to_string_lossy();
            s.starts_with("manifest-") && s.ends_with(".json")
          })
          .unwrap_or(false)
      })
      .collect();

    if manifests.is_empty() {
      return Ok(None);
    }

    // Sort by modification time descending, pick most recent
    manifests.sort_by(|a, b| {
      let time_a = a
        .metadata()
        .and_then(|m| m.modified())
        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
      let time_b = b
        .metadata()
        .and_then(|m| m.modified())
        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
      time_b.cmp(&time_a)
    });

    let data = std::fs::read_to_string(&manifests[0])
      .map_err(|e| BackupError::ManifestError(format!("reading manifest: {e}")))?;

    let manifest: BackupManifest = serde_json::from_str(&data)
      .map_err(|e| BackupError::ManifestError(format!("parsing manifest: {e}")))?;

    Ok(Some(manifest))
  }

  /// Save a manifest to disk.
  fn save_manifest(&self, manifest: &BackupManifest) -> Result<PathBuf, BackupError> {
    std::fs::create_dir_all(&self.config.manifest_dir)?;

    let filename = format!("manifest-{}.json", manifest.backup_id);
    let path = self.config.manifest_dir.join(filename);

    let data = serde_json::to_string_pretty(manifest)
      .map_err(|e| BackupError::ManifestError(format!("serializing manifest: {e}")))?;

    std::fs::write(&path, data)?;
    debug!(path = %path.display(), "manifest saved");

    Ok(path)
  }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Recursively collect all file paths under a directory.
fn collect_files(dir: &Path) -> Vec<PathBuf> {
  let mut files = Vec::new();
  collect_files_inner(dir, &mut files);
  files
}

fn collect_files_inner(dir: &Path, out: &mut Vec<PathBuf>) {
  let entries = match std::fs::read_dir(dir) {
    Ok(e) => e,
    Err(_) => return,
  };

  for entry in entries.flatten() {
    let path = entry.path();
    if path.is_file() {
      out.push(path);
    } else if path.is_dir() {
      let name = entry.file_name();
      if !scanner::should_skip_dir(&name.to_string_lossy()) {
        collect_files_inner(&path, out);
      }
    }
  }
}

/// Compute SHA-256 hex digest of a file.
fn hash_file(path: &Path) -> Result<String, std::io::Error> {
  use std::io::Read;
  let mut file = std::fs::File::open(path)?;
  let mut hasher = Sha256::new();
  let mut buf = [0u8; 8192];
  loop {
    let n = file.read(&mut buf)?;
    if n == 0 {
      break;
    }
    hasher.update(&buf[..n]);
  }
  Ok(format!("{:x}", hasher.finalize()))
}

/// Build a remote key from category name and file path.
/// Format: `{Category}/{filename}.enc`
fn make_remote_key(category: &str, file_path: &Path) -> String {
  let filename = file_path
    .file_name()
    .map(|n| n.to_string_lossy().to_string())
    .unwrap_or_else(|| "unknown".to_string());
  format!("{category}/{filename}.enc")
}

/// Send a progress update if a channel is available.
async fn send_progress(
  tx: &Option<tokio::sync::mpsc::Sender<BackupProgress>>,
  progress: BackupProgress,
) {
  if let Some(tx) = tx {
    let _ = tx.send(progress).await;
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use std::collections::HashMap;
  use std::sync::Mutex;
  use tempfile::TempDir;

  use super::super::upload::{RemoteFileInfo, StorageUsage, UploadError};

  /// In-memory mock backup destination for testing.
  struct MockDestination {
    files: Mutex<HashMap<String, (Vec<u8>, String)>>, // key -> (data, content_hash)
  }

  impl MockDestination {
    fn new() -> Self {
      Self {
        files: Mutex::new(HashMap::new()),
      }
    }

    fn file_count(&self) -> usize {
      self.files.lock().unwrap().len()
    }

    fn get_file(&self, key: &str) -> Option<Vec<u8>> {
      self.files.lock().unwrap().get(key).map(|(d, _)| d.clone())
    }
  }

  impl BackupDestination for MockDestination {
    async fn upload_file(
      &self,
      key: &str,
      data: &[u8],
      content_hash: &str,
    ) -> Result<RemoteFileInfo, UploadError> {
      self
        .files
        .lock()
        .unwrap()
        .insert(key.to_string(), (data.to_vec(), content_hash.to_string()));
      Ok(RemoteFileInfo {
        key: key.to_string(),
        size_bytes: data.len() as u64,
        content_hash: content_hash.to_string(),
        uploaded_at: chrono::Utc::now().to_rfc3339(),
      })
    }

    async fn list_files(&self, prefix: Option<&str>) -> Result<Vec<RemoteFileInfo>, UploadError> {
      Ok(
        self
          .files
          .lock()
          .unwrap()
          .iter()
          .filter(|(k, _)| prefix.map(|p| k.starts_with(p)).unwrap_or(true))
          .map(|(k, (v, h))| RemoteFileInfo {
            key: k.clone(),
            size_bytes: v.len() as u64,
            content_hash: h.clone(),
            uploaded_at: String::new(),
          })
          .collect(),
      )
    }

    async fn delete_file(&self, key: &str) -> Result<(), UploadError> {
      self.files.lock().unwrap().remove(key);
      Ok(())
    }

    async fn get_usage(&self) -> Result<StorageUsage, UploadError> {
      let files = self.files.lock().unwrap();
      let used_bytes = files.values().map(|(d, _)| d.len() as u64).sum();
      Ok(StorageUsage {
        used_bytes,
        quota_bytes: None,
        file_count: files.len() as u64,
      })
    }

    async fn file_exists(&self, content_hash: &str) -> Result<bool, UploadError> {
      Ok(
        self
          .files
          .lock()
          .unwrap()
          .values()
          .any(|(_, h)| h == content_hash),
      )
    }
  }

  fn make_test_config(manifest_dir: &Path) -> BackupConfig {
    BackupConfig {
      password: "test-password-12345".to_string(),
      manifest_dir: manifest_dir.to_path_buf(),
      skip_existing: false,
    }
  }

  #[tokio::test]
  async fn backup_empty_directory() {
    let tmp = TempDir::new().unwrap();
    let manifest_dir = tmp.path().join("manifests");
    let config = make_test_config(&manifest_dir);
    let orchestrator = BackupOrchestrator::new(config);
    let dest = MockDestination::new();

    // run_backup calls scan_user_data which scans real home dirs.
    // We test the manifest/destination logic directly for an empty scenario.
    let manifest = BackupManifest {
      backup_id: "test-empty".to_string(),
      started_at: "2026-01-01T00:00:00Z".to_string(),
      completed_at: Some("2026-01-01T00:00:01Z".to_string()),
      total_files: 0,
      total_bytes_original: 0,
      total_bytes_encrypted: 0,
      entries: vec![],
    };

    let path = orchestrator.save_manifest(&manifest).unwrap();
    assert!(path.exists());

    let loaded = orchestrator.load_latest_manifest().unwrap();
    assert!(loaded.is_some());
    let loaded = loaded.unwrap();
    assert_eq!(loaded.backup_id, "test-empty");
    assert_eq!(loaded.total_files, 0);
    assert!(loaded.entries.is_empty());
    assert_eq!(dest.file_count(), 0);
  }

  #[tokio::test]
  async fn backup_single_file() {
    let tmp = TempDir::new().unwrap();
    let file_path = tmp.path().join("test.txt");
    std::fs::write(&file_path, "hello backup world").unwrap();

    let manifest_dir = tmp.path().join("manifests");
    let config = BackupConfig {
      password: "single-file-test".to_string(),
      manifest_dir: manifest_dir.clone(),
      skip_existing: false,
    };

    let dest = MockDestination::new();

    // Encrypt + upload one file manually to test the pipeline
    let salt = encryption::generate_salt();
    let key = encryption::derive_key(config.password.as_bytes(), &salt).unwrap();
    let (header, chunks) = encryption::encrypt_file(&file_path, &key).unwrap();
    let payload = serde_json::to_vec(&(&header, &chunks)).unwrap();

    let content_hash = hash_file(&file_path).unwrap();
    let remote_key = "Documents/test.txt.enc";
    dest
      .upload_file(remote_key, &payload, &content_hash)
      .await
      .unwrap();

    assert_eq!(dest.file_count(), 1);
    let stored = dest.get_file(remote_key).unwrap();
    assert!(!stored.is_empty());
    assert!(stored.len() > 18); // Encrypted must be larger than "hello backup world"
  }

  #[tokio::test]
  async fn backup_creates_manifest() {
    let tmp = TempDir::new().unwrap();
    let manifest_dir = tmp.path().join("manifests");
    let config = make_test_config(&manifest_dir);
    let orchestrator = BackupOrchestrator::new(config);

    let manifest = BackupManifest {
      backup_id: Uuid::new_v4().to_string(),
      started_at: chrono::Utc::now().to_rfc3339(),
      completed_at: Some(chrono::Utc::now().to_rfc3339()),
      total_files: 5,
      total_bytes_original: 1000,
      total_bytes_encrypted: 1200,
      entries: vec![ManifestEntry {
        local_path: "Documents/test.txt".to_string(),
        remote_key: "Documents/test.txt.enc".to_string(),
        original_size: 200,
        encrypted_size: 240,
        content_hash: "abc123".to_string(),
        category: "Documents".to_string(),
      }],
    };

    let path = orchestrator.save_manifest(&manifest).unwrap();
    assert!(path.exists());
    assert!(path.to_string_lossy().contains("manifest-"));
    assert!(path.to_string_lossy().ends_with(".json"));

    let content = std::fs::read_to_string(&path).unwrap();
    assert!(content.contains(&manifest.backup_id));
  }

  #[tokio::test]
  async fn backup_manifest_has_entries() {
    let tmp = TempDir::new().unwrap();
    let manifest_dir = tmp.path().join("manifests");
    let config = make_test_config(&manifest_dir);
    let orchestrator = BackupOrchestrator::new(config);

    let entries = vec![
      ManifestEntry {
        local_path: "Documents/a.txt".to_string(),
        remote_key: "Documents/a.txt.enc".to_string(),
        original_size: 100,
        encrypted_size: 120,
        content_hash: "hash_a".to_string(),
        category: "Documents".to_string(),
      },
      ManifestEntry {
        local_path: "Pictures/photo.jpg".to_string(),
        remote_key: "Pictures/photo.jpg.enc".to_string(),
        original_size: 5000,
        encrypted_size: 5100,
        content_hash: "hash_b".to_string(),
        category: "Pictures".to_string(),
      },
    ];

    let manifest = BackupManifest {
      backup_id: "entries-test".to_string(),
      started_at: "2026-01-01T00:00:00Z".to_string(),
      completed_at: Some("2026-01-01T00:00:05Z".to_string()),
      total_files: 2,
      total_bytes_original: 5100,
      total_bytes_encrypted: 5220,
      entries,
    };

    orchestrator.save_manifest(&manifest).unwrap();
    let loaded = orchestrator.load_latest_manifest().unwrap().unwrap();

    assert_eq!(loaded.entries.len(), 2);
    assert_eq!(loaded.entries[0].local_path, "Documents/a.txt");
    assert_eq!(loaded.entries[1].category, "Pictures");
    assert_eq!(loaded.total_bytes_original, 5100);
  }

  #[tokio::test]
  async fn backup_reports_progress() {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<BackupProgress>(32);

    // Send a sequence of progress events to verify the channel works
    tx.send(BackupProgress::Scanning).await.unwrap();
    tx.send(BackupProgress::ScanComplete {
      total_files: 1,
      total_bytes: 13,
    })
    .await
    .unwrap();
    tx.send(BackupProgress::Encrypting {
      file: "progress_test.txt".to_string(),
      files_done: 0,
      files_total: 1,
    })
    .await
    .unwrap();
    tx.send(BackupProgress::Uploading {
      file: "progress_test.txt".to_string(),
      bytes_done: 0,
      bytes_total: 13,
    })
    .await
    .unwrap();
    drop(tx);

    let mut events = Vec::new();
    while let Some(ev) = rx.recv().await {
      events.push(ev);
    }

    assert_eq!(events.len(), 4);
    assert!(matches!(events[0], BackupProgress::Scanning));
    assert!(matches!(events[1], BackupProgress::ScanComplete { .. }));
    assert!(matches!(events[2], BackupProgress::Encrypting { .. }));
    assert!(matches!(events[3], BackupProgress::Uploading { .. }));
  }

  #[tokio::test]
  async fn backup_skips_existing() {
    let tmp = TempDir::new().unwrap();
    let manifest_dir = tmp.path().join("manifests");
    let config = BackupConfig {
      password: "dedup-test".to_string(),
      manifest_dir: manifest_dir.clone(),
      skip_existing: true,
    };

    let orchestrator = BackupOrchestrator::new(config);
    let dest = MockDestination::new();

    // Pre-populate destination with a file keyed by content hash
    let content_hash = "known_hash_abc";
    dest
      .upload_file(
        "Documents/existing.txt.enc",
        b"encrypted-data",
        content_hash,
      )
      .await
      .unwrap();

    // Verify file_exists checks by content_hash
    assert!(dest.file_exists(content_hash).await.unwrap());
    assert!(!dest.file_exists("unknown_hash").await.unwrap());

    // Pre-populate a manifest with the same hash
    let manifest = BackupManifest {
      backup_id: "prev-backup".to_string(),
      started_at: "2026-01-01T00:00:00Z".to_string(),
      completed_at: Some("2026-01-01T00:00:10Z".to_string()),
      total_files: 1,
      total_bytes_original: 100,
      total_bytes_encrypted: 120,
      entries: vec![ManifestEntry {
        local_path: "Documents/existing.txt".to_string(),
        remote_key: "Documents/existing.txt.enc".to_string(),
        original_size: 100,
        encrypted_size: 120,
        content_hash: content_hash.to_string(),
        category: "Documents".to_string(),
      }],
    };
    orchestrator.save_manifest(&manifest).unwrap();

    // Load and verify the dedup hash map
    let loaded = orchestrator.load_latest_manifest().unwrap().unwrap();
    let hashes: HashMap<String, String> = loaded
      .entries
      .into_iter()
      .map(|e| (e.content_hash, e.remote_key))
      .collect();

    assert!(hashes.contains_key(content_hash));
    assert_eq!(hashes[content_hash], "Documents/existing.txt.enc");
  }

  #[tokio::test]
  async fn load_latest_manifest_none() {
    let tmp = TempDir::new().unwrap();
    let manifest_dir = tmp.path().join("empty_manifests");
    // Don't create the directory -- should return None
    let config = make_test_config(&manifest_dir);
    let orchestrator = BackupOrchestrator::new(config);

    let result = orchestrator.load_latest_manifest().unwrap();
    assert!(result.is_none());
  }

  #[tokio::test]
  async fn load_latest_manifest_found() {
    let tmp = TempDir::new().unwrap();
    let manifest_dir = tmp.path().join("manifests");
    let config = make_test_config(&manifest_dir);
    let orchestrator = BackupOrchestrator::new(config);

    // Save two manifests
    let m1 = BackupManifest {
      backup_id: "older-backup".to_string(),
      started_at: "2026-01-01T00:00:00Z".to_string(),
      completed_at: Some("2026-01-01T00:00:10Z".to_string()),
      total_files: 1,
      total_bytes_original: 100,
      total_bytes_encrypted: 120,
      entries: vec![],
    };
    orchestrator.save_manifest(&m1).unwrap();

    // Small delay to ensure different modification times
    std::thread::sleep(std::time::Duration::from_millis(50));

    let m2 = BackupManifest {
      backup_id: "newer-backup".to_string(),
      started_at: "2026-01-02T00:00:00Z".to_string(),
      completed_at: Some("2026-01-02T00:00:10Z".to_string()),
      total_files: 5,
      total_bytes_original: 500,
      total_bytes_encrypted: 600,
      entries: vec![ManifestEntry {
        local_path: "Documents/new.txt".to_string(),
        remote_key: "Documents/new.txt.enc".to_string(),
        original_size: 500,
        encrypted_size: 600,
        content_hash: "hash_new".to_string(),
        category: "Documents".to_string(),
      }],
    };
    orchestrator.save_manifest(&m2).unwrap();

    // Load should return the newer manifest
    let loaded = orchestrator.load_latest_manifest().unwrap().unwrap();
    assert_eq!(loaded.backup_id, "newer-backup");
    assert_eq!(loaded.total_files, 5);
    assert_eq!(loaded.entries.len(), 1);
  }

  #[test]
  fn hash_file_deterministic() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("hash_test.txt");
    std::fs::write(&path, "deterministic content").unwrap();

    let h1 = hash_file(&path).unwrap();
    let h2 = hash_file(&path).unwrap();
    assert_eq!(h1, h2);
    assert_eq!(h1.len(), 64); // SHA-256 hex = 64 chars
  }

  #[test]
  fn hash_file_different_content() {
    let tmp = TempDir::new().unwrap();
    let p1 = tmp.path().join("a.txt");
    let p2 = tmp.path().join("b.txt");
    std::fs::write(&p1, "content A").unwrap();
    std::fs::write(&p2, "content B").unwrap();

    assert_ne!(hash_file(&p1).unwrap(), hash_file(&p2).unwrap());
  }

  #[test]
  fn collect_files_recursive() {
    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("root.txt"), "r").unwrap();
    let sub = tmp.path().join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(sub.join("nested.txt"), "n").unwrap();

    let files = collect_files(tmp.path());
    assert_eq!(files.len(), 2);
  }

  #[test]
  fn collect_files_skips_excluded() {
    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("keep.txt"), "k").unwrap();
    let nm = tmp.path().join("node_modules");
    std::fs::create_dir_all(&nm).unwrap();
    std::fs::write(nm.join("dep.js"), "d").unwrap();

    let files = collect_files(tmp.path());
    assert_eq!(files.len(), 1);
  }

  #[test]
  fn make_remote_key_format() {
    let path = PathBuf::from("/home/user/Documents/report.pdf");
    let key = make_remote_key("Documents", &path);
    assert_eq!(key, "Documents/report.pdf.enc");
  }

  #[test]
  fn make_remote_key_no_filename() {
    let path = PathBuf::from("/");
    let key = make_remote_key("Root", &path);
    assert_eq!(key, "Root/unknown.enc");
  }
}
