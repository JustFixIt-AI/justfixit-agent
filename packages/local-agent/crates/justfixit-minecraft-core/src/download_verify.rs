//! Download verification for Minecraft mod files.
//!
//! Every file downloaded by the dependency resolver must pass ALL checks
//! before being kept in the mods folder. This is a security-critical module.
//!
//! Verification order: size -> SHA-512 hash -> JAR structure -> mod metadata.
//! If ANY check fails, the caller must delete the file (separation of concerns).

use crate::mod_scanner::{ModInfo, ModScanner};
use crate::{ArchiveReader, FileSystem};
use sha2::{Digest, Sha512};
use tracing::{debug, info, warn};

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
  #[error("SHA-512 hash mismatch: expected {expected}, got {actual}")]
  HashMismatch { expected: String, actual: String },

  #[error("invalid JAR file: {0}")]
  InvalidJar(String),

  #[error("no mod metadata found in JAR")]
  NoModMetadata,

  #[error("file too large: {size} bytes exceeds limit of {limit} bytes")]
  FileTooLarge { size: u64, limit: u64 },

  #[error("I/O error: {0}")]
  IoError(String),

  #[error("mod scan error: {0}")]
  ScanError(String),
}

// ---------------------------------------------------------------------------
// Verified mod result
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct VerifiedMod {
  pub path: String,
  pub mod_info: ModInfo,
  pub sha512: String,
  pub size_bytes: u64,
}

// ---------------------------------------------------------------------------
// Individual verification functions
// ---------------------------------------------------------------------------

const SHA512_HEX_LEN: usize = 128;

/// Compute SHA-512 of the file and compare against the expected hash.
pub fn verify_sha512(
  path: &str,
  expected: &str,
  fs: &dyn FileSystem,
) -> Result<String, VerifyError> {
  if expected.len() != SHA512_HEX_LEN || !expected.chars().all(|c| c.is_ascii_hexdigit()) {
    return Err(VerifyError::HashMismatch {
      expected: format!("valid {} hex chars", SHA512_HEX_LEN),
      actual: format!("got {} chars", expected.len()),
    });
  }

  let data = fs
    .read_file(path)
    .ok_or_else(|| VerifyError::IoError(format!("failed to read file: {}", path)))?;

  let mut hasher = Sha512::new();
  hasher.update(&data);
  let computed = format!("{:x}", hasher.finalize());
  let expected_lower = expected.to_lowercase();

  if computed != expected_lower {
    warn!(
        path = %path,
        expected = %expected_lower,
        actual = %computed,
        "SHA-512 hash mismatch"
    );
    return Err(VerifyError::HashMismatch {
      expected: expected_lower,
      actual: computed,
    });
  }

  debug!(path = %path, hash = %computed, "SHA-512 verified");
  Ok(computed)
}

/// Verify the file is a valid JAR (ZIP archive).
pub fn verify_jar_structure(
  path: &str,
  fs: &dyn FileSystem,
  ar: &dyn ArchiveReader,
) -> Result<(), VerifyError> {
  let data = fs
    .read_file(path)
    .ok_or_else(|| VerifyError::IoError(format!("failed to read file: {}", path)))?;

  if data.len() < 4 || data[..4] != [0x50, 0x4B, 0x03, 0x04] {
    return Err(VerifyError::InvalidJar(format!(
      "missing ZIP magic bytes in {}",
      path
    )));
  }

  // Validate full ZIP structure by attempting to open
  ar.open(path)
    .map_err(|e| VerifyError::InvalidJar(format!("corrupt ZIP structure in {}: {}", path, e)))?;

  debug!(path = %path, "JAR structure verified");
  Ok(())
}

/// Verify the JAR contains recognized mod metadata.
pub fn verify_mod_metadata(path: &str, ar: &dyn ArchiveReader) -> Result<ModInfo, VerifyError> {
  let scanner = ModScanner::new();
  match scanner.scan_jar(path, ar) {
    Ok(Some(info)) => {
      debug!(
          path = %path,
          mod_id = %info.id,
          loader = %info.loader,
          "mod metadata verified"
      );
      Ok(info)
    }
    Ok(None) => Err(VerifyError::NoModMetadata),
    Err(e) => Err(VerifyError::ScanError(e.to_string())),
  }
}

/// Verify the file size does not exceed the given limit.
pub fn verify_size(path: &str, max_bytes: u64, fs: &dyn FileSystem) -> Result<u64, VerifyError> {
  let size = fs
    .file_size(path)
    .ok_or_else(|| VerifyError::IoError(format!("failed to get file size: {}", path)))?;

  if size > max_bytes {
    warn!(
        path = %path,
        size = size,
        limit = max_bytes,
        "file exceeds size limit"
    );
    return Err(VerifyError::FileTooLarge {
      size,
      limit: max_bytes,
    });
  }

  debug!(path = %path, size = size, "size check passed");
  Ok(size)
}

/// Run all verification checks in order: size, hash, JAR structure, metadata.
pub fn full_verify(
  path: &str,
  expected_sha512: &str,
  max_size: u64,
  fs: &dyn FileSystem,
  ar: &dyn ArchiveReader,
) -> Result<VerifiedMod, VerifyError> {
  info!(path = %path, "starting full download verification");

  let size_bytes = verify_size(path, max_size, fs)?;
  let sha512 = verify_sha512(path, expected_sha512, fs)?;
  verify_jar_structure(path, fs, ar)?;
  let mod_info = verify_mod_metadata(path, ar)?;

  info!(
      path = %path,
      mod_id = %mod_info.id,
      sha512 = %sha512,
      size = size_bytes,
      "download verification passed"
  );

  Ok(VerifiedMod {
    path: path.to_string(),
    mod_info,
    sha512,
    size_bytes,
  })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
  use super::*;
  use crate::test_support::{NativeArchive, NativeFs};
  use sha2::{Digest, Sha512};
  use std::io::Write;
  use tempfile::TempDir;

  fn create_test_fabric_jar(dir: &std::path::Path, filename: &str, mod_id: &str) -> String {
    let jar_path = dir.join(filename);
    let file = std::fs::File::create(&jar_path).expect("create jar file");
    let mut zip = zip::ZipWriter::new(file);

    let options =
      zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    let json =
      format!(r#"{{"id": "{mod_id}", "version": "1.0.0", "name": "{mod_id}", "depends": {{}}}}"#);
    zip
      .start_file("fabric.mod.json", options)
      .expect("start file in zip");
    zip.write_all(json.as_bytes()).expect("write to zip");
    zip.finish().expect("finish zip");

    jar_path.display().to_string()
  }

  fn create_test_forge_jar(dir: &std::path::Path, filename: &str, mod_id: &str) -> String {
    let jar_path = dir.join(filename);
    let file = std::fs::File::create(&jar_path).expect("create jar file");
    let mut zip = zip::ZipWriter::new(file);

    let options =
      zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    let toml_content =
      format!("[[mods]]\nmodId = \"{mod_id}\"\nversion = \"1.0.0\"\ndisplayName = \"{mod_id}\"\n");
    zip
      .start_file("META-INF/mods.toml", options)
      .expect("start file in zip");
    zip
      .write_all(toml_content.as_bytes())
      .expect("write to zip");
    zip.finish().expect("finish zip");

    jar_path.display().to_string()
  }

  fn create_empty_jar(dir: &std::path::Path, filename: &str) -> String {
    let jar_path = dir.join(filename);
    let file = std::fs::File::create(&jar_path).expect("create jar file");
    let mut zip = zip::ZipWriter::new(file);

    let options =
      zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    zip
      .start_file("com/example/Main.class", options)
      .expect("start file");
    zip.write_all(b"fake class data").expect("write");
    zip.finish().expect("finish zip");

    jar_path.display().to_string()
  }

  fn compute_sha512(path: &str) -> String {
    let data = std::fs::read(path).expect("read file");
    let mut hasher = Sha512::new();
    hasher.update(&data);
    format!("{:x}", hasher.finalize())
  }

  #[test]
  fn verify_sha512_correct_hash() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("testfile.bin");
    std::fs::write(&path, b"hello world").unwrap();
    let p = path.display().to_string();

    let expected = compute_sha512(&p);
    let result = verify_sha512(&p, &expected, &fs);
    assert!(result.is_ok());
    assert_eq!(result.unwrap(), expected);
  }

  #[test]
  fn verify_sha512_wrong_hash() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("testfile.bin");
    std::fs::write(&path, b"hello world").unwrap();
    let p = path.display().to_string();

    let wrong_hash = "0".repeat(128);
    let result = verify_sha512(&p, &wrong_hash, &fs);
    assert!(result.is_err());
    match result.unwrap_err() {
      VerifyError::HashMismatch { expected, actual } => {
        assert_eq!(expected, wrong_hash);
        assert_ne!(actual, wrong_hash);
      }
      other => panic!("expected HashMismatch, got: {other}"),
    }
  }

  #[test]
  fn test_hash_format_validation_too_short() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("testfile.bin");
    std::fs::write(&path, b"hello world").unwrap();
    let p = path.display().to_string();

    let result = verify_sha512(&p, "deadbeef", &fs);
    assert!(result.is_err());
  }

  #[test]
  fn verify_jar_valid_zip() {
    let fs = NativeFs;
    let ar = NativeArchive;
    let tmp = TempDir::new().unwrap();
    let p = create_empty_jar(tmp.path(), "valid.jar");

    assert!(verify_jar_structure(&p, &fs, &ar).is_ok());
  }

  #[test]
  fn verify_jar_invalid_not_zip() {
    let fs = NativeFs;
    let ar = NativeArchive;
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("not-a-jar.jar");
    std::fs::write(&path, b"this is just plain text, not a ZIP").unwrap();
    let p = path.display().to_string();

    let result = verify_jar_structure(&p, &fs, &ar);
    assert!(result.is_err());
    match result.unwrap_err() {
      VerifyError::InvalidJar(msg) => {
        assert!(msg.contains("magic bytes"), "got: {msg}");
      }
      other => panic!("expected InvalidJar, got: {other}"),
    }
  }

  #[test]
  fn verify_mod_metadata_fabric_jar() {
    let ar = NativeArchive;
    let tmp = TempDir::new().unwrap();
    let p = create_test_fabric_jar(tmp.path(), "test-mod.jar", "test-mod");

    let result = verify_mod_metadata(&p, &ar);
    assert!(result.is_ok());
    let info = result.unwrap();
    assert_eq!(info.id, "test-mod");
    assert_eq!(info.loader, "fabric");
  }

  #[test]
  fn verify_mod_metadata_forge_jar() {
    let ar = NativeArchive;
    let tmp = TempDir::new().unwrap();
    let p = create_test_forge_jar(tmp.path(), "forge-mod.jar", "forge-mod");

    let result = verify_mod_metadata(&p, &ar);
    assert!(result.is_ok());
    let info = result.unwrap();
    assert_eq!(info.id, "forge-mod");
    assert_eq!(info.loader, "forge");
  }

  #[test]
  fn verify_mod_metadata_no_metadata() {
    let ar = NativeArchive;
    let tmp = TempDir::new().unwrap();
    let p = create_empty_jar(tmp.path(), "no-meta.jar");

    let result = verify_mod_metadata(&p, &ar);
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), VerifyError::NoModMetadata));
  }

  #[test]
  fn verify_size_under_limit() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("small.bin");
    std::fs::write(&path, b"small content").unwrap();
    let p = path.display().to_string();

    let result = verify_size(&p, 1_000_000, &fs);
    assert!(result.is_ok());
    assert_eq!(result.unwrap(), 13);
  }

  #[test]
  fn verify_size_over_limit() {
    let fs = NativeFs;
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("big.bin");
    std::fs::write(&path, vec![0u8; 1024]).unwrap();
    let p = path.display().to_string();

    let result = verify_size(&p, 512, &fs);
    assert!(result.is_err());
    match result.unwrap_err() {
      VerifyError::FileTooLarge { size, limit } => {
        assert_eq!(size, 1024);
        assert_eq!(limit, 512);
      }
      other => panic!("expected FileTooLarge, got: {other}"),
    }
  }

  #[test]
  fn full_verify_all_pass() {
    let fs = NativeFs;
    let ar = NativeArchive;
    let tmp = TempDir::new().unwrap();
    let p = create_test_fabric_jar(tmp.path(), "good-mod.jar", "good-mod");

    let hash = compute_sha512(&p);
    let size = std::fs::metadata(&p).unwrap().len();

    let result = full_verify(&p, &hash, size + 1024, &fs, &ar);
    assert!(result.is_ok());
  }

  #[test]
  fn full_verify_stops_at_first_failure() {
    let fs = NativeFs;
    let ar = NativeArchive;
    let tmp = TempDir::new().unwrap();
    let p = create_empty_jar(tmp.path(), "no-meta.jar");

    let wrong_hash = "a".repeat(128);
    let size = std::fs::metadata(&p).unwrap().len();

    let result = full_verify(&p, &wrong_hash, size + 1024, &fs, &ar);
    assert!(result.is_err());
    assert!(matches!(
      result.unwrap_err(),
      VerifyError::HashMismatch { .. }
    ));
  }

  #[test]
  fn full_verify_returns_verified_mod() {
    let fs = NativeFs;
    let ar = NativeArchive;
    let tmp = TempDir::new().unwrap();
    let p = create_test_fabric_jar(tmp.path(), "verified.jar", "verified-mod");

    let hash = compute_sha512(&p);
    let size = std::fs::metadata(&p).unwrap().len();

    let result = full_verify(&p, &hash, size + 1024, &fs, &ar).unwrap();

    assert_eq!(result.path, p);
    assert_eq!(result.mod_info.id, "verified-mod");
    assert_eq!(result.mod_info.loader, "fabric");
    assert_eq!(result.sha512, hash);
    assert_eq!(result.size_bytes, size);
  }
}
