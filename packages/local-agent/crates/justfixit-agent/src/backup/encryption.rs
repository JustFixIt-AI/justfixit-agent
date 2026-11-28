use aes_gcm::aead::{Aead, OsRng, Payload};
use aes_gcm::{AeadCore, Aes256Gcm, KeyInit};
use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};

const DEFAULT_CHUNK_SIZE: u32 = 1_048_576; // 1MB
const ENCRYPTION_FORMAT_VERSION: u8 = 2;
const ARGON2_M_COST: u32 = 19_456; // ~19MB memory
const ARGON2_T_COST: u32 = 2;
const ARGON2_P_COST: u32 = 1;

/// Build canonical AES-256-GCM AAD binding every chunk to the file's encryption
/// header, its exact chunk index, and whether it is the final chunk (#197).
/// Prevents chunk reordering, truncation, duplication, header tampering, and
/// cross-file splicing.
fn build_chunk_aad(header: &EncryptionHeader, chunk_index: u64, is_final: bool) -> [u8; 62] {
  let mut aad = [0u8; 62];
  aad[0] = header.version;
  aad[1..33].copy_from_slice(&header.salt);
  aad[33..37].copy_from_slice(&header.chunk_size.to_le_bytes());
  aad[37..45].copy_from_slice(&header.total_chunks.to_le_bytes());
  aad[45..53].copy_from_slice(&header.original_size.to_le_bytes());
  aad[53..61].copy_from_slice(&chunk_index.to_le_bytes());
  aad[61] = u8::from(is_final);
  aad
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedChunk {
  pub nonce: [u8; 12],
  pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptionHeader {
  pub version: u8,
  pub salt: [u8; 32],
  pub chunk_size: u32,
  pub total_chunks: u64,
  pub original_size: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum EncryptionError {
  #[error("key derivation failed: {0}")]
  KeyDerivation(String),
  #[error("encryption failed: {0}")]
  Encryption(String),
  #[error("decryption failed: {0}")]
  Decryption(String),
  #[error("IO error: {0}")]
  Io(#[from] std::io::Error),
}

/// Derive a 256-bit encryption key from password + salt using Argon2id.
/// Params: 19MB memory, 2 iterations, 1 parallelism (OWASP recommended).
pub fn derive_key(password: &[u8], salt: &[u8; 32]) -> Result<[u8; 32], EncryptionError> {
  let params = Params::new(ARGON2_M_COST, ARGON2_T_COST, ARGON2_P_COST, Some(32))
    .map_err(|e| EncryptionError::KeyDerivation(e.to_string()))?;
  let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

  let mut key = [0u8; 32];
  argon2
    .hash_password_into(password, salt, &mut key)
    .map_err(|e| EncryptionError::KeyDerivation(e.to_string()))?;
  Ok(key)
}

/// Generate a random 32-byte salt.
pub fn generate_salt() -> [u8; 32] {
  let mut salt = [0u8; 32];
  <OsRng as rand::RngCore>::fill_bytes(&mut OsRng, &mut salt);
  salt
}

/// Encrypt a data chunk with AES-256-GCM and explicit AAD.
pub fn encrypt_chunk_aad(
  data: &[u8],
  aad: &[u8],
  key: &[u8; 32],
) -> Result<EncryptedChunk, EncryptionError> {
  let cipher =
    Aes256Gcm::new_from_slice(key).map_err(|e| EncryptionError::Encryption(e.to_string()))?;
  let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
  let ciphertext = cipher
    .encrypt(&nonce, Payload { msg: data, aad })
    .map_err(|e| EncryptionError::Encryption(e.to_string()))?;

  Ok(EncryptedChunk {
    nonce: nonce.into(),
    ciphertext,
  })
}

/// Decrypt a chunk with AES-256-GCM and explicit AAD.
pub fn decrypt_chunk_aad(
  chunk: &EncryptedChunk,
  aad: &[u8],
  key: &[u8; 32],
) -> Result<Vec<u8>, EncryptionError> {
  let cipher =
    Aes256Gcm::new_from_slice(key).map_err(|e| EncryptionError::Decryption(e.to_string()))?;
  let nonce = aes_gcm::Nonce::from_slice(&chunk.nonce);
  cipher
    .decrypt(
      nonce,
      Payload {
        msg: chunk.ciphertext.as_ref(),
        aad,
      },
    )
    .map_err(|e| EncryptionError::Decryption(e.to_string()))
}

/// Encrypt a data chunk with AES-256-GCM. Uses a random 96-bit nonce per chunk.
pub fn encrypt_chunk(data: &[u8], key: &[u8; 32]) -> Result<EncryptedChunk, EncryptionError> {
  encrypt_chunk_aad(data, &[], key)
}

/// Decrypt a chunk.
pub fn decrypt_chunk(chunk: &EncryptedChunk, key: &[u8; 32]) -> Result<Vec<u8>, EncryptionError> {
  decrypt_chunk_aad(chunk, &[], key)
}

/// Encrypt a file from path using the exact KDF `salt` that produced `key`,
/// returning header + AAD-bound encrypted chunks (#197).
/// Reads file in 1MB chunks for memory efficiency.
pub fn encrypt_file_with_salt(
  path: &std::path::Path,
  key: &[u8; 32],
  salt: [u8; 32],
) -> Result<(EncryptionHeader, Vec<EncryptedChunk>), EncryptionError> {
  let meta = std::fs::symlink_metadata(path)?;
  if meta.file_type().is_symlink() || !meta.file_type().is_file() {
    return Err(EncryptionError::Io(std::io::Error::new(
      std::io::ErrorKind::InvalidInput,
      "refusing to encrypt symlink or non-regular file",
    )));
  }
  let mut opts = std::fs::OpenOptions::new();
  opts.read(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.custom_flags(libc::O_NOFOLLOW);
  }
  let mut file = opts.open(path)?;
  let file_meta = file.metadata()?;
  if !file_meta.file_type().is_file() {
    return Err(EncryptionError::Io(std::io::Error::new(
      std::io::ErrorKind::InvalidInput,
      "refusing to encrypt non-regular file",
    )));
  }
  let original_size = file_meta.len();
  let chunk_size = DEFAULT_CHUNK_SIZE;
  let total_chunks = if original_size == 0 {
    1
  } else {
    original_size.div_ceil(chunk_size as u64)
  };

  let header = EncryptionHeader {
    version: ENCRYPTION_FORMAT_VERSION,
    salt,
    chunk_size,
    total_chunks,
    original_size,
  };

  let mut chunks = Vec::with_capacity(usize::try_from(total_chunks).unwrap_or(0).min(1024));
  let mut buf = vec![0u8; chunk_size as usize];
  let mut total_bytes_read: u64 = 0;

  loop {
    let bytes_read = read_exact_or_eof(&mut file, &mut buf)?;
    if bytes_read == 0 {
      if chunks.is_empty() {
        // Empty file: encrypt an empty final chunk so total_chunks == 1
        let aad = build_chunk_aad(&header, 0, true);
        chunks.push(encrypt_chunk_aad(&[], &aad, key)?);
      }
      break;
    }
    total_bytes_read = total_bytes_read.saturating_add(bytes_read as u64);
    let idx = chunks.len() as u64;
    let is_final = idx + 1 == total_chunks;
    let aad = build_chunk_aad(&header, idx, is_final);
    chunks.push(encrypt_chunk_aad(&buf[..bytes_read], &aad, key)?);
  }

  if chunks.len() as u64 != header.total_chunks || total_bytes_read != header.original_size {
    return Err(EncryptionError::Encryption(
      "file size changed while reading for encryption".into(),
    ));
  }

  Ok((header, chunks))
}

/// Encrypt a file from path with a freshly generated salt (for callers using a
/// raw symmetric key directly). Password-based callers MUST use
/// [`encrypt_file_with_salt`] with the exact KDF salt.
pub fn encrypt_file(
  path: &std::path::Path,
  key: &[u8; 32],
) -> Result<(EncryptionHeader, Vec<EncryptedChunk>), EncryptionError> {
  encrypt_file_with_salt(path, key, generate_salt())
}

/// Decrypt chunks back to original data, authenticating header metadata,
/// exact chunk count, chunk ordering, and final-chunk marker (#197).
pub fn decrypt_to_bytes(
  header: &EncryptionHeader,
  chunks: &[EncryptedChunk],
  key: &[u8; 32],
) -> Result<Vec<u8>, EncryptionError> {
  if header.version != ENCRYPTION_FORMAT_VERSION {
    return Err(EncryptionError::Decryption(format!(
      "unsupported backup encryption format version {} (expected {})",
      header.version, ENCRYPTION_FORMAT_VERSION
    )));
  }
  if chunks.len() as u64 != header.total_chunks || header.total_chunks == 0 {
    return Err(EncryptionError::Decryption(format!(
      "chunk count mismatch: header claims {}, got {}",
      header.total_chunks,
      chunks.len()
    )));
  }
  // Validate claimed original_size against actual ciphertext bytes BEFORE
  // allocating to prevent pre-authentication OOM / abort DoS (#197).
  let aes_gcm_tag_len: usize = 16;
  let mut max_plaintext_bytes: u64 = 0;
  for chunk in chunks {
    if chunk.ciphertext.len() < aes_gcm_tag_len {
      return Err(EncryptionError::Decryption(
        "truncated ciphertext chunk (shorter than AEAD tag)".into(),
      ));
    }
    max_plaintext_bytes =
      max_plaintext_bytes.saturating_add((chunk.ciphertext.len() - aes_gcm_tag_len) as u64);
  }
  if header.original_size != max_plaintext_bytes {
    return Err(EncryptionError::Decryption(format!(
      "header original_size ({}) does not match ciphertext length ({})",
      header.original_size, max_plaintext_bytes
    )));
  }

  let alloc_cap = usize::try_from(max_plaintext_bytes).map_err(|_| {
    EncryptionError::Decryption("backup size exceeds platform address space".into())
  })?;
  let mut result = Vec::with_capacity(alloc_cap);
  for (i, chunk) in chunks.iter().enumerate() {
    let idx = i as u64;
    let is_final = idx + 1 == header.total_chunks;
    let aad = build_chunk_aad(header, idx, is_final);
    let plaintext = decrypt_chunk_aad(chunk, &aad, key)?;
    result.extend_from_slice(&plaintext);
  }
  if result.len() as u64 != header.original_size {
    return Err(EncryptionError::Decryption(format!(
      "decrypted size mismatch: header claims {}, got {}",
      header.original_size,
      result.len()
    )));
  }
  Ok(result)
}

/// Read up to `buf.len()` bytes, returning actual bytes read.
fn read_exact_or_eof(
  reader: &mut impl std::io::Read,
  buf: &mut [u8],
) -> Result<usize, std::io::Error> {
  let mut total = 0;
  while total < buf.len() {
    match reader.read(&mut buf[total..])? {
      0 => break,
      n => total += n,
    }
  }
  Ok(total)
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::io::Write;

  #[test]
  fn derive_key_deterministic() {
    let password = b"correct horse battery staple";
    let salt = [42u8; 32];
    let key1 = derive_key(password, &salt).unwrap();
    let key2 = derive_key(password, &salt).unwrap();
    assert_eq!(key1, key2);
  }

  #[test]
  fn derive_key_different_passwords() {
    let salt = [1u8; 32];
    let key1 = derive_key(b"password-a", &salt).unwrap();
    let key2 = derive_key(b"password-b", &salt).unwrap();
    assert_ne!(key1, key2);
  }

  #[test]
  fn derive_key_different_salts() {
    let password = b"same-password";
    let key1 = derive_key(password, &[1u8; 32]).unwrap();
    let key2 = derive_key(password, &[2u8; 32]).unwrap();
    assert_ne!(key1, key2);
  }

  #[test]
  fn encrypt_decrypt_round_trip() {
    let key = [0xABu8; 32];
    let data = b"Hello, justfixit.AI encryption!";
    let chunk = encrypt_chunk(data, &key).unwrap();
    let decrypted = decrypt_chunk(&chunk, &key).unwrap();
    assert_eq!(&decrypted, data);
  }

  #[test]
  fn encrypt_decrypt_empty_data() {
    let key = [0xCDu8; 32];
    let chunk = encrypt_chunk(&[], &key).unwrap();
    let decrypted = decrypt_chunk(&chunk, &key).unwrap();
    assert!(decrypted.is_empty());
  }

  #[test]
  fn encrypt_decrypt_single_byte() {
    let key = [0xEFu8; 32];
    let data = [0x42u8];
    let chunk = encrypt_chunk(&data, &key).unwrap();
    let decrypted = decrypt_chunk(&chunk, &key).unwrap();
    assert_eq!(decrypted, data);
  }

  #[test]
  fn encrypt_decrypt_large_chunk() {
    let key = [0x11u8; 32];
    let data: Vec<u8> = (0..DEFAULT_CHUNK_SIZE as usize)
      .map(|i| (i % 256) as u8)
      .collect();
    let chunk = encrypt_chunk(&data, &key).unwrap();
    let decrypted = decrypt_chunk(&chunk, &key).unwrap();
    assert_eq!(decrypted, data);
  }

  #[test]
  fn tampered_ciphertext_fails() {
    let key = [0x22u8; 32];
    let data = b"sensitive data";
    let mut chunk = encrypt_chunk(data, &key).unwrap();
    // Flip a byte in the ciphertext
    if let Some(byte) = chunk.ciphertext.get_mut(0) {
      *byte ^= 0xFF;
    }
    let result = decrypt_chunk(&chunk, &key);
    assert!(result.is_err());
  }

  #[test]
  fn wrong_key_fails() {
    let key1 = [0x33u8; 32];
    let key2 = [0x44u8; 32];
    let data = b"secret message";
    let chunk = encrypt_chunk(data, &key1).unwrap();
    let result = decrypt_chunk(&chunk, &key2);
    assert!(result.is_err());
  }

  #[test]
  fn encrypt_file_round_trip() {
    let dir = tempfile::TempDir::new().unwrap();
    let file_path = dir.path().join("test.txt");
    let content = b"File content for encryption test";
    std::fs::write(&file_path, content).unwrap();

    let key = [0x55u8; 32];
    let (header, chunks) = encrypt_file(&file_path, &key).unwrap();
    assert_eq!(header.original_size, content.len() as u64);
    assert_eq!(header.version, ENCRYPTION_FORMAT_VERSION);

    let decrypted = decrypt_to_bytes(&header, &chunks, &key).unwrap();
    assert_eq!(decrypted, content);
  }

  #[test]
  fn aad_rejects_chunk_reorder_truncation_and_header_tamper() {
    let dir = tempfile::TempDir::new().unwrap();
    let file_path = dir.path().join("multi.bin");
    let size = (DEFAULT_CHUNK_SIZE as usize) + 128;
    let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    std::fs::write(&file_path, &data).unwrap();

    let salt = generate_salt();
    let key = derive_key(b"strong-passphrase", &salt).unwrap();
    let (header, chunks) = encrypt_file_with_salt(&file_path, &key, salt).unwrap();
    assert_eq!(header.salt, salt, "header salt must match KDF salt");
    assert_eq!(chunks.len(), 2);

    // Re-deriving key from header.salt decrypts cleanly
    let recovered_key = derive_key(b"strong-passphrase", &header.salt).unwrap();
    assert_eq!(
      decrypt_to_bytes(&header, &chunks, &recovered_key).unwrap(),
      data
    );

    // Reordering chunks must fail AEAD authentication
    let swapped = vec![chunks[1].clone(), chunks[0].clone()];
    assert!(decrypt_to_bytes(&header, &swapped, &recovered_key).is_err());

    // Truncating final chunk must fail
    let mut trunc_header = header.clone();
    trunc_header.total_chunks = 1;
    assert!(decrypt_to_bytes(&trunc_header, &chunks[..1], &recovered_key).is_err());

    // Tampering with header.original_size (including forged u64::MAX OOM DoS) must fail cleanly
    let mut bad_header = header.clone();
    bad_header.original_size -= 1;
    assert!(decrypt_to_bytes(&bad_header, &chunks, &recovered_key).is_err());

    let mut oom_header = header.clone();
    oom_header.original_size = u64::MAX;
    assert!(decrypt_to_bytes(&oom_header, &chunks, &recovered_key).is_err());

    // Legacy unauthenticated v1 / unknown v3 headers must be rejected
    let mut v1_header = header.clone();
    v1_header.version = 1;
    assert!(decrypt_to_bytes(&v1_header, &chunks, &recovered_key).is_err());
    let mut v3_header = header.clone();
    v3_header.version = 3;
    assert!(decrypt_to_bytes(&v3_header, &chunks, &recovered_key).is_err());
  }

  #[test]
  fn encrypt_file_chunked() {
    let dir = tempfile::TempDir::new().unwrap();
    let file_path = dir.path().join("large.bin");

    // Write 2.5 MB — should produce 3 chunks with 1MB chunk size
    let size = (DEFAULT_CHUNK_SIZE as usize) * 2 + DEFAULT_CHUNK_SIZE as usize / 2;
    let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    {
      let mut f = std::fs::File::create(&file_path).unwrap();
      f.write_all(&data).unwrap();
    }

    let key = [0x66u8; 32];
    let (header, chunks) = encrypt_file(&file_path, &key).unwrap();
    assert_eq!(header.total_chunks, 3);
    assert_eq!(chunks.len(), 3);

    let decrypted = decrypt_to_bytes(&header, &chunks, &key).unwrap();
    assert_eq!(decrypted, data);
  }

  #[test]
  fn each_chunk_has_unique_nonce() {
    let key = [0x77u8; 32];
    let data = [0u8; 64];
    let chunks: Vec<EncryptedChunk> = (0..10)
      .map(|_| encrypt_chunk(&data, &key).unwrap())
      .collect();

    for i in 0..chunks.len() {
      for j in (i + 1)..chunks.len() {
        assert_ne!(
          chunks[i].nonce, chunks[j].nonce,
          "nonce collision between chunk {i} and {j}"
        );
      }
    }
  }

  #[test]
  fn encrypt_empty_file() {
    let dir = tempfile::TempDir::new().unwrap();
    let file_path = dir.path().join("empty.bin");
    std::fs::write(&file_path, &[]).unwrap();

    let key = [0x88u8; 32];
    let (header, chunks) = encrypt_file(&file_path, &key).unwrap();
    assert_eq!(header.original_size, 0);
    assert_eq!(header.total_chunks, 1);
    assert_eq!(chunks.len(), 1);

    let decrypted = decrypt_to_bytes(&header, &chunks, &key).unwrap();
    assert!(decrypted.is_empty());
  }

  #[test]
  fn generate_salt_is_random() {
    let salt1 = generate_salt();
    let salt2 = generate_salt();
    assert_ne!(salt1, salt2, "two salts should be different");
  }
}
