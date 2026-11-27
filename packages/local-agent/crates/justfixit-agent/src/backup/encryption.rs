use aes_gcm::aead::{Aead, OsRng};
use aes_gcm::{AeadCore, Aes256Gcm, KeyInit};
use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};

const DEFAULT_CHUNK_SIZE: u32 = 1_048_576; // 1MB
const ARGON2_M_COST: u32 = 19_456; // ~19MB memory
const ARGON2_T_COST: u32 = 2;
const ARGON2_P_COST: u32 = 1;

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

/// Encrypt a data chunk with AES-256-GCM. Uses a random 96-bit nonce per chunk.
pub fn encrypt_chunk(data: &[u8], key: &[u8; 32]) -> Result<EncryptedChunk, EncryptionError> {
  let cipher =
    Aes256Gcm::new_from_slice(key).map_err(|e| EncryptionError::Encryption(e.to_string()))?;
  let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
  let ciphertext = cipher
    .encrypt(&nonce, data)
    .map_err(|e| EncryptionError::Encryption(e.to_string()))?;

  Ok(EncryptedChunk {
    nonce: nonce.into(),
    ciphertext,
  })
}

/// Decrypt a chunk.
pub fn decrypt_chunk(chunk: &EncryptedChunk, key: &[u8; 32]) -> Result<Vec<u8>, EncryptionError> {
  let cipher =
    Aes256Gcm::new_from_slice(key).map_err(|e| EncryptionError::Decryption(e.to_string()))?;
  let nonce = aes_gcm::Nonce::from_slice(&chunk.nonce);
  cipher
    .decrypt(nonce, chunk.ciphertext.as_ref())
    .map_err(|e| EncryptionError::Decryption(e.to_string()))
}

/// Encrypt a file from path, returning header + encrypted chunks.
/// Reads file in 1MB chunks for memory efficiency.
pub fn encrypt_file(
  path: &std::path::Path,
  key: &[u8; 32],
) -> Result<(EncryptionHeader, Vec<EncryptedChunk>), EncryptionError> {
  let metadata = std::fs::metadata(path)?;
  let original_size = metadata.len();
  let chunk_size = DEFAULT_CHUNK_SIZE;
  let total_chunks = if original_size == 0 {
    1
  } else {
    original_size.div_ceil(chunk_size as u64)
  };

  let salt = generate_salt();
  let header = EncryptionHeader {
    version: 1,
    salt,
    chunk_size,
    total_chunks,
    original_size,
  };

  let mut file = std::fs::File::open(path)?;
  let mut chunks = Vec::with_capacity(total_chunks as usize);
  let mut buf = vec![0u8; chunk_size as usize];

  loop {
    let bytes_read = read_exact_or_eof(&mut file, &mut buf)?;
    if bytes_read == 0 {
      if chunks.is_empty() {
        // Empty file: encrypt an empty chunk so total_chunks == 1
        chunks.push(encrypt_chunk(&[], key)?);
      }
      break;
    }
    chunks.push(encrypt_chunk(&buf[..bytes_read], key)?);
  }

  Ok((header, chunks))
}

/// Decrypt chunks back to original data.
pub fn decrypt_to_bytes(
  header: &EncryptionHeader,
  chunks: &[EncryptedChunk],
  key: &[u8; 32],
) -> Result<Vec<u8>, EncryptionError> {
  let mut result = Vec::with_capacity(header.original_size as usize);
  for chunk in chunks {
    let plaintext = decrypt_chunk(chunk, key)?;
    result.extend_from_slice(&plaintext);
  }
  result.truncate(header.original_size as usize);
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
    assert_eq!(header.version, 1);

    let decrypted = decrypt_to_bytes(&header, &chunks, &key).unwrap();
    assert_eq!(decrypted, content);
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
