//! Hybrid Post-Quantum (`ML-DSA-87` FIPS 204 + `ECDSA P-384` / `SHA-384`) v2
//! dual-signature engine (`ADR-019` Phase 2).
//!
//! Responsibilities & security invariants:
//! - Pure-Rust `fips204` (`ml-dsa-87`, MIT/Apache-2.0, zero C/NASM) paired with
//!   `ring` (`ECDSA_P384_SHA384_ASN1` / `ECDSA_P384_SHA384_ASN1_SIGNING`), keeping
//!   Windows MSVC CI (`windows-lab-verify`) free of CMake/NASM build requirements.
//! - Byte-for-byte wire interoperability with TypeScript `@justfixit/signing`
//!   (`packages/signing/src/hybrid-v2.ts`) verified via shared deterministic golden
//!   vectors in `fixtures/crypto/hybrid-v2-golden-vectors.json`:
//!   - `p384_spki_b64`: exact 120-byte DER SPKI (`23-byte P-384 SPKI header` +
//!     `97-byte uncompressed SEC1 point 0x04 || X(48) || Y(48)`).
//!   - `ml_dsa_87_pub_b64`: exact raw 2,592-byte FIPS 204 ML-DSA-87 public key.
//!   - `p384_sig`: base64 ASN.1 DER ECDSA P-384 / SHA-384 signature.
//!   - `ml_dsa_87_sig`: base64 4,627-byte FIPS 204 ML-DSA-87 signature with empty
//!     context `&[]` (matching Node.js / OpenSSL 3.5 default).
//! - Mandatory conjunction: `verify_hybrid_v2` verifies **BOTH** `ECDSA P-384`
//!   AND `ML-DSA-87` over `domain.as_prefix() || payload` and fails closed on any
//!   version, algorithm, digest, key ID, domain, length, or signature mismatch.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD as BASE64_URL};
use fips204::ml_dsa_87;
use fips204::traits::{SerDes, Signer as FipsSigner, Verifier as FipsVerifier};
use ring::rand::SystemRandom;
use ring::signature::{
  ECDSA_P384_SHA384_ASN1, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair, UnparsedPublicKey,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Canonical hybrid v2 combiner identifier (`ADR-019` §3.2).
pub const HYBRID_V2_ALG: &str = "ml-dsa-87+ecdsa-p384-sha384";

/// Canonical digest identifier for the v2 envelope (`ADR-019` §3.2).
pub const HYBRID_V2_DIGEST_ALG: &str = "sha384";

/// Canonical envelope version number (`ADR-019` §3.2).
pub const HYBRID_V2_SIG_VERSION: u32 = 2;

/// Raw NIST FIPS 204 ML-DSA-87 public key length in bytes.
pub const ML_DSA_87_PUBLIC_KEY_BYTES: usize = ml_dsa_87::PK_LEN;

/// Raw NIST FIPS 204 ML-DSA-87 signature length in bytes (`4,627`).
pub const ML_DSA_87_SIGNATURE_BYTES: usize = ml_dsa_87::SIG_LEN;

/// Exact 23-byte ASN.1 DER SubjectPublicKeyInfo header for EC `secp384r1` (`P-384`).
pub const P384_SPKI_PREFIX: [u8; 23] = [
  0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
  0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
];

/// Raw SEC1 uncompressed P-384 public point length (`0x04 || X(48) || Y(48)`).
pub const P384_RAW_POINT_BYTES: usize = 97;

/// Exact DER SPKI length for an uncompressed P-384 public key (`23 + 97 = 120`).
pub const P384_SPKI_DER_BYTES: usize = P384_SPKI_PREFIX.len() + P384_RAW_POINT_BYTES;

/// Maximum permitted size (`16 KiB`) for an encoded v2 signature header or detached JSON file.
pub const MAX_ENVELOPE_V2_HEADER_BYTES: usize = 16 * 1024;

/// Strict domain-separation prefix for v1 Ed25519 remote security policy signatures.
/// Must match TypeScript `SECURITY_POLICY_SIG_DOMAIN_V1` byte-for-byte.
pub const SECURITY_POLICY_SIG_DOMAIN_V1: &[u8] = b"justfixit-security-policy-v1\n";

/// Strict domain-separation prefix for v1 Ed25519 revocation manifest signatures.
/// Must match TypeScript `REVOCATIONS_SIG_DOMAIN_V1` byte-for-byte.
pub const REVOCATIONS_SIG_DOMAIN_V1: &[u8] = b"justfixit-revocations-v1\n";

/// Maximum permitted UTF-8 byte length (`256 KiB`) for a signed remote `security_policy.toml`.
pub const MAX_SECURITY_POLICY_BYTES: usize = 256 * 1024;

const MIN_P384_DER_SIG_BYTES: usize = 8;
const MAX_P384_DER_SIG_BYTES: usize = 128;

/// Strict domain-separation namespaces for all 8 v2 classes (7 artifact classes + trust rotation, `ADR-019` §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HybridDomain {
  /// JFX repair package canonical bytes (`justfixit-jfx-v2\n`).
  Jfx,
  /// Signed catalog index `catalog.json` (`justfixit-catalog-v2\n`).
  Catalog,
  /// Signed compressed `.jfxsig.gz` signature pack (`justfixit-sigpack-v2\n`).
  Sigpack,
  /// Signed desktop remote config `GET /config/desktop.json` (`justfixit-remote-config-v2\n`).
  RemoteConfig,
  /// Signed desktop release/updater manifest `manifest.json` (`justfixit-manifest-v2\n`).
  Manifest,
  /// Signed remote security policy `GET /config/v1/security-policy.toml` (`justfixit-security-policy-v2\n`).
  SecurityPolicy,
  /// Signed revocation manifest `revocations.json` (`justfixit-revocations-v2\n`).
  Revocations,
  /// Signed v2 trust-key rotation payload (`justfixit-trust-rotation-v2\n`).
  TrustRotation,
}

impl HybridDomain {
  /// Exact UTF-8 domain-separation prefix prepended ahead of raw payload bytes.
  /// Must match TypeScript `HYBRID_V2_DOMAINS` byte-for-byte.
  pub const fn as_prefix(self) -> &'static [u8] {
    match self {
      Self::Jfx => b"justfixit-jfx-v2\n",
      Self::Catalog => b"justfixit-catalog-v2\n",
      Self::Sigpack => b"justfixit-sigpack-v2\n",
      Self::RemoteConfig => b"justfixit-remote-config-v2\n",
      Self::Manifest => b"justfixit-manifest-v2\n",
      Self::SecurityPolicy => b"justfixit-security-policy-v2\n",
      Self::Revocations => b"justfixit-revocations-v2\n",
      Self::TrustRotation => b"justfixit-trust-rotation-v2\n",
    }
  }
}

/// Wire format for a hybrid `ML-DSA-87 + ECDSA P-384 (SHA-384)` v2 dual-signature envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureEnvelopeV2 {
  pub sig_version: u32,
  pub hybrid_alg: String,
  pub key_id: String,
  pub digest_alg: String,
  /// Standard base64-encoded ASN.1 DER ECDSA P-384 / SHA-384 signature.
  pub p384_sig: String,
  /// Standard base64-encoded 4,627-byte NIST FIPS 204 ML-DSA-87 signature.
  pub ml_dsa_87_sig: String,
}

/// Trusted public key bundle used to verify a [`SignatureEnvelopeV2`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridPublicKeyV2 {
  pub key_id: String,
  /// Standard base64-encoded 120-byte P-384 DER SPKI (`P384_SPKI_PREFIX || raw_point_97`).
  pub p384_spki_b64: String,
  /// Standard base64-encoded raw 2,592-byte FIPS 204 ML-DSA-87 public key.
  pub ml_dsa_87_pub_b64: String,
}

/// Cryptographic signature verification policy governing legacy v1 Ed25519 vs
/// hybrid v2 (`ML-DSA-87 + ECDSA P-384 / SHA-384`) enforcement (`ADR-019`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum SignatureVerificationPolicy {
  /// Fail closed unless a valid hybrid v2 dual signature (`ML-DSA-87 + ECDSA P-384`)
  /// verifies against a trusted hybrid v2 key. Legacy v1-only artifacts are rejected.
  HybridV2Required,
  /// Controlled transition policy accepting legacy v1 Ed25519 artifacts ONLY when
  /// no hybrid v2 signature material is present.
  ///
  /// Anti-downgrade invariant: whenever an artifact carries a v2 signature envelope
  /// (or `content_hash_sha384` marker) and `require_v2_when_present` is `true`
  /// (or trusted hybrid v2 keys are configured), full hybrid v2 verification MUST
  /// succeed — corrupt, forged, stripped, or cross-domain v2 envelopes always fail
  /// closed rather than falling back to v1.
  DualTransition {
    /// Enforce hybrid v2 verification whenever v2 signature material is present.
    #[serde(default = "default_require_v2_when_present")]
    require_v2_when_present: bool,
  },
}

const fn default_require_v2_when_present() -> bool {
  true
}

impl SignatureVerificationPolicy {
  /// Default policy derived from whether trusted hybrid v2 public keys are configured:
  /// - Non-empty hybrid key set -> [`Self::HybridV2Required`]
  /// - Empty hybrid key set -> [`Self::DualTransition`] with `require_v2_when_present: true`
  pub const fn default_for_hybrid_keys(trusted_v2_keys: &[HybridPublicKeyV2]) -> Self {
    if trusted_v2_keys.is_empty() {
      Self::DualTransition {
        require_v2_when_present: true,
      }
    } else {
      Self::HybridV2Required
    }
  }

  /// Returns `true` if this policy unconditionally requires hybrid v2 signatures.
  pub const fn requires_hybrid_v2(self) -> bool {
    matches!(self, Self::HybridV2Required)
  }
}

/// Typed representation of a JFX package `signatures` block supporting both v1
/// Ed25519 fields and additive v2 hybrid PQC fields (`ADR-019` Phase 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signatures {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub vendor: Option<JfxV1SignatureEntry>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub platform: Option<JfxV1SignatureEntry>,
  pub content_hash: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub content_hash_sha384: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub signature_format: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub v2: Option<SignatureEnvelopeV2>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub v2_vendor: Option<SignatureEnvelopeV2>,
}

/// Legacy v1 Ed25519 signature entry inside `signatures.platform` / `signatures.vendor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JfxV1SignatureEntry {
  pub signer: String,
  pub signature: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub certificate: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub key_id: Option<String>,
}

/// In-memory hybrid v2 signing key pair with zeroized private material.
pub struct HybridKeyPairV2 {
  key_id: String,
  p384_pkcs8: Zeroizing<Vec<u8>>,
  ml_dsa_sk: Zeroizing<[u8; ml_dsa_87::SK_LEN]>,
  public_key: HybridPublicKeyV2,
}

impl std::fmt::Debug for HybridKeyPairV2 {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("HybridKeyPairV2")
      .field("key_id", &self.key_id)
      .field("public_key", &self.public_key)
      .field("p384_pkcs8", &"<redacted>")
      .field("ml_dsa_sk", &"<redacted>")
      .finish()
  }
}

impl HybridKeyPairV2 {
  /// Generate a fresh hybrid v2 (`ML-DSA-87 + ECDSA P-384`) key pair using OS randomness.
  pub fn generate(key_id: &str) -> Result<Self, HybridV2Error> {
    validate_key_id(key_id)?;
    let rng = SystemRandom::new();
    let pkcs8_doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng)
      .map_err(|_| HybridV2Error::SigningFailed("P-384 key generation failed".into()))?;
    let p384_pair =
      EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, pkcs8_doc.as_ref(), &rng)
        .map_err(|_| HybridV2Error::SigningFailed("P-384 PKCS#8 parse failed".into()))?;
    let raw_point = p384_pair.public_key().as_ref();
    let p384_spki_b64 = p384_spki_b64_from_raw_point(raw_point)?;

    let (ml_public, ml_secret) = ml_dsa_87::try_keygen()
      .map_err(|e| HybridV2Error::SigningFailed(format!("ML-DSA-87 key generation failed: {e}")))?;
    let ml_pub_bytes = ml_public.into_bytes();
    let ml_sec_bytes = Zeroizing::new(ml_secret.into_bytes());

    let public_key = HybridPublicKeyV2 {
      key_id: key_id.to_string(),
      p384_spki_b64,
      ml_dsa_87_pub_b64: BASE64_STD.encode(ml_pub_bytes),
    };

    Ok(Self {
      key_id: key_id.to_string(),
      p384_pkcs8: Zeroizing::new(pkcs8_doc.as_ref().to_vec()),
      ml_dsa_sk: ml_sec_bytes,
      public_key,
    })
  }

  /// Return the public half of this key pair.
  pub const fn public_key(&self) -> &HybridPublicKeyV2 {
    &self.public_key
  }

  /// Return this key pair's `key_id`.
  pub fn key_id(&self) -> &str {
    &self.key_id
  }
}

/// Errors returned by hybrid v2 signing, parsing, and verification.
#[derive(Debug, thiserror::Error)]
pub enum HybridV2Error {
  #[error("no trusted hybrid v2 public keys configured")]
  NoTrustedKeys,

  #[error("invalid hybrid v2 envelope: {0}")]
  InvalidEnvelope(String),

  #[error("invalid hybrid v2 public key: {0}")]
  InvalidPublicKey(String),

  #[error("untrusted hybrid v2 key_id: {0}")]
  UntrustedKeyId(String),

  #[error("ECDSA P-384 signature verification failed (mandatory hybrid conjunction)")]
  P384SignatureInvalid,

  #[error("ML-DSA-87 signature verification failed (mandatory hybrid conjunction)")]
  MlDsa87SignatureInvalid,

  #[error("hybrid v2 content_hash_sha384 mismatch: {0}")]
  ContentHashMismatch(String),

  #[error("hybrid v2 signing failed: {0}")]
  SigningFailed(String),
}

/// Validate `key_id` syntax (`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`).
pub fn validate_key_id(key_id: &str) -> Result<(), HybridV2Error> {
  let bytes = key_id.as_bytes();
  if bytes.is_empty()
    || bytes.len() > 128
    || !bytes[0].is_ascii_alphanumeric()
    || !bytes
      .iter()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
  {
    return Err(HybridV2Error::InvalidEnvelope(format!(
      "invalid key_id '{key_id}'"
    )));
  }
  Ok(())
}

/// Construct the canonical metadata-bound byte payload signed for
/// `GET /config/v1/security-policy.toml`:
///
///   `{policy_version}\n{issued_at_unix}\n{expires_at_unix}\n` || `raw_toml`
///
/// Enforces positive bounds (`policy_version >= 1`, `issued_at_unix > 0`,
/// `expires_at_unix > issued_at_unix`), non-empty UTF-8 TOML `<= 256 KiB`, and
/// zero NUL bytes. Must match TypeScript `buildSecurityPolicySignedPayload`
/// byte-for-byte.
pub fn build_security_policy_signed_payload(
  policy_version: u64,
  issued_at_unix: u64,
  expires_at_unix: u64,
  raw_toml: &[u8],
) -> Result<Vec<u8>, HybridV2Error> {
  if policy_version < 1 {
    return Err(HybridV2Error::InvalidEnvelope(
      "security policy policy_version must be >= 1".into(),
    ));
  }
  if issued_at_unix == 0 {
    return Err(HybridV2Error::InvalidEnvelope(
      "security policy issued_at_unix must be > 0".into(),
    ));
  }
  if expires_at_unix <= issued_at_unix {
    return Err(HybridV2Error::InvalidEnvelope(
      "security policy expires_at_unix must be > issued_at_unix".into(),
    ));
  }
  if raw_toml.is_empty() || raw_toml.len() > MAX_SECURITY_POLICY_BYTES {
    return Err(HybridV2Error::InvalidEnvelope(format!(
      "security policy TOML size {} out of bounds (1..={MAX_SECURITY_POLICY_BYTES})",
      raw_toml.len()
    )));
  }
  if raw_toml.contains(&0) {
    return Err(HybridV2Error::InvalidEnvelope(
      "security policy TOML must not contain NUL bytes".into(),
    ));
  }
  if std::str::from_utf8(raw_toml).is_err() {
    return Err(HybridV2Error::InvalidEnvelope(
      "security policy TOML must be valid UTF-8".into(),
    ));
  }

  let header = format!("{policy_version}\n{issued_at_unix}\n{expires_at_unix}\n");
  let mut out = Vec::with_capacity(header.len().saturating_add(raw_toml.len()));
  out.extend_from_slice(header.as_bytes());
  out.extend_from_slice(raw_toml);
  Ok(out)
}

/// Construct the exact v1 Ed25519 domain-separated signing input for
/// `GET /config/v1/security-policy.toml`:
///
///   `justfixit-security-policy-v1\n` || `build_security_policy_signed_payload(...)`
///
/// Must match TypeScript `buildSecurityPolicyV1SigningInput` byte-for-byte.
pub fn build_security_policy_v1_signing_input(
  policy_version: u64,
  issued_at_unix: u64,
  expires_at_unix: u64,
  raw_toml: &[u8],
) -> Result<Vec<u8>, HybridV2Error> {
  let payload = build_security_policy_signed_payload(
    policy_version,
    issued_at_unix,
    expires_at_unix,
    raw_toml,
  )?;
  let mut out = Vec::with_capacity(
    SECURITY_POLICY_SIG_DOMAIN_V1
      .len()
      .saturating_add(payload.len()),
  );
  out.extend_from_slice(SECURITY_POLICY_SIG_DOMAIN_V1);
  out.extend_from_slice(&payload);
  Ok(out)
}

/// Build the exact domain-separated byte input signed by both algorithms:
/// `domain.as_prefix() || payload`.
pub fn build_hybrid_v2_signing_input(domain: HybridDomain, payload: &[u8]) -> Vec<u8> {
  let prefix = domain.as_prefix();
  let mut out = Vec::with_capacity(prefix.len().saturating_add(payload.len()));
  out.extend_from_slice(prefix);
  out.extend_from_slice(payload);
  out
}

/// Extract the 97-byte uncompressed SEC1 P-384 public key point (`0x04 || X || Y`)
/// from a base64-encoded 120-byte DER SPKI (`p384_spki_b64`).
///
/// Fails closed unless the decoded DER is exactly 120 bytes, starts with the exact
/// 23-byte `P384_SPKI_PREFIX`, and the 97-byte payload begins with `0x04`.
pub fn extract_p384_raw_point_from_spki(p384_spki_b64: &str) -> Result<[u8; 97], HybridV2Error> {
  let der = BASE64_STD
    .decode(p384_spki_b64)
    .map_err(|e| HybridV2Error::InvalidPublicKey(format!("invalid P-384 SPKI base64: {e}")))?;
  if der.len() != P384_SPKI_DER_BYTES {
    return Err(HybridV2Error::InvalidPublicKey(format!(
      "expected {P384_SPKI_DER_BYTES}-byte P-384 SPKI DER, got {} bytes",
      der.len()
    )));
  }
  if der[..P384_SPKI_PREFIX.len()] != P384_SPKI_PREFIX {
    return Err(HybridV2Error::InvalidPublicKey(
      "P-384 SPKI DER header does not match secp384r1 prefix".into(),
    ));
  }
  let raw_slice = &der[P384_SPKI_PREFIX.len()..];
  if raw_slice.first().copied() != Some(0x04) {
    return Err(HybridV2Error::InvalidPublicKey(
      "P-384 SEC1 point must start with 0x04 (uncompressed)".into(),
    ));
  }
  let mut point = [0u8; 97];
  point.copy_from_slice(raw_slice);
  Ok(point)
}

/// Wrap a 97-byte uncompressed SEC1 P-384 public point into canonical base64 DER SPKI.
pub fn p384_spki_b64_from_raw_point(raw_point: &[u8]) -> Result<String, HybridV2Error> {
  if raw_point.len() != P384_RAW_POINT_BYTES || raw_point[0] != 0x04 {
    return Err(HybridV2Error::InvalidPublicKey(
      "P-384 raw public point must be 97 bytes starting with 0x04".into(),
    ));
  }
  let mut der = Vec::with_capacity(P384_SPKI_DER_BYTES);
  der.extend_from_slice(&P384_SPKI_PREFIX);
  der.extend_from_slice(raw_point);
  Ok(BASE64_STD.encode(der))
}

/// Produce a hybrid v2 dual signature (`ECDSA P-384 / SHA-384` + `ML-DSA-87`)
/// over `domain.as_prefix() || payload`.
pub fn sign_hybrid_v2(
  domain: HybridDomain,
  payload: &[u8],
  keypair: &HybridKeyPairV2,
) -> Result<SignatureEnvelopeV2, HybridV2Error> {
  validate_key_id(&keypair.key_id)?;
  let signing_input = build_hybrid_v2_signing_input(domain, payload);

  let rng = SystemRandom::new();
  let p384_pair =
    EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &keypair.p384_pkcs8, &rng)
      .map_err(|_| HybridV2Error::SigningFailed("failed to load P-384 signing key".into()))?;
  let p384_sig = p384_pair
    .sign(&rng, &signing_input)
    .map_err(|_| HybridV2Error::SigningFailed("ECDSA P-384 signing failed".into()))?;

  let ml_sk = ml_dsa_87::PrivateKey::try_from_bytes(*keypair.ml_dsa_sk)
    .map_err(|e| HybridV2Error::SigningFailed(format!("failed to load ML-DSA-87 key: {e}")))?;
  // Empty FIPS 204 context `&[]` matches Node.js / OpenSSL 3.5 default.
  let ml_sig = ml_sk
    .try_sign(&signing_input, &[])
    .map_err(|e| HybridV2Error::SigningFailed(format!("ML-DSA-87 signing failed: {e}")))?;

  Ok(SignatureEnvelopeV2 {
    sig_version: HYBRID_V2_SIG_VERSION,
    hybrid_alg: HYBRID_V2_ALG.to_string(),
    key_id: keypair.key_id.clone(),
    digest_alg: HYBRID_V2_DIGEST_ALG.to_string(),
    p384_sig: BASE64_STD.encode(p384_sig.as_ref()),
    ml_dsa_87_sig: BASE64_STD.encode(ml_sig),
  })
}

/// Verify a [`SignatureEnvelopeV2`] over `domain.as_prefix() || payload` against
/// `trusted_keys`.
///
/// Enforces mandatory conjunction: BOTH `ECDSA P-384 / SHA-384` (via `ring`)
/// AND `ML-DSA-87` (via `fips204`, empty context `&[]`) MUST verify.
/// Returns the matched trusted `key_id` on success.
pub fn verify_hybrid_v2(
  domain: HybridDomain,
  payload: &[u8],
  envelope: &SignatureEnvelopeV2,
  trusted_keys: &[HybridPublicKeyV2],
) -> Result<String, HybridV2Error> {
  if trusted_keys.is_empty() {
    return Err(HybridV2Error::NoTrustedKeys);
  }
  validate_envelope_fields(envelope)?;

  let mut matched: Option<&HybridPublicKeyV2> = None;
  for key in trusted_keys {
    if key.key_id == envelope.key_id {
      if matched.is_some() {
        return Err(HybridV2Error::InvalidPublicKey(format!(
          "ambiguous duplicate trusted key_id '{}'",
          envelope.key_id
        )));
      }
      matched = Some(key);
    }
  }
  let trusted = matched.ok_or_else(|| HybridV2Error::UntrustedKeyId(envelope.key_id.clone()))?;

  let p384_raw_point = extract_p384_raw_point_from_spki(&trusted.p384_spki_b64)?;
  let ml_pub_vec = BASE64_STD
    .decode(&trusted.ml_dsa_87_pub_b64)
    .map_err(|e| HybridV2Error::InvalidPublicKey(format!("invalid ML-DSA-87 pub base64: {e}")))?;
  let ml_pub_arr: [u8; ml_dsa_87::PK_LEN] = ml_pub_vec.try_into().map_err(|v: Vec<u8>| {
    HybridV2Error::InvalidPublicKey(format!(
      "expected {ML_DSA_87_PUBLIC_KEY_BYTES}-byte ML-DSA-87 public key, got {} bytes",
      v.len()
    ))
  })?;
  let ml_pk = ml_dsa_87::PublicKey::try_from_bytes(ml_pub_arr)
    .map_err(|e| HybridV2Error::InvalidPublicKey(format!("invalid ML-DSA-87 public key: {e}")))?;

  let p384_sig = BASE64_STD
    .decode(&envelope.p384_sig)
    .map_err(|e| HybridV2Error::InvalidEnvelope(format!("invalid p384_sig base64: {e}")))?;
  if !(MIN_P384_DER_SIG_BYTES..=MAX_P384_DER_SIG_BYTES).contains(&p384_sig.len()) {
    return Err(HybridV2Error::InvalidEnvelope(format!(
      "p384_sig byte length {} out of bounds",
      p384_sig.len()
    )));
  }

  let ml_sig_vec = BASE64_STD
    .decode(&envelope.ml_dsa_87_sig)
    .map_err(|e| HybridV2Error::InvalidEnvelope(format!("invalid ml_dsa_87_sig base64: {e}")))?;
  let ml_sig_arr: [u8; ml_dsa_87::SIG_LEN] = ml_sig_vec.try_into().map_err(|v: Vec<u8>| {
    HybridV2Error::InvalidEnvelope(format!(
      "ml_dsa_87_sig must be exactly {ML_DSA_87_SIGNATURE_BYTES} bytes, got {}",
      v.len()
    ))
  })?;

  let signing_input = build_hybrid_v2_signing_input(domain, payload);

  // 1. Classical CNSA 2.0 half: ECDSA P-384 / SHA-384 (ASN.1 DER)
  let p384_pub = UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, &p384_raw_point);
  p384_pub
    .verify(&signing_input, &p384_sig)
    .map_err(|_| HybridV2Error::P384SignatureInvalid)?;

  // 2. Post-quantum FIPS 204 half: ML-DSA-87 (empty context `&[]`)
  if !ml_pk.verify(&signing_input, &ml_sig_arr, &[]) {
    return Err(HybridV2Error::MlDsa87SignatureInvalid);
  }

  Ok(envelope.key_id.clone())
}

fn validate_envelope_fields(envelope: &SignatureEnvelopeV2) -> Result<(), HybridV2Error> {
  if envelope.sig_version != HYBRID_V2_SIG_VERSION {
    return Err(HybridV2Error::InvalidEnvelope(format!(
      "unsupported sig_version {} (expected {HYBRID_V2_SIG_VERSION})",
      envelope.sig_version
    )));
  }
  if envelope.hybrid_alg != HYBRID_V2_ALG {
    return Err(HybridV2Error::InvalidEnvelope(format!(
      "unsupported hybrid_alg '{}' (expected '{HYBRID_V2_ALG}')",
      envelope.hybrid_alg
    )));
  }
  if envelope.digest_alg != HYBRID_V2_DIGEST_ALG {
    return Err(HybridV2Error::InvalidEnvelope(format!(
      "unsupported digest_alg '{}' (expected '{HYBRID_V2_DIGEST_ALG}')",
      envelope.digest_alg
    )));
  }
  validate_key_id(&envelope.key_id)?;
  Ok(())
}

/// Parse a detached JSON [`SignatureEnvelopeV2`] (e.g. `catalog.json.sig.v2` or
/// `<pack>.jfxsig.gz.sig.v2`), enforcing the strict `<= 16 KiB` ceiling.
pub fn parse_envelope_v2_json(raw: &[u8]) -> Result<SignatureEnvelopeV2, HybridV2Error> {
  if raw.is_empty() || raw.len() > MAX_ENVELOPE_V2_HEADER_BYTES {
    return Err(HybridV2Error::InvalidEnvelope(format!(
      "v2 signature envelope size {} out of bounds (1..={MAX_ENVELOPE_V2_HEADER_BYTES})",
      raw.len()
    )));
  }
  let env: SignatureEnvelopeV2 = serde_json::from_slice(raw)
    .map_err(|e| HybridV2Error::InvalidEnvelope(format!("invalid JSON envelope: {e}")))?;
  validate_envelope_fields(&env)?;
  Ok(env)
}

/// Encode a [`SignatureEnvelopeV2`] as a compact base64url (no padding) JSON string
/// suitable for `X-Config-Signature-V2`, enforcing the `<= 16 KiB` ceiling.
pub fn encode_envelope_v2_header(envelope: &SignatureEnvelopeV2) -> Result<String, HybridV2Error> {
  validate_envelope_fields(envelope)?;
  let json = serde_json::to_vec(envelope)
    .map_err(|e| HybridV2Error::InvalidEnvelope(format!("serialization failed: {e}")))?;
  let encoded = BASE64_URL.encode(json);
  if encoded.len() > MAX_ENVELOPE_V2_HEADER_BYTES {
    return Err(HybridV2Error::InvalidEnvelope(format!(
      "encoded header exceeds {MAX_ENVELOPE_V2_HEADER_BYTES} bytes"
    )));
  }
  Ok(encoded)
}

/// Decode and validate a base64url JSON `X-Config-Signature-V2` header, enforcing
/// the strict `<= 16 KiB` ceiling before decoding.
pub fn decode_envelope_v2_header(header: &str) -> Result<SignatureEnvelopeV2, HybridV2Error> {
  let trimmed = header.trim();
  if trimmed.is_empty() || trimmed.len() > MAX_ENVELOPE_V2_HEADER_BYTES {
    return Err(HybridV2Error::InvalidEnvelope(format!(
      "v2 signature header size {} out of bounds (1..={MAX_ENVELOPE_V2_HEADER_BYTES})",
      trimmed.len()
    )));
  }
  let decoded = BASE64_URL
    .decode(trimmed)
    .map_err(|e| HybridV2Error::InvalidEnvelope(format!("invalid base64url header: {e}")))?;
  parse_envelope_v2_json(&decoded)
}

/// Validate a [`HybridPublicKeyV2`] bundle (`key_id`, 120-byte P-384 DER SPKI,
/// and 2,592-byte FIPS 204 ML-DSA-87 public key) fail-closed.
pub fn validate_hybrid_public_key_v2(key: &HybridPublicKeyV2) -> Result<(), HybridV2Error> {
  validate_key_id(&key.key_id)?;
  let _ = extract_p384_raw_point_from_spki(&key.p384_spki_b64)?;
  let ml_pub_vec = BASE64_STD
    .decode(&key.ml_dsa_87_pub_b64)
    .map_err(|e| HybridV2Error::InvalidPublicKey(format!("invalid ML-DSA-87 pub base64: {e}")))?;
  let ml_pub_arr: [u8; ml_dsa_87::PK_LEN] = ml_pub_vec.try_into().map_err(|v: Vec<u8>| {
    HybridV2Error::InvalidPublicKey(format!(
      "expected {ML_DSA_87_PUBLIC_KEY_BYTES}-byte ML-DSA-87 public key, got {} bytes",
      v.len()
    ))
  })?;
  let _ = ml_dsa_87::PublicKey::try_from_bytes(ml_pub_arr)
    .map_err(|e| HybridV2Error::InvalidPublicKey(format!("invalid ML-DSA-87 public key: {e}")))?;
  Ok(())
}

/// Returns `true` if a raw JFX JSON document's `signatures` object carries any
/// hybrid v2 signature material (`signatures.v2` or `signatures.content_hash_sha384`).
///
/// Used by [`SignatureVerificationPolicy::DualTransition`] to detect both intact
/// v2 envelopes and partial downgrade tampering (such as stripping `signatures.v2`
/// while leaving `content_hash_sha384` behind).
pub fn package_has_v2_signature_material(raw: &serde_json::Value) -> bool {
  raw
    .get("signatures")
    .and_then(|v| v.as_object())
    .is_some_and(|sigs| {
      sigs.contains_key("v2")
        || sigs.contains_key("v2_vendor")
        || sigs.contains_key("content_hash_sha384")
    })
}

fn normalized_hex_sig_bytes(raw_sig: &str) -> Vec<u8> {
  let trimmed = raw_sig.trim();
  if trimmed.len() % 2 == 0
    && !trimmed.is_empty()
    && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    && let Ok(decoded) = hex::decode(trimmed)
  {
    return decoded;
  }
  if let Ok(decoded) = BASE64_STD.decode(trimmed) {
    return decoded;
  }
  trimmed.to_ascii_lowercase().into_bytes()
}

fn normalized_b64_sig_bytes(raw_sig: &str) -> Vec<u8> {
  let trimmed = raw_sig.trim();
  if let Ok(decoded) = BASE64_STD.decode(trimmed) {
    return decoded;
  }
  trimmed.as_bytes().to_vec()
}

/// Enforce `vendor != platform` signature and `key_id` independence on v2
/// dual-slot packages (`SIGNATURE_CONTRACT.md` §1.6).
///
/// Rejects:
/// - Any package where `signatures.vendor` and `signatures.platform` both carry
///   an identical non-empty `key_id`.
/// - Any v2-bearing package (`signatures.v2`, `signatures.v2_vendor`, or
///   `signatures.content_hash_sha384`) where `signatures.vendor` and
///   `signatures.platform` share identical signature bytes (`signature`).
/// - Any package carrying both `signatures.v2` and `signatures.v2_vendor` where
///   `key_id`, `p384_sig` bytes, or `ml_dsa_87_sig` bytes are identical.
pub fn validate_v2_dual_slot_independence(raw: &serde_json::Value) -> Result<(), HybridV2Error> {
  let Some(sigs) = raw.get("signatures").and_then(|v| v.as_object()) else {
    return Ok(());
  };
  let has_v2 = sigs.contains_key("v2")
    || sigs.contains_key("v2_vendor")
    || sigs.contains_key("content_hash_sha384");

  if let (Some(vendor_obj), Some(platform_obj)) = (
    sigs.get("vendor").and_then(|v| v.as_object()),
    sigs.get("platform").and_then(|v| v.as_object()),
  ) {
    if let (Some(vk), Some(pk)) = (
      vendor_obj
        .get("key_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty()),
      platform_obj
        .get("key_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty()),
    ) && vk == pk
    {
      return Err(HybridV2Error::InvalidEnvelope(format!(
        "vendor and platform slots must not share key_id '{vk}'"
      )));
    }

    if has_v2
      && let (Some(vs), Some(ps)) = (
        vendor_obj
          .get("signature")
          .and_then(|v| v.as_str())
          .map(str::trim)
          .filter(|s| !s.is_empty()),
        platform_obj
          .get("signature")
          .and_then(|v| v.as_str())
          .map(str::trim)
          .filter(|s| !s.is_empty()),
      )
      && normalized_hex_sig_bytes(vs) == normalized_hex_sig_bytes(ps)
    {
      return Err(HybridV2Error::InvalidEnvelope(
        "v2 dual-slot package must not share identical vendor and platform signature bytes".into(),
      ));
    }
  }

  if let (Some(v2_val), Some(v2_vendor_val)) = (
    sigs.get("v2").filter(|v| !v.is_null()),
    sigs.get("v2_vendor").filter(|v| !v.is_null()),
  ) {
    let plat_env: SignatureEnvelopeV2 = serde_json::from_value(v2_val.clone()).map_err(|e| {
      HybridV2Error::InvalidEnvelope(format!("malformed signatures.v2 envelope: {e}"))
    })?;
    let vend_env: SignatureEnvelopeV2 =
      serde_json::from_value(v2_vendor_val.clone()).map_err(|e| {
        HybridV2Error::InvalidEnvelope(format!("malformed signatures.v2_vendor envelope: {e}"))
      })?;
    if plat_env.key_id == vend_env.key_id {
      return Err(HybridV2Error::InvalidEnvelope(format!(
        "v2 dual-slot package must not share identical vendor and platform key_id '{}'",
        plat_env.key_id
      )));
    }
    if normalized_b64_sig_bytes(&plat_env.p384_sig) == normalized_b64_sig_bytes(&vend_env.p384_sig)
      || normalized_b64_sig_bytes(&plat_env.ml_dsa_87_sig)
        == normalized_b64_sig_bytes(&vend_env.ml_dsa_87_sig)
    {
      return Err(HybridV2Error::InvalidEnvelope(
        "v2 dual-slot package must not share identical vendor and platform signature bytes".into(),
      ));
    }
  }

  Ok(())
}

fn verify_package_sha384_and_extract(
  raw: &serde_json::Value,
) -> Result<(Vec<u8>, Signatures), HybridV2Error> {
  validate_v2_dual_slot_independence(raw)?;

  let sigs_val = raw
    .get("signatures")
    .ok_or_else(|| HybridV2Error::InvalidEnvelope("package missing `signatures` block".into()))?;
  let sigs: Signatures = serde_json::from_value(sigs_val.clone())
    .map_err(|e| HybridV2Error::InvalidEnvelope(format!("malformed `signatures` block: {e}")))?;

  let declared_sha384 = sigs.content_hash_sha384.as_deref().ok_or_else(|| {
    HybridV2Error::ContentHashMismatch("missing signatures.content_hash_sha384".into())
  })?;
  let hex_part = declared_sha384.strip_prefix("sha384:").ok_or_else(|| {
    HybridV2Error::ContentHashMismatch("content_hash_sha384 missing 'sha384:' prefix".into())
  })?;
  if hex_part.len() != 96
    || !hex_part
      .bytes()
      .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
  {
    return Err(HybridV2Error::ContentHashMismatch(
      "content_hash_sha384 must be sha384:<96 lowercase hex>".into(),
    ));
  }

  let canonical_bytes = crate::canonical::canonical_package_bytes(raw)
    .map_err(|e| HybridV2Error::ContentHashMismatch(e.to_string()))?;
  let computed_sha384 = crate::canonical::recompute_content_hash_sha384(raw)
    .map_err(|e| HybridV2Error::ContentHashMismatch(e.to_string()))?;
  if computed_sha384 != declared_sha384 {
    return Err(HybridV2Error::ContentHashMismatch(
      "content_hash_sha384 does not match canonical package content".into(),
    ));
  }

  Ok((canonical_bytes, sigs))
}

/// Verify a JFX package's hybrid v2 dual signature (`signatures.v2`, and
/// `signatures.v2_vendor` if present) AND canonical `signatures.content_hash_sha384`
/// against `trusted_keys`.
///
/// Recomputes RFC 8785 (JCS) canonical package bytes (minus `signatures`), checks
/// `signatures.content_hash_sha384` matches, enforces `vendor != platform`
/// dual-slot signature and `key_id` independence, and verifies BOTH
/// `ECDSA P-384` and `ML-DSA-87` over `justfixit-jfx-v2\n || canonical_bytes`.
pub fn verify_package_hybrid_v2(
  raw: &serde_json::Value,
  trusted_keys: &[HybridPublicKeyV2],
) -> Result<String, HybridV2Error> {
  let (canonical_bytes, sigs) = verify_package_sha384_and_extract(raw)?;

  let envelope = sigs
    .v2
    .as_ref()
    .ok_or_else(|| HybridV2Error::InvalidEnvelope("missing signatures.v2 envelope".into()))?;

  let platform_key_id =
    verify_hybrid_v2(HybridDomain::Jfx, &canonical_bytes, envelope, trusted_keys)?;

  if let Some(vendor_env) = sigs.v2_vendor.as_ref() {
    let _vendor_key_id = verify_hybrid_v2(
      HybridDomain::Jfx,
      &canonical_bytes,
      vendor_env,
      trusted_keys,
    )?;
  }

  Ok(platform_key_id)
}

/// Verify a JFX package's hybrid v2 signatures using separate per-role trust key lists.
///
/// Enforces `fix-packages-platform` (`signatures.v2`) and `fix-packages-vendor`
/// (`signatures.v2_vendor`, when present), rejecting any key overlap between roles.
pub fn verify_package_hybrid_v2_with_roles(
  raw: &serde_json::Value,
  platform_keys: &[HybridPublicKeyV2],
  vendor_keys: &[HybridPublicKeyV2],
) -> Result<String, HybridV2Error> {
  for pk in platform_keys {
    for vk in vendor_keys {
      if pk.key_id == vk.key_id
        || pk.p384_spki_b64 == vk.p384_spki_b64
        || pk.ml_dsa_87_pub_b64 == vk.ml_dsa_87_pub_b64
      {
        return Err(HybridV2Error::InvalidPublicKey(format!(
          "fix-packages-platform and fix-packages-vendor must not share key_id or key material ('{}')",
          pk.key_id
        )));
      }
    }
  }
  let (canonical_bytes, sigs) = verify_package_sha384_and_extract(raw)?;

  let envelope = sigs
    .v2
    .as_ref()
    .ok_or_else(|| HybridV2Error::InvalidEnvelope("missing signatures.v2 envelope".into()))?;
  let platform_key_id =
    verify_hybrid_v2(HybridDomain::Jfx, &canonical_bytes, envelope, platform_keys)?;

  if let Some(vendor_env) = sigs.v2_vendor.as_ref() {
    let _vendor_key_id =
      verify_hybrid_v2(HybridDomain::Jfx, &canonical_bytes, vendor_env, vendor_keys)?;
  }

  Ok(platform_key_id)
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::collections::BTreeMap;

  const GOLDEN_JSON: &str =
    include_str!("../../../../../fixtures/crypto/hybrid-v2-golden-vectors.json");
  const SECURITY_POLICY_GOLDEN_JSON: &str =
    include_str!("../../../../../fixtures/crypto/security-policy-golden-vector.json");

  #[derive(Deserialize)]
  struct SecurityPolicyGoldenFixture {
    policy_version: u64,
    issued_at_unix: u64,
    expires_at_unix: u64,
    domain_v1: String,
    domain_v2: String,
    policy_toml: String,
    v2_public_key: HybridPublicKeyV2,
    v2_envelope: SignatureEnvelopeV2,
    v2_header_b64url: String,
    cross_domain_remote_config_v2_envelope: SignatureEnvelopeV2,
    cross_domain_remote_config_v2_header_b64url: String,
  }

  #[derive(Deserialize)]
  struct GoldenVectorEntry {
    domain: String,
    payload_b64: String,
    envelope: SignatureEnvelopeV2,
    header_b64url: Option<String>,
  }

  #[derive(Deserialize)]
  struct GoldenFixture {
    public_key: HybridPublicKeyV2,
    v1_ed25519_pubkey_hex: String,
    vectors: BTreeMap<String, GoldenVectorEntry>,
    jfx_package: serde_json::Value,
  }

  fn load_golden() -> GoldenFixture {
    serde_json::from_str(GOLDEN_JSON).expect("golden vector fixture must deserialize")
  }

  fn flip_b64_byte(b64: &str, idx: usize) -> String {
    let mut raw = BASE64_STD.decode(b64).expect("valid base64");
    raw[idx] ^= 0x01;
    BASE64_STD.encode(raw)
  }

  #[test]
  fn cross_language_golden_vectors_verify_across_all_5_domains() {
    let fixture = load_golden();
    let domains = [
      ("jfx", HybridDomain::Jfx),
      ("catalog", HybridDomain::Catalog),
      ("sigpack", HybridDomain::Sigpack),
      ("remoteConfig", HybridDomain::RemoteConfig),
      ("manifest", HybridDomain::Manifest),
    ];

    let raw_point = extract_p384_raw_point_from_spki(&fixture.public_key.p384_spki_b64)
      .expect("golden P-384 SPKI must decode");
    assert_eq!(raw_point[0], 0x04);
    assert_eq!(
      p384_spki_b64_from_raw_point(&raw_point).unwrap(),
      fixture.public_key.p384_spki_b64
    );

    for (name, domain) in domains {
      let vec = fixture.vectors.get(name).expect("domain vector present");
      assert_eq!(vec.domain.as_bytes(), domain.as_prefix());
      let payload = BASE64_STD.decode(&vec.payload_b64).expect("payload base64");
      let matched = verify_hybrid_v2(
        domain,
        &payload,
        &vec.envelope,
        std::slice::from_ref(&fixture.public_key),
      )
      .expect("golden vector must verify in Rust");
      assert_eq!(matched, fixture.public_key.key_id);
    }

    // Verify remoteConfig base64url header decodes identically
    let remote_vec = fixture.vectors.get("remoteConfig").unwrap();
    let header_str = remote_vec.header_b64url.as_deref().unwrap();
    let decoded = decode_envelope_v2_header(header_str).expect("header must decode");
    assert_eq!(decoded, remote_vec.envelope);
  }

  #[test]
  fn cross_language_golden_jfx_package_passes_both_v1_and_v2_verification() {
    let fixture = load_golden();
    let pkg_bytes = serde_json::to_vec(&fixture.jfx_package).unwrap();

    // v1 Ed25519 transition loader still accepts the package cleanly (ignoring additive v2)
    let loaded_v1 = crate::loader::load_verified(&pkg_bytes, &fixture.v1_ed25519_pubkey_hex)
      .expect("v1 Ed25519 verification must coexist with additive v2 fields");
    assert_eq!(loaded_v1.package_id, "com.justfixit.golden.pqc-v2");

    // v2 hybrid verifier validates canonical SHA-384 + both P-384 & ML-DSA-87
    let key_id = verify_package_hybrid_v2(
      &fixture.jfx_package,
      std::slice::from_ref(&fixture.public_key),
    )
    .expect("golden JFX package v2 must verify");
    assert_eq!(key_id, fixture.public_key.key_id);
  }

  #[test]
  fn rejects_cross_domain_replay_across_all_5_domains() {
    let fixture = load_golden();
    let domains = [
      ("jfx", HybridDomain::Jfx),
      ("catalog", HybridDomain::Catalog),
      ("sigpack", HybridDomain::Sigpack),
      ("remoteConfig", HybridDomain::RemoteConfig),
      ("manifest", HybridDomain::Manifest),
    ];

    for (src_name, src_domain) in domains {
      let vec = fixture.vectors.get(src_name).unwrap();
      let payload = BASE64_STD.decode(&vec.payload_b64).unwrap();
      for (_, dst_domain) in domains {
        if src_domain == dst_domain {
          continue;
        }
        let err = verify_hybrid_v2(
          dst_domain,
          &payload,
          &vec.envelope,
          std::slice::from_ref(&fixture.public_key),
        )
        .unwrap_err();
        assert!(
          matches!(
            err,
            HybridV2Error::P384SignatureInvalid | HybridV2Error::MlDsa87SignatureInvalid
          ),
          "expected signature failure on cross-domain replay, got {err:?}"
        );
      }
    }
  }

  #[test]
  fn enforces_mandatory_conjunction_on_partial_signature_corruption() {
    let fixture = load_golden();
    let vec = fixture.vectors.get("catalog").unwrap();
    let payload = BASE64_STD.decode(&vec.payload_b64).unwrap();

    // Valid P-384 + corrupt ML-DSA-87 -> MUST fail closed
    let mut bad_ml = vec.envelope.clone();
    bad_ml.ml_dsa_87_sig = flip_b64_byte(&bad_ml.ml_dsa_87_sig, 0);
    let err_ml = verify_hybrid_v2(
      HybridDomain::Catalog,
      &payload,
      &bad_ml,
      std::slice::from_ref(&fixture.public_key),
    )
    .unwrap_err();
    assert!(matches!(err_ml, HybridV2Error::MlDsa87SignatureInvalid));

    // Corrupt P-384 + valid ML-DSA-87 -> MUST fail closed
    let mut bad_p384 = vec.envelope.clone();
    bad_p384.p384_sig = flip_b64_byte(&bad_p384.p384_sig, 4);
    let err_p384 = verify_hybrid_v2(
      HybridDomain::Catalog,
      &payload,
      &bad_p384,
      std::slice::from_ref(&fixture.public_key),
    )
    .unwrap_err();
    assert!(matches!(err_p384, HybridV2Error::P384SignatureInvalid));
  }

  #[test]
  fn rust_sign_and_verify_roundtrip_and_header_limits() {
    let kp = HybridKeyPairV2::generate("rust-roundtrip-v2-2026").expect("keygen must succeed");
    let debug_str = format!("{kp:?}");
    assert!(debug_str.contains("<redacted>"));

    let payload = b"{\"sequence\":99}";
    let env = sign_hybrid_v2(HybridDomain::Catalog, payload, &kp).expect("sign must succeed");
    let matched = verify_hybrid_v2(
      HybridDomain::Catalog,
      payload,
      &env,
      std::slice::from_ref(kp.public_key()),
    )
    .expect("verify must succeed");
    assert_eq!(matched, "rust-roundtrip-v2-2026");

    let header = encode_envelope_v2_header(&env).expect("encode header");
    assert!(header.len() <= MAX_ENVELOPE_V2_HEADER_BYTES);
    assert_eq!(decode_envelope_v2_header(&header).unwrap(), env);

    // Oversized header fails closed
    let huge = "A".repeat(MAX_ENVELOPE_V2_HEADER_BYTES + 1);
    assert!(matches!(
      decode_envelope_v2_header(&huge),
      Err(HybridV2Error::InvalidEnvelope(_))
    ));
  }

  #[test]
  fn cross_language_security_policy_golden_vector_verifies_and_rejects_cross_domain_replay() {
    let fixture: SecurityPolicyGoldenFixture = serde_json::from_str(SECURITY_POLICY_GOLDEN_JSON)
      .expect("security policy golden vector must deserialize");
    assert_eq!(fixture.domain_v1.as_bytes(), SECURITY_POLICY_SIG_DOMAIN_V1);
    assert_eq!(
      fixture.domain_v2.as_bytes(),
      HybridDomain::SecurityPolicy.as_prefix()
    );

    let signed_payload = build_security_policy_signed_payload(
      fixture.policy_version,
      fixture.issued_at_unix,
      fixture.expires_at_unix,
      fixture.policy_toml.as_bytes(),
    )
    .expect("golden signed payload must build");

    let decoded = decode_envelope_v2_header(&fixture.v2_header_b64url)
      .expect("v2 security policy header must decode");
    assert_eq!(decoded, fixture.v2_envelope);

    let matched = verify_hybrid_v2(
      HybridDomain::SecurityPolicy,
      &signed_payload,
      &decoded,
      std::slice::from_ref(&fixture.v2_public_key),
    )
    .expect("security policy golden v2 vector must verify in Rust");
    assert_eq!(matched, fixture.v2_public_key.key_id);

    // Cross-domain replay: valid remoteConfig signature MUST fail under SecurityPolicy
    let wrong_domain_decoded =
      decode_envelope_v2_header(&fixture.cross_domain_remote_config_v2_header_b64url)
        .expect("wrong-domain header must decode");
    assert_eq!(
      wrong_domain_decoded,
      fixture.cross_domain_remote_config_v2_envelope
    );
    assert!(
      verify_hybrid_v2(
        HybridDomain::RemoteConfig,
        &signed_payload,
        &wrong_domain_decoded,
        std::slice::from_ref(&fixture.v2_public_key),
      )
      .is_ok()
    );
    let err = verify_hybrid_v2(
      HybridDomain::SecurityPolicy,
      &signed_payload,
      &wrong_domain_decoded,
      std::slice::from_ref(&fixture.v2_public_key),
    )
    .unwrap_err();
    assert!(matches!(
      err,
      HybridV2Error::P384SignatureInvalid | HybridV2Error::MlDsa87SignatureInvalid
    ));

    // Tampering policy_version invalidates the signature
    let tampered = build_security_policy_signed_payload(
      fixture.policy_version + 1,
      fixture.issued_at_unix,
      fixture.expires_at_unix,
      fixture.policy_toml.as_bytes(),
    )
    .unwrap();
    assert!(
      verify_hybrid_v2(
        HybridDomain::SecurityPolicy,
        &tampered,
        &decoded,
        std::slice::from_ref(&fixture.v2_public_key),
      )
      .is_err()
    );

    // Bounds validation fails closed
    assert!(build_security_policy_signed_payload(0, 100, 200, b"a = 1").is_err());
    assert!(build_security_policy_signed_payload(1, 0, 200, b"a = 1").is_err());
    assert!(build_security_policy_signed_payload(1, 200, 200, b"a = 1").is_err());
    assert!(build_security_policy_signed_payload(1, 100, 200, b"").is_err());
    assert!(build_security_policy_signed_payload(1, 100, 200, b"a\0b").is_err());
    let oversized = vec![b'a'; MAX_SECURITY_POLICY_BYTES + 1];
    assert!(build_security_policy_signed_payload(1, 100, 200, &oversized).is_err());
  }

  #[test]
  fn verify_package_hybrid_v2_enforces_vendor_platform_independence() {
    let fixture = load_golden();
    let plat_kp = HybridKeyPairV2::generate("fix-packages-platform-2026").unwrap();
    let vend_kp = HybridKeyPairV2::generate("fix-packages-vendor-2026").unwrap();

    let body = serde_json::json!({
      "package_id": "com.justfixit.dual-slot.test",
      "version": "1.0.0",
      "jfx_version": "1.0"
    });
    let canonical = crate::canonical::canonical_package_bytes(&body).unwrap();
    let sha256 = crate::canonical::recompute_content_hash(&body).unwrap();
    let sha384 = crate::canonical::recompute_content_hash_sha384(&body).unwrap();
    let plat_env = sign_hybrid_v2(HybridDomain::Jfx, &canonical, &plat_kp).unwrap();
    let vend_env = sign_hybrid_v2(HybridDomain::Jfx, &canonical, &vend_kp).unwrap();

    // 1. Valid independent dual-slot v2 package passes both helpers
    let mut valid_dual = body;
    valid_dual.as_object_mut().unwrap().insert(
      "signatures".into(),
      serde_json::json!({
        "platform": { "signer": "platform.justfixit.ai", "signature": "aa".repeat(64) },
        "vendor": { "signer": "vendor.example.com", "signature": "bb".repeat(64) },
        "content_hash": sha256,
        "content_hash_sha384": sha384,
        "signature_format": "ed25519",
        "v2": plat_env,
        "v2_vendor": vend_env,
      }),
    );
    let combined_keys = [plat_kp.public_key().clone(), vend_kp.public_key().clone()];
    assert_eq!(
      verify_package_hybrid_v2(&valid_dual, &combined_keys).unwrap(),
      "fix-packages-platform-2026"
    );
    assert_eq!(
      verify_package_hybrid_v2_with_roles(
        &valid_dual,
        std::slice::from_ref(plat_kp.public_key()),
        std::slice::from_ref(vend_kp.public_key()),
      )
      .unwrap(),
      "fix-packages-platform-2026"
    );

    // 2. Identical v2 key_id across platform and vendor -> rejected
    let mut same_key_id = valid_dual.clone();
    same_key_id["signatures"]["v2_vendor"]["key_id"] = serde_json::json!(plat_env.key_id);
    assert!(matches!(
      verify_package_hybrid_v2(&same_key_id, &combined_keys),
      Err(HybridV2Error::InvalidEnvelope(_))
    ));

    // 3. Identical v2 p384_sig bytes across platform and vendor -> rejected
    let mut same_p384 = valid_dual.clone();
    same_p384["signatures"]["v2_vendor"]["p384_sig"] = serde_json::json!(plat_env.p384_sig);
    assert!(matches!(
      verify_package_hybrid_v2(&same_p384, &combined_keys),
      Err(HybridV2Error::InvalidEnvelope(_))
    ));

    // 4. Identical v2 ml_dsa_87_sig bytes across platform and vendor -> rejected
    let mut same_mldsa = valid_dual.clone();
    same_mldsa["signatures"]["v2_vendor"]["ml_dsa_87_sig"] =
      serde_json::json!(plat_env.ml_dsa_87_sig);
    assert!(matches!(
      verify_package_hybrid_v2(&same_mldsa, &combined_keys),
      Err(HybridV2Error::InvalidEnvelope(_))
    ));

    // 5. Identical v1 slot signature bytes on a v2-bearing package -> rejected
    let mut same_v1_sig = valid_dual.clone();
    same_v1_sig["signatures"]["vendor"]["signature"] = serde_json::json!("AA".repeat(64));
    assert!(matches!(
      verify_package_hybrid_v2(&same_v1_sig, &combined_keys),
      Err(HybridV2Error::InvalidEnvelope(_))
    ));

    // 6. Identical v1 slot key_id on a v2-bearing package -> rejected
    let mut same_v1_key_id = valid_dual;
    same_v1_key_id["signatures"]["platform"]["key_id"] = serde_json::json!("shared-id");
    same_v1_key_id["signatures"]["vendor"]["key_id"] = serde_json::json!("shared-id");
    assert!(matches!(
      verify_package_hybrid_v2(&same_v1_key_id, &combined_keys),
      Err(HybridV2Error::InvalidEnvelope(_))
    ));

    // 7. Overlapping platform_keys and vendor_keys -> rejected fail-closed
    assert!(matches!(
      verify_package_hybrid_v2_with_roles(
        &fixture.jfx_package,
        std::slice::from_ref(&fixture.public_key),
        std::slice::from_ref(&fixture.public_key),
      ),
      Err(HybridV2Error::InvalidPublicKey(_))
    ));
  }
}
