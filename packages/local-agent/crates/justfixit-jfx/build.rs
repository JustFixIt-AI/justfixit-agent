//! Resolves the compiled-in JFX trust anchors (legacy v1 Ed25519 and hybrid
//! v2 ML-DSA-87 + ECDSA P-384) and refuses to produce a release build that
//! would ship demo, golden-vector, or placeholder trust roots.
//!
//! v1 Ed25519 sources (first match wins):
//!   1. `JUSTFIXIT_BUILD_TRUSTED_KEY`       — the 64-hex public key itself
//!   2. `JUSTFIXIT_BUILD_TRUSTED_KEY_FILE`  — path to a file holding it
//!   3. `config/trust/jfx-production-public-key.hex` committed at the repo root
//!
//! v2 Hybrid PQC sources (first match wins):
//!   1. `JUSTFIXIT_BUILD_TRUSTED_V2_KEYS_FILE` — path to a v2 trust JSON file
//!   2. `config/trust/jfx-production-pqc-v2.json` committed at the repo root
//!
//! The resolved v2 trust JSON is structurally validated (all 7 isolated roles,
//! 120-byte P-384 DER SPKI prefix/length, 2,592-byte ML-DSA-87 key length,
//! `fix-packages-vendor != fix-packages-platform` key independence, and zero
//! demo/golden-vector keys in release builds) and written to
//! `$OUT_DIR/resolved-trusted-v2-keys.json`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const DEMO_KEY_REL: &str =
  "../../../../fixtures/minecraft-dsl/experimental/com.minecraft/DEMO_PUBLIC_KEY.hex";
const DEV_KEY_REL: &str = "../../../../fixtures/dev-trusted-pubkey.hex";
const RETIRED_DEV_FIXTURE_KEY_HEXES: &[&str] = &[
  "2e2995f974ae60c1ab0250e8ef8598aabd2c1293c7ed88ed8515c5a5fd092383",
  "72f8a0433dbc8c6603d87b3bc85fcc38fb1fba1dc76d9ab944ca77dc3a30dc00",
  "e15313af7da27bdb32b05cc11fb125c0c4380878541bacb942509b7e6791bfa5",
  "b3d3c0a91c008ea2ade8bd81844e89b58df69ba5e64c656d803c51b1eb1170a7",
  "23515ed0e6361dc8f30259d50ae6818534a6f1166f92fdb91b7d7db7b1a50c85",
  "68cdbbbb03cbfa106280766b1be667b65ba845d01c8a42b9901a34d00048f9f4",
];
const COMMITTED_PROD_KEY_REL: &str = "../../../../config/trust/jfx-production-public-key.hex";
const COMMITTED_PROD_V2_KEYS_REL: &str = "../../../../config/trust/jfx-production-pqc-v2.json";
const GOLDEN_V2_VECTORS_REL: &str = "../../../../fixtures/crypto/hybrid-v2-golden-vectors.json";
const SECURITY_POLICY_GOLDEN_REL: &str =
  "../../../../fixtures/crypto/security-policy-golden-vector.json";

const V2_ROLES: [&str; 7] = [
  "fix-packages-platform",
  "fix-packages-vendor",
  "catalog-manifest",
  "agent-release",
  "remote-config",
  "security-policy",
  "revocations",
];

const P384_SPKI_PREFIX: [u8; 23] = [
  0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
  0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
];
const P384_SPKI_DER_BYTES: usize = 120;
const ML_DSA_87_PUBLIC_KEY_BYTES: usize = 2592;

fn is_hex64(s: &str) -> bool {
  s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn is_valid_key_id(key_id: &str) -> bool {
  let bytes = key_id.as_bytes();
  !bytes.is_empty()
    && bytes.len() <= 128
    && bytes[0].is_ascii_alphanumeric()
    && bytes
      .iter()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn decode_strict_base64(input: &str) -> Result<Vec<u8>, String> {
  let bytes = input.as_bytes();
  if bytes.is_empty() || bytes.len() % 4 != 0 {
    return Err("base64 length must be a non-zero multiple of 4".into());
  }
  let val = |b: u8| -> Option<u8> {
    match b {
      b'A'..=b'Z' => Some(b - b'A'),
      b'a'..=b'z' => Some(b - b'a' + 26),
      b'0'..=b'9' => Some(b - b'0' + 52),
      b'+' => Some(62),
      b'/' => Some(63),
      _ => None,
    }
  };
  let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
  let chunks = bytes.chunks_exact(4);
  let total_chunks = chunks.len();
  for (idx, chunk) in chunks.enumerate() {
    let is_last = idx + 1 == total_chunks;
    let a = val(chunk[0]).ok_or_else(|| "invalid base64 byte".to_string())?;
    let b = val(chunk[1]).ok_or_else(|| "invalid base64 byte".to_string())?;
    match (chunk[2], chunk[3]) {
      (b'=', b'=') if is_last => {
        if (b & 0x0f) != 0 {
          return Err("non-canonical base64 trailing bits".into());
        }
        out.push((a << 2) | (b >> 4));
      }
      (c2, b'=') if is_last => {
        let c = val(c2).ok_or_else(|| "invalid base64 byte".to_string())?;
        if (c & 0x03) != 0 {
          return Err("non-canonical base64 trailing bits".into());
        }
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
      }
      (c2, c3) => {
        let c = val(c2).ok_or_else(|| "invalid base64 byte".to_string())?;
        let d = val(c3).ok_or_else(|| "invalid base64 byte".to_string())?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
      }
    }
  }
  Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonVal {
  Null,
  Bool(bool),
  Int(i64),
  Str(String),
  Arr(Vec<JsonVal>),
  Obj(Vec<(String, JsonVal)>),
}

impl JsonVal {
  fn as_obj(&self) -> Option<&[(String, JsonVal)]> {
    match self {
      Self::Obj(entries) => Some(entries),
      _ => None,
    }
  }

  fn as_arr(&self) -> Option<&[JsonVal]> {
    match self {
      Self::Arr(items) => Some(items),
      _ => None,
    }
  }

  fn as_str(&self) -> Option<&str> {
    match self {
      Self::Str(s) => Some(s.as_str()),
      _ => None,
    }
  }

  const fn as_int(&self) -> Option<i64> {
    match self {
      Self::Int(n) => Some(*n),
      _ => None,
    }
  }

  fn get(&self, key: &str) -> Option<&JsonVal> {
    self
      .as_obj()?
      .iter()
      .find(|(k, _)| k == key)
      .map(|(_, v)| v)
  }
}

struct JsonParser<'a> {
  src: &'a [u8],
  pos: usize,
}

impl<'a> JsonParser<'a> {
  const fn new(src: &'a str) -> Self {
    Self {
      src: src.as_bytes(),
      pos: 0,
    }
  }

  const fn skip_ws(&mut self) {
    while self.pos < self.src.len() && self.src[self.pos].is_ascii_whitespace() {
      self.pos += 1;
    }
  }

  fn peek(&mut self) -> Option<u8> {
    self.skip_ws();
    self.src.get(self.pos).copied()
  }

  fn parse(&mut self) -> Result<JsonVal, String> {
    let val = self.parse_value()?;
    self.skip_ws();
    if self.pos != self.src.len() {
      return Err(format!("trailing JSON content at byte {}", self.pos));
    }
    Ok(val)
  }

  fn parse_value(&mut self) -> Result<JsonVal, String> {
    match self.peek() {
      Some(b'{') => self.parse_obj(),
      Some(b'[') => self.parse_arr(),
      Some(b'"') => self.parse_str().map(JsonVal::Str),
      Some(b't') => self.expect_literal(b"true", JsonVal::Bool(true)),
      Some(b'f') => self.expect_literal(b"false", JsonVal::Bool(false)),
      Some(b'n') => self.expect_literal(b"null", JsonVal::Null),
      Some(b'-' | b'0'..=b'9') => self.parse_int().map(JsonVal::Int),
      Some(b) => Err(format!(
        "unexpected JSON byte '{}' at offset {}",
        b as char, self.pos
      )),
      None => Err("unexpected end of JSON".into()),
    }
  }

  fn expect_literal(&mut self, lit: &[u8], val: JsonVal) -> Result<JsonVal, String> {
    if self.src.get(self.pos..self.pos + lit.len()) == Some(lit) {
      self.pos += lit.len();
      Ok(val)
    } else {
      Err(format!("invalid JSON literal at offset {}", self.pos))
    }
  }

  fn parse_int(&mut self) -> Result<i64, String> {
    let start = self.pos;
    if self.src.get(self.pos) == Some(&b'-') {
      self.pos += 1;
    }
    let digits_start = self.pos;
    while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
      self.pos += 1;
    }
    if self.pos == digits_start {
      return Err(format!("invalid JSON number at offset {start}"));
    }
    if matches!(self.src.get(self.pos), Some(b'.' | b'e' | b'E')) {
      return Err(format!(
        "non-integer JSON number not permitted at offset {start}"
      ));
    }
    let slice = std::str::from_utf8(&self.src[start..self.pos])
      .map_err(|_| "invalid UTF-8 in number".to_string())?;
    slice
      .parse::<i64>()
      .map_err(|_| format!("integer out of range at offset {start}"))
  }

  fn parse_str(&mut self) -> Result<String, String> {
    if self.src.get(self.pos) != Some(&b'"') {
      return Err(format!("expected '\"' at offset {}", self.pos));
    }
    self.pos += 1;
    let mut out = String::new();
    while self.pos < self.src.len() {
      let b = self.src[self.pos];
      self.pos += 1;
      match b {
        b'"' => return Ok(out),
        b'\\' => {
          let esc = *self
            .src
            .get(self.pos)
            .ok_or_else(|| "unterminated JSON escape".to_string())?;
          self.pos += 1;
          match esc {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\u{0008}'),
            b'f' => out.push('\u{000c}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => {
              let hex_bytes = self
                .src
                .get(self.pos..self.pos + 4)
                .ok_or_else(|| "truncated \\uXXXX escape".to_string())?;
              self.pos += 4;
              let hex_str = std::str::from_utf8(hex_bytes)
                .map_err(|_| "invalid UTF-8 in \\u escape".to_string())?;
              let cp = u32::from_str_radix(hex_str, 16)
                .map_err(|_| "invalid hex in \\u escape".to_string())?;
              let ch = char::from_u32(cp)
                .ok_or_else(|| "invalid Unicode scalar in \\u escape".to_string())?;
              out.push(ch);
            }
            other => return Err(format!("unsupported JSON escape '\\{}'", other as char)),
          }
        }
        0x00..=0x1f => return Err("unescaped control character in JSON string".into()),
        _ => {
          let start = self.pos - 1;
          while self.pos < self.src.len()
            && self.src[self.pos] >= 0x20
            && self.src[self.pos] != b'"'
            && self.src[self.pos] != b'\\'
          {
            self.pos += 1;
          }
          let chunk = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
          out.push_str(chunk);
        }
      }
    }
    Err("unterminated JSON string".into())
  }

  fn parse_arr(&mut self) -> Result<JsonVal, String> {
    self.pos += 1;
    let mut items = Vec::new();
    if self.peek() == Some(b']') {
      self.pos += 1;
      return Ok(JsonVal::Arr(items));
    }
    loop {
      items.push(self.parse_value()?);
      match self.peek() {
        Some(b',') => self.pos += 1,
        Some(b']') => {
          self.pos += 1;
          return Ok(JsonVal::Arr(items));
        }
        _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
      }
    }
  }

  fn parse_obj(&mut self) -> Result<JsonVal, String> {
    self.pos += 1;
    let mut entries = Vec::new();
    if self.peek() == Some(b'}') {
      self.pos += 1;
      return Ok(JsonVal::Obj(entries));
    }
    loop {
      if self.peek() != Some(b'"') {
        return Err(format!("expected object key string at offset {}", self.pos));
      }
      let key = self.parse_str()?;
      if self.peek() != Some(b':') {
        return Err(format!("expected ':' after key '{key}'"));
      }
      self.pos += 1;
      let val = self.parse_value()?;
      entries.push((key, val));
      match self.peek() {
        Some(b',') => self.pos += 1,
        Some(b'}') => {
          self.pos += 1;
          return Ok(JsonVal::Obj(entries));
        }
        _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
      }
    }
  }
}

#[derive(Clone)]
struct ParsedV2Key {
  key_id: String,
  p384_spki_b64: String,
  ml_dsa_87_pub_b64: String,
}

fn parse_v2_key_obj(val: &JsonVal, ctx: &str) -> Result<ParsedV2Key, String> {
  let entries = val
    .as_obj()
    .ok_or_else(|| format!("{ctx}: key entry must be a JSON object"))?;
  for (k, _) in entries {
    if !matches!(k.as_str(), "key_id" | "p384_spki_b64" | "ml_dsa_87_pub_b64") {
      return Err(format!("{ctx}: unknown field '{k}' in HybridPublicKeyV2"));
    }
  }
  let key_id = val
    .get("key_id")
    .and_then(JsonVal::as_str)
    .ok_or_else(|| format!("{ctx}: missing string key_id"))?;
  if !is_valid_key_id(key_id) {
    return Err(format!("{ctx}: invalid key_id '{key_id}'"));
  }
  let p384_spki_b64 = val
    .get("p384_spki_b64")
    .and_then(JsonVal::as_str)
    .ok_or_else(|| format!("{ctx}: missing string p384_spki_b64"))?;
  let p384_der = decode_strict_base64(p384_spki_b64)
    .map_err(|e| format!("{ctx}: invalid p384_spki_b64: {e}"))?;
  if p384_der.len() != P384_SPKI_DER_BYTES {
    return Err(format!(
      "{ctx}: expected {P384_SPKI_DER_BYTES}-byte P-384 SPKI DER, got {} bytes",
      p384_der.len()
    ));
  }
  if p384_der[..P384_SPKI_PREFIX.len()] != P384_SPKI_PREFIX {
    return Err(format!(
      "{ctx}: P-384 SPKI DER prefix does not match secp384r1"
    ));
  }
  if p384_der[P384_SPKI_PREFIX.len()] != 0x04 {
    return Err(format!("{ctx}: P-384 SEC1 point must start with 0x04"));
  }
  let ml_dsa_87_pub_b64 = val
    .get("ml_dsa_87_pub_b64")
    .and_then(JsonVal::as_str)
    .ok_or_else(|| format!("{ctx}: missing string ml_dsa_87_pub_b64"))?;
  let ml_bytes = decode_strict_base64(ml_dsa_87_pub_b64)
    .map_err(|e| format!("{ctx}: invalid ml_dsa_87_pub_b64: {e}"))?;
  if ml_bytes.len() != ML_DSA_87_PUBLIC_KEY_BYTES {
    return Err(format!(
      "{ctx}: expected {ML_DSA_87_PUBLIC_KEY_BYTES}-byte ML-DSA-87 public key, got {} bytes",
      ml_bytes.len()
    ));
  }
  Ok(ParsedV2Key {
    key_id: key_id.to_string(),
    p384_spki_b64: p384_spki_b64.to_string(),
    ml_dsa_87_pub_b64: ml_dsa_87_pub_b64.to_string(),
  })
}

fn is_degenerate_v2_key(key: &ParsedV2Key) -> bool {
  let Ok(p384_der) = decode_strict_base64(&key.p384_spki_b64) else {
    return true;
  };
  let coord_bytes = &p384_der[P384_SPKI_PREFIX.len() + 1..];
  if coord_bytes
    .first()
    .is_none_or(|first| coord_bytes.iter().all(|b| b == first))
  {
    return true;
  }
  let Ok(ml_bytes) = decode_strict_base64(&key.ml_dsa_87_pub_b64) else {
    return true;
  };
  ml_bytes
    .first()
    .is_none_or(|first| ml_bytes.iter().all(|b| b == first))
}

fn load_golden_v2_keys(manifest_dir: &Path) -> Vec<ParsedV2Key> {
  let mut keys = Vec::new();
  let golden_path = manifest_dir.join(GOLDEN_V2_VECTORS_REL);
  println!("cargo::rerun-if-changed={}", golden_path.display());
  if let Ok(raw) = std::fs::read_to_string(&golden_path)
    && let Ok(parsed) = JsonParser::new(&raw).parse()
    && let Some(pk_val) = parsed.get("public_key")
    && let Ok(pk) = parse_v2_key_obj(pk_val, "hybrid-v2-golden-vectors.json")
  {
    keys.push(pk);
  }
  let sp_path = manifest_dir.join(SECURITY_POLICY_GOLDEN_REL);
  println!("cargo::rerun-if-changed={}", sp_path.display());
  if let Ok(raw) = std::fs::read_to_string(&sp_path)
    && let Ok(parsed) = JsonParser::new(&raw).parse()
    && let Some(pk_val) = parsed.get("v2_public_key")
    && let Ok(pk) = parse_v2_key_obj(pk_val, "security-policy-golden-vector.json")
  {
    keys.push(pk);
  }
  keys
}

fn validate_and_resolve_v2_anchors(
  manifest_dir: &Path,
  is_release: bool,
  allow_demo: bool,
) -> (String, bool) {
  let committed_v2_path = manifest_dir.join(COMMITTED_PROD_V2_KEYS_REL);
  println!("cargo::rerun-if-changed={}", committed_v2_path.display());

  let explicit_file = std::env::var("JUSTFIXIT_BUILD_TRUSTED_V2_KEYS_FILE")
    .ok()
    .map(|p| p.trim().to_string())
    .filter(|p| !p.is_empty());

  let (raw_json, source, is_explicit_override) = if let Some(path) = explicit_file {
    println!("cargo::rerun-if-changed={path}");
    let contents = std::fs::read_to_string(&path)
      .unwrap_or_else(|e| panic!("JUSTFIXIT_BUILD_TRUSTED_V2_KEYS_FILE={path}: {e}"));
    (
      contents,
      format!("JUSTFIXIT_BUILD_TRUSTED_V2_KEYS_FILE ({path})"),
      true,
    )
  } else {
    let contents = std::fs::read_to_string(&committed_v2_path).unwrap_or_else(|e| {
      panic!(
        "failed to read {}: {e}",
        committed_v2_path.to_string_lossy()
      )
    });
    (contents, committed_v2_path.display().to_string(), false)
  };

  let root = JsonParser::new(&raw_json)
    .parse()
    .unwrap_or_else(|e| panic!("v2 trust anchors ({source}) invalid JSON: {e}"));
  let root_entries = root
    .as_obj()
    .unwrap_or_else(|| panic!("v2 trust anchors ({source}) root must be a JSON object"));
  for (k, _) in root_entries {
    assert!(
      matches!(
        k.as_str(),
        "_comment" | "$schema" | "schema_version" | "status" | "roles"
      ),
      "v2 trust anchors ({source}): unknown root key '{k}'"
    );
  }
  let schema_version = root
    .get("schema_version")
    .and_then(JsonVal::as_int)
    .unwrap_or_else(|| panic!("v2 trust anchors ({source}): missing integer schema_version"));
  assert_eq!(
    schema_version, 2,
    "v2 trust anchors ({source}): unsupported schema_version {schema_version} (expected 2)"
  );

  let status = root
    .get("status")
    .and_then(JsonVal::as_str)
    .unwrap_or_else(|| panic!("v2 trust anchors ({source}): missing string status"));
  assert!(
    matches!(status, "staging_placeholder" | "production"),
    "v2 trust anchors ({source}): invalid status '{status}' (expected staging_placeholder or production)"
  );

  let roles_val = root
    .get("roles")
    .unwrap_or_else(|| panic!("v2 trust anchors ({source}): missing roles object"));
  let role_entries = roles_val
    .as_obj()
    .unwrap_or_else(|| panic!("v2 trust anchors ({source}): roles must be a JSON object"));
  for (role_name, _) in role_entries {
    assert!(
      V2_ROLES.contains(&role_name.as_str()),
      "v2 trust anchors ({source}): unknown role '{role_name}'"
    );
  }

  let golden_keys = load_golden_v2_keys(manifest_dir);
  let mut platform_keys: Vec<ParsedV2Key> = Vec::new();
  let mut vendor_keys: Vec<ParsedV2Key> = Vec::new();

  for role in V2_ROLES {
    let arr = roles_val
      .get(role)
      .and_then(JsonVal::as_arr)
      .unwrap_or_else(|| panic!("v2 trust anchors ({source}): missing array for role '{role}'"));
    if status == "production" {
      assert!(
        !arr.is_empty(),
        "v2 trust anchors ({source}): role '{role}' must have at least 1 key when status=production"
      );
    }
    let mut seen_ids = BTreeSet::new();
    for (idx, item) in arr.iter().enumerate() {
      let ctx = format!("v2 trust anchors ({source}) roles.{role}[{idx}]");
      let parsed = parse_v2_key_obj(item, &ctx).unwrap_or_else(|e| panic!("{e}"));
      assert!(
        seen_ids.insert(parsed.key_id.clone()),
        "{ctx}: duplicate key_id '{}' in role '{role}'",
        parsed.key_id
      );

      let matches_golden_or_demo = is_degenerate_v2_key(&parsed)
        || golden_keys.iter().any(|g| {
          g.key_id == parsed.key_id
            || g.p384_spki_b64 == parsed.p384_spki_b64
            || g.ml_dsa_87_pub_b64 == parsed.ml_dsa_87_pub_b64
        });
      assert!(
        !(is_release && matches_golden_or_demo && !allow_demo),
        "\n\nRefusing to build a release with demo/golden-vector v2 trust key '{}' in role '{role}' ({source}).\n\
         Populate live Cloud KMS public keys before distributing release builds.\n\
         For local QA only: JUSTFIXIT_ALLOW_DEMO_TRUST_ANCHOR=1\n",
        parsed.key_id
      );

      if role == "fix-packages-platform" {
        platform_keys.push(parsed);
      } else if role == "fix-packages-vendor" {
        vendor_keys.push(parsed);
      }
    }
  }

  for p in &platform_keys {
    for v in &vendor_keys {
      assert!(
        p.key_id != v.key_id
          && p.p384_spki_b64 != v.p384_spki_b64
          && p.ml_dsa_87_pub_b64 != v.ml_dsa_87_pub_b64,
        "v2 trust anchors ({source}): fix-packages-platform and fix-packages-vendor must NOT share key_id or public key material ('{}')",
        p.key_id
      );
    }
  }

  assert!(
    !(is_release && is_explicit_override && status != "production" && !allow_demo),
    "\n\nRefusing release build: JUSTFIXIT_BUILD_TRUSTED_V2_KEYS_FILE ({source}) has status='{status}' instead of 'production'.\n\
     For local QA only: JUSTFIXIT_ALLOW_DEMO_TRUST_ANCHOR=1\n"
  );

  (raw_json, status == "production")
}

fn main() {
  println!("cargo::rustc-check-cfg=cfg(jfx_demo_anchor_allowed)");
  println!("cargo::rustc-check-cfg=cfg(jfx_v2_anchors_production)");
  for var in [
    "JUSTFIXIT_BUILD_TRUSTED_KEY",
    "JUSTFIXIT_BUILD_TRUSTED_KEY_FILE",
    "JUSTFIXIT_BUILD_TRUSTED_V2_KEYS_FILE",
    "JUSTFIXIT_ALLOW_DEMO_TRUST_ANCHOR",
  ] {
    println!("cargo::rerun-if-env-changed={var}");
  }

  let manifest_dir =
    PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
  let demo_path = manifest_dir.join(DEMO_KEY_REL);
  let dev_path = manifest_dir.join(DEV_KEY_REL);
  let committed_path = manifest_dir.join(COMMITTED_PROD_KEY_REL);
  println!("cargo::rerun-if-changed={}", demo_path.display());
  println!("cargo::rerun-if-changed={}", dev_path.display());
  println!("cargo::rerun-if-changed={}", committed_path.display());

  let demo = std::fs::read_to_string(&demo_path)
    .map(|s| s.trim().to_ascii_lowercase())
    .unwrap_or_default();
  let dev_fixture = std::fs::read_to_string(&dev_path).map_or_else(
    |_| RETIRED_DEV_FIXTURE_KEY_HEXES[0].to_string(),
    |s| s.trim().to_ascii_lowercase(),
  );

  let from_env = std::env::var("JUSTFIXIT_BUILD_TRUSTED_KEY")
    .ok()
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty())
    .map(|k| (k, "JUSTFIXIT_BUILD_TRUSTED_KEY".to_string()));
  let from_file = || {
    std::env::var("JUSTFIXIT_BUILD_TRUSTED_KEY_FILE")
      .ok()
      .filter(|p| !p.trim().is_empty())
      .map(|p| {
        println!("cargo::rerun-if-changed={p}");
        let key = std::fs::read_to_string(&p)
          .unwrap_or_else(|e| panic!("JUSTFIXIT_BUILD_TRUSTED_KEY_FILE={p}: {e}"));
        (
          key.trim().to_string(),
          format!("JUSTFIXIT_BUILD_TRUSTED_KEY_FILE ({p})"),
        )
      })
  };
  let from_committed = || {
    std::fs::read_to_string(&committed_path)
      .ok()
      .map(|s| s.trim().to_string())
      .filter(|s| !s.is_empty())
      .map(|k| (k, committed_path.display().to_string()))
  };

  let resolved = from_env.or_else(from_file).or_else(from_committed);

  if let Some((key, source)) = &resolved {
    assert!(
      is_hex64(key),
      "JFX trust anchor from {source} must be exactly 64 hex chars (32-byte Ed25519 public key)"
    );
    println!("cargo::rustc-env=JUSTFIXIT_RESOLVED_TRUSTED_KEY={key}");
  }

  let is_release = std::env::var("PROFILE").is_ok_and(|p| p == "release");
  let ships_demo = match &resolved {
    None => true,
    // A repeated single digit ("000…0", "aaa…a") is a placeholder, not a key.
    Some((key, _)) => {
      let k = key.to_ascii_lowercase();
      k == demo
        || k == dev_fixture
        || RETIRED_DEV_FIXTURE_KEY_HEXES.contains(&k.as_str())
        || k
          .chars()
          .next()
          .is_some_and(|first| k.chars().all(|c| c == first))
    }
  };
  let allow_demo =
    std::env::var("JUSTFIXIT_ALLOW_DEMO_TRUST_ANCHOR").is_ok_and(|v| v.trim() == "1");

  if is_release && ships_demo {
    if allow_demo {
      println!("cargo::rustc-cfg=jfx_demo_anchor_allowed");
      println!(
        "cargo::warning=JUSTFIXIT_ALLOW_DEMO_TRUST_ANCHOR=1: this release build trusts the DEMO JFX key. Local QA only — never publish it."
      );
    } else {
      panic!(
        "\n\nRefusing to build a release with the demo JFX trust anchor.\n\
         Provide the production Ed25519 public key (64 hex) via one of:\n\
         \x20 JUSTFIXIT_BUILD_TRUSTED_KEY=<hex>\n\
         \x20 JUSTFIXIT_BUILD_TRUSTED_KEY_FILE=<path to .hex>\n\
         \x20 commit config/trust/jfx-production-public-key.hex\n\
         For a local, never-distributed QA build only: JUSTFIXIT_ALLOW_DEMO_TRUST_ANCHOR=1\n\
         (see docs/public/SETUP.md, section 5)\n"
      );
    }
  }

  let (v2_json, v2_is_prod) =
    validate_and_resolve_v2_anchors(&manifest_dir, is_release, allow_demo);
  if v2_is_prod {
    println!("cargo::rustc-cfg=jfx_v2_anchors_production");
  }
  let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
  let out_v2 = out_dir.join("resolved-trusted-v2-keys.json");
  std::fs::write(&out_v2, v2_json)
    .unwrap_or_else(|e| panic!("failed to write {}: {e}", out_v2.display()));
}
