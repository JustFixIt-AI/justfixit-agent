//! Canonical content-hash recompute for the JFX Signature Contract.
//!
//! Mirrors the single TypeScript producer `computeContentHash`
//! (`packages/jfx-lang/src/signature-contract.ts`):
//!
//! ```text
//! content_hash = "sha256:" + sha256_hex( canonicalize(pkg without `signatures`) )
//! ```
//!
//! Implements RFC 8785 (JCS) §3.2.3 serialization directly:
//! - Object keys are sorted by **UTF-16 code units** (`str::encode_utf16`), so
//!   astral-plane keys (`U+10000+`, encoded as surrogate pairs `0xD800..=0xDFFF`)
//!   sort before BMP high characters (`U+E000..=U+FFFF`), matching JavaScript /
//!   TypeScript `canonicalize` byte-for-byte.
//! - Strings follow RFC 8785 §3.2.2.2 minimal escaping (`\"`, `\\`, `\b`, `\f`,
//!   `\n`, `\r`, `\t`, and lowercase `\u00xx` for remaining `0x00..=0x1F`).
//! - Integers outside the IEEE 754 safe integer range
//!   (`[-9_007_199_254_740_991, 9_007_199_254_740_991]`) and non-finite floats
//!   (`NaN` / `Infinity`) are rejected fail-closed so Rust and JavaScript never
//!   silently hash different numeric values.
//! - Finite non-zero floating-point numbers delegate formatting to `serde_jcs`
//!   (backed by `ryu-js`) for exact ES6 `Number.prototype.toString()` parity;
//!   `-0.0` normalizes to `0`.
//!
//! See `docs/architecture/SIGNATURE_CONTRACT.md`.

use std::fmt;
use std::fmt::Write as _;

use serde::de::{DeserializeSeed as _, MapAccess, SeqAccess, Visitor};
use serde_json::{Number, Value};
use sha2::{Digest, Sha256, Sha384};

/// Maximum IEEE 754 exact integer representable without precision loss in
/// JavaScript `Number` (`Number.MAX_SAFE_INTEGER = 2^53 - 1`).
pub const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

/// Maximum IEEE 754 exact unsigned integer (`2^53 - 1`).
const MAX_SAFE_UNSIGNED_INTEGER: u64 = 9_007_199_254_740_991;

/// Maximum recursive nesting depth accepted during JCS canonicalization (matches `serde_json` limit).
pub const MAX_CANONICAL_DEPTH: usize = 127;

/// Errors from canonical content-hash recompute.
#[derive(Debug, thiserror::Error)]
pub enum CanonicalError {
  /// RFC 8785 (JCS) canonicalization failed.
  #[error("JCS canonicalization failed: {0}")]
  Canonicalize(String),
}

/// Serialize a JSON string per RFC 8785 §3.2.2.2.
fn write_canonical_string(out: &mut String, s: &str) {
  out.push('"');
  for ch in s.chars() {
    match ch {
      '"' => out.push_str("\\\""),
      '\\' => out.push_str("\\\\"),
      '\u{0008}' => out.push_str("\\b"),
      '\u{000C}' => out.push_str("\\f"),
      '\n' => out.push_str("\\n"),
      '\r' => out.push_str("\\r"),
      '\t' => out.push_str("\\t"),
      c if (c as u32) < 0x20 => {
        let _ = write!(out, "\\u{:04x}", c as u32);
      }
      c => out.push(c),
    }
  }
  out.push('"');
}

fn is_lossless_jcs_decimal_str(token: &str) -> bool {
  let Ok(f) = token.parse::<f64>() else {
    return false;
  };
  f.is_finite() && serde_jcs::to_string(&f).ok().as_deref() == Some(token)
}

fn is_lossless_jcs_integer_i64(i: i64) -> bool {
  (-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&i) || is_lossless_jcs_decimal_str(&i.to_string())
}

fn is_lossless_jcs_integer_u64(u: u64) -> bool {
  u <= MAX_SAFE_UNSIGNED_INTEGER || is_lossless_jcs_decimal_str(&u.to_string())
}

/// Pre-scan raw JSON number tokens so un-exponented integers exceeding `u64::MAX`/`i64::MIN`
/// fail closed identically to TypeScript `assertSafeJcsJsonText` rather than silently coercing
/// through `serde_json::Deserializer`'s `f64` overflow fallback, while still allowing lossless
/// RFC 8785 / ES6 fixed-point integers (`1e16`..`1e20`).
fn validate_raw_json_numbers(bytes: &[u8]) -> Result<(), CanonicalError> {
  let mut i = 0usize;
  let len = bytes.len();
  while i < len {
    match bytes[i] {
      b'"' => {
        i += 1;
        while i < len {
          match bytes[i] {
            b'\\' => {
              i += 2;
            }
            b'"' => {
              i += 1;
              break;
            }
            _ => i += 1,
          }
        }
      }
      b'-' | b'0'..=b'9' => {
        let start = i;
        if bytes[i] == b'-' {
          i += 1;
        }
        while i < len && bytes[i].is_ascii_digit() {
          i += 1;
        }
        let mut is_float = false;
        if i < len && bytes[i] == b'.' {
          is_float = true;
          i += 1;
          while i < len && bytes[i].is_ascii_digit() {
            i += 1;
          }
        }
        if i < len && matches!(bytes[i], b'e' | b'E') {
          is_float = true;
          i += 1;
          if i < len && matches!(bytes[i], b'+' | b'-') {
            i += 1;
          }
          while i < len && bytes[i].is_ascii_digit() {
            i += 1;
          }
        }
        if !is_float {
          let token = std::str::from_utf8(&bytes[start..i]).map_err(|e| {
            CanonicalError::Canonicalize(format!("Invalid UTF-8 number token: {e}"))
          })?;
          let digit_count = if token.starts_with('-') {
            token.len().saturating_sub(1)
          } else {
            token.len()
          };
          if digit_count > 21 {
            return Err(CanonicalError::Canonicalize(format!(
              "integer {token} exceeds IEEE 754 safe integer range (+/-{MAX_SAFE_INTEGER})"
            )));
          }
          if token != "-0" {
            if let Ok(parsed_int) = token.parse::<i128>() {
              if !(-i128::from(MAX_SAFE_INTEGER)..=i128::from(MAX_SAFE_INTEGER))
                .contains(&parsed_int)
              {
                let Ok(f) = token.parse::<f64>() else {
                  return Err(CanonicalError::Canonicalize(format!(
                    "integer {token} exceeds IEEE 754 safe integer range (+/-{MAX_SAFE_INTEGER})"
                  )));
                };
                if !f.is_finite() || serde_jcs::to_string(&f).ok().as_deref() != Some(token) {
                  return Err(CanonicalError::Canonicalize(format!(
                    "integer {token} exceeds IEEE 754 safe integer range (+/-{MAX_SAFE_INTEGER})"
                  )));
                }
              }
            } else {
              return Err(CanonicalError::Canonicalize(format!(
                "invalid integer literal in JSON: {token}"
              )));
            }
          }
        }
      }
      _ => i += 1,
    }
  }
  Ok(())
}

/// Serialize a JSON number per RFC 8785 §3.2.2.3, failing closed on unsafe
/// integers (`|n| > 2^53 - 1`, except lossless ES6 fixed-point forms) and
/// non-finite floating-point values.
fn write_canonical_number(out: &mut String, n: &Number) -> Result<(), CanonicalError> {
  if let Some(i) = n.as_i64() {
    if !is_lossless_jcs_integer_i64(i) {
      return Err(CanonicalError::Canonicalize(format!(
        "integer {i} exceeds IEEE 754 safe integer range (+/-{MAX_SAFE_INTEGER})"
      )));
    }
    let _ = write!(out, "{i}");
    return Ok(());
  }

  if let Some(u) = n.as_u64() {
    if !is_lossless_jcs_integer_u64(u) {
      return Err(CanonicalError::Canonicalize(format!(
        "unsigned integer {u} exceeds IEEE 754 safe integer range ({MAX_SAFE_UNSIGNED_INTEGER})"
      )));
    }
    let _ = write!(out, "{u}");
    return Ok(());
  }

  if let Some(f) = n.as_f64() {
    if !f.is_finite() {
      return Err(CanonicalError::Canonicalize(format!(
        "non-finite floating-point number is not valid in RFC 8785 JCS: {f}"
      )));
    }
    if f == 0.0 {
      out.push('0');
      return Ok(());
    }
    let formatted = serde_jcs::to_string(&f)
      .map_err(|e| CanonicalError::Canonicalize(format!("float formatting failed: {e}")))?;
    out.push_str(&formatted);
    return Ok(());
  }

  Err(CanonicalError::Canonicalize(format!(
    "number out of IEEE 754 safe range: {n}"
  )))
}

/// Recursively serialize a [`serde_json::Value`] into RFC 8785 JCS canonical form,
/// failing closed when nesting depth exceeds [`MAX_CANONICAL_DEPTH`].
fn write_canonical_value(
  out: &mut String,
  value: &Value,
  depth: usize,
) -> Result<(), CanonicalError> {
  if depth > MAX_CANONICAL_DEPTH {
    return Err(CanonicalError::Canonicalize(format!(
      "JSON nesting depth exceeds maximum allowed depth of {MAX_CANONICAL_DEPTH}"
    )));
  }
  match value {
    Value::Null => out.push_str("null"),
    Value::Bool(true) => out.push_str("true"),
    Value::Bool(false) => out.push_str("false"),
    Value::Number(n) => write_canonical_number(out, n)?,
    Value::String(s) => write_canonical_string(out, s),
    Value::Array(items) => {
      out.push('[');
      for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
          out.push(',');
        }
        write_canonical_value(out, item, depth + 1)?;
      }
      out.push(']');
    }
    Value::Object(map) => {
      let mut entries: Vec<(&String, &Value)> = map.iter().collect();
      // RFC 8785 §3.2.3: sort property names by UTF-16 code units.
      entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
      out.push('{');
      for (idx, (k, v)) in entries.into_iter().enumerate() {
        if idx > 0 {
          out.push(',');
        }
        write_canonical_string(out, k);
        out.push(':');
        write_canonical_value(out, v, depth + 1)?;
      }
      out.push('}');
    }
  }
  Ok(())
}

/// Serialize any [`serde_json::Value`] into its exact RFC 8785 (JCS) canonical
/// UTF-8 string representation.
///
/// # Errors
/// Returns [`CanonicalError::Canonicalize`] if any integer exceeds the IEEE 754
/// safe integer range (`+/- 9_007_199_254_740_991`), any float is non-finite,
/// or JSON nesting depth exceeds [`MAX_CANONICAL_DEPTH`].
pub fn canonicalize_value(value: &Value) -> Result<String, CanonicalError> {
  let mut out = String::new();
  write_canonical_value(&mut out, value, 0)?;
  Ok(out)
}

struct StrictJsonSeed {
  depth: usize,
}

impl<'de> serde::de::DeserializeSeed<'de> for StrictJsonSeed {
  type Value = Value;

  fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
  where
    D: serde::Deserializer<'de>,
  {
    if self.depth > MAX_CANONICAL_DEPTH {
      return Err(serde::de::Error::custom(format!(
        "JSON nesting depth exceeds maximum allowed depth of {MAX_CANONICAL_DEPTH}"
      )));
    }
    deserializer.deserialize_any(StrictJsonVisitor { depth: self.depth })
  }
}

struct StrictJsonVisitor {
  depth: usize,
}

impl<'de> Visitor<'de> for StrictJsonVisitor {
  type Value = Value;

  fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str("any valid JSON value without duplicate object keys")
  }

  fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
    Ok(Value::Bool(v))
  }

  fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
    Ok(Value::Number(v.into()))
  }

  fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
    Ok(Value::Number(v.into()))
  }

  fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
  where
    E: serde::de::Error,
  {
    Number::from_f64(v)
      .map(Value::Number)
      .ok_or_else(|| E::custom(format!("non-finite floating-point number: {v}")))
  }

  fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
    Ok(Value::String(v.to_owned()))
  }

  fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
    Ok(Value::String(v))
  }

  fn visit_none<E>(self) -> Result<Self::Value, E> {
    Ok(Value::Null)
  }

  fn visit_unit<E>(self) -> Result<Self::Value, E> {
    Ok(Value::Null)
  }

  fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
  where
    D: serde::Deserializer<'de>,
  {
    StrictJsonSeed { depth: self.depth }.deserialize(deserializer)
  }

  fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
  where
    A: SeqAccess<'de>,
  {
    let cap = seq.size_hint().unwrap_or(0).min(1024);
    let mut vec = Vec::with_capacity(cap);
    while let Some(elem) = seq.next_element_seed(StrictJsonSeed {
      depth: self.depth + 1,
    })? {
      vec.push(elem);
    }
    Ok(Value::Array(vec))
  }

  fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
  where
    A: MapAccess<'de>,
  {
    let mut values = serde_json::Map::new();
    while let Some(key) = map.next_key::<String>()? {
      if values.contains_key(&key) {
        return Err(serde::de::Error::custom(format!(
          "RFC 8785 canonicalization rejected duplicate object key \"{key}\""
        )));
      }
      let value = map.next_value_seed(StrictJsonSeed {
        depth: self.depth + 1,
      })?;
      values.insert(key, value);
    }
    Ok(Value::Object(values))
  }
}

/// Parse UTF-8 JSON bytes into a [`serde_json::Value`] without duplicate keys.
///
/// Fails closed on any duplicate object key (including decoded `\uXXXX` escape
/// collisions), excessive nesting depth (> [`MAX_CANONICAL_DEPTH`]), non-finite
/// numbers, invalid UTF-8 / lone surrogates, or trailing tokens.
///
/// # Errors
/// Returns [`CanonicalError::Canonicalize`] on invalid JSON, duplicate object
/// keys, or depth-limit violations.
pub fn parse_json_no_duplicate_keys(bytes: &[u8]) -> Result<Value, CanonicalError> {
  validate_raw_json_numbers(bytes)?;
  let mut de = serde_json::Deserializer::from_slice(bytes);
  let value = StrictJsonSeed { depth: 0 }
    .deserialize(&mut de)
    .map_err(|e| CanonicalError::Canonicalize(format!("JSON parse error: {e}")))?;
  de.end()
    .map_err(|e| CanonicalError::Canonicalize(format!("JSON parse error: {e}")))?;
  Ok(value)
}

/// Parse raw UTF-8 JSON bytes rejecting duplicate object keys and serialize to
/// RFC 8785 (JCS) canonical form.
///
/// # Errors
/// Returns [`CanonicalError::Canonicalize`] on duplicate object keys, invalid
/// JSON, unsafe integers (`|n| > 2^53 - 1`), non-finite floats, or excessive
/// nesting depth.
pub fn canonicalize_raw_json(bytes: &[u8]) -> Result<String, CanonicalError> {
  let value = parse_json_no_duplicate_keys(bytes)?;
  canonicalize_value(&value)
}

/// Compute the RFC 8785 (JCS) canonical UTF-8 bytes of a package with the
/// `signatures` block removed.
///
/// # Errors
/// Returns [`CanonicalError::Canonicalize`] if any value violates RFC 8785 JCS
/// or IEEE 754 safe integer constraints.
pub fn canonical_package_bytes(raw: &Value) -> Result<Vec<u8>, CanonicalError> {
  let mut obj = raw.clone();
  if let Some(map) = obj.as_object_mut() {
    map.remove("signatures");
  }
  let canonical = canonicalize_value(&obj)?;
  Ok(canonical.into_bytes())
}

/// Recompute the canonical content hash of a package.
///
/// Per the JFX Signature Contract: sha256 of the RFC 8785 (JCS) canonical form
/// of the package with the `signatures` block removed, prefixed `sha256:`. MUST
/// byte-match the TS helper's `computeContentHash`. See
/// `docs/architecture/SIGNATURE_CONTRACT.md`.
pub fn recompute_content_hash(raw: &Value) -> Result<String, CanonicalError> {
  let canonical = canonical_package_bytes(raw)?;
  let digest = Sha256::digest(&canonical);
  Ok(format!("sha256:{}", hex::encode(digest)))
}

/// Recompute the canonical SHA-384 content hash (`sha384:<96-hex>`) of a package
/// (`ADR-019` Phase 2). MUST byte-match TypeScript `computeCanonicalContentHashSha384`.
pub fn recompute_content_hash_sha384(raw: &Value) -> Result<String, CanonicalError> {
  let canonical = canonical_package_bytes(raw)?;
  let digest = Sha384::digest(&canonical);
  Ok(format!("sha384:{}", hex::encode(digest)))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn removes_signatures_before_hashing() {
    let with_sig = serde_json::json!({
      "a": 1,
      "signatures": { "content_hash": "sha256:whatever" }
    });
    let without_sig = serde_json::json!({ "a": 1 });
    assert_eq!(
      recompute_content_hash(&with_sig).unwrap(),
      recompute_content_hash(&without_sig).unwrap()
    );
  }

  #[test]
  fn lowercase_hex_with_prefix() {
    let v = serde_json::json!({ "k": "v" });
    let h = recompute_content_hash(&v).unwrap();
    assert!(h.starts_with("sha256:"));
    let hex_part = &h["sha256:".len()..];
    assert_eq!(hex_part.len(), 64);
    assert!(
      hex_part
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    );
  }

  #[test]
  fn sorts_object_keys_by_utf16_code_units_for_astral_plane() {
    // U+10000 encodes as UTF-16 surrogate pair [0xD800, 0xDC00], which MUST
    // sort before U+FFFF ([0xFFFF]) per RFC 8785 §3.2.3.
    let v = serde_json::json!({
      "\u{10000}": 1,
      "\u{ffff}": 2,
      "a": 3
    });
    let canonical = canonicalize_value(&v).unwrap();
    assert_eq!(canonical, "{\"a\":3,\"\u{10000}\":1,\"\u{ffff}\":2}");
    // Matches JavaScript `canonicalize` + SHA-256 byte-for-byte.
    assert_eq!(
      recompute_content_hash(&v).unwrap(),
      "sha256:fe13f01b100da846fe864aa07d9df7cfe9ec8499fd0638967cbfdb33fef91321"
    );
  }

  #[test]
  fn rejects_unsafe_integers_above_ieee754_max_safe() {
    let unsafe_pos: Value = serde_json::from_str(r#"{"n": 9007199254740993}"#).unwrap();
    assert!(canonicalize_value(&unsafe_pos).is_err());

    let unsafe_neg: Value = serde_json::from_str(r#"{"n": -9007199254740993}"#).unwrap();
    assert!(canonicalize_value(&unsafe_neg).is_err());

    let safe_max: Value = serde_json::from_str(r#"{"n": 9007199254740991}"#).unwrap();
    assert_eq!(
      canonicalize_value(&safe_max).unwrap(),
      r#"{"n":9007199254740991}"#
    );

    let safe_min: Value = serde_json::from_str(r#"{"n": -9007199254740991}"#).unwrap();
    assert_eq!(
      canonicalize_value(&safe_min).unwrap(),
      r#"{"n":-9007199254740991}"#
    );
  }

  #[test]
  fn normalizes_negative_zero_and_control_char_escapes() {
    let neg_zero = serde_json::json!({ "z": -0.0 });
    assert_eq!(canonicalize_value(&neg_zero).unwrap(), r#"{"z":0}"#);

    let ctrl = serde_json::json!({ "s": "\u{0000}\u{0008}\t\n\u{000c}\r\u{001f}\"\\" });
    assert_eq!(
      canonicalize_value(&ctrl).unwrap(),
      r#"{"s":"\u0000\b\t\n\f\r\u001f\"\\"}"#
    );
  }

  #[test]
  fn formats_es6_floats_per_rfc8785() {
    let v = serde_json::json!({
      "a": 1e20,
      "b": 1e21,
      "c": 0.000_001,
      "d": 0.000_000_1
    });
    assert_eq!(
      canonicalize_value(&v).unwrap(),
      r#"{"a":100000000000000000000,"b":1e+21,"c":0.000001,"d":1e-7}"#
    );
  }

  #[test]
  fn rejects_json_nesting_exceeding_max_canonical_depth() {
    let mut deeply_nested = Value::Null;
    for _ in 0..=MAX_CANONICAL_DEPTH {
      deeply_nested = Value::Array(vec![deeply_nested]);
    }
    assert!(
      canonicalize_value(&deeply_nested).is_err(),
      "nesting beyond MAX_CANONICAL_DEPTH must fail closed"
    );

    let mut at_limit = Value::Null;
    for _ in 0..MAX_CANONICAL_DEPTH {
      at_limit = Value::Array(vec![at_limit]);
    }
    assert!(
      canonicalize_value(&at_limit).is_ok(),
      "nesting at MAX_CANONICAL_DEPTH should succeed"
    );
  }

  #[test]
  fn parse_json_no_duplicate_keys_rejects_top_level_nested_and_escaped_duplicates() {
    let top_err = parse_json_no_duplicate_keys(br#"{"execution":{},"execution":{}}"#).unwrap_err();
    assert!(
      top_err
        .to_string()
        .contains("duplicate object key \"execution\"")
    );

    let nested_err =
      parse_json_no_duplicate_keys(br#"{"execution":{"steps":[{"op":"A","op":"B"}]}}"#)
        .unwrap_err();
    assert!(
      nested_err
        .to_string()
        .contains("duplicate object key \"op\"")
    );

    let escaped_err =
      parse_json_no_duplicate_keys(br#"{"execution":{},"\u0065xecution":{}}"#).unwrap_err();
    assert!(
      escaped_err
        .to_string()
        .contains("duplicate object key \"execution\"")
    );

    let astral_err =
      parse_json_no_duplicate_keys("{\"\\ud83d\\ude00\":1,\"\u{1F600}\":2}".as_bytes())
        .unwrap_err();
    assert!(astral_err.to_string().contains("duplicate object key"));

    // Identical keys across sibling objects are allowed.
    let sibling =
      parse_json_no_duplicate_keys(br#"{"first":{"op":"A"},"second":{"op":"B"}}"#).unwrap();
    assert_eq!(sibling["first"]["op"], "A");
    assert_eq!(sibling["second"]["op"], "B");
  }

  #[test]
  fn canonicalize_raw_json_matches_ts_golden_floats_and_sha256() {
    let raw = br#"{"a":1e20,"b":1e21,"c":1.7976931348623157e308,"d":9007199254740991}"#;
    let canon = canonicalize_raw_json(raw).expect("valid finite IEEE-754 floats and safe int");
    assert_eq!(
      canon,
      r#"{"a":100000000000000000000,"b":1e+21,"c":1.7976931348623157e+308,"d":9007199254740991}"#
    );
    let parsed = parse_json_no_duplicate_keys(raw).unwrap();
    assert_eq!(
      recompute_content_hash(&parsed).unwrap(),
      "sha256:7d13e5ec97203a213780cacfb0ac704916061c29017a8f3415788963e3f8c98a"
    );
    // Re-ingesting the canonical fixed-point `1e20` form (`100000000000000000000`) and `1e16`
    // MUST succeed and produce identical canonical bytes and hash.
    assert_eq!(canonicalize_raw_json(canon.as_bytes()).unwrap(), canon);
    let canon_1e16 = canonicalize_raw_json(br#"{"a":1e16}"#).unwrap();
    assert_eq!(canon_1e16, r#"{"a":10000000000000000}"#);
    assert_eq!(
      canonicalize_raw_json(canon_1e16.as_bytes()).unwrap(),
      canon_1e16
    );
  }

  #[test]
  fn rejects_unsafe_int_overflow_float_lone_surrogate_and_trailing_json() {
    assert!(canonicalize_raw_json(br#"{"n":9007199254740993}"#).is_err());
    assert!(canonicalize_raw_json(br#"{"n":18446744073709551616}"#).is_err());
    assert!(canonicalize_raw_json(br#"{"n":99999999999999999999}"#).is_err());
    assert!(canonicalize_raw_json(br#"{"n":-9223372036854775809}"#).is_err());
    assert!(parse_json_no_duplicate_keys(br#"{"n":18446744073709551616}"#).is_err());
    assert!(parse_json_no_duplicate_keys(br#"{"n":99999999999999999999}"#).is_err());
    assert!(parse_json_no_duplicate_keys(br#"{"n":1e400}"#).is_err());
    assert!(parse_json_no_duplicate_keys(br#"{"s":"\ud800"}"#).is_err());
    assert!(parse_json_no_duplicate_keys(br#"{"a":1}{"a":2}"#).is_err());

    let at_depth = format!(
      "{}null{}",
      "[".repeat(MAX_CANONICAL_DEPTH),
      "]".repeat(MAX_CANONICAL_DEPTH)
    );
    assert!(parse_json_no_duplicate_keys(at_depth.as_bytes()).is_ok());

    let over_depth = format!(
      "{}null{}",
      "[".repeat(MAX_CANONICAL_DEPTH + 1),
      "]".repeat(MAX_CANONICAL_DEPTH + 1)
    );
    assert!(parse_json_no_duplicate_keys(over_depth.as_bytes()).is_err());
  }
}
