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

use std::fmt::Write as _;

use serde_json::{Number, Value};
use sha2::{Digest, Sha256, Sha384};

/// Maximum IEEE 754 exact integer representable without precision loss in
/// JavaScript `Number` (`Number.MAX_SAFE_INTEGER = 2^53 - 1`).
pub const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

/// Maximum IEEE 754 exact unsigned integer (`2^53 - 1`).
const MAX_SAFE_UNSIGNED_INTEGER: u64 = 9_007_199_254_740_991;

/// Maximum recursive nesting depth accepted during JCS canonicalization.
pub const MAX_CANONICAL_DEPTH: usize = 128;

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

/// Serialize a JSON number per RFC 8785 §3.2.2.3, failing closed on unsafe
/// integers (`|n| > 2^53 - 1`) and non-finite floating-point values.
fn write_canonical_number(out: &mut String, n: &Number) -> Result<(), CanonicalError> {
  if let Some(i) = n.as_i64() {
    if !(-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&i) {
      return Err(CanonicalError::Canonicalize(format!(
        "integer {i} exceeds IEEE 754 safe integer range (+/-{MAX_SAFE_INTEGER})"
      )));
    }
    let _ = write!(out, "{i}");
    return Ok(());
  }

  if let Some(u) = n.as_u64() {
    if u > MAX_SAFE_UNSIGNED_INTEGER {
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
}
