//! Minimal parser for Valve KeyValues (VDF), the text format Steam uses for
//! `libraryfolders.vdf`, `appmanifest_<appid>.acf` and `localconfig.vdf`.
//!
//! Deliberately not a general VDF implementation. It reads the subset those
//! three files actually use — quoted keys, quoted string values, and nested
//! braces — and ignores the rest. Steam writes these files itself, so the input
//! is well-formed in practice; the parser still has to survive a truncated or
//! half-written file, because Steam rewrites `localconfig.vdf` on exit and a
//! crash mid-write leaves exactly that.
//!
//! Comparisons on keys are case-insensitive: Steam is inconsistent about
//! casing between client versions (`"apps"` vs `"Apps"`, `"LaunchOptions"` vs
//! `"launchoptions"`), and matching exactly would silently find nothing.

use std::collections::BTreeMap;

/// A parsed KeyValues node: either a leaf string or a nested map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Vdf {
  Str(String),
  Map(BTreeMap<String, Vdf>),
}

impl Vdf {
  /// Case-insensitive child lookup. Returns `None` for leaves.
  pub fn get(&self, key: &str) -> Option<&Self> {
    match self {
      Self::Map(m) => m
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v),
      Self::Str(_) => None,
    }
  }

  /// Follow a chain of keys, e.g. `path(&["UserLocalConfigStore", "Software"])`.
  pub fn path(&self, keys: &[&str]) -> Option<&Self> {
    let mut node = self;
    for k in keys {
      node = node.get(k)?;
    }
    Some(node)
  }

  pub fn as_str(&self) -> Option<&str> {
    match self {
      Self::Str(s) => Some(s),
      Self::Map(_) => None,
    }
  }

  /// Entries of a map node, in key order. Empty for leaves.
  pub fn entries(&self) -> Vec<(&String, &Self)> {
    match self {
      Self::Map(m) => m.iter().collect(),
      Self::Str(_) => Vec::new(),
    }
  }
}

/// Parse a VDF/ACF document.
///
/// Returns the root as a map. Unterminated blocks are tolerated — whatever was
/// read before the truncation is returned rather than discarding the file,
/// because a half-written `localconfig.vdf` still carries usable entries and
/// refusing it would make the detector fail exactly when something is wrong.
pub fn parse(input: &str) -> Vdf {
  let mut chars = input.chars().peekable();
  Vdf::Map(parse_map(&mut chars, 0))
}

/// Guards against a pathological or hostile file recursing until the stack
/// blows — that would abort the process rather than fail the scan.
const MAX_DEPTH: usize = 64;

fn parse_map<I>(it: &mut std::iter::Peekable<I>, depth: usize) -> BTreeMap<String, Vdf>
where
  I: Iterator<Item = char>,
{
  let mut out = BTreeMap::new();

  loop {
    skip_trivia(it);
    match it.peek() {
      None => break,
      Some('}') => {
        it.next();
        break;
      }
      Some('"') => {}
      Some(_) => {
        // Unquoted token (rare but legal). Consume it as a key.
      }
    }

    let Some(key) = read_token(it) else { break };
    skip_trivia(it);

    match it.peek() {
      Some('{') => {
        it.next();
        let child = if depth >= MAX_DEPTH {
          // Past the limit, skip the block's contents rather than recursing.
          skip_block(it);
          BTreeMap::new()
        } else {
          parse_map(it, depth + 1)
        };
        out.insert(key, Vdf::Map(child));
      }
      Some(_) => {
        if let Some(value) = read_token(it) {
          out.insert(key, Vdf::Str(value));
        } else {
          break;
        }
      }
      None => break,
    }
  }

  out
}

fn skip_block<I>(it: &mut std::iter::Peekable<I>)
where
  I: Iterator<Item = char>,
{
  let mut depth = 1usize;
  while let Some(c) = it.next() {
    match c {
      '{' => depth += 1,
      '}' => {
        depth -= 1;
        if depth == 0 {
          return;
        }
      }
      '"' => {
        // Skip a string so braces inside it are not counted.
        while let Some(s) = it.next() {
          if s == '\\' {
            it.next();
          } else if s == '"' {
            break;
          }
        }
      }
      _ => {}
    }
  }
}

/// Whitespace and `//` line comments.
fn skip_trivia<I>(it: &mut std::iter::Peekable<I>)
where
  I: Iterator<Item = char>,
{
  loop {
    while it.peek().is_some_and(|c| c.is_whitespace()) {
      it.next();
    }
    if it.peek() == Some(&'/') {
      it.next();
      if it.peek() == Some(&'/') {
        for c in it.by_ref() {
          if c == '\n' {
            break;
          }
        }
        continue;
      }
      // A lone '/' is not a comment; nothing sensible to do but stop.
      return;
    }
    return;
  }
}

/// Read one token: a quoted string (with `\\` escapes) or a bare word.
fn read_token<I>(it: &mut std::iter::Peekable<I>) -> Option<String>
where
  I: Iterator<Item = char>,
{
  skip_trivia(it);
  match it.peek()? {
    '"' => {
      it.next();
      let mut s = String::new();
      while let Some(c) = it.next() {
        match c {
          '\\' => match it.next() {
            Some('n') => s.push('\n'),
            Some('t') => s.push('\t'),
            Some(other) => s.push(other),
            None => break,
          },
          '"' => return Some(s),
          _ => s.push(c),
        }
      }
      // Truncated mid-string: keep what we read.
      Some(s)
    }
    '{' | '}' => None,
    _ => {
      let mut s = String::new();
      while let Some(&c) = it.peek() {
        if c.is_whitespace() || c == '{' || c == '}' || c == '"' {
          break;
        }
        s.push(c);
        it.next();
      }
      if s.is_empty() { None } else { Some(s) }
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn parses_nested_quoted_keyvalues() {
    let v = parse(
      r#"
      "libraryfolders"
      {
        "0"
        {
          "path"  "C:\\Program Files (x86)\\Steam"
          "label" ""
        }
      }
    "#,
    );
    assert_eq!(
      v.path(&["libraryfolders", "0", "path"])
        .and_then(Vdf::as_str),
      Some(r"C:\Program Files (x86)\Steam")
    );
  }

  #[test]
  fn key_lookup_is_case_insensitive() {
    // Steam varies casing between client versions; exact matching would
    // silently find nothing.
    let v = parse(r#""UserLocalConfigStore" { "Apps" { "570" { "LaunchOptions" "-vulkan" } } }"#);
    assert_eq!(
      v.path(&["userlocalconfigstore", "apps", "570", "launchoptions"])
        .and_then(Vdf::as_str),
      Some("-vulkan")
    );
  }

  #[test]
  fn tolerates_a_truncated_file() {
    // Steam rewrites localconfig.vdf on exit; a crash mid-write leaves this.
    // Returning what was read beats failing the whole scan.
    let v = parse(r#""root" { "apps" { "440" { "LaunchOptions" "-dx11""#);
    assert!(v.path(&["root", "apps", "440"]).is_some());
  }

  #[test]
  fn skips_line_comments() {
    let v = parse("\"a\"\n{\n // a comment\n \"b\" \"c\"\n}\n");
    assert_eq!(v.path(&["a", "b"]).and_then(Vdf::as_str), Some("c"));
  }

  #[test]
  fn handles_escaped_quotes_in_values() {
    let v = parse(r#""a" { "opts" "-name \"my server\"" }"#);
    assert_eq!(
      v.path(&["a", "opts"]).and_then(Vdf::as_str),
      Some(r#"-name "my server""#)
    );
  }

  #[test]
  fn deep_nesting_does_not_blow_the_stack() {
    let deep = format!("{}{}", r#""k" { "#.repeat(500), "}".repeat(500));
    let _ = parse(&deep); // must return, not abort the process
  }

  #[test]
  fn empty_input_is_an_empty_map() {
    assert_eq!(parse("").entries().len(), 0);
  }
}
