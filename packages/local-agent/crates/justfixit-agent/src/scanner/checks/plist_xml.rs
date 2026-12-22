//! Bounded, fail-closed Apple XML 1.0 property list (`plist`) parser.
//!
//! Uses `quick-xml` (MIT) to parse `<plist version="1.0">` XML documents such as
//! macOS `profiles list -output stdout-xml` output and `/Library/Managed Preferences`
//! XML plists without shelling out or allocating unbounded memory.
//!
//! # Security Invariants
//! - Enforces strict input size (`MAX_PLIST_XML_BYTES`), nesting depth
//!   (`MAX_PLIST_DEPTH`), and node count (`MAX_PLIST_NODES`) ceilings so
//!   malformed or adversarially nested XML fails closed.
//! - Never panics and never invokes external processes.

use quick_xml::Reader;
use quick_xml::events::Event;
use std::collections::BTreeMap;
use thiserror::Error;

/// Maximum XML plist byte length accepted by [`parse_xml_plist`].
pub const MAX_PLIST_XML_BYTES: usize = 2 * 1024 * 1024;

/// Maximum `<dict>` / `<array>` nesting depth accepted by [`parse_xml_plist`].
pub const MAX_PLIST_DEPTH: usize = 32;

/// Maximum total parsed plist nodes accepted by [`parse_xml_plist`].
pub const MAX_PLIST_NODES: usize = 16_384;

/// Structured error returned when an Apple XML plist fails validation or parsing.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PlistParseError {
  /// Input XML exceeded [`MAX_PLIST_XML_BYTES`].
  #[error("XML plist size {size} exceeds maximum {max} bytes")]
  InputTooLarge { size: usize, max: usize },
  /// Container nesting exceeded [`MAX_PLIST_DEPTH`].
  #[error("XML plist nesting depth exceeded limit of {0}")]
  DepthExceeded(usize),
  /// Total parsed node count exceeded [`MAX_PLIST_NODES`].
  #[error("XML plist node count exceeded limit of {0}")]
  NodeLimitExceeded(usize),
  /// A `<key>` appeared outside a `<dict>` or a value appeared in a `<dict>` without a preceding `<key>`.
  #[error("malformed plist dictionary structure: {0}")]
  InvalidDictStructure(&'static str),
  /// Underlying XML syntax or unescape error.
  #[error("XML parse error: {0}")]
  XmlError(String),
  /// Document contained no root plist value or had unclosed containers.
  #[error("incomplete or empty XML plist document")]
  IncompleteDocument,
}

/// Typed representation of a parsed Apple XML property list value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlistValue {
  /// `<dict>` mapping keys to values.
  Dict(BTreeMap<String, PlistValue>),
  /// `<array>` of ordered values.
  Array(Vec<PlistValue>),
  /// `<string>` or `<date>` text value.
  String(String),
  /// `<integer>` signed 64-bit integer value.
  Integer(i64),
  /// `<true/>` or `<false/>` boolean value.
  Bool(bool),
  /// `<data>` or `<real>` raw text payload preserved as opaque string.
  Opaque(String),
}

impl PlistValue {
  /// Borrow the underlying dictionary map if this value is [`PlistValue::Dict`].
  pub fn as_dict(&self) -> Option<&BTreeMap<String, PlistValue>> {
    match self {
      Self::Dict(map) => Some(map),
      _ => None,
    }
  }

  /// Borrow the underlying slice if this value is [`PlistValue::Array`].
  pub fn as_array(&self) -> Option<&[PlistValue]> {
    match self {
      Self::Array(items) => Some(items),
      _ => None,
    }
  }

  /// Borrow the underlying string if this value is [`PlistValue::String`].
  pub fn as_str(&self) -> Option<&str> {
    match self {
      Self::String(s) => Some(s.as_str()),
      _ => None,
    }
  }

  /// Return the boolean value if this value is [`PlistValue::Bool`].
  pub fn as_bool(&self) -> Option<bool> {
    match self {
      Self::Bool(b) => Some(*b),
      _ => None,
    }
  }

  /// Look up a nested value by key when this value is a [`PlistValue::Dict`].
  pub fn get(&self, key: &str) -> Option<&PlistValue> {
    self.as_dict()?.get(key)
  }

  /// Look up a string field by key when this value is a [`PlistValue::Dict`].
  pub fn get_str(&self, key: &str) -> Option<&str> {
    self.get(key)?.as_str()
  }

  /// Look up a boolean field by key when this value is a [`PlistValue::Dict`].
  pub fn get_bool(&self, key: &str) -> Option<bool> {
    self.get(key)?.as_bool()
  }

  /// Look up an array field by key when this value is a [`PlistValue::Dict`].
  pub fn get_array(&self, key: &str) -> Option<&[PlistValue]> {
    self.get(key)?.as_array()
  }

  /// Look up a dictionary field by key when this value is a [`PlistValue::Dict`].
  pub fn get_dict(&self, key: &str) -> Option<&BTreeMap<String, PlistValue>> {
    self.get(key)?.as_dict()
  }
}

enum Container {
  Dict {
    map: BTreeMap<String, PlistValue>,
    pending_key: Option<String>,
  },
  Array(Vec<PlistValue>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeafKind {
  Key,
  String,
  Integer,
  Date,
  Data,
  Real,
}

fn push_value(
  stack: &mut [Container],
  root: &mut Option<PlistValue>,
  nodes: &mut usize,
  value: PlistValue,
) -> Result<(), PlistParseError> {
  *nodes = nodes.saturating_add(1);
  if *nodes > MAX_PLIST_NODES {
    return Err(PlistParseError::NodeLimitExceeded(MAX_PLIST_NODES));
  }

  match stack.last_mut() {
    Some(Container::Array(items)) => {
      items.push(value);
      Ok(())
    }
    Some(Container::Dict { map, pending_key }) => {
      let Some(key) = pending_key.take() else {
        return Err(PlistParseError::InvalidDictStructure(
          "value inside <dict> without preceding <key>",
        ));
      };
      map.insert(key, value);
      Ok(())
    }
    None => {
      if root.is_some() {
        return Err(PlistParseError::InvalidDictStructure(
          "multiple root values in plist",
        ));
      }
      *root = Some(value);
      Ok(())
    }
  }
}

/// Parse an Apple XML 1.0 property list document into a [`PlistValue`].
///
/// Fails closed on oversize inputs, excessive nesting depth or node counts,
/// malformed dictionary key/value pairing, or invalid XML syntax.
pub fn parse_xml_plist(xml: &str) -> Result<PlistValue, PlistParseError> {
  if xml.len() > MAX_PLIST_XML_BYTES {
    return Err(PlistParseError::InputTooLarge {
      size: xml.len(),
      max: MAX_PLIST_XML_BYTES,
    });
  }

  let mut reader = Reader::from_str(xml);
  let mut stack: Vec<Container> = Vec::new();
  let mut root: Option<PlistValue> = None;
  let mut nodes: usize = 0;
  let mut active_leaf: Option<LeafKind> = None;
  let mut leaf_text = String::new();

  loop {
    match reader.read_event() {
      Ok(Event::Start(e)) => {
        let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
        match tag.as_str() {
          "plist" => {}
          "dict" => {
            if stack.len() >= MAX_PLIST_DEPTH {
              return Err(PlistParseError::DepthExceeded(MAX_PLIST_DEPTH));
            }
            stack.push(Container::Dict {
              map: BTreeMap::new(),
              pending_key: None,
            });
          }
          "array" => {
            if stack.len() >= MAX_PLIST_DEPTH {
              return Err(PlistParseError::DepthExceeded(MAX_PLIST_DEPTH));
            }
            stack.push(Container::Array(Vec::new()));
          }
          "key" => {
            active_leaf = Some(LeafKind::Key);
            leaf_text.clear();
          }
          "string" => {
            active_leaf = Some(LeafKind::String);
            leaf_text.clear();
          }
          "integer" => {
            active_leaf = Some(LeafKind::Integer);
            leaf_text.clear();
          }
          "date" => {
            active_leaf = Some(LeafKind::Date);
            leaf_text.clear();
          }
          "data" => {
            active_leaf = Some(LeafKind::Data);
            leaf_text.clear();
          }
          "real" => {
            active_leaf = Some(LeafKind::Real);
            leaf_text.clear();
          }
          _ => {
            return Err(PlistParseError::XmlError(format!(
              "unexpected plist element <{tag}>"
            )));
          }
        }
      }
      Ok(Event::Empty(e)) => {
        let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
        match tag.as_str() {
          "plist" => {}
          "true" => push_value(&mut stack, &mut root, &mut nodes, PlistValue::Bool(true))?,
          "false" => push_value(&mut stack, &mut root, &mut nodes, PlistValue::Bool(false))?,
          "dict" => push_value(
            &mut stack,
            &mut root,
            &mut nodes,
            PlistValue::Dict(BTreeMap::new()),
          )?,
          "array" => push_value(
            &mut stack,
            &mut root,
            &mut nodes,
            PlistValue::Array(Vec::new()),
          )?,
          "string" | "date" => push_value(
            &mut stack,
            &mut root,
            &mut nodes,
            PlistValue::String(String::new()),
          )?,
          "data" | "real" => push_value(
            &mut stack,
            &mut root,
            &mut nodes,
            PlistValue::Opaque(String::new()),
          )?,
          "key" => {
            let Some(Container::Dict { pending_key, .. }) = stack.last_mut() else {
              return Err(PlistParseError::InvalidDictStructure(
                "<key/> outside <dict>",
              ));
            };
            if pending_key.is_some() {
              return Err(PlistParseError::InvalidDictStructure(
                "consecutive <key> tags without value",
              ));
            }
            *pending_key = Some(String::new());
          }
          _ => {
            return Err(PlistParseError::XmlError(format!(
              "unexpected empty plist element <{tag}/>"
            )));
          }
        }
      }
      Ok(Event::Text(t)) => {
        if active_leaf.is_some() {
          let decoded = t
            .unescape()
            .map_err(|err| PlistParseError::XmlError(err.to_string()))?;
          leaf_text.push_str(&decoded);
        }
      }
      Ok(Event::CData(c)) => {
        if active_leaf.is_some() {
          leaf_text.push_str(&String::from_utf8_lossy(c.as_ref()));
        }
      }
      Ok(Event::End(e)) => {
        let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
        match tag.as_str() {
          "plist" => {}
          "dict" => {
            let Some(Container::Dict { map, pending_key }) = stack.pop() else {
              return Err(PlistParseError::InvalidDictStructure("unmatched </dict>"));
            };
            if pending_key.is_some() {
              return Err(PlistParseError::InvalidDictStructure(
                "dangling <key> without value before </dict>",
              ));
            }
            push_value(&mut stack, &mut root, &mut nodes, PlistValue::Dict(map))?;
          }
          "array" => {
            let Some(Container::Array(items)) = stack.pop() else {
              return Err(PlistParseError::InvalidDictStructure("unmatched </array>"));
            };
            push_value(&mut stack, &mut root, &mut nodes, PlistValue::Array(items))?;
          }
          "key" => {
            if active_leaf != Some(LeafKind::Key) {
              return Err(PlistParseError::InvalidDictStructure("unmatched </key>"));
            }
            active_leaf = None;
            let Some(Container::Dict { pending_key, .. }) = stack.last_mut() else {
              return Err(PlistParseError::InvalidDictStructure(
                "<key> outside <dict>",
              ));
            };
            if pending_key.is_some() {
              return Err(PlistParseError::InvalidDictStructure(
                "consecutive <key> tags without value",
              ));
            }
            *pending_key = Some(std::mem::take(&mut leaf_text));
          }
          "string" | "date" => {
            active_leaf = None;
            let val = std::mem::take(&mut leaf_text);
            push_value(&mut stack, &mut root, &mut nodes, PlistValue::String(val))?;
          }
          "integer" => {
            active_leaf = None;
            let raw = std::mem::take(&mut leaf_text);
            let parsed = raw.trim().parse::<i64>().map_err(|err| {
              PlistParseError::XmlError(format!("invalid integer '{raw}': {err}"))
            })?;
            push_value(
              &mut stack,
              &mut root,
              &mut nodes,
              PlistValue::Integer(parsed),
            )?;
          }
          "data" | "real" => {
            active_leaf = None;
            let val = std::mem::take(&mut leaf_text);
            push_value(&mut stack, &mut root, &mut nodes, PlistValue::Opaque(val))?;
          }
          _ => {
            return Err(PlistParseError::XmlError(format!(
              "unexpected closing plist element </{tag}>"
            )));
          }
        }
      }
      Ok(Event::Eof) => break,
      Ok(Event::Decl(_) | Event::DocType(_) | Event::Comment(_) | Event::PI(_)) => {}
      Err(err) => return Err(PlistParseError::XmlError(err.to_string())),
    }
  }

  if !stack.is_empty() || active_leaf.is_some() {
    return Err(PlistParseError::IncompleteDocument);
  }

  root.ok_or(PlistParseError::IncompleteDocument)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn parses_nested_dict_array_and_primitives() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>HomepageLocation</key>
  <string>https://search.myway.com/?q=1&amp;b=2</string>
  <key>DefaultSearchProviderEnabled</key>
  <true/>
  <key>ExtensionInstallForcelist</key>
  <array>
    <string>abcdefghijklmnopabcdefghijklmnop;https://evil.example/update.xml</string>
  </array>
  <key>EmptyDict</key>
  <dict/>
  <key>Version</key>
  <integer>42</integer>
</dict>
</plist>"#;

    let val = parse_xml_plist(xml).unwrap();
    assert_eq!(
      val.get_str("HomepageLocation"),
      Some("https://search.myway.com/?q=1&b=2")
    );
    assert_eq!(val.get_bool("DefaultSearchProviderEnabled"), Some(true));
    assert_eq!(val.get_array("ExtensionInstallForcelist").unwrap().len(), 1);
    assert_eq!(val.get_dict("EmptyDict").unwrap().len(), 0);
    assert_eq!(val.get("Version"), Some(&PlistValue::Integer(42)));
  }

  #[test]
  fn rejects_excessive_nesting_depth_fail_closed() {
    let mut xml = String::from("<plist version=\"1.0\">");
    for _ in 0..=MAX_PLIST_DEPTH {
      xml.push_str("<array>");
    }
    for _ in 0..=MAX_PLIST_DEPTH {
      xml.push_str("</array>");
    }
    xml.push_str("</plist>");

    assert_eq!(
      parse_xml_plist(&xml),
      Err(PlistParseError::DepthExceeded(MAX_PLIST_DEPTH))
    );
  }

  #[test]
  fn rejects_dangling_key_and_missing_key() {
    let dangling = "<plist><dict><key>orphan</key></dict></plist>";
    assert!(matches!(
      parse_xml_plist(dangling),
      Err(PlistParseError::InvalidDictStructure(_))
    ));

    let missing_key = "<plist><dict><string>value</string></dict></plist>";
    assert!(matches!(
      parse_xml_plist(missing_key),
      Err(PlistParseError::InvalidDictStructure(_))
    ));
  }

  #[test]
  fn rejects_oversized_input() {
    let huge = "a".repeat(MAX_PLIST_XML_BYTES + 1);
    assert!(matches!(
      parse_xml_plist(&huge),
      Err(PlistParseError::InputTooLarge { .. })
    ));
  }
}
