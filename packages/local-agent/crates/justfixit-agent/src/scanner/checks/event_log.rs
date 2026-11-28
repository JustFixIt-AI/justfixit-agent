//! Windows Event Log check. Acquisition uses the Windows Event Log API
//! (EvtQuery/EvtNext/EvtRender — the documented programmatic interface, same
//! as production monitoring agents). Analysis is pure and cross-platform.

use crate::scanner::Issue;
use crate::scanner::checks::CheckOutcome;

pub const PER_CHANNEL_CAP: usize = 2000;
const PROVIDER_THRESHOLD: usize = 50;
const TOTAL_THRESHOLD: usize = 500;

#[derive(Debug, Clone, PartialEq)]
pub struct ParsedEvent {
  pub provider: String,
  pub event_id: u32,
  pub level: u8,
}

pub fn parse_event_xml(xml: &str) -> Option<ParsedEvent> {
  use quick_xml::Reader;
  use quick_xml::events::Event;

  let mut reader = Reader::from_str(xml);
  let mut provider = String::new();
  let mut event_id: Option<u32> = None;
  let mut level: Option<u8> = None;
  let mut current = Vec::new();

  loop {
    match reader.read_event() {
      Ok(Event::Start(e) | Event::Empty(e)) => {
        current = e.name().as_ref().to_vec();
        if current == b"Provider" {
          for attr in e.attributes().flatten() {
            if attr.key.as_ref() == b"Name" {
              provider = String::from_utf8_lossy(&attr.value).into_owned();
            }
          }
        }
      }
      Ok(Event::Text(t)) => {
        let text = t.unescape().ok()?.into_owned();
        match current.as_slice() {
          b"EventID" => event_id = text.trim().parse().ok(),
          b"Level" => level = text.trim().parse().ok(),
          _ => {}
        }
      }
      Ok(Event::Eof) => break,
      Err(_) => return None,
      _ => {}
    }
  }
  Some(ParsedEvent {
    provider,
    event_id: event_id?,
    level: level.unwrap_or(2),
  })
}

pub fn analyze_events(events: &[ParsedEvent]) -> Vec<Issue> {
  use std::collections::HashMap;
  let mut issues = Vec::new();

  let disk = events
    .iter()
    .filter(|e| {
      matches!(
        e.provider.to_lowercase().as_str(),
        "disk" | "ntfs" | "volsnap"
      )
    })
    .count();
  if disk >= 2 {
    issues.push(Issue {
      id: "evtlog-disk".into(),
      title: "Disk errors detected".into(),
      description: format!(
        "Windows logged {disk} disk/filesystem errors in the past 24 hours. This can mean a failing drive or corrupt filesystem — back up important files soon."
      ),
      severity: 0,
      category: "errors".into(),
      fix_package_id: None,
      evidence: vec![format!("{disk} disk/Ntfs/volsnap error events in 24h")],
    });
  }

  let svc = events
    .iter()
    .filter(|e| e.provider == "Service Control Manager" && matches!(e.event_id, 7031 | 7034))
    .count();
  if svc >= 3 {
    issues.push(Issue {
      id: "evtlog-service-crash".into(),
      title: "A Windows service keeps crashing".into(),
      description: format!(
        "The Service Control Manager reported {svc} unexpected service terminations in the past 24 hours."
      ),
      severity: 1,
      category: "errors".into(),
      fix_package_id: None,
      evidence: vec![format!("{svc} SCM 7031/7034 events in 24h")],
    });
  }

  let bsod = events
    .iter()
    .filter(|e| {
      (e.provider.contains("Kernel-Power") && e.event_id == 41)
        || e.provider.contains("WHEA")
        || (e.event_id == 1001 && e.provider.to_lowercase().contains("bugcheck"))
    })
    .count();
  if bsod >= 1 {
    issues.push(Issue {
      id: "evtlog-bsod".into(),
      title: "Recent crash or dirty shutdown".into(),
      description: format!(
        "Windows recorded {bsod} unexpected shutdown/hardware error event(s) in the past 24 hours (blue screen, power loss, or hardware fault)."
      ),
      severity: 0,
      category: "errors".into(),
      fix_package_id: None,
      evidence: vec![format!("{bsod} Kernel-Power 41 / WHEA / BugCheck events in 24h")],
    });
  }

  let mut by_provider: HashMap<&str, usize> = HashMap::new();
  for e in events {
    *by_provider.entry(e.provider.as_str()).or_insert(0) += 1;
  }
  let mut sorted: Vec<_> = by_provider.into_iter().collect();
  sorted.sort_by_key(|(_, n)| std::cmp::Reverse(*n));

  if let Some((top, n)) = sorted.first() {
    if *n > PROVIDER_THRESHOLD && !top.is_empty() {
      let slug: String = top
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
      issues.push(Issue {
        id: format!("evtlog-{slug}"),
        title: format!("\"{top}\" is throwing errors"),
        description: format!(
          "\"{top}\" logged {n} errors in the past 24 hours. Something is broken — it may be crashing and restarting, or failing to reach a resource it needs."
        ),
        severity: 1,
        category: "errors".into(),
        fix_package_id: None,
        evidence: vec![format!("{n} error events from {top}")],
      });
    }
  }

  if events.len() > TOTAL_THRESHOLD {
    let top3: Vec<String> = sorted
      .iter()
      .take(3)
      .map(|(p, n)| format!("{p} ({n})"))
      .collect();
    issues.push(Issue {
      id: "evtlog-excessive".into(),
      title: "System generating excessive errors".into(),
      description: format!(
        "Windows logged {} error events in the past 24 hours. Top sources: {}.",
        events.len(),
        top3.join(", ")
      ),
      severity: 0,
      category: "errors".into(),
      fix_package_id: None,
      evidence: top3,
    });
  }

  issues
}

#[cfg(windows)]
#[allow(unsafe_code)] // Win32 EventLog API (EvtQuery/EvtNext/EvtRender) has no safe wrapper
mod acquire {
  use super::{PER_CHANNEL_CAP, ParsedEvent};

  const XPATH: &str =
    "*[System[(Level=1 or Level=2) and TimeCreated[timediff(@SystemTime) <= 86400000]]]";

  fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
  }

  pub fn query_channel(channel: &str) -> Result<Vec<ParsedEvent>, String> {
    use windows::Win32::System::EventLog::{
      EVT_HANDLE, EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection,
      EvtRender, EvtRenderEventXml,
    };
    use windows::core::PCWSTR;

    let channel_w = wide(channel);
    let query_w = wide(XPATH);
    let mut events = Vec::new();

    unsafe {
      let result_set = EvtQuery(
        None,
        PCWSTR(channel_w.as_ptr()),
        PCWSTR(query_w.as_ptr()),
        EvtQueryChannelPath.0 | EvtQueryReverseDirection.0,
      )
      .map_err(|e| format!("EvtQuery({channel}): {e}"))?;

      // EvtNext's `events` out-param is `&mut [isize]`, not `&mut [EVT_HANDLE]`
      // (EVT_HANDLE is a #[repr(transparent)] wrapper around isize) — wrap each
      // raw handle value before passing it to EvtRender/EvtClose.
      let mut raw_handles = [0isize; 64];
      loop {
        let remaining = PER_CHANNEL_CAP - events.len();
        if remaining == 0 {
          break;
        }
        let needed = remaining.min(raw_handles.len());
        let mut returned = 0u32;
        if EvtNext(
          result_set,
          &mut raw_handles[..needed],
          1000,
          0,
          &mut returned,
        )
        .is_err()
          || returned == 0
        {
          break;
        }
        const MAX_EVENT_XML_BYTES: usize = 1024 * 1024; // 1 MiB cap against OOM (#198)
        for &raw in &raw_handles[..returned as usize] {
          let h = EVT_HANDLE(raw);
          let mut used = 0u32;
          let mut props = 0u32;
          // First call gets required size; expected to fail with ERROR_INSUFFICIENT_BUFFER.
          let _ = EvtRender(None, h, EvtRenderEventXml.0, 0, None, &mut used, &mut props);
          let used_usize = used as usize;
          if used_usize > 0 && used_usize <= MAX_EVENT_XML_BYTES {
            // `used` is a byte count; the buffer is u16 (UTF-16), so convert accordingly.
            let mut buf = vec![0u16; used_usize.div_ceil(2) + 1];
            let render_ok = EvtRender(
              None,
              h,
              EvtRenderEventXml.0,
              (buf.len() * 2) as u32,
              Some(buf.as_mut_ptr().cast()),
              &mut used,
              &mut props,
            )
            .is_ok();
            if render_ok {
              let xml = String::from_utf16_lossy(&buf[..(used as usize / 2).min(buf.len())]);
              if let Some(ev) = super::parse_event_xml(xml.trim_end_matches('\0')) {
                events.push(ev);
              }
            }
          }
          // Always close the event handle, even if EvtRender failed or exceeded cap.
          let _ = EvtClose(h);
        }
      }
      let _ = EvtClose(result_set);
    }
    Ok(events)
  }
}

pub fn outcome() -> CheckOutcome {
  #[cfg(windows)]
  {
    let mut events = Vec::new();
    for channel in ["Application", "System"] {
      match acquire::query_channel(channel) {
        Ok(mut e) => events.append(&mut e),
        Err(msg) => return CheckOutcome::error("log_errors", msg),
      }
    }
    CheckOutcome::ran("log_errors", analyze_events(&events))
  }
  #[cfg(not(windows))]
  {
    CheckOutcome::unsupported("log_errors")
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  const SAMPLE: &str = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Service Control Manager'/><EventID>7031</EventID><Level>2</Level><TimeCreated SystemTime='2026-07-11T20:00:00Z'/></System><EventData/></Event>"#;

  #[test]
  fn parses_provider_id_level() {
    let e = parse_event_xml(SAMPLE).expect("parsed");
    assert_eq!(e.provider, "Service Control Manager");
    assert_eq!(e.event_id, 7031);
    assert_eq!(e.level, 2);
  }

  fn mk(provider: &str, event_id: u32, n: usize) -> Vec<ParsedEvent> {
    (0..n)
      .map(|_| ParsedEvent {
        provider: provider.into(),
        event_id,
        level: 2,
      })
      .collect()
  }

  #[test]
  fn disk_errors_are_critical() {
    let issues = analyze_events(&mk("Ntfs", 55, 2));
    assert!(
      issues
        .iter()
        .any(|i| i.severity == 0 && i.id == "evtlog-disk")
    );
  }

  #[test]
  fn service_crash_loop_detected() {
    let issues = analyze_events(&mk("Service Control Manager", 7031, 5));
    assert!(issues.iter().any(|i| i.id == "evtlog-service-crash"));
  }

  #[test]
  fn noisy_provider_flagged() {
    let issues = analyze_events(&mk("SomeDriver", 999, 60));
    assert!(issues.iter().any(|i| i.id == "evtlog-somedriver"));
  }

  #[test]
  fn quiet_system_is_clean() {
    assert!(analyze_events(&mk("App", 1, 3)).is_empty());
  }
}
