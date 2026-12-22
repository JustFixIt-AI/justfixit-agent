//! Windows Event Log scanner check.
//!
//! Acquisition uses the documented Win32 Event Log API (`EvtQuery`/`EvtNext`/
//! `EvtRender`) with bounded per-channel caps and XML size limits. Query
//! construction, XML parsing, benign OS-noise filtering, and event
//! classification are pure Rust and unit-tested across macOS, Linux, and
//! Windows.

use crate::scanner::Issue;
use crate::scanner::checks::CheckOutcome;
use std::collections::HashMap;

/// Maximum number of events rendered per Event Log channel in a single scan.
pub const PER_CHANNEL_CAP: usize = 2000;

/// Default lookback window: 7 days in milliseconds (`7 * 24 * 60 * 60 * 1000`).
pub const DEFAULT_LOOKBACK_MS: u64 = 604_800_000;

/// Default recency window: 24 hours in milliseconds (`24 * 60 * 60 * 1000`).
pub const RECENCY_WINDOW_24H_MS: u64 = 86_400_000;

/// Minimum allowed lookback window (1 minute) for config validation.
pub const MIN_LOOKBACK_MS: u64 = 60_000;

/// Maximum allowed lookback window (30 days) for config validation.
pub const MAX_LOOKBACK_MS: u64 = 30 * 86_400_000;

/// Maximum rendered XML byte length per event (1 MiB cap against OOM).
pub const MAX_EVENT_XML_BYTES: usize = 1024 * 1024;

/// Maximum extracted text bytes kept in `ParsedEvent::message` per event.
const MAX_PARSED_MESSAGE_BYTES: usize = 4096;

/// Maximum structured `<Data>` / `<UserData>` fields retained per event.
const MAX_PARSED_DATA_FIELDS: usize = 64;

/// Core Windows Event Log channels always queried; failure fails the check.
pub const CORE_CHANNELS: &[&str] = &["Application", "System"];

/// Curated optional operational/admin/security channels queried best-effort.
///
/// Channels may be absent on some Windows SKUs or return `ACCESS_DENIED` when
/// running non-elevated (notably `Security`); missing or denied optional
/// channels are skipped gracefully without failing the core scan.
pub const OPTIONAL_CHANNELS: &[&str] = &[
  "Security",
  "Microsoft-Windows-Windows Defender/Operational",
  "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
  "Microsoft-Windows-PrintService/Admin",
  "Microsoft-Windows-UAC/Operational",
  "Microsoft-Windows-WMI-Activity/Operational",
  "Microsoft-Windows-Storage-Storport/Operational",
  "Microsoft-Windows-Storage-ClassPnP/Operational",
  "Microsoft-Windows-Crypto-NCrypt/Operational",
  "Microsoft-Windows-Kernel-Boot/Operational",
  "Microsoft-Windows-Kernel-PnP/Configuration",
  "Microsoft-Windows-Host-Network-Service-Admin",
  "Microsoft-Windows-NlaSvc/Operational",
  "Microsoft-Windows-StateRepository/Operational",
  "Microsoft-Windows-AppXDeploymentServer/Operational",
  "Microsoft-Windows-Store/Operational",
  "Microsoft-Windows-Diagnostics-Performance/Operational",
  "Microsoft-Windows-WinRM/Operational",
  "Microsoft-Windows-AppModel-Runtime/Admin",
];

/// Validated configuration governing Windows Event Log acquisition and
/// classification thresholds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventLogConfig {
  /// Lookback window in milliseconds (default: 7 days = `604_800_000`).
  pub lookback_ms: u64,
  /// Recency window in milliseconds for 24-hour burst checks (default: `86_400_000`).
  pub recency_window_ms: u64,
  /// Maximum events fetched per channel (default: `2000`).
  pub per_channel_cap: usize,
  /// Maximum byte size of a single rendered event XML payload (default: 1 MiB).
  pub max_event_xml_bytes: usize,
  /// Threshold for flagging a single generic noisy provider over 7 days (default: `200`).
  pub provider_threshold: usize,
  /// Threshold for flagging excessive aggregate non-benign errors over 7 days (default: `1500`).
  pub total_threshold: usize,
  /// Threshold for DNS Client timeout/general errors over 7 days (default: `10`).
  pub dns_timeout_threshold: usize,
  /// Threshold for generic SCM 7031/7034 service crashes over 7 days (default: `10`).
  pub service_crash_threshold: usize,
  /// 24h threshold for interactive LogonType 2/7/11 auth failures (default: `15`).
  pub auth_interactive_24h_threshold: usize,
  /// 24h threshold for network/RDP LogonType 3/10 (and 4771/4776) auth failures (default: `10`).
  pub auth_network_24h_threshold: usize,
  /// 7d threshold for network/RDP LogonType 3/10 (and 4771/4776) auth failures (default: `25`).
  pub auth_network_7d_threshold: usize,
  /// 24h threshold for service LogonType 5 auth failures (default: `5`).
  pub auth_service_24h_threshold: usize,
  /// 7d threshold for Kernel-Power 41 dirty power cuts without BugcheckCode (default: `2`).
  pub dirty_power_cut_7d_threshold: usize,
  /// Slow boot threshold in milliseconds for Diagnostics-Performance ID 100 (`60_000`).
  pub slow_boot_ms: u64,
  /// Slow shutdown threshold in milliseconds for Diagnostics-Performance ID 200 (`45_000`).
  pub slow_shutdown_ms: u64,
}

impl Default for EventLogConfig {
  fn default() -> Self {
    Self {
      lookback_ms: DEFAULT_LOOKBACK_MS,
      recency_window_ms: RECENCY_WINDOW_24H_MS,
      per_channel_cap: PER_CHANNEL_CAP,
      max_event_xml_bytes: MAX_EVENT_XML_BYTES,
      provider_threshold: 200,
      total_threshold: 1500,
      dns_timeout_threshold: 10,
      service_crash_threshold: 10,
      auth_interactive_24h_threshold: 15,
      auth_network_24h_threshold: 10,
      auth_network_7d_threshold: 25,
      auth_service_24h_threshold: 5,
      dirty_power_cut_7d_threshold: 2,
      slow_boot_ms: 60_000,
      slow_shutdown_ms: 45_000,
    }
  }
}

impl EventLogConfig {
  /// Validate configuration bounds fail-closed.
  ///
  /// # Errors
  /// Returns an error description if any bound is zero or exceeds safety limits.
  pub fn validate(&self) -> Result<(), String> {
    if self.lookback_ms < MIN_LOOKBACK_MS || self.lookback_ms > MAX_LOOKBACK_MS {
      return Err(format!(
        "lookback_ms {} out of allowed range [{MIN_LOOKBACK_MS}, {MAX_LOOKBACK_MS}]",
        self.lookback_ms
      ));
    }
    if self.recency_window_ms < MIN_LOOKBACK_MS || self.recency_window_ms > MAX_LOOKBACK_MS {
      return Err(format!(
        "recency_window_ms {} out of allowed range [{MIN_LOOKBACK_MS}, {MAX_LOOKBACK_MS}]",
        self.recency_window_ms
      ));
    }
    if self.per_channel_cap == 0 || self.per_channel_cap > 10_000 {
      return Err(format!(
        "per_channel_cap {} out of allowed range [1, 10000]",
        self.per_channel_cap
      ));
    }
    if self.max_event_xml_bytes < 4096 || self.max_event_xml_bytes > 4 * 1024 * 1024 {
      return Err(format!(
        "max_event_xml_bytes {} out of allowed range [4096, 4194304]",
        self.max_event_xml_bytes
      ));
    }
    if self.provider_threshold == 0
      || self.total_threshold == 0
      || self.dns_timeout_threshold == 0
      || self.service_crash_threshold == 0
      || self.auth_interactive_24h_threshold == 0
      || self.auth_network_24h_threshold == 0
      || self.auth_network_7d_threshold == 0
      || self.auth_service_24h_threshold == 0
      || self.dirty_power_cut_7d_threshold == 0
    {
      return Err("event log classification thresholds must be >= 1".into());
    }
    if self.slow_boot_ms == 0 || self.slow_shutdown_ms == 0 {
      return Err("slow_boot_ms and slow_shutdown_ms must be >= 1".into());
    }
    Ok(())
  }

  /// Human-readable description of the configured lookback window.
  fn window_label(&self) -> String {
    if self.lookback_ms.is_multiple_of(86_400_000) {
      let days = self.lookback_ms / 86_400_000;
      if days == 1 {
        "24 hours".to_string()
      } else {
        format!("{days} days")
      }
    } else if self.lookback_ms.is_multiple_of(3_600_000) {
      format!("{} hours", self.lookback_ms / 3_600_000)
    } else {
      format!("{} minutes", self.lookback_ms / 60_000)
    }
  }
}

/// Build the bounded Windows Event Log XPath 1.0 filter for a given channel
/// and lookback window in milliseconds.
///
/// The `Security` channel uses Audit Failure keyword masking (`0x10000000000000`)
/// restricted to authentication failure IDs `4625`, `4771`, and `4776`. The
/// `System` channel adds `Level=3` strictly for DNS timeout (`1014`) and GPU
/// TDR reset (`4101`) so warning-level spam is not pulled.
pub fn build_channel_xpath(channel: &str, lookback_ms: u64) -> String {
  match channel {
    "Security" => format!(
      "*[System[band(Keywords,0x10000000000000) and (EventID=4625 or EventID=4771 or EventID=4776) and TimeCreated[timediff(@SystemTime) <= {lookback_ms}]]]"
    ),
    "System" => format!(
      "*[System[(Level=1 or Level=2 or (Level=3 and ((EventID=1014 and Provider[@Name='Microsoft-Windows-DNS-Client']) or (EventID=4101 and Provider[@Name='Display'])))) and TimeCreated[timediff(@SystemTime) <= {lookback_ms}]]]"
    ),
    "Microsoft-Windows-Diagnostics-Performance/Operational" => format!(
      "*[System[(Level=1 or Level=2 or (Level=3 and (EventID=100 or EventID=200))) and TimeCreated[timediff(@SystemTime) <= {lookback_ms}]]]"
    ),
    "Microsoft-Windows-Storage-Storport/Operational" => format!(
      "*[System[(Level=1 or Level=2 or (Level=3 and (EventID=549 or EventID=505 or EventID=129))) and TimeCreated[timediff(@SystemTime) <= {lookback_ms}]]]"
    ),
    "Microsoft-Windows-Storage-ClassPnP/Operational" => format!(
      "*[System[(Level=1 or Level=2 or (Level=3 and EventID=509)) and TimeCreated[timediff(@SystemTime) <= {lookback_ms}]]]"
    ),
    "Microsoft-Windows-Kernel-Boot/Operational" => format!(
      "*[System[(Level=1 or Level=2 or (Level=3 and EventID=292)) and TimeCreated[timediff(@SystemTime) <= {lookback_ms}]]]"
    ),
    "Microsoft-Windows-Kernel-PnP/Configuration" => format!(
      "*[System[(Level=1 or Level=2 or (Level=3 and EventID=411)) and TimeCreated[timediff(@SystemTime) <= {lookback_ms}]]]"
    ),
    "Microsoft-Windows-UAC/Operational" => format!(
      "*[System[(Level=1 or Level=2 or (Level=3 and EventID=1)) and TimeCreated[timediff(@SystemTime) <= {lookback_ms}]]]"
    ),
    _ => format!(
      "*[System[(Level=1 or Level=2) and TimeCreated[timediff(@SystemTime) <= {lookback_ms}]]]"
    ),
  }
}

/// Structured representation of a rendered Windows Event Log XML record.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParsedEvent {
  /// Event Log channel name (e.g. `System`, `Application`, `Security`).
  pub channel: String,
  /// Event provider name (from `<Provider Name='...'/>`).
  pub provider: String,
  /// Numeric Windows Event ID.
  pub event_id: u32,
  /// Event severity level (`1` = Critical, `2` = Error, `3` = Warning, `0`/`4` = Audit/Info).
  pub level: u8,
  /// Parsed `<TimeCreated SystemTime="..."/>` timestamp in UTC Unix milliseconds.
  pub time_created_ms: Option<i64>,
  /// Named data fields extracted from `<EventData>` / `<UserData>`.
  pub data_fields: Vec<(String, String)>,
  /// Bounded concatenation of payload/message text for deterministic matching.
  pub message: String,
}

impl ParsedEvent {
  /// Look up the first matching field value in `data_fields` (case-insensitive key).
  pub fn field(&self, name: &str) -> Option<&str> {
    self
      .data_fields
      .iter()
      .find(|(k, _)| k.eq_ignore_ascii_case(name))
      .map(|(_, v)| v.as_str())
  }

  /// Parse a numeric field (decimal or `0x`-prefixed hex) from `data_fields`.
  pub fn numeric_field(&self, name: &str) -> Option<u64> {
    let raw = self.field(name)?.trim();
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
      u64::from_str_radix(hex, 16).ok()
    } else {
      raw.parse::<u64>().ok()
    }
  }

  /// Return `true` if `needle` appears (ASCII case-insensitively) in `message`
  /// or any extracted `data_fields` value.
  pub fn contains_text(&self, needle: &str) -> bool {
    let needle_lc = needle.to_ascii_lowercase();
    if self.message.to_ascii_lowercase().contains(&needle_lc) {
      return true;
    }
    self
      .data_fields
      .iter()
      .any(|(_, v)| v.to_ascii_lowercase().contains(&needle_lc))
  }
}

/// Append text to a bounded buffer without splitting UTF-8 code points.
fn push_bounded(buf: &mut String, text: &str, max_bytes: usize) {
  let trimmed = text.trim();
  if trimmed.is_empty() || buf.len() >= max_bytes {
    return;
  }
  if !buf.is_empty() {
    if buf.len() + 1 >= max_bytes {
      return;
    }
    buf.push(' ');
  }
  let remaining = max_bytes.saturating_sub(buf.len());
  if trimmed.len() <= remaining {
    buf.push_str(trimmed);
  } else {
    let mut end = remaining;
    while end > 0 && !trimmed.is_char_boundary(end) {
      end -= 1;
    }
    buf.push_str(&trimmed[..end]);
  }
}

/// Parse an RFC 3339 / ISO-8601 `SystemTime` attribute into UTC Unix milliseconds.
fn parse_system_time_ms(raw: &str) -> Option<i64> {
  chrono::DateTime::parse_from_rfc3339(raw.trim())
    .ok()
    .map(|dt| dt.timestamp_millis())
}

/// Parse a Windows Event Log XML document into a [`ParsedEvent`].
///
/// Extracts `<System>` metadata (`Provider/@Name`, `EventID`, `Level`, `Channel`,
/// `TimeCreated/@SystemTime`) as well as bounded `<EventData>`, `<UserData>`,
/// and `<RenderingInfo>` payload fields needed for deterministic classification
/// and noise filtering. Returns `None` on malformed XML or missing `<EventID>`.
pub fn parse_event_xml(xml: &str) -> Option<ParsedEvent> {
  use quick_xml::Reader;
  use quick_xml::events::Event;

  let mut reader = Reader::from_str(xml);
  let mut channel = String::new();
  let mut provider = String::new();
  let mut event_id: Option<u32> = None;
  let mut level: Option<u8> = None;
  let mut time_created_ms: Option<i64> = None;
  let mut data_fields: Vec<(String, String)> = Vec::new();
  let mut message = String::new();

  let mut in_system = false;
  let mut in_event_data = false;
  let mut in_user_data = false;
  let mut in_rendering_info = false;
  let mut current_tag = String::new();
  let mut current_data_name: Option<String> = None;
  let mut current_text = String::new();

  loop {
    match reader.read_event() {
      Ok(Event::Start(e)) => {
        let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
        match tag.as_str() {
          "System" => in_system = true,
          "EventData" => in_event_data = true,
          "UserData" => in_user_data = true,
          "RenderingInfo" => in_rendering_info = true,
          "Provider" if in_system => {
            for attr in e.attributes().flatten() {
              if attr.key.as_ref() == b"Name" {
                provider = String::from_utf8_lossy(&attr.value).into_owned();
              }
            }
          }
          "TimeCreated" if in_system => {
            for attr in e.attributes().flatten() {
              if attr.key.as_ref() == b"SystemTime" {
                let raw = String::from_utf8_lossy(&attr.value);
                time_created_ms = parse_system_time_ms(&raw);
              }
            }
          }
          "Data" if in_event_data => {
            current_data_name = None;
            for attr in e.attributes().flatten() {
              if attr.key.as_ref() == b"Name" {
                current_data_name = Some(String::from_utf8_lossy(&attr.value).into_owned());
              }
            }
          }
          _ => {}
        }
        current_tag = tag;
        current_text.clear();
      }
      Ok(Event::Empty(e)) => {
        let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
        if in_system && tag == "Provider" {
          for attr in e.attributes().flatten() {
            if attr.key.as_ref() == b"Name" {
              provider = String::from_utf8_lossy(&attr.value).into_owned();
            }
          }
        } else if in_system && tag == "TimeCreated" {
          for attr in e.attributes().flatten() {
            if attr.key.as_ref() == b"SystemTime" {
              let raw = String::from_utf8_lossy(&attr.value);
              time_created_ms = parse_system_time_ms(&raw);
            }
          }
        }
      }
      Ok(Event::Text(t)) => {
        let text = t.unescape().ok()?.into_owned();
        current_text.push_str(&text);
      }
      Ok(Event::CData(c)) => {
        let text = String::from_utf8_lossy(c.as_ref());
        current_text.push_str(&text);
      }
      Ok(Event::End(e)) => {
        let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
        let val = current_text.trim();
        if !val.is_empty() && tag == current_tag {
          if in_system {
            match tag.as_str() {
              "EventID" => event_id = val.parse().ok(),
              "Level" => level = val.parse().ok(),
              "Channel" => channel = val.to_string(),
              _ => {}
            }
          } else if in_event_data && tag == "Data" {
            let field_name = current_data_name
              .take()
              .unwrap_or_else(|| format!("Data{}", data_fields.len()));
            if data_fields.len() < MAX_PARSED_DATA_FIELDS {
              data_fields.push((field_name, val.to_string()));
            }
            push_bounded(&mut message, val, MAX_PARSED_MESSAGE_BYTES);
          } else if in_user_data && tag != "UserData" {
            if data_fields.len() < MAX_PARSED_DATA_FIELDS {
              data_fields.push((tag.clone(), val.to_string()));
            }
            push_bounded(&mut message, val, MAX_PARSED_MESSAGE_BYTES);
          } else if in_rendering_info && tag == "Message" {
            push_bounded(&mut message, val, MAX_PARSED_MESSAGE_BYTES);
          }
        }
        match tag.as_str() {
          "System" => in_system = false,
          "EventData" => {
            in_event_data = false;
            current_data_name = None;
          }
          "UserData" => in_user_data = false,
          "RenderingInfo" => in_rendering_info = false,
          _ => {}
        }
        current_tag.clear();
        current_text.clear();
      }
      Ok(Event::Eof) => break,
      Err(_) => return None,
      _ => {}
    }
  }

  Some(ParsedEvent {
    channel,
    provider,
    event_id: event_id?,
    level: level.unwrap_or(2),
    time_created_ms,
    data_fields,
    message,
  })
}

/// Returns `true` when an event matches a documented benign Windows-by-design
/// OS noise signature that must be suppressed before classification and error
/// volume counting.
///
/// Suppressed signatures:
/// - `DistributedCOM` ID `10016` (documented benign permission check, KB4022522)
/// - `Kernel-PnP` ID `225` (benign handle veto during driver update)
/// - `Kernel-EventTracing` ID `2` with `0xC0000035` (`STATUS_OBJECT_NAME_COLLISION`)
/// - `Store` ID `2008` with `ShouldPackageBeMarkedForStubification`
/// - `Windows-ApplicationModel-Store-SDK` ID `2` with `0x80070525`
/// - `LiveId` ID `6113` or `6114`
/// - `CloudStore` ID `1` or `2` with `0x80070520`
/// - `CloudRestoreLauncher` ID `76`
/// - `Universal Print` ID `1` with `0x8001012d`
/// - `Privacy-Auditing` ID `1015`
/// - `LessPrivilegedAppContainer` ID `1`
pub fn is_benign_windows_noise(event: &ParsedEvent) -> bool {
  let provider = event.provider.to_ascii_lowercase();
  let channel = event.channel.to_ascii_lowercase();

  // DistributedCOM 10016 (KB4022522) — by design on clean Windows 10/11 installs.
  if provider.contains("distributedcom") && event.event_id == 10016 {
    return true;
  }

  // Kernel-PnP 225 — benign handle veto during normal PnP driver updates.
  if provider.contains("kernel-pnp") && event.event_id == 225 {
    return true;
  }

  // Kernel-EventTracing 2 with STATUS_OBJECT_NAME_COLLISION (0xC0000035 / 3221225525).
  if provider.contains("kernel-eventtracing")
    && event.event_id == 2
    && (event.contains_text("0xc0000035") || event.contains_text("3221225525"))
  {
    return true;
  }

  // Microsoft Store 2008 benign stubification probe.
  if (provider.contains("store") || channel.contains("store/operational"))
    && event.event_id == 2008
    && event.contains_text("shouldpackagebemarkedforstubification")
  {
    return true;
  }

  // Windows-ApplicationModel-Store-SDK 2 with ERROR_NO_SUCH_USER (0x80070525).
  if provider.contains("applicationmodel-store-sdk")
    && event.event_id == 2
    && (event.contains_text("0x80070525")
      || event.contains_text("-2147023579")
      || event.contains_text("2147943717"))
  {
    return true;
  }

  // LiveId 6113 / 6114 on local accounts or offline sign-in probes.
  if provider.contains("liveid") && matches!(event.event_id, 6113 | 6114) {
    return true;
  }

  // CloudStore 1 / 2 with ERROR_NO_SUCH_LOGON_SESSION (0x80070520).
  if provider.contains("cloudstore")
    && matches!(event.event_id, 1 | 2)
    && (event.contains_text("0x80070520")
      || event.contains_text("-2147023584")
      || event.contains_text("2147943712"))
  {
    return true;
  }

  // CloudRestoreLauncher 76 on non-cloud-restored devices.
  if provider.contains("cloudrestorelauncher") && event.event_id == 76 {
    return true;
  }

  // Universal Print 1 with 0x8001012d (normal on non-AzureAD/Universal Print PCs).
  if (provider.contains("universal print") || provider.contains("universalprint"))
    && event.event_id == 1
    && (event.contains_text("0x8001012d") || event.contains_text("-2147417811"))
  {
    return true;
  }

  // Privacy-Auditing 1015 background telemetry probe.
  if provider.contains("privacy-auditing") && event.event_id == 1015 {
    return true;
  }

  // LessPrivilegedAppContainer 1 normal UWP capability check.
  if provider.contains("lessprivilegedappcontainer") && event.event_id == 1 {
    return true;
  }

  false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthLogonBucket {
  Interactive,
  NetworkOrRdp,
  Service,
}

fn is_within_recency_window(time_created_ms: Option<i64>, now_ms: i64, window_ms: u64) -> bool {
  let Some(ts) = time_created_ms else {
    return false;
  };
  let window = i64::try_from(window_ms).unwrap_or(i64::MAX);
  let lower_bound = now_ms.saturating_sub(window);
  let upper_bound = now_ms.saturating_add(300_000);
  ts >= lower_bound && ts <= upper_bound
}

fn classify_auth_logon_bucket(event: &ParsedEvent) -> AuthLogonBucket {
  if let Some(raw) = event.field("LogonType") {
    return match raw.trim() {
      "2" | "7" | "11" => AuthLogonBucket::Interactive,
      "5" => AuthLogonBucket::Service,
      _ => AuthLogonBucket::NetworkOrRdp,
    };
  }
  let msg = event.message.to_ascii_lowercase();
  for prefix in ["logontype=", "logon type:"] {
    if let Some(idx) = msg.find(prefix) {
      let rest = msg[idx + prefix.len()..].trim_start();
      let code: String = rest.chars().take_while(char::is_ascii_digit).collect();
      if !code.is_empty() {
        return match code.as_str() {
          "2" | "7" | "11" => AuthLogonBucket::Interactive,
          "5" => AuthLogonBucket::Service,
          _ => AuthLogonBucket::NetworkOrRdp,
        };
      }
    }
  }
  AuthLogonBucket::NetworkOrRdp
}

/// Classify parsed Windows Event Log entries using default [`EventLogConfig`].
///
/// Applies [`is_benign_windows_noise`] first so suppressed OS noise never
/// triggers specific rules or generic noisy-provider alerts.
pub fn analyze_events(events: &[ParsedEvent]) -> Vec<Issue> {
  analyze_events_with_config(events, &EventLogConfig::default())
}

/// Classify parsed Windows Event Log entries using an explicit [`EventLogConfig`].
pub fn analyze_events_with_config(events: &[ParsedEvent], cfg: &EventLogConfig) -> Vec<Issue> {
  analyze_events_with_config_at(events, cfg, chrono::Utc::now().timestamp_millis())
}

/// Classify parsed Windows Event Log entries using an explicit [`EventLogConfig`]
/// and deterministic reference timestamp (`now_ms`, UTC Unix milliseconds) for
/// the 24-hour recency window.
pub fn analyze_events_with_config_at(
  events: &[ParsedEvent],
  cfg: &EventLogConfig,
  now_ms: i64,
) -> Vec<Issue> {
  let window = cfg.window_label();

  // Filter documented benign Windows noise BEFORE any rule or volume count.
  let filtered: Vec<&ParsedEvent> = events
    .iter()
    .filter(|e| !is_benign_windows_noise(e))
    .collect();

  let mut issues = Vec::new();
  // Track providers already surfaced by an explicit targeted rule so the
  // generic noisy-provider fallback never emits a duplicate issue for the same
  // provider (e.g. WMI-Activity 5858 >= 50).
  let mut handled_providers: std::collections::HashSet<String> = std::collections::HashSet::new();

  // 1. Disk / filesystem errors (Ntfs, disk, volsnap)
  let disk_events: Vec<&&ParsedEvent> = filtered
    .iter()
    .filter(|e| {
      matches!(
        e.provider.to_ascii_lowercase().as_str(),
        "disk" | "ntfs" | "volsnap"
      )
    })
    .collect();
  let disk = disk_events.len();
  if disk >= 2 {
    for e in &disk_events {
      handled_providers.insert(e.provider.to_ascii_lowercase());
    }
    issues.push(Issue {
      id: "evtlog-disk".into(),
      title: "Disk errors detected".into(),
      description: format!(
        "Windows logged {disk} disk/filesystem errors in the past {window}. This can mean a failing drive or corrupt filesystem — back up important files soon."
      ),
      severity: 0,
      category: "errors".into(),
      fix_package_id: Some("com.generic.disk-health.check-repair".into()),
      evidence: vec![format!("{disk} disk/Ntfs/volsnap error events in {window}")],
      local_details: Vec::new(),
    });
  }

  // 2. BSOD / unexpected shutdown / WHEA hardware error
  // Require BugcheckCode != 0 (or BugCheck 1001 / WHEA) OR >= 2 dirty power
  // cuts within 7 days before attaching disk-health repair.
  let mut bsod_events: Vec<&ParsedEvent> = Vec::new();
  let mut confirmed_bsod_count = 0usize;
  let mut dirty_power_cut_count = 0usize;
  for e in &filtered {
    let is_kernel_power_41 = e.provider.contains("Kernel-Power") && e.event_id == 41;
    let is_whea = e.provider.contains("WHEA");
    let is_bugcheck_1001 =
      e.event_id == 1001 && e.provider.to_ascii_lowercase().contains("bugcheck");
    if is_whea || is_bugcheck_1001 {
      bsod_events.push(*e);
      confirmed_bsod_count += 1;
    } else if is_kernel_power_41 {
      bsod_events.push(*e);
      if e
        .numeric_field("BugcheckCode")
        .is_some_and(|code| code != 0)
      {
        confirmed_bsod_count += 1;
      } else {
        dirty_power_cut_count += 1;
      }
    }
  }
  let bsod = bsod_events.len();
  if confirmed_bsod_count >= 1 || dirty_power_cut_count >= cfg.dirty_power_cut_7d_threshold {
    for e in &bsod_events {
      handled_providers.insert(e.provider.to_ascii_lowercase());
    }
    issues.push(Issue {
      id: "evtlog-bsod".into(),
      title: "Recent crash or dirty shutdown".into(),
      description: format!(
        "Windows recorded {bsod} unexpected shutdown/hardware error event(s) in the past {window} ({confirmed_bsod_count} confirmed bugcheck/WHEA, {dirty_power_cut_count} dirty power cut(s))."
      ),
      severity: 0,
      category: "errors".into(),
      fix_package_id: Some("com.generic.disk-health.check-repair".into()),
      evidence: vec![format!(
        "{bsod} Kernel-Power 41 / WHEA / BugCheck events in {window} ({confirmed_bsod_count} confirmed, {dirty_power_cut_count} dirty power cut(s))"
      )],
      local_details: Vec::new(),
    });
  }

  // 3. Application / VSS COM registration or shadow copy failures (ID 13, 8193)
  let vss_events: Vec<&&ParsedEvent> = filtered
    .iter()
    .filter(|e| {
      let p = e.provider.to_ascii_lowercase();
      (p == "vss" || p == "microsoft-windows-vss") && matches!(e.event_id, 13 | 8193)
    })
    .collect();
  let vss_errors = vss_events.len();
  if vss_errors >= 2 {
    for e in &vss_events {
      handled_providers.insert(e.provider.to_ascii_lowercase());
    }
    issues.push(Issue {
      id: "evtlog-vss-com".into(),
      title: "Volume Shadow Copy (VSS) errors detected".into(),
      description: format!(
        "Windows logged {vss_errors} VSS COM/provider errors (EventID 13/8193) in the past {window}, which can prevent system snapshots and backups."
      ),
      severity: 1,
      category: "errors".into(),
      fix_package_id: Some("com.microsoft.vss.com-repair".into()),
      evidence: vec![format!("{vss_errors} VSS EventID 13/8193 events in {window}")],
      local_details: Vec::new(),
    });
  }

  // 4. System / Display ID 4101 (GPU TDR driver reset)
  // Scope the NVIDIA repair package strictly to events mentioning NVIDIA/nvlddmkm
  // so AMD (amdkmdag) or Intel (igfx) TDR resets never recommend an NVIDIA fix.
  let display_tdr_events: Vec<&&ParsedEvent> = filtered
    .iter()
    .filter(|e| e.provider.eq_ignore_ascii_case("Display") && e.event_id == 4101)
    .collect();
  let display_tdr = display_tdr_events.len();
  if display_tdr >= 1 {
    for e in &display_tdr_events {
      handled_providers.insert(e.provider.to_ascii_lowercase());
    }
    let is_nvidia_tdr = display_tdr_events
      .iter()
      .any(|e| e.contains_text("nvlddmkm") || e.contains_text("nvidia"));
    issues.push(Issue {
      id: "evtlog-display-tdr".into(),
      title: "GPU display driver reset (TDR) detected".into(),
      description: if is_nvidia_tdr {
        format!(
          "Windows reset the NVIDIA display driver {display_tdr} time(s) in the past {window} (Display EventID 4101). Repairing the GPU driver container and NVAPI stack can resolve screen freezes."
        )
      } else {
        format!(
          "Windows reset the display driver {display_tdr} time(s) in the past {window} (Display EventID 4101). Updating or cleanly reinstalling the GPU driver can resolve screen freezes."
        )
      },
      severity: 1,
      category: "errors".into(),
      fix_package_id: if is_nvidia_tdr {
        Some("com.nvidia.driver.container-and-nvapi-repair".into())
      } else {
        None
      },
      evidence: vec![format!(
        "{display_tdr} Display EventID 4101 (TDR reset) event(s) in {window}"
      )],
      local_details: Vec::new(),
    });
  }

  // 5. Service Control Manager 7031/7034: OpenSSH SSH Server vs generic service crashes
  let mut openssh_crashes = 0usize;
  let mut generic_svc_crashes = 0usize;
  for e in &filtered {
    if e.provider.eq_ignore_ascii_case("Service Control Manager")
      && matches!(e.event_id, 7031 | 7034)
    {
      if e.contains_text("openssh ssh server") || e.contains_text("sshd") {
        openssh_crashes += 1;
      } else {
        generic_svc_crashes += 1;
      }
    }
  }
  if openssh_crashes >= 1 {
    handled_providers.insert("service control manager".into());
    issues.push(Issue {
      id: "evtlog-openssh-sshd-crash".into(),
      title: "OpenSSH SSH Server service crashed".into(),
      description: format!(
        "The OpenSSH SSH Server (sshd) terminated unexpectedly {openssh_crashes} time(s) in the past {window}."
      ),
      severity: 1,
      category: "errors".into(),
      fix_package_id: Some("com.microsoft.openssh.sshd-repair".into()),
      evidence: vec![format!(
        "{openssh_crashes} SCM 7031/7034 crash event(s) for OpenSSH SSH Server in {window}"
      )],
      local_details: Vec::new(),
    });
  }
  if generic_svc_crashes >= cfg.service_crash_threshold {
    handled_providers.insert("service control manager".into());
    issues.push(Issue {
      id: "evtlog-service-crash".into(),
      title: "A Windows service keeps crashing".into(),
      description: format!(
        "The Service Control Manager reported {generic_svc_crashes} unexpected service terminations in the past {window}."
      ),
      severity: 1,
      category: "errors".into(),
      fix_package_id: None,
      evidence: vec![format!(
        "{generic_svc_crashes} SCM 7031/7034 events in {window}"
      )],
      local_details: Vec::new(),
    });
  }

  // 6. Service Control Manager 7038 (service logon failure)
  let svc_logon_fail = filtered
    .iter()
    .filter(|e| e.provider.eq_ignore_ascii_case("Service Control Manager") && e.event_id == 7038)
    .count();
  if svc_logon_fail >= 2 {
    handled_providers.insert("service control manager".into());
    issues.push(Issue {
      id: "evtlog-service-logon-failure".into(),
      title: "Windows service logon failures detected".into(),
      description: format!(
        "The Service Control Manager logged {svc_logon_fail} service account logon failures (EventID 7038) in the past {window}."
      ),
      severity: 1,
      category: "errors".into(),
      fix_package_id: Some("com.generic.service-logon-failure.diagnose".into()),
      evidence: vec![format!(
        "{svc_logon_fail} SCM EventID 7038 service logon failure events in {window}"
      )],
      local_details: Vec::new(),
    });
  }

  // 7. Service Control Manager 7023 matching Downloaded Maps Manager / MapsBroker
  let maps_broker_errors = filtered
    .iter()
    .filter(|e| {
      e.provider.eq_ignore_ascii_case("Service Control Manager")
        && e.event_id == 7023
        && (e.contains_text("downloaded maps manager") || e.contains_text("mapsbroker"))
    })
    .count();
  if maps_broker_errors >= 2 {
    handled_providers.insert("service control manager".into());
    issues.push(Issue {
      id: "evtlog-mapsbroker".into(),
      title: "Downloaded Maps Manager (MapsBroker) service failing".into(),
      description: format!(
        "Downloaded Maps Manager (MapsBroker) terminated with an error {maps_broker_errors} time(s) in the past {window}."
      ),
      severity: 1,
      category: "errors".into(),
      fix_package_id: Some("com.microsoft.mapsbroker.stabilize".into()),
      evidence: vec![format!(
        "{maps_broker_errors} SCM EventID 7023 events for Downloaded Maps Manager in {window}"
      )],
      local_details: Vec::new(),
    });
  }

  // 8. Security Audit Failures (4625, 4771, 4776), separated by LogonType:
  // interactive 2/7/11 (>=15/24h), network/RDP 3/10 (>=10/24h or >=25/7d),
  // and service 5 (>=5/24h).
  let mut sec_interactive_24h = 0usize;
  let mut sec_network_24h = 0usize;
  let mut sec_network_7d = 0usize;
  let mut sec_service_24h = 0usize;
  let mut sec_providers: Vec<String> = Vec::new();
  for e in &filtered {
    let is_security = e.channel.eq_ignore_ascii_case("Security")
      || e
        .provider
        .to_ascii_lowercase()
        .contains("security-auditing");
    if is_security && matches!(e.event_id, 4625 | 4771 | 4776) {
      sec_providers.push(e.provider.to_ascii_lowercase());
      let recent = is_within_recency_window(e.time_created_ms, now_ms, cfg.recency_window_ms);
      match classify_auth_logon_bucket(e) {
        AuthLogonBucket::Interactive => {
          if recent {
            sec_interactive_24h += 1;
          }
        }
        AuthLogonBucket::NetworkOrRdp => {
          sec_network_7d += 1;
          if recent {
            sec_network_24h += 1;
          }
        }
        AuthLogonBucket::Service => {
          if recent {
            sec_service_24h += 1;
          }
        }
      }
    }
  }
  let interactive_triggered = sec_interactive_24h >= cfg.auth_interactive_24h_threshold;
  let network_triggered = sec_network_24h >= cfg.auth_network_24h_threshold
    || sec_network_7d >= cfg.auth_network_7d_threshold;
  let service_triggered = sec_service_24h >= cfg.auth_service_24h_threshold;
  if interactive_triggered || network_triggered || service_triggered {
    handled_providers.extend(sec_providers);
    let (title, description, severity) = if service_triggered
      && !interactive_triggered
      && !network_triggered
    {
      (
        "Repeated service logon authentication failures".to_string(),
        format!(
          "Windows Security recorded {sec_service_24h} service logon failures (LogonType=5) in the past 24 hours. A misconfigured Windows service or scheduled task credential is likely failing."
        ),
        1,
      )
    } else if !service_triggered {
      (
        "Repeated network/interactive authentication failures".to_string(),
        format!(
          "Windows Security recorded authentication failures exceeding threshold (interactive 24h: {sec_interactive_24h}, network/RDP 24h: {sec_network_24h}, 7d: {sec_network_7d})."
        ),
        0,
      )
    } else {
      (
        "Repeated Windows authentication failures detected".to_string(),
        format!(
          "Windows Security recorded repeated authentication failures across service (24h: {sec_service_24h}), interactive (24h: {sec_interactive_24h}), and network/RDP (24h: {sec_network_24h}, 7d: {sec_network_7d}) logons."
        ),
        0,
      )
    };
    let mut evidence = Vec::new();
    if service_triggered {
      evidence.push(format!(
        "{sec_service_24h} service logon failure(s) (LogonType=5) in 24 hours"
      ));
    }
    if interactive_triggered {
      evidence.push(format!(
        "{sec_interactive_24h} interactive logon failure(s) (LogonType=2/7/11) in 24 hours"
      ));
    }
    if network_triggered {
      evidence.push(format!(
        "network/RDP logon failure(s) (LogonType=3/10 or 4771/4776): {sec_network_24h} in 24 hours, {sec_network_7d} in {window}"
      ));
    }
    issues.push(Issue {
      id: "evtlog-security-auth-failures".into(),
      title,
      description,
      severity,
      category: "security".into(),
      fix_package_id: Some("com.justfixit.security.auth-failure-triage".into()),
      evidence,
      local_details: Vec::new(),
    });
  }

  // 9. DNS-Client: NRPT (1023), hosts file (1012), and timeout/general (1014)
  let mut dns_nrpt = 0usize;
  let mut dns_hosts = 0usize;
  let mut dns_timeout_or_other = 0usize;
  let mut dns_providers: Vec<String> = Vec::new();
  for e in &filtered {
    let p = e.provider.to_ascii_lowercase();
    if p.contains("dns-client") || p.contains("dns client") {
      dns_providers.push(p);
      match e.event_id {
        1023 => dns_nrpt += 1,
        1012 => dns_hosts += 1,
        _ => dns_timeout_or_other += 1,
      }
    }
  }
  if dns_nrpt >= 1 {
    handled_providers.extend(dns_providers.iter().cloned());
    issues.push(Issue {
      id: "evtlog-dns-nrpt".into(),
      title: "DNS Name Resolution Policy Table (NRPT) error".into(),
      description: format!(
        "DNS Client reported {dns_nrpt} NRPT configuration error(s) (EventID 1023) in the past {window}, which can break domain or VPN name resolution."
      ),
      severity: 1,
      category: "network".into(),
      fix_package_id: Some("com.microsoft.dns.nrpt-repair".into()),
      evidence: vec![format!(
        "{dns_nrpt} DNS-Client EventID 1023 (NRPT) event(s) in {window}"
      )],
      local_details: Vec::new(),
    });
  }
  if dns_hosts >= 1 {
    handled_providers.extend(dns_providers.iter().cloned());
    issues.push(Issue {
      id: "evtlog-dns-hosts".into(),
      title: "Corrupt or unreadable Windows hosts file".into(),
      description: format!(
        "DNS Client reported {dns_hosts} error(s) reading the local hosts file (EventID 1012) in the past {window}."
      ),
      severity: 1,
      category: "network".into(),
      fix_package_id: Some("com.microsoft.dns.hosts-file-repair".into()),
      evidence: vec![format!(
        "{dns_hosts} DNS-Client EventID 1012 (hosts file) event(s) in {window}"
      )],
      local_details: Vec::new(),
    });
  }
  if dns_timeout_or_other >= cfg.dns_timeout_threshold {
    handled_providers.extend(dns_providers);
    issues.push(Issue {
      id: "evtlog-dns-client".into(),
      title: "DNS resolution errors detected".into(),
      description: format!(
        "Windows logged {dns_timeout_or_other} DNS Client errors in the past {window}. Flushing the DNS cache and restarting the DNS client service can restore name resolution."
      ),
      severity: 1,
      category: "errors".into(),
      fix_package_id: Some("com.generic.dns-cache.flush".into()),
      evidence: vec![format!(
        "{dns_timeout_or_other} DNS Client error events in {window}"
      )],
      local_details: Vec::new(),
    });
  }

  // 10. Windows Firewall With Advanced Security ID=2042
  let firewall_events: Vec<&&ParsedEvent> = filtered
    .iter()
    .filter(|e| {
      (e.provider
        .to_ascii_lowercase()
        .contains("windows firewall with advanced security")
        || e
          .channel
          .to_ascii_lowercase()
          .contains("windows firewall with advanced security/firewall"))
        && e.event_id == 2042
    })
    .collect();
  let firewall_errors = firewall_events.len();
  if firewall_errors >= 3 {
    for e in &firewall_events {
      handled_providers.insert(e.provider.to_ascii_lowercase());
    }
    issues.push(Issue {
      id: "evtlog-firewall-policy".into(),
      title: "Windows Firewall policy errors detected".into(),
      description: format!(
        "Windows Firewall With Advanced Security logged {firewall_errors} policy read/apply errors (EventID 2042) in the past {window}."
      ),
      severity: 1,
      category: "security".into(),
      fix_package_id: Some("com.justfixit.security.firewall-and-smartscreen.restore".into()),
      evidence: vec![format!(
        "{firewall_errors} Windows Firewall EventID 2042 events in {window}"
      )],
      local_details: Vec::new(),
    });
  }

  // 11. PrintService/Admin ID=318|215|372 (>=1) or generic spooler errors (>=2)
  let mut print_admin_specific = 0usize;
  let mut spooler_total = 0usize;
  let mut spooler_providers: Vec<String> = Vec::new();
  for e in &filtered {
    let p = e.provider.to_ascii_lowercase();
    let c = e.channel.to_ascii_lowercase();
    if p.contains("printservice") || p.contains("spooler") || c.contains("printservice/admin") {
      spooler_providers.push(p);
      spooler_total += 1;
      if matches!(e.event_id, 318 | 215 | 372) {
        print_admin_specific += 1;
      }
    }
  }
  if print_admin_specific >= 1 || spooler_total >= 2 {
    handled_providers.extend(spooler_providers);
    issues.push(Issue {
      id: "evtlog-print-spooler".into(),
      title: "Print Spooler errors detected".into(),
      description: format!(
        "Windows logged {spooler_total} print spooler error event(s) in the past {window}. Clearing stuck print jobs and restarting the Spooler service usually fixes printing."
      ),
      severity: 1,
      category: "errors".into(),
      fix_package_id: Some("com.generic.printer-spooler.fix".into()),
      evidence: vec![format!(
        "{spooler_total} PrintService/Spooler error event(s) in {window}"
      )],
      local_details: Vec::new(),
    });
  }

  // 12. DistributedCOM ID=10010 matching ShellWindows (taskbar / Explorer hang)
  let dcom_events: Vec<&&ParsedEvent> = filtered
    .iter()
    .filter(|e| {
      e.provider.to_ascii_lowercase().contains("distributedcom")
        && e.event_id == 10010
        && (e.contains_text("shellwindows")
          || e.contains_text("9ba05972-f6a8-11cf-a442-00a0c90a8f39"))
    })
    .collect();
  let dcom_shellwindows = dcom_events.len();
  if dcom_shellwindows >= 2 {
    for e in &dcom_events {
      handled_providers.insert(e.provider.to_ascii_lowercase());
    }
    issues.push(Issue {
      id: "evtlog-dcom-shellwindows".into(),
      title: "Windows Explorer ShellWindows DCOM timeouts".into(),
      description: format!(
        "DistributedCOM logged {dcom_shellwindows} ShellWindows registration timeout(s) (EventID 10010) in the past {window}, which indicates taskbar or Explorer shell hangs."
      ),
      severity: 1,
      category: "errors".into(),
      fix_package_id: Some("com.justfixit.diagnostics.windows-taskbar-explorer.fix".into()),
      evidence: vec![format!(
        "{dcom_shellwindows} DistributedCOM 10010 (ShellWindows) events in {window}"
      )],
      local_details: Vec::new(),
    });
  }

  // 13. UAC/Operational ID=1 (>=10)
  let uac_events: Vec<&&ParsedEvent> = filtered
    .iter()
    .filter(|e| {
      (e.provider.to_ascii_lowercase().contains("uac")
        || e.channel.to_ascii_lowercase().contains("uac/operational"))
        && e.event_id == 1
    })
    .collect();
  let uac_errors = uac_events.len();
  if uac_errors >= 10 {
    for e in &uac_events {
      handled_providers.insert(e.provider.to_ascii_lowercase());
    }
    issues.push(Issue {
      id: "evtlog-uac-elevation".into(),
      title: "Frequent UAC elevation failures detected".into(),
      description: format!(
        "Windows logged {uac_errors} UAC elevation failure events (EventID 1) in the past {window}, often caused by a failing scheduled task or elevation loop."
      ),
      severity: 1,
      category: "security".into(),
      fix_package_id: Some("com.microsoft.task-scheduler.uac-elevation-audit".into()),
      evidence: vec![format!(
        "{uac_errors} UAC/Operational EventID 1 events in {window}"
      )],
      local_details: Vec::new(),
    });
  }

  // 14. WMI-Activity/Operational ID=5858 (>=50)
  let wmi_events: Vec<&&ParsedEvent> = filtered
    .iter()
    .filter(|e| {
      (e.provider.to_ascii_lowercase().contains("wmi-activity")
        || e.channel.to_ascii_lowercase().contains("wmi-activity"))
        && e.event_id == 5858
    })
    .collect();
  let wmi_activity = wmi_events.len();
  if wmi_activity >= 50 {
    for e in &wmi_events {
      handled_providers.insert(e.provider.to_ascii_lowercase());
    }
    issues.push(Issue {
      id: "evtlog-wmi-activity".into(),
      title: "High volume of WMI query errors".into(),
      description: format!(
        "WMI-Activity logged {wmi_activity} failed WMI operations (EventID 5858) in the past {window}. Auditing the WMI repository and failing client queries can restore system diagnostics."
      ),
      severity: 1,
      category: "errors".into(),
      fix_package_id: Some("com.microsoft.wmi.repository-and-query-health".into()),
      evidence: vec![format!(
        "{wmi_activity} WMI-Activity EventID 5858 events in {window}"
      )],
      local_details: Vec::new(),
    });
  }

  // 15. Storage-Storport (549|505|129 >=5) or Storage-ClassPnP (509 >=3)
  let storport_events: Vec<&&ParsedEvent> = filtered
    .iter()
    .filter(|e| {
      (e.provider.to_ascii_lowercase().contains("storport")
        || e.channel.to_ascii_lowercase().contains("storport"))
        && matches!(e.event_id, 549 | 505 | 129)
    })
    .collect();
  let classpnp_events: Vec<&&ParsedEvent> = filtered
    .iter()
    .filter(|e| {
      (e.provider.to_ascii_lowercase().contains("classpnp")
        || e.channel.to_ascii_lowercase().contains("classpnp"))
        && e.event_id == 509
    })
    .collect();
  let storport = storport_events.len();
  let classpnp = classpnp_events.len();
  if storport >= 5 || classpnp >= 3 {
    let mut evidence = Vec::new();
    if storport >= 5 {
      for e in &storport_events {
        handled_providers.insert(e.provider.to_ascii_lowercase());
      }
      evidence.push(format!(
        "{storport} Storage-Storport EventID 549/505/129 events in {window}"
      ));
    }
    if classpnp >= 3 {
      for e in &classpnp_events {
        handled_providers.insert(e.provider.to_ascii_lowercase());
      }
      evidence.push(format!(
        "{classpnp} Storage-ClassPnP EventID 509 events in {window}"
      ));
    }
    issues.push(Issue {
      id: "evtlog-storage-storport".into(),
      title: "Storage controller I/O latency or reset errors".into(),
      description: format!(
        "Windows storage stack logged repeated Storport/ClassPnP I/O errors in the past {window}, which can cause freezes or indicate a degraded drive or cable."
      ),
      severity: 1,
      category: "errors".into(),
      fix_package_id: Some("com.generic.storage.storport-diagnostics".into()),
      evidence,
      local_details: Vec::new(),
    });
  }

  // 16. Crypto-NCrypt/Operational ID=1 (>=20)
  let ncrypt_events: Vec<&&ParsedEvent> = filtered
    .iter()
    .filter(|e| {
      (e.provider.to_ascii_lowercase().contains("crypto-ncrypt")
        || e.channel.to_ascii_lowercase().contains("crypto-ncrypt"))
        && e.event_id == 1
    })
    .collect();
  let ncrypt = ncrypt_events.len();
  if ncrypt >= 20 {
    for e in &ncrypt_events {
      handled_providers.insert(e.provider.to_ascii_lowercase());
    }
    issues.push(Issue {
      id: "evtlog-crypto-ncrypt".into(),
      title: "Repeated TPM / cryptographic provider errors".into(),
      description: format!(
        "Crypto-NCrypt logged {ncrypt} key storage provider errors (EventID 1) in the past {window}. Verifying TPM health can resolve credential and TLS failures."
      ),
      severity: 1,
      category: "security".into(),
      fix_package_id: Some("com.microsoft.tpm.health-verify".into()),
      evidence: vec![format!(
        "{ncrypt} Crypto-NCrypt EventID 1 events in {window}"
      )],
      local_details: Vec::new(),
    });
  }

  // 17. Kernel-Boot/Operational ID=292 (>=1) — Secure Boot / SBAT
  let sbat_events: Vec<&&ParsedEvent> = filtered
    .iter()
    .filter(|e| {
      (e.provider.to_ascii_lowercase().contains("kernel-boot")
        || e.channel.to_ascii_lowercase().contains("kernel-boot"))
        && e.event_id == 292
    })
    .collect();
  let sbat = sbat_events.len();
  if sbat >= 1 {
    for e in &sbat_events {
      handled_providers.insert(e.provider.to_ascii_lowercase());
    }
    issues.push(Issue {
      id: "evtlog-secureboot-sbat".into(),
      title: "Secure Boot SBAT revocation warning detected".into(),
      description: format!(
        "Kernel-Boot logged {sbat} Secure Boot SBAT event(s) (EventID 292) in the past {window}. Auditing Secure Boot and bootloader revocation state is recommended."
      ),
      severity: 1,
      category: "security".into(),
      fix_package_id: Some("com.microsoft.secureboot.sbat-audit".into()),
      evidence: vec![format!(
        "{sbat} Kernel-Boot EventID 292 (SBAT) event(s) in {window}"
      )],
      local_details: Vec::new(),
    });
  }

  // 18. Kernel-PnP/Configuration ID=411 (>=1): Hyper-V vSwitch vs generic driver error
  let mut hyperv_pnp_411 = 0usize;
  let mut other_pnp_411 = 0usize;
  let mut pnp_411_providers: Vec<String> = Vec::new();
  for e in &filtered {
    let is_pnp = e.provider.to_ascii_lowercase().contains("kernel-pnp")
      || e.channel.to_ascii_lowercase().contains("kernel-pnp");
    if is_pnp && e.event_id == 411 {
      pnp_411_providers.push(e.provider.to_ascii_lowercase());
      if e.contains_text("vms_vsmp") || e.contains_text("wvms_mp") {
        hyperv_pnp_411 += 1;
      } else {
        other_pnp_411 += 1;
      }
    }
  }
  if hyperv_pnp_411 >= 1 {
    handled_providers.extend(pnp_411_providers.iter().cloned());
    issues.push(Issue {
      id: "evtlog-hyperv-vswitch-driver".into(),
      title: "Hyper-V virtual switch driver failed to start".into(),
      description: format!(
        "Kernel-PnP logged {hyperv_pnp_411} device start failure(s) (EventID 411) for Hyper-V virtual switch (VMS_VSMP/wvms_mp) in the past {window}."
      ),
      severity: 1,
      category: "network".into(),
      fix_package_id: Some("com.microsoft.hyperv.vswitch-driver-repair".into()),
      evidence: vec![format!(
        "{hyperv_pnp_411} Kernel-PnP EventID 411 event(s) matching VMS_VSMP/wvms_mp in {window}"
      )],
      local_details: Vec::new(),
    });
  }
  if other_pnp_411 >= 1 {
    handled_providers.extend(pnp_411_providers);
    issues.push(Issue {
      id: "evtlog-pnp-driver-411".into(),
      title: "Device driver failed to start".into(),
      description: format!(
        "Kernel-PnP logged {other_pnp_411} device start failure(s) (EventID 411) in the past {window}."
      ),
      severity: 1,
      category: "errors".into(),
      fix_package_id: None,
      evidence: vec![format!(
        "{other_pnp_411} Kernel-PnP EventID 411 driver start failure(s) in {window}"
      )],
      local_details: Vec::new(),
    });
  }

  // 19. Host-Network-Service-Admin ID=1030 (>=3)
  let hns_events: Vec<&&ParsedEvent> = filtered
    .iter()
    .filter(|e| {
      (e.provider
        .to_ascii_lowercase()
        .contains("host-network-service")
        || e
          .channel
          .to_ascii_lowercase()
          .contains("host-network-service"))
        && e.event_id == 1030
    })
    .collect();
  let hns_nat = hns_events.len();
  if hns_nat >= 3 {
    for e in &hns_events {
      handled_providers.insert(e.provider.to_ascii_lowercase());
    }
    issues.push(Issue {
      id: "evtlog-hns-nat".into(),
      title: "Host Network Service (HNS) NAT errors detected".into(),
      description: format!(
        "Host Network Service logged {hns_nat} NAT/network errors (EventID 1030) in the past {window}, which can disrupt WSL, Docker, or Hyper-V networking."
      ),
      severity: 1,
      category: "network".into(),
      fix_package_id: Some("com.microsoft.hns.nat-repair".into()),
      evidence: vec![format!(
        "{hns_nat} Host-Network-Service EventID 1030 events in {window}"
      )],
      local_details: Vec::new(),
    });
  }

  // 20. NlaSvc/Operational ID=4205 (>=3) — diagnostic-only (no catalog package)
  let nlasvc_events: Vec<&&ParsedEvent> = filtered
    .iter()
    .filter(|e| {
      (e.provider.to_ascii_lowercase().contains("nlasvc")
        || e.channel.to_ascii_lowercase().contains("nlasvc"))
        && e.event_id == 4205
    })
    .collect();
  let nlasvc = nlasvc_events.len();
  if nlasvc >= 3 {
    for e in &nlasvc_events {
      handled_providers.insert(e.provider.to_ascii_lowercase());
    }
    issues.push(Issue {
      id: "evtlog-nlasvc".into(),
      title: "Network Location Awareness (NlaSvc) connectivity errors".into(),
      description: format!(
        "NlaSvc logged {nlasvc} network location/connectivity probe errors (EventID 4205) in the past {window}, commonly caused by VPN or network adapter state issues."
      ),
      severity: 1,
      category: "network".into(),
      fix_package_id: None,
      evidence: vec![format!("{nlasvc} NlaSvc EventID 4205 events in {window}")],
      local_details: Vec::new(),
    });
  }

  // 21. StateRepository/Operational ID=100 (>=20) or AppXDeploymentServer IDs (>=3)
  let state_repo_events: Vec<&&ParsedEvent> = filtered
    .iter()
    .filter(|e| {
      (e.provider.to_ascii_lowercase().contains("staterepository")
        || e.channel.to_ascii_lowercase().contains("staterepository"))
        && e.event_id == 100
    })
    .collect();
  let appx_deploy_events: Vec<&&ParsedEvent> = filtered
    .iter()
    .filter(|e| {
      (e.provider
        .to_ascii_lowercase()
        .contains("appxdeploymentserver")
        || e
          .channel
          .to_ascii_lowercase()
          .contains("appxdeploymentserver"))
        && matches!(e.event_id, 319 | 401 | 404 | 419 | 424 | 664 | 763)
    })
    .collect();
  let state_repo = state_repo_events.len();
  let appx_deploy = appx_deploy_events.len();
  if state_repo >= 20 || appx_deploy >= 3 {
    let mut evidence = Vec::new();
    if state_repo >= 20 {
      for e in &state_repo_events {
        handled_providers.insert(e.provider.to_ascii_lowercase());
      }
      evidence.push(format!(
        "{state_repo} StateRepository EventID 100 events in {window}"
      ));
    }
    if appx_deploy >= 3 {
      for e in &appx_deploy_events {
        handled_providers.insert(e.provider.to_ascii_lowercase());
      }
      evidence.push(format!(
        "{appx_deploy} AppXDeploymentServer deployment failure events in {window}"
      ));
    }
    issues.push(Issue {
      id: "evtlog-appx-system-package".into(),
      title: "Windows AppX / StateRepository package errors".into(),
      description: format!(
        "Windows logged repeated AppX deployment or StateRepository errors in the past {window}, which can break built-in Windows apps and updates."
      ),
      severity: 1,
      category: "errors".into(),
      fix_package_id: Some("com.microsoft.appx.system-package-repair".into()),
      evidence,
      local_details: Vec::new(),
    });
  }

  // 22. Store/Operational ID=2008 (>=2, benign stubification already filtered)
  let store_events: Vec<&&ParsedEvent> = filtered
    .iter()
    .filter(|e| {
      let p = e.provider.to_ascii_lowercase();
      let c = e.channel.to_ascii_lowercase();
      let is_store = (c.contains("microsoft-windows-store/operational")
        || (p.contains("store")
          && !p.contains("cloudstore")
          && !p.contains("applicationmodel-store-sdk")))
        && !e.contains_text("shouldpackagebemarkedforstubification");
      is_store && e.event_id == 2008
    })
    .collect();
  let store_2008 = store_events.len();
  if store_2008 >= 2 {
    for e in &store_events {
      handled_providers.insert(e.provider.to_ascii_lowercase());
    }
    issues.push(Issue {
      id: "evtlog-microsoft-store".into(),
      title: "Microsoft Store operational errors detected".into(),
      description: format!(
        "Microsoft Store logged {store_2008} actionable error events (EventID 2008) in the past {window}. Resetting the Store cache can restore app installs."
      ),
      severity: 1,
      category: "errors".into(),
      fix_package_id: Some("com.microsoft.store.reset".into()),
      evidence: vec![format!(
        "{store_2008} Store/Operational EventID 2008 events in {window}"
      )],
      local_details: Vec::new(),
    });
  }

  // 23. Diagnostics-Performance/Operational ID=100 (>60s boot) or ID=200 (>45s shutdown)
  let mut max_boot_ms: Option<u64> = None;
  let mut max_shutdown_ms: Option<u64> = None;
  let mut diag_perf_providers: Vec<String> = Vec::new();
  for e in &filtered {
    let is_diag_perf = e
      .provider
      .to_ascii_lowercase()
      .contains("diagnostics-performance")
      || e
        .channel
        .to_ascii_lowercase()
        .contains("diagnostics-performance");
    if !is_diag_perf {
      continue;
    }
    if e.event_id == 100 {
      if let Some(ms) = e
        .numeric_field("BootTime")
        .or_else(|| e.numeric_field("MainPathBootTime"))
      {
        if ms > cfg.slow_boot_ms {
          diag_perf_providers.push(e.provider.to_ascii_lowercase());
          max_boot_ms = Some(max_boot_ms.map_or(ms, |prev| prev.max(ms)));
        }
      }
    } else if e.event_id == 200 {
      if let Some(ms) = e.numeric_field("ShutdownTime") {
        if ms > cfg.slow_shutdown_ms {
          diag_perf_providers.push(e.provider.to_ascii_lowercase());
          max_shutdown_ms = Some(max_shutdown_ms.map_or(ms, |prev| prev.max(ms)));
        }
      }
    }
  }
  if max_boot_ms.is_some() || max_shutdown_ms.is_some() {
    handled_providers.extend(diag_perf_providers);
    let mut evidence = Vec::new();
    if let Some(ms) = max_boot_ms {
      evidence.push(format!(
        "Slow Windows boot recorded: {:.1}s (EventID 100, threshold >{}s)",
        ms as f64 / 1000.0,
        cfg.slow_boot_ms / 1000
      ));
    }
    if let Some(ms) = max_shutdown_ms {
      evidence.push(format!(
        "Slow Windows shutdown recorded: {:.1}s (EventID 200, threshold >{}s)",
        ms as f64 / 1000.0,
        cfg.slow_shutdown_ms / 1000
      ));
    }
    issues.push(Issue {
      id: "evtlog-slow-boot-shutdown".into(),
      title: "Slow Windows boot or shutdown detected".into(),
      description: format!(
        "Windows Diagnostics-Performance recorded slow startup or shutdown performance in the past {window}. Optimizing startup items and services can speed up boot times."
      ),
      severity: 1,
      category: "performance".into(),
      fix_package_id: Some("com.generic.slow-boot.optimize".into()),
      evidence,
      local_details: Vec::new(),
    });
  }

  // 24. WinRM/Operational ID=142|161 (>=5)
  let winrm_events: Vec<&&ParsedEvent> = filtered
    .iter()
    .filter(|e| {
      (e.provider.to_ascii_lowercase().contains("winrm")
        || e.channel.to_ascii_lowercase().contains("winrm"))
        && matches!(e.event_id, 142 | 161)
    })
    .collect();
  let winrm = winrm_events.len();
  if winrm >= 5 {
    for e in &winrm_events {
      handled_providers.insert(e.provider.to_ascii_lowercase());
    }
    issues.push(Issue {
      id: "evtlog-winrm".into(),
      title: "Windows Remote Management (WinRM) errors detected".into(),
      description: format!(
        "WinRM logged {winrm} listener/WSMan errors (EventID 142/161) in the past {window}."
      ),
      severity: 1,
      category: "errors".into(),
      fix_package_id: Some("com.microsoft.winrm.health-check".into()),
      evidence: vec![format!("{winrm} WinRM EventID 142/161 events in {window}")],
      local_details: Vec::new(),
    });
  }

  // 25. Windows Update failures (WindowsUpdateClient ID=20 >=1 in 7d, or >=2 generic WU errors)
  let mut wu_id20 = 0usize;
  let mut wu_total = 0usize;
  let mut wu_providers: Vec<String> = Vec::new();
  for e in &filtered {
    let p = e.provider.to_ascii_lowercase();
    if p.contains("windowsupdateclient") || p.contains("windowsupdate") {
      wu_providers.push(p);
      wu_total += 1;
      if e.event_id == 20 {
        wu_id20 += 1;
      }
    }
  }
  if wu_id20 >= 1 || wu_total >= 2 {
    handled_providers.extend(wu_providers);
    issues.push(Issue {
      id: "evtlog-windows-update".into(),
      title: "Windows Update keeps failing".into(),
      description: format!(
        "Windows Update logged {wu_total} error event(s) in the past {window}. Resetting the Windows Update cache and services can clear stuck updates."
      ),
      severity: 1,
      category: "errors".into(),
      fix_package_id: Some("com.microsoft.windows-update.reset".into()),
      evidence: vec![format!(
        "{wu_total} WindowsUpdateClient error event(s) ({wu_id20} EventID 20) in {window}"
      )],
      local_details: Vec::new(),
    });
  }

  // 26. Windows Defender errors (>=2)
  let defender_events: Vec<&&ParsedEvent> = filtered
    .iter()
    .filter(|e| e.provider.to_ascii_lowercase().contains("windows defender"))
    .collect();
  let defender_errors = defender_events.len();
  if defender_errors >= 2 {
    for e in &defender_events {
      handled_providers.insert(e.provider.to_ascii_lowercase());
    }
    issues.push(Issue {
      id: "evtlog-defender".into(),
      title: "Windows Defender reported repeated errors".into(),
      description: format!(
        "Windows Defender logged {defender_errors} errors in the past {window}. Repairing Defender services and refreshing definitions can restore protection."
      ),
      severity: 1,
      category: "security".into(),
      fix_package_id: Some("com.microsoft.defender.repair".into()),
      evidence: vec![format!(
        "{defender_errors} Windows Defender error events in {window}"
      )],
      local_details: Vec::new(),
    });
  }

  // 27. Generic noisy provider & aggregate volume (strictly post-noise-filter).
  // Exclude providers already surfaced by an explicit targeted rule above so
  // high-volume targeted rules (such as WMI-Activity 5858 >= 50) do not emit a
  // duplicate generic provider issue.
  let mut by_provider: HashMap<&str, usize> = HashMap::new();
  for e in &filtered {
    *by_provider.entry(e.provider.as_str()).or_insert(0) += 1;
  }
  let mut sorted: Vec<_> = by_provider.into_iter().collect();
  sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));

  if let Some((top, n)) = sorted.iter().find(|(p, n)| {
    !p.is_empty()
      && *n > cfg.provider_threshold
      && !handled_providers.contains(&p.to_ascii_lowercase())
  }) {
    let slug: String = top
      .to_ascii_lowercase()
      .chars()
      .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
      .collect();
    issues.push(Issue {
      id: format!("evtlog-{slug}"),
      title: format!("\"{top}\" is throwing errors"),
      description: format!(
        "\"{top}\" logged {n} errors in the past {window}. Something is broken — it may be crashing and restarting, or failing to reach a resource it needs."
      ),
      severity: 1,
      category: "errors".into(),
      fix_package_id: None,
      evidence: vec![format!("{n} error events from {top}")],
      local_details: Vec::new(),
    });
  }

  if filtered.len() > cfg.total_threshold {
    let top3: Vec<String> = sorted
      .iter()
      .take(3)
      .map(|(p, n)| format!("{p} ({n})"))
      .collect();
    issues.push(Issue {
      id: "evtlog-excessive".into(),
      title: "System generating excessive errors".into(),
      description: format!(
        "Windows logged {} error events in the past {window}. Top sources: {}.",
        filtered.len(),
        top3.join(", ")
      ),
      severity: 0,
      category: "errors".into(),
      fix_package_id: None,
      evidence: top3,
      local_details: Vec::new(),
    });
  }

  issues
}

#[cfg(windows)]
#[allow(unsafe_code)] // Win32 EventLog API (EvtQuery/EvtNext/EvtRender) has no safe wrapper
mod acquire {
  use super::{EventLogConfig, ParsedEvent, build_channel_xpath};

  fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
  }

  pub fn query_channel(channel: &str, cfg: &EventLogConfig) -> Result<Vec<ParsedEvent>, String> {
    use windows::Win32::System::EventLog::{
      EVT_HANDLE, EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection,
      EvtRender, EvtRenderEventXml,
    };
    use windows::core::PCWSTR;

    cfg.validate()?;
    let xpath = build_channel_xpath(channel, cfg.lookback_ms);
    let channel_w = wide(channel);
    let query_w = wide(&xpath);
    let mut events = Vec::new();

    // SAFETY: Win32 EvtQuery/EvtNext/EvtRender/EvtClose are called with valid
    // null-terminated UTF-16 pointers, bounded output buffers, and every
    // returned handle is closed before returning.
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
        let remaining = cfg.per_channel_cap.saturating_sub(events.len());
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
        for &raw in &raw_handles[..returned as usize] {
          let h = EVT_HANDLE(raw);
          let mut used = 0u32;
          let mut props = 0u32;
          // First call gets required size; expected to fail with ERROR_INSUFFICIENT_BUFFER.
          let _ = EvtRender(None, h, EvtRenderEventXml.0, 0, None, &mut used, &mut props);
          let used_usize = used as usize;
          if used_usize > 0 && used_usize <= cfg.max_event_xml_bytes {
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
              if let Some(mut ev) = super::parse_event_xml(xml.trim_end_matches('\0')) {
                if ev.channel.is_empty() {
                  ev.channel = channel.to_string();
                }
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

/// Run the Windows Event Log scanner check across core and optional channels.
pub fn outcome() -> CheckOutcome {
  #[cfg(windows)]
  {
    let cfg = EventLogConfig::default();
    if let Err(msg) = cfg.validate() {
      return CheckOutcome::error("log_errors", msg);
    }
    let mut events = Vec::new();
    for channel in CORE_CHANNELS {
      match acquire::query_channel(channel, &cfg) {
        Ok(mut e) => events.append(&mut e),
        Err(msg) => return CheckOutcome::error("log_errors", msg),
      }
    }
    // Best-effort operational/admin/security channels: skip gracefully when
    // absent on the current Windows SKU or access-denied when non-elevated.
    for optional_channel in OPTIONAL_CHANNELS {
      if let Ok(mut e) = acquire::query_channel(optional_channel, &cfg) {
        events.append(&mut e);
      }
    }
    CheckOutcome::ran("log_errors", analyze_events_with_config(&events, &cfg))
  }
  #[cfg(not(windows))]
  {
    CheckOutcome::unsupported("log_errors")
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  const SAMPLE: &str = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Service Control Manager'/><EventID>7031</EventID><Level>2</Level><Channel>System</Channel><TimeCreated SystemTime='2026-12-09T20:00:00Z'/></System><EventData><Data Name='param1'>OpenSSH SSH Server</Data></EventData></Event>"#;

  const TEST_NOW_MS: i64 = 1_765_320_000_000; // 2025-12-10T00:00:00Z

  fn mk(provider: &str, event_id: u32, n: usize) -> Vec<ParsedEvent> {
    (0..n)
      .map(|_| ParsedEvent {
        channel: String::new(),
        provider: provider.into(),
        event_id,
        level: 2,
        time_created_ms: None,
        data_fields: Vec::new(),
        message: String::new(),
      })
      .collect()
  }

  fn mk_full(
    channel: &str,
    provider: &str,
    event_id: u32,
    level: u8,
    fields: &[(&str, &str)],
    message: &str,
    n: usize,
  ) -> Vec<ParsedEvent> {
    mk_full_at(channel, provider, event_id, level, fields, message, None, n)
  }

  #[allow(clippy::too_many_arguments)]
  fn mk_full_at(
    channel: &str,
    provider: &str,
    event_id: u32,
    level: u8,
    fields: &[(&str, &str)],
    message: &str,
    time_created_ms: Option<i64>,
    n: usize,
  ) -> Vec<ParsedEvent> {
    (0..n)
      .map(|_| ParsedEvent {
        channel: channel.into(),
        provider: provider.into(),
        event_id,
        level,
        time_created_ms,
        data_fields: fields
          .iter()
          .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
          .collect(),
        message: message.into(),
      })
      .collect()
  }

  #[test]
  fn parses_provider_id_level_channel_time_created_and_event_data() {
    let e = parse_event_xml(SAMPLE).expect("sample event XML should parse");
    assert_eq!(e.provider, "Service Control Manager");
    assert_eq!(e.event_id, 7031);
    assert_eq!(e.level, 2);
    assert_eq!(e.channel, "System");
    assert_eq!(
      e.time_created_ms,
      parse_system_time_ms("2026-12-09T20:00:00Z")
    );
    assert_eq!(e.field("param1"), Some("OpenSSH SSH Server"));
    assert!(e.contains_text("openssh ssh server"));

    // Fractional Windows FILETIME-style SystemTime and non-self-closing TimeCreated.
    let frac_xml = r#"<Event><System><Provider Name='X'/><EventID>4625</EventID><TimeCreated SystemTime='2026-12-09T20:00:00.1234567Z'></TimeCreated></System></Event>"#;
    let frac = parse_event_xml(frac_xml).expect("fractional TimeCreated should parse");
    assert!(frac.time_created_ms.is_some());
  }

  #[test]
  fn parses_user_data_and_numeric_fields() {
    let xml = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
      <System>
        <Provider Name='Microsoft-Windows-Diagnostics-Performance'/>
        <EventID>100</EventID>
        <Level>2</Level>
        <Channel>Microsoft-Windows-Diagnostics-Performance/Operational</Channel>
      </System>
      <EventData>
        <Data Name='BootTime'>74250</Data>
        <Data Name='ErrorCode'>0xC0000035</Data>
      </EventData>
    </Event>"#;
    let e = parse_event_xml(xml).expect("diagnostics performance XML should parse");
    assert_eq!(e.numeric_field("BootTime"), Some(74_250));
    assert_eq!(e.numeric_field("ErrorCode"), Some(0xC000_0035));
  }

  #[test]
  fn malformed_or_missing_id_xml_returns_none() {
    assert!(parse_event_xml("<Event><System><Provider Name='X'/></System></Event>").is_none());
    assert!(parse_event_xml("<Event><broken").is_none());
  }

  #[test]
  fn config_validation_rejects_out_of_bounds_values() {
    let default_cfg = EventLogConfig::default();
    assert_eq!(default_cfg.lookback_ms, 604_800_000);
    assert_eq!(default_cfg.per_channel_cap, 2000);
    assert_eq!(default_cfg.max_event_xml_bytes, 1024 * 1024);
    assert!(default_cfg.validate().is_ok());

    let mut bad_lookback = default_cfg.clone();
    bad_lookback.lookback_ms = 500;
    assert!(bad_lookback.validate().is_err());

    let mut bad_cap = default_cfg.clone();
    bad_cap.per_channel_cap = 0;
    assert!(bad_cap.validate().is_err());

    let mut bad_xml = default_cfg;
    bad_xml.max_event_xml_bytes = 128;
    assert!(bad_xml.validate().is_err());
  }

  #[test]
  fn xpath_queries_include_7d_window_tdr_dns_and_security_audit_failure() {
    let sys = build_channel_xpath("System", DEFAULT_LOOKBACK_MS);
    assert!(sys.contains("timediff(@SystemTime) <= 604800000"));
    assert!(sys.contains("EventID=1014 and Provider[@Name='Microsoft-Windows-DNS-Client']"));
    assert!(sys.contains("EventID=4101 and Provider[@Name='Display']"));

    let sec = build_channel_xpath("Security", DEFAULT_LOOKBACK_MS);
    assert!(sec.contains("band(Keywords,0x10000000000000)"));
    assert!(sec.contains("EventID=4625"));
    assert!(sec.contains("EventID=4771"));
    assert!(sec.contains("EventID=4776"));
    assert!(sec.contains("timediff(@SystemTime) <= 604800000"));
  }

  #[test]
  fn disk_errors_are_critical() {
    let issues = analyze_events(&mk("Ntfs", 55, 2));
    assert!(issues.iter().any(|i| {
      i.severity == 0
        && i.id == "evtlog-disk"
        && i.fix_package_id.as_deref() == Some("com.generic.disk-health.check-repair")
    }));
  }

  #[test]
  fn bsod_requires_nonzero_bugcheck_code_or_two_dirty_power_cuts() {
    // Single Kernel-Power 41 with BugcheckCode=0 or unspecified must NOT attach disk repair.
    let single_unspecified = mk("Microsoft-Windows-Kernel-Power", 41, 1);
    assert!(
      !analyze_events(&single_unspecified)
        .iter()
        .any(|i| i.id == "evtlog-bsod"),
      "single unspecified Kernel-Power 41 must not emit evtlog-bsod"
    );

    let single_zero = mk_full(
      "System",
      "Microsoft-Windows-Kernel-Power",
      41,
      1,
      &[("BugcheckCode", "0")],
      "The system has rebooted without cleanly shutting down first.",
      1,
    );
    assert!(
      !analyze_events(&single_zero)
        .iter()
        .any(|i| i.id == "evtlog-bsod"),
      "single BugcheckCode=0 Kernel-Power 41 must not emit evtlog-bsod"
    );

    // Single Kernel-Power 41 with BugcheckCode != 0 DOES emit evtlog-bsod with disk repair.
    let nonzero_bugcheck = mk_full(
      "System",
      "Microsoft-Windows-Kernel-Power",
      41,
      1,
      &[("BugcheckCode", "239")],
      "Bugcheck reboot",
      1,
    );
    assert!(analyze_events(&nonzero_bugcheck).iter().any(|i| {
      i.id == "evtlog-bsod"
        && i.fix_package_id.as_deref() == Some("com.generic.disk-health.check-repair")
    }));

    // Two dirty power cuts (BugcheckCode == 0) in 7d DO emit evtlog-bsod with disk repair.
    let two_dirty = mk_full(
      "System",
      "Microsoft-Windows-Kernel-Power",
      41,
      1,
      &[("BugcheckCode", "0")],
      "Power cut",
      2,
    );
    assert!(analyze_events(&two_dirty).iter().any(|i| {
      i.id == "evtlog-bsod"
        && i.fix_package_id.as_deref() == Some("com.generic.disk-health.check-repair")
    }));
  }

  #[test]
  fn windows_update_defender_spooler_and_dns_map_to_catalog_packages() {
    let wu = analyze_events(&mk("Microsoft-Windows-WindowsUpdateClient", 20, 1));
    assert!(wu.iter().any(|i| {
      i.id == "evtlog-windows-update"
        && i.fix_package_id.as_deref() == Some("com.microsoft.windows-update.reset")
    }));

    let def = analyze_events(&mk("Microsoft-Windows-Windows Defender", 2001, 2));
    assert!(def.iter().any(|i| {
      i.id == "evtlog-defender"
        && i.fix_package_id.as_deref() == Some("com.microsoft.defender.repair")
    }));

    let sp = analyze_events(&mk("Microsoft-Windows-PrintService", 372, 1));
    assert!(sp.iter().any(|i| {
      i.id == "evtlog-print-spooler"
        && i.fix_package_id.as_deref() == Some("com.generic.printer-spooler.fix")
    }));

    let dns_below = analyze_events(&mk("Microsoft-Windows-DNS-Client", 1014, 9));
    assert!(
      !dns_below.iter().any(|i| i.id == "evtlog-dns-client"),
      "9 DNS timeouts over 7d must stay below the 10-event threshold"
    );

    let dns = analyze_events(&mk("Microsoft-Windows-DNS-Client", 1014, 10));
    assert!(dns.iter().any(|i| {
      i.id == "evtlog-dns-client"
        && i.fix_package_id.as_deref() == Some("com.generic.dns-cache.flush")
    }));
  }

  #[test]
  fn service_crash_loop_detected_at_7d_threshold() {
    assert!(
      !analyze_events(&mk("Service Control Manager", 7031, 9))
        .iter()
        .any(|i| i.id == "evtlog-service-crash")
    );
    let issues = analyze_events(&mk("Service Control Manager", 7031, 10));
    assert!(issues.iter().any(|i| i.id == "evtlog-service-crash"));
  }

  #[test]
  fn noisy_provider_and_total_volume_respect_scaled_7d_thresholds() {
    let below_provider = analyze_events(&mk("SomeDriver", 999, 200));
    assert!(!below_provider.iter().any(|i| i.id == "evtlog-somedriver"));

    let issues = analyze_events(&mk("SomeDriver", 999, 201));
    assert!(issues.iter().any(|i| i.id == "evtlog-somedriver"));

    // Spread 1500 events across 15 providers (100 each < 200 provider_threshold) -> clean.
    let mut below_total = Vec::new();
    for p in 0..15 {
      below_total.extend(mk(&format!("Driver{p}"), 999, 100));
    }
    assert_eq!(analyze_events(&below_total).len(), 0);

    // 1501 aggregate events -> emits evtlog-excessive.
    below_total.extend(mk("Driver15", 999, 1));
    let excessive = analyze_events(&below_total);
    assert!(excessive.iter().any(|i| i.id == "evtlog-excessive"));
  }

  #[test]
  fn quiet_system_is_clean() {
    assert!(analyze_events(&mk("App", 1, 3)).is_empty());
  }

  #[test]
  fn security_auth_failures_separate_logon_type_and_24h_vs_7d_windows() {
    let cfg = EventLogConfig::default();
    let recent_ts = Some(TEST_NOW_MS - 3_600_000); // 1h ago
    let old_ts = Some(TEST_NOW_MS - 3 * 86_400_000); // 3d ago (in 7d, outside 24h)

    // 1. Service logon (LogonType=5): 4 in 24h or 10 older than 24h -> clean; 5 in 24h -> flagged.
    let mut svc_below = mk_full_at(
      "Security",
      "Microsoft-Windows-Security-Auditing",
      4625,
      0,
      &[("LogonType", "5"), ("TargetUserName", "svc_backup")],
      "An account failed to log on",
      recent_ts,
      4,
    );
    svc_below.extend(mk_full_at(
      "Security",
      "Microsoft-Windows-Security-Auditing",
      4625,
      0,
      &[("LogonType", "5"), ("TargetUserName", "svc_backup")],
      "An account failed to log on",
      old_ts,
      6,
    ));
    assert!(
      analyze_events_with_config_at(&svc_below, &cfg, TEST_NOW_MS).is_empty(),
      "4 recent + 6 older LogonType=5 failures must not trigger"
    );

    let svc_only = mk_full_at(
      "Security",
      "Microsoft-Windows-Security-Auditing",
      4625,
      0,
      &[("LogonType", "5"), ("TargetUserName", "svc_backup")],
      "An account failed to log on",
      recent_ts,
      5,
    );
    let svc_issues = analyze_events_with_config_at(&svc_only, &cfg, TEST_NOW_MS);
    let svc_issue = svc_issues
      .iter()
      .find(|i| i.id == "evtlog-security-auth-failures")
      .expect("5 recent LogonType=5 failures should trigger");
    assert_eq!(
      svc_issue.fix_package_id.as_deref(),
      Some("com.justfixit.security.auth-failure-triage")
    );
    assert_eq!(svc_issue.severity, 1);
    assert!(svc_issue.description.contains("LogonType=5"));

    // 2. Interactive logon (LogonType=2/7/11): 14 in 24h + 10 older -> clean; 15 in 24h -> flagged.
    let mut interactive_below = mk_full_at(
      "Security",
      "Microsoft-Windows-Security-Auditing",
      4625,
      0,
      &[("LogonType", "2")],
      "Interactive logon failed",
      recent_ts,
      14,
    );
    interactive_below.extend(mk_full_at(
      "Security",
      "Microsoft-Windows-Security-Auditing",
      4625,
      0,
      &[("LogonType", "11")],
      "Cached interactive logon failed",
      old_ts,
      10,
    ));
    assert_eq!(
      analyze_events_with_config_at(&interactive_below, &cfg, TEST_NOW_MS).len(),
      0
    );

    let interactive_hit = mk_full_at(
      "Security",
      "Microsoft-Windows-Security-Auditing",
      4625,
      0,
      &[("LogonType", "7")],
      "Unlock logon failed",
      recent_ts,
      15,
    );
    let int_issues = analyze_events_with_config_at(&interactive_hit, &cfg, TEST_NOW_MS);
    assert!(
      int_issues
        .iter()
        .any(|i| i.id == "evtlog-security-auth-failures" && i.severity == 0)
    );

    // 3. Network/RDP logon (LogonType=3/10): >= 10/24h OR >= 25/7d.
    let mut net_below = mk_full_at(
      "Security",
      "Microsoft-Windows-Security-Auditing",
      4625,
      0,
      &[("LogonType", "3")],
      "Network logon failure",
      recent_ts,
      9,
    );
    net_below.extend(mk_full_at(
      "Security",
      "Microsoft-Windows-Security-Auditing",
      4625,
      0,
      &[("LogonType", "10")],
      "RDP logon failure",
      old_ts,
      15,
    ));
    // 9 recent + 15 older = 24 total (< 10/24h and < 25/7d) -> clean.
    assert_eq!(
      analyze_events_with_config_at(&net_below, &cfg, TEST_NOW_MS).len(),
      0
    );

    // Adding 1 more old event reaches 25/7d -> flagged.
    net_below.extend(mk_full_at(
      "Security",
      "Microsoft-Windows-Security-Auditing",
      4625,
      0,
      &[("LogonType", "10")],
      "RDP logon failure",
      old_ts,
      1,
    ));
    assert!(
      analyze_events_with_config_at(&net_below, &cfg, TEST_NOW_MS)
        .iter()
        .any(|i| i.id == "evtlog-security-auth-failures" && i.severity == 0)
    );

    // 10 recent LogonType=3 failures -> flagged via 24h burst threshold.
    let net_24h = mk_full_at(
      "Security",
      "Microsoft-Windows-Security-Auditing",
      4625,
      0,
      &[("LogonType", "3")],
      "Network logon failure",
      recent_ts,
      10,
    );
    let net_issues = analyze_events_with_config_at(&net_24h, &cfg, TEST_NOW_MS);
    let net_issue = net_issues
      .iter()
      .find(|i| i.id == "evtlog-security-auth-failures")
      .expect("network logon auth failure issue expected");
    assert_eq!(net_issue.severity, 0);
    assert!(net_issue.title.contains("network/interactive"));
    assert!(net_issue.description.contains("network/RDP 24h: 10"));
  }

  #[test]
  fn benign_windows_noise_corpus_produces_zero_false_positives() {
    // Replay large counts of EVERY documented benign Windows 11 OS noise
    // signature (enough to exceed both PROVIDER_THRESHOLD and TOTAL_THRESHOLD
    // if suppression failed) and verify zero issues are emitted.
    let mut noise = Vec::new();
    noise.extend(mk_full(
      "System",
      "Microsoft-Windows-DistributedCOM",
      10016,
      2,
      &[],
      "The application-specific permission settings do not grant Local Activation permission",
      500,
    ));
    noise.extend(mk_full(
      "System",
      "Microsoft-Windows-Kernel-PnP",
      225,
      3,
      &[],
      "The application prevented driver update handle close",
      500,
    ));
    noise.extend(mk_full(
      "Microsoft-Windows-Kernel-EventTracing/Admin",
      "Microsoft-Windows-Kernel-EventTracing",
      2,
      2,
      &[("ErrorCode", "0xC0000035")],
      "Session failed to start with 0xC0000035",
      80,
    ));
    noise.extend(mk_full(
      "Microsoft-Windows-Store/Operational",
      "Microsoft-Windows-Store",
      2008,
      2,
      &[],
      "ShouldPackageBeMarkedForStubification returned false",
      60,
    ));
    noise.extend(mk_full(
      "Application",
      "Microsoft-Windows-ApplicationModel-Store-SDK",
      2,
      2,
      &[("ErrorCode", "0x80070525")],
      "Failed with 0x80070525",
      60,
    ));
    noise.extend(mk_full(
      "Microsoft-Windows-LiveId/Operational",
      "Microsoft-Windows-LiveId",
      6113,
      2,
      &[],
      "LiveId probe 6113",
      40,
    ));
    noise.extend(mk_full(
      "Microsoft-Windows-LiveId/Operational",
      "Microsoft-Windows-LiveId",
      6114,
      2,
      &[],
      "LiveId probe 6114",
      40,
    ));
    noise.extend(mk_full(
      "Microsoft-Windows-CloudStore/Operational",
      "Microsoft-Windows-CloudStore",
      1,
      2,
      &[("ErrorCode", "0x80070520")],
      "CloudStore 0x80070520",
      40,
    ));
    noise.extend(mk_full(
      "Microsoft-Windows-CloudStore/Operational",
      "Microsoft-Windows-CloudStore",
      2,
      2,
      &[("ErrorCode", "0x80070520")],
      "CloudStore 0x80070520",
      40,
    ));
    noise.extend(mk_full(
      "Application",
      "Microsoft-Windows-CloudRestoreLauncher",
      76,
      2,
      &[],
      "CloudRestoreLauncher skipped",
      40,
    ));
    noise.extend(mk_full(
      "Application",
      "Microsoft-Windows-Universal Print",
      1,
      2,
      &[("ErrorCode", "0x8001012d")],
      "Universal Print 0x8001012d",
      40,
    ));
    noise.extend(mk_full(
      "Application",
      "Microsoft-Windows-Privacy-Auditing",
      1015,
      2,
      &[],
      "Privacy auditing event",
      40,
    ));
    noise.extend(mk_full(
      "Application",
      "Microsoft-Windows-LessPrivilegedAppContainer",
      1,
      2,
      &[],
      "LPAC capability check",
      40,
    ));

    assert!(
      noise.len() > EventLogConfig::default().total_threshold,
      "noise corpus must exceed total_threshold to prove pre-count suppression"
    );
    for ev in &noise {
      assert!(
        is_benign_windows_noise(ev),
        "expected benign filter match for provider={} id={}",
        ev.provider,
        ev.event_id
      );
    }

    let issues = analyze_events(&noise);
    assert!(
      issues.is_empty(),
      "benign Windows noise corpus must emit 0 issues, got: {issues:?}"
    );
  }

  #[test]
  fn synthetic_windows_11_7day_corpus_maps_every_actionable_rule_to_exact_fix_package() {
    let mut corpus = Vec::new();

    // VSS 13 / 8193 (>=2) -> com.microsoft.vss.com-repair
    corpus.extend(mk_full(
      "Application",
      "VSS",
      8193,
      2,
      &[],
      "VSS COM error",
      2,
    ));
    // Display 4101 (>=1) -> com.nvidia.driver.container-and-nvapi-repair
    corpus.extend(mk_full(
      "System",
      "Display",
      4101,
      3,
      &[],
      "Display driver nvlddmkm stopped responding and has successfully recovered",
      1,
    ));
    // SCM 7031 OpenSSH SSH Server -> com.microsoft.openssh.sshd-repair
    corpus.extend(mk_full(
      "System",
      "Service Control Manager",
      7031,
      2,
      &[("param1", "OpenSSH SSH Server")],
      "The OpenSSH SSH Server service terminated unexpectedly",
      1,
    ));
    // SCM 7034 generic service crash (>=10) -> evtlog-service-crash (None)
    corpus.extend(mk_full(
      "System",
      "Service Control Manager",
      7034,
      2,
      &[("param1", "ExampleCustomService")],
      "ExampleCustomService terminated unexpectedly",
      10,
    ));
    // SCM 7038 (>=2) -> com.generic.service-logon-failure.diagnose
    corpus.extend(mk_full(
      "System",
      "Service Control Manager",
      7038,
      2,
      &[],
      "Unable to log on as WORKSTATION-01\\svc",
      2,
    ));
    // SCM 7023 Downloaded Maps Manager (>=2) -> com.microsoft.mapsbroker.stabilize
    corpus.extend(mk_full(
      "System",
      "Service Control Manager",
      7023,
      2,
      &[("param1", "Downloaded Maps Manager")],
      "The Downloaded Maps Manager service terminated",
      2,
    ));
    // Security 4625/4771/4776 (>=5 LogonType=5 in 24h) -> com.justfixit.security.auth-failure-triage
    corpus.extend(mk_full_at(
      "Security",
      "Microsoft-Windows-Security-Auditing",
      4625,
      0,
      &[("LogonType", "5")],
      "Service logon failed",
      Some(TEST_NOW_MS - 3_600_000),
      5,
    ));
    corpus.extend(mk_full_at(
      "Security",
      "Microsoft-Windows-Security-Auditing",
      4776,
      0,
      &[("Workstation", "WORKSTATION-01")],
      "NTLM credential validation failed",
      Some(TEST_NOW_MS - 3_600_000),
      10,
    ));
    // DNS-Client 1023 (>=1) -> com.microsoft.dns.nrpt-repair
    corpus.extend(mk_full(
      "System",
      "Microsoft-Windows-DNS-Client",
      1023,
      2,
      &[],
      "NRPT rule error",
      1,
    ));
    // DNS-Client 1012 (>=1) -> com.microsoft.dns.hosts-file-repair
    corpus.extend(mk_full(
      "System",
      "Microsoft-Windows-DNS-Client",
      1012,
      2,
      &[],
      "Error reading hosts file",
      1,
    ));
    // DNS-Client 1014 (>=10) -> com.generic.dns-cache.flush
    corpus.extend(mk_full(
      "System",
      "Microsoft-Windows-DNS-Client",
      1014,
      3,
      &[],
      "Name resolution timed out",
      10,
    ));
    // Windows Firewall With Advanced Security 2042 (>=3) -> com.justfixit.security.firewall-and-smartscreen.restore
    corpus.extend(mk_full(
      "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
      "Microsoft-Windows-Windows Firewall With Advanced Security",
      2042,
      2,
      &[],
      "Config Read Failed",
      3,
    ));
    // PrintService/Admin 318 (>=1) -> com.generic.printer-spooler.fix
    corpus.extend(mk_full(
      "Microsoft-Windows-PrintService/Admin",
      "Microsoft-Windows-PrintService",
      318,
      2,
      &[],
      "Print processor failed",
      1,
    ));
    // DistributedCOM 10010 ShellWindows (>=2) -> com.justfixit.diagnostics.windows-taskbar-explorer.fix
    corpus.extend(mk_full(
      "System",
      "Microsoft-Windows-DistributedCOM",
      10010,
      2,
      &[],
      "The server {9BA05972-F6A8-11CF-A442-00A0C90A8F39} ShellWindows did not register",
      2,
    ));
    // UAC/Operational 1 (>=10) -> com.microsoft.task-scheduler.uac-elevation-audit
    corpus.extend(mk_full(
      "Microsoft-Windows-UAC/Operational",
      "Microsoft-Windows-UAC",
      1,
      2,
      &[],
      "Elevation blocked",
      10,
    ));
    // WMI-Activity/Operational 5858 (>=50) -> com.microsoft.wmi.repository-and-query-health
    corpus.extend(mk_full(
      "Microsoft-Windows-WMI-Activity/Operational",
      "Microsoft-Windows-WMI-Activity",
      5858,
      2,
      &[],
      "ResultCode = 0x80041032",
      50,
    ));
    // Storage-Storport 505 (>=5) -> com.generic.storage.storport-diagnostics
    corpus.extend(mk_full(
      "Microsoft-Windows-Storage-Storport/Operational",
      "Microsoft-Windows-StorPort",
      505,
      3,
      &[],
      "IO latency threshold exceeded",
      5,
    ));
    // Crypto-NCrypt 1 (>=20) -> com.microsoft.tpm.health-verify
    corpus.extend(mk_full(
      "Microsoft-Windows-Crypto-NCrypt/Operational",
      "Microsoft-Windows-Crypto-NCrypt",
      1,
      2,
      &[],
      "NCryptOpenKey failed",
      20,
    ));
    // Kernel-Boot 292 (>=1) -> com.microsoft.secureboot.sbat-audit
    corpus.extend(mk_full(
      "Microsoft-Windows-Kernel-Boot/Operational",
      "Microsoft-Windows-Kernel-Boot",
      292,
      2,
      &[],
      "SBAT policy update notice",
      1,
    ));
    // Kernel-PnP 411 Hyper-V VMS_VSMP (>=1) -> com.microsoft.hyperv.vswitch-driver-repair
    corpus.extend(mk_full(
      "Microsoft-Windows-Kernel-PnP/Configuration",
      "Microsoft-Windows-Kernel-PnP",
      411,
      2,
      &[
        ("DriverName", "wvms_mp.inf"),
        ("DeviceInstanceId", "ROOT\\VMS_VSMP\\0000"),
      ],
      "Device ROOT\\VMS_VSMP\\0000 had a problem starting",
      1,
    ));
    // Kernel-PnP 411 generic driver error (>=1) -> evtlog-pnp-driver-411 (None)
    corpus.extend(mk_full(
      "Microsoft-Windows-Kernel-PnP/Configuration",
      "Microsoft-Windows-Kernel-PnP",
      411,
      2,
      &[("DeviceInstanceId", "USB\\VID_0000&PID_0001")],
      "USB device failed to start",
      1,
    ));
    // Host-Network-Service-Admin 1030 (>=3) -> com.microsoft.hns.nat-repair
    corpus.extend(mk_full(
      "Microsoft-Windows-Host-Network-Service-Admin",
      "Microsoft-Windows-Host-Network-Service",
      1030,
      2,
      &[],
      "HNS NAT creation failed",
      3,
    ));
    // NlaSvc 4205 (>=3) -> diagnostic-only (None)
    corpus.extend(mk_full(
      "Microsoft-Windows-NlaSvc/Operational",
      "Microsoft-Windows-NlaSvc",
      4205,
      2,
      &[],
      "NLA active probe failed",
      3,
    ));
    // AppXDeploymentServer 404 (>=3) -> com.microsoft.appx.system-package-repair
    corpus.extend(mk_full(
      "Microsoft-Windows-AppXDeploymentServer/Operational",
      "Microsoft-Windows-AppXDeploymentServer",
      404,
      2,
      &[],
      "AppX Deployment operation failed",
      3,
    ));
    // Store/Operational 2008 non-stubification (>=2) -> com.microsoft.store.reset
    corpus.extend(mk_full(
      "Microsoft-Windows-Store/Operational",
      "Microsoft-Windows-Store",
      2008,
      2,
      &[],
      "Store catalog acquisition failed 0x80131500",
      2,
    ));
    // Diagnostics-Performance 100 (>60s boot) -> com.generic.slow-boot.optimize
    corpus.extend(mk_full(
      "Microsoft-Windows-Diagnostics-Performance/Operational",
      "Microsoft-Windows-Diagnostics-Performance",
      100,
      2,
      &[("BootTime", "78500")],
      "Windows has started up slowly",
      1,
    ));
    // WinRM 142 (>=5) -> com.microsoft.winrm.health-check
    corpus.extend(mk_full(
      "Microsoft-Windows-WinRM/Operational",
      "Microsoft-Windows-WinRM",
      142,
      2,
      &[],
      "WSMan operation failed",
      5,
    ));
    // WindowsUpdateClient 20 (>=1 in 7d) -> com.microsoft.windows-update.reset
    corpus.extend(mk_full(
      "System",
      "Microsoft-Windows-WindowsUpdateClient",
      20,
      2,
      &[],
      "Installation Failure: Windows failed to install update",
      1,
    ));
    // Disk & BSOD (>= 2 dirty power cuts or BugcheckCode != 0) & Defender
    corpus.extend(mk("Ntfs", 55, 2));
    corpus.extend(mk_full(
      "System",
      "Microsoft-Windows-Kernel-Power",
      41,
      1,
      &[("BugcheckCode", "239")],
      "Bugcheck reboot",
      1,
    ));
    corpus.extend(mk("Microsoft-Windows-Windows Defender", 2001, 2));
    // Mix in benign noise to verify it does not interfere
    corpus.extend(mk_full(
      "System",
      "Microsoft-Windows-DistributedCOM",
      10016,
      2,
      &[],
      "Benign 10016",
      100,
    ));
    corpus.extend(mk_full(
      "Microsoft-Windows-Store/Operational",
      "Microsoft-Windows-Store",
      2008,
      2,
      &[],
      "ShouldPackageBeMarkedForStubification",
      25,
    ));

    let issues = analyze_events_with_config_at(&corpus, &EventLogConfig::default(), TEST_NOW_MS);

    let expected_mappings: &[(&str, Option<&str>)] = &[
      ("evtlog-disk", Some("com.generic.disk-health.check-repair")),
      ("evtlog-bsod", Some("com.generic.disk-health.check-repair")),
      ("evtlog-vss-com", Some("com.microsoft.vss.com-repair")),
      (
        "evtlog-display-tdr",
        Some("com.nvidia.driver.container-and-nvapi-repair"),
      ),
      (
        "evtlog-openssh-sshd-crash",
        Some("com.microsoft.openssh.sshd-repair"),
      ),
      ("evtlog-service-crash", None),
      (
        "evtlog-service-logon-failure",
        Some("com.generic.service-logon-failure.diagnose"),
      ),
      (
        "evtlog-mapsbroker",
        Some("com.microsoft.mapsbroker.stabilize"),
      ),
      (
        "evtlog-security-auth-failures",
        Some("com.justfixit.security.auth-failure-triage"),
      ),
      ("evtlog-dns-nrpt", Some("com.microsoft.dns.nrpt-repair")),
      (
        "evtlog-dns-hosts",
        Some("com.microsoft.dns.hosts-file-repair"),
      ),
      ("evtlog-dns-client", Some("com.generic.dns-cache.flush")),
      (
        "evtlog-firewall-policy",
        Some("com.justfixit.security.firewall-and-smartscreen.restore"),
      ),
      (
        "evtlog-print-spooler",
        Some("com.generic.printer-spooler.fix"),
      ),
      (
        "evtlog-dcom-shellwindows",
        Some("com.justfixit.diagnostics.windows-taskbar-explorer.fix"),
      ),
      (
        "evtlog-uac-elevation",
        Some("com.microsoft.task-scheduler.uac-elevation-audit"),
      ),
      (
        "evtlog-wmi-activity",
        Some("com.microsoft.wmi.repository-and-query-health"),
      ),
      (
        "evtlog-storage-storport",
        Some("com.generic.storage.storport-diagnostics"),
      ),
      (
        "evtlog-crypto-ncrypt",
        Some("com.microsoft.tpm.health-verify"),
      ),
      (
        "evtlog-secureboot-sbat",
        Some("com.microsoft.secureboot.sbat-audit"),
      ),
      (
        "evtlog-hyperv-vswitch-driver",
        Some("com.microsoft.hyperv.vswitch-driver-repair"),
      ),
      ("evtlog-pnp-driver-411", None),
      ("evtlog-hns-nat", Some("com.microsoft.hns.nat-repair")),
      ("evtlog-nlasvc", None),
      (
        "evtlog-appx-system-package",
        Some("com.microsoft.appx.system-package-repair"),
      ),
      ("evtlog-microsoft-store", Some("com.microsoft.store.reset")),
      (
        "evtlog-slow-boot-shutdown",
        Some("com.generic.slow-boot.optimize"),
      ),
      ("evtlog-winrm", Some("com.microsoft.winrm.health-check")),
      (
        "evtlog-windows-update",
        Some("com.microsoft.windows-update.reset"),
      ),
      ("evtlog-defender", Some("com.microsoft.defender.repair")),
    ];

    for (expected_id, expected_pkg) in expected_mappings {
      let found = issues.iter().find(|i| i.id == *expected_id);
      assert!(
        found.is_some(),
        "missing expected issue '{expected_id}' from synthetic 7-day Windows 11 corpus"
      );
      let issue = found.expect("checked is_some above");
      assert_eq!(
        issue.fix_package_id.as_deref(),
        *expected_pkg,
        "fix_package_id mismatch for '{expected_id}'"
      );
    }
  }

  #[test]
  fn slow_boot_and_shutdown_respect_thresholds() {
    let fast = mk_full(
      "Microsoft-Windows-Diagnostics-Performance/Operational",
      "Microsoft-Windows-Diagnostics-Performance",
      100,
      2,
      &[("BootTime", "42000")],
      "Normal boot",
      1,
    );
    assert!(analyze_events(&fast).is_empty());

    let slow_shutdown = mk_full(
      "Microsoft-Windows-Diagnostics-Performance/Operational",
      "Microsoft-Windows-Diagnostics-Performance",
      200,
      2,
      &[("ShutdownTime", "52000")],
      "Slow shutdown",
      1,
    );
    let issues = analyze_events(&slow_shutdown);
    assert!(issues.iter().any(|i| {
      i.id == "evtlog-slow-boot-shutdown"
        && i.fix_package_id.as_deref() == Some("com.generic.slow-boot.optimize")
    }));
  }

  #[test]
  fn classpnp_and_staterepository_alternate_triggers_work() {
    let classpnp = mk_full(
      "Microsoft-Windows-Storage-ClassPnP/Operational",
      "Microsoft-Windows-Storage-ClassPnP",
      509,
      3,
      &[],
      "ClassPnP retry",
      3,
    );
    assert!(analyze_events(&classpnp).iter().any(|i| {
      i.id == "evtlog-storage-storport"
        && i.fix_package_id.as_deref() == Some("com.generic.storage.storport-diagnostics")
    }));

    let state_repo = mk_full(
      "Microsoft-Windows-StateRepository/Operational",
      "Microsoft-Windows-StateRepository",
      100,
      2,
      &[],
      "StateRepository error",
      20,
    );
    assert!(analyze_events(&state_repo).iter().any(|i| {
      i.id == "evtlog-appx-system-package"
        && i.fix_package_id.as_deref() == Some("com.microsoft.appx.system-package-repair")
    }));
  }

  #[test]
  fn optional_channels_include_windows_firewall_channel() {
    assert!(
      OPTIONAL_CHANNELS
        .contains(&"Microsoft-Windows-Windows Firewall With Advanced Security/Firewall")
    );
  }

  #[test]
  fn display_4101_scopes_nvidia_package_strictly_to_nvidia_drivers() {
    let nvidia_tdr = mk_full(
      "System",
      "Display",
      4101,
      3,
      &[("DriverName", "nvlddmkm")],
      "Display driver nvlddmkm stopped responding and has successfully recovered.",
      1,
    );
    let nv_issues = analyze_events(&nvidia_tdr);
    let nv = nv_issues
      .iter()
      .find(|i| i.id == "evtlog-display-tdr")
      .expect("NVIDIA Display 4101 issue expected");
    assert_eq!(
      nv.fix_package_id.as_deref(),
      Some("com.nvidia.driver.container-and-nvapi-repair")
    );

    let amd_tdr = mk_full(
      "System",
      "Display",
      4101,
      3,
      &[("DriverName", "amdkmdag")],
      "Display driver amdkmdag stopped responding and has successfully recovered.",
      1,
    );
    let amd_issues = analyze_events(&amd_tdr);
    let amd = amd_issues
      .iter()
      .find(|i| i.id == "evtlog-display-tdr")
      .expect("AMD Display 4101 issue expected");
    assert_eq!(
      amd.fix_package_id, None,
      "AMD GPU TDR must never map to the NVIDIA repair package"
    );
  }

  #[test]
  fn targeted_high_volume_provider_does_not_emit_duplicate_generic_issue() {
    let mut events = mk_full(
      "Microsoft-Windows-WMI-Activity/Operational",
      "Microsoft-Windows-WMI-Activity",
      5858,
      2,
      &[],
      "ResultCode = 0x80041032",
      80,
    );
    let wmi_only = analyze_events(&events);
    assert!(wmi_only.iter().any(|i| i.id == "evtlog-wmi-activity"));
    assert!(
      !wmi_only
        .iter()
        .any(|i| i.id == "evtlog-microsoft-windows-wmi-activity"),
      "handled WMI-Activity provider must not also trigger generic noisy-provider alert: {wmi_only:?}"
    );

    // Adding an unhandled noisy provider alongside WMI-Activity should still flag the unhandled one.
    events.extend(mk("UnhandledDriver", 999, 205));
    let combined = analyze_events(&events);
    assert!(combined.iter().any(|i| i.id == "evtlog-wmi-activity"));
    assert!(combined.iter().any(|i| i.id == "evtlog-unhandleddriver"));
  }
}
