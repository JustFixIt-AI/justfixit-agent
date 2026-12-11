//! Fail-closed per-tool `RUN_SYSTEM_TOOL` argv allowlists and critical OS
//! service, process, and Windows registry denylists.
//!
//! Enforces defense-in-depth validation inside `justfixit-jfx` so both static
//! package validation (`validator::validate_package`) and platform translation
//! (`PlatformTranslator::translate`) reject destructive, security-weakening,
//! or persistence-modifying invocations regardless of caller.

use super::{
  TranslateError, validate_adapter_name, validate_system_tool_args, validate_windows_registry_path,
};

/// Maximum number of expanded arguments accepted for `RUN_SYSTEM_TOOL`.
pub const MAX_SYSTEM_TOOL_ARGS: usize = 16;

/// Maximum DNS resolvers accepted by `networksetup -setdnsservers`.
const MAX_NETWORKSETUP_DNS_SERVERS: usize = 4;

/// Minimum forensic retention floor in seconds for `journalctl --vacuum-time=`
/// (7 days). Prevents log-wiping (`--vacuum-time=1s`, `--vacuum-time=1d`) while
/// permitting conservative disk-maintenance retention (`7d`, `30d`, `1w`).
const MIN_JOURNALCTL_VACUUM_SECONDS: u64 = 7 * 24 * 3600;

/// Minimum forensic retention floor in bytes for `journalctl --vacuum-size=`
/// (100 MiB). Prevents log-wiping (`--vacuum-size=0`, `--vacuum-size=1M`) while
/// permitting conservative disk-maintenance caps (`100M`, `500M`, `1G`).
const MIN_JOURNALCTL_VACUUM_BYTES: u64 = 100 * 1024 * 1024;

/// Maximum timeout seconds accepted by `chkntfs /t:<n>` (24 hours).
pub const MAX_CHKNTFS_TIMEOUT_SECONDS: u32 = 86_400;

/// Systemd power-state and runlevel target base names that must NEVER be
/// activated, restarted, or enabled via `systemctl` or typed service ops.
pub const POWER_OR_RUNLEVEL_SYSTEMD_TARGETS: &[&str] = &[
  "poweroff",
  "reboot",
  "halt",
  "kexec",
  "shutdown",
  "rescue",
  "emergency",
  "suspend",
  "hibernate",
  "hybrid-sleep",
  "suspend-then-hibernate",
  "sleep",
  "exit",
  "sigpwr",
  "ctrl-alt-del",
  "final",
  "umount",
];

/// Vetted public NTP servers allowed for `systemsetup -setnetworktimeserver`
/// and `sntp` synchronization.
const ALLOWED_NTP_SERVERS: &[&str] = &[
  "time.apple.com",
  "time.euro.apple.com",
  "time.asia.apple.com",
  "time.windows.com",
  "time.cloudflare.com",
  "time.google.com",
  "pool.ntp.org",
];

/// Critical OS security, authentication, firewall, audit, and core services.
///
/// Must never be disabled (`DISABLE_SERVICE`) or stopped (`STOP_SERVICE`),
/// except `cryptsvc` which may only be stopped transiently when paired with an
/// explicit `START_SERVICE 'cryptsvc'` in both execution and rollback.
pub const CRITICAL_SERVICES: &[&str] = &[
  // Windows Defender, firewall, security, and core SCM/identity services
  "windefend",
  "mpssvc",
  "wscsvc",
  "securityhealthservice",
  "sense",
  "bdefender",
  "samss",
  "lsass",
  "eventlog",
  "rpcss",
  "dcomlaunch",
  "plugplay",
  "lsm",
  "trustedinstaller",
  "cryptsvc",
  // macOS endpoint security & trust daemons
  "com.apple.endpointsecurity",
  "com.apple.securityd",
  "com.apple.trustd",
  // Linux remote access, audit, journal, firewall, and MAC services
  "sshd",
  "systemd-journald",
  "auditd",
  "firewalld",
  "ufw",
  "apparmor",
];

/// Additional protected Linux systemd units blocked from mutating `systemctl`
/// verbs (`stop`, `disable`, `restart`, `reload`).
const EXTRA_PROTECTED_SYSTEMD_UNITS: &[&str] = &[
  "ssh",
  "iptables",
  "ip6tables",
  "nftables",
  "systemd-journald-dev-log",
  "systemd-journald-audit",
  "selinux",
  "fail2ban",
  "clamav-daemon",
  "clamav-freshclam",
  "crowdsec",
  "polkit",
  "dbus",
  "systemd-logind",
  "systemd-udevd",
  "systemd-udevd-control",
  "systemd-udevd-kernel",
  "justfixit-helper",
  "justfixit-agent",
];

/// Systemd unit-type suffixes stripped during unit normalization.
const SYSTEMD_UNIT_TYPE_SUFFIXES: &[&str] = &[
  ".service", ".socket", ".target", ".timer", ".path", ".mount", ".scope", ".slice",
];

/// Critical OS kernel, session, security, and init processes that must never be
/// terminated via `KILL_PROCESS` (case-insensitive, with or without `.exe`).
pub const CRITICAL_PROCESSES: &[&str] = &[
  // Windows kernel, session, and Defender processes
  "csrss",
  "lsass",
  "smss",
  "wininit",
  "winlogon",
  "services",
  "svchost",
  "system",
  "ntoskrnl",
  "msmpeng",
  "nissrv",
  "securityhealthservice",
  // macOS kernel, window server, and security daemons
  "launchd",
  "kernel_task",
  "windowserver",
  "securityd",
  // Linux init, remote access, and audit daemons
  "systemd",
  "init",
  "sshd",
  "auditd",
];

/// Windows registry persistence, security, credential, and boot-configuration
/// subkey patterns blocked for `SET_REGISTRY` and `DELETE_REGISTRY`.
pub const CRITICAL_REGISTRY_PATTERNS: &[&str] = &[
  r"currentversion\run",
  r"currentversion\runonce",
  r"currentversion\runservices",
  r"currentversion\runservicesonce",
  "winlogon",
  "image file execution options",
  "appinit_dlls",
  r"policies\explorer\run",
  r"services\windefend",
  r"services\mpssvc",
  r"services\securityhealthservice",
  r"windows defender\exclusions",
  r"\sam",
  r"\security",
  "bcd00000000",
  r"\lsa",
  "safeboot",
];

/// Minimum path segments (`HIVE\Sub1\Sub2`) required for `DELETE_REGISTRY` so
/// hive roots and top-level system subtrees (`HKLM\SYSTEM`, `HKLM\SOFTWARE`,
/// `HKCU\Software`) can never be deleted wholesale.
pub const MIN_DELETE_REGISTRY_SEGMENTS: usize = 3;

/// Normalize a service/unit name for critical-service denylist checks.
///
/// Trims whitespace, ASCII-lowercases, strips known systemd unit-type suffixes
/// (`.service`, `.socket`, etc.), and strips `@...` template instance suffixes.
pub fn normalize_service_name(name: &str) -> String {
  let lower = name.trim().to_ascii_lowercase();
  let mut base = lower.as_str();
  for suffix in SYSTEMD_UNIT_TYPE_SUFFIXES {
    if let Some(stripped) = base.strip_suffix(suffix) {
      base = stripped;
      break;
    }
  }
  if let Some((prefix, _)) = base.split_once('@') {
    base = prefix;
  }
  base.to_string()
}

/// Returns `true` if `name` matches any entry in [`CRITICAL_SERVICES`]
/// (case-insensitive, after systemd suffix normalization).
pub fn is_critical_service(name: &str) -> bool {
  let normalized = normalize_service_name(name);
  CRITICAL_SERVICES.contains(&normalized.as_str())
}

/// Returns `true` if `name` is `cryptsvc` — the sole critical Windows service
/// that official Windows Update cache reset procedures stop transiently and
/// immediately restart in both execution and rollback.
///
/// `DISABLE_SERVICE` is ALWAYS forbidden on `cryptsvc`.
pub fn is_transient_stop_exempt_service(name: &str) -> bool {
  normalize_service_name(name) == "cryptsvc"
}

/// Returns `true` if `unit` is a `.target` unit or matches a system
/// power-state/runlevel target in [`POWER_OR_RUNLEVEL_SYSTEMD_TARGETS`].
pub fn is_forbidden_systemd_target(unit: &str) -> bool {
  let lower = unit.trim().to_ascii_lowercase();
  if lower.ends_with(".target") {
    return true;
  }
  let normalized = normalize_service_name(&lower);
  POWER_OR_RUNLEVEL_SYSTEMD_TARGETS.contains(&normalized.as_str())
}

/// Returns `true` if `unit` is protected from mutating `systemctl` verbs
/// (`stop`, `disable`, `restart`, `reload`) or `STOP_SERVICE`/`DISABLE_SERVICE`.
pub fn is_protected_systemd_unit(unit: &str) -> bool {
  let normalized = normalize_service_name(unit);
  CRITICAL_SERVICES.contains(&normalized.as_str())
    || EXTRA_PROTECTED_SYSTEMD_UNITS.contains(&normalized.as_str())
}

/// Returns `true` if `name` matches any entry in [`CRITICAL_PROCESSES`]
/// (case-insensitive, with or without a trailing `.exe` suffix).
pub fn is_critical_process(name: &str) -> bool {
  let lower = name.trim().to_ascii_lowercase();
  let stripped = lower.strip_suffix(".exe").unwrap_or(&lower);
  CRITICAL_PROCESSES.contains(&stripped)
}

/// Check whether `haystack` (already lowercase with `\` separators) contains
/// `pattern` aligned on registry key segment boundaries so `\sam` matches
/// `hklm\sam` and `hklm\sam\domains` without false-positiving on `\sample`.
fn contains_registry_segment_pattern(haystack: &str, pattern: &str) -> bool {
  let bytes = haystack.as_bytes();
  let mut search_start = 0usize;
  while let Some(rel_idx) = haystack[search_start..].find(pattern) {
    let idx = search_start + rel_idx;
    let end = idx + pattern.len();
    let left_ok = pattern.starts_with('\\') || idx == 0 || bytes[idx - 1] == b'\\';
    let right_ok = end == bytes.len() || bytes[end] == b'\\';
    if left_ok && right_ok {
      return true;
    }
    search_start = idx + 1;
  }
  false
}

/// Returns `true` if a Windows registry key path (or optional value name)
/// targets a blocked persistence, security, credential, or boot key.
///
/// Collapses consecutive `\`/`/` separators and empty/whitespace segments before
/// matching so bypass attempts like `CurrentVersion\\Run`, `Services\\WinDefend`,
/// `Windows Defender\/Exclusions`, or `HKLM\ \SAM` are always caught.
pub fn is_critical_registry_target(path: &str, value_name: Option<&str>) -> bool {
  let normalized = path
    .split(['\\', '/'])
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(str::to_ascii_lowercase)
    .collect::<Vec<_>>()
    .join("\\");

  if CRITICAL_REGISTRY_PATTERNS
    .iter()
    .any(|pat| contains_registry_segment_pattern(&normalized, pat))
  {
    return true;
  }

  if let Some(val) = value_name {
    let val_lower = val.trim().to_ascii_lowercase();
    if val_lower == "appinit_dlls" {
      return true;
    }
  }

  false
}

/// Validate a Windows registry target for `SET_REGISTRY` (valid hive + non-critical target).
pub fn validate_set_registry_target(path: &str, value_name: &str) -> Result<(), TranslateError> {
  validate_windows_registry_path(path)?;
  if is_critical_registry_target(path, Some(value_name)) {
    return Err(TranslateError::InvalidArgument(format!(
      "SET_REGISTRY on protected persistence/security registry target '{path}\\{value_name}' is forbidden"
    )));
  }
  Ok(())
}

/// Validate a Windows registry target for `DELETE_REGISTRY`:
/// - Must be a valid Windows registry hive path.
/// - Must have at least [`MIN_DELETE_REGISTRY_SEGMENTS`] (`HIVE\Sub1\Sub2`) so
///   hive roots and top-level subtrees (`HKLM\SYSTEM`, `HKLM\SOFTWARE`,
///   `HKCU\Software`) cannot be deleted.
/// - Must not target a critical persistence/security/credential key.
pub fn validate_delete_registry_target(path: &str) -> Result<(), TranslateError> {
  validate_windows_registry_path(path)?;
  if path
    .split(['\\', '/'])
    .filter(|s| !s.trim().is_empty())
    .count()
    < MIN_DELETE_REGISTRY_SEGMENTS
  {
    return Err(TranslateError::InvalidArgument(format!(
      "DELETE_REGISTRY path '{path}' must have at least {MIN_DELETE_REGISTRY_SEGMENTS} segments (HIVE\\Sub1\\Sub2)"
    )));
  }
  if is_critical_registry_target(path, None) {
    return Err(TranslateError::InvalidArgument(format!(
      "DELETE_REGISTRY on protected persistence/security registry key '{path}' is forbidden"
    )));
  }
  Ok(())
}

/// Validate a `diskutil` / `mdutil` target operand: `/`, `[\/dev\/]diskN[sM]*`,
/// or `/Volumes/<safe-name>`.
fn is_allowed_diskutil_target(val: &str) -> bool {
  if val == "/" {
    return true;
  }
  if let Some(rest) = val.strip_prefix("/Volumes/") {
    return !rest.is_empty()
      && rest.len() <= 64
      && !rest.contains("..")
      && rest
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b'_' | b'-'));
  }
  let disk = val.strip_prefix("/dev/").unwrap_or(val);
  let Some(after_disk) = disk.strip_prefix("disk") else {
    return false;
  };
  let mut parts = after_disk.split('s');
  let Some(first_num) = parts.next() else {
    return false;
  };
  if first_num.is_empty() || !first_num.bytes().all(|b| b.is_ascii_digit()) {
    return false;
  }
  parts.all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Validate a Windows drive specifier such as `C:` (case-insensitive).
const fn is_windows_drive_colon(val: &str) -> bool {
  let b = val.as_bytes();
  b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// Validate an optional `cleanmgr` / `diskcleanup` run-mode switch.
fn is_cleanmgr_mode_switch(lower: &str) -> bool {
  if matches!(lower, "/verylowdisk" | "/lowdisk" | "/autoclean") {
    return true;
  }
  lower
    .strip_prefix("/sagerun:")
    .is_some_and(|n| (1..=4).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Validate a `system_profiler` `SP*DataType` report identifier.
fn is_sp_data_type(arg: &str) -> bool {
  arg
    .strip_prefix("SP")
    .and_then(|s| s.strip_suffix("DataType"))
    .is_some_and(|mid| {
      (1..=48).contains(&mid.len()) && mid.bytes().all(|b| b.is_ascii_alphanumeric())
    })
}

/// Validate a systemd unit identifier for `systemctl` arguments.
fn is_safe_unit_identifier(val: &str) -> bool {
  !val.is_empty()
    && val.len() <= 128
    && !val.starts_with('-')
    && !val.contains("..")
    && val
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'+' | b'-'))
}

/// Vetted macOS UI preference `(domain, key)` pairs for `defaults`.
fn is_allowed_macos_ui_defaults_pair(domain: &str, key: &str) -> bool {
  matches!(
    (domain, key),
    (
      "com.apple.universalaccess",
      "reduceTransparency" | "reduceMotion"
    ) | ("NSGlobalDomain", "NSAutomaticWindowAnimationsEnabled")
      | ("com.apple.dock", "expose-animation-duration")
  )
}

/// Parse a `journalctl --vacuum-time=<val>` duration into seconds.
/// Rejects malformed, zero, or multi-unit strings.
fn parse_journalctl_vacuum_time_seconds(val: &str) -> Option<u64> {
  if val.is_empty() || val.len() > 16 {
    return None;
  }
  let digit_end = val.bytes().take_while(u8::is_ascii_digit).count();
  if digit_end == 0 {
    return None;
  }
  let count: u64 = val[..digit_end].parse().ok()?;
  let unit = &val[digit_end..];
  let multiplier: u64 = match unit {
    "" | "s" | "sec" | "second" | "seconds" => 1,
    "m" | "min" | "minute" | "minutes" => 60,
    "h" | "hr" | "hour" | "hours" => 3600,
    "d" | "day" | "days" => 86_400,
    "w" | "week" | "weeks" => 7 * 86_400,
    "month" | "months" => 30 * 86_400,
    "y" | "year" | "years" => 365 * 86_400,
    _ => return None,
  };
  count.checked_mul(multiplier)
}

/// Parse a `journalctl --vacuum-size=<val>` size into bytes.
/// Rejects malformed or zero strings.
fn parse_journalctl_vacuum_size_bytes(val: &str) -> Option<u64> {
  if val.is_empty() || val.len() > 16 {
    return None;
  }
  let digit_end = val.bytes().take_while(u8::is_ascii_digit).count();
  if digit_end == 0 {
    return None;
  }
  let count: u64 = val[..digit_end].parse().ok()?;
  let unit = &val[digit_end..];
  let multiplier: u64 = match unit {
    "" | "b" => 1,
    "k" | "kb" | "kib" => 1024,
    "m" | "mb" | "mib" => 1024 * 1024,
    "g" | "gb" | "gib" => 1024 * 1024 * 1024,
    "t" | "tb" | "tib" => 1024 * 1024 * 1024 * 1024,
    _ => return None,
  };
  count.checked_mul(multiplier)
}

/// Enforce fail-closed per-tool argv allowlists for `RUN_SYSTEM_TOOL`.
///
/// Validates both shell-metacharacter hygiene (via [`validate_system_tool_args`])
/// and strict per-tool subcommand/flag policies matching the TypeScript JFX
/// platform validator and Rust agent executor command whitelist.
///
/// # Parameters
/// - `canonical`: Canonical lowercase tool name returned by
///   [`super::validate_system_tool`] (without `.exe`).
/// - `args`: Expanded argument vector after the tool name.
///
/// # Errors
/// Returns [`TranslateError::InvalidArgument`] when any argument violates the
/// tool's allowlist or safety floor, or [`TranslateError::DisallowedTool`] when
/// `canonical` has no explicit argv policy (fail-closed).
#[allow(clippy::too_many_lines)]
pub fn validate_system_tool_invocation(
  canonical: &str,
  args: &[String],
) -> Result<(), TranslateError> {
  validate_system_tool_args(args)?;
  if args.len() > MAX_SYSTEM_TOOL_ARGS {
    return Err(TranslateError::InvalidArgument(format!(
      "RUN_SYSTEM_TOOL accepts at most {MAX_SYSTEM_TOOL_ARGS} arguments (got {})",
      args.len()
    )));
  }

  let lower_args: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
  let refs: Vec<&str> = lower_args.iter().map(String::as_str).collect();
  let first = refs.first().copied().unwrap_or("");

  let reject = |msg: String| Err(TranslateError::InvalidArgument(msg));

  match canonical {
    "diskutil" => {
      if !matches!(
        first,
        "list" | "info" | "verifyvolume" | "repairvolume" | "verifydisk" | "repairdisk"
      ) {
        return reject(format!(
          "blocked non-allowlisted diskutil subcommand: '{}'",
          args.first().map_or("", String::as_str)
        ));
      }
      let ok_trailing = if first == "list" {
        args.len() == 1
          || (args.len() == 2
            && (matches!(refs[1], "internal" | "external" | "physical" | "virtual")
              || is_allowed_diskutil_target(&args[1])))
      } else {
        args.len() == 2 && is_allowed_diskutil_target(&args[1])
      };
      if !ok_trailing {
        return reject(format!(
          "blocked non-allowlisted diskutil arguments: '{}'",
          args.join(" ")
        ));
      }
      Ok(())
    }

    "spctl" => match first {
      "--status" | "--master-enable" => {
        if args.len() != 1 {
          return reject(format!(
            "blocked extra arguments for spctl '{}'",
            args.first().map_or("", String::as_str)
          ));
        }
        Ok(())
      }
      "--assess" => {
        for (raw, lower) in args.iter().zip(lower_args.iter()).skip(1) {
          if lower.starts_with('-')
            && !matches!(
              lower.as_str(),
              "-v" | "--verbose" | "-t" | "--type" | "--raw"
            )
            && !lower.starts_with("--type=")
          {
            return reject(format!(
              "blocked non-allowlisted spctl --assess flag: '{raw}'"
            ));
          }
        }
        Ok(())
      }
      _ => reject(format!(
        "blocked non-allowlisted spctl flag: '{}'",
        args.first().map_or("", String::as_str)
      )),
    },

    "nvram" => {
      if args.is_empty()
        || !args
          .iter()
          .all(|a| matches!(a.as_str(), "-p" | "-x" | "-xp" | "-px"))
      {
        return reject(format!(
          "blocked non-read-only nvram arguments: '{}'",
          args.join(" ")
        ));
      }
      Ok(())
    }

    "socketfilterfw" => {
      if lower_args.iter().any(|a| a.contains('=')) {
        return reject(format!(
          "blocked getopt '=' syntax in socketfilterfw arguments: '{}'",
          args.join(" ")
        ));
      }
      let allowed = matches!(
        refs.as_slice(),
        ["--getglobalstate" | "--getstealthmode" | "--getallowsigned" | "--listapps"]
          | ["--setglobalstate", "on"]
          | [
            "--setallowsigned" | "--setallowsignedapp" | "--setstealthmode",
            "on" | "off"
          ]
      );
      if !allowed {
        return reject(format!(
          "blocked non-allowlisted socketfilterfw arguments: '{}'",
          args.join(" ")
        ));
      }
      Ok(())
    }

    "fdesetup" => {
      if !matches!(refs.as_slice(), ["status" | "isactive"]) {
        return reject(format!(
          "blocked non-read-only fdesetup arguments: '{}'",
          args.join(" ")
        ));
      }
      Ok(())
    }

    "defaults" => {
      let raw_refs: Vec<&str> = args.iter().map(String::as_str).collect();
      let allowed = match raw_refs.as_slice() {
        ["read" | "delete", domain, key] => is_allowed_macos_ui_defaults_pair(domain, key),
        ["read", "com.apple.finder"]
        | [
          "write",
          "com.apple.universalaccess",
          "reduceTransparency" | "reduceMotion",
          "-bool",
          "true" | "false",
        ]
        | [
          "write",
          "NSGlobalDomain",
          "NSAutomaticWindowAnimationsEnabled",
          "-bool",
          "true" | "false",
        ] => true,
        [
          "write",
          "com.apple.dock",
          "expose-animation-duration",
          "-float",
          val,
        ] => {
          !val.is_empty()
            && val.len() <= 8
            && val.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            && val
              .parse::<f64>()
              .is_ok_and(|n| n.is_finite() && (0.0..=2.0).contains(&n))
        }
        _ => false,
      };
      if !allowed {
        return reject(format!(
          "blocked non-allowlisted defaults arguments: '{}'",
          args.join(" ")
        ));
      }
      Ok(())
    }

    "tmutil" => {
      let allowed = match refs.as_slice() {
        ["status" | "localsnapshot" | "stopbackup" | "listlocalsnapshots"] => true,
        ["listlocalsnapshots", _] => is_allowed_diskutil_target(&args[1]),
        ["startbackup", rest @ ..] => rest
          .iter()
          .all(|flag| matches!(*flag, "--auto" | "--block" | "--rotation")),
        _ => false,
      };
      if !allowed {
        return reject(format!(
          "blocked non-allowlisted tmutil arguments: '{}'",
          args.join(" ")
        ));
      }
      Ok(())
    }

    "mdutil" => {
      if args.is_empty() {
        return reject("mdutil requires an explicit safe flag (-s, -E, -i on|off)".into());
      }
      let mut idx = 0;
      let mut has_flag = false;
      while idx < args.len() {
        let lower = refs[idx];
        if lower == "-i" {
          let next = refs.get(idx + 1).copied();
          if !matches!(next, Some("on" | "off")) {
            return reject("mdutil -i requires an explicit 'on' or 'off' value".into());
          }
          has_flag = true;
          idx += 2;
          continue;
        }
        if lower.starts_with('-') {
          if !matches!(lower, "-s" | "-e" | "-a") {
            return reject(format!(
              "blocked non-allowlisted mdutil flag: '{}'",
              args[idx]
            ));
          }
          has_flag = true;
        } else if !is_allowed_diskutil_target(&args[idx]) {
          return reject(format!(
            "blocked non-allowlisted mdutil volume target: '{}'",
            args[idx]
          ));
        }
        idx += 1;
      }
      if !has_flag {
        return reject("mdutil requires an explicit safe flag (-s, -E, -i on|off)".into());
      }
      Ok(())
    }

    "sntp" => {
      let raw_refs: Vec<&str> = args.iter().map(String::as_str).collect();
      let allowed = match raw_refs.as_slice() {
        [server] => ALLOWED_NTP_SERVERS.contains(&server.to_ascii_lowercase().as_str()),
        ["-s" | "-S" | "-sS" | "-Ss", server] => {
          ALLOWED_NTP_SERVERS.contains(&server.to_ascii_lowercase().as_str())
        }
        _ => false,
      };
      if !allowed {
        return reject(format!(
          "blocked non-allowlisted sntp arguments: '{}'",
          args.join(" ")
        ));
      }
      Ok(())
    }

    "systemsetup" => {
      let allowed = match refs.as_slice() {
        ["-getusingnetworktime" | "-getnetworktimeserver" | "-gettimezone"]
        | ["-setusingnetworktime", "on"] => true,
        ["-setnetworktimeserver", server] => ALLOWED_NTP_SERVERS.contains(server),
        _ => false,
      };
      if !allowed {
        return reject(format!(
          "blocked non-allowlisted systemsetup arguments: '{}'",
          args.join(" ")
        ));
      }
      Ok(())
    }

    "networksetup" => {
      let allowed = match refs.as_slice() {
        ["-listallnetworkservices" | "-listallhardwareports"] => true,
        [
          "-getdnsservers"
          | "-getinfo"
          | "-getnetworkserviceenabled"
          | "-getairportpower"
          | "-getairportnetwork"
          | "-getwebproxy"
          | "-getsecurewebproxy"
          | "-setdhcp"
          | "-setv6automatic",
          _,
        ]
        | ["-setairportpower", _, "on" | "off"]
        | ["-setwebproxystate" | "-setsecurewebproxystate", _, "off"]
        | ["-setnetworkserviceenabled", _, "on"] => validate_adapter_name(&args[1]).is_ok(),
        ["-setdnsservers", _, ..]
          if args.len() >= 3 && args.len() <= 2 + MAX_NETWORKSETUP_DNS_SERVERS =>
        {
          let servers = &args[2..];
          validate_adapter_name(&args[1]).is_ok()
            && ((servers.len() == 1 && servers[0].eq_ignore_ascii_case("empty"))
              || servers
                .iter()
                .all(|srv| srv.parse::<std::net::IpAddr>().is_ok()))
        }
        _ => false,
      };
      if !allowed {
        return reject(format!(
          "blocked non-allowlisted networksetup arguments: '{}'",
          args.join(" ")
        ));
      }
      Ok(())
    }

    "pmset" => {
      let allowed = match refs.as_slice() {
        ["-g", sub] => {
          (1..=24).contains(&sub.len()) && sub.bytes().all(|b| b.is_ascii_alphanumeric())
        }
        ["-g"] | ["-a", "restoredefaults"] | ["-a" | "-b" | "-c", "lowpowermode", "0" | "1"] => {
          true
        }
        _ => false,
      };
      if !allowed {
        return reject(format!(
          "blocked non-allowlisted pmset arguments: '{}'",
          args.join(" ")
        ));
      }
      Ok(())
    }

    "softwareupdate" => {
      let allowed = matches!(
        refs.as_slice(),
        ["-l" | "--list" | "--background-critical"]
          | ["--install-rosetta", "--agree-to-license"]
          | ["-i" | "--install", "-r" | "--recommended"]
      );
      if !allowed {
        return reject(format!(
          "blocked non-allowlisted softwareupdate arguments: '{}'",
          args.join(" ")
        ));
      }
      Ok(())
    }

    "mpcmdrun" => {
      let allowed = matches!(
        refs.as_slice(),
        ["-restoredefaults" | "-signatureupdate"] | ["-scan", "-scantype", "1" | "2"]
      );
      if !allowed {
        return reject(format!(
          "blocked non-allowlisted mpcmdrun arguments: '{}'",
          args.join(" ")
        ));
      }
      Ok(())
    }

    "netsh" => {
      let allowed = match refs.as_slice() {
        ["winsock", "reset"]
        | ["winsock", "show", "catalog"]
        | ["int" | "interface", "ip", "reset"]
        | [
          "int" | "interface",
          "ip",
          "show",
          "config" | "addresses" | "dnsservers" | "interfaces",
        ]
        | ["int" | "interface", "show", "interface"]
        | [
          "wlan",
          "show",
          "interfaces" | "profiles" | "networks" | "drivers",
        ]
        | ["wlan", "disconnect"]
        | [
          "advfirewall",
          "show",
          "allprofiles" | "currentprofile" | "domainprofile" | "privateprofile" | "publicprofile",
        ]
        | [
          "advfirewall",
          "set",
          "allprofiles" | "currentprofile" | "domainprofile" | "privateprofile" | "publicprofile",
          "state",
          "on",
        ] => true,
        ["int" | "interface", "set", "interface", _, "enable"] => {
          validate_adapter_name(&args[3]).is_ok()
        }
        ["int" | "interface", "ip", "set", "dns", _, "dhcp"] => {
          validate_adapter_name(&args[4]).is_ok()
        }
        _ => false,
      };
      if !allowed {
        return reject(format!(
          "blocked non-allowlisted netsh arguments: '{}'",
          args.join(" ")
        ));
      }
      Ok(())
    }

    "chkdsk" => {
      for (raw, lower) in args.iter().zip(refs.iter()) {
        if lower.starts_with('/') || lower.starts_with('-') {
          if !matches!(
            *lower,
            "/f" | "/r" | "/x" | "/scan" | "/spotfix" | "/v" | "/i" | "/c" | "/b" | "/perf"
          ) {
            return reject(format!("blocked non-allowlisted chkdsk flag: '{raw}'"));
          }
        } else if !is_windows_drive_colon(lower) {
          return reject(format!(
            "blocked non-drive chkdsk operand: '{raw}' (expected drive letter like C:)"
          ));
        }
      }
      Ok(())
    }

    "chkntfs" => {
      for (raw, lower) in args.iter().zip(refs.iter()) {
        if lower.starts_with('/') || lower.starts_with('-') {
          let is_valid_timeout = lower.strip_prefix("/t:").is_some_and(|n| {
            !n.is_empty()
              && n.bytes().all(|b| b.is_ascii_digit())
              && n
                .parse::<u32>()
                .is_ok_and(|secs| secs <= MAX_CHKNTFS_TIMEOUT_SECONDS)
          });
          if !matches!(*lower, "/x" | "/d" | "/c" | "/t") && !is_valid_timeout {
            return reject(format!("blocked non-allowlisted chkntfs flag: '{raw}'"));
          }
        } else if !is_windows_drive_colon(lower) {
          return reject(format!(
            "blocked non-drive chkntfs operand: '{raw}' (expected drive letter like C:)"
          ));
        }
      }
      Ok(())
    }

    "systemctl" => {
      if args
        .iter()
        .any(|a| a.contains('/') || a.contains('\\') || a.contains(".."))
      {
        return reject("blocked path argument in systemctl invocation".into());
      }
      match first {
        "--failed" | "daemon-reload" => {
          if args.len() != 1 {
            return reject(format!(
              "blocked non-allowlisted systemctl arguments: '{}'",
              args.join(" ")
            ));
          }
          Ok(())
        }
        "list-units" | "list-unit-files" => {
          if args.len() == 1 || (args.len() == 2 && refs[1] == "--no-pager") {
            Ok(())
          } else {
            reject(format!(
              "blocked non-allowlisted systemctl arguments: '{}'",
              args.join(" ")
            ))
          }
        }
        "reset-failed" => {
          let ok = args.len() == 1
            || (args.len() == 2 && is_safe_unit_identifier(&args[1]))
            || (args.len() == 3 && args[1] == "--" && is_safe_unit_identifier(&args[2]));
          if !ok {
            return reject(format!(
              "blocked non-allowlisted systemctl arguments: '{}'",
              args.join(" ")
            ));
          }
          Ok(())
        }
        "status" | "is-active" | "is-enabled" | "start" | "stop" | "restart" | "reload"
        | "enable" | "disable" => {
          let is_readonly = matches!(first, "status" | "is-active" | "is-enabled");
          let is_mutating = !is_readonly;
          let is_disruptive = matches!(first, "stop" | "disable" | "restart" | "reload");
          let mut seen_double_dash = false;
          let mut units = 0usize;
          for arg in &args[1..] {
            if !seen_double_dash && arg == "--" {
              seen_double_dash = true;
              continue;
            }
            if !seen_double_dash && is_readonly && arg.eq_ignore_ascii_case("--no-pager") {
              continue;
            }
            if !is_safe_unit_identifier(arg) {
              return reject(format!(
                "blocked non-allowlisted systemctl argument: '{arg}'"
              ));
            }
            if is_mutating && is_forbidden_systemd_target(arg) {
              return reject(format!(
                "blocked systemctl '{first}' on forbidden systemd target '{arg}'"
              ));
            }
            if is_disruptive && is_protected_systemd_unit(arg) {
              return reject(format!(
                "blocked systemctl '{first}' on protected security/core unit '{arg}'"
              ));
            }
            units += 1;
          }
          if units == 0 {
            return reject(format!("blocked systemctl '{first}' without target unit"));
          }
          Ok(())
        }
        _ => reject(format!(
          "blocked non-allowlisted systemctl verb: '{}'",
          args.first().map_or("", String::as_str)
        )),
      }
    }

    "dism" => {
      let allowed = matches!(
        refs.as_slice(),
        [
          "/online",
          "/cleanup-image",
          "/restorehealth"
            | "/scanhealth"
            | "/checkhealth"
            | "/startcomponentcleanup"
            | "/analyzecomponentstore"
        ]
      );
      if !allowed {
        return reject(format!(
          "blocked non-allowlisted dism arguments: '{}'",
          args.join(" ")
        ));
      }
      Ok(())
    }

    "sfc" => {
      if !matches!(refs.as_slice(), ["/scannow" | "/verifyonly"]) {
        return reject(format!(
          "blocked non-allowlisted sfc arguments: '{}'",
          args.join(" ")
        ));
      }
      Ok(())
    }

    "ipconfig" => {
      if !matches!(
        refs.as_slice(),
        ["/flushdns" | "/release" | "/renew" | "/registerdns" | "/all" | "/displaydns"]
      ) {
        return reject(format!(
          "blocked non-allowlisted ipconfig arguments: '{}'",
          args.join(" ")
        ));
      }
      Ok(())
    }

    "diskcleanup" | "cleanmgr" => {
      let allowed = match refs.as_slice() {
        ["/d", drive] => is_windows_drive_colon(drive),
        ["/d", drive, mode] => is_windows_drive_colon(drive) && is_cleanmgr_mode_switch(mode),
        _ => false,
      };
      if !allowed {
        return reject(format!(
          "blocked non-allowlisted {canonical} arguments: '{}'",
          args.join(" ")
        ));
      }
      Ok(())
    }

    "wsreset" => {
      if !args.is_empty() {
        return reject(format!(
          "wsreset does not accept arguments: '{}'",
          args.join(" ")
        ));
      }
      Ok(())
    }

    "officeclicktorun" => {
      if args.is_empty() {
        return reject(
          "OfficeClickToRun.exe requires explicit repair arguments (scenario=Repair)".into(),
        );
      }
      let mut has_repair_scenario = false;
      let mut seen_keys = std::collections::HashSet::new();
      for arg in args {
        let Some((raw_key, raw_val)) = arg.split_once('=') else {
          return reject(format!(
            "OfficeClickToRun.exe argument '{arg}' must be a key=value pair"
          ));
        };
        let key = raw_key.to_ascii_lowercase();
        let val = raw_val.to_ascii_lowercase();
        if !seen_keys.insert(key.clone()) {
          return reject(format!(
            "OfficeClickToRun.exe duplicate argument key '{raw_key}'"
          ));
        }
        match key.as_str() {
          "scenario" => {
            if val != "repair" {
              return reject(format!(
                "OfficeClickToRun.exe scenario '{raw_val}' is forbidden (only Repair is allowed)"
              ));
            }
            has_repair_scenario = true;
          }
          "platform" => {
            if !matches!(val.as_str(), "x64" | "x86") {
              return reject(format!(
                "OfficeClickToRun.exe platform '{raw_val}' is not allowed"
              ));
            }
          }
          "culture" => {
            let valid_culture = !val.is_empty()
              && val.len() <= 12
              && val.split('-').enumerate().all(|(idx, seg)| {
                idx < 3
                  && (2..=4).contains(&seg.len())
                  && seg.bytes().all(|b| b.is_ascii_alphabetic())
              });
            if !valid_culture {
              return reject(format!(
                "OfficeClickToRun.exe culture '{raw_val}' is not a valid locale tag"
              ));
            }
          }
          "forceappshutdown" | "displaylevel" => {
            if !matches!(val.as_str(), "true" | "false") {
              return reject(format!(
                "OfficeClickToRun.exe boolean flag '{arg}' must be True or False"
              ));
            }
          }
          "repairtype" => {
            if !matches!(val.as_str(), "quickrepair" | "fullrepair") {
              return reject(format!(
                "OfficeClickToRun.exe repairtype '{raw_val}' is not allowed"
              ));
            }
          }
          _ => {
            return reject(format!(
              "OfficeClickToRun.exe parameter '{raw_key}' is not on the repair allowlist"
            ));
          }
        }
      }
      if !has_repair_scenario {
        return reject("OfficeClickToRun.exe must specify scenario=Repair".into());
      }
      Ok(())
    }

    "journalctl" => {
      if args.is_empty() {
        return reject("journalctl requires explicit safe inspection flags".into());
      }
      let mut idx = 0;
      while idx < args.len() {
        let arg = &args[idx];
        let lower = refs[idx];
        if let Some(val) = lower.strip_prefix("--vacuum-time=") {
          match parse_journalctl_vacuum_time_seconds(val) {
            Some(secs) if secs >= MIN_JOURNALCTL_VACUUM_SECONDS => {
              idx += 1;
              continue;
            }
            _ => {
              return reject(format!(
                "blocked log-wiping journalctl flag '{arg}' (minimum retention is 7d)"
              ));
            }
          }
        }
        if let Some(val) = lower.strip_prefix("--vacuum-size=") {
          match parse_journalctl_vacuum_size_bytes(val) {
            Some(bytes) if bytes >= MIN_JOURNALCTL_VACUUM_BYTES => {
              idx += 1;
              continue;
            }
            _ => {
              return reject(format!(
                "blocked log-wiping journalctl flag '{arg}' (minimum retention is 100M)"
              ));
            }
          }
        }
        if matches!(
          lower,
          "--no-pager"
            | "--disk-usage"
            | "-b"
            | "--boot"
            | "-e"
            | "-r"
            | "--reverse"
            | "-q"
            | "--quiet"
            | "--utc"
        ) {
          idx += 1;
          continue;
        }
        if matches!(
          lower,
          "-u"
            | "--unit"
            | "-n"
            | "--lines"
            | "-p"
            | "--priority"
            | "--since"
            | "--until"
            | "-o"
            | "--output"
        ) {
          let Some(val) = args.get(idx + 1) else {
            return reject(format!("journalctl flag '{arg}' requires a value"));
          };
          if val.is_empty() || val.starts_with('-') {
            return reject(format!(
              "journalctl flag '{arg}' received invalid value '{val}'"
            ));
          }
          idx += 2;
          continue;
        }
        if lower.starts_with("--unit=")
          || lower.starts_with("--lines=")
          || lower.starts_with("--priority=")
          || lower.starts_with("--since=")
          || lower.starts_with("--until=")
          || lower.starts_with("--output=")
        {
          if arg.split_once('=').is_none_or(|(_, v)| v.is_empty()) {
            return reject(format!(
              "journalctl flag '{arg}' requires a non-empty value"
            ));
          }
          idx += 1;
          continue;
        }
        return reject(format!(
          "blocked non-allowlisted journalctl argument: '{arg}'"
        ));
      }
      Ok(())
    }

    "dscacheutil" => {
      if !matches!(refs.as_slice(), ["-flushcache" | "-statistics"]) {
        return reject(format!(
          "blocked non-allowlisted dscacheutil arguments: '{}'",
          args.join(" ")
        ));
      }
      Ok(())
    }

    "purge" => {
      if !args.is_empty() {
        return reject(format!(
          "purge does not accept arguments: '{}'",
          args.join(" ")
        ));
      }
      Ok(())
    }

    "system_profiler" => {
      let mut idx = 0;
      let mut data_types = 0usize;
      while idx < args.len() {
        let arg = &args[idx];
        let lower = refs[idx];
        if is_sp_data_type(arg) {
          data_types += 1;
          idx += 1;
          continue;
        }
        if matches!(lower, "-json" | "-xml") {
          idx += 1;
          continue;
        }
        if lower == "-detaillevel"
          && matches!(refs.get(idx + 1).copied(), Some("mini" | "basic" | "full"))
        {
          idx += 2;
          continue;
        }
        return reject(format!(
          "blocked non-allowlisted system_profiler argument: '{arg}'"
        ));
      }
      if data_types == 0 && !args.is_empty() {
        return reject("system_profiler flags require at least one SP*DataType".into());
      }
      Ok(())
    }

    "sw_vers" => {
      let allowed = args.is_empty()
        || matches!(
          refs.as_slice(),
          ["-productname" | "-productversion" | "-productversionextra" | "-buildversion"]
        );
      if !allowed {
        return reject(format!(
          "blocked non-allowlisted sw_vers arguments: '{}'",
          args.join(" ")
        ));
      }
      Ok(())
    }

    "uname" => {
      let allowed = args.is_empty()
        || matches!(
          refs.as_slice(),
          ["-a" | "-s" | "-r" | "-v" | "-m" | "-n" | "-o" | "-p"]
        );
      if !allowed {
        return reject(format!(
          "blocked non-allowlisted uname arguments: '{}'",
          args.join(" ")
        ));
      }
      Ok(())
    }

    "lsblk" => {
      if !refs.iter().all(|a| {
        matches!(
          *a,
          "-f" | "-l" | "-a" | "-b" | "-d" | "-p" | "-j" | "--json"
        )
      }) {
        return reject(format!(
          "blocked non-allowlisted lsblk arguments: '{}'",
          args.join(" ")
        ));
      }
      Ok(())
    }

    other => Err(TranslateError::DisallowedTool(format!(
      "no argv policy for system tool '{other}'"
    ))),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn sv(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
  }

  #[test]
  fn rejects_destructive_diskutil_and_allows_safe_subcommands() {
    for bad in [
      &["eraseDisk", "APFS", "Unt", "disk0"][..],
      &["eraseVolume", "APFS", "Unt", "disk1s1"][..],
      &["eraseOptical", "disk2"][..],
      &["zeroDisk", "disk1"][..],
      &["randomDisk", "disk1"][..],
      &["secureErase", "0", "disk1"][..],
      &["partitionDisk", "disk1"][..],
      &["reformat", "disk1s1"][..],
      &["apfs", "deleteContainer", "disk1"][..],
      &["apfs", "deleteVolume", "disk1s1"][..],
      &["cs", "delete", "UUID"][..],
      &["unmountDisk", "force", "disk1"][..],
    ] {
      assert!(
        validate_system_tool_invocation("diskutil", &sv(bad)).is_err(),
        "expected diskutil {bad:?} to be rejected"
      );
    }

    for ok in [
      &["list"][..],
      &["list", "internal"][..],
      &["info", "/"][..],
      &["verifyVolume", "/"][..],
      &["repairVolume", "/"][..],
      &["verifyDisk", "disk0"][..],
    ] {
      assert!(
        validate_system_tool_invocation("diskutil", &sv(ok)).is_ok(),
        "expected diskutil {ok:?} to pass"
      );
    }
  }

  #[test]
  fn rejects_spctl_and_nvram_security_weakening_flags() {
    for bad in [
      &["--master-disable"][..],
      &["--global-disable"][..],
      &["--disable"][..],
      &["--add", "/tmp/evil.app"][..],
    ] {
      assert!(validate_system_tool_invocation("spctl", &sv(bad)).is_err());
    }
    assert!(validate_system_tool_invocation("spctl", &sv(&["--status"])).is_ok());
    assert!(validate_system_tool_invocation("spctl", &sv(&["--master-enable"])).is_ok());

    for bad in [&["-c"][..], &["-d", "boot-args"][..], &["boot-args=1"][..]] {
      assert!(validate_system_tool_invocation("nvram", &sv(bad)).is_err());
    }
    assert!(validate_system_tool_invocation("nvram", &sv(&["-xp"])).is_ok());
  }

  #[test]
  fn rejects_netsh_firewall_disable_and_allows_safe_ops() {
    for bad in [
      &["advfirewall", "set", "allprofiles", "state", "off"][..],
      &["advfirewall", "set", "publicprofile", "state", "off"][..],
      &["firewall", "set", "opmode", "mode=disable"][..],
      &["firewall", "set", "opmode", "disable"][..],
      &["advfirewall", "reset"][..],
    ] {
      assert!(validate_system_tool_invocation("netsh", &sv(bad)).is_err());
    }
    assert!(
      validate_system_tool_invocation(
        "netsh",
        &sv(&["advfirewall", "set", "allprofiles", "state", "on"])
      )
      .is_ok()
    );
    assert!(validate_system_tool_invocation("netsh", &sv(&["winsock", "reset"])).is_ok());
  }

  #[test]
  fn rejects_dangerous_systemctl_tmutil_dism_and_journalctl_invocations() {
    for bad in [
      &["mask", "sshd"][..],
      &["disable", "sshd"][..],
      &["disable", "firewalld.service"][..],
      &["stop", "auditd"][..],
      &["poweroff"][..],
      &["halt"][..],
      &["reboot"][..],
      &["isolate", "rescue.target"][..],
      &["kexec"][..],
      &["edit", "nginx"][..],
    ] {
      assert!(
        validate_system_tool_invocation("systemctl", &sv(bad)).is_err(),
        "expected systemctl {bad:?} to be rejected"
      );
    }
    assert!(validate_system_tool_invocation("systemctl", &sv(&["--failed"])).is_ok());
    assert!(
      validate_system_tool_invocation("systemctl", &sv(&["restart", "NetworkManager"])).is_ok()
    );

    for bad in [
      &["deletelocalsnapshots", "2026-01-01"][..],
      &["delete", "/Volumes/Backup"][..],
      &["disable"][..],
      &["thinlocalsnapshots", "/", "1000000000"][..],
    ] {
      assert!(validate_system_tool_invocation("tmutil", &sv(bad)).is_err());
    }
    assert!(validate_system_tool_invocation("tmutil", &sv(&["status"])).is_ok());

    for bad in [
      &[
        "/Online",
        "/Disable-Feature",
        "/FeatureName:Windows-Defender",
      ][..],
      &["-Disable-Feature", "Foo"][..],
      &["/Online", "/Remove-Package", "/PackageName:Foo"][..],
      &["/Online", "/Remove-Capability", "/Name:Foo"][..],
      &["/Apply-Image", "/ImageFile:evil.wim"][..],
    ] {
      assert!(validate_system_tool_invocation("dism", &sv(bad)).is_err());
    }
    assert!(
      validate_system_tool_invocation(
        "dism",
        &sv(&["/Online", "/Cleanup-Image", "/RestoreHealth"])
      )
      .is_ok()
    );

    for bad in [
      &["--vacuum-size=1M"][..],
      &["--vacuum-size=0"][..],
      &["--vacuum-size", "1M"][..],
      &["--vacuum-time=1s"][..],
      &["--vacuum-time=1d"][..],
      &["--vacuum-time", "1s"][..],
      &["--vacuum-files=1"][..],
      &["--rotate"][..],
      &["--flush"][..],
      &["--relinquish-var"][..],
    ] {
      assert!(
        validate_system_tool_invocation("journalctl", &sv(bad)).is_err(),
        "expected journalctl {bad:?} to be rejected"
      );
    }
    assert!(validate_system_tool_invocation("journalctl", &sv(&["--vacuum-time=7d"])).is_ok());
    assert!(validate_system_tool_invocation("journalctl", &sv(&["--vacuum-size=500M"])).is_ok());
    assert!(
      validate_system_tool_invocation("journalctl", &sv(&["-u", "nginx", "-n", "50"])).is_ok()
    );
  }

  #[test]
  fn critical_service_process_and_registry_denylists_work() {
    assert!(is_critical_service("WinDefend"));
    assert!(is_critical_service("sshd.service"));
    assert!(is_critical_service("sshd@1.service"));
    assert!(is_critical_service("com.apple.endpointsecurity"));
    assert!(is_critical_service("cryptsvc"));
    assert!(!is_critical_service("Spooler"));

    assert!(is_critical_process("lsass.exe"));
    assert!(is_critical_process("LSASS"));
    assert!(is_critical_process("MsMpEng.exe"));
    assert!(is_critical_process("WindowServer"));
    assert!(is_critical_process("systemd"));
    assert!(!is_critical_process("notepad.exe"));

    assert!(
      validate_set_registry_target(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "Evil"
      )
      .is_err()
    );
    assert!(
      validate_set_registry_target(
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
        "AppInit_DLLs"
      )
      .is_err()
    );
    assert!(
      validate_set_registry_target(r"HKLM\SYSTEM\CurrentControlSet\Services\WinDefend", "Start")
        .is_err()
    );
    assert!(
      validate_set_registry_target(
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        "ProxyEnable"
      )
      .is_ok()
    );

    assert!(validate_delete_registry_target(r"HKLM\SYSTEM").is_err());
    assert!(validate_delete_registry_target(r"HKLM\SOFTWARE").is_err());
    assert!(validate_delete_registry_target(r"HKCU\Software").is_err());
    assert!(
      validate_delete_registry_target(r"HKCU\Software\Policies\Google\Chrome\HomepageLocation")
        .is_ok()
    );
  }

  #[test]
  fn rejects_systemctl_power_targets_tmutil_extra_args_chkntfs_overflow_and_double_sep_registry() {
    for bad in [
      &["start", "poweroff.target"][..],
      &["start", "reboot.target"][..],
      &["start", "rescue.target"][..],
      &["enable", "emergency.target"][..],
      &["restart", "shutdown.target"][..],
      &["start", "poweroff"][..],
      &["enable", "kexec"][..],
      &["start", "multi-user.target"][..],
    ] {
      assert!(
        validate_system_tool_invocation("systemctl", &sv(bad)).is_err(),
        "expected systemctl {bad:?} to be rejected"
      );
    }

    for bad in [
      &["status", "--extra"][..],
      &["localsnapshot", "/"][..],
      &["stopbackup", "extra"][..],
      &["listlocalsnapshots", "/etc"][..],
      &["listlocalsnapshots", "/", "extra"][..],
      &["startbackup", "--destination", "/tmp/evil"][..],
    ] {
      assert!(
        validate_system_tool_invocation("tmutil", &sv(bad)).is_err(),
        "expected tmutil {bad:?} to be rejected"
      );
    }
    for ok in [
      &["status"][..],
      &["localsnapshot"][..],
      &["stopbackup"][..],
      &["listlocalsnapshots"][..],
      &["listlocalsnapshots", "/"][..],
      &["startbackup"][..],
      &["startbackup", "--auto", "--block"][..],
    ] {
      assert!(
        validate_system_tool_invocation("tmutil", &sv(ok)).is_ok(),
        "expected tmutil {ok:?} to pass"
      );
    }

    assert!(validate_system_tool_invocation("chkntfs", &sv(&["/t:0"])).is_ok());
    assert!(validate_system_tool_invocation("chkntfs", &sv(&["/t:86400"])).is_ok());
    assert!(validate_system_tool_invocation("chkntfs", &sv(&["/t:86401"])).is_err());
    assert!(validate_system_tool_invocation("chkntfs", &sv(&["/t:999999999"])).is_err());

    for bad_path in [
      r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\\Run",
      r"HKLM\SYSTEM\CurrentControlSet\Services\\WinDefend",
      r"HKLM\SOFTWARE\Microsoft\Windows Defender\/Exclusions",
      r"HKLM\ \SYSTEM",
      r"HKLM\SOFTWARE\Test\",
      r"HKLM\SOFTWARE//Test",
    ] {
      assert!(
        validate_set_registry_target(bad_path, "Val").is_err(),
        "expected SET_REGISTRY '{bad_path}' to be rejected"
      );
      assert!(
        validate_delete_registry_target(bad_path).is_err(),
        "expected DELETE_REGISTRY '{bad_path}' to be rejected"
      );
    }
    assert!(is_critical_registry_target(
      r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\\Run",
      None
    ));
    assert!(is_critical_registry_target(
      r"HKLM\SYSTEM\CurrentControlSet\Services\\WinDefend",
      None
    ));
    assert!(is_critical_registry_target(
      r"HKLM\SOFTWARE\Microsoft\Windows Defender\/Exclusions",
      None
    ));
  }

  #[test]
  fn every_whitelisted_system_tool_has_an_explicit_policy() {
    for tool in crate::operations::WHITELISTED_SYSTEM_TOOLS {
      let res = validate_system_tool_invocation(tool, &[]);
      assert!(
        !matches!(res, Err(TranslateError::DisallowedTool(_))),
        "whitelisted tool '{tool}' is missing an argv policy arm"
      );
    }
  }
}
