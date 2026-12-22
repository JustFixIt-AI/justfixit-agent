//! Canonical indicator contract registry bridging native scanner checks and
//! curated signature packs (`fixtures/signature-packs/*.json`).
//!
//! Every canonical indicator string emitted by a live native scanner check
//! lives here as a typed constant so scanner producers and `.jfxsig.gz` rules
//! stay in lockstep. The unit tests in this module also enforce a CI parity
//! gate verifying that every rule pattern in
//! `fixtures/signature-packs/malware-persistence-indicators.json` is genuinely
//! produced by [`crate::scanner::checks::persistence_audit`].

use serde::{Deserialize, Serialize};

/// Remediation vs. AV/EDR escalation boundary for persistence and security
/// findings (`ADR-026`).
///
/// Active malware indicators and tampered OS security controls MUST NEVER be
/// silently auto-cleaned by the local agent; they are tagged
/// `av_edr_required` so the UI and repair loop escalate to Defender repair,
/// Defender Offline Scan, or a dedicated AV/EDR product. Annoyware and PUP
/// persistence anchors without active-malware indicators remain eligible for
/// reversible disable-before-delete quarantine (`reversible_quarantine`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemediationDisposition {
  /// Active malware indicator or security-control tampering — escalate to
  /// AV/EDR or dedicated security repair; never silently auto-clean.
  AvEdrRequired,
  /// Annoyware/PUP persistence anchor eligible for reversible
  /// disable-before-delete quarantine (`launchctl bootout` / task disable +
  /// vault backup) after explicit user consent.
  ReversibleQuarantine,
}

impl RemediationDisposition {
  /// Canonical snake-case string tag emitted in structured findings and
  /// `Issue.evidence` (`"av_edr_required"` or `"reversible_quarantine"`).
  pub fn as_str(self) -> &'static str {
    match self {
      Self::AvEdrRequired => "av_edr_required",
      Self::ReversibleQuarantine => "reversible_quarantine",
    }
  }

  /// Returns `true` when this finding must escalate to AV/EDR rather than
  /// performing direct automated cleanup.
  pub fn requires_av_edr_escalation(self) -> bool {
    matches!(self, Self::AvEdrRequired)
  }

  /// Returns `true` when this finding is eligible for reversible
  /// disable-before-delete quarantine (subject to user consent).
  pub fn allows_reversible_quarantine(self) -> bool {
    matches!(self, Self::ReversibleQuarantine)
  }
}

/// Canonical indicator emitted when the Windows Defender (`WinDefend`) service
/// is disabled or tampered with without enterprise MDM management.
pub const INDICATOR_WINDEFEND_DISABLED: &str = "service:WinDefend:disabled";

/// Canonical indicator emitted when Windows SmartScreen or Windows Firewall is
/// disabled unexpectedly without enterprise MDM policy.
pub const INDICATOR_SMARTSCREEN_OR_FIREWALL_DISABLED: &str =
  "security:smartscreen_or_firewall_disabled";

/// Canonical indicator emitted when a Windows `HKCU\...\Run` persistence entry
/// launches a binary or script from `AppData\Local\Temp` (or `%TEMP%`).
pub const INDICATOR_HKCU_RUN_TEMP: &str =
  r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\AppData\Local\Temp";

/// Canonical indicator emitted when a Windows Scheduled Task launches
/// PowerShell with an obfuscated `-EncodedCommand` payload or hidden download
/// cradle.
pub const INDICATOR_SCHTASK_ENCODED_POWERSHELL: &str = "schtask:powershell:-encodedcommand";

/// Canonical indicator emitted when the OS `hosts` file redirects known
/// security, antivirus, or OS update vendor domains to a loopback or
/// unspecified address (`127.0.0.1`, `0.0.0.0`, `::1`, `::`).
pub const INDICATOR_HOSTS_SECURITY_VENDOR_LOOPBACK: &str =
  "hosts:security_vendor_loopback_redirect";

/// Canonical indicator emitted on macOS when a non-disabled LaunchAgent or
/// LaunchDaemon points to an unsigned/invalid-signature executable or spoofs a
/// `com.apple.*` label outside `/System/Library/`.
pub const INDICATOR_MACOS_UNSIGNED_LAUNCHAGENT: &str = "macos:unsigned_launchagent_detected";

/// Canonical indicator emitted by [`crate::scanner::signature_eval::collect_indicators_from_system_state`]
/// when Windows `SearchIndexer.exe` exceeds the high-CPU process threshold.
pub const INDICATOR_SEARCH_INDEXER_CPU_HIGH: &str = "proc:SearchIndexer.exe:cpu_high";

/// Metadata binding a canonical indicator string to the live scanner module
/// that produces it, the signature pack that consumes it, and its baseline
/// default remediation disposition (individual findings may escalate to
/// [`RemediationDisposition::AvEdrRequired`] when high-risk traits such as
/// spoofed `com.apple.*` labels, tampered seals, or temp-path binaries are
/// observed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProducerIndicator {
  /// Exact canonical indicator string matching `SignatureRule.pattern`.
  pub indicator: &'static str,
  /// Rust scanner module responsible for producing this indicator.
  pub producer_module: &'static str,
  /// Curated signature pack ID that consumes this indicator.
  pub pack_id: &'static str,
  /// Baseline default remediation vs. AV/EDR escalation disposition.
  pub default_disposition: RemediationDisposition,
}

/// Complete list of canonical indicators produced by
/// [`crate::scanner::checks::persistence_audit`].
pub const PERSISTENCE_PRODUCED_INDICATORS: &[&str] = &[
  INDICATOR_WINDEFEND_DISABLED,
  INDICATOR_SMARTSCREEN_OR_FIREWALL_DISABLED,
  INDICATOR_HKCU_RUN_TEMP,
  INDICATOR_SCHTASK_ENCODED_POWERSHELL,
  INDICATOR_HOSTS_SECURITY_VENDOR_LOOPBACK,
  INDICATOR_MACOS_UNSIGNED_LAUNCHAGENT,
];

/// Registry of all canonical signature-pack indicators that currently have a
/// real live scanner producer in `justfixit-agent`.
///
/// Only indicators genuinely emitted by live code belong here; never register
/// aspirational or unimplemented patterns.
pub const KNOWN_PRODUCER_INDICATORS: &[ProducerIndicator] = &[
  ProducerIndicator {
    indicator: INDICATOR_WINDEFEND_DISABLED,
    producer_module: "scanner::checks::persistence_audit",
    pack_id: "malware-persistence-indicators",
    default_disposition: RemediationDisposition::AvEdrRequired,
  },
  ProducerIndicator {
    indicator: INDICATOR_SMARTSCREEN_OR_FIREWALL_DISABLED,
    producer_module: "scanner::checks::persistence_audit",
    pack_id: "malware-persistence-indicators",
    default_disposition: RemediationDisposition::AvEdrRequired,
  },
  ProducerIndicator {
    indicator: INDICATOR_HKCU_RUN_TEMP,
    producer_module: "scanner::checks::persistence_audit",
    pack_id: "malware-persistence-indicators",
    default_disposition: RemediationDisposition::AvEdrRequired,
  },
  ProducerIndicator {
    indicator: INDICATOR_SCHTASK_ENCODED_POWERSHELL,
    producer_module: "scanner::checks::persistence_audit",
    pack_id: "malware-persistence-indicators",
    default_disposition: RemediationDisposition::AvEdrRequired,
  },
  ProducerIndicator {
    indicator: INDICATOR_HOSTS_SECURITY_VENDOR_LOOPBACK,
    producer_module: "scanner::checks::persistence_audit",
    pack_id: "malware-persistence-indicators",
    default_disposition: RemediationDisposition::AvEdrRequired,
  },
  ProducerIndicator {
    indicator: INDICATOR_MACOS_UNSIGNED_LAUNCHAGENT,
    producer_module: "scanner::checks::persistence_audit",
    pack_id: "malware-persistence-indicators",
    default_disposition: RemediationDisposition::ReversibleQuarantine,
  },
  ProducerIndicator {
    indicator: INDICATOR_SEARCH_INDEXER_CPU_HIGH,
    producer_module: "scanner::signature_eval",
    pack_id: "pup-cleaner-junk",
    default_disposition: RemediationDisposition::ReversibleQuarantine,
  },
];

/// Returns `true` if `pattern` matches a canonical indicator produced by a
/// registered live scanner module.
pub fn is_known_producer_indicator(pattern: &str) -> bool {
  producer_for_indicator(pattern).is_some()
}

/// Look up the [`ProducerIndicator`] metadata for a canonical indicator
/// pattern, if one is registered.
pub fn producer_for_indicator(pattern: &str) -> Option<&'static ProducerIndicator> {
  KNOWN_PRODUCER_INDICATORS
    .iter()
    .find(|entry| entry.indicator == pattern)
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::scanner::checks::persistence_audit;
  use std::collections::HashSet;
  use std::path::PathBuf;

  #[derive(Debug, Deserialize)]
  struct FixtureSignaturePack {
    schema_version: u32,
    pack_id: String,
    rules: Vec<FixtureSignatureRule>,
  }

  #[derive(Debug, Deserialize)]
  struct FixtureSignatureRule {
    id: String,
    category: String,
    severity: String,
    description: String,
    pattern: String,
    recommended_package_id: String,
  }

  /// Resolve `<monorepo-root>/fixtures/signature-packs` relative to this crate's
  /// `CARGO_MANIFEST_DIR`. Returns `None` when running inside a standalone
  /// exported OSS repository that does not bundle the monorepo fixture tree.
  fn monorepo_signature_packs_dir() -> Option<PathBuf> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let packs_dir = manifest_dir
      .parent()?
      .parent()?
      .parent()?
      .parent()?
      .join("fixtures")
      .join("signature-packs");
    packs_dir.is_dir().then_some(packs_dir)
  }

  #[test]
  fn known_producer_indicators_are_unique_and_non_empty() {
    let mut seen_persistence = HashSet::new();
    for ind in PERSISTENCE_PRODUCED_INDICATORS {
      assert!(!ind.trim().is_empty(), "empty persistence indicator");
      assert!(
        seen_persistence.insert(*ind),
        "duplicate persistence indicator: {ind}"
      );
      assert!(
        persistence_audit::PRODUCED_INDICATORS.contains(ind),
        "persistence_audit::PRODUCED_INDICATORS missing {ind}"
      );
    }

    let mut seen_registry = HashSet::new();
    for entry in KNOWN_PRODUCER_INDICATORS {
      assert!(!entry.indicator.trim().is_empty());
      assert!(!entry.producer_module.trim().is_empty());
      assert!(!entry.pack_id.trim().is_empty());
      assert!(
        seen_registry.insert(entry.indicator),
        "duplicate registry indicator: {}",
        entry.indicator
      );
      assert!(is_known_producer_indicator(entry.indicator));
    }

    assert!(!is_known_producer_indicator("unregistered:fake_indicator"));
  }

  #[test]
  fn remediation_disposition_serializes_canonical_tags() {
    assert_eq!(
      RemediationDisposition::AvEdrRequired.as_str(),
      "av_edr_required"
    );
    assert!(RemediationDisposition::AvEdrRequired.requires_av_edr_escalation());
    assert!(!RemediationDisposition::AvEdrRequired.allows_reversible_quarantine());

    assert_eq!(
      RemediationDisposition::ReversibleQuarantine.as_str(),
      "reversible_quarantine"
    );
    assert!(!RemediationDisposition::ReversibleQuarantine.requires_av_edr_escalation());
    assert!(RemediationDisposition::ReversibleQuarantine.allows_reversible_quarantine());

    let serialized = serde_json::to_string(&RemediationDisposition::AvEdrRequired).unwrap();
    assert_eq!(serialized, "\"av_edr_required\"");
  }

  #[test]
  fn signature_pack_parity_malware_persistence_indicators() {
    let Some(packs_dir) = monorepo_signature_packs_dir() else {
      // Standalone exported OSS repo without monorepo fixtures/signature-packs;
      // skip gracefully so exported `cargo test` stays green.
      return;
    };

    let pack_path = packs_dir.join("malware-persistence-indicators.json");
    let raw = std::fs::read_to_string(&pack_path)
      .unwrap_or_else(|err| panic!("failed to read {}: {err}", pack_path.display()));
    let pack: FixtureSignaturePack = serde_json::from_str(&raw)
      .unwrap_or_else(|err| panic!("failed to parse {}: {err}", pack_path.display()));

    assert_eq!(pack.schema_version, 1);
    assert_eq!(pack.pack_id, "malware-persistence-indicators");
    assert!(
      !pack.rules.is_empty(),
      "malware-persistence-indicators.json must define at least one rule"
    );

    let mut missing = Vec::new();
    for rule in &pack.rules {
      let in_audit = persistence_audit::PRODUCED_INDICATORS.contains(&rule.pattern.as_str());
      let in_registry = is_known_producer_indicator(&rule.pattern);
      if !in_audit || !in_registry {
        missing.push(format!("{} (pattern={})", rule.id, rule.pattern));
      }
    }

    assert!(
      missing.is_empty(),
      "malware-persistence-indicators.json rules without a live persistence_audit producer: {missing:?}"
    );
    assert_eq!(
      pack.rules.len(),
      persistence_audit::PRODUCED_INDICATORS.len(),
      "expected 1:1 parity between malware-persistence-indicators.json rules and persistence_audit::PRODUCED_INDICATORS"
    );
  }

  #[test]
  fn signature_pack_end_to_end_analyzer_parity_malware_persistence_indicators() {
    let Some(packs_dir) = monorepo_signature_packs_dir() else {
      return;
    };

    let pack_path = packs_dir.join("malware-persistence-indicators.json");
    let raw = std::fs::read_to_string(&pack_path)
      .unwrap_or_else(|err| panic!("failed to read {}: {err}", pack_path.display()));
    let pack: FixtureSignaturePack = serde_json::from_str(&raw)
      .unwrap_or_else(|err| panic!("failed to parse {}: {err}", pack_path.display()));

    let cfg = persistence_audit::PersistenceAuditConfig::default();
    let mut findings = Vec::new();

    // 1. Hosts-file analyzer -> hosts:security_vendor_loopback_redirect
    let host_hits =
      persistence_audit::parse_hosts_security_redirects("127.0.0.1 update.microsoft.com\n");
    if let Some(f) = persistence_audit::analyze_hosts_redirects(&host_hits, &cfg) {
      findings.push(f);
    }

    // 2. Windows Run Temp analyzer -> HKCU\Software\Microsoft\Windows\CurrentVersion\Run\AppData\Local\Temp
    let run_entries = vec![persistence_audit::WindowsRunEntry {
      hive: "HKCU".into(),
      key_path: r"Software\Microsoft\Windows\CurrentVersion\Run".into(),
      value_name: "Dropper".into(),
      command: r"C:\Users\alice\AppData\Local\Temp\drop.exe".into(),
    }];
    if let Some(f) = persistence_audit::analyze_windows_temp_run_entries(&run_entries, &cfg) {
      findings.push(f);
    }

    // 3. Windows Scheduled Task analyzer -> schtask:powershell:-encodedcommand
    let tasks = persistence_audit::parse_schtasks_csv(
      "\"TaskName\",\"Status\",\"Task To Run\"\n\"\\EncTask\",\"Ready\",\"powershell.exe -EncodedCommand SQBFAFgA\"\n",
      cfg.max_schtasks,
    );
    findings.extend(persistence_audit::analyze_scheduled_tasks(&tasks, &cfg));

    // 4. Windows Security Controls analyzer -> service:WinDefend:disabled & security:smartscreen_or_firewall_disabled
    let sec_state = persistence_audit::WindowsSecurityControlsState {
      windefend_start_type: Some(persistence_audit::WIN32_SERVICE_DISABLED),
      windefend_running: Some(false),
      windefend_policy_disabled: false,
      smartscreen_enabled: Some("Off".into()),
      smartscreen_policy_disabled: false,
      firewall_domain_enabled: Some(false),
      firewall_private_enabled: Some(false),
      firewall_public_enabled: Some(false),
      enterprise_mdm_managed: false,
    };
    findings.extend(persistence_audit::analyze_windows_security_controls(
      &sec_state,
    ));

    // 5. macOS LaunchAgent / CodeSign analyzer -> macos:unsigned_launchagent_detected
    let launch_items = vec![persistence_audit::MacOsLaunchItem {
      plist_path: "/Users/alice/Library/LaunchAgents/com.pup.unsigned.plist".into(),
      label: "com.pup.unsigned".into(),
      executable_path: "/Users/alice/Library/Application Support/Pup/agent".into(),
      disabled: false,
      codesign: persistence_audit::parse_codesign_details(
        false,
        "code object is not signed at all",
      ),
    }];
    findings.extend(persistence_audit::analyze_macos_launch_items(
      &launch_items,
      &cfg,
    ));

    let issues: Vec<crate::scanner::Issue> = findings
      .iter()
      .map(|f| f.to_issue(cfg.max_evidence_items))
      .collect();
    let emitted_indicators: HashSet<String> =
      crate::scanner::signature_eval::collect_indicators_from_issues(&issues)
        .into_iter()
        .collect();

    let missing: Vec<String> = pack
      .rules
      .iter()
      .filter(|rule| !emitted_indicators.contains(&rule.pattern))
      .map(|rule| format!("{} ({})", rule.id, rule.pattern))
      .collect();

    assert!(
      missing.is_empty(),
      "end-to-end persistence_audit analyzers failed to emit signature-pack patterns: {missing:?}"
    );
  }

  #[test]
  fn signature_pack_fixtures_have_valid_schema_and_non_empty_patterns() {
    let Some(packs_dir) = monorepo_signature_packs_dir() else {
      return;
    };

    let mut json_files: Vec<PathBuf> = std::fs::read_dir(&packs_dir)
      .unwrap()
      .flatten()
      .map(|e| e.path())
      .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
      .collect();
    json_files.sort();

    assert!(
      !json_files.is_empty(),
      "expected at least one signature-pack JSON fixture in {}",
      packs_dir.display()
    );

    for path in json_files {
      let raw = std::fs::read_to_string(&path).unwrap();
      let pack: FixtureSignaturePack = serde_json::from_str(&raw)
        .unwrap_or_else(|err| panic!("invalid signature pack {}: {err}", path.display()));
      assert_eq!(
        pack.schema_version,
        1,
        "unexpected schema_version in {}",
        path.display()
      );
      assert!(!pack.pack_id.trim().is_empty());
      assert!(!pack.rules.is_empty());

      let mut seen_ids = HashSet::new();
      let mut seen_patterns = HashSet::new();
      for rule in &pack.rules {
        assert!(!rule.id.trim().is_empty());
        assert!(!rule.category.trim().is_empty());
        assert!(!rule.severity.trim().is_empty());
        assert!(!rule.description.trim().is_empty());
        assert!(!rule.pattern.trim().is_empty());
        assert!(!rule.recommended_package_id.trim().is_empty());
        assert!(
          seen_ids.insert(rule.id.as_str()),
          "duplicate rule id {} in {}",
          rule.id,
          path.display()
        );
        assert!(
          seen_patterns.insert(rule.pattern.as_str()),
          "duplicate pattern {} in {}",
          rule.pattern,
          path.display()
        );
      }
    }
  }
}
