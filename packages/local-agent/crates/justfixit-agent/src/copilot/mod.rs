//! Windows Copilot integration for justfixit-agent.
//!
//! Provides MCP server registration as a Windows Copilot extension,
//! App Actions definitions for the top 20 repairs, and configuration
//! for Phi Silica on-device triage and Foundry Local model routing.
//!
//! ## Status
//!
//! This module is a design stub — Windows Copilot APIs are in preview.
//! All types compile and are tested, but runtime behavior is gated
//! behind the `copilot` feature flag or `#[cfg(target_os = "windows")]`.
//!
//! ## Architecture
//!
//! - `CopilotConfig` — configuration for the Copilot integration
//! - `CopilotServer` — MCP server registration with Windows Copilot
//! - `AppAction` — a single repair action exposed to Copilot
//! - `APP_ACTIONS` — the top 20 repairs available via Copilot
//!
//! ## Future work
//!
//! - MSIX packaging manifest generation
//! - Phi Silica inference client (Copilot+ PCs only)
//! - Foundry Local HTTP client for local model routing
//! - ms-settings URI integration (Settings connector)

pub mod dsc;

use serde::{Deserialize, Serialize};

/// Configuration for Windows Copilot integration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CopilotConfig {
  /// Whether Copilot integration is enabled.
  pub enabled: bool,
  /// Path to the app actions manifest file.
  pub app_actions_path: Option<String>,
  /// Port for the MCP server (default: 9300).
  pub mcp_port: u16,
  /// Whether to register with Windows Copilot on startup.
  pub auto_register: bool,
  /// Phi Silica model path (Copilot+ PCs only).
  pub phi_silica_path: Option<String>,
  /// Foundry Local HTTP endpoint for local model routing.
  pub foundry_local_url: Option<String>,
}

impl Default for CopilotConfig {
  fn default() -> Self {
    Self {
      enabled: false,
      mcp_port: 9300,
      app_actions_path: None,
      auto_register: false,
      phi_silica_path: None,
      foundry_local_url: None,
    }
  }
}

/// A single repair action exposed to Windows Copilot.
///
/// App Actions are the primary interface between Copilot and justfixit.
/// When a user describes a computer problem to Copilot, it matches against
/// these action definitions and invokes the corresponding JFX fix package.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppAction {
  /// Unique identifier for this action (e.g., "diagnose_system").
  pub id: &'static str,
  /// Human-readable name shown in Copilot UI.
  pub name: &'static str,
  /// Natural language description Copilot uses for intent matching.
  pub description: &'static str,
  /// JFX package ID to execute when this action is invoked.
  pub jfx_package_id: Option<&'static str>,
  /// Category for grouping in Copilot UI.
  pub category: AppActionCategory,
  /// Whether this action requires user consent before execution.
  pub requires_consent: bool,
  /// Estimated time in minutes.
  pub estimated_minutes: u32,
  /// Risk level for safety pipeline routing.
  pub risk_level: RiskLevel,
  /// ms-settings URI to open (if this action is a settings shortcut).
  pub settings_uri: Option<&'static str>,
}

/// Category for grouping app actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AppActionCategory {
  /// Network diagnostics and fixes (DNS, Wi-Fi, connectivity).
  Network,
  /// System performance and maintenance.
  System,
  /// Printer and peripheral fixes.
  Peripheral,
  /// Security and privacy repairs.
  Security,
  /// Application-specific fixes.
  Application,
  /// Storage and disk management.
  Storage,
  /// Display and audio fixes.
  Display,
}

impl std::fmt::Display for AppActionCategory {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Network => write!(f, "network"),
      Self::System => write!(f, "system"),
      Self::Peripheral => write!(f, "peripheral"),
      Self::Security => write!(f, "security"),
      Self::Application => write!(f, "application"),
      Self::Storage => write!(f, "storage"),
      Self::Display => write!(f, "display"),
    }
  }
}

/// Risk level for safety pipeline routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RiskLevel {
  Low,
  Medium,
  High,
}

impl std::fmt::Display for RiskLevel {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Low => write!(f, "low"),
      Self::Medium => write!(f, "medium"),
      Self::High => write!(f, "high"),
    }
  }
}

/// The top 20 repair actions exposed to Windows Copilot.
///
/// These are the most common computer problems that justfixit can resolve.
/// Each maps to either a specific JFX package or triggers the diagnostic
/// engine to find the best fix.
pub const APP_ACTIONS: [AppAction; 20] = [
  AppAction {
    id: "diagnose_system",
    name: "Diagnose System",
    description: "Run a full system health check to identify problems with your computer",
    jfx_package_id: None,
    category: AppActionCategory::System,
    requires_consent: false,
    estimated_minutes: 3,
    risk_level: RiskLevel::Low,
    settings_uri: None,
  },
  AppAction {
    id: "fix_dns",
    name: "Fix DNS",
    description: "Fix DNS resolution problems when websites won't load but internet is connected",
    jfx_package_id: Some("com.generic.dns-cache.flush"),
    category: AppActionCategory::Network,
    requires_consent: true,
    estimated_minutes: 2,
    risk_level: RiskLevel::Low,
    settings_uri: None,
  },
  AppAction {
    id: "fix_wifi",
    name: "Fix Wi-Fi",
    description: "Fix Wi-Fi connectivity issues including dropped connections and slow speeds",
    jfx_package_id: Some("com.generic.wifi-connectivity.fix"),
    category: AppActionCategory::Network,
    requires_consent: true,
    estimated_minutes: 3,
    risk_level: RiskLevel::Low,
    settings_uri: Some("ms-settings:network-wifi"),
  },
  AppAction {
    id: "fix_printer",
    name: "Fix Printer",
    description: "Fix printer issues including spooler crashes, stuck jobs, and offline printers",
    jfx_package_id: Some("com.generic.printer-spooler.fix"),
    category: AppActionCategory::Peripheral,
    requires_consent: true,
    estimated_minutes: 3,
    risk_level: RiskLevel::Low,
    settings_uri: Some("ms-settings:printers"),
  },
  AppAction {
    id: "fix_windows_update",
    name: "Fix Windows Update",
    description: "Fix stuck or failing Windows updates by resetting update components",
    jfx_package_id: Some("com.microsoft.windows-update.reset"),
    category: AppActionCategory::System,
    requires_consent: true,
    estimated_minutes: 10,
    risk_level: RiskLevel::Medium,
    settings_uri: Some("ms-settings:windowsupdate"),
  },
  AppAction {
    id: "fix_slow_boot",
    name: "Fix Slow Boot",
    description: "Speed up computer startup by disabling unnecessary startup programs",
    jfx_package_id: Some("com.generic.slow-boot.optimize"),
    category: AppActionCategory::System,
    requires_consent: true,
    estimated_minutes: 5,
    risk_level: RiskLevel::Low,
    settings_uri: Some("ms-settings:startupapps"),
  },
  AppAction {
    id: "fix_disk_space",
    name: "Free Disk Space",
    description: "Clean up temporary files and caches to free disk space",
    jfx_package_id: Some("com.generic.temp-files.cleanup"),
    category: AppActionCategory::Storage,
    requires_consent: true,
    estimated_minutes: 5,
    risk_level: RiskLevel::Low,
    settings_uri: Some("ms-settings:storagesense"),
  },
  AppAction {
    id: "fix_defender",
    name: "Fix Windows Defender",
    description: "Repair Windows Defender when it won't start or update",
    jfx_package_id: Some("com.microsoft.defender.repair"),
    category: AppActionCategory::Security,
    requires_consent: true,
    estimated_minutes: 5,
    risk_level: RiskLevel::Medium,
    settings_uri: Some("ms-settings:windowsdefender"),
  },
  AppAction {
    id: "fix_store",
    name: "Fix Microsoft Store",
    description: "Reset Microsoft Store when apps won't install or update",
    jfx_package_id: Some("com.microsoft.store.reset"),
    category: AppActionCategory::Application,
    requires_consent: true,
    estimated_minutes: 3,
    risk_level: RiskLevel::Low,
    settings_uri: None,
  },
  AppAction {
    id: "fix_office",
    name: "Fix Microsoft Office",
    description: "Repair Microsoft Office installation when apps crash or won't open",
    jfx_package_id: Some("com.microsoft.office.repair-install"),
    category: AppActionCategory::Application,
    requires_consent: true,
    estimated_minutes: 15,
    risk_level: RiskLevel::Medium,
    settings_uri: None,
  },
  AppAction {
    id: "fix_browser",
    name: "Fix Browser",
    description: "Clear browser cache and fix common browser issues",
    jfx_package_id: Some("com.generic.browser-cache.clear"),
    category: AppActionCategory::Application,
    requires_consent: true,
    estimated_minutes: 2,
    risk_level: RiskLevel::Low,
    settings_uri: None,
  },
  AppAction {
    id: "run_malware_scan",
    name: "Run Malware Scan",
    description: "Scan computer for malware, adware, and potentially unwanted programs",
    jfx_package_id: Some("com.generic.malware-scan.basic"),
    category: AppActionCategory::Security,
    requires_consent: true,
    estimated_minutes: 15,
    risk_level: RiskLevel::Low,
    settings_uri: None,
  },
  AppAction {
    id: "fix_disk_health",
    name: "Check Disk Health",
    description: "Check and repair disk errors that can cause crashes and data loss",
    jfx_package_id: Some("com.generic.disk-health.check-repair"),
    category: AppActionCategory::Storage,
    requires_consent: true,
    estimated_minutes: 10,
    risk_level: RiskLevel::Medium,
    settings_uri: None,
  },
  AppAction {
    id: "fix_network_reset",
    name: "Reset Network",
    description: "Reset all network adapters and TCP/IP stack to fix persistent connectivity issues",
    jfx_package_id: None,
    category: AppActionCategory::Network,
    requires_consent: true,
    estimated_minutes: 5,
    risk_level: RiskLevel::Medium,
    settings_uri: Some("ms-settings:network-status"),
  },
  AppAction {
    id: "fix_bluetooth",
    name: "Fix Bluetooth",
    description: "Fix Bluetooth pairing and connectivity issues with devices",
    jfx_package_id: None,
    category: AppActionCategory::Peripheral,
    requires_consent: true,
    estimated_minutes: 3,
    risk_level: RiskLevel::Low,
    settings_uri: Some("ms-settings:bluetooth"),
  },
  AppAction {
    id: "fix_audio",
    name: "Fix Audio",
    description: "Fix sound issues when audio stops working or plays through wrong device",
    jfx_package_id: None,
    category: AppActionCategory::Display,
    requires_consent: true,
    estimated_minutes: 3,
    risk_level: RiskLevel::Low,
    settings_uri: Some("ms-settings:sound"),
  },
  AppAction {
    id: "fix_display",
    name: "Fix Display",
    description: "Fix display scaling, resolution, and multi-monitor issues",
    jfx_package_id: None,
    category: AppActionCategory::Display,
    requires_consent: true,
    estimated_minutes: 2,
    risk_level: RiskLevel::Low,
    settings_uri: Some("ms-settings:display"),
  },
  AppAction {
    id: "fix_minecraft",
    name: "Fix Minecraft",
    description: "Fix Minecraft crashes, mod conflicts, and performance issues",
    jfx_package_id: None,
    category: AppActionCategory::Application,
    requires_consent: true,
    estimated_minutes: 5,
    risk_level: RiskLevel::Low,
    settings_uri: None,
  },
  AppAction {
    id: "fix_privacy",
    name: "Privacy Cleanup",
    description: "Review and tighten Windows privacy settings and telemetry",
    jfx_package_id: None,
    category: AppActionCategory::Security,
    requires_consent: true,
    estimated_minutes: 5,
    risk_level: RiskLevel::Low,
    settings_uri: Some("ms-settings:privacy"),
  },
  AppAction {
    id: "fix_startup_apps",
    name: "Manage Startup Apps",
    description: "Review and disable startup programs that slow down your computer",
    jfx_package_id: None,
    category: AppActionCategory::System,
    requires_consent: true,
    estimated_minutes: 3,
    risk_level: RiskLevel::Low,
    settings_uri: Some("ms-settings:startupapps"),
  },
];

/// Windows Copilot MCP server registration and lifecycle.
///
/// Registers justfixit as a Copilot extension via the On-Device Runtime
/// MCP server protocol. In preview: the actual registration calls are
/// stubbed until the Windows Copilot SDK stabilizes.
pub struct CopilotServer {
  config: CopilotConfig,
}

/// Errors from the Copilot integration.
#[derive(Debug, thiserror::Error)]
pub enum CopilotError {
  #[error("copilot integration is disabled")]
  Disabled,
  #[error("copilot registration failed: {0}")]
  RegistrationFailed(String),
  #[error("app action not found: {0}")]
  ActionNotFound(String),
  #[error("not running on Windows")]
  NotWindows,
  #[error("phi silica not available: {0}")]
  PhiSilicaUnavailable(String),
  #[error("foundry local error: {0}")]
  FoundryLocalError(String),
}

impl CopilotServer {
  pub fn new(config: CopilotConfig) -> Self {
    Self { config }
  }

  /// Attempt to register with Windows Copilot as an MCP server.
  ///
  /// Returns `Ok(())` on successful registration or if already registered.
  /// Returns `Err` if not on Windows, disabled, or registration fails.
  pub fn register(&self) -> Result<(), CopilotError> {
    if !self.config.enabled {
      return Err(CopilotError::Disabled);
    }

    #[cfg(not(target_os = "windows"))]
    {
      Err(CopilotError::NotWindows)
    }

    #[cfg(target_os = "windows")]
    {
      // Stub: Windows Copilot On-Device Runtime registration.
      // When the SDK stabilizes, this will:
      // 1. Write the MCP server manifest to %LOCALAPPDATA%\Microsoft\Copilot\Extensions\
      // 2. Register the app actions from APP_ACTIONS
      // 3. Start the MCP listener on self.config.mcp_port
      tracing::info!(
        port = self.config.mcp_port,
        actions = APP_ACTIONS.len(),
        "registered with Windows Copilot as MCP server (stub)"
      );
      Ok(())
    }
  }

  /// Get the list of available app actions.
  pub fn actions(&self) -> &[AppAction] {
    &APP_ACTIONS
  }

  /// Find an app action by ID.
  pub fn find_action(&self, id: &str) -> Option<&AppAction> {
    APP_ACTIONS.iter().find(|a| a.id == id)
  }

  /// Get all actions in a specific category.
  pub fn actions_by_category(&self, category: AppActionCategory) -> Vec<&AppAction> {
    APP_ACTIONS
      .iter()
      .filter(|a| a.category == category)
      .collect()
  }

  /// Get the MCP port this server would listen on.
  pub fn mcp_port(&self) -> u16 {
    self.config.mcp_port
  }

  /// Check if Copilot integration is enabled.
  pub fn is_enabled(&self) -> bool {
    self.config.enabled
  }

  /// Generate the app actions manifest JSON for Windows Copilot.
  ///
  /// This produces the JSON manifest that Windows Copilot uses to
  /// discover and invoke justfixit repair actions.
  pub fn generate_manifest(&self) -> Result<serde_json::Value, CopilotError> {
    if !self.config.enabled {
      return Err(CopilotError::Disabled);
    }

    let actions: Vec<serde_json::Value> = APP_ACTIONS
      .iter()
      .map(|a| {
        serde_json::json!({
            "id": a.id,
            "name": a.name,
            "description": a.description,
            "category": a.category.to_string(),
            "requires_consent": a.requires_consent,
            "estimated_minutes": a.estimated_minutes,
            "risk_level": a.risk_level.to_string(),
            "jfx_package_id": a.jfx_package_id,
            "settings_uri": a.settings_uri,
        })
      })
      .collect();

    Ok(serde_json::json!({
        "schema_version": "1.0",
        "extension_id": "com.justfixit.copilot",
        "display_name": "justfixit.AI",
        "description": "AI-native computer repair — diagnoses problems and executes certified fixes",
        "mcp_port": self.config.mcp_port,
        "transport": "tcp",
        "app_actions": actions,
    }))
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn default_config_is_disabled() {
    let config = CopilotConfig::default();
    assert!(!config.enabled);
    assert_eq!(config.mcp_port, 9300);
    assert!(!config.auto_register);
    assert!(config.phi_silica_path.is_none());
    assert!(config.foundry_local_url.is_none());
  }

  #[test]
  fn config_serialization_round_trip() {
    let config = CopilotConfig {
      enabled: true,
      app_actions_path: Some("/path/to/actions.json".into()),
      mcp_port: 9400,
      auto_register: true,
      phi_silica_path: Some("/models/phi-silica".into()),
      foundry_local_url: Some("http://localhost:5272".into()),
    };
    let json = serde_json::to_string(&config).expect("serialize");
    let deserialized: CopilotConfig = serde_json::from_str(&json).expect("deserialize");
    assert!(deserialized.enabled);
    assert_eq!(deserialized.mcp_port, 9400);
    assert_eq!(
      deserialized.foundry_local_url.as_deref(),
      Some("http://localhost:5272")
    );
  }

  #[test]
  fn app_actions_count() {
    assert_eq!(APP_ACTIONS.len(), 20);
  }

  #[test]
  fn app_actions_have_unique_ids() {
    let mut ids: Vec<&str> = APP_ACTIONS.iter().map(|a| a.id).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 20, "duplicate action IDs found");
  }

  #[test]
  fn diagnose_system_is_read_only() {
    let diag = APP_ACTIONS
      .iter()
      .find(|a| a.id == "diagnose_system")
      .unwrap();
    assert!(!diag.requires_consent);
    assert_eq!(diag.risk_level, RiskLevel::Low);
    assert!(diag.jfx_package_id.is_none());
  }

  #[test]
  fn fix_dns_maps_to_jfx_package() {
    let dns = APP_ACTIONS.iter().find(|a| a.id == "fix_dns").unwrap();
    assert_eq!(dns.jfx_package_id, Some("com.generic.dns-cache.flush"));
    assert!(dns.requires_consent);
  }

  #[test]
  fn fix_wifi_has_settings_uri() {
    let wifi = APP_ACTIONS.iter().find(|a| a.id == "fix_wifi").unwrap();
    assert_eq!(wifi.settings_uri, Some("ms-settings:network-wifi"));
  }

  #[test]
  fn server_disabled_returns_error() {
    let server = CopilotServer::new(CopilotConfig::default());
    assert!(!server.is_enabled());
    let err = server.register().unwrap_err();
    assert!(matches!(err, CopilotError::Disabled));
  }

  #[test]
  fn server_find_action() {
    let server = CopilotServer::new(CopilotConfig::default());
    assert!(server.find_action("fix_dns").is_some());
    assert!(server.find_action("nonexistent").is_none());
  }

  #[test]
  fn server_actions_by_category() {
    let server = CopilotServer::new(CopilotConfig::default());
    let network = server.actions_by_category(AppActionCategory::Network);
    assert!(network.len() >= 3, "expected at least 3 network actions");
    for action in &network {
      assert_eq!(action.category, AppActionCategory::Network);
    }
  }

  #[test]
  fn server_manifest_when_disabled() {
    let server = CopilotServer::new(CopilotConfig::default());
    assert!(server.generate_manifest().is_err());
  }

  #[test]
  fn server_manifest_when_enabled() {
    let config = CopilotConfig {
      enabled: true,
      ..CopilotConfig::default()
    };
    let server = CopilotServer::new(config);
    let manifest = server
      .generate_manifest()
      .expect("should generate manifest");
    assert_eq!(manifest["extension_id"], "com.justfixit.copilot");
    assert_eq!(manifest["mcp_port"], 9300);
    let actions = manifest["app_actions"].as_array().expect("actions array");
    assert_eq!(actions.len(), 20);
  }

  #[test]
  fn app_action_category_display() {
    assert_eq!(AppActionCategory::Network.to_string(), "network");
    assert_eq!(AppActionCategory::System.to_string(), "system");
    assert_eq!(AppActionCategory::Peripheral.to_string(), "peripheral");
    assert_eq!(AppActionCategory::Security.to_string(), "security");
    assert_eq!(AppActionCategory::Application.to_string(), "application");
    assert_eq!(AppActionCategory::Storage.to_string(), "storage");
    assert_eq!(AppActionCategory::Display.to_string(), "display");
  }

  #[test]
  fn risk_level_display() {
    assert_eq!(RiskLevel::Low.to_string(), "low");
    assert_eq!(RiskLevel::Medium.to_string(), "medium");
    assert_eq!(RiskLevel::High.to_string(), "high");
  }

  #[test]
  fn error_messages() {
    let err = CopilotError::Disabled;
    assert_eq!(err.to_string(), "copilot integration is disabled");

    let err = CopilotError::NotWindows;
    assert_eq!(err.to_string(), "not running on Windows");

    let err = CopilotError::ActionNotFound("foo".into());
    assert_eq!(err.to_string(), "app action not found: foo");
  }

  #[test]
  fn all_actions_have_descriptions() {
    for action in &APP_ACTIONS {
      assert!(
        !action.description.is_empty(),
        "action {} has empty description",
        action.id
      );
      assert!(
        !action.name.is_empty(),
        "action {} has empty name",
        action.id
      );
    }
  }

  #[test]
  fn consent_required_for_all_fixes() {
    for action in &APP_ACTIONS {
      if action.id != "diagnose_system" {
        assert!(
          action.requires_consent,
          "action {} should require consent",
          action.id
        );
      }
    }
  }

  #[test]
  fn mcp_port_accessor() {
    let server = CopilotServer::new(CopilotConfig {
      mcp_port: 9500,
      ..CopilotConfig::default()
    });
    assert_eq!(server.mcp_port(), 9500);
  }

  #[test]
  fn actions_accessor_returns_all() {
    let server = CopilotServer::new(CopilotConfig::default());
    assert_eq!(server.actions().len(), 20);
  }
}
