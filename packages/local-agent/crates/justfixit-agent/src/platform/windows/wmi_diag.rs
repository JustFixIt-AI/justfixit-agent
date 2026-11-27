//! WMI (Windows Management Instrumentation) diagnostics.
//!
//! Defines structs for 20+ WMI classes and provides query functions
//! for CPU, disk, memory, network, GPU, drivers, services, and patches.
//! Uses the `wmi` crate for COM-based WMI queries.

use serde::Deserialize;
use tracing::{info, warn};

use super::PlatformError;

// ---------------------------------------------------------------------------
// WMI class structs (20+ classes)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(rename = "Win32_Processor")]
#[serde(rename_all = "PascalCase")]
pub struct Win32Processor {
  pub name: Option<String>,
  pub manufacturer: Option<String>,
  pub number_of_cores: Option<u32>,
  pub number_of_logical_processors: Option<u32>,
  pub max_clock_speed: Option<u32>,
  pub current_clock_speed: Option<u32>,
  pub l2_cache_size: Option<u32>,
  pub l3_cache_size: Option<u32>,
  pub architecture: Option<u16>,
  pub load_percentage: Option<u16>,
  pub processor_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename = "Win32_ComputerSystem")]
#[serde(rename_all = "PascalCase")]
pub struct Win32ComputerSystem {
  pub name: Option<String>,
  pub manufacturer: Option<String>,
  pub model: Option<String>,
  pub total_physical_memory: Option<u64>,
  pub domain: Option<String>,
  pub domain_role: Option<u16>,
  pub number_of_processors: Option<u32>,
  pub system_type: Option<String>,
  pub user_name: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename = "Win32_OperatingSystem")]
#[serde(rename_all = "PascalCase")]
pub struct Win32OperatingSystem {
  pub caption: Option<String>,
  pub version: Option<String>,
  pub build_number: Option<String>,
  pub os_architecture: Option<String>,
  pub serial_number: Option<String>,
  pub install_date: Option<String>,
  pub last_boot_up_time: Option<String>,
  pub free_physical_memory: Option<u64>,
  pub total_visible_memory_size: Option<u64>,
  pub free_virtual_memory: Option<u64>,
  pub total_virtual_memory_size: Option<u64>,
  pub windows_directory: Option<String>,
  pub system_directory: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename = "Win32_DiskDrive")]
#[serde(rename_all = "PascalCase")]
pub struct Win32DiskDrive {
  pub model: Option<String>,
  pub manufacturer: Option<String>,
  pub serial_number: Option<String>,
  pub size: Option<u64>,
  pub media_type: Option<String>,
  pub interface_type: Option<String>,
  pub firmware_revision: Option<String>,
  pub status: Option<String>,
  pub partitions: Option<u32>,
  pub device_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename = "Win32_LogicalDisk")]
#[serde(rename_all = "PascalCase")]
pub struct Win32LogicalDisk {
  pub device_id: Option<String>,
  pub volume_name: Option<String>,
  pub file_system: Option<String>,
  pub size: Option<u64>,
  pub free_space: Option<u64>,
  pub drive_type: Option<u32>,
  pub volume_serial_number: Option<String>,
  pub description: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename = "Win32_Volume")]
#[serde(rename_all = "PascalCase")]
pub struct Win32Volume {
  pub name: Option<String>,
  pub label: Option<String>,
  pub file_system: Option<String>,
  pub capacity: Option<u64>,
  pub free_space: Option<u64>,
  pub drive_type: Option<u32>,
  pub block_size: Option<u64>,
  pub serial_number: Option<u32>,
  pub boot_volume: Option<bool>,
  pub system_volume: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename = "Win32_PhysicalMemory")]
#[serde(rename_all = "PascalCase")]
pub struct Win32PhysicalMemory {
  pub manufacturer: Option<String>,
  pub capacity: Option<u64>,
  pub speed: Option<u32>,
  pub memory_type: Option<u16>,
  pub form_factor: Option<u16>,
  pub part_number: Option<String>,
  pub serial_number: Option<String>,
  pub bank_label: Option<String>,
  pub device_locator: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename = "Win32_BaseBoard")]
#[serde(rename_all = "PascalCase")]
pub struct Win32BaseBoard {
  pub manufacturer: Option<String>,
  pub product: Option<String>,
  pub serial_number: Option<String>,
  pub version: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename = "Win32_BIOS")]
#[serde(rename_all = "PascalCase")]
pub struct Win32Bios {
  pub manufacturer: Option<String>,
  pub name: Option<String>,
  pub serial_number: Option<String>,
  pub version: Option<String>,
  pub release_date: Option<String>,
  #[serde(rename = "SMBIOSBIOSVersion")]
  pub smbios_bios_version: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename = "Win32_NetworkAdapter")]
#[serde(rename_all = "PascalCase")]
pub struct Win32NetworkAdapter {
  pub name: Option<String>,
  pub manufacturer: Option<String>,
  pub adapter_type: Option<String>,
  #[serde(rename = "MACAddress")]
  pub mac_address: Option<String>,
  pub speed: Option<u64>,
  pub net_connection_status: Option<u16>,
  pub net_enabled: Option<bool>,
  pub physical_adapter: Option<bool>,
  pub device_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename = "Win32_NetworkAdapterConfiguration")]
#[serde(rename_all = "PascalCase")]
pub struct Win32NetworkAdapterConfiguration {
  pub description: Option<String>,
  #[serde(rename = "IPAddress")]
  pub ip_address: Option<Vec<String>>,
  #[serde(rename = "IPSubnet")]
  pub ip_subnet: Option<Vec<String>>,
  pub default_ip_gateway: Option<Vec<String>>,
  #[serde(rename = "DHCPEnabled")]
  pub dhcp_enabled: Option<bool>,
  #[serde(rename = "DHCPServer")]
  pub dhcp_server: Option<String>,
  #[serde(rename = "DNSServerSearchOrder")]
  pub dns_server_search_order: Option<Vec<String>>,
  #[serde(rename = "MACAddress")]
  pub mac_address: Option<String>,
  pub index: Option<u32>,
  #[serde(rename = "IPEnabled")]
  pub ip_enabled: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename = "Win32_VideoController")]
#[serde(rename_all = "PascalCase")]
pub struct Win32VideoController {
  pub name: Option<String>,
  pub adapter_ram: Option<u32>,
  pub driver_version: Option<String>,
  pub driver_date: Option<String>,
  pub video_processor: Option<String>,
  pub current_horizontal_resolution: Option<u32>,
  pub current_vertical_resolution: Option<u32>,
  pub current_refresh_rate: Option<u32>,
  pub current_bits_per_pixel: Option<u32>,
  pub status: Option<String>,
  pub adapter_compatibility: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename = "Win32_SoundDevice")]
#[serde(rename_all = "PascalCase")]
pub struct Win32SoundDevice {
  pub name: Option<String>,
  pub manufacturer: Option<String>,
  pub status: Option<String>,
  pub device_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename = "Win32_PnPEntity")]
#[serde(rename_all = "PascalCase")]
pub struct Win32PnPEntity {
  pub name: Option<String>,
  pub manufacturer: Option<String>,
  pub device_id: Option<String>,
  pub status: Option<String>,
  pub config_manager_error_code: Option<u32>,
  pub class_guid: Option<String>,
  pub pnp_class: Option<String>,
  pub service: Option<String>,
  pub present: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename = "Win32_SystemDriver")]
#[serde(rename_all = "PascalCase")]
pub struct Win32SystemDriver {
  pub name: Option<String>,
  pub display_name: Option<String>,
  pub state: Option<String>,
  pub start_mode: Option<String>,
  pub path_name: Option<String>,
  pub service_type: Option<String>,
  pub status: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename = "Win32_Service")]
#[serde(rename_all = "PascalCase")]
pub struct Win32Service {
  pub name: Option<String>,
  pub display_name: Option<String>,
  pub state: Option<String>,
  pub start_mode: Option<String>,
  pub path_name: Option<String>,
  pub process_id: Option<u32>,
  pub status: Option<String>,
  pub description: Option<String>,
  pub service_type: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename = "Win32_Process")]
#[serde(rename_all = "PascalCase")]
pub struct Win32Process {
  pub name: Option<String>,
  pub process_id: Option<u32>,
  pub parent_process_id: Option<u32>,
  pub executable_path: Option<String>,
  pub command_line: Option<String>,
  pub working_set_size: Option<u64>,
  pub virtual_size: Option<u64>,
  pub thread_count: Option<u32>,
  pub creation_date: Option<String>,
  pub priority: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename = "Win32_StartupCommand")]
#[serde(rename_all = "PascalCase")]
pub struct Win32StartupCommand {
  pub name: Option<String>,
  pub command: Option<String>,
  pub location: Option<String>,
  pub user: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename = "Win32_Product")]
#[serde(rename_all = "PascalCase")]
pub struct Win32Product {
  pub name: Option<String>,
  pub vendor: Option<String>,
  pub version: Option<String>,
  pub install_date: Option<String>,
  pub install_location: Option<String>,
  pub identifying_number: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename = "Win32_QuickFixEngineering")]
#[serde(rename_all = "PascalCase")]
pub struct Win32QuickFixEngineering {
  #[serde(rename = "HotFixID")]
  pub hot_fix_id: Option<String>,
  pub description: Option<String>,
  pub installed_on: Option<String>,
  pub installed_by: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename = "Win32_Battery")]
#[serde(rename_all = "PascalCase")]
pub struct Win32Battery {
  pub name: Option<String>,
  pub status: Option<String>,
  pub estimated_charge_remaining: Option<u16>,
  pub estimated_run_time: Option<u32>,
  pub battery_status: Option<u16>,
  pub design_capacity: Option<u32>,
  pub full_charge_capacity: Option<u32>,
}

// ---------------------------------------------------------------------------
// Generic WMI query function
// ---------------------------------------------------------------------------

/// Execute a WMI query and deserialize results into the given type.
///
/// Uses the `wmi` crate to connect to the local WMI namespace and run
/// a WQL query. Results are deserialized via serde into the target type.
///
/// # Example (Windows only)
/// ```ignore
/// let cpus: Vec<Win32Processor> = query_wmi("SELECT * FROM Win32_Processor")?;
/// ```
pub fn query_wmi<T: serde::de::DeserializeOwned>(query: &str) -> Result<Vec<T>, PlatformError> {
  use wmi::{COMLibrary, WMIConnection};

  let com = COMLibrary::new()
    .map_err(|e| PlatformError::CommandFailed(format!("COM initialization failed: {e}")))?;

  let wmi_con = WMIConnection::new(com)
    .map_err(|e| PlatformError::CommandFailed(format!("WMI connection failed: {e}")))?;

  let results: Vec<T> = wmi_con
    .raw_query(query)
    .map_err(|e| PlatformError::CommandFailed(format!("WMI query failed: {e}")))?;

  Ok(results)
}

// ---------------------------------------------------------------------------
// Convenience functions
// ---------------------------------------------------------------------------

/// Query CPU information via WMI.
pub fn get_cpu_info() -> Result<Vec<Win32Processor>, PlatformError> {
  info!("querying WMI: Win32_Processor");
  query_wmi("SELECT * FROM Win32_Processor")
}

/// Query computer system information via WMI.
pub fn get_computer_system() -> Result<Vec<Win32ComputerSystem>, PlatformError> {
  info!("querying WMI: Win32_ComputerSystem");
  query_wmi("SELECT * FROM Win32_ComputerSystem")
}

/// Query operating system information via WMI.
pub fn get_os_info() -> Result<Vec<Win32OperatingSystem>, PlatformError> {
  info!("querying WMI: Win32_OperatingSystem");
  query_wmi("SELECT * FROM Win32_OperatingSystem")
}

/// Query physical disk drives via WMI.
pub fn get_disk_drives() -> Result<Vec<Win32DiskDrive>, PlatformError> {
  info!("querying WMI: Win32_DiskDrive");
  query_wmi("SELECT * FROM Win32_DiskDrive")
}

/// Query logical disk information via WMI.
pub fn get_logical_disks() -> Result<Vec<Win32LogicalDisk>, PlatformError> {
  info!("querying WMI: Win32_LogicalDisk");
  query_wmi("SELECT * FROM Win32_LogicalDisk")
}

/// Query physical memory (RAM) modules via WMI.
pub fn get_physical_memory() -> Result<Vec<Win32PhysicalMemory>, PlatformError> {
  info!("querying WMI: Win32_PhysicalMemory");
  query_wmi("SELECT * FROM Win32_PhysicalMemory")
}

/// Query network adapters via WMI. Filters to physical adapters only.
pub fn get_network_adapters() -> Result<Vec<Win32NetworkAdapter>, PlatformError> {
  info!("querying WMI: Win32_NetworkAdapter (physical only)");
  query_wmi("SELECT * FROM Win32_NetworkAdapter WHERE PhysicalAdapter = TRUE")
}

/// Query network adapter configurations (IP, DNS, DHCP) via WMI.
pub fn get_network_config() -> Result<Vec<Win32NetworkAdapterConfiguration>, PlatformError> {
  info!("querying WMI: Win32_NetworkAdapterConfiguration (IP enabled)");
  query_wmi("SELECT * FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled = TRUE")
}

/// Query GPU/video controller information via WMI.
pub fn get_gpu_info() -> Result<Vec<Win32VideoController>, PlatformError> {
  info!("querying WMI: Win32_VideoController");
  query_wmi("SELECT * FROM Win32_VideoController")
}

/// Query installed Windows updates/patches via WMI.
pub fn get_installed_patches() -> Result<Vec<Win32QuickFixEngineering>, PlatformError> {
  info!("querying WMI: Win32_QuickFixEngineering");
  query_wmi("SELECT * FROM Win32_QuickFixEngineering")
}

/// Query system drivers via WMI.
pub fn get_system_drivers() -> Result<Vec<Win32SystemDriver>, PlatformError> {
  info!("querying WMI: Win32_SystemDriver");
  query_wmi("SELECT * FROM Win32_SystemDriver")
}

/// Query running Windows services via WMI.
pub fn get_running_services() -> Result<Vec<Win32Service>, PlatformError> {
  info!("querying WMI: Win32_Service (running)");
  query_wmi("SELECT * FROM Win32_Service WHERE State = 'Running'")
}

/// Query startup items via WMI.
pub fn get_startup_items() -> Result<Vec<Win32StartupCommand>, PlatformError> {
  info!("querying WMI: Win32_StartupCommand");
  query_wmi("SELECT * FROM Win32_StartupCommand")
}

/// Query battery status via WMI (for laptops).
pub fn get_battery_info() -> Result<Vec<Win32Battery>, PlatformError> {
  info!("querying WMI: Win32_Battery");
  query_wmi("SELECT * FROM Win32_Battery")
}

/// Query PnP devices with errors (config manager error code != 0).
pub fn get_problem_devices() -> Result<Vec<Win32PnPEntity>, PlatformError> {
  info!("querying WMI: Win32_PnPEntity (problem devices)");
  query_wmi("SELECT * FROM Win32_PnPEntity WHERE ConfigManagerErrorCode != 0")
}

/// Run a comprehensive system diagnostic collecting key WMI data.
///
/// Returns a summary struct with CPU, memory, disk, GPU, and OS info.
/// Tolerates individual query failures (logs warning, continues).
pub fn run_full_diagnostic() -> SystemDiagnostic {
  info!("running full WMI system diagnostic");

  let cpu = get_cpu_info().unwrap_or_else(|e| {
    warn!(error = %e, "CPU query failed");
    vec![]
  });

  let os = get_os_info().unwrap_or_else(|e| {
    warn!(error = %e, "OS query failed");
    vec![]
  });

  let system = get_computer_system().unwrap_or_else(|e| {
    warn!(error = %e, "ComputerSystem query failed");
    vec![]
  });

  let disks = get_disk_drives().unwrap_or_else(|e| {
    warn!(error = %e, "DiskDrive query failed");
    vec![]
  });

  let logical_disks = get_logical_disks().unwrap_or_else(|e| {
    warn!(error = %e, "LogicalDisk query failed");
    vec![]
  });

  let memory = get_physical_memory().unwrap_or_else(|e| {
    warn!(error = %e, "PhysicalMemory query failed");
    vec![]
  });

  let gpus = get_gpu_info().unwrap_or_else(|e| {
    warn!(error = %e, "VideoController query failed");
    vec![]
  });

  let network = get_network_adapters().unwrap_or_else(|e| {
    warn!(error = %e, "NetworkAdapter query failed");
    vec![]
  });

  let patches = get_installed_patches().unwrap_or_else(|e| {
    warn!(error = %e, "QuickFixEngineering query failed");
    vec![]
  });

  let problem_devices = get_problem_devices().unwrap_or_else(|e| {
    warn!(error = %e, "PnPEntity query failed");
    vec![]
  });

  SystemDiagnostic {
    cpu,
    os,
    system,
    disks,
    logical_disks,
    memory,
    gpus,
    network,
    patches,
    problem_devices,
  }
}

/// Aggregated system diagnostic result from WMI queries.
#[derive(Debug, Clone)]
pub struct SystemDiagnostic {
  pub cpu: Vec<Win32Processor>,
  pub os: Vec<Win32OperatingSystem>,
  pub system: Vec<Win32ComputerSystem>,
  pub disks: Vec<Win32DiskDrive>,
  pub logical_disks: Vec<Win32LogicalDisk>,
  pub memory: Vec<Win32PhysicalMemory>,
  pub gpus: Vec<Win32VideoController>,
  pub network: Vec<Win32NetworkAdapter>,
  pub patches: Vec<Win32QuickFixEngineering>,
  pub problem_devices: Vec<Win32PnPEntity>,
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn wmi_struct_deserialization_cpu() {
    let json = r#"{"Name": "Intel Core i7", "NumberOfCores": 8, "MaxClockSpeed": 3600}"#;
    let cpu: Win32Processor = serde_json::from_str(json).unwrap();
    assert_eq!(cpu.name, Some("Intel Core i7".into()));
    assert_eq!(cpu.number_of_cores, Some(8));
    assert_eq!(cpu.max_clock_speed, Some(3600));
  }

  #[test]
  fn wmi_struct_deserialization_disk() {
    let json =
      r#"{"Model": "Samsung SSD 970", "Size": 512110190592, "MediaType": "Fixed hard disk media"}"#;
    let disk: Win32DiskDrive = serde_json::from_str(json).unwrap();
    assert_eq!(disk.model, Some("Samsung SSD 970".into()));
    assert_eq!(disk.size, Some(512_110_190_592));
  }

  #[test]
  fn wmi_struct_deserialization_os() {
    let json =
      r#"{"Caption": "Microsoft Windows 11 Pro", "Version": "10.0.22631", "BuildNumber": "22631"}"#;
    let os: Win32OperatingSystem = serde_json::from_str(json).unwrap();
    assert_eq!(os.caption, Some("Microsoft Windows 11 Pro".into()));
    assert_eq!(os.build_number, Some("22631".into()));
  }

  #[test]
  fn wmi_struct_deserialization_gpu() {
    let json =
      r#"{"Name": "NVIDIA GeForce RTX 4060", "AdapterRAM": 8589934592, "DriverVersion": "551.86"}"#;
    let gpu: Win32VideoController = serde_json::from_str(json).unwrap();
    assert_eq!(gpu.name, Some("NVIDIA GeForce RTX 4060".into()));
    assert_eq!(gpu.driver_version, Some("551.86".into()));
  }

  #[test]
  fn wmi_struct_deserialization_patch() {
    let json =
      r#"{"HotFixID": "KB5034441", "Description": "Security Update", "InstalledOn": "3/12/2026"}"#;
    let patch: Win32QuickFixEngineering = serde_json::from_str(json).unwrap();
    assert_eq!(patch.hot_fix_id, Some("KB5034441".into()));
    assert_eq!(patch.description, Some("Security Update".into()));
  }

  #[test]
  fn wmi_struct_deserialization_network() {
    let json = r#"{"Name": "Intel Wi-Fi 6", "MACAddress": "AA:BB:CC:DD:EE:FF", "Speed": 1000000000, "PhysicalAdapter": true}"#;
    let adapter: Win32NetworkAdapter = serde_json::from_str(json).unwrap();
    assert_eq!(adapter.name, Some("Intel Wi-Fi 6".into()));
    assert_eq!(adapter.mac_address, Some("AA:BB:CC:DD:EE:FF".into()));
    assert_eq!(adapter.physical_adapter, Some(true));
  }

  #[test]
  fn wmi_struct_handles_missing_fields() {
    let json = r#"{"Name": "Test"}"#;
    let cpu: Win32Processor = serde_json::from_str(json).unwrap();
    assert_eq!(cpu.name, Some("Test".into()));
    assert_eq!(cpu.number_of_cores, None);
    assert_eq!(cpu.max_clock_speed, None);
  }

  #[test]
  fn wmi_struct_handles_empty_json() {
    let json = r#"{}"#;
    let cpu: Win32Processor = serde_json::from_str(json).unwrap();
    assert_eq!(cpu.name, None);
    assert_eq!(cpu.number_of_cores, None);
  }
}
