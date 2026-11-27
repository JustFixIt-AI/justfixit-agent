# JFX Seed Fix Packages

Initial hand-crafted JFX packages to bootstrap the Certified Fix Repository. These 20 packages establish the quality standard for the platform and ensure justfixit.AI is immediately useful at launch.

All packages conform to the `JfxPackage` interface defined in `@justfixit/shared-types` and use only the approved JFX vocabulary operations.

---

## Package Catalog (20 Packages)

### Windows Packages (10)

| # | Filename | Package ID | Description | Risk | Time | Reboot |
|---|----------|-----------|-------------|------|------|--------|
| 1 | `com.microsoft.office.repair-install.json` | `com.microsoft.office.repair-install` | Repair broken Office 365 via ClickToRun repair tool. Stops all Office processes, resets the ClickToRun service, and runs the official repair. | Medium | 15 min | Yes |
| 2 | `com.microsoft.windows-update.reset.json` | `com.microsoft.windows-update.reset` | Reset Windows Update components. Stops BITS/wuauserv/cryptsvc/msiserver, clears SoftwareDistribution and catroot2, re-registers DLLs, restarts services. | Medium | 10 min | Yes |
| 3 | `com.generic.printer-spooler.fix.json` | `com.generic.printer-spooler.fix` | Fix stuck print spooler. Stops spooler service, clears print queue, restarts service. | Low | 3 min | No |
| 4 | `com.generic.dns-cache.flush.json` | `com.generic.dns-cache.flush` | Flush Windows DNS cache and restart DNS client service. Resets IP configuration. | Low | 2 min | No |
| 5 | `com.generic.temp-files.cleanup.json` | `com.generic.temp-files.cleanup` | Clear temp files from Windows temp dirs, user temp, thumbnail cache, prefetch, and WU download cache. | Low | 5 min | No |
| 6 | `com.microsoft.defender.repair.json` | `com.microsoft.defender.repair` | Reset Windows Defender. Stops services, clears cached signatures, re-enables via registry, restarts, and forces definition update. | Medium | 8 min | No |
| 7 | `com.generic.slow-boot.optimize.json` | `com.generic.slow-boot.optimize` | Optimize startup time. Disables non-essential services (SysMain, DiagTrack), clears prefetch, runs sfc /scannow, optimizes prefetch settings. | Low | 8 min | Yes |
| 8 | `com.microsoft.store.reset.json` | `com.microsoft.store.reset` | Reset Microsoft Store. Runs WSReset.exe, clears Store cache, re-registers all AppX packages, restarts InstallService. | Medium | 10 min | No |
| 9 | `com.generic.wifi-connectivity.fix.json` | `com.generic.wifi-connectivity.fix` | Fix WiFi connectivity. Resets WiFi adapter, flushes DNS, resets Winsock/IP stack, releases/renews DHCP, restarts WlanSvc. | Medium | 5 min | Yes |
| 10 | `com.generic.disk-health.check-repair.json` | `com.generic.disk-health.check-repair` | Disk health check and repair. Runs sfc /scannow, DISM /RestoreHealth, sfc again, then schedules chkdsk for next reboot. | Medium | 30 min | Yes |

### macOS Packages (5)

| # | Filename | Package ID | Description | Risk | Time | Reboot |
|---|----------|-----------|-------------|------|------|--------|
| 11 | `com.apple.permissions.reset.json` | `com.apple.permissions.reset` | Reset macOS app permissions (TCC/PPPC database). Uses tccutil to reset Camera, Microphone, ScreenCapture, and Accessibility permissions. | Medium | 5 min | Yes |
| 12 | `com.generic.macos-dns.flush.json` | `com.generic.macos-dns.flush` | Flush macOS DNS cache. Runs dscacheutil -flushcache, kills mDNSResponder to force DNS cache reset. | Low | 2 min | No |
| 13 | `com.apple.spotlight.rebuild.json` | `com.apple.spotlight.rebuild` | Rebuild Spotlight index. Disables indexing with mdutil, erases index with mdutil -E, then re-enables. Re-indexing runs in background. | Low | 5 min | No |
| 14 | `com.generic.macos-wifi.fix.json` | `com.generic.macos-wifi.fix` | Fix macOS WiFi. Backs up and removes WiFi preference plists, flushes DNS, kills mDNSResponder, cycles airport power. | Medium | 5 min | Yes |
| 15 | `com.apple.disk-utility.first-aid.json` | `com.apple.disk-utility.first-aid` | Run Disk Utility First Aid. Verifies and repairs boot volume with diskutil, resets user permissions. | Medium | 15 min | No |

### Linux Packages (3)

| # | Filename | Package ID | Description | Risk | Time | Reboot |
|---|----------|-----------|-------------|------|------|--------|
| 16 | `com.generic.apt-fix.broken.json` | `com.generic.apt-fix.broken` | Fix broken APT packages. Removes stale lock files, runs dpkg --configure -a, apt --fix-broken install, cleans cache, updates package DB. | Medium | 10 min | No |
| 17 | `com.generic.linux-dns.fix.json` | `com.generic.linux-dns.fix` | Fix Linux DNS resolution. Backs up resolv.conf, flushes DNS, restarts systemd-resolved and NetworkManager, sets fallback DNS servers. | Low | 3 min | No |
| 18 | `com.generic.systemd-service.restart.json` | `com.generic.systemd-service.restart` | Diagnose and restart failed systemd services. Lists failed services, resets failed state, reloads daemon, cleans journal, restarts common services. | Low | 5 min | No |

### Cross-Platform Packages (2)

| # | Filename | Package ID | Description | Risk | Time | Reboot |
|---|----------|-----------|-------------|------|------|--------|
| 19 | `com.generic.browser-cache.clear.json` | `com.generic.browser-cache.clear` | Clear browser caches for Chrome, Firefox, Edge, and Safari. Detects installed browsers, closes them, and clears cached data. | Low | 5 min | No |
| 20 | `com.generic.malware-scan.basic.json` | `com.generic.malware-scan.basic` | Basic malware scan using platform-native tools. Windows: Defender scan + definition update. macOS: XProtect/Gatekeeper check. Linux: ClamAV scan. Also resets proxy hijacking and checks startup entries. | Low | 15 min | No |

---

## Category Distribution

| Category | Count | Packages |
|----------|-------|----------|
| Network | 5 | dns-cache.flush, wifi-connectivity.fix, macos-dns.flush, macos-wifi.fix, linux-dns.fix |
| Software Repair | 4 | office.repair-install, store.reset, permissions.reset, apt-fix.broken |
| Performance | 3 | temp-files.cleanup, slow-boot.optimize, spotlight.rebuild |
| Security | 3 | defender.repair, malware-scan.basic, (proxy reset in malware-scan) |
| Disk | 3 | disk-health.check-repair, disk-utility.first-aid, (journal cleanup in systemd) |
| System Update | 1 | windows-update.reset |
| Printer | 1 | printer-spooler.fix |
| Browser | 1 | browser-cache.clear |

## Risk Level Distribution

| Risk Level | Count | Packages |
|------------|-------|----------|
| Low | 11 | printer-spooler.fix, dns-cache.flush, temp-files.cleanup, slow-boot.optimize, macos-dns.flush, spotlight.rebuild, linux-dns.fix, systemd-service.restart, browser-cache.clear, malware-scan.basic, systemd-service.restart |
| Medium | 9 | office.repair-install, windows-update.reset, defender.repair, store.reset, wifi-connectivity.fix, disk-health.check-repair, permissions.reset, macos-wifi.fix, disk-utility.first-aid, apt-fix.broken |

## Platform Distribution

| Platform | Count |
|----------|-------|
| Windows only | 10 |
| macOS only | 5 |
| Linux only | 3 |
| Cross-platform | 2 |

---

## Directory Structure

```
fixtures/packages/
├── README.md                                    # This file
├── generate-test-keys.sh                        # Ed25519 test key pair generator
├── keys/                                        # Generated test keys (run generate-test-keys.sh)
│   ├── vendor.key                               # Vendor signing private key (test only)
│   ├── vendor.pub                               # Vendor verification public key
│   ├── platform.key                             # Platform signing private key (test only)
│   ├── platform.pub                             # Platform verification public key
│   └── README.md                                # Key usage documentation
│
│── Windows Packages (10)
├── com.microsoft.office.repair-install.json
├── com.microsoft.windows-update.reset.json
├── com.generic.printer-spooler.fix.json
├── com.generic.dns-cache.flush.json
├── com.generic.temp-files.cleanup.json
├── com.microsoft.defender.repair.json
├── com.generic.slow-boot.optimize.json
├── com.microsoft.store.reset.json
├── com.generic.wifi-connectivity.fix.json
├── com.generic.disk-health.check-repair.json
│
│── macOS Packages (5)
├── com.apple.permissions.reset.json
├── com.generic.macos-dns.flush.json
├── com.apple.spotlight.rebuild.json
├── com.generic.macos-wifi.fix.json
├── com.apple.disk-utility.first-aid.json
│
│── Linux Packages (3)
├── com.generic.apt-fix.broken.json
├── com.generic.linux-dns.fix.json
├── com.generic.systemd-service.restart.json
│
│── Cross-Platform Packages (2)
├── com.generic.browser-cache.clear.json
└── com.generic.malware-scan.basic.json
```

---

## JFX Package Structure

Every package conforms to the `JfxPackage` interface from `@justfixit/shared-types`:

```typescript
interface JfxPackage {
  jfx_version: string;          // "1.0"
  package_id: string;           // Reverse-domain ID matching filename
  version: string;              // Semver version
  metadata: JfxMetadata;        // Name, description, platform, risk, tags
  signatures: JfxSignatures;    // Vendor + platform signatures + content hash
  diagnostics: JfxDiagnostics;  // Detection rules + applies_when (ANY/ALL)
  prerequisites: string[];      // OS version, disk space, network checks
  execution: JfxExecution;      // pre_flight, steps[], post_flight
  rollback: JfxRollback;        // Undo steps
  verification: JfxVerification; // Success criteria + timeout
}
```

## JFX Vocabulary Operations Used

All packages use only the approved JFX vocabulary. Operations used across these 20 packages:

### Diagnostic (Read-Only)
- `CHECK_SERVICE` -- Check service status
- `CHECK_PROCESS` -- Check if process is running
- `CHECK_REGISTRY` -- Check Windows registry key existence
- `CHECK_FILE` -- Check file existence
- `CHECK_DISK` -- Check disk space
- `CHECK_NETWORK` -- Check network connectivity
- `CHECK_DNS` -- Check DNS resolution

### Service Operations
- `RESTART_SERVICE` -- Restart a system service
- `START_SERVICE` -- Start a stopped service
- `STOP_SERVICE` -- Stop a running service
- `ENABLE_SERVICE` -- Enable a disabled service
- `DISABLE_SERVICE` -- Disable a service

### Process Operations
- `KILL_PROCESS` -- Terminate a process

### File Operations
- `DELETE_FILE` -- Delete a file or file pattern
- `COPY_FILE` -- Copy file to new location
- `MOVE_FILE` -- Move/rename file
- `CREATE_DIRECTORY` -- Create a directory

### Registry Operations (Windows)
- `SET_REGISTRY` -- Set a registry value
- `DELETE_REGISTRY` -- Delete a registry key

### Network Operations
- `FLUSH_DNS` -- Flush DNS resolver cache
- `RESET_NETWORK_ADAPTER` -- Reset a network adapter
- `SET_DNS_SERVER` -- Set DNS servers on an adapter

### Cache Operations
- `CLEAR_BROWSER_CACHE` -- Clear browser cache
- `CLEAR_TEMP_FILES` -- Clear temporary files
- `CLEAR_THUMBNAIL_CACHE` -- Clear thumbnail cache

### System Operations
- `RUN_SYSTEM_TOOL` -- Run a whitelisted system tool (sfc, dism, chkdsk, etc.)

### Flow Control
- `IF/THEN` -- Conditional execution
- `WAIT` -- Pause for specified seconds
- `LOG` -- Log a message
- `VERIFY` -- Verify a condition with ON_FAIL action

### Meta
- `GET_OS_VERSION` -- Get operating system version

---

## Test Signing Keys

Run `generate-test-keys.sh` to generate Ed25519 test key pairs for development:

```bash
chmod +x generate-test-keys.sh
./generate-test-keys.sh
```

This creates vendor and platform key pairs in the `keys/` directory. These are **test keys only** and must never be used in production. See `keys/README.md` for detailed usage instructions.

All 20 packages currently use placeholder signature values (`test-signature-*` and `test-certificate-*`) and placeholder content hashes. In production, these would be replaced with real cryptographic signatures.

---

## Naming Convention

All package IDs follow reverse-domain notation:

```
{vendor_domain}.{product_or_scope}.{fix-description}
```

- `com.microsoft.*` -- Microsoft product fixes
- `com.apple.*` -- Apple/macOS fixes
- `com.generic.*` -- Generic fixes not tied to a specific vendor

---

## Quality Checklist

Before adding a new package, verify:

- [ ] Package conforms to the `JfxPackage` TypeScript interface
- [ ] `package_id` matches the filename (without `.json` extension)
- [ ] All operations use only approved JFX vocabulary (no raw commands)
- [ ] Detection rules are specific enough to avoid false positives
- [ ] Prerequisites include OS version, disk space, and network checks where appropriate
- [ ] Every step has an appropriate `on_fail` directive (CONTINUE, ROLLBACK, LOG_WARNING, ABORT, RETRY)
- [ ] Rollback steps can undo the fix
- [ ] Verification criteria confirm the fix worked
- [ ] Risk level is accurately assessed
- [ ] Estimated time is realistic
- [ ] Description is clear and written for a non-technical audience
- [ ] Tags are comprehensive for search discoverability
