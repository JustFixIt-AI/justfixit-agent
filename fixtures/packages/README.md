# JFX Seed Fix Packages

Hand-crafted JFX example and test fixture packages under `fixtures/packages/`. There are **35** flat `.json` packages in this directory covering Windows, macOS, Linux, and cross-platform repairs.

All 35 packages conform to the `JfxPackage` schema (`packages/jfx-lang/src/schema/jfx-package.schema.json`) and use only the approved **52-operation** JFX vocabulary.

> **Signing & trust notice:** All 35 fixtures in `fixtures/packages/` are signed with the **test-only developer key** whose public half lives at [`fixtures/dev-trusted-pubkey.hex`](../dev-trusted-pubkey.hex). None of these fixtures verify under the production key (`config/trust/jfx-production-public-key.hex`). To verify them locally, pass `--trusted-key fixtures/dev-trusted-pubkey.hex` (with `jfx verify`) or `--public-key fixtures/dev-trusted-pubkey.hex` (with Rust `jfx-validate`).

---

## Package Catalog (35 Packages)

### Windows Packages (10)

| # | Filename | Package ID | Risk |
| --- | --- | --- | --- |
| 1 | `com.microsoft.office.repair-install.json` | `com.microsoft.office.repair-install` | Medium |
| 2 | `com.microsoft.windows-update.reset.json` | `com.microsoft.windows-update.reset` | Medium |
| 3 | `com.generic.printer-spooler.fix.json` | `com.generic.printer-spooler.fix` | Low |
| 4 | `com.generic.dns-cache.flush.json` | `com.generic.dns-cache.flush` | Low |
| 5 | `com.generic.temp-files.cleanup.json` | `com.generic.temp-files.cleanup` | Low |
| 6 | `com.microsoft.defender.repair.json` | `com.microsoft.defender.repair` | Medium |
| 7 | `com.generic.slow-boot.optimize.json` | `com.generic.slow-boot.optimize` | Low |
| 8 | `com.microsoft.store.reset.json` | `com.microsoft.store.reset` | Medium |
| 9 | `com.generic.wifi-connectivity.fix.json` | `com.generic.wifi-connectivity.fix` | Medium |
| 10 | `com.generic.disk-health.check-repair.json` | `com.generic.disk-health.check-repair` | Medium |

### macOS Packages (20)

| # | Filename | Package ID |
| --- | --- | --- |
| 11 | `com.apple.disk-utility.first-aid.json` | `com.apple.disk-utility.first-aid` |
| 12 | `com.apple.permissions.reset.json` | `com.apple.permissions.reset` |
| 13 | `com.apple.spotlight.rebuild.json` | `com.apple.spotlight.rebuild` |
| 14 | `com.generic.macos-dns.flush.json` | `com.generic.macos-dns.flush` |
| 15 | `com.generic.macos-wifi.fix.json` | `com.generic.macos-wifi.fix` |
| 16 | `com.justfixit.macos.apps.rebuild-mail-index.json` | `com.justfixit.macos.apps.rebuild-mail-index` |
| 17 | `com.justfixit.macos.apps.reset-launchpad.json` | `com.justfixit.macos.apps.reset-launchpad` |
| 18 | `com.justfixit.macos.hardware.fix-audio.json` | `com.justfixit.macos.hardware.fix-audio` |
| 19 | `com.justfixit.macos.hardware.reset-bluetooth.json` | `com.justfixit.macos.hardware.reset-bluetooth` |
| 20 | `com.justfixit.macos.network.flush-dns.json` | `com.justfixit.macos.network.flush-dns` |
| 21 | `com.justfixit.macos.network.reset-firewall.json` | `com.justfixit.macos.network.reset-firewall` |
| 22 | `com.justfixit.macos.network.reset-wifi.json` | `com.justfixit.macos.network.reset-wifi` |
| 23 | `com.justfixit.macos.performance.clear-ram-pressure.json` | `com.justfixit.macos.performance.clear-ram-pressure` |
| 24 | `com.justfixit.macos.performance.disable-login-items.json` | `com.justfixit.macos.performance.disable-login-items` |
| 25 | `com.justfixit.macos.performance.reset-nvram.json` | `com.justfixit.macos.performance.reset-nvram` |
| 26 | `com.justfixit.macos.performance.reset-smc.json` | `com.justfixit.macos.performance.reset-smc` |
| 27 | `com.justfixit.macos.security.check-gatekeeper.json` | `com.justfixit.macos.security.check-gatekeeper` |
| 28 | `com.justfixit.macos.security.clear-quarantine.json` | `com.justfixit.macos.security.clear-quarantine` |
| 29 | `com.justfixit.macos.storage.clear-logs.json` | `com.justfixit.macos.storage.clear-logs` |
| 30 | `com.justfixit.macos.storage.clear-system-cache.json` | `com.justfixit.macos.storage.clear-system-cache` |

### Linux Packages (3)

| # | Filename | Package ID | Risk |
| --- | --- | --- | --- |
| 31 | `com.generic.apt-fix.broken.json` | `com.generic.apt-fix.broken` | Medium |
| 32 | `com.generic.linux-dns.fix.json` | `com.generic.linux-dns.fix` | Low |
| 33 | `com.generic.systemd-service.restart.json` | `com.generic.systemd-service.restart` | Low |

### Cross-Platform Packages (2)

| # | Filename | Package ID | Risk |
| --- | --- | --- | --- |
| 34 | `com.generic.browser-cache.clear.json` | `com.generic.browser-cache.clear` | Low |
| 35 | `com.generic.malware-scan.basic.json` | `com.generic.malware-scan.basic` | Low |

---

## Previewing, Signing, and Verifying Fixtures

Dry-run preview (default, zero host changes, verifies `signatures.content_hash`):

```bash
pnpm --filter @justfixit/jfx-lang cli ../../fixtures/packages/com.generic.macos-dns.flush.json
```

Verify a fixture against the test-only developer public key:

```bash
pnpm --filter @justfixit/jfx-lang cli verify \
  ../../fixtures/packages/com.generic.macos-dns.flush.json \
  --trusted-key ../../fixtures/dev-trusted-pubkey.hex
```

Generate your own developer Ed25519 keypair and sign/verify a custom package (pure `node:crypto`, works on macOS, Linux, and Windows):

```bash
pnpm --filter @justfixit/jfx-lang cli keygen --out ./tmp-keys
pnpm --filter @justfixit/jfx-lang cli sign my-fix.jfx.json --private-key ./tmp-keys/jfx-dev-private.pem --out my-fix.signed.json
pnpm --filter @justfixit/jfx-lang cli verify my-fix.signed.json --trusted-key ./tmp-keys/jfx-dev-public.hex
```

---

## Quality Checklist

Before adding a new package:

- [ ] Conforms to `packages/jfx-lang/src/schema/jfx-package.schema.json` (each step uses `op`, not legacy `action`)
- [ ] `package_id` matches the filename (without `.json`)
- [ ] Uses only operations from the approved 52-operation JFX vocabulary
- [ ] Includes realistic `rollback.steps` and `verification.success_criteria`
- [ ] Submitted unsigned (`signatures.content_hash` only; no fake `vendor`/`platform` signatures)
