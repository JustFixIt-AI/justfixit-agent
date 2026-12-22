# Pending-signature JFX packages

Packages here are written and tested but **not signed**. They live outside
`fixtures/structured/` on purpose: `scripts/build-catalog.mjs` only indexes
`fixtures/structured/`, and `fixture_prevalidate.rs` requires every package in
`fixtures/structured/experimental/com.minecraft/` to verify against the
compiled-in trust anchor. Nothing here ships until a maintainer signs it.

## Promote a package
1. Review the package and its doc below.
2. Move `com.minecraft/<slug>.fix/` to `fixtures/structured/experimental/com.minecraft/`.
3. Sign with the production key per `scripts/resign-fixtures.mjs` (maintainer only).
4. Rebuild the catalog (`node scripts/build-catalog.mjs`), point
   `tests/pending_server_packages.rs` at the new path, run
   `cargo test -p justfixit-minecraft-native`.

## OS Catalog Remediation (`os-catalog-remediation/`, 133 unsigned packages)

`fixtures/pending-signature/os-catalog-remediation/` stages unsigned,
admission-compliant remediations of all 133 OS JFX 1.0 catalog packages from
`fixtures/structured/` without modifying signed production fixtures in place or
invoking Cloud KMS keys before maintainer review:

- **Relative layout:** Mirrors `fixtures/structured/` (`vendor/`, `community/`,
  `experimental/`) with all `signatures` blocks omitted so staged files cannot
  pass production trust-anchor loading prior to signing.
- **License & quality bar:** Every package carries `"license": "CC-BY-SA-4.0"`,
  fault-targeted `diagnostics.detection_rules` that do not trigger on healthy
  systems, meaningful `verification` (`verification_steps` with explicit
  `on_fail: "ABORT"` and non-disk `success_criteria`), and restorative rollback
  coverage (`VAL-02`).
- **Remediated `1.1.0` releases:** Eight superseded packages bump to `1.1.0`
  (`1.1.0.jfx`): `experimental/com.generic/linux-dns.fix`,
  `experimental/com.generic/dns-cache.flush` (removes destructive `netsh int ip
  reset`), `experimental/com.generic/slow-boot.optimize` (restores full registry
  rollback and honest scope), `community/com.justfixit.partner/adwcleaner.install`,
  `community/com.justfixit.partner/malwarebytes.install-ready`,
  `community/com.justfixit.browser/hijack-proxy.reset`,
  `community/com.justfixit.browser/chrome-policies.unhijack`, and
  `community/com.justfixit.browser/edge-policies.unhijack`.

### Verification (unsigned staged packages)
```bash
node scripts/ci/check-catalog-quality.mjs \
  --dir fixtures/pending-signature/os-catalog-remediation \
  --strict-no-baseline \
  --allow-unsigned \
  --require-jfx-lang

node scripts/verify-jfx-packages.mjs \
  --dir fixtures/pending-signature/os-catalog-remediation \
  --allow-unsigned \
  --rust --strict
```

### Stage 3B Cloud KMS Promotion Flow (Owner / Maintainer Only)
1. Review diffs between `fixtures/structured/` and
   `fixtures/pending-signature/os-catalog-remediation/`.
2. Copy approved remediated packages into `fixtures/structured/` (retiring or
   superseding prior `1.0.0.jfx` files where bumped to `1.1.0.jfx`).
3. Sign with the production Cloud KMS authority (`scripts/resign-fixtures.mjs` /
   hybrid v2 KMS signing) in the owner-approved Stage 3B promotion step.
4. Rebuild `fixtures/structured/catalog.json` / `downloads/catalog.json`
   (`node scripts/build-catalog.mjs`) and prune resolved exemptions in
   `scripts/ci/catalog-quality-baseline.json` to `0/0/0/0`.

## Batch 1: Minecraft dedicated server / Paper (2026-10-28, revised after the QA fails on 99d6ff78 and 062dfd93, and the QA round 3 gaps at 896c85bc)

All three run against a **server** directory (`DETECT_MC_DIR` returns the executor's instance path, so point the agent at the server root). Stop the server first.

**Gating:** every package checks for a real signal in `pre_flight` with `on_fail: ABORT`, using read-only executor ops added in this batch (`justfixit-minecraft-core/src/jfx_ops.rs`, with unit tests):
- `REQUIRE_FILE {path}` fails unless the path exists.
- `REQUIRE_LOG_MATCH {path, any_of, since_last?}` fails unless the file exists and contains one of the `||`-separated signatures. With `since_last`, only the text after the **last** occurrence of that marker counts. All three packages use `"Starting minecraft server"`, so an error from before a successful restart is ignored. If `since_last` is set and the marker is **absent**, the gate refuses: a log with no startup line can't be tied to the current run.
- `REQUIRE_PROPERTIES_INVALID {path, log?, log_any_of?, since_last?}` passes only if `server.properties` fails a basic parse: a non-comment line with no `=` or `:`, or a `server-port` that isn't a number from 1 to 65535. As a fallback, it also passes if the log shows one of `log_any_of` since the last start (used for the bind error, which a well-formed file with a wrong `server-ip` can cause).
- `REQUIRE_NBT_PARSES {path}` fails unless the file exists, gunzips and parses as one complete NBT root compound with no trailing bytes. `REQUIRE_NBT_PARSE_FAIL {path}` is the opposite: the file must exist and must NOT parse. Both use `flate2` (already a workspace dependency) plus a small structural NBT walker, `parse_gzip_nbt`.

`CHECK_FILE` and `CHECK_STRING` only *capture* a bool and never fail, so they can't gate. Because the gates are read-only, they also run in dry-run, so dry-run and apply refuse on the same missing precondition. A package with no signal aborts with no changes (`preflight_failed`, `changes_attempted = false`).

**Validate:** `JfxExecutor::validate_applicability(&pkg)` runs `pre_validate` (static checks), then the `pre_flight` phase forced into dry-run, so only read-only detection and gate ops run. It refuses a healthy server with the failing gate as the error and touches nothing on disk. The existing `pre_validate` is unchanged and stays static: it has no instance access. The repair orchestrator (`repair.rs`, `apply_fixes_*`) now calls `validate_applicability` on a separate dry-run executor after the signature and `pre_validate` checks, and before `execute`. A package that doesn't apply is reported as `SkippedPreflightFailed` with a `not applicable (pre_flight gate): …` error, and `execute` is never called.

**Undo** (`rollback.steps`, which also runs automatically when an apply step fails with `on_fail: ROLLBACK`) works like this:
- It starts with `REQUIRE_FILE` on the artifact it restores from. If there's nothing to restore, Undo fails.
- It removes only the files this package created. After Undo, the folder matches the original exactly (paths and SHA-256 of every file).

Test fixtures (all tracked; `.gitignore` has `!fixtures/**/*.log` because the global `*.log` rule used to drop them):
- Broken: `fixtures/minecraft-server-broken/<slug>/`
- Healthy: `fixtures/minecraft-server-healthy/<slug>/`

The level.dat fixtures are real gzip-NBT:
- `level.dat_old` is valid in both sets.
- The broken `level.dat` is a valid gzip-NBT cut off halfway.
- The healthy `level.dat` is valid. Its log has an old `Failed to load level.dat` before a restart, followed by `Done`.

Tests: `justfixit-minecraft-native/tests/pending_server_packages.rs`, 15 tests:
- broken: dry-run is a no-op, apply repairs, undo restores the exact tree
- healthy: dry-run and apply both abort; validate refuses healthy and accepts broken
- dry-run matches apply
- failed-apply residue
- undo with nothing to restore fails
- level.dat refusals: healthy level.dat; old error then `Done`; missing `_old`; `_old` that doesn't parse
- level.dat: real corrupt file gets repaired
- no startup marker in the log: refused for props (healthy file and broken file) and for plugins
- props: a well-formed file with only a load-error line is refused; a well-formed file with a bind error since the last start is repaired and undone exactly
- plugins: a normal pending `plugins/update` with a clean log, or with an `Ambiguous` error only before the last restart, is refused

### `com.minecraft.server-properties-corrupt.fix`: research MC-SV-013 (also MC-SV-003)
- **Gate (all required):**
  - `server.properties` exists
  - `logs/latest.log`, after the last `Starting minecraft server` (marker required), contains `Failed to load properties from file` or `Cannot assign requested address`
  - the file fails `REQUIRE_PROPERTIES_INVALID`, or the bind error is in the log since the last start
- **Fix:** copies the file to `server.properties.justfixit-backup`, then moves it to `server.properties.corrupt-aside`. The server writes defaults on next start (all custom settings reset; copy lines back from the backup). Risk: medium.
- **Undo:** requires the backup, copies it back, deletes `.corrupt-aside` and `.justfixit-backup`.

### `com.minecraft.server-level-dat-restore-old.fix`: research MC-SV-010
- **Gate (all required):**
  - `world/level.dat` exists and does **not** parse as gzip NBT
  - `world/level.dat_old` exists and **does** parse
  - `logs/latest.log`, after the last `Starting minecraft server`, contains `Failed to load level.dat`, `Couldn't load level.dat` or `restoring from level.dat_old`
- **Fix:** copies the damaged file to `world/level.dat.corrupt-backup`, then copies `level.dat_old` over `level.dat`. Risk: medium.
- **Undo:** requires the backup, copies it back, deletes `level.dat.corrupt-backup`.
- **Doesn't handle:** custom `level-name`.

### `com.minecraft.paper-plugins-update-stale.fix`: research MC-PL-005 (partial)
- **Gate:** `plugins/update` exists, and `logs/latest.log`, after the last start marker (marker required), contains `Ambiguous plugin name`. A normal pending update with a clean log is refused.
- **Fix:** renames it to `plugins/update.disabled-by-justfixit`, which keeps every file. Risk: low.
- **Undo:** requires the disabled folder and renames it back.

### Known limits
- If a backup name is already taken by the user, the executor saves the backup under a `.jfx-N` name. The automatic rollback after a failed apply follows that redirect. A standalone Undo in a later run only knows the authored path, so it fails safely and changes nothing.
- `parse_gzip_nbt` checks structure only (tag ids, lengths, complete root, no trailing bytes). A structurally valid `level.dat` with bad values counts as "parses". Zlib or uncompressed NBT counts as "does not parse" (Java `level.dat` is always gzip).
- The production repair pipeline (`repair.rs`) still calls the static `pre_validate`, then `execute`. `execute` runs the same pre-flight gates and returns `SkippedPreflightFailed` with no changes, so nothing acts on a healthy server. `validate_applicability` is the API to call when you want the refusal *before* execute.
- The basic properties parse is deliberately loose: Java's `Properties` also accepts a space as the separator, and those lines count as malformed here. That could only make the module *refuse* more, never act more.
- QA's original broken sets don't follow the layout: `leveldat` has no log and fake level.dat files, and `props` has `latest.log` at the server root. The repo fixtures replace them.

### Research patterns looked at but not built in this batch
- MC-SV-001 (EULA): the research says guide-only, because the user has to accept Mojang's EULA themselves and JFX
  has no consent op.
- MC-SV-002 / MC-SV-003 targeted edits, MC-PL-004 / MC-PL-006 (wrong or corrupt jar in plugins/), MC-SV-018
  (circular loading flag): these need new ops (a line-level properties edit, a plugin.yml-aware plugins scan, or a
  start-script JVM flag edit).
