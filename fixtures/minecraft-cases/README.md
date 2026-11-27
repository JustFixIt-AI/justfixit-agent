# Minecraft gate cases

`scripts/qa/mac-minecraft-gate.sh` (CI job `qa:mac-minecraft`) finds fixtures here **by case ID**.
IDs are QA's fixture IDs:

| ID | Scenario | Driven by |
|---|---|---|
| MC-01 | Fabric 1.20.4: mod requires cloth-config, cloth-config missing (resolve from Modrinth `2deYQULk`, 13.0.138+fabric) | `mc01_missing_dependency_resolved` |
| MC-01N | negative: required dep `jfx-no-such-dep-7f3a` has no Modrinth project → NothingResolved / nothing_fixed | `mc01n_unresolvable_dependency_nothing_fixed` |
| MC-02 | Forge mod in a Fabric instance | `fixture_case` (fixture: Workers Nanny's MR) |
| MC-03 | mod for the wrong MC version | `fixture_case` (fixture: Workers Nanny's MR) |
| MC-04 | duplicate mod versions | `fixture_case` (fixture: Workers Nanny's MR) |
| MC-05 | corrupt jar (zero bytes / broken zip) | `fixture_case` (fixture: Workers Nanny's MR) |
| MC-06 | Java 17 for MC 1.20.5+ (needs 21) | `fixture_case` (fixture: Workers Nanny's MR) |
| MC-07 | broken `config/` file | `fixture_case` (fixture: Workers Nanny's MR) |
| MC-08 | mods.backup / mods.jfx-safe-mode edge cases | `mc08a`..`mc08d` (edge entries created by the test) |

`BROKEN-BASE/` (not a QA case ID, never auto-discovered) holds the old flywheel MC-01 instance
(`fixtures/minecraft-broken`) that SAFE-MODE, UNDO and SAME-SECOND still use.

The Paper server/plugin cases `FX-SV-01`, `FX-SV-02` and `FX-PL-03`..`FX-PL-05`, their `PAPER-BED.md`
and their jar builder are NOT part of this gate. They moved to the separate `qa:paper-minecraft` MR
(runner tag `jfx-paper-bed`), which lands them in this directory as `FX-*/`, `PAPER-BED.md`,
`build_paper_fixtures.py` and `SHA256SUMS.paper`. This gate only auto-discovers `MC-*`.

Tests live in `packages/local-agent/crates/justfixit-agent/tests/mac_minecraft_gate.rs`.

## Layout

```
fixtures/minecraft-cases/<ID>/
  case.json      required
  instance/      the Minecraft instance to copy (unless case.json names another path)
```

`case.json`:

```json
{
  "id": "MC-02",
  "title": "Forge mod in a Fabric instance",
  "instance": "fixtures/minecraft-cases/MC-02/instance",
  "expect": {
    "scan_categories": ["loader_mismatch"],
    "fixed_categories": ["loader_mismatch"]
  }
}
```

- `instance` is relative to the repo root; omit it to use `<ID>/instance/`.
- `expect.scan_categories`: the scan (`minecraft_scan_issues`) must report each of these `category`
  values (snake_case `IssueCategory`, e.g. `missing_dependency`, `loader_mismatch`,
  `version_incompatibility`, `java_version`, `mod_conflict`, `crash_detected`).
- `expect.fixed_categories`: after Apply, a rescan must report none of these.
- The generic case also requires Apply status `success` and an Undo that restores the instance byte
  for byte.

A requested case without `case.json` is reported **FAIL** (never PENDING or PASS). A new `MC-NN` directory with a
`case.json` is picked up automatically.

### Optional case.json fields (MC-01 / MC-01N)

- `driver`: the dedicated test that runs the case (informational; the gate maps IDs in `testname()`).
- `stage.keep_latest_log: true`: keep the fixture's `logs/latest.log` when staging (default: deleted).
- `expect.scan_names`, `expect.fix`, `expect.undo`, `todo`, `notes`, `fixture_build`: the case's
  detailed assertions, read by its dedicated test. MC-01 asserts on `per_package[]` + the resolution,
  **not** on the top-level Apply `status` string; that overrides the generic "Apply status `success`" rule.

Reconciled from QA's `mc01-replacement.md` (`id, title, platform, profile, files, expected`):
`files[]` with `content` / `build` / `content_file` → materialised under `<ID>/instance/`;
`platform` (macos/arm64, `qa:mac-minecraft`, no launch) and `profile` → implicit for this gate;
`expected.pre_scan` → `expect.scan_categories` (snake_case `missing_dependency`) + `expect.scan_names`;
`expected.rescan` → `expect.fixed_categories` / `expect.rescan_*`; categories are snake_case like the IPC.

### Fixture jars

`build_fixtures.py` (Python stdlib only, fixed zip timestamps) writes every fixture jar into its case
directory; `SHA256SUMS` pins them. Check: `python3 build_fixtures.py && shasum -a 256 -c SHA256SUMS`.
`.gitignore` here re-includes `*/instance/logs/latest.log` (the root ignores `*.log`).
