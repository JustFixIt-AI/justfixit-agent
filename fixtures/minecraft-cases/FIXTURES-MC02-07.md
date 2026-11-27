# Minecraft QA fixtures MC-02..MC-07 (static stubs)

Self-contained fake Minecraft instance trees for the Mac Minecraft CI gate
(`qa:mac-minecraft` on a maintainer macOS runner).

Built and owned as a fixture slice by **Workers Nanny** (2026-10-17). Repair wires
the job; QA owns the gate; Claude cross-reviews MRs.

**Gate contract:** `expect.scan_categories` must be reported by the pre-fix scan. `expect.fixed_categories` must be absent from the post-Fix rescan, which sets aside the pre-fix `latest.log` and crash reports the way a relaunch would. A category listed in both means "detected before, gone after", which is the clean rescan each README asks for.

## Layout

| Dir | One-line summary |
|-----|------------------|
| `MC-02` | Forge `mods.toml` jar inside a Fabric instance |
| `MC-03` | Mod built for 1.19.2 on a 1.20.4 instance |
| `MC-04` | Two `sodium` jars at different versions |
| `MC-05` | One 0-byte jar + one truncated zip |
| `MC-06` | 1.20.5 profile pointed at Java 17 (needs 21) |
| `MC-07` | Truncated `config/sodium-options.json` → load crash (crash-log detection) |

**MC-08** (user-owned `mods.backup` / `mods.jfx-safe-mode` collision) already
exists as unit coverage in
`packages/local-agent/crates/justfixit-minecraft-native/src/repair.rs`
— not duplicated here.

Each fixture directory is a probe-able instance (`mods/` or `versions/` present),
matching `InstanceDetector::probe_instance`. Every fixture has:

- `README.md` — broken state, expected JFX fix, pass criteria
- `sha256manifest.txt` — sha256 of every file under `instance/`, including `.gitkeep` placeholders (Undo
  byte-for-byte check)
- Synthetic stub jars only (see generator)

## Generator

There is no separate generator for these cases. The stub jars are committed as static,
deterministic files and verified by each case's `sha256manifest.txt` (paths relative to
`<ID>/instance/`). The single fixture builder for this directory is `build_fixtures.py`
(from the `qa:mac-minecraft` gate MR); fold MC-02..MC-07 into it if they ever need regenerating.
The old flywheel MC-01 is not carried here: the gate's MC-01 (cloth-config) and `BROKEN-BASE/`
replace it.

Layout follows the gate contract: `<ID>/case.json` + `<ID>/instance/`.

## Pass criteria (every fixture)

1. **Scan** surfaces the intended issue category.
2. **Fix** then **rescan clean**; game would start (loader/JVM accept the tree).
3. **Undo** restores the tree byte-for-byte against `sha256manifest.txt`.

## Related existing fixture

`fixtures/minecraft-broken/` — older combined demo (create→flywheel missing +
Forge JEI in Fabric + mixin crash). MC-01..07 split that into one-problem
instances for the clean-profile gate.

Full research / options rejected / next steps: see `WORKLOG.md` in this directory
(and the MR description). Nothing chat-only.
