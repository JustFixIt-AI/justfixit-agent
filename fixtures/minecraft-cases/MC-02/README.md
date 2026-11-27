# MC-02 — Forge mod inside a Fabric instance

## Broken state
Fabric instance (`.fabric/`, fabric_loader.properties) with two Fabric mods
and one Forge jar (`META-INF/mods.toml` only).

## Expected JFX fix
`loader-mismatch-forge-jar-in-fabric` / `minecraft-loader-mismatch-fix`:
quarantine the Forge jar out of `mods/`.

## Pass criteria
1. Scan reports `LoaderMismatch` (mixed fabric + forge metadata).
2. After Fix: only Fabric jars remain in `mods/`; rescan clean for loader mismatch.
3. Undo restores byte-for-byte via `sha256manifest.txt`.
