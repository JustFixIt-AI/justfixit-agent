# MC-04 — two copies of the same mod at different versions

## Broken state
`sodium-0.5.3.jar` and `sodium-0.5.8.jar` both declare id `sodium`. Log has
`Duplicate mod`.

## Expected JFX fix
`duplicate-mods` / `duplicate-mod-ids`: keep the newer jar, quarantine the older.

## Pass criteria
1. Scan reports `ModConflict` (Duplicate mod log signature).
2. After Fix: one sodium jar remains; rescan clean.
3. Undo restores byte-for-byte via `sha256manifest.txt`.
