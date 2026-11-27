# MC-05 — corrupt jars (zero bytes + truncated zip)

## Broken state
`entityculling-1.6.2.jar` is 0 bytes. `ferritecore-6.0.1.jar` is a truncated
ZIP (local header only, no central directory). One healthy Fabric stub remains.

## Expected JFX fix
Quarantine or delete the corrupt jars (`version-jar-corrupt` pattern / Safe Mode
edge). Healthy mods stay.

## Pass criteria
1. Scan reports `crash_detected` from the crash report (ZipException on the corrupt jars).
2. After Fix: corrupt jars gone from `mods/`; rescan clean; game starts.
3. Undo restores byte-for-byte via `sha256manifest.txt`.
