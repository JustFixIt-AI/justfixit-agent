# MC-03 — mod built for the wrong Minecraft version

## Broken state
Instance is 1.20.4; `iris` stub declares `minecraft: ~1.19.2`. Log contains
`Incompatible mods found` and `requires minecraft`.

## Expected JFX fix
`mod-version-mismatch-mc-1-20` / `minecraft-mod-version-updater`: replace iris
with a 1.20.4-compatible build, or quarantine the wrong-version jar.

## Pass criteria
1. Scan reports `VersionIncompatibility` (log signatures).
2. After Fix: rescan clean; game starts.
3. Undo restores byte-for-byte via `sha256manifest.txt`.
