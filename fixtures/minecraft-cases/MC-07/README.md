# MC-07 — truncated sodium-options.json crashes the client at load

## Broken state
`config/sodium-options.json` is truncated JSON (the only malformed file;
`config/cloth-config.toml` is valid). `latest.log` and the crash report show the
JSON parse failure in Sodium's config load.

## What is exercised
The scanner does not parse `config/` files today. Detection is from the crash
report / `latest.log` (`crash_detected`), not from validating the JSON itself.

## Expected JFX fix
`sodium-options-corrupt` pattern: quarantine the broken file (backup kept) so
Sodium regenerates defaults.

## Pass criteria
1. Scan reports `crash_detected` (crash report names sodium-options.json).
2. After Fix: rescan clean (gate: `expect.fixed_categories` must be absent).
3. Undo restores byte-for-byte via `sha256manifest.txt`.
