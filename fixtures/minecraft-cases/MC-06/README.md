# MC-06 — Minecraft 1.20.5+ configured for Java 17 (needs Java 21)

## Broken state
Instance is 1.20.5 (Mojang requires Java 21). `launcher_profiles.json` sets
`javaDir` to Temurin 17. Log/crash show `UnsupportedClassVersionError`
(class file 65.0 vs runtime 61.0).

## Expected JFX fix
`java-version` / `minecraft-java-version-fix` / `java-version-mismatch-mc-1-20`:
retarget the profile to a Java 21 runtime (do not change the machine default).

## Pass criteria
1. Scan reports `JavaVersion` (log/crash signatures).
2. After Fix: profile uses Java 21; rescan clean; game starts.
3. Undo restores byte-for-byte via `sha256manifest.txt`.

## Note
`JavaDetector::required_java_version` in-tree still maps 1.20.5 → 17 (only
1.21.10+ → 21). This fixture therefore relies on log/crash evidence until that
mapping is corrected; see WORKLOG.md.
