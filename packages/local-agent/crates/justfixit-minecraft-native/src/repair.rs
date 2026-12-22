//! JFX-package-driven Minecraft repair logic.
//!
//! Extracted from the `justfixit-minecraft` binary crate (RC audit P0-1)
//! so the agent can call it library-style.
//!
//! Contents:
//! - The 7 embedded JFX packages (compile-time `include_str!`).
//! - Issue → package selection (`select_jfx_packages`).
//! - JFX JSON parsing (`parse_jfx_package`).
//! - Ed25519 signature verification (RC audit P0-2, fail-closed).
//! - The native-op handler [`MinecraftRepairOps`] (formerly
//!   `MinecraftNativeOpHandler` in the binary).
//! - A new [`apply_fixes`] orchestrator that wraps select → parse → verify →
//!   execute and returns a structured [`RepairOutcome`].

use crate::dep_resolver::{DepResolver, DepResolverConfig};
use crate::java_detector::JavaDetector;
use crate::{NativeArchiveReader, NativeFileSystem};
use justfixit_minecraft_core::jfx_executor::{
  ExecutionOutcome, JfxExecutor, JfxPackageSpec, JfxStep, NativeOpHandler, OnFail, StepStatus,
};
use justfixit_minecraft_core::jfx_ops::{JfxError, JfxValue};
use justfixit_minecraft_core::mod_scanner::ModScanner;
use justfixit_minecraft_core::mod_version_updater::{LoaderType, ModVersionChecker};
use justfixit_minecraft_core::{FileSystem, IssueCategory};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// Embedded JFX packages (compile-time)
// ---------------------------------------------------------------------------
//
// Fixture paths resolve from this file (`crates/justfixit-minecraft-native/
// src/repair.rs`) up 5 levels to the repo root, then into `fixtures/`.

pub const JFX_JVM_MEMORY: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/jvm-memory-tuner.fix/1.0.0.jfx"
);
pub const JFX_MISSING_DEP: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/missing-dependency.fix/1.0.0.jfx"
);
pub const JFX_LOADER_MISMATCH: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/loader-mismatch.fix/1.0.0.jfx"
);
pub const JFX_JAVA_VERSION: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/java-version.fix/1.0.0.jfx"
);
pub const JFX_MOD_UPDATER: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/mod-version-updater.fix/1.0.0.jfx"
);
pub const JFX_CORRUPT_WORLD: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/corrupt-world.fix/1.0.0.jfx"
);
pub const JFX_SHADER_CRASH: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/shader-crash.fix/1.0.0.jfx"
);
pub const JFX_DUPLICATE_MODS: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/duplicate-mods.fix/1.0.0.jfx"
);
pub const JFX_LAUNCHER_PROFILE: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/launcher-profile.fix/1.0.0.jfx"
);
pub const JFX_RESOURCE_PACK: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/resource-pack.fix/1.0.0.jfx"
);
pub const JFX_CORRUPT_OPTIONS: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/corrupt-options-txt.fix/1.0.0.jfx"
);
pub const JFX_CORRUPT_SERVERS_DAT: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/corrupt-servers-dat.fix/1.0.0.jfx"
);
pub const JFX_CORRUPT_USERCACHE: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/corrupt-usercache-json.fix/1.0.0.jfx"
);
pub const JFX_CORRUPT_REALMS: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/corrupt-realms-persistence.fix/1.0.0.jfx"
);
pub const JFX_WORLD_LOCK_STALE: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/world-lock-stale.fix/1.0.0.jfx"
);
pub const JFX_CORRUPT_HOTBAR: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/corrupt-hotbar-nbt.fix/1.0.0.jfx"
);
pub const JFX_LWJGL_MISSING: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/lwjgl-missing.fix/1.0.0.jfx"
);
pub const JFX_OPENAL_MISSING: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/openal-missing.fix/1.0.0.jfx"
);
pub const JFX_AUTH_UNREACHABLE: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/authentication-server-unreachable.fix/1.0.0.jfx"
);
pub const JFX_FORGE_VERSION_MISMATCH: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/forge-version-mismatch.fix/1.0.0.jfx"
);
pub const JFX_FABRIC_LOADER_INCOMPAT: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/fabric-loader-incompatible.fix/1.0.0.jfx"
);
pub const JFX_FABRIC_API_MISMATCH: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/fabric-api-version-mismatch.fix/1.0.0.jfx"
);
pub const JFX_QUILT_CONFLICT: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/quilt-loader-conflict.fix/1.0.0.jfx"
);
pub const JFX_COREMODS_CONFLICT: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/coremods-conflict.fix/1.0.0.jfx"
);
pub const JFX_OPTIFINE_CRASH: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/optifine-crash.fix/1.0.0.jfx"
);
pub const JFX_SODIUM_INCOMPAT: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/sodium-incompatibility.fix/1.0.0.jfx"
);
pub const JFX_IRIS_SHADER: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/iris-shader-conflict.fix/1.0.0.jfx"
);
pub const JFX_GC_PAUSE: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/gc-pause-optimization.fix/1.0.0.jfx"
);
pub const JFX_STARTUP_MEMORY: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/startup-memory-allocation.fix/1.0.0.jfx"
);
pub const JFX_LOGS_DISK_BLOAT: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/logs-disk-bloat.fix/1.0.0.jfx"
);
pub const JFX_JVM_CANNOT_CREATE_VM: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/jvm-cannot-create-vm.fix/1.0.0.jfx"
);
pub const JFX_JVM_METASPACE_EXHAUSTION: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/jvm-metaspace-exhaustion.fix/1.0.0.jfx"
);
pub const JFX_JVM_STACK_OVERFLOW: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/jvm-stack-overflow.fix/1.0.0.jfx"
);
pub const JFX_JVM_LEGACY_GC_FLAGS: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/jvm-legacy-gc-flags.fix/1.0.0.jfx"
);
pub const JFX_JVM_HEADLESS_MISCONFIG: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/jvm-headless-misconfig.fix/1.0.0.jfx"
);
pub const JFX_JAVA_RUNTIME_DIR_CORRUPT: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/java-runtime-dir-corrupt.fix/1.0.0.jfx"
);
pub const JFX_JVM_D3D_RENDER_FLAG: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/jvm-d3d-render-flag.fix/1.0.0.jfx"
);
pub const JFX_JVM_FILE_ENCODING: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/jvm-file-encoding.fix/1.0.0.jfx"
);
pub const JFX_JVM_LARGE_PAGES_CRASH: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/jvm-large-pages-crash.fix/1.0.0.jfx"
);
pub const JFX_JVM_DEBUG_FLAGS_LEFTOVER: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/jvm-debug-flags-leftover.fix/1.0.0.jfx"
);
pub const JFX_LAUNCHER_ACCOUNTS_CORRUPT: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/launcher-accounts-corrupt.fix/1.0.0.jfx"
);
pub const JFX_LAUNCHER_SETTINGS_CORRUPT: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/launcher-settings-corrupt.fix/1.0.0.jfx"
);
pub const JFX_OPTIONSSHADERS_CORRUPT: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/optionsshaders-corrupt.fix/1.0.0.jfx"
);
pub const JFX_OPTIONSOF_CORRUPT: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/optionsof-corrupt.fix/1.0.0.jfx"
);
pub const JFX_SODIUM_OPTIONS_CORRUPT: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/sodium-options-corrupt.fix/1.0.0.jfx"
);
pub const JFX_IRIS_PROPERTIES_CORRUPT: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/iris-properties-corrupt.fix/1.0.0.jfx"
);
pub const JFX_FORGE_CLIENT_CONFIG_RESET: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/forge-client-config-reset.fix/1.0.0.jfx"
);
pub const JFX_NEOFORGE_CLIENT_CONFIG_RESET: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/neoforge-client-config-reset.fix/1.0.0.jfx"
);
pub const JFX_FABRIC_DEPENDENCY_OVERRIDES_CORRUPT: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/fabric-dependency-overrides-corrupt.fix/1.0.0.jfx"
);
pub const JFX_SKIN_CACHE_CORRUPT: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/skin-cache-corrupt.fix/1.0.0.jfx"
);
pub const JFX_RESOURCEPACK_DANGLING_REFERENCE: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/resourcepack-dangling-reference.fix/1.0.0.jfx"
);
pub const JFX_SERVER_RESOURCE_PACK_CACHE: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/server-resource-pack-cache.fix/1.0.0.jfx"
);
pub const JFX_USERNAMECACHE_CORRUPT: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/usernamecache-corrupt.fix/1.0.0.jfx"
);
pub const JFX_SAVES_DIR_MISSING: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/saves-dir-missing.fix/1.0.0.jfx"
);
pub const JFX_CORRUPT_WORLD_RENAME_ASIDE: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/corrupt-world-rename-aside.fix/1.0.0.jfx"
);
pub const JFX_VERSION_JSON_CORRUPT: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/version-json-corrupt.fix/1.0.0.jfx"
);
pub const JFX_VERSION_JAR_CORRUPT: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/version-jar-corrupt.fix/1.0.0.jfx"
);
pub const JFX_MOD_CRASH_BISECT: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/mod-crash-bisect.fix/1.0.0.jfx"
);
pub const JFX_MOD_WRONG_VERSION_REPLACE: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/mod-wrong-version-replace.fix/1.0.0.jfx"
);
pub const JFX_MODS_SAFE_MODE: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/mods-safe-mode.fix/1.0.0.jfx"
);
pub const JFX_MODS_FOLDER_MISSING: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/mods-folder-missing.fix/1.0.0.jfx"
);
pub const JFX_FABRIC_REMAP_CACHE_CORRUPT: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/fabric-remap-cache-corrupt.fix/1.0.0.jfx"
);
pub const JFX_GRAPHICS_PRESET_POTATO: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/graphics-preset-potato.fix/1.0.0.jfx"
);
pub const JFX_RENDER_DISTANCE_REDUCE: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/render-distance-reduce.fix/1.0.0.jfx"
);
pub const JFX_PARTICLES_MINIMAL: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/particles-minimal.fix/1.0.0.jfx"
);
pub const JFX_CLOUDS_OFF: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/clouds-off.fix/1.0.0.jfx"
);
pub const JFX_MIPMAP_ZERO: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/mipmap-zero.fix/1.0.0.jfx"
);
pub const JFX_VSYNC_OFF: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/vsync-off.fix/1.0.0.jfx"
);
pub const JFX_FULLSCREEN_WINDOWED_RESET: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/fullscreen-windowed-reset.fix/1.0.0.jfx"
);
pub const JFX_GUI_SCALE_AUTO: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/gui-scale-auto.fix/1.0.0.jfx"
);
pub const JFX_MAX_FPS_CAP: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/max-fps-cap.fix/1.0.0.jfx"
);
pub const JFX_CHUNK_RENDER_LITE: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/chunk-render-lite.fix/1.0.0.jfx"
);
pub const JFX_AUDIO_DEVICE_RESET: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/audio-device-reset.fix/1.0.0.jfx"
);
pub const JFX_LANGUAGE_RESET: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/language-reset.fix/1.0.0.jfx"
);
pub const JFX_NARRATOR_DISABLE: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/narrator-disable.fix/1.0.0.jfx"
);
pub const JFX_CHAT_VISIBILITY_RESET: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/chat-visibility-reset.fix/1.0.0.jfx"
);
pub const JFX_MOUSE_SENSITIVITY_RESET: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/mouse-sensitivity-reset.fix/1.0.0.jfx"
);
pub const JFX_KEYBIND_RESET_DEFAULTS: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/keybind-reset-defaults.fix/1.0.0.jfx"
);
pub const JFX_TOUCHSCREEN_MODE_OFF: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/touchscreen-mode-off.fix/1.0.0.jfx"
);
pub const JFX_FOV_RESET: &str = include_str!(
  "../../../../../fixtures/minecraft-dsl/experimental/com.minecraft/fov-reset.fix/1.0.0.jfx"
);

// ---------------------------------------------------------------------------
// Issue-to-package mapping
// ---------------------------------------------------------------------------

pub fn select_jfx_packages(issue: &justfixit_minecraft_core::DiagnosticIssue) -> Vec<&'static str> {
  match issue.category {
    IssueCategory::OutOfMemory => vec![JFX_JVM_MEMORY],
    IssueCategory::MissingDependency => vec![JFX_MISSING_DEP],
    IssueCategory::JavaVersion => vec![JFX_JAVA_VERSION],
    IssueCategory::ModConflict => vec![JFX_DUPLICATE_MODS],
    IssueCategory::MixinConflict => vec![JFX_LOADER_MISMATCH],
    IssueCategory::LoaderMismatch => vec![JFX_LOADER_MISMATCH],
    IssueCategory::VersionIncompatibility => vec![JFX_MOD_UPDATER],
    IssueCategory::CrashDetected => {
      let d = &issue.description;
      let mut pkgs = vec![];
      if d.contains("Could not reserve enough space") {
        // JVM refused to start (Xmx above physical RAM) — retune, don't OOM-tune.
        pkgs.push(JFX_STARTUP_MEMORY);
      } else if d.contains("OutOfMemoryError: Metaspace") {
        pkgs.push(JFX_JVM_METASPACE_EXHAUSTION);
      } else if d.contains("OutOfMemoryError") {
        pkgs.push(JFX_JVM_MEMORY);
      } else if d.contains("Could not create the Java Virtual Machine")
        || d.contains("Error occurred during initialization of VM")
        || d.contains("Unrecognized option")
      {
        pkgs.push(JFX_JVM_CANNOT_CREATE_VM);
      }
      if d.contains("UseConcMarkSweepGC")
        || d.contains("CMSIncrementalMode")
        || d.contains("UseParNewGC")
        || d.contains("Unrecognized VM option")
      {
        pkgs.push(JFX_JVM_LEGACY_GC_FLAGS);
      }
      if d.contains("StackOverflowError") {
        pkgs.push(JFX_JVM_STACK_OVERFLOW);
      }
      if d.contains("HeadlessException") {
        pkgs.push(JFX_JVM_HEADLESS_MISCONFIG);
      }
      if d.contains("jvm.cfg")
        || d.contains("could not find java.dll")
        || d.contains("java.lang.module.FindException")
      {
        pkgs.push(JFX_JAVA_RUNTIME_DIR_CORRUPT);
      }
      if d.contains("Direct3D") || d.contains("sun.java2d") {
        pkgs.push(JFX_JVM_D3D_RENDER_FLAG);
      }
      if d.contains("MalformedInputException") || d.contains("UnmappableCharacterException") {
        pkgs.push(JFX_JVM_FILE_ENCODING);
      }
      if d.contains("Failed to reserve shared memory") || d.contains("UseLargePages") {
        pkgs.push(JFX_JVM_LARGE_PAGES_CRASH);
      }
      if d.contains("Listening for transport dt_socket") || d.contains("agentlib:jdwp") {
        pkgs.push(JFX_JVM_DEBUG_FLAGS_LEFTOVER);
      }
      if d.contains("Can't keep up") || d.contains("Running behind") {
        pkgs.push(JFX_GC_PAUSE);
        // Client render load is often the real culprit on low-end machines —
        // offer the low-graphics presets alongside GC tuning.
        pkgs.push(JFX_GRAPHICS_PRESET_POTATO);
        pkgs.push(JFX_RENDER_DISTANCE_REDUCE);
      }
      if d.contains("MixinApplyError") {
        pkgs.push(JFX_LOADER_MISMATCH);
      }
      if d.contains("coremod") || d.contains("Mixin apply failed") {
        pkgs.push(JFX_COREMODS_CONFLICT);
      }
      if d.contains("Mixin") || d.contains("FML") {
        // Broad modded-crash markers — offer the "run without mods" triage too.
        pkgs.push(JFX_MODS_SAFE_MODE);
      }
      if d.contains("level.dat")
        || d.contains("Failed to load world")
        || d.contains("Compressed NBT")
        || d.contains("Exception reading")
      {
        // Restore-from-backup first; quarantine-rename as the fallback option.
        pkgs.push(JFX_CORRUPT_WORLD);
        pkgs.push(JFX_CORRUPT_WORLD_RENAME_ASIDE);
      }
      if d.contains("optionsshaders") {
        // Settings-file corruption beats mod-level shader fixes.
        pkgs.push(JFX_OPTIONSSHADERS_CORRUPT);
      } else if d.contains("optionsof") {
        pkgs.push(JFX_OPTIONSOF_CORRUPT);
      } else if d.contains("iris.properties") {
        pkgs.push(JFX_IRIS_PROPERTIES_CORRUPT);
      } else if d.contains("optifine") || d.contains("OptiFine") {
        // OptiFine-specific crash beats the generic shader disable.
        pkgs.push(JFX_OPTIFINE_CRASH);
      } else if d.contains("irisshaders") || d.contains("Iris") {
        pkgs.push(JFX_IRIS_SHADER);
      } else if d.contains("shader") || d.contains("Shader") || d.contains("ShaderException") {
        pkgs.push(JFX_SHADER_CRASH);
      }
      if d.contains("sodium-options") {
        pkgs.push(JFX_SODIUM_OPTIONS_CORRUPT);
      } else if d.contains("sodium") || d.contains("Indium") {
        pkgs.push(JFX_SODIUM_INCOMPAT);
      }
      if d.contains("Missing or unsupported mandatory dependencies") {
        pkgs.push(JFX_FORGE_VERSION_MISMATCH);
      }
      if d.contains("fabric_loader_dependencies") {
        pkgs.push(JFX_FABRIC_DEPENDENCY_OVERRIDES_CORRUPT);
      } else if d.contains("requires any version of fabric") {
        pkgs.push(JFX_FABRIC_API_MISMATCH);
      } else if d.contains("fabricloader")
        || (d.contains("Incompatible mods found") && d.contains("fabric"))
      {
        pkgs.push(JFX_FABRIC_LOADER_INCOMPAT);
      }
      if d.contains("Error remapping mods") || d.contains("RemapException") {
        pkgs.push(JFX_FABRIC_REMAP_CACHE_CORRUPT);
      }
      if d.contains("quilt") || d.contains("Quilt") {
        pkgs.push(JFX_QUILT_CONFLICT);
      }
      if d.contains("Duplicate") && d.contains("mod") {
        pkgs.push(JFX_DUPLICATE_MODS);
      }
      if d.contains("UnsatisfiedLinkError") || d.contains("lwjgl") {
        pkgs.push(JFX_LWJGL_MISSING);
      }
      if d.contains("OpenAL") {
        pkgs.push(JFX_OPENAL_MISSING);
      }
      if d.contains("options.txt") {
        pkgs.push(JFX_CORRUPT_OPTIONS);
      }
      if d.contains("servers.dat") {
        pkgs.push(JFX_CORRUPT_SERVERS_DAT);
      }
      if d.contains("usercache.json") {
        pkgs.push(JFX_CORRUPT_USERCACHE);
      }
      if d.contains("realms_persistence") {
        pkgs.push(JFX_CORRUPT_REALMS);
      }
      if d.contains("session.lock") || d.contains("session lock") || d.contains("already open") {
        pkgs.push(JFX_WORLD_LOCK_STALE);
      }
      if d.contains("hotbar.nbt") {
        pkgs.push(JFX_CORRUPT_HOTBAR);
      }
      if d.contains("launcher_profiles") {
        pkgs.push(JFX_LAUNCHER_PROFILE);
      }
      if d.contains("Failed to load resource pack") || d.contains("ResourcePackManager") {
        pkgs.push(JFX_RESOURCE_PACK);
      }
      if d.contains("authentication servers") || d.contains("Failed to login") {
        pkgs.push(JFX_AUTH_UNREACHABLE);
      }
      if d.contains("not enough space on the disk") || d.contains("No space left on device") {
        pkgs.push(JFX_LOGS_DISK_BLOAT);
      }
      if d.contains("launcher_accounts")
        || d.contains("expired credentials")
        || d.contains("Invalid session")
        || d.contains("Failed to refresh account")
      {
        pkgs.push(JFX_LAUNCHER_ACCOUNTS_CORRUPT);
      }
      if d.contains("launcher_settings") {
        pkgs.push(JFX_LAUNCHER_SETTINGS_CORRUPT);
      }
      // neoforge-client.toml contains "forge-client.toml" as a substring — check it first.
      if d.contains("neoforge-client.toml") {
        pkgs.push(JFX_NEOFORGE_CLIENT_CONFIG_RESET);
      } else if d.contains("forge-client.toml") {
        pkgs.push(JFX_FORGE_CLIENT_CONFIG_RESET);
      }
      if d.contains("Failed to load skin") || d.contains("InsecureTextureException") {
        pkgs.push(JFX_SKIN_CACHE_CORRUPT);
      }
      if d.contains("Removed resource pack") || d.contains("Unknown pack") {
        pkgs.push(JFX_RESOURCEPACK_DANGLING_REFERENCE);
      }
      if d.contains("Failed to download resource pack") || d.contains("server-resource-packs") {
        pkgs.push(JFX_SERVER_RESOURCE_PACK_CACHE);
      }
      if d.contains("usernamecache") {
        pkgs.push(JFX_USERNAMECACHE_CORRUPT);
      }
      if d.contains("NoSuchFileException") && d.contains("saves") {
        pkgs.push(JFX_SAVES_DIR_MISSING);
      }
      if d.contains("Couldn't load version") || d.contains("JsonSyntaxException") {
        pkgs.push(JFX_VERSION_JSON_CORRUPT);
      }
      if d.contains("Invalid or corrupt jarfile")
        || d.contains("ZipException")
        || d.contains("zip END header not found")
      {
        pkgs.push(JFX_VERSION_JAR_CORRUPT);
      }
      if d.contains("Problematic frame")
        || d.contains("NullPointerException")
        || d.contains("ArrayIndexOutOfBoundsException")
      {
        pkgs.push(JFX_MOD_CRASH_BISECT);
      }
      if d.contains("requires minecraft version") || d.contains("Mod requires") {
        pkgs.push(JFX_MOD_WRONG_VERSION_REPLACE);
      }
      if d.contains("Failed to list") && d.contains("mods") {
        pkgs.push(JFX_MODS_FOLDER_MISSING);
      }
      if d.contains("texture atlas") || d.contains("Preparing texture map") {
        pkgs.push(JFX_MIPMAP_ZERO);
      }
      if d.contains("Failed to create window") {
        pkgs.push(JFX_FULLSCREEN_WINDOWED_RESET);
      }
      if d.contains("Failed to open sound device") {
        pkgs.push(JFX_AUDIO_DEVICE_RESET);
      }
      pkgs
    }
    IssueCategory::UnsupportedEdition => vec![],
  }
}

// ---------------------------------------------------------------------------
// JFX JSON parsing
// ---------------------------------------------------------------------------

pub fn parse_jfx_package(json_str: &str) -> Result<JfxPackageSpec, String> {
  let raw: serde_json::Value =
    serde_json::from_str(json_str).map_err(|e| format!("JFX parse error: {e}"))?;

  let jfx_version = raw["jfx_version"].as_str().unwrap_or("1.0").to_string();
  let package_id = raw["package_id"].as_str().unwrap_or("unknown").to_string();
  let version = raw["version"].as_str().unwrap_or("0.0.0").to_string();
  let metadata = raw["metadata"].clone();
  let signatures = raw["signatures"].clone();

  let pre_flight = parse_steps(&raw["execution"]["pre_flight"])?;
  let steps = parse_steps(&raw["execution"]["steps"])?;
  let post_flight = parse_steps(&raw["execution"]["post_flight"])?;
  let rollback = parse_steps(&raw["rollback"]["steps"])?;
  let verification = parse_steps(&raw["verification"]["steps"])?;

  Ok(JfxPackageSpec {
    jfx_version,
    package_id,
    version,
    metadata,
    signatures,
    pre_flight,
    steps,
    post_flight,
    rollback,
    verification,
  })
}

pub fn parse_steps(val: &serde_json::Value) -> Result<Vec<JfxStep>, String> {
  let arr = match val.as_array() {
    Some(a) => a,
    None => return Ok(Vec::new()),
  };

  let mut steps = Vec::with_capacity(arr.len());
  for item in arr {
    let step_num = item["step"].as_u64().unwrap_or(0) as u32;
    let op = item["op"]
      .as_str()
      .ok_or_else(|| format!("step {step_num}: missing 'op' field"))?
      .to_string();

    let args = match item.get("args") {
      Some(serde_json::Value::Object(map)) => map
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string()))
        .collect(),
      _ => HashMap::new(),
    };

    let capture = item
      .get("capture")
      .and_then(|v| v.as_str())
      .map(|s| s.to_string());

    let on_fail = match item.get("on_fail").and_then(|v| v.as_str()) {
      Some("CONTINUE") => OnFail::Continue,
      Some("LOG_WARNING") => OnFail::LogWarning,
      Some("ABORT") => OnFail::Abort,
      _ => OnFail::Rollback,
    };

    steps.push(JfxStep {
      step: step_num,
      op,
      args,
      capture,
      on_fail,
    });
  }

  Ok(steps)
}

// ---------------------------------------------------------------------------
// Signature verification (Ed25519 over package.signatures.content_hash)
// ---------------------------------------------------------------------------
//
// RC audit P0-2 (docs/audits/2026-05-28-RC-READINESS.md). Previously this
// returned true unconditionally — a Q&A-credibility / safety blocker called
// out in docs/audits/2026-05-25-minecraft.md and 2026-05-28-safety-layer.md.
//
// Current implementation:
//   1. Pick the platform signature, falling back to vendor.
//   2. Resolve the trusted Ed25519 public key (32-byte hex / 64 chars) via
//      the single trust resolver `justfixit_jfx::resolve_trusted_key`:
//      JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX env override > compiled-in channel
//      default (baked at build time so fresh installs verify with no setup).
//   3. Verify the signature over the package's declared content_hash.
//
// Fail-closed: any missing/invalid input returns false → the caller skips
// the package.
//
// Content-hash binding: the production gate ([`apply_fixes_with_key`])
// recomputes the canonical (RFC 8785) content hash of the package body and
// rejects if it does not match signatures.content_hash, via
// [`verify_signatures_with_body`]. This catches an attacker who substitutes
// the body but keeps the declared hash+signature — the Ed25519 check alone
// only proves the signer authorized the hash STRING. The recompute reuses
// `justfixit_jfx::recompute_content_hash` (single source of truth — the same
// canonicalizer the JFX loader and the TS producer use). See
// docs/architecture/SIGNATURE_CONTRACT.md.

/// Returns true iff the package carries a signature that verifies under
/// the resolved trust anchor (env override > compiled-in default).
pub fn verify_signatures(package: &JfxPackageSpec) -> bool {
  let trusted_key_hex = justfixit_jfx::resolve_trusted_key();
  verify_signatures_with_key(package, trusted_key_hex.as_deref())
}

/// Verify a package's signature AND bind its declared `content_hash` to the
/// actual package body.
///
/// `raw_body` is the full parsed JFX JSON (the same `serde_json::Value` the
/// package was parsed from). This recomputes the canonical content hash of the
/// body (with the `signatures` block removed) using the shared
/// `justfixit_jfx::recompute_content_hash` and rejects if it does not match the
/// declared `signatures.content_hash`, BEFORE the Ed25519 signature check.
/// Both must pass (defense in depth). Fail-closed: any mismatch or recompute
/// error returns false.
pub fn verify_signatures_with_body(
  package: &JfxPackageSpec,
  raw_body: &serde_json::Value,
  trusted_key_hex: Option<&str>,
) -> bool {
  let declared = match package
    .signatures
    .get("content_hash")
    .and_then(|v| v.as_str())
  {
    Some(h) => h,
    None => {
      tracing::error!(
        package_id = %package.package_id,
        "signature verification FAILED: signatures block has no content_hash"
      );
      return false;
    }
  };

  match justfixit_jfx::recompute_content_hash(raw_body) {
    Ok(recomputed) => {
      if recomputed != declared {
        tracing::error!(
          package_id = %package.package_id,
          "signature verification FAILED: content_hash does not match package content (body tampered)"
        );
        return false;
      }
    }
    Err(e) => {
      tracing::error!(
        package_id = %package.package_id,
        "signature verification FAILED: could not recompute content hash: {e}"
      );
      return false;
    }
  }

  verify_signatures_with_key(package, trusted_key_hex)
}

/// Testable inner verifier — accepts the trusted public key as input rather
/// than reading it from the environment.
pub fn verify_signatures_with_key(package: &JfxPackageSpec, trusted_key_hex: Option<&str>) -> bool {
  use ed25519_dalek::{Signature, VerifyingKey};
  use justfixit_types::WireJfxSignatures;

  // JfxPackageSpec.signatures is a raw serde_json::Value; parse it into the
  // wire-typed struct so we can pull vendor/platform/content_hash by name.
  let sigs: WireJfxSignatures = match serde_json::from_value(package.signatures.clone()) {
    Ok(s) => s,
    Err(e) => {
      tracing::error!(
        package_id = %package.package_id,
        "signature verification FAILED: signatures block malformed: {e}"
      );
      return false;
    }
  };

  // Enforce compiled-in and runtime signed revocation list before signature verification.
  match justfixit_jfx::check_effective_package_revocation(
    &package.package_id,
    &package.version,
    Some(&sigs.content_hash),
    None,
  ) {
    Ok(Some(hit)) => {
      tracing::error!(
        package_id = %hit.package_id,
        version = %hit.version,
        reason = %hit.reason,
        "signature verification FAILED: package is revoked"
      );
      return false;
    }
    Ok(None) => {}
    Err(e) => {
      tracing::error!(
        package_id = %package.package_id,
        error = %e,
        "signature verification FAILED: revocation check failed closed"
      );
      return false;
    }
  }

  // Prefer platform signature, fall back to vendor.
  let entry = sigs.platform.as_ref().or(sigs.vendor.as_ref());
  let Some(entry) = entry else {
    tracing::error!(
      package_id = %package.package_id,
      "signature verification FAILED: no platform or vendor signature on package"
    );
    return false;
  };

  let Some(key_hex) = trusted_key_hex else {
    // Configuration state (no production anchor in this build), not a crash:
    // WARN keeps it out of Sentry's error quota — it fires once per package.
    tracing::warn!(
      package_id = %package.package_id,
      "signature verification FAILED: no trusted public key resolved (env override unset, no compiled default)"
    );
    return false;
  };

  let Some(pk_bytes) = decode_hex_fixed::<32>(key_hex) else {
    tracing::error!(
      package_id = %package.package_id,
      "signature verification FAILED: trusted public key is not valid 32-byte hex"
    );
    return false;
  };

  let Some(sig_bytes) = decode_hex_fixed::<64>(&entry.signature) else {
    tracing::error!(
      package_id = %package.package_id,
      signer = %entry.signer,
      "signature verification FAILED: signature is not valid 64-byte hex"
    );
    return false;
  };

  let verifying_key = match VerifyingKey::from_bytes(&pk_bytes) {
    Ok(vk) => vk,
    Err(e) => {
      tracing::error!(
        package_id = %package.package_id,
        "signature verification FAILED: invalid public key: {e}"
      );
      return false;
    }
  };

  let signature = Signature::from_bytes(&sig_bytes);
  match verifying_key.verify_strict(sigs.content_hash.as_bytes(), &signature) {
    Ok(()) => {
      tracing::info!(
        package_id = %package.package_id,
        signer = %entry.signer,
        "signature verified"
      );
      true
    }
    Err(_) => {
      tracing::error!(
        package_id = %package.package_id,
        signer = %entry.signer,
        "signature verification FAILED: signature does not match content_hash under the trusted key"
      );
      false
    }
  }
}

/// Decode a hex string to exactly N bytes. Returns None on length mismatch or
/// invalid hex characters. Avoids pulling in the `hex` crate just for this.
pub(crate) fn decode_hex_fixed<const N: usize>(s: &str) -> Option<[u8; N]> {
  if s.len() != N * 2 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
    return None;
  }
  let mut out = [0u8; N];
  for i in 0..N {
    out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
  }
  Some(out)
}

// ---------------------------------------------------------------------------
// Native operation handler
// ---------------------------------------------------------------------------

/// Context variable `apply_fixes` seeds with the scan's missing-dependency
/// ids before a package that resolves dependencies runs (issue #1 follow-up).
pub const SCAN_MISSING_DEPS_VAR: &str = "_scan_missing_deps";
/// Counters set by `RESOLVE_MISSING_DEPS`.
///
/// How many ids it was asked to resolve, how many it installed, and how many
/// failed. `apply_fixes` reads the resolved count so a run that installed
/// nothing is not reported as a success.
pub const DEPS_REQUESTED_VAR: &str = "_deps_requested";
pub const DEPS_RESOLVED_VAR: &str = "_deps_resolved";
pub const DEPS_FAILED_VAR: &str = "_deps_failed";
/// Absolute paths a package changed (QA defect #6, MR !67 Defect B1).
///
/// The same context variable the JFX executor appends core file-op paths to
/// (e.g. `JSON_SET` on `launcher_profiles.json`); native handlers append the
/// exact jars they installed (`RESOLVE_MISSING_DEPS`) or swapped/sidelined
/// (`REPLACE_MISMATCHED_MODS`, `DISABLE_MISMATCHED_MODS`). `apply_fixes`
/// collects it after every package.
pub const DEPS_CHANGED_PATHS_VAR: &str = justfixit_minecraft_core::jfx_executor::CHANGED_PATHS_VAR;

/// Display form of a path, for [`DEPS_CHANGED_PATHS_VAR`].
fn path_str(p: &Path) -> String {
  p.display().to_string()
}

/// Union, in order and without duplicates, of the missing-mod ids in `ctx`
/// (see `handle_resolve_deps`).
fn missing_ids_from_context(ctx: &HashMap<String, JfxValue>) -> Vec<String> {
  let mut out: Vec<String> = Vec::new();
  for key in [
    "missing_mods",
    justfixit_minecraft_core::jfx_ops::CRASH_MISSING_DEPS_VAR,
    SCAN_MISSING_DEPS_VAR,
  ] {
    if let Some(JfxValue::List(ids)) = ctx.get(key) {
      for id in ids {
        let id = id.trim().to_lowercase();
        if !id.is_empty() && !out.contains(&id) {
          out.push(id);
        }
      }
    }
  }
  out
}

/// Missing-dependency ids the scan found.
///
/// These are the `affected_mods` of every `MissingDependency` issue, plus the
/// ids its description (or a crash issue's description) names as required:
/// "Mod 'create' requires 'flywheel' which is not installed" yields `create`
/// and `flywheel`, and the resolver skips `create` because it is installed.
pub fn scan_missing_dependencies(
  report: &justfixit_minecraft_core::DiagnosticReport,
) -> Vec<String> {
  let mut out: Vec<String> = Vec::new();
  let mut push = |id: &str| {
    let id = id.trim().to_lowercase();
    if !id.is_empty() && !out.contains(&id) {
      out.push(id);
    }
  };
  for issue in &report.issues {
    match issue.category {
      IssueCategory::MissingDependency => {
        for id in
          justfixit_minecraft_core::crash_parser::extract_missing_dependencies(&issue.description)
        {
          push(&id);
        }
        for id in &issue.affected_mods {
          push(id);
        }
      }
      IssueCategory::CrashDetected => {
        for id in
          justfixit_minecraft_core::crash_parser::extract_missing_dependencies(&issue.description)
        {
          push(&id);
        }
      }
      _ => {}
    }
  }
  out
}

/// Context variable set by `CHECK_JAVA_VERSION` when no compatible local Java
/// installation exists on the host and manual JDK installation is required.
pub const JAVA_MANUAL_REQUIRED_VAR: &str = "_java_manual_required";
/// Directory inside a Minecraft instance where pre-fix crash reports and
/// `logs/latest.log` are reversibly archived after a successful on-disk repair.
pub const PROCESSED_LOGS_DIR: &str = ".justfixit-processed-logs";
/// Default byte budget (2 GiB) for CLI instance backups.
pub const DEFAULT_BACKUP_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Debug, Default)]
pub struct MinecraftRepairOps {
  pub dry_run: bool,
  /// Skip Modrinth network lookups (quarantine/disable locally instead).
  pub skip_deps: bool,
  /// Directories that `DELETE_DIR` moved aside (because they still held
  /// content) during this package run, keyed by their original path. Lets a
  /// later `RENAME_DIR` that has nothing to restore from put the original back
  /// instead of leaving the user with no folder at all (see
  /// [`MinecraftRepairOps::handle_rename_dir`]).
  moved_aside: std::sync::Mutex<HashMap<PathBuf, PathBuf>>,
  /// Modrinth API base URL for `RESOLVE_MISSING_DEPS`, `REPLACE_MISMATCHED_MODS`,
  /// and `UPDATE_MODS`. `None` is the real API; tests point it at a local stub.
  modrinth_base_url: Option<String>,
  /// Optional host Java installations override for deterministic tests.
  java_installations_override: Option<Vec<crate::java_detector::JavaInstallation>>,
}

/// File-manager litter that does not make a folder "non-empty" in any sense a
/// person would recognise. A fresh `mods` folder someone opened in Finder gains
/// a `.DS_Store`; treating that as user content would turn every rollback of an
/// untouched fresh folder into an archived copy.
const FOLDER_LITTER: &[&str] = &[".DS_Store", "Thumbs.db", "desktop.ini"];

/// True when `dir` holds nothing but [`FOLDER_LITTER`].
fn dir_is_effectively_empty(dir: &Path) -> std::io::Result<bool> {
  for entry in std::fs::read_dir(dir)? {
    let entry = entry?;
    let name = entry.file_name();
    let is_litter = name.to_str().is_some_and(|n| FOLDER_LITTER.contains(&n));
    if !is_litter || entry.file_type()?.is_dir() {
      return Ok(false);
    }
  }
  Ok(true)
}

/// Remove a folder that [`dir_is_effectively_empty`] approved (litter first).
fn remove_effectively_empty_dir(dir: &Path) -> std::io::Result<()> {
  for name in FOLDER_LITTER {
    let litter = dir.join(name);
    if litter.is_file() {
      std::fs::remove_file(litter)?;
    }
  }
  std::fs::remove_dir(dir)
}

/// A sibling path that does not exist yet: `<name>.<tag>-<UTC stamp>[-n]`.
///
/// Siblings, not a trash folder elsewhere: the same parent is the same
/// filesystem, so the move is an atomic `rename` that cannot half-complete or
/// run out of space the way a cross-volume copy can.
fn unique_sibling(path: &Path, tag: &str) -> PathBuf {
  let parent = path.parent().unwrap_or_else(|| Path::new("."));
  let name = path.file_name().map_or_else(
    || "folder".to_string(),
    |n| n.to_string_lossy().into_owned(),
  );
  let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%SZ");
  let mut candidate = parent.join(format!("{name}.{tag}-{stamp}"));
  let mut n = 1u32;
  while candidate.symlink_metadata().is_ok() {
    candidate = parent.join(format!("{name}.{tag}-{stamp}-{n}"));
    n += 1;
  }
  candidate
}

fn io_err(context: &str, e: &std::io::Error) -> JfxError {
  JfxError::Io(format!("{context}: {e}"))
}

impl NativeOpHandler for MinecraftRepairOps {
  fn execute_native(
    &self,
    op: &str,
    args: &HashMap<String, String>,
    ctx: &mut HashMap<String, JfxValue>,
  ) -> Result<Option<JfxValue>, JfxError> {
    match op {
      "RESOLVE_MISSING_DEPS" => self.handle_resolve_deps(args, ctx),
      "DISABLE_MISMATCHED_MODS" => self.handle_disable_mismatched(args, ctx),
      "REPLACE_MISMATCHED_MODS" => self.handle_replace_mismatched(args, ctx),
      "DEDUPLICATE_MODS" => self.handle_deduplicate_mods(args, ctx),
      "DISABLE_SUSPECTED_MODS" => self.handle_disable_suspected(args),
      "CHECK_JAVA_VERSION" => self.handle_check_java(args, ctx),
      "UPDATE_MODS" => self.handle_update_mods(args, ctx),
      "MOVE_FILE" => self.handle_move_file(args),
      "DELETE_FILE" => self.handle_delete_file(args),
      "DELETE_DIR" => self.handle_delete_dir(args),
      "RENAME_DIR" => self.handle_rename_dir(args),
      _ => Err(JfxError::RequiresNative(op.to_string())),
    }
  }
}

impl MinecraftRepairOps {
  pub fn new(dry_run: bool) -> Self {
    Self {
      dry_run,
      skip_deps: false,
      moved_aside: std::sync::Mutex::new(HashMap::new()),
      modrinth_base_url: None,
      java_installations_override: None,
    }
  }

  /// Skip Modrinth network requests when updating or replacing mods.
  #[must_use]
  pub fn with_skip_deps(mut self, skip_deps: bool) -> Self {
    self.skip_deps = skip_deps;
    self
  }

  /// Use `base_url` instead of the public Modrinth API for dependency
  /// resolution (tests).
  #[must_use]
  pub fn with_modrinth_base_url(mut self, base_url: Option<String>) -> Self {
    self.modrinth_base_url = base_url;
    self
  }

  /// Override detected Java installations (deterministic tests).
  #[must_use]
  pub fn with_java_installations(
    mut self,
    installations: Option<Vec<crate::java_detector::JavaInstallation>>,
  ) -> Self {
    self.java_installations_override = installations;
    self
  }

  /// Modrinth client configured with `self.modrinth_base_url` (stub in tests),
  /// else the public API.
  fn modrinth_client(&self, op: &str) -> Result<crate::modrinth_api::ModrinthClient, JfxError> {
    match &self.modrinth_base_url {
      Some(url) => crate::modrinth_api::ModrinthClient::with_base_url(url.clone()),
      None => crate::modrinth_api::ModrinthClient::new(),
    }
    .map_err(|e| JfxError::OpFailed {
      op: op.to_string(),
      reason: format!("client error: {e}"),
    })
  }

  fn record_moved_aside(&self, original: &Path, aside: &Path) {
    if let Ok(mut map) = self.moved_aside.lock() {
      map.insert(original.to_path_buf(), aside.to_path_buf());
    }
  }

  fn take_moved_aside(&self, original: &Path) -> Option<PathBuf> {
    self
      .moved_aside
      .lock()
      .ok()
      .and_then(|mut map| map.remove(original))
  }

  pub fn handle_resolve_deps(
    &self,
    args: &HashMap<String, String>,
    ctx: &mut HashMap<String, JfxValue>,
  ) -> Result<Option<JfxValue>, JfxError> {
    let mc_dir = args.get("mc_dir").ok_or_else(|| JfxError::MissingArg {
      op: "RESOLVE_MISSING_DEPS".to_string(),
      arg: "mc_dir".to_string(),
    })?;
    let raw_mc_version = args.get("mc_version").map_or("1.21.5", |s| s.as_str());
    let raw_loader = args.get("loader").map_or("fabric", |s| s.as_str());
    // Defense in depth for QA defect #1: even if DETECT_MC_VERSION was skipped
    // or an old package passed a raw launcher id, normalize before Modrinth.
    let (mc_version, loader_hint) =
      justfixit_minecraft_core::launcher_version::normalize_launcher_version_id(raw_mc_version);
    let loader = match raw_loader {
      "unknown" | "vanilla" | "" => loader_hint.as_deref().unwrap_or(raw_loader),
      other => other,
    };
    let loader = if loader.is_empty() { "fabric" } else { loader };

    let mods_dir = Path::new(mc_dir).join("mods");
    let config = DepResolverConfig {
      dry_run: self.dry_run,
      ..Default::default()
    };

    let resolver = match &self.modrinth_base_url {
      Some(url) => crate::modrinth_api::ModrinthClient::with_base_url(url.clone())
        .map(|client| DepResolver::with_client(client, config)),
      None => DepResolver::new(config),
    }
    .map_err(|e| JfxError::OpFailed {
      op: "RESOLVE_MISSING_DEPS".to_string(),
      reason: format!("could not create resolver: {e}"),
    })?;

    // Missing mod ids, from every source that has them (issue #1 follow-up;
    // before, only `missing_mods` was read and the scan was never consulted):
    //   1. `missing_mods`: what the package captured from PARSE_CRASH_LOG;
    //   2. CRASH_MISSING_DEPS_VAR: the "Mod 'x' requires 'y'" ids that
    //      PARSE_CRASH_LOG found in the same log;
    //   3. SCAN_MISSING_DEPS_VAR: the scan's MissingDependency issues
    //      (affected_mods plus the required ids in the issue description),
    //      seeded by `apply_fixes` before the package runs.
    // Already-installed ids are skipped by the resolver.
    let missing_ids = missing_ids_from_context(ctx);
    ctx.insert(
      DEPS_REQUESTED_VAR.to_string(),
      JfxValue::Number(missing_ids.len() as u64),
    );

    if missing_ids.is_empty() {
      tracing::warn!("RESOLVE_MISSING_DEPS: no missing mod IDs found in context");
      ctx.insert(DEPS_RESOLVED_VAR.to_string(), JfxValue::Number(0));
      ctx.insert(DEPS_FAILED_VAR.to_string(), JfxValue::Number(0));
      return Ok(Some(JfxValue::String("0 resolved".to_string())));
    }
    tracing::info!(ids = ?missing_ids, "RESOLVE_MISSING_DEPS: resolving");

    let handle = tokio::runtime::Handle::current();
    // block_in_place: this native op is invoked synchronously by the JFX
    // executor, which itself runs on a tokio worker thread (apply_fixes is
    // async). A bare Handle::block_on panics there ("Cannot start a runtime
    // from within a runtime"); block_in_place hands the worker back to the
    // scheduler while we block.
    let report = tokio::task::block_in_place(|| {
      handle.block_on(resolver.resolve_missing(&missing_ids, &mc_version, loader, &mods_dir))
    })
    .map_err(|e| JfxError::OpFailed {
      op: "RESOLVE_MISSING_DEPS".to_string(),
      reason: e.to_string(),
    })?;

    ctx.insert(
      DEPS_RESOLVED_VAR.to_string(),
      JfxValue::Number(report.resolved.len() as u64),
    );
    ctx.insert(
      DEPS_FAILED_VAR.to_string(),
      JfxValue::Number(report.failed.len() as u64),
    );
    let changed = report
      .resolved
      .iter()
      .map(|r| r.file_path.display().to_string())
      .collect::<Vec<_>>();
    justfixit_minecraft_core::jfx_executor::record_changed_paths(ctx, changed);
    let msg = format!(
      "{} resolved, {} failed",
      report.resolved.len(),
      report.failed.len()
    );
    Ok(Some(JfxValue::String(msg)))
  }

  pub fn handle_disable_mismatched(
    &self,
    args: &HashMap<String, String>,
    ctx: &mut HashMap<String, JfxValue>,
  ) -> Result<Option<JfxValue>, JfxError> {
    let mods_dir = args.get("mods_dir").ok_or_else(|| JfxError::MissingArg {
      op: "DISABLE_MISMATCHED_MODS".to_string(),
      arg: "mods_dir".to_string(),
    })?;
    let loader = args.get("loader").map_or("fabric", |s| s.as_str());

    let fs = NativeFileSystem;
    let ar = NativeArchiveReader;
    let scanner = ModScanner::new();

    let mods = scanner
      .scan_directory(mods_dir, &fs, &ar)
      .map_err(|e| JfxError::Io(e.to_string()))?;

    let disabled_dir = format!("{mods_dir}/.disabled");
    std::fs::create_dir_all(&disabled_dir).map_err(|e| JfxError::Io(e.to_string()))?;

    let mut count = 0u64;
    for m in &mods {
      if m.loader != loader && m.loader != "unknown" {
        let src = Path::new(&m.file_path);
        let file_name = src
          .file_name()
          .map(|n| n.to_string_lossy().to_string())
          .unwrap_or_default();
        let dest = Path::new(&disabled_dir).join(&file_name);
        if src.exists() && !self.dry_run {
          std::fs::rename(src, &dest).map_err(|e| JfxError::Io(e.to_string()))?;
          justfixit_minecraft_core::jfx_executor::record_changed_paths(
            ctx,
            [path_str(src), path_str(&dest)],
          );
        }
        count += 1;
      }
    }

    Ok(Some(JfxValue::Number(count)))
  }

  /// Pick a unique destination path inside `dir` for `file_name` without overwriting
  /// an existing file.
  fn unique_dest_in_dir(dir: &Path, file_name: &str) -> PathBuf {
    let candidate = dir.join(file_name);
    if !candidate.exists() {
      return candidate;
    }
    let path = Path::new(file_name);
    let stem = path.file_stem().map_or_else(
      || file_name.to_string(),
      |s| s.to_string_lossy().to_string(),
    );
    let ext = path
      .extension()
      .map(|e| format!(".{}", e.to_string_lossy()))
      .unwrap_or_default();
    let mut idx = 1u32;
    loop {
      let alt = dir.join(format!("{stem}-{idx}{ext}"));
      if !alt.exists() {
        return alt;
      }
      idx += 1;
    }
  }

  /// Search Modrinth for an exact-matching mod project (`mod_id`), download the
  /// newest compatible file for `(mc_version, loader)` to a staging path inside
  /// `mods_dir`, and verify SHA-512 + JAR structure.
  fn fetch_and_verify_modrinth_replacement(
    &self,
    op: &str,
    mod_id: &str,
    mc_version: &str,
    loader: &str,
    mods_dir: &Path,
    staging_prefix: &str,
  ) -> Result<Option<(PathBuf, String)>, JfxError> {
    let handle = tokio::runtime::Handle::current();
    let search_result: Result<Option<(String, String, String)>, JfxError> =
      tokio::task::block_in_place(|| {
        handle.block_on(async {
          let client = self.modrinth_client(op)?;
          let results = client
            .search_mod(mod_id, loader)
            .await
            .map_err(|e| JfxError::OpFailed {
              op: op.to_string(),
              reason: format!("search failed for {mod_id}: {e}"),
            })?;

          if results.is_empty() {
            return Ok(None);
          }

          // Match exact slug or project_id only (never fuzzy-install `&results[0]`).
          let project = results.iter().find(|p| {
            (p.project_type.is_empty() || p.project_type.eq_ignore_ascii_case("mod"))
              && (p.slug.eq_ignore_ascii_case(mod_id)
                || (!p.project_id.is_empty() && p.project_id.eq_ignore_ascii_case(mod_id)))
          });
          let Some(project) = project else {
            tracing::warn!(mod_id = %mod_id, "no exact Modrinth project match; refusing fuzzy replacement");
            return Ok(None);
          };
          let versions = client
            .get_versions(&project.slug, mc_version, loader)
            .await
            .map_err(|e| JfxError::OpFailed {
              op: op.to_string(),
              reason: format!("get_versions failed for {}: {e}", project.slug),
            })?;

          let version = versions.iter().find(|v| !v.files.is_empty());
          if let Some(ver) = version {
            let file = ver.files.iter().find(|f| f.primary).or(ver.files.first());
            if let Some(f) = file {
              return Ok(Some((
                f.url.clone(),
                f.filename.clone(),
                f.hashes.sha512.clone(),
              )));
            }
          }
          Ok(None)
        })
      });

    let Some((url, new_filename, sha512)) = search_result? else {
      return Ok(None);
    };

    if !crate::modrinth_api::is_safe_mod_filename(&new_filename) || sha512.is_empty() {
      tracing::warn!(
        mod_id = %mod_id,
        filename = %new_filename,
        "rejecting replacement with unsafe filename or missing SHA-512 hash"
      );
      return Ok(None);
    }

    if self.dry_run {
      return Ok(Some((mods_dir.join(&new_filename), new_filename)));
    }

    let staging_path = mods_dir.join(format!(
      ".jfx-{staging_prefix}-{}.jar.tmp",
      std::process::id(),
    ));
    let download_result = tokio::task::block_in_place(|| {
      handle.block_on(async {
        let client = self.modrinth_client(op)?;
        client
          .download_file_verified(&url, &staging_path, Some(&sha512))
          .await
          .map_err(|e| JfxError::OpFailed {
            op: op.to_string(),
            reason: format!("download failed: {e}"),
          })
      })
    });

    let verify_result = download_result.and_then(|_| {
      let verify_fs = NativeFileSystem;
      let verify_ar = NativeArchiveReader;
      justfixit_minecraft_core::download_verify::full_verify(
        &staging_path.display().to_string(),
        &sha512,
        50 * 1024 * 1024,
        &verify_fs,
        &verify_ar,
      )
      .map_err(|e| JfxError::OpFailed {
        op: op.to_string(),
        reason: format!("replacement verification failed: {e}"),
      })
    });

    match verify_result {
      Ok(_) => Ok(Some((staging_path, new_filename))),
      Err(e) => {
        let _ = std::fs::remove_file(&staging_path);
        Err(e)
      }
    }
  }

  pub fn handle_replace_mismatched(
    &self,
    args: &HashMap<String, String>,
    ctx: &mut HashMap<String, JfxValue>,
  ) -> Result<Option<JfxValue>, JfxError> {
    let mods_dir = args.get("mods_dir").ok_or_else(|| JfxError::MissingArg {
      op: "REPLACE_MISMATCHED_MODS".to_string(),
      arg: "mods_dir".to_string(),
    })?;
    let loader = args.get("loader").map_or("fabric", |s| s.as_str());
    let mc_version = args.get("mc_version").map_or("1.21.5", |s| s.as_str());

    let fs = NativeFileSystem;
    let ar = NativeArchiveReader;
    let scanner = ModScanner::new();

    let mods = scanner
      .scan_directory(mods_dir, &fs, &ar)
      .map_err(|e| JfxError::Io(e.to_string()))?;

    // Collect mismatched mods
    let mismatched: Vec<_> = mods
      .iter()
      .filter(|m| m.loader != loader && m.loader != "unknown")
      .collect();

    if mismatched.is_empty() {
      return Ok(Some(JfxValue::String("0 replaced, 0 disabled".to_string())));
    }

    let replaced_dir = format!("{mods_dir}/.replaced");
    let disabled_dir = format!("{mods_dir}/.disabled");
    let try_network = !self.skip_deps || self.modrinth_base_url.is_some();

    let mut replaced_count = 0u64;
    let mut disabled_count = 0u64;

    for m in &mismatched {
      let src = Path::new(&m.file_path);
      let file_name = src
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();

      if !src.exists() {
        continue;
      }

      let mut found_replacement = false;
      if try_network {
        match self.fetch_and_verify_modrinth_replacement(
          "REPLACE_MISMATCHED_MODS",
          &m.id,
          mc_version,
          loader,
          Path::new(mods_dir),
          &format!("replace-{replaced_count}"),
        ) {
          Ok(Some((staging_path, new_filename))) => {
            if self.dry_run {
              tracing::info!(
                mod_id = %m.id,
                "dry run: would replace {} with {} version from Modrinth",
                file_name,
                loader
              );
              found_replacement = true;
              replaced_count += 1;
            } else {
              std::fs::create_dir_all(&replaced_dir).map_err(|e| JfxError::Io(e.to_string()))?;
              let dest_path = Path::new(mods_dir).join(&new_filename);
              let backup_dest = Self::unique_dest_in_dir(Path::new(&replaced_dir), &file_name);
              if let Err(e) = std::fs::rename(src, &backup_dest) {
                let _ = std::fs::remove_file(&staging_path);
                return Err(JfxError::Io(e.to_string()));
              }
              if let Err(e) = std::fs::rename(&staging_path, &dest_path) {
                let _ = std::fs::remove_file(&staging_path);
                let _ = std::fs::rename(&backup_dest, src);
                tracing::warn!(mod_id = %m.id, error = %e, "failed to move verified replacement into place, restored original");
              } else {
                tracing::info!(
                  mod_id = %m.id,
                  old_file = %file_name,
                  new_file = %new_filename,
                  "replaced mismatched mod with verified correct loader version"
                );
                justfixit_minecraft_core::jfx_executor::record_changed_paths(
                  ctx,
                  [path_str(src), path_str(&backup_dest), path_str(&dest_path)],
                );
                found_replacement = true;
                replaced_count += 1;
              }
            }
          }
          Ok(None) => {
            tracing::info!(mod_id = %m.id, "no {} version found on Modrinth", loader);
          }
          Err(e) => {
            tracing::warn!(mod_id = %m.id, error = %e, "Modrinth lookup/download failed, falling back to disable");
          }
        }
      }

      // Fallback: disable the mod if no replacement found
      if !found_replacement && !self.dry_run {
        std::fs::create_dir_all(&disabled_dir).map_err(|e| JfxError::Io(e.to_string()))?;
        let dest = Self::unique_dest_in_dir(Path::new(&disabled_dir), &file_name);
        std::fs::rename(src, &dest).map_err(|e| JfxError::Io(e.to_string()))?;

        let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
        let note_path = Path::new(&disabled_dir).join(format!("{}.txt", m.id));
        let note_content = format!(
          "No {} version of '{}' ({}) available as of {}.\nCheck https://modrinth.com/mod/{} for updates.\nOriginal loader: {}",
          loader, m.name, m.id, today, m.id, m.loader
        );
        let _ = std::fs::write(&note_path, note_content);
        justfixit_minecraft_core::jfx_executor::record_changed_paths(
          ctx,
          [path_str(src), path_str(&dest), path_str(&note_path)],
        );

        tracing::info!(
          mod_id = %m.id,
          "disabled mismatched mod (no replacement available)"
        );
        disabled_count += 1;
      } else if !found_replacement {
        disabled_count += 1;
      }
    }

    let msg = format!("{replaced_count} replaced, {disabled_count} disabled");
    Ok(Some(JfxValue::String(msg)))
  }

  pub fn handle_deduplicate_mods(
    &self,
    args: &HashMap<String, String>,
    ctx: &mut HashMap<String, JfxValue>,
  ) -> Result<Option<JfxValue>, JfxError> {
    let mods_dir = args.get("mods_dir").ok_or_else(|| JfxError::MissingArg {
      op: "DEDUPLICATE_MODS".to_string(),
      arg: "mods_dir".to_string(),
    })?;
    let mc_version = args.get("mc_version").map_or("1.21.5", |s| s.as_str());
    let loader = args.get("loader").map_or("fabric", |s| s.as_str());

    let fs = NativeFileSystem;
    let ar = NativeArchiveReader;
    let scanner = ModScanner::new();

    let mods = scanner
      .scan_directory(mods_dir, &fs, &ar)
      .map_err(|e| JfxError::Io(e.to_string()))?;

    // Group mods by ID
    let mut groups: HashMap<String, Vec<&justfixit_minecraft_core::mod_scanner::ModInfo>> =
      HashMap::new();
    for m in &mods {
      groups.entry(m.id.clone()).or_default().push(m);
    }

    let duplicates_dir = format!("{mods_dir}/.duplicates");
    let mut removed_count = 0u64;

    for (mod_id, copies) in &groups {
      if copies.len() <= 1 {
        continue;
      }

      let best_idx = pick_best_duplicate(copies, mc_version, loader);

      for (i, copy) in copies.iter().enumerate() {
        if i == best_idx {
          continue;
        }

        let src = Path::new(&copy.file_path);
        let file_name = src
          .file_name()
          .map(|n| n.to_string_lossy().to_string())
          .unwrap_or_default();

        if src.exists() && !self.dry_run {
          std::fs::create_dir_all(&duplicates_dir).map_err(|e| JfxError::Io(e.to_string()))?;
          let dest = Self::unique_dest_in_dir(Path::new(&duplicates_dir), &file_name);
          std::fs::rename(src, &dest).map_err(|e| JfxError::Io(e.to_string()))?;
          justfixit_minecraft_core::jfx_executor::record_changed_paths(
            ctx,
            [path_str(src), path_str(&dest)],
          );
          tracing::info!(
            mod_id = %mod_id,
            removed = %file_name,
            kept = %copies[best_idx].file_path,
            "moved duplicate to .duplicates/"
          );
        }
        removed_count += 1;
      }
    }

    let msg = format!("{removed_count} duplicates removed");
    Ok(Some(JfxValue::String(msg)))
  }

  pub fn handle_update_mods(
    &self,
    args: &HashMap<String, String>,
    ctx: &mut HashMap<String, JfxValue>,
  ) -> Result<Option<JfxValue>, JfxError> {
    let mc_dir = args.get("mc_dir").ok_or_else(|| JfxError::MissingArg {
      op: "UPDATE_MODS".to_string(),
      arg: "mc_dir".to_string(),
    })?;
    let mc_version = args.get("mc_version").map_or("1.21.5", |s| s.as_str());
    let loader_str = args.get("loader").map_or("fabric", |s| s.as_str());

    let mods_dir_path = format!("{mc_dir}/mods");
    let fs = NativeFileSystem;
    let ar = NativeArchiveReader;

    let scanner = ModScanner::new();
    let mods = scanner
      .scan_directory(&mods_dir_path, &fs, &ar)
      .map_err(|e| JfxError::Io(e.to_string()))?;

    if mods.is_empty() {
      return Ok(Some(JfxValue::String(
        "no mods found to update".to_string(),
      )));
    }

    let checker = ModVersionChecker::new();
    let mismatches = checker.check_mod_versions(&mods, mc_version);

    if mismatches.is_empty() {
      return Ok(Some(JfxValue::String("all mods compatible".to_string())));
    }

    let mismatch_ids: std::collections::HashSet<&str> =
      mismatches.iter().map(|m| m.mod_id.as_str()).collect();
    let mismatched_mods: Vec<_> = mods
      .iter()
      .filter(|m| mismatch_ids.contains(m.id.as_str()))
      .collect();

    let loader = LoaderType::parse(loader_str);
    let mods_dir = Path::new(&mods_dir_path);
    let incompatible_dir = mods_dir.join(".incompatible");
    let try_network = !self.skip_deps || self.modrinth_base_url.is_some();

    let mut updated_count = 0u64;
    let mut quarantined_count = 0u64;

    for m in &mismatched_mods {
      let src = Path::new(&m.file_path);
      if !src.exists() {
        continue;
      }
      let file_name = src
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();

      if self.dry_run {
        quarantined_count += 1;
        continue;
      }

      let replacement = if try_network {
        match self.fetch_and_verify_modrinth_replacement(
          "UPDATE_MODS",
          &m.id,
          mc_version,
          loader.as_api_str(),
          mods_dir,
          &format!("update-{updated_count}"),
        ) {
          Ok(res) => res,
          Err(e) => {
            tracing::warn!(mod_id = %m.id, error = %e, "Modrinth update failed; quarantining incompatible mod");
            None
          }
        }
      } else {
        None
      };

      std::fs::create_dir_all(&incompatible_dir).map_err(|e| JfxError::Io(e.to_string()))?;
      let quarantine_dest = Self::unique_dest_in_dir(&incompatible_dir, &file_name);
      std::fs::rename(src, &quarantine_dest).map_err(|e| JfxError::Io(e.to_string()))?;

      if let Some((staging_path, new_filename)) = replacement {
        let dest_path = mods_dir.join(&new_filename);
        if let Err(e) = std::fs::rename(&staging_path, &dest_path) {
          let _ = std::fs::remove_file(&staging_path);
          tracing::warn!(
            mod_id = %m.id,
            error = %e,
            "failed to promote downloaded replacement; incompatible jar remains quarantined"
          );
          justfixit_minecraft_core::jfx_executor::record_changed_paths(
            ctx,
            [path_str(src), path_str(&quarantine_dest)],
          );
          quarantined_count += 1;
        } else {
          justfixit_minecraft_core::jfx_executor::record_changed_paths(
            ctx,
            [
              path_str(src),
              path_str(&quarantine_dest),
              path_str(&dest_path),
            ],
          );
          updated_count += 1;
        }
      } else {
        justfixit_minecraft_core::jfx_executor::record_changed_paths(
          ctx,
          [path_str(src), path_str(&quarantine_dest)],
        );
        quarantined_count += 1;
      }
    }

    let msg = format!(
      "{} mismatches found, {} updated, {} quarantined to mods/.incompatible/",
      mismatches.len(),
      updated_count,
      quarantined_count
    );
    tracing::info!(msg = %msg, "UPDATE_MODS complete");
    Ok(Some(JfxValue::String(msg)))
  }

  pub fn handle_disable_suspected(
    &self,
    args: &HashMap<String, String>,
  ) -> Result<Option<JfxValue>, JfxError> {
    let mods_dir = args.get("mods_dir").ok_or_else(|| JfxError::MissingArg {
      op: "DISABLE_SUSPECTED_MODS".to_string(),
      arg: "mods_dir".to_string(),
    })?;
    let suspects_str = args.get("suspects").map_or("", |s| s.as_str());

    let disabled_dir = format!("{mods_dir}/.disabled");
    std::fs::create_dir_all(&disabled_dir).map_err(|e| JfxError::Io(e.to_string()))?;

    // JfxValue::List captures render as "[a, b]" via Display, so a package
    // threading a PARSE_CRASH_LOG capture into `suspects` arrives with list
    // brackets glued to the first/last tokens. Strip them.
    let suspect_list: Vec<&str> = suspects_str
      .split(',')
      .map(|s| {
        s.trim()
          .trim_start_matches('[')
          .trim_end_matches(']')
          .trim()
      })
      .filter(|s| !s.is_empty())
      .collect();

    let mut count = 0u64;
    if let Ok(entries) = std::fs::read_dir(mods_dir) {
      for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.ends_with(".jar") {
          let name_lower = name.to_lowercase();
          for suspect in &suspect_list {
            if name_lower.contains(&suspect.to_lowercase()) {
              let dest = Path::new(&disabled_dir).join(&name);
              if !self.dry_run {
                std::fs::rename(entry.path(), &dest).map_err(|e| JfxError::Io(e.to_string()))?;
              }
              count += 1;
              break;
            }
          }
        }
      }
    }

    Ok(Some(JfxValue::Number(count)))
  }

  pub fn handle_check_java(
    &self,
    args: &HashMap<String, String>,
    ctx: &mut HashMap<String, JfxValue>,
  ) -> Result<Option<JfxValue>, JfxError> {
    let mc_version = args.get("mc_version").map_or("1.21.5", |s| s.as_str());
    let mc_dir: Option<String> = args
      .get("mc_dir")
      .cloned()
      .or_else(|| match ctx.get("mc_dir") {
        Some(JfxValue::String(s)) => Some(s.clone()),
        _ => None,
      });

    let detector = JavaDetector::new();
    let installs = self
      .java_installations_override
      .clone()
      .unwrap_or_else(|| detector.detect_installations());
    let compat = detector.check_compatibility(mc_version, &installs);
    let required = compat.required_java_major;

    if let Some(best) = detector.select_compatible_installation(mc_version, &installs) {
      let switched_to = if let Some(ref dir) = mc_dir {
        update_launcher_profiles_java_dir(dir, required, best, &detector, self.dry_run, ctx)?
      } else {
        None
      };
      let result = match switched_to {
        Some(new_java_dir) => format!(
          "compatible (Java {}): updated launcher_profiles.json javaDir to {}",
          best.major_version, new_java_dir
        ),
        None => format!("compatible (Java {})", best.major_version),
      };
      return Ok(Some(JfxValue::String(result)));
    }

    let guidance = format!(
      "Minecraft {mc_version} requires Java {required}, and no compatible JDK {required} \
       installation was found on this system. Install Eclipse Temurin JDK {required} from \
       https://adoptium.net/ (macOS: brew install --cask temurin@{required}; Linux: sudo apt \
       install temurin-{required}-jdk; Windows: download Temurin {required} MSI) and update \
       your launcher profile javaDir."
    );
    ctx.insert(
      JAVA_MANUAL_REQUIRED_VAR.to_string(),
      JfxValue::String(guidance.clone()),
    );

    Ok(Some(JfxValue::String(format!(
      "incompatible - requires Java {required}: {guidance}"
    ))))
  }

  pub fn handle_move_file(
    &self,
    args: &HashMap<String, String>,
  ) -> Result<Option<JfxValue>, JfxError> {
    let source = args.get("source").ok_or_else(|| JfxError::MissingArg {
      op: "MOVE_FILE".to_string(),
      arg: "source".to_string(),
    })?;
    let dest = args.get("dest").ok_or_else(|| JfxError::MissingArg {
      op: "MOVE_FILE".to_string(),
      arg: "dest".to_string(),
    })?;

    if !self.dry_run {
      std::fs::rename(source, dest).map_err(|e| JfxError::Io(e.to_string()))?;
    }
    Ok(None)
  }

  pub fn handle_delete_file(
    &self,
    args: &HashMap<String, String>,
  ) -> Result<Option<JfxValue>, JfxError> {
    let path = args.get("path").ok_or_else(|| JfxError::MissingArg {
      op: "DELETE_FILE".to_string(),
      arg: "path".to_string(),
    })?;

    if !self.dry_run && Path::new(path).exists() {
      std::fs::remove_file(path).map_err(|e| JfxError::Io(e.to_string()))?;
    }
    Ok(None)
  }

  /// `DELETE_DIR` — never destroys content a person put there.
  ///
  /// Every Minecraft package that uses this op uses it in a rollback that
  /// reads "delete `<dir>`, then rename `<dir>.backup` back to `<dir>`". When
  /// the step that should have created `<dir>.backup` never ran — the forward
  /// rename failed (the 0.1.2 Mods Safe Mode "Directory not empty" bug), or a
  /// running game held a file open on Windows — `<dir>` is still the user's
  /// ORIGINAL folder, and a `remove_dir_all` here deleted every mod they had.
  ///
  /// So: an (effectively) empty folder is removed, as intended; a folder with
  /// anything in it is moved aside to `<dir>.jfx-removed-<stamp>` on the same
  /// filesystem. The path is gone either way, which is all a fix can observe.
  pub fn handle_delete_dir(
    &self,
    args: &HashMap<String, String>,
  ) -> Result<Option<JfxValue>, JfxError> {
    let path = args.get("path").ok_or_else(|| JfxError::MissingArg {
      op: "DELETE_DIR".to_string(),
      arg: "path".to_string(),
    })?;
    let dir = Path::new(path);

    if self.dry_run || !dir.is_dir() {
      return Ok(None);
    }

    if dir_is_effectively_empty(dir).map_err(|e| io_err("DELETE_DIR: read", &e))? {
      remove_effectively_empty_dir(dir).map_err(|e| io_err("DELETE_DIR: remove", &e))?;
      return Ok(None);
    }

    let aside = unique_sibling(dir, "jfx-removed");
    std::fs::rename(dir, &aside).map_err(|e| io_err("DELETE_DIR: move aside", &e))?;
    self.record_moved_aside(dir, &aside);
    tracing::warn!(
      path = %dir.display(),
      moved_to = %aside.display(),
      "DELETE_DIR: folder still had content, moved it aside instead of deleting"
    );
    Ok(None)
  }

  /// `RENAME_DIR` — idempotent, and never overwrites or merges content.
  ///
  /// A bare `fs::rename` fails with "Directory not empty" (ENOTEMPTY on macOS
  /// and Linux; always, on Windows) whenever the destination exists — which is
  /// exactly the state a previous, never-rolled-back Mods Safe Mode run leaves
  /// behind. The failed step then triggered the rollback described on
  /// [`Self::handle_delete_dir`]. Cases:
  ///
  /// | source        | destination   | result                                   |
  /// |---------------|---------------|------------------------------------------|
  /// | present       | absent        | plain rename                             |
  /// | absent        | present       | already done — success, nothing moves    |
  /// | empty         | present       | source removed; destination kept as is   |
  /// | present       | empty         | empty destination removed, then rename   |
  /// | present       | has content   | destination archived to `<dest>.jfx-prev-<stamp>`, then rename |
  /// | absent        | absent        | error — but if `DELETE_DIR` moved `<dest>` aside this run, it is put back first |
  pub fn handle_rename_dir(
    &self,
    args: &HashMap<String, String>,
  ) -> Result<Option<JfxValue>, JfxError> {
    let source = args.get("source").ok_or_else(|| JfxError::MissingArg {
      op: "RENAME_DIR".to_string(),
      arg: "source".to_string(),
    })?;
    let dest = args.get("dest").ok_or_else(|| JfxError::MissingArg {
      op: "RENAME_DIR".to_string(),
      arg: "dest".to_string(),
    })?;

    if self.dry_run {
      return Ok(None);
    }

    let src = Path::new(source);
    let target = Path::new(dest);
    if src == target {
      return Ok(None);
    }
    let src_exists = src.symlink_metadata().is_ok();
    let target_exists = target.symlink_metadata().is_ok();

    match (src_exists, target_exists) {
      (true, false) => {
        std::fs::rename(src, target).map_err(|e| io_err("RENAME_DIR", &e))?;
      }
      (false, true) => {
        tracing::info!(
          source = %src.display(),
          dest = %target.display(),
          "RENAME_DIR: source already gone and destination present — already applied"
        );
      }
      (false, false) => {
        if let Some(aside) = self.take_moved_aside(target) {
          std::fs::rename(&aside, target).map_err(|e| io_err("RENAME_DIR: put back", &e))?;
          return Err(JfxError::Io(format!(
            "RENAME_DIR: nothing to restore from ({source} does not exist), so the \
             existing {dest} was kept exactly as it was"
          )));
        }
        return Err(JfxError::Io(format!(
          "RENAME_DIR: neither {source} nor {dest} exists"
        )));
      }
      (true, true) => {
        if src.is_dir()
          && dir_is_effectively_empty(src).map_err(|e| io_err("RENAME_DIR: read", &e))?
        {
          remove_effectively_empty_dir(src)
            .map_err(|e| io_err("RENAME_DIR: remove empty source", &e))?;
          tracing::info!(
            source = %src.display(),
            dest = %target.display(),
            "RENAME_DIR: source was an empty folder and destination already holds the content"
          );
          return Ok(None);
        }
        if target.is_dir()
          && dir_is_effectively_empty(target).map_err(|e| io_err("RENAME_DIR: read", &e))?
        {
          remove_effectively_empty_dir(target)
            .map_err(|e| io_err("RENAME_DIR: remove empty dest", &e))?;
          std::fs::rename(src, target).map_err(|e| io_err("RENAME_DIR", &e))?;
          return Ok(None);
        }
        let archived = unique_sibling(target, "jfx-prev");
        std::fs::rename(target, &archived)
          .map_err(|e| io_err("RENAME_DIR: archive existing dest", &e))?;
        if let Err(e) = std::fs::rename(src, target) {
          // Put the destination back so a failure here changes nothing.
          let _ = std::fs::rename(&archived, target);
          return Err(io_err("RENAME_DIR", &e));
        }
        tracing::warn!(
          source = %src.display(),
          dest = %target.display(),
          archived = %archived.display(),
          "RENAME_DIR: destination already held content; archived it before renaming"
        );
      }
    }
    Ok(None)
  }
}

// ---------------------------------------------------------------------------
// Check if a JFX package contains RESOLVE_MISSING_DEPS operations
// ---------------------------------------------------------------------------

pub fn package_has_resolve_deps(package: &JfxPackageSpec) -> bool {
  let all_steps = package
    .pre_flight
    .iter()
    .chain(package.steps.iter())
    .chain(package.post_flight.iter());

  all_steps
    .into_iter()
    .any(|s| s.op == "RESOLVE_MISSING_DEPS")
}

// ---------------------------------------------------------------------------
// Get package display name from metadata
// ---------------------------------------------------------------------------

pub fn package_name(package: &JfxPackageSpec) -> String {
  package
    .metadata
    .get("name")
    .and_then(|v| v.as_str())
    .unwrap_or(&package.package_id)
    .to_string()
}

// ---------------------------------------------------------------------------
// Duplicate mod selection helper
// ---------------------------------------------------------------------------

/// Pick the best duplicate to keep from a set of mods with the same ID.
/// Priority:
/// 1. Matching loader gets priority
/// 2. Among matching loader versions, pick newest by semver
/// 3. If no loader matches, pick newest overall
pub(crate) fn pick_best_duplicate(
  copies: &[&justfixit_minecraft_core::mod_scanner::ModInfo],
  _mc_version: &str,
  loader: &str,
) -> usize {
  let mut best_idx = 0;
  let mut best_loader_match = copies[0].loader == loader;
  let mut best_version = &copies[0].version;

  for (i, copy) in copies.iter().enumerate().skip(1) {
    let this_loader_match = copy.loader == loader;

    // Loader match always wins over non-match
    if this_loader_match && !best_loader_match {
      best_idx = i;
      best_loader_match = true;
      best_version = &copy.version;
      continue;
    }

    // Non-match never beats a match
    if !this_loader_match && best_loader_match {
      continue;
    }

    // Same loader match status: compare versions (simple string comparison
    // works for most semver; a full semver parse would be better but this
    // covers 99% of real mod version strings)
    if version_newer(&copy.version, best_version) {
      best_idx = i;
      best_version = &copy.version;
    }
  }

  best_idx
}

// ---------------------------------------------------------------------------
// High-level orchestrator
// ---------------------------------------------------------------------------

/// Per-package execution outcome.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum PerPackageStatus {
  Success,
  Failed,
  SkippedSigVerify,
  SkippedSigVerifyMissingKey,
  SkippedNoMatchingOp,
  SkippedManualRequired,
  /// The package's pre-flight checks failed before it changed anything, so
  /// the fix was not applied. Not a failure of the run: other, independent
  /// fixes stay applied (ADR 0001 §4a).
  SkippedPreflightFailed,
  /// Not run because an earlier package failed after it had started changing
  /// this instance. Every Minecraft fix works on the same instance (mostly
  /// `mods/`), so later fixes would act on a half-changed state that the
  /// run's auto-restore is about to revert anyway (QA 0.1.3 issue #3).
  SkippedEarlierFailure,
  /// Mods Safe Mode was selected together with other fixes and was not run
  /// (issue #1). Safe Mode sidelines every mod and leaves an empty `mods/`,
  /// so it never runs before, or alongside, a fix that changed the instance:
  /// it is ordered last and only runs when no other fix in the batch did
  /// anything. Run it on its own if the game still crashes.
  SkippedSafeModeDeferred,
  /// A dependency-resolving fix ran to the end but installed nothing
  /// ("Resolved: 0"): there was nothing it could resolve, or every lookup or
  /// download failed. Not a success (the problem is still there) and not a
  /// failure that undoes the other fixes (issue #1 follow-up; before, this
  /// was reported as Success 13/13).
  NothingResolved,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PerPackageOutcome {
  pub package_id: String,
  pub package_name: String,
  pub status: PerPackageStatus,
  pub steps_completed: usize,
  pub steps_total: usize,
  pub rollback_performed: bool,
  pub error: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RepairOutcome {
  pub packages_attempted: usize,
  pub packages_succeeded: usize,
  pub packages_failed: usize,
  pub packages_skipped: usize,
  pub per_package: Vec<PerPackageOutcome>,
  /// Filesystem paths touched during repair (for snapshot rollback).
  ///
  /// Populated with the Minecraft instance directory so that the APFS snapshot
  /// rollback in `ipc_server::handle_minecraft_apply_fix` can restore the
  /// correct scope on fix failure. Using the instance root as a single path
  /// is a conservative full-instance restore — safer than partial-file
  /// guessing given that JFX ops may touch mods/, config/, and other sub-dirs.
  pub changed_paths: Vec<String>,
  /// True when at least one package failed *after* it began modifying the
  /// instance. Only then is the full-instance auto-rollback warranted (ADR
  /// 0001 §4a). A package that failed signature checks, validation or its
  /// pre-flight never touched the instance and must not undo the fixes that
  /// did succeed.
  #[serde(default)]
  pub rollback_required: bool,
}

impl RepairOutcome {
  /// True when some fix reported [`PerPackageStatus::NothingResolved`] and no
  /// fix succeeded: the run changed nothing that addresses the problem.
  #[must_use]
  pub fn fixed_nothing(&self) -> bool {
    self.packages_succeeded == 0
      && self
        .per_package
        .iter()
        .any(|p| matches!(p.status, PerPackageStatus::NothingResolved))
  }

  /// True when no fix failed and the run was not a no-op (see
  /// [`Self::fixed_nothing`]).
  #[must_use]
  pub fn all_succeeded(&self) -> bool {
    self.packages_failed == 0 && !self.fixed_nothing()
  }
}

/// Final verdict of a fix run, decided by a re-scan of the same instance.
/// A package that ran every step is not proof the problem is gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum FixVerdict {
  /// Every issue detected before the fix is gone and no fix failed or was skipped.
  Fixed,
  /// Some detected issues are gone, or all are gone but a fix failed or was skipped.
  PartiallyFixed,
  /// Every issue detected before the fix is still reported.
  NotFixed,
}

/// Result of comparing the pre-fix scan with a post-fix re-scan.
#[derive(Debug, Clone)]
pub struct PostFixCheck {
  pub verdict: FixVerdict,
  /// Number of issues the pre-fix scan reported.
  pub issues_before: usize,
  /// Re-scan issues that count as "still there" (see [`post_fix_check`]).
  pub still_reported: Vec<justfixit_minecraft_core::DiagnosticIssue>,
}

/// Compare the scan taken before a fix with a re-scan taken after it.
///
/// Issues are matched per category, by count: an issue detected before the
/// fix counts as resolved only when the re-scan reports fewer issues of that
/// category. A changed description therefore never hides a problem that is
/// still there.
#[must_use]
pub fn post_fix_check(
  before: &justfixit_minecraft_core::DiagnosticReport,
  outcome: &RepairOutcome,
  after: &justfixit_minecraft_core::DiagnosticReport,
) -> PostFixCheck {
  let mut categories: Vec<&IssueCategory> = Vec::new();
  for issue in &before.issues {
    if !categories.contains(&&issue.category) {
      categories.push(&issue.category);
    }
  }
  let mut still_reported = Vec::new();
  for category in categories {
    let count_before = before
      .issues
      .iter()
      .filter(|i| &i.category == category)
      .count();
    still_reported.extend(
      after
        .issues
        .iter()
        .filter(|i| &i.category == category)
        .take(count_before)
        .cloned(),
    );
  }

  let issues_before = before.issues.len();
  let verdict = if still_reported.is_empty() {
    if outcome.packages_failed == 0 && outcome.packages_skipped == 0 && !outcome.fixed_nothing() {
      FixVerdict::Fixed
    } else {
      FixVerdict::PartiallyFixed
    }
  } else if still_reported.len() >= issues_before {
    FixVerdict::NotFixed
  } else {
    FixVerdict::PartiallyFixed
  };
  PostFixCheck {
    verdict,
    issues_before,
    still_reported,
  }
}

/// Classify one executed package for the run outcome (ADR 0001 §4a).
///
/// Returns the per-package status and whether this package requires the
/// full-instance auto-rollback. Only a package that failed after it began
/// changing the instance does; a pre-flight failure before any write is a
/// skip of that fix alone.
pub fn classify_execution(outcome: &ExecutionOutcome) -> (PerPackageStatus, bool) {
  let has_failed_step = outcome.log.iter().any(|l| l.status == StepStatus::Failed);
  if outcome.success {
    (PerPackageStatus::Success, false)
  } else if outcome.preflight_failed && !outcome.changes_attempted {
    (PerPackageStatus::SkippedPreflightFailed, false)
  } else if !has_failed_step
    && !outcome.rollback_performed
    && outcome.log.iter().any(|l| l.status == StepStatus::Skipped)
  {
    // Package ran in guide/dry-run mode with no failed steps -- needs manual steps
    (PerPackageStatus::SkippedManualRequired, false)
  } else {
    (PerPackageStatus::Failed, outcome.changes_attempted)
  }
}

/// Package id of Mods Safe Mode (`JFX_MODS_SAFE_MODE`).
pub const MODS_SAFE_MODE_PACKAGE_ID: &str = "com.minecraft.mods-safe-mode.fix";

/// Message recorded for a Safe Mode that was held back (issue #1).
const SAFE_MODE_DEFERRED_MSG: &str = "not run: Mods Safe Mode sidelines every mod, so it only runs \
  when no other fix applied. Other fixes ran on this instance; if the game still crashes, run Mods \
  Safe Mode on its own";

/// Move Mods Safe Mode to the end of an Apply All batch, keeping the order of
/// everything else (issue #1).
///
/// Safe Mode renames `mods/` aside and leaves an empty `mods/`. Run first, as
/// it used to be whenever its crash issue was listed before the others, every
/// later fix that reads `mods/` (missing-dependency, duplicate mods, loader
/// mismatch, ...) ran against the empty folder, did nothing ("Resolved: 0")
/// and left the user with no mods and nothing fixed.
pub fn order_safe_mode_last<T>(packages: &mut Vec<T>, package_id: impl Fn(&T) -> &str) {
  let (mut rest, safe): (Vec<T>, Vec<T>) = packages
    .drain(..)
    .partition(|p| package_id(p) != MODS_SAFE_MODE_PACKAGE_ID);
  rest.extend(safe);
  *packages = rest;
}

/// Apply JFX-package fixes to a Minecraft instance.
///
/// 1. Selects JFX packages for each detected issue (`select_jfx_packages`).
/// 2. Parses + verifies signatures on each (fail-closed).
/// 3. Executes each through `JfxExecutor` with `MinecraftRepairOps` as the
///    native-op handler.
/// 4. Returns an aggregated outcome.
///
/// `report` comes from `justfixit_minecraft_core::orchestrator::MinecraftDiagnostics::diagnose`.
/// `skip_deps` skips the RESOLVE_MISSING_DEPS op (Modrinth API calls).
/// `dry_run` makes the executor log without writing.
pub async fn apply_fixes(
  report: &justfixit_minecraft_core::DiagnosticReport,
  instance_path: &str,
  system_ram: u64,
  dry_run: bool,
  skip_deps: bool,
) -> RepairOutcome {
  let trusted_key_hex = justfixit_jfx::resolve_trusted_key();
  apply_fixes_with_key(
    report,
    instance_path,
    system_ram,
    dry_run,
    skip_deps,
    trusted_key_hex.as_deref(),
  )
  .await
}

/// Signed packages from the synced fix catalog (`~/.justfixit/cache`), raw
/// JSON keyed by `package_id`. See [`apply_fixes_with_overrides`].
pub type PackageOverrides = HashMap<String, String>;

/// [`apply_fixes`], but a catalog copy of a selected package is used instead
/// of the embedded one when it is a NEWER version and its signature verifies
/// against the trusted key.
///
/// This connects catalog sync to the Minecraft apply path. Before 0.1.3 this
/// path only ever ran the copies compiled into the binary, so a fixed or
/// improved package published to the catalog never reached anyone until the
/// next app release. Selection is unchanged (issue -> package id via
/// [`select_jfx_packages`]); the catalog only supplies a newer body for an id
/// that was already going to run. A catalog copy that doesn't parse or verify
/// is ignored with a warning, and the embedded copy runs as before.
pub async fn apply_fixes_with_overrides(
  report: &justfixit_minecraft_core::DiagnosticReport,
  instance_path: &str,
  system_ram: u64,
  dry_run: bool,
  skip_deps: bool,
  overrides: &PackageOverrides,
) -> RepairOutcome {
  let trusted_key_hex = justfixit_jfx::resolve_trusted_key();
  apply_fixes_with_key_and_overrides(
    report,
    instance_path,
    system_ram,
    dry_run,
    skip_deps,
    trusted_key_hex.as_deref(),
    overrides,
  )
  .await
}

/// `a` is a strictly newer dotted numeric version than `b`.
pub fn version_newer(a: &str, b: &str) -> bool {
  let parse = |v: &str| -> Vec<u64> {
    v.split(['-', '+'])
      .next()
      .unwrap_or("")
      .split('.')
      .map(|p| p.parse().unwrap_or(0))
      .collect()
  };
  let (pa, pb) = (parse(a), parse(b));
  for i in 0..pa.len().max(pb.len()) {
    let (x, y) = (
      pa.get(i).copied().unwrap_or(0),
      pb.get(i).copied().unwrap_or(0),
    );
    if x != y {
      return x > y;
    }
  }
  false
}

/// Pick the catalog copy for `embedded` if it is newer and verifies.
fn catalog_override(
  embedded: &JfxPackageSpec,
  overrides: &PackageOverrides,
  trusted_key_hex: Option<&str>,
) -> Option<(JfxPackageSpec, serde_json::Value)> {
  let src = overrides.get(&embedded.package_id)?;
  let pkg = match parse_jfx_package(src) {
    Ok(p) => p,
    Err(e) => {
      tracing::warn!(package_id = %embedded.package_id, error = %e, "catalog copy unparseable; using embedded");
      return None;
    }
  };
  if pkg.package_id != embedded.package_id || !version_newer(&pkg.version, &embedded.version) {
    return None;
  }
  let raw: serde_json::Value = serde_json::from_str(src).ok()?;
  if !verify_signatures_with_body(&pkg, &raw, trusted_key_hex) {
    tracing::warn!(
      package_id = %pkg.package_id,
      version = %pkg.version,
      "catalog copy failed signature verification; using embedded"
    );
    return None;
  }
  tracing::info!(
    package_id = %pkg.package_id,
    catalog_version = %pkg.version,
    embedded_version = %embedded.version,
    "using newer signed catalog package"
  );
  Some((pkg, raw))
}

/// Context and options for [`apply_fixes_with_options`].
#[derive(Debug, Default, Clone, Copy)]
pub struct RepairOptions<'a> {
  pub dry_run: bool,
  pub skip_deps: bool,
  pub trusted_key_hex: Option<&'a str>,
  pub overrides: Option<&'a PackageOverrides>,
  pub modrinth_base_url: Option<&'a str>,
  pub java_installations_override: Option<&'a [crate::java_detector::JavaInstallation]>,
}

/// Result of restoring an instance via [`undo_fixes`].
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct UndoReport {
  pub instance_path: String,
  pub session_path: Option<String>,
  pub files_restored: usize,
  pub artifacts_removed: usize,
  pub logs_restored: usize,
  pub quarantined_restored: usize,
  pub verified_clean: bool,
  pub cleanup_failures: Vec<String>,
}

fn launcher_java_dir_path(install: &crate::java_detector::JavaInstallation) -> String {
  #[cfg(windows)]
  let bin = install.path.join("bin").join("java.exe");
  #[cfg(not(windows))]
  let bin = install.path.join("bin").join("java");
  if bin.is_file() {
    bin.display().to_string()
  } else {
    install.path.display().to_string()
  }
}

fn probe_configured_java_major(detector: &JavaDetector, java_dir: &str) -> Option<u32> {
  let path = Path::new(java_dir);
  if let Some(install) = detector.probe_java_home(path) {
    return Some(install.major_version);
  }
  if let Some(home) = path.parent().and_then(|p| p.parent())
    && let Some(install) = detector.probe_java_home(home)
  {
    return Some(install.major_version);
  }
  None
}

fn is_non_symlink_dir(path: &Path) -> bool {
  std::fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
}

fn is_non_symlink_file(path: &Path) -> bool {
  std::fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
}

fn reject_if_symlink(path: &Path) -> Result<(), String> {
  match std::fs::symlink_metadata(path) {
    Ok(m) if m.file_type().is_symlink() => Err(format!(
      "refusing operation on symlink/reparse point: {}",
      path.display()
    )),
    _ => Ok(()),
  }
}

fn update_launcher_profiles_java_dir(
  mc_dir: &str,
  required_major: u32,
  compatible: &crate::java_detector::JavaInstallation,
  detector: &JavaDetector,
  dry_run: bool,
  ctx: &mut HashMap<String, JfxValue>,
) -> Result<Option<String>, JfxError> {
  let profiles_path = Path::new(mc_dir).join("launcher_profiles.json");
  reject_if_symlink(&profiles_path).map_err(JfxError::Io)?;
  if !is_non_symlink_file(&profiles_path) {
    return Ok(None);
  }
  let raw = std::fs::read_to_string(&profiles_path).map_err(|e| JfxError::Io(e.to_string()))?;
  let mut json: serde_json::Value = serde_json::from_str(&raw)
    .map_err(|e| JfxError::Json(format!("{}: {e}", profiles_path.display())))?;

  let new_java_dir = launcher_java_dir_path(compatible);
  let Some(profiles) = json.get_mut("profiles").and_then(|p| p.as_object_mut()) else {
    return Ok(None);
  };

  let mut any_updated = false;
  let mut has_any_java_dir = false;
  let mut best_key: Option<String> = None;
  let mut best_time = String::new();

  for (key, profile) in profiles.iter_mut() {
    let last_used = profile
      .get("lastUsed")
      .and_then(|v| v.as_str())
      .unwrap_or("");
    if best_key.is_none() || last_used > best_time.as_str() {
      best_key = Some(key.clone());
      best_time = last_used.to_string();
    }

    if let Some(existing) = profile
      .get("javaDir")
      .and_then(|v| v.as_str())
      .map(str::to_string)
    {
      has_any_java_dir = true;
      let is_compatible = probe_configured_java_major(detector, &existing)
        .is_some_and(|major| major >= required_major);
      if !is_compatible && existing != new_java_dir {
        if let Some(obj) = profile.as_object_mut() {
          obj.insert(
            "javaDir".to_string(),
            serde_json::Value::String(new_java_dir.clone()),
          );
          any_updated = true;
        }
      }
    }
  }

  if !has_any_java_dir
    && let Some(key) = best_key
    && let Some(obj) = profiles.get_mut(&key).and_then(|p| p.as_object_mut())
  {
    obj.insert(
      "javaDir".to_string(),
      serde_json::Value::String(new_java_dir.clone()),
    );
    any_updated = true;
  }

  if !any_updated {
    return Ok(None);
  }

  if !dry_run {
    reject_if_symlink(&profiles_path).map_err(JfxError::Io)?;
    let serialized = serde_json::to_string_pretty(&json)
      .map_err(|e| JfxError::Json(format!("serialize launcher_profiles.json: {e}")))?;
    std::fs::write(&profiles_path, serialized).map_err(|e| JfxError::Io(e.to_string()))?;
    justfixit_minecraft_core::jfx_executor::record_changed_paths(ctx, [path_str(&profiles_path)]);
  }

  Ok(Some(new_java_dir))
}

/// Quarantine corrupt/truncated/0-byte `.jar` files in `<instance>/mods/`
/// into `<instance>/mods/.corrupt/`.
fn quarantine_corrupt_mod_jars(
  corrupt_jars: &[justfixit_minecraft_core::mod_scanner::CorruptModJar],
  mods_dir: &Path,
  dry_run: bool,
  changed_paths: &mut Vec<String>,
) -> PerPackageOutcome {
  let pkg_id = "com.minecraft.corrupt-mod-jar.quarantine".to_string();
  let pkg_name = "Quarantine Corrupt Mod JARs".to_string();

  if dry_run {
    return PerPackageOutcome {
      package_id: pkg_id,
      package_name: pkg_name,
      status: PerPackageStatus::Success,
      steps_completed: 1,
      steps_total: 1,
      rollback_performed: false,
      error: None,
    };
  }

  let corrupt_dir = mods_dir.join(".corrupt");
  if let Err(e) = reject_if_symlink(mods_dir).and_then(|()| reject_if_symlink(&corrupt_dir)) {
    return PerPackageOutcome {
      package_id: pkg_id,
      package_name: pkg_name,
      status: PerPackageStatus::Failed,
      steps_completed: 0,
      steps_total: 1,
      rollback_performed: false,
      error: Some(e),
    };
  }
  if let Err(e) = std::fs::create_dir_all(&corrupt_dir) {
    return PerPackageOutcome {
      package_id: pkg_id,
      package_name: pkg_name,
      status: PerPackageStatus::Failed,
      steps_completed: 0,
      steps_total: 1,
      rollback_performed: false,
      error: Some(format!("failed to create {}: {e}", corrupt_dir.display())),
    };
  }

  for jar in corrupt_jars {
    let src = Path::new(&jar.file_path);
    if !is_non_symlink_file(src) {
      continue;
    }
    let dest = MinecraftRepairOps::unique_dest_in_dir(&corrupt_dir, &jar.file_name);
    if let Err(e) = std::fs::rename(src, &dest) {
      return PerPackageOutcome {
        package_id: pkg_id,
        package_name: pkg_name,
        status: PerPackageStatus::Failed,
        steps_completed: 0,
        steps_total: 1,
        rollback_performed: false,
        error: Some(format!("failed to quarantine {}: {e}", jar.file_name)),
      };
    }
    for p in [path_str(src), path_str(&dest)] {
      if !changed_paths.contains(&p) {
        changed_paths.push(p);
      }
    }
    tracing::info!(
      file = %jar.file_name,
      reason = %jar.reason,
      dest = %dest.display(),
      "quarantined corrupt mod JAR to mods/.corrupt/"
    );
  }

  PerPackageOutcome {
    package_id: pkg_id,
    package_name: pkg_name,
    status: PerPackageStatus::Success,
    steps_completed: 1,
    steps_total: 1,
    rollback_performed: false,
    error: None,
  }
}

/// Move pre-fix `crash-reports/*.txt` and `logs/latest.log` into `.justfixit-processed-logs/`.
///
/// Prevents immediate post-fix re-scans from re-emitting stale pre-fix crash
/// evidence. Reversible via [`restore_processed_logs`] or `FileBackup` restore.
pub fn archive_processed_logs(
  instance_path: &str,
  changed_paths: &mut Vec<String>,
) -> Result<usize, String> {
  let root = Path::new(instance_path);
  let archive_root = root.join(PROCESSED_LOGS_DIR);
  reject_if_symlink(&archive_root)?;
  let mut moved = 0usize;

  let crash_dir = root.join("crash-reports");
  if is_non_symlink_dir(&crash_dir)
    && let Ok(entries) = std::fs::read_dir(&crash_dir)
  {
    let mut files: Vec<PathBuf> = entries
      .flatten()
      .map(|e| e.path())
      .filter(|p| {
        p.extension().is_some_and(|ext| ext == "txt")
          && std::fs::symlink_metadata(p).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
      })
      .collect();
    files.sort();
    for src in files {
      let Some(name) = src.file_name().map(|n| n.to_string_lossy().to_string()) else {
        continue;
      };
      let dest_dir = archive_root.join("crash-reports");
      reject_if_symlink(&dest_dir)?;
      std::fs::create_dir_all(&dest_dir)
        .map_err(|e| format!("create {}: {e}", dest_dir.display()))?;
      let dest = MinecraftRepairOps::unique_dest_in_dir(&dest_dir, &name);
      std::fs::rename(&src, &dest).map_err(|e| format!("archive {}: {e}", src.display()))?;
      for p in [path_str(&src), path_str(&dest)] {
        if !changed_paths.contains(&p) {
          changed_paths.push(p);
        }
      }
      moved += 1;
    }
  }

  let logs_dir = root.join("logs");
  let latest_log = logs_dir.join("latest.log");
  if is_non_symlink_dir(&logs_dir)
    && std::fs::symlink_metadata(&latest_log)
      .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
  {
    let dest_dir = archive_root.join("logs");
    reject_if_symlink(&dest_dir)?;
    std::fs::create_dir_all(&dest_dir)
      .map_err(|e| format!("create {}: {e}", dest_dir.display()))?;
    let dest = MinecraftRepairOps::unique_dest_in_dir(&dest_dir, "latest.log");
    std::fs::rename(&latest_log, &dest)
      .map_err(|e| format!("archive {}: {e}", latest_log.display()))?;
    for p in [path_str(&latest_log), path_str(&dest)] {
      if !changed_paths.contains(&p) {
        changed_paths.push(p);
      }
    }
    moved += 1;
  }

  Ok(moved)
}

/// Restore any logs previously archived under `<instance>/.justfixit-processed-logs/`
/// back to `crash-reports/` and `logs/latest.log`.
pub fn restore_processed_logs(instance_path: &str) -> Result<usize, String> {
  let root = Path::new(instance_path);
  let archive_root = root.join(PROCESSED_LOGS_DIR);
  if !is_non_symlink_dir(&archive_root) {
    return Ok(0);
  }
  let mut restored = 0usize;

  for sub in ["crash-reports", "logs"] {
    let archived_sub = archive_root.join(sub);
    if !is_non_symlink_dir(&archived_sub) {
      continue;
    }
    let target_sub = root.join(sub);
    reject_if_symlink(&target_sub)?;
    std::fs::create_dir_all(&target_sub)
      .map_err(|e| format!("create {}: {e}", target_sub.display()))?;
    let entries = std::fs::read_dir(&archived_sub)
      .map_err(|e| format!("read {}: {e}", archived_sub.display()))?;
    for entry in entries.flatten() {
      let src = entry.path();
      if std::fs::symlink_metadata(&src).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file()) {
        let dest = target_sub.join(entry.file_name());
        std::fs::rename(&src, &dest).map_err(|e| format!("restore {}: {e}", dest.display()))?;
        restored += 1;
      }
    }
    let _ = std::fs::remove_dir(&archived_sub);
  }
  let _ = std::fs::remove_dir(&archive_root);
  Ok(restored)
}

/// Create a full [`FileBackup`] session for `instance_path` and persist its
/// `.session.json` descriptor under `<instance>/.justfixit-backups/`.
pub fn create_instance_backup(instance_path: &str) -> Result<String, String> {
  let fs = NativeFileSystem;
  let mut backup = justfixit_minecraft_core::file_backup::FileBackup::new(instance_path, &fs)?;
  backup.backup_tree(instance_path, &fs, DEFAULT_BACKUP_MAX_BYTES)?;
  backup.save_session(&fs)
}

/// Remove an unused backup session created when a fix run made zero changes.
pub fn discard_instance_backup(session_path: &str) {
  let fs = NativeFileSystem;
  if let Ok(backup) =
    justfixit_minecraft_core::file_backup::FileBackup::load_session(session_path, &fs)
  {
    let _ = std::fs::remove_dir_all(backup.backup_dir());
  }
  let _ = std::fs::remove_file(session_path);
}

fn verify_created_path_ancestors(root: &Path, target: &Path) -> Result<(), String> {
  let root_lossy = root.to_string_lossy();
  let clean_root = Path::new(root_lossy.trim_end_matches(['/', '\\']));
  if let Ok(m) = std::fs::symlink_metadata(clean_root)
    && m.file_type().is_symlink()
  {
    return Err(format!(
      "refusing cleanup under symlinked root: {}",
      clean_root.display()
    ));
  }
  let rel = target.strip_prefix(clean_root).map_err(|_| {
    format!(
      "refusing cleanup of path outside backup root: {}",
      target.display()
    )
  })?;
  let comps: Vec<_> = rel.components().collect();
  if comps.is_empty() {
    return Err(format!(
      "refusing to remove backup root: {}",
      target.display()
    ));
  }
  let mut cursor = clean_root.to_path_buf();
  for comp in comps.iter().take(comps.len().saturating_sub(1)) {
    match comp {
      std::path::Component::Normal(seg) => {
        cursor.push(seg);
        match std::fs::symlink_metadata(&cursor) {
          Ok(m) if m.file_type().is_symlink() => {
            return Err(format!(
              "refusing cleanup through symlinked ancestor: {}",
              cursor.display()
            ));
          }
          Ok(_) => {}
          Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
          Err(e) => return Err(format!("stat ancestor {}: {e}", cursor.display())),
        }
      }
      _ => {
        return Err(format!(
          "refusing cleanup of non-normal path: {}",
          target.display()
        ));
      }
    }
  }
  Ok(())
}

fn remove_created_paths_confined(
  root: &Path,
  created: &[justfixit_minecraft_core::file_backup::CreatedPath],
) -> (usize, Vec<String>) {
  let mut removed = 0usize;
  let mut failures = Vec::new();
  for c in created {
    let trimmed = c.path.trim_end_matches(['/', '\\']);
    let path = Path::new(trimmed);
    if let Err(e) = verify_created_path_ancestors(root, path) {
      failures.push(e);
      continue;
    }
    let result = match std::fs::symlink_metadata(path) {
      Ok(m) if m.file_type().is_symlink() => {
        #[cfg(windows)]
        let r = {
          use std::os::windows::fs::MetadataExt;
          const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
          if m.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0 {
            std::fs::remove_dir(path)
          } else {
            std::fs::remove_file(path)
          }
        };
        #[cfg(not(windows))]
        let r = std::fs::remove_file(path);
        r
      }
      Ok(m) if m.file_type().is_dir() => std::fs::remove_dir_all(path),
      Ok(_) => std::fs::remove_file(path),
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
      Err(e) => Err(e),
    };
    match result {
      Ok(()) => removed += 1,
      Err(e) => failures.push(format!("{}: {e}", c.path)),
    }
  }
  (removed, failures)
}

fn restore_quarantined_mods(instance_path: &str) -> Result<usize, String> {
  let mods_dir = Path::new(instance_path).join("mods");
  if !is_non_symlink_dir(&mods_dir) {
    return Ok(0);
  }
  let mut restored = 0usize;
  for sub in [
    ".corrupt",
    ".incompatible",
    ".duplicates",
    ".disabled",
    ".replaced",
  ] {
    let qdir = mods_dir.join(sub);
    if !is_non_symlink_dir(&qdir) {
      continue;
    }
    let entries = std::fs::read_dir(&qdir).map_err(|e| format!("read {}: {e}", qdir.display()))?;
    for entry in entries.flatten() {
      let src = entry.path();
      let name = entry.file_name().to_string_lossy().to_string();
      if name.ends_with(".jar") && is_non_symlink_file(&src) {
        let dest = mods_dir.join(&name);
        if std::fs::symlink_metadata(&dest).is_err() {
          std::fs::rename(&src, &dest).map_err(|e| format!("restore {}: {e}", dest.display()))?;
          restored += 1;
        }
      } else if sub == ".disabled" && name.ends_with(".txt") && is_non_symlink_file(&src) {
        let _ = std::fs::remove_file(&src);
      }
    }
    let _ = std::fs::remove_dir(&qdir);
  }
  Ok(restored)
}

/// Undo the most recent repair on `instance_path` using the latest active
/// `.justfixit-backups/<session>.session.json` (plus quarantine / processed-log
/// restoration), then verify a clean restore.
pub fn undo_fixes(instance_path: &str) -> Result<UndoReport, String> {
  let root = Path::new(instance_path);
  let meta = std::fs::symlink_metadata(root)
    .map_err(|e| format!("cannot inspect instance {instance_path}: {e}"))?;
  if meta.file_type().is_symlink() || !meta.is_dir() {
    return Err(format!(
      "refusing undo on non-directory or symlinked instance: {instance_path}"
    ));
  }

  let fs = NativeFileSystem;
  let backup_root = root.join(justfixit_minecraft_core::file_backup::FileBackup::BACKUP_DIR_NAME);
  let mut active_sessions: Vec<PathBuf> = Vec::new();
  if is_non_symlink_dir(&backup_root)
    && let Ok(entries) = std::fs::read_dir(&backup_root)
  {
    for entry in entries.flatten() {
      let path = entry.path();
      if is_non_symlink_file(&path)
        && let Some(name) = path.file_name().and_then(|n| n.to_str())
        && name.ends_with(justfixit_minecraft_core::file_backup::FileBackup::SESSION_SUFFIX)
      {
        active_sessions.push(path);
      }
    }
  }
  active_sessions.sort();

  if let Some(session_path) = active_sessions.pop() {
    let session_str = session_path.display().to_string();
    let backup =
      justfixit_minecraft_core::file_backup::FileBackup::load_session(&session_str, &fs)?;
    let files_restored = backup.restore_all(&fs)?;
    let created = backup.paths_created_since_backup(&fs)?;
    let (artifacts_removed, cleanup_failures) =
      remove_created_paths_confined(Path::new(backup.instance_root()), &created);
    let logs_restored = restore_processed_logs(instance_path)?;

    let remaining_created = backup.paths_created_since_backup(&fs)?;
    let mut hashes_ok = true;
    for f in backup.backed_up_files() {
      if let Some(ref expected_sha) = f.sha256 {
        match fs.sha256_file(&f.original) {
          Ok(actual) if &actual == expected_sha => {}
          _ => {
            hashes_ok = false;
            break;
          }
        }
      } else if !fs.path_exists(&f.original) {
        hashes_ok = false;
        break;
      }
    }
    let verified_clean = cleanup_failures.is_empty() && remaining_created.is_empty() && hashes_ok;

    if verified_clean {
      let restored_marker = format!("{session_str}.restored");
      let _ = std::fs::rename(&session_path, &restored_marker);
    }

    return Ok(UndoReport {
      instance_path: instance_path.to_string(),
      session_path: Some(session_str),
      files_restored,
      artifacts_removed,
      logs_restored,
      quarantined_restored: 0,
      verified_clean,
      cleanup_failures,
    });
  }

  let logs_restored = restore_processed_logs(instance_path)?;
  let quarantined_restored = restore_quarantined_mods(instance_path)?;
  if logs_restored == 0 && quarantined_restored == 0 {
    return Err(format!(
      "nothing to undo at {instance_path}: no active backup session or quarantine artifacts found"
    ));
  }

  Ok(UndoReport {
    instance_path: instance_path.to_string(),
    session_path: None,
    files_restored: 0,
    artifacts_removed: 0,
    logs_restored,
    quarantined_restored,
    verified_clean: true,
    cleanup_failures: Vec::new(),
  })
}

/// Apply JFX-package fixes with full [`RepairOptions`] control (Modrinth URL
/// injection and deterministic Java installations override for offline tests).
pub async fn apply_fixes_with_options(
  report: &justfixit_minecraft_core::DiagnosticReport,
  instance_path: &str,
  system_ram: u64,
  options: RepairOptions<'_>,
) -> RepairOutcome {
  let empty_overrides = PackageOverrides::new();
  let owned_key: Option<String>;
  let trusted_key = match options.trusted_key_hex {
    Some(k) => Some(k),
    None => {
      owned_key = justfixit_jfx::resolve_trusted_key();
      owned_key.as_deref()
    }
  };
  apply_fixes_inner(
    report,
    instance_path,
    system_ram,
    options.dry_run,
    options.skip_deps,
    trusted_key,
    options.overrides.unwrap_or(&empty_overrides),
    options.modrinth_base_url,
    options.java_installations_override,
  )
  .await
}

/// Testable variant of [`apply_fixes`] taking the trusted key explicitly.
///
/// Accepts the trusted Ed25519 public key as an argument instead of resolving
/// it via `justfixit_jfx::resolve_trusted_key` (env override > compiled-in
/// default). The production demo path calls [`apply_fixes`] (resolver-based);
/// this exists so the end-to-end chain can be exercised hermetically without
/// mutating process-global environment state.
/// Verification semantics are identical ([`verify_signatures_with_key`]).
pub async fn apply_fixes_with_key(
  report: &justfixit_minecraft_core::DiagnosticReport,
  instance_path: &str,
  system_ram: u64,
  dry_run: bool,
  skip_deps: bool,
  trusted_key_hex: Option<&str>,
) -> RepairOutcome {
  apply_fixes_with_key_and_overrides(
    report,
    instance_path,
    system_ram,
    dry_run,
    skip_deps,
    trusted_key_hex,
    &PackageOverrides::new(),
  )
  .await
}

/// [`apply_fixes_with_key`] plus catalog overrides (see
/// [`apply_fixes_with_overrides`]).
pub async fn apply_fixes_with_key_and_overrides(
  report: &justfixit_minecraft_core::DiagnosticReport,
  instance_path: &str,
  system_ram: u64,
  dry_run: bool,
  skip_deps: bool,
  trusted_key_hex: Option<&str>,
  overrides: &PackageOverrides,
) -> RepairOutcome {
  apply_fixes_inner(
    report,
    instance_path,
    system_ram,
    dry_run,
    skip_deps,
    trusted_key_hex,
    overrides,
    None,
    None,
  )
  .await
}

/// [`apply_fixes_with_key_and_overrides`] with the Modrinth base URL
/// and Java installations injectable for deterministic offline tests.
#[allow(clippy::too_many_arguments)]
async fn apply_fixes_inner(
  report: &justfixit_minecraft_core::DiagnosticReport,
  instance_path: &str,
  system_ram: u64,
  dry_run: bool,
  skip_deps: bool,
  trusted_key_hex: Option<&str>,
  overrides: &PackageOverrides,
  modrinth_base_url: Option<&str>,
  java_installations_override: Option<&[crate::java_detector::JavaInstallation]>,
) -> RepairOutcome {
  let fs = NativeFileSystem;
  let ar = NativeArchiveReader;
  let scanner = ModScanner::new();
  let mods_dir = Path::new(instance_path).join("mods");
  let report_mentions_zip_or_corrupt_mod = report.issues.iter().any(|i| {
    i.category == IssueCategory::CrashDetected
      && (i.description.contains("Corrupt or truncated mod JAR")
        || i.description.contains("ZipException")
        || i.description.contains("zip END header not found"))
  });
  let corrupt_mod_jars = if report_mentions_zip_or_corrupt_mod && mods_dir.is_dir() {
    scanner
      .scan_directory_with_corrupt(&mods_dir.display().to_string(), &fs, &ar)
      .map(|(_, corrupt)| corrupt)
      .unwrap_or_default()
  } else {
    Vec::new()
  };

  let version_jar_corrupt_or_present = report.minecraft_version.as_deref().is_some_and(|v| {
    let jar_path = Path::new(instance_path)
      .join("versions")
      .join(v)
      .join(format!("{v}.jar"));
    jar_path.is_file()
  });

  // Collect JFX packages for all issues, deduplicating by source pointer.
  let mut selected_sources: Vec<&'static str> = Vec::new();
  for issue in &report.issues {
    for pkg_src in select_jfx_packages(issue) {
      if pkg_src == JFX_VERSION_JAR_CORRUPT
        && !corrupt_mod_jars.is_empty()
        && !version_jar_corrupt_or_present
      {
        // Crash ZipException came from corrupt mod JAR(s) in mods/, not a
        // missing/corrupt versions/<mc>/<mc>.jar file.
        continue;
      }
      if !selected_sources.contains(&pkg_src) {
        selected_sources.push(pkg_src);
      }
    }
  }

  let mut per_package: Vec<PerPackageOutcome> = Vec::new();
  let mut packages_succeeded = 0usize;
  let mut packages_failed = 0usize;
  let mut packages_skipped = 0usize;
  let mut rollback_required = false;
  let mut changed_paths: Vec<String> = Vec::new();
  let mut other_fix_applied = false;

  if !corrupt_mod_jars.is_empty() {
    let outcome =
      quarantine_corrupt_mod_jars(&corrupt_mod_jars, &mods_dir, dry_run, &mut changed_paths);
    match outcome.status {
      PerPackageStatus::Success => {
        packages_succeeded += 1;
        other_fix_applied = true;
      }
      PerPackageStatus::Failed => {
        packages_failed += 1;
        rollback_required = true;
      }
      _ => packages_skipped += 1,
    }
    per_package.push(outcome);
  }

  // Parse all selected packages, recording parse failures as failed entries.
  // Keep the raw JSON body alongside each parsed package so the gate can bind
  // signatures.content_hash to the actual body (reject post-signing tampering).
  let mut packages: Vec<(JfxPackageSpec, serde_json::Value)> = Vec::new();
  for src in &selected_sources {
    match parse_jfx_package(src) {
      Ok(pkg) => {
        // src already parsed successfully inside parse_jfx_package; re-parse
        // to obtain the raw body Value for the content-hash bind.
        let raw_body: serde_json::Value = serde_json::from_str(src)
          .expect("src re-parses (already validated by parse_jfx_package)");
        match catalog_override(&pkg, overrides, trusted_key_hex) {
          Some(newer) => packages.push(newer),
          None => packages.push((pkg, raw_body)),
        }
      }
      Err(e) => {
        per_package.push(PerPackageOutcome {
          package_id: "unknown".to_string(),
          package_name: "unknown".to_string(),
          status: PerPackageStatus::Failed,
          steps_completed: 0,
          steps_total: 0,
          rollback_performed: false,
          error: Some(format!("parse error: {e}")),
        });
        packages_failed += 1;
      }
    }
  }

  // Safe Mode runs last, and only if nothing else in the batch applied
  // (issue #1): it must never empty `mods/` under a later fix, and must not
  // sideline mods another fix has just repaired.
  order_safe_mode_last(&mut packages, |(p, _)| p.package_id.as_str());

  let handler = MinecraftRepairOps::new(dry_run)
    .with_skip_deps(skip_deps)
    .with_modrinth_base_url(modrinth_base_url.map(String::from))
    .with_java_installations(java_installations_override.map(|s| s.to_vec()));
  // The scan's missing-dependency ids, handed to every dependency-resolving
  // package (issue #1 follow-up).
  let scan_missing_deps = scan_missing_dependencies(report);
  // Set once a package fails after changing the instance: stop there.
  let mut halted_by: Option<String> = None;

  for (package, raw_body) in &packages {
    let name = package_name(package);
    let package_id = package.package_id.clone();

    if let Some(failed) = &halted_by {
      per_package.push(PerPackageOutcome {
        package_id: package_id.clone(),
        package_name: name.clone(),
        status: PerPackageStatus::SkippedEarlierFailure,
        steps_completed: 0,
        steps_total: 0,
        rollback_performed: false,
        error: Some(format!("not run: {failed} failed earlier on this instance")),
      });
      packages_skipped += 1;
      continue;
    }

    if package_id == MODS_SAFE_MODE_PACKAGE_ID && other_fix_applied {
      tracing::warn!(
        package_id = %package_id,
        "Mods Safe Mode held back: other fixes applied in this batch (issue #1)"
      );
      per_package.push(PerPackageOutcome {
        package_id: package_id.clone(),
        package_name: name.clone(),
        status: PerPackageStatus::SkippedSafeModeDeferred,
        steps_completed: 0,
        steps_total: 0,
        rollback_performed: false,
        error: Some(SAFE_MODE_DEFERRED_MSG.to_string()),
      });
      packages_skipped += 1;
      continue;
    }

    // skip_deps: don't run packages that call RESOLVE_MISSING_DEPS (Modrinth)
    if skip_deps && package_has_resolve_deps(package) {
      per_package.push(PerPackageOutcome {
        package_id: package_id.clone(),
        package_name: name.clone(),
        status: PerPackageStatus::SkippedManualRequired,
        steps_completed: 0,
        steps_total: 0,
        rollback_performed: false,
        error: None,
      });
      packages_skipped += 1;
      continue;
    }

    // Signature verification (fail-closed) + content_hash↔body binding.
    if !verify_signatures_with_body(package, raw_body, trusted_key_hex) {
      // Distinguish "key not configured" from "signature did not verify"
      // by inspecting the trusted key directly. This matches the public-key
      // gating the verifier does internally.
      let status = if trusted_key_hex.is_none() {
        PerPackageStatus::SkippedSigVerifyMissingKey
      } else {
        PerPackageStatus::SkippedSigVerify
      };
      per_package.push(PerPackageOutcome {
        package_id: package_id.clone(),
        package_name: name.clone(),
        status,
        steps_completed: 0,
        steps_total: 0,
        rollback_performed: false,
        error: Some("signature verification failed".to_string()),
      });
      packages_failed += 1;
      continue;
    }

    let mut executor = JfxExecutor::new(&fs, &ar, instance_path, system_ram)
      .with_dry_run(dry_run)
      .with_native_handler(&handler);

    let validation = executor.pre_validate(package);
    if !validation.valid {
      per_package.push(PerPackageOutcome {
        package_id: package_id.clone(),
        package_name: name.clone(),
        status: PerPackageStatus::Failed,
        steps_completed: 0,
        steps_total: 0,
        rollback_performed: false,
        error: Some(format!("validation: {}", validation.errors.join("; "))),
      });
      packages_failed += 1;
      continue;
    }

    // Applicability: run the package's read-only pre-flight gates (forced
    // dry-run, on a separate executor so the real run's log and context stay
    // clean). A package whose problem signal is absent is skipped before
    // `execute` is ever called.
    let applicability = JfxExecutor::new(&fs, &ar, instance_path, system_ram)
      .with_dry_run(true)
      .with_native_handler(&handler)
      .validate_applicability(package);
    if !applicability.valid {
      tracing::info!(
        package_id = %package_id,
        errors = %applicability.errors.join("; "),
        "package does not apply to this instance; skipping"
      );
      per_package.push(PerPackageOutcome {
        package_id: package_id.clone(),
        package_name: name.clone(),
        status: PerPackageStatus::SkippedPreflightFailed,
        steps_completed: 0,
        steps_total: 0,
        rollback_performed: false,
        error: Some(applicability.errors.join("; ")),
      });
      packages_skipped += 1;
      continue;
    }

    let resolves_deps = package_has_resolve_deps(package);
    if resolves_deps {
      executor.set_variable(
        SCAN_MISSING_DEPS_VAR,
        JfxValue::List(scan_missing_deps.clone()),
      );
    }

    let mut outcome = executor.execute(package);

    let (mut status, needs_rollback) = classify_execution(&outcome);
    if let Some(JfxValue::String(guidance)) = executor.get_variable(JAVA_MANUAL_REQUIRED_VAR) {
      status = PerPackageStatus::SkippedManualRequired;
      outcome.error = Some(guidance.clone());
    }
    // Honest outcome: a dependency fix that installed nothing did not fix
    // anything, whatever its step count says.
    if resolves_deps
      && matches!(status, PerPackageStatus::Success)
      && executor.get_variable(DEPS_RESOLVED_VAR) == Some(&JfxValue::Number(0))
    {
      let number = |k| match executor.get_variable(k) {
        Some(JfxValue::Number(n)) => *n,
        _ => 0,
      };
      let (requested, failed) = (number(DEPS_REQUESTED_VAR), number(DEPS_FAILED_VAR));
      let why = if requested == 0 {
        "no missing dependency was identified (scan, crash report and latest.log name none)"
          .to_string()
      } else {
        format!("{requested} missing dependency id(s) found, {failed} could not be installed")
      };
      tracing::warn!(package_id = %package_id, %why, "dependency fix resolved nothing");
      status = PerPackageStatus::NothingResolved;
      outcome.error = Some(format!("nothing resolved: {why}"));
    }
    // A dependency fix that resolved nothing still ran on (and backed up)
    // mods/, so Safe Mode stays deferred: sidelining every mod is never the
    // follow-up to "we could not find the missing dependency".
    if matches!(
      status,
      PerPackageStatus::Success | PerPackageStatus::NothingResolved
    ) || outcome.changes_attempted
    {
      other_fix_applied = true;
    }
    match status {
      PerPackageStatus::Success => packages_succeeded += 1,
      PerPackageStatus::Failed => packages_failed += 1,
      PerPackageStatus::SkippedPreflightFailed => {
        // Pre-flight said "this fix can't run here" before anything was
        // written. Skip just this fix; do not fail (and so roll back) the run.
        tracing::warn!(
          package_id = %package_id,
          error = outcome.error.as_deref().unwrap_or(""),
          "pre-flight failed before any change; skipping this fix only"
        );
        packages_skipped += 1;
      }
      _ => packages_skipped += 1,
    }
    rollback_required |= needs_rollback;
    if needs_rollback {
      tracing::warn!(
        package_id = %package_id,
        "fix failed after changing the instance; not running the remaining fixes"
      );
      halted_by = Some(package_id.clone());
    }

    // Every package, not only dependency fixes (Defect B1): a loader-mismatch
    // swap and a launcher_profiles.json rewrite are changes too.
    if let Some(JfxValue::List(paths)) = executor.get_variable(DEPS_CHANGED_PATHS_VAR) {
      for p in paths {
        if !changed_paths.contains(p) {
          changed_paths.push(p.clone());
        }
      }
    }

    per_package.push(PerPackageOutcome {
      package_id,
      package_name: name,
      status,
      steps_completed: outcome.steps_completed,
      steps_total: outcome.steps_total,
      rollback_performed: outcome.rollback_performed,
      error: outcome.error.clone(),
    });
  }

  // On rollback, scope the whole instance. Otherwise report what the fixes
  // actually changed: jars added/swapped by native ops and files written by
  // core ops (QA defect #6 / MR !67 Defect B1: changed_paths was always []).
  let rollback_required = !dry_run && rollback_required;
  let should_archive_logs = !dry_run
    && !rollback_required
    && packages_succeeded > 0
    && !changed_paths.is_empty()
    && report
      .issues
      .iter()
      .any(|i| !matches!(i.category, IssueCategory::MissingDependency));
  if should_archive_logs && let Err(e) = archive_processed_logs(instance_path, &mut changed_paths) {
    tracing::warn!(error = %e, "failed to archive pre-fix crash reports/logs");
  }
  let changed_paths = if rollback_required {
    vec![instance_path.to_string()]
  } else {
    changed_paths
  };

  RepairOutcome {
    packages_attempted: per_package.len(),
    packages_succeeded,
    packages_failed,
    packages_skipped,
    per_package,
    changed_paths,
    rollback_required,
  }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod post_fix_check_tests {
  use super::*;
  use justfixit_minecraft_core::{DiagnosticIssue, DiagnosticReport, IssueSeverity};

  fn issue(category: IssueCategory, description: &str) -> DiagnosticIssue {
    DiagnosticIssue {
      severity: IssueSeverity::Critical,
      category,
      description: description.to_string(),
      affected_mods: Vec::new(),
    }
  }

  fn report(issues: Vec<DiagnosticIssue>) -> DiagnosticReport {
    DiagnosticReport {
      instance_path: "instance".to_string(),
      minecraft_version: Some("1.20.5".to_string()),
      loader_type: None,
      issues,
      suggestions: Vec::new(),
      crash_reports_analyzed: 0,
      mods_scanned: 0,
    }
  }

  fn outcome(succeeded: usize, failed: usize, skipped: usize) -> RepairOutcome {
    RepairOutcome {
      packages_attempted: succeeded + failed + skipped,
      packages_succeeded: succeeded,
      packages_failed: failed,
      packages_skipped: skipped,
      per_package: Vec::new(),
      changed_paths: Vec::new(),
      rollback_required: false,
    }
  }

  /// When every package reports success without resolving the underlying issue, re-scan stays unchanged.
  #[test]
  fn every_package_ok_but_rescan_unchanged_is_not_fixed() {
    let before = report(vec![
      issue(IssueCategory::CrashDetected, "UnsupportedClassVersionError"),
      issue(IssueCategory::JavaVersion, "Java 17 found, 21 required"),
    ]);
    let after = before.clone();
    let check = post_fix_check(&before, &outcome(1, 0, 0), &after);
    assert_eq!(check.verdict, FixVerdict::NotFixed);
    assert_eq!(check.issues_before, 2);
    assert_eq!(check.still_reported.len(), 2);
  }

  #[test]
  fn reworded_issue_of_the_same_category_still_counts() {
    let before = report(vec![issue(
      IssueCategory::VersionIncompatibility,
      "3 mods built for another version",
    )]);
    let after = report(vec![issue(
      IssueCategory::VersionIncompatibility,
      "2 mods built for another version",
    )]);
    let check = post_fix_check(&before, &outcome(1, 0, 0), &after);
    assert_eq!(check.verdict, FixVerdict::NotFixed);
  }

  #[test]
  fn some_issues_gone_is_partially_fixed() {
    let before = report(vec![
      issue(IssueCategory::LoaderMismatch, "forge mod in fabric"),
      issue(IssueCategory::CrashDetected, "crash a"),
      issue(IssueCategory::CrashDetected, "crash b"),
    ]);
    let after = report(vec![issue(IssueCategory::CrashDetected, "crash b")]);
    let check = post_fix_check(&before, &outcome(2, 0, 0), &after);
    assert_eq!(check.verdict, FixVerdict::PartiallyFixed);
    assert_eq!(check.still_reported.len(), 1);
  }

  #[test]
  fn clean_rescan_is_fixed_only_when_nothing_failed_or_was_skipped() {
    let before = report(vec![issue(IssueCategory::LoaderMismatch, "forge mod")]);
    let after = report(Vec::new());
    assert_eq!(
      post_fix_check(&before, &outcome(1, 0, 0), &after).verdict,
      FixVerdict::Fixed
    );
    assert_eq!(
      post_fix_check(&before, &outcome(1, 0, 1), &after).verdict,
      FixVerdict::PartiallyFixed
    );
    assert_eq!(
      post_fix_check(&before, &outcome(1, 1, 0), &after).verdict,
      FixVerdict::PartiallyFixed
    );
  }

  #[test]
  fn issue_that_only_appeared_after_the_fix_is_not_counted_against_it() {
    let before = report(vec![issue(IssueCategory::LoaderMismatch, "forge mod")]);
    let after = report(vec![issue(IssueCategory::OutOfMemory, "new")]);
    let check = post_fix_check(&before, &outcome(1, 0, 0), &after);
    assert_eq!(check.verdict, FixVerdict::Fixed);
    assert!(check.still_reported.is_empty());
  }
}

#[cfg(test)]
mod disable_suspected_tests {
  use super::*;
  use tempfile::TempDir;

  fn run_disable(mods_dir: &str, suspects: &str) -> u64 {
    let ops = MinecraftRepairOps::new(false);
    let mut args = HashMap::new();
    args.insert("mods_dir".to_string(), mods_dir.to_string());
    args.insert("suspects".to_string(), suspects.to_string());
    match ops.handle_disable_suspected(&args).expect("op succeeds") {
      Some(JfxValue::Number(n)) => n,
      other => panic!("expected Number, got {other:?}"),
    }
  }

  #[test]
  fn disables_suspects_from_plain_csv() {
    let tmp = TempDir::new().expect("tempdir");
    let mods = tmp.path().display().to_string();
    std::fs::write(format!("{mods}/OptiFine_HD_U_I6.jar"), b"jar").expect("write");
    std::fs::write(format!("{mods}/sodium-0.5.8.jar"), b"jar").expect("write");
    std::fs::write(format!("{mods}/innocent-mod.jar"), b"jar").expect("write");

    let count = run_disable(&mods, "optifine, sodium");
    assert_eq!(count, 2);
    assert!(Path::new(&format!("{mods}/.disabled/OptiFine_HD_U_I6.jar")).exists());
    assert!(Path::new(&format!("{mods}/.disabled/sodium-0.5.8.jar")).exists());
    assert!(Path::new(&format!("{mods}/innocent-mod.jar")).exists());
  }

  #[test]
  fn disables_suspects_threaded_from_list_capture_display() {
    // A JFX package doing `"suspects": "$suspects"` where $suspects was
    // captured from PARSE_CRASH_LOG (JfxValue::List) resolves to "[a, b]".
    let tmp = TempDir::new().expect("tempdir");
    let mods = tmp.path().display().to_string();
    std::fs::write(format!("{mods}/optifine.jar"), b"jar").expect("write");
    std::fs::write(format!("{mods}/create-1.20.jar"), b"jar").expect("write");
    std::fs::write(format!("{mods}/innocent-mod.jar"), b"jar").expect("write");

    let count = run_disable(&mods, "[optifine, create]");
    assert_eq!(count, 2);
    assert!(Path::new(&format!("{mods}/.disabled/optifine.jar")).exists());
    assert!(Path::new(&format!("{mods}/.disabled/create-1.20.jar")).exists());
    assert!(Path::new(&format!("{mods}/innocent-mod.jar")).exists());
  }

  #[test]
  fn single_element_list_capture_matches() {
    let tmp = TempDir::new().expect("tempdir");
    let mods = tmp.path().display().to_string();
    std::fs::write(format!("{mods}/optifine.jar"), b"jar").expect("write");

    let count = run_disable(&mods, "[optifine]");
    assert_eq!(count, 1);
  }

  #[test]
  fn empty_list_capture_disables_nothing() {
    let tmp = TempDir::new().expect("tempdir");
    let mods = tmp.path().display().to_string();
    std::fs::write(format!("{mods}/innocent-mod.jar"), b"jar").expect("write");

    let count = run_disable(&mods, "[]");
    assert_eq!(count, 0);
    assert!(Path::new(&format!("{mods}/innocent-mod.jar")).exists());
  }
}

#[cfg(test)]
mod signature_tests {
  use super::*;
  use ed25519_dalek::{Signer, SigningKey};
  use justfixit_types::{WireJfxSignature, WireJfxSignatures};
  use rand::rngs::OsRng;
  use serde_json::Value;

  fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
  }

  fn make_package(package_id: &str, signatures: WireJfxSignatures) -> JfxPackageSpec {
    JfxPackageSpec {
      jfx_version: "1.0".to_string(),
      package_id: package_id.to_string(),
      version: "1.0.0".to_string(),
      metadata: Value::Null,
      signatures: serde_json::to_value(&signatures).expect("WireJfxSignatures serializes"),
      pre_flight: vec![],
      steps: vec![],
      post_flight: vec![],
      rollback: vec![],
      verification: vec![],
    }
  }

  fn signed_package(content_hash: &str, signer_key: &SigningKey, signer: &str) -> JfxPackageSpec {
    let signature = signer_key.sign(content_hash.as_bytes());
    let sig_hex = hex_encode(&signature.to_bytes());
    let sigs = WireJfxSignatures {
      vendor: None,
      platform: Some(WireJfxSignature {
        signer: signer.to_string(),
        signature: sig_hex,
        certificate: String::new(),
      }),
      content_hash: content_hash.to_string(),
      signature_format: Some("ed25519".to_string()),
    };
    make_package("io.justfixit.test.minecraft.fixture", sigs)
  }

  #[test]
  fn verifies_a_correctly_signed_package() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let pk_hex = hex_encode(signing_key.verifying_key().as_bytes());
    let pkg = signed_package("abc123-content-hash", &signing_key, "platform.justfixit.ai");
    assert!(verify_signatures_with_key(&pkg, Some(&pk_hex)));
  }

  #[test]
  fn rejects_when_key_is_not_configured() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let pkg = signed_package("any-hash", &signing_key, "platform.justfixit.ai");
    assert!(!verify_signatures_with_key(&pkg, None));
  }

  #[test]
  fn rejects_under_wrong_public_key() {
    let real = SigningKey::generate(&mut OsRng);
    let attacker = SigningKey::generate(&mut OsRng);
    let attacker_pk_hex = hex_encode(attacker.verifying_key().as_bytes());
    let pkg = signed_package("abc123", &real, "platform.justfixit.ai");
    assert!(!verify_signatures_with_key(&pkg, Some(&attacker_pk_hex)));
  }

  #[test]
  fn rejects_tampered_content_hash() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let pk_hex = hex_encode(signing_key.verifying_key().as_bytes());
    // Sign one hash, then put a different hash in the signatures block.
    let signature = signing_key.sign(b"original-hash");
    let sig_hex = hex_encode(&signature.to_bytes());
    let sigs = WireJfxSignatures {
      vendor: None,
      platform: Some(WireJfxSignature {
        signer: "platform.justfixit.ai".to_string(),
        signature: sig_hex,
        certificate: String::new(),
      }),
      content_hash: "attacker-substituted-hash".to_string(),
      signature_format: Some("ed25519".to_string()),
    };
    let pkg = make_package("io.justfixit.tamper", sigs);
    assert!(!verify_signatures_with_key(&pkg, Some(&pk_hex)));
  }

  #[test]
  fn rejects_package_with_no_signature_entry() {
    let sigs = WireJfxSignatures {
      vendor: None,
      platform: None,
      content_hash: "doesnt-matter".to_string(),
      signature_format: None,
    };
    let pkg = make_package("io.justfixit.no.signature", sigs);
    let fake_pk = hex_encode(&[0u8; 32]);
    assert!(!verify_signatures_with_key(&pkg, Some(&fake_pk)));
  }

  #[test]
  fn rejects_malformed_signature_hex() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let pk_hex = hex_encode(signing_key.verifying_key().as_bytes());
    let sigs = WireJfxSignatures {
      vendor: None,
      platform: Some(WireJfxSignature {
        signer: "platform.justfixit.ai".to_string(),
        signature: "not-real-hex".to_string(),
        certificate: String::new(),
      }),
      content_hash: "abc".to_string(),
      signature_format: Some("ed25519".to_string()),
    };
    let pkg = make_package("io.justfixit.bad.sig.hex", sigs);
    assert!(!verify_signatures_with_key(&pkg, Some(&pk_hex)));
  }

  #[test]
  fn rejects_malformed_public_key_hex() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let pkg = signed_package("abc", &signing_key, "platform.justfixit.ai");
    assert!(!verify_signatures_with_key(&pkg, Some("not-real-hex")));
  }

  #[test]
  fn falls_back_to_vendor_signature_when_platform_absent() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let pk_hex = hex_encode(signing_key.verifying_key().as_bytes());
    let signature = signing_key.sign(b"vendor-content");
    let sig_hex = hex_encode(&signature.to_bytes());
    let sigs = WireJfxSignatures {
      vendor: Some(WireJfxSignature {
        signer: "vendor.example.com".to_string(),
        signature: sig_hex,
        certificate: String::new(),
      }),
      platform: None,
      content_hash: "vendor-content".to_string(),
      signature_format: Some("ed25519".to_string()),
    };
    let pkg = make_package("io.justfixit.vendor.fallback", sigs);
    assert!(verify_signatures_with_key(&pkg, Some(&pk_hex)));
  }
}

#[cfg(test)]
mod safe_mode_dir_ops_tests {
  //! 0.1.3: Mods Safe Mode failed with "Directory not empty" when
  //! `mods.jfx-safe-mode` already existed, then the rollback's DELETE_DIR wiped
  //! the user's real `mods` folder. These pin the lossless behaviour.
  use super::*;
  use tempfile::TempDir;

  fn args(pairs: &[(&str, &Path)]) -> HashMap<String, String> {
    pairs
      .iter()
      .map(|(k, v)| ((*k).to_string(), v.display().to_string()))
      .collect()
  }

  fn rename(
    ops: &MinecraftRepairOps,
    src: &Path,
    dst: &Path,
  ) -> Result<Option<JfxValue>, JfxError> {
    ops.handle_rename_dir(&args(&[("source", src), ("dest", dst)]))
  }

  fn delete(ops: &MinecraftRepairOps, dir: &Path) -> Result<Option<JfxValue>, JfxError> {
    ops.handle_delete_dir(&args(&[("path", dir)]))
  }

  fn write(path: &Path, body: &str) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    std::fs::write(path, body).expect("write");
  }

  /// Every sibling of `dir` whose name starts with `prefix`.
  fn siblings(dir: &Path, prefix: &str) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir)
      .expect("read_dir")
      .flatten()
      .map(|e| e.path())
      .filter(|p| {
        p.file_name()
          .and_then(|n| n.to_str())
          .is_some_and(|n| n.starts_with(prefix))
      })
      .collect();
    out.sort();
    out
  }

  #[test]
  fn plain_rename_when_destination_absent() {
    let tmp = TempDir::new().expect("tmp");
    let mods = tmp.path().join("mods");
    let safe = tmp.path().join("mods.jfx-safe-mode");
    write(&mods.join("sodium.jar"), "a");
    rename(&MinecraftRepairOps::new(false), &mods, &safe).expect("rename");
    assert!(!mods.exists());
    assert_eq!(
      std::fs::read_to_string(safe.join("sodium.jar")).expect("read"),
      "a"
    );
  }

  #[test]
  fn destination_with_content_is_archived_not_an_error() {
    // The exact 0.1.2 failure: a previous safe-mode run was never rolled back.
    let tmp = TempDir::new().expect("tmp");
    let mods = tmp.path().join("mods");
    let safe = tmp.path().join("mods.jfx-safe-mode");
    write(&mods.join("new-mod.jar"), "new");
    write(&safe.join("old-mod.jar"), "old");

    rename(&MinecraftRepairOps::new(false), &mods, &safe).expect("must not fail with ENOTEMPTY");

    assert!(!mods.exists());
    assert_eq!(
      std::fs::read_to_string(safe.join("new-mod.jar")).expect("read"),
      "new"
    );
    let archived = siblings(tmp.path(), "mods.jfx-safe-mode.jfx-prev-");
    assert_eq!(archived.len(), 1, "previous sideline archived exactly once");
    assert_eq!(
      std::fs::read_to_string(archived[0].join("old-mod.jar")).expect("read"),
      "old",
      "the previously sidelined mods are still on disk"
    );
  }

  #[test]
  fn empty_destination_is_replaced() {
    let tmp = TempDir::new().expect("tmp");
    let mods = tmp.path().join("mods");
    let safe = tmp.path().join("mods.jfx-safe-mode");
    write(&mods.join("a.jar"), "a");
    std::fs::create_dir_all(&safe).expect("mkdir");
    write(&safe.join(".DS_Store"), "finder");
    rename(&MinecraftRepairOps::new(false), &mods, &safe).expect("rename");
    assert!(safe.join("a.jar").exists());
    assert!(siblings(tmp.path(), "mods.jfx-safe-mode.jfx-prev-").is_empty());
  }

  #[test]
  fn rerun_is_idempotent() {
    let tmp = TempDir::new().expect("tmp");
    let mods = tmp.path().join("mods");
    let safe = tmp.path().join("mods.jfx-safe-mode");
    write(&safe.join("a.jar"), "a");
    // Source gone, destination present: already applied.
    rename(&MinecraftRepairOps::new(false), &mods, &safe).expect("already applied");
    assert!(safe.join("a.jar").exists());
    // Fresh empty `mods` from the first run + full sideline: still safe mode.
    std::fs::create_dir_all(&mods).expect("mkdir");
    rename(&MinecraftRepairOps::new(false), &mods, &safe).expect("empty source");
    assert!(
      !mods.exists(),
      "empty source folder removed (CREATE_DIR recreates it)"
    );
    assert!(safe.join("a.jar").exists());
    assert!(siblings(tmp.path(), "mods.jfx-safe-mode.jfx-prev-").is_empty());
  }

  #[test]
  fn delete_dir_removes_empty_and_moves_aside_content() {
    let tmp = TempDir::new().expect("tmp");
    let ops = MinecraftRepairOps::new(false);
    let empty = tmp.path().join("fresh");
    std::fs::create_dir_all(&empty).expect("mkdir");
    write(&empty.join("Thumbs.db"), "x");
    delete(&ops, &empty).expect("delete empty");
    assert!(!empty.exists());
    assert!(siblings(tmp.path(), "fresh.jfx-removed-").is_empty());

    let mods = tmp.path().join("mods");
    write(&mods.join("keep.jar"), "keep");
    delete(&ops, &mods).expect("delete non-empty");
    assert!(!mods.exists(), "path is gone, as the fix expects");
    let aside = siblings(tmp.path(), "mods.jfx-removed-");
    assert_eq!(aside.len(), 1);
    assert_eq!(
      std::fs::read_to_string(aside[0].join("keep.jar")).expect("read"),
      "keep"
    );
  }

  #[test]
  fn rollback_with_missing_backup_puts_the_original_back() {
    // Rollback idiom: DELETE_DIR(mods) then RENAME_DIR(mods.backup -> mods),
    // where mods.backup was never created. 0.1.2 deleted every mod here.
    let tmp = TempDir::new().expect("tmp");
    let ops = MinecraftRepairOps::new(false);
    let mods = tmp.path().join("mods");
    let backup = tmp.path().join("mods.backup");
    write(&mods.join("precious.jar"), "precious");

    delete(&ops, &mods).expect("delete");
    let err = rename(&ops, &backup, &mods).expect_err("nothing to restore from is reported");
    assert!(
      err.to_string().contains("kept"),
      "error explains the folder was kept: {err}"
    );
    assert_eq!(
      std::fs::read_to_string(mods.join("precious.jar")).expect("mods restored"),
      "precious"
    );
    assert!(siblings(tmp.path(), "mods.jfx-removed-").is_empty());
  }

  #[test]
  fn dry_run_touches_nothing() {
    let tmp = TempDir::new().expect("tmp");
    let ops = MinecraftRepairOps::new(true);
    let mods = tmp.path().join("mods");
    write(&mods.join("a.jar"), "a");
    rename(&ops, &mods, &tmp.path().join("x")).expect("dry rename");
    delete(&ops, &mods).expect("dry delete");
    assert!(mods.join("a.jar").exists());
  }

  #[test]
  fn safe_mode_package_end_to_end_with_stale_sideline() {
    // Run the real signed package's steps through the executor against a
    // tree that already has mods.jfx-safe-mode from an earlier run.
    let tmp = TempDir::new().expect("tmp");
    let root = tmp.path();
    write(&root.join("mods").join("current.jar"), "current");
    write(
      &root.join("mods.jfx-safe-mode").join("earlier.jar"),
      "earlier",
    );

    let package = parse_jfx_package(JFX_MODS_SAFE_MODE).expect("parse");
    let fs = NativeFileSystem;
    let ar = NativeArchiveReader;
    let handler = MinecraftRepairOps::new(false);
    let instance = root.display().to_string();
    let mut executor =
      JfxExecutor::new(&fs, &ar, &instance, 8 * 1024 * 1024 * 1024).with_native_handler(&handler);
    let outcome = executor.execute(&package);

    assert!(
      outcome.success,
      "safe mode must succeed: {:?}",
      outcome.error
    );
    assert!(!outcome.rollback_performed);
    assert!(
      root.join("mods").is_dir(),
      "fresh empty mods folder created"
    );
    // QA 0.1.3 issue #3: the earlier sideline is the user's and stays exactly
    // where it is; this run's sideline gets a unique name instead.
    assert_eq!(
      std::fs::read_to_string(root.join("mods.jfx-safe-mode.jfx-1").join("current.jar"))
        .expect("read"),
      "current"
    );
    assert_eq!(
      std::fs::read_to_string(root.join("mods.jfx-safe-mode").join("earlier.jar")).expect("read"),
      "earlier",
      "earlier sideline preserved in place"
    );
    assert!(siblings(root, "mods.jfx-safe-mode.jfx-prev-").is_empty());
  }
}

#[cfg(test)]
mod catalog_override_tests {
  //! 0.1.3: a newer, correctly signed catalog copy of an embedded package is
  //! preferred; anything else falls back to the embedded copy.
  use super::*;
  use ed25519_dalek::{Signer, SigningKey};
  use rand::rngs::OsRng;

  fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
  }

  /// The embedded JVM-memory package re-versioned and re-signed with `key`.
  fn resigned(version: &str, key: &SigningKey) -> String {
    let mut v: serde_json::Value = serde_json::from_str(JFX_JVM_MEMORY).unwrap();
    v["version"] = serde_json::Value::String(version.to_string());
    let hash = justfixit_jfx::recompute_content_hash(&v).unwrap();
    let sig = hex(&key.sign(hash.as_bytes()).to_bytes());
    v["signatures"]["content_hash"] = serde_json::Value::String(hash);
    v["signatures"]["platform"]["signature"] = serde_json::Value::String(sig.clone());
    if v["signatures"].get("vendor").is_some() {
      v["signatures"]["vendor"]["signature"] = serde_json::Value::String(sig);
    }
    serde_json::to_string(&v).unwrap()
  }

  fn embedded() -> JfxPackageSpec {
    parse_jfx_package(JFX_JVM_MEMORY).unwrap()
  }

  #[test]
  fn newer_signed_catalog_copy_wins() {
    let key = SigningKey::generate(&mut OsRng);
    let pk = hex(key.verifying_key().as_bytes());
    let emb = embedded();
    let mut o = PackageOverrides::new();
    o.insert(emb.package_id.clone(), resigned("99.0.0", &key));
    let (pkg, _) = catalog_override(&emb, &o, Some(&pk)).expect("override used");
    assert_eq!(pkg.version, "99.0.0");
  }

  #[test]
  fn wrong_key_older_version_or_garbage_falls_back() {
    let key = SigningKey::generate(&mut OsRng);
    let other = SigningKey::generate(&mut OsRng);
    let pk = hex(key.verifying_key().as_bytes());
    let emb = embedded();
    let id = emb.package_id.clone();

    let mut o = PackageOverrides::new();
    o.insert(id.clone(), resigned("99.0.0", &other));
    assert!(
      catalog_override(&emb, &o, Some(&pk)).is_none(),
      "signed by an untrusted key"
    );

    o.insert(id.clone(), resigned("0.0.1", &key));
    assert!(catalog_override(&emb, &o, Some(&pk)).is_none(), "not newer");

    o.insert(id.clone(), "{not json".to_string());
    assert!(
      catalog_override(&emb, &o, Some(&pk)).is_none(),
      "unparseable"
    );

    o.insert(id, resigned("99.0.0", &key));
    assert!(catalog_override(&emb, &o, None).is_none(), "no trusted key");
  }

  #[test]
  fn verify_signatures_rejects_compiled_revoked_package_even_with_valid_signature() {
    let key = SigningKey::generate(&mut OsRng);
    let pk = hex(key.verifying_key().as_bytes());
    let manifest = justfixit_jfx::builtin_revocation_manifest()
      .expect("built-in revocation manifest must parse");
    let entry = manifest
      .revoked_packages
      .first()
      .expect("compiled revocation manifest must have entries");
    let revoked_ver = entry
      .versions
      .first()
      .expect("revoked package entry must have a version");

    let mut v: serde_json::Value = serde_json::from_str(JFX_JVM_MEMORY).unwrap();
    v["package_id"] = serde_json::Value::String(entry.package_id.clone());
    v["version"] = serde_json::Value::String(revoked_ver.clone());
    let hash = justfixit_jfx::recompute_content_hash(&v).unwrap();
    let sig = hex(&key.sign(hash.as_bytes()).to_bytes());
    v["signatures"]["content_hash"] = serde_json::Value::String(hash);
    v["signatures"]["platform"]["signature"] = serde_json::Value::String(sig.clone());
    if v["signatures"].get("vendor").is_some() {
      v["signatures"]["vendor"]["signature"] = serde_json::Value::String(sig);
    }

    let revoked_pkg = parse_jfx_package(&serde_json::to_string(&v).unwrap()).unwrap();
    assert!(
      !verify_signatures_with_key(&revoked_pkg, Some(&pk)),
      "validly signed package whose (package_id, version) is revoked must be rejected"
    );

    let unrevoked_pkg = parse_jfx_package(&resigned("99.0.0", &key)).unwrap();
    assert!(
      verify_signatures_with_key(&unrevoked_pkg, Some(&pk)),
      "validly signed unrevoked package should still pass"
    );
  }

  #[test]
  fn version_ordering() {
    assert!(version_newer("1.0.1", "1.0.0"));
    assert!(version_newer("1.10.0", "1.9.9"));
    assert!(!version_newer("1.0.0", "1.0.0"));
    assert!(!version_newer("1.0", "1.0.0"));
    assert!(version_newer("2.0.0-beta", "1.9.0"));
  }
}

#[cfg(test)]
mod qa_013_fix_engine_tests {
  //! QA 0.1.3 blocker 3: Minecraft "create needs flywheel" run.
  use super::*;
  use justfixit_minecraft_core::jfx_executor::StepLog;
  use tempfile::TempDir;

  #[allow(clippy::fn_params_excessive_bools)] // test table builder
  fn outcome(
    success: bool,
    preflight_failed: bool,
    changes: bool,
    skipped: bool,
  ) -> ExecutionOutcome {
    ExecutionOutcome {
      success,
      steps_completed: 0,
      steps_total: 1,
      rollback_performed: false,
      log: if skipped {
        vec![StepLog {
          step: 1,
          op: "X".into(),
          status: StepStatus::Skipped,
          message: String::new(),
        }]
      } else {
        Vec::new()
      },
      error: (!success).then(|| "boom".to_string()),
      preflight_failed,
      changes_attempted: changes,
    }
  }

  /// 3b: only a failure after writing asks for the whole-instance rollback.
  #[test]
  fn classify_execution_rollback_only_after_changes() {
    assert!(matches!(
      classify_execution(&outcome(true, false, true, false)),
      (PerPackageStatus::Success, false)
    ));
    assert!(matches!(
      classify_execution(&outcome(false, true, false, false)),
      (PerPackageStatus::SkippedPreflightFailed, false)
    ));
    // Pre-flight that wrote (e.g. BACKUP_DIR) then failed: conservative.
    assert!(matches!(
      classify_execution(&outcome(false, true, true, false)),
      (PerPackageStatus::Failed, true)
    ));
    assert!(matches!(
      classify_execution(&outcome(false, false, true, false)),
      (PerPackageStatus::Failed, true)
    ));
    // Failed before any write (e.g. arg resolution): failed, nothing to undo.
    assert!(matches!(
      classify_execution(&outcome(false, false, false, false)),
      (PerPackageStatus::Failed, false)
    ));
    assert!(matches!(
      classify_execution(&outcome(false, false, false, true)),
      (PerPackageStatus::SkippedManualRequired, false)
    ));
  }

  /// A Forge 1.20.1 instance with Create but no Flywheel and NO logs/.
  fn instance() -> (TempDir, String) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().display().to_string();
    std::fs::create_dir_all(format!("{root}/mods")).unwrap();
    std::fs::write(
      format!("{root}/mods/create-1.20.1-0.5.1.f.jar"),
      b"not a real jar",
    )
    .unwrap();
    std::fs::create_dir_all(format!("{root}/versions/1.20.1-forge-47.2.0")).unwrap();
    std::fs::write(
      format!("{root}/launcher_profiles.json"),
      r#"{"profiles":{"forge":{"name":"forge","type":"custom","lastVersionId":"1.20.1-forge-47.2.0"}}}"#,
    )
    .unwrap();
    (tmp, root)
  }

  fn run(src: &str, root: &str, dry_run: bool) -> ExecutionOutcome {
    let pkg = parse_jfx_package(src).unwrap();
    let fs = NativeFileSystem;
    let ar = NativeArchiveReader;
    let handler = MinecraftRepairOps::new(dry_run);
    JfxExecutor::new(&fs, &ar, root, 16 * 1024 * 1024 * 1024)
      .with_dry_run(dry_run)
      .with_native_handler(&handler)
      .execute(&pkg)
  }

  /// 3a with the real signed package: no latest.log is not a pre-flight error.
  #[test]
  fn missing_dependency_preflight_passes_without_latest_log() {
    let (_tmp, root) = instance();
    let o = run(JFX_MISSING_DEP, &root, true);
    assert!(!o.preflight_failed, "pre-flight failed: {:?}", o.error);
    assert!(
      !o.log
        .iter()
        .any(|l| l.message.contains("failed to read crash log")),
      "{:?}",
      o.log
    );
  }

  /// 3d with the real signed package: the dry-run preview of loader-mismatch
  /// resolves `$fix_result` (step 5) instead of warning "variable not found".
  #[test]
  fn loader_mismatch_dry_run_resolves_fix_result() {
    let (_tmp, root) = instance();
    let o = run(JFX_LOADER_MISMATCH, &root, true);
    let unresolved: Vec<_> = o
      .log
      .iter()
      .filter(|l| l.message.contains("variable not found"))
      .collect();
    assert!(
      unresolved.is_empty(),
      "unresolved variables: {unresolved:?}; error={:?}",
      o.error
    );
    assert!(!o.preflight_failed, "pre-flight failed: {:?}", o.error);
  }
}

#[cfg(test)]
mod qa_013_issue3_tests {
  //! QA 0.1.3 issue #3: a user's own `mods.backup` / `mods.jfx-safe-mode`
  //! FILE collided with the fixed artifact names (os error 17), and the
  //! package rollback then renamed the user's file over `mods`.
  use super::*;
  use ed25519_dalek::{Signer, SigningKey};
  use tempfile::TempDir;

  const USER_BACKUP: &[u8] = b"user's own notes called mods.backup";
  const USER_SAFE: &[u8] = b"user's own file called mods.jfx-safe-mode";

  /// Forge 1.20.1 instance with two mods and, optionally, the user's files.
  fn instance(backup_file: bool, safe_file: bool) -> (TempDir, String) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().display().to_string();
    std::fs::create_dir_all(format!("{root}/mods")).unwrap();
    std::fs::write(format!("{root}/mods/create-1.20.1-0.5.1.f.jar"), b"create").unwrap();
    std::fs::write(format!("{root}/mods/jei-1.20.1.jar"), b"jei").unwrap();
    std::fs::create_dir_all(format!("{root}/versions/1.20.1-forge-47.2.0")).unwrap();
    std::fs::write(
      format!("{root}/launcher_profiles.json"),
      r#"{"profiles":{"forge":{"name":"forge","type":"custom","lastVersionId":"1.20.1-forge-47.2.0"}}}"#,
    )
    .unwrap();
    if backup_file {
      std::fs::write(format!("{root}/mods.backup"), USER_BACKUP).unwrap();
    }
    if safe_file {
      std::fs::write(format!("{root}/mods.jfx-safe-mode"), USER_SAFE).unwrap();
    }
    (tmp, root)
  }

  /// The real loader-mismatch package with its network step (4,
  /// REPLACE_MISMATCHED_MODS) swapped for `step4`, so the test is hermetic.
  fn loader_mismatch_with(step4: serde_json::Value) -> String {
    let mut v: serde_json::Value = serde_json::from_str(JFX_LOADER_MISMATCH).unwrap();
    let main = v["execution"]["steps"].as_array_mut().unwrap();
    let i = main.iter().position(|s| s["step"] == 4).unwrap();
    main[i] = step4;
    v.to_string()
  }

  fn step4_ok() -> serde_json::Value {
    serde_json::json!({"step": 4, "op": "LOG", "args": {"message": "ok"}, "capture": null, "on_fail": "ROLLBACK"})
  }

  fn step4_fail() -> serde_json::Value {
    serde_json::json!({"step": 4, "op": "RENAME_DIR",
      "args": {"source": "$mc_dir/no-such-dir", "dest": "$mc_dir/no-such-dir.x"}, "on_fail": "ROLLBACK"})
  }

  fn run(src: &str, root: &str) -> ExecutionOutcome {
    let pkg = parse_jfx_package(src).unwrap();
    let (fs, ar) = (NativeFileSystem, NativeArchiveReader);
    let handler = MinecraftRepairOps::new(false);
    JfxExecutor::new(&fs, &ar, root, 16 * 1024 * 1024 * 1024)
      .with_native_handler(&handler)
      .execute(&pkg)
  }

  #[test]
  fn plain_file_mods_backup_is_left_alone_and_backup_goes_to_a_unique_dir() {
    let (_tmp, root) = instance(true, false);
    let o = run(&loader_mismatch_with(step4_ok()), &root);
    assert!(o.success, "{:?} {:?}", o.error, o.log);
    assert_eq!(
      std::fs::read(format!("{root}/mods.backup")).unwrap(),
      USER_BACKUP
    );
    assert_eq!(
      std::fs::read(format!("{root}/mods.backup.jfx-1/jei-1.20.1.jar")).unwrap(),
      b"jei"
    );
  }

  #[test]
  fn plain_file_mods_backup_failed_fix_rolls_back_without_touching_it() {
    let (_tmp, root) = instance(true, false);
    let o = run(&loader_mismatch_with(step4_fail()), &root);
    assert!(!o.success);
    assert!(o.rollback_performed, "{:?}", o.log);
    let err = o.error.unwrap_or_default();
    assert!(!err.contains("os error 17"), "{err}");
    assert_eq!(
      std::fs::read(format!("{root}/mods.backup")).unwrap(),
      USER_BACKUP
    );
    assert!(Path::new(&format!("{root}/mods")).is_dir());
    assert_eq!(
      std::fs::read(format!("{root}/mods/create-1.20.1-0.5.1.f.jar")).unwrap(),
      b"create"
    );
    assert_eq!(
      std::fs::read(format!("{root}/mods/jei-1.20.1.jar")).unwrap(),
      b"jei"
    );
    assert!(!Path::new(&format!("{root}/mods.backup.jfx-1")).exists());
  }

  #[test]
  fn plain_file_safe_mode_name_is_left_alone_and_mods_sideline_to_a_unique_dir() {
    let (_tmp, root) = instance(false, true);
    let o = run(JFX_MODS_SAFE_MODE, &root);
    assert!(o.success, "{:?} {:?}", o.error, o.log);
    assert_eq!(
      std::fs::read(format!("{root}/mods.jfx-safe-mode")).unwrap(),
      USER_SAFE
    );
    assert_eq!(
      std::fs::read(format!("{root}/mods.jfx-safe-mode.jfx-1/jei-1.20.1.jar")).unwrap(),
      b"jei"
    );
    assert!(
      std::fs::read_dir(format!("{root}/mods"))
        .unwrap()
        .next()
        .is_none()
    );
  }

  /// Re-sign a package (version bumped) with a test key, as a catalog override.
  fn resign(src: &str, version: &str, key: &SigningKey) -> String {
    let mut v: serde_json::Value = serde_json::from_str(src).unwrap();
    v["version"] = serde_json::json!(version);
    let hash = justfixit_jfx::recompute_content_hash(&v).unwrap();
    let sig: String = key
      .sign(hash.as_bytes())
      .to_bytes()
      .iter()
      .map(|b| format!("{b:02x}"))
      .collect();
    v["signatures"] = serde_json::json!({
      "platform": {"signer": "test", "signature": sig, "certificate": ""},
      "content_hash": hash, "signature_format": "ed25519"
    });
    v.to_string()
  }

  /// The orchestrator checks applicability (read-only pre-flight gates)
  /// before `execute`: a package whose gate refuses is reported as
  /// SkippedPreflightFailed with a "not applicable" error, and the instance
  /// is untouched.
  #[tokio::test(flavor = "multi_thread")]
  async fn orchestrator_skips_package_whose_applicability_gate_refuses() {
    let (_tmp, root) = instance(false, true);
    let before: Vec<_> = {
      let mut v: Vec<_> = walk_names(&root);
      v.sort();
      v
    };
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let pubhex: String = key
      .verifying_key()
      .to_bytes()
      .iter()
      .map(|b| format!("{b:02x}"))
      .collect();
    let mut v: serde_json::Value = serde_json::from_str(JFX_MODS_SAFE_MODE).unwrap();
    let pf = v["execution"]["pre_flight"].as_array_mut().unwrap();
    let n = pf.len() + 1;
    pf.push(serde_json::json!({
      "step": n, "op": "REQUIRE_FILE",
      "args": {"path": "$mc_dir/__signal_that_is_not_there__"}, "on_fail": "ABORT"
    }));
    let gated = v.to_string();
    let id = parse_jfx_package(&gated).unwrap().package_id;
    let mut overrides = PackageOverrides::new();
    overrides.insert(id.clone(), resign(&gated, "9.0.0", &key));
    let report = justfixit_minecraft_core::DiagnosticReport {
      instance_path: root.clone(),
      minecraft_version: Some("1.20.1".into()),
      loader_type: Some("forge".into()),
      issues: vec![justfixit_minecraft_core::DiagnosticIssue {
        severity: justfixit_minecraft_core::IssueSeverity::Critical,
        category: IssueCategory::CrashDetected,
        description: "FML crash".to_string(),
        affected_mods: vec![],
      }],
      suggestions: vec![],
      crash_reports_analyzed: 0,
      mods_scanned: 2,
    };
    let out = apply_fixes_with_key_and_overrides(
      &report,
      &root,
      16 * 1024 * 1024 * 1024,
      false,
      true,
      Some(&pubhex),
      &overrides,
    )
    .await;
    let p = out
      .per_package
      .iter()
      .find(|p| p.package_id == id)
      .unwrap_or_else(|| panic!("{:?}", out.per_package));
    assert!(
      matches!(p.status, PerPackageStatus::SkippedPreflightFailed),
      "{:?}",
      p
    );
    assert!(
      p.error.as_deref().unwrap_or("").contains("not applicable"),
      "{p:?}"
    );
    assert!(!out.rollback_required);
    let mut after = walk_names(&root);
    after.sort();
    assert_eq!(before, after, "instance changed");
  }

  fn walk_names(root: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![PathBuf::from(root)];
    while let Some(d) = stack.pop() {
      for e in std::fs::read_dir(&d).unwrap() {
        let p = e.unwrap().path();
        out.push(p.to_string_lossy().to_string());
        if p.is_dir() {
          stack.push(p);
        }
      }
    }
    out
  }

  /// A fix that fails after changing the instance stops the later fixes.
  #[tokio::test(flavor = "multi_thread")]
  async fn later_fixes_do_not_run_after_a_fix_failed_mid_way() {
    let (_tmp, root) = instance(true, true);
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let pubhex: String = key
      .verifying_key()
      .to_bytes()
      .iter()
      .map(|b| format!("{b:02x}"))
      .collect();
    let lm = loader_mismatch_with(step4_fail());
    let mut overrides = PackageOverrides::new();
    for src in [lm.as_str(), JFX_MODS_SAFE_MODE] {
      let id = parse_jfx_package(src).unwrap().package_id;
      overrides.insert(id, resign(src, "9.0.0", &key));
    }
    let issue = |category, description: &str| justfixit_minecraft_core::DiagnosticIssue {
      severity: justfixit_minecraft_core::IssueSeverity::Critical,
      category,
      description: description.to_string(),
      affected_mods: vec![],
    };
    let report = justfixit_minecraft_core::DiagnosticReport {
      instance_path: root.clone(),
      minecraft_version: Some("1.20.1".into()),
      loader_type: Some("forge".into()),
      issues: vec![
        issue(IssueCategory::LoaderMismatch, "loader mismatch"),
        issue(IssueCategory::CrashDetected, "FML crash"),
      ],
      suggestions: vec![],
      crash_reports_analyzed: 0,
      mods_scanned: 2,
    };
    let out = apply_fixes_with_key_and_overrides(
      &report,
      &root,
      16 * 1024 * 1024 * 1024,
      false,
      true,
      Some(&pubhex),
      &overrides,
    )
    .await;
    let statuses: Vec<_> = out
      .per_package
      .iter()
      .map(|p| (p.package_id.clone(), format!("{:?}", p.status)))
      .collect();
    assert!(out.rollback_required, "{statuses:?}");
    assert_eq!(statuses[0].1, "Failed", "{statuses:?}");
    assert!(
      statuses[1..]
        .iter()
        .all(|(_, s)| s == "SkippedEarlierFailure"),
      "{statuses:?}"
    );
    // Safe Mode never ran: the user's file is untouched and mods/ still holds the mods.
    assert_eq!(
      std::fs::read(format!("{root}/mods.jfx-safe-mode")).unwrap(),
      USER_SAFE
    );
    assert_eq!(
      std::fs::read(format!("{root}/mods/jei-1.20.1.jar")).unwrap(),
      b"jei"
    );
  }
}

#[cfg(test)]
mod issue1_safe_mode_batch_tests {
  //! Issue #1 (QA 0.1.3 round 2): in Apply All, Mods Safe Mode ran first,
  //! moved every mod into `mods.jfx-safe-mode/` and left `mods/` empty; the
  //! missing-dependency fix then ran on the empty folder ("Resolved: 0") and
  //! the user was left with no mods and nothing fixed.
  use super::*;
  use ed25519_dalek::{Signer, SigningKey};
  use tempfile::TempDir;

  /// Forge 1.20.1 instance with two mods and no logs (no crash evidence).
  fn instance() -> (TempDir, String) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().display().to_string();
    std::fs::create_dir_all(format!("{root}/mods")).unwrap();
    std::fs::write(format!("{root}/mods/create-1.20.1-0.5.1.f.jar"), b"create").unwrap();
    std::fs::write(format!("{root}/mods/jei-1.20.1.jar"), b"jei").unwrap();
    std::fs::create_dir_all(format!("{root}/versions/1.20.1-forge-47.2.0")).unwrap();
    std::fs::write(
      format!("{root}/launcher_profiles.json"),
      r#"{"profiles":{"forge":{"name":"forge","type":"custom","lastVersionId":"1.20.1-forge-47.2.0"}}}"#,
    )
    .unwrap();
    (tmp, root)
  }

  fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
  }

  /// Re-sign `src` (version bumped) with a test key, as a catalog override.
  fn resign(src: &str, key: &SigningKey) -> String {
    let mut v: serde_json::Value = serde_json::from_str(src).unwrap();
    v["version"] = serde_json::json!("9.0.0");
    let hash = justfixit_jfx::recompute_content_hash(&v).unwrap();
    let sig = hex(&key.sign(hash.as_bytes()).to_bytes());
    v["signatures"] = serde_json::json!({
      "platform": {"signer": "test", "signature": sig, "certificate": ""},
      "content_hash": hash, "signature_format": "ed25519"
    });
    v.to_string()
  }

  fn report(
    root: &str,
    issues: &[(IssueCategory, &str)],
  ) -> justfixit_minecraft_core::DiagnosticReport {
    justfixit_minecraft_core::DiagnosticReport {
      instance_path: root.to_string(),
      minecraft_version: Some("1.20.1".into()),
      loader_type: Some("forge".into()),
      issues: issues
        .iter()
        .map(|(category, d)| justfixit_minecraft_core::DiagnosticIssue {
          severity: justfixit_minecraft_core::IssueSeverity::Critical,
          category: category.clone(),
          description: (*d).to_string(),
          affected_mods: vec![],
        })
        .collect(),
      suggestions: vec![],
      crash_reports_analyzed: 0,
      mods_scanned: 2,
    }
  }

  async fn apply(
    root: &str,
    issues: &[(IssueCategory, &str)],
    signed: &[&str],
  ) -> (RepairOutcome, Vec<(String, String)>) {
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let pubhex = hex(&key.verifying_key().to_bytes());
    let mut overrides = PackageOverrides::new();
    for src in signed {
      let id = parse_jfx_package(src).unwrap().package_id;
      overrides.insert(id, resign(src, &key));
    }
    let out = apply_fixes_with_key_and_overrides(
      &report(root, issues),
      root,
      16 * 1024 * 1024 * 1024,
      false,
      false,
      Some(&pubhex),
      &overrides,
    )
    .await;
    let statuses = out
      .per_package
      .iter()
      .map(|p| (p.package_id.clone(), format!("{:?}", p.status)))
      .collect();
    (out, statuses)
  }

  fn mods_in(dir: &str) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
      .unwrap()
      .filter_map(Result::ok)
      .filter(|e| e.path().is_file())
      .map(|e| e.file_name().to_string_lossy().into_owned())
      .collect();
    v.sort();
    v
  }

  /// The QA scenario: the crash issue (selects Safe Mode) is listed before the
  /// missing-dependency issue, and missing-dependency resolves nothing.
  #[tokio::test(flavor = "multi_thread")]
  async fn apply_all_with_safe_mode_and_missing_dependency_never_empties_mods() {
    let (_tmp, root) = instance();
    let (out, statuses) = apply(
      &root,
      &[
        (IssueCategory::CrashDetected, "FML crash"),
        (IssueCategory::MissingDependency, "missing dependency"),
      ],
      &[JFX_MODS_SAFE_MODE, JFX_MISSING_DEP],
    )
    .await;

    assert!(!out.rollback_required, "{statuses:?}");
    assert_eq!(
      statuses,
      vec![
        // Nothing names the missing dependency, so nothing is resolved, and
        // that is no longer reported as Success (QA 0.1.7, !67).
        (
          "com.minecraft.missing-dependency.fix".to_string(),
          "NothingResolved".to_string()
        ),
        (
          MODS_SAFE_MODE_PACKAGE_ID.to_string(),
          "SkippedSafeModeDeferred".to_string()
        ),
      ]
    );
    assert_eq!(out.packages_succeeded, 0);
    assert!(out.fixed_nothing() && !out.all_succeeded());
    // mods/ still holds every mod, and nothing was sidelined.
    assert_eq!(
      mods_in(&format!("{root}/mods")),
      vec!["create-1.20.1-0.5.1.f.jar", "jei-1.20.1.jar"]
    );
    assert!(!Path::new(&format!("{root}/mods.jfx-safe-mode")).exists());
    let deferred = &out.per_package[1];
    assert!(
      deferred
        .error
        .as_deref()
        .unwrap_or_default()
        .contains("on its own"),
      "{deferred:?}"
    );
  }

  /// Safe Mode on its own still does its job.
  #[tokio::test(flavor = "multi_thread")]
  async fn safe_mode_alone_still_sidelines_mods() {
    let (_tmp, root) = instance();
    let (out, statuses) = apply(
      &root,
      &[(IssueCategory::CrashDetected, "FML crash")],
      &[JFX_MODS_SAFE_MODE],
    )
    .await;
    assert_eq!(
      statuses,
      vec![(MODS_SAFE_MODE_PACKAGE_ID.to_string(), "Success".to_string())]
    );
    assert!(!out.rollback_required);
    assert!(mods_in(&format!("{root}/mods")).is_empty());
    assert_eq!(
      mods_in(&format!("{root}/mods.jfx-safe-mode")),
      vec!["create-1.20.1-0.5.1.f.jar", "jei-1.20.1.jar"]
    );
  }

  #[test]
  fn order_safe_mode_last_keeps_the_rest_in_order() {
    let mut ids = vec!["a.fix", MODS_SAFE_MODE_PACKAGE_ID, "b.fix", "c.fix"];
    order_safe_mode_last(&mut ids, |s| *s);
    assert_eq!(
      ids,
      vec!["a.fix", "b.fix", "c.fix", MODS_SAFE_MODE_PACKAGE_ID]
    );
  }
}

#[cfg(test)]
mod issue1_missing_dependency_tests {
  //! Issue #1 follow-up (QA 0.1.7 on !67): the missing-dependency fix read
  //! only `missing_mods` from `logs/latest.log`, the scan's issues were never
  //! passed in, and the crash parser never read "Mod 'x' requires 'y'", so it
  //! resolved nothing ("Resolved: 0") and still reported Success 13/13.
  use super::*;
  use ed25519_dalek::{Signer, SigningKey};
  use justfixit_minecraft_core::orchestrator::MinecraftDiagnostics;
  use sha2::{Digest, Sha512};
  use std::io::{Read as _, Write as _};
  use tempfile::TempDir;

  fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
  }

  fn resign(src: &str, key: &SigningKey) -> String {
    let mut v: serde_json::Value = serde_json::from_str(src).unwrap();
    v["version"] = serde_json::json!("9.0.0");
    let hash = justfixit_jfx::recompute_content_hash(&v).unwrap();
    let sig = hex(&key.sign(hash.as_bytes()).to_bytes());
    v["signatures"] = serde_json::json!({
      "platform": {"signer": "test", "signature": sig, "certificate": ""},
      "content_hash": hash, "signature_format": "ed25519"
    });
    v.to_string()
  }

  /// A real (zip) Fabric mod jar declaring `id`.
  fn mod_jar(id: &str) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts =
      zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    zip.start_file("fabric.mod.json", opts).unwrap();
    let meta = serde_json::json!({
      "schemaVersion": 1, "id": id, "version": "1.0.0", "name": id,
      "depends": {"fabricloader": ">=0.14.0"}
    });
    zip.write_all(meta.to_string().as_bytes()).unwrap();
    zip.finish().unwrap().into_inner()
  }

  /// Minimal Modrinth stand-in on 127.0.0.1: search finds only `provides`,
  /// which has one version whose file is a real jar with a correct sha512.
  /// Returns the base URL.
  fn stub_modrinth(provides: &'static str) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let jar = mod_jar(provides);
    let sha512 = hex(&Sha512::digest(&jar));
    let file_url = format!("{base}/files/{provides}-1.0.0.jar");
    std::thread::spawn(move || {
      for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        let mut buf = [0u8; 16384];
        let n = s.read(&mut buf).unwrap_or(0);
        let req = String::from_utf8_lossy(&buf[..n]).into_owned();
        let path = req.split_whitespace().nth(1).unwrap_or("").to_string();
        let (status, body): (&str, Vec<u8>) = if path.starts_with("/v2/search") {
          let hits = if path.contains(&format!("query={provides}&")) {
            serde_json::json!([{
              "slug": provides, "title": provides, "project_type": "mod",
              "project_id": "stubproj"
            }])
          } else {
            serde_json::json!([])
          };
          (
            "200 OK",
            serde_json::json!({ "hits": hits }).to_string().into_bytes(),
          )
        } else if path == format!("/v2/project/{provides}")
          || path.starts_with(&format!("/v2/project/{provides}?"))
        {
          (
            "200 OK",
            serde_json::json!({
              "id": "stubproj", "slug": provides, "title": provides, "project_type": "mod"
            })
            .to_string()
            .into_bytes(),
          )
        } else if path.starts_with(&format!("/v2/project/{provides}/version")) {
          let v = serde_json::json!([{
            "id": "stub1", "version_number": "1.0.0", "dependencies": [],
            "files": [{
              "url": file_url, "filename": format!("{provides}-1.0.0.jar"),
              "hashes": {"sha512": sha512, "sha1": ""}, "size": jar.len(), "primary": true
            }]
          }]);
          ("200 OK", v.to_string().into_bytes())
        } else if path.starts_with("/files/") {
          ("200 OK", jar.clone())
        } else {
          ("404 Not Found", b"[]".to_vec())
        };
        let head = format!(
          "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
          body.len()
        );
        let _ = s.write_all(head.as_bytes());
        let _ = s.write_all(&body);
      }
    });
    base
  }

  /// Apply only the (test-signed) missing-dependency fix to `root`.
  async fn apply_missing_dep(
    report: &justfixit_minecraft_core::DiagnosticReport,
    root: &str,
    modrinth: Option<&str>,
  ) -> RepairOutcome {
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let pubhex = hex(&key.verifying_key().to_bytes());
    let mut overrides = PackageOverrides::new();
    overrides.insert(
      parse_jfx_package(JFX_MISSING_DEP).unwrap().package_id,
      resign(JFX_MISSING_DEP, &key),
    );
    apply_fixes_inner(
      report,
      root,
      16 * 1024 * 1024 * 1024,
      false,
      false,
      Some(&pubhex),
      &overrides,
      modrinth,
      None,
    )
    .await
  }

  fn missing_dep_outcome(out: &RepairOutcome) -> &PerPackageOutcome {
    out
      .per_package
      .iter()
      .find(|p| p.package_id == "com.minecraft.missing-dependency.fix")
      .unwrap_or_else(|| panic!("missing-dependency fix not run: {:?}", out.per_package))
  }

  fn copy_dir(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
      let entry = entry.unwrap();
      let to = dst.join(entry.file_name());
      if entry.path().is_dir() {
        copy_dir(&entry.path(), &to);
      } else {
        std::fs::copy(entry.path(), &to).unwrap();
      }
    }
  }

  /// The QA scenario (jfx-qa-017, case std): the demo instance's `create`
  /// requires `flywheel`, which is not installed. Real scan, then Apply.
  #[tokio::test(flavor = "multi_thread")]
  async fn qa_scenario_create_requires_flywheel_resolves_it() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"))
      .ancestors()
      .nth(4)
      .unwrap();
    let tmp = TempDir::new().unwrap();
    let inst = tmp.path().join("mc-std");
    copy_dir(&repo.join("fixtures/minecraft-broken"), &inst);
    let root = inst.display().to_string();
    assert!(!inst.join("logs").exists(), "QA std case has no latest.log");

    let report = MinecraftDiagnostics::diagnose(
      &root,
      16 * 1024 * 1024 * 1024,
      &NativeFileSystem,
      &NativeArchiveReader,
    );
    assert!(
      scan_missing_dependencies(&report).contains(&"flywheel".to_string()),
      "scan must name flywheel: {:?}",
      report.issues
    );

    let base = stub_modrinth("flywheel");
    let out = apply_missing_dep(&report, &root, Some(&base)).await;
    let md = missing_dep_outcome(&out);
    assert!(
      matches!(md.status, PerPackageStatus::Success),
      "{md:?} / {:?}",
      out.per_package
    );
    assert!(inst.join("mods/flywheel-1.0.0.jar").is_file());
    // create is installed already: not downloaded again.
    assert!(!inst.join("mods/create-1.0.0.jar").exists());
    // (The other selected fixes are not test-signed and are refused, so only
    // this one counts.)
    assert_eq!(out.packages_succeeded, 1, "{:?}", out.per_package);
    assert!(!out.fixed_nothing());
  }

  /// Part (b) end to end: the id comes only from latest.log ("Mod 'Create'
  /// (create) requires 'flywheel'"); the scan issue names nothing.
  #[tokio::test(flavor = "multi_thread")]
  async fn missing_dependency_named_only_in_latest_log_resolves() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().display().to_string();
    std::fs::create_dir_all(format!("{root}/mods")).unwrap();
    std::fs::create_dir_all(format!("{root}/logs")).unwrap();
    std::fs::write(format!("{root}/mods/create-0.5.1.jar"), mod_jar("create")).unwrap();
    std::fs::write(
      format!("{root}/logs/latest.log"),
      // No crash-report header — a real Fabric latest.log never has one (defect #3).
      "[14:00:00] [main/ERROR] Missing or unsupported mandatory dependencies:\n\
       \tMod 'Create' (create) requires 'flywheel' version [0.6.10,)\n",
    )
    .unwrap();
    std::fs::create_dir_all(format!("{root}/versions/fabric-loader-0.15.7-1.20.4")).unwrap();
    std::fs::write(
      format!("{root}/launcher_profiles.json"),
      r#"{"profiles":{"f":{"name":"f","type":"custom","lastVersionId":"fabric-loader-0.15.7-1.20.4"}}}"#,
    )
    .unwrap();
    let report = justfixit_minecraft_core::DiagnosticReport {
      instance_path: root.clone(),
      minecraft_version: Some("1.20.4".into()),
      loader_type: Some("fabric".into()),
      issues: vec![justfixit_minecraft_core::DiagnosticIssue {
        severity: justfixit_minecraft_core::IssueSeverity::Critical,
        category: IssueCategory::MissingDependency,
        description: "A mod is missing a required dependency".into(),
        affected_mods: vec![],
      }],
      suggestions: vec![],
      crash_reports_analyzed: 0,
      mods_scanned: 1,
    };
    let base = stub_modrinth("flywheel");
    let out = apply_missing_dep(&report, &root, Some(&base)).await;
    let md = missing_dep_outcome(&out);
    assert!(matches!(md.status, PerPackageStatus::Success), "{md:?}");
    assert!(Path::new(&format!("{root}/mods/flywheel-1.0.0.jar")).is_file());
  }

  /// Part (c): the dependency is named but cannot be found anywhere. The
  /// fix ran, resolved 0, and says so instead of "Success".
  #[tokio::test(flavor = "multi_thread")]
  async fn unresolvable_dependency_is_nothing_resolved_not_success() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"))
      .ancestors()
      .nth(4)
      .unwrap();
    let tmp = TempDir::new().unwrap();
    let inst = tmp.path().join("mc");
    copy_dir(&repo.join("fixtures/minecraft-broken"), &inst);
    let root = inst.display().to_string();
    let report = MinecraftDiagnostics::diagnose(
      &root,
      16 * 1024 * 1024 * 1024,
      &NativeFileSystem,
      &NativeArchiveReader,
    );
    // The stub knows a different mod only, so every lookup finds nothing.
    let base = stub_modrinth("somethingelse");
    let out = apply_missing_dep(&report, &root, Some(&base)).await;
    let md = missing_dep_outcome(&out);
    assert!(
      matches!(md.status, PerPackageStatus::NothingResolved),
      "{md:?}"
    );
    let err = md.error.as_deref().unwrap_or_default();
    assert!(
      err.contains("nothing resolved") && err.contains("could not be installed"),
      "{err}"
    );
    assert!(!inst.join("mods/flywheel-1.0.0.jar").exists());
    assert!(!out.rollback_required);
    assert_eq!(out.packages_succeeded, 0);
    assert!(out.fixed_nothing() && !out.all_succeeded());
  }

  /// MR !67 QA Defect B1: on the flywheel/loader-mismatch instance the jei
  /// (Forge) jar was swapped and `launcher_profiles.json` was rewritten, yet
  /// `changed_paths` came back `[]`. Both must now be reported.
  #[tokio::test(flavor = "multi_thread")]
  async fn loader_mismatch_swap_and_profile_rewrite_are_changed_paths() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"))
      .ancestors()
      .nth(4)
      .unwrap();
    let tmp = TempDir::new().unwrap();
    let inst = tmp.path().join("mc");
    copy_dir(&repo.join("fixtures/minecraft-broken"), &inst);
    let root = inst.display().to_string();
    let report = MinecraftDiagnostics::diagnose(
      &root,
      16 * 1024 * 1024 * 1024,
      &NativeFileSystem,
      &NativeArchiveReader,
    );

    // Only the loader-mismatch and memory fixes are test-signed; the rest
    // are refused, so the outcome is about these two.
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let pubhex = hex(&key.verifying_key().to_bytes());
    let mut overrides = PackageOverrides::new();
    for src in [JFX_LOADER_MISMATCH, JFX_JVM_MEMORY] {
      overrides.insert(
        parse_jfx_package(src).unwrap().package_id,
        resign(src, &key),
      );
    }
    let base = stub_modrinth("jei");
    let out = apply_fixes_inner(
      &report,
      &root,
      16 * 1024 * 1024 * 1024,
      false,
      true,
      Some(&pubhex),
      &overrides,
      Some(&base),
      None,
    )
    .await;

    let ok = |id: &str| {
      out
        .per_package
        .iter()
        .any(|p| p.package_id == id && matches!(p.status, PerPackageStatus::Success))
    };
    assert!(
      ok("com.minecraft.loader-mismatch.fix") && ok("com.minecraft.jvm-memory-tuner.fix"),
      "{:?}",
      out.per_package
    );
    assert!(!out.rollback_required);

    let old_jar = format!("{root}/mods/jei-forge-1.20.4-17.3.0.49.jar");
    let new_jar = format!("{root}/mods/jei-1.0.0.jar");
    assert!(Path::new(&new_jar).is_file() && !Path::new(&old_jar).exists());
    for expected in [
      old_jar,
      new_jar,
      format!("{root}/mods/.replaced/jei-forge-1.20.4-17.3.0.49.jar"),
      format!("{root}/launcher_profiles.json"),
    ] {
      assert!(
        out.changed_paths.contains(&expected),
        "missing {expected} in {:?}",
        out.changed_paths
      );
    }
  }

  #[test]
  fn scan_missing_dependencies_reads_descriptions_and_affected_mods() {
    let issue = |category, d: &str, affected: &[&str]| justfixit_minecraft_core::DiagnosticIssue {
      severity: justfixit_minecraft_core::IssueSeverity::Critical,
      category,
      description: d.to_string(),
      affected_mods: affected.iter().map(|s| (*s).to_string()).collect(),
    };
    let report = justfixit_minecraft_core::DiagnosticReport {
      instance_path: String::new(),
      minecraft_version: None,
      loader_type: None,
      issues: vec![
        issue(
          IssueCategory::MissingDependency,
          "Mod 'create' requires 'flywheel' which is not installed",
          &["create"],
        ),
        issue(
          IssueCategory::MissingDependency,
          "A mod is missing a required dependency",
          &["Geckolib"],
        ),
        issue(
          IssueCategory::CrashDetected,
          "Mod examplemod requires architectury 9.0 or above",
          &["examplemod"],
        ),
        issue(
          IssueCategory::OutOfMemory,
          "Mod 'a' requires 'ignored'",
          &["a"],
        ),
      ],
      suggestions: vec![],
      crash_reports_analyzed: 0,
      mods_scanned: 0,
    };
    assert_eq!(
      scan_missing_dependencies(&report),
      vec!["flywheel", "create", "geckolib", "architectury"]
    );
  }

  #[test]
  fn resolve_deps_reads_every_context_source_in_order() {
    let list = |v: &[&str]| JfxValue::List(v.iter().map(|s| (*s).to_string()).collect());
    let mut ctx = HashMap::new();
    ctx.insert("missing_mods".to_string(), list(&["Sodium", "flywheel"]));
    ctx.insert(
      justfixit_minecraft_core::jfx_ops::CRASH_MISSING_DEPS_VAR.to_string(),
      list(&["flywheel", "geckolib"]),
    );
    ctx.insert(SCAN_MISSING_DEPS_VAR.to_string(), list(&["create", " "]));
    assert_eq!(
      missing_ids_from_context(&ctx),
      vec!["sodium", "flywheel", "geckolib", "create"]
    );
    assert!(missing_ids_from_context(&HashMap::new()).is_empty());
  }

  /// MC-03 with a local Modrinth stub downloads a compatible replacement jar,
  /// quarantines the old incompatible jar into `mods/.incompatible/`, rescans
  /// clean, and restores byte-for-byte on undo.
  #[tokio::test(flavor = "multi_thread")]
  async fn mc03_updates_mod_via_modrinth_stub_quarantines_old_and_undoes() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"))
      .ancestors()
      .nth(4)
      .unwrap();
    let tmp = TempDir::new().unwrap();
    let inst = tmp.path().join("mc03");
    copy_dir(&repo.join("fixtures/minecraft-cases/MC-03/instance"), &inst);
    let root = inst.display().to_string();

    let report = MinecraftDiagnostics::diagnose(
      &root,
      16 * 1024 * 1024 * 1024,
      &NativeFileSystem,
      &NativeArchiveReader,
    );
    assert!(
      report
        .issues
        .iter()
        .any(|i| i.category == IssueCategory::VersionIncompatibility),
      "{:?}",
      report.issues
    );

    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let pubhex = hex(&key.verifying_key().to_bytes());
    let mut overrides = PackageOverrides::new();
    overrides.insert(
      parse_jfx_package(JFX_MOD_UPDATER).unwrap().package_id,
      resign(JFX_MOD_UPDATER, &key),
    );

    let base = stub_modrinth("iris");
    create_instance_backup(&root).expect("backup");
    let out = apply_fixes_with_options(
      &report,
      &root,
      16 * 1024 * 1024 * 1024,
      RepairOptions {
        dry_run: false,
        skip_deps: false,
        trusted_key_hex: Some(&pubhex),
        overrides: Some(&overrides),
        modrinth_base_url: Some(&base),
        java_installations_override: None,
      },
    )
    .await;

    assert_eq!(out.packages_failed, 0, "{:?}", out.per_package);
    assert_eq!(out.packages_skipped, 0, "{:?}", out.per_package);
    assert_eq!(out.packages_succeeded, 1, "{:?}", out.per_package);
    assert!(inst.join("mods/iris-1.0.0.jar").is_file());
    assert!(!inst.join("mods/iris-1.6.4-1.19.2.jar").exists());
    assert!(
      inst
        .join("mods/.incompatible/iris-1.6.4-1.19.2.jar")
        .is_file()
    );

    let rescan = MinecraftDiagnostics::diagnose(
      &root,
      16 * 1024 * 1024 * 1024,
      &NativeFileSystem,
      &NativeArchiveReader,
    );
    assert_eq!(rescan.issues.len(), 0, "{:?}", rescan.issues);

    let undo = undo_fixes(&root).expect("undo");
    assert!(undo.verified_clean, "{undo:?}");
    assert!(inst.join("mods/iris-1.6.4-1.19.2.jar").is_file());
    assert!(!inst.join("mods/iris-1.0.0.jar").exists());
    assert!(!inst.join("mods/.incompatible").exists());
    assert!(inst.join("logs/latest.log").is_file());
  }
}
