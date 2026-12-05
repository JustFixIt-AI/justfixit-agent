/**
 * Deterministic unit tests for the macOS `.pkg` Privileged Helper installer
 * (`postinstall`) and uninstaller (`uninstall-helper.sh`).
 *
 * Uses an isolated temporary staging root (`JFX_PKG_ROOT`) and a stub
 * `launchctl` script so no host `/Library` paths or system daemons are ever
 * touched. POSIX execution tests run on macOS/Linux; structural & plist checks
 * run on all platforms including Windows Lab CI.
 */

import test from "node:test";
import assert from "node:assert/strict";
import {
  mkdtempSync,
  mkdirSync,
  writeFileSync,
  readFileSync,
  readdirSync,
  existsSync,
  statSync,
  symlinkSync,
  chmodSync,
  rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";

const HERE = dirname(fileURLToPath(import.meta.url));
const POSTINSTALL = resolve(HERE, "postinstall");
const UNINSTALL = resolve(HERE, "uninstall-helper.sh");
const REAL_PLIST = resolve(HERE, "../ai.justfixit.helper.plist");
const IS_WINDOWS = process.platform === "win32";

function withSandbox(fn, { macosVarSymlink = false } = {}) {
  const base = mkdtempSync(join(tmpdir(), "jfx-macos-pkg-test-"));
  const root = join(base, "root");
  const srcDir = join(base, "src");
  const launchctlLog = join(base, "launchctl.log");
  const fakeLaunchctl = join(base, "fake-launchctl.sh");
  const fakeBin = join(srcDir, "justfixit-agent");

  try {
    mkdirSync(root, { recursive: true });
    if (macosVarSymlink) {
      // Mirror real macOS root layout: `/var -> private/var` symlink.
      mkdirSync(join(root, "private/var/run"), { recursive: true });
      symlinkSync("private/var", join(root, "var"));
    }
    mkdirSync(srcDir, { recursive: true });
    writeFileSync(fakeBin, "#!/bin/sh\necho helper-v1\n");
    chmodSync(fakeBin, 0o755);

    writeFileSync(
      fakeLaunchctl,
      `#!/bin/sh\necho "$@" >> "${launchctlLog}"\nexit 0\n`,
    );
    chmodSync(fakeLaunchctl, 0o755);

    return fn({ base, root, srcDir, fakeBin, fakeLaunchctl, launchctlLog });
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
}

function runScript(scriptPath, { args = [], env = {} } = {}) {
  return spawnSync("/bin/bash", [scriptPath, ...args], {
    env: {
      PATH: "/usr/sbin:/usr/bin:/sbin:/bin",
      ...env,
    },
    encoding: "utf8",
  });
}

test("postinstall, uninstall-helper.sh, and helper plist exist with required markers", () => {
  assert.equal(existsSync(POSTINSTALL), true);
  assert.equal(existsSync(UNINSTALL), true);
  assert.equal(existsSync(REAL_PLIST), true);

  const postText = readFileSync(POSTINSTALL, "utf8");
  const uninstText = readFileSync(UNINSTALL, "utf8");
  const plistText = readFileSync(REAL_PLIST, "utf8");

  assert.match(postText, /set -euo pipefail/);
  assert.match(postText, /BIN_MODE="0555"/);
  assert.match(postText, /PLIST_MODE="0644"/);
  assert.match(uninstText, /set -euo pipefail/);
  assert.match(plistText, /<string>ai\.justfixit\.helper<\/string>/);
  assert.match(
    plistText,
    /<string>\/Library\/PrivilegedHelperTools\/ai\.justfixit\.helper<\/string>/,
  );
});

test(
  "bash syntax check passes on postinstall and uninstall-helper.sh",
  { skip: IS_WINDOWS },
  () => {
    for (const script of [POSTINSTALL, UNINSTALL]) {
      const res = spawnSync("/bin/bash", ["-n", script], { encoding: "utf8" });
      assert.equal(res.status, 0, `bash -n failed for ${script}: ${res.stderr}`);
    }
  },
);

test(
  "postinstall and uninstall succeed on realistic macOS /var -> private/var symlink layout with strict modes",
  { skip: IS_WINDOWS },
  () => {
    withSandbox(
      ({ root, fakeBin, fakeLaunchctl, launchctlLog }) => {
        const env = {
          JFX_PKG_ROOT: root,
          JFX_HELPER_BIN_SRC: fakeBin,
          JFX_HELPER_PLIST_SRC: REAL_PLIST,
          JFX_LAUNCHCTL_BIN: fakeLaunchctl,
          JFX_ALLOW_NON_ROOT_TEST: "1",
        };
        const res = runScript(POSTINSTALL, { env });
        assert.equal(res.status, 0, `postinstall failed: ${res.stderr}`);

        const helperDst = join(root, "Library/PrivilegedHelperTools/ai.justfixit.helper");
        const plistDst = join(root, "Library/LaunchDaemons/ai.justfixit.helper.plist");
        const logDir = join(root, "Library/Logs/JustFixIt");
        const runDir = join(root, "private/var/run/justfixit");

        assert.equal(statSync(helperDst).mode & 0o777, 0o555);
        assert.equal(statSync(plistDst).mode & 0o777, 0o644);
        assert.equal(statSync(logDir).mode & 0o777, 0o755);
        assert.equal(statSync(runDir).mode & 0o777, 0o755);

        const calls = readFileSync(launchctlLog, "utf8").trim().split("\n");
        assert.deepEqual(calls, [
          "bootout system/ai.justfixit.helper",
          "enable system/ai.justfixit.helper",
          `bootstrap system ${plistDst}`,
        ]);

        // Uninstall also succeeds cleanly on macOS `/var -> private/var` layout
        writeFileSync(join(runDir, "helper.sock"), "");
        const uRes = runScript(UNINSTALL, { env });
        assert.equal(uRes.status, 0, `uninstall failed: ${uRes.stderr}`);
        assert.equal(existsSync(runDir), false);
        assert.equal(existsSync(helperDst), false);
        assert.equal(existsSync(plistDst), false);
      },
      { macosVarSymlink: true },
    );
  },
);

test(
  "postinstall upgrades an existing read-only 0555 helper binary atomically and leaves no stage temp files",
  { skip: IS_WINDOWS },
  () => {
    withSandbox(({ root, srcDir, fakeBin, fakeLaunchctl }) => {
      const envBase = {
        JFX_PKG_ROOT: root,
        JFX_HELPER_PLIST_SRC: REAL_PLIST,
        JFX_LAUNCHCTL_BIN: fakeLaunchctl,
        JFX_ALLOW_NON_ROOT_TEST: "1",
      };
      const first = runScript(POSTINSTALL, {
        env: { ...envBase, JFX_HELPER_BIN_SRC: fakeBin },
      });
      assert.equal(first.status, 0, `first install failed: ${first.stderr}`);

      const v2Bin = join(srcDir, "justfixit-agent-v2");
      writeFileSync(v2Bin, "#!/bin/sh\necho helper-v2\n");
      chmodSync(v2Bin, 0o755);

      const second = runScript(POSTINSTALL, {
        env: { ...envBase, JFX_HELPER_BIN_SRC: v2Bin },
      });
      assert.equal(second.status, 0, `upgrade install failed: ${second.stderr}`);

      const helperDir = join(root, "Library/PrivilegedHelperTools");
      const helperDst = join(helperDir, "ai.justfixit.helper");
      assert.match(readFileSync(helperDst, "utf8"), /helper-v2/);
      assert.equal(statSync(helperDst).mode & 0o777, 0o555);
      assert.deepEqual(
        readdirSync(helperDir).filter((f) => f.startsWith(".justfixit-stage.")),
        [],
      );
    });
  },
);

test(
  "postinstall refuses env-var overrides on real '/', dot-segment roots, and traversal roots",
  { skip: IS_WINDOWS },
  () => {
    withSandbox(({ root, fakeBin, fakeLaunchctl }) => {
      // 1. Env override targeting real `/` must fail closed immediately
      const envHijack = runScript(POSTINSTALL, {
        env: {
          JFX_PKG_ROOT: "/",
          JFX_HELPER_BIN_SRC: fakeBin,
          JFX_HELPER_PLIST_SRC: REAL_PLIST,
          JFX_LAUNCHCTL_BIN: fakeLaunchctl,
          JFX_ALLOW_NON_ROOT_TEST: "1",
        },
      });
      assert.notEqual(envHijack.status, 0);
      assert.match(envHijack.stderr, /environment overrides are forbidden/);

      // 2. Non-root targeting real `/` without env overrides still fails root check
      if (typeof process.getuid === "function" && process.getuid() !== 0) {
        const nonRoot = runScript(POSTINSTALL, {
          env: {
            JFX_PKG_ROOT: "/",
            JFX_ALLOW_NON_ROOT_TEST: "1",
          },
        });
        assert.notEqual(nonRoot.status, 0);
        assert.match(nonRoot.stderr, /must run as root/);
      }

      // 3. `/.` and `..` traversal roots fail closed
      for (const badRoot of ["/.", "/./", `${root}/../escape`]) {
        const res = runScript(POSTINSTALL, {
          env: {
            JFX_PKG_ROOT: badRoot,
            JFX_HELPER_BIN_SRC: fakeBin,
            JFX_HELPER_PLIST_SRC: REAL_PLIST,
            JFX_LAUNCHCTL_BIN: fakeLaunchctl,
            JFX_ALLOW_NON_ROOT_TEST: "1",
          },
        });
        assert.notEqual(res.status, 0, `expected ${badRoot} to be rejected`);
        assert.match(res.stderr, /must not contain/);
      }
    });
  },
);

test(
  "postinstall rejects missing, empty, or symlinked helper binary and malformed plist",
  { skip: IS_WINDOWS },
  () => {
    withSandbox(({ root, srcDir, fakeBin, fakeLaunchctl }) => {
      const envBase = {
        JFX_PKG_ROOT: root,
        JFX_HELPER_PLIST_SRC: REAL_PLIST,
        JFX_LAUNCHCTL_BIN: fakeLaunchctl,
        JFX_ALLOW_NON_ROOT_TEST: "1",
      };

      // Missing helper binary
      const missing = runScript(POSTINSTALL, {
        env: { ...envBase, JFX_HELPER_BIN_SRC: join(srcDir, "does-not-exist") },
      });
      assert.notEqual(missing.status, 0);
      assert.match(missing.stderr, /helper binary source not found/);

      // Empty helper binary
      const emptyBin = join(srcDir, "empty-bin");
      writeFileSync(emptyBin, "");
      const emptyRes = runScript(POSTINSTALL, {
        env: { ...envBase, JFX_HELPER_BIN_SRC: emptyBin },
      });
      assert.notEqual(emptyRes.status, 0);
      assert.match(emptyRes.stderr, /helper binary source is empty/);

      // Symlinked helper binary
      const symBin = join(srcDir, "sym-bin");
      symlinkSync(fakeBin, symBin);
      const symRes = runScript(POSTINSTALL, {
        env: { ...envBase, JFX_HELPER_BIN_SRC: symBin },
      });
      assert.notEqual(symRes.status, 0);
      assert.match(symRes.stderr, /refusing symlinked source helper binary/);

      // Malformed plist
      const badPlist = join(srcDir, "bad.plist");
      writeFileSync(badPlist, "<plist><dict><key>Label</key><string>evil</string></dict></plist>");
      const badPlistRes = runScript(POSTINSTALL, {
        env: {
          ...envBase,
          JFX_HELPER_BIN_SRC: fakeBin,
          JFX_HELPER_PLIST_SRC: badPlist,
        },
      });
      assert.notEqual(badPlistRes.status, 0);
    });
  },
);

test(
  "postinstall rejects hostile symlinks (LaunchDaemons, var->decoy, helper.sock) before calling bootout and fails closed on bootstrap error",
  { skip: IS_WINDOWS },
  () => {
    // 1. Symlinked LaunchDaemons must fail BEFORE invoking launchctl bootout
    withSandbox(({ base, root, fakeBin, fakeLaunchctl, launchctlLog }) => {
      const decoyDir = join(base, "decoy");
      mkdirSync(decoyDir, { recursive: true });
      mkdirSync(join(root, "Library"), { recursive: true });
      symlinkSync(decoyDir, join(root, "Library/LaunchDaemons"));
      const res = runScript(POSTINSTALL, {
        env: {
          JFX_PKG_ROOT: root,
          JFX_HELPER_BIN_SRC: fakeBin,
          JFX_HELPER_PLIST_SRC: REAL_PLIST,
          JFX_LAUNCHCTL_BIN: fakeLaunchctl,
          JFX_ALLOW_NON_ROOT_TEST: "1",
        },
      });
      assert.notEqual(res.status, 0);
      assert.match(res.stderr, /refusing symlink/);
      assert.equal(existsSync(launchctlLog), false, "must fail before bootout");
    });

    // 2. Hostile `/var -> decoy` symlink (NOT `private/var`) must fail closed
    withSandbox(({ base, root, fakeBin, fakeLaunchctl }) => {
      const decoyVar = join(base, "decoy-var");
      mkdirSync(decoyVar, { recursive: true });
      symlinkSync(decoyVar, join(root, "var"));
      const res = runScript(POSTINSTALL, {
        env: {
          JFX_PKG_ROOT: root,
          JFX_HELPER_BIN_SRC: fakeBin,
          JFX_HELPER_PLIST_SRC: REAL_PLIST,
          JFX_LAUNCHCTL_BIN: fakeLaunchctl,
          JFX_ALLOW_NON_ROOT_TEST: "1",
        },
      });
      assert.notEqual(res.status, 0);
      assert.match(res.stderr, /refusing symlink/);
    });

    // 3. Symlinked helper.sock must fail closed
    withSandbox(({ base, root, fakeBin, fakeLaunchctl }) => {
      mkdirSync(join(root, "var/run/justfixit"), { recursive: true });
      const target = join(base, "target");
      writeFileSync(target, "keep");
      symlinkSync(target, join(root, "var/run/justfixit/helper.sock"));
      const res = runScript(POSTINSTALL, {
        env: {
          JFX_PKG_ROOT: root,
          JFX_HELPER_BIN_SRC: fakeBin,
          JFX_HELPER_PLIST_SRC: REAL_PLIST,
          JFX_LAUNCHCTL_BIN: fakeLaunchctl,
          JFX_ALLOW_NON_ROOT_TEST: "1",
        },
      });
      assert.notEqual(res.status, 0);
      assert.match(res.stderr, /refusing symlink/);
    });

    // 4. Failing launchctl bootstrap must exit non-zero
    withSandbox(({ base, root, fakeBin }) => {
      const failingLaunchctl = join(base, "fail-launchctl.sh");
      writeFileSync(
        failingLaunchctl,
        '#!/bin/sh\nif [ "$1" = "bootstrap" ]; then exit 42; fi\nexit 0\n',
      );
      chmodSync(failingLaunchctl, 0o755);
      const res = runScript(POSTINSTALL, {
        env: {
          JFX_PKG_ROOT: root,
          JFX_HELPER_BIN_SRC: fakeBin,
          JFX_HELPER_PLIST_SRC: REAL_PLIST,
          JFX_LAUNCHCTL_BIN: failingLaunchctl,
          JFX_ALLOW_NON_ROOT_TEST: "1",
        },
      });
      assert.notEqual(res.status, 0);
      assert.match(res.stderr, /launchctl bootstrap failed/);
    });
  },
);

test(
  "uninstall-helper.sh enforces fail-closed root/symlink/flag guards, preserves logs by default, purges with --purge-logs, and is idempotent",
  { skip: IS_WINDOWS },
  () => {
    withSandbox(({ base, root, fakeBin, fakeLaunchctl, launchctlLog }) => {
      const env = {
        JFX_PKG_ROOT: root,
        JFX_HELPER_BIN_SRC: fakeBin,
        JFX_HELPER_PLIST_SRC: REAL_PLIST,
        JFX_LAUNCHCTL_BIN: fakeLaunchctl,
        JFX_ALLOW_NON_ROOT_TEST: "1",
      };
      assert.equal(runScript(POSTINSTALL, { env }).status, 0);

      const logFile = join(root, "Library/Logs/JustFixIt/helper.log");
      writeFileSync(logFile, "sample log\n");
      writeFileSync(join(root, "var/run/justfixit/helper.sock"), "");

      // Default uninstall preserves logs
      const u1 = runScript(UNINSTALL, { env });
      assert.equal(u1.status, 0, `uninstall failed: ${u1.stderr}`);
      assert.equal(existsSync(join(root, "Library/PrivilegedHelperTools/ai.justfixit.helper")), false);
      assert.equal(existsSync(join(root, "Library/LaunchDaemons/ai.justfixit.helper.plist")), false);
      assert.equal(existsSync(join(root, "var/run/justfixit/helper.sock")), false);
      assert.equal(existsSync(join(root, "var/run/justfixit")), false);
      assert.equal(existsSync(logFile), true, "logs should be preserved without --purge-logs");

      // Symlinked helper.log under --purge-logs must fail closed
      const victim = join(base, "victim.txt");
      writeFileSync(victim, "preserve");
      symlinkSync(victim, join(root, "Library/Logs/JustFixIt/helper.err"));
      const symLog = runScript(UNINSTALL, { args: ["--purge-logs"], env });
      assert.notEqual(symLog.status, 0);
      assert.match(symLog.stderr, /refusing to delete symlink/);
      assert.equal(existsSync(victim), true);
      rmSync(join(root, "Library/Logs/JustFixIt/helper.err"));

      // Second uninstall with --purge-logs is idempotent and cleans logs
      const u2 = runScript(UNINSTALL, { args: ["--purge-logs"], env });
      assert.equal(u2.status, 0, `second uninstall failed: ${u2.stderr}`);
      assert.equal(existsSync(logFile), false);
      assert.equal(existsSync(join(root, "Library/Logs/JustFixIt")), false);

      // Symlinked log_dir under --purge-logs must fail closed
      const decoyLogs = join(base, "decoy-logs");
      mkdirSync(decoyLogs, { recursive: true });
      symlinkSync(decoyLogs, join(root, "Library/Logs/JustFixIt"));
      const symLogDir = runScript(UNINSTALL, { args: ["--purge-logs"], env });
      assert.notEqual(symLogDir.status, 0);
      assert.match(symLogDir.stderr, /refusing symlink at log dir/);

      // Root env override, `/.`, traversal, and unknown flag all fail closed
      assert.notEqual(
        runScript(UNINSTALL, { env: { JFX_PKG_ROOT: "/", JFX_LAUNCHCTL_BIN: fakeLaunchctl } }).status,
        0,
      );
      assert.notEqual(runScript(UNINSTALL, { env: { ...env, JFX_PKG_ROOT: "/." } }).status, 0);
      assert.notEqual(runScript(UNINSTALL, { args: ["--unknown"], env }).status, 0);

      const calls = readFileSync(launchctlLog, "utf8");
      assert.match(calls, /bootout system\/ai\.justfixit\.helper/);
      assert.match(calls, /disable system\/ai\.justfixit\.helper/);
    });
  },
);
