import { getVersion } from "@tauri-apps/api/app";

/**
 * The app version shown in the UI.
 *
 * 0.1.2 showed "v0.1.0" everywhere because the string was hardcoded in two
 * components. It now starts from the build-time package.json version and is
 * replaced by the bundle version Tauri reports (tauri.conf.json), so the
 * label can't drift from the installed build again.
 */
class VersionStore {
  value = $state<string>(__APP_VERSION__);

  constructor() {
    getVersion()
      .then((v) => {
        if (v) this.value = v;
      })
      .catch(() => {
        // Not running inside Tauri (vite dev in a browser): keep the build value.
      });
  }
}

export const appVersion = new VersionStore();
