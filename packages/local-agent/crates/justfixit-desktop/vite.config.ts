import { defineConfig } from "vite";
import { svelte } from "@sveltejs/vite-plugin-svelte";
import tailwindcss from "@tailwindcss/vite";
import { resolve } from "path";
import { readFileSync } from "fs";

// The version shown in the UI comes from package.json at build time (kept in
// lockstep with tauri.conf.json by scripts/bump-version.sh). At runtime the
// app asks Tauri for its real bundle version and prefers that.
const pkg = JSON.parse(readFileSync(resolve(__dirname, "package.json"), "utf8"));

export default defineConfig({
  plugins: [svelte(), tailwindcss()],
  define: {
    __APP_VERSION__: JSON.stringify(pkg.version),
  },
  resolve: {
    alias: {
      $lib: resolve(__dirname, "./src/lib"),
    },
  },
  clearScreen: false,
  server: { port: 1420, strictPort: true },
  // NOT "TAURI_": that prefix exposes every TAURI_* variable in the build
  // environment to client code, including TAURI_SIGNING_PRIVATE_KEY during a
  // release build. Tauri's own build-time vars are TAURI_ENV_*.
  envPrefix: ["VITE_", "TAURI_ENV_"],
});
