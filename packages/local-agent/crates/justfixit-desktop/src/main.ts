import { mount } from "svelte";
import * as Sentry from "@sentry/svelte";
import { invoke } from "@tauri-apps/api/core";
import App from "./App.svelte";
import { installTestIdAxMirror } from "./lib/testid-ax";
import pkg from "../package.json";
import "./app.css";

// Mirrors the Rust side's own resolution (src-tauri/src/main.rs
// resolve_sentry_dsn): a DSN baked in at build time via VITE_SENTRY_DSN
// (build-desktop.sh exports it from the same GCP-provisioned
// sentry-dsn-local-agent secret before `vite build` runs), no-op if unset —
// no throwing/logging for anyone building the frontend without the secret.
const dsn = import.meta.env.VITE_SENTRY_DSN;
if (dsn) {
  // Same opt-out as the Rust side (src-tauri/src/telemetry.rs). Asked
  // asynchronously so it never delays the first paint; outside Tauri the
  // invoke fails and nothing is initialized.
  invoke<boolean>("telemetry_enabled")
    .then((enabled) => {
      if (!enabled) return;
      Sentry.init({
        dsn,
        release: `justfixit-desktop@${pkg.version}`,
        // Errors only; no performance tracing (quota).
        tracesSampleRate: 0,
        sendDefaultPii: false,
      });
    })
    .catch(() => { /* not running inside Tauri */ });
}

mount(App, { target: document.getElementById("app")! });
installTestIdAxMirror();
