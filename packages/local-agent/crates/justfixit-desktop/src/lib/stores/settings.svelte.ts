import { invoke } from "@tauri-apps/api/core";

// Mirrors the humanize.ts-style plain-language transform pattern
// (humanizeSnapshotError) for the one autostart-reconcile failure case the
// backend distinguishes via its "autostart-reconcile:" error prefix.
const AUTOSTART_UNREGISTER_FAILURE_MESSAGE =
  "We couldn't turn off Start on Boot. Try again, or remove it manually in System Settings → Login Items.";
const GENERIC_SAVE_FAILURE_MESSAGE =
  "We couldn't save your settings. Please try again.";

export class SettingsStore {
  autoStart = $state(true);
  notifications = $state(true);
  modelId = $state("none");
  modelSize = $state("");
  loading = $state(true);
  saving = $state(false);
  saveError = $state<string | null>(null);

  async load() {
    try {
      const resp = await invoke("get_settings") as Record<string, unknown>;
      const result = (resp as Record<string, unknown>).result ?? resp;
      const r = result as Record<string, unknown>;
      this.autoStart = (r.auto_start as boolean) ?? true;
      this.notifications = (r.notifications as boolean) ?? true;
      this.modelId = (r.model_id as string) ?? "none";
      this.modelSize = (r.model_size as string) ?? "";
    } catch { /* use defaults */ }
    try {
      const mResp = await invoke("get_model_status") as Record<string, unknown>;
      const m = ((mResp as Record<string, unknown>).result ?? mResp) as Record<string, unknown>;
      if (m.available && typeof m.model_name === "string" && m.model_name && m.model_name !== "none") {
        this.modelId = m.model_name;
        const sizeMb = typeof m.size_mb === "number" ? m.size_mb : 0;
        this.modelSize = sizeMb >= 1024
          ? `${(sizeMb / 1024).toFixed(1)} GB`
          : (sizeMb > 0 ? `${sizeMb} MB` : "");
      } else {
        this.modelId = "none";
        this.modelSize = "";
      }
    } catch { /* model status optional */ }
    this.loading = false;
  }

  async save() {
    this.saving = true;
    this.saveError = null;
    try {
      await invoke("update_settings", {
        settings: {
          auto_start: this.autoStart,
          notifications: this.notifications,
        },
      });
      this.saveError = null;
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      if (message.startsWith("autostart-reconcile:")) {
        this.saveError = AUTOSTART_UNREGISTER_FAILURE_MESSAGE;
      } else {
        this.saveError = GENERIC_SAVE_FAILURE_MESSAGE;
      }
    } finally {
      this.saving = false;
    }
  }
}

export const settings = new SettingsStore();
