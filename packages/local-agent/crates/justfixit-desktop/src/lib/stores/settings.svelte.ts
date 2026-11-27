import { invoke } from "@tauri-apps/api/core";

// Mirrors the humanize.ts-style plain-language transform pattern
// (humanizeSnapshotError) for the one autostart-reconcile failure case the
// backend distinguishes via its "autostart-reconcile:" error prefix.
const AUTOSTART_UNREGISTER_FAILURE_MESSAGE =
  "We couldn't turn off Start on Boot. Try again, or remove it manually in System Settings → Login Items.";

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
    this.loading = false;
  }

  async save() {
    this.saving = true;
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
      }
      // Other errors stay silent, consistent with this store's existing convention.
    }
    this.saving = false;
  }
}

export const settings = new SettingsStore();
