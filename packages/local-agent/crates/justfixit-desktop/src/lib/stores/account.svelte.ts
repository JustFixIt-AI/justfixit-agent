import { invoke } from "@tauri-apps/api/core";

export class AccountStore {
  email = $state("");
  displayName = $state("");
  photoUrl = $state<string | null>(null);
  deviceName = $state("");
  loading = $state(true);
  error = $state(false);

  clear() {
    this.email = "";
    this.displayName = "";
    this.photoUrl = null;
    this.error = false;
  }

  async load() {
    this.loading = true;
    this.error = false;
    try {
      const resp = await invoke("get_current_user") as Record<string, unknown> | null;
      if (resp) {
        const result = (resp as Record<string, unknown>).result ?? resp;
        const r = result as Record<string, unknown>;
        this.email = (r.email as string) ?? "";
        this.displayName = (r.display_name as string) ?? "";
        this.photoUrl = (r.photo_url as string | null) ?? null;
      } else {
        this.email = "";
        this.displayName = "";
        this.photoUrl = null;
      }
      this.deviceName = ((await invoke("get_device_name")) as string) ?? "";
    } catch {
      this.error = true;
    } finally {
      this.loading = false;
    }
  }
}

export const account = new AccountStore();
