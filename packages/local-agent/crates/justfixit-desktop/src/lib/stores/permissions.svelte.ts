import { invoke } from "@tauri-apps/api/core";

export class PermissionStore {
  fullDiskAccess = $state(false);
  automation = $state(false);
  loading = $state(true);

  get outstandingCount(): number {
    let count = 0;
    if (!this.fullDiskAccess) count++;
    if (!this.automation) count++;
    return count;
  }

  async load() {
    this.loading = true;
    try {
      const resp = await invoke("get_permission_status") as Record<string, unknown>;
      const result = (resp as Record<string, unknown>).result ?? resp;
      const r = result as Record<string, unknown>;
      this.fullDiskAccess = (r.full_disk_access as boolean) ?? false;
      this.automation = (r.automation as boolean) ?? false;
    } catch {
      // Fail closed — never assume granted on a failed status check.
      this.fullDiskAccess = false;
      this.automation = false;
    }
    this.loading = false;
  }

  async openPane(pane: string) {
    try {
      await invoke("open_system_settings", { pane });
    } catch {
      // Best-effort deep-link; nothing to surface if the OS refuses to open it.
    }
  }
}

export const permissions = new PermissionStore();
