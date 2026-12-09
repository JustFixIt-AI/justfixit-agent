import { invoke } from "@tauri-apps/api/core";

export type HostPlatform = "macos" | "windows" | "linux";

export class PermissionStore {
  platform = $state<HostPlatform>("macos");
  fullDiskAccess = $state(false);
  automation = $state(false);
  accessibility = $state(false);
  helperInstalled = $state(false);
  isElevated = $state(false);
  canElevate = $state(false);
  missingPrivileges = $state<string[]>([]);
  loading = $state(true);

  get outstandingCount(): number {
    if (this.platform === "macos") {
      let count = 0;
      if (!this.fullDiskAccess) count++;
      if (!this.accessibility) count++;
      return count;
    }
    if (this.platform === "linux" && !this.canElevate && !this.helperInstalled) {
      return 1;
    }
    return 0;
  }

  /** True when admin fixes will trigger an OS password/UAC prompt (no root/SYSTEM helper running). */
  get needsAdminPrompt(): boolean {
    return !this.helperInstalled && !this.isElevated;
  }

  async load() {
    this.loading = true;
    try {
      const resp = (await invoke("get_permission_status")) as Record<string, unknown>;
      const result = (resp as Record<string, unknown>).result ?? resp;
      const r = result as Record<string, unknown>;
      const plat = r.platform;
      if (plat === "macos" || plat === "windows" || plat === "linux") {
        this.platform = plat;
      }
      this.fullDiskAccess = (r.full_disk_access as boolean) ?? false;
      this.automation = (r.automation as boolean) ?? false;
      this.accessibility = (r.accessibility as boolean) ?? this.automation;
      this.helperInstalled = (r.helper_installed as boolean) ?? false;
      this.isElevated = (r.is_elevated as boolean) ?? false;
      this.canElevate = (r.can_elevate as boolean) ?? false;
      this.missingPrivileges = Array.isArray(r.missing_privileges)
        ? (r.missing_privileges as string[])
        : [];
    } catch {
      // Fail closed — never assume granted on a failed status check.
      this.fullDiskAccess = false;
      this.automation = false;
      this.accessibility = false;
      this.helperInstalled = false;
      this.isElevated = false;
      this.canElevate = false;
      this.missingPrivileges = [];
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
