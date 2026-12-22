import { invoke } from "@tauri-apps/api/core";

// Mirrors the humanize.ts-style plain-language transform pattern
// (humanizeSnapshotError) for the one autostart-reconcile failure case the
// backend distinguishes via its "autostart-reconcile:" error prefix.
const AUTOSTART_UNREGISTER_FAILURE_MESSAGE =
  "We couldn't turn off Start on Boot. Try again, or remove it manually in System Settings → Login Items.";
const GENERIC_SAVE_FAILURE_MESSAGE =
  "We couldn't save your settings. Please try again.";

/** Policy version recorded alongside explicit per-user local opt-in. */
export const BACKGROUND_AUTO_FIX_POLICY_VERSION = "2026-12-tier1-v1";

export class SettingsStore {
  autoStart = $state(true);
  notifications = $state(true);
  telemetry = $state(false);
  localOnly = $state(false);
  backgroundAutoFixEnabled = $state(false);
  backgroundAutoFixConsentAt = $state<string | null>(null);
  backgroundAutoFixPolicyVersion = $state<string | null>(null);
  modelId = $state("none");
  modelSize = $state("");
  loading = $state(true);
  saving = $state(false);
  saveError = $state<string | null>(null);

  async load() {
    this.saveError = null;
    try {
      const resp = await invoke("get_settings") as Record<string, unknown>;
      const result = (resp as Record<string, unknown>).result ?? resp;
      const r = result as Record<string, unknown>;
      this.autoStart = (r.auto_start as boolean) ?? true;
      this.notifications = (r.notifications as boolean) ?? true;
      this.telemetry = (r.telemetry as boolean) ?? false;
      this.localOnly = Boolean(r.local_only);
      const consentAt =
        typeof r.background_auto_fix_consent_at === "string" &&
        r.background_auto_fix_consent_at.trim()
          ? r.background_auto_fix_consent_at
          : null;
      const policyVersion =
        typeof r.background_auto_fix_policy_version === "string" &&
        r.background_auto_fix_policy_version.trim()
          ? r.background_auto_fix_policy_version
          : null;
      this.backgroundAutoFixConsentAt = consentAt;
      this.backgroundAutoFixPolicyVersion = policyVersion;
      this.backgroundAutoFixEnabled =
        Boolean(r.background_auto_fix_enabled) && Boolean(consentAt && policyVersion);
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

  async confirmBackgroundAutoFix(): Promise<boolean> {
    this.saving = true;
    this.saveError = null;
    const consentAt = new Date().toISOString();
    const policyVersion = BACKGROUND_AUTO_FIX_POLICY_VERSION;
    try {
      await invoke("update_settings", {
        settings: {
          background_auto_fix_enabled: true,
          background_auto_fix_consent_at: consentAt,
          background_auto_fix_policy_version: policyVersion,
        },
      });
      this.backgroundAutoFixEnabled = true;
      this.backgroundAutoFixConsentAt = consentAt;
      this.backgroundAutoFixPolicyVersion = policyVersion;
      this.saveError = null;
      return true;
    } catch {
      // Fail closed: keep background auto-fix OFF if local persistence fails.
      this.backgroundAutoFixEnabled = false;
      this.backgroundAutoFixConsentAt = null;
      this.backgroundAutoFixPolicyVersion = null;
      this.saveError = GENERIC_SAVE_FAILURE_MESSAGE;
      return false;
    } finally {
      this.saving = false;
    }
  }

  async disableBackgroundAutoFix(): Promise<void> {
    const prevEnabled = this.backgroundAutoFixEnabled;
    const prevConsentAt = this.backgroundAutoFixConsentAt;
    const prevPolicyVersion = this.backgroundAutoFixPolicyVersion;
    this.backgroundAutoFixEnabled = false;
    this.backgroundAutoFixConsentAt = null;
    this.backgroundAutoFixPolicyVersion = null;
    this.saveError = null;
    try {
      await invoke("update_settings", {
        settings: {
          background_auto_fix_enabled: false,
          background_auto_fix_consent_at: null,
          background_auto_fix_policy_version: null,
        },
      });
    } catch {
      // Restore prior persisted UI state so UI never drifts from disk.
      this.backgroundAutoFixEnabled = prevEnabled;
      this.backgroundAutoFixConsentAt = prevConsentAt;
      this.backgroundAutoFixPolicyVersion = prevPolicyVersion;
      this.saveError = GENERIC_SAVE_FAILURE_MESSAGE;
    }
  }

  async save() {
    this.saving = true;
    this.saveError = null;
    try {
      await invoke("update_settings", {
        settings: {
          auto_start: this.autoStart,
          notifications: this.notifications,
          telemetry: this.telemetry,
          local_only: this.localOnly,
          background_auto_fix_enabled: this.backgroundAutoFixEnabled,
          background_auto_fix_consent_at: this.backgroundAutoFixConsentAt,
          background_auto_fix_policy_version: this.backgroundAutoFixPolicyVersion,
        },
      });
      this.saveError = null;
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      if (message.startsWith("autostart-reconcile:")) {
        this.saveError = AUTOSTART_UNREGISTER_FAILURE_MESSAGE;
      } else if (message.includes("externally started justfixit-agent")) {
        this.saveError = message;
      } else {
        this.saveError = GENERIC_SAVE_FAILURE_MESSAGE;
      }
    } finally {
      this.saving = false;
    }
  }
}

export const settings = new SettingsStore();
