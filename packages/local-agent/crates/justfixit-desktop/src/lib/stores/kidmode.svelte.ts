/**
 * Thin typed wrapper around the Rust-authoritative Kid Mode Tauri commands.
 *
 * Security & privacy invariants:
 * - Zero PIN hashes, lockout counters, or authoritative mode flags are ever
 *   stored in or trusted from WebView `localStorage`. All authoritative state
 *   lives in Rust (`~/.justfixit/kid_mode.json`, `0600`) with Argon2id + OS
 *   keychain pepper verification, persistent exponential lockout, and a
 *   memory-only 10-minute parent unlock session.
 * - Any stale legacy WebView keys from pre-Rust builds are scrubbed on startup,
 *   data deletion, and deactivation.
 */

import { invoke } from "@tauri-apps/api/core";

export type KidModeState = "unknown" | "off" | "kid" | "parent";

export interface KidActivityEntry {
  title: string;
  timestamp: number;
  success: boolean;
}

export interface KidModeStatusResponse {
  enabled: boolean;
  locked: boolean;
  unlocked: boolean;
  has_pin: boolean;
  failed_attempts: number;
  lockout_remaining_ms: number;
  unlock_remaining_ms: number;
  parent_email: string | null;
}

export interface KidModeActionResult {
  ok: boolean;
  error?: string;
}

export const MIN_PIN_LEN = 6;
export const MAX_PIN_LEN = 12;

const LEGACY_LOCAL_STORAGE_KEYS = [
  "justfixit:kidMode",
  "justfixit:parentEmail",
  "justfixit:parentVerified",
  "justfixit:parentPinHash",
  "justfixit:parentPinLockout",
  "justfixit:kidDiagHistory",
  "justfixit:kidLastCleanup",
] as const;

function scrubLegacyWebStorage(): void {
  try {
    if (typeof localStorage === "undefined") return;
    for (const key of LEGACY_LOCAL_STORAGE_KEYS) {
      localStorage.removeItem(key);
    }
  } catch {
    // Best-effort cleanup only
  }
}

function extractErrorMessage(err: unknown): string {
  if (err instanceof Error && err.message) return err.message;
  if (typeof err === "string" && err.trim().length > 0) return err;
  return "Operation failed. Please try again.";
}

/** Validate a 6–12 character PIN with no spaces or control characters. */
export function validatePinFormat(pin: string): string | null {
  const trimmed = pin.trim();
  if (/[\s\u0000-\u001F\u007F]/.test(trimmed)) {
    return "Parent PIN must not contain spaces or control characters.";
  }
  const chars = Array.from(trimmed);
  if (chars.length < MIN_PIN_LEN || chars.length > MAX_PIN_LEN) {
    return `Parent PIN must be ${MIN_PIN_LEN} to ${MAX_PIN_LEN} characters.`;
  }
  return null;
}

/** Format remaining lockout duration (`30s`, `2m`, `10m`, `30m`). */
export function formatLockoutDuration(remainingMs: number): string {
  const secs = Math.max(1, Math.ceil(remainingMs / 1000));
  if (secs < 60) return `${secs}s`;
  const mins = Math.ceil(secs / 60);
  return `${mins}m`;
}

/** Format remaining 10-minute parent unlock session (`MM:SS`). */
export function formatUnlockCountdown(remainingMs: number): string {
  const totalSecs = Math.max(0, Math.floor(remainingMs / 1000));
  const mins = Math.floor(totalSecs / 60);
  const secs = totalSecs % 60;
  return `${mins}:${String(secs).padStart(2, "0")}`;
}

export class KidModeStore {
  state = $state<KidModeState>("unknown");
  parentEmail = $state("");
  hasParentPin = $state(false);
  failedAttempts = $state(0);
  lockoutRemainingMs = $state(0);
  unlockRemainingMs = $state(0);
  loading = $state(true);

  isKidMode = $derived(this.state === "kid");
  isParentMode = $derived(this.state === "parent");

  private inflightInit: Promise<void> | null = null;

  private applyStatus(status: KidModeStatusResponse): void {
    if (!status.enabled) {
      this.state = "off";
    } else if (status.unlocked) {
      this.state = "parent";
    } else {
      this.state = "kid";
    }
    this.hasParentPin = Boolean(status.has_pin);
    this.failedAttempts = status.failed_attempts ?? 0;
    this.lockoutRemainingMs = Math.max(0, status.lockout_remaining_ms ?? 0);
    this.unlockRemainingMs = Math.max(0, status.unlock_remaining_ms ?? 0);
    this.parentEmail = status.parent_email ?? "";
  }

  async init(): Promise<void> {
    if (this.inflightInit) {
      return this.inflightInit;
    }
    this.inflightInit = (async () => {
      this.loading = true;
      scrubLegacyWebStorage();
      try {
        const status = await invoke<KidModeStatusResponse>("kid_mode_status");
        this.applyStatus(status);
      } catch {
        // Fail closed to Kid Mode only if a previous state was already kid/parent;
        // otherwise default to off when running without a Tauri backend.
        if (this.state === "unknown") {
          this.state = "off";
        }
      } finally {
        this.loading = false;
        this.inflightInit = null;
      }
    })();
    return this.inflightInit;
  }

  async ensureInit(): Promise<void> {
    if (this.loading || this.state === "unknown") {
      await this.init();
    }
  }

  async refreshStatus(): Promise<KidModeStatusResponse | null> {
    try {
      const status = await invoke<KidModeStatusResponse>("kid_mode_status");
      this.applyStatus(status);
      return status;
    } catch {
      return null;
    }
  }

  async enroll(pin: string, parentEmail?: string): Promise<KidModeActionResult> {
    const validationErr = validatePinFormat(pin);
    if (validationErr) {
      return { ok: false, error: validationErr };
    }
    try {
      const status = await invoke<KidModeStatusResponse>("kid_mode_enroll", {
        pin: pin.trim(),
        parentEmail: parentEmail?.trim() ? parentEmail.trim() : null,
      });
      this.applyStatus(status);
      scrubLegacyWebStorage();
      return { ok: true };
    } catch (err) {
      return { ok: false, error: extractErrorMessage(err) };
    }
  }

  async setParentPin(pin: string): Promise<KidModeActionResult> {
    const validationErr = validatePinFormat(pin);
    if (validationErr) {
      return { ok: false, error: validationErr };
    }
    try {
      const status = await invoke<KidModeStatusResponse>("kid_mode_set_pin", {
        pin: pin.trim(),
      });
      this.applyStatus(status);
      return { ok: true };
    } catch (err) {
      return { ok: false, error: extractErrorMessage(err) };
    }
  }

  async verifyParentPin(pin: string): Promise<KidModeActionResult> {
    const trimmed = pin.trim();
    if (!trimmed) {
      return { ok: false, error: "Please enter your Parent PIN." };
    }
    try {
      const status = await invoke<KidModeStatusResponse>("kid_mode_unlock", {
        pin: trimmed,
      });
      this.applyStatus(status);
      return { ok: true };
    } catch (err) {
      await this.refreshStatus();
      return { ok: false, error: extractErrorMessage(err) };
    }
  }

  async lockParentMode(): Promise<void> {
    try {
      const status = await invoke<KidModeStatusResponse>("kid_mode_lock");
      this.applyStatus(status);
    } catch {
      if (this.state === "parent") {
        this.state = "kid";
        this.unlockRemainingMs = 0;
      }
    }
  }

  async deactivate(): Promise<KidModeActionResult> {
    try {
      const status = await invoke<KidModeStatusResponse>("kid_mode_disable");
      this.applyStatus(status);
      scrubLegacyWebStorage();
      return { ok: true };
    } catch (err) {
      return { ok: false, error: extractErrorMessage(err) };
    }
  }

  async recordKidActivity(title: string, success: boolean): Promise<void> {
    if (this.state !== "kid" && this.state !== "parent") return;
    try {
      await invoke("kid_mode_record_activity", { title, success });
    } catch {
      // Best-effort local activity logging
    }
  }

  async getActivity(): Promise<KidActivityEntry[]> {
    try {
      const entries = await invoke<KidActivityEntry[]>("kid_mode_get_activity");
      return Array.isArray(entries) ? entries : [];
    } catch {
      return [];
    }
  }

  async deleteAllData(): Promise<KidModeActionResult> {
    try {
      const status = await invoke<KidModeStatusResponse>("kid_mode_delete_data");
      this.applyStatus(status);
      scrubLegacyWebStorage();
      return { ok: true };
    } catch (err) {
      return { ok: false, error: extractErrorMessage(err) };
    }
  }
}

export const kidmode = new KidModeStore();
