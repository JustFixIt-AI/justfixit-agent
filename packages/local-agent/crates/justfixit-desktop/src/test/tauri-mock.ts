/**
 * Typed Tauri IPC, Event, and App mock harness for deterministic desktop UI
 * tests.
 *
 * Records every `invoke(cmd, args)` call, supports per-command programmable
 * handlers, simulates Tauri event listeners (`listen`), and stubs
 * `getVersion()`. Zero real IPC, network, or OS side effects.
 */

export interface InvokeCall {
  cmd: string;
  args: Record<string, unknown> | undefined;
}

export type InvokeHandler = (
  args: Record<string, unknown> | undefined,
) => unknown | Promise<unknown>;

export type EventCallback = (event: { event: string; payload: unknown }) => void;

const recordedCalls: InvokeCall[] = [];
const commandHandlers = new Map<string, InvokeHandler>();
const eventListeners = new Map<string, Set<EventCallback>>();
let mockedAppVersion = "0.1.5";

/**
 * Default safe responses for common read-only Tauri commands so mounting a
 * component never throws unhandled rejections unless a test overrides a
 * command to fail.
 */
const DEFAULT_HANDLERS: Record<string, InvokeHandler> = {
  frontend_ready: () => null,
  telemetry_enabled: () => false,
  get_consent: () => null,
  save_consent: () => null,
  get_stored_token: () => null,
  clear_stored_token: () => null,
  get_current_user: () => null,
  get_device_name: () => "Test-Workstation",
  get_permission_status: () => ({
    platform: "macos",
    full_disk_access: true,
    automation: true,
    accessibility: true,
    helper_installed: true,
    is_elevated: false,
    can_elevate: true,
    missing_privileges: [],
  }),
  open_system_settings: () => null,
  get_egress_flags: () => ({
    local_only_env: false,
    community_build: false,
    hosted_billing_disabled: false,
  }),
  get_settings: () => ({
    auto_start: true,
    notifications: true,
    telemetry: false,
    local_only: false,
    background_auto_fix_enabled: false,
    background_auto_fix_consent_at: null,
    background_auto_fix_policy_version: null,
    model_id: "none",
    model_size: "",
  }),
  update_settings: (args) => args?.settings ?? {},
  get_model_status: () => ({
    available: false,
    model_name: "none",
    ollama_tag: null,
    size_mb: 0,
    ollama_running: false,
    tier: "cloud",
  }),
  get_billing_info: () => ({
    tier: "free",
    status: "active",
    current_period_end: null,
    cancel_at_period_end: false,
  }),
  open_billing_portal: () => null,
  open_pricing_page: () => null,
  get_knowledge_status: () => null,
  get_health: () => ({ score: 96, status: "healthy" }),
  get_fix_history: () => [],
  check_for_updates: () => "Updates are disabled in development builds.",
  refresh_catalog: () => "Already up to date — 12 fixes available (2026.12.06).",
  privacy_cleaner_vault_summary: () => ({
    total_items: 0,
    counts_by_category: {},
    oldest_expiry: null,
  }),
  privacy_cleaner_list_vault_entries: () => [],
  minecraft_detect_instances: () => [],
  kid_mode_status: () => ({
    enabled: false,
    locked: false,
    unlocked: false,
    has_pin: false,
    failed_attempts: 0,
    lockout_remaining_ms: 0,
    unlock_remaining_ms: 0,
    parent_email: null,
  }),
  kid_mode_enroll: (args) => ({
    enabled: true,
    locked: true,
    unlocked: false,
    has_pin: true,
    failed_attempts: 0,
    lockout_remaining_ms: 0,
    unlock_remaining_ms: 0,
    parent_email: typeof args?.parentEmail === "string" ? args.parentEmail : null,
  }),
  kid_mode_set_pin: () => ({
    enabled: true,
    locked: false,
    unlocked: true,
    has_pin: true,
    failed_attempts: 0,
    lockout_remaining_ms: 0,
    unlock_remaining_ms: 600_000,
    parent_email: null,
  }),
  kid_mode_unlock: () => ({
    enabled: true,
    locked: false,
    unlocked: true,
    has_pin: true,
    failed_attempts: 0,
    lockout_remaining_ms: 0,
    unlock_remaining_ms: 600_000,
    parent_email: null,
  }),
  kid_mode_lock: () => ({
    enabled: true,
    locked: true,
    unlocked: false,
    has_pin: true,
    failed_attempts: 0,
    lockout_remaining_ms: 0,
    unlock_remaining_ms: 0,
    parent_email: null,
  }),
  kid_mode_disable: () => ({
    enabled: false,
    locked: false,
    unlocked: false,
    has_pin: false,
    failed_attempts: 0,
    lockout_remaining_ms: 0,
    unlock_remaining_ms: 0,
    parent_email: null,
  }),
  kid_mode_record_activity: () => null,
  kid_mode_get_activity: () => [],
  kid_mode_delete_data: () => ({
    enabled: true,
    locked: false,
    unlocked: true,
    has_pin: true,
    failed_attempts: 0,
    lockout_remaining_ms: 0,
    unlock_remaining_ms: 600_000,
    parent_email: null,
  }),
};

/** Mocked `@tauri-apps/api/core` `invoke`. */
export async function mockInvoke<T = unknown>(
  cmd: string,
  args?: Record<string, unknown>,
): Promise<T> {
  recordedCalls.push({ cmd, args });
  const handler = commandHandlers.get(cmd) ?? DEFAULT_HANDLERS[cmd];
  if (!handler) {
    throw new Error(`Unhandled mocked Tauri invoke command: ${cmd}`);
  }
  return (await handler(args)) as T;
}

/** Mocked `@tauri-apps/api/event` `listen`. */
export async function mockListen(
  event: string,
  callback: EventCallback,
): Promise<() => void> {
  let set = eventListeners.get(event);
  if (!set) {
    set = new Set();
    eventListeners.set(event, set);
  }
  set.add(callback);
  return () => {
    eventListeners.get(event)?.delete(callback);
  };
}

/** Mocked `@tauri-apps/api/app` `getVersion`. */
export async function mockGetVersion(): Promise<string> {
  return mockedAppVersion;
}

/** Emit a synthetic Tauri event to all registered `listen()` subscribers. */
export function emitTauriEvent(event: string, payload: unknown = null): void {
  const listeners = eventListeners.get(event);
  if (!listeners) return;
  for (const cb of listeners) {
    cb({ event, payload });
  }
}

/** Register a per-command mock handler for `invoke(cmd, args)`. */
export function setInvokeHandler(cmd: string, handler: InvokeHandler): void {
  commandHandlers.set(cmd, handler);
}

/** Register multiple per-command mock handlers at once. */
export function setInvokeHandlers(handlers: Record<string, InvokeHandler>): void {
  for (const [cmd, handler] of Object.entries(handlers)) {
    commandHandlers.set(cmd, handler);
  }
}

/** Return a copy of all recorded `invoke()` calls since the last reset. */
export function getInvokeCalls(cmd?: string): InvokeCall[] {
  if (!cmd) return [...recordedCalls];
  return recordedCalls.filter((c) => c.cmd === cmd);
}

/** Override the version returned by `getVersion()`. */
export function setMockAppVersion(version: string): void {
  mockedAppVersion = version;
}

/** Clear recorded calls, custom handlers, event listeners, and version override. */
export function resetTauriMocks(): void {
  recordedCalls.length = 0;
  commandHandlers.clear();
  eventListeners.clear();
  mockedAppVersion = "0.1.5";
}

export interface KidModeMockOptions {
  enabled?: boolean;
  pin?: string | null;
  parentEmail?: string | null;
  nowMs?: () => number;
  activity?: Array<{ title: string; timestamp: number; success: boolean }>;
}

/**
 * Stateful in-memory simulation of the Rust `kid_mode_*` backend for Vitest.
 * Mirrors 6-12 char PIN enforcement, exponential lockout, and 10m unlock TTL
 * without touching `localStorage` or native Rust IPC.
 */
export function createKidModeMockHandlers(opts: KidModeMockOptions = {}) {
  const now = opts.nowMs ?? (() => Date.now());
  let enabled = opts.enabled ?? false;
  let storedPin: string | null = opts.pin ?? null;
  let parentEmail: string | null = opts.parentEmail ?? null;
  let failedAttempts = 0;
  let lockedUntilMs = 0;
  let unlockedUntilMs = 0;
  let activity = [...(opts.activity ?? [])];

  const lockoutFor = (failures: number) => {
    if (failures < 3) return 0;
    if (failures === 3) return 30_000;
    if (failures === 4) return 120_000;
    if (failures === 5) return 600_000;
    return 1_800_000;
  };

  const status = () => {
    const t = now();
    if (!enabled || t >= unlockedUntilMs) {
      unlockedUntilMs = 0;
    }
    const unlockRemaining = enabled && unlockedUntilMs > t ? unlockedUntilMs - t : 0;
    const unlocked = enabled && unlockRemaining > 0;
    return {
      enabled,
      locked: enabled && !unlocked,
      unlocked,
      has_pin: storedPin !== null,
      failed_attempts: failedAttempts,
      lockout_remaining_ms: lockedUntilMs > t ? lockedUntilMs - t : 0,
      unlock_remaining_ms: unlockRemaining,
      parent_email: parentEmail,
    };
  };

  const validatePin = (pin: string) => {
    const trimmed = pin.trim();
    if (/[\s\u0000-\u001F\u007F]/.test(trimmed) || trimmed.length < 6 || trimmed.length > 12) {
      throw new Error("Parent PIN must be 6 to 12 characters.");
    }
    return trimmed;
  };

  const handlers: Record<string, InvokeHandler> = {
    kid_mode_status: () => status(),
    kid_mode_enroll: (args) => {
      if (enabled && now() >= unlockedUntilMs) {
        throw new Error("Kid Mode is already active.");
      }
      storedPin = validatePin(String(args?.pin ?? ""));
      enabled = true;
      failedAttempts = 0;
      lockedUntilMs = 0;
      unlockedUntilMs = 0;
      if (typeof args?.parentEmail === "string" && args.parentEmail.trim()) {
        parentEmail = args.parentEmail.trim();
      }
      return status();
    },
    kid_mode_set_pin: (args) => {
      if (enabled && now() >= unlockedUntilMs) {
        throw new Error("Parent verification is required to change the Parent PIN.");
      }
      storedPin = validatePin(String(args?.pin ?? ""));
      failedAttempts = 0;
      lockedUntilMs = 0;
      return status();
    },
    kid_mode_unlock: (args) => {
      if (!enabled) throw new Error("Kid Mode is not enabled.");
      const t = now();
      if (lockedUntilMs > t) {
        throw new Error("Too many incorrect attempts.");
      }
      const candidate = String(args?.pin ?? "").trim();
      if (!storedPin || candidate !== storedPin) {
        failedAttempts += 1;
        const dur = lockoutFor(failedAttempts);
        lockedUntilMs = dur > 0 ? t + dur : 0;
        throw new Error(dur > 0 ? "Too many incorrect attempts." : "Incorrect Parent PIN.");
      }
      failedAttempts = 0;
      lockedUntilMs = 0;
      unlockedUntilMs = t + 600_000;
      return status();
    },
    kid_mode_lock: () => {
      unlockedUntilMs = 0;
      return status();
    },
    kid_mode_disable: () => {
      if (enabled && now() >= unlockedUntilMs) {
        throw new Error("Parent verification is required to turn off Kid Mode.");
      }
      enabled = false;
      storedPin = null;
      parentEmail = null;
      failedAttempts = 0;
      lockedUntilMs = 0;
      unlockedUntilMs = 0;
      activity = [];
      return status();
    },
    kid_mode_record_activity: (args) => {
      if (!enabled) return null;
      activity = [
        {
          title: String(args?.title ?? "Minecraft check"),
          timestamp: now(),
          success: Boolean(args?.success),
        },
        ...activity,
      ].slice(0, 50);
      return null;
    },
    kid_mode_get_activity: () => {
      if (enabled && now() >= unlockedUntilMs) {
        throw new Error("Parent verification is required.");
      }
      return [...activity];
    },
    kid_mode_delete_data: () => {
      if (enabled && now() >= unlockedUntilMs) {
        throw new Error("Parent verification is required.");
      }
      activity = [];
      parentEmail = null;
      return status();
    },
  };

  return {
    handlers,
    getActivity: () => [...activity],
    getStoredPin: () => storedPin,
  };
}
