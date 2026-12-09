/**
 * Typed Tauri IPC, Event, and App mock harness for deterministic desktop UI
 * tests (`FEAT-017`).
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
  minecraft_detect_instances: () => [],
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
