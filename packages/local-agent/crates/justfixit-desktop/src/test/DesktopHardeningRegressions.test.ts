/**
 * Deterministic Regression Tests for desktop hardening.
 *
 * Verifies Kid Mode / COPPA isolation, parental PIN/challenge gates, anonymized
 * Kid Mode activity logging, complete data erasure, AuthStore signOut vs
 * in-flight refresh_auth_token race protection, persistent Privacy Cleanup
 * vault restore & double-click lock, Minecraft Helper button/card scoping &
 * requestSeq async guard, and P2 desktop hardening items.
 */
import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/svelte";

import {
  createKidModeMockHandlers,
  emitTauriEvent,
  getInvokeCalls,
  setInvokeHandler,
  setInvokeHandlers,
} from "./tauri-mock";

import App from "../App.svelte";
import AgeGate from "../pages/AgeGate.svelte";
import Bootstrap from "../pages/Bootstrap.svelte";
import Dashboard from "../pages/Dashboard.svelte";
import Diagnosis from "../pages/Diagnosis.svelte";
import DiscoverFix from "../pages/DiscoverFix.svelte";
import Minecraft from "../pages/Minecraft.svelte";
import ParentDashboard from "../pages/ParentDashboard.svelte";
import PrivacyCleaner from "../pages/PrivacyCleaner.svelte";
import Settings from "../pages/Settings.svelte";
import SignIn from "../pages/SignIn.svelte";
import ProblemCard from "../components/ProblemCard.svelte";
import StatusBar from "../components/StatusBar.svelte";

import { bootstrap } from "$lib/stores/bootstrap.svelte";
import { consent } from "$lib/stores/consent.svelte";
import { auth, AuthStore } from "$lib/stores/auth.svelte";
import { account } from "$lib/stores/account.svelte";
import { billing } from "$lib/stores/billing.svelte";
import { settings } from "$lib/stores/settings.svelte";
import { permissions } from "$lib/stores/permissions.svelte";
import { diagnosis } from "$lib/stores/diagnosis.svelte";
import { health } from "$lib/stores/health.svelte";
import { kidmode } from "$lib/stores/kidmode.svelte";
import { knowledge } from "$lib/stores/knowledge.svelte";

function resetStores(): void {
  bootstrap.stage = "checking";
  bootstrap.progress = 0;
  bootstrap.message = "Initializing...";
  bootstrap.error = null;
  bootstrap.updateUrl = null;
  bootstrap.retryable = true;
  bootstrap.downloadedBytes = 0;
  bootstrap.totalBytes = 0;
  bootstrap.modelChecked = false;
  bootstrap.modelAvailable = false;
  bootstrap.modelName = "";
  bootstrap.modelSizeMb = 0;
  bootstrap.ollamaRunning = false;
  bootstrap.modelDownloading = false;
  bootstrap.showModelOptIn = false;
  bootstrap.localOnly = false;

  consent.accepted = true;
  consent.acceptedAt = "2026-12-01T00:00:00Z";
  consent.version = "2026.1";
  consent.loading = false;

  auth.user = null;
  auth.loading = false;
  auth.skipped = false;

  account.clear();
  account.deviceName = "";
  account.loading = false;

  billing.clear();
  billing.loading = false;

  settings.autoStart = true;
  settings.notifications = true;
  settings.telemetry = false;
  settings.localOnly = false;
  settings.backgroundAutoFixEnabled = false;
  settings.backgroundAutoFixConsentAt = null;
  settings.backgroundAutoFixPolicyVersion = null;
  settings.modelId = "none";
  settings.modelSize = "";
  settings.loading = false;
  settings.saving = false;
  settings.saveError = null;

  permissions.platform = "macos";
  permissions.fullDiskAccess = true;
  permissions.automation = true;
  permissions.accessibility = true;
  permissions.helperInstalled = true;
  permissions.isElevated = false;
  permissions.canElevate = true;
  permissions.missingPrivileges = [];
  permissions.loading = false;

  diagnosis.reset();
  health.stop();
  health.score = 95;
  health.status = "healthy";
  health.loading = false;
  health.connecting = false;
  health.error = null;

  kidmode.state = "off";
  kidmode.parentEmail = "";
  kidmode.hasParentPin = false;
  kidmode.failedAttempts = 0;
  kidmode.lockoutRemainingMs = 0;
  kidmode.unlockRemainingMs = 0;
  kidmode.loading = false;

  knowledge.status = null;
}

beforeEach(() => {
  resetStores();
});

// ---------------------------------------------------------------------------
// Kid Mode / COPPA Isolation & Parent Dashboard
// ---------------------------------------------------------------------------
describe("Kid Mode isolation & Parent Dashboard", () => {
  it("routes directly to Minecraft Helper on startup when restarting in Kid Mode (never SignIn)", async () => {
    vi.useFakeTimers();
    try {
      kidmode.state = "unknown";
      kidmode.loading = true;
      const mockKid = createKidModeMockHandlers({ enabled: true, pin: "739182" });
      setInvokeHandlers({
        ...mockKid.handlers,
        start_bootstrap: () => {
          throw new Error("start_bootstrap must not be called in Kid Mode");
        },
        get_bootstrap_status: () => ({
          stage: "ready",
          progress: 1,
          message: "Ready",
          error: null,
          update_url: null,
          retryable: true,
          downloaded_bytes: 0,
          total_bytes: 0,
        }),
        get_consent: () => ({ accepted: true, version: "2026.1", accepted_at: "2026-12-01T00:00:00Z" }),
        get_stored_token: () => null,
      });

      render(App);

      await vi.advanceTimersByTimeAsync(2600);

      const root = screen.getByTestId("app-root");
      expect(root).toHaveAttribute("data-page", "minecraft");
      expect(screen.getByTestId("page-minecraft")).toBeInTheDocument();
      expect(screen.queryByTestId("page-signin")).not.toBeInTheDocument();
      // COPPA zero-egress startup: ZERO `get_stored_token` or `start_bootstrap` calls in Kid Mode
      expect(getInvokeCalls("get_stored_token").length).toBe(0);
      expect(getInvokeCalls("start_bootstrap").length).toBe(0);
      // Back button to full Dashboard MUST be locked/hidden in Kid Mode
      expect(screen.queryByTestId("minecraft-go-back")).not.toBeInTheDocument();
      expect(screen.getByTestId("minecraft-parent-controls")).toBeInTheDocument();

      // Open Parent Controls, unlock Parent Mode with 6-char PIN, and verify tray:scan-now CANNOT escape to Diagnosis
      await fireEvent.click(screen.getByTestId("minecraft-parent-controls"));
      expect(root).toHaveAttribute("data-page", "parent-dashboard");

      await fireEvent.input(screen.getByTestId("parent-gate-pin-input"), {
        target: { value: "739182" },
      });
      await fireEvent.click(screen.getByTestId("parent-gate-unlock"));
      await waitFor(() => expect(kidmode.isParentMode).toBe(true));
      expect(await screen.findByTestId("parent-unlock-countdown")).toHaveTextContent(/auto-locks in/i);

      emitTauriEvent("tray:scan-now");
      expect(root).toHaveAttribute("data-page", "parent-dashboard");
      expect(screen.queryByTestId("page-diagnosis")).not.toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });

  it("re-locks Parent Mode automatically when ParentDashboard unmounts without disabling Kid Mode", async () => {
    const mockKid = createKidModeMockHandlers({ enabled: true, pin: "135790" });
    setInvokeHandlers(mockKid.handlers);
    await kidmode.init();

    const view = render(ParentDashboard, { props: { onBack: vi.fn() } });
    await fireEvent.input(screen.getByTestId("parent-gate-pin-input"), {
      target: { value: "135790" },
    });
    await fireEvent.click(screen.getByTestId("parent-gate-unlock"));
    expect(await screen.findByTestId("parent-dashboard-turn-off-kid-mode")).toBeInTheDocument();
    expect(kidmode.isParentMode).toBe(true);

    // Unmounting ParentDashboard while unlocked MUST re-lock into Kid Mode
    view.unmount();
    await waitFor(() => {
      expect(kidmode.isParentMode).toBe(false);
      expect(kidmode.isKidMode).toBe(true);
    });
  });

  it("hides adult Dashboard controls when Kid Mode is active", async () => {
    const mockKid = createKidModeMockHandlers({ enabled: true, pin: "135790" });
    setInvokeHandlers(mockKid.handlers);
    await kidmode.init();
    render(Dashboard, {
      props: {
        onDiagnose: vi.fn(),
        onCategoryPicker: vi.fn(),
        onSettings: vi.fn(),
        onSignIn: vi.fn(),
        onMinecraft: vi.fn(),
        onDiscoverFix: vi.fn(),
        onPrivacyCleaner: vi.fn(),
      },
    });

    expect(await screen.findByTestId("dashboard-minecraft-helper")).toBeInTheDocument();
    expect(screen.queryByTestId("dashboard-sign-in")).not.toBeInTheDocument();
    expect(screen.queryByTestId("dashboard-settings")).not.toBeInTheDocument();
    expect(screen.queryByTestId("dashboard-scan")).not.toBeInTheDocument();
    expect(screen.queryByTestId("dashboard-find-a-certified-fix")).not.toBeInTheDocument();
    expect(screen.queryByTestId("dashboard-privacy-cleaner")).not.toBeInTheDocument();
  });

  it("enforces 6-12 char Rust-backed Parental PIN setup, zero localStorage secrets, exponential lockout, and erasure", async () => {
    let nowMs = 1_700_000_000_000;
    const mockKid = createKidModeMockHandlers({ nowMs: () => nowMs });
    setInvokeHandlers(mockKid.handlers);

    const onComplete = vi.fn();
    const ageGate = render(AgeGate, { props: { onComplete } });

    await fireEvent.click(screen.getByTestId("age-gate-under-16"));
    // Skipping email without entering a PIN MUST fail closed
    await fireEvent.click(screen.getByTestId("age-gate-skip-for-now"));
    expect(await screen.findByTestId("age-gate-error")).toHaveTextContent(/6 to 12 character Parent PIN is required/i);
    expect(kidmode.isKidMode).toBe(false);

    await fireEvent.input(screen.getByTestId("age-gate-email"), {
      target: { value: "guardian@example.com" },
    });
    // Legacy 4-digit PIN fails the new 6-12 char floor
    await fireEvent.input(screen.getByTestId("age-gate-pin"), {
      target: { value: "1234" },
    });
    await fireEvent.click(screen.getByTestId("age-gate-save-email"));
    expect(await screen.findByTestId("age-gate-error")).toHaveTextContent(/6 to 12 character Parent PIN is required/i);
    expect(kidmode.hasParentPin).toBe(false);

    // Valid 6-12 char PIN enrolls via Rust IPC with ZERO localStorage PIN hash / lockout storage
    await fireEvent.input(screen.getByTestId("age-gate-pin"), {
      target: { value: "Parent#99" },
    });
    await fireEvent.click(screen.getByTestId("age-gate-save-email"));
    await waitFor(() => expect(kidmode.hasParentPin).toBe(true));
    expect(kidmode.isKidMode).toBe(true);
    expect(localStorage.getItem("justfixit:parentPinHash")).toBeNull();
    expect(localStorage.getItem("justfixit:parentPinLockout")).toBeNull();
    expect(localStorage.getItem("justfixit:kidMode")).toBeNull();
    expect(getInvokeCalls("kid_mode_enroll").length).toBe(1);
    ageGate.unmount();

    // Open ParentDashboard: 3 wrong PIN attempts trigger Rust-backed lockout countdown
    const onBack = vi.fn();
    render(ParentDashboard, { props: { onBack } });
    expect(screen.getByTestId("parent-gate")).toBeInTheDocument();
    for (let attempt = 0; attempt < 3; attempt += 1) {
      await fireEvent.input(screen.getByTestId("parent-gate-pin-input"), {
        target: { value: "wrong0" },
      });
      await fireEvent.click(screen.getByTestId("parent-gate-unlock"));
      await waitFor(() => expect(kidmode.failedAttempts).toBe(attempt + 1));
    }
    expect(kidmode.lockoutRemainingMs).toBeGreaterThan(0);
    expect(localStorage.getItem("justfixit:parentPinLockout")).toBeNull();
    expect(await screen.findByTestId("parent-gate-lockout")).toHaveTextContent(/Locked for 30s/i);
    expect(screen.getByTestId("parent-gate-unlock")).toBeDisabled();

    // Advance past 30s lockout, refresh status, and unlock with correct PIN
    nowMs += 31_000;
    await kidmode.refreshStatus();
    expect(kidmode.lockoutRemainingMs).toBe(0);
    await fireEvent.input(screen.getByTestId("parent-gate-pin-input"), {
      target: { value: "Parent#99" },
    });
    await fireEvent.click(screen.getByTestId("parent-gate-unlock"));
    expect(await screen.findByTestId("parent-dashboard-delete-data")).toBeInTheDocument();
    expect(kidmode.isParentMode).toBe(true);
    expect(screen.getByTestId("parent-unlock-countdown")).toHaveTextContent(/auto-locks in 10:00/i);

    await fireEvent.click(screen.getByTestId("parent-dashboard-delete-data"));
    await waitFor(() => expect(kidmode.parentEmail).toBe(""));
    expect(localStorage.getItem("justfixit:kidDiagHistory")).toBeNull();
    expect(localStorage.getItem("justfixit:parentEmail")).toBeNull();
  });

  it("writes anonymized local Kid Mode activity entries via Rust IPC on Minecraft scan and fix", async () => {
    const mockKid = createKidModeMockHandlers({ enabled: true, pin: "654321" });
    setInvokeHandlers({
      ...mockKid.handlers,
      minecraft_scan: () => ({
        problems: [
          {
            id: "minecraft-out_of_memory-0",
            title: "OutOfMemoryError",
            description: "Heap too small",
            severity: 90,
            category: "out_of_memory",
          },
        ],
      }),
      minecraft_fix: () => ({ status: "success", snapshot_name: "snap-1", changed_paths: [] }),
    });
    await kidmode.init();

    render(Minecraft, { props: { onBack: vi.fn(), onParentDashboard: vi.fn() } });
    expect(screen.queryByTestId("minecraft-go-back")).not.toBeInTheDocument();

    await fireEvent.click(screen.getByTestId("minecraft-fix-my-minecraft"));
    await fireEvent.click(await screen.findByTestId("minecraft-fix-it-minecraft-out_of_memory-0"));
    await screen.findByTestId("minecraft-done");

    await waitFor(() => expect(mockKid.getActivity().length).toBe(2));
    const stored = mockKid.getActivity();
    expect(stored[0].title).toContain("Minecraft fix");
    expect(stored[0].success).toBe(true);
    expect(stored[1].title).toContain("Minecraft full scan");
    expect(localStorage.getItem("justfixit:kidDiagHistory")).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// AuthStore.signOut() vs In-Flight refresh_auth_token Race
// ---------------------------------------------------------------------------
describe("AuthStore signOut vs in-flight refresh_auth_token race", () => {
  it("discards an in-flight refresh_auth_token resolution after signOut() without restoring user", async () => {
    let resolveRefresh!: (v: unknown) => void;
    const pendingRefresh = new Promise((resolve) => {
      resolveRefresh = resolve;
    });

    setInvokeHandlers({
      refresh_auth_token: () => pendingRefresh,
      clear_stored_token: () => null,
    });

    const store = new AuthStore();
    store.user = {
      uid: "u-1",
      email: "alex@example.com",
      displayName: "Alex",
      photoURL: null,
    };

    const refreshPromise = store.refreshToken();
    await store.signOut();

    expect(store.user).toBeNull();
    expect(store.isAuthenticated).toBe(false);

    // Stale refresh resolves AFTER signOut — MUST be discarded
    resolveRefresh({
      expires_in: 3600,
      email: "alex@example.com",
      display_name: "Alex",
      photo_url: null,
      local_id: "u-1",
    });
    await refreshPromise;

    expect(store.user).toBeNull();
    expect(store.isAuthenticated).toBe(false);
  });

  it("discards an in-flight transient refresh failure after signOut() without re-arming timer", async () => {
    vi.useFakeTimers();
    try {
      let rejectRefresh!: (err: Error) => void;
      const pendingRefresh = new Promise((_resolve, reject) => {
        rejectRefresh = reject;
      });

      setInvokeHandlers({
        refresh_auth_token: () => pendingRefresh,
        clear_stored_token: () => null,
      });

      const store = new AuthStore();
      store.user = { uid: "u-1", email: "a@b.com", displayName: "A", photoURL: null };

      const refreshPromise = store.refreshToken();
      await store.signOut();

      rejectRefresh(new Error("transient: offline"));
      await refreshPromise;

      // Advance past the 5-minute retry window — MUST NOT fire another refresh call
      await vi.advanceTimersByTimeAsync(10 * 60 * 1000);
      expect(getInvokeCalls("refresh_auth_token").length).toBe(1);
    } finally {
      vi.useRealTimers();
    }
  });
});

// ---------------------------------------------------------------------------
// Privacy Cleanup Persistent Vault Restore & Lock
// ---------------------------------------------------------------------------
describe("Privacy Cleanup persistent vault & restore lock", () => {
  it("hydrates persisted vault restore buttons on mount and prevents duplicate restore calls on double-click", async () => {
    let resolveRestore!: (v: boolean) => void;
    const pendingRestore = new Promise<boolean>((resolve) => {
      resolveRestore = resolve;
    });

    setInvokeHandlers({
      privacy_cleaner_vault_summary: () => ({
        total_items: 1,
        counts_by_category: { downloads: 1 },
        oldest_expiry: "2027-01-10T00:00:00Z",
      }),
      privacy_cleaner_list_vault_entries: () => [
        {
          token: "persisted-vault-token-999999",
          category: "downloads",
          size_bytes: 2048,
          quarantined_at: "2026-12-10T12:00:00Z",
          expires_at: "2027-01-10T12:00:00Z",
        },
      ],
      privacy_cleaner_restore: () => pendingRestore,
    });

    render(PrivacyCleaner, { props: { onBack: vi.fn() } });

    const restoreBtn = await screen.findByTestId("privacy-vault-restore-0");
    expect(screen.getByTestId("privacy-vault-entries")).toBeInTheDocument();

    // Double-click Restore while first IPC call is still in-flight
    await fireEvent.click(restoreBtn);
    await fireEvent.click(restoreBtn);

    expect(restoreBtn).toBeDisabled();
    expect(getInvokeCalls("privacy_cleaner_restore").length).toBe(1);
    expect(getInvokeCalls("privacy_cleaner_restore")[0].args).toEqual({
      token: "persisted-vault-token-999999",
    });

    resolveRestore(true);
    expect(await screen.findByText(/Restored quarantined item/i)).toBeInTheDocument();
  });
});

// ---------------------------------------------------------------------------
// Minecraft Unique Card IDs & requestSeq Guard
// ---------------------------------------------------------------------------
describe("Minecraft card scoping & requestSeq guard", () => {
  it("renders unique per-card Fix It testids and sends only the clicked problemId", async () => {
    setInvokeHandlers({
      minecraft_scan: () => ({
        problems: [
          { id: "minecraft-out_of_memory-0", title: "OutOfMemoryError", description: "Low RAM", severity: 90, category: "out_of_memory" },
          { id: "minecraft-missing_dependency-1", title: "Missing mod dependency", description: "Missing fabric-api", severity: 55, category: "missing_dependency" },
        ],
      }),
      minecraft_fix: () => ({ status: "success", snapshot_name: null, changed_paths: [] }),
    });

    render(Minecraft, { props: { onBack: vi.fn() } });
    await fireEvent.click(screen.getByTestId("minecraft-fix-my-minecraft"));

    const btn0 = await screen.findByTestId("minecraft-fix-it-minecraft-out_of_memory-0");
    const btn1 = await screen.findByTestId("minecraft-fix-it-minecraft-missing_dependency-1");
    expect(btn0).toBeInTheDocument();
    expect(btn1).toBeInTheDocument();

    await fireEvent.click(btn1);
    await screen.findByTestId("minecraft-done");

    expect(getInvokeCalls("minecraft_fix")).toEqual([
      { cmd: "minecraft_fix", args: { problemId: "minecraft-missing_dependency-1" } },
    ]);
  });

  it("discards stale scan results when user resets via requestSeq guard", async () => {
    let resolveSlowScan!: (v: unknown) => void;
    const slowScan = new Promise((resolve) => {
      resolveSlowScan = resolve;
    });

    setInvokeHandlers({
      minecraft_scan: () => slowScan,
    });

    const view = render(Minecraft, { props: { onBack: vi.fn() } });
    await fireEvent.click(screen.getByTestId("minecraft-fix-my-minecraft"));
    expect(screen.getByTestId("minecraft-screen")).toHaveAttribute("data-state", "scanning");

    // Unmount (or navigate away) before slow scan resolves
    view.unmount();
    resolveSlowScan({
      problems: [{ id: "stale-1", title: "Stale", description: "Stale", severity: 90, category: "crash" }],
    });
    await Promise.resolve();
    expect(getInvokeCalls("minecraft_scan").length).toBe(1);
  });
});

// ---------------------------------------------------------------------------
// Desktop Hardening Regressions
// ---------------------------------------------------------------------------
describe("desktop hardening regressions", () => {
  it("renders malware-safe notice, Recommended pill, and override warning in DiscoverFix", async () => {
    setInvokeHandlers({
      discover_and_fix: () => ({
        outcome: "executed",
        fix_package_id: "com.justfixit.sec.adware-clean",
        decision: { diagnosis: "Adware launch agent detected" },
        backup_recommendation: {
          recommended_scope: "skip_malware_safe",
          malware_risk: true,
          reason: "Skip backup so adware is not copied into restore points.",
        },
        execution: { status: "Success" },
      }),
    });

    render(DiscoverFix, { props: { onBack: vi.fn() } });
    await fireEvent.input(screen.getByTestId("discover-fix-description"), {
      target: { value: "Browser popup adware" },
    });
    await fireEvent.click(screen.getByTestId("discover-fix-find-fix"));

    expect(await screen.findByTestId("discover-fix-malware-backup-notice")).toBeInTheDocument();
    expect(screen.getByTestId("discover-fix-backup-recommended")).toHaveTextContent("Recommended");
    expect(screen.queryByTestId("discover-fix-malware-override-warning")).not.toBeInTheDocument();

    // Overriding to full_machine displays explicit malware override warning
    await fireEvent.click(screen.getByTestId("discover-fix-backup-scope-full_machine"));
    expect(await screen.findByTestId("discover-fix-malware-override-warning")).toHaveTextContent(
      /whole-machine restore point/i,
    );

    // Overriding to targeted_files displays targeted-files malware override warning
    await fireEvent.click(screen.getByTestId("discover-fix-backup-scope-targeted_files"));
    expect(await screen.findByTestId("discover-fix-malware-override-warning")).toHaveTextContent(
      /local undo folder/i,
    );
  });

  it("does NOT offer Use Cloud AI in Bootstrap when local_only mode is active", async () => {
    setInvokeHandlers({
      start_bootstrap: () => null,
      get_bootstrap_status: () => ({
        stage: "ready",
        progress: 1,
        message: "Ready",
        error: null,
        update_url: null,
        retryable: true,
        downloaded_bytes: 0,
        total_bytes: 0,
      }),
      get_settings: () => ({
        auto_start: true,
        notifications: true,
        telemetry: false,
        local_only: true,
        background_auto_fix_enabled: false,
        background_auto_fix_consent_at: null,
        background_auto_fix_policy_version: null,
        model_id: "none",
        model_size: "",
      }),
      get_model_status: () => ({
        available: false,
        model_name: "qwen2.5:3b",
        ollama_tag: "qwen2.5:3b",
        size_mb: 2048,
        ollama_running: true,
        tier: "local",
      }),
      download_model: () => Promise.reject(new Error("offline")),
    });

    render(Bootstrap);

    expect(await screen.findByTestId("bootstrap-skip-local-only")).toBeInTheDocument();
    expect(screen.queryByTestId("bootstrap-skip-use-cloud")).not.toBeInTheDocument();
    expect(screen.queryByText(/use cloud/i)).not.toBeInTheDocument();

    // Model download failure offers Continue Offline, NEVER Use Cloud AI
    await fireEvent.click(screen.getByTestId("bootstrap-download"));
    expect(await screen.findByTestId("bootstrap-continue-offline")).toBeInTheDocument();
    expect(screen.queryByTestId("bootstrap-continue-cloud")).not.toBeInTheDocument();
  });

  it("keeps billing CTAs disabled until local_only OFF is saved and dismisses autofix modal on Escape", async () => {
    setInvokeHandlers({
      get_settings: () => ({
        auto_start: true,
        notifications: true,
        telemetry: false,
        local_only: true,
        background_auto_fix_enabled: false,
        background_auto_fix_consent_at: null,
        background_auto_fix_policy_version: null,
        model_id: "none",
        model_size: "",
      }),
      get_egress_flags: () => ({
        local_only_env: false,
        community_build: false,
        hosted_billing_disabled: false,
      }),
    });

    render(Settings, {
      props: { onBack: vi.fn(), onLicenses: vi.fn(), onSignIn: vi.fn() },
    });

    const localOnlyToggle = (await screen.findByTestId("settings-local-only")) as HTMLInputElement;
    await waitFor(() => expect(localOnlyToggle).toBeChecked());

    // Uncheck Local-Only Mode WITHOUT saving -> billing MUST stay hidden/disabled
    await fireEvent.click(localOnlyToggle);
    expect(localOnlyToggle).not.toBeChecked();
    expect(screen.queryByTestId("settings-billing-section")).not.toBeInTheDocument();
    expect(screen.queryByTestId("settings-upgrade-to-pro")).not.toBeInTheDocument();
    expect(getInvokeCalls("get_billing_info").length).toBe(0);

    // Escape dismisses Background Auto-Fix consent modal
    await fireEvent.click(screen.getByTestId("settings-background-autofix-toggle"));
    expect(await screen.findByTestId("settings-background-autofix-dialog")).toBeInTheDocument();
    await fireEvent.keyDown(window, { key: "Escape" });
    await waitFor(() =>
      expect(screen.queryByTestId("settings-background-autofix-dialog")).not.toBeInTheDocument(),
    );
    expect(settings.backgroundAutoFixEnabled).toBe(false);
  });

  it("clears in-memory UI auth/account/billing state immediately when saving local_only: true", async () => {
    auth.user = {
      uid: "u-9",
      email: "user@example.com",
      displayName: "User",
      photoURL: null,
    };
    setInvokeHandlers({
      get_current_user: () => ({
        email: "user@example.com",
        display_name: "User",
        photo_url: null,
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
      get_egress_flags: () => ({
        local_only_env: false,
        community_build: false,
        hosted_billing_disabled: false,
      }),
    });

    const onBack = vi.fn();
    render(Settings, {
      props: { onBack, onLicenses: vi.fn(), onSignIn: vi.fn() },
    });

    const toggle = (await screen.findByTestId("settings-local-only")) as HTMLInputElement;
    await waitFor(() => expect(toggle).not.toBeChecked());
    await fireEvent.click(toggle);
    expect(toggle).toBeChecked();

    await fireEvent.click(screen.getByTestId("settings-save"));
    await waitFor(() => expect(onBack).toHaveBeenCalledTimes(1));
    expect(auth.user).toBeNull();
    expect(account.email).toBe("");
    expect(billing.info).toBeNull();
  });

  it("still clears in-memory UI auth state when saving local_only: true reports an unowned external agent error", async () => {
    auth.user = {
      uid: "u-10",
      email: "ext@example.com",
      displayName: "External Agent User",
      photoURL: null,
    };
    setInvokeHandlers({
      get_current_user: () => ({
        email: "ext@example.com",
        display_name: "External Agent User",
        photo_url: null,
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
      update_settings: () =>
        Promise.reject(
          new Error(
            "Local-Only Mode was saved and cached auth tokens were cleared, but an externally started justfixit-agent process is still running.",
          ),
        ),
    });

    const onBack = vi.fn();
    render(Settings, {
      props: { onBack, onLicenses: vi.fn(), onSignIn: vi.fn() },
    });

    const toggle = (await screen.findByTestId("settings-local-only")) as HTMLInputElement;
    await waitFor(() => expect(toggle).not.toBeChecked());
    await fireEvent.click(toggle);
    await fireEvent.click(screen.getByTestId("settings-save"));

    expect(await screen.findByTestId("settings-save-error")).toHaveTextContent(
      /externally started justfixit-agent/i,
    );
    expect(onBack).not.toHaveBeenCalled();
    expect(auth.user).toBeNull();
    expect(account.email).toBe("");
    expect(billing.info).toBeNull();
  });

  it("disables SignIn Back button during in-flight OAuth and invokes auth.skip() on Back", async () => {
    let rejectOAuth!: (e: Error) => void;
    const pendingOAuth = new Promise((_res, rej) => {
      rejectOAuth = rej;
    });
    setInvokeHandler("start_oauth", () => pendingOAuth);

    const onSkip = vi.fn();
    const onBack = vi.fn();
    render(SignIn, { props: { onSkip, onBack } });

    const backBtn = screen.getByTestId("sign-in-back");
    expect(backBtn).not.toBeDisabled();

    await fireEvent.click(screen.getByTestId("sign-in-continue-with-google"));
    expect(backBtn).toBeDisabled();

    rejectOAuth(new Error("cancelled"));
    await waitFor(() => expect(backBtn).not.toBeDisabled());

    await fireEvent.click(backBtn);
    expect(auth.skipped).toBe(true);
    expect(onBack).toHaveBeenCalledTimes(1);
  });

  it("hides stale 'Just now' in StatusBar while health.error is active and exposes ProblemCard FDA button testid", async () => {
    health.loading = false;
    health.connecting = false;
    health.error = "connection refused";
    const statusView = render(StatusBar);
    expect(screen.getByTestId("statusbar-agent")).toHaveTextContent("Reconnecting...");
    expect(screen.queryByText(/Just now/i)).not.toBeInTheDocument();
    statusView.unmount();

    // ProblemCard FDA button has stable data-testid
    permissions.loading = false;
    permissions.platform = "macos";
    permissions.fullDiskAccess = false;
    permissions.canElevate = true;
    diagnosis.currentFixId = "p-fda-1";
    diagnosis.proposal = {
      issue_id: "p-fda-1",
      summary: "Clear cache",
      diagnosis: "Cache corrupt",
      risk_level: "low",
      requires_admin: false,
      confidence: 0.9,
      source: "jfx_package",
      fix_package_id: "com.justfixit.cache",
      consent_token: "tok-1",
      steps: [{ description: "Clear cache", requires_admin: false }],
    };

    render(ProblemCard, {
      props: {
        problem: {
          id: "p-fda-1",
          title: "Cache corrupt",
          description: "Corrupt app cache",
          severity: "warning",
          category: "system",
          actionable: true,
        },
      },
    });

    const fdaBtn = await screen.findByTestId("problem-card-open-fda-settings");
    await fireEvent.click(fdaBtn);
    expect(getInvokeCalls("open_system_settings")).toEqual([
      { cmd: "open_system_settings", args: { pane: "full_disk_access" } },
    ]);
  });

  it("pre-proposes all Fix All candidates, isolates partial proposal failures, and executes only checked consent tokens", async () => {
    setInvokeHandlers({
      propose_fix: (args) => {
        if (args?.problemId === "p-fail") {
          return Promise.reject(new Error("catalog unavailable for this item"));
        }
        if (args?.problemId === "p-sec") {
          return {
            issue_id: "p-sec",
            summary: "Remove adware startup entry",
            diagnosis: "Suspicious login item detected.",
            risk_level: "high",
            requires_admin: true,
            confidence: 0.91,
            source: "jfx_package",
            fix_package_id: "com.justfixit.sec.adware-clean",
            consent_token: "tok-sec-reviewed",
            backup_recommendation: {
              recommended_scope: "skip_malware_safe",
              malware_risk: true,
              reason: "Skip backup so adware is not archived.",
            },
            steps: [
              { description: "Remove untrusted launch agent", requires_admin: true },
              { description: "Verify startup state", requires_admin: false },
            ],
          };
        }
        return {
          issue_id: "p-dns",
          summary: "Flush DNS cache",
          diagnosis: "Stale DNS cache.",
          risk_level: "low",
          requires_admin: false,
          confidence: 0.95,
          source: "jfx_package",
          fix_package_id: "com.justfixit.net.dns-flush",
          consent_token: "tok-dns-reviewed",
          backup_recommendation: {
            recommended_scope: "targeted_files",
            malware_risk: false,
            reason: "Back up modified files.",
          },
          steps: [{ description: "Flush DNS resolver cache", requires_admin: false }],
        };
      },
      approve_and_execute_fix: (args) => ({
        success: true,
        steps_completed: 2,
        steps_total: 2,
        verification: "passed",
        backup_scope: args?.backupScope ?? "targeted_files",
      }),
    });

    diagnosis.state = "results";
    diagnosis.problems = [
      {
        id: "p-dns",
        title: "Stale DNS cache",
        description: "DNS lookups slow",
        severity: 1,
        category: "network",
      },
      {
        id: "p-sec",
        title: "Suspicious launch agent",
        description: "Unknown startup entry",
        severity: 0,
        category: "malware",
      },
      {
        id: "p-fail",
        title: "Corrupt printer queue",
        description: "Queue stalled",
        severity: 1,
        category: "printing",
      },
    ];

    render(Diagnosis, { props: { onBack: vi.fn() } });

    await fireEvent.click(screen.getByTestId("diagnosis-fix-all-header"));

    // Wait for batch consent dialog AFTER all 3 proposals were fetched
    await screen.findByTestId("batch-consent-dialog");
    expect(getInvokeCalls("propose_fix").map((c) => c.args?.problemId)).toEqual([
      "p-dns",
      "p-sec",
      "p-fail",
    ]);
    expect(getInvokeCalls("approve_and_execute_fix").length).toBe(0);

    // Ready items render package_id, risk level, backup/rollback scope, and steps
    expect(screen.getByTestId("batch-consent-package-p-dns")).toHaveTextContent(
      "com.justfixit.net.dns-flush",
    );
    expect(screen.getByTestId("batch-consent-risk-p-dns")).toHaveTextContent(/low risk/i);
    expect(screen.getByTestId("batch-consent-steps-p-dns")).toHaveTextContent(
      "Flush DNS resolver cache",
    );
    expect(screen.getByTestId("batch-consent-package-p-sec")).toHaveTextContent(
      "com.justfixit.sec.adware-clean",
    );
    expect(screen.getByTestId("batch-consent-risk-p-sec")).toHaveTextContent(/high risk/i);
    expect(screen.getByTestId("batch-consent-backup-p-sec")).toHaveValue("skip_malware_safe");

    // Partial proposal failure is shown clearly without blocking ready items
    expect(screen.getByTestId("batch-consent-failure-p-fail")).toHaveTextContent(
      /catalog unavailable for this item/i,
    );

    // Opt-in: checkboxes start unchecked and confirm button stays disabled
    const dnsBox = screen.getByTestId("batch-consent-checkbox-p-dns") as HTMLInputElement;
    const secBox = screen.getByTestId("batch-consent-checkbox-p-sec") as HTMLInputElement;
    const confirmBtn = screen.getByTestId("diagnosis-fix-all");
    expect(dnsBox.checked).toBe(false);
    expect(secBox.checked).toBe(false);
    expect(confirmBtn).toBeDisabled();

    // Check ONLY p-sec and confirm — must NOT re-propose or execute unchecked p-dns
    await fireEvent.click(secBox);
    expect(confirmBtn).not.toBeDisabled();
    await fireEvent.click(confirmBtn);

    await waitFor(() =>
      expect(diagnosis.problems.find((p) => p.id === "p-sec")?.fixed).toBe(true),
    );
    expect(getInvokeCalls("propose_fix").length).toBe(3);
    const execCalls = getInvokeCalls("approve_and_execute_fix");
    expect(execCalls.length).toBe(1);
    expect(execCalls[0].args?.problemId).toBe("p-sec");
    expect(execCalls[0].args?.consentToken).toBe("tok-sec-reviewed");
    expect(execCalls[0].args?.backupScope).toBe("skip_malware_safe");
    expect(diagnosis.problems.find((p) => p.id === "p-dns")?.fixed).toBeUndefined();
  });

  it("shows honest indeterminate progress without fake timers and updates only on real fix:progress events", async () => {
    vi.useFakeTimers();
    try {
      let resolveExec!: (v: unknown) => void;
      const pendingExec = new Promise((resolve) => {
        resolveExec = resolve;
      });

      setInvokeHandlers({
        approve_and_execute_fix: () => pendingExec,
      });

      diagnosis.state = "results";
      diagnosis.problems = [
        {
          id: "p-prog",
          title: "DNS Cache Stale",
          description: "Slow lookups",
          severity: 1,
          category: "network",
        },
      ];
      diagnosis.currentFixId = "p-prog";
      diagnosis.proposal = {
        issue_id: "p-prog",
        summary: "Flush DNS",
        diagnosis: "Stale cache",
        risk_level: "low",
        requires_admin: false,
        confidence: 0.9,
        source: "jfx_package",
        fix_package_id: "com.justfixit.net.dns-flush",
        consent_token: "tok-prog",
        steps: [
          { description: "Step one", requires_admin: false },
          { description: "Step two", requires_admin: false },
          { description: "Step three", requires_admin: false },
        ],
      };

      render(Diagnosis, { props: { onBack: vi.fn() } });

      // Start execution without resolving IPC
      const execPromise = diagnosis.approveAndExecute("p-prog", "targeted_files");

      // Must show honest indeterminate stage — NOT "Step 1 of 3"
      const indeterminate = await screen.findByTestId("diagnosis-indeterminate-progress");
      expect(indeterminate).toBeInTheDocument();
      expect(screen.queryByTestId("diagnosis-step-counter")).not.toBeInTheDocument();

      // Advance past old 2s/3s/5s/10s fake timers — must NEVER fabricate step counts
      await vi.advanceTimersByTimeAsync(15_000);
      expect(diagnosis.executionStepTotal).toBe(0);
      expect(diagnosis.executionStepCurrent).toBe(0);
      expect(screen.queryByTestId("diagnosis-step-counter")).not.toBeInTheDocument();

      // Unrelated problem_id event must be ignored
      emitTauriEvent("fix:progress", {
        problem_id: "other-problem",
        stage: "running",
        step_current: 1,
        step_total: 4,
        label: "Wrong problem",
      });
      expect(diagnosis.executionStepTotal).toBe(0);

      // Real granular IPC event updates step counter and bar
      emitTauriEvent("fix:progress", {
        problem_id: "p-prog",
        stage: "running",
        step_current: 2,
        step_total: 3,
        label: "Flushing DNS resolver cache",
      });
      expect(await screen.findByTestId("diagnosis-step-counter")).toHaveTextContent("Step 2 of 3");
      expect(screen.getByTestId("diagnosis-step-label")).toHaveTextContent(
        "Flushing DNS resolver cache",
      );
      expect(screen.getByTestId("diagnosis-step-progress-bar")).toHaveStyle("width: 67%");

      resolveExec({
        success: true,
        steps_completed: 3,
        steps_total: 3,
        verification: "passed",
      });
      await execPromise;
      expect(diagnosis.state).toBe("results");
      expect(diagnosis.executionStepTotal).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });
});
