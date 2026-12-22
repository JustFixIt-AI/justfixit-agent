/**
 * Exhaustive Desktop App Button-by-Button & Flow UI Test Harness.
 *
 * Renders and exercises every interactive button, toggle, radio, link, and
 * state transition across all 13 Svelte views plus `ProblemCard`,
 * `ActivityFeed`, and `ErrorBoundary` against the typed Tauri IPC mock.
 */
import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/svelte";

import {
  createKidModeMockHandlers,
  getInvokeCalls,
  resetTauriMocks,
  setInvokeHandler,
  setInvokeHandlers,
} from "./tauri-mock";

import Bootstrap from "../pages/Bootstrap.svelte";
import Onboarding from "../pages/Onboarding.svelte";
import AgeGate from "../pages/AgeGate.svelte";
import ParentDashboard from "../pages/ParentDashboard.svelte";
import SignIn from "../pages/SignIn.svelte";
import Dashboard from "../pages/Dashboard.svelte";
import CategoryPicker from "../pages/CategoryPicker.svelte";
import Diagnosis from "../pages/Diagnosis.svelte";
import DiscoverFix from "../pages/DiscoverFix.svelte";
import PrivacyCleaner from "../pages/PrivacyCleaner.svelte";
import Minecraft from "../pages/Minecraft.svelte";
import Settings from "../pages/Settings.svelte";
import Licenses from "../pages/Licenses.svelte";
import ActivityFeed from "../components/ActivityFeed.svelte";
import ErrorBoundary from "../components/ErrorBoundary.svelte";

import { bootstrap } from "$lib/stores/bootstrap.svelte";
import { consent } from "$lib/stores/consent.svelte";
import { auth } from "$lib/stores/auth.svelte";
import { account } from "$lib/stores/account.svelte";
import { billing } from "$lib/stores/billing.svelte";
import { settings, BACKGROUND_AUTO_FIX_POLICY_VERSION } from "$lib/stores/settings.svelte";
import { permissions } from "$lib/stores/permissions.svelte";
import { diagnosis } from "$lib/stores/diagnosis.svelte";
import { health } from "$lib/stores/health.svelte";
import { kidmode } from "$lib/stores/kidmode.svelte";
import { knowledge } from "$lib/stores/knowledge.svelte";

function resetAllStores(): void {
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

  consent.accepted = false;
  consent.acceptedAt = null;
  consent.version = "";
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
  resetAllStores();
});

// ---------------------------------------------------------------------------
// 1. Bootstrap.svelte
// ---------------------------------------------------------------------------
describe("Bootstrap view", () => {
  it("handles retry, update link, contact support link, model opt-in skip/download, and continue-cloud", async () => {
    let statusCalls = 0;
    setInvokeHandlers({
      start_bootstrap: () => null,
      get_bootstrap_status: () => {
        statusCalls += 1;
        if (statusCalls === 1) {
          return {
            stage: "error",
            progress: 0,
            message: "Network error",
            error: "Temporary network failure",
            update_url: null,
            retryable: true,
            downloaded_bytes: 0,
            total_bytes: 0,
          };
        }
        return {
          stage: "ready",
          progress: 1,
          message: "Ready",
          error: null,
          update_url: null,
          retryable: true,
          downloaded_bytes: 0,
          total_bytes: 0,
        };
      },
      get_model_status: () => ({
        available: false,
        model_name: "qwen2.5:3b",
        ollama_tag: "qwen2.5:3b",
        size_mb: 2048,
        ollama_running: true,
        tier: "local",
      }),
      download_model: () => Promise.reject(new Error("disk full")),
    });

    render(Bootstrap);

    // Retryable error state + support link aligned to /contact
    const retryBtn = await screen.findByTestId("bootstrap-try-again");
    const helpLink = screen.getByTestId("bootstrap-get-help");
    expect(helpLink).toHaveAttribute("href", "https://justfixit.ai/contact");

    // Click Try Again -> transitions to ready -> shows model opt-in card
    await fireEvent.click(retryBtn);
    const downloadBtn = await screen.findByTestId("bootstrap-download");
    expect(screen.getByTestId("bootstrap-skip-use-cloud")).toBeInTheDocument();

    // Click Download -> mocked failure leaves bootstrap.ready === true -> offers Use Cloud AI
    await fireEvent.click(downloadBtn);
    const continueCloudBtn = await screen.findByTestId("bootstrap-continue-cloud");
    await fireEvent.click(continueCloudBtn);
    expect(bootstrap.error).toBeNull();

    // Show model opt-in again and click Skip — use cloud
    bootstrap.showModelOptIn = true;
    const skipBtn = await screen.findByTestId("bootstrap-skip-use-cloud");
    await fireEvent.click(skipBtn);
    expect(bootstrap.showModelOptIn).toBe(false);

    // Update-required error state shows update link
    bootstrap.error = "Please update JustFixIt.";
    bootstrap.updateUrl = "https://justfixit.ai/download";
    const updateLink = await screen.findByTestId("bootstrap-get-the-update");
    expect(updateLink).toHaveAttribute("href", "https://justfixit.ai/download");
  });
});

// ---------------------------------------------------------------------------
// 2. Onboarding.svelte
// ---------------------------------------------------------------------------
describe("Onboarding view", () => {
  it("walks all 5 steps including Back/Next, macOS permissions, Skip, ToS consent, and saves settings on first run", async () => {
    setInvokeHandlers({
      get_permission_status: () => ({
        platform: "macos",
        full_disk_access: false,
        automation: false,
        accessibility: false,
        helper_installed: false,
        is_elevated: false,
        can_elevate: true,
        missing_privileges: ["full_disk_access", "accessibility"],
      }),
      get_settings: () => ({
        auto_start: true,
        notifications: true,
        telemetry: false,
        model_id: "none",
        model_size: "",
      }),
    });

    const onComplete = vi.fn();
    render(Onboarding, { props: { onComplete } });

    // Step 1 -> Step 2
    await fireEvent.click(screen.getByTestId("onboarding-get-started"));
    expect(screen.getByTestId("onboarding-next")).toBeInTheDocument();

    // Step 2 Back -> Step 1 -> Step 2 -> Step 3
    await fireEvent.click(screen.getByTestId("onboarding-back"));
    await fireEvent.click(screen.getByTestId("onboarding-get-started"));
    await fireEvent.click(screen.getByTestId("onboarding-next"));

    // Step 3: open both macOS System Settings panes
    const fdaBtn = await screen.findByTestId("onboarding-open-system-settings");
    const accBtn = screen.getByTestId("onboarding-open-system-settings-2");
    await fireEvent.click(fdaBtn);
    await fireEvent.click(accBtn);
    expect(getInvokeCalls("open_system_settings")).toEqual([
      { cmd: "open_system_settings", args: { pane: "full_disk_access" } },
      { cmd: "open_system_settings", args: { pane: "accessibility" } },
    ]);

    // Step 3 Back -> Step 2 -> Step 3 -> Skip for now -> Step 4
    await fireEvent.click(screen.getByTestId("onboarding-back-2"));
    await fireEvent.click(screen.getByTestId("onboarding-next"));
    await fireEvent.click(await screen.findByTestId("onboarding-skip-for-now"));

    // Step 4 Back -> Step 3 -> Continue -> Step 4
    await fireEvent.click(screen.getByTestId("onboarding-back-3"));
    await fireEvent.click(screen.getByTestId("onboarding-continue"));

    // Step 4: Accept button disabled until ToS checkbox checked
    const acceptBtn = screen.getByTestId("onboarding-accept");
    expect(acceptBtn).toBeDisabled();
    await fireEvent.click(screen.getByTestId("onboarding-tos-checkbox"));
    expect(acceptBtn).not.toBeDisabled();
    await fireEvent.click(acceptBtn);

    // Step 5: Start Scanning saves settings on initial onboarding
    const startBtn = await screen.findByTestId("onboarding-start");
    await fireEvent.click(startBtn);

    await waitFor(() => expect(onComplete).toHaveBeenCalledTimes(1));
    expect(getInvokeCalls("save_consent").length).toBe(1);
    expect(getInvokeCalls("update_settings").length).toBe(1);
  });

  it("does NOT clobber existing saved user settings on ToS re-consent", async () => {
    consent.accepted = true;
    consent.version = "2025.1"; // triggers consent.needsReConsent === true
    setInvokeHandler("get_settings", () => ({
      auto_start: false,
      notifications: false,
      telemetry: false,
      model_id: "none",
      model_size: "",
    }));

    const onComplete = vi.fn();
    render(Onboarding, { props: { onComplete } });

    await fireEvent.click(screen.getByTestId("onboarding-get-started"));
    await fireEvent.click(screen.getByTestId("onboarding-next"));
    await fireEvent.click(screen.getByTestId("onboarding-continue"));
    await fireEvent.click(screen.getByTestId("onboarding-tos-checkbox"));
    await fireEvent.click(screen.getByTestId("onboarding-accept"));
    await fireEvent.click(await screen.findByTestId("onboarding-start"));

    await waitFor(() => expect(onComplete).toHaveBeenCalledTimes(1));
    expect(getInvokeCalls("update_settings").length).toBe(0);
    expect(settings.autoStart).toBe(false);
    expect(settings.notifications).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// 3. AgeGate.svelte & ParentDashboard.svelte
// ---------------------------------------------------------------------------
describe("AgeGate & ParentDashboard views", () => {
  it("handles under-16 and 16+ flows", async () => {
    const mockKid = createKidModeMockHandlers();
    setInvokeHandlers(mockKid.handlers);

    const onComplete = vi.fn();
    const first = render(AgeGate, { props: { onComplete } });
    // Under-16 requires 6-12 char parent PIN setup before activating Kid Mode
    await fireEvent.click(screen.getByTestId("age-gate-under-16"));
    expect(kidmode.isKidMode).toBe(false);
    expect(screen.getByTestId("age-gate-pin")).toBeInTheDocument();
    await fireEvent.input(screen.getByTestId("age-gate-pin"), {
      target: { value: "482910" },
    });
    await fireEvent.click(screen.getByTestId("age-gate-skip-for-now"));
    await waitFor(() => expect(kidmode.isKidMode).toBe(true));
    expect(kidmode.hasParentPin).toBe(true);
    expect(onComplete).toHaveBeenCalledTimes(1);
    first.unmount();

    kidmode.state = "off";
    const second = render(AgeGate, { props: { onComplete } });
    await fireEvent.click(screen.getByTestId("age-gate-16-plus"));
    await waitFor(() => expect(kidmode.state).toBe("off"));
    expect(onComplete).toHaveBeenCalledTimes(2);
    second.unmount();
  });

  it("activates Kid Mode when parent saves email or skips", async () => {
    const mockKid = createKidModeMockHandlers();
    setInvokeHandlers(mockKid.handlers);

    const onComplete = vi.fn();
    const r1 = render(AgeGate, { props: { onComplete } });
    await fireEvent.click(screen.getByTestId("age-gate-i-m-a-parent"));

    // Invalid email rejected
    const input = screen.getByTestId("age-gate-email");
    const pinInput = screen.getByTestId("age-gate-pin");
    await fireEvent.input(input, { target: { value: "not-an-email" } });
    await fireEvent.input(pinInput, { target: { value: "123456" } });
    await fireEvent.click(screen.getByTestId("age-gate-save-email"));
    expect(screen.getByText(/doesn't look like an email/i)).toBeInTheDocument();

    // Valid email + mandatory 6-char PIN activates Kid Mode + shows Continue
    await fireEvent.input(input, { target: { value: "parent@example.com" } });
    await fireEvent.click(screen.getByTestId("age-gate-save-email"));
    await waitFor(() => expect(kidmode.isKidMode).toBe(true));
    expect(kidmode.parentEmail).toBe("parent@example.com");
    expect(kidmode.hasParentPin).toBe(true);

    await fireEvent.click(await screen.findByTestId("age-gate-continue"));
    expect(onComplete).toHaveBeenCalledTimes(1);
    expect(kidmode.isKidMode).toBe(true);
    r1.unmount();

    // Parent Skip email (with mandatory 6-char PIN) also activates Kid Mode
    const mockKid2 = createKidModeMockHandlers();
    setInvokeHandlers(mockKid2.handlers);
    kidmode.state = "off";
    const r2 = render(AgeGate, { props: { onComplete } });
    await fireEvent.click(screen.getByTestId("age-gate-i-m-a-parent"));
    await fireEvent.input(screen.getByTestId("age-gate-pin"), {
      target: { value: "567890" },
    });
    await fireEvent.click(screen.getByTestId("age-gate-skip-for-now"));
    await waitFor(() => expect(kidmode.isKidMode).toBe(true));
    expect(onComplete).toHaveBeenCalledTimes(2);
    r2.unmount();
  });

  it("scrubs legacy localStorage keys on init() and handles ParentDashboard controls", async () => {
    localStorage.setItem("justfixit:kidMode", "kid");
    localStorage.setItem("justfixit:parentPinHash", "v2-pbkdf2:100000:abc:def");
    localStorage.setItem("justfixit:parentPinLockout", "{}");

    const mockKid = createKidModeMockHandlers({
      enabled: true,
      pin: "246810",
      parentEmail: "parent@example.com",
      activity: [{ title: "Fixed Minecraft RAM", timestamp: Date.now(), success: true }],
    });
    setInvokeHandlers(mockKid.handlers);

    await kidmode.init();
    expect(localStorage.getItem("justfixit:kidMode")).toBeNull();
    expect(localStorage.getItem("justfixit:parentPinHash")).toBeNull();
    expect(localStorage.getItem("justfixit:parentPinLockout")).toBeNull();
    expect(kidmode.isKidMode).toBe(true);

    const onBack = vi.fn();
    render(ParentDashboard, { props: { onBack } });

    // Locked behind Parental PIN gate until verified
    expect(screen.getByTestId("parent-gate")).toBeInTheDocument();
    expect(screen.queryByTestId("parent-dashboard-turn-off-kid-mode")).not.toBeInTheDocument();

    // Unlock with valid 6-char PIN
    await fireEvent.input(screen.getByTestId("parent-gate-pin-input"), {
      target: { value: "246810" },
    });
    await fireEvent.click(screen.getByTestId("parent-gate-unlock"));

    expect(await screen.findByText("Fixed Minecraft RAM")).toBeInTheDocument();

    // Delete All Kid Mode Data wipes local activity & parent email
    await fireEvent.click(screen.getByTestId("parent-dashboard-delete-data"));
    expect(await screen.findByText(/No fixes have been run in kid mode yet/i)).toBeInTheDocument();

    // Turn Off Kid Mode
    await fireEvent.click(screen.getByTestId("parent-dashboard-turn-off-kid-mode"));
    await waitFor(() => expect(kidmode.isKidMode).toBe(false));
    expect(onBack).toHaveBeenCalledTimes(1);
  });
});

// ---------------------------------------------------------------------------
// 4. SignIn.svelte
// ---------------------------------------------------------------------------
describe("SignIn view", () => {
  it("triggers Google OAuth, Apple OAuth, Skip for now, and Back", async () => {
    setInvokeHandler("start_oauth", (args) => ({
      expires_in: 3600,
      email: `${String(args?.provider)}@example.com`,
      display_name: "Test User",
      photo_url: null,
      local_id: "uid-1",
    }));

    const onSkip = vi.fn();
    const onBack = vi.fn();
    render(SignIn, { props: { onSkip, onBack } });

    await fireEvent.click(screen.getByTestId("sign-in-continue-with-google"));
    await waitFor(() => expect(auth.user?.email).toBe("google@example.com"));

    await fireEvent.click(screen.getByTestId("sign-in-continue-with-apple"));
    await waitFor(() => expect(auth.user?.email).toBe("apple@example.com"));

    await fireEvent.click(screen.getByTestId("sign-in-skip-for-now"));
    expect(auth.skipped).toBe(true);
    expect(onSkip).toHaveBeenCalledTimes(1);

    await fireEvent.click(screen.getByTestId("sign-in-back"));
    expect(onBack).toHaveBeenCalledTimes(1);
  });
});

// ---------------------------------------------------------------------------
// 5. Dashboard.svelte
// ---------------------------------------------------------------------------
describe("Dashboard view", () => {
  it("clicks every navigation & action button when signed out and signed in", async () => {
    const callbacks = {
      onDiagnose: vi.fn(),
      onCategoryPicker: vi.fn(),
      onSettings: vi.fn(),
      onSignIn: vi.fn(),
      onMinecraft: vi.fn(),
      onDiscoverFix: vi.fn(),
      onPrivacyCleaner: vi.fn(),
    };

    const view = render(Dashboard, { props: callbacks });

    // Wait for health poll to complete so action buttons are enabled
    const scanBtn = await screen.findByTestId("dashboard-scan");
    await waitFor(() => expect(scanBtn).not.toBeDisabled());

    await fireEvent.click(screen.getByTestId("dashboard-sign-in"));
    await fireEvent.click(screen.getByTestId("dashboard-settings"));
    await fireEvent.click(scanBtn);
    await fireEvent.click(screen.getByTestId("dashboard-describe-problem"));
    await fireEvent.click(screen.getByTestId("dashboard-minecraft-helper"));
    await fireEvent.click(screen.getByTestId("dashboard-find-a-certified-fix"));
    await fireEvent.click(screen.getByTestId("dashboard-privacy-cleaner"));

    expect(callbacks.onSignIn).toHaveBeenCalledTimes(1);
    expect(callbacks.onSettings).toHaveBeenCalledTimes(1);
    expect(callbacks.onDiagnose).toHaveBeenCalledTimes(1);
    expect(callbacks.onCategoryPicker).toHaveBeenCalledTimes(1);
    expect(callbacks.onMinecraft).toHaveBeenCalledTimes(1);
    expect(callbacks.onDiscoverFix).toHaveBeenCalledTimes(1);
    expect(callbacks.onPrivacyCleaner).toHaveBeenCalledTimes(1);

    // Switch to authenticated state and click user menu avatar
    auth.user = {
      uid: "u1",
      email: "alex@example.com",
      displayName: "Alex",
      photoURL: null,
    };
    const userMenuBtn = await screen.findByTestId("dashboard-user-menu");
    await fireEvent.click(userMenuBtn);
    expect(callbacks.onSettings).toHaveBeenCalledTimes(2);
    view.unmount();
  });
});

// ---------------------------------------------------------------------------
// 6. CategoryPicker.svelte
// ---------------------------------------------------------------------------
describe("CategoryPicker view", () => {
  it("renders 7 unique category testids and triggers Back + every category", async () => {
    const onBack = vi.fn();
    const onScanCategory = vi.fn();
    render(CategoryPicker, { props: { onBack, onScanCategory } });

    await fireEvent.click(screen.getByTestId("category-picker-back"));
    expect(onBack).toHaveBeenCalledTimes(1);

    const expectedIds = [
      "slow",
      "crashes",
      "browser",
      "wifi",
      "malware",
      "minecraft",
      "other",
    ];
    for (const id of expectedIds) {
      const btn = screen.getByTestId(`category-picker-select-${id}`);
      await fireEvent.click(btn);
    }
    expect(onScanCategory.mock.calls.map((c) => c[0])).toEqual(expectedIds);
  });
});

// ---------------------------------------------------------------------------
// 7. Diagnosis.svelte & ProblemCard.svelte
// ---------------------------------------------------------------------------
describe("Diagnosis & ProblemCard views", () => {
  it("exercises propose, tech details, explanation, all 3 backup scopes, Cancel, Fix It, Undo, and Fix All modal", async () => {
    setInvokeHandlers({
      propose_fix: (args) => ({
        issue_id: args?.problemId,
        summary: "Flush DNS cache",
        diagnosis: "Stale DNS entries are causing timeouts.",
        risk_level: "low",
        requires_admin: true,
        confidence: 0.94,
        source: "jfx_package",
        fix_package_id: "com.justfixit.net.dns-flush",
        consent_token: "tok-dns-1",
        backup_recommendation: {
          recommended_scope: "targeted_files",
          malware_risk: false,
          reason: "Targeted files backup is recommended.",
        },
        steps: [
          {
            description: "Flush local DNS resolver cache",
            command_preview: "dscacheutil -flushcache",
            requires_admin: true,
          },
        ],
      }),
      approve_and_execute_fix: () => ({
        success: true,
        steps_completed: 1,
        verification: "passed",
        verification_note: "DNS resolution restored",
        snapshot_name: "snap-dns-1",
        changed_paths: ["/etc/resolv.conf"],
      }),
      rollback_fix: () => ({
        success: true,
        message: "Restored",
      }),
    });

    diagnosis.state = "results";
    diagnosis.problems = [
      {
        id: "p1",
        title: "DNS Cache Stale",
        description: "DNS lookups are timing out.",
        severity: 0,
        category: "network",
        evidence: ["/Library/Preferences/com.apple.dns.plist"],
      },
      {
        id: "p2",
        title: "Browser Cache Bloated",
        description: "Cache exceeds 4 GB.",
        severity: 1,
        category: "browser",
      },
    ];

    const onBack = vi.fn();
    render(Diagnosis, { props: { onBack } });

    // Open Fix Options on first problem
    const seeFixButtons = screen.getAllByTestId("problem-card-see-fix-options");
    await fireEvent.click(seeFixButtons[0]);

    // Toggle Technical Details & Explain this fix
    const techBtn = await screen.findByTestId("problem-card-technical-details");
    await fireEvent.click(techBtn);
    expect(screen.getByText("dscacheutil -flushcache")).toBeInTheDocument();

    const explainBtn = screen.getByTestId("problem-card-show-explanation");
    await fireEvent.click(explainBtn);
    expect(screen.getByText(/What will happen/i)).toBeInTheDocument();

    // Select all 3 Backup Scope radio options
    const targetedRadio = screen.getByTestId("problem-card-backup-scope-targeted_files");
    const fullRadio = screen.getByTestId("problem-card-backup-scope-full_machine");
    const skipRadio = screen.getByTestId("problem-card-backup-scope-skip_malware_safe");
    expect(targetedRadio).toBeChecked();
    await fireEvent.click(fullRadio);
    expect(fullRadio).toBeChecked();
    await fireEvent.click(skipRadio);
    expect(skipRadio).toBeChecked();

    // Cancel proposal dismisses it
    await fireEvent.click(screen.getByTestId("problem-card-cancel"));
    expect(diagnosis.proposal).toBeNull();

    // Re-open proposal, select full_machine, click Fix It
    await fireEvent.click(screen.getAllByTestId("problem-card-see-fix-options")[0]);
    const fullRadio2 = await screen.findByTestId("problem-card-backup-scope-full_machine");
    await fireEvent.click(fullRadio2);
    await fireEvent.click(screen.getByTestId("problem-card-fix-it"));

    await waitFor(() => expect(diagnosis.problems[0].fixed).toBe(true));
    const approveCalls = getInvokeCalls("approve_and_execute_fix");
    expect(approveCalls[0].args?.backupScope).toBe("full_machine");

    // Click Undo Fix
    const undoBtn = await screen.findByTestId("problem-card-undo");
    await fireEvent.click(undoBtn);
    await waitFor(() => expect(diagnosis.problems[0].rolled_back).toBe(true));

    // Reset p1 unfixed so Fix All (2) button is visible, then exercise pre-proposed Cancel & Opt-in Confirm modal
    diagnosis.problems = [
      { ...diagnosis.problems[0], fixed: false, rolled_back: false },
      { ...diagnosis.problems[1], fixed: false, rolled_back: false },
    ];
    const fixAllHeaderBtn = await screen.findByTestId("diagnosis-fix-all-header");
    await fireEvent.click(fixAllHeaderBtn);
    await screen.findByTestId("batch-consent-dialog");
    expect(screen.getByTestId("diagnosis-fix-all")).toBeDisabled();
    await fireEvent.click(screen.getByTestId("diagnosis-cancel"));
    expect(screen.queryByTestId("diagnosis-fix-all")).not.toBeInTheDocument();

    await fireEvent.click(fixAllHeaderBtn);
    const selectAllBtn = await screen.findByTestId("batch-consent-select-all");
    await fireEvent.click(selectAllBtn);
    const confirmBatchBtn = screen.getByTestId("diagnosis-fix-all");
    expect(confirmBatchBtn).not.toBeDisabled();
    await fireEvent.click(confirmBatchBtn);
    await waitFor(() => expect(diagnosis.problems.every((p) => p.fixed)).toBe(true));

    // Done button resets diagnosis and navigates back
    await fireEvent.click(screen.getByTestId("diagnosis-done-2"));
    expect(diagnosis.state).toBe("idle");
    expect(onBack).toHaveBeenCalledTimes(1);
  });

  it("resets diagnosis on all-clear Done and uses humanizeFixError in error state", async () => {
    const onBack = vi.fn();

    // All-clear state
    diagnosis.state = "results";
    diagnosis.problems = [];
    const view1 = render(Diagnosis, { props: { onBack } });
    await fireEvent.click(screen.getByTestId("diagnosis-done"));
    expect(diagnosis.state).toBe("idle");
    expect(onBack).toHaveBeenCalledTimes(1);
    view1.unmount();

    // Error state must NOT show misleading backup message
    diagnosis.state = "error";
    diagnosis.error = "RPC error -32603: agent socket closed";
    const view2 = render(Diagnosis, { props: { onBack } });
    expect(screen.getByText(/agent socket closed/i)).toBeInTheDocument();
    expect(screen.queryByText(/safety backup/i)).not.toBeInTheDocument();
    await fireEvent.click(screen.getByTestId("diagnosis-go-back"));
    expect(onBack).toHaveBeenCalledTimes(2);
    view2.unmount();
  });
});

// ---------------------------------------------------------------------------
// 8. DiscoverFix.svelte
// ---------------------------------------------------------------------------
describe("DiscoverFix view", () => {
  it("supports Certified Fix preview with Backup Scope radios, apply, undo, and Done", async () => {
    setInvokeHandlers({
      discover_and_fix: (args) => {
        if (args?.dryRun) {
          return {
            outcome: "executed",
            fix_package_id: "com.justfixit.net.wifi-reset",
            backup_scope: "targeted_files",
            decision: { diagnosis: "Reset Wi-Fi adapter settings" },
            execution: { status: "Success" },
          };
        }
        return {
          outcome: "executed",
          fix_package_id: "com.justfixit.net.wifi-reset",
          execution: {
            status: "Success",
            undo_handle: "snap-wifi-99",
            changed_paths: ["/etc/wifi.conf"],
          },
        };
      },
      rollback_fix: () => ({ success: true, message: "Restored" }),
    });

    const onBack = vi.fn();
    render(DiscoverFix, { props: { onBack } });

    await fireEvent.input(screen.getByTestId("discover-fix-description"), {
      target: { value: "WiFi keeps dropping after sleep" },
    });
    await fireEvent.click(screen.getByTestId("discover-fix-find-fix"));

    // All 3 backup scope radios present in certified preview
    const fullRadio = await screen.findByTestId("discover-fix-backup-scope-full_machine");
    expect(screen.getByTestId("discover-fix-backup-scope-targeted_files")).toBeChecked();
    expect(screen.getByTestId("discover-fix-backup-scope-skip_malware_safe")).toBeInTheDocument();
    await fireEvent.click(fullRadio);
    expect(fullRadio).toBeChecked();

    await fireEvent.click(screen.getByTestId("discover-fix-apply"));
    const undoBtn = await screen.findByTestId("discover-fix-undo");

    const applyCalls = getInvokeCalls("discover_and_fix").filter((c) => c.args?.dryRun === false);
    expect(applyCalls.length).toBe(1);
    expect(applyCalls[0].args?.backupScope).toBe("full_machine");
    expect(applyCalls[0].args?.fixPackageId).toBe("com.justfixit.net.wifi-reset");

    await fireEvent.click(undoBtn);
    expect(await screen.findByText(/Fix undone/i)).toBeInTheDocument();

    await fireEvent.click(screen.getByTestId("discover-fix-done"));
    expect(screen.getByTestId("discover-fix-description")).toBeInTheDocument();
  });

  it("supports AI fallback preview with Backup Scope radios, Apply AI Fix, and Cancel", async () => {
    setInvokeHandlers({
      discover_and_fix: () => ({
        outcome: "llm_fallback",
        decision: { diagnosis: "No pre-built package matched." },
      }),
      propose_fix: () => ({
        actionable: true,
        consent_token: "ai-tok-42",
        diagnosis: "Disable adware startup item",
        fix_package_id: null,
        requires_admin: true,
        backup_recommendation: {
          recommended_scope: "skip_malware_safe",
          malware_risk: true,
          reason: "Malware cleanup",
        },
        steps: [{ description: "Remove adware plist", requires_admin: true }],
      }),
      approve_and_execute_fix: () => ({
        success: true,
        snapshot_name: null,
        changed_paths: [],
      }),
    });

    render(DiscoverFix, { props: { onBack: vi.fn() } });

    await fireEvent.input(screen.getByTestId("discover-fix-description"), {
      target: { value: "Strange browser popups" },
    });
    await fireEvent.click(screen.getByTestId("discover-fix-find-fix"));
    await fireEvent.click(await screen.findByTestId("discover-fix-propose-ai"));

    const malwareRadio = await screen.findByTestId("discover-fix-backup-scope-skip_malware_safe");
    expect(malwareRadio).toBeChecked();

    await fireEvent.click(screen.getByTestId("discover-fix-apply-ai"));
    await screen.findByTestId("discover-fix-done");

    const aiApplyCalls = getInvokeCalls("approve_and_execute_fix");
    expect(aiApplyCalls.length).toBe(1);
    expect(aiApplyCalls[0].args?.backupScope).toBe("skip_malware_safe");

    // Cancel path from preview returns home
    await fireEvent.click(screen.getByTestId("discover-fix-done"));
    await fireEvent.input(screen.getByTestId("discover-fix-description"), {
      target: { value: "Another issue" },
    });
    await fireEvent.click(screen.getByTestId("discover-fix-find-fix"));
    await fireEvent.click(await screen.findByTestId("discover-fix-cancel"));
    expect(screen.getByTestId("discover-fix-find-fix")).toBeInTheDocument();
  });
});

// ---------------------------------------------------------------------------
// 9. PrivacyCleaner.svelte
// ---------------------------------------------------------------------------
describe("PrivacyCleaner view", () => {
  it("loads vault on mount, shows honest copy, and exercises every button & control", async () => {
    setInvokeHandlers({
      privacy_cleaner_vault_summary: () => ({
        total_items: 2,
        counts_by_category: { downloads: 2 },
        oldest_expiry: "2027-01-05T00:00:00Z",
      }),
      privacy_cleaner_propose: () => ({
        session_id: "pc-sess-1",
        files_scanned: 14,
        finding_count: 1,
        report: {
          window: "last_24h",
          generated_at: "2026-12-06T12:00:00Z",
          categories: {
            browser_history: { item_count: 5, total_bytes: 4096 },
            downloads: { item_count: 1, total_bytes: 1048576 },
          },
        },
      }),
      privacy_cleaner_execute: () => ({
        session_id: "pc-sess-1",
        snapshot_id: "snap-pc-001",
        removed_count: 5,
        quarantined_count: 1,
        vault_tokens: ["vault-token-abcdef123456"],
        verified_clean: true,
        remaining_in_window: 0,
      }),
      privacy_cleaner_restore: () => true,
    });

    const onBack = vi.fn();
    render(PrivacyCleaner, { props: { onBack } });

    // Vault summary fetched on mount
    expect(await screen.findByTestId("privacy-vault-summary")).toBeInTheDocument();
    expect(getInvokeCalls("privacy_cleaner_vault_summary").length).toBe(1);
    expect(
      screen.getByText(/A safety snapshot is recorded before cleanup; quarantined files can be restored from the encrypted vault below/i),
    ).toBeInTheDocument();

    // Click all 4 time-window chips + opt-in checkbox
    await fireEvent.click(screen.getByTestId("privacy-window-today"));
    await fireEvent.click(screen.getByTestId("privacy-window-all_time"));
    await fireEvent.click(screen.getByTestId("privacy-window-last_hour"));
    await fireEvent.click(screen.getByTestId("privacy-window-last_24h"));
    await fireEvent.click(screen.getByTestId("privacy-include-opt-in"));

    // Scan -> Change Window -> Scan again
    await fireEvent.click(screen.getByTestId("privacy-scan"));
    const changeWindowBtn = await screen.findByTestId("privacy-change-window");
    await fireEvent.click(changeWindowBtn);
    await fireEvent.click(screen.getByTestId("privacy-scan"));

    // Category checkboxes have unique testids
    const historyBox = await screen.findByTestId("privacy-category-browser_history");
    const downloadsBox = screen.getByTestId("privacy-category-downloads");
    expect(historyBox).toBeChecked();
    expect(downloadsBox).toBeChecked();

    // Execute cleanup
    await fireEvent.click(screen.getByTestId("privacy-execute"));
    const restoreBtn = await screen.findByTestId("privacy-restore-0");

    // Restore quarantined item
    await fireEvent.click(restoreBtn);
    expect(getInvokeCalls("privacy_cleaner_restore")).toEqual([
      { cmd: "privacy_cleaner_restore", args: { token: "vault-token-abcdef123456" } },
    ]);
    expect(await screen.findByText(/Restored quarantined item/i)).toBeInTheDocument();

    // Run Another Check -> Done path
    await fireEvent.click(screen.getByTestId("privacy-run-another"));
    await fireEvent.click(screen.getByTestId("privacy-scan"));
    await fireEvent.click(await screen.findByTestId("privacy-execute"));
    await fireEvent.click(await screen.findByTestId("privacy-done"));
    expect(onBack).toHaveBeenCalledTimes(1);
  });
});

// ---------------------------------------------------------------------------
// 10. Minecraft.svelte
// ---------------------------------------------------------------------------
describe("Minecraft view", () => {
  it("shows detected instances and exercises all scan, fix, undo, back, and done controls", async () => {
    setInvokeHandlers({
      minecraft_detect_instances: () => [{ name: "Default", path: "/mc" }],
      minecraft_scan: () => ({
        problems: [
          { id: "mc-1", title: "OutOfMemoryError", description: "Heap too small", severity: 80, category: "memory" },
        ],
      }),
      minecraft_check_problems: () => ({ problems: [] }),
      minecraft_check_mods: () => ({ problems: [] }),
      minecraft_fix: () => ({
        status: "success",
        snapshot_name: "snap-mc-1",
        changed_paths: ["/mc/options.txt"],
      }),
      rollback_fix: () => ({ success: true, message: "Restored" }),
    });

    const onBack = vi.fn();
    render(Minecraft, { props: { onBack } });

    expect(await screen.findByText(/Found 1 Minecraft installation/i)).toBeInTheDocument();

    // Check for Problems -> Go Back
    await fireEvent.click(screen.getByTestId("minecraft-check-problems"));
    await fireEvent.click(await screen.findByTestId("minecraft-go-back-2"));

    // Update Mods -> Go Back
    await fireEvent.click(screen.getByTestId("minecraft-update-mods"));
    await fireEvent.click(await screen.findByTestId("minecraft-go-back-2"));

    // Fix My Minecraft -> Fix It -> Undo Fix -> Done -> Header Back
    await fireEvent.click(screen.getByTestId("minecraft-fix-my-minecraft"));
    await fireEvent.click(await screen.findByTestId("minecraft-fix-it-mc-1"));
    await fireEvent.click(await screen.findByTestId("minecraft-undo"));
    expect(await screen.findByText(/Fix undone/i)).toBeInTheDocument();

    await fireEvent.click(screen.getByTestId("minecraft-done"));
    await fireEvent.click(screen.getByTestId("minecraft-go-back"));
    expect(onBack).toHaveBeenCalledTimes(1);
  });
});

// ---------------------------------------------------------------------------
// 11. Settings.svelte, ActivityFeed.svelte, & Licenses.svelte
// ---------------------------------------------------------------------------
describe("Settings, ActivityFeed, & Licenses views", () => {
  it("shows device/version/permissions/plan even when signed out, wires telemetry opt-in, updates, catalog, history, and about/licenses", async () => {
    setInvokeHandlers({
      get_current_user: () => null,
      get_device_name: () => "Studio-M4",
      get_settings: () => ({
        auto_start: true,
        notifications: true,
        telemetry: false,
        model_id: "none",
        model_size: "",
      }),
      get_billing_info: () => ({
        tier: "free",
        status: "active",
        current_period_end: null,
        cancel_at_period_end: false,
      }),
      get_fix_history: () => [
        {
          package_id: "com.justfixit.net.dns-flush",
          outcome: "success",
          steps_completed: 2,
          execution_time_seconds: 3,
        },
      ],
      check_for_updates: () => "JustFixIt 0.1.5 is the latest version.",
      refresh_catalog: () => "Updated to 2026.12.06 — 42 fixes available.",
    });

    kidmode.state = "kid";

    const onBack = vi.fn();
    const onLicenses = vi.fn();
    const onParentDashboard = vi.fn();
    const onSignIn = vi.fn();

    render(Settings, {
      props: { onBack, onLicenses, onParentDashboard, onSignIn },
    });

    // Signed-out still shows Version, Device, Permissions, Plan, Upgrade to Pro
    expect(await screen.findByText("Studio-M4")).toBeInTheDocument();
    expect(screen.getByText(/Protected/i)).toBeInTheDocument();
    const upgradeBtn = await screen.findByTestId("settings-upgrade-to-pro");
    await fireEvent.click(upgradeBtn);
    expect(getInvokeCalls("open_pricing_page").length).toBe(1);

    // Sign In link
    await fireEvent.click(screen.getByTestId("settings-sign-in-2"));
    expect(onSignIn).toHaveBeenCalledTimes(1);

    // Telemetry defaults to false (opt-in) and toggles cleanly
    const telemetryToggle = screen.getByTestId("settings-telemetry");
    expect(telemetryToggle).not.toBeChecked();
    await fireEvent.click(telemetryToggle);
    expect(telemetryToggle).toBeChecked();

    await fireEvent.click(screen.getByTestId("settings-autostart"));
    await fireEvent.click(screen.getByTestId("settings-notifications"));

    // Check for Updates & Update Fix Catalog
    await fireEvent.click(screen.getByTestId("settings-check-updates"));
    expect(await screen.findByTestId("settings-updates-status")).toHaveTextContent(
      /0\.1\.5 is the latest version/i,
    );

    await fireEvent.click(screen.getByTestId("settings-update-catalog"));
    expect(await screen.findByTestId("settings-catalog-status")).toHaveTextContent(
      /42 fixes available/i,
    );

    // Fix History sub-view renders ActivityFeed
    await fireEvent.click(screen.getByTestId("settings-fix-history"));
    expect(await screen.findByTestId("activity-feed")).toBeInTheDocument();
    expect(await screen.findByText("com.justfixit.net.dns-flush")).toBeInTheDocument();
    await fireEvent.click(screen.getByTestId("settings-history-back"));

    // Parent Dashboard button visible because Kid Mode is active
    await fireEvent.click(screen.getByTestId("settings-parent-dashboard"));
    expect(onParentDashboard).toHaveBeenCalledTimes(1);

    // About view copyright/license/support copy + Open Source Licenses
    await fireEvent.click(screen.getByTestId("settings-about"));
    expect(screen.getByText(/JustFixIt\.AI LLC/i)).toBeInTheDocument();
    expect(screen.getByText(/Apache-2\.0/i)).toBeInTheDocument();
    expect(screen.getByTestId("settings-support")).toHaveAttribute(
      "href",
      "https://justfixit.ai/contact",
    );
    await fireEvent.click(screen.getByTestId("settings-open-source-licenses"));
    expect(onLicenses).toHaveBeenCalledTimes(1);
    await fireEvent.click(screen.getByTestId("settings-back"));

    // Save Settings sends all local preferences (keeping background auto-fix OFF by default)
    await fireEvent.click(screen.getByTestId("settings-save"));
    await waitFor(() => expect(onBack).toHaveBeenCalledTimes(1));
    expect(getInvokeCalls("update_settings")[0].args).toEqual({
      settings: {
        auto_start: false,
        notifications: false,
        telemetry: true,
        local_only: false,
        background_auto_fix_enabled: false,
        background_auto_fix_consent_at: null,
        background_auto_fix_policy_version: null,
      },
    });
  });

  it("hides hosted billing controls and issues zero billing requests in local_only mode while persisting the toggle", async () => {
    setInvokeHandlers({
      get_current_user: () => ({
        email: "pro@example.com",
        display_name: "Pro User",
        photo_url: null,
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
    });

    const onBack = vi.fn();
    render(Settings, {
      props: { onBack, onLicenses: vi.fn(), onSignIn: vi.fn() },
    });

    const localOnlyToggle = (await screen.findByTestId("settings-local-only")) as HTMLInputElement;
    expect(localOnlyToggle).toBeChecked();
    expect(settings.localOnly).toBe(true);

    // Zero billing requests on mount and on window focus.
    window.dispatchEvent(new Event("focus"));
    await waitFor(() => expect(getInvokeCalls("get_settings").length).toBe(1));
    expect(getInvokeCalls("get_billing_info").length).toBe(0);
    expect(screen.queryByTestId("settings-billing-section")).not.toBeInTheDocument();
    expect(screen.queryByTestId("settings-manage-billing")).not.toBeInTheDocument();
    expect(screen.queryByTestId("settings-upgrade-to-pro")).not.toBeInTheDocument();
    expect(screen.queryByTestId("settings-retry-billing")).not.toBeInTheDocument();

    // Toggling off and saving persists local_only: false cleanly.
    await fireEvent.click(localOnlyToggle);
    expect(localOnlyToggle).not.toBeChecked();
    await fireEvent.click(screen.getByTestId("settings-save"));
    await waitFor(() => expect(onBack).toHaveBeenCalledTimes(1));
    expect(getInvokeCalls("update_settings")[0].args).toEqual({
      settings: {
        auto_start: true,
        notifications: true,
        telemetry: false,
        local_only: false,
        background_auto_fix_enabled: false,
        background_auto_fix_consent_at: null,
        background_auto_fix_policy_version: null,
      },
    });
  });

  it("hides hosted billing controls and issues zero billing requests in community builds (VITE_JUSTFIXIT_COMMUNITY_BUILD)", async () => {
    vi.stubEnv("VITE_JUSTFIXIT_COMMUNITY_BUILD", "1");
    try {
      setInvokeHandlers({
        get_current_user: () => ({
          email: "community@example.com",
          display_name: "Community User",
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
      });

      render(Settings, {
        props: { onBack: vi.fn(), onLicenses: vi.fn(), onSignIn: vi.fn() },
      });

      const localOnlyToggle = (await screen.findByTestId("settings-local-only")) as HTMLInputElement;
      expect(localOnlyToggle).not.toBeChecked();

      window.dispatchEvent(new Event("focus"));
      await waitFor(() => expect(getInvokeCalls("get_settings").length).toBe(1));
      expect(getInvokeCalls("get_billing_info").length).toBe(0);
      expect(screen.queryByTestId("settings-billing-section")).not.toBeInTheDocument();
      expect(screen.queryByTestId("settings-manage-billing")).not.toBeInTheDocument();
      expect(screen.queryByTestId("settings-upgrade-to-pro")).not.toBeInTheDocument();
      expect(screen.queryByTestId("settings-retry-billing")).not.toBeInTheDocument();
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it("blocks window focus billing refresh before settings.load() resolves in local_only mode", async () => {
    let resolveSettings!: (value: Record<string, unknown>) => void;
    const pendingSettings = new Promise<Record<string, unknown>>((resolve) => {
      resolveSettings = resolve;
    });

    setInvokeHandlers({
      get_current_user: () => ({
        email: "pro@example.com",
        display_name: "Pro User",
        photo_url: null,
      }),
      get_settings: () => pendingSettings,
      get_egress_flags: () => ({
        local_only_env: false,
        community_build: false,
        hosted_billing_disabled: true,
      }),
    });

    render(Settings, {
      props: { onBack: vi.fn(), onLicenses: vi.fn(), onSignIn: vi.fn() },
    });

    // Dispatch focus BEFORE get_settings resolves — must NOT trigger billing.load().
    window.dispatchEvent(new Event("focus"));
    expect(getInvokeCalls("get_billing_info").length).toBe(0);

    resolveSettings({
      auto_start: true,
      notifications: true,
      telemetry: false,
      local_only: true,
      background_auto_fix_enabled: false,
      background_auto_fix_consent_at: null,
      background_auto_fix_policy_version: null,
      model_id: "none",
      model_size: "",
    });

    const localOnlyToggle = (await screen.findByTestId("settings-local-only")) as HTMLInputElement;
    expect(localOnlyToggle).toBeChecked();

    // Post-load focus must also issue ZERO billing requests.
    window.dispatchEvent(new Event("focus"));
    expect(getInvokeCalls("get_billing_info").length).toBe(0);
    expect(screen.queryByTestId("settings-billing-section")).not.toBeInTheDocument();
    expect(screen.queryByTestId("settings-manage-billing")).not.toBeInTheDocument();
    expect(screen.queryByTestId("settings-upgrade-to-pro")).not.toBeInTheDocument();
  });

  it("hides hosted billing controls and issues zero billing requests when runtime egress flags disable billing or VITE_JUSTFIXIT_COMMUNITY_BUILD is yes/on", async () => {
    // 1. Runtime env flag (JUSTFIXIT_LOCAL_ONLY=1 or JUSTFIXIT_COMMUNITY_BUILD=1) with persisted local_only: false.
    setInvokeHandlers({
      get_current_user: () => ({
        email: "runtime@example.com",
        display_name: "Runtime Local User",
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
        local_only_env: true,
        community_build: false,
        hosted_billing_disabled: true,
      }),
    });

    const firstRender = render(Settings, {
      props: { onBack: vi.fn(), onLicenses: vi.fn(), onSignIn: vi.fn() },
    });

    const toggle = (await screen.findByTestId("settings-local-only")) as HTMLInputElement;
    window.dispatchEvent(new Event("focus"));
    await waitFor(() => expect(getInvokeCalls("get_egress_flags").length).toBe(1));
    await waitFor(() => expect(toggle).toBeChecked());
    expect(toggle).toBeDisabled();
    expect(screen.getByTestId("settings-local-only-env-note")).toBeInTheDocument();
    expect(getInvokeCalls("get_billing_info").length).toBe(0);
    expect(screen.queryByTestId("settings-billing-section")).not.toBeInTheDocument();
    expect(screen.queryByTestId("settings-manage-billing")).not.toBeInTheDocument();
    expect(screen.queryByTestId("settings-upgrade-to-pro")).not.toBeInTheDocument();
    firstRender.unmount();

    // 2. Aligns truthy env parsing ("yes" / "on") with Rust parse_local_only_env.
    for (const val of ["yes", "on"]) {
      resetTauriMocks();
      vi.stubEnv("VITE_JUSTFIXIT_COMMUNITY_BUILD", val);
      try {
        const rendered = render(Settings, {
          props: { onBack: vi.fn(), onLicenses: vi.fn(), onSignIn: vi.fn() },
        });
        await screen.findByTestId("settings-local-only");
        window.dispatchEvent(new Event("focus"));
        expect(getInvokeCalls("get_billing_info").length).toBe(0);
        expect(screen.queryByTestId("settings-billing-section")).not.toBeInTheDocument();
        rendered.unmount();
      } finally {
        vi.unstubAllEnvs();
      }
    }
  });

  it("enforces local opt-in consent dialog for Background Auto-Fix (default OFF, cancel stays OFF, confirm enables with timestamp+policy, toggle OFF disables immediately)", async () => {
    setInvokeHandlers({
      get_settings: () => ({
        auto_start: true,
        notifications: true,
        telemetry: false,
        background_auto_fix_enabled: false,
        background_auto_fix_consent_at: null,
        background_auto_fix_policy_version: null,
        model_id: "none",
        model_size: "",
      }),
    });

    render(Settings, {
      props: { onBack: vi.fn(), onLicenses: vi.fn(), onSignIn: vi.fn() },
    });

    // 1. Default OFF
    const toggle = (await screen.findByTestId(
      "settings-background-autofix-toggle",
    )) as HTMLInputElement;
    expect(toggle).not.toBeChecked();
    expect(settings.backgroundAutoFixEnabled).toBe(false);
    expect(screen.queryByTestId("settings-background-autofix-dialog")).not.toBeInTheDocument();

    // 2. Clicking toggle ON opens explicit local consent dialog without enabling yet
    await fireEvent.click(toggle);
    const dialog = await screen.findByTestId("settings-background-autofix-dialog");
    expect(dialog).toBeInTheDocument();
    expect(dialog).toHaveTextContent(/Tier-1/i);
    expect(dialog).toHaveTextContent(/Undo/i);
    expect(dialog).toHaveTextContent(/strictly a local per-user choice/i);
    expect(toggle).not.toBeChecked();
    expect(settings.backgroundAutoFixEnabled).toBe(false);
    expect(getInvokeCalls("update_settings").length).toBe(0);

    // 3. Cancel closes dialog and keeps background auto-fix OFF
    await fireEvent.click(screen.getByTestId("settings-background-autofix-cancel"));
    expect(screen.queryByTestId("settings-background-autofix-dialog")).not.toBeInTheDocument();
    expect(toggle).not.toBeChecked();
    expect(settings.backgroundAutoFixEnabled).toBe(false);
    expect(settings.backgroundAutoFixConsentAt).toBeNull();
    expect(settings.backgroundAutoFixPolicyVersion).toBeNull();
    expect(getInvokeCalls("update_settings").length).toBe(0);

    // 4. Re-open dialog and click Confirm -> enables with policy version + ISO timestamp
    await fireEvent.click(toggle);
    const confirmBtn = await screen.findByTestId("settings-background-autofix-confirm");
    await fireEvent.click(confirmBtn);

    await waitFor(() => expect(settings.backgroundAutoFixEnabled).toBe(true));
    expect(toggle).toBeChecked();
    expect(screen.queryByTestId("settings-background-autofix-dialog")).not.toBeInTheDocument();
    expect(settings.backgroundAutoFixPolicyVersion).toBe(BACKGROUND_AUTO_FIX_POLICY_VERSION);
    expect(settings.backgroundAutoFixConsentAt).toMatch(/^\d{4}-\d{2}-\d{2}T/);

    const callsAfterConfirm = getInvokeCalls("update_settings");
    expect(callsAfterConfirm.length).toBe(1);
    expect(callsAfterConfirm[0].args).toEqual({
      settings: {
        background_auto_fix_enabled: true,
        background_auto_fix_consent_at: settings.backgroundAutoFixConsentAt,
        background_auto_fix_policy_version: BACKGROUND_AUTO_FIX_POLICY_VERSION,
      },
    });

    // 5. Turning OFF disables immediately without opening a dialog
    await fireEvent.click(toggle);
    await waitFor(() => expect(settings.backgroundAutoFixEnabled).toBe(false));
    expect(toggle).not.toBeChecked();
    expect(settings.backgroundAutoFixConsentAt).toBeNull();
    expect(settings.backgroundAutoFixPolicyVersion).toBeNull();
    expect(screen.queryByTestId("settings-background-autofix-dialog")).not.toBeInTheDocument();

    const callsAfterDisable = getInvokeCalls("update_settings");
    expect(callsAfterDisable.length).toBe(2);
    expect(callsAfterDisable[1].args).toEqual({
      settings: {
        background_auto_fix_enabled: false,
        background_auto_fix_consent_at: null,
        background_auto_fix_policy_version: null,
      },
    });
  });

  it("clamps unconsented background_auto_fix_enabled on load and restores UI state if disable persistence fails", async () => {
    setInvokeHandlers({
      get_settings: () => ({
        auto_start: true,
        notifications: true,
        telemetry: false,
        background_auto_fix_enabled: true,
        background_auto_fix_consent_at: null,
        background_auto_fix_policy_version: null,
        model_id: "none",
        model_size: "",
      }),
    });

    await settings.load();
    expect(settings.backgroundAutoFixEnabled).toBe(false);
    expect(settings.backgroundAutoFixConsentAt).toBeNull();
    expect(settings.backgroundAutoFixPolicyVersion).toBeNull();

    // Seed an opted-in state, then fail update_settings on disable -> UI restores prior state.
    settings.backgroundAutoFixEnabled = true;
    settings.backgroundAutoFixConsentAt = "2026-12-07T01:40:00Z";
    settings.backgroundAutoFixPolicyVersion = BACKGROUND_AUTO_FIX_POLICY_VERSION;
    setInvokeHandler("update_settings", () => Promise.reject(new Error("disk read-only")));

    await settings.disableBackgroundAutoFix();
    expect(settings.backgroundAutoFixEnabled).toBe(true);
    expect(settings.backgroundAutoFixConsentAt).toBe("2026-12-07T01:40:00Z");
    expect(settings.backgroundAutoFixPolicyVersion).toBe(BACKGROUND_AUTO_FIX_POLICY_VERSION);
    expect(settings.saveError).toMatch(/couldn't save/i);
  });

  it("handles signed-in Manage Billing, Retry Plan Status, Sign Out clearing billing, save error, and Back resetting dirty toggles", async () => {
    setInvokeHandlers({
      get_current_user: () => ({
        email: "pro@example.com",
        display_name: "Pro User",
        photo_url: null,
      }),
      get_billing_info: () => ({
        tier: "pro",
        status: "active",
        current_period_end: "2027-01-01T00:00:00Z",
        cancel_at_period_end: false,
      }),
      update_settings: () => Promise.reject(new Error("disk read-only")),
    });

    const onBack = vi.fn();
    render(Settings, {
      props: { onBack, onLicenses: vi.fn(), onSignIn: vi.fn() },
    });

    // Manage Billing CTA
    const manageBtn = await screen.findByTestId("settings-manage-billing");
    await fireEvent.click(manageBtn);
    expect(getInvokeCalls("open_billing_portal").length).toBe(1);

    // Save failure renders error near Save Settings button
    await fireEvent.click(screen.getByTestId("settings-telemetry"));
    await fireEvent.click(screen.getByTestId("settings-save"));
    expect(await screen.findByTestId("settings-save-error")).toBeInTheDocument();

    // Clicking Back reloads persisted settings so unsaved telemetry toggle resets
    await fireEvent.click(screen.getByTestId("settings-back-2"));
    await waitFor(() => expect(settings.telemetry).toBe(false));
    expect(onBack).toHaveBeenCalledTimes(1);

    // Retry Plan Status when billing errors
    setInvokeHandler("get_billing_info", () => Promise.reject(new Error("offline")));
    await billing.load();
    const retryBillingBtn = await screen.findByTestId("settings-retry-billing");
    await fireEvent.click(retryBillingBtn);

    // Sign Out clears billing & account
    await fireEvent.click(screen.getByTestId("settings-sign-out"));
    await waitFor(() => expect(account.email).toBe(""));
    expect(billing.info).toBeNull();
    expect(billing.error).toBe(false);
  });

  it("renders standalone ActivityFeed empty state cleanly", async () => {
    setInvokeHandler("get_fix_history", () => []);
    render(ActivityFeed);
    expect(await screen.findByTestId("activity-feed-empty")).toBeInTheDocument();
  });

  it("filters Licenses view via search input and All / Rust / JS buttons", async () => {
    const onBack = vi.fn();
    render(Licenses, { props: { onBack } });

    await fireEvent.click(screen.getByTestId("licenses-rust"));
    await fireEvent.click(screen.getByTestId("licenses-js"));
    await fireEvent.click(screen.getByTestId("licenses-all"));
    await fireEvent.input(screen.getByTestId("licenses-search"), {
      target: { value: "svelte" },
    });
    expect(screen.getByText(/packages? shown/i)).toBeInTheDocument();

    await fireEvent.click(screen.getByTestId("licenses-back"));
    expect(onBack).toHaveBeenCalledTimes(1);
  });
});

// ---------------------------------------------------------------------------
// 12. ErrorBoundary.svelte
// ---------------------------------------------------------------------------
describe("ErrorBoundary component", () => {
  it("catches window errors and wires the Restart button", async () => {
    const consoleErrorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    render(ErrorBoundary);

    window.dispatchEvent(
      new ErrorEvent("error", {
        message: "Synthetic fatal UI failure",
        error: new Error("Synthetic fatal UI failure"),
      }),
    );

    const restartBtn = await screen.findByTestId("error-boundary-restart");
    expect(screen.getByText("Synthetic fatal UI failure")).toBeInTheDocument();

    // Clicking Restart resets hasError (jsdom's window.location.reload is a no-op/not-implemented)
    await fireEvent.click(restartBtn);
    expect(screen.queryByTestId("error-boundary-restart")).not.toBeInTheDocument();

    consoleErrorSpy.mockRestore();
  });
});
