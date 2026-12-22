<script lang="ts">
  import { bootstrap } from "$lib/stores/bootstrap.svelte";
  import { auth } from "$lib/stores/auth.svelte";
  import { consent } from "$lib/stores/consent.svelte";
  import { diagnosis } from "$lib/stores/diagnosis.svelte";
  import { permissions } from "$lib/stores/permissions.svelte";
  import { onMount } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { listen } from "@tauri-apps/api/event";
  import * as Sentry from "@sentry/svelte";
  import ErrorBoundary from "./components/ErrorBoundary.svelte";
  import Bootstrap from "./pages/Bootstrap.svelte";
  import CategoryPicker from "./pages/CategoryPicker.svelte";
  import Dashboard from "./pages/Dashboard.svelte";
  import Diagnosis from "./pages/Diagnosis.svelte";
  import Onboarding from "./pages/Onboarding.svelte";
  import Settings from "./pages/Settings.svelte";
  import Licenses from "./pages/Licenses.svelte";
  import SignIn from "./pages/SignIn.svelte";
  import Minecraft from "./pages/Minecraft.svelte";
  import DiscoverFix from "./pages/DiscoverFix.svelte";
  import PrivacyCleaner from "./pages/PrivacyCleaner.svelte";
  import AgeGate from "./pages/AgeGate.svelte";
  import ParentDashboard from "./pages/ParentDashboard.svelte";
  import { kidmode } from "$lib/stores/kidmode.svelte";

  const MIN_STARTUP_MS = 1500;
  const RESTORABLE_PAGES = new Set(["dashboard", "settings", "minecraft", "discover-fix"]);
  let minTimePassed = $state(false);
  let transitioning = $state(false);
  let fadeOut = $state(false);
  let lastPageRestored = $state<string | null>(null);
  // Set ~900 ms after each page change: forces the page fully visible even if
  // its fade-in animation never ran (see .settled in the styles).
  let settled = $state(false);

  // Saved as {page, v}. Restoring is limited to the SAME app version. 0.1.2
  // restored whatever page was open last, across upgrades, and a page that
  // fails to render on the new build then opened as a blank window on every
  // launch. Old plain-string values are ignored, so the first 0.1.3 launch
  // always lands on the dashboard.
  const LAST_PAGE_KEY = "justfixit:lastPage";
  function readLastPage(): string | null {
    try {
      const raw = localStorage.getItem(LAST_PAGE_KEY);
      if (!raw || !raw.startsWith("{")) return null;
      const saved = JSON.parse(raw) as { page?: string; v?: string };
      return saved.v === __APP_VERSION__ && saved.page ? saved.page : null;
    } catch {
      return null;
    }
  }
  function clearLastPage() {
    try { localStorage.removeItem(LAST_PAGE_KEY); } catch { /* silent */ }
  }

  // After the startup transition, the new page must actually have content. If
  // it rendered nothing (blank window), go to the dashboard and report it.
  function verifyPainted(target: string) {
    setTimeout(() => {
      const layer = document.querySelector(".app-root .page-layer") as HTMLElement | null;
      const painted = !!layer && layer.childElementCount > 0 && layer.getBoundingClientRect().height > 0;
      if (!painted) {
        Sentry.captureMessage(`blank page after startup transition: ${target}`, "error");
        clearLastPage();
        const fallback = kidmode.isKidMode ? "minecraft" : "dashboard";
        if (page !== fallback) page = fallback;
      }
    }, 1500);
  }

  let page = $state<"bootstrap" | "onboarding" | "signin" | "dashboard" | "category-picker" | "diagnosis" | "settings" | "licenses" | "minecraft" | "discover-fix" | "privacy-cleaner" | "age-gate" | "parent-dashboard">(
    "bootstrap"
  );

  const TRAY_SCAN_BLOCKED_PAGES = new Set([
    "bootstrap",
    "onboarding",
    "signin",
    "age-gate",
    "parent-dashboard",
  ]);

  onMount(() => {
    const minTimer = setTimeout(() => { minTimePassed = true; }, MIN_STARTUP_MS);
    // COPPA zero-egress startup: hydrate Kid Mode from Rust FIRST and skip
    // `auth.init()` / `consent.init()` / `permissions.load()` when Kid Mode is active.
    void (async () => {
      await kidmode.init();
      if (kidmode.isKidMode) {
        auth.skipForKidMode();
        consent.loading = false;
        permissions.loading = false;
        bootstrap.markReadyForKidMode();
      } else {
        void consent.init();
        void auth.init();
        void permissions.load();
      }
    })();
    const onWindowFocus = () => {
      if (!kidmode.isKidMode) {
        permissions.load();
      }
    };
    window.addEventListener("focus", onWindowFocus);
    lastPageRestored = readLastPage();
    // Tell the shell the frontend is alive. If this never arrives the shell
    // reloads the webview once and then reports a blank window to Sentry
    // (src-tauri/src/webview_guard.rs).
    invoke("frontend_ready").catch(() => { /* not running inside Tauri */ });

    let disposed = false;
    let unlistenTrayScan: (() => void) | null = null;
    listen("tray:scan-now", () => {
      if (
        !kidmode.isKidMode &&
        !kidmode.isParentMode &&
        !TRAY_SCAN_BLOCKED_PAGES.has(page) &&
        diagnosis.state !== "executing" &&
        diagnosis.state !== "diagnosing"
      ) {
        goToDiagnosis();
      }
    })
      .then((unlisten) => {
        if (disposed) {
          unlisten();
        } else {
          unlistenTrayScan = unlisten;
        }
      })
      .catch(() => { /* not running inside Tauri */ });

    return () => {
      disposed = true;
      clearTimeout(minTimer);
      window.removeEventListener("focus", onWindowFocus);
      unlistenTrayScan?.();
    };
  });

  $effect(() => {
    if (page !== "bootstrap") {
      try {
        localStorage.setItem(LAST_PAGE_KEY, JSON.stringify({ page, v: __APP_VERSION__ }));
      } catch { /* silent */ }
    }
  });

  $effect(() => {
    void page;
    settled = false;
    const t = setTimeout(() => { settled = true; }, 900);
    return () => clearTimeout(t);
  });

  $effect(() => {
    if (
      bootstrap.ready &&
      bootstrap.modelChecked &&
      minTimePassed &&
      !bootstrap.showModelOptIn &&
      !bootstrap.modelDownloading &&
      !bootstrap.error &&
      page === "bootstrap" &&
      !transitioning &&
      !consent.loading &&
      !auth.loading &&
      !kidmode.loading
    ) {
      transitioning = true;
      setTimeout(() => { fadeOut = true; }, 200);
      setTimeout(() => {
        // COPPA / Kid Mode isolation:
        // Check `kidmode.isKidMode` FIRST so restarting in Kid Mode routes
        // under-16 children straight to Minecraft Helper (never to SignIn).
        if (kidmode.isKidMode) {
          page = "minecraft";
        } else if (consent.isFirstRun || consent.needsReConsent) {
          page = "onboarding";
        } else if (!auth.isAuthenticated && !auth.skipped) {
          page = "signin";
        } else if (lastPageRestored && RESTORABLE_PAGES.has(lastPageRestored)) {
          page = lastPageRestored as typeof page;
        } else {
          page = "dashboard";
        }
        verifyPainted(page);
      }, 800);
    }
  });

  $effect(() => {
    if (page === "signin" && auth.isAuthenticated) {
      page = "dashboard";
    }
  });

  function goToDiagnosis() {
    diagnosis.startDiagnosis();
    page = "diagnosis";
  }

  function goToCategoryPicker() {
    page = "category-picker";
  }

  function goToCategoryScan(category: string) {
    if (category === "minecraft") {
      page = "minecraft";
      return;
    }
    diagnosis.startCategoryScan(category);
    page = "diagnosis";
  }

  function goToDashboard() {
    if (kidmode.isKidMode) {
      page = "minecraft";
      return;
    }
    page = "dashboard";
  }

  function goToSettings() {
    page = "settings";
  }

  function goToLicenses() {
    page = "licenses";
  }

  function goToSignIn() {
    page = "signin";
  }

  function goToMinecraft() {
    page = "minecraft";
  }

  function goToDiscoverFix() {
    page = "discover-fix";
  }

  function goToPrivacyCleaner() {
    page = "privacy-cleaner";
  }

  function goToAgeGate() {
    page = "age-gate";
  }

  function goToParentDashboard() {
    page = "parent-dashboard";
  }

  function onAgeGateComplete() {
    try {
      localStorage.setItem("justfixit:ageGateSeen", "true");
    } catch { /* silent */ }
    if (kidmode.isKidMode) {
      auth.skipForKidMode();
      page = "minecraft";
    } else if (!auth.isAuthenticated && !auth.skipped && !auth.loading) {
      page = "signin";
    } else {
      page = "dashboard";
    }
  }

  function onOnboardingComplete() {
    if (kidmode.isKidMode) {
      page = "minecraft";
      return;
    }
    if (kidmode.state === "unknown" || kidmode.state === "off") {
      const seen = localStorage.getItem("justfixit:ageGateSeen");
      if (!seen) {
        page = "age-gate";
        return;
      }
    }
    if (!auth.isAuthenticated && !auth.skipped && !auth.loading) {
      page = "signin";
    } else {
      page = "dashboard";
    }
  }

  async function handleParentDashboardBack() {
    if (kidmode.isParentMode) {
      await kidmode.lockParentMode();
    }
    if (kidmode.isKidMode) {
      page = "minecraft";
    } else {
      page = "dashboard";
    }
  }
</script>

<ErrorBoundary>
<div class="app-root" class:settled data-testid="app-root" data-page={page}>
  {#if page === "bootstrap"}
    <div class="page-layer" class:fade-out={fadeOut} data-testid="page-bootstrap">
      <Bootstrap />
    </div>
  {:else if page === "onboarding"}
    <div class="page-layer fade-in" data-testid="page-onboarding">
      <Onboarding onComplete={onOnboardingComplete} />
    </div>
  {:else if page === "signin"}
    <div class="page-layer fade-in" data-testid="page-signin">
      <SignIn onSkip={goToDashboard} onBack={goToDashboard} />
    </div>
  {:else if page === "category-picker"}
    <div class="page-layer fade-in" data-testid="page-category-picker">
      <CategoryPicker onBack={goToDashboard} onScanCategory={goToCategoryScan} />
    </div>
  {:else if page === "diagnosis"}
    <div class="page-layer fade-in" data-testid="page-diagnosis">
      <Diagnosis onBack={goToDashboard} />
    </div>
  {:else if page === "settings"}
    <div class="page-layer fade-in" data-testid="page-settings">
      <Settings onBack={goToDashboard} onLicenses={goToLicenses} onParentDashboard={goToParentDashboard} onSignIn={goToSignIn} />
    </div>
  {:else if page === "age-gate"}
    <div class="page-layer fade-in" data-testid="page-age-gate">
      <AgeGate onComplete={onAgeGateComplete} />
    </div>
  {:else if page === "parent-dashboard"}
    <div class="page-layer fade-in" data-testid="page-parent-dashboard">
      <ParentDashboard onBack={handleParentDashboardBack} />
    </div>
  {:else if page === "minecraft"}
    <div class="page-layer fade-in" data-testid="page-minecraft">
      <Minecraft
        onBack={kidmode.isKidMode ? undefined : goToDashboard}
        onParentDashboard={kidmode.isKidMode ? goToParentDashboard : undefined}
      />
    </div>
  {:else if page === "discover-fix"}
    <div class="page-layer fade-in" data-testid="page-discover-fix">
      <DiscoverFix onBack={goToDashboard} />
    </div>
  {:else if page === "privacy-cleaner"}
    <div class="page-layer fade-in" data-testid="page-privacy-cleaner">
      <PrivacyCleaner onBack={goToDashboard} />
    </div>
  {:else if page === "licenses"}
    <div class="page-layer fade-in" data-testid="page-licenses">
      <Licenses onBack={goToSettings} />
    </div>
  {:else}
    <div class="page-layer fade-in" data-testid="page-dashboard">
      <Dashboard onDiagnose={goToDiagnosis} onCategoryPicker={goToCategoryPicker} onSettings={goToSettings} onSignIn={goToSignIn} onMinecraft={goToMinecraft} onDiscoverFix={goToDiscoverFix} onPrivacyCleaner={goToPrivacyCleaner} />
    </div>
  {/if}
</div>
</ErrorBoundary>

<style>
  .app-root {
    position: relative;
    min-height: 100vh;
  }
  .page-layer {
    min-height: 100vh;
    transition: opacity 0.5s ease;
  }
  .page-layer.fade-out {
    opacity: 0;
  }
  .page-layer.fade-in {
    animation: fadeIn 0.6s ease;
  }
  /* If WebKit stalls compositing, an opacity animation can stay at its first
     frame (opacity 0) and the window looks blank. Once a page has had time
     to fade in, pin it visible. */
  .app-root.settled .page-layer:not(.fade-out) {
    animation: none;
    opacity: 1;
  }
  @keyframes fadeIn {
    from { opacity: 0; }
    to { opacity: 1; }
  }
</style>
