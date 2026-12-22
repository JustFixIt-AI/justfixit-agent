<script lang="ts">
  import { onMount } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { settings, BACKGROUND_AUTO_FIX_POLICY_VERSION } from "$lib/stores/settings.svelte";
  import { account } from "$lib/stores/account.svelte";
  import { auth } from "$lib/stores/auth.svelte";
  import { billing } from "$lib/stores/billing.svelte";
  import { permissions } from "$lib/stores/permissions.svelte";
  import ActivityFeed from "../components/ActivityFeed.svelte";
  import mascotImg from "../assets/mascot.png";

  import { kidmode } from "$lib/stores/kidmode.svelte";
  import { appVersion } from "$lib/stores/version.svelte";
  import { knowledge } from "$lib/stores/knowledge.svelte";
  import { formatWhen, plural } from "$lib/knowledge";

  let { onBack, onLicenses, onParentDashboard, onSignIn }: { onBack: () => void; onLicenses: () => void; onParentDashboard?: () => void; onSignIn: () => void } = $props();
  let showAbout = $state(false);
  let showHistory = $state(false);
  let showKnowledgeDetails = $state(false);
  let showBackgroundAutoFixDialog = $state(false);
  let avatarFailed = $state(false);
  let checkingUpdates = $state(false);
  let updateStatus = $state<string | null>(null);
  let updateError = $state<string | null>(null);
  let refreshingCatalog = $state(false);
  let catalogStatus = $state<string | null>(null);
  let catalogError = $state<string | null>(null);

  interface EgressFlags {
    local_only_env: boolean;
    community_build: boolean;
    hosted_billing_disabled: boolean;
  }

  let settingsLoaded = $state(false);
  let persistedLocalOnly = $state(false);
  let runtimeLocalOnlyEnv = $state(false);
  let runtimeCommunityBuild = $state(false);
  let runtimeHostedBillingDisabled = $state(false);

  function isCommunityBuildEnv(): boolean {
    const raw = String(import.meta.env.VITE_JUSTFIXIT_COMMUNITY_BUILD ?? "")
      .trim()
      .toLowerCase();
    return raw === "1" || raw === "true" || raw === "yes" || raw === "on";
  }

  // Reflect `JUSTFIXIT_LOCAL_ONLY=1` env override directly in the toggle.
  const effectiveLocalOnly = $derived(settings.localOnly || runtimeLocalOnlyEnv);

  const isCommunityBuild = $derived(
    isCommunityBuildEnv()
      || runtimeCommunityBuild
      || persistedLocalOnly
      || settings.localOnly
      || runtimeLocalOnlyEnv,
  );
  // Keep billing CTAs disabled until `local_only: false` is actually SAVED.
  const hostedBillingEnabled = $derived(
    settingsLoaded
      && !persistedLocalOnly
      && !settings.localOnly
      && !runtimeLocalOnlyEnv
      && !isCommunityBuild
      && !runtimeHostedBillingDisabled,
  );

  $effect(() => {
    void account.photoUrl;
    avatarFailed = false;
  });

  onMount(() => {
    let disposed = false;
    account.load();
    permissions.load();
    knowledge.load();

    const loadEgressFlags = async (): Promise<EgressFlags> => {
      try {
        const resp = await invoke<EgressFlags>("get_egress_flags");
        return {
          local_only_env: Boolean(resp?.local_only_env),
          community_build: Boolean(resp?.community_build),
          hosted_billing_disabled: Boolean(resp?.hosted_billing_disabled),
        };
      } catch {
        return {
          local_only_env: false,
          community_build: false,
          hosted_billing_disabled: false,
        };
      }
    };

    // Load persisted settings and runtime egress flags before deciding whether
    // to query hosted billing, and block window-focus refreshes until both
    // resolve so local-only/community builds issue ZERO billing requests.
    void Promise.all([settings.load(), loadEgressFlags()]).then(([, flags]) => {
      if (disposed) return;
      persistedLocalOnly = settings.localOnly;
      runtimeLocalOnlyEnv = flags.local_only_env;
      runtimeCommunityBuild = flags.community_build;
      runtimeHostedBillingDisabled = flags.hosted_billing_disabled;
      settingsLoaded = true;

      if (hostedBillingEnabled) {
        void billing.load();
      } else {
        billing.clear();
      }
    });

    // System Settings and browser-based Stripe Checkout/Billing Portal run in
    // external apps — refresh permissions and billing state on focus so plan
    // changes take effect immediately without restarting.
    const refreshOnFocus = () => {
      permissions.load();
      if (!settingsLoaded) return;
      if (hostedBillingEnabled) {
        void billing.load();
      }
    };
    window.addEventListener("focus", refreshOnFocus);
    return () => {
      disposed = true;
      window.removeEventListener("focus", refreshOnFocus);
    };
  });

  async function handleSave() {
    const prevLocalOnly = persistedLocalOnly;
    const requestedLocalOnly = settings.localOnly;
    await settings.save();
    if (
      requestedLocalOnly &&
      (!settings.saveError || settings.saveError.includes("externally started justfixit-agent"))
    ) {
      // `local_only: true` was already persisted to disk even if an unowned
      // external agent could not be restarted — immediately clear in-memory UI
      // auth/account/billing state so Settings/Dashboard never show a stale
      // signed-in session.
      persistedLocalOnly = true;
      auth.clearForLocalOnly();
    }
    if (!settings.saveError) {
      persistedLocalOnly = settings.localOnly;
      if (!settings.localOnly && prevLocalOnly && !runtimeLocalOnlyEnv) {
        void auth.init();
      }
      onBack();
    }
  }

  function handleWindowKeydown(event: KeyboardEvent) {
    if (event.key === "Escape" && showBackgroundAutoFixDialog) {
      event.preventDefault();
      handleBackgroundAutoFixCancel();
    }
  }

  function handleLocalOnlyChange(event: Event) {
    if (runtimeLocalOnlyEnv) return;
    settings.localOnly = (event.currentTarget as HTMLInputElement).checked;
  }

  function handleBack() {
    showBackgroundAutoFixDialog = false;
    void settings.load();
    onBack();
  }

  function handleBackgroundAutoFixToggle(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    if (input.checked) {
      // Never enable background auto-fix without explicit local
      // consent confirmation in the modal dialog.
      input.checked = false;
      showBackgroundAutoFixDialog = true;
    } else {
      showBackgroundAutoFixDialog = false;
      void settings.disableBackgroundAutoFix();
    }
  }

  function handleBackgroundAutoFixCancel() {
    showBackgroundAutoFixDialog = false;
  }

  async function handleBackgroundAutoFixConfirm() {
    await settings.confirmBackgroundAutoFix();
    showBackgroundAutoFixDialog = false;
  }

  async function handleCheckUpdates() {
    checkingUpdates = true;
    updateStatus = null;
    updateError = null;
    try {
      const resp = await invoke<string>("check_for_updates");
      updateStatus = typeof resp === "string" && resp.trim()
        ? resp
        : "You're up to date.";
    } catch (e) {
      updateError = e instanceof Error ? e.message : String(e);
    } finally {
      checkingUpdates = false;
    }
  }

  async function handleRefreshCatalog() {
    refreshingCatalog = true;
    catalogStatus = null;
    catalogError = null;
    try {
      const resp = await invoke<string>("refresh_catalog");
      catalogStatus = typeof resp === "string" && resp.trim()
        ? resp
        : "Fix catalog updated.";
      void knowledge.load();
    } catch (e) {
      catalogError = e instanceof Error ? e.message : String(e);
    } finally {
      refreshingCatalog = false;
    }
  }

  function handleAccountSignIn() {
    onSignIn();
  }

  async function handleSignOut() {
    await auth.signOut();
    onBack();
  }

  const APP_VERSION = $derived(appVersion.value);
  const BUILD_YEAR = "2026";
</script>

<svelte:window onkeydown={handleWindowKeydown} />

<div class="screen">
  {#if showAbout}
    <!-- About Panel -->
    <div class="about-screen">
      <button data-testid="settings-back" onclick={() => showAbout = false} class="back-btn">Back</button>

      <div class="about-content">
        <img src={mascotImg} alt="JustFixIt mascot" class="about-mascot" />
        <div class="about-brand">
          <span class="brand-just">Just</span><span class="brand-fix">FixIt</span><span class="brand-ai">.AI</span>
        </div>
        <span class="version-badge">v{APP_VERSION}</span>

        <p class="about-tagline">AI-powered computer repair.<br/>No tech knowledge required.</p>

        <div class="legal-section">
          <div class="legal-item">
            <span class="legal-label">Copyright</span>
            <span class="legal-value">&copy; {BUILD_YEAR} JustFixIt.AI LLC. All rights reserved.</span>
          </div>
          <div class="legal-item">
            <span class="legal-label">License</span>
            <span class="legal-value">Apache-2.0 — see Open Source Licenses &amp; Terms of Service</span>
          </div>
        </div>

        <div class="legal-links">
          <a data-testid="settings-terms-of-service" href="https://justfixit.ai/terms" target="_blank" class="legal-link">Terms of Service</a>
          <span class="link-sep">&middot;</span>
          <a data-testid="settings-privacy-policy" href="https://justfixit.ai/privacy" target="_blank" class="legal-link">Privacy Policy</a>
        </div>

        <button data-testid="settings-open-source-licenses" onclick={onLicenses} class="licenses-btn">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path>
            <polyline points="14 2 14 8 20 8"></polyline>
            <line x1="16" y1="13" x2="8" y2="13"></line>
            <line x1="16" y1="17" x2="8" y2="17"></line>
          </svg>
          Open Source Licenses
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <polyline points="9 18 15 12 9 6"></polyline>
          </svg>
        </button>

        <div class="legal-links">
          <a data-testid="settings-website" href="https://justfixit.ai" target="_blank" class="legal-link">Website</a>
          <span class="link-sep">&middot;</span>
          <a data-testid="settings-support" href="https://justfixit.ai/contact" target="_blank" class="legal-link">Support</a>
          <span class="link-sep">&middot;</span>
          <a data-testid="settings-developers" href="https://justfixit.ai/for-geeks" target="_blank" class="legal-link">Developers</a>
        </div>

        <p class="disclaimer">
          This software creates system snapshots before making changes and can
          roll back any fix. No data leaves your computer without your explicit
          consent. Diagnostic telemetry is anonymized and opt-in only.
        </p>

        <p class="credits">
          Built with Rust, Tauri, Svelte, and local AI.<br/>
          Made in the USA.
        </p>
      </div>
    </div>

  {:else if showHistory}
    <!-- Fix History Sub-view -->
    <div class="header">
      <h1 class="page-title">Fix History</h1>
      <button data-testid="settings-history-back" onclick={() => (showHistory = false)} class="back-btn">Back</button>
    </div>
    <div class="settings-body">
      <ActivityFeed />
    </div>

  {:else}
    <!-- Settings Panel -->
    <div class="header">
      <h1 class="page-title">Settings</h1>
      <button data-testid="settings-back-2" onclick={handleBack} class="back-btn">Back</button>
    </div>

    <div class="settings-body">
      {#if !permissions.loading && permissions.outstandingCount > 0}
        <div class="permission-reminder">
          <p class="permission-reminder-heading">
            {#if permissions.platform === "macos"}
              JustFixIt needs {permissions.outstandingCount === 1 ? "one more permission" : "a couple of permissions"} to fully protect your Mac:
            {:else}
              JustFixIt needs administrator elevation support to apply system repairs:
            {/if}
          </p>
          {#if permissions.platform === "macos" && !permissions.fullDiskAccess}
            <div class="permission-item">
              <div class="permission-item-text">
                <p class="permission-item-title">Full Disk Access</p>
                <p class="permission-item-desc">Needed to back up your files safely before applying a fix.</p>
              </div>
              <button data-testid="settings-open-settings" onclick={() => permissions.openPane("full_disk_access")} class="reminder-action">
                Open Settings
              </button>
            </div>
          {/if}
          {#if permissions.platform === "macos" && !permissions.accessibility}
            <div class="permission-item">
              <div class="permission-item-text">
                <p class="permission-item-title">Accessibility</p>
                <p class="permission-item-desc">Needed so JustFixIt can apply fixes to other apps and settings.</p>
              </div>
              <button data-testid="settings-open-settings-2" onclick={() => permissions.openPane("accessibility")} class="reminder-action">
                Open Settings
              </button>
            </div>
          {/if}
          {#if permissions.platform === "linux" && !permissions.canElevate}
            <div class="permission-item">
              <div class="permission-item-text">
                <p class="permission-item-title">PolicyKit (pkexec)</p>
                <p class="permission-item-desc">Install polkit / pkexec so JustFixIt can elevate when restarting system services or flushing DNS.</p>
              </div>
            </div>
          {/if}
        </div>
      {/if}
      {#if settings.loading}
        <p class="loading-text">Loading...</p>
      {:else}
        <div class="settings-list">
          <div class="account-block">
            {#if account.loading}
              <p class="loading-text">Loading...</p>
            {:else}
              {#if account.error}
                <div class="account-message">
                  <p class="error-msg">We couldn't load your account. Try signing in again.</p>
                  <button data-testid="settings-sign-in" onclick={handleAccountSignIn} class="account-action-link">Sign In</button>
                </div>
              {:else if !account.email}
                <div class="account-message">
                  <p class="setting-title">You're not signed in</p>
                  <p class="setting-desc">Sign in to see your account details and sync your fix history across devices.</p>
                  <button data-testid="settings-sign-in-2" onclick={handleAccountSignIn} class="account-action-link">Sign In</button>
                </div>
              {:else}
                <div class="account-header">
                  {#if account.photoUrl && !avatarFailed}
                    <img
                      src={account.photoUrl}
                      alt=""
                      class="user-avatar"
                      referrerpolicy="no-referrer"
                      onerror={() => avatarFailed = true}
                    />
                  {:else}
                    <div class="user-avatar-placeholder">
                      {account.displayName?.[0] || account.email?.[0] || "?"}
                    </div>
                  {/if}
                  <div class="account-info">
                    <p class="account-name">{account.displayName}</p>
                    <p class="account-email">{account.email}</p>
                  </div>
                </div>
              {/if}

              <div class="account-meta">
                <div class="legal-item">
                  <span class="legal-label">Version</span>
                  <span class="legal-value">v{APP_VERSION}</span>
                </div>
                <div class="legal-item">
                  <span class="legal-label">Device</span>
                  <span class="legal-value">{account.deviceName || "This device"}</span>
                </div>
                <div class="legal-item">
                  <span class="legal-label">Permissions</span>
                  {#if permissions.loading}
                    <span class="version-badge permission-badge-checking">Checking…</span>
                  {:else if permissions.outstandingCount === 0}
                    <span class="version-badge permission-badge-success">
                      <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round">
                        <polyline points="20 6 9 17 4 12"></polyline>
                      </svg>
                      Protected
                    </span>
                  {:else if permissions.outstandingCount === 1}
                    <span class="version-badge permission-badge-warning">1 permission needed</span>
                  {:else}
                    <span class="version-badge permission-badge-warning">{permissions.outstandingCount} permissions needed</span>
                  {/if}
                </div>
                {#if hostedBillingEnabled}
                  <div class="legal-item" data-testid="settings-billing-section">
                    <span class="legal-label">Plan</span>
                    {#if billing.loading}
                      <span class="version-badge permission-badge-checking">Checking…</span>
                    {:else if billing.error}
                      <span class="version-badge permission-badge-warning">Unavailable</span>
                    {:else}
                      <span class="version-badge">
                        {billing.planLabel}{#if billing.info?.status && billing.info.status !== "active"} ({billing.info.status.replace(/_/g, " ")}){/if}
                      </span>
                      {#if billing.info?.currentPeriodEnd}
                        <span class="legal-value">
                          {billing.info.cancelAtPeriodEnd ? "Cancels" : "Renews"} on {new Date(billing.info.currentPeriodEnd).toLocaleDateString()}
                        </span>
                      {/if}
                    {/if}
                  </div>
                {/if}
              </div>

              {#if hostedBillingEnabled && !billing.loading}
                {#if billing.error}
                  <button data-testid="settings-retry-billing" onclick={() => billing.load()} class="account-action-link">
                    Retry Plan Status
                  </button>
                {:else if billing.canManageBilling}
                  <button data-testid="settings-manage-billing" onclick={() => billing.openManageBilling()} class="account-action-link">
                    Manage Billing
                  </button>
                {:else}
                  <button data-testid="settings-upgrade-to-pro" onclick={() => billing.openUpgradePage()} class="account-action-link">
                    Upgrade to Pro
                  </button>
                {/if}
                {#if billing.actionError}
                  <p class="error-msg" data-testid="settings-billing-error">{billing.actionError}</p>
                {/if}
              {/if}

              {#if account.email}
                <button data-testid="settings-sign-out" onclick={handleSignOut} class="about-row account-signout-row">
                  <p class="setting-title">Sign Out</p>
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <polyline points="9 18 15 12 9 6"></polyline>
                  </svg>
                </button>
              {/if}
            {/if}
          </div>

          <label class="setting-row">
            <div>
              <p class="setting-title">Start on boot</p>
              <p class="setting-desc">Run JustFixIt when your computer starts</p>
            </div>
            <input data-testid="settings-autostart" data-checked={String(settings.autoStart)} type="checkbox" bind:checked={settings.autoStart} class="toggle" />
          </label>

          <label class="setting-row">
            <div>
              <p class="setting-title">Notifications</p>
              <p class="setting-desc">Alert when problems are detected</p>
            </div>
            <input data-testid="settings-notifications" type="checkbox" bind:checked={settings.notifications} class="toggle" />
          </label>

          <label class="setting-row">
            <div>
              <p class="setting-title">Anonymous Diagnostics</p>
              <p class="setting-desc">Share anonymous crash and error reports (opt-in only)</p>
            </div>
            <input data-testid="settings-telemetry" data-checked={String(settings.telemetry)} type="checkbox" bind:checked={settings.telemetry} class="toggle" />
          </label>

          <label class="setting-row">
            <div>
              <p class="setting-title">Local-Only Mode (Zero Egress)</p>
              <p class="setting-desc">
                Disable automatic update checks, remote manifest fetches, and hosted billing requests
                {#if runtimeLocalOnlyEnv}
                  <span data-testid="settings-local-only-env-note"> · Locked on by JUSTFIXIT_LOCAL_ONLY environment variable</span>
                {/if}
              </p>
            </div>
            <input
              data-testid="settings-local-only"
              data-checked={String(effectiveLocalOnly)}
              type="checkbox"
              checked={effectiveLocalOnly}
              disabled={runtimeLocalOnlyEnv}
              onchange={handleLocalOnlyChange}
              class="toggle"
            />
          </label>

          <label class="setting-row">
            <div>
              <p class="setting-title">Background Auto-Fix (Tier 1 Safe Fixes)</p>
              <p class="setting-desc">
                {#if settings.backgroundAutoFixEnabled && settings.backgroundAutoFixPolicyVersion}
                  Enabled locally &middot; Policy {settings.backgroundAutoFixPolicyVersion} &middot; Remote servers can never turn this on
                {:else}
                  Off by default &middot; Local opt-in only for verified Tier-1 safe fixes
                {/if}
              </p>
            </div>
            <input
              data-testid="settings-background-autofix-toggle"
              data-checked={String(settings.backgroundAutoFixEnabled)}
              type="checkbox"
              checked={settings.backgroundAutoFixEnabled}
              onchange={handleBackgroundAutoFixToggle}
              class="toggle"
            />
          </label>

          {#if showBackgroundAutoFixDialog}
            <div
              class="autofix-modal-backdrop"
              role="dialog"
              aria-modal="true"
              aria-labelledby="autofix-dialog-title"
              data-testid="settings-background-autofix-dialog"
            >
              <div class="autofix-modal-card">
                <h2 id="autofix-dialog-title" class="autofix-modal-title">
                  Enable Background Auto-Fix (Tier 1 Safe Fixes)?
                </h2>
                <p class="autofix-modal-lead">
                  Background Auto-Fix is off by default and strictly a local per-user choice on this computer.
                </p>
                <ul class="autofix-modal-list">
                  <li>
                    <strong>What Tier-1 fixes may change:</strong> Only cryptographically signed, low-risk Tier-1 maintenance actions (such as flushing DNS caches, clearing temporary caches, or restarting stalled non-critical services). Higher-risk fixes still require your approval.
                  </li>
                  <li>
                    <strong>How Undo works:</strong> Every real fix creates a rollback point before making changes and is logged in Fix History with one-click Undo.
                  </li>
                  <li>
                    <strong>Strictly local opt-in:</strong> Remote configs, catalogs, or updates can never turn this setting on—they can only pause it via an emergency kill switch.
                  </li>
                </ul>
                <p class="autofix-modal-policy">
                  Policy version: {BACKGROUND_AUTO_FIX_POLICY_VERSION}
                </p>
                <div class="autofix-modal-actions">
                  <button
                    type="button"
                    data-testid="settings-background-autofix-cancel"
                    onclick={handleBackgroundAutoFixCancel}
                    class="autofix-cancel-btn"
                  >
                    Keep Off
                  </button>
                  <button
                    type="button"
                    data-testid="settings-background-autofix-confirm"
                    onclick={handleBackgroundAutoFixConfirm}
                    disabled={settings.saving}
                    class="autofix-confirm-btn"
                  >
                    Enable Tier-1 Auto-Fix
                  </button>
                </div>
              </div>
            </div>
          {/if}

          <div class="setting-row">
            <div>
              <p class="setting-title">AI Model</p>
              <p class="setting-desc">
                {#if settings.modelId === "none"}
                  No local model — using cloud AI
                {:else}
                  {settings.modelId} ({settings.modelSize})
                {/if}
              </p>
            </div>
          </div>

          {#if knowledge.status}
            {@const k = knowledge.status}
            {@const updated = formatWhen(k.catalog.indexed_at)}
            <div class="knowledge" data-testid="settings-knowledge">
              <p class="setting-title">What JustFixIt knows</p>
              <ul class="knowledge-facts">
                <li>{plural(k.catalog.cached_packages, "tested fix", "tested fixes")} ready on this computer</li>
                <li>{plural(k.catalog.index_rows, "known problem", "known problems")} it can recognize</li>
                <li>{plural(k.diagnostics.length, "health check", "health checks")} it runs</li>
              </ul>
              <button data-testid="settings-knowledge-details" class="knowledge-toggle" aria-expanded={showKnowledgeDetails} onclick={() => showKnowledgeDetails = !showKnowledgeDetails}>
                {showKnowledgeDetails ? "Hide details" : "Show details"}
              </button>
              {#if showKnowledgeDetails}
                <div class="knowledge-details" data-testid="settings-knowledge-list">
                  <p class="knowledge-meta">
                    Fix library version {k.catalog.version ?? "unknown"}{#if updated} &middot; updated {updated}{/if}{#if k.agent_version} &middot; repair engine v{k.agent_version}{/if}
                  </p>
                  {#each k.diagnostics as d (d.id)}
                    <div class="knowledge-item">
                      <span class="knowledge-item-title">{d.title || d.id}</span>
                      <span class="knowledge-item-tags">
                        {d.source === "builtin" ? "Built in" : `Added later · ${d.signed ? "Signed" : "Not signed"}`}
                      </span>
                    </div>
                  {/each}
                  {#if !k.disk_diagnostics_enabled}
                    <p class="knowledge-meta">Only built-in health checks are in use.</p>
                  {/if}
                </div>
              {/if}
            </div>
          {/if}

          <button data-testid="settings-fix-history" onclick={() => (showHistory = true)} class="setting-row about-row">
            <div>
              <p class="setting-title">Fix History</p>
              <p class="setting-desc">View recent repairs and their outcomes</p>
            </div>
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <polyline points="9 18 15 12 9 6"></polyline>
            </svg>
          </button>

          <div class="maintenance-block">
            <div class="maintenance-actions">
              <button data-testid="settings-check-updates" onclick={handleCheckUpdates} disabled={checkingUpdates} class="maintenance-btn">
                {checkingUpdates ? "Checking..." : "Check for Updates"}
              </button>
              <button data-testid="settings-update-catalog" onclick={handleRefreshCatalog} disabled={refreshingCatalog} class="maintenance-btn">
                {refreshingCatalog ? "Updating..." : "Update Fix Catalog"}
              </button>
            </div>
            {#if updateStatus}
              <p class="status-msg" data-testid="settings-updates-status">{updateStatus}</p>
            {/if}
            {#if updateError}
              <p class="error-msg" data-testid="settings-updates-error">{updateError}</p>
            {/if}
            {#if catalogStatus}
              <p class="status-msg" data-testid="settings-catalog-status">{catalogStatus}</p>
            {/if}
            {#if catalogError}
              <p class="error-msg" data-testid="settings-catalog-error">{catalogError}</p>
            {/if}
          </div>

          <button data-testid="settings-about" onclick={() => showAbout = true} class="setting-row about-row">
            <div>
              <p class="setting-title">About JustFixIt</p>
              <p class="setting-desc">v{APP_VERSION} &middot; Legal &middot; Licenses</p>
            </div>
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <polyline points="9 18 15 12 9 6"></polyline>
            </svg>
          </button>

          {#if kidmode.isKidMode && onParentDashboard}
            <button data-testid="settings-parent-dashboard" onclick={onParentDashboard} class="setting-row about-row">
              <div>
                <p class="setting-title">Parent Dashboard</p>
                <p class="setting-desc">Kid mode active &middot; View activity &middot; Privacy controls</p>
              </div>
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <polyline points="9 18 15 12 9 6"></polyline>
              </svg>
            </button>
          {/if}

          {#if settings.saveError}
            <p class="error-msg" data-testid="settings-save-error">{settings.saveError}</p>
          {/if}

          <button data-testid="settings-save"
            onclick={handleSave}
            disabled={settings.saving}
            class="save-btn"
          >
            {settings.saving ? "Saving..." : "Save Settings"}
          </button>
        </div>
      {/if}
    </div>
  {/if}
</div>

<style>
  .screen {
    min-height: 100vh;
    background: linear-gradient(160deg, #0a0e27 0%, #0d1b3e 40%, #0a1628 100%);
  }

  .header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 20px 20px 12px;
  }
  .page-title {
    font-size: 20px;
    font-weight: 800;
    color: white;
  }
  .back-btn {
    font-size: 13px;
    padding: 6px 16px;
    border: 1px solid rgba(255,255,255,0.15);
    border-radius: 8px;
    background: rgba(255,255,255,0.06);
    color: rgba(255,255,255,0.6);
    cursor: pointer;
  }
  .back-btn:hover { background: rgba(255,255,255,0.1); }

  .settings-body {
    padding: 0 20px 20px;
  }
  .loading-text {
    color: rgba(255,255,255,0.4);
    font-size: 14px;
  }

  /* Persistent (D-04) — sticky so it stays reachable if the settings list
     ever scrolls, and unmounts entirely (see markup guard) once both
     permissions are granted, with no "all done" flash state.
     Solid (not translucent) background: this got taller once it became a
     per-permission checklist instead of one line, and a translucent sticky
     header lets scrolled-under content show through and visually overlap
     with it — confirmed live (2026-07-27) when the checklist actually had
     an item to show. Matches the .screen gradient's midtone so it still
     reads as part of the page rather than a jarring flat box. */
  .permission-reminder {
    position: sticky;
    top: 0;
    z-index: 5;
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 12px 16px;
    margin-bottom: 12px;
    border-radius: 12px;
    background: #0d1b3e;
    border: 1px solid rgba(255,179,71,0.2);
  }
  .permission-reminder-heading {
    font-size: 13px;
    color: #FFB347;
    font-weight: 600;
    margin: 0;
    line-height: 1.4;
  }
  .permission-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }
  .permission-item-text {
    min-width: 0;
  }
  .permission-item-title {
    font-size: 13px;
    color: #FFB347;
    font-weight: 600;
    margin: 0;
    line-height: 1.4;
  }
  .permission-item-desc {
    font-size: 12px;
    color: rgba(255,179,71,0.8);
    margin: 0;
    line-height: 1.4;
  }
  .reminder-action {
    flex-shrink: 0;
    background: none;
    border: 1px solid rgba(255,179,71,0.4);
    border-radius: 8px;
    padding: 6px 12px;
    color: #FFB347;
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
  }
  .reminder-action:hover {
    background: rgba(255,179,71,0.15);
  }

  .permission-badge-warning {
    background: rgba(255,179,71,0.12);
    color: #FFB347;
  }
  .permission-badge-checking {
    background: rgba(255,255,255,0.08);
    color: rgba(255,255,255,0.4);
  }
  /* Green "protected" state — same at-a-glance language endpoint-security
     products use (CrowdStrike, Malwarebytes, 1Password) for "you're good,
     no action needed," instead of the neutral accent color every other
     badge here uses. */
  .permission-badge-success {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    background: rgba(52,211,153,0.14);
    color: #34D399;
  }

  .settings-list {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .account-block {
    display: flex;
    flex-direction: column;
    gap: 12px;
    padding: 14px 16px;
    border-radius: 12px;
    background: rgba(255,255,255,0.06);
    border: 1px solid rgba(255,255,255,0.06);
  }

  .account-header {
    display: flex;
    align-items: center;
    gap: 12px;
  }

  .account-info {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }
  .account-name {
    font-size: 14px;
    font-weight: 600;
    color: white;
  }
  .account-email {
    font-size: 12px;
    color: rgba(255,255,255,0.4);
  }

  .account-message {
    display: flex;
    flex-direction: column;
    gap: 6px;
    align-items: flex-start;
  }
  .account-action-link {
    background: none;
    border: none;
    padding: 0;
    color: #00C6FF;
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
  }
  .account-action-link:hover {
    text-decoration: underline;
  }

  .account-meta {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .account-signout-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    width: 100%;
    padding-top: 8px;
    border-top: 1px solid rgba(255,255,255,0.06);
  }

  .error-msg {
    font-size: 13px;
    padding: 8px 16px;
    border-radius: 8px;
    background: rgba(254, 178, 178, 0.15);
    color: #FC8181;
    border: 1px solid rgba(254, 178, 178, 0.2);
    text-align: center;
    width: 100%;
    margin: 0;
  }

  .user-avatar {
    width: 48px;
    height: 48px;
    border-radius: 50%;
    border: 2px solid rgba(0, 198, 255, 0.4);
    flex-shrink: 0;
    object-fit: cover;
  }
  .user-avatar-placeholder {
    width: 48px;
    height: 48px;
    border-radius: 50%;
    border: 2px solid rgba(0, 198, 255, 0.4);
    background: rgba(0, 198, 255, 0.15);
    color: white;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 18px;
    font-weight: 600;
    text-transform: uppercase;
    flex-shrink: 0;
  }

  .setting-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 14px 16px;
    border-radius: 12px;
    background: rgba(255,255,255,0.06);
    border: 1px solid rgba(255,255,255,0.06);
  }
  .about-row {
    cursor: pointer;
    border: none;
    text-align: left;
    width: 100%;
    color: rgba(255,255,255,0.4);
    transition: background 0.2s;
  }
  .about-row:hover { background: rgba(255,255,255,0.08); }

  .knowledge {
    padding: 14px 16px;
    border-radius: 12px;
    background: rgba(255,255,255,0.06);
    border: 1px solid rgba(255,255,255,0.06);
  }
  .knowledge-facts {
    list-style: none;
    margin: 6px 0 0;
    padding: 0;
    font-size: 12px;
    line-height: 1.7;
    color: rgba(255,255,255,0.55);
  }
  .knowledge-toggle {
    margin-top: 6px;
    padding: 2px 0;
    background: none;
    border: none;
    font-size: 12px;
    color: #63B3ED;
    cursor: pointer;
  }
  .knowledge-toggle:hover { text-decoration: underline; }
  .knowledge-details {
    margin-top: 8px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .knowledge-meta {
    font-size: 11px;
    color: rgba(255,255,255,0.4);
  }
  .knowledge-item {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 12px;
    font-size: 12px;
  }
  .knowledge-item-title { color: rgba(255,255,255,0.7); }
  .knowledge-item-tags {
    flex-shrink: 0;
    font-size: 11px;
    color: rgba(255,255,255,0.4);
  }

  .setting-title {
    font-size: 14px;
    font-weight: 600;
    color: white;
  }
  .setting-desc {
    font-size: 12px;
    color: rgba(255,255,255,0.4);
    margin-top: 2px;
  }

  .toggle {
    width: 20px;
    height: 20px;
    accent-color: #00C6FF;
  }

  .autofix-modal-backdrop {
    position: fixed;
    inset: 0;
    z-index: 40;
    background: rgba(5, 10, 26, 0.78);
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 16px;
  }
  .autofix-modal-card {
    width: 100%;
    max-width: 360px;
    border-radius: 14px;
    background: #0d1b3e;
    border: 1px solid rgba(0, 198, 255, 0.28);
    padding: 18px;
    box-shadow: 0 18px 40px rgba(0, 0, 0, 0.45);
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .autofix-modal-title {
    margin: 0;
    font-size: 16px;
    font-weight: 700;
    color: white;
  }
  .autofix-modal-lead {
    margin: 0;
    font-size: 12px;
    line-height: 1.5;
    color: rgba(255,255,255,0.75);
  }
  .autofix-modal-list {
    margin: 0;
    padding-left: 18px;
    display: flex;
    flex-direction: column;
    gap: 6px;
    font-size: 12px;
    line-height: 1.45;
    color: rgba(255,255,255,0.72);
  }
  .autofix-modal-policy {
    margin: 0;
    font-size: 11px;
    color: rgba(255,255,255,0.45);
  }
  .autofix-modal-actions {
    display: flex;
    gap: 8px;
    margin-top: 4px;
  }
  .autofix-cancel-btn {
    flex: 1;
    padding: 10px 12px;
    border-radius: 10px;
    border: 1px solid rgba(255,255,255,0.18);
    background: rgba(255,255,255,0.06);
    color: rgba(255,255,255,0.8);
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
  }
  .autofix-confirm-btn {
    flex: 1;
    padding: 10px 12px;
    border-radius: 10px;
    border: none;
    background: linear-gradient(135deg, #00C6FF, #0072FF);
    color: white;
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
  }
  .autofix-confirm-btn:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .save-btn {
    width: 100%;
    padding: 14px;
    border: none;
    border-radius: 12px;
    font-size: 15px;
    font-weight: 600;
    color: white;
    cursor: pointer;
    background: linear-gradient(135deg, #00C6FF, #0072FF);
    box-shadow: 0 4px 16px rgba(0, 114, 255, 0.3);
    margin-top: 8px;
  }
  .save-btn:hover { box-shadow: 0 6px 24px rgba(0, 114, 255, 0.4); }

  .maintenance-block {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 12px 14px;
    border-radius: 12px;
    background: rgba(255,255,255,0.06);
    border: 1px solid rgba(255,255,255,0.06);
  }
  .maintenance-actions {
    display: flex;
    gap: 8px;
  }
  .maintenance-btn {
    flex: 1;
    padding: 10px 12px;
    border-radius: 10px;
    border: 1px solid rgba(0, 198, 255, 0.25);
    background: rgba(0, 198, 255, 0.08);
    color: #00C6FF;
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
    transition: background 0.2s;
  }
  .maintenance-btn:hover:not(:disabled) {
    background: rgba(0, 198, 255, 0.16);
  }
  .maintenance-btn:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }
  .status-msg {
    font-size: 12px;
    padding: 8px 12px;
    border-radius: 8px;
    background: rgba(52, 211, 153, 0.12);
    color: #34D399;
    border: 1px solid rgba(52, 211, 153, 0.22);
    margin: 0;
  }

  /* ── About screen ── */
  .about-screen {
    padding: 20px;
    min-height: 100vh;
  }

  .about-content {
    display: flex;
    flex-direction: column;
    align-items: center;
    padding: 24px 16px;
    gap: 12px;
  }

  .about-mascot {
    width: 120px;
    height: auto;
    filter: drop-shadow(0 0 20px rgba(0, 198, 255, 0.2));
  }

  .about-brand {
    font-size: 24px;
    font-weight: 700;
    letter-spacing: -0.5px;
  }
  .brand-just { font-weight: 300; color: rgba(255,255,255,0.6); }
  .brand-fix { font-weight: 800; color: white; }
  .brand-ai {
    font-weight: 600;
    background: linear-gradient(135deg, #00C6FF, #0072FF);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
  }

  .version-badge {
    font-size: 12px;
    padding: 3px 12px;
    border-radius: 20px;
    background: rgba(0,198,255,0.12);
    color: #00C6FF;
    font-weight: 600;
  }

  .about-tagline {
    font-size: 14px;
    color: rgba(255,255,255,0.5);
    text-align: center;
    line-height: 1.5;
    margin: 4px 0 8px;
  }

  .legal-section {
    width: 100%;
    max-width: 320px;
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 12px 16px;
    border-radius: 10px;
    background: rgba(255,255,255,0.04);
    border: 1px solid rgba(255,255,255,0.06);
  }
  .legal-item {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .legal-label {
    font-size: 10px;
    font-weight: 700;
    color: rgba(255,255,255,0.3);
    text-transform: uppercase;
    letter-spacing: 0.5px;
  }
  .legal-value {
    font-size: 12px;
    color: rgba(255,255,255,0.6);
  }

  .legal-links {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    justify-content: center;
  }
  .legal-link {
    font-size: 12px;
    color: #00C6FF;
    text-decoration: none;
  }
  .legal-link:hover { text-decoration: underline; }
  .link-sep {
    color: rgba(255,255,255,0.2);
    font-size: 12px;
  }

  .licenses-btn {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 10px 16px;
    border-radius: 8px;
    border: 1px solid rgba(0, 198, 255, 0.2);
    background: rgba(0, 198, 255, 0.08);
    color: #00C6FF;
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
    transition: all 0.2s;
    width: 100%;
    max-width: 320px;
    justify-content: center;
  }
  .licenses-btn:hover {
    background: rgba(0, 198, 255, 0.15);
    border-color: rgba(0, 198, 255, 0.35);
  }

  .disclaimer {
    font-size: 11px;
    color: rgba(255,255,255,0.3);
    text-align: center;
    line-height: 1.5;
    max-width: 320px;
    margin-top: 8px;
    padding-top: 12px;
    border-top: 1px solid rgba(255,255,255,0.06);
  }

  .credits {
    font-size: 11px;
    color: rgba(255,255,255,0.2);
    text-align: center;
    line-height: 1.5;
  }
</style>
