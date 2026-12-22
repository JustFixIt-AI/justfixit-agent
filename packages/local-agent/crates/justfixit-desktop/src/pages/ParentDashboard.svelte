<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import {
    kidmode,
    MIN_PIN_LEN,
    MAX_PIN_LEN,
    formatLockoutDuration,
    formatUnlockCountdown,
    type KidActivityEntry,
  } from "$lib/stores/kidmode.svelte";

  let { onBack }: { onBack: () => void } = $props();

  let fixHistory = $state<KidActivityEntry[]>([]);
  let loading = $state(true);

  let pinInput = $state("");
  let gateError = $state("");
  let verifying = $state(false);

  let newPin = $state("");
  let pinStatus = $state("");
  let pinError = $state("");

  let countdownTimer: ReturnType<typeof setInterval> | null = null;
  let lastTickAt = Date.now();
  let disposed = false;

  const isUnlocked = $derived(kidmode.isParentMode);
  const isLockedOut = $derived(kidmode.lockoutRemainingMs > 0);
  const lockoutLabel = $derived(
    kidmode.lockoutRemainingMs > 0 ? formatLockoutDuration(kidmode.lockoutRemainingMs) : "",
  );
  const unlockCountdownLabel = $derived(
    formatUnlockCountdown(kidmode.unlockRemainingMs),
  );

  async function loadFixHistory() {
    if (!kidmode.isParentMode) {
      fixHistory = [];
      return;
    }
    fixHistory = await kidmode.getActivity();
  }

  function startCountdownLoop() {
    if (countdownTimer) clearInterval(countdownTimer);
    lastTickAt = Date.now();
    countdownTimer = setInterval(() => {
      const now = Date.now();
      const elapsed = Math.max(0, now - lastTickAt);
      lastTickAt = now;

      if (kidmode.lockoutRemainingMs > 0) {
        const next = Math.max(0, kidmode.lockoutRemainingMs - elapsed);
        kidmode.lockoutRemainingMs = next;
        if (next === 0) {
          gateError = "";
          void kidmode.refreshStatus();
        }
      }

      if (kidmode.isParentMode && kidmode.unlockRemainingMs > 0) {
        const nextUnlock = Math.max(0, kidmode.unlockRemainingMs - elapsed);
        kidmode.unlockRemainingMs = nextUnlock;
        if (nextUnlock === 0) {
          void kidmode.refreshStatus().then(() => {
            if (!disposed && !kidmode.isParentMode) {
              fixHistory = [];
            }
          });
        }
      }
    }, 1000);
  }

  onMount(async () => {
    await kidmode.refreshStatus();
    if (!disposed && kidmode.isParentMode) {
      await loadFixHistory();
    }
    if (!disposed) {
      loading = false;
      startCountdownLoop();
    }
  });

  // Always re-lock parent mode if ParentDashboard unmounts while unlocked
  // (`handleDisableKidMode` calls `kidmode.deactivate()` first so disabling
  // Kid Mode leaves `state === "off"` untouched).
  onDestroy(() => {
    disposed = true;
    if (countdownTimer) {
      clearInterval(countdownTimer);
      countdownTimer = null;
    }
    if (kidmode.isParentMode) {
      void kidmode.lockParentMode();
    }
  });

  async function handleUnlock() {
    gateError = "";
    if (kidmode.lockoutRemainingMs > 0) {
      gateError = `Too many incorrect attempts. Try again in ${formatLockoutDuration(kidmode.lockoutRemainingMs)}.`;
      return;
    }
    verifying = true;
    try {
      const res = await kidmode.verifyParentPin(pinInput);
      if (!res.ok) {
        gateError =
          kidmode.lockoutRemainingMs > 0
            ? `Too many incorrect attempts. Locked for ${formatLockoutDuration(kidmode.lockoutRemainingMs)}.`
            : (res.error ?? "Incorrect Parent PIN. Please try again.");
        return;
      }
      pinInput = "";
      await loadFixHistory();
    } finally {
      verifying = false;
    }
  }

  async function handleSavePin() {
    pinStatus = "";
    pinError = "";
    const res = await kidmode.setParentPin(newPin);
    if (!res.ok) {
      pinError = res.error ?? `PIN must be ${MIN_PIN_LEN} to ${MAX_PIN_LEN} characters.`;
      return;
    }
    newPin = "";
    pinStatus = "Parent PIN saved securely on this computer.";
  }

  async function handleLockNow() {
    await kidmode.lockParentMode();
    fixHistory = [];
    pinStatus = "";
    pinError = "";
  }

  async function handleBackClick() {
    if (kidmode.isParentMode) {
      await kidmode.lockParentMode();
    }
    onBack();
  }

  async function handleDisableKidMode() {
    if (!kidmode.isParentMode) {
      gateError = "Parent verification is required to turn off Kid Mode.";
      return;
    }
    const res = await kidmode.deactivate();
    if (!res.ok) {
      gateError = res.error ?? "Parent verification is required to turn off Kid Mode.";
      return;
    }
    onBack();
  }

  async function handleDeleteAllData() {
    if (!kidmode.isParentMode) {
      gateError = "Parent verification is required to delete Kid Mode data.";
      return;
    }
    const res = await kidmode.deleteAllData();
    if (!res.ok) {
      pinError = res.error ?? "Could not delete Kid Mode data.";
      return;
    }
    fixHistory = [];
    pinStatus = "";
  }

  function formatDate(ts: string | number): string {
    try {
      return new Date(ts).toLocaleDateString(undefined, {
        month: "short", day: "numeric", year: "numeric", hour: "2-digit", minute: "2-digit",
      });
    } catch {
      return String(ts);
    }
  }
</script>

<div class="pd-screen">
  <div class="pd-header">
    <button data-testid="parent-dashboard-back" onclick={handleBackClick} class="pd-back" aria-label="Back">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <path d="M19 12H5M12 19l-7-7 7-7"/>
      </svg>
    </button>
    <h1 class="pd-title">Parent Dashboard</h1>
    <div class="pd-spacer"></div>
  </div>

  <div class="pd-body">
    {#if !isUnlocked}
      <div class="pd-gate-card" data-testid="parent-gate">
        <div class="pd-banner-icon">&#128274;</div>
        <h2 class="pd-gate-title">Parent Verification Required</h2>
        <p class="pd-gate-desc">
          Enter your {MIN_PIN_LEN}&ndash;{MAX_PIN_LEN} character Parent PIN to open Parent Controls or turn off Kid Mode.
        </p>
        <input
          data-testid="parent-gate-pin-input"
          type="password"
          autocomplete="off"
          maxlength={MAX_PIN_LEN}
          bind:value={pinInput}
          placeholder="Enter Parent PIN ({MIN_PIN_LEN}–{MAX_PIN_LEN} characters)"
          class="pd-input"
        />

        {#if isLockedOut}
          <p class="pd-error" data-testid="parent-gate-lockout" role="alert">
            Too many incorrect attempts. Locked for {lockoutLabel}.
          </p>
        {:else if gateError}
          <p class="pd-error" data-testid="parent-gate-error" role="alert">{gateError}</p>
        {/if}

        <button
          data-testid="parent-gate-unlock"
          onclick={handleUnlock}
          disabled={verifying || isLockedOut}
          class="pd-action-btn pd-unlock-btn"
        >
          {verifying ? "Verifying..." : isLockedOut ? `Locked (${lockoutLabel})` : "Unlock Parent Controls"}
        </button>
      </div>
    {:else}
      <!-- COPPA info & 10-minute unlock status banner -->
      <div class="pd-coppa-banner">
        <div class="pd-banner-icon">&#128272;</div>
        <div class="pd-banner-text">
          <div class="pd-banner-top">
            <strong>Kid Mode is active</strong>
            <span class="pd-unlock-badge" data-testid="parent-unlock-countdown">
              Unlocked &middot; auto-locks in {unlockCountdownLabel}
            </span>
          </div>
          <span>All data stays on this computer. Nothing is sent online. Diagnostic data is automatically deleted after 30 days.</span>
        </div>
      </div>

      <!-- Privacy summary -->
      <div class="pd-section">
        <h2 class="pd-section-title">Privacy Protections</h2>
        <div class="pd-protections">
          <div class="pd-protection">
            <span class="pd-check">&#10003;</span>
            <span>No account required</span>
          </div>
          <div class="pd-protection">
            <span class="pd-check">&#10003;</span>
            <span>No data sent to the cloud</span>
          </div>
          <div class="pd-protection">
            <span class="pd-check">&#10003;</span>
            <span>No AI training on your child's data</span>
          </div>
          <div class="pd-protection">
            <span class="pd-check">&#10003;</span>
            <span>No telemetry or analytics</span>
          </div>
          <div class="pd-protection">
            <span class="pd-check">&#10003;</span>
            <span>Auto-delete after 30 days</span>
          </div>
          <div class="pd-protection">
            <span class="pd-check">&#10003;</span>
            <span>No email, name, or device ID collected online</span>
          </div>
        </div>
      </div>

      <!-- Parent PIN setup -->
      <div class="pd-section">
        <h2 class="pd-section-title">Parent PIN</h2>
        <div class="pd-pin-row">
          <input
            data-testid="parent-dashboard-pin-input"
            type="password"
            autocomplete="off"
            maxlength={MAX_PIN_LEN}
            bind:value={newPin}
            placeholder={kidmode.hasParentPin
              ? `Change Parent PIN (${MIN_PIN_LEN}–${MAX_PIN_LEN} chars)`
              : `Set a Parent PIN (${MIN_PIN_LEN}–${MAX_PIN_LEN} chars)`}
            class="pd-input"
          />
          <button
            data-testid="parent-dashboard-save-pin"
            onclick={handleSavePin}
            class="pd-action-btn pd-disable-btn pd-pin-save"
          >
            Save PIN
          </button>
        </div>
        {#if pinError}
          <p class="pd-error" data-testid="parent-dashboard-pin-error" role="alert">{pinError}</p>
        {/if}
        {#if pinStatus}
          <p class="pd-status" data-testid="parent-dashboard-pin-status" role="status">{pinStatus}</p>
        {/if}
      </div>

      <!-- Fix history -->
      <div class="pd-section">
        <h2 class="pd-section-title">Recent Activity</h2>
        {#if loading}
          <p class="pd-empty">Loading...</p>
        {:else if fixHistory.length === 0}
          <p class="pd-empty">No fixes have been run in kid mode yet.</p>
        {:else}
          <div class="pd-history">
            {#each fixHistory as entry}
              <div class="pd-history-item">
                <div class="pd-history-info">
                  <span class="pd-history-title">{entry.title}</span>
                  <span class="pd-history-date">{formatDate(entry.timestamp)}</span>
                </div>
                <span class="pd-history-status" class:pd-success={entry.success} class:pd-failed={!entry.success}>
                  {entry.success ? "Fixed" : "Failed"}
                </span>
              </div>
            {/each}
          </div>
        {/if}
      </div>

      <!-- Actions -->
      <div class="pd-section">
        <h2 class="pd-section-title">Actions</h2>
        <button data-testid="parent-dashboard-lock-now" onclick={handleLockNow} class="pd-action-btn pd-disable-btn">
          Lock Parent Controls Now
        </button>
        <button data-testid="parent-dashboard-delete-data" onclick={handleDeleteAllData} class="pd-action-btn pd-delete-btn">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 01-2 2H7a2 2 0 01-2-2V6m3 0V4a2 2 0 012-2h4a2 2 0 012 2v2"/>
          </svg>
          Delete All Kid Mode Data
        </button>
        <button data-testid="parent-dashboard-turn-off-kid-mode" onclick={handleDisableKidMode} class="pd-action-btn pd-disable-btn">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="12" cy="12" r="10"/><line x1="4.93" y1="4.93" x2="19.07" y2="19.07"/>
          </svg>
          Turn Off Kid Mode
        </button>
      </div>

      <p class="pd-footer">
        For questions about how we protect your child's privacy, visit
        <a data-testid="parent-dashboard-privacy-link" href="https://justfixit.ai/privacy/kids" target="_blank" class="pd-link">justfixit.ai/privacy/kids</a>
      </p>
    {/if}
  </div>
</div>

<style>
  .pd-screen {
    min-height: 100vh;
    background: linear-gradient(160deg, #0a0e27 0%, #0d1b3e 40%, #0a1628 100%);
  }

  .pd-header {
    display: flex;
    align-items: center;
    padding: 16px 20px;
    gap: 12px;
  }

  .pd-back {
    padding: 8px;
    border: none;
    background: rgba(255,255,255,0.06);
    color: rgba(255,255,255,0.6);
    cursor: pointer;
    border-radius: 8px;
    transition: all 0.2s;
    display: flex;
    align-items: center;
  }
  .pd-back:hover {
    background: rgba(255,255,255,0.1);
    color: white;
  }

  .pd-title {
    font-size: 20px;
    font-weight: 800;
    color: white;
    flex: 1;
  }
  .pd-spacer { width: 34px; }

  .pd-body {
    padding: 0 20px 24px;
    display: flex;
    flex-direction: column;
    gap: 20px;
  }

  .pd-gate-card {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 12px;
    padding: 24px 18px;
    background: rgba(255,255,255,0.04);
    border: 1px solid rgba(255,255,255,0.1);
    border-radius: 14px;
    text-align: center;
  }
  .pd-gate-title {
    font-size: 18px;
    font-weight: 700;
    color: white;
    margin: 0;
  }
  .pd-gate-desc {
    font-size: 13px;
    color: rgba(255,255,255,0.6);
    line-height: 1.5;
    margin: 0;
  }
  .pd-input {
    width: 100%;
    padding: 12px 14px;
    border: 1px solid rgba(255,255,255,0.15);
    border-radius: 10px;
    background: rgba(255,255,255,0.06);
    color: white;
    font-size: 14px;
    outline: none;
  }
  .pd-input:focus {
    border-color: rgba(0, 198, 255, 0.5);
  }
  .pd-pin-row {
    display: flex;
    gap: 8px;
    align-items: center;
  }
  .pd-pin-save {
    width: auto !important;
    white-space: nowrap;
  }
  .pd-error {
    font-size: 13px;
    color: #FF6B6B;
    margin: 0;
  }
  .pd-status {
    font-size: 13px;
    color: #6BCB77;
    margin: 0;
  }

  .pd-coppa-banner {
    display: flex;
    gap: 12px;
    padding: 14px 16px;
    background: rgba(107, 203, 119, 0.08);
    border: 1px solid rgba(107, 203, 119, 0.2);
    border-radius: 12px;
  }
  .pd-banner-icon {
    font-size: 24px;
    flex-shrink: 0;
  }
  .pd-banner-text {
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: 13px;
    color: rgba(255,255,255,0.5);
    line-height: 1.5;
    flex: 1;
  }
  .pd-banner-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }
  .pd-banner-text strong {
    color: #6BCB77;
    font-size: 14px;
  }
  .pd-unlock-badge {
    font-size: 11px;
    font-weight: 600;
    color: #00C6FF;
    background: rgba(0, 198, 255, 0.12);
    border: 1px solid rgba(0, 198, 255, 0.25);
    border-radius: 999px;
    padding: 2px 8px;
    font-variant-numeric: tabular-nums;
  }

  .pd-section {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .pd-section-title {
    font-size: 14px;
    font-weight: 700;
    color: rgba(255,255,255,0.5);
    text-transform: uppercase;
    letter-spacing: 0.5px;
  }

  .pd-protections {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .pd-protection {
    display: flex;
    align-items: center;
    gap: 10px;
    font-size: 14px;
    color: rgba(255,255,255,0.6);
  }
  .pd-check {
    color: #6BCB77;
    font-weight: 700;
    font-size: 14px;
  }

  .pd-empty {
    font-size: 14px;
    color: rgba(255,255,255,0.35);
    padding: 12px 0;
  }

  .pd-history {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .pd-history-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 12px 14px;
    background: rgba(255,255,255,0.04);
    border-radius: 10px;
    border: 1px solid rgba(255,255,255,0.06);
  }
  .pd-history-info {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .pd-history-title {
    font-size: 13px;
    font-weight: 600;
    color: white;
  }
  .pd-history-date {
    font-size: 11px;
    color: rgba(255,255,255,0.35);
  }
  .pd-history-status {
    font-size: 12px;
    font-weight: 600;
    padding: 4px 10px;
    border-radius: 6px;
  }
  .pd-success {
    color: #6BCB77;
    background: rgba(107, 203, 119, 0.1);
  }
  .pd-failed {
    color: #FF6B6B;
    background: rgba(255, 107, 107, 0.1);
  }

  .pd-action-btn {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    padding: 12px 16px;
    border-radius: 10px;
    font-size: 14px;
    font-weight: 600;
    cursor: pointer;
    transition: all 0.2s;
    width: 100%;
  }
  .pd-action-btn:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }
  .pd-unlock-btn {
    background: linear-gradient(135deg, #00C6FF, #0072FF);
    border: none;
    color: white;
  }
  .pd-delete-btn {
    background: rgba(255, 107, 107, 0.08);
    border: 1px solid rgba(255, 107, 107, 0.2);
    color: #FF6B6B;
  }
  .pd-delete-btn:hover {
    background: rgba(255, 107, 107, 0.15);
    border-color: rgba(255, 107, 107, 0.35);
  }
  .pd-disable-btn {
    background: rgba(255,255,255,0.04);
    border: 1px solid rgba(255,255,255,0.1);
    color: rgba(255,255,255,0.5);
  }
  .pd-disable-btn:hover {
    background: rgba(255,255,255,0.08);
    color: rgba(255,255,255,0.7);
  }

  .pd-footer {
    font-size: 12px;
    color: rgba(255,255,255,0.3);
    text-align: center;
    line-height: 1.5;
    margin-top: 8px;
  }
  .pd-link {
    color: #00C6FF;
    text-decoration: none;
  }
  .pd-link:hover {
    text-decoration: underline;
  }
</style>
