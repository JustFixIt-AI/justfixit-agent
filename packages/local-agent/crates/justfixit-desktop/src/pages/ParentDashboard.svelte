<script lang="ts">
  import { kidmode } from "$lib/stores/kidmode.svelte";

  let { onBack }: { onBack: () => void } = $props();

  let fixHistory = $state<any[]>([]);
  let loading = $state(true);

  import { onMount } from "svelte";

  onMount(async () => {
    try {
      const stored = localStorage.getItem("justfixit:kidDiagHistory");
      if (stored) {
        fixHistory = JSON.parse(stored);
      }
    } catch { /* silent */ }
    loading = false;
  });

  function handleDisableKidMode() {
    kidmode.deactivate();
    onBack();
  }

  function handleDeleteAllData() {
    try {
      localStorage.removeItem("justfixit:kidDiagHistory");
      localStorage.removeItem("justfixit:kidLastCleanup");
      fixHistory = [];
    } catch { /* silent */ }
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
    <button data-testid="parent-dashboard-back" onclick={onBack} class="pd-back" aria-label="Back">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <path d="M19 12H5M12 19l-7-7 7-7"/>
      </svg>
    </button>
    <h1 class="pd-title">Parent Dashboard</h1>
    <div class="pd-spacer"></div>
  </div>

  <div class="pd-body">
    <!-- COPPA info banner -->
    <div class="pd-coppa-banner">
      <div class="pd-banner-icon">&#128272;</div>
      <div class="pd-banner-text">
        <strong>Kid Mode is active</strong>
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
          <span>No email, name, or device ID collected</span>
        </div>
      </div>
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
  }
  .pd-banner-text strong {
    color: #6BCB77;
    font-size: 14px;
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
