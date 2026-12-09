<script lang="ts">
  import { onMount } from "svelte";
  import { invoke } from "@tauri-apps/api/core";

  let fixes = $state<any[]>([]);
  let loading = $state(true);
  let loadError = $state<string | null>(null);

  onMount(() => {
    invoke("get_fix_history")
      .then((r: any) => {
        const result = r?.result ?? r;
        fixes = Array.isArray(result) ? result : [];
        loading = false;
      })
      .catch(() => {
        loadError = "Couldn't load fix history right now.";
        loading = false;
      });
  });

  const outcomeStyles: Record<string, { bg: string; text: string; label: string }> = {
    success: { bg: "rgba(52, 211, 153, 0.16)", text: "#34D399", label: "Fixed" },
    failure: { bg: "rgba(252, 129, 129, 0.16)", text: "#FC8181", label: "Failed" },
    rollback: { bg: "rgba(255, 179, 71, 0.16)", text: "#FFB347", label: "Rolled Back" },
    partial: { bg: "rgba(99, 179, 237, 0.16)", text: "#63B3ED", label: "Partial" },
  };
</script>

<div class="activity-feed" data-testid="activity-feed">
  <h2 class="af-heading">Recent Activity</h2>
  {#if loading}
    <p class="af-muted" data-testid="activity-feed-loading">Loading...</p>
  {:else if loadError}
    <p class="af-error" data-testid="activity-feed-error">{loadError}</p>
  {:else if fixes.length === 0}
    <p class="af-muted" data-testid="activity-feed-empty">No fixes yet. Run a scan from the dashboard to get started.</p>
  {:else}
    <div class="af-list">
      {#each fixes.slice(0, 20) as fix, i}
        {@const style = outcomeStyles[fix.outcome] ?? outcomeStyles.failure}
        <div class="af-item" data-testid={`activity-feed-item-${i}`}>
          <div class="af-item-info">
            <p class="af-item-title">{fix.package_id ?? fix.title ?? "Unknown fix"}</p>
            <p class="af-item-meta">{fix.steps_completed ?? 0} steps · {fix.execution_time_seconds ?? 0}s</p>
          </div>
          <span class="af-badge" style="background-color: {style.bg}; color: {style.text};">
            {style.label}
          </span>
        </div>
      {/each}
    </div>
  {/if}
</div>

<style>
  .activity-feed {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .af-heading {
    font-size: 14px;
    font-weight: 700;
    color: rgba(255, 255, 255, 0.6);
    text-transform: uppercase;
    letter-spacing: 0.5px;
    margin: 0;
  }
  .af-muted {
    font-size: 13px;
    color: rgba(255, 255, 255, 0.45);
    margin: 0;
  }
  .af-error {
    font-size: 13px;
    color: #FC8181;
    margin: 0;
  }
  .af-list {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .af-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 12px 14px;
    border-radius: 12px;
    background: rgba(255, 255, 255, 0.06);
    border: 1px solid rgba(255, 255, 255, 0.08);
  }
  .af-item-info {
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .af-item-title {
    font-size: 13px;
    font-weight: 600;
    color: white;
    margin: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .af-item-meta {
    font-size: 11px;
    color: rgba(255, 255, 255, 0.45);
    margin: 0;
  }
  .af-badge {
    font-size: 11px;
    font-weight: 600;
    padding: 4px 10px;
    border-radius: 999px;
    white-space: nowrap;
    flex-shrink: 0;
  }
</style>
