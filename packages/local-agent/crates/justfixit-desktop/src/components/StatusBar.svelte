<script lang="ts">
  import { health } from "$lib/stores/health.svelte";
  import { appVersion } from "$lib/stores/version.svelte";

  const agentStatus = $derived(
    health.connecting ? "connecting" :
    health.error ? "disconnected" : "connected"
  );
  const agentStatusLabel = $derived(
    health.connecting ? "Connecting..." :
    health.error ? "Reconnecting..." : "All systems go"
  );
  const healthLabel = $derived(
    health.loading ? "" :
    `Health: ${health.score}%`
  );
  const lastChecked = $derived(
    health.loading || health.connecting || !!health.error ? "" :
    "Just now"
  );
</script>

<div class="bar" data-testid="statusbar">
  <span class="item" data-testid="statusbar-agent" data-agent-status={agentStatus}>
    <span class="dot" style="background-color: {agentStatus === 'connected' ? '#00C6FF' : agentStatus === 'connecting' ? '#ECC94B' : '#FC8181'};"></span>
    {agentStatusLabel}
  </span>
  {#if healthLabel}
    <span class="item" data-testid="statusbar-health" style="color: {health.color};">{healthLabel}</span>
  {/if}
  {#if lastChecked}
    <span class="item">Last check: {lastChecked}</span>
  {/if}
  <span class="item version" data-testid="statusbar-version">v{appVersion.value}</span>
</div>

<style>
  .bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 8px 16px;
    font-size: 11px;
    color: rgba(255,255,255,0.35);
    background: rgba(0,0,0,0.3);
    border-top: 1px solid rgba(255,255,255,0.06);
  }
  .item {
    display: flex;
    align-items: center;
    gap: 5px;
  }
  .dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
  }
  .version {
    color: rgba(255,255,255,0.2);
    font-family: monospace;
    font-size: 10px;
  }
</style>
