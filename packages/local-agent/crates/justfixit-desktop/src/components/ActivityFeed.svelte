<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";

  let fixes = $state<any[]>([]);
  let loading = $state(true);

  $effect(() => {
    invoke("get_fix_history").then((r: any) => {
      const result = r.result ?? r;
      fixes = Array.isArray(result) ? result : [];
      loading = false;
    }).catch(() => { loading = false; });
  });

  const outcomeStyles: Record<string, { bg: string; text: string; label: string }> = {
    success: { bg: "#dcfce7", text: "#166534", label: "Fixed" },
    failure: { bg: "#fee2e2", text: "#991b1b", label: "Failed" },
    rollback: { bg: "#fef3c7", text: "#92400e", label: "Rolled Back" },
    partial: { bg: "#e0e7ff", text: "#3730a3", label: "Partial" },
  };
</script>

<div>
  <h2 class="text-lg font-semibold mb-3" style="color: #1a1a2e;">Recent Activity</h2>
  {#if loading}
    <p class="text-sm" style="color: #999;">Loading...</p>
  {:else if fixes.length === 0}
    <p class="text-sm" style="color: #999;">No fixes yet. Click "Just Fix It" to get started.</p>
  {:else}
    <div class="space-y-2">
      {#each fixes.slice(0, 5) as fix}
        {@const style = outcomeStyles[fix.outcome] ?? outcomeStyles.failure}
        <div class="flex items-center justify-between p-3 rounded-xl" style="background-color: white;">
          <div>
            <p class="text-sm font-medium" style="color: #1a1a2e;">{fix.package_id ?? "Unknown fix"}</p>
            <p class="text-xs" style="color: #999;">{fix.steps_completed ?? 0} steps · {fix.execution_time_seconds ?? 0}s</p>
          </div>
          <span class="text-xs font-medium px-2 py-1 rounded-full" style="background-color: {style.bg}; color: {style.text};">
            {style.label}
          </span>
        </div>
      {/each}
    </div>
  {/if}
</div>
