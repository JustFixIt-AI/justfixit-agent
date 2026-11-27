<script lang="ts">
  import { humanizeSnapshotError } from "$lib/humanize";

  let { result, problemId }: {
    result: { outcome: string; steps_completed: number; error?: string } | null;
    problemId: string | null;
  } = $props();

  const outcomeConfig: Record<string, { icon: string; color: string; label: string }> = {
    success: { icon: "check-icon", color: "#166534", label: "Fixed!" },
    failure: { icon: "x-icon", color: "#991b1b", label: "Fix failed" },
    rollback: { icon: "rollback-icon", color: "#92400e", label: "Rolled back" },
    partial: { icon: "warning-icon", color: "#3730a3", label: "Partially fixed" },
  };

  const outcomeIcons: Record<string, string> = {
    success: "M5 13l4 4L19 7",
    failure: "M6 18L18 6M6 6l12 12",
    rollback: "M3 10h10a5 5 0 015 5v2M3 10l4-4M3 10l4 4",
    partial: "M12 9v2m0 4h.01M12 3l9 16H3L12 3z",
  };
</script>

<div class="text-center p-6">
  {#if !result}
    <div class="mb-4">
      <svg class="w-16 h-16 mx-auto animate-spin" style="color: #2EC4B6;" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
        <path d="M12 2a10 10 0 0110 10" stroke-linecap="round" />
      </svg>
    </div>
    <p class="text-lg font-medium" style="color: #1a1a2e;">Fixing your computer...</p>
    <p class="text-sm mt-2" style="color: #666;">Working on: {problemId ?? "unknown"}</p>
  {:else}
    {@const config = outcomeConfig[result.outcome] ?? outcomeConfig.failure}
    {@const iconPath = outcomeIcons[result.outcome] ?? outcomeIcons.failure}
    <div class="mb-4">
      <svg class="w-16 h-16 mx-auto" style="color: {config.color};" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <path d={iconPath} />
      </svg>
    </div>
    <p class="text-xl font-bold" style="color: {config.color};">{config.label}</p>
    <p class="text-sm mt-2" style="color: #666;">{result.steps_completed} steps completed</p>
    {#if result.error}
      <p class="text-sm mt-2 p-2 rounded-lg" style="background-color: #fee2e2; color: #991b1b;">
        {humanizeSnapshotError(result.error)}
      </p>
    {/if}
  {/if}
</div>
