<script lang="ts">
  let { score, color, size = "lg" }: { score: number; color: string; size?: "sm" | "md" | "lg" } = $props();

  const sizes = { sm: "w-20 h-20 text-2xl", md: "w-32 h-32 text-4xl", lg: "w-44 h-44 text-7xl" };
</script>

<div
  class="rounded-full flex items-center justify-center font-bold {sizes[size]}"
  style="border: 6px solid {color}; color: {color};"
>
  {score}
</div>
