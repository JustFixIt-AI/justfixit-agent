<script lang="ts">
  import { diagnosis } from "$lib/stores/diagnosis.svelte";

  let { onBack, onScanCategory }: {
    onBack: () => void;
    onScanCategory: (category: string) => void;
  } = $props();

  const categories = [
    { id: "slow", label: "Running Slow", icon: "turtle", desc: "Sluggish performance, high CPU or memory" },
    { id: "crashes", label: "Crashes", icon: "boom", desc: "Apps freezing, force quitting, kernel panics" },
    { id: "browser", label: "Browser Issues", icon: "globe", desc: "Slow browsing, pop-ups, extensions gone wrong" },
    { id: "wifi", label: "WiFi / Network", icon: "wifi", desc: "Can't connect, slow internet, drops out" },
    { id: "malware", label: "Malware / Adware", icon: "shield", desc: "Suspicious apps, pop-ups, unwanted software" },
    { id: "minecraft", label: "Minecraft", icon: "game", desc: "Crashes, mods broken, won't launch" },
    { id: "other", label: "Something Else", icon: "wrench", desc: "Disk errors, printer, audio, updates, other" },
  ];

  function handleSelect(categoryId: string) {
    onScanCategory(categoryId);
  }

  const iconSvgs: Record<string, string> = {
    turtle: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/></svg>`,
    boom: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z"/></svg>`,
    globe: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 014 10 15.3 15.3 0 01-4 10 15.3 15.3 0 01-4-10 15.3 15.3 0 014-10z"/></svg>`,
    wifi: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12.55a11 11 0 0114.08 0"/><path d="M1.42 9a16 16 0 0121.16 0"/><path d="M8.53 16.11a6 6 0 016.95 0"/><line x1="12" y1="20" x2="12.01" y2="20"/></svg>`,
    shield: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>`,
    game: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="6" width="20" height="12" rx="2"/><line x1="6" y1="12" x2="10" y2="12"/><line x1="8" y1="10" x2="8" y2="14"/><circle cx="15" cy="11" r="0.5" fill="currentColor"/><circle cx="17" cy="13" r="0.5" fill="currentColor"/></svg>`,
    wrench: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14.7 6.3a1 1 0 000 1.4l1.6 1.6a1 1 0 001.4 0l3.77-3.77a6 6 0 01-7.94 7.94l-6.91 6.91a2.12 2.12 0 01-3-3l6.91-6.91a6 6 0 017.94-7.94l-3.76 3.76z"/></svg>`,
  };
</script>

<div class="screen">
  <div class="header">
    <button data-testid="category-picker-back" onclick={onBack} class="back-btn" aria-label="Back">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <path d="M19 12H5M12 19l-7-7 7-7"/>
      </svg>
    </button>
    <h1 class="header-title">What's the problem?</h1>
    <div class="spacer"></div>
  </div>

  <p class="subtitle">Pick the closest match and we'll run a targeted scan — faster than checking everything.</p>

  <div class="categories">
    {#each categories as cat}
      <button data-testid={`category-picker-select-${cat.id}`} class="cat-card" onclick={() => handleSelect(cat.id)}>
        <div class="cat-icon">
          {@html iconSvgs[cat.icon]}
        </div>
        <div class="cat-text">
          <span class="cat-label">{cat.label}</span>
          <span class="cat-desc">{cat.desc}</span>
        </div>
        <svg class="cat-arrow" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
          <polyline points="9 18 15 12 9 6"></polyline>
        </svg>
      </button>
    {/each}
  </div>
</div>

<style>
  .screen {
    min-height: 100vh;
    display: flex;
    flex-direction: column;
    background: linear-gradient(160deg, #0a0e27 0%, #0d1b3e 40%, #0a1628 100%);
    padding: 0 16px 24px;
  }

  .header {
    display: flex;
    align-items: center;
    padding: 16px 0;
    gap: 12px;
  }

  .back-btn {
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
  .back-btn:hover {
    background: rgba(255,255,255,0.1);
    color: white;
  }

  .header-title {
    font-size: 20px;
    font-weight: 700;
    color: white;
    flex: 1;
  }
  .spacer { width: 34px; }

  .subtitle {
    font-size: 13px;
    color: rgba(255,255,255,0.45);
    line-height: 1.5;
    margin-bottom: 20px;
    padding: 0 4px;
  }

  .categories {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .cat-card {
    display: flex;
    align-items: center;
    gap: 14px;
    padding: 14px 16px;
    background: rgba(255,255,255,0.06);
    border: 1px solid rgba(255,255,255,0.08);
    border-radius: 12px;
    cursor: pointer;
    transition: all 0.2s;
    text-align: left;
    width: 100%;
  }
  .cat-card:hover {
    background: rgba(0,198,255,0.08);
    border-color: rgba(0,198,255,0.2);
    transform: translateX(2px);
  }

  .cat-icon {
    width: 36px;
    height: 36px;
    flex-shrink: 0;
    border-radius: 10px;
    background: rgba(0,198,255,0.1);
    color: #00C6FF;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 7px;
  }
  .cat-icon :global(svg) {
    width: 100%;
    height: 100%;
  }

  .cat-text {
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .cat-label {
    font-size: 14px;
    font-weight: 600;
    color: white;
  }

  .cat-desc {
    font-size: 11px;
    color: rgba(255,255,255,0.4);
    line-height: 1.4;
  }

  .cat-arrow {
    flex-shrink: 0;
    color: rgba(255,255,255,0.2);
    transition: color 0.2s;
  }
  .cat-card:hover .cat-arrow {
    color: rgba(0,198,255,0.6);
  }
</style>
