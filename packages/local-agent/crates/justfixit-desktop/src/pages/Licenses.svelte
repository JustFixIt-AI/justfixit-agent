<script lang="ts">
  import { licenses, totalCount, rustCount, jsCount, type LicenseEntry } from "$lib/licenses";

  let { onBack }: { onBack: () => void } = $props();

  let filter = $state<"all" | "rust" | "js">("all");
  let search = $state("");

  const filtered = $derived.by(() => {
    let list = licenses;
    if (filter !== "all") {
      list = list.filter((d) => d.type === filter);
    }
    if (search.trim()) {
      const q = search.trim().toLowerCase();
      list = list.filter((d) => d.name.toLowerCase().includes(q) || d.license.toLowerCase().includes(q));
    }
    return list;
  });

  const licenseGroups = $derived.by(() => {
    const groups: Record<string, LicenseEntry[]> = {};
    for (const entry of filtered) {
      const key = entry.license;
      if (!groups[key]) groups[key] = [];
      groups[key].push(entry);
    }
    return Object.entries(groups).sort((a, b) => b[1].length - a[1].length);
  });
</script>

<div class="screen">
  <div class="header">
    <h1 class="page-title">Open Source Licenses</h1>
    <button data-testid="licenses-back" onclick={onBack} class="back-btn">Back</button>
  </div>

  <div class="summary">
    <p class="summary-text">
      JustFixIt is built with <strong>{totalCount}</strong> open-source packages
      ({rustCount} Rust crates, {jsCount} JavaScript libraries).
    </p>
    <p class="summary-sub">
      We are grateful to the open-source community for making this possible.
    </p>
  </div>

  <div class="controls">
    <input data-testid="licenses-search"
      type="text"
      placeholder="Search packages..."
      bind:value={search}
      class="search-input"
    />
    <div class="filter-row">
      <button data-testid="licenses-all" class="filter-btn" class:active={filter === "all"} onclick={() => filter = "all"}>
        All ({totalCount})
      </button>
      <button data-testid="licenses-rust" class="filter-btn" class:active={filter === "rust"} onclick={() => filter = "rust"}>
        Rust ({rustCount})
      </button>
      <button data-testid="licenses-js" class="filter-btn" class:active={filter === "js"} onclick={() => filter = "js"}>
        JS ({jsCount})
      </button>
    </div>
  </div>

  <div class="results-count">
    {filtered.length} package{filtered.length !== 1 ? "s" : ""} shown
  </div>

  <div class="license-list">
    {#each licenseGroups as [license, entries]}
      <div class="license-group">
        <div class="license-header">
          <span class="license-name">{license}</span>
          <span class="license-count">{entries.length}</span>
        </div>
        <div class="package-list">
          {#each entries as entry}
            <div class="package-row">
              <span class="pkg-name">{entry.name}</span>
              <span class="pkg-meta">
                <span class="pkg-version">{entry.version}</span>
                <span class="pkg-type" class:rust={entry.type === "rust"} class:js={entry.type === "js"}>
                  {entry.type === "rust" ? "crate" : "npm"}
                </span>
              </span>
            </div>
          {/each}
        </div>
      </div>
    {/each}
  </div>
</div>

<style>
  .screen {
    min-height: 100vh;
    background: linear-gradient(160deg, #0a0e27 0%, #0d1b3e 40%, #0a1628 100%);
    padding-bottom: 24px;
  }

  .header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 20px 20px 12px;
    position: sticky;
    top: 0;
    z-index: 10;
    background: linear-gradient(160deg, #0a0e27 0%, #0d1b3e 100%);
  }
  .page-title {
    font-size: 18px;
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

  .summary {
    padding: 0 20px 12px;
  }
  .summary-text {
    font-size: 13px;
    color: rgba(255,255,255,0.5);
    line-height: 1.5;
  }
  .summary-text strong {
    color: #00C6FF;
    font-weight: 700;
  }
  .summary-sub {
    font-size: 11px;
    color: rgba(255,255,255,0.3);
    margin-top: 4px;
  }

  .controls {
    padding: 0 20px 8px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .search-input {
    width: 100%;
    padding: 8px 12px;
    border-radius: 8px;
    border: 1px solid rgba(255,255,255,0.1);
    background: rgba(255,255,255,0.06);
    color: white;
    font-size: 13px;
    outline: none;
    box-sizing: border-box;
  }
  .search-input::placeholder {
    color: rgba(255,255,255,0.3);
  }
  .search-input:focus {
    border-color: rgba(0, 198, 255, 0.4);
  }

  .filter-row {
    display: flex;
    gap: 6px;
  }
  .filter-btn {
    padding: 5px 12px;
    border-radius: 6px;
    border: 1px solid rgba(255,255,255,0.1);
    background: rgba(255,255,255,0.04);
    color: rgba(255,255,255,0.4);
    font-size: 11px;
    font-weight: 600;
    cursor: pointer;
    transition: all 0.15s;
  }
  .filter-btn:hover { background: rgba(255,255,255,0.08); }
  .filter-btn.active {
    background: rgba(0, 198, 255, 0.15);
    border-color: rgba(0, 198, 255, 0.3);
    color: #00C6FF;
  }

  .results-count {
    padding: 0 20px 8px;
    font-size: 11px;
    color: rgba(255,255,255,0.25);
  }

  .license-list {
    padding: 0 20px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .license-group {
    border-radius: 10px;
    background: rgba(255,255,255,0.04);
    border: 1px solid rgba(255,255,255,0.06);
    overflow: hidden;
  }

  .license-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 10px 14px;
    background: rgba(255,255,255,0.03);
    border-bottom: 1px solid rgba(255,255,255,0.04);
  }
  .license-name {
    font-size: 12px;
    font-weight: 700;
    color: rgba(255,255,255,0.6);
    font-family: monospace;
  }
  .license-count {
    font-size: 10px;
    padding: 2px 8px;
    border-radius: 10px;
    background: rgba(0, 198, 255, 0.1);
    color: #00C6FF;
    font-weight: 600;
  }

  .package-list {
    max-height: 200px;
    overflow-y: auto;
    padding: 4px 0;
  }

  .package-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 4px 14px;
    gap: 8px;
  }
  .package-row:hover {
    background: rgba(255,255,255,0.02);
  }

  .pkg-name {
    font-size: 11px;
    color: rgba(255,255,255,0.5);
    font-family: monospace;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    min-width: 0;
    flex: 1;
  }

  .pkg-meta {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  .pkg-version {
    font-size: 10px;
    color: rgba(255,255,255,0.25);
    font-family: monospace;
  }

  .pkg-type {
    font-size: 9px;
    padding: 1px 6px;
    border-radius: 4px;
    font-weight: 600;
    text-transform: uppercase;
  }
  .pkg-type.rust {
    background: rgba(222, 105, 58, 0.15);
    color: #de693a;
  }
  .pkg-type.js {
    background: rgba(247, 223, 30, 0.12);
    color: #f7df1e;
  }
</style>
