<script lang="ts">
  import { onMount } from "svelte";
  import { invoke } from "@tauri-apps/api/core";

  let { onBack }: { onBack: () => void } = $props();

  type CategoryCount = { item_count: number; total_bytes: number };
  type CountsOnlyReport = {
    window: string;
    generated_at: string;
    categories: Record<string, CategoryCount>;
  };
  type ProposeResponse = {
    session_id: string;
    report: CountsOnlyReport;
    files_scanned: number;
    finding_count: number;
  };
  type ExecutionResult = {
    session_id: string;
    snapshot_id: string;
    removed_count: number;
    quarantined_count: number;
    vault_tokens: string[];
    verified_clean: boolean;
    remaining_in_window: number;
  };
  type VaultSummary = {
    total_items: number;
    counts_by_category: Record<string, number>;
    oldest_expiry: string | null;
  };
  type VaultEntryMeta = {
    token: string;
    category: string;
    size_bytes: number;
    quarantined_at: string;
    expires_at: string;
  };

  const CATEGORY_LABELS: Record<string, string> = {
    browser_history: "Browsing history",
    browser_cookies: "Site cookies & sign-in tokens",
    browser_cache: "Browser temporary cache",
    browser_downloads: "Browser download list",
    browser_sessions: "Open & recent browser tabs",
    browser_autofill: "Saved form entries",
    thumbnails: "Preview thumbnails",
    recent_documents: "Recent document shortcuts",
    screenshots: "Recent screenshots",
    downloads: "Recent downloads",
    llm_chat_history: "AI chat history (opt-in)",
    shell_history: "Command-line history (opt-in)",
  };

  const TIME_WINDOWS = [
    { id: "last_hour", label: "Last hour" },
    { id: "today", label: "Today" },
    { id: "last_24h", label: "Last 24 hours" },
    { id: "all_time", label: "All time" },
  ];

  let selectedWindow = $state("last_hour");
  let includeOptIn = $state(false);
  let phase = $state<"choose" | "scanning" | "propose" | "executing" | "done">("choose");
  let errorMsg = $state<string | null>(null);
  let proposal = $state<ProposeResponse | null>(null);
  let enabledCategories = $state<Record<string, boolean>>({});
  let executionResult = $state<ExecutionResult | null>(null);
  let vaultSummary = $state<VaultSummary | null>(null);
  let vaultEntries = $state<VaultEntryMeta[]>([]);
  let restoringTokens = $state<Record<string, boolean>>({});
  let restoreNotice = $state<string | null>(null);

  function formatBytes(bytes: number): string {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }

  function formatVaultTimestamp(iso: string): string {
    try {
      return new Date(iso).toLocaleString(undefined, {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
      });
    } catch {
      return iso;
    }
  }

  async function refreshVaultSummary() {
    try {
      vaultSummary = await invoke<VaultSummary>("privacy_cleaner_vault_summary");
    } catch {
      vaultSummary = null;
    }
    try {
      const entries = await invoke<VaultEntryMeta[]>("privacy_cleaner_list_vault_entries");
      vaultEntries = Array.isArray(entries) ? entries : [];
    } catch {
      vaultEntries = [];
    }
  }

  onMount(() => {
    void refreshVaultSummary();
  });

  async function runPropose() {
    errorMsg = null;
    restoreNotice = null;
    phase = "scanning";
    try {
      const resp = await invoke<ProposeResponse>("privacy_cleaner_propose", {
        window: selectedWindow,
        includeOptIn,
      });
      proposal = resp;
      const nextEnabled: Record<string, boolean> = {};
      for (const [cat, count] of Object.entries(resp.report.categories)) {
        if (count.item_count > 0) {
          nextEnabled[cat] = true;
        }
      }
      enabledCategories = nextEnabled;
      await refreshVaultSummary();
      phase = "propose";
    } catch (e) {
      errorMsg = typeof e === "string" ? e : String(e);
      phase = "choose";
    }
  }

  async function runExecute() {
    errorMsg = null;
    restoreNotice = null;
    const chosen = Object.entries(enabledCategories)
      .filter(([, on]) => on)
      .map(([cat]) => cat);
    if (chosen.length === 0) {
      errorMsg = "Select at least one category to clean.";
      return;
    }
    phase = "executing";
    try {
      const res = await invoke<ExecutionResult>("privacy_cleaner_execute", {
        window: selectedWindow,
        enabledCategories: chosen,
        includeOptIn,
      });
      await refreshVaultSummary();
      executionResult = res;
      phase = "done";
    } catch (e) {
      errorMsg = typeof e === "string" ? e : String(e);
      phase = "propose";
    }
  }

  async function restoreToken(token: string) {
    // Double-click / concurrent in-flight lock
    if (restoringTokens[token]) return;
    restoringTokens = { ...restoringTokens, [token]: true };
    restoreNotice = null;
    errorMsg = null;
    try {
      await invoke<boolean>("privacy_cleaner_restore", { token });
      if (executionResult) {
        executionResult = {
          ...executionResult,
          vault_tokens: executionResult.vault_tokens.filter((t) => t !== token),
        };
      }
      vaultEntries = vaultEntries.filter((entry) => entry.token !== token);
      restoreNotice = "Restored quarantined item back to its original folder.";
      await refreshVaultSummary();
    } catch (e) {
      errorMsg = typeof e === "string" ? e : String(e);
    } finally {
      const next = { ...restoringTokens };
      delete next[token];
      restoringTokens = next;
    }
  }

  // Persisted tokens merged with any session-only tokens not yet returned by
  // `privacy_cleaner_list_vault_entries` (e.g., if a test mocks only execute).
  const persistedVaultItems = $derived.by(() => {
    const seen = new Set<string>();
    const items: Array<{ token: string; category?: string; size_bytes?: number; quarantined_at?: string }> = [];
    for (const entry of vaultEntries) {
      if (!seen.has(entry.token)) {
        seen.add(entry.token);
        items.push(entry);
      }
    }
    if (executionResult) {
      for (const tok of executionResult.vault_tokens) {
        if (!seen.has(tok)) {
          seen.add(tok);
          items.push({ token: tok });
        }
      }
    }
    return items;
  });

  const populatedEntries = $derived(
    proposal
      ? Object.entries(proposal.report.categories).filter(([, c]) => c.item_count > 0)
      : []
  );
  const selectedCategoryCount = $derived(
    populatedEntries.filter(([cat]) => Boolean(enabledCategories[cat])).length
  );
</script>

<div class="pc-screen">
  <div class="pc-header">
    <button data-testid="privacy-back" onclick={onBack} class="pc-back">← Back</button>
    <h1 class="pc-title">Privacy Cleanup</h1>
  </div>

  <p class="pc-lead">
    Clean up after a browsing session with counts-only privacy. No file names or thumbnails are ever shown. A safety snapshot is recorded before cleanup; quarantined files can be restored from the encrypted vault below.
  </p>

  {#if errorMsg}
    <div class="pc-alert pc-alert-err" role="alert">{errorMsg}</div>
  {/if}
  {#if restoreNotice}
    <div class="pc-alert pc-alert-ok" role="status">{restoreNotice}</div>
  {/if}

  {#if phase === "choose"}
    <div class="pc-card">
      <h2 class="pc-heading">Choose time window</h2>
      <div class="pc-windows">
        {#each TIME_WINDOWS as w}
          <button
            type="button"
            data-testid={`privacy-window-${w.id}`}
            class="pc-chip {selectedWindow === w.id ? 'active' : ''}"
            onclick={() => (selectedWindow = w.id)}
          >
            {w.label}
          </button>
        {/each}
      </div>

      <label class="pc-optin">
        <input data-testid="privacy-include-opt-in" type="checkbox" bind:checked={includeOptIn} />
        <span>Also include AI chat &amp; command-line histories (off by default)</span>
      </label>

      <button data-testid="privacy-scan" onclick={runPropose} class="pc-primary">
        Check What Can Be Cleaned
      </button>
    </div>
  {:else if phase === "scanning" || phase === "executing"}
    <div class="pc-card pc-center">
      <p class="pc-status">
        {phase === "scanning"
          ? "Counting items & checking for suspicious downloads..."
          : "Taking safety snapshot, cleaning selected categories, and verifying..."}
      </p>
    </div>
  {:else if phase === "propose" && proposal}
    <div class="pc-card">
      <h2 class="pc-heading">Counts Found (No File Names Shown)</h2>
      <p class="pc-sub">
        Scanned {proposal.files_scanned} item(s) · {proposal.finding_count} flagged for encrypted quarantine.
        A safety snapshot is recorded before cleanup; quarantined files can be restored from the encrypted vault below.
      </p>

      {#if populatedEntries.length === 0}
        <p class="pc-empty">Nothing found in this time window. Your machine is already clean.</p>
      {:else}
        <ul class="pc-list">
          {#each populatedEntries as [cat, count]}
            <li class="pc-row">
              <label class="pc-row-label">
                <input data-testid={`privacy-category-${cat}`} type="checkbox" bind:checked={enabledCategories[cat]} />
                <span>{CATEGORY_LABELS[cat] ?? cat}</span>
              </label>
              <span class="pc-count">{count.item_count} item(s) · {formatBytes(count.total_bytes)}</span>
            </li>
          {/each}
        </ul>
      {/if}

      <div class="pc-actions">
        <button data-testid="privacy-change-window" onclick={() => (phase = "choose")} class="pc-secondary">Change Window</button>
        {#if populatedEntries.length > 0}
          <button
            data-testid="privacy-execute"
            onclick={runExecute}
            disabled={selectedCategoryCount === 0}
            class="pc-primary"
          >
            Snapshot &amp; Clean Up
          </button>
        {/if}
      </div>
    </div>
  {:else if phase === "done" && executionResult}
    <div class="pc-card">
      <h2 class="pc-heading">{executionResult.verified_clean ? "All clear" : "Cleanup complete"}</h2>
      <p class="pc-sub">
        Removed {executionResult.removed_count} item(s) · Quarantined {executionResult.quarantined_count} item(s) in encrypted 30-day vault.
      </p>
      <p class="pc-meta">Safety snapshot ID: <code>{executionResult.snapshot_id}</code></p>

      {#if executionResult.vault_tokens.length > 0}
        <div class="pc-vault-list">
          <p class="pc-meta">Quarantined items (restore by token):</p>
          {#each executionResult.vault_tokens as tok, i}
            <div class="pc-row">
              <code>{tok.slice(0, 12)}…</code>
              <button
                data-testid={`privacy-restore-${i}`}
                onclick={() => restoreToken(tok)}
                disabled={Boolean(restoringTokens[tok])}
                class="pc-secondary"
              >
                {restoringTokens[tok] ? "Restoring..." : "Restore"}
              </button>
            </div>
          {/each}
        </div>
      {/if}

      <div class="pc-actions">
        <button data-testid="privacy-run-another" onclick={() => (phase = "choose")} class="pc-secondary">Run Another Check</button>
        <button data-testid="privacy-done" onclick={onBack} class="pc-primary">Done</button>
      </div>
    </div>
  {/if}

  {#if (vaultSummary && vaultSummary.total_items > 0) || persistedVaultItems.length > 0}
    <div class="pc-card pc-vault-box" data-testid="privacy-vault-summary">
      <h3 class="pc-heading-sm">Encrypted Quarantine Vault (30-day retention)</h3>
      <p class="pc-meta">
        {vaultSummary?.total_items ?? persistedVaultItems.length} item(s) currently stored encrypted.
      </p>
      {#if phase !== "done" && persistedVaultItems.length > 0}
        <div class="pc-vault-list" data-testid="privacy-vault-entries">
          <p class="pc-meta">Persisted quarantined items (counts &amp; opaque tokens only — zero file names):</p>
          {#each persistedVaultItems as item, i (item.token)}
            <div class="pc-row">
              <div class="pc-vault-item-meta">
                <code>{item.token.slice(0, 12)}…</code>
                {#if item.category}
                  <span class="pc-count">
                    {CATEGORY_LABELS[item.category] ?? item.category}
                    {#if typeof item.size_bytes === "number"} · {formatBytes(item.size_bytes)}{/if}
                    {#if item.quarantined_at} · {formatVaultTimestamp(item.quarantined_at)}{/if}
                  </span>
                {/if}
              </div>
              <button
                data-testid={`privacy-vault-restore-${i}`}
                onclick={() => restoreToken(item.token)}
                disabled={Boolean(restoringTokens[item.token])}
                class="pc-secondary"
              >
                {restoringTokens[item.token] ? "Restoring..." : "Restore"}
              </button>
            </div>
          {/each}
        </div>
      {/if}
    </div>
  {/if}
</div>

<style>
  .pc-screen {
    min-height: 100vh;
    padding: 20px;
    background: #0d1520;
    color: #e2e8f0;
    font-family: system-ui, -apple-system, sans-serif;
  }
  .pc-header {
    display: flex;
    align-items: center;
    gap: 12px;
    margin-bottom: 12px;
  }
  .pc-back {
    background: transparent;
    border: 1px solid #334155;
    color: #cbd5e1;
    border-radius: 8px;
    padding: 6px 12px;
    cursor: pointer;
  }
  .pc-title {
    margin: 0;
    font-size: 20px;
    font-weight: 700;
  }
  .pc-lead {
    color: #94a3b8;
    font-size: 14px;
    line-height: 1.5;
    margin: 0 0 16px;
  }
  .pc-card {
    background: #131f30;
    border: 1px solid #1e293b;
    border-radius: 12px;
    padding: 16px;
    margin-bottom: 14px;
  }
  .pc-heading {
    margin: 0 0 10px;
    font-size: 16px;
    font-weight: 600;
  }
  .pc-heading-sm {
    margin: 0 0 6px;
    font-size: 14px;
    font-weight: 600;
  }
  .pc-sub, .pc-meta, .pc-empty {
    color: #94a3b8;
    font-size: 13px;
    margin: 0 0 12px;
  }
  .pc-windows {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-bottom: 14px;
  }
  .pc-chip {
    background: #0f172a;
    border: 1px solid #334155;
    color: #e2e8f0;
    border-radius: 999px;
    padding: 8px 14px;
    cursor: pointer;
    font-size: 13px;
  }
  .pc-chip.active {
    background: #0f766e;
    border-color: #14b8a6;
    color: #ffffff;
  }
  .pc-optin {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 13px;
    color: #cbd5e1;
    margin-bottom: 16px;
  }
  .pc-list {
    list-style: none;
    padding: 0;
    margin: 0 0 14px;
  }
  .pc-row {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 8px 0;
    border-bottom: 1px solid #1e293b;
    gap: 8px;
  }
  .pc-row-label {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 14px;
  }
  .pc-count {
    color: #94a3b8;
    font-size: 13px;
  }
  .pc-actions {
    display: flex;
    gap: 10px;
    justify-content: flex-end;
  }
  .pc-primary {
    background: #10b981;
    color: #052e16;
    font-weight: 600;
    border: none;
    border-radius: 8px;
    padding: 10px 16px;
    cursor: pointer;
  }
  .pc-secondary {
    background: transparent;
    color: #cbd5e1;
    border: 1px solid #334155;
    border-radius: 8px;
    padding: 8px 14px;
    cursor: pointer;
  }
  .pc-alert {
    padding: 10px 12px;
    border-radius: 8px;
    font-size: 13px;
    margin-bottom: 12px;
  }
  .pc-alert-err {
    background: rgba(239, 68, 68, 0.15);
    border: 1px solid #ef4444;
    color: #fecaca;
  }
  .pc-alert-ok {
    background: rgba(16, 185, 129, 0.15);
    border: 1px solid #10b981;
    color: #a7f3d0;
  }
  .pc-center {
    text-align: center;
    padding: 28px 16px;
  }
  .pc-status {
    margin: 0;
    font-size: 15px;
    color: #e2e8f0;
  }
  .pc-vault-list {
    margin: 12px 0;
  }
</style>
