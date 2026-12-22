<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";
  import { permissions } from "$lib/stores/permissions.svelte";
  import { humanizeFixError } from "$lib/humanize";
  import {
    BACKUP_SCOPE_OPTIONS,
    defaultBackupScope,
    isBackupScope,
    type BackupScope,
  } from "$lib/fixflow";

  let { onBack }: { onBack: () => void } = $props();

  type DFState = "home" | "searching" | "preview" | "fixing" | "done" | "error";

  let state = $state<DFState>("home");
  let description = $state("");
  let previewResult = $state<any>(null);
  let aiProposal = $state<any>(null);
  let aiLoading = $state(false);
  let fixResult = $state<any>(null);
  let errorMsg = $state("");
  let undoHandle = $state<string | null>(null);
  let changedPaths = $state<string[]>([]);
  let undoing = $state(false);
  let undone = $state(false);
  let undoError = $state("");
  let selectedBackupScope = $state<BackupScope>("targeted_files");

  // A stable problem_id for this session (refreshed each attempt).
  let problemId = $state(generateId());
  // Monotonic token invalidated by reset() so cancelled in-flight IPC calls
  // cannot overwrite a new session.
  let requestSeq = 0;

  function generateId(): string {
    return "df-" + Math.random().toString(36).slice(2, 10);
  }

  function parseSymptoms(text: string): string[] {
    const parts = text
      .split(/[.,\n]+/)
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
    return parts.length > 0 ? parts : [text.trim()];
  }

  // Step 1: Dry-run discovery (changes nothing on disk; shows matched certified
  // fix or AI fallback so the user explicitly approves before any mutation).
  async function handleSearch() {
    if (!description.trim()) return;
    const seq = ++requestSeq;

    state = "searching";
    errorMsg = "";
    previewResult = null;
    aiProposal = null;
    fixResult = null;
    undoHandle = null;
    changedPaths = [];
    undone = false;
    undoError = "";

    try {
      const symptoms = parseSymptoms(description);
      const resp = await invoke("discover_and_fix", {
        problemId,
        symptoms,
        title: description.slice(0, 120),
        dryRun: true,
      }) as any;
      if (seq !== requestSeq) return;

      previewResult = resp?.result ?? resp;
      selectedBackupScope = isBackupScope(previewResult?.backup_scope)
        ? previewResult.backup_scope
        : defaultBackupScope(previewResult);
      state = "preview";
    } catch (e: any) {
      if (seq !== requestSeq) return;
      errorMsg = humanizeFixError(e) ?? "Something went wrong. Nothing was changed.";
      state = "error";
    }
  }

  // Step 2a: Apply the matched certified JFX package after explicit approval.
  async function handleApplyCertified() {
    const seq = ++requestSeq;
    state = "fixing";
    errorMsg = "";
    try {
      const symptoms = parseSymptoms(description);
      const applyProblemId = generateId();
      const resp = await invoke("discover_and_fix", {
        problemId: applyProblemId,
        symptoms,
        title: description.slice(0, 120),
        dryRun: false,
        backupScope: selectedBackupScope,
        fixPackageId: previewResult?.fix_package_id ?? null,
      }) as any;
      if (seq !== requestSeq) return;

      const result = resp?.result ?? resp;
      fixResult = result;
      const exec = result?.execution ?? {};
      undoHandle = typeof exec?.undo_handle === "string" && exec.undo_handle.trim()
        ? exec.undo_handle
        : null;
      changedPaths = Array.isArray(exec?.changed_paths) ? exec.changed_paths : [];

      if (result?.outcome === "executed" && exec?.status && exec.status !== "Success") {
        errorMsg = exec?.error
          ? humanizeFixError(exec.error) ?? exec.error
          : (exec.rolled_back
            ? "The fix didn't finish, so we automatically restored your backup."
            : "The certified fix did not complete cleanly.");
        state = "error";
        return;
      }
      state = "done";
    } catch (e: any) {
      if (seq !== requestSeq) return;
      errorMsg = humanizeFixError(e) ?? "Something went wrong. Nothing was changed.";
      state = "error";
    }
  }

  // Step 2b: When no certified package matched, ask the AI pipeline for a
  // validated candidate plan to preview before applying.
  async function handleProposeAi() {
    const seq = ++requestSeq;
    aiLoading = true;
    errorMsg = "";
    try {
      const symptoms = parseSymptoms(description);
      const resp = await invoke("propose_fix", {
        problemId,
        title: description.slice(0, 120),
        description: description.trim(),
        category: "other",
        evidence: symptoms,
        fixPackageId: null,
      }) as any;
      if (seq !== requestSeq) return;
      const result = resp?.result ?? resp;
      if (result?.actionable === false) {
        errorMsg = result?.no_fix_reason ?? "We don't have a safe, tested fix for this yet. Nothing was changed.";
        state = "error";
      } else {
        aiProposal = result;
        selectedBackupScope = defaultBackupScope(result);
      }
    } catch (e: any) {
      if (seq !== requestSeq) return;
      errorMsg = humanizeFixError(e) ?? "Could not generate a safe AI fix plan. Nothing was changed.";
      state = "error";
    } finally {
      if (seq === requestSeq) {
        aiLoading = false;
      }
    }
  }

  // Step 2c: Apply the previewed AI candidate plan after explicit approval.
  async function handleApplyAi() {
    if (!aiProposal?.consent_token) return;
    const seq = ++requestSeq;
    state = "fixing";
    errorMsg = "";
    try {
      const symptoms = parseSymptoms(description);
      const resp = await invoke("approve_and_execute_fix", {
        problemId,
        consentToken: aiProposal.consent_token,
        title: description.slice(0, 120),
        description: description.trim(),
        category: "other",
        evidence: symptoms,
        fixPackageId: aiProposal.fix_package_id ?? null,
        backupScope: selectedBackupScope,
      }) as any;
      if (seq !== requestSeq) return;
      const result = resp?.result ?? resp ?? {};
      undoHandle = typeof result?.snapshot_name === "string" && result.snapshot_name.trim()
        ? result.snapshot_name
        : null;
      changedPaths = Array.isArray(result?.changed_paths) ? result.changed_paths : [];
      if (!result?.success) {
        errorMsg = humanizeFixError(result?.error) ?? result?.error ?? "The fix did not complete. Nothing was changed.";
        state = "error";
        return;
      }
      fixResult = {
        outcome: "executed",
        fix_package_id: aiProposal.fix_package_id ?? "AI-generated JFX plan",
      };
      state = "done";
    } catch (e: any) {
      if (seq !== requestSeq) return;
      errorMsg = humanizeFixError(e) ?? "Something went wrong. Nothing was changed.";
      state = "error";
    }
  }

  async function handleUndo() {
    if (!undoHandle || undoing) return;
    const seq = ++requestSeq;
    undoing = true;
    undoError = "";
    try {
      const resp = await invoke("rollback_fix", {
        snapshotName: undoHandle,
        changedPaths,
      }) as any;
      if (seq !== requestSeq) return;
      const result = resp?.result ?? resp ?? {};
      if (result?.success) {
        undone = true;
      } else {
        undoError = typeof result?.message === "string" ? result.message : "Could not restore backup.";
      }
    } catch (e: any) {
      if (seq !== requestSeq) return;
      undoError = String(e?.message ?? e);
    } finally {
      if (seq === requestSeq) {
        undoing = false;
      }
    }
  }

  function reset() {
    requestSeq++;
    state = "home";
    description = "";
    previewResult = null;
    aiProposal = null;
    aiLoading = false;
    fixResult = null;
    errorMsg = "";
    undoHandle = null;
    changedPaths = [];
    undoing = false;
    undone = false;
    undoError = "";
    selectedBackupScope = "targeted_files";
    problemId = generateId();
  }

  function outcomeLabel(outcome: string | undefined): string {
    if (outcome === "executed") return "Fix applied";
    if (outcome === "llm_fallback") return "No certified fix found — AI fallback suggested";
    return outcome ?? "Completed";
  }

  const activeProposal = $derived(aiProposal ?? previewResult);
  const backupRecommendation = $derived(activeProposal?.backup_recommendation ?? null);
  const malwareRisk = $derived(backupRecommendation?.malware_risk === true);
</script>

{#snippet backupScopePicker()}
  <fieldset class="df-backup-scope" data-testid="discover-fix-backup-scope">
    <legend class="df-backup-legend">Backup option before fixing</legend>
    {#if malwareRisk}
      <div class="df-backup-malware-notice" data-testid="discover-fix-malware-backup-notice">
        <strong>Malware-safe default:</strong>
        {backupRecommendation?.reason ?? "We recommend skipping a whole-machine backup so suspected malware or adware is not saved into your restore points."}
      </div>
    {/if}
    <div class="df-backup-options">
      {#each BACKUP_SCOPE_OPTIONS as option (option.value)}
        <label class="df-backup-option" class:selected={selectedBackupScope === option.value}>
          <input
            type="radio"
            name="discover-fix-backup-scope"
            data-testid={`discover-fix-backup-scope-${option.value}`}
            value={option.value}
            checked={selectedBackupScope === option.value}
            onchange={() => (selectedBackupScope = option.value)}
          />
          <span class="df-backup-body">
            <span class="df-backup-label">
              {option.label}
              {#if backupRecommendation?.recommended_scope === option.value}
                <span class="df-backup-rec-pill" data-testid="discover-fix-backup-recommended">Recommended</span>
              {/if}
            </span>
            <span class="df-backup-desc">{option.description}</span>
          </span>
        </label>
      {/each}
    </div>
    {#if malwareRisk && selectedBackupScope !== "skip_malware_safe"}
      <p class="df-backup-override-warning" data-testid="discover-fix-malware-override-warning">
        {#if selectedBackupScope === "full_machine"}
          Warning: creating a whole-machine restore point while malware or adware is present may preserve the infection inside your system backups.
        {:else}
          Warning: backing up affected files during a malware or adware cleanup may copy suspected threats into your local undo folder on disk.
        {/if}
      </p>
    {/if}
  </fieldset>
{/snippet}

<div class="df-screen">
  <!-- Header -->
  <div class="df-header">
    <button data-testid="discover-fix-go-back" onclick={onBack} class="df-back" aria-label="Go back">
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
        <path d="M19 12H5M12 19l-7-7 7-7"/>
      </svg>
    </button>
    <div class="df-title">
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>
      </svg>
      Find a Certified Fix
    </div>
    <div class="df-spacer"></div>
  </div>

  {#if state === "home"}
    <div class="df-content">
      <p class="df-subtitle">
        Describe what's wrong and we'll search our certified-fix library.
      </p>

      <div class="df-input-wrap">
        <textarea data-testid="discover-fix-description"
          class="df-input"
          placeholder="e.g. My computer is slow, WiFi keeps dropping, Chrome crashes on startup…"
          bind:value={description}
          rows={4}
          maxlength={500}
        ></textarea>
        <div class="df-char-count">{description.length}/500</div>
      </div>

      <button data-testid="discover-fix-find-fix"
        onclick={handleSearch}
        class="df-fix-btn"
        disabled={!description.trim()}
      >
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M14.7 6.3a1 1 0 000 1.4l1.6 1.6a1 1 0 001.4 0l3.77-3.77a6 6 0 01-7.94 7.94l-6.91 6.91a2.12 2.12 0 01-3-3l6.91-6.91a6 6 0 017.94-7.94l-3.76 3.76z"/>
        </svg>
        Preview Fix
      </button>

      <div class="df-tip">
        <span class="df-tip-icon">&#128274;</span>
        <span>Fixes are signature-verified and previewed before running — nothing changes without your approval.</span>
      </div>
    </div>

  {:else if state === "searching"}
    <div class="df-center">
      <div class="df-spinner"></div>
      <p class="df-progress-text">Searching certified fixes...</p>
      <p class="df-progress-sub">Preview only — nothing is changed yet</p>
    </div>

  {:else if state === "preview"}
    <div class="df-center">
      {#if aiProposal}
        <p class="df-done-text">AI Fix Plan Ready</p>
        <p class="df-done-sub">{aiProposal.diagnosis}</p>
        {#if Array.isArray(aiProposal.steps) && aiProposal.steps.length > 0}
          <div class="df-tip">
            <span>{aiProposal.steps.map((s: any, i: number) => `${i + 1}. ${s.description}`).join(" · ")}</span>
          </div>
        {/if}
        {#if aiProposal.requires_admin}
          <p class="df-done-sub">
            {permissions.helperInstalled || permissions.isElevated
              ? "Requires administrator privileges (handled by helper service)."
              : permissions.platform === "windows"
                ? "Requires Windows UAC administrator approval when applied."
                : "Requires your administrator password when applied."}
          </p>
        {/if}
        {@render backupScopePicker()}
        <button data-testid="discover-fix-apply-ai" onclick={handleApplyAi} class="df-done-btn">Apply AI Fix</button>
      {:else if previewResult?.outcome === "executed" && (!previewResult?.execution?.status || previewResult.execution.status === "Success")}
        <p class="df-done-text">Certified Fix Found</p>
        {#if previewResult?.fix_package_id}
          <p class="df-done-sub">Package: {previewResult.fix_package_id}</p>
        {/if}
        {#if previewResult?.decision?.diagnosis}
          <p class="df-done-sub">{previewResult.decision.diagnosis}</p>
        {/if}
        {#if !permissions.loading && permissions.needsAdminPrompt}
          <p class="df-done-sub">
            {permissions.platform === "windows"
              ? "System repairs may prompt for Windows UAC administrator approval."
              : "System repairs may prompt for your administrator password."}
          </p>
        {/if}
        {#if !permissions.loading && permissions.platform === "macos" && !permissions.fullDiskAccess}
          <p class="df-done-sub">
            Tip: Grant Full Disk Access in System Settings so safety backups succeed on protected folders.
          </p>
        {/if}
        {@render backupScopePicker()}
        <button data-testid="discover-fix-apply" onclick={handleApplyCertified} class="df-done-btn">Apply Certified Fix</button>
      {:else}
        <p class="df-done-text">No Certified Fix Matched</p>
        <p class="df-done-sub">{previewResult?.decision?.diagnosis ?? "We didn't find a pre-built certified package for this issue."}</p>
        <button data-testid="discover-fix-propose-ai" onclick={handleProposeAi} disabled={aiLoading} class="df-done-btn">
          {aiLoading ? "Building AI Plan..." : "Try AI Fix Plan"}
        </button>
      {/if}
      <button data-testid="discover-fix-cancel" onclick={reset} class="df-retry-btn">Cancel</button>
    </div>

  {:else if state === "fixing"}
    <div class="df-center">
      <div class="df-spinner"></div>
      <p class="df-progress-text">Applying fix...</p>
      <p class="df-progress-sub">We create a backup first, just in case</p>
    </div>

  {:else if state === "done"}
    <div class="df-center">
      <div class="df-done-icon">&#10003;</div>
      <p class="df-done-text">{undone ? "Fix undone" : outcomeLabel(fixResult?.outcome)}</p>
      {#if undone}
        <p class="df-done-sub">Your backup has been restored.</p>
      {:else if fixResult?.fix_package_id}
        <p class="df-done-sub">Package: {fixResult.fix_package_id}</p>
      {/if}
      {#if undoError}
        <p class="df-error-text">{undoError}</p>
      {/if}
      {#if undoHandle && !undone}
        <button data-testid="discover-fix-undo" onclick={handleUndo} disabled={undoing} class="df-retry-btn">
          {undoing ? "Undoing..." : "Undo Fix"}
        </button>
      {/if}
      <button data-testid="discover-fix-done" onclick={reset} class="df-done-btn">Done</button>
    </div>

  {:else if state === "error"}
    <div class="df-center">
      <div class="df-error-icon">&#9888;</div>
      <p class="df-error-text">{undone ? "Fix undone — backup restored." : errorMsg}</p>
      {#if undoError}
        <p class="df-error-text">{undoError}</p>
      {/if}
      {#if undoHandle && !undone}
        <button data-testid="discover-fix-undo-error" onclick={handleUndo} disabled={undoing} class="df-retry-btn">
          {undoing ? "Undoing..." : "Undo Fix"}
        </button>
      {/if}
      <button data-testid="discover-fix-try-again" onclick={reset} class="df-retry-btn">Try Again</button>
    </div>
  {/if}
</div>

<style>
  .df-screen {
    min-height: 100vh;
    display: flex;
    flex-direction: column;
    background: linear-gradient(160deg, #0d1b2a 0%, #1a2744 40%, #0f3460 100%);
  }

  .df-header {
    display: flex;
    align-items: center;
    padding: 16px 20px;
    gap: 12px;
  }

  .df-back {
    padding: 8px;
    border: none;
    background: rgba(255,255,255,0.08);
    color: rgba(255,255,255,0.7);
    cursor: pointer;
    border-radius: 10px;
    transition: all 0.2s;
    display: flex;
    align-items: center;
  }
  .df-back:hover {
    background: rgba(255,255,255,0.15);
    color: white;
  }

  .df-title {
    font-size: 18px;
    font-weight: 700;
    color: white;
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .df-spacer { flex: 1; }

  .df-content {
    flex: 1;
    display: flex;
    flex-direction: column;
    padding: 8px 20px 24px;
    gap: 16px;
  }

  .df-subtitle {
    font-size: 14px;
    color: rgba(255,255,255,0.55);
    line-height: 1.5;
    margin: 4px 0;
  }

  .df-input-wrap {
    position: relative;
  }

  .df-input {
    width: 100%;
    box-sizing: border-box;
    padding: 14px 16px;
    background: rgba(255,255,255,0.06);
    border: 1px solid rgba(255,255,255,0.12);
    border-radius: 14px;
    color: white;
    font-size: 14px;
    line-height: 1.5;
    resize: none;
    font-family: inherit;
    transition: border-color 0.2s;
  }
  .df-input::placeholder {
    color: rgba(255,255,255,0.3);
  }
  .df-input:focus {
    outline: none;
    border-color: rgba(0, 198, 255, 0.4);
  }

  .df-char-count {
    position: absolute;
    bottom: 10px;
    right: 14px;
    font-size: 11px;
    color: rgba(255,255,255,0.25);
  }

  .df-fix-btn {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 10px;
    padding: 16px 24px;
    border: none;
    border-radius: 14px;
    font-size: 16px;
    font-weight: 700;
    color: white;
    cursor: pointer;
    background: linear-gradient(135deg, #00c6ff, #0072ff);
    box-shadow: 0 4px 20px rgba(0, 114, 255, 0.3);
    transition: all 0.2s;
    width: 100%;
  }
  .df-fix-btn:hover:not(:disabled) {
    box-shadow: 0 6px 28px rgba(0, 114, 255, 0.45);
    transform: translateY(-1px);
  }
  .df-fix-btn:disabled {
    opacity: 0.4;
    cursor: not-allowed;
    transform: none;
  }

  .df-tip {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    padding: 10px 14px;
    background: rgba(255,255,255,0.04);
    border-radius: 10px;
    font-size: 12px;
    color: rgba(255,255,255,0.35);
    line-height: 1.5;
    margin-top: auto;
  }
  .df-tip-icon { font-size: 14px; flex-shrink: 0; }

  /* Shared center layout for loading/done/error */
  .df-center {
    flex: 1;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    padding: 24px;
    gap: 16px;
  }

  .df-spinner {
    width: 48px;
    height: 48px;
    border: 4px solid rgba(0, 198, 255, 0.2);
    border-top-color: #00c6ff;
    border-radius: 50%;
    animation: spin 1s linear infinite;
  }
  @keyframes spin {
    to { transform: rotate(360deg); }
  }

  .df-progress-text {
    font-size: 18px;
    font-weight: 700;
    color: white;
    text-align: center;
  }
  .df-progress-sub {
    font-size: 13px;
    color: rgba(255,255,255,0.4);
  }

  .df-done-icon {
    width: 72px;
    height: 72px;
    border-radius: 50%;
    background: linear-gradient(135deg, #00c6ff, #0072ff);
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 36px;
    color: white;
    box-shadow: 0 8px 32px rgba(0, 114, 255, 0.3);
  }
  .df-done-text {
    font-size: 20px;
    font-weight: 800;
    color: white;
    text-align: center;
  }
  .df-done-sub {
    font-size: 13px;
    color: rgba(255,255,255,0.65);
    text-align: center;
    max-width: 340px;
    line-height: 1.5;
    overflow-wrap: break-word;
  }
  .df-done-btn {
    padding: 14px 48px;
    border: none;
    border-radius: 14px;
    font-size: 16px;
    font-weight: 700;
    color: white;
    cursor: pointer;
    background: linear-gradient(135deg, #00c6ff, #0072ff);
    box-shadow: 0 4px 20px rgba(0, 114, 255, 0.3);
    transition: all 0.2s;
    margin-top: 8px;
  }
  .df-done-btn:hover {
    box-shadow: 0 6px 28px rgba(0, 114, 255, 0.4);
    transform: translateY(-1px);
  }

  .df-error-icon {
    font-size: 48px;
    color: #FFB347;
  }
  .df-error-text {
    font-size: 14px;
    color: rgba(255,255,255,0.7);
    text-align: center;
    max-width: 300px;
    line-height: 1.5;
  }
  .df-retry-btn {
    padding: 12px 36px;
    border: 2px solid rgba(255, 179, 71, 0.3);
    border-radius: 12px;
    font-size: 15px;
    font-weight: 600;
    color: #FFB347;
    cursor: pointer;
    background: rgba(255, 179, 71, 0.1);
    transition: all 0.2s;
  }
  .df-retry-btn:hover {
    background: rgba(255, 179, 71, 0.2);
    border-color: rgba(255, 179, 71, 0.5);
  }

  .df-backup-scope {
    width: 100%;
    max-width: 360px;
    border: 1px solid rgba(255, 255, 255, 0.12);
    border-radius: 12px;
    padding: 12px;
    background: rgba(255, 255, 255, 0.04);
    text-align: left;
  }
  .df-backup-legend {
    font-size: 11px;
    font-weight: 700;
    color: rgba(255, 255, 255, 0.65);
    padding: 0 6px;
    text-transform: uppercase;
    letter-spacing: 0.4px;
  }
  .df-backup-options {
    display: flex;
    flex-direction: column;
    gap: 8px;
    margin-top: 6px;
  }
  .df-backup-option {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    padding: 8px 10px;
    border-radius: 8px;
    border: 1px solid rgba(255, 255, 255, 0.08);
    background: rgba(255, 255, 255, 0.03);
    cursor: pointer;
  }
  .df-backup-option.selected {
    border-color: rgba(0, 198, 255, 0.45);
    background: rgba(0, 198, 255, 0.08);
  }
  .df-backup-option input[type="radio"] {
    margin-top: 2px;
    accent-color: #00c6ff;
  }
  .df-backup-body {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .df-backup-label {
    font-size: 12px;
    font-weight: 600;
    color: white;
  }
  .df-backup-desc {
    font-size: 11px;
    color: rgba(255, 255, 255, 0.5);
    line-height: 1.4;
  }
  .df-backup-malware-notice {
    font-size: 11px;
    color: #fbd38d;
    background: rgba(237, 137, 54, 0.14);
    border: 1px solid rgba(237, 137, 54, 0.35);
    border-radius: 8px;
    padding: 8px 10px;
    margin: 6px 0;
    line-height: 1.45;
  }
  .df-backup-rec-pill {
    display: inline-block;
    margin-left: 6px;
    padding: 1px 6px;
    border-radius: 999px;
    font-size: 10px;
    font-weight: 700;
    color: #68d391;
    background: rgba(72, 187, 120, 0.18);
    border: 1px solid rgba(72, 187, 120, 0.35);
  }
  .df-backup-override-warning {
    font-size: 11px;
    color: #feb2b2;
    background: rgba(245, 101, 101, 0.14);
    border: 1px solid rgba(245, 101, 101, 0.35);
    border-radius: 8px;
    padding: 8px 10px;
    margin: 8px 0 0;
    line-height: 1.45;
  }
</style>
