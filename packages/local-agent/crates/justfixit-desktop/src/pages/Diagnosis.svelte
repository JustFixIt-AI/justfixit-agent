<script lang="ts">
  import { onDestroy } from "svelte";
  import { diagnosis } from "$lib/stores/diagnosis.svelte";
  import { knowledge } from "$lib/stores/knowledge.svelte";
  import { permissions } from "$lib/stores/permissions.svelte";
  import { humanizeFixError } from "$lib/humanize";
  import { fixAllCandidates, runFixAll } from "$lib/fixflow";
  import { plural, summarizeLastScan } from "$lib/knowledge";
  import ProblemCard from "../components/ProblemCard.svelte";

  let { onBack }: { onBack: () => void } = $props();
  let fixingAll = $state(false);
  let showBatchConsent = $state(false);
  let batchAbort: AbortController | null = null;

  let showChecked = $state(false);

  const unfixedCount = $derived(fixAllCandidates(diagnosis.problems).length);
  const checked = $derived(summarizeLastScan(knowledge.status?.last_scan));

  $effect(() => {
    if (diagnosis.state === "results") knowledge.load();
  });

  function cancelBatch() {
    batchAbort?.abort();
    batchAbort = null;
  }

  onDestroy(() => {
    cancelBatch();
  });

  function handleFixAllClick() {
    showBatchConsent = true;
  }

  async function handleFixAllConfirm() {
    showBatchConsent = false;
    cancelBatch();
    const controller = new AbortController();
    batchAbort = controller;
    fixingAll = true;
    try {
      await runFixAll(diagnosis, { signal: controller.signal });
    } finally {
      if (batchAbort === controller) {
        batchAbort = null;
      }
      fixingAll = false;
    }
  }

  function handleBack() {
    cancelBatch();
    onBack();
  }

  function handleDone() {
    cancelBatch();
    diagnosis.reset();
    onBack();
  }

  function handleWindowKeydown(e: KeyboardEvent) {
    if (showBatchConsent && e.key === "Escape") {
      showBatchConsent = false;
    }
  }
</script>

<svelte:window onkeydown={handleWindowKeydown} />

{#snippet whatWasChecked()}
  {#if checked}
    <div class="checked" data-testid="diagnosis-checked">
      <p class="checked-line">
        <span class="checked-label">What was checked:</span>
        {plural(checked.reviewed, "system message", "system messages")} reviewed
        &middot; {checked.normal.toLocaleString("en-US")} recognized as normal
        {#if checked.noisy.length > 0}
          &middot; {plural(checked.noisy.length, "busy but healthy app", "busy but healthy apps")}
        {/if}
      </p>
      {#if checked.noisy.length > 0}
        <button data-testid="diagnosis-checked-details" class="checked-toggle" aria-expanded={showChecked} onclick={() => showChecked = !showChecked}>
          {showChecked ? "Hide the list" : "Show which apps"}
        </button>
        {#if showChecked}
          <ul class="checked-list" data-testid="diagnosis-checked-list">
            {#each checked.noisy as app (app.process)}
              <li><span class="checked-app">{app.process}</span><span>{plural(app.entries, "message", "messages")}</span></li>
            {/each}
          </ul>
        {/if}
      {/if}
    </div>
  {/if}
{/snippet}

<div class="screen">
  {#if diagnosis.state === "diagnosing"}
    <div class="center-content">
      <div class="spinner"></div>
      <p class="scan-title">Scanning your computer...</p>
      <p class="scan-sub">Checking crash reports, system logs, services, and more</p>
    </div>

  {:else if diagnosis.state === "results"}
    <div class="results-header">
      <h1 class="results-title">
        {#if diagnosis.problems.length === 0}
          All Clear!
        {:else}
          Found {diagnosis.problems.length} Issue{diagnosis.problems.length > 1 ? "s" : ""}
        {/if}
      </h1>
      <button data-testid="diagnosis-back" onclick={handleBack} class="back-btn">Back</button>
    </div>

    {#if diagnosis.problems.length === 0}
      <div class="center-content">
        <div class="check-icon">
          <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <path d="M22 11.08V12a10 10 0 11-5.93-9.14" />
            <polyline points="22 4 12 14.01 9 11.01" />
          </svg>
        </div>
        <p class="all-clear">Your computer looks healthy. No issues found.</p>
        {@render whatWasChecked()}
        <button data-testid="diagnosis-done" onclick={handleDone} class="done-btn">Done</button>
      </div>
    {:else}
      <div class="issues-list">
        {#each diagnosis.problems as problem (problem.id)}
          <ProblemCard {problem} />
        {/each}
        {@render whatWasChecked()}
      </div>

      <div class="bottom-actions">
        {#if unfixedCount > 1}
          <button data-testid="diagnosis-fix-all-header"
            onclick={handleFixAllClick}
            disabled={fixingAll || diagnosis.proposalLoading}
            class="fix-all-btn"
          >
            {#if fixingAll}
              Fixing all...
            {:else}
              Fix All ({unfixedCount})
            {/if}
          </button>
        {/if}
        <button data-testid="diagnosis-done-2" onclick={handleDone} class="done-btn">Done</button>
      </div>

      {#if showBatchConsent}
        <div class="consent-overlay">
          <button
            type="button"
            class="consent-backdrop"
            aria-label="Close confirmation dialog"
            onclick={() => showBatchConsent = false}
          ></button>
          <div class="consent-dialog" role="dialog" aria-modal="true" aria-labelledby="batch-consent-title" tabindex="-1">
            <h3 id="batch-consent-title" class="consent-title">Fix all {unfixedCount} issues?</h3>
            <p class="consent-body">
              Each fix uses its safe recommended backup option (backing up affected files or creating a restore point, while skipping whole-machine backups on malware/security cleanups so threats aren't archived). You can undo supported fixes afterward.
              {#if !permissions.loading && permissions.needsAdminPrompt}
                {permissions.platform === "windows"
                  ? " System repairs may ask for Windows User Account Control (UAC) approval."
                  : " System repairs may ask for your administrator password."}
              {/if}
            </p>
            <div class="consent-actions">
              <button data-testid="diagnosis-cancel" onclick={() => showBatchConsent = false} class="consent-cancel">Cancel</button>
              <button data-testid="diagnosis-fix-all" onclick={handleFixAllConfirm} class="consent-confirm">Fix All</button>
            </div>
          </div>
        </div>
      {/if}
    {/if}

  {:else if diagnosis.state === "executing"}
    <div class="center-content">
      <div class="spinner"></div>
      <p class="scan-title">Fixing the problem...</p>
      {#if diagnosis.executionStepTotal > 0}
        <div class="step-progress">
          <p class="step-counter">Step {diagnosis.executionStepCurrent} of {diagnosis.executionStepTotal}</p>
          <div class="progress-bar-track">
            <div
              class="progress-bar-fill"
              style="width: {Math.round((diagnosis.executionStepCurrent / diagnosis.executionStepTotal) * 100)}%"
            ></div>
          </div>
          <p class="step-label">{diagnosis.executionStepLabel}</p>
        </div>
      {:else}
        <p class="scan-sub">Please wait while we work on it...</p>
      {/if}
    </div>

  {:else if diagnosis.state === "error"}
    <div class="center-content">
      <div class="error-icon">!</div>
      <p class="error-title">Something went wrong</p>
      <p class="scan-sub">{diagnosis.error ? (humanizeFixError(diagnosis.error) ?? "We ran into an unexpected problem. Please try again.") : "We ran into an unexpected problem. Please try again."}</p>
      <button data-testid="diagnosis-go-back" onclick={onBack} class="done-btn">Go Back</button>
    </div>

  {:else}
    <!-- idle/done (and any future states): no scan in flight — bounce home.
         Prevents blank navy .screen if diagnosis is ever shown without startDiagnosis(). -->
    <div class="center-content">
      <p class="scan-title">Ready when you are</p>
      <p class="scan-sub">Start a scan from the dashboard to check your computer.</p>
      <button data-testid="diagnosis-go-back-2" onclick={onBack} class="done-btn">Go Back</button>
    </div>
  {/if}
</div>

<style>
  .screen {
    min-height: 100vh;
    display: flex;
    flex-direction: column;
    background: linear-gradient(160deg, #0a0e27 0%, #0d1b3e 40%, #0a1628 100%);
  }

  .center-content {
    flex: 1;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    padding: 40px 28px;
    gap: 12px;
  }

  .spinner {
    width: 48px;
    height: 48px;
    border: 4px solid rgba(255,255,255,0.1);
    border-top-color: #00C6FF;
    border-radius: 50%;
    animation: spin 0.8s linear infinite;
  }
  @keyframes spin { to { transform: rotate(360deg); } }

  .scan-title {
    font-size: 18px;
    font-weight: 600;
    color: white;
  }
  .scan-sub {
    font-size: 14px;
    color: rgba(255,255,255,0.5);
  }

  .results-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 20px 20px 12px;
  }
  .results-title {
    font-size: 22px;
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

  .issues-list {
    padding: 0 16px;
    display: flex;
    flex-direction: column;
    gap: 12px;
    overflow-y: auto;
    flex: 1;
  }

  .bottom-actions {
    padding: 16px 20px;
    display: flex;
    justify-content: center;
  }

  .fix-all-btn {
    padding: 12px 32px;
    border: none;
    border-radius: 10px;
    font-size: 15px;
    font-weight: 600;
    color: white;
    cursor: pointer;
    background: linear-gradient(135deg, #38A169, #276749);
    box-shadow: 0 4px 16px rgba(39, 103, 73, 0.3);
  }
  .fix-all-btn:hover { box-shadow: 0 6px 24px rgba(39, 103, 73, 0.4); }
  .fix-all-btn:disabled { opacity: 0.5; cursor: not-allowed; box-shadow: none; }

  .done-btn {
    padding: 12px 32px;
    border: none;
    border-radius: 10px;
    font-size: 15px;
    font-weight: 600;
    color: white;
    cursor: pointer;
    background: linear-gradient(135deg, #00C6FF, #0072FF);
  }
  .done-btn:hover { box-shadow: 0 2px 8px rgba(0, 114, 255, 0.3); }

  .check-icon {
    color: #68D391;
    margin-bottom: 8px;
  }
  .all-clear {
    font-size: 16px;
    color: rgba(255,255,255,0.5);
    text-align: center;
  }

  .checked {
    align-self: stretch;
    padding: 10px 12px;
    border-radius: 10px;
    background: rgba(255,255,255,0.04);
    border: 1px solid rgba(255,255,255,0.06);
    flex-shrink: 0;
  }
  .checked-line {
    font-size: 12px;
    line-height: 1.6;
    color: rgba(255,255,255,0.5);
    margin: 0;
  }
  .checked-label {
    font-weight: 600;
    color: rgba(255,255,255,0.7);
  }
  .checked-toggle {
    margin-top: 4px;
    padding: 2px 0;
    background: none;
    border: none;
    font-size: 12px;
    color: #63B3ED;
    cursor: pointer;
  }
  .checked-toggle:hover { text-decoration: underline; }
  .checked-list {
    list-style: none;
    margin: 6px 0 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 3px;
  }
  .checked-list li {
    display: flex;
    justify-content: space-between;
    gap: 12px;
    font-size: 12px;
    color: rgba(255,255,255,0.45);
  }
  .checked-app {
    color: rgba(255,255,255,0.65);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .step-progress {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 8px;
    width: 100%;
    max-width: 280px;
  }
  .step-counter {
    font-size: 15px;
    font-weight: 600;
    color: rgba(255,255,255,0.7);
  }
  .progress-bar-track {
    width: 100%;
    height: 6px;
    border-radius: 3px;
    background: rgba(255,255,255,0.1);
    overflow: hidden;
  }
  .progress-bar-fill {
    height: 100%;
    border-radius: 3px;
    background: linear-gradient(90deg, #00C6FF, #0072FF);
    transition: width 0.5s ease;
  }
  .step-label {
    font-size: 13px;
    color: rgba(255,255,255,0.45);
    text-align: center;
  }

  .error-icon {
    width: 48px;
    height: 48px;
    border-radius: 50%;
    background: rgba(254, 178, 178, 0.15);
    color: #FC8181;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 24px;
    font-weight: bold;
  }
  .error-title {
    font-size: 18px;
    font-weight: 600;
    color: #FC8181;
  }

  .consent-overlay {
    position: fixed;
    inset: 0;
    display: flex;
    align-items: center;
    justify-content: center;
    z-index: 100;
  }
  .consent-backdrop {
    position: absolute;
    inset: 0;
    border: none;
    padding: 0;
    background: rgba(0,0,0,0.6);
    backdrop-filter: blur(4px);
    cursor: default;
  }
  .consent-dialog {
    position: relative;
    z-index: 1;
    background: #1a2040;
    border: 1px solid rgba(255,255,255,0.12);
    border-radius: 16px;
    padding: 24px;
    max-width: 320px;
    width: 90%;
    box-shadow: 0 8px 32px rgba(0,0,0,0.4);
  }
  .consent-title {
    font-size: 17px;
    font-weight: 700;
    color: white;
    margin: 0 0 8px;
  }
  .consent-body {
    font-size: 13px;
    color: rgba(255,255,255,0.55);
    line-height: 1.6;
    margin: 0 0 20px;
  }
  .consent-actions {
    display: flex;
    gap: 10px;
    justify-content: flex-end;
  }
  .consent-cancel {
    padding: 10px 18px;
    border: 1px solid rgba(255,255,255,0.15);
    border-radius: 10px;
    background: rgba(255,255,255,0.06);
    color: rgba(255,255,255,0.6);
    font-size: 14px;
    font-weight: 500;
    cursor: pointer;
  }
  .consent-cancel:hover { background: rgba(255,255,255,0.1); }
  .consent-confirm {
    padding: 10px 22px;
    border: none;
    border-radius: 10px;
    font-size: 14px;
    font-weight: 600;
    color: white;
    cursor: pointer;
    background: linear-gradient(135deg, #38A169, #276749);
  }
  .consent-confirm:hover { box-shadow: 0 2px 8px rgba(39, 103, 73, 0.3); }
</style>
