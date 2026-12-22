<script lang="ts">
  import { onDestroy } from "svelte";
  import { diagnosis } from "$lib/stores/diagnosis.svelte";
  import { knowledge } from "$lib/stores/knowledge.svelte";
  import { permissions } from "$lib/stores/permissions.svelte";
  import { humanizeFixError } from "$lib/humanize";
  import {
    BACKUP_SCOPE_OPTIONS,
    backupRollbackExplanation,
    backupScopeLabel,
    executeBatchFixAll,
    fixAllCandidates,
    fixSourceLabel,
    proposeBatchFixAll,
    selectedBatchPlans,
    type BackupScope,
    type BatchCandidatePlan,
  } from "$lib/fixflow";
  import { plural, summarizeLastScan } from "$lib/knowledge";
  import ProblemCard from "../components/ProblemCard.svelte";

  let { onBack }: { onBack: () => void } = $props();
  let fixingAll = $state(false);
  let preparingBatch = $state(false);
  let showBatchConsent = $state(false);
  let batchPlans = $state<BatchCandidatePlan[]>([]);
  let batchAbort: AbortController | null = null;

  let showChecked = $state(false);

  const unfixedCount = $derived(fixAllCandidates(diagnosis.problems).length);
  const checked = $derived(summarizeLastScan(knowledge.status?.last_scan));
  const readyBatchPlans = $derived(batchPlans.filter((item) => item.status === "ready"));
  const failedBatchPlans = $derived(batchPlans.filter((item) => item.status !== "ready"));
  const selectedBatchCount = $derived(selectedBatchPlans(batchPlans).length);
  const allReadySelected = $derived(
    readyBatchPlans.length > 0 && readyBatchPlans.every((item) => item.selected),
  );

  $effect(() => {
    if (diagnosis.state === "results") knowledge.load();
  });

  function cancelBatch() {
    batchAbort?.abort();
    batchAbort = null;
  }

  function closeBatchConsent() {
    showBatchConsent = false;
    batchPlans = [];
  }

  onDestroy(() => {
    cancelBatch();
  });

  async function handleFixAllClick() {
    if (preparingBatch || fixingAll) return;
    cancelBatch();
    diagnosis.dismissProposal();
    const controller = new AbortController();
    batchAbort = controller;
    preparingBatch = true;
    batchPlans = [];
    try {
      const plans = await proposeBatchFixAll(diagnosis, { signal: controller.signal });
      if (controller.signal.aborted) return;
      batchPlans = plans;
      showBatchConsent = true;
    } finally {
      if (batchAbort === controller) {
        batchAbort = null;
      }
      preparingBatch = false;
    }
  }

  function toggleBatchItem(problemId: string, selected: boolean) {
    batchPlans = batchPlans.map((item) =>
      item.problem.id === problemId ? { ...item, selected } : item,
    );
  }

  function updateBatchBackupScope(problemId: string, backupScope: BackupScope) {
    batchPlans = batchPlans.map((item) =>
      item.problem.id === problemId ? { ...item, backupScope } : item,
    );
  }

  function toggleSelectAllReady() {
    const next = !allReadySelected;
    batchPlans = batchPlans.map((item) =>
      item.status === "ready" ? { ...item, selected: next } : item,
    );
  }

  async function handleFixAllConfirm() {
    const approved = selectedBatchPlans(batchPlans);
    if (approved.length === 0) return;
    closeBatchConsent();
    cancelBatch();
    const controller = new AbortController();
    batchAbort = controller;
    fixingAll = true;
    try {
      await executeBatchFixAll(diagnosis, approved, { signal: controller.signal });
    } finally {
      if (batchAbort === controller) {
        batchAbort = null;
      }
      fixingAll = false;
    }
  }

  function handleBack() {
    cancelBatch();
    closeBatchConsent();
    onBack();
  }

  function handleDone() {
    cancelBatch();
    closeBatchConsent();
    diagnosis.reset();
    onBack();
  }

  function handleWindowKeydown(e: KeyboardEvent) {
    if (showBatchConsent && e.key === "Escape") {
      closeBatchConsent();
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
            disabled={fixingAll || preparingBatch || diagnosis.proposalLoading}
            class="fix-all-btn"
          >
            {#if preparingBatch}
              Preparing plans...
            {:else if fixingAll}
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
            onclick={closeBatchConsent}
          ></button>
          <div class="consent-dialog" data-testid="batch-consent-dialog" role="dialog" aria-modal="true" aria-labelledby="batch-consent-title" tabindex="-1">
            <h3 id="batch-consent-title" class="consent-title">
              {#if readyBatchPlans.length > 0}
                Review fixes ({readyBatchPlans.length} ready)
              {:else}
                Could not prepare fixes
              {/if}
            </h3>
            <p class="consent-body">
              {#if readyBatchPlans.length > 0}
                Review each proposed fix plan below and check the fixes you want to run. Only checked items will execute with their reviewed consent tokens.
              {:else}
                No candidate issues returned an actionable fix plan. Nothing was changed.
              {/if}
              {#if !permissions.loading && permissions.needsAdminPrompt}
                {permissions.platform === "windows"
                  ? " System repairs may ask for Windows User Account Control (UAC) approval."
                  : " System repairs may ask for your administrator password."}
              {/if}
            </p>

            {#if readyBatchPlans.length > 0}
              <div class="batch-toolbar">
                <button
                  type="button"
                  class="batch-select-all"
                  data-testid="batch-consent-select-all"
                  onclick={toggleSelectAllReady}
                >
                  {allReadySelected ? "Clear all" : `Select all (${readyBatchPlans.length})`}
                </button>
                <span class="batch-selected-count">{selectedBatchCount} selected</span>
              </div>

              <div class="batch-list" data-testid="batch-consent-list">
                {#each readyBatchPlans as item (item.problem.id)}
                  {#if item.proposal}
                    <div class="batch-item" class:is-selected={item.selected} data-testid={`batch-consent-item-${item.problem.id}`}>
                      <label class="batch-item-header">
                        <input
                          type="checkbox"
                          data-testid={`batch-consent-checkbox-${item.problem.id}`}
                          checked={item.selected}
                          onchange={(e) => toggleBatchItem(item.problem.id, e.currentTarget.checked)}
                        />
                        <span class="batch-item-title">{item.problem.title}</span>
                        <span
                          class="batch-risk-badge"
                          data-testid={`batch-consent-risk-${item.problem.id}`}
                          data-risk={item.proposal.risk_level}
                        >
                          {item.proposal.risk_level} risk
                        </span>
                      </label>

                      <div class="batch-item-meta">
                        <span data-testid={`batch-consent-package-${item.problem.id}`}>
                          {#if item.proposal.fix_package_id}
                            Package: <code>{item.proposal.fix_package_id}</code>
                          {:else}
                            Source: {fixSourceLabel(item.proposal) ?? item.proposal.source}
                          {/if}
                        </span>
                      </div>

                      <div class="batch-backup-row">
                        <label class="batch-backup-label" for={`batch-backup-${item.problem.id}`}>
                          Backup &amp; rollback:
                        </label>
                        <select
                          id={`batch-backup-${item.problem.id}`}
                          class="batch-backup-select"
                          data-testid={`batch-consent-backup-${item.problem.id}`}
                          value={item.backupScope}
                          onchange={(e) => updateBatchBackupScope(item.problem.id, e.currentTarget.value as BackupScope)}
                        >
                          {#each BACKUP_SCOPE_OPTIONS as option (option.value)}
                            <option value={option.value}>
                              {option.label}{item.proposal.backup_recommendation?.recommended_scope === option.value ? " (Recommended)" : ""}
                            </option>
                          {/each}
                        </select>
                        <p class="batch-rollback-note">
                          {backupScopeLabel(item.backupScope)} — {backupRollbackExplanation(item.backupScope)}
                        </p>
                        {#if item.proposal.backup_recommendation?.malware_risk && item.backupScope !== "skip_malware_safe"}
                          <p class="batch-malware-warning">
                            Warning: backing up files or system snapshots during a malware/adware cleanup may preserve suspected threats.
                          </p>
                        {/if}
                      </div>

                      <div class="batch-steps" data-testid={`batch-consent-steps-${item.problem.id}`}>
                        <span class="batch-steps-heading">
                          Plan ({item.proposal.steps.length} step{item.proposal.steps.length === 1 ? "" : "s"}):
                        </span>
                        <ol class="batch-steps-list">
                          {#each item.proposal.steps as step}
                            <li>
                              <span>{step.description}</span>
                              {#if step.requires_admin}
                                <span class="batch-admin-pill">Requires admin</span>
                              {/if}
                            </li>
                          {/each}
                        </ol>
                      </div>
                    </div>
                  {/if}
                {/each}
              </div>
            {/if}

            {#if failedBatchPlans.length > 0}
              <div class="batch-failures" data-testid="batch-consent-failures">
                <p class="batch-failures-title">Could not prepare ({failedBatchPlans.length})</p>
                <p class="batch-failures-sub">
                  {readyBatchPlans.length > 0
                    ? "These issues won't be changed and won't block any fixes you approve above."
                    : "These issues could not be prepared for automatic repair."}
                </p>
                <ul class="batch-failures-list">
                  {#each failedBatchPlans as item (item.problem.id)}
                    <li data-testid={`batch-consent-failure-${item.problem.id}`}>
                      <strong>{item.problem.title}:</strong>
                      <span>{humanizeFixError(item.error ?? "") ?? item.error ?? "Could not generate a fix proposal."}</span>
                    </li>
                  {/each}
                </ul>
              </div>
            {/if}

            <div class="consent-actions">
              <button data-testid="diagnosis-cancel" onclick={closeBatchConsent} class="consent-cancel">Cancel</button>
              {#if readyBatchPlans.length > 0}
                <button
                  data-testid="diagnosis-fix-all"
                  onclick={handleFixAllConfirm}
                  disabled={selectedBatchCount === 0}
                  class="consent-confirm"
                >
                  {selectedBatchCount > 0 ? `Fix Selected (${selectedBatchCount})` : "Select fixes to apply"}
                </button>
              {/if}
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
        <div class="step-progress" data-testid="diagnosis-step-progress">
          <p class="step-counter" data-testid="diagnosis-step-counter">
            Step {diagnosis.executionStepCurrent} of {diagnosis.executionStepTotal}
          </p>
          <div class="progress-bar-track">
            <div
              class="progress-bar-fill"
              data-testid="diagnosis-step-progress-bar"
              style="width: {Math.round((diagnosis.executionStepCurrent / diagnosis.executionStepTotal) * 100)}%"
            ></div>
          </div>
          <p class="step-label" data-testid="diagnosis-step-label">{diagnosis.executionStepLabel}</p>
        </div>
      {:else}
        <div class="step-progress" data-testid="diagnosis-indeterminate-progress">
          <div class="progress-bar-track">
            <div class="progress-bar-fill progress-indeterminate"></div>
          </div>
          <p class="step-label" data-testid="diagnosis-step-label">
            {diagnosis.executionStepLabel || "Applying approved fix and verifying..."}
          </p>
          <p class="scan-sub">Waiting for the repair engine to finish...</p>
        </div>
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
  .progress-indeterminate {
    width: 40%;
    animation: indeterminate 1.4s ease-in-out infinite;
  }
  @keyframes indeterminate {
    0% { transform: translateX(-100%); }
    100% { transform: translateX(350%); }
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
    max-width: 520px;
    max-height: 85vh;
    overflow-y: auto;
    width: 92%;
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
    margin: 0 0 14px;
  }
  .batch-toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 10px;
  }
  .batch-select-all {
    background: none;
    border: none;
    padding: 0;
    color: #63B3ED;
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
  }
  .batch-select-all:hover { text-decoration: underline; }
  .batch-selected-count {
    font-size: 12px;
    color: rgba(255,255,255,0.55);
  }
  .batch-list {
    display: flex;
    flex-direction: column;
    gap: 10px;
    margin-bottom: 16px;
  }
  .batch-item {
    border: 1px solid rgba(255,255,255,0.1);
    border-radius: 10px;
    background: rgba(255,255,255,0.04);
    padding: 12px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .batch-item.is-selected {
    border-color: rgba(56, 161, 105, 0.5);
    background: rgba(56, 161, 105, 0.08);
  }
  .batch-item-header {
    display: flex;
    align-items: center;
    gap: 8px;
    cursor: pointer;
  }
  .batch-item-title {
    flex: 1;
    font-size: 14px;
    font-weight: 600;
    color: white;
  }
  .batch-risk-badge {
    font-size: 11px;
    font-weight: 600;
    padding: 2px 8px;
    border-radius: 999px;
    text-transform: capitalize;
    background: #EDF2F7;
    color: #4A5568;
  }
  .batch-risk-badge[data-risk="low"] { background: #C6F6D5; color: #276749; }
  .batch-risk-badge[data-risk="medium"] { background: #FEFCBF; color: #975A16; }
  .batch-risk-badge[data-risk="high"] { background: #FED7D7; color: #9B2C2C; }
  .batch-item-meta {
    font-size: 12px;
    color: rgba(255,255,255,0.65);
  }
  .batch-item-meta code {
    font-family: monospace;
    color: #90CDF4;
  }
  .batch-backup-row {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .batch-backup-label {
    font-size: 11px;
    font-weight: 600;
    color: rgba(255,255,255,0.6);
  }
  .batch-backup-select {
    background: #101733;
    color: white;
    border: 1px solid rgba(255,255,255,0.16);
    border-radius: 6px;
    padding: 6px 8px;
    font-size: 12px;
  }
  .batch-rollback-note {
    margin: 0;
    font-size: 11px;
    line-height: 1.45;
    color: rgba(255,255,255,0.55);
  }
  .batch-malware-warning {
    margin: 0;
    font-size: 11px;
    line-height: 1.45;
    color: #FBD38D;
  }
  .batch-steps-heading {
    display: block;
    font-size: 11px;
    font-weight: 600;
    color: rgba(255,255,255,0.6);
    margin-bottom: 4px;
  }
  .batch-steps-list {
    margin: 0;
    padding-left: 18px;
    display: flex;
    flex-direction: column;
    gap: 3px;
    font-size: 12px;
    color: rgba(255,255,255,0.78);
  }
  .batch-admin-pill {
    margin-left: 6px;
    font-size: 10px;
    padding: 1px 5px;
    border-radius: 4px;
    background: #FEFCBF;
    color: #975A16;
  }
  .batch-failures {
    margin-bottom: 16px;
    padding: 10px 12px;
    border-radius: 8px;
    background: rgba(229, 62, 62, 0.1);
    border: 1px solid rgba(252, 129, 129, 0.35);
  }
  .batch-failures-title {
    margin: 0 0 4px;
    font-size: 12px;
    font-weight: 700;
    color: #FEB2B2;
  }
  .batch-failures-sub {
    margin: 0 0 6px;
    font-size: 12px;
    color: rgba(255,255,255,0.65);
  }
  .batch-failures-list {
    margin: 0;
    padding-left: 16px;
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: 12px;
    color: rgba(255,255,255,0.8);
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
  .consent-confirm:disabled { opacity: 0.5; cursor: not-allowed; box-shadow: none; }
</style>
