<script lang="ts">
  import { diagnosis } from "$lib/stores/diagnosis.svelte";
  import { permissions } from "$lib/stores/permissions.svelte";
  import { humanizeEvidence, humanizeSnapshotError, humanizeFixError } from "$lib/humanize";
  import {
    BACKUP_SCOPE_OPTIONS,
    MAX_EVIDENCE,
    PENDING_FALLBACK,
    backupRollbackExplanation,
    defaultBackupScope,
    fixSourceLabel,
    isActionable,
    noFixReason,
    type BackupScope,
    type Problem,
  } from "$lib/fixflow";

  let { problem }: { problem: Problem } = $props();

  const actionable = $derived(isActionable(problem));
  const sourceLabel = $derived(diagnosis.proposal ? fixSourceLabel(diagnosis.proposal) : null);

  // Normalize severity to number (handles both "critical"/0, "warning"/1, "info"/2)
  const severityNum = $derived.by(() => {
    const s = problem.severity;
    if (typeof s === "number") return s;
    if (s === "critical") return 0;
    if (s === "warning") return 1;
    return 2;
  });

  const severityLabel = $derived(
    severityNum === 0 ? "Critical" :
    severityNum === 1 ? "Warning" : "Info"
  );

  const severityColor = $derived(
    severityNum === 0 ? { bg: "#FED7D7", text: "#9B2C2C", dot: "#E53E3E" } :
    severityNum === 1 ? { bg: "#FEFCBF", text: "#975A16", dot: "#ECC94B" } :
    { bg: "#C6F6D5", text: "#276749", dot: "#48BB78" }
  );

  const hasProposal = $derived(
    actionable && diagnosis.proposal && diagnosis.currentFixId === problem.id
  );
  const isLoading = $derived(
    diagnosis.proposalLoading && diagnosis.currentFixId === problem.id
  );

  let selectedBackupScope = $state<BackupScope>("targeted_files");

  $effect(() => {
    if (hasProposal && diagnosis.proposal) {
      selectedBackupScope = defaultBackupScope(diagnosis.proposal);
    }
  });

  const backupRecommendation = $derived(diagnosis.proposal?.backup_recommendation ?? null);
  const malwareRisk = $derived(backupRecommendation?.malware_risk === true);

  function handleAnalyze() {
    diagnosis.proposeFix(problem.id);
  }

  function handleApprove() {
    diagnosis.approveAndExecute(problem.id, selectedBackupScope);
  }

  function handleDismiss() {
    diagnosis.dismissProposal();
  }

  function handleUndo() {
    diagnosis.rollbackFix(problem.id);
  }

  const canUndo = $derived(
    problem.fixed && !!problem.snapshot_name && !problem.rolled_back
  );
  const isRollingBack = $derived(
    diagnosis.rollbackLoading === problem.id
  );
  const wasRolledBack = $derived(
    problem.rolled_back || diagnosis.rollbackSuccess === problem.id
  );
  const cardRollbackError = $derived(
    diagnosis.rollbackError && diagnosis.rollbackErrorId === problem.id
      ? diagnosis.rollbackError
      : null
  );

  let showTechDetails = $state(false);
  let showExplanation = $state(false);

  const riskColor = $derived.by(() => {
    if (!diagnosis.proposal) return { bg: "#EDF2F7", text: "#4A5568" };
    switch (diagnosis.proposal.risk_level) {
      case "low": return { bg: "#C6F6D5", text: "#276749" };
      case "medium": return { bg: "#FEFCBF", text: "#975A16" };
      case "high": return { bg: "#FED7D7", text: "#9B2C2C" };
      default: return { bg: "#EDF2F7", text: "#4A5568" };
    }
  });
</script>

<div class="card" data-testid="problem-card" data-fixed={problem.fixed ? "true" : "false"} data-rolled-back={problem.rolled_back ? "true" : "false"} data-actionable={actionable ? "true" : "false"} class:is-fixed={problem.fixed} class:is-verified={problem.verification === "passed"} class:is-failed={problem.fix_error && !problem.fixed}>
  <div class="card-header">
    <div class="severity-badge" style="background: {severityColor.bg}; color: {severityColor.text};">
      <span class="dot" style="background: {severityColor.dot};"></span>
      {severityLabel}
    </div>
    <span class="category">{problem.category}</span>
  </div>

  <h3 class="title">{problem.title}</h3>
  <p class="desc">{problem.description}</p>

  {#if problem.evidence && problem.evidence.length > 0}
    <div class="evidence">
      {#each problem.evidence.slice(0, MAX_EVIDENCE) as item}
        <span class="evidence-item">{humanizeEvidence(item)}</span>
      {/each}
    </div>
  {/if}

  {#if hasProposal && diagnosis.proposal}
    <div class="proposal">
      <div class="proposal-header">
        <span class="proposal-label">{diagnosis.proposal.source === "jfx_package" ? "Diagnosis" : "AI Diagnosis"}</span>
        <span class="risk-badge" style="background: {riskColor.bg}; color: {riskColor.text};">
          {diagnosis.proposal.risk_level} risk
        </span>
      </div>
      <p class="proposal-diagnosis">{diagnosis.proposal.diagnosis}</p>
      {#if sourceLabel}
        <p class="proposal-source" data-testid="problem-card-fix-source">{sourceLabel}</p>
      {/if}

      <div class="proposal-steps">
        <span class="steps-label">Proposed fix ({diagnosis.proposal.steps.length} step{diagnosis.proposal.steps.length > 1 ? "s" : ""}):</span>
        {#each diagnosis.proposal.steps as step, i}
          <div class="step">
            <span class="step-num">{i + 1}</span>
            <div class="step-content">
              <span class="step-desc">{step.description}</span>
              {#if step.requires_admin}
                <span class="admin-badge">Requires admin</span>
              {/if}
            </div>
          </div>
        {/each}
      </div>

      {#if diagnosis.proposal.steps.some(s => s.command_preview)}
        <button data-testid="problem-card-technical-details" class="tech-toggle" onclick={() => showTechDetails = !showTechDetails}>
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="chevron" class:open={showTechDetails}>
            <polyline points="9 18 15 12 9 6"></polyline>
          </svg>
          {showTechDetails ? "Hide" : "Show"} technical details
        </button>
        {#if showTechDetails}
          <div class="tech-details">
            {#each diagnosis.proposal.steps as step, i}
              {#if step.command_preview}
                <div class="tech-step">
                  <span class="tech-step-num">Step {i + 1}:</span>
                  <code class="step-cmd">{step.command_preview}</code>
                </div>
              {/if}
            {/each}
          </div>
        {/if}
      {/if}

      <div class="proposal-confidence">
        Confidence: {Math.round(diagnosis.proposal.confidence * 100)}%
        {#if diagnosis.proposal.requires_admin}
          &middot; {permissions.helperInstalled || permissions.isElevated
            ? "Runs via elevated helper"
            : permissions.platform === "windows"
              ? "Windows UAC approval required"
              : "Admin password required"}
        {/if}
      </div>

      {#if !permissions.loading && diagnosis.proposal.requires_admin && !permissions.canElevate}
        <div class="priv-warning" data-testid="problem-card-priv-warning">
          {#if permissions.platform === "linux"}
            <strong>Missing administrator elevation:</strong> Install PolicyKit (<code>pkexec</code>) or the JustFixIt helper service so this repair can apply system changes.
          {:else}
            <strong>Administrator elevation unavailable:</strong> Re-run as an administrator or install the JustFixIt helper service so this repair can apply system changes.
          {/if}
        </div>
      {:else if !permissions.loading && permissions.platform === "macos" && !permissions.fullDiskAccess}
        <div class="priv-notice" data-testid="problem-card-fda-notice">
          <span>Full Disk Access isn't granted yet — recommended so macOS backups and repairs don't hit permission errors.</span>
          <button
            type="button"
            data-testid="problem-card-open-fda-settings"
            class="priv-link-btn"
            onclick={() => permissions.openPane("full_disk_access")}
          >Open Settings</button>
        </div>
      {/if}

      <button data-testid="problem-card-show-explanation" class="explain-toggle" onclick={() => showExplanation = !showExplanation}>
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <circle cx="12" cy="12" r="10"></circle>
          <path d="M9.09 9a3 3 0 015.83 1c0 2-3 3-3 3"></path>
          <line x1="12" y1="17" x2="12.01" y2="17"></line>
        </svg>
        {showExplanation ? "Hide explanation" : "Explain this fix"}
      </button>

      {#if showExplanation && diagnosis.proposal}
        <div class="explanation-panel">
          <div class="explain-section">
            <span class="explain-heading">What will happen</span>
            <p class="explain-text">{diagnosis.proposal.diagnosis}</p>
          </div>
          <div class="explain-section">
            <span class="explain-heading">Step by step</span>
            {#each diagnosis.proposal.steps as step, i}
              <p class="explain-step">
                <strong>{i + 1}.</strong> {step.description}
                {#if step.requires_admin}
                  <span class="explain-admin">(needs your password)</span>
                {/if}
              </p>
            {/each}
          </div>
          <div class="explain-section">
            <span class="explain-heading">If something goes wrong</span>
            <p class="explain-text">
              {backupRollbackExplanation(selectedBackupScope)}
            </p>
          </div>
          <div class="explain-section">
            <span class="explain-heading">Source</span>
            <p class="explain-text explain-source">
              {sourceLabel ?? (diagnosis.proposal.source === "ai" ? "AI-generated fix proposal" : `JFX package: ${diagnosis.proposal.source}`)}
              &middot; Confidence: {Math.round(diagnosis.proposal.confidence * 100)}%
            </p>
          </div>
        </div>
      {/if}

      <fieldset class="backup-scope-box" data-testid="problem-card-backup-scope">
        <legend class="backup-scope-legend">Backup option before fixing</legend>
        {#if malwareRisk}
          <div class="backup-malware-notice" data-testid="problem-card-malware-backup-notice">
            <strong>Malware-safe default:</strong>
            {backupRecommendation?.reason ?? "We recommend skipping a whole-machine backup so suspected malware or adware is not saved into your restore points."}
          </div>
        {/if}
        <div class="backup-options">
          {#each BACKUP_SCOPE_OPTIONS as option (option.value)}
            <label class="backup-option" class:selected={selectedBackupScope === option.value}>
              <input
                type="radio"
                name={`backup-scope-${problem.id}`}
                data-testid={`problem-card-backup-scope-${option.value}`}
                value={option.value}
                checked={selectedBackupScope === option.value}
                onchange={() => (selectedBackupScope = option.value)}
              />
              <span class="backup-option-body">
                <span class="backup-option-title">
                  {option.label}
                  {#if backupRecommendation?.recommended_scope === option.value}
                    <span class="backup-rec-pill">Recommended</span>
                  {/if}
                </span>
                <span class="backup-option-desc">{option.description}</span>
              </span>
            </label>
          {/each}
        </div>
        {#if malwareRisk && selectedBackupScope !== "skip_malware_safe"}
          <p class="backup-override-warning" data-testid="problem-card-malware-override-warning">
            {#if selectedBackupScope === "full_machine"}
              Warning: creating a whole-machine restore point while malware or adware is present may preserve the infection inside your system backups.
            {:else}
              Warning: backing up affected files during a malware or adware cleanup may copy suspected threats into your local undo folder on disk.
            {/if}
          </p>
        {/if}
      </fieldset>

      <div class="proposal-actions">
        <button data-testid="problem-card-cancel" onclick={handleDismiss} class="dismiss-btn">Cancel</button>
        <button data-testid="problem-card-fix-it" onclick={handleApprove} class="approve-btn">Fix It</button>
      </div>
    </div>
  {:else}
    <div class="actions">
      {#if wasRolledBack}
        <div class="rollback-badge">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
            <path d="M3 10h10a5 5 0 015 5v2M3 10l4-4M3 10l4 4"></path>
          </svg>
          <span>Fix undone — back to how it was</span>
        </div>
      {:else if !actionable}
        <div class="no-fix" data-testid="problem-card-no-fix">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <circle cx="12" cy="12" r="10"></circle>
            <line x1="12" y1="11" x2="12" y2="16"></line>
            <circle cx="12" cy="8" r="0.5" fill="currentColor"></circle>
          </svg>
          <span>{noFixReason(problem)}</span>
        </div>
      {:else if problem.fixed && problem.verification === "passed"}
        <div class="fixed-row">
          <div class="verified-badge">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
              <path d="M9 12l2 2 4-4"></path>
              <circle cx="12" cy="12" r="10"></circle>
            </svg>
            <div class="badge-text">
              <span>Verified Fixed</span>
              {#if problem.verification_note}
                <span class="badge-note">{problem.verification_note}</span>
              {/if}
            </div>
          </div>
          {#if canUndo}
            <button data-testid="problem-card-undo" onclick={handleUndo} disabled={isRollingBack} class="undo-btn">
              {#if isRollingBack}
                Undoing...
              {:else}
                Undo Fix
              {/if}
            </button>
          {/if}
        </div>
      {:else if problem.fixed && problem.verification === "pending"}
        <div class="fixed-row">
          <div class="pending-badge" data-testid="problem-card-pending">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
              <circle cx="12" cy="12" r="10"></circle>
              <polyline points="12 7 12 12 15 14"></polyline>
            </svg>
            <div class="badge-text">
              <span>{PENDING_FALLBACK}</span>
              {#if problem.verification_note}
                <span class="badge-note">{problem.verification_note}</span>
              {/if}
            </div>
          </div>
          {#if canUndo}
            <button data-testid="problem-card-undo-2" onclick={handleUndo} disabled={isRollingBack} class="undo-btn">
              {#if isRollingBack}
                Undoing...
              {:else}
                Undo Fix
              {/if}
            </button>
          {/if}
        </div>
      {:else if problem.fixed}
        <div class="fixed-row">
          <div class="fixed-badge">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
              <polyline points="20 6 9 17 4 12"></polyline>
            </svg>
            Fixed
          </div>
          {#if canUndo}
            <button data-testid="problem-card-undo-3" onclick={handleUndo} disabled={isRollingBack} class="undo-btn">
              {#if isRollingBack}
                Undoing...
              {:else}
                Undo Fix
              {/if}
            </button>
          {/if}
        </div>
      {:else if isLoading}
        <div class="loading-indicator">
          <div class="small-spinner"></div>
          Looking for solutions...
        </div>
      {:else if problem.fix_error}
        <div class="error-badge">{problem.verification === "failed" ? problem.fix_error : (humanizeFixError(problem.fix_error) ?? humanizeSnapshotError(problem.fix_error))}</div>
        <button data-testid="problem-card-try-again" onclick={handleAnalyze} class="fix-btn retry">Try Again</button>
      {:else}
        <button data-testid="problem-card-see-fix-options" onclick={handleAnalyze} class="fix-btn">See Fix Options</button>
      {/if}
    </div>
    {#if cardRollbackError}
      <div class="error-badge" data-testid="problem-card-rollback-error" style="margin-top: 8px;">
        Could not undo fix: {cardRollbackError}
      </div>
    {/if}
  {/if}
</div>

<style>
  .card {
    background: rgba(255,255,255,0.06);
    border: 1px solid rgba(255,255,255,0.08);
    border-radius: 12px;
    padding: 16px;
    backdrop-filter: blur(8px);
    transition: opacity 0.3s;
  }
  .card.is-fixed { opacity: 0.65; }
  .card.is-verified { border-color: rgba(56, 161, 105, 0.25); }

  .card-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 8px;
  }

  .severity-badge {
    display: flex;
    align-items: center;
    gap: 5px;
    font-size: 11px;
    font-weight: 600;
    padding: 3px 10px;
    border-radius: 20px;
  }
  .dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    display: inline-block;
  }

  .category {
    font-size: 11px;
    color: #A0AEC0;
    text-transform: uppercase;
    letter-spacing: 0.5px;
  }

  .title {
    font-size: 15px;
    font-weight: 600;
    color: white;
    margin-bottom: 4px;
  }

  .desc {
    font-size: 13px;
    color: rgba(255,255,255,0.55);
    line-height: 1.5;
  }

  .evidence {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
    margin-top: 8px;
  }
  .evidence-item {
    font-size: 11px;
    padding: 2px 8px;
    border-radius: 4px;
    background: rgba(255,255,255,0.08);
    color: rgba(255,255,255,0.5);
    max-width: 100%;
    overflow-wrap: anywhere;
    box-sizing: border-box;
  }

  .actions {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: 8px;
    margin-top: 12px;
  }

  .fix-btn {
    padding: 8px 20px;
    border: none;
    border-radius: 8px;
    font-size: 13px;
    font-weight: 600;
    color: white;
    cursor: pointer;
    background: linear-gradient(135deg, #00C6FF, #0072FF);
    transition: all 0.2s;
  }
  .fix-btn:hover { box-shadow: 0 2px 8px rgba(0, 114, 255, 0.3); }
  .fix-btn.retry { background: #E53E3E; }

  .fixed-badge {
    display: flex;
    align-items: center;
    gap: 4px;
    font-size: 13px;
    font-weight: 600;
    color: #38A169;
  }

  .verified-badge {
    display: flex;
    align-items: flex-start;
    gap: 6px;
    font-size: 13px;
    font-weight: 600;
    color: #2F855A;
    background: rgba(56, 161, 105, 0.1);
    padding: 6px 10px;
    border-radius: 8px;
    border: 1px solid rgba(56, 161, 105, 0.2);
  }
  .verified-badge svg { flex-shrink: 0; margin-top: 1px; }

  .pending-badge {
    display: flex;
    align-items: flex-start;
    gap: 6px;
    font-size: 13px;
    font-weight: 600;
    color: rgba(255,255,255,0.7);
    background: rgba(255,255,255,0.06);
    padding: 6px 10px;
    border-radius: 8px;
    border: 1px solid rgba(255,255,255,0.12);
  }
  .pending-badge svg { flex-shrink: 0; margin-top: 1px; }

  .no-fix {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    width: 100%;
    font-size: 13px;
    line-height: 1.5;
    color: rgba(255,255,255,0.7);
    background: rgba(255,255,255,0.05);
    padding: 8px 10px;
    border-radius: 8px;
    border: 1px solid rgba(255,255,255,0.1);
  }
  .no-fix svg { flex-shrink: 0; margin-top: 2px; }

  .badge-text {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .badge-note {
    font-size: 11px;
    font-weight: 400;
    opacity: 0.7;
  }

  .fixed-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    width: 100%;
  }

  .undo-btn {
    padding: 6px 14px;
    border: 1px solid rgba(255,255,255,0.15);
    border-radius: 8px;
    background: rgba(255,255,255,0.06);
    color: rgba(255,255,255,0.55);
    font-size: 12px;
    font-weight: 500;
    cursor: pointer;
    transition: all 0.2s;
    flex-shrink: 0;
  }
  .undo-btn:hover {
    background: rgba(229, 62, 62, 0.12);
    border-color: rgba(229, 62, 62, 0.3);
    color: #FC8181;
  }
  .undo-btn:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .rollback-badge {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 13px;
    font-weight: 600;
    color: #D69E2E;
    background: rgba(214, 158, 46, 0.1);
    padding: 6px 10px;
    border-radius: 8px;
    border: 1px solid rgba(214, 158, 46, 0.2);
  }
  .rollback-badge svg { flex-shrink: 0; }

  .error-badge {
    font-size: 12px;
    color: #E53E3E;
  }

  .loading-indicator {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 13px;
    color: rgba(255,255,255,0.5);
  }
  .small-spinner {
    width: 16px;
    height: 16px;
    border: 2px solid rgba(255,255,255,0.1);
    border-top-color: #00C6FF;
    border-radius: 50%;
    animation: spin 0.8s linear infinite;
  }
  @keyframes spin { to { transform: rotate(360deg); } }

  /* Proposal panel */
  .proposal {
    margin-top: 12px;
    padding: 12px;
    background: rgba(0,198,255,0.05);
    border: 1px solid rgba(0,198,255,0.12);
    border-radius: 10px;
  }

  .proposal-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 8px;
  }
  .proposal-label {
    font-size: 12px;
    font-weight: 700;
    color: #00C6FF;
    text-transform: uppercase;
    letter-spacing: 0.5px;
  }
  .risk-badge {
    font-size: 11px;
    font-weight: 600;
    padding: 2px 8px;
    border-radius: 12px;
    text-transform: capitalize;
  }

  .proposal-diagnosis {
    font-size: 13px;
    color: rgba(255,255,255,0.6);
    line-height: 1.5;
    margin-bottom: 10px;
  }

  .proposal-source {
    font-size: 11px;
    color: rgba(255,255,255,0.45);
    margin: -4px 0 10px;
  }

  .proposal-steps {
    margin-bottom: 10px;
  }
  .steps-label {
    font-size: 11px;
    font-weight: 600;
    color: rgba(255,255,255,0.4);
    margin-bottom: 6px;
    display: block;
  }
  .step {
    display: flex;
    gap: 8px;
    padding: 6px 0;
    border-bottom: 1px solid rgba(255,255,255,0.06);
  }
  .step:last-child { border-bottom: none; }
  .step-num {
    flex-shrink: 0;
    width: 20px;
    height: 20px;
    border-radius: 50%;
    background: #0072FF;
    color: white;
    font-size: 11px;
    font-weight: 700;
    display: flex;
    align-items: center;
    justify-content: center;
  }
  .step-content {
    display: flex;
    flex-direction: column;
    gap: 3px;
  }
  .step-desc {
    font-size: 13px;
    color: rgba(255,255,255,0.8);
  }
  .step-cmd {
    font-size: 11px;
    padding: 2px 6px;
    background: rgba(255,255,255,0.08);
    border-radius: 4px;
    color: rgba(255,255,255,0.5);
    font-family: monospace;
    word-break: break-all;
  }
  .admin-badge {
    font-size: 10px;
    color: #975A16;
    background: #FEFCBF;
    padding: 1px 6px;
    border-radius: 4px;
    width: fit-content;
  }

  .tech-toggle {
    display: flex;
    align-items: center;
    gap: 4px;
    background: none;
    border: none;
    color: rgba(255,255,255,0.35);
    font-size: 11px;
    cursor: pointer;
    padding: 4px 0;
    margin-bottom: 6px;
    transition: color 0.2s;
  }
  .tech-toggle:hover { color: rgba(255,255,255,0.6); }
  .chevron {
    transition: transform 0.2s;
  }
  .chevron.open {
    transform: rotate(90deg);
  }
  .tech-details {
    display: flex;
    flex-direction: column;
    gap: 4px;
    margin-bottom: 8px;
    padding: 8px;
    background: rgba(0,0,0,0.2);
    border-radius: 6px;
    border: 1px solid rgba(255,255,255,0.06);
  }
  .tech-step {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .tech-step-num {
    font-size: 10px;
    color: rgba(255,255,255,0.3);
    font-weight: 600;
  }

  .proposal-confidence {
    font-size: 11px;
    color: rgba(255,255,255,0.3);
    margin-bottom: 10px;
  }

  .proposal-actions {
    display: flex;
    gap: 8px;
    justify-content: flex-end;
  }
  .dismiss-btn {
    padding: 8px 16px;
    border: 1px solid rgba(255,255,255,0.15);
    border-radius: 8px;
    background: rgba(255,255,255,0.06);
    color: rgba(255,255,255,0.6);
    font-size: 13px;
    cursor: pointer;
  }
  .dismiss-btn:hover { background: rgba(255,255,255,0.1); }
  .approve-btn {
    padding: 8px 20px;
    border: none;
    border-radius: 8px;
    font-size: 13px;
    font-weight: 600;
    color: white;
    cursor: pointer;
    background: linear-gradient(135deg, #38A169, #276749);
    transition: all 0.2s;
  }
  .approve-btn:hover { box-shadow: 0 2px 8px rgba(39, 103, 73, 0.3); }

  /* Explain this fix */
  .explain-toggle {
    display: flex;
    align-items: center;
    gap: 6px;
    background: none;
    border: none;
    color: rgba(255,255,255,0.4);
    font-size: 12px;
    cursor: pointer;
    padding: 4px 0;
    margin-bottom: 8px;
    transition: color 0.2s;
  }
  .explain-toggle:hover { color: rgba(255,255,255,0.7); }
  .explain-toggle svg { flex-shrink: 0; }

  .explanation-panel {
    margin-bottom: 12px;
    padding: 12px;
    background: rgba(0,198,255,0.03);
    border: 1px solid rgba(0,198,255,0.1);
    border-radius: 8px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .explain-section {
    display: flex;
    flex-direction: column;
    gap: 3px;
  }

  .explain-heading {
    font-size: 11px;
    font-weight: 700;
    color: rgba(0,198,255,0.8);
    text-transform: uppercase;
    letter-spacing: 0.5px;
  }

  .explain-text {
    font-size: 12px;
    color: rgba(255,255,255,0.55);
    line-height: 1.5;
    margin: 0;
  }

  .explain-step {
    font-size: 12px;
    color: rgba(255,255,255,0.6);
    line-height: 1.5;
    margin: 0;
  }
  .explain-step strong {
    color: rgba(255,255,255,0.8);
  }

  .explain-admin {
    font-size: 10px;
    color: #975A16;
    background: #FEFCBF;
    padding: 1px 4px;
    border-radius: 3px;
    margin-left: 4px;
  }

  .explain-source {
    font-family: monospace;
    font-size: 11px;
    color: rgba(255,255,255,0.35);
  }

  .priv-warning {
    margin: 8px 0;
    padding: 8px 10px;
    border-radius: 8px;
    font-size: 12px;
    line-height: 1.4;
    background: rgba(229, 62, 62, 0.14);
    border: 1px solid rgba(229, 62, 62, 0.35);
    color: #FEB2B2;
  }

  .priv-notice {
    margin: 8px 0;
    padding: 8px 10px;
    border-radius: 8px;
    font-size: 12px;
    line-height: 1.4;
    background: rgba(236, 201, 75, 0.12);
    border: 1px solid rgba(236, 201, 75, 0.3);
    color: #FAF089;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .priv-link-btn {
    flex-shrink: 0;
    background: rgba(255, 255, 255, 0.1);
    border: 1px solid rgba(255, 255, 255, 0.25);
    color: #FFFFFF;
    font-size: 11px;
    font-weight: 600;
    padding: 4px 8px;
    border-radius: 6px;
    cursor: pointer;
  }

  /* Backup scope selector */
  .backup-scope-box {
    margin: 0 0 12px 0;
    padding: 10px 12px;
    border: 1px solid rgba(255,255,255,0.1);
    border-radius: 8px;
    background: rgba(255,255,255,0.03);
  }
  .backup-scope-legend {
    font-size: 11px;
    font-weight: 700;
    color: rgba(255,255,255,0.6);
    text-transform: uppercase;
    letter-spacing: 0.4px;
    padding: 0 4px;
  }
  .backup-malware-notice {
    font-size: 12px;
    line-height: 1.45;
    color: #FBD38D;
    background: rgba(236, 201, 75, 0.12);
    border: 1px solid rgba(236, 201, 75, 0.3);
    border-radius: 6px;
    padding: 8px 10px;
    margin-bottom: 8px;
  }
  .backup-options {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .backup-option {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    padding: 7px 9px;
    border-radius: 6px;
    border: 1px solid rgba(255,255,255,0.08);
    background: rgba(0,0,0,0.16);
    cursor: pointer;
    transition: border-color 0.15s, background 0.15s;
  }
  .backup-option:hover {
    border-color: rgba(255,255,255,0.2);
  }
  .backup-option.selected {
    border-color: rgba(0, 198, 255, 0.5);
    background: rgba(0, 198, 255, 0.08);
  }
  .backup-option input[type="radio"] {
    margin-top: 2px;
    accent-color: #00C6FF;
    flex-shrink: 0;
  }
  .backup-option-body {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .backup-option-title {
    font-size: 12px;
    font-weight: 600;
    color: rgba(255,255,255,0.88);
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  .backup-rec-pill {
    font-size: 10px;
    font-weight: 600;
    color: #90CDF4;
    background: rgba(66, 153, 225, 0.2);
    border: 1px solid rgba(66, 153, 225, 0.35);
    padding: 1px 6px;
    border-radius: 999px;
  }
  .backup-option-desc {
    font-size: 11px;
    line-height: 1.4;
    color: rgba(255,255,255,0.5);
  }
  .backup-override-warning {
    margin: 8px 0 0 0;
    font-size: 11px;
    line-height: 1.45;
    color: #FEB2B2;
    background: rgba(229, 62, 62, 0.14);
    border: 1px solid rgba(229, 62, 62, 0.35);
    border-radius: 6px;
    padding: 7px 9px;
  }
</style>
