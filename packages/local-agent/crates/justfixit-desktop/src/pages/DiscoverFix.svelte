<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";
  import { humanizeFixError } from "$lib/humanize";

  let { onBack }: { onBack: () => void } = $props();

  type DFState = "home" | "fixing" | "done" | "error";

  let state = $state<DFState>("home");
  let description = $state("");
  let fixResult = $state<any>(null);
  let errorMsg = $state("");

  // A stable problem_id for this session (refreshed each attempt).
  let problemId = $state(generateId());

  function generateId(): string {
    return "df-" + Math.random().toString(36).slice(2, 10);
  }

  async function handleFix() {
    if (!description.trim()) return;

    state = "fixing";
    errorMsg = "";
    fixResult = null;

    // The Tauri command performs the two-step server-side consent internally
    // (T-32-10): it calls request_discover_consent to mint a CSPRNG token
    // keyed to problemId on the agent side, then passes it to discover_and_fix.
    // The frontend never constructs or stores a consent token.
    try {
      const symptoms = description
        .split(/[.,\n]+/)
        .map((s) => s.trim())
        .filter((s) => s.length > 0);

      const resp = await invoke("discover_and_fix", {
        problemId,
        symptoms,
        title: description.slice(0, 120),
        dryRun: false,
      }) as any;

      fixResult = resp?.result ?? resp;
      state = "done";
    } catch (e: any) {
      errorMsg = humanizeFixError(e) ?? "Something went wrong. Nothing was changed.";
      state = "error";
    }
  }

  function reset() {
    state = "home";
    description = "";
    fixResult = null;
    errorMsg = "";
    problemId = generateId();
  }

  function outcomeLabel(outcome: string | undefined): string {
    if (outcome === "executed") return "Fix applied";
    if (outcome === "llm_fallback") return "No certified fix found — AI fallback suggested";
    return outcome ?? "Completed";
  }
</script>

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
        onclick={handleFix}
        class="df-fix-btn"
        disabled={!description.trim()}
      >
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M14.7 6.3a1 1 0 000 1.4l1.6 1.6a1 1 0 001.4 0l3.77-3.77a6 6 0 01-7.94 7.94l-6.91 6.91a2.12 2.12 0 01-3-3l6.91-6.91a6 6 0 017.94-7.94l-3.76 3.76z"/>
        </svg>
        Find &amp; Fix
      </button>

      <div class="df-tip">
        <span class="df-tip-icon">&#128274;</span>
        <span>Fixes are signature-verified and run through a safety snapshot — nothing changes without your approval.</span>
      </div>
    </div>

  {:else if state === "fixing"}
    <div class="df-center">
      <div class="df-spinner"></div>
      <p class="df-progress-text">Searching certified fixes...</p>
      <p class="df-progress-sub">We create a backup first, just in case</p>
    </div>

  {:else if state === "done"}
    <div class="df-center">
      <div class="df-done-icon">&#10003;</div>
      <p class="df-done-text">{outcomeLabel(fixResult?.outcome)}</p>
      {#if fixResult?.fix_package_id}
        <p class="df-done-sub">Package: {fixResult.fix_package_id}</p>
      {/if}
      <button data-testid="discover-fix-done" onclick={reset} class="df-done-btn">Done</button>
    </div>

  {:else if state === "error"}
    <div class="df-center">
      <div class="df-error-icon">&#9888;</div>
      <p class="df-error-text">{errorMsg}</p>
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
    color: rgba(255,255,255,0.45);
    text-align: center;
    max-width: 280px;
    word-break: break-all;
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
</style>
