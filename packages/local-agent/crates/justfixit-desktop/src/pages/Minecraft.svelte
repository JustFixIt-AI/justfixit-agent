<script lang="ts">
  import { onMount, onDestroy } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { kidmode } from "$lib/stores/kidmode.svelte";

  let { onBack, onParentDashboard }: { onBack?: () => void; onParentDashboard?: () => void } = $props();

  type McState = "home" | "scanning" | "results" | "fixing" | "done" | "error";

  let state = $state<McState>("home");
  let instances = $state<any[]>([]);
  let problems = $state<any[]>([]);
  let scanProgress = $state("");
  let fixProgress = $state("");
  let errorMsg = $state("");
  let doneTitle = $state("All fixed!");
  let doneSub = $state("Try launching Minecraft again. It should work now.");
  let lastSnapshotName = $state<string | null>(null);
  let lastChangedPaths = $state<string[]>([]);
  let undoing = $state(false);
  let undone = $state(false);
  let undoError = $state("");
  let resultsHeading = $state("Here's what we found");

  // Monotonic async guard: prevents stale scan,
  // fix, or undo completions from mutating UI state after reset/navigation.
  let requestSeq = 0;
  let disposed = false;

  onDestroy(() => {
    disposed = true;
    requestSeq += 1;
  });

  // The shell bounds every agent call (0.1.3); a timeout comes back as an
  // error whose text starts with "timed out". Say so plainly instead of
  // leaving the screen on "Checking..." forever, as 0.1.2 did.
  function isTimeout(e: unknown): boolean {
    return String((e as any)?.message ?? e).toLowerCase().includes("timed out");
  }
  const SCAN_TIMEOUT_MSG =
    "Checking your Minecraft took too long. Close Minecraft if it's open, then try again.";

  onMount(async () => {
    try {
      const resp = await invoke("minecraft_detect_instances");
      if (disposed) return;
      const data = resp as any;
      instances = data?.result ?? data ?? [];
    } catch {
      if (!disposed) {
        instances = [];
      }
    }
  });

  function handleHeaderBack() {
    // COPPA isolation: never dump a Kid Mode
    // child onto the full Dashboard.
    if (kidmode.isKidMode) return;
    requestSeq += 1;
    onBack?.();
  }

  async function handleFixMinecraft() {
    const seq = ++requestSeq;
    state = "scanning";
    resultsHeading = "Full Minecraft scan — choose an issue to fix";
    scanProgress = "Scanning your entire Minecraft installation...";
    try {
      const resp = await invoke("minecraft_scan") as any;
      if (disposed || seq !== requestSeq) return;
      const result = resp?.result ?? resp;
      const rawProblems = result?.problems ?? [];
      kidmode.recordKidActivity(
        rawProblems.length > 0
          ? `Minecraft full scan (${rawProblems.length} issue${rawProblems.length === 1 ? "" : "s"} found)`
          : "Minecraft full scan (no issues found)",
        true,
      );
      problems = rawProblems;
      if (problems.length === 0) {
        problems = [{ id: "healthy", title: "Your Minecraft looks great!", description: "We checked everything and it all looks good.", severity: 0, category: "ok" }];
      }
      state = "results";
    } catch (e) {
      if (disposed || seq !== requestSeq) return;
      kidmode.recordKidActivity("Minecraft full scan", false);
      errorMsg = isTimeout(e) ? SCAN_TIMEOUT_MSG : "We had trouble checking your Minecraft. Try closing Minecraft and trying again.";
      state = "error";
    }
  }

  async function handleCheckProblems() {
    const seq = ++requestSeq;
    state = "scanning";
    resultsHeading = "Crash, Java & memory checks";
    scanProgress = "Checking crashes, Java, and memory settings...";
    try {
      const resp = await invoke("minecraft_check_problems") as any;
      if (disposed || seq !== requestSeq) return;
      const result = resp?.result ?? resp;
      const rawProblems = result?.problems ?? [];
      kidmode.recordKidActivity(
        rawProblems.length > 0
          ? `Minecraft problem check (${rawProblems.length} issue${rawProblems.length === 1 ? "" : "s"} found)`
          : "Minecraft problem check (no issues found)",
        true,
      );
      problems = rawProblems;
      if (problems.length === 0) {
        problems = [{ id: "healthy", title: "No crash or Java problems found!", description: "Everything looks good. Your game should run fine.", severity: 0, category: "ok" }];
      }
      state = "results";
    } catch (e) {
      if (disposed || seq !== requestSeq) return;
      kidmode.recordKidActivity("Minecraft problem check", false);
      errorMsg = isTimeout(e) ? SCAN_TIMEOUT_MSG : "Something went wrong while checking. Try again in a minute.";
      state = "error";
    }
  }

  async function handleUpdateMods() {
    const seq = ++requestSeq;
    state = "scanning";
    resultsHeading = "Mod & loader compatibility checks";
    scanProgress = "Checking your mods and dependencies...";
    try {
      const resp = await invoke("minecraft_check_mods") as any;
      if (disposed || seq !== requestSeq) return;
      const result = resp?.result ?? resp;
      const rawProblems = result?.problems ?? [];
      kidmode.recordKidActivity(
        rawProblems.length > 0
          ? `Minecraft mod check (${rawProblems.length} mod issue${rawProblems.length === 1 ? "" : "s"} found)`
          : "Minecraft mod check (all mods compatible)",
        true,
      );
      problems = rawProblems;
      if (problems.length === 0) {
        problems = [{ id: "mods-ok", title: "All your mods look compatible!", description: "No mod conflicts or missing dependencies detected right now.", severity: 0, category: "ok" }];
      }
      state = "results";
    } catch (e) {
      if (disposed || seq !== requestSeq) return;
      kidmode.recordKidActivity("Minecraft mod check", false);
      errorMsg = isTimeout(e) ? SCAN_TIMEOUT_MSG : "We couldn't check your mods right now. Make sure Minecraft isn't running.";
      state = "error";
    }
  }

  async function handleFixProblem(problemId: string, problemTitle?: string) {
    const seq = ++requestSeq;
    state = "fixing";
    fixProgress = "Fixing the selected problem...";
    lastSnapshotName = null;
    lastChangedPaths = [];
    undone = false;
    undoError = "";
    const activityLabel = problemTitle
      ? `Minecraft fix: ${friendlyProblem(problemTitle)}`
      : "Minecraft fix";
    try {
      // The Tauri `minecraft_fix` command generates a session-scoped consent
      // token internally (T-29-13) and scopes the repair strictly to `problemId`.
      const resp = await invoke("minecraft_fix", { problemId }) as any;
      if (disposed || seq !== requestSeq) return;
      const result = resp?.result ?? resp ?? {};
      const status = typeof result?.status === "string" ? result.status : "";
      lastSnapshotName = typeof result?.snapshot_name === "string" && result.snapshot_name.trim()
        ? result.snapshot_name
        : null;
      lastChangedPaths = Array.isArray(result?.changed_paths) ? result.changed_paths : [];

      if (status === "success") {
        kidmode.recordKidActivity(activityLabel, true);
        fixProgress = "All done!";
        doneTitle = "All fixed!";
        doneSub = "Try launching Minecraft again. It should work now.";
        state = "done";
      } else if (status === "no_issues") {
        kidmode.recordKidActivity(activityLabel, true);
        doneTitle = "No issues to fix";
        doneSub = "We checked your Minecraft installation and found nothing broken.";
        state = "done";
      } else if (status === "rolled_back") {
        kidmode.recordKidActivity(activityLabel, false);
        lastSnapshotName = null;
        lastChangedPaths = [];
        errorMsg = "The fix didn't finish, so we automatically restored your Minecraft backup. Nothing was changed.";
        state = "error";
      } else if (status === "partial_failure") {
        kidmode.recordKidActivity(activityLabel, false);
        errorMsg = "Only part of the fix succeeded. You can undo the changes to restore your backup.";
        state = "error";
      } else if (status === "nothing_fixed") {
        kidmode.recordKidActivity(activityLabel, false);
        errorMsg = "We found issues but couldn't repair them automatically. Nothing was changed.";
        state = "error";
      } else {
        kidmode.recordKidActivity(activityLabel, false);
        errorMsg = "We couldn't confirm that the fix succeeded. Check History or undo if needed.";
        state = "error";
      }
    } catch (e) {
      if (disposed || seq !== requestSeq) return;
      kidmode.recordKidActivity(activityLabel, false);
      errorMsg = isTimeout(e)
        ? "The fix is taking longer than expected and may still finish. Check History before trying again."
        : "We couldn't fix that one. Don't worry, nothing was changed.";
      state = "error";
    }
  }

  async function handleUndo() {
    if (!lastSnapshotName || undoing) return;
    const seq = ++requestSeq;
    undoing = true;
    undoError = "";
    try {
      const resp = await invoke("rollback_fix", {
        snapshotName: lastSnapshotName,
        changedPaths: lastChangedPaths,
      }) as any;
      if (disposed || seq !== requestSeq) return;
      const result = resp?.result ?? resp ?? {};
      if (result?.success) {
        undone = true;
      } else {
        undoError = typeof result?.message === "string" ? result.message : "Could not restore backup.";
      }
    } catch (e) {
      if (disposed || seq !== requestSeq) return;
      undoError = String((e as any)?.message ?? e);
    } finally {
      if (!disposed && seq === requestSeq) {
        undoing = false;
      }
    }
  }

  function reset() {
    requestSeq += 1;
    state = "home";
    problems = [];
    errorMsg = "";
    scanProgress = "";
    fixProgress = "";
    lastSnapshotName = null;
    lastChangedPaths = [];
    undoing = false;
    undone = false;
    undoError = "";
  }

  function severityColor(severity: number): string {
    if (severity >= 80) return "#FF6B6B";
    if (severity >= 50) return "#FFB347";
    if (severity >= 20) return "#FFD93D";
    return "#6BCB77";
  }

  function friendlyProblem(title: string): string {
    const map: Record<string, string> = {
      "JVM heap exhaustion": "Your game is running out of memory",
      "OutOfMemoryError": "Your game needs more memory to run",
      "Mod version mismatch": "Some of your mods don't work together",
      "Fabric loader missing": "A required game tool is missing",
      "Forge loader missing": "A required game tool is missing",
      "Java not found": "Java needs to be installed for Minecraft",
      "Corrupted world save": "One of your worlds might be damaged",
      "Shader compilation failed": "Your graphics settings are causing problems",
      "Connection timed out": "Having trouble connecting to servers",
      "Authentication failed": "Trouble signing into your Minecraft account",
    };
    return map[title] ?? title;
  }
</script>

<div class="mc-screen" data-testid="minecraft-screen" data-state={state}>
  <!-- Minecraft-themed background -->
  <div class="mc-bg" aria-hidden="true">
    <div class="deco deco-1"></div>
    <div class="deco deco-2"></div>
    <div class="deco deco-3"></div>
    <div class="deco deco-4"></div>
    <div class="deco deco-5"></div>
  </div>

  <!-- Header -->
  <div class="mc-header">
    {#if !kidmode.isKidMode && onBack}
      <button data-testid="minecraft-go-back" onclick={handleHeaderBack} class="mc-back" aria-label="Go back">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
          <path d="M19 12H5M12 19l-7-7 7-7"/>
        </svg>
      </button>
    {/if}
    <div class="mc-title">
      <span class="mc-icon">&#9874;</span>
      Minecraft Helper
    </div>
    <div class="mc-spacer"></div>
    {#if kidmode.isKidMode && onParentDashboard}
      <button data-testid="minecraft-parent-controls" onclick={onParentDashboard} class="mc-parent-btn">
        Parent Controls
      </button>
    {/if}
  </div>

  {#if state === "home"}
    <!-- Home screen with big buttons -->
    <div class="mc-content">
      {#if instances.length > 0}
        <div class="mc-instance-badge">
          <span class="mc-badge-dot"></span>
          Found {instances.length} Minecraft {instances.length === 1 ? "installation" : "installations"}
        </div>
      {/if}

      <p class="mc-subtitle">
        What do you need help with?
      </p>

      <div class="mc-actions">
        <button data-testid="minecraft-fix-my-minecraft" onclick={handleFixMinecraft} class="mc-big-btn mc-btn-fix">
          <div class="mc-btn-icon">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M14.7 6.3a1 1 0 000 1.4l1.6 1.6a1 1 0 001.4 0l3.77-3.77a6 6 0 01-7.94 7.94l-6.91 6.91a2.12 2.12 0 01-3-3l6.91-6.91a6 6 0 017.94-7.94l-3.76 3.76z"/>
            </svg>
          </div>
          <div class="mc-btn-text">
            <span class="mc-btn-label">Fix My Minecraft</span>
            <span class="mc-btn-desc">Run a full scan and choose which issues to repair</span>
          </div>
        </button>

        <button data-testid="minecraft-check-problems" onclick={handleCheckProblems} class="mc-big-btn mc-btn-check">
          <div class="mc-btn-icon">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>
            </svg>
          </div>
          <div class="mc-btn-text">
            <span class="mc-btn-label">Check for Problems</span>
            <span class="mc-btn-desc">Check crashes, Java version, and memory settings</span>
          </div>
        </button>

        <button data-testid="minecraft-update-mods" onclick={handleUpdateMods} class="mc-big-btn mc-btn-mods">
          <div class="mc-btn-icon">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <polyline points="16 16 12 12 8 16"/><line x1="12" y1="12" x2="12" y2="21"/><path d="M20.39 18.39A5 5 0 0018 9h-1.26A8 8 0 103 16.3"/>
            </svg>
          </div>
          <div class="mc-btn-text">
            <span class="mc-btn-label">Update Mods</span>
            <span class="mc-btn-desc">Check mod conflicts, loaders, and missing dependencies</span>
          </div>
        </button>
      </div>

      <div class="mc-tip">
        <span class="mc-tip-icon">&#128161;</span>
        <span>Close Minecraft before running any fixes for best results.</span>
      </div>
    </div>

  {:else if state === "scanning"}
    <div class="mc-center">
      <div class="mc-spinner"></div>
      <p class="mc-progress-text">{scanProgress}</p>
      <p class="mc-progress-sub">This usually takes about 10 seconds</p>
    </div>

  {:else if state === "results"}
    <div class="mc-results">
      <h2 class="mc-results-title">{resultsHeading}</h2>
      <div class="mc-problem-list">
        {#each problems as problem (problem.id)}
          <div class="mc-problem-card">
            <div class="mc-problem-indicator" style="background: {severityColor(problem.severity)}"></div>
            <div class="mc-problem-info">
              <span class="mc-problem-title">{friendlyProblem(problem.title)}</span>
              <span class="mc-problem-desc">{problem.description}</span>
            </div>
            {#if problem.category !== "ok" && problem.severity > 0}
              <button
                data-testid={`minecraft-fix-it-${problem.id}`}
                onclick={() => handleFixProblem(problem.id, problem.title)}
                class="mc-fix-btn"
              >
                Fix It
              </button>
            {/if}
          </div>
        {/each}
      </div>
      <button data-testid="minecraft-go-back-2" onclick={reset} class="mc-back-home">Go Back</button>
    </div>

  {:else if state === "fixing"}
    <div class="mc-center">
      <div class="mc-spinner"></div>
      <p class="mc-progress-text">{fixProgress}</p>
      <p class="mc-progress-sub">We made a backup first, just in case</p>
    </div>

  {:else if state === "done"}
    <div class="mc-center">
      <div class="mc-done-icon">&#10003;</div>
      <p class="mc-done-text">{undone ? "Fix undone" : doneTitle}</p>
      <p class="mc-done-sub">{undone ? "Your Minecraft files were restored from the backup." : doneSub}</p>
      {#if undoError}
        <p class="mc-error-text">{undoError}</p>
      {/if}
      {#if lastSnapshotName && !undone}
        <button data-testid="minecraft-undo" onclick={handleUndo} disabled={undoing} class="mc-retry-btn">
          {undoing ? "Undoing..." : "Undo Fix"}
        </button>
      {/if}
      <button data-testid="minecraft-done" onclick={reset} class="mc-done-btn">Done</button>
    </div>

  {:else if state === "error"}
    <div class="mc-center">
      <div class="mc-error-icon">&#9888;</div>
      <p class="mc-error-text">{undone ? "Fix undone — your Minecraft backup has been restored." : errorMsg}</p>
      {#if undoError}
        <p class="mc-error-text">{undoError}</p>
      {/if}
      {#if lastSnapshotName && !undone}
        <button data-testid="minecraft-undo-error" onclick={handleUndo} disabled={undoing} class="mc-retry-btn">
          {undoing ? "Undoing..." : "Undo Fix"}
        </button>
      {/if}
      <button data-testid="minecraft-try-again" onclick={reset} class="mc-retry-btn">Try Again</button>
    </div>
  {/if}
</div>

<style>
  .mc-screen {
    min-height: 100vh;
    display: flex;
    flex-direction: column;
    position: relative;
    background: linear-gradient(160deg, #1a0a2e 0%, #16213e 40%, #0f3460 100%);
    overflow: hidden;
  }

  /* Floating block decorations */
  .mc-bg {
    position: absolute;
    inset: 0;
    pointer-events: none;
    overflow: hidden;
  }
  .deco {
    position: absolute;
    border-radius: 4px;
    opacity: 0.08;
  }
  .deco-1 { width: 40px; height: 40px; background: #6BCB77; top: 10%; right: 15%; transform: rotate(15deg); }
  .deco-2 { width: 30px; height: 30px; background: #8B5E3C; top: 30%; left: 10%; transform: rotate(-10deg); }
  .deco-3 { width: 50px; height: 50px; background: #4ECDC4; bottom: 20%; right: 20%; transform: rotate(25deg); }
  .deco-4 { width: 25px; height: 25px; background: #FFD93D; bottom: 35%; left: 20%; transform: rotate(-20deg); }
  .deco-5 { width: 35px; height: 35px; background: #6BCB77; top: 60%; right: 8%; transform: rotate(5deg); }

  .mc-header {
    position: relative;
    z-index: 10;
    display: flex;
    align-items: center;
    padding: 16px 20px;
    gap: 12px;
  }

  .mc-back {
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
  .mc-back:hover {
    background: rgba(255,255,255,0.15);
    color: white;
  }

  .mc-title {
    font-size: 20px;
    font-weight: 800;
    color: white;
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .mc-icon {
    font-size: 22px;
  }
  .mc-spacer { flex: 1; }
  .mc-parent-btn {
    padding: 6px 12px;
    border: 1px solid rgba(255,255,255,0.2);
    border-radius: 8px;
    background: rgba(255,255,255,0.08);
    color: rgba(255,255,255,0.85);
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
  }
  .mc-parent-btn:hover {
    background: rgba(255,255,255,0.16);
    color: white;
  }

  .mc-content {
    position: relative;
    z-index: 10;
    flex: 1;
    display: flex;
    flex-direction: column;
    padding: 8px 20px 24px;
    gap: 16px;
  }

  .mc-instance-badge {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 8px 14px;
    background: rgba(107, 203, 119, 0.12);
    border: 1px solid rgba(107, 203, 119, 0.25);
    border-radius: 10px;
    font-size: 13px;
    color: #6BCB77;
    font-weight: 600;
  }
  .mc-badge-dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: #6BCB77;
    animation: pulse-green 2s ease-in-out infinite;
  }
  @keyframes pulse-green {
    0%, 100% { opacity: 0.6; }
    50% { opacity: 1; }
  }

  .mc-subtitle {
    font-size: 16px;
    color: rgba(255,255,255,0.6);
    font-weight: 500;
    margin: 4px 0;
  }

  .mc-actions {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .mc-big-btn {
    display: flex;
    align-items: center;
    gap: 16px;
    padding: 20px;
    border: 2px solid transparent;
    border-radius: 16px;
    cursor: pointer;
    transition: all 0.25s;
    text-align: left;
    width: 100%;
  }

  .mc-btn-fix {
    background: linear-gradient(135deg, rgba(107, 203, 119, 0.15), rgba(78, 205, 196, 0.1));
    border-color: rgba(107, 203, 119, 0.3);
  }
  .mc-btn-fix:hover {
    background: linear-gradient(135deg, rgba(107, 203, 119, 0.25), rgba(78, 205, 196, 0.2));
    border-color: rgba(107, 203, 119, 0.5);
    transform: translateY(-2px);
    box-shadow: 0 8px 24px rgba(107, 203, 119, 0.2);
  }

  .mc-btn-check {
    background: linear-gradient(135deg, rgba(78, 205, 196, 0.15), rgba(0, 198, 255, 0.1));
    border-color: rgba(78, 205, 196, 0.3);
  }
  .mc-btn-check:hover {
    background: linear-gradient(135deg, rgba(78, 205, 196, 0.25), rgba(0, 198, 255, 0.2));
    border-color: rgba(78, 205, 196, 0.5);
    transform: translateY(-2px);
    box-shadow: 0 8px 24px rgba(78, 205, 196, 0.2);
  }

  .mc-btn-mods {
    background: linear-gradient(135deg, rgba(255, 217, 61, 0.15), rgba(255, 179, 71, 0.1));
    border-color: rgba(255, 217, 61, 0.3);
  }
  .mc-btn-mods:hover {
    background: linear-gradient(135deg, rgba(255, 217, 61, 0.25), rgba(255, 179, 71, 0.2));
    border-color: rgba(255, 217, 61, 0.5);
    transform: translateY(-2px);
    box-shadow: 0 8px 24px rgba(255, 217, 61, 0.2);
  }

  .mc-btn-icon {
    width: 48px;
    height: 48px;
    flex-shrink: 0;
    border-radius: 14px;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 10px;
  }
  .mc-btn-fix .mc-btn-icon { background: rgba(107, 203, 119, 0.2); color: #6BCB77; }
  .mc-btn-check .mc-btn-icon { background: rgba(78, 205, 196, 0.2); color: #4ECDC4; }
  .mc-btn-mods .mc-btn-icon { background: rgba(255, 217, 61, 0.2); color: #FFD93D; }

  .mc-btn-icon :global(svg) {
    width: 100%;
    height: 100%;
  }

  .mc-btn-text {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .mc-btn-label {
    font-size: 17px;
    font-weight: 700;
    color: white;
  }
  .mc-btn-desc {
    font-size: 13px;
    color: rgba(255,255,255,0.45);
    line-height: 1.4;
  }

  .mc-tip {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 10px 14px;
    background: rgba(255,255,255,0.04);
    border-radius: 10px;
    font-size: 12px;
    color: rgba(255,255,255,0.4);
    margin-top: auto;
  }
  .mc-tip-icon { font-size: 14px; }

  /* Scanning / Progress */
  .mc-center {
    position: relative;
    z-index: 10;
    flex: 1;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    padding: 24px;
    gap: 16px;
  }

  .mc-spinner {
    width: 48px;
    height: 48px;
    border: 4px solid rgba(107, 203, 119, 0.2);
    border-top-color: #6BCB77;
    border-radius: 50%;
    animation: spin 1s linear infinite;
  }
  @keyframes spin {
    to { transform: rotate(360deg); }
  }

  .mc-progress-text {
    font-size: 18px;
    font-weight: 700;
    color: white;
    text-align: center;
  }
  .mc-progress-sub {
    font-size: 13px;
    color: rgba(255,255,255,0.4);
  }

  /* Results */
  .mc-results {
    position: relative;
    z-index: 10;
    flex: 1;
    display: flex;
    flex-direction: column;
    padding: 0 20px 24px;
    gap: 12px;
  }

  .mc-results-title {
    font-size: 18px;
    font-weight: 700;
    color: white;
    margin-bottom: 4px;
  }

  .mc-problem-list {
    display: flex;
    flex-direction: column;
    gap: 10px;
    flex: 1;
    overflow-y: auto;
  }

  .mc-problem-card {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 14px 16px;
    background: rgba(255,255,255,0.06);
    border: 1px solid rgba(255,255,255,0.08);
    border-radius: 12px;
  }

  .mc-problem-indicator {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    flex-shrink: 0;
  }

  .mc-problem-info {
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .mc-problem-title {
    font-size: 14px;
    font-weight: 600;
    color: white;
  }
  .mc-problem-desc {
    font-size: 12px;
    color: rgba(255,255,255,0.4);
    line-height: 1.4;
  }

  .mc-fix-btn {
    padding: 8px 18px;
    border: none;
    border-radius: 10px;
    font-size: 13px;
    font-weight: 700;
    color: white;
    cursor: pointer;
    background: linear-gradient(135deg, #6BCB77, #4ECDC4);
    box-shadow: 0 2px 10px rgba(107, 203, 119, 0.3);
    transition: all 0.2s;
    white-space: nowrap;
    flex-shrink: 0;
  }
  .mc-fix-btn:hover {
    transform: translateY(-1px);
    box-shadow: 0 4px 16px rgba(107, 203, 119, 0.4);
  }

  .mc-back-home {
    padding: 12px 24px;
    border: 1px solid rgba(255,255,255,0.15);
    border-radius: 12px;
    font-size: 14px;
    font-weight: 600;
    color: rgba(255,255,255,0.6);
    cursor: pointer;
    background: rgba(255,255,255,0.06);
    transition: all 0.2s;
    margin-top: 8px;
    text-align: center;
  }
  .mc-back-home:hover {
    background: rgba(255,255,255,0.1);
    color: white;
  }

  /* Done */
  .mc-done-icon {
    width: 72px;
    height: 72px;
    border-radius: 50%;
    background: linear-gradient(135deg, #6BCB77, #4ECDC4);
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 36px;
    color: white;
    box-shadow: 0 8px 32px rgba(107, 203, 119, 0.3);
  }
  .mc-done-text {
    font-size: 24px;
    font-weight: 800;
    color: white;
  }
  .mc-done-sub {
    font-size: 14px;
    color: rgba(255,255,255,0.5);
    text-align: center;
    max-width: 280px;
  }
  .mc-done-btn {
    padding: 14px 48px;
    border: none;
    border-radius: 14px;
    font-size: 16px;
    font-weight: 700;
    color: white;
    cursor: pointer;
    background: linear-gradient(135deg, #6BCB77, #4ECDC4);
    box-shadow: 0 4px 20px rgba(107, 203, 119, 0.3);
    transition: all 0.2s;
    margin-top: 8px;
  }
  .mc-done-btn:hover {
    box-shadow: 0 6px 28px rgba(107, 203, 119, 0.4);
    transform: translateY(-1px);
  }

  /* Error */
  .mc-error-icon {
    font-size: 48px;
    color: #FFB347;
  }
  .mc-error-text {
    font-size: 15px;
    color: rgba(255,255,255,0.7);
    text-align: center;
    max-width: 300px;
    line-height: 1.5;
  }
  .mc-retry-btn {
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
  .mc-retry-btn:hover {
    background: rgba(255, 179, 71, 0.2);
    border-color: rgba(255, 179, 71, 0.5);
  }
</style>
