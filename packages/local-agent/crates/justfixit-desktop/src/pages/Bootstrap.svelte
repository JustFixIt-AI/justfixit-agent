<script lang="ts">
  import { bootstrap } from "$lib/stores/bootstrap.svelte";
  import { onMount } from "svelte";
  import mascotImg from "../assets/mascot.png";

  let entered = $state(false);
  let wandWaving = $state(false);
  let networkReady = $state(false);
  let showReady = $state(false);

  onMount(() => {
    bootstrap.start();
    requestAnimationFrame(() => {
      entered = true;
      setTimeout(() => { networkReady = true; }, 300);
      setTimeout(() => { wandWaving = true; }, 600);
    });
  });

  $effect(() => {
    if (bootstrap.ready && !showReady) {
      showReady = true;
    }
  });

  const stageLabels: Record<string, string> = {
    checking: "Converging your neural fix network...",
    downloading_agent: "Downloading repair engine...",
    downloading_model: "Loading AI model...",
    starting: "Connecting...",
    ready: "Connected",
    error: "Something went wrong",
  };

  function formatSize(mb: number): string {
    if (mb >= 1024) return `${(mb / 1024).toFixed(1)} GB`;
    return `${mb} MB`;
  }
</script>

<div class="startup-screen">
  <!-- Neural network background -->
  <div class="network-bg" class:active={networkReady}>
    <svg viewBox="0 0 400 600" class="network-svg" aria-hidden="true">
      <!-- Network nodes -->
      {#each [
        { x: 60, y: 80, d: 0 }, { x: 340, y: 120, d: 100 },
        { x: 120, y: 200, d: 200 }, { x: 280, y: 180, d: 150 },
        { x: 50, y: 340, d: 300 }, { x: 350, y: 300, d: 250 },
        { x: 180, y: 400, d: 400 }, { x: 320, y: 420, d: 350 },
        { x: 80, y: 500, d: 450 }, { x: 250, y: 520, d: 500 },
        { x: 160, y: 100, d: 50 }, { x: 300, y: 350, d: 280 },
        { x: 40, y: 440, d: 380 }, { x: 360, y: 500, d: 420 },
      ] as node}
        <circle
          cx={node.x} cy={node.y} r="3"
          class="node"
          style="animation-delay: {node.d}ms"
        />
      {/each}

      <!-- Network edges converging to center -->
      {#each [
        { x1: 60, y1: 80, x2: 200, y2: 280, d: 100 },
        { x1: 340, y1: 120, x2: 200, y2: 280, d: 200 },
        { x1: 120, y1: 200, x2: 200, y2: 280, d: 150 },
        { x1: 280, y1: 180, x2: 200, y2: 280, d: 250 },
        { x1: 50, y1: 340, x2: 200, y2: 280, d: 300 },
        { x1: 350, y1: 300, x2: 200, y2: 280, d: 350 },
        { x1: 180, y1: 400, x2: 200, y2: 280, d: 400 },
        { x1: 320, y1: 420, x2: 200, y2: 280, d: 450 },
        { x1: 80, y1: 500, x2: 200, y2: 280, d: 500 },
        { x1: 250, y1: 520, x2: 200, y2: 280, d: 550 },
        { x1: 60, y1: 80, x2: 120, y2: 200, d: 120 },
        { x1: 340, y1: 120, x2: 280, y2: 180, d: 180 },
        { x1: 50, y1: 340, x2: 180, y2: 400, d: 320 },
        { x1: 350, y1: 300, x2: 320, y2: 420, d: 380 },
        { x1: 160, y1: 100, x2: 280, y2: 180, d: 160 },
        { x1: 300, y1: 350, x2: 250, y2: 520, d: 400 },
      ] as edge}
        <line
          x1={edge.x1} y1={edge.y1} x2={edge.x2} y2={edge.y2}
          class="edge"
          style="animation-delay: {edge.d}ms"
        />
      {/each}

      <!-- Data pulses traveling along edges -->
      {#each [
        { x1: 60, y1: 80, x2: 200, y2: 280, d: 800 },
        { x1: 340, y1: 120, x2: 200, y2: 280, d: 1200 },
        { x1: 50, y1: 340, x2: 200, y2: 280, d: 1600 },
        { x1: 350, y1: 300, x2: 200, y2: 280, d: 2000 },
        { x1: 180, y1: 400, x2: 200, y2: 280, d: 2400 },
        { x1: 250, y1: 520, x2: 200, y2: 280, d: 2800 },
      ] as pulse}
        <circle r="2" class="pulse-dot" style="animation-delay: {pulse.d}ms">
          <animateMotion
            dur="1.5s"
            repeatCount="indefinite"
            begin="{pulse.d}ms"
            path="M{pulse.x1},{pulse.y1} L{pulse.x2},{pulse.y2}"
          />
        </circle>
      {/each}
    </svg>
  </div>

  <!-- Main content layer -->
  <div class="content-layer">
    {#if bootstrap.error}
      <!-- Error state -->
      <div class="error-card" class:entered>
        <div class="error-icon">!</div>
        <p class="error-title">
          {bootstrap.updateUrl ? "Time for an update" : "Setup couldn't complete"}
        </p>
        <p class="error-detail">{bootstrap.error}</p>
        <div class="error-actions">
          <!-- "Try Again" appears only when another attempt could actually
               succeed. A shell below the minimum, or a platform we do not ship,
               fails identically every time — a button that cannot work is worse
               than no button. target="_blank" opens in the real browser via the
               shell plugin (tauri.conf.json plugins.shell.open). -->
          {#if bootstrap.updateUrl}
            <a data-testid="bootstrap-get-the-update" href={bootstrap.updateUrl} target="_blank" class="retry-btn">Get the update</a>
          {:else if bootstrap.ready}
            {#if bootstrap.localOnly}
              <button data-testid="bootstrap-continue-offline" onclick={() => bootstrap.dismissError()} class="retry-btn">Continue Offline</button>
            {:else}
              <button data-testid="bootstrap-continue-cloud" onclick={() => bootstrap.dismissError()} class="retry-btn">Use Cloud AI</button>
            {/if}
          {:else if bootstrap.retryable}
            <button data-testid="bootstrap-try-again" onclick={() => bootstrap.retry()} class="retry-btn">Try Again</button>
          {/if}
          <a data-testid="bootstrap-get-help" href="https://justfixit.ai/contact" target="_blank" rel="noopener noreferrer" class="support-link">Get Help</a>
        </div>
      </div>

    {:else}
      <!-- Mascot entrance -->
      <div class="mascot-container" class:entered class:waving={wandWaving}>
        <img src={mascotImg} alt="JustFixIt mascot" class="mascot" />
        <!-- Wand sparkles -->
        {#if wandWaving}
          <div class="sparkles">
            {#each Array(6) as _, i}
              <div class="sparkle" style="--i: {i}; --delay: {i * 200 + 600}ms"></div>
            {/each}
          </div>
        {/if}
      </div>

      <!-- Brand -->
      <div class="brand" class:entered>
        <span class="brand-just">Just</span><span class="brand-fix">FixIt</span><span class="brand-ai">.AI</span>
      </div>

      {#if bootstrap.showModelOptIn}
        <!-- Model opt-in card -->
        <div class="model-card" class:entered>
          <div class="model-card-header">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#00C6FF" stroke-width="2">
              <path d="M12 2L2 7l10 5 10-5-10-5z" /><path d="M2 17l10 5 10-5" /><path d="M2 12l10 5 10-5" />
            </svg>
            <span class="model-card-title">Local AI Brain</span>
          </div>
          <p class="model-card-desc">
            For faster, private repairs — even offline — we can download
            a small AI model ({formatSize(bootstrap.modelSizeMb)}).
            It runs entirely on your {navigator.platform.includes("Mac") ? "Mac" : "computer"}.
          </p>
          <p class="model-card-note">
            {#if bootstrap.localOnly}
              Local-Only Mode is active — cloud AI is disabled. You can continue with offline certified fixes or download a local model.
            {:else}
              You can always use cloud AI instead — it works right now.
            {/if}
          </p>
          <div class="model-card-actions">
            {#if bootstrap.localOnly}
              <button data-testid="bootstrap-skip-local-only" onclick={() => bootstrap.skipModel()} class="model-skip-btn">
                Skip — offline fixes only
              </button>
            {:else}
              <button data-testid="bootstrap-skip-use-cloud" onclick={() => bootstrap.skipModel()} class="model-skip-btn">
                Skip — use cloud
              </button>
            {/if}
            <button data-testid="bootstrap-download" onclick={() => bootstrap.downloadModel()} class="model-download-btn">
              Download ({formatSize(bootstrap.modelSizeMb)})
            </button>
          </div>
        </div>

      {:else if bootstrap.modelDownloading}
        <!-- Model downloading -->
        <div class="status-area entered">
          <div class="progress-track">
            <div class="progress-fill progress-indeterminate"></div>
          </div>
          <p class="status-text">Downloading AI model... this may take a few minutes</p>
          <p class="status-sub">You can close the app — download will resume next launch</p>
        </div>

      {:else if showReady}
        <!-- Ready state -->
        <div class="ready-badge">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
            <polyline points="20 6 9 17 4 12"></polyline>
          </svg>
          Ready!
        </div>
      {:else}
        <!-- Loading state -->
        <div class="status-area" class:entered>
          <div class="progress-track">
            <div class="progress-fill" style="width: {Math.max(bootstrap.progress * 100, 5)}%"></div>
          </div>
          <p class="status-text">{stageLabels[bootstrap.stage] || bootstrap.message}</p>
          {#if bootstrap.downloading}
            <p class="status-bytes">{bootstrap.downloadLabel}</p>
          {/if}
        </div>
      {/if}
    {/if}
  </div>
</div>

<style>
  .startup-screen {
    min-height: 100vh;
    position: relative;
    overflow: hidden;
    background: linear-gradient(160deg, #0a0e27 0%, #0d1b3e 40%, #0a1628 100%);
  }

  /* ── Neural network background ── */
  .network-bg {
    position: absolute;
    inset: 0;
    opacity: 0;
    transition: opacity 1.2s ease;
  }
  .network-bg.active { opacity: 1; }

  .network-svg {
    width: 100%;
    height: 100%;
  }

  .node {
    fill: #00C6FF;
    opacity: 0;
    animation: nodeAppear 0.6s ease forwards;
  }
  @keyframes nodeAppear {
    from { opacity: 0; r: 0; }
    to { opacity: 0.6; r: 3; }
  }

  .edge {
    stroke: rgba(0, 198, 255, 0.12);
    stroke-width: 1;
    stroke-dasharray: 400;
    stroke-dashoffset: 400;
    animation: edgeDraw 1.2s ease forwards;
  }
  @keyframes edgeDraw {
    to { stroke-dashoffset: 0; }
  }

  .pulse-dot {
    fill: #00C6FF;
    opacity: 0.8;
  }

  /* ── Content layer ── */
  .content-layer {
    position: relative;
    z-index: 10;
    min-height: 100vh;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 24px;
    padding: 40px 28px;
  }

  /* ── Mascot entrance ── */
  .mascot-container {
    position: relative;
    opacity: 0;
    transform: translateY(-80px) scale(0.3);
    transition: all 0.8s cubic-bezier(0.34, 1.56, 0.64, 1);
  }
  .mascot-container.entered {
    opacity: 1;
    transform: translateY(0) scale(1);
  }
  .mascot-container.waving {
    animation: wandWave 2s ease-in-out infinite;
  }
  @keyframes wandWave {
    0%, 100% { transform: rotate(0deg); }
    15% { transform: rotate(6deg); }
    30% { transform: rotate(-4deg); }
    45% { transform: rotate(3deg); }
    60% { transform: rotate(0deg); }
  }

  .mascot {
    width: 180px;
    height: auto;
    filter: drop-shadow(0 0 30px rgba(0, 198, 255, 0.3));
  }

  /* ── Sparkles ── */
  .sparkles {
    position: absolute;
    inset: -20px;
    pointer-events: none;
  }
  .sparkle {
    position: absolute;
    width: 4px;
    height: 4px;
    border-radius: 50%;
    background: #00C6FF;
    opacity: 0;
    animation: sparkleFloat 2s ease-in-out infinite;
    animation-delay: var(--delay);
  }
  .sparkle:nth-child(1) { top: 10%; left: 85%; }
  .sparkle:nth-child(2) { top: 25%; left: 95%; }
  .sparkle:nth-child(3) { top: 5%; left: 75%; }
  .sparkle:nth-child(4) { top: 40%; left: 90%; }
  .sparkle:nth-child(5) { top: 15%; left: 100%; }
  .sparkle:nth-child(6) { top: 35%; left: 80%; }

  @keyframes sparkleFloat {
    0% { opacity: 0; transform: scale(0) translateY(0); }
    30% { opacity: 1; transform: scale(1.5) translateY(-8px); }
    60% { opacity: 0.8; transform: scale(1) translateY(-16px); }
    100% { opacity: 0; transform: scale(0) translateY(-24px); }
  }

  /* ── Brand ── */
  .brand {
    font-size: 28px;
    font-weight: 700;
    letter-spacing: -0.5px;
    opacity: 0;
    transform: translateY(20px);
    transition: all 0.6s ease 0.3s;
  }
  .brand.entered {
    opacity: 1;
    transform: translateY(0);
  }
  .brand-just { font-weight: 300; color: rgba(255,255,255,0.7); }
  .brand-fix { font-weight: 800; color: white; }
  .brand-ai {
    font-weight: 600;
    background: linear-gradient(135deg, #00C6FF, #0072FF);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
  }

  /* ── Progress ── */
  .status-area {
    width: 100%;
    max-width: 280px;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 12px;
    opacity: 0;
    transform: translateY(20px);
    transition: all 0.6s ease 0.6s;
  }
  .status-area.entered {
    opacity: 1;
    transform: translateY(0);
  }

  .progress-track {
    width: 100%;
    height: 4px;
    border-radius: 4px;
    background: rgba(255, 255, 255, 0.1);
    overflow: hidden;
  }
  .progress-fill {
    height: 100%;
    border-radius: 4px;
    background: linear-gradient(90deg, #00C6FF, #0072FF);
    transition: width 0.4s ease;
    box-shadow: 0 0 12px rgba(0, 198, 255, 0.4);
  }

  .status-text {
    font-size: 13px;
    color: rgba(255, 255, 255, 0.5);
    letter-spacing: 0.3px;
  }

  /* Tabular figures so the digits do not jitter as the count climbs. */
  .status-bytes {
    margin-top: 4px;
    font-size: 12px;
    color: rgba(255, 255, 255, 0.35);
    font-variant-numeric: tabular-nums;
    letter-spacing: 0.3px;
  }

  /* ── Ready badge ── */
  .ready-badge {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 10px 24px;
    border-radius: 24px;
    background: rgba(56, 161, 105, 0.2);
    border: 1px solid rgba(56, 161, 105, 0.4);
    color: #68D391;
    font-size: 16px;
    font-weight: 700;
    animation: readyPop 0.5s cubic-bezier(0.34, 1.56, 0.64, 1);
  }
  @keyframes readyPop {
    from { opacity: 0; transform: scale(0.5); }
    to { opacity: 1; transform: scale(1); }
  }

  /* ── Error ── */
  .error-card {
    text-align: center;
    max-width: 320px;
    opacity: 0;
    transform: translateY(20px);
    transition: all 0.6s ease;
  }
  .error-card.entered {
    opacity: 1;
    transform: translateY(0);
  }
  .error-icon {
    width: 56px;
    height: 56px;
    border-radius: 50%;
    background: rgba(254, 178, 178, 0.15);
    color: #FC8181;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 28px;
    font-weight: bold;
    margin: 0 auto 16px;
  }
  .error-title {
    font-size: 18px;
    font-weight: 600;
    color: white;
    margin-bottom: 8px;
  }
  .error-detail {
    font-size: 13px;
    color: rgba(255,255,255,0.5);
    margin-bottom: 20px;
  }
  .error-actions {
    display: flex;
    gap: 12px;
    justify-content: center;
  }
  .retry-btn {
    padding: 10px 24px;
    border: none;
    border-radius: 10px;
    font-weight: 600;
    color: white;
    cursor: pointer;
    background: linear-gradient(135deg, #FC8181, #E53E3E);
  }
  /* The update action is an anchor, not a button — it leaves the app. Without
     these the two error states render differently: an underlined inline link
     next to a padded button. */
  a.retry-btn {
    display: inline-block;
    text-decoration: none;
    text-align: center;
  }
  .support-link {
    padding: 10px 24px;
    border-radius: 10px;
    border: 1px solid rgba(255,255,255,0.2);
    color: rgba(255,255,255,0.6);
    text-decoration: none;
    font-weight: 500;
  }

  /* ── Model opt-in card ── */
  .model-card {
    width: 100%;
    max-width: 340px;
    padding: 20px;
    border-radius: 16px;
    background: rgba(0, 198, 255, 0.06);
    border: 1px solid rgba(0, 198, 255, 0.15);
    opacity: 0;
    transform: translateY(16px);
    transition: all 0.5s ease;
  }
  .model-card.entered {
    opacity: 1;
    transform: translateY(0);
  }
  .model-card-header {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-bottom: 10px;
  }
  .model-card-title {
    font-size: 15px;
    font-weight: 700;
    color: white;
  }
  .model-card-desc {
    font-size: 13px;
    color: rgba(255,255,255,0.6);
    line-height: 1.6;
    margin-bottom: 8px;
  }
  .model-card-note {
    font-size: 11px;
    color: rgba(255,255,255,0.3);
    margin-bottom: 16px;
  }
  .model-card-actions {
    display: flex;
    gap: 10px;
  }
  .model-skip-btn {
    flex: 1;
    padding: 10px 12px;
    border: 1px solid rgba(255,255,255,0.15);
    border-radius: 10px;
    background: transparent;
    color: rgba(255,255,255,0.5);
    font-size: 13px;
    cursor: pointer;
    transition: all 0.2s;
  }
  .model-skip-btn:hover { background: rgba(255,255,255,0.06); }
  .model-download-btn {
    flex: 1;
    padding: 10px 12px;
    border: none;
    border-radius: 10px;
    background: linear-gradient(135deg, #00C6FF, #0072FF);
    color: white;
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    box-shadow: 0 2px 12px rgba(0, 114, 255, 0.3);
    transition: all 0.2s;
  }
  .model-download-btn:hover { box-shadow: 0 4px 16px rgba(0, 114, 255, 0.4); }

  .progress-indeterminate {
    width: 30% !important;
    animation: indeterminate 1.5s ease-in-out infinite;
  }
  @keyframes indeterminate {
    0% { margin-left: 0; width: 30%; }
    50% { margin-left: 35%; width: 30%; }
    100% { margin-left: 70%; width: 30%; }
  }

  .status-sub {
    font-size: 11px;
    color: rgba(255,255,255,0.3);
  }
</style>
