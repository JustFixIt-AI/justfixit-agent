<script lang="ts">
  import { onMount, onDestroy } from "svelte";
  import { health } from "$lib/stores/health.svelte";
  import { auth } from "$lib/stores/auth.svelte";
  import { kidmode } from "$lib/stores/kidmode.svelte";
  import StatusBar from "../components/StatusBar.svelte";
  import mascotImg from "../assets/mascot.png";

  let { onDiagnose, onCategoryPicker, onSettings, onSignIn, onMinecraft, onDiscoverFix, onPrivacyCleaner }: {
    onDiagnose: () => void;
    onCategoryPicker?: () => void;
    onSettings: () => void;
    onSignIn: () => void;
    onMinecraft?: () => void;
    onDiscoverFix?: () => void;
    onPrivacyCleaner?: () => void;
  } = $props();

  let avatarFailed = $state(false);

  $effect(() => {
    void auth.user?.photoURL;
    avatarFailed = false;
  });

  const agentUnavailable = $derived(health.connecting || !!health.error);

  onMount(() => health.start());
  onDestroy(() => health.stop());
</script>

<div class="screen">
  <!-- Subtle network background -->
  <div class="bg-network" aria-hidden="true">
    <svg viewBox="0 0 400 600" class="bg-svg">
      {#each [
        { x: 40, y: 60 }, { x: 360, y: 100 }, { x: 100, y: 180 },
        { x: 300, y: 160 }, { x: 60, y: 320 }, { x: 340, y: 280 },
        { x: 200, y: 400 }, { x: 320, y: 440 }, { x: 80, y: 500 },
        { x: 260, y: 540 }, { x: 180, y: 120 }, { x: 280, y: 360 },
      ] as n}
        <circle cx={n.x} cy={n.y} r="2" fill="rgba(0,198,255,0.15)" />
      {/each}
      {#each [
        { x1: 40, y1: 60, x2: 100, y2: 180 }, { x1: 360, y1: 100, x2: 300, y2: 160 },
        { x1: 100, y1: 180, x2: 200, y2: 400 }, { x1: 300, y1: 160, x2: 340, y2: 280 },
        { x1: 60, y1: 320, x2: 200, y2: 400 }, { x1: 340, y1: 280, x2: 320, y2: 440 },
        { x1: 80, y1: 500, x2: 200, y2: 400 }, { x1: 260, y1: 540, x2: 320, y2: 440 },
        { x1: 180, y1: 120, x2: 300, y2: 160 }, { x1: 280, y1: 360, x2: 260, y2: 540 },
      ] as e}
        <line x1={e.x1} y1={e.y1} x2={e.x2} y2={e.y2} stroke="rgba(0,198,255,0.06)" stroke-width="1" />
      {/each}
    </svg>
  </div>

  <!-- Header bar -->
  <div class="header">
    <div class="brand-text">
      <span class="just">Just</span><span class="fixit">FixIt</span><span class="ai">.AI</span>
    </div>
    <div class="header-right">
      {#if !kidmode.isKidMode}
        {#if auth.isAuthenticated && auth.user}
          <button data-testid="dashboard-user-menu" onclick={onSettings} class="user-btn" aria-label="User menu">
            {#if auth.user.photoURL && !avatarFailed}
              <img
                src={auth.user.photoURL}
                alt=""
                class="user-avatar"
                referrerpolicy="no-referrer"
                onerror={() => avatarFailed = true}
              />
            {:else}
              <div class="user-avatar-placeholder">
                {auth.user.displayName?.[0] || auth.user.email?.[0] || '?'}
              </div>
            {/if}
          </button>
        {:else}
          <button data-testid="dashboard-sign-in" onclick={onSignIn} class="signin-header-btn">Sign In</button>
        {/if}
        <button data-testid="dashboard-settings" onclick={onSettings} class="settings-btn" aria-label="Settings">
          <svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="12" cy="12" r="3"></circle>
            <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"></path>
          </svg>
        </button>
      {/if}
    </div>
  </div>

  <!-- Main content -->
  <div class="content">
    <img src={mascotImg} alt="JustFixIt mascot" class="mascot" />

    <p class="tagline">
      We'll scan for crashes, errors, and broken software — then fix what we find.
    </p>

    {#if !kidmode.isKidMode}
      <button data-testid="dashboard-scan"
        onclick={onDiagnose}
        disabled={agentUnavailable}
        class="scan-btn {agentUnavailable ? 'disabled' : ''}"
      >
        {#if health.connecting}
          Connecting...
        {:else if health.error}
          Agent Offline
        {:else}
          Scan for Issues
        {/if}
      </button>

      {#if onCategoryPicker && !agentUnavailable}
        <button data-testid="dashboard-describe-problem" onclick={onCategoryPicker} class="category-btn">
          I know what's wrong
        </button>
      {/if}
    {/if}

    {#if onMinecraft && !agentUnavailable}
      <button data-testid="dashboard-minecraft-helper" onclick={onMinecraft} class="minecraft-btn">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <rect x="2" y="6" width="20" height="12" rx="2"/>
          <line x1="6" y1="12" x2="10" y2="12"/>
          <line x1="8" y1="10" x2="8" y2="14"/>
          <circle cx="15" cy="11" r="0.5" fill="currentColor"/>
          <circle cx="17" cy="13" r="0.5" fill="currentColor"/>
        </svg>
        Minecraft Helper
      </button>
    {/if}

    {#if !kidmode.isKidMode && onDiscoverFix && !agentUnavailable}
      <button data-testid="dashboard-find-a-certified-fix" onclick={onDiscoverFix} class="discover-btn">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>
        </svg>
        Find a Certified Fix
      </button>
    {/if}

    {#if !kidmode.isKidMode && onPrivacyCleaner}
      <button data-testid="dashboard-privacy-cleaner" onclick={onPrivacyCleaner} class="discover-btn">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
        </svg>
        Privacy Cleanup
      </button>
    {/if}

    {#if health.connecting}
      <div class="connecting">
        <div class="pulse-dot"></div>
        <span>Starting JustFixIt agent...</span>
      </div>
    {:else if health.error}
      <p class="error-msg">We're having trouble connecting. Try closing and reopening JustFixIt.</p>
    {/if}
  </div>

  <StatusBar />
</div>

<style>
  .screen {
    min-height: 100vh;
    display: flex;
    flex-direction: column;
    position: relative;
    background: linear-gradient(160deg, #0a0e27 0%, #0d1b3e 40%, #0a1628 100%);
  }

  /* Subtle network bg */
  .bg-network {
    position: absolute;
    inset: 0;
    pointer-events: none;
    opacity: 0.6;
  }
  .bg-svg {
    width: 100%;
    height: 100%;
  }

  .header {
    position: relative;
    z-index: 10;
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 16px 20px 0;
  }

  .brand-text {
    font-size: 16px;
    font-weight: 700;
    letter-spacing: -0.5px;
  }
  .just { font-weight: 300; color: rgba(255,255,255,0.6); }
  .fixit { font-weight: 800; color: white; }
  .ai {
    font-weight: 600;
    background: linear-gradient(135deg, #00C6FF, #0072FF);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
  }

  .header-right {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .user-btn {
    padding: 0;
    border: none;
    background: none;
    cursor: pointer;
    border-radius: 50%;
    transition: all 0.2s;
  }
  .user-btn:hover {
    opacity: 0.8;
  }

  .user-avatar {
    width: 28px;
    height: 28px;
    border-radius: 50%;
    border: 2px solid rgba(0, 198, 255, 0.4);
  }

  .user-avatar-placeholder {
    width: 28px;
    height: 28px;
    border-radius: 50%;
    border: 2px solid rgba(0, 198, 255, 0.4);
    background: rgba(0, 198, 255, 0.15);
    color: white;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 13px;
    font-weight: 600;
    text-transform: uppercase;
  }

  .signin-header-btn {
    padding: 6px 14px;
    border: 1px solid rgba(0, 198, 255, 0.3);
    background: rgba(0, 198, 255, 0.1);
    color: rgba(255, 255, 255, 0.7);
    font-size: 12px;
    font-weight: 600;
    border-radius: 8px;
    cursor: pointer;
    transition: all 0.2s;
  }
  .signin-header-btn:hover {
    background: rgba(0, 198, 255, 0.2);
    color: white;
  }

  .settings-btn {
    padding: 8px;
    border: none;
    background: none;
    color: rgba(255,255,255,0.4);
    cursor: pointer;
    border-radius: 8px;
    transition: all 0.2s;
  }
  .settings-btn:hover {
    background: rgba(255,255,255,0.08);
    color: rgba(255,255,255,0.7);
  }

  .content {
    position: relative;
    z-index: 10;
    flex: 1;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    padding: 20px 28px;
    gap: 20px;
  }

  .mascot {
    width: 180px;
    height: auto;
    filter: drop-shadow(0 0 24px rgba(0, 198, 255, 0.25));
  }

  .tagline {
    text-align: center;
    font-size: 14px;
    line-height: 1.6;
    color: rgba(255,255,255,0.5);
    max-width: 280px;
  }

  .scan-btn {
    width: 100%;
    max-width: 300px;
    padding: 16px 32px;
    border: none;
    border-radius: 14px;
    font-size: 18px;
    font-weight: 700;
    color: white;
    cursor: pointer;
    background: linear-gradient(135deg, #00C6FF, #0072FF);
    box-shadow: 0 4px 20px rgba(0, 114, 255, 0.4);
    transition: all 0.2s;
    letter-spacing: 0.3px;
  }
  .scan-btn:hover:not(.disabled) {
    box-shadow: 0 6px 28px rgba(0, 114, 255, 0.5);
    transform: translateY(-1px);
  }
  .scan-btn:active:not(.disabled) {
    transform: translateY(0);
    box-shadow: 0 2px 12px rgba(0, 114, 255, 0.3);
  }
  .scan-btn.disabled {
    opacity: 0.4;
    cursor: not-allowed;
    box-shadow: none;
  }

  .connecting {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 13px;
    color: rgba(255,255,255,0.4);
  }
  .pulse-dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: #00C6FF;
    animation: pulse 1.5s ease-in-out infinite;
  }
  @keyframes pulse {
    0%, 100% { opacity: 0.4; transform: scale(0.8); }
    50% { opacity: 1; transform: scale(1.2); }
  }

  .category-btn {
    padding: 10px 24px;
    border: 1px solid rgba(255,255,255,0.12);
    border-radius: 10px;
    font-size: 14px;
    font-weight: 500;
    color: rgba(255,255,255,0.55);
    cursor: pointer;
    background: rgba(255,255,255,0.04);
    transition: all 0.2s;
    letter-spacing: 0.2px;
  }
  .category-btn:hover {
    background: rgba(255,255,255,0.08);
    border-color: rgba(0,198,255,0.25);
    color: rgba(255,255,255,0.8);
  }

  .minecraft-btn {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    padding: 10px 24px;
    border: 1px solid rgba(107, 203, 119, 0.2);
    border-radius: 10px;
    font-size: 14px;
    font-weight: 500;
    color: rgba(107, 203, 119, 0.7);
    cursor: pointer;
    background: rgba(107, 203, 119, 0.06);
    transition: all 0.2s;
    letter-spacing: 0.2px;
  }
  .minecraft-btn:hover {
    background: rgba(107, 203, 119, 0.12);
    border-color: rgba(107, 203, 119, 0.35);
    color: #6BCB77;
  }

  .discover-btn {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    padding: 10px 24px;
    border: 1px solid rgba(0, 198, 255, 0.2);
    border-radius: 10px;
    font-size: 14px;
    font-weight: 500;
    color: rgba(0, 198, 255, 0.7);
    cursor: pointer;
    background: rgba(0, 198, 255, 0.06);
    transition: all 0.2s;
    letter-spacing: 0.2px;
  }
  .discover-btn:hover {
    background: rgba(0, 198, 255, 0.12);
    border-color: rgba(0, 198, 255, 0.35);
    color: #00c6ff;
  }

  .error-msg {
    font-size: 13px;
    padding: 8px 16px;
    border-radius: 8px;
    background: rgba(254, 178, 178, 0.15);
    color: #FC8181;
    border: 1px solid rgba(254, 178, 178, 0.2);
  }
</style>
