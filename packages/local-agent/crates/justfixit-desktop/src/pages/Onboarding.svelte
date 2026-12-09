<script lang="ts">
  import { onMount } from "svelte";
  import { consent } from "$lib/stores/consent.svelte";
  import { permissions } from "$lib/stores/permissions.svelte";
  import { settings } from "$lib/stores/settings.svelte";
  import mascotImg from "../assets/mascot.png";

  let { onComplete }: { onComplete: () => void } = $props();

  let step = $state(1);
  let tosAgreed = $state(false);
  let accepting = $state(false);
  let starting = $state(false);
  let direction = $state<"forward" | "back">("forward");
  // Capture re-consent status before consent.accept() updates the ToS version
  // on step 4 so re-consent never clobbers existing user settings (BUG-046).
  let isReConsent = $state(consent.needsReConsent);

  onMount(() => {
    if (consent.needsReConsent) {
      isReConsent = true;
    }
    permissions.load();
    void settings.load();
    // Re-check live permission status when returning from System Settings so
    // the step-3 badges update immediately without re-navigating.
    const refreshOnFocus = () => permissions.load();
    window.addEventListener("focus", refreshOnFocus);
    return () => window.removeEventListener("focus", refreshOnFocus);
  });

  function nextStep() {
    direction = "forward";
    step++;
    if (step === 3) {
      // Re-check live status whenever the permission step is (re-)entered.
      permissions.load();
    }
  }

  function prevStep() {
    direction = "back";
    step--;
  }

  function handleSkipPermissions() {
    direction = "forward";
    step = 4;
  }

  async function handleAccept() {
    if (consent.needsReConsent) {
      isReConsent = true;
    }
    accepting = true;
    try {
      await consent.accept();
      direction = "forward";
      step = 5;
    } catch {
      // Consent still recorded in localStorage even if file write fails
      direction = "forward";
      step = 5;
    } finally {
      accepting = false;
    }
  }

  async function handleStart() {
    starting = true;
    try {
      // Registers the LaunchAgent (autoStart defaults true from 34-02) as the
      // final step of first-time onboarding per D-06, never clobbering saved
      // user settings during ToS re-consent (BUG-046).
      if (!isReConsent) {
        if (settings.loading) {
          await settings.load();
        }
        await settings.save();
      }
    } finally {
      starting = false;
    }
    onComplete();
  }
</script>

<div class="screen">
  <div class="progress-dots">
    {#each [1, 2, 3, 4, 5] as dot}
      <span class="dot" class:active={dot === step} class:completed={dot < step}></span>
    {/each}
  </div>

  <div class="step-container" class:slide-forward={direction === "forward"} class:slide-back={direction === "back"}>
    {#if step === 1}
      <div class="step step-welcome">
        <img src={mascotImg} alt="JustFixIt mascot" class="mascot" />
        <h1 class="title">Welcome to JustFixIt.AI</h1>
        <p class="tagline">Your AI-powered computer repair assistant. We find problems and fix them — so you don't have to.</p>
        <button data-testid="onboarding-get-started" class="btn btn-primary" onclick={nextStep}>Get Started</button>
      </div>

    {:else if step === 2}
      <div class="step step-how">
        <h2 class="section-title">How It Works</h2>
        <div class="cards">
          <div class="card">
            <div class="card-icon">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <circle cx="11" cy="11" r="8"/>
                <line x1="21" y1="21" x2="16.65" y2="16.65"/>
              </svg>
            </div>
            <h3>Scan</h3>
            <p>Quietly checks your system for errors, slowdowns, and security risks</p>
          </div>
          <div class="card">
            <div class="card-icon">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M12 2a8 8 0 0 0-8 8c0 3.4 2.1 6.3 5 7.5V20h6v-2.5c2.9-1.2 5-4.1 5-7.5a8 8 0 0 0-8-8z"/>
                <line x1="10" y1="22" x2="14" y2="22"/>
              </svg>
            </div>
            <h3>Diagnose</h3>
            <p>AI analyzes findings and identifies the root cause of each issue</p>
          </div>
          <div class="card">
            <div class="card-icon">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"/>
              </svg>
            </div>
            <h3>Fix</h3>
            <p>Certified repairs run safely with automatic backup — always reversible</p>
          </div>
        </div>
        <div class="nav-buttons">
          <button data-testid="onboarding-back" class="btn btn-ghost" onclick={prevStep}>Back</button>
          <button data-testid="onboarding-next" class="btn btn-primary" onclick={nextStep}>Next</button>
        </div>
      </div>

    {:else if step === 3}
      <div class="step step-permissions">
        <h2 class="permissions-heading">One more thing</h2>
        <p class="permissions-subtitle">
          {#if permissions.platform === "macos"}
            JustFixIt needs these permissions to back up files and apply fixes safely on your Mac. You can skip this and grant them later.
          {:else if permissions.platform === "windows"}
            JustFixIt uses Windows administrator privileges when applying system repairs and safety backups.
          {:else}
            JustFixIt uses PolicyKit (pkexec) or the root helper service when applying system repairs on Linux.
          {/if}
        </p>

        <div class="cards">
          {#if permissions.platform === "macos"}
            <div class="card">
            <div class="card-icon">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <rect x="3" y="11" width="18" height="11" rx="2"/>
                <path d="M7 11V7a5 5 0 0 1 10 0v4"/>
              </svg>
            </div>
            <div class="permission-body">
              <div class="permission-row">
                <h3>Full Disk Access</h3>
                {#if permissions.loading}
                  <span class="perm-pill perm-pill-checking">Checking…</span>
                {:else if permissions.fullDiskAccess}
                  <span class="perm-pill perm-pill-granted">Granted</span>
                {:else}
                  <span class="perm-pill perm-pill-needed">Not granted</span>
                {/if}
              </div>
              <p>So we can safely back up your files before fixing anything, and check the parts of your Mac that need attention.</p>
              <button data-testid="onboarding-open-system-settings" class="perm-open-btn" onclick={() => permissions.openPane('full_disk_access')}>Open System Settings</button>
            </div>
          </div>

          <div class="card">
            <div class="card-icon">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <circle cx="12" cy="12" r="3"/>
                <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>
              </svg>
            </div>
            <div class="permission-body">
              <div class="permission-row">
                <h3>Accessibility</h3>
                {#if permissions.loading}
                  <span class="perm-pill perm-pill-checking">Checking…</span>
                {:else if permissions.accessibility}
                  <span class="perm-pill perm-pill-granted">Granted</span>
                {:else}
                  <span class="perm-pill perm-pill-needed">Not granted</span>
                {/if}
              </div>
              <p>So we can safely apply fixes to your apps and settings on your behalf.</p>
              <button data-testid="onboarding-open-system-settings-2" class="perm-open-btn" onclick={() => permissions.openPane('accessibility')}>Open System Settings</button>
            </div>
          </div>

          <div class="card">
            <div class="card-icon">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
              </svg>
            </div>
            <div class="permission-body">
              <div class="permission-row">
                <h3>Administrator Access</h3>
                {#if permissions.loading}
                  <span class="perm-pill perm-pill-checking">Checking…</span>
                {:else if permissions.helperInstalled || permissions.isElevated}
                  <span class="perm-pill perm-pill-granted">Helper Active</span>
                {:else}
                  <span class="perm-pill perm-pill-granted">On-Demand Prompt</span>
                {/if}
              </div>
              <p>
                {#if permissions.helperInstalled || permissions.isElevated}
                  The background repair helper is active — certified fixes can run without repeated password prompts.
                {:else}
                  When a repair needs administrator access (like flushing DNS or restarting system services), macOS will ask for your password before running it.
                {/if}
              </p>
            </div>
          </div>
          {:else if permissions.platform === "windows"}
            <div class="card">
              <div class="card-icon">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                  <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                </svg>
              </div>
              <div class="permission-body">
                <div class="permission-row">
                  <h3>Administrator Privileges (UAC)</h3>
                  {#if permissions.loading}
                    <span class="perm-pill perm-pill-checking">Checking…</span>
                  {:else if permissions.helperInstalled || permissions.isElevated}
                    <span class="perm-pill perm-pill-granted">Helper Active</span>
                  {:else}
                    <span class="perm-pill perm-pill-granted">On-Demand UAC</span>
                  {/if}
                </div>
                <p>
                  {#if permissions.helperInstalled || permissions.isElevated}
                    The JustFixIt Windows helper service is active, enabling seamless system repairs and restore points.
                  {:else}
                    Windows will show a User Account Control (UAC) prompt when a repair needs administrator access (such as Windows Update, services, or HKLM registry fixes).
                  {/if}
                </p>
              </div>
            </div>
          {:else}
            <div class="card">
              <div class="card-icon">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                  <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                </svg>
              </div>
              <div class="permission-body">
                <div class="permission-row">
                  <h3>Administrator Elevation (PolicyKit)</h3>
                  {#if permissions.loading}
                    <span class="perm-pill perm-pill-checking">Checking…</span>
                  {:else if permissions.helperInstalled || permissions.isElevated}
                    <span class="perm-pill perm-pill-granted">Helper Active</span>
                  {:else if permissions.canElevate}
                    <span class="perm-pill perm-pill-granted">pkexec Ready</span>
                  {:else}
                    <span class="perm-pill perm-pill-needed">Missing pkexec</span>
                  {/if}
                </div>
                <p>
                  {#if permissions.canElevate}
                    System repairs (like restarting systemd services or flushing DNS) will prompt for your administrator password via PolicyKit (pkexec).
                  {:else}
                    PolicyKit (pkexec) was not found. Install polkit/pkexec so JustFixIt can elevate when repairing system services.
                  {/if}
                </p>
              </div>
            </div>
          {/if}
        </div>

        <div class="nav-buttons">
          <button data-testid="onboarding-back-2" class="btn btn-ghost" onclick={prevStep}>Back</button>
          <button data-testid="onboarding-continue" class="btn btn-primary" onclick={nextStep}>Continue</button>
        </div>
        <button data-testid="onboarding-skip-for-now" onclick={handleSkipPermissions} class="skip-link">Skip for now</button>
      </div>

    {:else if step === 4}
      <div class="step step-terms">
        <h2 class="section-title">Terms & Privacy</h2>
        <p class="terms-intro">Here's what you need to know, in plain English:</p>
        <div class="terms-scroll">
          <div class="term-item">
            <span class="term-icon">
              <svg viewBox="0 0 20 20" fill="currentColor" width="16" height="16"><path fill-rule="evenodd" d="M16.707 5.293a1 1 0 010 1.414l-8 8a1 1 0 01-1.414 0l-4-4a1 1 0 011.414-1.414L8 12.586l7.293-7.293a1 1 0 011.414 0z" clip-rule="evenodd"/></svg>
            </span>
            <span>We scan your system for errors, crashes, and security risks</span>
          </div>
          <div class="term-item">
            <span class="term-icon">
              <svg viewBox="0 0 20 20" fill="currentColor" width="16" height="16"><path fill-rule="evenodd" d="M16.707 5.293a1 1 0 010 1.414l-8 8a1 1 0 01-1.414 0l-4-4a1 1 0 011.414-1.414L8 12.586l7.293-7.293a1 1 0 011.414 0z" clip-rule="evenodd"/></svg>
            </span>
            <span>Fixes create a backup snapshot first — always reversible</span>
          </div>
          <div class="term-item">
            <span class="term-icon">
              <svg viewBox="0 0 20 20" fill="currentColor" width="16" height="16"><path fill-rule="evenodd" d="M16.707 5.293a1 1 0 010 1.414l-8 8a1 1 0 01-1.414 0l-4-4a1 1 0 011.414-1.414L8 12.586l7.293-7.293a1 1 0 011.414 0z" clip-rule="evenodd"/></svg>
            </span>
            <span>No personal data leaves your computer without your permission</span>
          </div>
          <div class="term-item">
            <span class="term-icon">
              <svg viewBox="0 0 20 20" fill="currentColor" width="16" height="16"><path fill-rule="evenodd" d="M16.707 5.293a1 1 0 010 1.414l-8 8a1 1 0 01-1.414 0l-4-4a1 1 0 011.414-1.414L8 12.586l7.293-7.293a1 1 0 011.414 0z" clip-rule="evenodd"/></svg>
            </span>
            <span>Anonymous diagnostics help us improve (opt-in only)</span>
          </div>
          <div class="term-item">
            <span class="term-icon">
              <svg viewBox="0 0 20 20" fill="currentColor" width="16" height="16"><path fill-rule="evenodd" d="M16.707 5.293a1 1 0 010 1.414l-8 8a1 1 0 01-1.414 0l-4-4a1 1 0 011.414-1.414L8 12.586l7.293-7.293a1 1 0 011.414 0z" clip-rule="evenodd"/></svg>
            </span>
            <span>You can uninstall at any time — your data stays yours</span>
          </div>
        </div>

        <label class="checkbox-row">
          <input data-testid="onboarding-tos-checkbox" type="checkbox" bind:checked={tosAgreed} class="tos-checkbox" />
          <span class="checkbox-label">
            I agree to the
            <a data-testid="onboarding-terms-of-service" href="https://justfixit.ai/terms" target="_blank" rel="noopener">Terms of Service</a>
            and
            <a data-testid="onboarding-privacy-policy" href="https://justfixit.ai/privacy" target="_blank" rel="noopener">Privacy Policy</a>
          </span>
        </label>

        <div class="nav-buttons">
          <button data-testid="onboarding-back-3" class="btn btn-ghost" onclick={prevStep}>Back</button>
          <button data-testid="onboarding-accept"
            class="btn btn-primary"
            onclick={handleAccept}
            disabled={!tosAgreed || accepting}
          >
            {accepting ? "Saving..." : "Accept & Continue"}
          </button>
        </div>
      </div>

    {:else if step === 5}
      <div class="step step-ready">
        <img src={mascotImg} alt="JustFixIt mascot waving" class="mascot mascot-wave" />
        <h1 class="title">You're all set!</h1>
        <p class="tagline">JustFixIt is ready to keep your computer running smoothly.</p>
        <button data-testid="onboarding-start" class="btn btn-primary btn-large" onclick={handleStart} disabled={starting}>
          {starting ? "Starting..." : "Start Scanning"}
        </button>
      </div>
    {/if}
  </div>
</div>

<style>
  .screen {
    min-height: 100vh;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    background: linear-gradient(160deg, #0a0e27 0%, #0d1b3e 40%, #0a1628 100%);
    padding: 24px;
    gap: 24px;
  }

  .progress-dots {
    display: flex;
    gap: 8px;
  }

  .dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: rgba(255, 255, 255, 0.15);
    transition: all 0.4s ease;
  }

  .dot.active {
    background: #00c6ff;
    box-shadow: 0 0 8px rgba(0, 198, 255, 0.5);
    transform: scale(1.25);
  }

  .dot.completed {
    background: rgba(0, 198, 255, 0.5);
  }

  .step-container {
    width: 100%;
    max-width: 420px;
    display: flex;
    justify-content: center;
  }

  .step {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 16px;
    width: 100%;
    animation: stepIn 0.4s ease;
  }

  @keyframes stepIn {
    from {
      opacity: 0;
      transform: translateY(12px);
    }
    to {
      opacity: 1;
      transform: translateY(0);
    }
  }

  .mascot {
    width: 140px;
    height: auto;
    filter: drop-shadow(0 0 32px rgba(0, 198, 255, 0.3));
    margin-bottom: 8px;
  }

  .mascot-wave {
    animation: wave 1.5s ease-in-out infinite alternate;
  }

  @keyframes wave {
    from { transform: rotate(-3deg) scale(1); }
    to { transform: rotate(3deg) scale(1.03); }
  }

  .title {
    font-size: 26px;
    font-weight: 700;
    color: white;
    text-align: center;
    margin: 0;
    letter-spacing: -0.3px;
  }

  .section-title {
    font-size: 22px;
    font-weight: 700;
    color: white;
    text-align: center;
    margin: 0;
  }

  .tagline {
    font-size: 15px;
    color: rgba(255, 255, 255, 0.55);
    text-align: center;
    margin: 0;
    line-height: 1.6;
    max-width: 320px;
  }

  .cards {
    display: flex;
    flex-direction: column;
    gap: 12px;
    width: 100%;
    margin: 8px 0;
  }

  .card {
    background: rgba(255, 255, 255, 0.04);
    border: 1px solid rgba(255, 255, 255, 0.08);
    border-radius: 14px;
    padding: 16px 18px;
    display: flex;
    align-items: flex-start;
    gap: 14px;
    transition: background 0.2s;
  }

  .card:hover {
    background: rgba(255, 255, 255, 0.06);
  }

  .card-icon {
    width: 36px;
    height: 36px;
    min-width: 36px;
    border-radius: 10px;
    background: linear-gradient(135deg, rgba(0, 198, 255, 0.15), rgba(0, 114, 255, 0.15));
    display: flex;
    align-items: center;
    justify-content: center;
    color: #00c6ff;
  }

  .card-icon svg {
    width: 18px;
    height: 18px;
  }

  .card h3 {
    font-size: 15px;
    font-weight: 600;
    color: white;
    margin: 0 0 2px;
  }

  .card p {
    font-size: 13px;
    color: rgba(255, 255, 255, 0.5);
    margin: 0;
    line-height: 1.5;
  }

  .terms-intro {
    font-size: 14px;
    color: rgba(255, 255, 255, 0.5);
    text-align: center;
    margin: 0;
  }

  .terms-scroll {
    display: flex;
    flex-direction: column;
    gap: 10px;
    width: 100%;
    max-height: 260px;
    overflow-y: auto;
    padding: 16px;
    background: rgba(255, 255, 255, 0.03);
    border: 1px solid rgba(255, 255, 255, 0.06);
    border-radius: 14px;
  }

  .terms-scroll::-webkit-scrollbar {
    width: 4px;
  }

  .terms-scroll::-webkit-scrollbar-thumb {
    background: rgba(255, 255, 255, 0.15);
    border-radius: 4px;
  }

  .term-item {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    font-size: 14px;
    color: rgba(255, 255, 255, 0.75);
    line-height: 1.5;
  }

  .term-icon {
    color: #34d399;
    min-width: 20px;
    display: flex;
    align-items: center;
    justify-content: center;
    margin-top: 2px;
  }

  .term-icon svg {
    width: 16px;
    height: 16px;
  }

  .checkbox-row {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    width: 100%;
    cursor: pointer;
    padding: 0 4px;
  }

  .tos-checkbox {
    margin-top: 3px;
    width: 16px;
    height: 16px;
    min-width: 16px;
    accent-color: #00c6ff;
    cursor: pointer;
  }

  .checkbox-label {
    font-size: 13px;
    color: rgba(255, 255, 255, 0.6);
    line-height: 1.5;
  }

  .checkbox-label a {
    color: rgba(0, 198, 255, 0.7);
    text-decoration: none;
  }

  .checkbox-label a:hover {
    color: rgba(0, 198, 255, 1);
    text-decoration: underline;
  }

  .nav-buttons {
    display: flex;
    gap: 12px;
    width: 100%;
    margin-top: 4px;
  }

  .btn {
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 14px 28px;
    border: none;
    border-radius: 12px;
    font-size: 15px;
    font-weight: 600;
    cursor: pointer;
    transition: all 0.25s ease;
    letter-spacing: 0.2px;
  }

  .btn:disabled {
    opacity: 0.4;
    cursor: not-allowed;
  }

  .btn-primary {
    flex: 1;
    background: linear-gradient(135deg, #0072ff, #00c6ff);
    color: white;
    box-shadow: 0 4px 16px rgba(0, 114, 255, 0.3);
  }

  .btn-primary:hover:not(:disabled) {
    box-shadow: 0 6px 24px rgba(0, 114, 255, 0.45);
    transform: translateY(-1px);
  }

  .btn-primary:active:not(:disabled) {
    transform: translateY(0);
  }

  .btn-large {
    padding: 16px 36px;
    font-size: 16px;
  }

  .btn-ghost {
    background: rgba(255, 255, 255, 0.06);
    color: rgba(255, 255, 255, 0.6);
    border: 1px solid rgba(255, 255, 255, 0.1);
  }

  .btn-ghost:hover:not(:disabled) {
    background: rgba(255, 255, 255, 0.1);
    color: white;
  }

  /* ── Permissions step (34-03) ── */
  .permissions-heading {
    font-size: 22px;
    font-weight: 600;
    color: white;
    text-align: center;
    margin: 0;
  }

  .permissions-subtitle {
    font-size: 14px;
    color: rgba(255, 255, 255, 0.5);
    text-align: center;
    margin: 0;
    line-height: 1.5;
  }

  .permission-body {
    display: flex;
    flex-direction: column;
    gap: 6px;
    min-width: 0;
    flex: 1;
  }

  .permission-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .permission-body h3 {
    font-size: 15px;
    font-weight: 600;
    color: white;
    margin: 0;
  }

  .permission-body p {
    font-size: 13px;
    color: rgba(255, 255, 255, 0.5);
    margin: 0;
    line-height: 1.5;
  }

  .perm-pill {
    font-size: 11px;
    font-weight: 600;
    padding: 3px 10px;
    border-radius: 20px;
    white-space: nowrap;
  }

  .perm-pill-granted {
    background: rgba(0, 198, 255, 0.12);
    color: #00c6ff;
  }

  .perm-pill-needed {
    background: rgba(255, 179, 71, 0.12);
    color: #ffb347;
  }

  .perm-pill-checking {
    background: rgba(255, 255, 255, 0.08);
    color: rgba(255, 255, 255, 0.4);
  }

  .perm-open-btn {
    align-self: flex-start;
    margin-top: 2px;
    padding: 6px 12px;
    border-radius: 8px;
    background: rgba(255, 255, 255, 0.06);
    color: rgba(255, 255, 255, 0.6);
    border: 1px solid rgba(255, 255, 255, 0.1);
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
    transition: all 0.2s;
  }

  .perm-open-btn:hover {
    background: rgba(255, 255, 255, 0.1);
    color: white;
  }

  .skip-link {
    background: none;
    border: none;
    color: rgba(255, 255, 255, 0.4);
    font-size: 14px;
    cursor: pointer;
    padding: 8px 16px;
    transition: color 0.2s;
  }

  .skip-link:hover {
    color: rgba(255, 255, 255, 0.7);
  }
</style>
