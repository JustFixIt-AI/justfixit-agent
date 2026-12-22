<script lang="ts">
  import { auth } from "$lib/stores/auth.svelte";
  import mascotImg from "../assets/mascot.png";

  let { onSkip, onBack }: { onSkip: () => void; onBack?: () => void } = $props();
  let error = $state<string | null>(null);
  let signingIn = $state(false);

  async function handleGoogle() {
    error = null;
    signingIn = true;
    try {
      await auth.signInWithGoogle();
    } catch (e: unknown) {
      error = e instanceof Error ? e.message : String(e);
    } finally {
      signingIn = false;
    }
  }

  async function handleApple() {
    error = null;
    signingIn = true;
    try {
      await auth.signInWithApple();
    } catch (e: unknown) {
      error = e instanceof Error ? e.message : String(e);
    } finally {
      signingIn = false;
    }
  }

  function handleSkip() {
    auth.skip();
    onSkip();
  }

  function handleBack() {
    if (signingIn) return;
    auth.skip();
    onBack?.();
  }
</script>

<div class="screen">
  {#if onBack}
    <button
      data-testid="sign-in-back"
      onclick={handleBack}
      disabled={signingIn}
      class="back-arrow"
      aria-label="Go back"
    >
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <polyline points="15 18 9 12 15 6"></polyline>
      </svg>
      Back
    </button>
  {/if}

  <div class="content">
    <img src={mascotImg} alt="JustFixIt mascot" class="mascot" />

    <h1 class="heading">Sign in to JustFixIt</h1>
    <p class="subtext">Sync your fixes, track history, and unlock all features.</p>

    <div class="buttons">
      <button data-testid="sign-in-continue-with-google" onclick={handleGoogle} disabled={signingIn} class="btn btn-google">
        <svg class="btn-icon" viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
          <path d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92a5.06 5.06 0 0 1-2.2 3.32v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.1z" fill="#4285F4"/>
          <path d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z" fill="#34A853"/>
          <path d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18A10.96 10.96 0 0 0 1 12c0 1.77.42 3.45 1.18 4.93l3.66-2.84z" fill="#FBBC05"/>
          <path d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z" fill="#EA4335"/>
        </svg>
        Continue with Google
      </button>

      <button data-testid="sign-in-continue-with-apple" onclick={handleApple} disabled={signingIn} class="btn btn-apple">
        <svg class="btn-icon" viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
          <path d="M17.05 20.28c-.98.95-2.05.88-3.08.4-1.09-.5-2.08-.48-3.24 0-1.44.62-2.2.44-3.06-.4C2.79 15.25 3.51 7.59 9.05 7.31c1.35.07 2.29.74 3.08.8 1.18-.24 2.31-.93 3.57-.84 1.51.12 2.65.72 3.4 1.8-3.12 1.87-2.38 5.98.48 7.13-.57 1.5-1.31 2.99-2.54 4.09zM12.03 7.25c-.15-2.23 1.66-4.07 3.74-4.25.32 2.32-2.13 4.41-3.74 4.25z" fill="white"/>
        </svg>
        Continue with Apple
      </button>
    </div>

    {#if signingIn}
      <p class="keychain-hint">
        Signing you in&hellip; If macOS asks to unlock your keychain, click <strong>Allow</strong> — that's how JustFixIt securely remembers you're signed in.
      </p>
    {/if}

    {#if error}
      <p class="error-msg">{error}</p>
    {/if}

    <button data-testid="sign-in-skip-for-now" onclick={handleSkip} class="skip-link" disabled={signingIn}>
      Skip for now
    </button>

    <p class="legal">
      By signing in, you agree to our
      <a data-testid="sign-in-terms-of-service" href="https://justfixit.ai/terms" target="_blank" rel="noopener">Terms of Service</a>
      and
      <a data-testid="sign-in-privacy-policy" href="https://justfixit.ai/privacy" target="_blank" rel="noopener">Privacy Policy</a>.
    </p>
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
    position: relative;
  }

  .back-arrow {
    position: absolute;
    top: 16px;
    left: 16px;
    display: flex;
    align-items: center;
    gap: 4px;
    background: none;
    border: none;
    color: rgba(255, 255, 255, 0.45);
    font-size: 14px;
    font-weight: 500;
    cursor: pointer;
    padding: 8px 12px;
    border-radius: 8px;
    transition: all 0.2s;
    z-index: 10;
  }
  .back-arrow:hover:not(:disabled) {
    color: rgba(255, 255, 255, 0.8);
    background: rgba(255, 255, 255, 0.08);
  }
  .back-arrow:disabled {
    opacity: 0.4;
    cursor: not-allowed;
  }

  .content {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 16px;
    max-width: 340px;
    width: 100%;
  }

  .mascot {
    width: 120px;
    height: auto;
    filter: drop-shadow(0 0 24px rgba(0, 198, 255, 0.25));
    margin-bottom: 8px;
  }

  .heading {
    font-size: 22px;
    font-weight: 700;
    color: white;
    text-align: center;
    margin: 0;
  }

  .subtext {
    font-size: 14px;
    color: rgba(255, 255, 255, 0.5);
    text-align: center;
    margin: 0 0 8px;
    line-height: 1.5;
  }

  .buttons {
    display: flex;
    flex-direction: column;
    gap: 12px;
    width: 100%;
  }

  .btn {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 12px;
    width: 100%;
    padding: 14px 20px;
    border: none;
    border-radius: 12px;
    font-size: 15px;
    font-weight: 600;
    cursor: pointer;
    transition: all 0.2s;
    letter-spacing: 0.2px;
  }
  .btn:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .btn-icon {
    width: 20px;
    height: 20px;
    flex-shrink: 0;
  }

  .btn-google {
    background: white;
    color: #3c4043;
  }
  .btn-google:hover:not(:disabled) {
    background: #f8f9fa;
    box-shadow: 0 2px 12px rgba(0, 0, 0, 0.15);
  }

  .btn-apple {
    background: #000;
    color: white;
    border: 1px solid rgba(255, 255, 255, 0.15);
  }
  .btn-apple:hover:not(:disabled) {
    background: #1a1a1a;
    box-shadow: 0 2px 12px rgba(0, 0, 0, 0.3);
  }

  .keychain-hint {
    font-size: 13px;
    padding: 10px 16px;
    border-radius: 8px;
    background: rgba(0, 198, 255, 0.08);
    color: rgba(255, 255, 255, 0.65);
    border: 1px solid rgba(0, 198, 255, 0.15);
    text-align: center;
    width: 100%;
    margin: 0;
    line-height: 1.5;
  }
  .keychain-hint strong {
    color: rgba(0, 198, 255, 0.9);
  }

  .error-msg {
    font-size: 13px;
    padding: 8px 16px;
    border-radius: 8px;
    background: rgba(254, 178, 178, 0.15);
    color: #FC8181;
    border: 1px solid rgba(254, 178, 178, 0.2);
    text-align: center;
    width: 100%;
    margin: 0;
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
  .skip-link:hover:not(:disabled) {
    color: rgba(255, 255, 255, 0.7);
  }

  .legal {
    font-size: 11px;
    color: rgba(255, 255, 255, 0.25);
    text-align: center;
    line-height: 1.6;
    margin: 8px 0 0;
  }
  .legal a {
    color: rgba(0, 198, 255, 0.5);
    text-decoration: none;
  }
  .legal a:hover {
    color: rgba(0, 198, 255, 0.8);
    text-decoration: underline;
  }
</style>
