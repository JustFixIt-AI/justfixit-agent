<script lang="ts">
  import { kidmode, validatePinFormat, MIN_PIN_LEN, MAX_PIN_LEN } from "$lib/stores/kidmode.svelte";

  let { onComplete }: { onComplete: () => void } = $props();

  let showParentEmail = $state(false);
  let parentEmail = $state("");
  let parentPin = $state("");
  let emailSent = $state(false);
  let emailError = $state("");
  let saving = $state(false);

  function handleUnder16() {
    // COPPA / Kid Mode setup:
    // Require a parent/guardian to configure a 6-12 character Parental PIN before
    // entering Kid Mode rather than activating Kid Mode unprotected.
    emailError = "";
    showParentEmail = true;
  }

  async function handleOver16() {
    await kidmode.deactivate();
    onComplete();
  }

  function handleParentSetup() {
    emailError = "";
    showParentEmail = true;
  }

  async function handleSaveParentEmail() {
    if (!parentEmail.includes("@") || !parentEmail.includes(".")) {
      emailError = "That doesn't look like an email address. Can you check it?";
      return;
    }
    const pinErr = validatePinFormat(parentPin);
    if (pinErr) {
      emailError = `A ${MIN_PIN_LEN} to ${MAX_PIN_LEN} character Parent PIN is required to enable Kid Mode.`;
      return;
    }
    saving = true;
    try {
      const res = await kidmode.enroll(parentPin.trim(), parentEmail.trim());
      if (!res.ok) {
        emailError = res.error ?? `Could not save Parent PIN. Please enter ${MIN_PIN_LEN} to ${MAX_PIN_LEN} characters.`;
        return;
      }
      emailError = "";
      emailSent = true;
    } finally {
      saving = false;
    }
  }

  async function handleParentSkip() {
    // Email is optional, but a 6-12 character Parent PIN is mandatory for all new
    // Kid Mode setups so Parent Controls are never left unprotected.
    const pinErr = validatePinFormat(parentPin);
    if (pinErr) {
      emailError = `A ${MIN_PIN_LEN} to ${MAX_PIN_LEN} character Parent PIN is required before continuing to Kid Mode.`;
      return;
    }
    saving = true;
    try {
      const res = await kidmode.enroll(parentPin.trim());
      if (!res.ok) {
        emailError = res.error ?? `Could not save Parent PIN. Please enter ${MIN_PIN_LEN} to ${MAX_PIN_LEN} characters.`;
        return;
      }
      emailError = "";
      onComplete();
    } finally {
      saving = false;
    }
  }

  function handleParentContinue() {
    onComplete();
  }
</script>

<div class="ag-screen">
  <div class="ag-content">
    {#if showParentEmail && !emailSent}
      <!-- Parent email entry -->
      <div class="ag-section">
        <div class="ag-emoji">&#128231;</div>
        <h2 class="ag-title">Get a parent or guardian</h2>
        <p class="ag-desc">
          Set a {MIN_PIN_LEN}&ndash;{MAX_PIN_LEN} character Parent PIN to protect Parent Controls (required), and
          optionally add your email. Everything stays locally on this device.
        </p>
        <input data-testid="age-gate-email"
          type="email"
          bind:value={parentEmail}
          placeholder="parent@email.com (optional)"
          class="ag-email-input"
        />
        <input data-testid="age-gate-pin"
          type="password"
          autocomplete="off"
          maxlength={MAX_PIN_LEN}
          bind:value={parentPin}
          placeholder="Parent PIN ({MIN_PIN_LEN}–{MAX_PIN_LEN} characters, required)"
          class="ag-email-input"
        />
        {#if emailError}
          <p class="ag-error" data-testid="age-gate-error" role="alert">{emailError}</p>
        {/if}
        <button data-testid="age-gate-save-email" onclick={handleSaveParentEmail} disabled={saving} class="ag-btn ag-btn-primary">
          Save Email &amp; PIN
        </button>
        <button data-testid="age-gate-skip-for-now" onclick={handleParentSkip} disabled={saving} class="ag-btn ag-btn-secondary">
          Skip email — continue with PIN
        </button>
      </div>

    {:else if emailSent}
      <!-- Confirmation -->
      <div class="ag-section">
        <div class="ag-emoji">&#9989;</div>
        <h2 class="ag-title">Email saved!</h2>
        <p class="ag-desc">
          Parent email <strong>{parentEmail}</strong> saved locally
          for verification. Ask your parent to review the app settings.
        </p>
        <p class="ag-desc">
          In the meantime, you can still use the Minecraft Helper!
        </p>
        <button data-testid="age-gate-continue" onclick={handleParentContinue} class="ag-btn ag-btn-primary">
          Continue
        </button>
      </div>

    {:else}
      <!-- Age question -->
      <div class="ag-section">
        <div class="ag-emoji">&#128075;</div>
        <h2 class="ag-title">Quick question</h2>
        <p class="ag-desc">
          Are you under 16 years old?
        </p>
        <p class="ag-note">
          This helps us give you the right experience.
          We don't save your answer online.
        </p>

        <div class="ag-buttons">
          <button data-testid="age-gate-under-16" onclick={handleUnder16} class="ag-btn ag-btn-kid">
            <span class="ag-btn-big">Yes, I'm under 16</span>
            <span class="ag-btn-small">Kid-friendly mode</span>
          </button>

          <button data-testid="age-gate-16-plus" onclick={handleOver16} class="ag-btn ag-btn-adult">
            <span class="ag-btn-big">No, I'm 16 or older</span>
            <span class="ag-btn-small">Full features</span>
          </button>
        </div>

        <button data-testid="age-gate-i-m-a-parent" onclick={handleParentSetup} class="ag-link">
          I'm a parent setting this up for my kid
        </button>
      </div>
    {/if}
  </div>
</div>

<style>
  .ag-screen {
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    background: linear-gradient(160deg, #0a0e27 0%, #0d1b3e 40%, #0a1628 100%);
    padding: 24px;
  }

  .ag-content {
    width: 100%;
    max-width: 360px;
  }

  .ag-section {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 16px;
    text-align: center;
  }

  .ag-emoji {
    font-size: 48px;
    margin-bottom: 4px;
  }

  .ag-title {
    font-size: 22px;
    font-weight: 800;
    color: white;
  }

  .ag-desc {
    font-size: 15px;
    color: rgba(255,255,255,0.6);
    line-height: 1.5;
    max-width: 320px;
  }

  .ag-note {
    font-size: 12px;
    color: rgba(255,255,255,0.35);
    line-height: 1.5;
    max-width: 300px;
  }

  .ag-buttons {
    display: flex;
    flex-direction: column;
    gap: 12px;
    width: 100%;
    margin-top: 8px;
  }

  .ag-btn {
    width: 100%;
    padding: 16px 24px;
    border: 2px solid transparent;
    border-radius: 14px;
    cursor: pointer;
    transition: all 0.2s;
    text-align: center;
  }

  .ag-btn-kid {
    background: linear-gradient(135deg, rgba(107, 203, 119, 0.15), rgba(78, 205, 196, 0.1));
    border-color: rgba(107, 203, 119, 0.3);
    color: white;
  }
  .ag-btn-kid:hover {
    background: linear-gradient(135deg, rgba(107, 203, 119, 0.25), rgba(78, 205, 196, 0.2));
    border-color: rgba(107, 203, 119, 0.5);
    transform: translateY(-1px);
  }

  .ag-btn-adult {
    background: linear-gradient(135deg, rgba(0, 198, 255, 0.12), rgba(0, 114, 255, 0.08));
    border-color: rgba(0, 198, 255, 0.25);
    color: white;
  }
  .ag-btn-adult:hover {
    background: linear-gradient(135deg, rgba(0, 198, 255, 0.2), rgba(0, 114, 255, 0.15));
    border-color: rgba(0, 198, 255, 0.4);
    transform: translateY(-1px);
  }

  .ag-btn-primary {
    background: linear-gradient(135deg, #00C6FF, #0072FF);
    color: white;
    font-weight: 700;
    font-size: 15px;
    box-shadow: 0 4px 16px rgba(0, 114, 255, 0.3);
    border: none;
  }
  .ag-btn-primary:hover {
    box-shadow: 0 6px 24px rgba(0, 114, 255, 0.4);
    transform: translateY(-1px);
  }

  .ag-btn-secondary {
    background: rgba(255,255,255,0.06);
    border-color: rgba(255,255,255,0.12);
    color: rgba(255,255,255,0.6);
    font-size: 14px;
  }
  .ag-btn-secondary:hover {
    background: rgba(255,255,255,0.1);
    color: white;
  }

  .ag-btn-big {
    display: block;
    font-size: 16px;
    font-weight: 700;
  }
  .ag-btn-small {
    display: block;
    font-size: 12px;
    color: rgba(255,255,255,0.45);
    margin-top: 4px;
  }

  .ag-link {
    background: none;
    border: none;
    color: rgba(0, 198, 255, 0.6);
    font-size: 13px;
    cursor: pointer;
    padding: 8px;
    transition: color 0.2s;
  }
  .ag-link:hover {
    color: #00C6FF;
    text-decoration: underline;
  }

  .ag-email-input {
    width: 100%;
    padding: 14px 18px;
    border: 2px solid rgba(255,255,255,0.12);
    border-radius: 12px;
    background: rgba(255,255,255,0.06);
    color: white;
    font-size: 15px;
    outline: none;
    transition: border-color 0.2s;
  }
  .ag-email-input:focus {
    border-color: rgba(0, 198, 255, 0.4);
  }
  .ag-email-input::placeholder {
    color: rgba(255,255,255,0.3);
  }

  .ag-error {
    font-size: 13px;
    color: #FF6B6B;
    margin: -8px 0;
  }
</style>
