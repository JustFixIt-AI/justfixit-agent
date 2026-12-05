<script lang="ts">
  import { onMount, type Snippet } from "svelte";
  import * as Sentry from "@sentry/svelte";

  let { children }: { children?: Snippet } = $props();

  let hasError = $state(false);
  let errorMessage = $state("");

  onMount(() => {
    const handler = (event: ErrorEvent) => {
      // Benign layout observer notification emitted by Chromium/WebKit during
      // window resize; must never replace the entire UI with a crash screen.
      if (event.message?.includes("ResizeObserver loop")) {
        return;
      }
      hasError = true;
      errorMessage = event.message || "An unexpected error occurred";
      reportToSentry(event.error);
    };

    const rejectionHandler = (event: PromiseRejectionEvent) => {
      reportToSentry(event.reason);
    };

    window.addEventListener("error", handler);
    window.addEventListener("unhandledrejection", rejectionHandler);

    return () => {
      window.removeEventListener("error", handler);
      window.removeEventListener("unhandledrejection", rejectionHandler);
    };
  });

  function reportToSentry(error: unknown) {
    try {
      console.error("[ErrorBoundary]", error);
      // The old comment here said captures were "forwarded via the Rust
      // backend". Nothing forwarded them, so frontend errors never reached
      // Sentry. A no-op when Sentry wasn't initialized (no DSN, or opted out).
      Sentry.captureException(error ?? new Error("unknown frontend error"));
    } catch {
      // Silently ignore reporting failures
    }
  }

  function retry() {
    hasError = false;
    errorMessage = "";
    window.location.reload();
  }
</script>

{#if hasError}
  <div class="error-boundary">
    <div class="error-content">
      <h2>Something went wrong</h2>
      <p>JustFixIt ran into a problem. Try restarting the app.</p>
      <p class="error-detail">{errorMessage}</p>
      <button data-testid="error-boundary-restart" onclick={retry}>Restart</button>
    </div>
  </div>
{:else}
  {@render children?.()}
{/if}

<style>
  .error-boundary {
    display: flex;
    align-items: center;
    justify-content: center;
    min-height: 100vh;
    background: #0a0e27;
    color: #e2e8f0;
    padding: 2rem;
  }
  .error-content {
    text-align: center;
    max-width: 400px;
  }
  .error-content h2 {
    font-size: 1.5rem;
    margin-bottom: 0.75rem;
  }
  .error-content p {
    color: #94a3b8;
    margin-bottom: 0.5rem;
  }
  .error-detail {
    font-size: 0.75rem;
    color: #64748b;
    font-family: monospace;
    word-break: break-all;
  }
  .error-content button {
    margin-top: 1.5rem;
    padding: 0.75rem 2rem;
    background: #3b82f6;
    color: white;
    border: none;
    border-radius: 0.5rem;
    cursor: pointer;
    font-size: 1rem;
  }
  .error-content button:hover {
    background: #2563eb;
  }
</style>
