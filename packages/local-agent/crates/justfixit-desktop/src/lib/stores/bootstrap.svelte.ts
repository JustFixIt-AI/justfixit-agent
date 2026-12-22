import { invoke } from "@tauri-apps/api/core";
import { kidmode } from "./kidmode.svelte";

/** Binary-prefix sizes, one decimal place — what a download UI conventionally shows. */
function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 MB";
  const mb = bytes / (1024 * 1024);
  if (mb < 1) return `${(bytes / 1024).toFixed(0)} KB`;
  if (mb < 1024) return `${mb.toFixed(1)} MB`;
  return `${(mb / 1024).toFixed(2)} GB`;
}

interface BootstrapStatus {
  stage: string;
  progress: number;
  message: string;
  error: string | null;
  /** Set only for errors the user can act on — today, a shell too old to continue. */
  update_url: string | null;
  /** False when another attempt cannot possibly succeed. */
  retryable: boolean;
  downloaded_bytes: number;
  total_bytes: number;
}

interface ModelStatus {
  available: boolean;
  model_name: string;
  ollama_tag: string | null;
  size_mb: number;
  ollama_running: boolean;
  tier: string;
}

export class BootstrapStore {
  stage = $state("checking");
  progress = $state(0);
  message = $state("Initializing...");
  error = $state<string | null>(null);
  ready = $derived(this.stage === "ready");

  // When set, the failure is one the user can fix by updating, so the error card
  // offers that instead of "Try Again" — retrying a too-old shell fails the same
  // way every time. The URL comes from the manifest, not from the binary.
  updateUrl = $state<string | null>(null);

  // False for failures that are a property of the machine or the build — a
  // shell below the minimum, a platform we do not ship. The error card hides
  // "Try Again" rather than inviting someone to repeat a guaranteed failure.
  retryable = $state(true);
  // Byte counts for the download in flight. A percentage alone cannot tell a
  // slow connection from a stalled one, which is the whole point of showing
  // these on a ~15 MB engine download.
  downloadedBytes = $state(0);
  totalBytes = $state(0);
  downloading = $derived(this.stage.startsWith("downloading_") && this.downloadedBytes > 0);
  // "4.2 MB / 15.4 MB", or just "4.2 MB" when the server sent no length.
  downloadLabel = $derived(
    this.totalBytes > 0
      ? `${formatBytes(this.downloadedBytes)} / ${formatBytes(this.totalBytes)}`
      : formatBytes(this.downloadedBytes),
  );

  // Model download state
  modelChecked = $state(false);
  modelAvailable = $state(false);
  modelName = $state("");
  modelSizeMb = $state(0);
  ollamaRunning = $state(false);
  modelDownloading = $state(false);
  showModelOptIn = $state(false);
  /** True when zero-egress Local-Only Mode is active via settings or env. */
  localOnly = $state(false);
  private pollInterval: ReturnType<typeof setInterval> | null = null;

  private stopPolling() {
    if (this.pollInterval) {
      clearInterval(this.pollInterval);
      this.pollInterval = null;
    }
  }

  markReadyForKidMode() {
    this.stopPolling();
    this.stage = "ready";
    this.progress = 1;
    this.message = "Ready (Kid Mode)";
    this.error = null;
    this.localOnly = true;
    this.modelChecked = true;
    this.showModelOptIn = false;
  }

  async start() {
    await kidmode.ensureInit();
    if (kidmode.isKidMode) {
      this.markReadyForKidMode();
      return;
    }
    try {
      await invoke("start_bootstrap");
      this.poll();
    } catch (e: unknown) {
      this.stopPolling();
      this.error = e instanceof Error ? e.message : String(e);
      this.updateUrl = null;
      this.retryable = true;
      this.stage = "error";
    }
  }

  private async poll() {
    this.stopPolling();

    const check = async () => {
      try {
        const status = await invoke<BootstrapStatus>("get_bootstrap_status");
        this.stage = status.stage;
        this.progress = status.progress;
        this.message = status.message;
        this.error = status.error || null;
        this.updateUrl = status.update_url || null;
        this.retryable = status.retryable ?? true;
        this.downloadedBytes = status.downloaded_bytes ?? 0;
        this.totalBytes = status.total_bytes ?? 0;
      } catch {
        // Silently retry on transient poll failures
      }
    };

    await check();
    if (this.stage === "ready" || this.stage === "error") {
      if (this.stage === "ready") {
        await this.checkModel();
      }
      return;
    }

    this.stopPolling();
    this.pollInterval = setInterval(async () => {
      await check();
      if (this.stage === "ready" || this.stage === "error") {
        this.stopPolling();
        // Once ready, check model status
        if (this.stage === "ready") {
          await this.checkModel();
        }
      }
    }, 500);
  }

  async checkModel() {
    try {
      const [egress, savedSettings] = await Promise.all([
        invoke<{ local_only_env?: boolean }>("get_egress_flags").catch(() => null),
        invoke<{ local_only?: boolean }>("get_settings").catch(() => null),
      ]);
      this.localOnly = Boolean(egress?.local_only_env) || Boolean(savedSettings?.local_only);
    } catch {
      this.localOnly = false;
    }

    try {
      const status = await invoke<ModelStatus>("get_model_status");
      this.modelAvailable = status.available;
      this.modelName = status.model_name;
      this.modelSizeMb = status.size_mb;
      this.ollamaRunning = status.ollama_running;
      this.modelChecked = true;

      // Show opt-in if no model and Ollama is running
      if (!status.available && status.ollama_running) {
        this.showModelOptIn = true;
      }
    } catch {
      // Model check failed — not critical
      this.modelChecked = true;
    }
  }

  async downloadModel() {
    this.modelDownloading = true;
    this.showModelOptIn = false;
    try {
      await invoke("download_model");
      this.modelAvailable = true;
    } catch (e: unknown) {
      this.error = `Model download failed: ${String(e)}`;
    } finally {
      this.modelDownloading = false;
    }
  }

  skipModel() {
    this.showModelOptIn = false;
  }

  dismissError() {
    this.error = null;
  }

  async retry() {
    this.stopPolling();
    this.error = null;
    this.updateUrl = null;
    this.retryable = true;
    this.stage = "checking";
    this.progress = 0;
    this.message = "Initializing...";
    this.downloadedBytes = 0;
    this.totalBytes = 0;
    await this.start();
  }
}

export const bootstrap = new BootstrapStore();
