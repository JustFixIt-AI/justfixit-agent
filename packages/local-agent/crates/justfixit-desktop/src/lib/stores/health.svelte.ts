import { invoke } from "@tauri-apps/api/core";

export class HealthStore {
  score = $state(0);
  status = $state("unknown");
  loading = $state(true);
  connecting = $state(true);
  error = $state<string | null>(null);

  color = $derived(
    this.score >= 80 ? "#2EC4B6" :
    this.score >= 60 ? "#F4A261" :
    this.score >= 40 ? "#E76F51" : "#FF6B6B"
  );

  label = $derived(
    this.score >= 80 ? "Healthy" :
    this.score >= 60 ? "Fair" :
    this.score >= 40 ? "Needs Attention" : "Critical"
  );

  private interval: ReturnType<typeof setInterval> | null = null;
  private retryCount = 0;
  private maxRetries = 10;

  start() {
    this.stop();
    this.retryCount = 0;
    this.connecting = true;
    this.error = null;
    this.fetch();
    this.interval = setInterval(() => this.fetch(), 5000);
  }

  stop() {
    if (this.interval) {
      clearInterval(this.interval);
      this.interval = null;
    }
  }

  private async fetch() {
    try {
      const h = await invoke("get_health") as Record<string, unknown>;
      const result = (h.result ?? h) as Record<string, unknown>;
      this.score = (result.score as number) ?? 0;
      this.status = (result.status as string) ?? "unknown";
      this.loading = false;
      this.connecting = false;
      this.error = null;
      this.retryCount = 0;
    } catch (e: unknown) {
      this.retryCount++;
      if (this.retryCount <= this.maxRetries) {
        // Still connecting — don't show error, just keep trying
        this.connecting = true;
        this.loading = false;
        this.error = null;
      } else {
        // Genuinely failed after retries
        this.connecting = false;
        this.loading = false;
        this.error = String(e);
      }
    }
  }
}

export const health = new HealthStore();
