import { invoke } from "@tauri-apps/api/core";

const STORAGE_KEY = "justfixit_consent";
const CURRENT_TOS_VERSION = "2026.1";

interface ConsentData {
  accepted: boolean;
  acceptedAt: string | null;
  version: string;
}

class ConsentStore {
  accepted = $state(false);
  acceptedAt = $state<string | null>(null);
  version = $state("");
  loading = $state(true);

  get isFirstRun() {
    return !this.accepted;
  }

  get needsReConsent() {
    return this.accepted && this.version !== CURRENT_TOS_VERSION;
  }

  async init() {
    this.loading = true;
    try {
      const remote = await invoke<ConsentData | null>("get_consent");
      if (remote && remote.accepted) {
        this.accepted = remote.accepted;
        this.acceptedAt = remote.acceptedAt;
        this.version = remote.version;
        this.persistLocal();
        this.loading = false;
        return;
      }
    } catch {
      // File unreadable — fall through to localStorage
    }

    try {
      const stored = localStorage.getItem(STORAGE_KEY);
      if (stored) {
        const data: ConsentData = JSON.parse(stored);
        if (data.accepted) {
          this.accepted = data.accepted;
          this.acceptedAt = data.acceptedAt;
          this.version = data.version;
        }
      }
    } catch {
      // Corrupted localStorage — treat as first run
    }

    this.loading = false;
  }

  async accept() {
    const now = new Date().toISOString();
    this.accepted = true;
    this.acceptedAt = now;
    this.version = CURRENT_TOS_VERSION;

    this.persistLocal();

    try {
      await invoke("save_consent", {
        version: CURRENT_TOS_VERSION,
        acceptedAt: now,
      });
    } catch {
      // localStorage is the fallback — consent still recorded
    }
  }

  private persistLocal() {
    try {
      const data: ConsentData = {
        accepted: this.accepted,
        acceptedAt: this.acceptedAt,
        version: this.version,
      };
      localStorage.setItem(STORAGE_KEY, JSON.stringify(data));
    } catch {
      // Best-effort
    }
  }
}

export const consent = new ConsentStore();
