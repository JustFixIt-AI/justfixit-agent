import { invoke } from "@tauri-apps/api/core";
import { classifyRefreshError } from "$lib/auth-refresh";
import { account } from "./account.svelte";
import { billing } from "./billing.svelte";

const TRANSIENT_REFRESH_RETRY_MS = 5 * 60 * 1000;

export interface AuthUser {
  uid: string;
  email: string;
  displayName: string;
  photoURL: string | null;
}

interface AuthSessionInfo {
  expires_in: number;
  email: string;
  display_name: string;
  photo_url: string | null;
  local_id: string;
}

class AuthStore {
  user = $state<AuthUser | null>(null);
  loading = $state(true);
  skipped = $state(false);
  private refreshTimer: ReturnType<typeof setTimeout> | null = null;

  get isAuthenticated() {
    return this.user !== null;
  }

  async init() {
    this.loading = true;
    try {
      const stored = await invoke<AuthSessionInfo | null>("get_stored_token");
      if (stored) {
        this.user = {
          uid: stored.local_id,
          email: stored.email,
          displayName: stored.display_name,
          photoURL: stored.photo_url,
        };
        this.scheduleRefresh(stored.expires_in);
      }
    } catch {
      // No stored token or expired — user needs to sign in
    } finally {
      this.loading = false;
    }
  }

  async signInWithGoogle() {
    try {
      const result = await invoke<AuthSessionInfo>("start_oauth", { provider: "google" });
      this.setUser(result);
    } catch (e: unknown) {
      throw new Error(e instanceof Error ? e.message : String(e));
    }
  }

  async signInWithApple() {
    try {
      const result = await invoke<AuthSessionInfo>("start_oauth", { provider: "apple" });
      this.setUser(result);
    } catch (e: unknown) {
      throw new Error(e instanceof Error ? e.message : String(e));
    }
  }

  async signOut() {
    try {
      await invoke("clear_stored_token");
    } catch {
      // Best-effort clear
    }
    this.user = null;
    this.skipped = false;
    account.clear();
    billing.clear();
    if (this.refreshTimer) {
      clearTimeout(this.refreshTimer);
      this.refreshTimer = null;
    }
  }

  skip() {
    this.skipped = true;
    this.loading = false;
  }

  private setUser(result: AuthSessionInfo) {
    this.user = {
      uid: result.local_id,
      email: result.email,
      displayName: result.display_name,
      photoURL: result.photo_url,
    };
    this.skipped = false;
    this.scheduleRefresh(result.expires_in);
  }

  private scheduleRefresh(expiresIn: number) {
    if (this.refreshTimer) clearTimeout(this.refreshTimer);
    const refreshMs = Math.max((expiresIn - 300) * 1000, 60_000);
    this.refreshTimer = setTimeout(() => this.refreshToken(), refreshMs);
  }

  private async refreshToken() {
    try {
      const result = await invoke<AuthSessionInfo>("refresh_auth_token");
      this.setUser(result);
    } catch (e: unknown) {
      if (classifyRefreshError(e) === "permanent") {
        this.user = null;
        account.clear();
        billing.clear();
        if (this.refreshTimer) {
          clearTimeout(this.refreshTimer);
          this.refreshTimer = null;
        }
      } else {
        // Offline or transient upstream failure: keep the signed-in session
        // alive during the 30-day offline grace window and retry later.
        if (this.refreshTimer) clearTimeout(this.refreshTimer);
        this.refreshTimer = setTimeout(() => this.refreshToken(), TRANSIENT_REFRESH_RETRY_MS);
      }
    }
  }
}

export const auth = new AuthStore();
