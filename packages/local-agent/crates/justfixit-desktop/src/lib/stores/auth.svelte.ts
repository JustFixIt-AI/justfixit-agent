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

export class AuthStore {
  user = $state<AuthUser | null>(null);
  loading = $state(true);
  skipped = $state(false);
  private refreshTimer: ReturnType<typeof setTimeout> | null = null;
  /**
   * Monotonic session epoch incremented on every `signOut()` (and reset on new
   * auth attempts) so any in-flight `refresh_auth_token`, `get_stored_token`, or
   * `start_oauth` completion from a prior epoch is discarded before updating
   * `user` or re-arming `refreshTimer`.
   */
  private authEpoch = 0;

  get isAuthenticated() {
    return this.user !== null;
  }

  private clearRefreshTimer() {
    if (this.refreshTimer) {
      clearTimeout(this.refreshTimer);
      this.refreshTimer = null;
    }
  }

  async init() {
    const epoch = ++this.authEpoch;
    this.loading = true;
    try {
      const stored = await invoke<AuthSessionInfo | null>("get_stored_token");
      if (epoch !== this.authEpoch) return;
      if (stored) {
        this.user = {
          uid: stored.local_id,
          email: stored.email,
          displayName: stored.display_name,
          photoURL: stored.photo_url,
        };
        this.scheduleRefresh(stored.expires_in, epoch);
      }
    } catch {
      // No stored token or expired — user needs to sign in
    } finally {
      if (epoch === this.authEpoch) {
        this.loading = false;
      }
    }
  }

  async signInWithGoogle() {
    const epoch = ++this.authEpoch;
    try {
      const result = await invoke<AuthSessionInfo>("start_oauth", { provider: "google" });
      if (epoch !== this.authEpoch) return;
      this.setUser(result, epoch);
    } catch (e: unknown) {
      if (epoch !== this.authEpoch) return;
      throw new Error(e instanceof Error ? e.message : String(e));
    }
  }

  async signInWithApple() {
    const epoch = ++this.authEpoch;
    try {
      const result = await invoke<AuthSessionInfo>("start_oauth", { provider: "apple" });
      if (epoch !== this.authEpoch) return;
      this.setUser(result, epoch);
    } catch (e: unknown) {
      if (epoch !== this.authEpoch) return;
      throw new Error(e instanceof Error ? e.message : String(e));
    }
  }

  async signOut() {
    // Advance authEpoch and clear timers IMMEDIATELY before awaiting IPC so any
    // already-in-flight `refresh_auth_token` or `init` cannot resurrect `user`
    // or re-arm `refreshTimer`.
    this.authEpoch += 1;
    this.clearRefreshTimer();
    this.user = null;
    this.skipped = false;
    account.clear();
    billing.clear();
    try {
      await invoke("clear_stored_token");
    } catch {
      // Best-effort clear
    }
  }

  skip() {
    this.skipped = true;
    this.loading = false;
  }

  /**
   * Complete auth startup with ZERO IPC / network calls when Kid Mode is active
   * (COPPA zero-egress startup).
   */
  skipForKidMode() {
    this.authEpoch += 1;
    this.clearRefreshTimer();
    this.user = null;
    this.skipped = true;
    this.loading = false;
  }

  /**
   * Clear in-memory UI auth/account/billing state when Local-Only Mode is saved
   * ON so Dashboard/Settings immediately reflect zero-egress signed-out state
   * without deleting persisted credentials in OS Keychain.
   */
  clearForLocalOnly() {
    this.authEpoch += 1;
    this.clearRefreshTimer();
    this.user = null;
    account.clear();
    billing.clear();
  }

  private setUser(result: AuthSessionInfo, epoch: number) {
    if (epoch !== this.authEpoch) return;
    this.user = {
      uid: result.local_id,
      email: result.email,
      displayName: result.display_name,
      photoURL: result.photo_url,
    };
    this.skipped = false;
    this.scheduleRefresh(result.expires_in, epoch);
  }

  private scheduleRefresh(expiresIn: number, epoch: number) {
    this.clearRefreshTimer();
    if (epoch !== this.authEpoch) return;
    const refreshMs = Math.max((expiresIn - 300) * 1000, 60_000);
    this.refreshTimer = setTimeout(() => {
      void this.refreshToken(epoch);
    }, refreshMs);
  }

  /**
   * Execute a single refresh cycle bound to `expectedEpoch`. Exposed for
   * deterministic race tests (`AuthStore.signOut()` vs in-flight refresh).
   */
  async refreshToken(expectedEpoch: number = this.authEpoch) {
    if (expectedEpoch !== this.authEpoch) return;
    try {
      const result = await invoke<AuthSessionInfo>("refresh_auth_token");
      if (expectedEpoch !== this.authEpoch) return;
      this.setUser(result, expectedEpoch);
    } catch (e: unknown) {
      if (expectedEpoch !== this.authEpoch) return;
      if (classifyRefreshError(e) === "permanent") {
        this.user = null;
        account.clear();
        billing.clear();
        this.clearRefreshTimer();
      } else {
        // Offline or transient upstream failure: keep the signed-in session
        // alive during the 30-day offline grace window and retry later.
        this.clearRefreshTimer();
        if (expectedEpoch !== this.authEpoch) return;
        this.refreshTimer = setTimeout(() => {
          void this.refreshToken(expectedEpoch);
        }, TRANSIENT_REFRESH_RETRY_MS);
      }
    }
  }
}

export const auth = new AuthStore();
