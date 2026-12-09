import { invoke } from "@tauri-apps/api/core";
import {
  type BillingInfo,
  canManageBillingState,
  clearBillingState,
  formatBillingPlanLabel,
  isFreeBillingState,
} from "$lib/billing-state";

export type { BillingInfo };

export class BillingStore {
  info = $state<BillingInfo | null>(null);
  loading = $state(true);
  error = $state(false);
  actionError = $state<string | null>(null);
  private loadGeneration = 0;

  get isFree(): boolean {
    return isFreeBillingState(this);
  }

  get canManageBilling(): boolean {
    return canManageBillingState(this);
  }

  get planLabel(): string {
    return formatBillingPlanLabel(this);
  }

  /**
   * Reset all billing state to its signed-out baseline and invalidate any
   * in-flight `load()` so a previous user's subscription tier or portal action
   * can never flash or persist after sign-out or permanent refresh failure
   * (`BUG-043`).
   */
  clear() {
    this.loadGeneration += 1;
    clearBillingState(this);
  }

  async load() {
    const generation = ++this.loadGeneration;
    // Avoid flashing "Checking…" on background window-focus refreshes once
    // initial plan info is loaded.
    if (this.info === null) {
      this.loading = true;
    }
    this.error = false;
    this.actionError = null;
    try {
      const resp = await invoke("get_billing_info") as Record<string, unknown> | null;
      if (generation !== this.loadGeneration) return;
      const result = resp ? ((resp as Record<string, unknown>).result ?? resp) : null;
      if (result) {
        const r = result as Record<string, unknown>;
        const rawTier = typeof r.tier === "string" && r.tier.trim() ? r.tier.trim() : "free";
        const rawStatus = typeof r.status === "string" && r.status.trim() ? r.status.trim() : "active";
        this.info = {
          tier: rawTier,
          status: rawStatus,
          currentPeriodEnd: (r.current_period_end as string | null) ?? null,
          cancelAtPeriodEnd: Boolean(r.cancel_at_period_end),
        };
      } else {
        this.info = null;
      }
    } catch {
      if (generation !== this.loadGeneration) return;
      // Not signed in, offline, or the billing service is unreachable —
      // fail closed to "Unavailable" rather than mislabeling a paid user as Free (BUG-022).
      this.info = null;
      this.error = true;
    }
    this.loading = false;
  }

  async openManageBilling() {
    this.actionError = null;
    try {
      await invoke("open_billing_portal");
    } catch (err) {
      this.actionError = err instanceof Error
        ? err.message
        : "Could not open the billing portal. Please try again.";
    }
  }

  async openUpgradePage() {
    this.actionError = null;
    try {
      await invoke("open_pricing_page");
    } catch (err) {
      this.actionError = err instanceof Error
        ? err.message
        : "Could not open the pricing page. Please try again.";
    }
  }
}

export const billing = new BillingStore();
