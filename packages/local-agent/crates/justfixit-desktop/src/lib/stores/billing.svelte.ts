import { invoke } from "@tauri-apps/api/core";

export interface BillingInfo {
  tier: string;
  status: string;
  currentPeriodEnd: string | null;
  cancelAtPeriodEnd: boolean;
}

export class BillingStore {
  info = $state<BillingInfo | null>(null);
  loading = $state(true);
  error = $state(false);

  get isFree(): boolean {
    return this.info === null || this.info.tier === "free";
  }

  async load() {
    this.loading = true;
    this.error = false;
    try {
      const resp = await invoke("get_billing_info") as Record<string, unknown> | null;
      const result = resp ? ((resp as Record<string, unknown>).result ?? resp) : null;
      if (result) {
        const r = result as Record<string, unknown>;
        this.info = {
          tier: (r.tier as string) ?? "free",
          status: (r.status as string) ?? "active",
          currentPeriodEnd: (r.current_period_end as string | null) ?? null,
          cancelAtPeriodEnd: (r.cancel_at_period_end as boolean) ?? false,
        };
      } else {
        this.info = null;
      }
    } catch {
      // Not signed in, offline, or the billing service is unreachable —
      // fail closed to "no plan info" rather than guessing a tier.
      this.info = null;
      this.error = true;
    }
    this.loading = false;
  }

  async openManageBilling() {
    try {
      await invoke("open_billing_portal");
    } catch {
      // Best-effort; no dedicated error UI for this yet.
    }
  }

  async openUpgradePage() {
    try {
      await invoke("open_pricing_page");
    } catch {
      // Best-effort; no dedicated error UI for this yet.
    }
  }
}

export const billing = new BillingStore();
