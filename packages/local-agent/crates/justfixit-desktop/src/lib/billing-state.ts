/**
 * Pure billing state types and deterministic transitions shared by
 * `BillingStore` (`src/lib/stores/billing.svelte.ts`), kept framework-free so
 * `node --test` can verify sign-out reset and plan-label invariants directly
 * (`BUG-043`).
 */

export interface BillingInfo {
  tier: string;
  status: string;
  currentPeriodEnd: string | null;
  cancelAtPeriodEnd: boolean;
}

export interface BillingStateFields {
  info: BillingInfo | null;
  loading: boolean;
  error: boolean;
  actionError: string | null;
}

const PLAN_LABELS: Record<string, string> = {
  free: "Free",
  pro: "Pro",
  family: "Family",
  msp: "MSP / Team",
  enterprise: "Enterprise",
};

/**
 * Reset all billing fields to their signed-out baseline so a previous user's
 * tier, billing-portal eligibility, or error banner can never flash or persist
 * after sign-out or permanent token expiry (`BUG-043`).
 */
export function clearBillingState(target: BillingStateFields): void {
  target.info = null;
  target.loading = false;
  target.error = false;
  target.actionError = null;
}

/** True when no error is active and the user is on the Free tier (or signed out). */
export function isFreeBillingState(
  state: Pick<BillingStateFields, "info" | "error">,
): boolean {
  if (state.error) return false;
  return state.info === null || state.info.tier === "free";
}

/** True when a paid subscription is loaded without error and portal access is valid. */
export function canManageBillingState(
  state: Pick<BillingStateFields, "info" | "error">,
): boolean {
  return !state.error && state.info !== null && state.info.tier !== "free";
}

/** Human-readable label for the current billing tier or error state. */
export function formatBillingPlanLabel(
  state: Pick<BillingStateFields, "info" | "error">,
): string {
  if (state.error) return "Unavailable";
  const tier = (state.info?.tier ?? "free").trim().toLowerCase();
  if (!tier) return "Free";
  return PLAN_LABELS[tier] ?? (tier[0].toUpperCase() + tier.slice(1));
}
