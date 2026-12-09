import { test } from "node:test";
import assert from "node:assert/strict";
import {
  canManageBillingState,
  clearBillingState,
  formatBillingPlanLabel,
  isFreeBillingState,
} from "./billing-state.ts";

test("clearBillingState resets loaded paid plan, loading, error, and actionError", () => {
  const state = {
    info: {
      tier: "pro",
      status: "active",
      currentPeriodEnd: "2027-01-01T00:00:00Z",
      cancelAtPeriodEnd: false,
    },
    loading: true,
    error: true,
    actionError: "Could not open the billing portal. Please try again.",
  };

  assert.equal(formatBillingPlanLabel(state), "Unavailable");
  assert.equal(canManageBillingState(state), false);

  state.error = false;
  assert.equal(formatBillingPlanLabel(state), "Pro");
  assert.equal(canManageBillingState(state), true);
  assert.equal(isFreeBillingState(state), false);

  state.error = true;
  clearBillingState(state);

  assert.equal(state.info, null);
  assert.equal(state.loading, false);
  assert.equal(state.error, false);
  assert.equal(state.actionError, null);
  assert.equal(canManageBillingState(state), false);
  assert.equal(isFreeBillingState(state), true);
  assert.equal(formatBillingPlanLabel(state), "Free");
});

test("billing state getters preserve fail-closed Unavailable semantics on error", () => {
  const errored = {
    info: null,
    loading: false,
    error: true,
    actionError: null,
  };
  assert.equal(isFreeBillingState(errored), false);
  assert.equal(canManageBillingState(errored), false);
  assert.equal(formatBillingPlanLabel(errored), "Unavailable");
});
