import { test } from "node:test";
import assert from "node:assert/strict";
import {
  BACKUP_SCOPE_OPTIONS,
  NO_FIX_FALLBACK,
  STILL_THERE_FALLBACK,
  approveArgs,
  backupRollbackExplanation,
  backupScopeLabel,
  defaultBackupScope,
  executeBatchFixAll,
  fixAllCandidates,
  fixSourceLabel,
  noFixReason,
  parseFixProgressEvent,
  proposalIsActionable,
  proposeArgs,
  proposeBatchFixAll,
  selectedBatchPlans,
  verificationOf,
  withExecutionResult,
  withNoFix,
} from "./fixflow.ts";

const problem = (id, extra = {}) => ({
  id,
  title: `Title ${id}`,
  description: `Description ${id}`,
  severity: 1,
  category: "printing",
  evidence: ["first", "second"],
  ...extra,
});

test("propose and approve forward every field, including the fix package", () => {
  const p = problem("a", { fix_package_id: "jfx-print-restart" });
  assert.deepEqual(proposeArgs(p), {
    problemId: "a",
    title: "Title a",
    description: "Description a",
    category: "printing",
    evidence: ["first", "second"],
    fixPackageId: "jfx-print-restart",
  });
  assert.deepEqual(approveArgs(p, "tok"), { ...proposeArgs(p), consentToken: "tok" });
});

test("a problem without a package or evidence sends null and its description", () => {
  const args = proposeArgs(problem("a", { evidence: undefined }));
  assert.equal(args.fixPackageId, null);
  assert.deepEqual(args.evidence, ["Description a"]);
});

test("a missing actionable flag (older agent) counts as actionable", () => {
  assert.equal(proposalIsActionable({ steps: [] }), true);
  assert.equal(proposalIsActionable({ actionable: true }), true);
  assert.equal(proposalIsActionable({ actionable: false }), false);
});

test("the no-fix reason falls back to the standard sentence", () => {
  assert.equal(noFixReason({ no_fix_reason: "Apple has to fix this one." }), "Apple has to fix this one.");
  assert.equal(noFixReason({ no_fix_reason: null }), NO_FIX_FALLBACK);
  assert.equal(noFixReason({ no_fix_reason: "  " }), NO_FIX_FALLBACK);
  assert.equal(withNoFix(problem("a"), {}).no_fix_reason, NO_FIX_FALLBACK);
  assert.equal(withNoFix(problem("a"), {}).actionable, false);
});

test("Fix All counts only problems that can still be fixed", () => {
  const list = [
    problem("a"),
    problem("b", { actionable: false }),
    problem("c", { fixed: true }),
    problem("d", { fix_error: "nope" }),
    problem("e", { actionable: true }),
  ];
  assert.deepEqual(fixAllCandidates(list).map((p) => p.id), ["a", "e"]);
  assert.equal(fixAllCandidates([problem("x", { actionable: false })]).length, 0);
});

function driver(problems, { nonActionable = [], failPropose = [] } = {}) {
  const calls = [];
  const d = {
    problems,
    proposal: null,
    async proposeFix(id) {
      calls.push(`propose:${id}`);
      if (failPropose.includes(id)) {
        d.problems = d.problems.map((p) => (p.id === id ? { ...p, fix_error: `propose failed: ${id}` } : p));
        d.proposal = null;
        return null;
      }
      if (nonActionable.includes(id)) {
        d.problems = d.problems.map((p) => (p.id === id ? withNoFix(p, {}) : p));
        d.proposal = null;
        return null;
      }
      const prop = {
        issue_id: id,
        summary: `Fix ${id}`,
        steps: [{ description: `Step for ${id}`, requires_admin: false }],
        risk_level: "low",
        requires_admin: false,
        diagnosis: `Diagnosis ${id}`,
        confidence: 0.9,
        source: "jfx_package",
        fix_package_id: `com.justfixit.pkg.${id}`,
        consent_token: `t-${id}`,
        backup_recommendation: {
          recommended_scope: id === "sec" ? "skip_malware_safe" : "targeted_files",
          malware_risk: id === "sec",
          reason: "test",
        },
      };
      d.proposal = prop;
      return prop;
    },
    async approveAndExecute(id, backupScope, explicitProposal) {
      calls.push(`approve:${id}:${explicitProposal?.consent_token ?? "none"}:${backupScope ?? "default"}`);
      d.problems = d.problems.map((p) => (p.id === id ? { ...p, fixed: true } : p));
      d.proposal = null;
    },
  };
  return { d, calls };
}

test("proposeBatchFixAll pre-proposes all candidates, starts unchecked, and isolates partial failures", async () => {
  const { d, calls } = driver(
    [problem("a"), problem("b"), problem("sec"), problem("c", { actionable: false }), problem("err")],
    { nonActionable: ["b"], failPropose: ["err"] },
  );
  const plans = await proposeBatchFixAll(d);
  assert.deepEqual(calls, ["propose:a", "propose:b", "propose:sec", "propose:err"]);
  assert.equal(plans.length, 4);
  assert.equal(plans.every((p) => p.selected === false), true);
  assert.equal(plans[0].status, "ready");
  assert.equal(plans[0].proposal?.consent_token, "t-a");
  assert.equal(plans[0].backupScope, "targeted_files");
  assert.equal(plans[1].status, "no_fix");
  assert.equal(plans[2].status, "ready");
  assert.equal(plans[2].backupScope, "skip_malware_safe");
  assert.equal(plans[3].status, "failed");
  assert.match(plans[3].error ?? "", /propose failed: err/);
});

test("proposeBatchFixAll captures thrown errors as failed items without blocking others", async () => {
  const { d } = driver([problem("a"), problem("b")]);
  const orig = d.proposeFix;
  d.proposeFix = async (id, opts) => {
    if (id === "a") throw new Error("agent timeout");
    return orig(id, opts);
  };
  const plans = await proposeBatchFixAll(d);
  assert.equal(plans[0].status, "failed");
  assert.equal(plans[0].error, "agent timeout");
  assert.equal(plans[1].status, "ready");
  assert.equal(plans[1].proposal?.consent_token, "t-b");
});

test("proposeBatchFixAll does not reuse a stale proposal when a later proposal fails", async () => {
  const { d } = driver([problem("a"), problem("b")]);
  const orig = d.proposeFix;
  d.proposeFix = async (id, opts) => {
    if (id === "b") {
      d.proposal = null;
      return null;
    }
    return orig(id, opts);
  };
  const plans = await proposeBatchFixAll(d);
  assert.equal(plans[0].status, "ready");
  assert.equal(plans[1].status, "failed");
  assert.equal(plans[1].proposal, null);
});

test("executeBatchFixAll runs only checked ready items with pre-reviewed consent tokens", async () => {
  const { d, calls } = driver([problem("a"), problem("sec"), problem("b")], { nonActionable: ["b"] });
  const plans = await proposeBatchFixAll(d);
  plans[1].selected = true; // check only "sec", leave "a" unchecked
  assert.deepEqual(selectedBatchPlans(plans).map((p) => p.problem.id), ["sec"]);

  await executeBatchFixAll(d, plans);
  assert.deepEqual(calls, [
    "propose:a",
    "propose:sec",
    "propose:b",
    "approve:sec:t-sec:skip_malware_safe",
  ]);
  assert.equal(d.problems.find((p) => p.id === "a").fixed, undefined);
  assert.equal(d.problems.find((p) => p.id === "sec").fixed, true);
});

test("proposeBatchFixAll and executeBatchFixAll honor AbortSignal", async () => {
  const proposeAbort = new AbortController();
  const { d: d1, calls: c1 } = driver([problem("a"), problem("b")]);
  const origPropose = d1.proposeFix;
  d1.proposeFix = async (id, opts) => {
    const res = await origPropose(id, opts);
    proposeAbort.abort();
    return res;
  };
  const partialPlans = await proposeBatchFixAll(d1, { signal: proposeAbort.signal });
  assert.deepEqual(c1, ["propose:a"]);
  assert.equal(partialPlans.length, 0);

  const execAbort = new AbortController();
  const { d: d2, calls: c2 } = driver([problem("a"), problem("sec")]);
  const plans2 = await proposeBatchFixAll(d2);
  for (const p of plans2) p.selected = true;
  const origApprove = d2.approveAndExecute;
  d2.approveAndExecute = async (id, scope, prop) => {
    await origApprove(id, scope, prop);
    if (id === "a") execAbort.abort();
  };
  await executeBatchFixAll(d2, plans2, { signal: execAbort.signal });
  assert.deepEqual(c2, ["propose:a", "propose:sec", "approve:a:t-a:targeted_files"]);
});

test("parseFixProgressEvent filters by problem_id and rejects invalid step counts", () => {
  assert.equal(parseFixProgressEvent(null, "p1"), null);
  assert.equal(parseFixProgressEvent({ problem_id: "p2", step_current: 1, step_total: 2 }, "p1"), null);
  assert.deepEqual(
    parseFixProgressEvent(
      { problem_id: "p1", stage: "running", label: "Applying fix...", step_current: null, step_total: null },
      "p1",
    ),
    { stepCurrent: 0, stepTotal: 0, label: "Applying fix...", stage: "running" },
  );
  assert.deepEqual(
    parseFixProgressEvent(
      { problem_id: "p1", stage: "running", label: "Flushing cache", step_current: 2, step_total: 3 },
      "p1",
    ),
    { stepCurrent: 2, stepTotal: 3, label: "Flushing cache", stage: "running" },
  );
  // Out-of-bounds step_current > step_total falls back safely to 0/0
  assert.deepEqual(
    parseFixProgressEvent({ problem_id: "p1", step_current: 5, step_total: 3 }, "p1"),
    { stepCurrent: 0, stepTotal: 0, label: undefined, stage: undefined },
  );
  assert.equal(backupScopeLabel("skip_malware_safe"), "Don't back up (malware-safe)");
});

test("verification maps the new field and the older boolean", () => {
  assert.equal(verificationOf({ verification: "passed" }), "passed");
  assert.equal(verificationOf({ verification: "pending" }), "pending");
  assert.equal(verificationOf({ verification: "failed" }), "failed");
  assert.equal(verificationOf({ verified: true }), "passed");
  assert.equal(verificationOf({ verified: false }), "pending");
  assert.equal(verificationOf({ verification: "bogus" }), null);
  assert.equal(verificationOf({}), null);
});

test("passed and pending are fixed; failed is not", () => {
  const base = { success: true, snapshot_name: "snap-1", changed_paths: ["/x"] };
  const passed = withExecutionResult(problem("a"), { ...base, verification: "passed" });
  assert.equal(passed.fixed, true);
  assert.equal(passed.verification, "passed");
  assert.equal(passed.snapshot_name, "snap-1");
  assert.deepEqual(passed.changed_paths, ["/x"]);

  const pending = withExecutionResult(problem("a"), { ...base, verification: "pending", verification_note: "Restart to finish." });
  assert.equal(pending.fixed, true);
  assert.equal(pending.fix_error, undefined);
  assert.equal(pending.verification_note, "Restart to finish.");

  const failed = withExecutionResult(problem("a"), { ...base, verification: "failed", verification_note: "Printing still fails." });
  assert.equal(failed.fixed, false);
  assert.equal(failed.fix_error, "Printing still fails.");
  assert.equal(withExecutionResult(problem("a"), { ...base, verification: "failed" }).fix_error, STILL_THERE_FALLBACK);
});

test("an execution that did not succeed keeps the agent's error", () => {
  const p = withExecutionResult(problem("a"), { success: false, error: "step 2 refused", verification: "passed" });
  assert.equal(p.fixed, false);
  assert.equal(p.fix_error, "step 2 refused");
  assert.equal(p.verification, null);
});

test("the fix source is named plainly", () => {
  assert.equal(fixSourceLabel({ source: "jfx_package", fix_package_id: "jfx-print-restart" }), "Certified fix: jfx-print-restart");
  assert.equal(fixSourceLabel({ source: "jfx_package" }), "Certified fix");
  assert.equal(fixSourceLabel({ source: "ai" }), "AI-suggested");
  assert.equal(fixSourceLabel({ source: "none" }), null);
  assert.equal(fixSourceLabel({ source: "cloud+generated-fallback" }), null);
});

test("approveArgs includes backupScope only when provided", () => {
  const p = problem("sec-1", { category: "security" });
  assert.equal("backupScope" in approveArgs(p, "tok"), false);
  assert.deepEqual(approveArgs(p, "tok", "skip_malware_safe"), {
    ...proposeArgs(p),
    consentToken: "tok",
    backupScope: "skip_malware_safe",
  });
  assert.equal(approveArgs(p, "tok", "targeted_files").backupScope, "targeted_files");
  assert.equal(approveArgs(p, "tok", "full_machine").backupScope, "full_machine");
});

test("defaultBackupScope honors agent recommendation and defaults safely to targeted_files", () => {
  assert.equal(
    defaultBackupScope({ backup_recommendation: { recommended_scope: "skip_malware_safe" } }),
    "skip_malware_safe",
  );
  assert.equal(
    defaultBackupScope({ backup_recommendation: { recommended_scope: "full_machine" } }),
    "full_machine",
  );
  assert.equal(defaultBackupScope({ backup_recommendation: { recommended_scope: "bogus" } }), "targeted_files");
  assert.equal(defaultBackupScope(null), "targeted_files");
});

test("backup scope options and rollback explanations cover all three policies accurately", () => {
  assert.deepEqual(
    BACKUP_SCOPE_OPTIONS.map((o) => o.value),
    ["targeted_files", "full_machine", "skip_malware_safe"],
  );
  assert.match(backupRollbackExplanation("skip_malware_safe"), /cannot be undone/i);
  assert.match(backupRollbackExplanation("targeted_files"), /specific files/i);
  assert.match(backupRollbackExplanation("full_machine"), /whole-machine restore point/i);
});

test("withExecutionResult preserves valid backup_scope and ignores invalid values", () => {
  const ok = withExecutionResult(problem("a"), {
    success: true,
    verification: "passed",
    backup_scope: "targeted_files",
  });
  assert.equal(ok.backup_scope, "targeted_files");
  const bad = withExecutionResult(problem("b"), {
    success: true,
    verification: "passed",
    backup_scope: "invalid_mode",
  });
  assert.equal(bad.backup_scope, undefined);
});
