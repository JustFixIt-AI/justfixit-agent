import { test } from "node:test";
import assert from "node:assert/strict";
import {
  BACKUP_SCOPE_OPTIONS,
  NO_FIX_FALLBACK,
  STILL_THERE_FALLBACK,
  approveArgs,
  backupRollbackExplanation,
  defaultBackupScope,
  fixAllCandidates,
  fixSourceLabel,
  noFixReason,
  proposalIsActionable,
  proposeArgs,
  runFixAll,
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

function driver(problems, nonActionable) {
  const calls = [];
  const d = {
    problems,
    proposal: null,
    async proposeFix(id) {
      calls.push(`propose:${id}`);
      if (nonActionable.includes(id)) {
        d.problems = d.problems.map((p) => (p.id === id ? withNoFix(p, {}) : p));
        d.proposal = null;
      } else {
        d.proposal = { consent_token: `t-${id}` };
      }
    },
    async approveAndExecute(id) {
      calls.push(`approve:${id}`);
      d.problems = d.problems.map((p) => (p.id === id ? { ...p, fixed: true } : p));
      d.proposal = null;
    },
  };
  return { d, calls };
}

test("Fix All never approves a problem the agent says has no fix", async () => {
  const { d, calls } = driver([problem("a"), problem("b"), problem("c", { actionable: false })], ["b"]);
  await runFixAll(d);
  assert.deepEqual(calls, ["propose:a", "approve:a", "propose:b"]);
  assert.equal(d.problems.find((p) => p.id === "b").actionable, false);
  assert.equal(d.problems.find((p) => p.id === "b").fixed, undefined);
});

test("Fix All does not reuse a stale proposal when a later proposal fails", async () => {
  const { d, calls } = driver([problem("a"), problem("b")], []);
  const propose = d.proposeFix;
  d.proposeFix = async (id) => {
    if (id === "b") {
      calls.push("propose:b");
      d.proposal = null;
      return;
    }
    await propose(id);
  };
  await runFixAll(d);
  assert.deepEqual(calls, ["propose:a", "approve:a", "propose:b"]);
});

test("Fix All stops before remaining items when aborted via signal", async () => {
  const controller = new AbortController();
  const { d, calls } = driver([problem("a"), problem("b"), problem("c")], []);
  const origApprove = d.approveAndExecute;
  d.approveAndExecute = async (id) => {
    await origApprove(id);
    if (id === "a") controller.abort();
  };
  await runFixAll(d, { signal: controller.signal });
  assert.deepEqual(calls, ["propose:a", "approve:a"]);
  assert.equal(d.problems.find((p) => p.id === "a").fixed, true);
  assert.equal(d.problems.find((p) => p.id === "b").fixed, undefined);
});

test("Fix All stops between propose and approve if aborted while proposing", async () => {
  const controller = new AbortController();
  const { d, calls } = driver([problem("a"), problem("b")], []);
  const origPropose = d.proposeFix;
  d.proposeFix = async (id) => {
    await origPropose(id);
    controller.abort();
  };
  await runFixAll(d, { signal: controller.signal });
  assert.deepEqual(calls, ["propose:a"]);
  assert.equal(d.problems.find((p) => p.id === "a").fixed, undefined);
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
