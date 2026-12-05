export type Verification = "passed" | "failed" | "pending";

export interface Problem {
  id: string;
  title: string;
  description: string;
  severity: number | string;
  category: string;
  fix_package_id?: string | null;
  evidence?: string[];
  actionable?: boolean;
  no_fix_reason?: string | null;
  fixed?: boolean;
  fix_error?: string;
  verification?: Verification | null;
  verification_note?: string;
  snapshot_name?: string;
  changed_paths?: string[];
  rolled_back?: boolean;
}

export const NO_FIX_FALLBACK = "We don't have a safe, tested fix for this yet. Nothing was changed.";
export const PENDING_FALLBACK = "We'll confirm on the next scan";
export const STILL_THERE_FALLBACK = "We tried the fix, but the problem is still there.";
export const MAX_EVIDENCE = 3;

type Fields = Record<string, unknown>;

function text(value: unknown): string | undefined {
  return typeof value === "string" && value.trim() ? value : undefined;
}

export function isActionable(problem: Pick<Problem, "actionable">): boolean {
  return problem.actionable !== false;
}

export function fixAllCandidates<P extends Problem>(problems: P[]): P[] {
  return problems.filter((p) => !p.fixed && !p.fix_error && isActionable(p));
}

export function proposeArgs(problem: Problem) {
  return {
    problemId: problem.id,
    title: problem.title,
    description: problem.description,
    category: problem.category,
    evidence: problem.evidence ?? [problem.description],
    fixPackageId: problem.fix_package_id ?? null,
  };
}

export function approveArgs(problem: Problem, consentToken: string) {
  return { ...proposeArgs(problem), consentToken };
}

// An agent older than 0.1.5 never sends `actionable`; its proposals are all actionable.
export function proposalIsActionable(result: Fields): boolean {
  return result.actionable !== false;
}

export function noFixReason(source: { no_fix_reason?: unknown }): string {
  return text(source.no_fix_reason) ?? NO_FIX_FALLBACK;
}

export function withNoFix(problem: Problem, result: Fields): Problem {
  return { ...problem, actionable: false, no_fix_reason: noFixReason(result) };
}

export function verificationOf(result: Fields): Verification | null {
  const v = result.verification;
  if (v === "passed" || v === "failed" || v === "pending") return v;
  if (result.verified === true) return "passed";
  if (result.verified === false) return "pending";
  return null;
}

export function withExecutionResult(problem: Problem, result: Fields): Problem {
  const verification = result.success ? verificationOf(result) : null;
  const verification_note = text(result.verification_note);
  const stillThere = verification === "failed";
  return {
    ...problem,
    fixed: !!result.success && !stillThere,
    fix_error: stillThere ? (verification_note ?? STILL_THERE_FALLBACK) : text(result.error),
    verification,
    verification_note,
    snapshot_name: text(result.snapshot_name),
    changed_paths: Array.isArray(result.changed_paths) ? (result.changed_paths as string[]) : undefined,
  };
}

export function fixSourceLabel(proposal: { source?: unknown; fix_package_id?: unknown }): string | null {
  if (proposal.source === "jfx_package") {
    const id = text(proposal.fix_package_id);
    return id ? `Certified fix: ${id}` : "Certified fix";
  }
  if (proposal.source === "ai") return "AI-suggested";
  return null;
}

export interface FixAllDriver {
  problems: Problem[];
  proposal: unknown;
  proposeFix(id: string): Promise<void>;
  approveAndExecute(id: string): Promise<void>;
}

export async function runFixAll(
  driver: FixAllDriver,
  options?: { signal?: AbortSignal },
): Promise<void> {
  const signal = options?.signal;
  for (const { id } of fixAllCandidates(driver.problems)) {
    if (signal?.aborted) break;
    await driver.proposeFix(id);
    if (signal?.aborted) break;
    const current = driver.problems.find((p) => p.id === id);
    if (driver.proposal && current && isActionable(current)) {
      await driver.approveAndExecute(id);
    }
  }
}
