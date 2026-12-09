import { invoke } from "@tauri-apps/api/core";
import {
  approveArgs,
  isActionable,
  proposalIsActionable,
  proposeArgs,
  withExecutionResult,
  withNoFix,
  type BackupRecommendation,
  type BackupScope,
  type Problem,
} from "../fixflow";

type DiagState = "idle" | "diagnosing" | "results" | "executing" | "done" | "error";

interface ProposedStep {
  description: string;
  command_preview?: string;
  requires_admin: boolean;
}

interface Proposal {
  issue_id: string;
  summary: string;
  steps: ProposedStep[];
  risk_level: string;
  requires_admin: boolean;
  diagnosis: string;
  confidence: number;
  source: string;
  fix_package_id?: string | null;
  consent_token: string;
  backup_recommendation?: BackupRecommendation;
}

interface ExecutionResult {
  outcome: string;
  steps_completed: number;
  error?: string;
}

export class DiagnosisStore {
  state = $state<DiagState>("idle");
  problems = $state<Problem[]>([]);
  diagnosticId = $state("");
  consentTokens = $state<Record<string, string>>({});
  executionResult = $state<ExecutionResult | null>(null);
  currentFixId = $state<string | null>(null);
  error = $state<string | null>(null);
  proposal = $state<Proposal | null>(null);
  proposalLoading = $state(false);

  // Step progress for fix execution
  executionStepCurrent = $state(0);
  executionStepTotal = $state(0);
  executionStepLabel = $state("");

  private stepTimers: ReturnType<typeof setTimeout>[] = [];
  private scanSeq = 0;

  private clearStepTimers() {
    for (const timer of this.stepTimers) {
      clearTimeout(timer);
    }
    this.stepTimers = [];
  }

  async startDiagnosis() {
    const seq = ++this.scanSeq;
    this.clearStepTimers();
    this.state = "diagnosing";
    this.error = null;
    this.problems = [];
    this.proposal = null;
    this.proposalLoading = false;
    this.currentFixId = null;
    this.rollbackLoading = null;
    this.rollbackError = null;
    this.rollbackErrorId = null;
    this.rollbackSuccess = null;
    try {
      const resp: unknown = await invoke("diagnose");
      if (seq !== this.scanSeq) return;
      const result = (resp as Record<string, unknown>)?.result ?? resp;
      const r = result as Record<string, unknown>;
      this.diagnosticId = (r.diagnostic_id as string) ?? "";
      this.problems = (r.problems as Problem[]) ?? [];
      this.consentTokens = (r.consent_tokens as Record<string, string>) ?? {};
      this.state = "results";
    } catch (e: unknown) {
      if (seq !== this.scanSeq) return;
      this.error = String(e);
      this.state = "error";
    }
  }

  async startCategoryScan(category: string) {
    const seq = ++this.scanSeq;
    this.clearStepTimers();
    this.state = "diagnosing";
    this.error = null;
    this.problems = [];
    this.proposal = null;
    this.proposalLoading = false;
    this.currentFixId = null;
    this.rollbackLoading = null;
    this.rollbackError = null;
    this.rollbackErrorId = null;
    this.rollbackSuccess = null;
    try {
      const resp: unknown = await invoke("scan_category", { category });
      if (seq !== this.scanSeq) return;
      const result = (resp as Record<string, unknown>)?.result ?? resp;
      const r = result as Record<string, unknown>;
      this.diagnosticId = (r.diagnostic_id as string) ?? "";
      this.problems = (r.problems as Problem[]) ?? [];
      this.consentTokens = (r.consent_tokens as Record<string, string>) ?? {};
      this.state = "results";
    } catch (e: unknown) {
      if (seq !== this.scanSeq) return;
      this.error = String(e);
      this.state = "error";
    }
  }

  async proposeFix(problemId: string) {
    const problem = this.problems.find(p => p.id === problemId);
    if (!problem) return;

    this.proposalLoading = true;
    this.currentFixId = problemId;
    this.proposal = null;
    // Clear prior card error immediately so retrying shows the loading spinner
    // and prevents duplicate clicks.
    const startIdx = this.problems.findIndex(p => p.id === problemId);
    if (startIdx >= 0 && this.problems[startIdx].fix_error) {
      this.problems[startIdx] = { ...this.problems[startIdx], fix_error: undefined };
    }

    try {
      const resp: unknown = await invoke("propose_fix", proposeArgs(problem));
      if (this.currentFixId !== problemId) return;
      const result = ((resp as Record<string, unknown>)?.result ?? resp) as Record<string, unknown>;
      if (proposalIsActionable(result)) {
        this.proposal = result as unknown as Proposal;
      } else {
        const idx = this.problems.findIndex(p => p.id === problemId);
        if (idx >= 0) this.problems[idx] = withNoFix(this.problems[idx], result);
        this.currentFixId = null;
      }
    } catch (e: unknown) {
      if (this.currentFixId !== problemId) return;
      this.proposal = null;
      this.currentFixId = null;
      const msg = String(e);
      this.error = `Proposal failed: ${msg}`;
      const idx = this.problems.findIndex(p => p.id === problemId);
      if (idx >= 0) {
        this.problems[idx] = {
          ...this.problems[idx],
          fix_error: msg,
        };
      }
    } finally {
      if (this.currentFixId === problemId || this.currentFixId === null) {
        this.proposalLoading = false;
      }
    }
  }

  async approveAndExecute(problemId: string, backupScope?: BackupScope) {
    const problem = this.problems.find(p => p.id === problemId);
    if (!problem || !this.proposal || !isActionable(problem)) return;

    this.clearStepTimers();
    this.state = "executing";
    this.executionResult = null;

    // Pre-populate step progress from the proposal
    if (this.proposal) {
      this.executionStepTotal = this.proposal.steps.length;
      this.executionStepCurrent = 1;
      this.executionStepLabel = this.proposal.steps[0]?.description ?? "Preparing...";

      // Simulate step progression for multi-step fixes
      if (this.proposal.steps.length > 1) {
        const stepDuration = 3000;
        for (let i = 1; i < this.proposal.steps.length; i++) {
          const step = this.proposal.steps[i];
          this.stepTimers.push(setTimeout(() => {
            if (this.state === "executing") {
              this.executionStepCurrent = i + 1;
              this.executionStepLabel = step.description;
            }
          }, stepDuration * i));
        }
      }
    } else {
      this.executionStepTotal = 3;
      this.executionStepCurrent = 1;
      this.executionStepLabel = "Creating safety backup...";
      this.stepTimers.push(setTimeout(() => { if (this.state === "executing") { this.executionStepCurrent = 2; this.executionStepLabel = "Applying fix..."; } }, 2000));
      this.stepTimers.push(setTimeout(() => { if (this.state === "executing") { this.executionStepCurrent = 3; this.executionStepLabel = "Verifying results..."; } }, 5000));
    }

    try {
      const resp: unknown = await invoke(
        "approve_and_execute_fix",
        approveArgs(problem, this.proposal.consent_token, backupScope),
      );
      const result = (resp as Record<string, unknown>)?.result ?? resp;
      const r = result as Record<string, unknown>;
      this.executionResult = {
        outcome: r.success ? "success" : "failure",
        steps_completed: (r.steps_completed as number) ?? 0,
        error: r.error as string | undefined,
      };

      const idx = this.problems.findIndex(p => p.id === problemId);
      if (idx >= 0) this.problems[idx] = withExecutionResult(this.problems[idx], r);
      this.proposal = null;
      this.state = "results";
    } catch (e: unknown) {
      const idx = this.problems.findIndex(p => p.id === problemId);
      if (idx >= 0) {
        this.problems[idx] = {
          ...this.problems[idx],
          fixed: false,
          fix_error: String(e),
        };
      }
      this.proposal = null;
      this.state = "results";
    } finally {
      this.clearStepTimers();
    }
  }

  dismissProposal() {
    this.proposal = null;
    this.currentFixId = null;
  }

  // NOTE: the legacy `executeFix` method + `execute_fix` IPC command were
  // removed (FIX-H / SEC-CRIT-2): that path ran fixes with no signature gate
  // and only a presence-check on the consent token. All fixes now go through
  // proposeFix() -> approveAndExecute() (the gated, argv/whitelist AI path).

  rollbackLoading = $state<string | null>(null);
  rollbackError = $state<string | null>(null);
  rollbackErrorId = $state<string | null>(null);
  rollbackSuccess = $state<string | null>(null);

  async rollbackFix(problemId: string) {
    const problem = this.problems.find(p => p.id === problemId);
    if (!problem?.snapshot_name) return;

    this.rollbackLoading = problemId;
    this.rollbackError = null;
    this.rollbackErrorId = null;
    this.rollbackSuccess = null;

    try {
      const resp: unknown = await invoke("rollback_fix", {
        snapshotName: problem.snapshot_name,
        changedPaths: problem.changed_paths ?? [],
      });
      const result = (resp as Record<string, unknown>)?.result ?? resp;
      const r = result as Record<string, unknown>;

      if (r.success) {
        const idx = this.problems.findIndex(p => p.id === problemId);
        if (idx >= 0) {
          this.problems[idx] = {
            ...this.problems[idx],
            fixed: false,
            rolled_back: true,
            verification: null,
            verification_note: undefined,
            fix_error: undefined,
          };
        }
        this.rollbackSuccess = problemId;
      } else {
        this.rollbackError = (r.message as string) ?? "Rollback failed";
        this.rollbackErrorId = problemId;
      }
    } catch (e: unknown) {
      this.rollbackError = String(e);
      this.rollbackErrorId = problemId;
    } finally {
      this.rollbackLoading = null;
    }
  }

  reset() {
    this.scanSeq++;
    this.clearStepTimers();
    this.state = "idle";
    this.problems = [];
    this.diagnosticId = "";
    this.consentTokens = {};
    this.executionResult = null;
    this.currentFixId = null;
    this.proposal = null;
    this.proposalLoading = false;
    this.error = null;
    this.rollbackLoading = null;
    this.rollbackError = null;
    this.rollbackErrorId = null;
    this.rollbackSuccess = null;
  }
}

export const diagnosis = new DiagnosisStore();
