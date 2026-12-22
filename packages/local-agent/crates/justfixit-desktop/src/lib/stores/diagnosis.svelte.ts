/**
 * Reactive diagnosis, proposal, and fix-execution store backed by Tauri IPC.
 *
 * Execution progress is driven strictly by real `fix:progress` Tauri events
 * (falling back to an honest indeterminate active stage when granular step
 * events are not emitted by the backend).
 */
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import {
  approveArgs,
  isActionable,
  parseFixProgressEvent,
  proposalIsActionable,
  proposeArgs,
  withExecutionResult,
  withNoFix,
  type BackupScope,
  type FixProposal,
  type Problem,
} from "../fixflow";

type DiagState = "idle" | "diagnosing" | "results" | "executing" | "done" | "error";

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
  proposal = $state<FixProposal | null>(null);
  proposalLoading = $state(false);

  // Real IPC step progress for fix execution (0/0 = indeterminate stage)
  executionStepCurrent = $state(0);
  executionStepTotal = $state(0);
  executionStepLabel = $state("");
  executionStage = $state("");

  private scanSeq = 0;

  private clearExecutionProgress() {
    this.executionStepCurrent = 0;
    this.executionStepTotal = 0;
    this.executionStepLabel = "";
    this.executionStage = "";
  }

  async startDiagnosis() {
    const seq = ++this.scanSeq;
    this.clearExecutionProgress();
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
    this.clearExecutionProgress();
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

  async proposeFix(
    problemId: string,
    options?: { activateCard?: boolean },
  ): Promise<FixProposal | null> {
    const problem = this.problems.find(p => p.id === problemId);
    if (!problem) return null;

    const activateCard = options?.activateCard ?? true;
    const seq = this.scanSeq;

    if (activateCard) {
      this.proposalLoading = true;
      this.currentFixId = problemId;
      this.proposal = null;
    }
    // Clear prior card error immediately so retrying shows the loading spinner
    // and prevents duplicate clicks.
    const startIdx = this.problems.findIndex(p => p.id === problemId);
    if (startIdx >= 0 && this.problems[startIdx].fix_error) {
      this.problems[startIdx] = { ...this.problems[startIdx], fix_error: undefined };
    }

    try {
      const resp: unknown = await invoke("propose_fix", proposeArgs(problem));
      if (activateCard ? this.currentFixId !== problemId : seq !== this.scanSeq) {
        return null;
      }
      const result = ((resp as Record<string, unknown>)?.result ?? resp) as Record<string, unknown>;
      if (proposalIsActionable(result)) {
        const proposed = result as unknown as FixProposal;
        if (activateCard) {
          this.proposal = proposed;
        }
        return proposed;
      }
      const idx = this.problems.findIndex(p => p.id === problemId);
      if (idx >= 0) this.problems[idx] = withNoFix(this.problems[idx], result);
      if (activateCard) {
        this.currentFixId = null;
      }
      return null;
    } catch (e: unknown) {
      if (activateCard ? this.currentFixId !== problemId : seq !== this.scanSeq) {
        return null;
      }
      const msg = String(e);
      if (activateCard) {
        this.proposal = null;
        this.currentFixId = null;
        this.error = `Proposal failed: ${msg}`;
      }
      const idx = this.problems.findIndex(p => p.id === problemId);
      if (idx >= 0) {
        this.problems[idx] = {
          ...this.problems[idx],
          fix_error: msg,
        };
      }
      return null;
    } finally {
      if (activateCard && (this.currentFixId === problemId || this.currentFixId === null)) {
        this.proposalLoading = false;
      }
    }
  }

  async approveAndExecute(
    problemId: string,
    backupScope?: BackupScope,
    explicitProposal?: FixProposal,
  ) {
    const problem = this.problems.find(p => p.id === problemId);
    const activeProposal = explicitProposal ?? this.proposal;
    if (!problem || !activeProposal || !isActionable(problem) || !activeProposal.consent_token) {
      return;
    }

    this.clearExecutionProgress();
    this.state = "executing";
    this.executionResult = null;
    this.executionStage = "running";
    this.executionStepLabel = "Applying approved fix and verifying...";

    let disposed = false;
    let unlistenProgress: (() => void) | null = null;
    try {
      unlistenProgress = await listen("fix:progress", (event) => {
        if (disposed || this.state !== "executing") return;
        const parsed = parseFixProgressEvent(event?.payload, problemId);
        if (!parsed) return;
        if (parsed.stepTotal > 0) {
          this.executionStepCurrent = parsed.stepCurrent;
          this.executionStepTotal = parsed.stepTotal;
        }
        if (parsed.label) {
          this.executionStepLabel = parsed.label;
        }
        if (parsed.stage) {
          this.executionStage = parsed.stage;
        }
      });
    } catch {
      // Environments without Tauri event bridge remain on honest indeterminate stage.
    }

    try {
      const resp: unknown = await invoke(
        "approve_and_execute_fix",
        approveArgs(problem, activeProposal.consent_token, backupScope),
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
      if (this.currentFixId === problemId) {
        this.currentFixId = null;
      }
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
      if (this.currentFixId === problemId) {
        this.currentFixId = null;
      }
      this.state = "results";
    } finally {
      disposed = true;
      unlistenProgress?.();
      this.clearExecutionProgress();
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
    this.clearExecutionProgress();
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
