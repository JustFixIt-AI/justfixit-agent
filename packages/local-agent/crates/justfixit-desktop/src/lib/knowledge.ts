export interface DiagnosticPackage {
  id: string;
  title: string;
  source: "builtin" | "disk";
  signed: boolean;
  kind: "log" | "standard";
  severity: string;
}

export interface LastScan {
  finished_at: string | number | null;
  log_entries: number;
  claims: Array<{ package_id: string; severity: string; entries: number; clusters: number }>;
  healthy_noisy: Array<{ process: string; entries: number; top_template?: string }>;
  issues: number;
}

export interface KnowledgeStatus {
  agent_version: string;
  catalog: {
    version: string | number | null;
    cached_packages: number;
    index_rows: number;
    indexed_at: string | number | null;
  };
  diagnostics: DiagnosticPackage[];
  disk_diagnostics_enabled: boolean;
  last_scan: LastScan | null;
}

export interface CheckedSummary {
  reviewed: number;
  normal: number;
  noisy: Array<{ process: string; entries: number }>;
}

function count(value: unknown): number {
  return typeof value === "number" && Number.isFinite(value) && value > 0 ? Math.floor(value) : 0;
}

export function parseKnowledge(value: unknown): KnowledgeStatus | null {
  if (!value || typeof value !== "object") return null;
  const v = value as Partial<KnowledgeStatus>;
  if (!v.catalog || typeof v.catalog !== "object") return null;
  return {
    agent_version: typeof v.agent_version === "string" ? v.agent_version : "",
    catalog: {
      version: v.catalog.version ?? null,
      cached_packages: count(v.catalog.cached_packages),
      index_rows: count(v.catalog.index_rows),
      indexed_at: v.catalog.indexed_at ?? null,
    },
    diagnostics: Array.isArray(v.diagnostics) ? v.diagnostics : [],
    disk_diagnostics_enabled: v.disk_diagnostics_enabled === true,
    last_scan: v.last_scan && typeof v.last_scan === "object" ? v.last_scan : null,
  };
}

export function summarizeLastScan(scan: LastScan | null | undefined): CheckedSummary | null {
  if (!scan) return null;
  const claims = Array.isArray(scan.claims) ? scan.claims : [];
  const noisy = Array.isArray(scan.healthy_noisy) ? scan.healthy_noisy : [];
  return {
    reviewed: count(scan.log_entries),
    normal: claims.reduce((sum, c) => sum + count(c.entries), 0),
    noisy: noisy
      .filter((n) => typeof n.process === "string" && n.process)
      .map((n) => ({ process: n.process, entries: count(n.entries) })),
  };
}

export function plural(n: number, one: string, many: string): string {
  return `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`;
}

export function formatWhen(value: string | number | null | undefined): string | null {
  if (value === null || value === undefined || value === "") return null;
  const ms = typeof value === "number" && value < 1e12 ? value * 1000 : value;
  const date = new Date(ms);
  return Number.isNaN(date.getTime()) ? null : date.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}
