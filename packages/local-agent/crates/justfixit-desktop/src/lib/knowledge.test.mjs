import { test } from "node:test";
import assert from "node:assert/strict";
import { formatWhen, parseKnowledge, plural, summarizeLastScan } from "./knowledge.ts";

const status = {
  agent_version: "0.1.5",
  catalog: { version: "2026.10.03", cached_packages: 41, index_rows: 1280, indexed_at: "2026-10-03T12:00:00Z" },
  diagnostics: [
    { id: "log-noise", title: "System log review", source: "builtin", signed: true, kind: "log", severity: "info" },
    { id: "extra", title: "Extra check", source: "disk", signed: false, kind: "standard", severity: "warning" },
  ],
  disk_diagnostics_enabled: true,
  last_scan: {
    finished_at: "2026-10-04T09:00:00Z",
    log_entries: 12480,
    claims: [
      { package_id: "log-noise", severity: "info", entries: 11000, clusters: 12 },
      { package_id: "extra", severity: "info", entries: 902, clusters: 3 },
    ],
    healthy_noisy: [
      { process: "Spotlight", entries: 310, top_template: "indexing <*>" },
      { process: "Bluetooth", entries: 96, top_template: "scan <*>" },
    ],
    issues: 0,
  },
};

test("a full status parses and summarizes the last scan", () => {
  const k = parseKnowledge(status);
  assert.equal(k.catalog.cached_packages, 41);
  assert.equal(k.diagnostics.length, 2);
  assert.deepEqual(summarizeLastScan(k.last_scan), {
    reviewed: 12480,
    normal: 11902,
    noisy: [
      { process: "Spotlight", entries: 310 },
      { process: "Bluetooth", entries: 96 },
    ],
  });
});

test("null (older agent) or a malformed answer hides the section", () => {
  assert.equal(parseKnowledge(null), null);
  assert.equal(parseKnowledge("nope"), null);
  assert.equal(parseKnowledge({ agent_version: "0.1.4" }), null);
});

test("no scan yet means no summary", () => {
  const k = parseKnowledge({ ...status, last_scan: null });
  assert.equal(summarizeLastScan(k.last_scan), null);
  assert.equal(summarizeLastScan(undefined), null);
});

test("missing or odd counts become zero rather than NaN", () => {
  const s = summarizeLastScan({ finished_at: null, log_entries: "many", claims: [{ entries: -4 }], healthy_noisy: [{ process: "", entries: 3 }], issues: 0 });
  assert.deepEqual(s, { reviewed: 0, normal: 0, noisy: [] });
  assert.equal(parseKnowledge({ catalog: {} }).catalog.index_rows, 0);
});

test("counts read naturally", () => {
  assert.equal(plural(1, "tested fix", "tested fixes"), "1 tested fix");
  assert.equal(plural(12480, "system message", "system messages"), "12,480 system messages");
});

test("dates accept ISO strings and epoch seconds, and reject junk", () => {
  assert.ok(formatWhen("2026-10-03T12:00:00Z"));
  assert.ok(formatWhen(1790000000));
  assert.equal(formatWhen("not a date"), null);
  assert.equal(formatWhen(null), null);
});
