// Adapter A — D4rthB0b vulnerability-registry.json -> NormalizedResult[].
// See BENCHMARK.md §5.2. The "positive" bar is the confirmed-or-better lifecycle set
// (the analogue of B's `reasoned`): a finding the Inquisitor retained past triage.
// Standardize on the JSON path (.summary / per-vuln records), never the .md frontmatter.

import type { NormalizedResult, Tool, Tree } from "../types.ts";
import type { AdapterCtx } from "./agentic-hunter.ts";

// The cutoff knob (BENCHMARK.md §5.2 / §6.6). Pinned at CONFIRMED. Changing this
// re-scores the whole benchmark and bumps the spec version.
export const CONFIRMED_OR_BETTER = new Set([
  "confirmed",
  "exploiting",
  "exploitable",
  "exploitable_theoretical",
  "fixing",
  "fixed_pending_validation",
  "verified",
  "regression_detected",
  "fix_incomplete",
  "closed",
]);
const TRIAGED_OUT = new Set(["false_positive", "not_exploitable", "api_misuse_risk"]);
const OPEN = new Set(["flagged", "investigating"]);

export interface RegistryVuln {
  id: string;
  status: string;
  location?: { file?: string; line?: number; line_start?: number; function?: string };
  classification?: { cwe?: string[] };
  // some registries embed a summary shape:
  cwe?: string[];
  metadata?: { status?: string; title?: string };
  investigation?: { exploitability?: string };
  exploitation?: { status?: string; poc?: string };
  remediation?: { patch_path?: string };
}

export interface Registry {
  vulnerabilities?: RegistryVuln[];
  summary?: { by_severity?: Record<string, number>; by_status?: Record<string, number> };
}

function statusOf(v: RegistryVuln): string {
  return String(v.status || v.metadata?.status || "").toLowerCase();
}

export function adaptD4rthb0b(registry: Registry, ctx: AdapterCtx): NormalizedResult[] {
  const vulns = registry.vulnerabilities ?? [];
  const out: NormalizedResult[] = [];
  for (const v of vulns) {
    const st = statusOf(v);
    const flags: string[] = [];
    let tier: NormalizedResult["tier"];
    if (CONFIRMED_OR_BETTER.has(st)) tier = "positive";
    else if (TRIAGED_OUT.has(st)) tier = "triaged_out";
    else if (OPEN.has(st)) tier = "inconclusive";
    else {
      tier = "inconclusive";
      flags.push("unknown-status-" + (st || "empty"));
    }

    const loc = v.location ?? {};
    const cwe = v.classification?.cwe ?? v.cwe ?? [];
    out.push({
      tool: "A" as Tool,
      entry: ctx.entry,
      tree: ctx.tree,
      repeat: ctx.repeat,
      file: loc.file ?? "",
      function: loc.function,
      line: typeof loc.line === "number" ? loc.line : loc.line_start,
      cwe: Array.isArray(cwe) ? cwe.map(String) : [],
      tier,
      native_status: st || "unknown",
      rationale: v.metadata?.title,
      exploit_path: v.exploitation?.poc,
      source_ref: ctx.source_ref,
      flags: flags.length ? flags : undefined,
    });
  }
  return out;
}
