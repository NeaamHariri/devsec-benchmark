// Adapter B — agentic-hunter findings.jsonl -> NormalizedResult[].
// See BENCHMARK.md §5.1. Key subtlety: findings.jsonl is APPEND-ONLY; a promote/
// discard/inconclusive appends a NEW record superseding the original. We must resolve
// supersedes chains and score the deduped CURRENT set, mirroring B's own currentByRoot.

import type { NormalizedResult, Tool, Tree } from "../types.ts";

interface HunterFinding {
  id: string;
  tier?: "suspect" | "reasoned" | "candidate" | "validated";
  kind?: string;
  cwe?: string;
  locations?: { file: string; line?: number; function?: string }[];
  rationale?: string;
  exploit_path?: string;
  falsification?: string;
  discarded?: boolean;
  discard_reason?: string;
  inconclusive?: boolean;
  inconclusive_notes?: string;
  supersedes?: string;
}

export interface AdapterCtx {
  entry: string;
  tree: Tree;
  repeat: number;
  source_ref: string;
}

export function parseFindingsJsonl(text: string): HunterFinding[] {
  return text
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean)
    .map((l) => JSON.parse(l) as HunterFinding);
}

/** Deduped current set: drop any record that some later record supersedes. */
export function currentSet(findings: HunterFinding[]): HunterFinding[] {
  const superseded = new Set<string>();
  for (const f of findings) if (f.supersedes) superseded.add(f.supersedes);
  return findings.filter((f) => !superseded.has(f.id));
}

export function adaptAgenticHunter(text: string, ctx: AdapterCtx): NormalizedResult[] {
  const current = currentSet(parseFindingsJsonl(text));
  const out: NormalizedResult[] = [];
  for (const f of current) {
    const loc = f.locations?.[0] ?? { file: "", line: undefined, function: undefined };
    const flags: string[] = [];

    let tier: NormalizedResult["tier"];
    let native: string;
    if (f.discarded) {
      tier = "triaged_out";
      native = "discarded";
    } else if (f.inconclusive) {
      tier = "inconclusive";
      native = "inconclusive";
    } else if (f.tier === "reasoned") {
      tier = "positive";
      native = "reasoned";
    } else if (f.tier === "candidate" || f.tier === "validated") {
      // Unreachable today (reserved for the deferred prove stage). Treat as positive + flag.
      tier = "positive";
      native = f.tier;
      flags.push("unreachable-tier-" + f.tier);
    } else {
      // a bare suspect still open at run end never earned reasoned
      tier = "inconclusive";
      native = "open-suspect";
    }

    out.push({
      tool: "B" as Tool,
      entry: ctx.entry,
      tree: ctx.tree,
      repeat: ctx.repeat,
      file: loc.file,
      function: loc.function,
      line: loc.line,
      cwe: f.cwe ? [f.cwe] : [],
      tier,
      native_status: native,
      rationale: f.rationale,
      exploit_path: f.exploit_path,
      source_ref: ctx.source_ref,
      flags: flags.length ? flags : undefined,
    });
  }
  return out;
}
