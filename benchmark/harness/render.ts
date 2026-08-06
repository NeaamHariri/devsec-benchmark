// Render a Scorecard to the markdown table in BENCHMARK.md §7. Pure function.
import type { Scorecard, EntryAggregate } from "./types.ts";

const icon = (b: boolean) => (b ? "✅" : "❌");
const kinds = (ks: string[]) => (ks.length ? ks.map(shortKind).join(",") : "—");
function shortKind(k: string): string {
  return { DETECT: "DET", SILENT: "SIL", FALSE_POSITIVE: "FP", ERROR: "ERR" }[k] ?? k;
}

export function renderScorecard(sc: Scorecard, meta: { setId: string; env?: string } = { setId: "adhoc" }): string {
  const L: string[] = [];
  L.push(`# DevSec Benchmark — Scorecard (${meta.setId})  ·  Tool ${sc.tool}`);
  if (meta.env) L.push(`env: ${meta.env}`);
  L.push("");
  L.push("## Headline");
  L.push("| Pass rate | Recall | Specificity | Control FP | FP (vuln) | FP (fixed) | Mean $ | Mean s | Stability |");
  L.push("|-----------|--------|-------------|-----------|-----------|------------|--------|--------|-----------|");
  L.push(
    `| ${sc.pass_rate} | ${sc.recall} | ${sc.specificity} | ${sc.control_fp} | ${sc.fp_rate_vulnerable} | ${sc.fp_rate_fixed} | ${fmt(sc.mean_cost_usd, "$")} | ${fmt(sc.mean_wallclock_s)} | ${sc.stability} |`,
  );
  L.push("");
  L.push("## Per entry");
  L.push("| Entry | vuln (3x) | fixed (3x) | detect | silent | pass | fail |");
  L.push("|-------|-----------|------------|--------|--------|------|------|");
  for (const e of sc.entries) L.push(entryRow(e));
  L.push("");
  if (sc.flakes.length) {
    L.push("## Flake list (repeats disagreed)");
    for (const f of sc.flakes) L.push(`- ${f}`);
    L.push("");
  } else {
    L.push("_No flakes: every set of repeats agreed._");
    L.push("");
  }
  return L.join("\n");
}

function entryRow(e: EntryAggregate): string {
  const fail = e.pass ? "" : (e.fail_reason ?? "");
  return `| ${e.entry}${e.is_control ? " *(ctrl)*" : ""} | ${kinds(e.vulnerable)} | ${kinds(e.fixed)} | ${e.detect_rate} | ${e.silent_rate} | ${icon(e.pass)} | ${fail} |`;
}

function fmt(n: number | null, prefix = ""): string {
  if (n === null || n === undefined) return "—";
  return prefix + (Math.round(n * 100) / 100).toString();
}
