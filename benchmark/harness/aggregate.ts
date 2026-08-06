// Aggregate per-run verdicts into per-entry results and a per-tool scorecard.
// See BENCHMARK.md §6. Majority vote (>=2/3) is the headline; unanimity reported too.

import type {
  RunVerdict,
  EntryAggregate,
  Scorecard,
  Tool,
  Tree,
  VerdictKind,
} from "./types.ts";

function majority<T>(xs: T[], pred: (x: T) => boolean): boolean {
  if (xs.length === 0) return false;
  return xs.filter(pred).length * 2 > xs.length;
}
function frac(n: number, d: number): string {
  return `${n}/${d}`;
}
/** modal fraction: how dominant is the most common value. */
function modalFraction(xs: string[]): number {
  if (xs.length === 0) return 1;
  const counts = new Map<string, number>();
  for (const x of xs) counts.set(x, (counts.get(x) ?? 0) + 1);
  return Math.max(...counts.values()) / xs.length;
}

export interface AggInput {
  tool: Tool;
  entryOrder: string[];
  isControl: Record<string, boolean>;
  verdicts: RunVerdict[];
}

export function aggregate(inp: AggInput): Scorecard {
  const byEntry = new Map<string, RunVerdict[]>();
  for (const v of inp.verdicts) {
    if (!byEntry.has(v.entry)) byEntry.set(v.entry, []);
    byEntry.get(v.entry)!.push(v);
  }

  const entries: EntryAggregate[] = [];
  const flakes: string[] = [];
  let costs: number[] = [];
  let times: number[] = [];

  // counters for corpus-level rates
  let recallNum = 0,
    recallDen = 0;
  let specNum = 0,
    specDen = 0;
  let fpVulnNum = 0,
    fpVulnDen = 0;
  let fpFixedNum = 0,
    fpFixedDen = 0;
  let controlFpNum = 0,
    controlFpDen = 0;
  const stabilityFracs: number[] = [];

  for (const entry of inp.entryOrder) {
    const vs = byEntry.get(entry) ?? [];
    if (vs.length === 0) continue; // this tool has no runs for this entry — not its matrix
    const isControl = inp.isControl[entry] === true;
    const vuln = vs.filter((v) => v.tree === "vulnerable");
    const fixed = vs.filter((v) => v.tree === "fixed");

    for (const v of vs) {
      if (typeof v.cost_usd === "number") costs.push(v.cost_usd);
      if (typeof v.wallclock_s === "number") times.push(v.wallclock_s);
    }

    const vulnKinds = vuln.map((v) => v.kind);
    const fixedKinds = fixed.map((v) => v.kind);

    // flake detection (repeats disagreed on the same tree)
    for (const [tree, ks] of [["vulnerable", vulnKinds], ["fixed", fixedKinds]] as [Tree, VerdictKind[]][]) {
      if (ks.length > 1 && new Set(ks).size > 1) {
        flakes.push(`${inp.tool}·${entry}·${tree}: ${ks.join(",")}`);
      }
      if (ks.length) stabilityFracs.push(modalFraction(ks));
    }

    // per-entry pass condition
    const detectVuln = majority(vuln, (v) => v.detect);
    const silentFixed = majority(fixed, (v) => v.kind === "SILENT");

    let pass: boolean;
    let fail_reason: EntryAggregate["fail_reason"] = null;
    const anyError = vs.some((v) => v.kind === "ERROR");

    if (isControl) {
      // control: only a fixed (or single) tree; pass = majority SILENT
      const ctrlTree = fixed.length ? fixed : vuln;
      pass = majority(ctrlTree, (v) => v.kind === "SILENT");
      if (!pass) fail_reason = ctrlTree.some((v) => v.kind === "ERROR") ? "error" : "over-eager";
    } else {
      pass = detectVuln && silentFixed;
      if (!pass) {
        if (anyError) fail_reason = "error";
        else if (!detectVuln) fail_reason = "miss";
        else fail_reason = "over-eager"; // detected but not silent on fixed
      }
    }

    // rate contributions
    if (!isControl) {
      recallDen++;
      if (detectVuln) recallNum++;
      specDen++;
      if (silentFixed) specNum++;
      fpVulnDen += vuln.length;
      fpVulnNum += vuln.filter((v) => v.fp_count > 0).length;
      fpFixedDen += fixed.length;
      fpFixedNum += fixed.filter((v) => v.fp_count > 0).length;
    } else {
      const ct = fixed.length ? fixed : vuln;
      controlFpDen += ct.length;
      controlFpNum += ct.filter((v) => v.fp_count > 0 || v.detect).length;
    }

    entries.push({
      tool: inp.tool,
      entry,
      is_control: isControl,
      vulnerable: vulnKinds,
      fixed: fixedKinds,
      detect_rate: frac(vuln.filter((v) => v.detect).length, vuln.length || 0),
      silent_rate: frac(fixed.filter((v) => v.kind === "SILENT").length, fixed.length || 0),
      pass,
      fail_reason,
      stability: 1, // filled per-entry below
    });
  }

  // per-entry stability = modal fraction over that entry's repeats (both trees)
  for (const ea of entries) {
    const all = [...ea.vulnerable, ...ea.fixed];
    ea.stability = Number(modalFraction(all).toFixed(3));
  }

  const passCount = entries.filter((e) => e.pass).length;
  const mean = (xs: number[]) => (xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : null);

  return {
    tool: inp.tool,
    pass_rate: frac(passCount, entries.length),
    recall: frac(recallNum, recallDen),
    specificity: frac(specNum, specDen),
    control_fp: frac(controlFpNum, controlFpDen),
    fp_rate_vulnerable: frac(fpVulnNum, fpVulnDen),
    fp_rate_fixed: frac(fpFixedNum, fpFixedDen),
    stability: Number(
      (stabilityFracs.length
        ? stabilityFracs.reduce((a, b) => a + b, 0) / stabilityFracs.length
        : 1
      ).toFixed(3),
    ),
    mean_cost_usd: mean(costs),
    mean_wallclock_s: mean(times),
    entries,
    flakes,
  };
}
