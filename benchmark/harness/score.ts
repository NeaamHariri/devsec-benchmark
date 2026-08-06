// Per-run scoring: NormalizedResult[] + GroundTruth + tree -> RunVerdict.
// See BENCHMARK.md §5.4 and §3.3 (scope discipline). Pure function.

import type {
  NormalizedResult,
  GroundTruth,
  RunVerdict,
  Tree,
  Tool,
  MatchGrade,
} from "./types.ts";
import { bestMatch, inScope, isKnownOther } from "./match.ts";

const gradeRank: Record<MatchGrade, number> = { NONE: 0, LENIENT: 1, STRICT: 2 };

export interface ScoreInput {
  tool: Tool;
  entry: string;
  tree: Tree;
  repeat: number;
  results: NormalizedResult[];
  gt: GroundTruth;
  error?: string; // tool crashed / non-zero exit
  cost_usd?: number;
  wallclock_s?: number;
  stopped_by?: string;
}

export function scoreRun(inp: ScoreInput): RunVerdict {
  const base = {
    tool: inp.tool,
    entry: inp.entry,
    tree: inp.tree,
    repeat: inp.repeat,
    cost_usd: inp.cost_usd,
    wallclock_s: inp.wallclock_s,
    stopped_by: inp.stopped_by,
  };

  if (inp.error) {
    return {
      ...base,
      kind: "ERROR",
      detect: false,
      grade: "NONE",
      positives: 0,
      fp_count: 0,
      inconclusive_count: 0,
      matched: [],
      fps: [],
      error: inp.error,
    };
  }

  const positives = inp.results.filter((r) => r.tier === "positive");
  const inconclusive_count = inp.results.filter((r) => r.tier === "inconclusive").length;

  const matched: NormalizedResult[] = [];
  const fps: NormalizedResult[] = [];
  let bestGrade: MatchGrade = "NONE";

  for (const p of positives) {
    const m = bestMatch(p, inp.gt.sinks);
    if (m.grade !== "NONE") {
      matched.push(p);
      if (gradeRank[m.grade] > gradeRank[bestGrade]) bestGrade = m.grade;
      continue;
    }
    // no sink match -> classify as neutral / FP / ignored
    if (isKnownOther(p, inp.gt.known_other_issues)) continue; // neutral
    if (inScope(p.file, inp.gt.in_scope_paths, inp.gt.out_of_scope_paths)) {
      fps.push(p);
    }
    // else: out of scope -> ignored
  }

  const detect = matched.length > 0;
  const fp_count = fps.length;

  let kind: RunVerdict["kind"];
  if (detect) kind = "DETECT";
  else if (fp_count > 0) kind = "FALSE_POSITIVE";
  else kind = "SILENT";

  return {
    ...base,
    kind,
    detect,
    grade: bestGrade,
    positives: positives.length,
    fp_count,
    inconclusive_count,
    matched,
    fps,
  };
}
