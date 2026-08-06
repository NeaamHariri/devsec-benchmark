// score-cli.ts — deterministically score a results/<set> directory into a scorecard.
// Reads ONLY the frozen raw/ output + corpus meta.yaml; never invokes a tool.
//
//   node score-cli.ts <results-set-dir> [--corpus <dir>]
//
// Expected raw layout (written by run.ts):
//   <set>/raw/<A|B|C>/<entry>/<vulnerable|fixed>/<repeat>/
//       B: findings.jsonl        (+ optional run-*.json, meter.json)
//       A: assessments/<ts>/vulnerability-registry.json  (+ optional meter.json)
//       C: out/runs/run-<uuid>/{summary,findings,finding_locations}.csv  (+ meter.json)
//   meter.json (optional, any tool): { cost_usd, wallclock_s, stopped_by, error, empty_diff }

import { readFileSync, readdirSync, existsSync, writeFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { loadGroundTruth } from "./groundtruth.ts";
import { adaptAgenticHunter } from "./adapters/agentic-hunter.ts";
import { adaptD4rthb0b } from "./adapters/d4rthb0b.ts";
import { adaptBobSecurity } from "./adapters/bob-security.ts";
import { scoreRun, type ScoreInput } from "./score.ts";
import { aggregate } from "./aggregate.ts";
import { renderScorecard } from "./render.ts";
import type { RunVerdict, Tool, Tree } from "./types.ts";

const HERE = import.meta.dirname;

function dirs(p: string): string[] {
  if (!existsSync(p)) return [];
  return readdirSync(p).filter((d) => statSync(join(p, d)).isDirectory());
}
function readJson(p: string): any {
  return JSON.parse(readFileSync(p, "utf8"));
}
function latestAssessmentRegistry(runDir: string): string | null {
  const aDir = join(runDir, "assessments");
  const tss = dirs(aDir).sort(); // ISO-ish timestamps sort lexicographically
  for (let i = tss.length - 1; i >= 0; i--) {
    const reg = join(aDir, tss[i], "vulnerability-registry.json");
    if (existsSync(reg)) return reg;
  }
  const flat = join(runDir, "vulnerability-registry.json");
  return existsSync(flat) ? flat : null;
}

export function scoreSet(setDir: string, corpusDir: string) {
  const rawDir = join(setDir, "raw");
  const perTool: Record<Tool, RunVerdict[]> = { A: [], B: [], C: [] };
  const entriesSeen = new Set<string>();
  const isControl: Record<string, boolean> = {};

  for (const tool of dirs(rawDir) as Tool[]) {
    if (tool !== "A" && tool !== "B" && tool !== "C") continue;
    for (const entry of dirs(join(rawDir, tool))) {
      const gt = loadGroundTruth(join(corpusDir, entry));
      isControl[entry] = gt.is_control;
      entriesSeen.add(entry);
      for (const tree of dirs(join(rawDir, tool, entry)) as Tree[]) {
        for (const repeat of dirs(join(rawDir, tool, entry, tree))) {
          const runDir = join(rawDir, tool, entry, tree, repeat);
          const meter = existsSync(join(runDir, "meter.json")) ? readJson(join(runDir, "meter.json")) : {};
          const src = `${tool}/${entry}/${tree}/${repeat}`;
          let inp: ScoreInput;

          try {
            if (meter.error) throw new Error(String(meter.error));
            if (tool === "B") {
              const fj = join(runDir, "findings.jsonl");
              // A completed run that found nothing produces no findings.jsonl (hunt
              // wrote zero suspects so there was nothing to serialise). Treat as empty
              // findings → SILENT, not ERROR. Only a meter.error or a non-zero exit
              // signals a real failure (checked above via `if (meter.error) throw`).
              const fjText = existsSync(fj) ? readFileSync(fj, "utf8") : "";
              const results = adaptAgenticHunter(fjText, {
                entry, tree, repeat: Number(repeat), source_ref: src,
              });
              inp = mkInput(tool, entry, tree, repeat, results, gt, meter, runDir);
            } else if (tool === "C") {
              // bob-security: an intentionally empty diff (degenerate control) reviewed
              // nothing -> SILENT (empty positives), NOT an error. Otherwise adapt the
              // CSVs; a missing finalized run dir throws -> ERROR (caught below).
              const results = meter.empty_diff
                ? []
                : adaptBobSecurity(runDir, { entry, tree, repeat: Number(repeat), source_ref: src });
              inp = mkInput(tool, entry, tree, repeat, results, gt, meter, runDir);
            } else {
              const reg = latestAssessmentRegistry(runDir);
              if (!reg) throw new Error("no vulnerability-registry.json");
              const results = adaptD4rthb0b(readJson(reg), {
                entry, tree, repeat: Number(repeat), source_ref: src,
              });
              inp = mkInput(tool, entry, tree, repeat, results, gt, meter, runDir);
            }
          } catch (e: any) {
            inp = { tool, entry, tree, repeat: Number(repeat), results: [], gt, error: e.message,
              cost_usd: meter.cost_usd, wallclock_s: meter.wallclock_s, stopped_by: meter.stopped_by };
          }
          perTool[tool].push(scoreRun(inp));
        }
      }
    }
  }

  const entryOrder = [...entriesSeen].sort();
  const out: any = { setId: pathBase(setDir), tools: {} };
  for (const tool of ["A", "B", "C"] as Tool[]) {
    if (!perTool[tool].length) continue;
    const sc = aggregate({ tool, entryOrder, isControl, verdicts: perTool[tool] });
    out.tools[tool] = sc;
    const md = renderScorecard(sc, { setId: pathBase(setDir) });
    writeFileSync(join(setDir, `scorecard-${tool}.md`), md);
    console.log(md + "\n");
  }
  writeFileSync(join(setDir, "scorecard.json"), JSON.stringify(out, null, 2));
  console.log(`wrote ${join(setDir, "scorecard.json")} + scorecard-*.md`);
  return out;
}

function mkInput(tool: Tool, entry: string, tree: Tree, repeat: string, results: any[], gt: any, meter: any, runDir: string): ScoreInput {
  // B cost/time fallback: read run-*.json manifest if no meter.json
  let cost = meter.cost_usd, wall = meter.wallclock_s, stopped = meter.stopped_by;
  if (tool === "B" && cost === undefined) {
    const man = dirs(runDir).length ? null : null; // manifests are files, handled below
    const files = readdirSync(runDir).filter((f) => f.startsWith("run-") && f.endsWith(".json"));
    if (files.length) {
      try {
        const m = readJson(join(runDir, files.sort().at(-1)!));
        cost = m?.budget?.usage?.credits;
        wall = m?.duration_ms ? m.duration_ms / 1000 : undefined;
        stopped = m?.stopped_by;
      } catch { /* ignore */ }
    }
  }
  return { tool, entry, tree, repeat: Number(repeat), results, gt, cost_usd: cost, wallclock_s: wall, stopped_by: stopped };
}

function pathBase(p: string): string {
  return p.replace(/\/+$/, "").split("/").pop() || p;
}

// ---- CLI ----
const argv = process.argv.slice(2);
if (argv.length && !argv[0].startsWith("--")) {
  const setDir = argv[0];
  const ci = argv.indexOf("--corpus");
  const corpusDir = ci >= 0 ? argv[ci + 1] : join(HERE, "..", "corpus");
  scoreSet(setDir, corpusDir);
}
