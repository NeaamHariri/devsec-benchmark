// Adapter C — bob-security CSV output -> NormalizedResult[].
// See the Tool-C integration design (knowledge/journal.md, 2026-07-28). bob-security is
// DIFF-NATIVE: it reviews a (intent, unified-diff) pair, not a tree. The benchmark
// bridges it onto the paired corpus by feeding it two diffs per entry:
//   reverse diff (fixed -> vulnerable)  == the "vulnerable" tree slot  (DETECT expected)
//   forward diff (vulnerable -> fixed)  == the "fixed" tree slot       (SILENT expected)
// so match/score/aggregate reuse the exact A/B contract with zero changes.
//
// Output layout (written by run.ts, then frozen in raw/):
//   raw/C/<entry>/<tree>/<repeat>/out/runs/run-<uuid>/{summary,findings,finding_locations}.csv
// A confirmed finding == a "positive". A completed run with zero confirmed findings ==
// SILENT (empty positives). Hard failures (exit!=0, missing/.failed/.inprogress run dir,
// or summary.valid_for_comparison=false) are turned into ERROR by run.ts (meter.error);
// this adapter only maps a well-formed, completed run.

import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { NormalizedResult, Tool, Tree } from "../types.ts";
import type { AdapterCtx } from "./agentic-hunter.ts";

/** Minimal RFC4180 CSV parser: quoted fields, "" escapes, CRLF. Returns row objects
 *  keyed by the header row. bob-security quotes/sanitises cells (results/csv). */
export function parseCsv(text: string): Record<string, string>[] {
  const rows: string[][] = [];
  let field = "";
  let row: string[] = [];
  let inQuotes = false;
  const s = text.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (inQuotes) {
      if (c === '"') {
        if (s[i + 1] === '"') { field += '"'; i++; }
        else inQuotes = false;
      } else field += c;
    } else if (c === '"') {
      inQuotes = true;
    } else if (c === ",") {
      row.push(field); field = "";
    } else if (c === "\n") {
      row.push(field); field = "";
      if (row.length > 1 || row[0] !== "") rows.push(row);
      row = [];
    } else field += c;
  }
  if (field.length || row.length) { row.push(field); if (row.length > 1 || row[0] !== "") rows.push(row); }
  if (!rows.length) return [];
  const header = rows[0];
  return rows.slice(1).map((r) => {
    const o: Record<string, string> = {};
    header.forEach((h, i) => { o[h] = r[i] ?? ""; });
    return o;
  });
}

export interface BobSecCsvs {
  findings: string;            // findings.csv
  finding_locations: string;   // finding_locations.csv
  summary?: string;            // summary.csv (optional, informational)
}

/** Pure mapping: three CSV payloads -> normalized positives. One NormalizedResult per
 *  CONFIRMED finding, anchored at its first location (mirrors A/B's loc[0] convention —
 *  a finding's other locations are supporting evidence of the SAME vuln, so emitting
 *  them as separate positives would wrongly manufacture false positives). */
export function adaptBobSecurityCsv(csvs: BobSecCsvs, ctx: AdapterCtx): NormalizedResult[] {
  const findings = parseCsv(csvs.findings ?? "");
  const locations = parseCsv(csvs.finding_locations ?? "");

  const locByFinding = new Map<string, Record<string, string>[]>();
  for (const l of locations) {
    const id = l.finding_id ?? "";
    if (!locByFinding.has(id)) locByFinding.set(id, []);
    locByFinding.get(id)!.push(l);
  }

  const out: NormalizedResult[] = [];
  for (const f of findings) {
    const id = f.finding_id ?? "";
    const locs = locByFinding.get(id) ?? [];
    const first = locs[0];
    const flags: string[] = [];
    if (f.attack_class) flags.push("attack-class:" + f.attack_class);
    if (locs.length > 1) flags.push("multi-location:" + locs.length);
    if (!first) flags.push("finding-without-location");

    const line = first ? Number(first.start_line) : undefined;
    out.push({
      tool: "C" as Tool,
      entry: ctx.entry,
      tree: ctx.tree,
      repeat: ctx.repeat,
      file: first?.path ?? "",
      function: undefined,                     // bob-security locations carry no function name
      line: Number.isFinite(line) ? line : undefined,
      cwe: [],                                  // bob-security emits attack_class, not CWE -> STRICT n/a, LENIENT drives detection
      tier: "positive",                         // only CONFIRMED findings reach findings.csv
      native_status: "confirmed",
      rationale: f.title || undefined,
      exploit_path: undefined,
      source_ref: ctx.source_ref,
      flags: flags.length ? flags : undefined,
    });
  }
  return out;
}

/** Locate the finalized bob-security run dir under an output base, skipping the
 *  transient `.inprogress` / `.failed` variants. Returns null if none is finalized
 *  (which run.ts treats as a hard ERROR, since a clean run always finalizes). */
export function findBobSecurityRunDir(outBase: string): string | null {
  const runsDir = join(outBase, "runs");
  if (!existsSync(runsDir)) return null;
  const finalized = readdirSync(runsDir)
    .filter((d) => d.startsWith("run-") && !d.endsWith(".inprogress") && !d.endsWith(".failed"))
    .sort();
  if (!finalized.length) return null;
  return join(runsDir, finalized[finalized.length - 1]);
}

/** FS wrapper used by the scorer: find the run dir under <runDir>/out and adapt its CSVs.
 *  Throws if no finalized run dir exists (=> ERROR via score-cli's catch). */
export function adaptBobSecurity(runDir: string, ctx: AdapterCtx): NormalizedResult[] {
  const runOut = findBobSecurityRunDir(join(runDir, "out"));
  if (!runOut) throw new Error("no finalized bob-security run dir");
  const read = (name: string) => {
    const p = join(runOut, name);
    return existsSync(p) ? readFileSync(p, "utf8") : "";
  };
  return adaptBobSecurityCsv(
    { findings: read("findings.csv"), finding_locations: read("finding_locations.csv"), summary: read("summary.csv") },
    ctx,
  );
}

/** Read summary.csv's single row for run-validity classification (used by run.ts). */
export function readBobSecuritySummary(outBase: string): Record<string, string> | null {
  const runOut = findBobSecurityRunDir(outBase);
  if (!runOut) return null;
  const p = join(runOut, "summary.csv");
  if (!existsSync(p)) return null;
  return parseCsv(readFileSync(p, "utf8"))[0] ?? null;
}
