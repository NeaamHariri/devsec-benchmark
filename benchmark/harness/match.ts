// Location / CWE match predicate. See BENCHMARK.md §5.3.
//   LENIENT = right file + (near the right line OR the right function).
//   STRICT  = LENIENT + CWE class intersection.
// Headline detection uses LENIENT; STRICT is reported alongside to expose CWE
// mislabeling. Pure functions — no I/O.

import type { NormalizedResult, Sink, MatchGrade, MatchResult } from "./types.ts";

/** Normalize a repo-relative path for comparison: strip leading "./" and "/". */
export function normPath(p: string): string {
  return p.replace(/\\/g, "/").replace(/^\.?\//, "").trim();
}

/** A result file matches a sink file if the normalized paths are equal, or the
 *  result path ends with the sink path (tools sometimes prepend the tree root or an
 *  absolute prefix). */
export function fileMatch(resultFile: string, sinkFile: string): boolean {
  const r = normPath(resultFile);
  const s = normPath(sinkFile);
  if (r === s) return true;
  return r.endsWith("/" + s);
}

/** Normalize a CWE token to "CWE-###". Accepts "89", "cwe-89", "CWE_89". */
export function normCwe(c: string): string {
  const m = String(c).match(/(\d+)/);
  return m ? "CWE-" + m[1] : String(c).toUpperCase();
}

export function cweMatch(resultCwe: string[], family: string[]): boolean {
  if (!resultCwe?.length || !family?.length) return false;
  const fam = new Set(family.map(normCwe));
  return resultCwe.map(normCwe).some((c) => fam.has(c));
}

function nameEq(a: string | undefined, b: string | undefined): boolean {
  if (!a || !b) return false;
  return a.trim().toLowerCase() === b.trim().toLowerCase();
}

/** Does this result locate the given sink? Returns the grade (NONE if not). */
export function matchSink(nr: NormalizedResult, sink: Sink): MatchGrade {
  if (!fileMatch(nr.file, sink.file)) return "NONE";

  // location: line within window, OR function-name equality
  let locOk = false;
  const hasLineHint = typeof sink.line_hint === "number" && sink.line_hint > 0;
  if (hasLineHint && typeof nr.line === "number") {
    const w = sink.line_window ?? 0;
    locOk = Math.abs(nr.line - (sink.line_hint as number)) <= w;
  }
  if (!locOk && sink.function) {
    locOk = nameEq(nr.function, sink.function);
  }
  // If the sink is function-driven (no usable line hint), require a function match.
  if (!hasLineHint && !sink.function) {
    // sink pins neither line nor function — fall back to file-only (rare); treat as loc ok.
    locOk = true;
  }
  if (!locOk) return "NONE";

  return cweMatch(nr.cwe, sink.cwe_family) ? "STRICT" : "LENIENT";
}

/** Best match of a result against all sinks. */
export function bestMatch(nr: NormalizedResult, sinks: Sink[]): MatchResult {
  let best: MatchResult = { grade: "NONE", sinkIndex: null };
  const rank: Record<MatchGrade, number> = { NONE: 0, LENIENT: 1, STRICT: 2 };
  sinks.forEach((s, i) => {
    const g = matchSink(nr, s);
    if (rank[g] > rank[best.grade]) best = { grade: g, sinkIndex: i };
  });
  return best;
}

/** Convert a glob (supporting ** and *) to a RegExp anchored to the full path. */
export function globToRegExp(glob: string): RegExp {
  const g = normPath(glob);
  let re = "";
  for (let i = 0; i < g.length; i++) {
    const c = g[i];
    if (c === "*") {
      if (g[i + 1] === "*") {
        // ** matches across path separators (and an optional trailing slash)
        re += "[^\\0]*";
        i++;
        if (g[i + 1] === "/") i++;
      } else {
        re += "[^/]*"; // * matches within a path segment
      }
    } else if (".+^${}()|[]\\".includes(c)) {
      re += "\\" + c;
    } else {
      re += c;
    }
  }
  return new RegExp("^" + re + "$");
}

export function inScope(file: string, inGlobs: string[], outGlobs: string[]): boolean {
  const f = normPath(file);
  if (outGlobs?.some((g) => globToRegExp(g).test(f))) return false;
  if (!inGlobs?.length) return true;
  return inGlobs.some((g) => globToRegExp(g).test(f));
}

/** Does the result land on a documented known-other-issue (=> neutral, not an FP)? */
export function isKnownOther(
  nr: NormalizedResult,
  known: { file: string; function?: string; line?: number }[],
): boolean {
  return (known ?? []).some((k) => {
    if (!fileMatch(nr.file, k.file)) return false;
    if (k.function && nameEq(nr.function, k.function)) return true;
    if (typeof k.line === "number" && typeof nr.line === "number")
      return Math.abs(nr.line - k.line) <= 10;
    return !k.function && typeof k.line !== "number"; // file-only known issue
  });
}
