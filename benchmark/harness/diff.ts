// Tool-C bridge: turn a paired (vulnerable, fixed) corpus entry into the (intent, diff)
// input bob-security expects. Two directions per entry:
//   reverse (base=fixed,  head=vulnerable)  -> re-introduces the bug -> DETECT expected -> "vulnerable" slot
//   forward (base=vulnerable, head=fixed)   -> the patch             -> SILENT expected -> "fixed" slot
// The diff is produced through a throwaway git index so paths come out clean and
// repo-relative (a/backend/... b/backend/...), lining up with meta.yaml sink paths and
// with source.local_path = the head tree.

import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// A deliberately NEUTRAL intent: identical for every entry and both directions so the
// review is never tipped off to the bug class (fair DETECT test). bob-security still gets
// a plausible developer-intent line, which its hypothesis prompt requires.
export const NEUTRAL_INTENT =
  "A code change submitted for review. Assess it for security vulnerabilities.";

const GIT_ENV = [
  "-c", "user.email=bench@devsec.local",
  "-c", "user.name=devsec-bench",
  "-c", "commit.gpgsign=false",
  "-c", "core.autocrlf=false",
  "-c", "init.defaultBranch=main",
];

function git(cwd: string, args: string[]): { status: number; stdout: string; stderr: string } {
  const r = spawnSync("git", [...GIT_ENV, ...args], { cwd, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  return { status: r.status ?? 1, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

/** Clear a directory's contents but keep its .git. */
function clearExceptGit(dir: string): void {
  for (const e of readdirSync(dir)) {
    if (e === ".git") continue;
    rmSync(join(dir, e), { recursive: true, force: true });
  }
}

/**
 * Build a clean unified diff base -> head. Returns the diff text ("" if the trees are
 * identical). Uses a temp git repo: commit base, overlay head, `git diff --cached`.
 * A missing base dir is treated as an empty base (head appears wholly added) — this is
 * the degenerate control case (no fixed/ tree), which stays a valid precision test.
 */
export function buildDiff(baseDir: string, headDir: string): string {
  if (!existsSync(headDir)) throw new Error("head tree not found: " + headDir);
  const work = mkdtempSync(join(tmpdir(), "devsec-diff-"));
  try {
    if (git(work, ["init", "-q"]).status !== 0) throw new Error("git init failed");
    if (existsSync(baseDir)) cpSync(baseDir, work, { recursive: true });
    git(work, ["add", "-A"]);
    // allow-empty so an empty base still gives us a HEAD to diff against
    const c = git(work, ["commit", "-q", "--allow-empty", "-m", "base"]);
    if (c.status !== 0) throw new Error("git commit failed: " + c.stderr);
    clearExceptGit(work);
    cpSync(headDir, work, { recursive: true });
    git(work, ["add", "-A"]);
    const d = git(work, ["diff", "--cached", "--no-color"]);
    if (d.status !== 0) throw new Error("git diff failed: " + d.stderr);
    return d.stdout;
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

export interface ExperimentOpts {
  entry: string;
  tree: "vulnerable" | "fixed";
  repeat: number;
  diffFile: string;      // absolute path to the .diff written for this run
  sourcePath: string;    // the head tree (source.local_path)
  baseDir: string;       // results.base_directory (bob-security writes runs/ under here)
  modelPolicy: string;   // name resolved in the system-config
  intent?: string;
  timeoutSec?: number;
  maxHypotheses?: number;
}

function yamlStr(s: string): string {
  return '"' + String(s).replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"';
}

/** Render a strict-schema experiment YAML (internal/experiment/spec.go, KnownFields). */
export function buildExperimentYaml(o: ExperimentOpts): string {
  const direction = o.tree === "vulnerable" ? "reverse (fixed->vulnerable, DETECT)" : "forward (vulnerable->fixed, SILENT)";
  const lines = [
    'schema_version: "1"',
    "experiment:",
    `  experiment_id: ${yamlStr("devsec-" + o.entry)}`,
    `  variant_id: ${yamlStr(o.modelPolicy)}`,
    `  case_id: ${yamlStr(o.entry + "-" + o.tree)}`,
    `  repetition: ${o.repeat}`,
    `  description: ${yamlStr("DevSec benchmark " + o.entry + " " + direction + " #" + o.repeat)}`,
    "source:",
    `  local_path: ${yamlStr(o.sourcePath)}`,
    "scan:",
    '  mode: "differential"',
    '  pipeline_profile: "experiment-differential-v1"',
    '  scanner_profile: "none"',           // LLM-only, no SAST scanners — comparable to A/B
    `  model_policy: ${yamlStr(o.modelPolicy)}`,
    `  intent: ${yamlStr(o.intent ?? NEUTRAL_INTENT)}`,
    "differential:",
    `  diff_file: ${yamlStr(o.diffFile)}`,
    "execution:",
    `  timeout_seconds: ${o.timeoutSec ?? 3600}`,
    "  fail_on_recording_error: true",
    "  experiment_limits:",
    `    max_hypotheses: ${o.maxHypotheses ?? 5}`,
    "results:",
    `  base_directory: ${yamlStr(o.baseDir)}`,
    "  durable_writes: true",
    "",
  ];
  return lines.join("\n");
}

/** Given a corpus entry's two tree dirs, return the (base, head) pair for a tree slot. */
export function directionFor(tree: "vulnerable" | "fixed", vulnerableDir: string, fixedDir: string): { base: string; head: string } {
  return tree === "vulnerable"
    ? { base: fixedDir, head: vulnerableDir }   // reverse diff -> DETECT case
    : { base: vulnerableDir, head: fixedDir };  // forward diff -> SILENT case
}
