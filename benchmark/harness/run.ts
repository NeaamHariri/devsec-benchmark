// run.ts — the invocation orchestrator. THIS is the credential-gated, cost-spending
// half of the harness (everything else is pure/deterministic). It executes the run
// matrix, captures each tool's UNTOUCHED output into raw/, writes a meter.json per run,
// then calls the deterministic scorer.
//
//   node run.ts --set results/<id> [--tools A,B] [--entries 02-...,03-...]
//               [--repeats 3] [--cap-usd 25] [--cap-min 60] [--top-k 3]
//               [--seed 12345] [--dry-run]
//
// Env required for a live run:
//   B (agentic-hunter): API_KEY, optionally BOB_BASE_URL / BOB_*_MODEL
//   A (d4rthb0b):       BOBSHELL_API_KEY, and the `bob` CLI on PATH
//   C (bob-security):   the built binary + a system-config with the model policy
//                       (defaults to bob-security/bin + config/local-evaluation.yaml;
//                        override via BOB_SECURITY_BIN / _SYSCONFIG / _POLICY)
//
// A live run SPENDS real Bob credits (A/B; C is free on local Ollama). --dry-run prints
// the plan and exits.

import { mkdirSync, writeFileSync, existsSync, readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { loadGroundTruth } from "./groundtruth.ts";
import { scoreSet } from "./score-cli.ts";
import { buildDiff, buildExperimentYaml, directionFor } from "./diff.ts";
import { readBobSecuritySummary } from "./adapters/bob-security.ts";
import type { Tool, Tree } from "./types.ts";

const HERE = import.meta.dirname;
const REPO = resolve(HERE, "..", ".."); // devsec/
const CORPUS = join(HERE, "..", "corpus");

// Tool C (bob-security) config. Diff-native reviewer, runs on local Ollama by default.
const BOBSEC_BIN = process.env.BOB_SECURITY_BIN ?? join(REPO, "bob-security", "bin", "bob-security");
const BOBSEC_SYSCONFIG = process.env.BOB_SECURITY_SYSCONFIG ?? join(REPO, "bob-security", "config", "local-evaluation.yaml");
const BOBSEC_POLICY = process.env.BOB_SECURITY_POLICY ?? "qwen-foundation-granite";

// The Bob inference endpoint both tools call. Override via BOB_BASE_URL.
const BOB_HOST = (() => {
  try { return new URL(process.env.BOB_BASE_URL ?? "https://api.us-east.bob.ibm.com").host; }
  catch { return "api.us-east.bob.ibm.com"; }
})();

const NET_RETRIES = 2;      // transient DNS/VPN blips get this many extra attempts per run
const NET_BACKOFF_S = 10;   // linear backoff seed: attempt k waits k * this

// full-01 taught us every ERROR was an upstream health-probe failure, never the
// analysis stage: 402 = Bob credits exhausted, ENOTFOUND/getaddrinfo = the IBM
// endpoint was unreachable (VPN/DNS). We classify those two so the matrix can
// retry transient network blips and halt immediately on the systemic ones
// instead of burning the whole set into ERROR.
type FailClass = "ok" | "credits" | "network" | "other";
function classifyText(s: string): FailClass {
  if (/\b402\b|payment[\s-]*required|insufficient[\s_-]*credit|out of credit/i.test(s)) return "credits";
  if (/ENOTFOUND|EAI_AGAIN|ECONNREFUSED|ECONNRESET|ETIMEDOUT|getaddrinfo|maxRetriesExceeded|network error \(request failed/i.test(s)) return "network";
  return "other";
}
function readHealthLog(rawDir: string): string {
  const p = join(rawDir, "logs", "health.log");
  return existsSync(p) ? readFileSync(p, "utf8") : "";
}
function sleepSec(s: number): void { if (s > 0) spawnSync("sleep", [String(s)]); } // blocking sleep for this sync CLI

interface Opts {
  set: string; tools: Tool[]; entries: string[]; repeats: number;
  capUsd: number; capMin: number; topK: number; seed: number; dryRun: boolean;
}

function parseArgs(argv: string[]): Opts {
  const get = (k: string, d?: string) => {
    const i = argv.indexOf("--" + k);
    return i >= 0 ? argv[i + 1] : d;
  };
  const allEntries = existsSync(CORPUS)
    ? readdirSync(CORPUS).filter((d: string) => existsSync(join(CORPUS, d, "meta.yaml"))).sort()
    : [];
  return {
    set: get("set", "results/run-" + nowStamp())!,
    tools: (get("tools", "A,B")!.split(",") as Tool[]),
    entries: get("entries")?.split(",") ?? allEntries,
    repeats: Number(get("repeats", "3")),
    capUsd: Number(get("cap-usd", "25")),
    capMin: Number(get("cap-min", "60")),
    topK: Number(get("top-k", "3")),
    seed: Number(get("seed", "1")),
    dryRun: argv.includes("--dry-run"),
  };
}

function nowStamp(): string {
  // avoids Date in a way that's fine for a live CLI (not a resumable workflow)
  return new Date().toISOString().replace(/[:.]/g, "-");
}

// deterministic shuffle (mulberry32) so run order is reproducible from --seed
function shuffle<T>(xs: T[], seed: number): T[] {
  let a = seed >>> 0;
  const rnd = () => {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const out = xs.slice();
  for (let i = out.length - 1; i > 0; i--) {
    const j = Math.floor(rnd() * (i + 1));
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out;
}

interface Job { tool: Tool; entry: string; tree: Tree; repeat: number; }

function buildMatrix(o: Opts): Job[] {
  const jobs: Job[] = [];
  for (const entry of o.entries) {
    const gt = loadGroundTruth(join(CORPUS, entry));
    const trees: Tree[] = gt.is_control ? ["vulnerable"] : ["vulnerable", "fixed"];
    for (const tool of o.tools)
      for (const tree of trees)
        for (let r = 1; r <= o.repeats; r++) jobs.push({ tool, entry, tree, repeat: r });
  }
  return shuffle(jobs, o.seed);
}

function targetDir(entry: string, tree: Tree): string {
  return join(CORPUS, entry, tree);
}

function runJob(o: Opts, j: Job): FailClass {
  const rawDir = join(o.set, "raw", j.tool, j.entry, j.tree, String(j.repeat));
  mkdirSync(rawDir, { recursive: true });
  const target = targetDir(j.entry, j.tree);
  const t0 = Date.now();
  let error: string | undefined;
  let stopped_by: string | undefined;
  let failClass: FailClass = "ok";
  let emptyDiff = false;

  if (j.tool === "B") {
    // agentic-hunter: read-only, native artifacts + manifest land directly in rawDir.
    // A network failure dies at the pre-work health probe (no findings written), so
    // retrying into the same rawDir is safe — nothing to merge. Retry transient
    // DNS/VPN blips; surface credits/other immediately.
    for (let attempt = 0; ; attempt++) {
      const res = spawnSync(
        "npm",
        ["--prefix", join(REPO, "agentic-hunter"), "start", "--", target,
          "--artifacts", resolve(rawDir), "--max-cost-usd", String(o.capUsd),
          "--max-wallclock-min", String(o.capMin), "--top-k", String(o.topK)],
        { encoding: "utf8", env: process.env, timeout: (o.capMin + 5) * 60_000 },
      );
      if (res.status === 0) { error = undefined; failClass = "ok"; break; }
      error = `agentic-hunter exit ${res.status}${res.error ? ": " + res.error.message : ""}`;
      failClass = classifyText((res.stdout ?? "") + (res.stderr ?? "") + readHealthLog(rawDir));
      if (failClass === "network" && attempt < NET_RETRIES) {
        const wait = (attempt + 1) * NET_BACKOFF_S;
        console.error(`  ↳ network failure (${BOB_HOST} unreachable); retry ${attempt + 1}/${NET_RETRIES} in ${wait}s`);
        sleepSec(wait);
        continue;
      }
      break;
    }
    // cost/time are read from the run-*.json manifest by the scorer; still record wall here
  } else if (j.tool === "C") {
    // bob-security: diff-native. Build this direction's diff (reverse for the vulnerable
    // slot = DETECT, forward for the fixed slot = SILENT), write an experiment YAML,
    // invoke, then classify via exit code + summary.valid_for_comparison.
    const { base, head } = directionFor(j.tree, targetDir(j.entry, "vulnerable"), targetDir(j.entry, "fixed"));
    const outBase = resolve(rawDir, "out");
    mkdirSync(outBase, { recursive: true });
    try {
      const diff = buildDiff(base, head);
      writeFileSync(resolve(rawDir, "change.diff"), diff);
      if (!diff.trim()) {
        emptyDiff = true;   // identical trees (degenerate control) -> nothing to review -> SILENT
      } else {
        const yamlFile = resolve(rawDir, "experiment.yaml");
        writeFileSync(yamlFile, buildExperimentYaml({
          entry: j.entry, tree: j.tree, repeat: j.repeat, diffFile: resolve(rawDir, "change.diff"),
          sourcePath: head, baseDir: outBase, modelPolicy: BOBSEC_POLICY,
          timeoutSec: o.capMin * 60, maxHypotheses: o.topK,
        }));
        const res = spawnSync(BOBSEC_BIN,
          ["experiment", "--system-config", BOBSEC_SYSCONFIG, "--experiment", yamlFile, "--clear-stale-lock"],
          { encoding: "utf8", env: process.env, timeout: (o.capMin + 5) * 60_000 });
        const summary = readBobSecuritySummary(outBase);
        if (res.status === 124) { error = "timeout"; stopped_by = "budget-wallclock"; failClass = "other"; }
        else if (res.status !== 0) { error = `bob-security exit ${res.status}${res.error ? ": " + res.error.message : ""}`; failClass = classifyText((res.stdout ?? "") + (res.stderr ?? "")); }
        else if (!summary) { error = "bob-security produced no finalized run dir"; failClass = "other"; }
        else if (String(summary.valid_for_comparison).toLowerCase() === "false") { error = `bob-security invalid_for_comparison: ${summary.invalid_reasons || "?"}`; failClass = "other"; }
      }
    } catch (e: any) {
      error = "bob-security setup failed: " + e.message; failClass = "other";
    }
  } else {
    // d4rthb0b: run recon -> scan -> investigate headless, capture the assessment tree
    const before = readBobCredits();
    const script = [
      `set -e`,
      `cd ${JSON.stringify(target)}`,
      `export ASSESSMENTS_DIR=${JSON.stringify(resolve(rawDir, "assessments"))}`,
      `bob --auth-method api-key --yolo -p "/d4rthb0b-01-recon new ." | tee ${JSON.stringify(join(rawDir, "recon.txt"))}`,
      `bob --auth-method api-key --yolo -p "/d4rthb0b-02-scan all" | tee ${JSON.stringify(join(rawDir, "scan.txt"))}`,
      `bob --auth-method api-key --yolo -p "/d4rthb0b-03-investigate latest" | tee ${JSON.stringify(join(rawDir, "investigate.txt"))}`,
    ].join("\n");
    const res = spawnSync("bash", ["-lc", `timeout ${o.capMin}m bash -c ${JSON.stringify(script)}`],
      { encoding: "utf8", env: process.env });
    if (res.status === 124) { error = "timeout"; stopped_by = "budget-wallclock"; failClass = "other"; }
    else if (res.status !== 0) {
      error = `d4rthb0b exit ${res.status}`;
      failClass = classifyText((res.stdout ?? "") + (res.stderr ?? ""));
    }
    const after = readBobCredits();
    if (before != null && after != null) writeCost(rawDir, before - after);
  }

  const meter = {
    wallclock_s: (Date.now() - t0) / 1000,
    stopped_by,
    error,
    ...(emptyDiff ? { empty_diff: true } : {}),
    ...(failClass !== "ok" ? { failure_class: failClass } : {}),
    // cost_usd is written by writeCost (A) or read from run-*.json by the scorer (B)
    ...(existsSync(join(rawDir, "_cost.json")) ? JSON.parse(readFileSync(join(rawDir, "_cost.json"), "utf8")) : {}),
  };
  writeFileSync(join(rawDir, "meter.json"), JSON.stringify(meter, null, 2));
  return failClass;
}

// Preflight: prove the wiring works BEFORE the matrix so a dead endpoint or an empty
// credit balance can't burn a whole set into ERROR (the full-01 failure mode).
// Tool B ships a standalone connectivity probe (`--health-check`, one trivial call):
// exit 0 + a `credits=<n>` line on success; a 402/ENOTFOUND on failure.
function preflightB(): { ok: boolean; cls: FailClass; detail: string; credits: number | null } {
  const res = spawnSync("npm", ["--prefix", join(REPO, "agentic-hunter"), "run", "health"],
    { encoding: "utf8", env: process.env, timeout: 90_000 });
  const out = (res.stdout ?? "") + (res.stderr ?? "");
  const m = out.match(/credits=([0-9.]+)/);
  const credits = m ? Number(m[1]) : null;
  if (res.status === 0) return { ok: true, cls: "ok", detail: `credits=${credits ?? "?"}`, credits };
  return { ok: false, cls: classifyText(out), detail: out.trim().split("\n").slice(-2).join(" | ").slice(0, 400), credits };
}

// Tool A has no health flag wired yet — do the cheapest possible gate: confirm the
// Bob endpoint even resolves (catches the ENOTFOUND/VPN class before spending).
function dnsPreflight(host: string): boolean {
  const res = spawnSync("node", ["-e",
    `require("dns").promises.lookup(${JSON.stringify(host)}).then(()=>process.exit(0),()=>process.exit(1))`],
    { encoding: "utf8", timeout: 15_000 });
  return res.status === 0;
}

// Wire these to your Bob billing endpoint. Returns credits (USD) or null if unavailable.
function readBobCredits(): number | null {
  return null; // TODO: call the Bob balance endpoint; A has no native meter (BENCHMARK.md §4.3)
}
function writeCost(rawDir: string, cost_usd: number): void {
  writeFileSync(join(rawDir, "_cost.json"), JSON.stringify({ cost_usd }));
}

function main() {
  const o = parseArgs(process.argv.slice(2));
  const jobs = buildMatrix(o);
  console.log(`Matrix: ${jobs.length} runs  (tools=${o.tools.join(",")} entries=${o.entries.length} repeats=${o.repeats})`);
  console.log(`Caps: $${o.capUsd} / ${o.capMin}min / top-k ${o.topK}  ·  seed ${o.seed}  ·  set ${o.set}`);
  if (o.dryRun) {
    for (const j of jobs) console.log(`  ${j.tool}  ${j.entry}  ${j.tree}  #${j.repeat}`);
    console.log("\n--dry-run: no tools invoked, no credits spent.");
    return;
  }
  // live-run guards
  if (o.tools.includes("B") && !process.env.API_KEY) throw new Error("Tool B needs API_KEY in env");
  if (o.tools.includes("A") && !process.env.BOBSHELL_API_KEY) throw new Error("Tool A needs BOBSHELL_API_KEY in env");
  if (o.tools.includes("C")) {
    if (!existsSync(BOBSEC_BIN)) throw new Error(`Tool C needs the bob-security binary at ${BOBSEC_BIN} (build it, or set BOB_SECURITY_BIN)`);
    if (!existsSync(BOBSEC_SYSCONFIG)) throw new Error(`Tool C needs a system-config at ${BOBSEC_SYSCONFIG} (set BOB_SECURITY_SYSCONFIG); model policy = ${BOBSEC_POLICY}`);
    console.log(`Tool C: ${BOBSEC_BIN}  ·  policy ${BOBSEC_POLICY}  ·  sys-config ${BOBSEC_SYSCONFIG}`);
  }

  // Preflight gate — one probe before spending, so a dead endpoint or empty balance
  // aborts here instead of erroring every run (full-01 wasted 21/27 runs this way).
  if (o.tools.includes("B")) {
    const pf = preflightB();
    if (!pf.ok) throw new Error(
      `Preflight FAILED [${pf.cls}] — Tool B health check could not reach ${BOB_HOST}.\n  ${pf.detail}\n` +
      (pf.cls === "credits" ? "  → Top up Bob credits, then re-run." :
       pf.cls === "network" ? "  → Endpoint unreachable — bring up VPN/network to the Bob API, then re-run." :
       "  → Resolve the above before launching; no budget was spent."));
    console.log(`Preflight OK — Tool B health: ${pf.detail}`);
    if (pf.credits === 0) console.warn("  ⚠ health reports 0 credits — verify the balance before a full matrix (see agentic-hunter loop.ts readCredits).");
  }
  if (o.tools.includes("A") && !dnsPreflight(BOB_HOST))
    throw new Error(`Preflight FAILED [network] — cannot resolve ${BOB_HOST} for Tool A.\n  → Bring up VPN/network to the Bob API, then re-run. No budget spent.`);

  mkdirSync(o.set, { recursive: true });
  writeFileSync(join(o.set, "env.json"), JSON.stringify({
    caps: { capUsd: o.capUsd, capMin: o.capMin, topK: o.topK }, seed: o.seed,
    tools: o.tools, entries: o.entries, repeats: o.repeats, started_at: nowStamp(),
    node: process.version,
  }, null, 2));
  let i = 0;
  let halted: FailClass | null = null;
  for (const j of jobs) {
    i++;
    console.log(`[${i}/${jobs.length}] ${j.tool} ${j.entry} ${j.tree} #${j.repeat}`);
    const cls = runJob(o, j);
    // Systemic failure mid-matrix: continuing only burns the rest into ERROR. A
    // per-entry crash ("other") is legitimately recorded and does NOT halt.
    if (cls === "credits" || cls === "network") { halted = cls; break; }
  }
  if (halted) {
    console.error(
      `\nHALTED after ${i}/${jobs.length} runs — ${halted === "credits"
        ? `Bob returned 402 (credits exhausted). Top up and re-run the remaining matrix.`
        : `Bob endpoint ${BOB_HOST} unreachable after ${NET_RETRIES} retries. Restore connectivity and re-run.`}\n` +
      `Frozen raw/ is intact; scoring the completed runs only.`);
  }
  console.log("\nScoring…");
  scoreSet(o.set, CORPUS);
}

main();
