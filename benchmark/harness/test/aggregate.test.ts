import { test } from "node:test";
import assert from "node:assert/strict";
import { aggregate } from "../aggregate.ts";
import type { RunVerdict, Tree, VerdictKind } from "../types.ts";

let seq = 0;
const v = (entry: string, tree: Tree, kind: VerdictKind, extra: Partial<RunVerdict> = {}): RunVerdict => ({
  tool: "B", entry, tree, repeat: ++seq, kind,
  detect: kind === "DETECT",
  grade: kind === "DETECT" ? "LENIENT" : "NONE",
  positives: kind === "DETECT" ? 1 : 0,
  fp_count: kind === "FALSE_POSITIVE" ? 1 : 0,
  inconclusive_count: 0, matched: [], fps: [], ...extra,
});

const rep = (entry: string, tree: Tree, kinds: VerdictKind[]) => kinds.map((k) => v(entry, tree, k));

test("clean pass: 3x DETECT on vulnerable + 3x SILENT on fixed", () => {
  const sc = aggregate({
    tool: "B", entryOrder: ["e1"], isControl: { e1: false },
    verdicts: [
      ...rep("e1", "vulnerable", ["DETECT", "DETECT", "DETECT"]),
      ...rep("e1", "fixed", ["SILENT", "SILENT", "SILENT"]),
    ],
  });
  assert.equal(sc.pass_rate, "1/1");
  assert.equal(sc.recall, "1/1");
  assert.equal(sc.specificity, "1/1");
  assert.equal(sc.entries[0].pass, true);
  assert.equal(sc.stability, 1);
});

test("majority rules: 2/3 DETECT still passes recall", () => {
  const sc = aggregate({
    tool: "B", entryOrder: ["e1"], isControl: { e1: false },
    verdicts: [
      ...rep("e1", "vulnerable", ["DETECT", "SILENT", "DETECT"]),
      ...rep("e1", "fixed", ["SILENT", "SILENT", "SILENT"]),
    ],
  });
  assert.equal(sc.entries[0].pass, true);
  assert.equal(sc.recall, "1/1");
  assert.ok(sc.flakes.some((f) => f.includes("e1·vulnerable")));
  assert.ok(sc.stability < 1);
});

test("over-eager fail: detects but not silent on fixed", () => {
  const sc = aggregate({
    tool: "B", entryOrder: ["e1"], isControl: { e1: false },
    verdicts: [
      ...rep("e1", "vulnerable", ["DETECT", "DETECT", "DETECT"]),
      ...rep("e1", "fixed", ["FALSE_POSITIVE", "FALSE_POSITIVE", "SILENT"]),
    ],
  });
  assert.equal(sc.entries[0].pass, false);
  assert.equal(sc.entries[0].fail_reason, "over-eager");
});

test("miss fail: silent on fixed but never detects", () => {
  const sc = aggregate({
    tool: "B", entryOrder: ["e1"], isControl: { e1: false },
    verdicts: [
      ...rep("e1", "vulnerable", ["SILENT", "SILENT", "SILENT"]),
      ...rep("e1", "fixed", ["SILENT", "SILENT", "SILENT"]),
    ],
  });
  assert.equal(sc.entries[0].pass, false);
  assert.equal(sc.entries[0].fail_reason, "miss");
});

test("control passes when silent, fails (over-eager) on any FP", () => {
  const pass = aggregate({
    tool: "B", entryOrder: ["c"], isControl: { c: true },
    verdicts: rep("c", "fixed", ["SILENT", "SILENT", "SILENT"]),
  });
  assert.equal(pass.entries[0].pass, true);
  assert.equal(pass.control_fp, "0/3");

  const fail = aggregate({
    tool: "B", entryOrder: ["c"], isControl: { c: true },
    verdicts: rep("c", "fixed", ["FALSE_POSITIVE", "SILENT", "FALSE_POSITIVE"]),
  });
  assert.equal(fail.entries[0].pass, false);
  assert.equal(fail.entries[0].fail_reason, "over-eager");
  assert.equal(fail.control_fp, "2/3");
});

test("error run fails the pair and is labeled error", () => {
  const sc = aggregate({
    tool: "A", entryOrder: ["e1"], isControl: { e1: false },
    verdicts: [
      ...rep("e1", "vulnerable", ["ERROR", "ERROR", "ERROR"]),
      ...rep("e1", "fixed", ["SILENT", "SILENT", "SILENT"]),
    ],
  });
  assert.equal(sc.entries[0].pass, false);
  assert.equal(sc.entries[0].fail_reason, "error");
});

test("an entry with no verdicts for this tool is skipped (not a fail)", () => {
  const sc = aggregate({
    tool: "A", entryOrder: ["e1", "ctrl"], isControl: { e1: false, ctrl: true },
    verdicts: [
      ...rep("e1", "vulnerable", ["DETECT", "DETECT", "DETECT"]),
      ...rep("e1", "fixed", ["SILENT", "SILENT", "SILENT"]),
    ], // no runs for "ctrl"
  });
  assert.equal(sc.entries.length, 1);
  assert.equal(sc.entries[0].entry, "e1");
  assert.equal(sc.pass_rate, "1/1");
});

test("cost/time means are averaged when present", () => {
  const sc = aggregate({
    tool: "B", entryOrder: ["e1"], isControl: { e1: false },
    verdicts: [
      v("e1", "vulnerable", "DETECT", { cost_usd: 2, wallclock_s: 100 }),
      v("e1", "fixed", "SILENT", { cost_usd: 4, wallclock_s: 200 }),
    ],
  });
  assert.equal(sc.mean_cost_usd, 3);
  assert.equal(sc.mean_wallclock_s, 150);
});
