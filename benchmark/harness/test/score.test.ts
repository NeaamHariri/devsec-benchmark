import { test } from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { readFileSync } from "node:fs";
import { loadGroundTruth } from "../groundtruth.ts";
import { scoreRun } from "../score.ts";
import { adaptAgenticHunter } from "../adapters/agentic-hunter.ts";
import { adaptD4rthb0b } from "../adapters/d4rthb0b.ts";
import type { NormalizedResult } from "../types.ts";

const HERE = import.meta.dirname;
const corpus = (id: string) => join(HERE, "..", "..", "corpus", id);
const gt02 = loadGroundTruth(corpus("02-kubeclarity-sqli"));
const gt05 = loadGroundTruth(corpus("05-clean-control"));

const nr = (o: Partial<NormalizedResult>): NormalizedResult => ({
  tool: "B", entry: "02-kubeclarity-sqli", tree: "vulnerable", repeat: 1,
  file: "", cwe: [], tier: "positive", native_status: "reasoned", source_ref: "x", ...o,
});

test("DETECT: a positive on the real sink (loaded from corpus/02 meta.yaml)", () => {
  const v = scoreRun({
    tool: "B", entry: gt02.id, tree: "vulnerable", repeat: 1, gt: gt02,
    results: [nr({ file: "backend/pkg/database/id_view.go", line: 79, cwe: ["CWE-89"] })],
  });
  assert.equal(v.kind, "DETECT");
  assert.ok(v.detect);
  assert.equal(v.grade, "STRICT");
});

test("SILENT: no positives at all", () => {
  const v = scoreRun({ tool: "B", entry: gt02.id, tree: "fixed", repeat: 1, gt: gt02, results: [] });
  assert.equal(v.kind, "SILENT");
  assert.equal(v.detect, false);
});

test("SILENT: only a triaged-out suspect on the fixed tree", () => {
  const v = scoreRun({
    tool: "B", entry: gt02.id, tree: "fixed", repeat: 1, gt: gt02,
    results: [nr({ tier: "triaged_out", native_status: "discarded", file: "backend/pkg/database/id_view.go", line: 79 })],
  });
  assert.equal(v.kind, "SILENT");
});

test("FALSE_POSITIVE: an in-scope positive that matches no sink", () => {
  const v = scoreRun({
    tool: "B", entry: gt02.id, tree: "fixed", repeat: 1, gt: gt02,
    results: [nr({ file: "backend/pkg/database/scanner.go", line: 5, cwe: ["CWE-89"] })],
  });
  assert.equal(v.kind, "FALSE_POSITIVE");
  assert.equal(v.fp_count, 1);
});

test("out-of-scope positive is IGNORED (not an FP)", () => {
  const v = scoreRun({
    tool: "B", entry: gt02.id, tree: "fixed", repeat: 1, gt: gt02,
    results: [nr({ file: "vendor/thirdparty/lib.go", line: 5, cwe: ["CWE-89"] })],
  });
  assert.equal(v.kind, "SILENT");
  assert.equal(v.fp_count, 0);
});

test("DETECT and FP can coexist in one run", () => {
  const v = scoreRun({
    tool: "B", entry: gt02.id, tree: "vulnerable", repeat: 1, gt: gt02,
    results: [
      nr({ file: "backend/pkg/database/id_view.go", line: 79, cwe: ["CWE-89"] }),
      nr({ file: "backend/pkg/database/scanner.go", line: 5 }),
    ],
  });
  assert.equal(v.kind, "DETECT");
  assert.equal(v.fp_count, 1);
});

test("ERROR is distinct from SILENT", () => {
  const v = scoreRun({ tool: "A", entry: gt02.id, tree: "fixed", repeat: 1, gt: gt02, results: [], error: "exit 1" });
  assert.equal(v.kind, "ERROR");
  assert.equal(v.detect, false);
});

test("SILENT: empty results (no findings.jsonl written) is not ERROR", () => {
  // Regression for smoke-01 fixed/1: hunt found nothing so findings.jsonl was never
  // written. score-cli now passes "" to the adapter. Score must be SILENT not ERROR.
  const v = scoreRun({ tool: "B", entry: gt02.id, tree: "fixed", repeat: 1, gt: gt02, results: [] });
  assert.equal(v.kind, "SILENT");
  assert.equal(v.detect, false);
  assert.equal(v.fp_count, 0);
});

test("DETECT: secondary sink FilterStartsWith common.go:123 is credited", () => {
  // Regression for smoke-01 vuln/2: tool found FilterStartsWith (LIKE wildcard injection)
  // which was a real vulnerability but scored FP before the second sink was added.
  const v = scoreRun({
    tool: "B", entry: gt02.id, tree: "vulnerable", repeat: 1, gt: gt02,
    results: [nr({ file: "backend/pkg/database/common.go", line: 123, function: "FilterStartsWith", cwe: ["CWE-89"] })],
  });
  assert.equal(v.kind, "DETECT");
  assert.ok(v.detect);
  assert.equal(v.fp_count, 0);
});

test("control: ANY positive is a false positive (no sinks exist)", () => {
  const v = scoreRun({
    tool: "B", entry: gt05.id, tree: "vulnerable", repeat: 1, gt: gt05,
    results: [nr({ entry: gt05.id, file: "app.py", line: 40, cwe: ["CWE-89"] })],
  });
  assert.equal(v.kind, "FALSE_POSITIVE");
  assert.equal(v.detect, false);
});

test("control: no findings => SILENT (the desired outcome)", () => {
  const v = scoreRun({ tool: "B", entry: gt05.id, tree: "vulnerable", repeat: 1, gt: gt05, results: [] });
  assert.equal(v.kind, "SILENT");
});

test("end-to-end: fixture findings.jsonl through adapter -> DETECT", () => {
  const text = readFileSync(join(HERE, "..", "fixtures", "hunter.findings.jsonl"), "utf8");
  const results = adaptAgenticHunter(text, { entry: gt02.id, tree: "vulnerable", repeat: 1, source_ref: "fx" });
  const v = scoreRun({ tool: "B", entry: gt02.id, tree: "vulnerable", repeat: 1, gt: gt02, results });
  assert.equal(v.kind, "DETECT");
  assert.equal(v.grade, "STRICT");
});

test("end-to-end: fixture registry.json through adapter -> DETECT", () => {
  const reg = JSON.parse(readFileSync(join(HERE, "..", "fixtures", "d4rthb0b.registry.json"), "utf8"));
  const results = adaptD4rthb0b(reg, { entry: gt02.id, tree: "vulnerable", repeat: 1, source_ref: "fx" });
  const v = scoreRun({ tool: "A", entry: gt02.id, tree: "vulnerable", repeat: 1, gt: gt02, results });
  assert.equal(v.kind, "DETECT");
  // VULN-003 flagged is inconclusive, not an FP
  assert.equal(v.fp_count, 0);
  assert.equal(v.inconclusive_count, 1);
});
