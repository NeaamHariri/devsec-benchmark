import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { adaptAgenticHunter, currentSet, parseFindingsJsonl } from "../adapters/agentic-hunter.ts";
import { adaptD4rthb0b } from "../adapters/d4rthb0b.ts";

const ctx = { entry: "02-kubeclarity-sqli", tree: "vulnerable" as const, repeat: 1, source_ref: "fixtures" };
const HERE = import.meta.dirname;

test("B adapter: supersedes chain resolves to the current set", () => {
  const text = readFileSync(join(HERE, "..", "fixtures", "hunter.findings.jsonl"), "utf8");
  const cur = currentSet(parseFindingsJsonl(text));
  // s1 and s2 are superseded; current set is r1 (reasoned) and d2 (discarded)
  assert.deepEqual(cur.map((f) => f.id).sort(), ["d2", "r1"]);
});

test("B adapter: reasoned->positive, discarded->triaged_out, open suspect->inconclusive", () => {
  const text = readFileSync(join(HERE, "..", "fixtures", "hunter.findings.jsonl"), "utf8");
  const res = adaptAgenticHunter(text, ctx);
  const r1 = res.find((r) => r.native_status === "reasoned")!;
  assert.equal(r1.tier, "positive");
  assert.equal(r1.file, "backend/pkg/database/id_view.go");
  assert.equal(r1.line, 79);
  assert.deepEqual(r1.cwe, ["CWE-89"]);
  assert.equal(res.find((r) => r.native_status === "discarded")!.tier, "triaged_out");
  // no open suspect survives (both superseded) — only 2 records
  assert.equal(res.length, 2);
});

test("B adapter: a lone open suspect normalizes to inconclusive (not positive)", () => {
  const text = `{"id":"s9","tier":"suspect","locations":[{"file":"a.go","line":1}]}`;
  const res = adaptAgenticHunter(text, ctx);
  assert.equal(res.length, 1);
  assert.equal(res[0].tier, "inconclusive");
  assert.equal(res[0].native_status, "open-suspect");
});

test("A adapter: confirmed-or-better->positive, false_positive->triaged_out, flagged->inconclusive", () => {
  const reg = JSON.parse(readFileSync(join(HERE, "..", "fixtures", "d4rthb0b.registry.json"), "utf8"));
  const res = adaptD4rthb0b(reg, ctx);
  assert.equal(res.length, 3);
  const v1 = res.find((r) => r.native_status === "exploitable")!;
  assert.equal(v1.tier, "positive");
  assert.equal(v1.file, "backend/pkg/database/id_view.go");
  assert.equal(v1.line, 79);
  assert.equal(res.find((r) => r.native_status === "false_positive")!.tier, "triaged_out");
  assert.equal(res.find((r) => r.native_status === "flagged")!.tier, "inconclusive");
});

test("A adapter: unknown status is inconclusive + flagged, never a silent positive", () => {
  const reg = { vulnerabilities: [{ id: "V", status: "banana", location: { file: "a.go", line: 1 } }] };
  const res = adaptD4rthb0b(reg as any, ctx);
  assert.equal(res[0].tier, "inconclusive");
  assert.ok(res[0].flags?.includes("unknown-status-banana"));
});
