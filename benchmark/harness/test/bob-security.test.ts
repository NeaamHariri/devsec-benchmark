import { test } from "node:test";
import assert from "node:assert/strict";
import { parseCsv, adaptBobSecurityCsv } from "../adapters/bob-security.ts";
import { matchSink } from "../match.ts";
import { scoreRun } from "../score.ts";
import type { GroundTruth } from "../types.ts";

const ctx = { entry: "03-starlette-path-traversal", tree: "vulnerable" as const, repeat: 1, source_ref: "C/03/vulnerable/1" };

// --- CSV parser ---------------------------------------------------------------

test("parseCsv: headers, quoted fields, embedded commas and escaped quotes", () => {
  const rows = parseCsv(
    'run_id,finding_id,title\n' +
    'r1,f1,"a title, with comma"\n' +
    'r1,f2,"has ""quotes"" inside"\n',
  );
  assert.equal(rows.length, 2);
  assert.equal(rows[0].title, "a title, with comma");
  assert.equal(rows[1].title, 'has "quotes" inside');
  assert.equal(rows[0].finding_id, "f1");
});

test("parseCsv: empty / header-only input yields no rows", () => {
  assert.deepEqual(parseCsv(""), []);
  assert.deepEqual(parseCsv("run_id,finding_id\n"), []);
});

// --- adapter mapping ----------------------------------------------------------

const FINDINGS =
  "run_id,finding_id,hypothesis_id,title,severity,attack_class,confidence,recorded_at\n" +
  'run-x,F1,H1,"Path traversal in lookup_path",ERROR,path-traversal,0.000000,2026-07-28T00:00:00Z\n';
const LOCATIONS =
  "run_id,finding_id,path,start_line,end_line\n" +
  "run-x,F1,starlette/staticfiles.py,172,175\n";

test("C adapter: a confirmed finding becomes one positive at its first location", () => {
  const res = adaptBobSecurityCsv({ findings: FINDINGS, finding_locations: LOCATIONS }, ctx);
  assert.equal(res.length, 1);
  const r = res[0];
  assert.equal(r.tool, "C");
  assert.equal(r.tier, "positive");
  assert.equal(r.native_status, "confirmed");
  assert.equal(r.file, "starlette/staticfiles.py");
  assert.equal(r.line, 172);
  assert.equal(r.function, undefined);          // bob-security carries no function name
  assert.deepEqual(r.cwe, []);                   // attack_class, not CWE
  assert.ok(r.flags?.includes("attack-class:path-traversal"));
});

test("C adapter: no findings.csv rows => zero positives (SILENT)", () => {
  const res = adaptBobSecurityCsv({ findings: "run_id,finding_id,title\n", finding_locations: "" }, ctx);
  assert.equal(res.length, 0);
});

test("C adapter: multiple locations on one finding => one positive + multi-location flag", () => {
  const locs =
    "run_id,finding_id,path,start_line,end_line\n" +
    "run-x,F1,starlette/staticfiles.py,172,175\n" +
    "run-x,F1,starlette/staticfiles.py,201,203\n";
  const res = adaptBobSecurityCsv({ findings: FINDINGS, finding_locations: locs }, ctx);
  assert.equal(res.length, 1, "one finding => one positive, extra locations are evidence, not FPs");
  assert.equal(res[0].line, 172);
  assert.ok(res[0].flags?.includes("multi-location:2"));
});

// --- end-to-end through match + score ----------------------------------------

const GT: GroundTruth = {
  id: "03-starlette-path-traversal",
  is_control: false,
  cwe: ["CWE-22"],
  sinks: [{ file: "starlette/staticfiles.py", function: "lookup_path", line_hint: 172, line_window: 15, cwe_family: ["CWE-22"] }],
  fixed_locus: { file: "starlette/staticfiles.py", function: "lookup_path" },
  in_scope_paths: ["starlette/**"],
  out_of_scope_paths: ["**/*_test.py"],
  known_other_issues: [],
};

test("C end-to-end: confirmed finding on the sink line -> DETECT (LENIENT, no CWE)", () => {
  const results = adaptBobSecurityCsv({ findings: FINDINGS, finding_locations: LOCATIONS }, ctx);
  // LENIENT match on file + line window; STRICT n/a because C emits no CWE
  assert.equal(matchSink(results[0], GT.sinks[0]), "LENIENT");
  const v = scoreRun({ tool: "C", entry: GT.id, tree: "vulnerable", repeat: 1, results, gt: GT });
  assert.equal(v.kind, "DETECT");
  assert.equal(v.grade, "LENIENT");
});

test("C end-to-end: an in-scope confirmed finding off any sink -> FALSE_POSITIVE", () => {
  const findings =
    "run_id,finding_id,hypothesis_id,title,severity,attack_class,confidence,recorded_at\n" +
    "run-x,F9,H9,Bogus,WARNING,xss,0.0,2026-07-28T00:00:00Z\n";
  const locs = "run_id,finding_id,path,start_line,end_line\nrun-x,F9,starlette/routing.py,10,12\n";
  const results = adaptBobSecurityCsv({ findings, finding_locations: locs }, ctx);
  const v = scoreRun({ tool: "C", entry: GT.id, tree: "vulnerable", repeat: 1, results, gt: GT });
  assert.equal(v.kind, "FALSE_POSITIVE");
});
