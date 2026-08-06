import { test } from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { buildDiff, buildExperimentYaml, directionFor, NEUTRAL_INTENT } from "../diff.ts";

const FIX = join(import.meta.dirname, "fixtures", "diff");
const VULN = join(FIX, "vulnerable");
const FIXED = join(FIX, "fixed");

test("directionFor: vulnerable slot = reverse (fixed->vulnerable), fixed slot = forward", () => {
  assert.deepEqual(directionFor("vulnerable", VULN, FIXED), { base: FIXED, head: VULN });
  assert.deepEqual(directionFor("fixed", VULN, FIXED), { base: VULN, head: FIXED });
});

test("buildDiff: reverse (fixed->vulnerable) re-introduces the vulnerable line", () => {
  const { base, head } = directionFor("vulnerable", VULN, FIXED);
  const d = buildDiff(base, head);
  assert.match(d, /app\.py/);
  assert.match(d, /^\+.*os\.path\.join\(root, path\)/m);   // vulnerable line added
  assert.match(d, /^-.*commonpath/m);                       // fix line removed
});

test("buildDiff: forward (vulnerable->fixed) is the patch (adds the fix)", () => {
  const { base, head } = directionFor("fixed", VULN, FIXED);
  const d = buildDiff(base, head);
  assert.match(d, /^\+.*commonpath/m);                      // fix line added
  assert.match(d, /^-.*os\.path\.join\(root, path\)/m);     // vulnerable line removed
});

test("buildDiff: identical trees produce an empty diff", () => {
  assert.equal(buildDiff(FIXED, FIXED).trim(), "");
});

test("buildDiff: clean repo-relative paths (no temp-dir or tree-name prefix)", () => {
  const d = buildDiff(FIXED, VULN);
  assert.match(d, /^\+\+\+ b\/app\.py$/m);   // b/app.py, not b/vulnerable/app.py or an abs path
  assert.doesNotMatch(d, /vulnerable\/app\.py|fixed\/app\.py|\/tmp|\/var\/folders/);
});

test("buildExperimentYaml: strict-schema fields, neutral intent, differential mode", () => {
  const y = buildExperimentYaml({
    entry: "03-starlette-path-traversal", tree: "vulnerable", repeat: 2,
    diffFile: "/abs/change.diff", sourcePath: "/abs/vulnerable",
    baseDir: "/abs/out", modelPolicy: "qwen-foundation-granite",
  });
  assert.match(y, /^schema_version: "1"$/m);
  assert.match(y, /mode: "differential"/);
  assert.match(y, /model_policy: "qwen-foundation-granite"/);
  assert.match(y, /repetition: 2/);
  assert.match(y, /diff_file: "\/abs\/change\.diff"/);
  assert.match(y, /base_directory: "\/abs\/out"/);
  assert.ok(y.includes(NEUTRAL_INTENT), "intent defaults to the neutral, non-leaking string");
  // the INTENT line specifically must not leak the bug class (the entry name in the
  // experiment metadata legitimately contains it; the model only sees intent + diff)
  const intentLine = y.split("\n").find((l) => l.trim().startsWith("intent:"))!;
  assert.doesNotMatch(intentLine, /path.?traversal|sqli|CWE|injection|overflow/i);
});
