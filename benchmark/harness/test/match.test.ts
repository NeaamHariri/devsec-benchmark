import { test } from "node:test";
import assert from "node:assert/strict";
import {
  normPath,
  fileMatch,
  normCwe,
  cweMatch,
  matchSink,
  globToRegExp,
  inScope,
  isKnownOther,
} from "../match.ts";
import type { NormalizedResult, Sink } from "../types.ts";

const nr = (o: Partial<NormalizedResult>): NormalizedResult => ({
  tool: "B",
  entry: "e",
  tree: "vulnerable",
  repeat: 1,
  file: "",
  cwe: [],
  tier: "positive",
  native_status: "reasoned",
  source_ref: "x",
  ...o,
});

test("normPath strips ./ and leading slash", () => {
  assert.equal(normPath("./a/b.go"), "a/b.go");
  assert.equal(normPath("/a/b.go"), "a/b.go");
});

test("fileMatch: exact and suffix", () => {
  assert.ok(fileMatch("backend/pkg/database/id_view.go", "backend/pkg/database/id_view.go"));
  assert.ok(fileMatch("/repo/backend/pkg/database/id_view.go", "backend/pkg/database/id_view.go"));
  assert.ok(!fileMatch("backend/pkg/database/other.go", "backend/pkg/database/id_view.go"));
});

test("normCwe + cweMatch", () => {
  assert.equal(normCwe("89"), "CWE-89");
  assert.equal(normCwe("cwe_121"), "CWE-121");
  assert.ok(cweMatch(["CWE-89"], ["CWE-89", "CWE-943"]));
  assert.ok(!cweMatch(["CWE-22"], ["CWE-89"]));
  assert.ok(!cweMatch([], ["CWE-89"]));
});

const sink: Sink = {
  file: "backend/pkg/database/id_view.go",
  function: "GetIDs",
  line_hint: 79,
  line_window: 15,
  cwe_family: ["CWE-89", "CWE-943"],
};

test("matchSink: STRICT when file+line+cwe all hit", () => {
  assert.equal(matchSink(nr({ file: sink.file, line: 82, cwe: ["CWE-89"] }), sink), "STRICT");
});
test("matchSink: LENIENT when cwe missing/wrong but line hits", () => {
  assert.equal(matchSink(nr({ file: sink.file, line: 79, cwe: ["CWE-20"] }), sink), "LENIENT");
});
test("matchSink: function match rescues a missing/far line", () => {
  assert.equal(matchSink(nr({ file: sink.file, function: "GetIDs", cwe: [] }), sink), "LENIENT");
});
test("matchSink: NONE when file differs", () => {
  assert.equal(matchSink(nr({ file: "backend/pkg/database/other.go", line: 79 }), sink), "NONE");
});
test("matchSink: NONE when line far and no function", () => {
  assert.equal(matchSink(nr({ file: sink.file, line: 500 }), sink), "NONE");
});

test("function-driven sink (line_hint 0) requires function match", () => {
  const fnSink: Sink = { file: "pkg/ssh/middleware.go", function: "AuthenticationMiddleware", line_hint: 0, line_window: 200, cwe_family: ["CWE-287"] };
  assert.equal(matchSink(nr({ file: fnSink.file, function: "AuthenticationMiddleware" }), fnSink), "LENIENT");
  assert.equal(matchSink(nr({ file: fnSink.file, line: 30 }), fnSink), "NONE"); // no fn, no line hint
});

test("globToRegExp: ** crosses separators, * does not", () => {
  assert.ok(globToRegExp("backend/pkg/database/**").test("backend/pkg/database/sub/x.go"));
  assert.ok(globToRegExp("**/*_test.go").test("a/b/c_test.go"));
  assert.ok(!globToRegExp("backend/*/x.go").test("backend/a/b/x.go"));
});

test("inScope: in globs win, out globs veto", () => {
  const inG = ["backend/pkg/database/**", "backend/pkg/rest/**"];
  const outG = ["**/*_test.go"];
  assert.ok(inScope("backend/pkg/database/id_view.go", inG, outG));
  assert.ok(!inScope("backend/pkg/database/id_view_test.go", inG, outG));
  assert.ok(!inScope("backend/pkg/other/x.go", inG, outG));
});

test("isKnownOther matches by function or nearby line", () => {
  const known = [{ file: "backend/pkg/database/x.go", function: "Foo" }];
  assert.ok(isKnownOther(nr({ file: "backend/pkg/database/x.go", function: "Foo" }), known));
  assert.ok(!isKnownOther(nr({ file: "backend/pkg/database/x.go", function: "Bar" }), known));
});
