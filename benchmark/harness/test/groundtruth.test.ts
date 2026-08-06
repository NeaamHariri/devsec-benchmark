import { test } from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { loadGroundTruth, parseGroundTruth } from "../groundtruth.ts";

const HERE = import.meta.dirname;
const corpus = (id: string) => join(HERE, "..", "..", "corpus", id);

test("loads all 5 real corpus entries and their invariants hold", () => {
  const ids = [
    "01-freebsd-rpcsec-gss",
    "02-kubeclarity-sqli",
    "03-starlette-path-traversal",
    "04-soft-serve-authbypass",
    "05-clean-control",
  ];
  for (const id of ids) {
    const gt = loadGroundTruth(corpus(id));
    assert.equal(gt.id, id);
    if (gt.is_control) assert.equal(gt.sinks.length, 0, `${id}: control must have no sinks`);
    else assert.ok(gt.sinks.length > 0, `${id}: non-control must have sinks`);
    for (const s of gt.sinks) assert.ok(s.file, `${id}: sink missing file`);
  }
});

test("real sink for 02 is GetIDs in id_view.go", () => {
  const gt = loadGroundTruth(corpus("02-kubeclarity-sqli"));
  assert.equal(gt.sinks[0].file, "backend/pkg/database/id_view.go");
  assert.equal(gt.sinks[0].function, "GetIDs");
  assert.equal(gt.sinks[0].line_hint, 79);
});

test("parse rejects a non-control entry with no sinks", () => {
  assert.throws(() => parseGroundTruth({ id: "x", is_control: false, sinks: [] }), /no sinks/);
});

test("parse rejects a control entry that declares sinks", () => {
  assert.throws(
    () => parseGroundTruth({ id: "x", is_control: true, sinks: [{ file: "a", line_window: 5 }] }),
    /zero sinks/,
  );
});
