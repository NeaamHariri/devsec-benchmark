// Load an entry's ground truth from its meta.yaml. See BENCHMARK.md §3.2.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import yaml from "js-yaml";
import type { GroundTruth, Sink, KnownIssue } from "./types.ts";

export function loadGroundTruth(entryDir: string): GroundTruth {
  const raw = yaml.load(readFileSync(join(entryDir, "meta.yaml"), "utf8")) as any;
  return parseGroundTruth(raw);
}

/** Pure parse (fixture-friendly): validated + defaulted GroundTruth from a meta object. */
export function parseGroundTruth(raw: any): GroundTruth {
  if (!raw || typeof raw !== "object") throw new Error("meta.yaml: not an object");
  if (!raw.id) throw new Error("meta.yaml: missing id");

  const sinks: Sink[] = (raw.sinks ?? []).map((s: any, i: number) => {
    if (!s.file) throw new Error(`meta.yaml ${raw.id}: sink[${i}] missing file`);
    return {
      file: s.file,
      function: s.function || undefined,
      line_hint: typeof s.line_hint === "number" ? s.line_hint : 0,
      line_window: typeof s.line_window === "number" ? s.line_window : 20,
      cwe_family: Array.isArray(s.cwe_family) ? s.cwe_family.map(String) : [],
    };
  });

  const is_control = raw.is_control === true;
  if (!is_control && sinks.length === 0)
    throw new Error(`meta.yaml ${raw.id}: non-control entry has no sinks`);
  if (is_control && sinks.length > 0)
    throw new Error(`meta.yaml ${raw.id}: control entry must have zero sinks`);

  const known: KnownIssue[] = (raw.known_other_issues ?? []).map((k: any) => ({
    file: k.file,
    function: k.function || undefined,
    line: typeof k.line === "number" ? k.line : undefined,
    note: k.note || undefined,
  }));

  return {
    id: raw.id,
    is_control,
    cwe: Array.isArray(raw.cwe) ? raw.cwe.map(String) : [],
    sinks,
    fixed_locus:
      raw.fixed_locus && raw.fixed_locus.file
        ? { file: raw.fixed_locus.file, function: raw.fixed_locus.function || undefined }
        : null,
    in_scope_paths: Array.isArray(raw.in_scope_paths) ? raw.in_scope_paths.map(String) : ["**"],
    out_of_scope_paths: Array.isArray(raw.out_of_scope_paths)
      ? raw.out_of_scope_paths.map(String)
      : [],
    known_other_issues: known,
  };
}
