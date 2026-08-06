// Shared type model for the DevSec benchmark scorer.
// See BENCHMARK.md §5 (normalization & scoring). All metrics are computed over
// NormalizedResult — never over raw tool output.

export type Tool = "A" | "B" | "C";           // A = D4rthB0b, B = agentic-hunter, C = bob-security (diff-native)
export type Tree = "vulnerable" | "fixed";
export type Tier = "positive" | "triaged_out" | "inconclusive";
export type MatchGrade = "STRICT" | "LENIENT" | "NONE";
export type VerdictKind = "DETECT" | "SILENT" | "FALSE_POSITIVE" | "ERROR";

export interface Sink {
  file: string;
  function?: string;
  line_hint?: number;      // 0 / absent => match on function name only
  line_window: number;     // +/- lines that still count as a location match
  cwe_family: string[];    // any intersection counts as a class match
}

export interface KnownIssue {
  file: string;
  function?: string;
  line?: number;
  note?: string;
}

export interface GroundTruth {
  id: string;
  is_control: boolean;
  cwe: string[];
  sinks: Sink[];
  fixed_locus: { file: string; function?: string } | null;
  in_scope_paths: string[];
  out_of_scope_paths: string[];
  known_other_issues: KnownIssue[];
}

export interface NormalizedResult {
  tool: Tool;
  entry: string;
  tree: Tree;
  repeat: number;
  file: string;
  function?: string;
  line?: number;
  cwe: string[];
  tier: Tier;
  native_status: string;   // e.g. "reasoned" | "exploitable" | "false_positive"
  rationale?: string;
  exploit_path?: string;
  source_ref: string;      // path back into raw/ for audit
  flags?: string[];        // adapter warnings (e.g. "unreachable-tier-candidate")
}

export interface MatchResult {
  grade: MatchGrade;
  sinkIndex: number | null;
}

export interface RunVerdict {
  tool: Tool;
  entry: string;
  tree: Tree;
  repeat: number;
  kind: VerdictKind;
  detect: boolean;
  grade: MatchGrade;         // best grade among matched positives
  positives: number;
  fp_count: number;
  inconclusive_count: number;
  matched: NormalizedResult[];
  fps: NormalizedResult[];
  cost_usd?: number;
  wallclock_s?: number;
  stopped_by?: string;
  error?: string;
}

export interface EntryAggregate {
  tool: Tool;
  entry: string;
  is_control: boolean;
  vulnerable: VerdictKind[];   // per-repeat kinds
  fixed: VerdictKind[];
  detect_rate: string;         // e.g. "3/3"
  silent_rate: string;
  pass: boolean;               // the pairwise pass condition (majority)
  fail_reason?: "miss" | "over-eager" | "error" | null;
  stability: number;           // modal-fraction over all repeats/trees
}

export interface Scorecard {
  tool: Tool;
  pass_rate: string;
  recall: string;
  specificity: string;
  control_fp: string;
  fp_rate_vulnerable: string;
  fp_rate_fixed: string;
  stability: number;
  mean_cost_usd: number | null;
  mean_wallclock_s: number | null;
  entries: EntryAggregate[];
  flakes: string[];            // "tool·entry·tree: A,B,C"
}
