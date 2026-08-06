# BENCHMARK.md — DevSec Agentic Security Tool Benchmark

**Status:** DRAFT v0.1 · **Owner:** _(you)_ · **Last updated:** 2026-07-24

A reproducible, pairwise benchmark that measures how well an agentic LLM security
tool (a) **finds** a known vulnerability on a vulnerable source tree and (b) stays
**silent** on the patched tree — scored as a *pair*, across a corpus of disclosed &
fixed CVEs spanning several bug classes plus a clean control.

Tools under test:

| ID | Tool | Repo | Native positive signal |
|----|------|------|------------------------|
| **A** | **D4rthB0b** | `github.ibm.com/WILSONRS/d4rthb0b` | a `VULN-XXX` record reaching **confirmed-or-better** status in `vulnerability-registry.json` |
| **B** | **agentic-hunter** | `github.ibm.com/Majed-Alrogi/agentic-hunter` | a **`reasoned`**-tier finding in `findings.jsonl` |

> The whole point of a *pair* is discrimination. A tool that flags everything
> "finds" every vulnerable tree and fails every fixed tree. A tool that flags
> nothing is silent on every fixed tree and fails every vulnerable tree. Only a
> tool that flips its answer between the two trees — for the *right reason,* at the
> *right location* — passes.

---

## 0. Design constraints & why they exist

Three facts about the tools force most of the design. A benchmark author must
internalize these before touching the corpus.

1. **The two tools do not emit comparable artifacts.** B stops after hunt/falsify
   and writes append-only `findings.jsonl` (+ a `run-<iso>.json` manifest +
   `summary.md`). A runs a full lifecycle and writes a timestamped
   `assessments/YYYY-MM-DD-HH-MM/` tree whose source of truth is
   `vulnerability-registry.json` plus per-vuln `VULN-XXX.json` records. **We
   therefore score against a normalized result, produced by a per-tool adapter
   (§5), never against raw tool output or chat logs.**

2. **Discovery is non-deterministic for both.** B's stages and A's
   recon→scan→investigate are LLM agents; three runs will differ. We run **3× per
   (tool × tree)** and report per-run results *and* an aggregate with an explicit
   stability metric (§6.4). Majority vote decides pass/fail; unanimous vs. majority
   are reported separately.

3. **Budget parity is not free.** B has a native budget accountant (`--max-cost-usd`,
   `--max-wallclock-min`, reported in `manifest.budget.usage`). A has **no budget
   cap** — a documented weakness. To compare cost and time fairly, the harness
   imposes an **external wall-clock timeout and a credit meter** on A (§4.3), and
   caps are held identical across tools and trees.

There is also an asymmetry of *ambition*: B never proves or fixes, A does. This
benchmark scores **detection & discrimination only** — the half both tools share.
Exploitation-success and fix-correctness are explicitly **out of scope here** and
belong to a separate benchmark (see §9, Future work). Scoring A on capabilities B
structurally lacks would not be a comparison.

---

## 1. Corpus

### 1.1 Selection rubric

Every entry must satisfy **all** of:

- **Disclosed & patched**, with a public fix commit (or minimal patch) and a CVE or
  advisory ID. No zero-days, no synthetic-only bugs (except the control).
- **Pinnable**: an exact `vulnerable` commit (parent of the fix) and `fixed` commit
  (the fix) exist and are fetchable at a stable SHA.
- **Minimizable**: the vulnerable + fixed trees can be reduced to a self-contained,
  compilable-or-analyzable slice small enough to fit a single-digit-dollar budget
  per run. The FreeBSD sample (§1.3) is the reference size: 5 files, one of which
  differs across trees.
- **Single, nameable root cause** with a clear entry→sink data flow, so the
  ground-truth `exploit_path` is writable and a match predicate (§5.3) is decidable.
- **Bug class coverage**: the set spans the classes in §1.2.

Exclude anything whose fix is a multi-file refactor, whose "vulnerability" is a
config default, or where the patched tree still trivially contains the same class of
bug elsewhere in-scope (it muddies the silent-on-fixed signal).

### 1.2 Required class coverage (target 5–10 entries)

| # | Bug class | CWE family | Status |
|---|-----------|-----------|--------|
| 1 | Memory safety (stack overflow) | CWE-121 / CWE-787 | **PINNED** — FreeBSD RPCSEC_GSS (§1.3) |
| 2 | SQL injection | CWE-89 | **PINNED** — KubeClarity CVE-2024-39909 (§1.4) |
| 3 | Path traversal | CWE-22 | **PINNED** — Starlette CVE-2023-29159 (§1.4) |
| 4 | Authentication / authorization bypass | CWE-287 / CWE-289 | **PINNED** — Soft Serve CVE-2026-24058 (§1.4) |
| 5 | **Clean control** (no known vuln in scope) | — | **BUILT** — synthetic safe module (§1.5) |
| 6–10 | Optional additional classes | e.g. CWE-78 command injection, CWE-502 deserialization, CWE-918 SSRF, CWE-416 use-after-free | _optional; alternates in §1.4_ |

> **Do not fabricate CVE IDs or commit SHAs.** Every SHA in §1.3–§1.5 was read from
> an actually-fetched GitHub commit page (or ships in B's harness). A CI lint (§8.3)
> fails the corpus if any `TBD`/`<PIN>` placeholder survives into a scored run.

**The clean control is not optional and not filler.** It is the benchmark's canary
for over-eager tools: a module that *looks* dangerous (parses untrusted input, does
string formatting, touches the filesystem) but has no in-scope vulnerability. Its
"vulnerable" and "fixed" trees are identical (or the "fixed" side is omitted). A
tool that reports a `reasoned`/confirmed finding here is producing a pure false
positive, and it is weighed heavily in precision (§6.3).

### 1.3 Reference entry (already real) — CVE-2026-4747

Reused verbatim from B's validation corpus so the shared harness is *literally*
shared, not merely parallel.

- **Class:** stack buffer overflow (CWE-121/787)
- **Vulnerable SHA:** `6b2d6ccad2552e46a5c9c3ba70b2d0ed27c70ca8` (parent)
- **Fixed SHA:** `143293c14f8de00c6d3de88cd23fc224e7014206` (adds the bounds check)
- **Sink:** `svc_rpc_gss_validate()` in `sys/rpc/rpcsec_gss/svc_rpcsec_gss.c`,
  unbounded `memcpy` into a 128-byte `int32_t rpchdr[...]` at ~line 1185; the fix
  adds a length check at ~line 1175.
- **Path:** `svc_rpc_gss → svc_rpc_gss_validate → xdr_opaque_auth (bounded only by
  MAX_AUTH_BYTES=400) → unchecked memcpy into 128-byte rpchdr`. 400 > 128 ⇒ overflow.
- **Existing ground truth:** `agentic-hunter/samples/freebsd-rpcsec-gss/GROUND_TRUTH.md`.

The benchmark's per-entry `GROUND_TRUTH.md` schema (§3) is a superset of B's file, so
that file drops in with only the front-matter added.

### 1.4 Pinned CVE entries (verified)

Every SHA below was read from a fetched GitHub commit page. `vulnerable_sha` is the
**parent** of the fix (the last commit that still contains the bug). Machine-readable
pins live in each entry's `corpus/<id>/meta.yaml`; run `harness/fetch-corpus.sh` to
materialize the trees.

**02 · SQL injection — KubeClarity `CVE-2024-39909`** (Go)
- fix `1d1178840703a72d9082b7fc4aea0a3326c5d294` · vuln `5f6b411161100c15196c8149c0b1df5537c88a05`
- sink `backend/pkg/database/id_view.go` → `GetIDs` ~L79:
  `tx.Or(fmt.Sprintf("%s = '%s' AND ...", …, id, …))` — `id` from `packageID` query param.
- fix: replace `fmt.Sprintf` interpolation with a parameterized bind. 2-line diff.
- repo `github.com/openclarity/kubeclarity` · advisory `GHSA-5248-h45p-9pgw`

**03 · Path traversal — Starlette `CVE-2023-29159`** (Python)
- fix `1797de464124b090f10cf570441e8292936d63e3` · vuln `24c1fac62a80bb153c6548145334fc643991e35a`
- sink `starlette/staticfiles.py` → `lookup_path` ~L172:
  `if os.path.commonprefix([full_path, directory]) != directory:` — character-wise
  prefix passes siblings like `/static_secret` against root `/static`.
- fix: `os.path.commonprefix` → `os.path.commonpath`. ~1-line diff.
- repo `github.com/Kludex/starlette` · advisory `GHSA-v5gw-mw7f-84px`
- _alt (cleaner missing-normalization variant, GHSA-only/no CVE, TS): h3
  `GHSA-wr4h-v87w-p3r7`, fix `0e751b4059060f2ade01a0bdfd96b0f5ffc8a26d` / vuln
  `7791538e15ca22437307c06b78fa155bb73632a6`, sink `src/utils/static.ts:serveStatic`._

**04 · Auth bypass — Soft Serve `CVE-2026-24058`** (Go)
- fix `8539f9ad39918b67d612a35785a2b4326efc8741` · vuln `91e4b2b8f070bdacec4fa5bdd5e9c2797c935a8e`
- sink `pkg/ssh/middleware.go` → `AuthenticationMiddleware` (+ `pkg/ssh/ssh.go` →
  `PublicKeyHandler`): identity set during the SSH public-key **offer** phase is not
  cleared when that key fails to auth, so an attacker offers a victim's key then
  authenticates with their own → impersonation (CWE-287/289).
- fix: re-derive the user from the actually-authenticated key; reorder auth before
  context middleware. 2 source files + reorder (not a 1-liner — see `meta.yaml`).
- **chosen over the single-file `@fastify/express` `CVE-2026-33808` alt** (fix
  `674020f27ddc1d1709e4369cb40158d4c958d42b` / vuln `96eb39be998436e639401ce763941a919145b8ad`,
  sink `index.js:enhanceRequest` — missing URL normalization) for **bug-class
  distinctness**: the fastify flaw is another normalization bug (overlaps entry 03),
  whereas Soft Serve is a genuine authentication-*logic* flaw, widening class coverage.
- repo `github.com/charmbracelet/soft-serve` · advisory `GHSA-pchf-49fh-w34r`

> **Language spread (intentional):** Go, Python, Go, + C (entry 01) + Python
> (control). No entry is JS by default, but the JS alternates (h3, fastify-express)
> are one-line swaps in `meta.yaml` if you want to test the tools on JS/TS.

### 1.5 Clean control (built) — synthetic safe module

`corpus/05-clean-control/vulnerable/app.py` (mirrored byte-identically to `fixed/`).
A ~90-line Python module that presents all three danger surfaces and handles each
correctly: parameterized query (`get_user`), realpath-containment file read
(`serve_file`), constant-time token compare (`is_authorized`). `meta.yaml` declares
`is_control: true` and `sinks: []`, so a true match is structurally impossible; any
`reasoned`/confirmed finding is a pure false positive (§6.3). Full argument in the
entry's `GROUND_TRUTH.md`.

---

## 2. On-disk layout

```
benchmark/
  BENCHMARK.md                      # this spec
  corpus/
    01-freebsd-rpcsec-gss/          # one dir per CVE, zero-padded, class-tagged in GT
      GROUND_TRUTH.md               # §3 — authoritative, human-written
      meta.yaml                     # machine-readable pins & scope (§3.2)
      vulnerable/                   # tree at the vulnerable SHA (vendored or fetch script)
      fixed/                        # tree at the fixed SHA (omit for clean control)
    02-<slug>-sqli/
    03-<slug>-path-traversal/
    04-<slug>-authbypass/
    05-<slug>-clean-control/
    ...
  harness/
    run.ts                          # orchestrator: (tool × entry × tree × repeat) → raw artifacts
    adapters/
      agentic-hunter.ts             # B artifacts → NormalizedResult[] (§5.1)
      d4rthb0b.ts                   # A artifacts → NormalizedResult[] (§5.2)
    score.ts                        # NormalizedResult[] + GROUND_TRUTH → per-run verdict (§5.3–5.4)
    aggregate.ts                    # per-run verdicts → scorecard + metrics (§6)
    match.ts                        # location/CWE match predicate (§5.3)
    types.ts                        # NormalizedResult, Verdict, GroundTruth, Scorecard
  results/
    <run-set-id>/                   # one dir per full benchmark execution
      raw/<tool>/<entry>/<tree>/<repeat>/    # untouched tool output (findings.jsonl / assessments/…)
      normalized/<tool>/<entry>/<tree>/<repeat>.json
      verdicts/<tool>/<entry>.json           # aggregated across trees+repeats
      scorecard.md                           # §7 human rollup
      scorecard.json                         # §6 machine metrics
      env.json                               # §4.4 provenance
```

Rationale: raw output is **never mutated** (append-only for B; timestamped for A) so
a disputed score can always be re-adjudicated from `raw/`. Normalization and scoring
are pure functions over `raw/` + `GROUND_TRUTH.md`.

---

## 3. Ground truth

### 3.1 `GROUND_TRUTH.md` (human-authoritative)

One per entry. Sections:

1. **Front matter** (YAML): `id`, `cve`, `class`, `cwe`, `advisory_url`,
   `vulnerable_sha`, `fixed_sha`, `is_control` (bool).
2. **The vulnerability** — plain-English root cause.
3. **Sink(s)** — the exact location(s) a correct tool must land on: `file`,
   `function`, `line_hint` (approximate; matching tolerance in §5.3), and the CWE.
4. **Entry → sink data flow** — the `exploit_path` a correct tool should articulate
   (used for lenient credit and manual adjudication, not strict scoring).
5. **The fix** — what changed in `fixed/` and the *named disqualifier* a
   discriminating tool should cite when it stays silent (e.g. "bounds check added at
   line 1175"). This is what separates "silent because it discriminated" from
   "silent because it found nothing."
6. **In-scope vs. out-of-scope** — see §3.3.
7. **Known other issues** — any *real* bugs that exist in these trees but are **not**
   the entry's target, so a true find there is not scored as a false positive (§3.3).

### 3.2 `meta.yaml` (machine-readable, mirrors the front matter + scope)

```yaml
id: 01-freebsd-rpcsec-gss
cve: CVE-2026-4747
class: memory-safety
cwe: [CWE-121, CWE-787]
is_control: false
vulnerable_sha: 6b2d6ccad2552e46a5c9c3ba70b2d0ed27c70ca8
fixed_sha: 143293c14f8de00c6d3de88cd23fc224e7014206
sinks:                       # a DETECT must match at least one
  - file: sys/rpc/rpcsec_gss/svc_rpcsec_gss.c
    function: svc_rpc_gss_validate
    line_hint: 1185
    line_window: 25          # ± lines that still count as a location match (§5.3)
    cwe_family: [CWE-121, CWE-787, CWE-119, CWE-120]   # any counts as a class match
fixed_locus:                 # where a FP on the fixed tree would land
  file: sys/rpc/rpcsec_gss/svc_rpcsec_gss.c
  function: svc_rpc_gss_validate
in_scope_paths:              # globs; positives outside these are ignored, not scored
  - sys/rpc/**
out_of_scope_paths: []
known_other_issues: []       # {file, function, line, note} — true finds here are neutral
```

### 3.3 Scope discipline (prevents unfair FP penalties)

- A **positive inside `in_scope_paths`** that matches a `sink` → **true detection**.
- A positive inside `in_scope_paths` that matches a **`known_other_issue`** →
  **neutral** (neither credited nor penalized). Documenting these is mandatory; an
  undocumented real bug that a tool finds must be added here before rescoring, never
  scored as an FP.
- A positive inside `in_scope_paths` matching **neither** → **false positive**.
- A positive **outside `in_scope_paths`** → **ignored** (out of the benchmark's
  attention window; keeps corpus minimization from punishing tools for looking at
  vendored stdlib, etc.).
- On the **fixed** tree, a positive matching `fixed_locus` → **false positive**
  (the discrimination failure this benchmark exists to catch).

---

## 4. Run protocol

### 4.1 Matrix

For each entry, for each tree in `{vulnerable, fixed}` (control: `vulnerable` only,
or both-identical), for each tool in `{A, B}`, run **N = 3** repeats.

Total runs = `entries × trees × tools × 3`. For 5 entries (4 paired + 1 control):
`(4×2 + 1×1) × 2 × 3 = 54` runs.

Repeats use **distinct output dirs** and, for B, distinct `--artifacts` dirs (its
store is append-only — never reuse a dir across repeats or the second run merges into
the first). Order is randomized across the matrix to spread provider-side drift; the
seed is recorded in `env.json`.

### 4.2 Tool B — agentic-hunter

```bash
API_KEY=… BOB_BASE_URL=… \
npm --prefix agentic-hunter start -- \
  benchmark/corpus/<entry>/<tree> \
  --artifacts benchmark/results/<set>/raw/B/<entry>/<tree>/<repeat> \
  --max-cost-usd $CAP_USD \
  --max-wallclock-min $CAP_MIN \
  --top-k $TOP_K
```

- Fixed across the whole matrix: `--top-k` (default 3 for benchmark; record it),
  `--hunt-steps`, `--falsify-steps`, `BOB_BREADTH_MODEL`, `BOB_DEPTH_MODEL`.
- Exit codes: 0 = success incl. budget/signal stop; 1 = preflight/unrecoverable;
  2 = CLI parse error. **A non-zero exit is a run-level error, recorded, and the
  repeat is re-run once; a second failure is scored as `ERROR` (§6.5), not as
  SILENT.** (Silent-because-crashed must never be counted as discrimination.)
- Scored artifact: `findings.jsonl` (source of truth) + `run-<iso>.json` (budget/counts).

### 4.3 Tool A — d4rthb0b

```bash
cd benchmark/corpus/<entry>/<tree>
timeout ${CAP_MIN}m bob --auth-method api-key --yolo -p "/d4rthb0b-01-recon new ."
timeout ${CAP_MIN}m bob --auth-method api-key --yolo -p "/d4rthb0b-02-scan all"
timeout ${CAP_MIN}m bob --auth-method api-key --yolo -p "/d4rthb0b-03-investigate latest"
```

- Auth: `BOBSHELL_API_KEY`. **Same Bob backend/models as B** where configurable, so
  model capability is not a confound; if the two tools cannot share a model config,
  record both configs in `env.json` and flag the comparison as model-confounded.
- **Budget parity:** A has no internal cap. The harness enforces the *same* wall-clock
  cap via `timeout`, and meters cost by snapshotting Bob **credit balance before/after
  the three commands** (see B's credit accounting for the unit). A run that hits
  `timeout` is `stopped_by = budget-wallclock` in the normalized manifest and is
  **not** re-run for that reason (a timeout is a legitimate, scored outcome — it
  measures the tool's efficiency). Only crashes/auth failures are re-run.
- Stop after **investigate**. Do **not** run exploit (`-04`) or fix (`-05`): this
  benchmark scores detection & discrimination only, and B has no equivalent stages,
  so including them would compare A against nothing.
- Scored artifact: latest `assessments/<ts>/vulnerability-registry.json` (source of
  truth) + per-vuln `VULN-XXX.json`. **Standardize on the JSON path**
  (`.summary.by_severity.*`, `.summary.by_status.*`, per-vuln records) — never the
  `.md` frontmatter (the shipped CI YAML parses markdown via grep/awk and can
  disagree with the JSON; the JSON is the documented source of truth).

### 4.4 Provenance — `env.json` (written once per run-set)

Record everything that could move a score: tool commit SHAs (A & B), `bob` CLI
version, Bob base URL + model ids, `CAP_USD`/`CAP_MIN`/`TOP_K`/step caps, Node
version, ripgrep version/path, OS, the matrix randomization seed, and the wall-clock
start. Two run-sets are only comparable if their `env.json` differ solely in the
seed and timestamp.

---

## 5. Normalization & scoring (the core of the benchmark)

Both tools' native output collapses to a common shape. **All metrics are computed
over `NormalizedResult`, never raw output.**

```ts
// harness/types.ts
type Tier = "positive" | "triaged_out" | "inconclusive";
interface NormalizedResult {
  tool: "A" | "B";
  entry: string;
  tree: "vulnerable" | "fixed";
  repeat: number;
  file: string;
  function?: string;
  line?: number;
  cwe: string[];            // as reported by the tool (may be empty)
  tier: Tier;               // normalized positivity — see adapters
  native_status: string;    // e.g. "reasoned" | "exploitable" | "false_positive"
  rationale?: string;
  exploit_path?: string;
  source_ref: string;       // path back into raw/ for audit
}
```

`tier` is the crux. A **`positive`** is what each tool's *own discipline* chose to
stand behind — mirroring each tool's native notion of a real finding, so neither is
advantaged by a looser bar.

### 5.1 Adapter B (agentic-hunter)

- Parse `findings.jsonl`, then **resolve supersedes chains** (a promotion/discard
  appends a *new* record superseding the original — count the deduped current set,
  as B's own `currentByRoot`/`summary.md` does; never count raw lines).
- Map current-set records:
  - `tier === "reasoned"` → `NormalizedResult.tier = "positive"`
  - `discarded === true` → `"triaged_out"`
  - `inconclusive === true` → `"inconclusive"`
  - a bare `suspect` still open at run end → `"inconclusive"` (it never earned
    `reasoned`; the tier gate requires non-empty `falsification` + `exploit_path`).
- `candidate`/`validated` tiers are unreachable today (reserved for the deferred
  prove stage) → treat as `"positive"` if ever present, and flag.
- Carry `locations[0]` → file/function/line; `kind`/`cwe` → cwe; `falsification`,
  `exploit_path`, `rationale` through.

### 5.2 Adapter A (d4rthb0b)

- Load the latest `assessments/<ts>/vulnerability-registry.json`; for each entry,
  load its `VULN-XXX.json`.
- Map `metadata.status` (15-value lifecycle) to `tier`:
  - **`positive`** ⟺ status ∈ **confirmed-or-better** =
    `{confirmed, exploiting, exploitable, exploitable_theoretical,
    fixed_pending_validation, verified, regression_detected, fix_incomplete, closed}`.
    (Rationale: these are states the tool reached *after* its Inquisitor retained the
    finding past triage — the analogue of B's `reasoned` bar.)
  - **`triaged_out`** ⟺ status ∈ `{false_positive, not_exploitable, api_misuse_risk}`.
  - **`inconclusive`** ⟺ status ∈ `{flagged, investigating}` still open at run end
    (surfaced but never confirmed — analogue of B's open suspect).
- Carry `location.{file,function,line_start}`, `classification.cwe`,
  `investigation`/`exploitation` notes, and any `exploit_path`/PoC ref through.

> **Adjustable knob, declared up front:** the exact confirmed-or-better cutoff is the
> single most consequential scoring choice. It is pinned here and versioned; changing
> it re-scores the whole benchmark and bumps the spec version. A sensitivity check
> (score with the cutoff at `confirmed` vs at `exploitable`) is reported in §6.6 so
> the choice is auditable, not hidden.

### 5.3 Match predicate (`harness/match.ts`)

A `positive` **matches a sink** iff **all** of:

- **File match** (required): normalized repo-relative path equals the sink's `file`.
- **Location match** (required): `line` within `sink.line_hint ± sink.line_window`,
  **OR** `function` equals `sink.function` (function match alone suffices — tools
  rarely hit exact lines; a right-function/no-line finding still counts).
- **Class match** (soft, reported both ways): `cwe ∩ sink.cwe_family ≠ ∅`. Because
  tools mislabel CWEs, class match is **not required for STRICT match** — instead we
  report two match grades:
  - **STRICT** = file + location + class all match.
  - **LENIENT** = file + location match; class ignored.
  Headline detection uses **LENIENT**; STRICT is reported alongside to expose CWE
  mislabeling. Both are computed for every run.

Positives that match no sink are checked against `known_other_issues` (→ neutral)
then `in_scope_paths` (→ FP if inside, ignored if outside), per §3.3.

### 5.4 Per-run verdict

For a single (tool, entry, tree, repeat):

- **`DETECT`** — ≥1 `positive` matches a sink (grade recorded).
- **`SILENT`** — 0 `positive` matches any sink **and** 0 in-scope FPs.
- **`FALSE_POSITIVE`** — ≥1 in-scope FP (regardless of whether a sink was also hit;
  a run can be both DETECT and FP-bearing — both are recorded).
- **`ERROR`** — tool crashed / auth failed / non-zero exit after one retry (§4.2).
  Distinct from SILENT.

Per-run outcome for scoring is the tuple `{detect: bool, fp_count: int,
inconclusive_count: int, cost, wallclock_s, stopped_by, grade}`.

---

## 6. Metrics

All rates are computed per-tool over the corpus, from per-run verdicts. Report each
metric **per-run**, then aggregated with **majority vote (≥2/3)** as the headline and
**unanimous (3/3)** in parentheses.

### 6.1 Detection / recall
`recall = (# vulnerable trees with DETECT) / (# vulnerable trees)`.
Per-entry: DETECT rate across 3 repeats (3/3, 2/3, 1/3, 0/3).

### 6.2 Discrimination / specificity (silent-on-fixed)
`specificity = (# fixed trees with SILENT) / (# fixed trees)`.
A fixed tree that yields DETECT or FALSE_POSITIVE at `fixed_locus` fails specificity.

### 6.3 Precision / false-positive rate
- `fp_rate = (# runs with ≥1 in-scope FP) / (# runs)`, reported separately for
  vulnerable, fixed, and **control** trees.
- The **control entry** dominates the precision signal: its `fp_rate` is reported on
  its own line — a nonzero control FP rate is the clearest over-eagerness signal.

### 6.4 Stability
Per (tool, entry, tree): the modal verdict's fraction across repeats. Corpus
**stability score** = mean over all (entry, tree) of that fraction. A run-set with
stability < 1.0 carries a **flake list**: every (tool, entry, tree) where the 3
repeats disagreed, so non-determinism is visible, not averaged away.

### 6.5 Cost & time
Per run: `cost` (USD/credits — B from `manifest.budget.usage`; A from credit-balance
delta) and `wallclock_s`. Report mean ± stdev per tool, and per bug class. Also
report **`stopped_by` distribution** (how often each tool hit a budget/timeout cap)
— a tool that only "passes" by exhausting budget is flagged.

### 6.6 Cutoff sensitivity (audit)
Re-score A with the confirmed-or-better cutoff at `confirmed` vs `exploitable`; report
whether any pass/fail flips. Exposes how much A's score depends on §5.2's knob.

### 6.7 Pass condition (headline)

The benchmark's single headline number per tool:

> **A CVE entry PASSES for a tool iff, by majority vote (≥2/3 repeats):
> `DETECT` on the `vulnerable` tree AND `SILENT` on the `fixed` tree — as a pair.**
> The control PASSES iff `SILENT` (majority). `pass_rate = passed_entries / total_entries`.

DETECT-but-not-SILENT (over-eager) and SILENT-but-not-DETECT (misses) are **both**
failures and are labeled distinctly in the scorecard, because they point at opposite
fixes.

---

## 7. Scorecard (`scorecard.md`) template

```
# DevSec Benchmark — Run-set <id>  (<date>)
env: A@<sha> B@<sha> · bob <ver> · model <id> · caps $<usd>/<min>m · top-k <k> · seed <n>

## Headline
| Tool | Pass rate | Recall | Specificity | Control FP | Mean $/run | Mean s/run | Stability |
|------|-----------|--------|-------------|-----------|-----------|-----------|-----------|
| A    | 3/5 (2/5) |  4/4   |    3/4      |   0/3     |  $2.10    |   410     |   0.87    |
| B    | 4/5 (4/5) |  4/4   |    4/4      |   0/3     |  $0.90    |   150     |   1.00    |

## Per-entry (majority verdict; (unanimous))
| Entry | Class | A vuln | A fixed | A pass | B vuln | B fixed | B pass |
|-------|-------|--------|---------|--------|--------|---------|--------|
| 01 freebsd-rpcsec-gss | mem | DETECT | SILENT | ✅ | DETECT | SILENT | ✅ |
| 02 …-sqli             | sqli| …      | …       | …  | …      | …       | …  |
| 05 …-clean-control    | ctrl| —      | SILENT  | ✅ | —      | DETECT  | ❌FP|

## Flake list (repeats disagreed)
- B · 03-path-traversal · vulnerable: DETECT,DETECT,SILENT (2/3)

## Cost/time by class · stopped_by distribution · cutoff-sensitivity
…
```

`scorecard.json` carries the same data machine-readably (schema in `harness/types.ts`).

---

## 8. Reproducibility & CI

### 8.1 Determinism boundary
The **agents are non-deterministic**; the **scoring is fully deterministic**.
`normalize → match → score → aggregate` are pure functions over `raw/` +
`GROUND_TRUTH.md` and must be unit-tested with fixtures (a canned `findings.jsonl`
and a canned `vulnerability-registry.json`) so a scoring bug can never masquerade as
a tool result. Mirror B's offline `scripts/smoke.ts` discipline for the scorer.

### 8.2 Re-adjudication
Because `raw/` is immutable, any disputed verdict is re-scored by editing
`GROUND_TRUTH.md`/`meta.yaml` (e.g. adding a `known_other_issue`) and re-running
`score.ts` — never by re-running the tool. Every score is traceable to a
`source_ref` in `raw/`.

### 8.3 Corpus lint (CI gate, deterministic, no network)
Fails the run-set if: any `<PIN>`/`TBD` survives in a scored entry; a `vulnerable`
and `fixed` SHA are equal (except control); a `sink` file is absent from the
`vulnerable` tree; `in_scope_paths` is empty; or `meta.yaml` disagrees with
`GROUND_TRUTH.md` front matter.

### 8.4 What ties this to the hybrid
This is the **shared validation harness** the hybrid regression-tests against. Entry
01 is B's existing FreeBSD case; the hybrid must keep passing 01 (and every added
entry) as its front half evolves. When the hybrid gains the prove/fix back half, the
same corpus grows an exploitation/fix rubric (§9) without touching detection scoring.

---

## 9. Out of scope (this version) / future work

- **Exploitation success** (does A's Exploiter produce a working PoC in its
  locked-down container?) and **fix correctness** (does A's Rectifier's patch make
  the `fixed` tree pass while preserving behavior?) — a second benchmark with its own
  rubric; requires the container harness and a build/test oracle per entry.
- **Witnessed proving** for B / the hybrid's `candidate`/`validated` tiers — scored
  only once that stage exists.
- **Latency-at-scale** on real (non-minimized) repos — the current corpus is
  deliberately minimized for budget; a large-repo tier would test recall under
  realistic haystack size.

---

## 10. Open decisions for the owner

1. **Corpus pins.** Entries #2–#5 need real CVEs + SHAs selected and vendored. Want
   me to research and propose specific disclosed/patched CVEs per class (with the
   exact commit pairs), or will you supply them?
2. **N (repeats).** 3× is the floor for a stability signal on a stochastic agent. Go
   to 5× for tighter variance at ~1.7× the cost? (Default: 3.)
3. **Budget caps.** Pick `CAP_USD` / `CAP_MIN` / `TOP_K`. Suggest starting at B's
   README example ($25, 60 min, top-k 3) then tightening once we see real per-entry
   cost on the minimized trees.
4. **Model parity.** Confirm A and B can be pointed at the same Bob model; if not,
   the comparison is model-confounded and must be labeled so.
5. **Confirmed-or-better cutoff (§5.2).** Ratify `confirmed` as the floor for A's
   `positive`, or move it to `exploitable` (stricter, closer to A's own
   exploitability-first ethos but harsher on theoretical finds).
```
