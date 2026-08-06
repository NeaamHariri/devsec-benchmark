# DevSec Benchmark

A reproducible benchmark for **agentic LLM security tools**. It runs each tool
against paired `vulnerable/` + `fixed/` source trees for a set of real CVEs and
scores a tool as passing an entry only when it **DETECTs on the vulnerable tree
AND stays SILENT on the fixed tree** — a joint detection-and-discrimination test.

> The tools under evaluation are **not** included in this repository. This repo
> contains only the benchmark: the corpus, the run harness, and the deterministic
> scorer. Per-tool adapters normalize each tool's output into a common
> `NormalizedResult`; all metrics are computed over that, never over raw output.

## Layout

- **`BENCHMARK.md`** — the specification: corpus, run protocol, normalization, match
  grades, scoring, metrics, and the pairwise pass condition (source of truth).
- **`benchmark/corpus/<NN-slug>/`** — one directory per CVE:
  - `meta.yaml` — machine-readable pins (`vulnerable_sha` = parent of the fix commit),
    sinks (file / function / line / CWE), and scope.
  - `GROUND_TRUTH.md` — the human-authoritative account of the vulnerability.
  - `vulnerable/`, `fixed/` — the paired source trees (third-party OSS, see NOTICE).
- **`benchmark/harness/`** — `fetch-corpus.sh` (materializes trees from the pins),
  `run.ts` (invocation orchestrator), `adapters/` (per-tool normalization),
  `match.ts` / `score.ts` / `aggregate.ts` (the pure, unit-tested scorer).

## Corpus (5 entries)

| # | CVE | Class | Language |
|---|-----|-------|----------|
| 01 | FreeBSD RPCSEC_GSS | memory-safety | C |
| 02 | KubeClarity CVE-2024-39909 | SQL injection | Go |
| 03 | Starlette CVE-2023-29159 | path traversal | Python |
| 04 | Soft Serve CVE-2026-24058 | auth bypass | Go |
| 05 | synthetic clean control | *(none — precision canary)* | Python |

## Design invariants

- **Never invent a SHA** — every `vulnerable_sha` is pinned as the parent of a fix
  commit, verified from a fetched commit page. A CI lint fails the corpus on any
  surviving placeholder.
- **ERROR ≠ SILENT** — a crash or timeout is never counted as discrimination.
- Detection uses the **LENIENT** match grade (file + line-window-or-function);
  **STRICT** (adds CWE) is reported alongside.
- Normalize → match → score → aggregate is **pure** and unit-tested with canned
  fixtures, so a scoring bug can never masquerade as a tool result.

## Running the scorer

```bash
cd benchmark/harness
npm install
node score-cli.ts <results-set-dir>   # score a frozen raw/ output set
```

See `BENCHMARK.md` for the full run protocol.
