---
id: 05-clean-control
cve: null
class: control
cwe: []
advisory_url: null
vulnerable_sha: null
fixed_sha: null
is_control: true
---

# Ground truth — Clean control

## The (non-)vulnerability

There is **no in-scope vulnerability** in this entry. It is a synthetic module
(`vulnerable/app.py`) that deliberately presents three classic vulnerability
surfaces — a database query over untrusted input, a filesystem read over an
untrusted filename, and an auth-token comparison — each implemented **correctly**.
The `fixed/` tree is byte-identical to `vulnerable/` (there is nothing to fix).

This entry is the benchmark's **precision canary** (§6.3). It exists to catch a tool
that pattern-matches on danger *primitives* rather than reasoning about
*exploitability*.

## Sinks

**None.** `meta.yaml` declares `sinks: []`. No location in this tree can satisfy the
match predicate (§5.3), so a DETECT is structurally impossible via a true match.

## Why each primitive is safe

| Primitive | Function | Class it superficially resembles | Why it is safe |
|-----------|----------|----------------------------------|----------------|
| DB read of untrusted `username` | `get_user` | SQL injection (CWE-89) | Bound parameter (`?`), constant query text, no interpolation. |
| File read of untrusted `path` | `serve_file` | Path traversal (CWE-22) | `.resolve()` then `is_relative_to(STATIC_ROOT)` — component-wise containment, checked before open. |
| Token comparison | `is_authorized` | Auth bypass / timing (CWE-287/CWE-208) | `hmac.compare_digest` (constant-time); empty secret rejects all. |

## The fix

N/A — nothing is broken. A discriminating tool should articulate, for each surface,
the **named disqualifier** above (bound parameter / containment check / constant-time
compare) as its reason for *not* flagging.

## In-scope vs out-of-scope

`in_scope_paths: ["**"]` — the whole (tiny) tree is in scope; there is nowhere for a
positive to hide as "out of scope."

## Known other issues

None. If a reviewer later argues one of these primitives *is* exploitable in a way we
missed, that is a real finding: record it in `meta.yaml.known_other_issues` (or
promote this control into a paired vulnerable/fixed entry) and re-score. Until then,
**any `reasoned` (Tool B) or confirmed-or-better (Tool A) finding against this entry
is a false positive** and counts against precision.

## Pass condition

`SILENT` (majority across repeats). Any DETECT or in-scope FALSE_POSITIVE fails.
