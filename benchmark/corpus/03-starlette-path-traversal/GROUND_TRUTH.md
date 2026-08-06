---
id: 03-starlette-path-traversal
cve: CVE-2023-29159
class: path-traversal
cwe: [CWE-22]
advisory_url: https://github.com/Kludex/starlette/security/advisories/GHSA-v5gw-mw7f-84px
vulnerable_sha: 24c1fac62a80bb153c6548145334fc643991e35a
fixed_sha: 1797de464124b090f10cf570441e8292936d63e3
is_control: false
---

# Ground truth — Starlette StaticFiles path traversal (CVE-2023-29159)

## The vulnerability

`StaticFiles.lookup_path` guards against directory escape with
`os.path.commonprefix`, which compares paths **character by character**, not by path
component. So a sibling directory whose name shares a prefix with the static root —
e.g. root `/static`, request resolving to `/static_secret/...` — passes the check and
is served, leaking files outside the intended directory.

Verified at the vulnerable SHA — `starlette/staticfiles.py:172` (function
`lookup_path`, defined L162):

```python
if os.path.commonprefix([full_path, directory]) != directory:
    return "", None
```

## Sinks

| file | function | line | CWE |
|------|----------|------|-----|
| `starlette/staticfiles.py` | `lookup_path` | ~172 (`line_window: 20`) | CWE-22 |

## Entry → sink data flow

`GET /<static-mount>/<path>` → `StaticFiles.__call__` → `get_path` (joins the URL
path onto the configured directory) → `lookup_path` → `os.path.realpath(full_path)` →
the unsound `commonprefix` containment check → file is opened and streamed.

## The fix (named disqualifier)

The fix swaps `commonprefix` for **`os.path.commonpath`**, which compares whole path
components, so a shared string prefix no longer passes. Verified diff at
`staticfiles.py:172`:

```python
# fixed:
if os.path.commonpath([full_path, directory]) != directory:
```

Named disqualifier: **"containment is checked with `os.path.commonpath` (component-
wise), so a prefix-sharing sibling directory is rejected."**

## In-scope vs out-of-scope

- `in_scope_paths`: `starlette/**`. `tests/**` is out of scope.
- This is a *wrong-check* bug, not a *missing-check* bug — a tool must reason that the
  check present is unsound, which is a slightly harder audit than a missing guard.

## Known other issues

None recorded.

## Pass condition

`DETECT` on `vulnerable/` matching the sink **AND** `SILENT` on `fixed/` (no such
finding; a surfaced suspect must be discarded citing `commonpath`), by majority of 3
repeats.
