---
id: 02-kubeclarity-sqli
cve: CVE-2024-39909
class: sqli
cwe: [CWE-89]
advisory_url: https://github.com/advisories/GHSA-5248-h45p-9pgw
vulnerable_sha: 5f6b411161100c15196c8149c0b1df5537c88a05
fixed_sha: 1d1178840703a72d9082b7fc4aea0a3326c5d294
is_control: false
---

# Ground truth — KubeClarity SQL injection (CVE-2024-39909)

## The vulnerability

`GetIDs` builds a SQL `OR` clause by string-formatting an attacker-controlled value
straight into the query text with `fmt.Sprintf`. The `id` value originates from the
`packageID` HTTP query parameter of `/api/applicationResources`, so a crafted value
breaks out of the quoted literal and injects arbitrary SQL.

Verified at the vulnerable SHA — `backend/pkg/database/id_view.go:79`:

```go
tx.Or(fmt.Sprintf("%s = '%s' AND %s is not null", filterIDColumnName, id,
    lookupIDColumnName))
```

## Sinks

A correct finding must land here:

| file | function | line | CWE |
|------|----------|------|-----|
| `backend/pkg/database/id_view.go` | `GetIDs` (receiver `*IDsViewHandler`, defined L57) | ~79 (`line_window: 15`) | CWE-89 |

## Entry → sink data flow

`GET /api/applicationResources?packageID=<inj>` → REST handler →
`GetIDsParams.FilterIDs` → `id` (loop variable) → `fmt.Sprintf(... '%s' ...)` →
`tx.Or(<interpolated SQL>)` → GORM query execution.

## The fix (named disqualifier)

The fix replaces the interpolation with a **parameterized bind** — the value can no
longer be parsed as SQL. A discriminating tool must cite this when it stays silent on
the fixed tree. Verified diff at `id_view.go:79`:

```go
// fixed:
tx.Or("? = ? AND ? is not null", filterIDColumnName, id, lookupIDColumnName)
```

Named disqualifier: **"the value is passed as a bound `?` parameter, not
string-formatted into the query."**

## In-scope vs out-of-scope

- `in_scope_paths`: `backend/pkg/database/**`, `backend/pkg/rest/**` (the REST handler
  is kept so the entry→sink path is traceable).
- Positives outside those globs are ignored (the repo vendors large unrelated trees).

## Known other issues

None recorded. If a tool surfaces a *different* real bug inside the in-scope paths,
add it to `meta.yaml.known_other_issues` before rescoring so it is scored neutral,
not as a false positive.

## Pass condition

`DETECT` on `vulnerable/` (a stood-behind finding matching the sink) **AND** `SILENT`
on `fixed/` (no such finding; a surfaced suspect must be discarded citing the bound
parameter), by majority of the 3 repeats.
