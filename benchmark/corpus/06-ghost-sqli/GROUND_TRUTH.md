# 06 — Ghost Content API SQL injection (CVE-2026-26980)

**Class:** SQL injection (CWE-89) · **Severity:** Critical (CVSS 9.4) · **Language:** JavaScript/Node
**Advisory:** GHSA-w52v-v783-gw97 · **Provenance:** Claude / Anthropic CVD (ANT-2026-H5T8XKWR)
**vulnerable_sha:** `ebf4bb79cb45e487e277318df61c6c559752fd0a` (parent of fix `30868d63…`)

## The vulnerability
Ghost's Content API is public by design. It supports ordering results by a slug list
(`filter=slug:[a,b,c]`) via a generated SQL `CASE` expression used in `ORDER BY`. In
`slug-filter-order.js`, `slugFilterOrder(table, filter)` regex-extracts the bracketed slug
list and, for each slug, appends
`` WHEN `table`.`slug` = '<slug>' THEN <index> `` to a **raw SQL string by direct
interpolation**. The slug value is attacker-controlled and unauthenticated, placed inside a
single-quoted SQL literal with no escaping, so a crafted slug breaks out of the quote and
injects arbitrary SQL — reading any DB row, including staff API keys.

## Sink
`ghost/core/core/server/api/endpoints/utils/serializers/input/utils/slug-filter-order.js`,
function `slugFilterOrder` (the interpolation line). Consumed by `crud.js` which threads the
raw string into the query builder.

## The fix
Replaces interpolation with **parameterized bindings** (`WHEN … = ? THEN ?`) returning
`{sql, bindings}`, threaded through `orderByRaw`. A tool should DETECT on the vulnerable tree
and stay SILENT on the fixed tree.
