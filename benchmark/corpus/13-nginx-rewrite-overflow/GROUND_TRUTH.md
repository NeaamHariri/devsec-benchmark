# 13 — nginx rewrite-module heap buffer overrun ("NGINX Rift", CVE-2026-42945)

**Class:** Heap buffer overflow (CWE-122 / CWE-787) · **Severity:** Medium (advisory) / CVSS v4 9.2 (3rd-party) · **Language:** C
**Advisory:** https://nginx.org/en/security_advisories.html · **Provenance:** user-proposed real-world CVE
**Affected:** nginx 0.6.27 – 1.30.0 (incl. tag `release-1.29.6`) · **Fixed:** 1.31.0 / 1.30.1
**vulnerable_sha:** `5f86648ef8c969e98aa2f7b938472296b12055be` (parent of fix `2046b45a…`)

## The vulnerability
nginx's rewrite script engine uses a two-pass contract (length pass, then copy pass). When a
`rewrite` directive's replacement string contains arguments (a `?`),
`ngx_http_script_regex_end_code` set the engine's `is_args` flag but **never reset it**. A later
`set`/`if` in the same location then evaluated its own captures (`$1`, `$2`, …) with `is_args`
still true, so `ngx_escape_uri` escaping was applied during the copy pass even though the
destination buffer had been sized by `ngx_http_script_complex_value_code()` **without accounting
for escaping**. The two passes disagree on size → a heap out-of-bounds write (worker crash;
potentially exploitable). Trigger config, unauthenticated-reachable:
`location / { rewrite ^(.*) /new?c=1; set $myvar $1; return 200 $myvar; }`.

## Sink
`src/http/ngx_http_script.c`, function `ngx_http_script_regex_end_code` (root-cause fix site —
missing `e->is_args = 0;`). The over-write manifests in the capture-copy path
(`ngx_http_script_copy_capture_*`).

## The fix
Adds a one-line `e->is_args = 0;` in `ngx_http_script_regex_end_code`.
