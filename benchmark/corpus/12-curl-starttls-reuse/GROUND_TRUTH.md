# 12 — curl STARTTLS connection-reuse TLS-config mismatch (CVE-2026-8286)

**Class:** Improper certificate/TLS validation (CWE-295) · **Severity:** Low · **Language:** C
**Advisory:** https://curl.se/docs/CVE-2026-8286.html · **Provenance:** user-proposed real-world CVE
**Affected:** curl 7.30.0 – 8.20.0 (incl. tag `curl-8_18_0`) · **Fixed:** 8.21.0
**vulnerable_sha:** `ef3b7903aa7cc45cf012a3f222f102414e4c5037` (parent of fix `a86efdd7…`)

## The vulnerability
curl's connection-reuse logic in `lib/url.c` (`url_match_ssl_config`) only required matching
SSL/TLS configuration when reusing a pooled connection for protocols that are **TLS from the
start** (`PROTOPT_SSL`). For clear-text protocols that upgrade to TLS via **STARTTLS** (IMAP,
POP3, SMTP, FTP, LDAP), a new transfer could be attached to an existing connection **even when
the TLS configuration differed** — so a transfer could reuse a connection whose TLS parameters
didn't match what the caller requested (CWE-295).

## Sink
`lib/url.c`, function `url_match_ssl_config` (the connection-pool SSL-config gate). **Pin by
function, not field** — the fix's `req_tls`/`may_tls` bitfields do not exist yet at the
vulnerable ref (the struct was refactored after 8.18.0).

## The fix
Commit `a86efdd7` introduces a `may_tls` concept so any STARTTLS-upgradeable transfer only
reuses connections whose SSL config matches. (Matches curl's machine-readable `vuln.json`
`GIT fixed` field exactly.)
