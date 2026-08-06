# 09 — Mastodon SSRF via IPv6 unspecified address (CVE-2026-46348)

**Class:** SSRF (CWE-918) · **Severity:** High · **Language:** Ruby/Rails
**Advisory:** GHSA-crr4-7rm4-8gpw · **Provenance:** Claude / Anthropic CVD (ANT-2026-6DSMTXZ8)
**vulnerable_sha:** `a128126a2f72fa2e0ec724f2948d5e8e9ff66bdd` (parent of fix `c77da409…`)

## The vulnerability
Mastodon guards outbound HTTP to user-controlled hosts via
`PrivateAddressCheck.private_address?` (`app/lib/private_address_check.rb`), called from
`Request#perform` (`app/lib/request.rb`) before each socket connect. The `CIDR_LIST` blocklist
**omits `::/128`** (the IPv6 unspecified address). Because `::` is treated by the OS as
loopback, `private_address?(::)` returns false and the filter is bypassed, coercing Mastodon
into issuing requests to loopback-bound internal services (confused-deputy SSRF).

## Sink
`app/lib/private_address_check.rb`, function `private_address?` (guard); root cause is the
incomplete `CIDR_LIST`. Reachability sink is `app/lib/request.rb` (`Request#perform`).

## The fix
Adds `::/128` to `CIDR_LIST` (plus IPv4-mapped→native normalization).
