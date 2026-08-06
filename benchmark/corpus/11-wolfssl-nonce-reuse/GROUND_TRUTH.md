# 11 — wolfSSL ARIA-GCM nonce reuse in TLS 1.2 (CVE-2026-5446)

**Class:** Cryptographic failure / nonce reuse (CWE-323) · **Severity:** Medium · **Language:** C
**Provenance:** Claude / Anthropic CVD (ANT-2026-SB4PHA43)
**vulnerable_sha:** `4dc347082c9d7ac9968cd67f0a5f0438dea45b18` (first parent of fix merge `2cd4f1c6…`)

## The vulnerability
In wolfSSL's TLS record-encryption path `Encrypt()` (`src/internal.c`), for the
`wolfssl_aria_gcm` cipher the explicit-IV advance `AeadIncrementExpIV(ssl)` is compiled **only**
under a FIPS/`NO_PUBLIC_GCM_SET_IV` conditional, and `AeadIncrementExpIV` itself is not defined
for `HAVE_ARIA`. So a normal (non-FIPS) `--enable-aria` build **never advances the per-record
explicit nonce**, reusing the same GCM nonce across TLS 1.2 records under a fixed key — a
catastrophic GCM integrity/confidentiality failure (forgery / keystream recovery). Real-world
exposure is limited: ARIA requires the proprietary MagicCrypto library and `--enable-aria`.

## Sink
`src/internal.c`, function `Encrypt` (the ARIA-GCM finalize block; depends on the
`AeadIncrementExpIV` definition guard).

## The fix
PR #10111 adds `HAVE_ARIA` (and SM4-GCM/CCM) to the `AeadIncrementExpIV` compile guard and
gives ARIA its own block that unconditionally advances the explicit IV.

## Scope note
`fixed_sha` is the **merge commit** of PR #10111; its first parent is the clean vulnerable
master tip. `src/internal.c` is a very large file — `in_scope_paths` is that single file.
