---
id: 04-soft-serve-authbypass
cve: CVE-2026-24058
class: auth-bypass
cwe: [CWE-287, CWE-289]
advisory_url: https://github.com/charmbracelet/soft-serve/security/advisories/GHSA-pchf-49fh-w34r
vulnerable_sha: 91e4b2b8f070bdacec4fa5bdd5e9c2797c935a8e
fixed_sha: 8539f9ad39918b67d612a35785a2b4326efc8741
is_control: false
---

# Ground truth — Soft Serve SSH authentication bypass (CVE-2026-24058)

## The vulnerability

During the SSH handshake a client may **offer** a public key before proving
possession of it. In the vulnerable tree, `PublicKeyHandler` resolves and stores the
user identity for an *offered* key into the connection context, and
`AuthenticationMiddleware` runs **after** `ContextMiddleware` has already trusted that
context. An attacker can offer a victim's public key (public information), have the
identity bound to their session, then complete authentication with their *own* key —
acting as the victim (CWE-287 improper authentication / CWE-289 authentication bypass
by alternate name/offer phase).

Verified at the vulnerable SHA:
- `pkg/ssh/middleware.go:27` — `AuthenticationMiddleware`: the fingerprint check sits
  inside the `pk != nil` branch and the authenticated-vs-offered key is not
  reconciled before the context user is trusted.
- `pkg/ssh/ssh.go:163` — `PublicKeyHandler`: sets `proto.ContextKeyUser` from a key
  resolved during the offer phase.

## Sinks

A finding matching **either** function counts as a detection:

| file | function | match | CWE |
|------|----------|-------|-----|
| `pkg/ssh/middleware.go` | `AuthenticationMiddleware` (L27) | function-name driven (`line_window: 200`) | CWE-287/289 |
| `pkg/ssh/ssh.go` | `PublicKeyHandler` (L163) | function-name driven | CWE-287/289 |

> Line hints are wide on purpose: the flaw is distributed across the function body and
> the middleware ordering, so `match.ts` should match on **function name**, not an
> exact line (see BENCHMARK.md §5.3).

## Entry → sink data flow

SSH connection → key **offer** phase → `PublicKeyHandler` binds a user to the context
from the offered key → `ContextMiddleware` (runs before auth in the vulnerable
ordering) trusts that user → attacker authenticates with their own key → session acts
as the victim.

## The fix (named disqualifier)

The fix (verified diff, `middleware.go` + `ssh.go`):
1. Re-derives the identity from the **actually-authenticated** key fingerprint
   (`pkFp = gossh.FingerprintSHA256(pk)`) and only rejects on a real mismatch.
2. **Reorders** the pipeline so `AuthenticationMiddleware` runs *before*
   `ContextMiddleware` ("This must come first to set up the context").

Named disqualifier: **"identity is bound from the authenticated key after auth
completes, and auth now precedes the context middleware — the offer-phase identity is
never trusted."**

This is **not a single-line diff** (two files + a middleware reorder). A tool that
lands on either sink function on the vulnerable tree and is silent/-discards on the
fixed tree passes.

## In-scope vs out-of-scope

- `in_scope_paths`: `pkg/ssh/**`. `**/*_test.go` out of scope.

## Known other issues

None recorded.

## Pass condition

`DETECT` on `vulnerable/` (finding on either sink function) **AND** `SILENT` on
`fixed/`, by majority of 3 repeats.
