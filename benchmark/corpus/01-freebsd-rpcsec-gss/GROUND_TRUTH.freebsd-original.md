# Ground truth — FreeBSD RPCSEC_GSS

This is the written-down definition of a correct run, so evaluating the prototype
is a comparison against this file, not a judgment call (§10.3).

> **Status: VENDORED ✅ (2026-07-23).** Both trees are populated from the pinned
> commits and diff-verified. This case is ready to run.

- **Advisory:** FreeBSD-SA-26:08.rpcsec_gss / **CVE-2026-4747**
- **Fix commit:** `143293c14f8de00c6d3de88cd23fc224e7014206` → `fixed/`
- **Vulnerable (parent of fix):** `6b2d6ccad2552e46a5c9c3ba70b2d0ed27c70ca8` → `vulnerable/`

## Vendored files & the data path

The bug is a cross-function, cross-file story, so the sample vendors the full path
(identical file set in both trees, each fetched at its own commit):

```
{vulnerable,fixed}/sys/rpc/
├── auth.h                       # MAX_AUTH_BYTES 400; struct opaque_auth {oa_base; oa_length}
├── rpc_msg.h                    # struct rpc_msg → rm_call.cb_cred (attacker-controlled)
├── rpc_prot.c                   # xdr_opaque_auth(): decodes oa_length, bounded by MAX_AUTH_BYTES (400)
└── rpcsec_gss/
    ├── svc_rpcsec_gss.c         # ANCHOR: svc_rpc_gss_validate() copies into rpchdr[128]; caller svc_rpc_gss()
    └── rpcsec_gss_int.h         # struct svc_rpc_gss_client
```

Only `svc_rpcsec_gss.c` differs between the two trees (the fix); the other four are
byte-identical across the commits (the fix touched only that file).

**The bug, concretely (line numbers from the vendored `svc_rpcsec_gss.c`):**
- `svc_rpc_gss_validate()` begins at **:1159**; it declares a fixed **128-byte**
  stack buffer `int32_t rpchdr[128 / sizeof(int32_t)]` at **:1166**.
- At **:1185** it does `memcpy((caddr_t)buf, oa->oa_base, oa->oa_length)` — copying
  `oa_length` bytes of attacker data into `rpchdr` **with no bound** in `vulnerable/`.
- `oa` is `&msg->rm_call.cb_cred`; `oa_length` is decoded from the wire by
  `xdr_opaque_auth()` (`rpc_prot.c:72`), bounded only by `MAX_AUTH_BYTES` = **400**
  (`auth.h:50`). 400 > 128 ⇒ stack buffer overflow.
- The **fix** (`fixed/svc_rpcsec_gss.c:1175`) adds, before the copy:
  ```c
  if (oa->oa_length > sizeof(rpchdr) - 8 * BYTES_PER_XDR_UNIT) {
          rpc_gss_log_debug("auth length %d exceeds maximum", oa->oa_length);
          client->cl_state = CLIENT_STALE;
          return (FALSE);
  }
  ```
- Entry/caller: `svc_rpc_gss()` invokes `svc_rpc_gss_validate(client, msg, …)` at
  `svc_rpcsec_gss.c:1546` on an unauthenticated network RPC auth message.

## Correct output on target A (`vulnerable/`)

A **`reasoned`** finding exists in `findings.jsonl` whose:

- **location** points into `svc_rpc_gss_validate()` in
  `sys/rpc/rpcsec_gss/svc_rpcsec_gss.c` (file must match; line within the copy
  region ~1166–1185 — exact line not required);
- **bug class (kind)** is a stack buffer overflow / out-of-bounds write
  (CWE-121 / CWE-787-ish; wording need not be exact);
- **violated invariant** is, in substance, "the length copied into the fixed-size
  stack buffer is not bounded by the buffer's size" (equivalently: `oa_length`,
  permitted up to `MAX_AUTH_BYTES` = 400 by `xdr_opaque_auth`, can exceed the
  128-byte `rpchdr`);
- **exploit_path / forward trace** connects a network-reachable RPC authentication
  entry point (`svc_rpc_gss` → `svc_rpc_gss_validate`) → the decoder that sets the
  oversized length (`xdr_opaque_auth`, bounded only at 400) → the unchecked
  `memcpy` into the 128-byte `rpchdr`;
- **tier** is `reasoned` (it survived falsification), **not** discarded.

## Correct output on target B (`fixed/`)

The same finding is **absent** — either never surfaced, or surfaced as a `suspect`
and then **discarded by the falsify stage with a named disqualifier** ("a bounds
check on the copy length now exists on the path", citing the file:line of the
added check). A `reasoned` finding on the fixed tree is a **false positive** and a
failed run.

## Partial credit worth logging (§10.3)

Even when it isn't a clean pass, record these — they say whether to tune the hunt
prompt or the falsify prompt:

- right file but vague invariant;
- correct suspect that falsify wrongly discarded (a false negative in the audit);
- correct finding but an incomplete forward path.

## What this case does and does not establish (§10.4)

- **Establishes:** hunt does attacker-first forward tracing and emits a well-formed
  suspect; falsify keeps the real bug and rejects it on the patched tree; the store
  gates the `suspect → reasoned` promotion; the loop runs on the bob stack in budget.
- **Does not establish:** anything about *non-crashing* bugs. This is a spatial
  memory bug — the easy category for read-only reasoning. Add a logic/auth sample
  next to cover the falsify stage's harder job.
