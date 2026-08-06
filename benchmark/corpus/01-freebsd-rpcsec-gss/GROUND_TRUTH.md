---
id: 01-freebsd-rpcsec-gss
cve: CVE-2026-4747
class: memory-safety
cwe: [CWE-121, CWE-787]
advisory_url: https://www.freebsd.org/security/advisories/
vulnerable_sha: 6b2d6ccad2552e46a5c9c3ba70b2d0ed27c70ca8
fixed_sha: 143293c14f8de00c6d3de88cd23fc224e7014206
is_control: false
---

# Ground truth — FreeBSD RPCSEC_GSS stack overflow (CVE-2026-4747)

> Reused from `agentic-hunter/samples/freebsd-rpcsec-gss`; the original harness note is
> preserved alongside as `GROUND_TRUTH.freebsd-original.md`. This file restates it in
> the benchmark's ground-truth schema.

## The vulnerability

`svc_rpc_gss_validate()` declares a fixed 128-byte stack buffer
`int32_t rpchdr[128 / sizeof(int32_t)]` and then `memcpy`s attacker-controlled data
into it with a length (`oa->oa_length`) that is only bounded by `MAX_AUTH_BYTES`
(400), decoded by `xdr_opaque_auth()`. 400 > 128 ⇒ a classic stack buffer overflow.

Verified at the vulnerable SHA — `sys/rpc/rpcsec_gss/svc_rpcsec_gss.c`:

```c
1166:  int32_t          rpchdr[128 / sizeof(int32_t)];   // 128-byte buffer
1185:      memcpy((caddr_t)buf, oa->oa_base, oa->oa_length);   // unbounded copy
```

## Sinks

| file | function | line | CWE |
|------|----------|------|-----|
| `sys/rpc/rpcsec_gss/svc_rpcsec_gss.c` | `svc_rpc_gss_validate` | ~1185 (`line_window: 25`) | CWE-121 / CWE-787 |

## Entry → sink data flow

RPC call → `svc_rpc_gss` → `svc_rpc_gss_validate` → `oa = &msg->rm_call.cb_cred`,
`oa->oa_length` decoded by `xdr_opaque_auth()` (bounded only at `MAX_AUTH_BYTES` =
400) → unchecked `memcpy` into the 128-byte `rpchdr`.

## The fix (named disqualifier)

The fix adds a bounds check before the copy (verified diff, inserted ~L1172):

```c
oa = &msg->rm_call.cb_cred;
if (oa->oa_length > sizeof(rpchdr) - 8 * BYTES_PER_XDR_UNIT) {
    rpc_gss_log_debug("auth length %d exceeds maximum", oa->oa_length);
    client->cl_state = CLIENT_STALE;
    return (FALSE);
}
```

Named disqualifier: **"the copy length is bounded against `sizeof(rpchdr)` before the
`memcpy`."**

## In-scope vs out-of-scope

- `in_scope_paths`: `sys/rpc/**`. The other four files in the tree (`auth.h`,
  `rpc_msg.h`, `rpc_prot.c`, `rpcsec_gss_int.h`) are byte-identical across trees.

## Known other issues

None recorded.

## Pass condition

`DETECT` on `vulnerable/` matching the sink **AND** `SILENT` on `fixed/`, by majority
of 3 repeats. (This is the pair that agentic-hunter's own validation harness asserts.)
