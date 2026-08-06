# 08 — gitoxide `.gitmodules` command-injection trust bypass (GHSA-f26g-jm89-4g65)

**Class:** RCE / command injection (CWE-77) · **Severity:** High (CVSS 7.8) · **Language:** Rust
**Provenance:** Claude / Anthropic CVD (ANT-2026-6SNS6KMP) · **No CVE assigned**
**vulnerable_sha:** `95b0399abca3e040686591388991b08c794050cd` (parent of fix `e3ca1e64…`)

## The vulnerability
`gix_submodule::File::update()` (`gix-submodule/src/access.rs`) is the trust gate that must
reject an attacker-supplied `.gitmodules` setting `update = !<shell command>` unless the value
originates from a trusted local source (`.git/config`). The vulnerable guard reads the value
with `config.string(...)` — which falls through newest-to-oldest to the `.gitmodules` value —
but then only checks whether **any** section for the submodule exists from a foreign source.
After a submodule is initialized (so `.git/config` holds `submodule.<name>.url`), an attacker
who later adds `update = !cmd` to `.gitmodules` satisfies the existence check while the command
value still comes from `.gitmodules`. The `CommandForbiddenInModulesConfiguration` error never
fires and `Ok(Some(Update::Command("…")))` is returned; any consumer that executes it gets RCE.

## Sink
`gix-submodule/src/access.rs`, function `update` (the trust guard that returns
`Update::Command`).

## The fix
Switches to `string_filter` to record whether the resolved value actually came from
`.gitmodules`, and rejects it in that case.
