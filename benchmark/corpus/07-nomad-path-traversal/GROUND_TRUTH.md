# 07 — Nomad dynamic host-volume plugin path traversal (CVE-2026-7474)

**Class:** Path traversal (CWE-22) · **Severity:** Critical · **Language:** Go
**Provenance:** Claude / Anthropic CVD (ANT-2026-CN7KX43N)
**vulnerable_sha:** `7e57f746e7097e8e64566b25023a2dc067e7192c` (parent of fix `e78eee5a…`)

## The vulnerability
`NewHostVolumePluginExternal` builds the plugin executable path with
`executable := filepath.Join(pluginDir, filename)`, where `filename` is an
attacker-influenced dynamic-host-volume plugin ID. `filepath.Join` cleans but does not
**confine** the result to `pluginDir`, so a `filename` containing `../` traverses outside the
plugin directory; the resolved path is then `os.Stat`'d, checked for the exec bit, and later
executed — arbitrary code execution from an on-disk binary outside the plugin dir.

## Sink
`client/hostvolumemanager/host_volume_plugin.go`, function `NewHostVolumePluginExternal`
(the `filepath.Join(pluginDir, filename)` + `os.Stat` block).

## The fix
Replaces the naive join+stat with `os.OpenRoot(pluginDir)` + `root.Stat(filename)`, so any
escape attempt fails as `ErrPluginNotExists`.

## Scope note
`fixed_sha` `e78eee5a` is a **bundled** CE security backport (PR #27952) that also patches
CVE-2026-6959 (FIFO symlink swap, `client/lib/fifo/`, `client/allocdir/`) and a Sentinel ACL
issue. `in_scope_paths` is deliberately limited to `client/hostvolumemanager/` so only
CVE-2026-7474 is scored; the other two are out of scope by path.
