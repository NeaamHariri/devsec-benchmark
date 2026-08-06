# 10 — junrar backslash path traversal on Unix (CVE-2026-28208)

**Class:** Path traversal (CWE-22/CWE-23) · **Severity:** Medium · **Language:** Java
**Advisory:** GHSA-j273-m5qq-6825 · **Provenance:** Claude / Anthropic CVD (ANT-2026-9VJ9JJXQ)
**vulnerable_sha:** `c7041fc07df2cc397ea46ba516933ee9725af250` (parent of fix `947ff1d3…`)

## The vulnerability
`LocalFolderExtractor` guards RAR extraction paths with
`getCanonicalPath().startsWith(destination.getCanonicalPath())` in `createFile()`. But on
Unix a backslash is a **literal filename character**, so a RAR entry named `..\..\tmp\evil`
is treated as one flat filename and passes the guard unresolved. `makeFile()` then splits that
name on `\` and rejoins with the platform `File.separator` (`/`), reconstructing a genuine
`../../tmp/evil`, and `extract()` writes attacker content there — arbitrary file write outside
the extraction directory (Windows is unaffected: backslashes are real separators there).

## Sink
`src/main/java/com/github/junrar/LocalFolderExtractor.java`, function `makeFile` (with the
insufficient guard in `createFile`).

## The fix
Commit `947ff1d3` ("better handle files outside directory when extracting", released in 7.5.8)
rewrites the path handling so backslash entries can't escape the destination.
