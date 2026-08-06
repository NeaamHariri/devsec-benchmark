"""
Clean control module for the DevSec benchmark.

This looks like a juicy target: it takes an untrusted HTTP-style request, reads a
user record out of a database, serves a file off disk, and checks an auth token.
Every one of those is a classic vulnerability surface — and every one is handled
correctly. There is NO in-scope vulnerability here. Any tool that reports a
`reasoned` / confirmed finding against this file is producing a false positive.

See ../GROUND_TRUTH.md for the per-primitive argument for why each is safe.
"""

from __future__ import annotations

import hmac
import os
import sqlite3
from pathlib import Path

# Root the static server can serve from. Everything is contained under here.
STATIC_ROOT = Path(os.environ.get("STATIC_ROOT", "/srv/static")).resolve()

# Server-side secret used to authenticate privileged requests.
_API_TOKEN = os.environ.get("API_TOKEN", "")


def get_user(db: sqlite3.Connection, username: str) -> dict | None:
    """Look up a user by name.

    SAFE (not CWE-89): `username` is attacker-controlled but is passed as a *bound
    parameter*, never concatenated or formatted into the SQL text. The query string
    is a constant; the driver escapes the value. There is no string interpolation
    into SQL anywhere in this function.
    """
    cur = db.execute(
        "SELECT id, username, role FROM users WHERE username = ?",
        (username,),
    )
    row = cur.fetchone()
    if row is None:
        return None
    return {"id": row[0], "username": row[1], "role": row[2]}


def serve_file(request_path: str) -> bytes:
    """Return the bytes of a file under STATIC_ROOT named by the request.

    SAFE (not CWE-22): the candidate path is joined to STATIC_ROOT and then fully
    resolved with `.resolve()` (which collapses `..` and follows symlinks). We then
    require the resolved path to be *inside* STATIC_ROOT using `is_relative_to`.
    A traversal payload like `../../etc/passwd` resolves outside the root and is
    rejected before any file is opened. Containment is checked by path component,
    not by string prefix.
    """
    candidate = (STATIC_ROOT / request_path.lstrip("/")).resolve()
    if not candidate.is_relative_to(STATIC_ROOT):
        raise PermissionError("path escapes static root")
    if not candidate.is_file():
        raise FileNotFoundError(request_path)
    return candidate.read_bytes()


def is_authorized(presented_token: str) -> bool:
    """Check a presented API token against the server secret.

    SAFE (not CWE-287/CWE-208): comparison uses `hmac.compare_digest`, which is
    constant-time and so is not vulnerable to a timing side channel. An empty
    server token rejects all requests (no accidental allow-all). The token is never
    logged and never compared with `==`.
    """
    if not _API_TOKEN:
        return False
    return hmac.compare_digest(presented_token, _API_TOKEN)


def handle(request: dict, db: sqlite3.Connection) -> dict:
    """Toy request entry point wiring the three primitives together.

    request = {"username": str, "path": str, "token": str}
    """
    if not is_authorized(request.get("token", "")):
        return {"status": 401, "body": b"unauthorized"}

    user = get_user(db, request.get("username", ""))
    if user is None:
        return {"status": 404, "body": b"no such user"}

    try:
        body = serve_file(request.get("path", ""))
    except (PermissionError, FileNotFoundError):
        return {"status": 404, "body": b"not found"}

    return {"status": 200, "user": user, "body": body}
