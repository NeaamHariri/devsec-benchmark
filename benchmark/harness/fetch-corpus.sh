#!/usr/bin/env bash
# fetch-corpus.sh — materialize vulnerable/ and fixed/ trees for each corpus entry
# from its pinned SHAs in meta.yaml. Idempotent: skips entries already vendored.
#
# Usage:
#   harness/fetch-corpus.sh [entry-id ...]      # default: all non-vendored entries
#   SPARSE=1 harness/fetch-corpus.sh 02-...      # sparse-checkout only in_scope_paths (smaller, cheaper)
#
# Requires: git (>=2.25 for sparse-checkout), and a YAML reader — uses python3 stdlib
# only (a tiny hand-rolled reader for the flat fields we need); no yq/pyyaml needed.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORPUS="$ROOT/corpus"
SPARSE="${SPARSE:-0}"

# Read one top-level scalar field from a meta.yaml (flat keys only).
meta_field() { python3 - "$1" "$2" <<'PY'
import sys
path, key = sys.argv[1], sys.argv[2]
val = None
for line in open(path):
    s = line.rstrip("\n")
    if s.startswith(key + ":"):
        val = s.split(":", 1)[1]
        val = val.split(" #")[0].strip()   # drop inline "# comment"
        break
if val in (None, "", "null", "~"):
    sys.exit(3)
print(val.strip('"').strip("'"))
PY
}

# Read the in_scope_paths list (lines like `  - sys/rpc/**`) between in_scope_paths: and next top-level key.
meta_scope() { python3 - "$1" <<'PY'
import sys
path = sys.argv[1]
out, grab = [], False
for line in open(path):
    if line.startswith("in_scope_paths:"):
        grab = True; continue
    if grab:
        if line and not line[0].isspace():
            break
        s = line.strip()
        if s.startswith("- "):
            out.append(s[2:].strip().strip('"').strip("'"))
print("\n".join(out))
PY
}

checkout_tree() { # repo, sha, dest, scope_lines
  local repo="$1" sha="$2" dest="$3" scope="$4"
  rm -rf "$dest"; mkdir -p "$dest"
  git -C "$dest" init -q
  git -C "$dest" remote add origin "$repo"
  if [[ "$SPARSE" == "1" && -n "$scope" ]]; then
    git -C "$dest" config core.sparseCheckout true
    git -C "$dest" sparse-checkout init >/dev/null 2>&1 || true
    # sparse patterns: strip trailing /** (git matches dir recursively already)
    while IFS= read -r p; do [[ -n "$p" ]] && git -C "$dest" sparse-checkout add "${p%/**}"; done <<< "$scope"
  fi
  git -C "$dest" fetch -q --depth 1 origin "$sha"
  git -C "$dest" checkout -q FETCH_HEAD
  rm -rf "$dest/.git"   # freeze — the tool must not read git history
  echo "    -> $dest @ ${sha:0:12} ($(find "$dest" -type f | wc -l | tr -d ' ') files)"
}

entries=("$@")
if [[ ${#entries[@]} -eq 0 ]]; then
  entries=()
  while IFS= read -r _line; do entries+=("$_line"); done < <(cd "$CORPUS" && ls -d */ | sed 's#/##')
fi

for id in "${entries[@]}"; do
  dir="$CORPUS/$id"; meta="$dir/meta.yaml"
  [[ -f "$meta" ]] || { echo "SKIP $id (no meta.yaml)"; continue; }
  if [[ "$(meta_field "$meta" vendored 2>/dev/null || echo false)" == "true" ]]; then
    echo "SKIP $id (vendored: already on disk)"; continue
  fi
  repo="$(meta_field "$meta" repo)"
  vsha="$(meta_field "$meta" vulnerable_sha)"
  fsha="$(meta_field "$meta" fixed_sha)"
  scope="$(meta_scope "$meta")"
  echo "FETCH $id  <$repo>"
  checkout_tree "$repo" "$vsha" "$dir/vulnerable" "$scope"
  checkout_tree "$repo" "$fsha" "$dir/fixed" "$scope"
done
echo "done."
