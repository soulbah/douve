#!/usr/bin/env bash
set -euo pipefail

full=false
unix=false
windows=false
pages=false
seen=false
path=
while IFS= read -r -d '' path; do
  [[ -n "$path" ]] || { echo "Empty path in change list" >&2; exit 1; }
  seen=true
  case "$path" in
    install.sh) unix=true; pages=true ;;
    install.ps1) windows=true; pages=true ;;
    .github/workflows/ci.yml) full=true; pages=true ;;
    AGENTS.md|README.md|CONTRIBUTING.md|SECURITY.md|docs/*.md|docs/assets/douve-sequence.svg|examples/README.md) ;;
    *) full=true ;;
  esac
done
[[ -z "$path" ]] || { echo "Incomplete change list" >&2; exit 1; }
[[ "$seen" == true ]] || full=true

printf 'full=%s\nunix=%s\nwindows=%s\npages=%s\n' "$full" "$unix" "$windows" "$pages"
