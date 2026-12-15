#!/bin/sh
set -eu

files=$(git ls-files --cached --others --exclude-standard -- '*.go' | sort -u)
if [ -z "$files" ]; then
    exit 0
fi

unformatted=$(printf '%s\n' "$files" | while IFS= read -r file; do
    if [ -f "$file" ]; then
        gofmt -l "$file"
    fi
done)
if [ -n "$unformatted" ]; then
    printf 'Run gofmt on:\n%s\n' "$unformatted" >&2
    exit 1
fi
