#!/bin/sh
# Refuse unfinished work and secrets in tracked files.
set -eu
cd "$(dirname "$0")/.."

files=$(git ls-files --cached --others --exclude-standard | grep -vE '^(scripts/leftovers\.sh|.*\.(o|png|ico))$')
status=0

if printf '%s\n' "$files" | xargs grep -nIE '\b(TODO|FIXME|XXX|HACK)\b|for now\b.*(remove|fix|later|hack)'; then
    echo "unfinished work above" >&2
    status=1
fi
if printf '%s\n' "$files" | xargs grep -nIE -- '-----BEGIN [A-Z ]*PRIVATE KEY-----|\bsk-[A-Za-z0-9]{20,}|\b[0-9]{8,10}:[A-Za-z0-9_-]{35}\b'; then
    echo "possible secret above" >&2
    status=1
fi
exit $status
