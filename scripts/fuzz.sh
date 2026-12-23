#!/bin/sh
# Run every fuzz target for a few seconds: FUZZ_TIME=5s by default.
set -eu
cd "$(dirname "$0")/.."

grep -rlE '^func Fuzz' --include='*_test.go' internal | while read -r file; do
    folder=$(dirname "$file")
    grep -oE '^func Fuzz[A-Za-z0-9_]+' "$file" | cut -d' ' -f2 | while read -r target; do
        echo "== $folder $target"
        go test "./$folder" -run '^$' -fuzz "^$target\$" -fuzztime "${FUZZ_TIME:-5s}"
    done
done
