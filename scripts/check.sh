#!/bin/sh
# Every check that runs without a virtual machine. The attack range is
# separate: see docs/development.md.
set -eu
cd "$(dirname "$0")/.."

step() { printf '== %s\n' "$1"; }
skipped=

step "format"
unformatted=$(gofmt -l cmd internal)
if [ -n "$unformatted" ]; then
    printf 'not formatted:\n%s\n' "$unformatted"
    exit 1
fi

step "vet"
go vet ./...

step "lint"
golangci-lint run --timeout=5m

step "shell scripts"
find scripts range packaging -name '*.sh' -print0 2>/dev/null | xargs -0 shellcheck

step "leftovers"
./scripts/leftovers.sh

step "modules"
go mod verify >/dev/null
go mod tidy -diff

step "kernel programs match their source"
if command -v clang >/dev/null 2>&1 || [ -r "${VIGIL_LAB:-$HOME/.cache/vigil-lab}/env.sh" ]; then
    rebuilt=$(mktemp)
    ./scripts/build-bpf.sh "$rebuilt"
    cmp "$rebuilt" internal/sensor/kernel/vigil.bpf.o
    rm -f "$rebuilt"
else
    skipped="$skipped kernel-programs(no clang 19; run make tools)"
fi

step "tests with the race detector"
go test -race -count=1 ./...

step "build"
make --no-print-directory build
./bin/vigil version

step "known vulnerabilities"
govulncheck ./...

if [ -n "$skipped" ]; then
    printf 'passed, skipping:%s\n' "$skipped"
else
    printf 'passed\n'
fi
