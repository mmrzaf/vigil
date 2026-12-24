#!/bin/sh
# Compile the kernel programs into the object the sensor embeds, or into $1.
#
# Needs clang 19, llvm-strip and the libbpf headers. They come from the
# system (Debian: clang llvm libbpf-dev) or from `make tools`.
set -eu
cd "$(dirname "$0")/.."

out=${1:-internal/sensor/kernel/vigil.bpf.o}
tools=${VIGIL_LAB:-$HOME/.cache/vigil-lab}/env.sh
include=/usr/include
if ! command -v clang >/dev/null 2>&1 && [ -r "$tools" ]; then
    # shellcheck source=/dev/null
    . "$tools"
    include=$LAB_TOOLS/usr/include
fi

major=$(clang -dumpversion | cut -d. -f1)
if [ "$major" != 19 ]; then
    echo "clang 19 is needed to reproduce the committed object; found $major" >&2
    exit 1
fi

clang -g -O2 -Wall -Werror -target bpfel -mcpu=v3 -D__TARGET_ARCH_x86 \
    -fdebug-prefix-map="$PWD"=. \
    -I"$include" -I bpf -c bpf/vigil.bpf.c -o "$out"
llvm-strip -g "$out"
