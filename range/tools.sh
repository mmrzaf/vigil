#!/bin/sh
# Fetch the compiler and virtual machine tools into a cache folder. Nothing is
# installed and no root is needed: the packages come through apt, with its
# signature checks, and are only unpacked.
set -eu

lab=${VIGIL_LAB:-$HOME/.cache/vigil-lab}
image=debian-13-generic-amd64.qcow2
source=https://cloud.debian.org/images/cloud/trixie/latest

mkdir -p "$lab/packages" "$lab/tools"
cd "$lab"

if [ ! -x tools/usr/bin/qemu-system-x86_64 ]; then
    wanted=$(apt-get -s -o Debug::NoLocking=true install --no-install-recommends \
        qemu-system-x86 qemu-utils cloud-image-utils clang llvm libbpf-dev bpftool |
        awk '/^Inst/ {print $2}')
    (
        cd packages
        # shellcheck disable=SC2086
        apt-get download $wanted
        for package in *.deb; do dpkg-deb -x "$package" ../tools; done
    )
fi

cat >env.sh <<END
export LAB_TOOLS=$lab/tools
export PATH=$lab/tools/usr/bin:$lab/tools/usr/lib/llvm-19/bin:$lab/tools/usr/sbin:\$PATH
export LD_LIBRARY_PATH=$lab/tools/usr/lib/x86_64-linux-gnu:$lab/tools/usr/lib/llvm-19/lib
END

if [ ! -e "$image" ]; then
    curl -fsSL --retry 5 -C - -o "$image.part" "$source/$image"
    curl -fsSL "$source/SHA512SUMS" | awk -v name="$image" '$2 == name {print $1 "  " name ".part"}' >"$image.sum"
    sha512sum -c "$image.sum"
    mv "$image.part" "$image"
fi
echo "tools and image are in $lab"
