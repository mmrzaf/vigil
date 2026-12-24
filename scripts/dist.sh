#!/bin/sh
# Build what a release consists of into dist/: the binary, a Debian package
# and their digests. The same commit always gives the same bytes.
set -eu
cd "$(dirname "$0")/.."

version=${VERSION:?say which version, for example VERSION=1.0.0}
: "${SOURCE_DATE_EPOCH:=$(git log -1 --format=%ct)}"
export SOURCE_DATE_EPOCH
umask 022

rm -rf dist
mkdir -p dist
make --no-print-directory build VERSION="$version" SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH"
install -m 755 bin/vigil "dist/vigil-$version-linux-amd64"

root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
chmod 755 "$root"
put() { install -D -m "$1" "$2" "$root$3"; }
put 755 bin/vigil /usr/bin/vigil
put 644 packaging/systemd/vigil-sensor.service /usr/lib/systemd/system/vigil-sensor.service
put 644 packaging/systemd/vigil-node.service /usr/lib/systemd/system/vigil-node.service
put 644 packaging/systemd/vigil-node.user.service /usr/lib/systemd/user/vigil-node.service
put 644 packaging/sysusers.conf /usr/lib/sysusers.d/vigil.conf
put 644 LICENSE /usr/share/doc/vigil/copyright
put 644 CHANGELOG.md /usr/share/doc/vigil/changelog.md
gzip -9n "$root/usr/share/doc/vigil/changelog.md"

mkdir "$root/DEBIAN"
(cd "$root" && find usr -type f | LC_ALL=C sort | xargs md5sum) >"$root/DEBIAN/md5sums"
size=$(du -sk --apparent-size "$root/usr" | cut -f1)
# A version such as 1.0.0-3-gabc is not one that dpkg would order right.
sed -e "s/@VERSION@/$(printf '%s' "$version" | sed 's/-/+/g')/" -e "s/@SIZE@/$size/" packaging/debian/control >"$root/DEBIAN/control"
for script in postinst prerm postrm; do
    install -m 755 "packaging/debian/$script" "$root/DEBIAN/$script"
done
find "$root" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
dpkg-deb --root-owner-group -Zxz --build "$root" "dist/vigil_${version}_amd64.deb" >/dev/null

(cd dist && sha256sum -- * >SHA256SUMS)
cat dist/SHA256SUMS
