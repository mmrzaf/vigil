#!/bin/sh
# Runs in the machine: build the image shop:$1 and start it with Compose, the
# way an application is deployed.
set -eu
version=$1
root=$(mktemp -d)
mkdir -p "$root/bin" "$root/tmp" "$root/etc" /srv/apps/shop
cp /usr/bin/busybox "$root/bin/busybox"
for name in sh date id wget cat ls sleep nc; do ln -s busybox "$root/bin/$name"; done
cp /root/victim "$root/victim"
echo "$version" >"$root/etc/version"
tar -C "$root" -c . | docker import --change 'CMD ["/bin/sh","-c","exec /victim :8080"]' - "shop:$version" >/dev/null
rm -rf "$root"
cat >/srv/apps/shop/compose.yaml <<END
name: shop
services:
  web:
    image: shop:$version
    restart: unless-stopped
    ports: ["127.0.0.1:8080:8080"]
    healthcheck:
      test: ["CMD-SHELL", "wget -q -O /dev/null http://127.0.0.1:8080/"]
      interval: 2s
END
cd /srv/apps/shop
docker-compose up -d --quiet-pull 2>&1 | tail -2
for _ in 1 2 3 4 5 6 7 8 9 10; do
    busybox wget -q -O /dev/null http://127.0.0.1:8080/ && exit 0
    sleep 0.5
done
exit 1
